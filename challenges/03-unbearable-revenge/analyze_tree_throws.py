#!/usr/bin/env python3
"""Infer the Bear tree center from aimed ZeroCool throws in a LiveLogger log.

This is meant for a controlled scout run: stand around the tree, face the trunk,
stay still, and cast ZeroCool a few times from each side. The script pairs each
``C->S activate "ZeroCool"`` with the following ``S->C spawn ... ZeroCool`` and
uses the line from the player's last movement position to the projectile spawn
position as an approximate sight ray.
"""

from __future__ import annotations

import argparse
import itertools
import math
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


FLOAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
POS = rf"\(({FLOAT}), ({FLOAT}), ({FLOAT})\)"

MOVE_RE = re.compile(
    rf"^\[\s*({FLOAT})\]\s+C->S move #(\d+) pos={POS} fwd=(-?\d+) strafe=(-?\d+)"
)
ACTIVATE_RE = re.compile(
    rf"^\[\s*({FLOAT})\]\s+C->S activate \"([^\"]+)\" look=\(({FLOAT}), ({FLOAT}), ({FLOAT})\)"
)
ZEROCOOL_SPAWN_RE = re.compile(
    rf"^\[\s*({FLOAT})\]\s+S->C spawn actor=(\d+) blueprint=ZeroCool pos={POS} health=(-?\d+)"
)


@dataclass(frozen=True)
class MoveRecord:
    t: float
    number: int
    pos: tuple[float, float, float]
    fwd: int
    strafe: int
    line_no: int


@dataclass(frozen=True)
class ActivationRecord:
    t: float
    look: tuple[float, float, float]
    move: MoveRecord | None
    line_no: int


@dataclass(frozen=True)
class ThrowPair:
    activation: ActivationRecord
    spawn_t: float
    actor_id: int
    spawn_pos: tuple[float, float, float]
    spawn_line_no: int

    @property
    def player_pos(self) -> tuple[float, float, float] | None:
        if self.activation.move is None:
            return None
        return self.activation.move.pos

    @property
    def delta(self) -> tuple[float, float, float] | None:
        player_pos = self.player_pos
        if player_pos is None:
            return None
        return (
            self.spawn_pos[0] - player_pos[0],
            self.spawn_pos[1] - player_pos[1],
            self.spawn_pos[2] - player_pos[2],
        )

    @property
    def offset_xy(self) -> float | None:
        delta = self.delta
        if delta is None:
            return None
        return math.hypot(delta[0], delta[1])

    @property
    def stationary(self) -> bool:
        move = self.activation.move
        return move is not None and move.fwd == 0 and move.strafe == 0


@dataclass(frozen=True)
class RayCluster:
    index: int
    pairs: tuple[ThrowPair, ...]
    player_pos: tuple[float, float, float]
    spawn_pos: tuple[float, float, float]
    direction_xy: tuple[float, float]
    offset_xy: float
    yaw: float


@dataclass(frozen=True)
class FitResult:
    center_xy: tuple[float, float]
    z: float
    rmse: float
    max_perp: float
    clusters: tuple[RayCluster, ...]
    alongs: tuple[float, ...]
    perps: tuple[float, ...]


def fmt_num(value: float, digits: int = 1) -> str:
    text = f"{value:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text == "-0":
        text = "0"
    return text


def fmt_pos(pos: tuple[float, float, float], digits: int = 1) -> str:
    return " ".join(fmt_num(value, digits) for value in pos)


def parse_pos(match: re.Match[str], start: int) -> tuple[float, float, float]:
    return (float(match.group(start)), float(match.group(start + 1)), float(match.group(start + 2)))


def read_throw_pairs(path: Path, *, max_spawn_delay: float) -> list[ThrowPair]:
    pairs: list[ThrowPair] = []
    pending: list[ActivationRecord] = []
    last_move: MoveRecord | None = None

    with path.open("r", encoding="utf-8", errors="replace") as fp:
        for line_no, line in enumerate(fp, 1):
            match = MOVE_RE.search(line)
            if match:
                last_move = MoveRecord(
                    t=float(match.group(1)),
                    number=int(match.group(2)),
                    pos=parse_pos(match, 3),
                    fwd=int(match.group(6)),
                    strafe=int(match.group(7)),
                    line_no=line_no,
                )
                continue

            match = ACTIVATE_RE.search(line)
            if match and match.group(2) == "ZeroCool":
                pending.append(
                    ActivationRecord(
                        t=float(match.group(1)),
                        look=(float(match.group(3)), float(match.group(4)), float(match.group(5))),
                        move=last_move,
                        line_no=line_no,
                    )
                )
                continue

            match = ZEROCOOL_SPAWN_RE.search(line)
            if not match:
                continue

            spawn_t = float(match.group(1))
            usable_pending = [
                (index, activation)
                for index, activation in enumerate(pending)
                if 0 <= spawn_t - activation.t <= max_spawn_delay
            ]
            if not usable_pending:
                continue

            index, activation = max(usable_pending, key=lambda item: item[1].t)
            del pending[index]
            pairs.append(
                ThrowPair(
                    activation=activation,
                    spawn_t=spawn_t,
                    actor_id=int(match.group(2)),
                    spawn_pos=parse_pos(match, 3),
                    spawn_line_no=line_no,
                )
            )

            pending = [
                activation
                for activation in pending
                if spawn_t - activation.t <= max_spawn_delay
            ]

    return pairs


def filter_pairs(pairs: Iterable[ThrowPair], args: argparse.Namespace) -> list[ThrowPair]:
    selected: list[ThrowPair] = []
    for pair in pairs:
        if pair.player_pos is None or pair.offset_xy is None:
            continue
        if args.from_time is not None and pair.activation.t < args.from_time:
            continue
        if args.to_time is not None and pair.activation.t > args.to_time:
            continue
        if args.stationary_only and not pair.stationary:
            continue
        if pair.offset_xy < args.min_offset_xy or pair.offset_xy > args.max_offset_xy:
            continue
        selected.append(pair)
    return selected


def distance_xy(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.hypot(a[0] - b[0], a[1] - b[1])


def average_pos(points: Iterable[tuple[float, float, float]]) -> tuple[float, float, float]:
    items = list(points)
    n = len(items)
    return (
        sum(point[0] for point in items) / n,
        sum(point[1] for point in items) / n,
        sum(point[2] for point in items) / n,
    )


def make_clusters(pairs: Iterable[ThrowPair], *, cluster_radius: float) -> list[RayCluster]:
    grouped: list[list[ThrowPair]] = []
    for pair in pairs:
        player_pos = pair.player_pos
        if player_pos is None:
            continue

        placed = False
        for group in grouped:
            ref_player = group[0].player_pos
            assert ref_player is not None
            if distance_xy(player_pos, ref_player) <= cluster_radius and distance_xy(pair.spawn_pos, group[0].spawn_pos) <= cluster_radius:
                group.append(pair)
                placed = True
                break
        if not placed:
            grouped.append([pair])

    clusters: list[RayCluster] = []
    for group in grouped:
        player_pos = average_pos(pair.player_pos for pair in group if pair.player_pos is not None)
        spawn_pos = average_pos(pair.spawn_pos for pair in group)
        dx = spawn_pos[0] - player_pos[0]
        dy = spawn_pos[1] - player_pos[1]
        offset_xy = math.hypot(dx, dy)
        if offset_xy <= 1e-6:
            continue
        clusters.append(
            RayCluster(
                index=len(clusters) + 1,
                pairs=tuple(group),
                player_pos=player_pos,
                spawn_pos=spawn_pos,
                direction_xy=(dx / offset_xy, dy / offset_xy),
                offset_xy=offset_xy,
                yaw=sum(pair.activation.look[1] for pair in group) / len(group),
            )
        )
    return clusters


def fit_intersection(clusters: Iterable[RayCluster]) -> tuple[float, float]:
    a00 = a01 = a11 = b0 = b1 = 0.0
    count = 0
    for cluster in clusters:
        ux, uy = cluster.direction_xy
        nx, ny = -uy, ux
        dot = nx * cluster.player_pos[0] + ny * cluster.player_pos[1]
        a00 += nx * nx
        a01 += nx * ny
        a11 += ny * ny
        b0 += nx * dot
        b1 += ny * dot
        count += 1

    if count < 2:
        raise ValueError("at least two ray clusters are required")
    det = a00 * a11 - a01 * a01
    if abs(det) <= 1e-9:
        raise ValueError("selected rays are parallel or nearly parallel")
    return ((b0 * a11 - a01 * b1) / det, (a00 * b1 - a01 * b0) / det)


def score_fit(clusters: Iterable[RayCluster], center_xy: tuple[float, float]) -> tuple[tuple[float, ...], tuple[float, ...], float, float]:
    alongs: list[float] = []
    perps: list[float] = []
    for cluster in clusters:
        vx = center_xy[0] - cluster.player_pos[0]
        vy = center_xy[1] - cluster.player_pos[1]
        ux, uy = cluster.direction_xy
        alongs.append(vx * ux + vy * uy)
        perps.append(abs(vx * -uy + vy * ux))

    rmse = math.sqrt(sum(perp * perp for perp in perps) / len(perps))
    return tuple(alongs), tuple(perps), rmse, max(perps)


def build_fit(clusters: Iterable[RayCluster]) -> FitResult:
    cluster_tuple = tuple(clusters)
    center_xy = fit_intersection(cluster_tuple)
    alongs, perps, rmse, max_perp = score_fit(cluster_tuple, center_xy)
    z_values = [pair.player_pos[2] for cluster in cluster_tuple for pair in cluster.pairs if pair.player_pos is not None]
    z = sum(z_values) / len(z_values)
    return FitResult(center_xy, z, rmse, max_perp, cluster_tuple, alongs, perps)


def candidate_fits(clusters: list[RayCluster], args: argparse.Namespace) -> list[FitResult]:
    usable = [cluster for cluster in clusters if len(cluster.pairs) >= args.min_cluster_repeats]
    if len(usable) < args.subset_min:
        usable = clusters

    results: list[FitResult] = []
    subset_max = min(args.subset_max, len(usable))
    for size in range(args.subset_min, subset_max + 1):
        for subset in itertools.combinations(usable, size):
            try:
                fit = build_fit(subset)
            except ValueError:
                continue
            if min(fit.alongs) < args.min_along:
                continue
            if max(fit.alongs) > args.max_along:
                continue
            results.append(fit)

    results.sort(
        key=lambda result: (
            result.rmse,
            result.max_perp,
            -len(result.clusters),
            tuple(cluster.index for cluster in result.clusters),
        )
    )
    return results


def print_pairs(pairs: list[ThrowPair], args: argparse.Namespace) -> None:
    print("| # | t | player | spawn | offset XY | look yaw | moving | lines |")
    print("|---:|---:|---|---|---:|---:|---|---|")
    for index, pair in enumerate(pairs, 1):
        player_pos = pair.player_pos
        offset_xy = pair.offset_xy
        move = pair.activation.move
        moving = "no"
        if move is None:
            moving = "unknown"
        elif move.fwd or move.strafe:
            moving = f"yes fwd={move.fwd} strafe={move.strafe}"
        print(
            "| "
            f"{index} | "
            f"{pair.activation.t:.3f} | "
            f"`{fmt_pos(player_pos, args.digits) if player_pos else '(none)'}` | "
            f"`{fmt_pos(pair.spawn_pos, args.digits)}` | "
            f"{fmt_num(offset_xy, args.digits) if offset_xy is not None else '(none)'} | "
            f"{fmt_num(pair.activation.look[1], args.digits)} | "
            f"{moving} | "
            f"{pair.activation.line_no}->{pair.spawn_line_no} |"
        )


def print_clusters(clusters: list[RayCluster], args: argparse.Namespace) -> None:
    print("| # | throws | player | spawn | dir XY | offset XY | yaw |")
    print("|---:|---:|---|---|---|---:|---:|")
    for cluster in clusters:
        print(
            "| "
            f"{cluster.index} | "
            f"{len(cluster.pairs)} | "
            f"`{fmt_pos(cluster.player_pos, args.digits)}` | "
            f"`{fmt_pos(cluster.spawn_pos, args.digits)}` | "
            f"`{fmt_num(cluster.direction_xy[0], 3)}, {fmt_num(cluster.direction_xy[1], 3)}` | "
            f"{fmt_num(cluster.offset_xy, args.digits)} | "
            f"{fmt_num(cluster.yaw, args.digits)} |"
        )


def print_fit(fit: FitResult, args: argparse.Namespace) -> None:
    center = (fit.center_xy[0], fit.center_xy[1], fit.z)
    cluster_ids = ", ".join(str(cluster.index) for cluster in fit.clusters)
    print(f"- clusters: `{cluster_ids}`")
    print(f"- center candidate: `{fmt_pos(center, args.digits)}`")
    print(f"- ray residual: rmse=`{fmt_num(fit.rmse, args.digits)}`, max=`{fmt_num(fit.max_perp, args.digits)}`")
    print(f"- along distances: `{', '.join(fmt_num(value, args.digits) for value in fit.alongs)}`")
    print(f"- perpendicular residuals: `{', '.join(fmt_num(value, args.digits) for value in fit.perps)}`")
    print("")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="LiveLogger .log containing aimed ZeroCool throws.")
    parser.add_argument("--max-spawn-delay", type=float, default=0.5)
    parser.add_argument("--from-time", type=float)
    parser.add_argument("--to-time", type=float)
    parser.add_argument("--stationary-only", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--min-offset-xy", type=float, default=80.0)
    parser.add_argument("--max-offset-xy", type=float, default=130.0)
    parser.add_argument("--cluster-radius", type=float, default=3.0)
    parser.add_argument("--min-cluster-repeats", type=int, default=2)
    parser.add_argument("--subset-min", type=int, default=3)
    parser.add_argument("--subset-max", type=int, default=5)
    parser.add_argument("--min-along", type=float, default=20.0)
    parser.add_argument("--max-along", type=float, default=500.0)
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--digits", type=int, default=1)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.max_spawn_delay <= 0:
        raise SystemExit("--max-spawn-delay must be > 0")
    if args.min_offset_xy < 0 or args.max_offset_xy <= args.min_offset_xy:
        raise SystemExit("--max-offset-xy must be greater than --min-offset-xy")
    if args.cluster_radius < 0:
        raise SystemExit("--cluster-radius must be >= 0")
    if args.min_cluster_repeats < 1:
        raise SystemExit("--min-cluster-repeats must be >= 1")
    if args.subset_min < 2:
        raise SystemExit("--subset-min must be >= 2")
    if args.subset_max < args.subset_min:
        raise SystemExit("--subset-max must be >= --subset-min")

    pairs = read_throw_pairs(args.log, max_spawn_delay=args.max_spawn_delay)
    selected = filter_pairs(pairs, args)
    clusters = make_clusters(selected, cluster_radius=args.cluster_radius)
    fits = candidate_fits(clusters, args)

    print(f"# Bear Tree Throw-Ray Analysis - {args.log}")
    print("")
    print(f"- paired ZeroCool throws: `{len(pairs)}`")
    print(f"- selected throws: `{len(selected)}`")
    print(f"- ray clusters: `{len(clusters)}`")
    print("")

    if not selected:
        print("No selected throws matched the filters.")
        return 1

    print("## Selected Throws")
    print("")
    print_pairs(selected, args)
    print("")
    print("## Ray Clusters")
    print("")
    print_clusters(clusters, args)
    print("")

    if not fits:
        print("No candidate fit matched the subset filters.")
        print("")
        print("Try relaxing `--min-cluster-repeats`, `--max-along`, or the time/offset filters.")
        return 1

    print("## Best Fits")
    print("")
    for fit in fits[: args.limit]:
        print_fit(fit, args)

    best = fits[0]
    center = (best.center_xy[0], best.center_xy[1], best.z)
    print("## Proxy Seed")
    print("")
    print("```bash")
    print(
        "python3 challenges/03-unbearable-revenge/bear_mv_proxy.py "
        "--listen-host 0.0.0.0 "
        "--listen-port 3002 "
        "--remote-host 149.62.44.202 "
        "--remote-port 3002 "
        f"--force-position {fmt_pos(center, args.digits)} "
        "--show-move-every 30 "
        "--log-file logs/bear-tree-throw-fit-proxy.log"
    )
    print("```")
    print("")
    print("Manual enable in game chat: `!bear tree`")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
