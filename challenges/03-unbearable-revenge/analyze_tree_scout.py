#!/usr/bin/env python3
"""Analyze Bear tree coordinate scouting logs.

The intended scouting run is simple: stand near the tree, face it, pause for a
few seconds on several sides, then stop the logger. This script extracts C->S
movement samples from the saved LiveLogger text log, groups idle samples into
stable stop segments, and estimates a first tree-center candidate from those
segments.
"""

from __future__ import annotations

import argparse
import math
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


FLOAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
POS = rf"\(({FLOAT}), ({FLOAT}), ({FLOAT})\)"

INTERFACE_RE = re.compile(r"^\[logger\] interface: (.*)")
MOVE_RE = re.compile(
    rf"^\[\s*({FLOAT})\]\s+C->S move #(\d+) pos={POS} fwd=(-?\d+) strafe=(-?\d+)"
)
BEARCHEST_RE = re.compile(rf"S->C spawn actor=(\d+) blueprint=BearChest pos={POS} health=(-?\d+)")
INITIAL_SPAWN_RE = re.compile(rf"S->C initial spawn actor=(\d+) pos={POS}")


@dataclass(frozen=True)
class MoveRecord:
    t: float
    number: int
    x: float
    y: float
    z: float
    fwd: int
    strafe: int
    line_no: int

    @property
    def pos(self) -> tuple[float, float, float]:
        return (self.x, self.y, self.z)


@dataclass
class Segment:
    records: list[MoveRecord]

    @property
    def start(self) -> float:
        return self.records[0].t

    @property
    def end(self) -> float:
        return self.records[-1].t

    @property
    def duration(self) -> float:
        return self.end - self.start

    @property
    def center(self) -> tuple[float, float, float]:
        n = len(self.records)
        return (
            sum(record.x for record in self.records) / n,
            sum(record.y for record in self.records) / n,
            sum(record.z for record in self.records) / n,
        )

    @property
    def max_radius_xy(self) -> float:
        cx, cy, _ = self.center
        return max(math.hypot(record.x - cx, record.y - cy) for record in self.records)


@dataclass
class ScoutLog:
    path: Path
    interface: str | None
    moves: list[MoveRecord]
    bear_chest: tuple[int, tuple[float, float, float]] | None
    initial_spawn: tuple[int, tuple[float, float, float]] | None


def fmt_num(value: float, digits: int = 1) -> str:
    text = f"{value:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text == "-0":
        return "0"
    return text


def fmt_pos(pos: tuple[float, float, float], digits: int = 1) -> str:
    return " ".join(fmt_num(value, digits) for value in pos)


def distance_xy(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.hypot(a[0] - b[0], a[1] - b[1])


def pos_from_match(match: re.Match[str], start: int) -> tuple[float, float, float]:
    return (float(match.group(start)), float(match.group(start + 1)), float(match.group(start + 2)))


def read_log(path: Path) -> ScoutLog:
    interface: str | None = None
    moves: list[MoveRecord] = []
    bear_chest: tuple[int, tuple[float, float, float]] | None = None
    initial_spawn: tuple[int, tuple[float, float, float]] | None = None

    with path.open("r", encoding="utf-8", errors="replace") as fp:
        for line_no, line in enumerate(fp, 1):
            match = INTERFACE_RE.search(line)
            if match:
                interface = match.group(1).strip()
                continue

            match = MOVE_RE.search(line)
            if match:
                moves.append(
                    MoveRecord(
                        t=float(match.group(1)),
                        number=int(match.group(2)),
                        x=float(match.group(3)),
                        y=float(match.group(4)),
                        z=float(match.group(5)),
                        fwd=int(match.group(6)),
                        strafe=int(match.group(7)),
                        line_no=line_no,
                    )
                )
                continue

            match = BEARCHEST_RE.search(line)
            if match:
                bear_chest = (int(match.group(1)), pos_from_match(match, 2))
                continue

            match = INITIAL_SPAWN_RE.search(line)
            if match:
                initial_spawn = (int(match.group(1)), pos_from_match(match, 2))
                continue

    return ScoutLog(path=path, interface=interface, moves=moves, bear_chest=bear_chest, initial_spawn=initial_spawn)


def idle_segments(records: Iterable[MoveRecord], *, idle_threshold: int, segment_radius: float) -> list[Segment]:
    segments: list[Segment] = []
    current: list[MoveRecord] = []

    def close_current() -> None:
        nonlocal current
        if current:
            segments.append(Segment(current))
            current = []

    for record in records:
        idle = abs(record.fwd) <= idle_threshold and abs(record.strafe) <= idle_threshold
        if not idle:
            close_current()
            continue
        if not current:
            current = [record]
            continue
        segment = Segment(current)
        if distance_xy(record.pos, segment.center) <= segment_radius:
            current.append(record)
        else:
            close_current()
            current = [record]
    close_current()
    return segments


def stable_segments(segments: Iterable[Segment], *, min_samples: int, min_duration: float) -> list[Segment]:
    return [
        segment
        for segment in segments
        if len(segment.records) >= min_samples or segment.duration >= min_duration
    ]


def estimate_center(segments: list[Segment], estimate_count: int) -> tuple[tuple[float, float, float], list[Segment]]:
    if estimate_count > 0:
        selected = sorted(segments, key=lambda item: (-item.duration, -len(item.records), item.start))[:estimate_count]
    else:
        selected = list(segments)
    selected.sort(key=lambda item: item.start)
    n = len(selected)
    return (
        (
            sum(segment.center[0] for segment in selected) / n,
            sum(segment.center[1] for segment in selected) / n,
            sum(segment.center[2] for segment in selected) / n,
        ),
        selected,
    )


def print_retry_guidance(log: ScoutLog, args: argparse.Namespace) -> None:
    print("No C->S movement coordinates were found in this LiveLogger .log.")
    print("")
    print("Confirmed from the log:")
    if log.interface:
        print(f"- logger interface: `{log.interface}`")
    if log.initial_spawn:
        actor, pos = log.initial_spawn
        print(f"- player actor: `{actor}` initial pos=`{fmt_pos(pos)}`")
    if log.bear_chest:
        actor, pos = log.bear_chest
        print(f"- BearChest actor: `{actor}` pos=`{fmt_pos(pos)}`")
    print("")
    print("What is missing:")
    print("- There are no `C->S move #... pos=(...)` lines, so the four 5-second tree-side stops cannot be recovered from this text log.")
    print("- This usually means the run was captured with movement hidden, for example `--show-move-every 0`, or the C->S stream did not produce printable movement lines.")
    print("")
    interface = args.interface or log.interface or "<iface>"
    out_path = args.retry_log or "logs/bear_tree_scout_retry.log"
    print("Retry command:")
    print("")
    print("```bash")
    print(
        "python3 tools/01-network-protocol/live_gameplay_logger.py "
        f"--interface {interface} "
        "--game-port 3002 "
        "--show-move-every 1 "
        "--show-spawn "
        f"--log-file {out_path}"
    )
    print("```")
    print("")
    print("Then repeat the same four-side pause route and rerun this analyzer.")


def print_summary(log: ScoutLog, segments: list[Segment], args: argparse.Namespace) -> None:
    print(f"# Bear Tree Scout - {log.path}")
    print("")
    if log.interface:
        print(f"- logger interface: `{log.interface}`")
    if log.bear_chest:
        actor, pos = log.bear_chest
        print(f"- BearChest actor: `{actor}` pos=`{fmt_pos(pos)}`")
    print(f"- movement samples: `{len(log.moves)}`")
    print(f"- stable idle segments: `{len(segments)}`")
    print("")

    if not segments:
        print("No stable idle segments matched the thresholds.")
        print("Try lowering `--min-duration`, lowering `--min-samples`, or raising `--segment-radius`.")
        return

    print("| # | time | samples | duration | center | max radius XY |")
    print("|---:|---|---:|---:|---|---:|")
    for index, segment in enumerate(segments, 1):
        print(
            "| "
            f"{index} | "
            f"`{segment.start:.3f}s..{segment.end:.3f}s` | "
            f"{len(segment.records)} | "
            f"{segment.duration:.1f}s | "
            f"`{fmt_pos(segment.center)}` | "
            f"{segment.max_radius_xy:.1f} |"
        )

    center, selected = estimate_center(segments, args.estimate_count)
    print("")
    print("Estimated tree-center candidate:")
    print("")
    print(f"```text\n{fmt_pos(center)}\n```")
    print("")
    print(f"Based on `{len(selected)}` selected stable segments.")
    radii = [distance_xy(segment.center, center) for segment in selected]
    if radii:
        print(f"Estimated stand-off radius: avg=`{sum(radii) / len(radii):.1f}`, min=`{min(radii):.1f}`, max=`{max(radii):.1f}`")
    print("")
    print("Proxy command:")
    print("")
    print("```bash")
    print(
        "python3 challenges/03-unbearable-revenge/bear_mv_proxy.py "
        "--listen-host 0.0.0.0 "
        "--listen-port 3002 "
        "--remote-host 149.62.44.202 "
        "--remote-port 3002 "
        f"--force-position {fmt_pos(center)} "
        "--show-move-every 30 "
        "--log-file logs/bear-tree-candidate-proxy.log"
    )
    print("```")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, help="LiveLogger .log from a Bear tree scouting run.")
    parser.add_argument("--idle-threshold", type=int, default=0, help="Maximum absolute fwd/strafe value considered idle.")
    parser.add_argument("--segment-radius", type=float, default=150.0, help="Maximum XY drift inside one stable stop segment.")
    parser.add_argument("--min-samples", type=int, default=2, help="Minimum samples for a stable stop segment.")
    parser.add_argument("--min-duration", type=float, default=3.0, help="Minimum duration for a stable stop segment.")
    parser.add_argument(
        "--estimate-count",
        type=int,
        default=4,
        help="Number of longest stable segments used for center estimate; 0 uses all stable segments.",
    )
    parser.add_argument("--interface", help="Override interface in generated retry/planner commands.")
    parser.add_argument("--retry-log", default="logs/bear_tree_scout_retry.log")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.min_samples < 1:
        raise SystemExit("--min-samples must be >= 1")
    if args.min_duration < 0:
        raise SystemExit("--min-duration must be >= 0")
    if args.segment_radius < 0:
        raise SystemExit("--segment-radius must be >= 0")
    if args.estimate_count < 0:
        raise SystemExit("--estimate-count must be >= 0")

    log = read_log(args.log)
    if not log.moves:
        print_retry_guidance(log, args)
        return 0

    segments = stable_segments(
        idle_segments(log.moves, idle_threshold=args.idle_threshold, segment_radius=args.segment_radius),
        min_samples=args.min_samples,
        min_duration=args.min_duration,
    )
    print_summary(log, segments, args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
