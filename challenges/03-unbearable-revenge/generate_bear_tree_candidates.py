#!/usr/bin/env python3
"""Generate candidate Bear tree positions and proxy stdin commands."""

from __future__ import annotations

import argparse
import csv
import math
import sys
from dataclasses import dataclass
from typing import TextIO


@dataclass(frozen=True)
class Candidate:
    index: int
    x: float
    y: float
    z: float
    dx: float
    dy: float
    dz: float
    distance: float

    @property
    def pos(self) -> tuple[float, float, float]:
        return (self.x, self.y, self.z)


def frange(radius: float, step: float) -> list[float]:
    if step <= 0:
        raise ValueError("step must be > 0")
    count = int(math.floor((radius * 2) / step + 1e-9))
    values = [(-radius + i * step) for i in range(count + 1)]
    if not values or abs(values[-1] - radius) > 1e-6:
        values.append(radius)
    return values


def fmt_num(value: float, digits: int) -> str:
    text = f"{value:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text == "-0":
        return "0"
    return text


def fmt_pos(pos: tuple[float, float, float], digits: int) -> str:
    return " ".join(fmt_num(value, digits) for value in pos)


def make_candidates(args: argparse.Namespace) -> list[Candidate]:
    cx, cy, cz = args.center
    xs = frange(args.radius_x, args.step_x) if args.axis in {"xy", "xyz", "x"} else [0.0]
    ys = frange(args.radius_y, args.step_y) if args.axis in {"xy", "xyz", "y"} else [0.0]
    zs = frange(args.radius_z, args.step_z) if args.axis in {"z", "xyz"} else [0.0]

    candidates: list[Candidate] = []
    generated_index = 0
    for dz in zs:
        for dy in ys:
            for dx in xs:
                dist = math.sqrt(dx * dx + dy * dy + dz * dz)
                if args.within_radius and dist > args.within_radius:
                    continue
                generated_index += 1
                candidates.append(
                    Candidate(
                        index=generated_index,
                        x=cx + dx,
                        y=cy + dy,
                        z=cz + dz,
                        dx=dx,
                        dy=dy,
                        dz=dz,
                        distance=dist,
                    )
                )

    if args.order == "nearest":
        candidates.sort(key=lambda item: (item.distance, abs(item.dz), abs(item.dy), abs(item.dx)))
    elif args.order == "z-slices":
        candidates.sort(key=lambda item: (item.dz, item.dy, item.dx))
    else:
        candidates.sort(key=lambda item: (item.index,))

    return [
        Candidate(i + 1, item.x, item.y, item.z, item.dx, item.dy, item.dz, item.distance)
        for i, item in enumerate(candidates)
    ]


def write_commands(candidates: list[Candidate], args: argparse.Namespace, out: TextIO) -> None:
    print(f"note candidate sweep start: {args.label}", file=out)
    if args.wait_active is not None:
        print(f"wait-active {fmt_num(args.wait_active, args.digits)}", file=out)
    if args.mark_first and candidates:
        print(f"pos {fmt_pos(candidates[0].pos, args.digits)}", file=out)
        print("mark", file=out)
    for candidate in candidates:
        print(
            "note "
            f"candidate {candidate.index}: "
            f"delta=({fmt_num(candidate.dx, args.digits)}, "
            f"{fmt_num(candidate.dy, args.digits)}, "
            f"{fmt_num(candidate.dz, args.digits)}) "
            f"dist={fmt_num(candidate.distance, args.digits)}",
            file=out,
        )
        print(f"pos {fmt_pos(candidate.pos, args.digits)}", file=out)
        if args.include_status:
            print("status", file=out)
        if args.pause_seconds:
            print(f"sleep {fmt_num(args.pause_seconds, args.digits)}", file=out)
    print(f"note candidate sweep end: {args.label}", file=out)


def write_csv(candidates: list[Candidate], args: argparse.Namespace, out: TextIO) -> None:
    writer = csv.writer(out)
    writer.writerow(["index", "x", "y", "z", "dx", "dy", "dz", "distance", "proxy_stdin"])
    for candidate in candidates:
        writer.writerow(
            [
                candidate.index,
                fmt_num(candidate.x, args.digits),
                fmt_num(candidate.y, args.digits),
                fmt_num(candidate.z, args.digits),
                fmt_num(candidate.dx, args.digits),
                fmt_num(candidate.dy, args.digits),
                fmt_num(candidate.dz, args.digits),
                fmt_num(candidate.distance, args.digits),
                f"pos {fmt_pos(candidate.pos, args.digits)}",
            ]
        )


def write_markdown(candidates: list[Candidate], args: argparse.Namespace, out: TextIO) -> None:
    print(f"# Bear Tree Candidate Sweep - {args.label}", file=out)
    print("", file=out)
    print(f"- center: `{fmt_pos(tuple(args.center), args.digits)}`", file=out)
    print(f"- axis: `{args.axis}`", file=out)
    print(f"- candidates: `{len(candidates)}`", file=out)
    if args.wait_active is not None:
        print(f"- wait-active timeout: `{fmt_num(args.wait_active, args.digits)}s`", file=out)
    if args.pause_seconds:
        print(f"- pause per candidate: `{fmt_num(args.pause_seconds, args.digits)}s`", file=out)
    print("", file=out)
    print("| # | position | delta | dist | proxy stdin |", file=out)
    print("|---:|---|---|---:|---|", file=out)
    for candidate in candidates:
        print(
            "| "
            f"{candidate.index} | "
            f"`{fmt_pos(candidate.pos, args.digits)}` | "
            f"`{fmt_num(candidate.dx, args.digits)}, {fmt_num(candidate.dy, args.digits)}, {fmt_num(candidate.dz, args.digits)}` | "
            f"{fmt_num(candidate.distance, args.digits)} | "
            f"`pos {fmt_pos(candidate.pos, args.digits)}` |",
            file=out,
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--center", nargs=3, type=float, required=True, metavar=("X", "Y", "Z"))
    parser.add_argument("--radius-x", type=float, default=100.0)
    parser.add_argument("--radius-y", type=float, default=100.0)
    parser.add_argument("--radius-z", type=float, default=60.0)
    parser.add_argument("--step-x", type=float, default=50.0)
    parser.add_argument("--step-y", type=float, default=50.0)
    parser.add_argument("--step-z", type=float, default=30.0)
    parser.add_argument("--axis", choices=("x", "y", "z", "xy", "xyz"), default="xy")
    parser.add_argument(
        "--within-radius",
        type=float,
        help="Discard candidates whose 3D distance from center exceeds this radius.",
    )
    parser.add_argument("--order", choices=("nearest", "z-slices", "generated"), default="nearest")
    parser.add_argument("--format", choices=("commands", "csv", "markdown"), default="commands")
    parser.add_argument("--label", default="bear-tree-candidate-sweep")
    parser.add_argument("--digits", type=int, default=1)
    parser.add_argument("--mark-first", action="store_true", help="Emit pos+mark before the candidate list.")
    parser.add_argument("--include-status", action="store_true", help="Emit status after every candidate pos command.")
    parser.add_argument(
        "--wait-active",
        type=float,
        metavar="SEC",
        help="Emit wait-active SEC before the candidate list, useful with bear_mv_proxy.py --auto-enable-target.",
    )
    parser.add_argument(
        "--pause-seconds",
        type=float,
        default=0.0,
        help="Emit sleep SEC after every candidate position in command output.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.digits < 0:
        raise SystemExit("--digits must be >= 0")
    if args.wait_active is not None and args.wait_active < 0:
        raise SystemExit("--wait-active must be >= 0")
    if args.pause_seconds < 0:
        raise SystemExit("--pause-seconds must be >= 0")
    candidates = make_candidates(args)
    if args.format == "commands":
        write_commands(candidates, args, sys.stdout)
    elif args.format == "csv":
        write_csv(candidates, args, sys.stdout)
    else:
        write_markdown(candidates, args, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
