#!/usr/bin/env python3
"""Extract movement coordinates from LiveLogger and Bear mv proxy logs."""

from __future__ import annotations

import argparse
import csv
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, TextIO


FLOAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"
POS = rf"\(\s*({FLOAT})\s*,\s*({FLOAT})\s*,\s*({FLOAT})\s*\)"

LIVE_MOVE_RE = re.compile(
    rf"C->S move #(\d+) pos={POS}(?:\s+fwd=(-?\d+)\s+strafe=(-?\d+))?"
)
PROXY_PASS_RE = re.compile(rf"C->S mv #(\d+) pass {POS}")
PROXY_PATCHED_RE = re.compile(rf"C->S mv #(\d+) patched(?:-[a-z]+)? {POS}\s*->\s*{POS}")


@dataclass(frozen=True)
class PositionRecord:
    path: str
    line_no: int
    kind: str
    role: str
    move_no: int | None
    x: float
    y: float
    z: float
    fwd: int | None
    strafe: int | None
    raw: str

    @property
    def pos(self) -> tuple[float, float, float]:
        return (self.x, self.y, self.z)


def to_float3(groups: tuple[str, str, str]) -> tuple[float, float, float]:
    return (float(groups[0]), float(groups[1]), float(groups[2]))


def parse_lines(lines: Iterable[str], path: str) -> list[PositionRecord]:
    records: list[PositionRecord] = []
    for line_no, line in enumerate(lines, 1):
        text = line.rstrip("\n")

        match = LIVE_MOVE_RE.search(text)
        if match:
            x, y, z = to_float3(match.group(2, 3, 4))
            fwd = int(match.group(5)) if match.group(5) is not None else None
            strafe = int(match.group(6)) if match.group(6) is not None else None
            records.append(
                PositionRecord(
                    path=path,
                    line_no=line_no,
                    kind="livelogger-move",
                    role="both",
                    move_no=int(match.group(1)),
                    x=x,
                    y=y,
                    z=z,
                    fwd=fwd,
                    strafe=strafe,
                    raw=text,
                )
            )
            continue

        match = PROXY_PASS_RE.search(text)
        if match:
            x, y, z = to_float3(match.group(2, 3, 4))
            records.append(
                PositionRecord(
                    path=path,
                    line_no=line_no,
                    kind="proxy-pass",
                    role="both",
                    move_no=int(match.group(1)),
                    x=x,
                    y=y,
                    z=z,
                    fwd=None,
                    strafe=None,
                    raw=text,
                )
            )
            continue

        match = PROXY_PATCHED_RE.search(text)
        if match:
            old_x, old_y, old_z = to_float3(match.group(2, 3, 4))
            new_x, new_y, new_z = to_float3(match.group(5, 6, 7))
            move_no = int(match.group(1))
            records.append(
                PositionRecord(
                    path=path,
                    line_no=line_no,
                    kind="proxy-patched-client",
                    role="client",
                    move_no=move_no,
                    x=old_x,
                    y=old_y,
                    z=old_z,
                    fwd=None,
                    strafe=None,
                    raw=text,
                )
            )
            records.append(
                PositionRecord(
                    path=path,
                    line_no=line_no,
                    kind="proxy-patched-server",
                    role="server",
                    move_no=move_no,
                    x=new_x,
                    y=new_y,
                    z=new_z,
                    fwd=None,
                    strafe=None,
                    raw=text,
                )
            )
    return records


def read_records(paths: list[str]) -> list[PositionRecord]:
    records: list[PositionRecord] = []
    for raw_path in paths:
        if raw_path == "-":
            records.extend(parse_lines(sys.stdin, "<stdin>"))
            continue

        path = Path(raw_path)
        with path.open("r", encoding="utf-8", errors="replace") as fp:
            records.extend(parse_lines(fp, str(path)))
    return records


def select_records(records: list[PositionRecord], mode: str) -> list[PositionRecord]:
    if mode == "all":
        return records
    if mode == "client":
        return [record for record in records if record.role in {"both", "client"}]
    if mode == "server":
        return [record for record in records if record.role in {"both", "server"}]
    raise ValueError(f"unknown mode: {mode}")


def fmt_num(value: float, digits: int) -> str:
    text = f"{value:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text == "-0":
        return "0"
    return text


def fmt_pos(pos: tuple[float, float, float], digits: int) -> str:
    return "(" + ", ".join(fmt_num(value, digits) for value in pos) + ")"


def fmt_cmd(record: PositionRecord, digits: int, target: int | None) -> str:
    coords = " ".join(fmt_num(value, digits) for value in record.pos)
    cmd = f"python3 challenges/03-unbearable-revenge/bear_mv_proxy.py --force-position {coords}"
    if target is not None:
        cmd += f" --auto-enable-target {target}"
    return cmd


def write_csv(records: list[PositionRecord], out: TextIO) -> None:
    writer = csv.writer(out)
    writer.writerow(["file", "line", "kind", "role", "move_no", "x", "y", "z", "fwd", "strafe"])
    for record in records:
        writer.writerow(
            [
                record.path,
                record.line_no,
                record.kind,
                record.role,
                "" if record.move_no is None else record.move_no,
                record.x,
                record.y,
                record.z,
                "" if record.fwd is None else record.fwd,
                "" if record.strafe is None else record.strafe,
            ]
        )


def distance(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.sqrt(sum((left - right) ** 2 for left, right in zip(a, b)))


def print_record(prefix: str, record: PositionRecord, digits: int, *, dist: float | None = None) -> None:
    suffix = ""
    if record.fwd is not None or record.strafe is not None:
        suffix += f" fwd={record.fwd} strafe={record.strafe}"
    if dist is not None:
        suffix += f" dist={fmt_num(dist, digits)}"
    move = "" if record.move_no is None else f" #{record.move_no}"
    print(
        f"{prefix}{record.path}:{record.line_no} {record.kind}{move} "
        f"pos={fmt_pos(record.pos, digits)}{suffix}"
    )


def print_summary(records: list[PositionRecord], args: argparse.Namespace) -> int:
    if not records:
        print("No movement coordinates found.")
        return 1

    print(f"records: {len(records)}")
    print("kinds: " + ", ".join(f"{kind}={count}" for kind, count in Counter(r.kind for r in records).most_common()))

    xs = [record.x for record in records]
    ys = [record.y for record in records]
    zs = [record.z for record in records]
    min_pos = (min(xs), min(ys), min(zs))
    max_pos = (max(xs), max(ys), max(zs))
    span = (max(xs) - min(xs), max(ys) - min(ys), max(zs) - min(zs))
    center = ((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2, (min(zs) + max(zs)) / 2)

    print(f"first: {records[0].path}:{records[0].line_no} {fmt_pos(records[0].pos, args.digits)}")
    print(f"last:  {records[-1].path}:{records[-1].line_no} {fmt_pos(records[-1].pos, args.digits)}")
    print(f"min:   {fmt_pos(min_pos, args.digits)}")
    print(f"max:   {fmt_pos(max_pos, args.digits)}")
    print(f"span:  {fmt_pos(span, args.digits)}")
    print(f"center:{fmt_pos(center, args.digits)}")

    if args.near is not None:
        near = tuple(args.near)
        ranked = sorted(((distance(record.pos, near), record) for record in records), key=lambda item: item[0])
        print(f"\nclosest to {fmt_pos(near, args.digits)}:")
        for dist, record in ranked[: args.limit]:
            print_record("  ", record, args.digits, dist=dist)

    if args.unique:
        rounded: dict[tuple[float, float, float], PositionRecord] = {}
        for record in records:
            rounded_pos = tuple(round(value, args.digits) for value in record.pos)
            rounded.setdefault(rounded_pos, record)
        print(f"\nunique rounded positions: {len(rounded)}")
        for rounded_pos, record in list(rounded.items())[-args.limit :]:
            print(
                f"  {fmt_pos(rounded_pos, args.digits)} "
                f"first_seen={record.path}:{record.line_no} kind={record.kind}"
            )

    if args.recent:
        print(f"\nrecent {min(args.recent, len(records))}:")
        for record in records[-args.recent :]:
            print_record("  ", record, args.digits)

    print("\nready-to-run proxy command from the last selected position:")
    print("  " + fmt_cmd(records[-1], args.digits, args.auto_enable_target))
    print("\nstdin command for an already-running proxy:")
    print("  pos " + " ".join(fmt_num(value, args.digits) for value in records[-1].pos))
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", help="LiveLogger/proxy .log paths, or '-' for stdin.")
    parser.add_argument(
        "--mode",
        choices=("client", "server", "all"),
        default="client",
        help=(
            "For proxy patched lines, choose original client coordinates, rewritten server "
            "coordinates, or both. LiveLogger/pass-through coordinates appear in every mode."
        ),
    )
    parser.add_argument("--recent", type=int, default=10, help="Number of recent records to print.")
    parser.add_argument("--digits", type=int, default=1, help="Decimal places for displayed coordinates.")
    parser.add_argument("--near", nargs=3, type=float, metavar=("X", "Y", "Z"), help="Show nearest records.")
    parser.add_argument("--limit", type=int, default=10, help="Limit for nearest/unique output.")
    parser.add_argument("--unique", action="store_true", help="Print rounded unique positions.")
    parser.add_argument("--csv", action="store_true", help="Write selected records as CSV.")
    parser.add_argument(
        "--auto-enable-target",
        type=int,
        default=-1,
        help="Target id to include in the generated bear_mv_proxy.py command; omitted by default.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.recent < 0:
        raise SystemExit("--recent must be >= 0")
    if args.limit < 1:
        raise SystemExit("--limit must be >= 1")
    if args.digits < 0:
        raise SystemExit("--digits must be >= 0")

    target = None if args.auto_enable_target < 0 else args.auto_enable_target
    args.auto_enable_target = target

    records = select_records(read_records(args.logs), args.mode)
    if args.csv:
        write_csv(records, sys.stdout)
        return 0
    return print_summary(records, args)


if __name__ == "__main__":
    raise SystemExit(main())
