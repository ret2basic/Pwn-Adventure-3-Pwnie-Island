#!/usr/bin/env python3
"""Summarize Pirate's Treasure / DLC key LiveLogger evidence."""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path


REWARD_ITEMS = {
    "CowboyCoder",
    "ROPChainGun",
    "FlagOfThePirate",
    "RifleAmmo",
    "RevolverAmmo",
    "Coin",
}


@dataclass
class Hit:
    line_no: int
    line: str


def find_hits(lines: list[str], pattern: str) -> list[Hit]:
    regex = re.compile(pattern)
    return [Hit(i, line.rstrip("\n")) for i, line in enumerate(lines, 1) if regex.search(line)]


def read_labeled_lines(paths: list[Path]) -> list[tuple[Path, int, str]]:
    rows: list[tuple[Path, int, str]] = []
    for path in paths:
        for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(True), 1):
            rows.append((path, i, line))
    return rows


def summarize(paths: list[Path], require_submit: bool = False) -> tuple[int, str]:
    rows = read_labeled_lines(paths)
    lines = [line for _, _, line in rows]

    submit_hits = find_hits(lines, r'C->S submit_dlc_key|sent submit_dlc_key|kind=.*submit_dlc_key')
    pirate_region_hits = find_hits(lines, r'region "PirateBay"|region_change.*PirateBay')
    invalid_hits = find_hits(lines, r"Invalid Unlock Code|unlock code entered is not valid")
    flag_hits = [
        hit
        for hit in find_hits(lines, r'FlagOfThePirate')
        if not re.search(r"NO_FLAG|before FlagOfThePirate|without FlagOfThePirate", hit.line)
    ]
    picked_dlc_hits = find_hits(lines, r'picked up "DLC"|MarkAsPickedUp\("DLC"\)|name="DLC"')

    reward_hits: dict[str, list[Hit]] = {}
    for item in REWARD_ITEMS:
        reward_hits[item] = [
            hit
            for hit in find_hits(lines, re.escape(item))
            if not (item == "FlagOfThePirate" and re.search(r"NO_FLAG|before FlagOfThePirate|without FlagOfThePirate", hit.line))
        ]

    add_item_hits = find_hits(lines, r'S->C add item|S->C add item event|picked up')
    command_loop_end_hits = find_hits(lines, r"C->S command loop ended")

    ok = bool(flag_hits)
    submitted = bool(submit_hits)

    if ok and (submitted or not require_submit):
        verdict = "SUCCESS: FlagOfThePirate was observed in the log."
    elif ok and require_submit:
        verdict = "PARTIAL: FlagOfThePirate was observed, but no submit_dlc_key line was found."
    elif submitted:
        verdict = "PARTIAL: DLC key submission was observed, but FlagOfThePirate was not found."
    elif invalid_hits:
        verdict = "CLIENT_REJECTED: invalid-key UI/error was observed before any successful submission."
    elif pirate_region_hits:
        verdict = "NO_SUBMISSION: reached PirateBay, but no DLC key submission was observed."
    else:
        verdict = "NO_EVIDENCE: no PirateBay route, submit_dlc_key, or FlagOfThePirate evidence found."

    out: list[str] = []
    if len(paths) == 1:
        out.append(f"log: {paths[0]}")
    else:
        out.append("logs:")
        for path in paths:
            count = sum(1 for row_path, _, _ in rows if row_path == path)
            out.append(f"  {path} ({count} lines)")
    out.append(f"lines: {len(lines)}")
    out.append(f"verdict: {verdict}")
    out.append("")
    out.append("evidence counts:")
    out.append(f"  PirateBay region: {len(pirate_region_hits)}")
    out.append(f"  DLC key submissions: {len(submit_hits)}")
    out.append(f"  invalid unlock messages: {len(invalid_hits)}")
    out.append(f"  FlagOfThePirate hits: {len(flag_hits)}")
    out.append(f"  DLC pickup marker hits: {len(picked_dlc_hits)}")
    out.append(f"  add/pickup-like item lines: {len(add_item_hits)}")
    out.append("")
    out.append("reward item hits:")
    for item in sorted(REWARD_ITEMS):
        out.append(f"  {item}: {len(reward_hits[item])}")

    def append_sample(title: str, hits: list[Hit], limit: int = 8) -> None:
        if not hits:
            return
        out.append("")
        out.append(title)
        for hit in hits[:limit]:
            out.append(f"  {hit.line_no}: {hit.line}")
        if len(hits) > limit:
            out.append(f"  ... {len(hits) - limit} more")

    append_sample("sample PirateBay region lines:", pirate_region_hits)
    append_sample("sample submit lines:", submit_hits)
    append_sample("sample invalid-key lines:", invalid_hits)
    append_sample("sample FlagOfThePirate lines:", flag_hits)
    append_sample("sample add/pickup lines:", add_item_hits)
    append_sample("sample command-loop-end lines:", command_loop_end_hits[-5:])

    exit_ok = ok and (submitted or not require_submit)
    return (0 if exit_ok else 1), "\n".join(out)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="+")
    parser.add_argument("--allow-partial", action="store_true", help="exit 0 if submit_dlc_key was observed")
    parser.add_argument(
        "--require-submit",
        action="store_true",
        help="require both submit_dlc_key and FlagOfThePirate for success",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    code, text = summarize(args.log, require_submit=args.require_submit)
    print(text)
    if args.allow_partial and "DLC key submissions: 0" not in text:
        return 0
    return code


if __name__ == "__main__":
    raise SystemExit(main())
