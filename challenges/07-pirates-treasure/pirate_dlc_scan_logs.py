#!/usr/bin/env python3
"""Scan local logs for Pirate's Treasure / DLC evidence."""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path

from analyze_pirate_dlc_log import summarize


REPO_ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = REPO_ROOT / "logs"
DEFAULT_GLOBS = ("*.log", "*.txt", "*.tsv")
KEY_RE = re.compile(
    r"PirateBay|FlagOfThePirate|submit_dlc_key|sent submit_dlc_key|Invalid Unlock Code|unlock code",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Candidate:
    path: Path
    mtime: float
    size: int
    matched_lines: int
    score: int
    verdict: str


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def verdict_from_summary(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("verdict: "):
            return line.removeprefix("verdict: ")
    return "no analyzer verdict"


def score_text(text: str) -> int:
    score = 0
    if "FlagOfThePirate" in text and "NO_FLAG" not in text:
        score += 100
    if "C->S submit_dlc_key" in text or "sent submit_dlc_key" in text:
        score += 50
    if 'region "PirateBay"' in text or "region_change" in text and "PirateBay" in text:
        score += 10
    if "Invalid Unlock Code" in text or "unlock code entered is not valid" in text:
        score += 5
    return score


def iter_paths(base: Path, globs: list[str], max_depth: int) -> list[Path]:
    paths: list[Path] = []
    for pattern in globs:
        if max_depth <= 1:
            paths.extend(base.glob(pattern))
        else:
            paths.extend(base.glob("/".join(["*"] * (max_depth - 1) + [pattern])))
            paths.extend(base.glob(pattern))
    return sorted(set(path for path in paths if path.is_file()))


def scan(paths: list[Path], limit: int) -> list[Candidate]:
    candidates: list[Candidate] = []
    for path in paths:
        try:
            text = read_text(path)
        except OSError:
            continue
        hits = KEY_RE.findall(text)
        if not hits:
            continue
        code, summary = summarize([path], require_submit=True)
        verdict = verdict_from_summary(summary)
        stat = path.stat()
        candidates.append(
            Candidate(
                path=path,
                mtime=stat.st_mtime,
                size=stat.st_size,
                matched_lines=len(hits),
                score=score_text(text) + (1000 if code == 0 else 0),
                verdict=verdict,
            )
        )
    return sorted(candidates, key=lambda item: (item.score, item.mtime), reverse=True)[:limit]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=LOG_DIR, help="directory to scan")
    parser.add_argument("--glob", action="append", dest="globs", help="file glob to include; may be repeated")
    parser.add_argument("--max-depth", type=int, default=2, help="scan depth relative to --base")
    parser.add_argument("--limit", type=int, default=20, help="maximum candidates to print")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    globs = args.globs or list(DEFAULT_GLOBS)
    paths = iter_paths(args.base, globs, max(1, args.max_depth))
    candidates = scan(paths, args.limit)

    print(f"base: {args.base}")
    print(f"files scanned: {len(paths)}")
    print(f"candidates: {len(candidates)}")
    for item in candidates:
        rel = item.path.relative_to(REPO_ROOT) if item.path.is_relative_to(REPO_ROOT) else item.path
        print("")
        print(f"{rel}")
        print(f"  score={item.score} matched_terms={item.matched_lines} size={item.size}")
        print(f"  verdict={item.verdict}")

    if any(item.verdict.startswith("SUCCESS:") for item in candidates):
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
