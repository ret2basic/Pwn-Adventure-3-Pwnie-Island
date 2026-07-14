#!/usr/bin/env python3
"""Summarize the latest Pirate DLC live-verify run."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = ROOT / "logs"
SCRIPTS = Path(__file__).resolve().parent
LIVE_RE = re.compile(r"\[live-verify\] live_log=(?P<path>.+)")
SUBMIT_RE = re.compile(r"\[live-verify\] submit_log=(?P<path>.+)")
BASE_LIVE_RE = re.compile(r"\[live-verify\] live_log_base=(?P<path>.+)")
BASE_SUBMIT_RE = re.compile(r"\[live-verify\] submit_log_base=(?P<path>.+)")
EXIT_RE = re.compile(r"\[live-verify\] exit=(?P<code>\d+)")


def say(line: str = "") -> None:
    print(line, flush=True)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def is_dry_run(path: Path) -> bool:
    text = read_text(path)
    return "dry-run: no processes started" in text and "starting logger" not in text


def is_wrapper_run(path: Path) -> bool:
    return "[live-verify] run_log=" in read_text(path)


def exit_code(path: Path) -> int | None:
    match = None
    for match in EXIT_RE.finditer(read_text(path)):
        pass
    if match is None:
        return None
    return int(match.group("code"))


def newest(pattern: str, include_dry_run: bool) -> Path | None:
    paths = list(LOG_DIR.glob(pattern))
    paths = [path for path in paths if is_wrapper_run(path)]
    if not include_dry_run:
        paths = [path for path in paths if not is_dry_run(path)]
    if not paths:
        return None
    complete = [path for path in paths if exit_code(path) is not None]
    return max(complete or paths, key=lambda path: path.stat().st_mtime)


def newer_dry_runs(pattern: str, selected: Path) -> list[Path]:
    selected_mtime = selected.stat().st_mtime
    paths = list(LOG_DIR.glob(pattern))
    return sorted(
        (
            path
            for path in paths
            if path != selected
            and path.stat().st_mtime > selected_mtime
            and is_wrapper_run(path)
            and is_dry_run(path)
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )


def extract_paths(run_log: Path) -> tuple[list[Path], list[Path]]:
    live_logs: list[Path] = []
    submit_logs: list[Path] = []
    base_live: Path | None = None
    base_submit: Path | None = None
    for line in run_log.read_text(encoding="utf-8", errors="replace").splitlines():
        if match := LIVE_RE.search(line):
            live_logs.append(Path(match.group("path")))
        elif match := SUBMIT_RE.search(line):
            submit_logs.append(Path(match.group("path")))
        elif match := BASE_LIVE_RE.search(line):
            base_live = Path(match.group("path"))
        elif match := BASE_SUBMIT_RE.search(line):
            base_submit = Path(match.group("path"))

    if base_live is not None:
        live_logs.extend(sorted(base_live.parent.glob(f"{base_live.stem}-if*{base_live.suffix}")))
    if base_submit is not None:
        submit_logs.extend(sorted(base_submit.parent.glob(f"{base_submit.stem}-if*{base_submit.suffix}")))

    live_logs = list(dict.fromkeys(path for path in live_logs if path.exists()))
    submit_logs = list(dict.fromkeys(path for path in submit_logs if path.exists()))
    return live_logs, submit_logs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include-dry-run", action="store_true", help="allow dry-run wrapper logs")
    args = parser.parse_args()

    run_log = newest("pirate-dlc-live-verify-*.log", include_dry_run=args.include_dry_run)
    if run_log is None:
        say("no non-dry-run pirate-dlc-live-verify-*.log found")
        say("pass --include-dry-run to inspect dry-run wrapper logs")
        return 1

    say(f"latest run log: {run_log}")
    if not args.include_dry_run:
        skipped = newer_dry_runs("pirate-dlc-live-verify-*.log", run_log)
        if skipped:
            say(f"skipped newer dry-run wrapper logs: {len(skipped)}")
            for path in skipped[:5]:
                say(f"  {path}")
            if len(skipped) > 5:
                say(f"  ... {len(skipped) - 5} more")
    say("")
    text = read_text(run_log).rstrip()
    say(text)
    code = exit_code(run_log)
    if code is None:
        say("")
        say("wrapper run has no exit marker; it may still be running or the log may be incomplete")

    live_logs, submit_logs = extract_paths(run_log)
    logs = live_logs + submit_logs
    if not logs:
        say("")
        say("no child live/submit logs found for latest run")
        return 1

    say("")
    say("child logs:")
    for path in logs:
        say(f"  {path}")

    command = [
        sys.executable,
        str(SCRIPTS / "analyze_pirate_dlc_log.py"),
        "--require-submit",
        *[str(path) for path in logs],
    ]
    say("")
    say("analyzer:")
    return subprocess.call(command, cwd=str(ROOT))


if __name__ == "__main__":
    raise SystemExit(main())
