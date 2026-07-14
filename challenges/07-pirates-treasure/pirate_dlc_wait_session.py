#!/usr/bin/env python3
"""Wait for a fresh LiveLogger session and prepare a Pirate DLC submit command.

This helper is intentionally separate from ``live_gameplay_logger.py``. Start
LiveLogger with the explicit ``--show-session-token`` diagnostic opt-in and a
private log, then run this script against that log. By default it ignores old
content and only reacts to a new session line appended after it starts, which
avoids accidentally reusing stale tokens. Never publish the token-bearing log.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from pirate_dlc_keygen import verify_key


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KEY = "VPREJ-EJQF3-81TBD-0LN6F-ZANAF"
DEFAULT_LOG = REPO_ROOT / "logs" / "pirate-dlc-valid-key-01-livelogger.log"
DEFAULT_SUBMIT_LOG_DIR = REPO_ROOT / "logs"
SESSION_RE = re.compile(
    r"C->S session character=(?P<character>\d+) "
    r"(?:token_len=\d+ )?token=(?P<token>[0-9A-Za-z]+|<redacted>)"
)


def shell_join(argv: list[str]) -> str:
    import shlex

    return " ".join(shlex.quote(part) for part in argv)


def read_new_lines(path: Path, offset: int) -> tuple[int, list[str]]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            lines = fh.readlines()
            return fh.tell(), lines
    except FileNotFoundError:
        return offset, []


def initial_offset(path: Path, include_existing: bool) -> int:
    if include_existing:
        return 0
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def wait_for_session(path: Path, timeout: float, include_existing: bool, poll: float) -> tuple[int, str, str]:
    deadline = time.monotonic() + timeout
    offset = initial_offset(path, include_existing)
    last_line = ""
    while time.monotonic() <= deadline:
        offset, lines = read_new_lines(path, offset)
        for line in lines:
            last_line = line.rstrip("\n")
            match = SESSION_RE.search(line)
            if match:
                token = match.group("token")
                if token == "<redacted>":
                    raise RuntimeError(
                        "LiveLogger redacted the session token; restart it with the explicit "
                        "--show-session-token diagnostic opt-in and keep that log private"
                    )
                return int(match.group("character")), token, last_line
        time.sleep(poll)
    raise TimeoutError(f"no fresh session line found in {path} within {timeout:.1f}s; last_line={last_line!r}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log-file", type=Path, default=DEFAULT_LOG, help="LiveLogger log file to watch")
    parser.add_argument("--key", default=DEFAULT_KEY, help="DLC key to submit after a fresh session is observed")
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--poll", type=float, default=0.25)
    parser.add_argument(
        "--include-existing",
        action="store_true",
        help="also accept an already existing session line; default only accepts lines appended after start",
    )
    parser.add_argument("--submit", action="store_true", help="run pirate_dlc_submit.py immediately after session capture")
    parser.add_argument("--submit-log", type=Path, help="submitter output log path")
    parser.add_argument("--post-submit-seconds", type=float, default=8.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not verify_key(args.key):
        raise SystemExit("local KeyVerifier mirror rejects this key")

    print(f"[wait] watching {args.log_file}", flush=True)
    print(
        "[wait] mode="
        + ("include-existing" if args.include_existing else "fresh-only")
        + f" timeout={args.timeout:.1f}s",
        flush=True,
    )
    try:
        character_id, token, _line = wait_for_session(args.log_file, args.timeout, args.include_existing, args.poll)
    except (RuntimeError, TimeoutError) as exc:
        print(f"[wait] ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    print(
        f"[wait] session observed character={character_id} token_len={len(token)} token=<redacted>",
        flush=True,
    )

    submit_log = args.submit_log
    if submit_log is None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        submit_log = DEFAULT_SUBMIT_LOG_DIR / f"pirate-dlc-submit-current-session-{stamp}.log"

    submit_script = Path(__file__).resolve().parent / "pirate_dlc_submit.py"
    command = [
        sys.executable,
        str(submit_script),
        "--from-log",
        str(args.log_file),
        "--key",
        args.key,
        "--post-submit-seconds",
        str(args.post_submit_seconds),
        "--log-file",
        str(submit_log),
    ]
    print("[wait] submit command:", flush=True)
    print(shell_join(command), flush=True)

    if not args.submit:
        print("[wait] not submitting; rerun with --submit to execute automatically", flush=True)
        return 0

    print("[wait] running submitter", flush=True)
    completed = subprocess.run(command, cwd=str(REPO_ROOT), check=False)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
