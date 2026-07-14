#!/usr/bin/env python3
"""Submit a locally valid Pirate DLC key over the gameplay protocol.

This is a diagnostic helper, not the preferred article path. The normal solve
is still to enter the generated key in the pirate ship chest UI. This script is
useful when we already have a fresh gameplay session token and want a minimal
protocol-level check that the server accepts the key.

LiveLogger redacts session tokens by default. Obtain a token only from a private
diagnostic capture that was started with the explicit ``--show-session-token``
opt-in. Treat that capture and the token as credentials; do not publish them.
"""

from __future__ import annotations

import argparse
import re
import socket
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
NETWORK_TOOLS = REPO_ROOT / "tools" / "01-network-protocol"
if str(NETWORK_TOOLS) not in sys.path:
    sys.path.insert(0, str(NETWORK_TOOLS))

from live_gameplay_logger import DEFAULT_GAME_PORT, DEFAULT_SERVER_IP, HumanFormatter, StreamParser
from pirate_dlc_keygen import generate_key, verify_key


SESSION_RE = re.compile(
    r"C->S session character=(?P<character>\d+) "
    r"(?:token_len=\d+ )?token=(?P<token>[0-9A-Za-z]+)"
)


def pack_string(text: str) -> bytes:
    data = text.encode("ascii")
    if len(data) > 0xFFFF:
        raise ValueError("string is too long for the PA3 16-bit length prefix")
    return struct.pack("<H", len(data)) + data


def session_packet(character_id: int, token: str) -> bytes:
    data = token.encode("ascii")
    if len(data) > 0xFFFF:
        raise ValueError("session token is too long for the PA3 16-bit length prefix")
    return struct.pack("<IH", character_id, len(data)) + data


def submit_packet(key: str, include_command_end: bool = True) -> bytes:
    payload = b"ky" + pack_string(key)
    if include_command_end:
        payload += b"\x00\x00"
    return payload


def latest_session_from_log(path: Path) -> tuple[int, str]:
    last: tuple[int, str] | None = None
    saw_redacted = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "C->S session" in line and "token=<redacted>" in line:
            last = None
            saw_redacted = True
            continue
        match = SESSION_RE.search(line)
        if match:
            last = (int(match.group("character")), match.group("token"))
            saw_redacted = False
    if last is None:
        if saw_redacted:
            raise SystemExit(
                f"session tokens are redacted in {path}; rerun LiveLogger with the explicit "
                "--show-session-token diagnostic opt-in and keep that log private"
            )
        raise SystemExit(f"no LiveLogger session token line found in {path}")
    return last


class Sink:
    def __init__(self, path: Path | None):
        self.path = path
        self._fh = None

    def __enter__(self) -> "Sink":
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = self.path.open("w", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh is not None:
            self._fh.close()

    def write(self, line: str) -> None:
        print(line, flush=True)
        if self._fh is not None:
            self._fh.write(line + "\n")
            self._fh.flush()


def recv_available(sock: socket.socket, parser: StreamParser, formatter: HumanFormatter, sink: Sink) -> tuple[list[str], bool]:
    lines: list[str] = []
    closed = False
    while True:
        try:
            chunk = sock.recv(65535)
        except socket.timeout:
            break
        if not chunk:
            lines.append("[submit] server closed connection")
            sink.write(lines[-1])
            closed = True
            break
        for msg in parser.append(chunk):
            formatted = formatter.format(msg)
            if formatted is not None:
                line = f"[submit] {formatted}"
                lines.append(line)
                sink.write(line)
    return lines, closed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-ip", default=DEFAULT_SERVER_IP)
    parser.add_argument("--game-port", type=int, default=DEFAULT_GAME_PORT)
    parser.add_argument("--character-id", type=int, help="PA3 character id from the LiveLogger session line")
    parser.add_argument(
        "--token",
        help="fresh PA3 gameplay session token obtained from an explicit LiveLogger --show-session-token diagnostic capture",
    )
    parser.add_argument(
        "--from-log",
        type=Path,
        help="read the latest token from a private LiveLogger log captured with --show-session-token",
    )
    parser.add_argument("--key", help="DLC key to submit. Defaults to a freshly generated valid key.")
    parser.add_argument("--allow-invalid", action="store_true", help="submit even if the local verifier rejects the key")
    parser.add_argument("--no-command-end", action="store_true", help="do not append the C->S command-loop end marker")
    parser.add_argument("--connect-timeout", type=float, default=5.0)
    parser.add_argument("--initial-read-seconds", type=float, default=1.0)
    parser.add_argument("--post-submit-seconds", type=float, default=6.0)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument(
        "--show-session-packet",
        action="store_true",
        help="UNSAFE: print the raw session packet, which contains the session token",
    )
    parser.add_argument("--dry-run", action="store_true", help="print packet hex without opening a network connection")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    character_id = args.character_id
    token = args.token
    if args.from_log is not None:
        character_id, token = latest_session_from_log(args.from_log)
    if character_id is None or token is None:
        raise SystemExit("pass --character-id and --token, or pass --from-log with a fresh LiveLogger log")

    key = args.key or generate_key().key
    key_ok = verify_key(key)
    if not key_ok and not args.allow_invalid:
        raise SystemExit("local KeyVerifier mirror rejects this key; pass --allow-invalid to submit anyway")

    sess = session_packet(character_id, token)
    submit = submit_packet(key, include_command_end=not args.no_command_end)

    with Sink(args.log_file) as sink:
        sink.write(
            "[submit] WARNING: the gameplay session token is a credential; "
            "use only a private LiveLogger --show-session-token capture and do not publish it"
        )
        sink.write(f"[submit] key={key}")
        sink.write(f"[submit] local_verify={'valid' if key_ok else 'invalid'}")
        sink.write(f"[submit] character={character_id} token_len={len(token)}")
        if args.show_session_packet:
            sink.write(f"[submit] session_packet_hex={sess.hex()} UNSAFE_CONTAINS_TOKEN")
        else:
            sink.write("[submit] session_packet_hex=<redacted>")
        sink.write(f"[submit] submit_packet_hex={submit.hex()}")
        if args.dry_run:
            sink.write("[submit] dry-run: no network connection opened")
            return 0

        parser = StreamParser("S->C")
        formatter = HumanFormatter(show_move_every=0, show_spawn=True, jsonl=False, raw_unknown=False)
        lines: list[str] = []
        sink.write(f"[submit] connecting {args.server_ip}:{args.game_port}")
        with socket.create_connection((args.server_ip, args.game_port), timeout=args.connect_timeout) as sock:
            sock.settimeout(0.25)
            sock.sendall(sess)
            sink.write("[submit] sent session")

            closed = False
            deadline = time.monotonic() + max(0.0, args.initial_read_seconds)
            while time.monotonic() < deadline and not closed:
                new_lines, closed = recv_available(sock, parser, formatter, sink)
                lines.extend(new_lines)

            if not closed:
                sock.sendall(submit)
                sink.write(f'[submit] sent submit_dlc_key "{key}"')
                if not args.no_command_end:
                    sink.write("[submit] sent command loop end")

            deadline = time.monotonic() + max(0.0, args.post_submit_seconds)
            while time.monotonic() < deadline and not closed:
                new_lines, closed = recv_available(sock, parser, formatter, sink)
                lines.extend(new_lines)
                if any("FlagOfThePirate" in line for line in lines):
                    break

        if any("FlagOfThePirate" in line for line in lines):
            sink.write("[submit] verdict=SUCCESS FlagOfThePirate observed")
            return 0
        if any("server closed connection" in line for line in lines):
            sink.write("[submit] verdict=NO_FLAG server closed before FlagOfThePirate was observed")
            return 2
        sink.write("[submit] verdict=NO_FLAG timeout before FlagOfThePirate was observed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
