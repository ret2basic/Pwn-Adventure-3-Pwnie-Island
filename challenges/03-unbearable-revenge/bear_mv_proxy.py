#!/usr/bin/env python3
"""Minimal gameplay TCP proxy for Bear/Unbearable movement experiments.

This proxy only modifies client-to-server ``mv`` movement messages. All
server-to-client data and unrecognized client-to-server bytes are forwarded
unchanged. The intent is to keep the first exploit experiment narrow: change
only the position floats the server receives, then use LiveLogger to observe
whether the BearChest timer and AK phase still behave as expected.
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


DEFAULT_REMOTE_HOST = "149.62.44.202"
DEFAULT_PORT = 3002
DEFAULT_LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
SAMPLE_LABEL_ALIASES = {
    "e": "east",
    "east": "east",
    "x+": "east",
    "xp": "east",
    "xplus": "east",
    "+x": "east",
    "w": "west",
    "west": "west",
    "x-": "west",
    "xm": "west",
    "xminus": "west",
    "-x": "west",
    "n": "north",
    "north": "north",
    "y+": "north",
    "yp": "north",
    "yplus": "north",
    "+y": "north",
    "s": "south",
    "south": "south",
    "y-": "south",
    "ym": "south",
    "yminus": "south",
    "-y": "south",
}

C2S_TAGS = {
    b"\x00\x00",
    b"#*",
    b"#>",
    b"*i",
    b"01",
    b"ee",
    b"fr",
    b"ft",
    b"jp",
    b"ky",
    b"mv",
    b"pv",
    b"q=",
    b"rn",
    b"rs",
    b"s=",
    b"tp",
}


class Incomplete(Exception):
    pass


class InvalidMessage(Exception):
    pass


def le16(data: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def le32(data: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def f32(data: bytes | bytearray, off: int) -> float:
    return struct.unpack_from("<f", data, off)[0]


def pack_f32(value: float) -> bytes:
    return struct.pack("<f", value)


def parse_string_length(data: bytes | bytearray, off: int, *, max_len: int = 4096) -> int:
    if len(data) < off + 2:
        raise Incomplete
    n = le16(data, off)
    if n > max_len:
        raise InvalidMessage(f"string length {n} exceeds cap {max_len}")
    length = 2 + n
    if len(data) < off + length:
        raise Incomplete
    return length


def parse_string(data: bytes | bytearray, off: int, *, max_len: int = 4096) -> tuple[str, int]:
    length = parse_string_length(data, off, max_len=max_len)
    n = le16(data, off)
    text = bytes(data[off + 2 : off + 2 + n]).decode("ascii", errors="replace")
    return text, length


def fmt_pos(pos: tuple[float, float, float]) -> str:
    return f"({pos[0]:.1f}, {pos[1]:.1f}, {pos[2]:.1f})"


def avg_pos(points: list[tuple[float, float, float]]) -> tuple[float, float, float]:
    n = len(points)
    return (
        sum(pos[0] for pos in points) / n,
        sum(pos[1] for pos in points) / n,
        sum(pos[2] for pos in points) / n,
    )


def midpoint(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float, float]:
    return ((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, (a[2] + b[2]) / 2)


def normalize_sample_label(label: str) -> str | None:
    return SAMPLE_LABEL_ALIASES.get(label.strip().lower())


def format_samples(samples: dict[str, tuple[float, float, float]]) -> str:
    if not samples:
        return "(none)"
    order = ("east", "west", "north", "south")
    parts = [f"{label}={fmt_pos(samples[label])}" for label in order if label in samples]
    parts.extend(f"{label}={fmt_pos(pos)}" for label, pos in sorted(samples.items()) if label not in order)
    return "; ".join(parts)


def estimate_center_from_samples(
    samples: dict[str, tuple[float, float, float]],
) -> tuple[tuple[float, float, float] | None, str]:
    pair_midpoints: list[tuple[str, tuple[float, float, float]]] = []
    if "east" in samples and "west" in samples:
        pair_midpoints.append(("east/west", midpoint(samples["east"], samples["west"])))
    if "north" in samples and "south" in samples:
        pair_midpoints.append(("north/south", midpoint(samples["north"], samples["south"])))

    if not pair_midpoints:
        return None, "need an opposite pair: east+west and/or north+south"

    center = avg_pos([pos for _, pos in pair_midpoints])
    details = " ".join(f"{name}_mid={fmt_pos(pos)}" for name, pos in pair_midpoints)
    if len(pair_midpoints) == 2:
        first = pair_midpoints[0][1]
        second = pair_midpoints[1][1]
        drift = (abs(first[0] - second[0]), abs(first[1] - second[1]), abs(first[2] - second[2]))
        details += f" midpoint_drift={fmt_pos(drift)}"
    return center, details


@dataclass
class SharedState:
    force_pos: tuple[float, float, float] | None
    active: bool
    auto_enable_target: int | None
    stop: bool = False

    def __post_init__(self) -> None:
        self.lock = threading.Lock()
        self.home_pos: tuple[float, float, float] | None = self.force_pos
        self.last_client_pos: tuple[float, float, float] | None = None
        self.samples: dict[str, tuple[float, float, float]] = {}

    def snapshot(self) -> tuple[tuple[float, float, float] | None, bool, int | None, bool, tuple[float, float, float] | None]:
        with self.lock:
            return self.force_pos, self.active, self.auto_enable_target, self.stop, self.home_pos

    def set_pos(self, pos: tuple[float, float, float]) -> None:
        with self.lock:
            self.force_pos = pos

    def set_last_client_pos(self, pos: tuple[float, float, float]) -> None:
        with self.lock:
            self.last_client_pos = pos

    def get_last_client_pos(self) -> tuple[float, float, float] | None:
        with self.lock:
            return self.last_client_pos

    def sample_current_pos(self, label: str) -> tuple[float, float, float] | None:
        with self.lock:
            if self.last_client_pos is None:
                return None
            self.samples[label] = self.last_client_pos
            return self.last_client_pos

    def clear_samples(self) -> None:
        with self.lock:
            self.samples.clear()

    def sample_snapshot(self) -> dict[str, tuple[float, float, float]]:
        with self.lock:
            return dict(self.samples)

    def nudge_pos(self, delta: tuple[float, float, float]) -> tuple[float, float, float] | None:
        with self.lock:
            if self.force_pos is None:
                return None
            self.force_pos = (
                self.force_pos[0] + delta[0],
                self.force_pos[1] + delta[1],
                self.force_pos[2] + delta[2],
            )
            return self.force_pos

    def mark_home(self) -> tuple[float, float, float] | None:
        with self.lock:
            if self.force_pos is None:
                return None
            self.home_pos = self.force_pos
            return self.home_pos

    def restore_home(self) -> tuple[float, float, float] | None:
        with self.lock:
            if self.home_pos is None:
                return None
            self.force_pos = self.home_pos
            return self.force_pos

    def set_active(self, active: bool) -> None:
        with self.lock:
            self.active = active

    def is_active(self) -> bool:
        with self.lock:
            return self.active

    def request_stop(self) -> None:
        with self.lock:
            self.stop = True

    def maybe_auto_enable(self, target_id: int) -> bool:
        with self.lock:
            if self.auto_enable_target is None or target_id != self.auto_enable_target:
                return False
            if self.force_pos is None or self.active:
                return False
            self.active = True
            return True


class Log:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.fp: BinaryIO = path.open("ab")
        self.lock = threading.Lock()

    def write(self, message: str) -> None:
        line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
        with self.lock:
            print(line, flush=True)
            self.fp.write((line + "\n").encode("utf-8", errors="replace"))
            self.fp.flush()

    def close(self) -> None:
        with self.lock:
            self.fp.close()


class C2SRewriter:
    def __init__(
        self,
        state: SharedState,
        log: Log,
        show_move_every: int,
        chat_control_prefix: str | None = "!bear",
        forward_chat_controls: bool = False,
    ):
        self.state = state
        self.log = log
        self.show_move_every = max(0, show_move_every)
        self.chat_control_prefix = chat_control_prefix.strip() if chat_control_prefix else None
        self.forward_chat_controls = forward_chat_controls
        self.buf = bytearray()
        self.session_done = False
        self.move_count = 0
        self.patched_count = 0
        self.unknown_bytes = 0

    def feed(self, chunk: bytes) -> bytes:
        self.buf.extend(chunk)
        out = bytearray()
        while self.buf:
            try:
                consumed, payload = self._consume_one()
            except Incomplete:
                break
            except InvalidMessage as exc:
                self.unknown_bytes += 1
                out.append(self.buf[0])
                del self.buf[:1]
                if self.unknown_bytes <= 10 or self.unknown_bytes % 100 == 0:
                    self.log.write(f"C->S resync byte after invalid message: {exc}")
                continue
            out.extend(payload)
            del self.buf[:consumed]
        return bytes(out)

    def flush_remaining(self) -> bytes:
        if not self.buf:
            return b""
        leftover = bytes(self.buf)
        self.buf.clear()
        self.log.write(f"C->S forwarding {len(leftover)} trailing buffered bytes unchanged")
        return leftover

    def _consume_one(self) -> tuple[int, bytes]:
        data = self.buf
        if not self.session_done:
            if len(data) < 2:
                raise Incomplete
            if bytes(data[:2]) in C2S_TAGS:
                self.session_done = True
            else:
                if len(data) < 6:
                    raise Incomplete
                token_len = le16(data, 4)
                if not (0 < token_len < 128):
                    self.session_done = True
                else:
                    length = 6 + token_len
                    if len(data) < length:
                        raise Incomplete
                    character_id = le32(data, 0)
                    self.log.write(f"C->S session token character={character_id} token_len={token_len}")
                    self.session_done = True
                    return length, bytes(data[:length])

        if len(data) < 2:
            raise Incomplete
        tag = bytes(data[:2])
        if tag == b"mv":
            return self._consume_mv()
        if tag in {b"jp", b"rn", b"pv", b"s=", b"fr"}:
            return self._fixed(3)
        if tag == b"ee":
            return self._consume_use()
        if tag == b"\x00\x00":
            return self._fixed(2)
        if tag == b"#*":
            return self._consume_chat()
        if tag in {b"#*", b"#>", b"tp", b"ky", b"q="}:
            used = parse_string_length(data, 2)
            return self._fixed(2 + used)
        if tag == b"ft":
            used1 = parse_string_length(data, 2)
            used2 = parse_string_length(data, 2 + used1)
            return self._fixed(2 + used1 + used2)
        if tag == b"*i":
            used = parse_string_length(data, 2)
            return self._fixed(2 + used + 12)
        if tag == b"rs":
            return self._fixed(2)
        if tag == b"01":
            used = parse_string_length(data, 2)
            return self._fixed(2 + used + 4)

        self.unknown_bytes += 1
        if self.unknown_bytes <= 10 or self.unknown_bytes % 100 == 0:
            self.log.write(f"C->S unknown tag {tag.hex()} - forwarding one byte unchanged")
        return 1, bytes(data[:1])

    def _fixed(self, length: int) -> tuple[int, bytes]:
        if len(self.buf) < length:
            raise Incomplete
        return length, bytes(self.buf[:length])

    def _consume_use(self) -> tuple[int, bytes]:
        if len(self.buf) < 6:
            raise Incomplete
        target_id = le32(self.buf, 2)
        if self.state.maybe_auto_enable(target_id):
            force_pos, _, _, _, _ = self.state.snapshot()
            pos_text = fmt_pos(force_pos) if force_pos else "(none)"
            self.log.write(f"C->S use target={target_id}; auto-enabled mv rewrite to {pos_text}")
        elif target_id == 3:
            self.log.write("C->S use target=3 (BearChest candidate)")
        return self._fixed(6)

    def _consume_mv(self) -> tuple[int, bytes]:
        if len(self.buf) < 22:
            raise Incomplete

        self.move_count += 1
        original = (f32(self.buf, 2), f32(self.buf, 6), f32(self.buf, 10))
        self.state.set_last_client_pos(original)
        force_pos, active, _, _, _ = self.state.snapshot()
        payload = bytearray(self.buf[:22])
        patched = active and force_pos is not None
        if patched:
            payload[2:6] = pack_f32(force_pos[0])
            payload[6:10] = pack_f32(force_pos[1])
            payload[10:14] = pack_f32(force_pos[2])
            self.patched_count += 1

        should_log = False
        if patched and (
            self.patched_count <= 5
            or (self.show_move_every and self.patched_count % self.show_move_every == 0)
        ):
            should_log = True
        elif not patched and self.show_move_every and self.move_count % self.show_move_every == 0:
            should_log = True

        if should_log:
            if patched and force_pos is not None:
                self.log.write(
                    f"C->S mv #{self.move_count} patched {fmt_pos(original)} -> {fmt_pos(force_pos)}"
                )
            else:
                self.log.write(f"C->S mv #{self.move_count} pass {fmt_pos(original)}")

        return 22, bytes(payload)

    def _consume_chat(self) -> tuple[int, bytes]:
        text, used = parse_string(self.buf, 2)
        length = 2 + used
        payload = bytes(self.buf[:length])
        if self._handle_chat_control(text):
            if self.forward_chat_controls:
                return length, payload
            return length, b""
        return length, payload

    def _handle_chat_control(self, text: str) -> bool:
        prefix = self.chat_control_prefix
        if not prefix:
            return False
        stripped = text.strip()
        if not stripped.lower().startswith(prefix.lower()):
            return False
        rest = stripped[len(prefix) :]
        if rest and not rest[0].isspace():
            return False

        command = rest.strip() or "status"
        self.log.write(f'chat control received: "{text}"')
        if run_chat_control_command(command, self.state, self.log):
            return True
        return True


def relay_c2s(
    client: socket.socket,
    remote: socket.socket,
    state: SharedState,
    log: Log,
    show_move_every: int,
    chat_control_prefix: str | None,
    forward_chat_controls: bool,
) -> None:
    rewriter = C2SRewriter(
        state,
        log,
        show_move_every,
        chat_control_prefix=chat_control_prefix,
        forward_chat_controls=forward_chat_controls,
    )
    try:
        while True:
            _, _, _, stop, _ = state.snapshot()
            if stop:
                break
            chunk = client.recv(8192)
            if not chunk:
                break
            rewritten = rewriter.feed(chunk)
            if rewritten:
                remote.sendall(rewritten)
    except OSError as exc:
        log.write(f"C->S relay stopped: {exc}")
    finally:
        leftover = rewriter.flush_remaining()
        if leftover:
            try:
                remote.sendall(leftover)
            except OSError:
                pass
        shutdown_socket(remote)
        shutdown_socket(client)


def relay_raw(name: str, src: socket.socket, dst: socket.socket, state: SharedState, log: Log) -> None:
    try:
        while True:
            _, _, _, stop, _ = state.snapshot()
            if stop:
                break
            chunk = src.recv(8192)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError as exc:
        log.write(f"{name} relay stopped: {exc}")
    finally:
        shutdown_socket(dst)
        shutdown_socket(src)


def shutdown_socket(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def sleep_with_stop(state: SharedState, seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while True:
        _, _, _, stop, _ = state.snapshot()
        if stop:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.1, remaining))


def wait_for_active(state: SharedState, timeout: float | None, log: Log) -> None:
    started = time.monotonic()
    timeout_text = "none" if timeout is None else f"{timeout:.1f}s"
    log.write(f"control wait-active begin timeout={timeout_text}")
    while True:
        _, active, _, stop, _ = state.snapshot()
        elapsed = time.monotonic() - started
        if active:
            log.write(f"control wait-active done elapsed={elapsed:.1f}s")
            return
        if stop:
            log.write(f"control wait-active stopped elapsed={elapsed:.1f}s")
            return
        if timeout is not None and elapsed >= timeout:
            log.write(f"control wait-active timeout elapsed={elapsed:.1f}s")
            return
        time.sleep(0.1)


def run_control_command(cmd: str, state: SharedState, log: Log) -> bool:
    stripped = cmd.strip()
    if not stripped or stripped.startswith("#"):
        return True
    parts = stripped.split()
    op = parts[0].lower()
    try:
        if op == "pos" and len(parts) == 4:
            pos = (float(parts[1]), float(parts[2]), float(parts[3]))
            state.set_pos(pos)
            log.write(f"control set force_pos={fmt_pos(pos)}")
        elif op == "nudge" and len(parts) == 4:
            delta = (float(parts[1]), float(parts[2]), float(parts[3]))
            pos = state.nudge_pos(delta)
            if pos is None:
                log.write("control nudge ignored: force_pos is not set")
            else:
                log.write(f"control nudged force_pos by {fmt_pos(delta)} -> {fmt_pos(pos)}")
        elif op == "mark" and len(parts) == 1:
            pos = state.mark_home()
            if pos is None:
                log.write("control mark ignored: force_pos is not set")
            else:
                log.write(f"control marked home_pos={fmt_pos(pos)}")
        elif op == "back" and len(parts) == 1:
            pos = state.restore_home()
            if pos is None:
                log.write("control back ignored: home_pos is not set")
            else:
                log.write(f"control restored force_pos={fmt_pos(pos)}")
        elif op == "note" and len(parts) >= 2:
            log.write(f"control note: {stripped[len(parts[0]):].strip()}")
        elif op == "sleep" and len(parts) == 2:
            seconds = float(parts[1])
            if seconds < 0:
                raise ValueError("sleep seconds must be >= 0")
            log.write(f"control sleep {seconds:.1f}s")
            sleep_with_stop(state, seconds)
        elif op == "wait-active" and len(parts) in {1, 2}:
            timeout = float(parts[1]) if len(parts) == 2 else None
            if timeout is not None and timeout < 0:
                raise ValueError("wait-active timeout must be >= 0")
            wait_for_active(state, timeout, log)
        elif op in {"where", "loc", "location"} and len(parts) == 1:
            pos = state.get_last_client_pos()
            if pos is None:
                log.write("where ignored: no C->S mv has been observed yet")
            else:
                log.write(f"where client_pos={fmt_pos(pos)}")
        elif op == "sample" and len(parts) == 2:
            label = normalize_sample_label(parts[1])
            if label is None:
                log.write(f"bad sample label {parts[1]!r}: use east/west/north/south")
            else:
                pos = state.sample_current_pos(label)
                if pos is None:
                    log.write(f"sample {label} ignored: no C->S mv has been observed yet")
                else:
                    log.write(f"sample {label}={fmt_pos(pos)}")
        elif op in {"samples", "sample-status"} and len(parts) == 1:
            log.write(f"samples {format_samples(state.sample_snapshot())}")
        elif op in {"clear-samples", "sample-clear"} and len(parts) == 1:
            state.clear_samples()
            log.write("samples cleared")
        elif op in {"center", "sample-center"} and len(parts) == 1:
            center, details = estimate_center_from_samples(state.sample_snapshot())
            if center is None:
                log.write(f"sample center ignored: {details}")
            else:
                state.set_pos(center)
                state.mark_home()
                _, active, _, _, _ = state.snapshot()
                log.write(f"sample center set force_pos={fmt_pos(center)} active={active} {details}")
        elif op == "on":
            state.set_active(True)
            log.write("control enabled mv rewrite")
        elif op == "off":
            state.set_active(False)
            log.write("control disabled mv rewrite")
        elif op == "status":
            force_pos, active, auto_target, stop, home_pos = state.snapshot()
            pos_text = fmt_pos(force_pos) if force_pos else "(none)"
            home_text = fmt_pos(home_pos) if home_pos else "(none)"
            log.write(
                f"status active={active} force_pos={pos_text} "
                f"home_pos={home_text} auto_enable_target={auto_target} stop={stop}"
            )
        elif op in {"quit", "exit"}:
            log.write("control requested stop")
            state.request_stop()
            return False
        else:
            log.write(f"unknown control command: {stripped}")
    except ValueError as exc:
        log.write(f"bad control command {stripped!r}: {exc}")
    return True


def run_chat_control_command(cmd: str, state: SharedState, log: Log) -> bool:
    stripped = cmd.strip()
    if not stripped:
        stripped = "status"
    parts = stripped.split()
    op = parts[0].lower()
    if op == "tree":
        try:
            if len(parts) == 1:
                pos = state.restore_home()
                if pos is None:
                    force_pos, _, _, _, _ = state.snapshot()
                    pos = force_pos
                if pos is None:
                    log.write("chat control tree ignored: no force_pos or home_pos is set")
                    return True
            elif len(parts) == 4:
                pos = (float(parts[1]), float(parts[2]), float(parts[3]))
                state.set_pos(pos)
                state.mark_home()
            else:
                log.write(f"bad chat control {stripped!r}: expected 'tree' or 'tree X Y Z'")
                return True
        except ValueError as exc:
            log.write(f"bad chat control {stripped!r}: {exc}")
            return True
        state.set_active(True)
        log.write(f"chat control tree enabled mv rewrite at {fmt_pos(pos)}")
        return True

    return run_control_command(stripped, state, log)


def control_loop(state: SharedState, log: Log) -> None:
    log.write(
        'control commands: "pos X Y Z", "nudge dX dY dZ", "mark", "back", '
        '"note TEXT", "sleep SEC", "wait-active [SEC]", "where", "sample east|west|north|south", '
        '"samples", "center", "on", "off", "status", "quit"'
    )
    for line in sys.stdin:
        if not run_control_command(line, state, log):
            return


def control_script_loop(paths: list[Path], state: SharedState, log: Log) -> None:
    for path in paths:
        _, _, _, stop, _ = state.snapshot()
        if stop:
            return
        log.write(f"control script start: {path}")
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fp:
                for line_no, line in enumerate(fp, 1):
                    _, _, _, stop, _ = state.snapshot()
                    if stop:
                        log.write(f"control script stopped: {path}:{line_no}")
                        return
                    if not run_control_command(line, state, log):
                        log.write(f"control script requested stop: {path}:{line_no}")
                        return
        except OSError as exc:
            log.write(f"control script error: {path}: {exc}")
            continue
        log.write(f"control script done: {path}")


def handle_client(client: socket.socket, addr: tuple[str, int], args: argparse.Namespace, state: SharedState, log: Log) -> None:
    log.write(f"accepted client {addr[0]}:{addr[1]}")
    try:
        remote = socket.create_connection((args.remote_host, args.remote_port), timeout=args.connect_timeout)
    except OSError as exc:
        log.write(f"failed to connect remote {args.remote_host}:{args.remote_port}: {exc}")
        shutdown_socket(client)
        return

    log.write(f"connected remote {args.remote_host}:{args.remote_port}")
    threads = [
        threading.Thread(
            target=relay_c2s,
            args=(
                client,
                remote,
                state,
                log,
                args.show_move_every,
                args.chat_control_prefix,
                args.forward_chat_controls,
            ),
            daemon=True,
        ),
        threading.Thread(
            target=relay_raw,
            args=("S->C", remote, client, state, log),
            daemon=True,
        ),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    log.write(f"connection closed {addr[0]}:{addr[1]}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    parser.add_argument("--remote-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--connect-timeout", type=float, default=10.0)
    parser.add_argument("--force-position", nargs=3, type=float, metavar=("X", "Y", "Z"))
    parser.add_argument("--active", action="store_true", help="Start with mv rewriting enabled.")
    parser.add_argument(
        "--auto-enable-target",
        type=int,
        default=None,
        help="Enable mv rewriting after seeing C->S use/interact for this target id, e.g. 3 for BearChest.",
    )
    parser.add_argument("--show-move-every", type=int, default=30)
    parser.add_argument("--no-control", action="store_true", help="Disable stdin control commands.")
    parser.add_argument(
        "--chat-control-prefix",
        default="!bear",
        help="Game chat prefix for local proxy controls. Use an empty string to disable chat controls.",
    )
    parser.add_argument(
        "--forward-chat-controls",
        action="store_true",
        help="Forward chat control messages to the server after executing them. Default is to swallow them locally.",
    )
    parser.add_argument(
        "--control-script",
        type=Path,
        action="append",
        default=[],
        help="Read proxy control commands from a text file. May be repeated.",
    )
    parser.add_argument("--log-file", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    force_pos = tuple(args.force_position) if args.force_position else None
    log_file = args.log_file
    if log_file is None:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        log_file = DEFAULT_LOG_DIR / f"bear_mv_proxy-{stamp}.log"
    log = Log(log_file)

    state = SharedState(force_pos=force_pos, active=args.active, auto_enable_target=args.auto_enable_target)
    try:
        log.write(
            f"starting proxy listen={args.listen_host}:{args.listen_port} "
            f"remote={args.remote_host}:{args.remote_port} log={log.path}"
        )
        if force_pos is not None:
            log.write(f"initial force_pos={fmt_pos(force_pos)} active={args.active}")
        if args.auto_enable_target is not None:
            log.write(f"auto-enable target={args.auto_enable_target}")
        if args.chat_control_prefix:
            behavior = "forward" if args.forward_chat_controls else "swallow"
            log.write(f"chat control prefix={args.chat_control_prefix!r} behavior={behavior}")

        if args.control_script:
            threading.Thread(target=control_script_loop, args=(args.control_script, state, log), daemon=True).start()

        if not args.no_control:
            threading.Thread(target=control_loop, args=(state, log), daemon=True).start()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((args.listen_host, args.listen_port))
            server.listen(5)
            server.settimeout(1.0)
            while True:
                _, _, _, stop, _ = state.snapshot()
                if stop:
                    break
                try:
                    client, addr = server.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle_client, args=(client, addr, args, state, log), daemon=True).start()
    except KeyboardInterrupt:
        log.write("received Ctrl+C")
        state.request_stop()
    finally:
        log.write("proxy stopped")
        log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
