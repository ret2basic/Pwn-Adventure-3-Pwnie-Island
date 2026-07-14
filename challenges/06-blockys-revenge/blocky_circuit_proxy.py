#!/usr/bin/env python3
"""Focused gameplay TCP proxy for Blocky's Revenge circuit brute forcing.

The proxy relays the game connection unchanged, logs circuit messages, and can
inject client-to-server ``01`` SetCircuitInputs commands for the final Fort
Blox room. It does not touch movement packets or client memory.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import shlex
import socket
import struct
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable


DEFAULT_REMOTE_HOST = "149.62.44.202"
DEFAULT_PORT = 3002
DEFAULT_LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
DEFAULT_STAGE = "FinalStage"
JAI_REFERENCE_OPEN_STATE = 0x698FABFA
DEFAULT_MAX_ONLINE_BRUTE_STATES = 1_000_000
KNOWN_STAGE_NAMES = {"Stage1", "Stage2", "Stage3", "Stage4", "FinalStage"}
BLOCKY_QUEST_NAMES = {"Blocky", "Blocky's Revenge"}
BLOCKY_CHEST_NAME = "BlockyChest"
BLOCKY_FLAG_ITEM = "FlagOfTheBlock"
EVIDENCE_SIGNAL_KINDS = {
    "candidate_echo",
    "quest_progress",
    "quest_completed",
    "chest_opened",
    "flag_awarded",
}


class Incomplete(Exception):
    pass


class InvalidMessage(Exception):
    pass


def le16(data: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def le32(data: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def parse_string(data: bytes | bytearray, off: int, *, max_len: int = 4096) -> tuple[str, int]:
    if len(data) < off + 2:
        raise Incomplete
    size = le16(data, off)
    if size > max_len:
        raise InvalidMessage(f"string length {size} exceeds cap {max_len}")
    length = 2 + size
    if len(data) < off + length:
        raise Incomplete
    text = bytes(data[off + 2 : off + 2 + size]).decode("ascii", errors="replace")
    return text, length


def packed_bool_bytes(bit_count: int) -> int:
    return (bit_count + 7) // 8


def is_blocky_quest(name: str) -> bool:
    normalized = name.strip().casefold()
    return normalized in {quest.casefold() for quest in BLOCKY_QUEST_NAMES}


def is_blocky_completion_display(title: str, message: str) -> bool:
    return title.strip().casefold() in {"quest complete", "quest completed"} and is_blocky_quest(
        message
    )


def parse_int(text: str, *, max_value: int = 0xFFFFFFFF) -> int:
    text = text.strip()
    if text.lower().startswith("0x"):
        value = int(text, 16)
    elif any(c in "abcdefABCDEF" for c in text):
        value = int(text, 16)
    else:
        value = int(text, 0)
    if not (0 <= value <= max_value):
        raise ValueError(f"{text!r} is outside 0..0x{max_value:x}")
    return value


def parse_delay(text: str | None, default: float) -> float:
    if text is None:
        return default
    value = float(text)
    if value < 0:
        raise ValueError("delay must be >= 0")
    return value


def looks_like_delay_token(text: str) -> bool:
    lowered = text.strip().lower()
    return not lowered.startswith("0x") and any(char in lowered for char in ".e")


def stage_packet(stage: str, state: int) -> bytes:
    encoded = stage.encode("ascii")
    if len(encoded) > 0xFFFF:
        raise ValueError("stage name is too long")
    return b"01" + struct.pack("<H", len(encoded)) + encoded + struct.pack("<I", state)


def state_from_bytes(parts: Iterable[int]) -> int:
    b0, b1, b2, b3 = parts
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)


def byte_brute_index(state: int, minimum: int, maximum: int) -> int:
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    byte_range_len = maximum - minimum + 1
    b0, b1, b2, b3 = struct.pack("<I", state)
    for byte in (b0, b1, b2, b3):
        if not (minimum <= byte <= maximum):
            raise ValueError(f"state byte 0x{byte:02x} is outside 0x{minimum:02x}..0x{maximum:02x}")
    return (
        (((b3 - minimum) * byte_range_len + (b2 - minimum)) * byte_range_len + (b1 - minimum))
        * byte_range_len
        + (b0 - minimum)
    )


def state_from_byte_brute_index(index: int, minimum: int, maximum: int) -> int:
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    byte_range_len = maximum - minimum + 1
    b0 = minimum + (index % byte_range_len)
    index //= byte_range_len
    b1 = minimum + (index % byte_range_len)
    index //= byte_range_len
    b2 = minimum + (index % byte_range_len)
    index //= byte_range_len
    b3 = minimum + (index % byte_range_len)
    return state_from_bytes((b0, b1, b2, b3))


def state_bytes_text(state: int) -> str:
    return struct.pack("<I", state).hex()


def state_bits_text(state: int) -> str:
    bits = [str(bit) for bit in range(32) if state & (1 << bit)]
    return ",".join(bits) if bits else "none"


def state_layout_text(state: int) -> str:
    # Physical model confirmed by capture: bit 0 is the rightmost input, bit 31 the leftmost.
    return "".join("1" if state & (1 << bit) else "." for bit in range(31, -1, -1))


def parse_bit_list(text: str) -> list[int]:
    bits: list[int] = []
    for piece in text.replace(",", " ").split():
        bit = parse_int(piece, max_value=31)
        bits.append(bit)
    return bits


def state_from_layout(text: str) -> int:
    chars = [char for char in text.strip() if not char.isspace() and char != "_"]
    if len(chars) != 32:
        raise ValueError("layout must contain exactly 32 non-space characters")
    value = 0
    for offset_from_left, char in enumerate(chars):
        if char in {"1", "x", "X", "#"}:
            value |= 1 << (31 - offset_from_left)
        elif char in {"0", "."}:
            continue
        else:
            raise ValueError(f"unsupported layout character {char!r}; use 1/0 or 1/.")
    return value


def state_from_bits(bits: Iterable[int]) -> int:
    value = 0
    for bit in bits:
        if not (0 <= bit <= 31):
            raise ValueError(f"bit {bit} is outside 0..31")
        value |= 1 << bit
    return value


def maybe_int(text: str) -> int | None:
    if text == "":
        return None
    return int(text, 16)


def f32(data: bytes | bytearray, off: int) -> float:
    return struct.unpack_from("<f", data, off)[0]


def fmt_pos(pos: tuple[float, float, float]) -> str:
    return f"({pos[0]:.1f}, {pos[1]:.1f}, {pos[2]:.1f})"


def distance3(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2)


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


class TraceLog:
    """Compact TSV trace for later offline correlation with Wireshark/video."""

    HEADER = "wall_ns\tmono_ns\tkind\tseq\tstage\tstate_hex\twire_hex\tnode_count\toutput_hex\tnote\n"

    def __init__(self, path: Path, *, flush_every: int):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.flush_every = max(1, flush_every)
        self.fp: BinaryIO = path.open("ab")
        self.lock = threading.Lock()
        self.rows_since_flush = 0
        if path.stat().st_size == 0:
            self.fp.write(b"# blocky_circuit_trace_v1\n")
            self.fp.write(("# " + self.HEADER).encode("ascii"))
            self.fp.flush()

    def write(
        self,
        kind: str,
        *,
        seq: int | None = None,
        stage: str = "",
        state: int | None = None,
        wire_hex: str = "",
        node_count: int | None = None,
        output_hex: str = "",
        note: str = "",
    ) -> None:
        state_hex = "" if state is None else f"{state:08x}"
        fields = [
            str(time.time_ns()),
            str(time.monotonic_ns()),
            kind,
            "" if seq is None else str(seq),
            stage,
            state_hex,
            wire_hex,
            "" if node_count is None else str(node_count),
            output_hex,
            note.replace("\t", " ").replace("\n", " "),
        ]
        line = "\t".join(fields) + "\n"
        with self.lock:
            self.fp.write(line.encode("utf-8", errors="replace"))
            self.rows_since_flush += 1
            if self.rows_since_flush >= self.flush_every:
                self.fp.flush()
                self.rows_since_flush = 0

    def meta(self, event: str, **fields: object) -> None:
        self.write("META", note=json.dumps({"event": event, **fields}, sort_keys=True, separators=(",", ":")))

    def close(self) -> None:
        with self.lock:
            self.fp.flush()
            self.fp.close()


@dataclass
class BruteStatus:
    active: bool = False
    mode: str = "idle"
    stage: str = DEFAULT_STAGE
    attempts: int = 0
    last_state: int | None = None
    started_at: float | None = None
    stopped_reason: str = ""


@dataclass
class PendingInjection:
    stage: str
    state: int
    payload: bytes


@dataclass
class LazyByteQueue:
    stage: str
    minimum: int
    maximum: int
    next_index: int
    end_index: int
    total_space: int


class SharedState:
    def __init__(
        self,
        *,
        known_open_state: int | None,
        stop_on_known_state: bool,
        stop_on_success_signal: bool,
        trace: TraceLog | None,
        trace_sends: bool,
        trace_rx: bool,
        log_all_circuits: bool,
        live_parse: bool,
        raw_trace: bool,
        recent_tx_limit: int,
        recent_rx_limit: int,
    ):
        self.known_open_state = known_open_state
        self.stop_on_known_state = stop_on_known_state
        self.stop_on_success_signal = stop_on_success_signal
        self.trace = trace
        self.trace_sends = trace_sends
        self.trace_rx = trace_rx
        self.log_all_circuits = log_all_circuits
        self.c2s_parse_enabled = live_parse
        self.s2c_parse_enabled = live_parse
        self.raw_trace = raw_trace
        self.proxy_stop = threading.Event()
        self.brute_stop = threading.Event()
        self.send_lock = threading.Lock()
        self.lock = threading.Lock()
        self.remote: socket.socket | None = None
        self.active_connections = 0
        self.brute_thread: threading.Thread | None = None
        self.brute_status = BruteStatus()
        self.last_client_circuit: tuple[str, int] | None = None
        self.last_server_circuit: tuple[str, int, int, bytes] | None = None
        self.server_circuit_seq = 0
        self.server_circuit_cond = threading.Condition(self.lock)
        self.client_move_seq = 0
        self.last_client_move: tuple[int, tuple[float, float, float], int, int, int, int] | None = None
        self.client_move_cond = threading.Condition(self.lock)
        self.recent_server_seen = deque(maxlen=recent_rx_limit)
        self.wrong_outputs: set[bytes] = set()
        self.success_reason: str | None = None
        self.success_tx_seq: int | None = None
        self.evidence_signals = deque(maxlen=512)
        self.inject_seq = 0
        self.last_injected_tx: tuple[int, str, int, bytes, int, int] | None = None
        self.recent_tx = deque(maxlen=recent_tx_limit)
        self.tx_status: dict[int, str] = {}
        self.recent_rx = deque(maxlen=recent_rx_limit)
        self.pending_injections: deque[PendingInjection] = deque()
        self.lazy_byte_queue: LazyByteQueue | None = None
        self.pending_total_enqueued = 0
        self.pending_total_sent = 0

    def set_remote(self, remote: socket.socket | None) -> None:
        with self.lock:
            self.remote = remote

    def get_remote(self) -> socket.socket | None:
        with self.lock:
            return self.remote

    def begin_connection(self) -> int:
        with self.client_move_cond:
            if self.active_connections == 0:
                self.client_move_seq = 0
                self.last_client_move = None
                self.client_move_cond.notify_all()
            self.active_connections += 1
            return self.active_connections

    def end_connection(self) -> int:
        with self.lock:
            self.active_connections = max(0, self.active_connections - 1)
            return self.active_connections

    def send_to_server(self, payload: bytes) -> bool:
        remote = self.get_remote()
        if remote is None:
            return False
        try:
            with self.send_lock:
                remote.sendall(payload)
            return True
        except OSError:
            return False

    def enqueue_injections(self, items: Iterable[PendingInjection]) -> int:
        count = 0
        with self.lock:
            for item in items:
                self.pending_injections.append(item)
                count += 1
            self.pending_total_enqueued += count
        return count

    def pending_injection_count(self) -> int:
        with self.lock:
            pending = len(self.pending_injections)
            if self.lazy_byte_queue is not None:
                pending += self.lazy_byte_queue.end_index - self.lazy_byte_queue.next_index
            return pending

    def clear_pending_injections(self) -> int:
        with self.lock:
            count = len(self.pending_injections)
            if self.lazy_byte_queue is not None:
                count += self.lazy_byte_queue.end_index - self.lazy_byte_queue.next_index
            self.pending_injections.clear()
            self.lazy_byte_queue = None
            return count

    def pop_pending_injection(self) -> PendingInjection | None:
        batch = self.pop_pending_injection_batch(1)
        return batch[0] if batch else None

    def pop_pending_injection_batch(self, limit: int) -> list[PendingInjection]:
        if limit <= 0:
            raise ValueError("limit must be positive")
        items: list[PendingInjection] = []
        with self.lock:
            while len(items) < limit:
                if self.pending_injections:
                    item = self.pending_injections.popleft()
                elif self.lazy_byte_queue is not None and self.lazy_byte_queue.next_index < self.lazy_byte_queue.end_index:
                    lazy = self.lazy_byte_queue
                    value = state_from_byte_brute_index(lazy.next_index, lazy.minimum, lazy.maximum)
                    lazy.next_index += 1
                    item = PendingInjection(stage=lazy.stage, state=value, payload=stage_packet(lazy.stage, value))
                    if lazy.next_index >= lazy.end_index:
                        self.lazy_byte_queue = None
                else:
                    break
                items.append(item)
            self.pending_total_sent += len(items)
        return items

    def pending_snapshot(self) -> tuple[int, int, int]:
        with self.lock:
            pending = len(self.pending_injections)
            if self.lazy_byte_queue is not None:
                pending += self.lazy_byte_queue.end_index - self.lazy_byte_queue.next_index
            return pending, self.pending_total_enqueued, self.pending_total_sent

    def start_brute(self, thread: threading.Thread, *, mode: str, stage: str) -> bool:
        with self.lock:
            if self.brute_thread is not None and self.brute_thread.is_alive():
                return False
            if self.pending_injections or self.lazy_byte_queue is not None:
                return False
            self.brute_stop.clear()
            self.brute_thread = thread
            self.brute_status = BruteStatus(
                active=True,
                mode=mode,
                stage=stage,
                attempts=0,
                started_at=time.monotonic(),
            )
            return True

    def start_queued_brute(self, *, mode: str, stage: str) -> bool:
        with self.lock:
            if self.brute_thread is not None and self.brute_thread.is_alive():
                return False
            if self.pending_injections or self.lazy_byte_queue is not None:
                return False
            self.brute_stop.clear()
            self.brute_status = BruteStatus(
                active=True,
                mode=mode,
                stage=stage,
                attempts=0,
                started_at=time.monotonic(),
            )
            return True

    def record_attempt(self, state: int) -> int:
        with self.lock:
            self.brute_status.attempts += 1
            self.brute_status.last_state = state
            return self.brute_status.attempts

    def _append_recent_tx_locked(
        self,
        tx: tuple[int, str, int, bytes, int, int],
        *,
        status: str,
    ) -> None:
        if self.recent_tx.maxlen and len(self.recent_tx) == self.recent_tx.maxlen:
            evicted_seq = self.recent_tx[0][0]
            self.tx_status.pop(evicted_seq, None)
        self.recent_tx.append(tx)
        self.tx_status[tx[0]] = status

    def begin_injected_tx(self, stage: str, value: int, payload: bytes) -> int:
        """Publish a pending TX before bytes can trigger an immediate S->C reply."""

        with self.lock:
            self.inject_seq += 1
            seq = self.inject_seq
            self.last_injected_tx = (
                seq,
                stage,
                value,
                payload,
                time.time_ns(),
                time.monotonic_ns(),
            )
            self._append_recent_tx_locked(self.last_injected_tx, status="pending")
            return seq

    def finish_injected_tx(self, seq: int, status: str) -> None:
        if status not in {"sent", "failed"}:
            raise ValueError(f"invalid injected TX status {status!r}")
        with self.lock:
            previous = self.tx_status.get(seq)
            if previous is None:
                return
            if previous != "pending":
                raise RuntimeError(f"TX #{seq} is already {previous}")
            self.tx_status[seq] = status

    def injected_tx_status(self, seq: int) -> str | None:
        with self.lock:
            return self.tx_status.get(seq)

    def record_injected_tx(self, stage: str, value: int, payload: bytes) -> int:
        """Record an injection whose send already completed successfully."""

        seq = self.begin_injected_tx(stage, value, payload)
        self.finish_injected_tx(seq, "sent")
        return seq

    def record_injected_tx_batch(self, stage: str, items: list[tuple[int, bytes]]) -> tuple[int, int, int]:
        if not items:
            raise ValueError("batch must not be empty")
        wall_ns = time.time_ns()
        mono_ns = time.monotonic_ns()
        with self.lock:
            first_attempt = self.brute_status.attempts + 1
            self.brute_status.attempts += len(items)
            self.brute_status.last_state = items[-1][0]
            first_seq = self.inject_seq + 1
            for offset, (value, payload) in enumerate(items):
                seq = first_seq + offset
                tx = (seq, stage, value, payload, wall_ns, mono_ns)
                self._append_recent_tx_locked(tx, status="sent")
            self.inject_seq += len(items)
            last_seq = self.inject_seq
            self.last_injected_tx = (
                last_seq,
                stage,
                items[-1][0],
                items[-1][1],
                wall_ns,
                mono_ns,
            )
            return first_attempt, self.brute_status.attempts, first_seq

    def finish_brute(self, reason: str) -> None:
        with self.lock:
            self.brute_status.active = False
            self.brute_status.stopped_reason = reason

    def request_brute_stop(self, reason: str) -> bool:
        first = not self.brute_stop.is_set()
        self.brute_stop.set()
        with self.lock:
            if first or not self.brute_status.stopped_reason:
                self.brute_status.stopped_reason = reason
            self.pending_injections.clear()
            self.lazy_byte_queue = None
            self.server_circuit_cond.notify_all()
        return first

    def start_lazy_byte_queue(
        self,
        *,
        stage: str,
        minimum: int,
        maximum: int,
        start_index: int,
        end_index: int,
        total_space: int,
    ) -> bool:
        with self.lock:
            if self.brute_thread is not None and self.brute_thread.is_alive():
                return False
            if self.pending_injections or self.lazy_byte_queue is not None:
                return False
            self.brute_stop.clear()
            self.brute_status = BruteStatus(
                active=True,
                mode="queue-all",
                stage=stage,
                attempts=0,
                started_at=time.monotonic(),
            )
            self.lazy_byte_queue = LazyByteQueue(
                stage=stage,
                minimum=minimum,
                maximum=maximum,
                next_index=start_index,
                end_index=end_index,
                total_space=total_space,
            )
            self.pending_total_enqueued = end_index - start_index
            self.pending_total_sent = 0
            return True

    def record_client_circuit(self, stage: str, state: int) -> None:
        with self.lock:
            self.last_client_circuit = (stage, state)

    def record_client_move(
        self,
        pos: tuple[float, float, float],
        *,
        rot: tuple[int, int, int],
        forward: int,
        strafe: int,
    ) -> int:
        with self.client_move_cond:
            seq = self.client_move_seq + 1
            self.client_move_seq = seq
            self.last_client_move = (seq, pos, rot[0], rot[1], rot[2], forward, strafe)
            self.client_move_cond.notify_all()
            return seq

    def current_client_move_seq(self) -> int:
        with self.lock:
            return self.client_move_seq

    def client_move_snapshot(
        self,
    ) -> tuple[int, tuple[float, float, float], int, int, int, int] | None:
        with self.lock:
            return self.last_client_move

    def wait_for_client_move_near(
        self,
        *,
        target: tuple[float, float, float],
        radius: float,
        after_seq: int,
        timeout: float,
    ) -> tuple[str, tuple[int, tuple[float, float, float], int, int, int, int] | None, float | None]:
        deadline = time.monotonic() + timeout
        with self.client_move_cond:
            while True:
                current = self.last_client_move
                if self.proxy_stop.is_set():
                    dist = None if current is None else distance3(current[1], target)
                    return "stopped", current, dist
                if current is not None and current[0] > after_seq:
                    dist = distance3(current[1], target)
                    if dist <= radius:
                        return "near", current, dist
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    dist = None if current is None else distance3(current[1], target)
                    return "timeout", current, dist
                self.client_move_cond.wait(min(0.05, remaining))

    def record_server_circuit(self, stage: str, state: int, node_count: int, output: bytes) -> None:
        with self.server_circuit_cond:
            seq = self.server_circuit_seq + 1
            self.last_server_circuit = (stage, state, node_count, output)
            self.recent_rx.append((stage, state, node_count, output, time.time_ns(), time.monotonic_ns()))
            self.recent_server_seen.append((seq, stage, state, node_count, output))
            self.server_circuit_seq = seq
            self.server_circuit_cond.notify_all()

    def current_server_circuit_seq(self) -> int:
        with self.lock:
            return self.server_circuit_seq

    def wait_for_server_circuit(
        self,
        *,
        stage: str,
        after_seq: int,
        timeout: float,
    ) -> tuple[str, tuple[str, int, int, bytes] | None]:
        deadline = time.monotonic() + timeout
        with self.server_circuit_cond:
            while True:
                if self.proxy_stop.is_set() or self.brute_stop.is_set():
                    return "stopped", self.last_server_circuit
                if self.server_circuit_seq > after_seq:
                    current = self.last_server_circuit
                    if current is not None and current[0] == stage:
                        return "stage", current
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return "timeout", self.last_server_circuit
                self.server_circuit_cond.wait(min(0.05, remaining))

    def wait_for_server_state(
        self,
        *,
        stage: str,
        target_state: int,
        after_seq: int,
        timeout: float,
    ) -> tuple[str, tuple[str, int, int, bytes] | None]:
        deadline = time.monotonic() + timeout
        with self.server_circuit_cond:
            while True:
                if self.proxy_stop.is_set() or self.brute_stop.is_set():
                    return "stopped", self.last_server_circuit
                for seq, seen_stage, seen_state, node_count, output in self.recent_server_seen:
                    if seq > after_seq and seen_stage == stage and seen_state == target_state:
                        return "state", (seen_stage, seen_state, node_count, output)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return "timeout", self.last_server_circuit
                self.server_circuit_cond.wait(min(0.05, remaining))

    def mark_last_wrong_output(self, note: str) -> tuple[str, int, int, bytes] | None:
        with self.lock:
            current = self.last_server_circuit
            if current is None:
                return None
            self.wrong_outputs.add(current[3])
        if self.trace is not None:
            stage, value, node_count, output = current
            self.trace.write(
                "BASELINE_WRONG",
                stage=stage,
                state=value,
                node_count=node_count,
                output_hex=output.hex(),
                note=note,
            )
        return current

    def should_log_circuit(self, stage: str) -> bool:
        if self.log_all_circuits:
            return True
        with self.lock:
            return not self.brute_status.active or stage != DEFAULT_STAGE

    def record_evidence_signal(self, kind: str, detail: str) -> bool:
        """Record a typed observation; only terminal server events mark success."""

        if kind not in EVIDENCE_SIGNAL_KINDS:
            raise ValueError(f"unknown evidence signal kind {kind!r}")
        with self.lock:
            last_tx = self.last_injected_tx
            last_tx_seq = last_tx[0] if last_tx is not None else None
            self.evidence_signals.append((time.time_ns(), kind, detail, last_tx_seq))
        terminal = kind in {"quest_completed", "flag_awarded"}
        if self.trace is not None:
            fields: dict[str, object] = {
                "kind": kind,
                "detail": detail,
                "terminal": terminal,
            }
            if last_tx_seq is not None:
                fields["last_tx_seq"] = last_tx_seq
                fields["last_tx_status"] = self.injected_tx_status(last_tx_seq) or "unknown"
            self.trace.meta("evidence_signal", **fields)
        if terminal:
            return self.mark_success(f"{kind}: {detail}")
        return False

    def mark_success(self, reason: str) -> bool:
        with self.lock:
            if self.success_reason is not None:
                return False
            self.success_reason = reason
            last_tx = self.last_injected_tx
            self.success_tx_seq = last_tx[0] if last_tx is not None else None
            recent_tx = list(self.recent_tx)
            recent_rx = list(self.recent_rx)
        if self.trace is not None:
            fields: dict[str, object] = {"reason": reason}
            if last_tx is not None:
                seq, stage, value, payload, wall_ns, mono_ns = last_tx
                fields.update(
                    {
                        "last_tx_seq": seq,
                        "last_tx_stage": stage,
                        "last_tx_state": f"0x{value:08x}",
                        "last_tx_wire": payload.hex(),
                        "last_tx_wall_ns": wall_ns,
                        "last_tx_mono_ns": mono_ns,
                        "last_tx_status": self.injected_tx_status(seq) or "unknown",
                    }
                )
            self.trace.meta("success", **fields)
            for tx_seq, tx_stage, tx_value, tx_payload, tx_wall_ns, tx_mono_ns in recent_tx:
                self.trace.write(
                    "SUCCESS_TX",
                    seq=tx_seq,
                    stage=tx_stage,
                    state=tx_value,
                    wire_hex=tx_payload.hex(),
                    note=json.dumps(
                        {
                            "success": reason,
                            "tx_wall_ns": tx_wall_ns,
                            "tx_mono_ns": tx_mono_ns,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                )
            for rx_stage, rx_value, rx_node_count, rx_output, rx_wall_ns, rx_mono_ns in recent_rx:
                self.trace.write(
                    "SUCCESS_RX",
                    stage=rx_stage,
                    state=rx_value,
                    node_count=rx_node_count,
                    output_hex=rx_output.hex(),
                    note=json.dumps(
                        {
                            "success": reason,
                            "rx_wall_ns": rx_wall_ns,
                            "rx_mono_ns": rx_mono_ns,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                )
            self.trace.fp.flush()
        if self.stop_on_success_signal:
            self.request_brute_stop(reason)
        return True

    def snapshot(self) -> tuple[BruteStatus, tuple[str, int] | None, tuple[str, int, int, bytes] | None, str | None]:
        with self.lock:
            status = BruteStatus(
                active=self.brute_status.active,
                mode=self.brute_status.mode,
                stage=self.brute_status.stage,
                attempts=self.brute_status.attempts,
                last_state=self.brute_status.last_state,
                started_at=self.brute_status.started_at,
                stopped_reason=self.brute_status.stopped_reason,
            )
            return status, self.last_client_circuit, self.last_server_circuit, self.success_reason

    def last_tx_snapshot(self) -> tuple[int, str, int, bytes, int, int] | None:
        with self.lock:
            return self.last_injected_tx

    def recent_snapshots(
        self,
    ) -> tuple[
        list[tuple[int, str, int, bytes, int, int]],
        list[tuple[str, int, int, bytes, int, int]],
    ]:
        with self.lock:
            return list(self.recent_tx), list(self.recent_rx)


class CircuitScanner:
    def __init__(self, direction: str, state: SharedState, log: Log):
        self.direction = direction
        self.state = state
        self.log = log
        self.buf = bytearray()
        self.session_done = direction == "S->C"
        self.resync_bytes = 0

    def feed(self, chunk: bytes) -> None:
        self.buf.extend(chunk)
        while self.buf:
            try:
                used = self._consume_one()
            except Incomplete:
                self._trim_buffer()
                return
            except InvalidMessage:
                self._drop_one()
                continue
            if used <= 0:
                return
            del self.buf[:used]
        self._trim_buffer()

    def _trim_buffer(self) -> None:
        if len(self.buf) > 8192:
            del self.buf[:-128]

    def _drop_one(self) -> None:
        self.resync_bytes += 1
        del self.buf[:1]

    def _consume_one(self) -> int:
        if self.direction == "C->S":
            return self._consume_c2s_one()
        return self._consume_s2c_one()

    def _consume_c2s_one(self) -> int:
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
                    return length

        if len(data) < 2:
            raise Incomplete
        tag = bytes(data[:2])
        if tag == b"01":
            stage, used = parse_string(data, 2, max_len=64)
            if stage not in KNOWN_STAGE_NAMES:
                raise InvalidMessage(f"unexpected stage {stage!r}")
            length = 2 + used + 4
            if len(data) < length:
                raise Incomplete
            value = le32(data, 2 + used)
            self.state.record_client_circuit(stage, value)
            self.log.write(f"C->S circuit stage={stage} state=0x{value:08x} bytes={state_bytes_text(value)}")
            return length
        if tag == b"mv":
            return self._consume_move()
        if tag in {b"jp", b"rn", b"pv", b"s=", b"fr"}:
            return self._fixed(3)
        if tag == b"ee":
            return self._fixed(6)
        if tag in {b"\x00\x00", b"rs"}:
            return self._fixed(2)
        if tag in {b"#*", b"#>", b"tp", b"ky", b"q="}:
            _, used = parse_string(data, 2)
            return 2 + used
        if tag == b"ft":
            _, used1 = parse_string(data, 2)
            _, used2 = parse_string(data, 2 + used1)
            return 2 + used1 + used2
        if tag == b"*i":
            _, used = parse_string(data, 2)
            return self._fixed(2 + used + 12)
        raise InvalidMessage(f"unknown C->S tag {tag.hex()}")

    def _consume_s2c_one(self) -> int:
        data = self.buf
        if len(data) < 2:
            raise Incomplete
        tag = bytes(data[:2])
        if tag == b"01":
            return self._consume_circuit_output()
        if tag == b"cp":
            return self._consume_add_item()
        if tag == b"pu":
            return self._consume_picked_up()
        if tag == b"^d":
            return self._consume_complete_quest()
        if tag == b"q>":
            return self._consume_advance_quest()
        if tag == b"ev":
            return self._consume_display()
        if tag == b"\x00\x00":
            return 2
        raise InvalidMessage(f"unknown S->C tag {tag.hex()}")

    def _fixed(self, length: int) -> int:
        if len(self.buf) < length:
            raise Incomplete
        return length

    def _consume_move(self) -> int:
        if len(self.buf) < 22:
            raise Incomplete
        data = self.buf
        pos = (f32(data, 2), f32(data, 6), f32(data, 10))
        rot = (le16(data, 14), le16(data, 16), le16(data, 18))
        forward = struct.unpack_from("<b", data, 20)[0]
        strafe = struct.unpack_from("<b", data, 21)[0]
        self.state.record_client_move(pos, rot=rot, forward=forward, strafe=strafe)
        return 22

    def _consume_circuit_output(self) -> int:
        data = self.buf
        stage, used = parse_string(data, 2, max_len=64)
        if stage not in KNOWN_STAGE_NAMES:
            raise InvalidMessage(f"unexpected stage {stage!r}")
        off = 2 + used
        if len(data) < off + 6:
            raise Incomplete
        value = le32(data, off)
        node_count = le16(data, off + 4)
        if node_count > 4096:
            raise InvalidMessage(f"circuit output node count {node_count} is too large")
        output_len = packed_bool_bytes(node_count)
        length = off + 6 + output_len
        if len(data) < length:
            raise Incomplete
        output = bytes(data[off + 6 : length])
        self.state.record_server_circuit(stage, value, node_count, output)
        if self.state.trace is not None and self.state.trace_rx:
            self.state.trace.write(
                "RX",
                stage=stage,
                state=value,
                wire_hex=bytes(data[:length]).hex(),
                node_count=node_count,
                output_hex=output.hex(),
            )
        if self.state.should_log_circuit(stage):
            self.log.write(
                f"S->C circuit stage={stage} state=0x{value:08x} "
                f"nodes={node_count} output={output.hex()}"
            )
        known = self.state.known_open_state
        if stage == DEFAULT_STAGE and known is not None and value == known:
            detail = f"server echoed candidate state 0x{known:08x}"
            self.log.write(f"S->C evidence candidate_echo: {detail}")
            self.state.record_evidence_signal("candidate_echo", detail)
        if (
            stage == DEFAULT_STAGE
            and known is not None
            and value == known
            and self.state.stop_on_known_state
            and self.state.request_brute_stop(f"known candidate echoed by server: 0x{known:08x}")
        ):
            self.log.write(f"auto-stop brute: server echoed known open state 0x{known:08x}")
        return length

    def _consume_add_item(self) -> int:
        name, used = parse_string(self.buf, 2)
        length = 2 + used + 4
        if len(self.buf) < length:
            raise Incomplete
        count = le32(self.buf, 2 + used)
        if name == BLOCKY_FLAG_ITEM and count >= 1:
            self._record_evidence("flag_awarded", f"add_item name={name!r} count={count}")
        return length

    def _consume_picked_up(self) -> int:
        name, used = parse_string(self.buf, 2)
        if name == BLOCKY_CHEST_NAME:
            self._record_evidence("chest_opened", f"picked_up name={name!r}")
        return 2 + used

    def _consume_complete_quest(self) -> int:
        quest, used = parse_string(self.buf, 2)
        if is_blocky_quest(quest):
            self._record_evidence("quest_completed", f"complete_quest quest={quest!r}")
        return 2 + used

    def _consume_advance_quest(self) -> int:
        quest, used1 = parse_string(self.buf, 2)
        state, used2 = parse_string(self.buf, 2 + used1)
        if is_blocky_quest(quest):
            self._record_evidence(
                "quest_progress",
                f"advance_quest quest={quest!r} state={state!r}",
            )
        return 2 + used1 + used2

    def _consume_display(self) -> int:
        title, used1 = parse_string(self.buf, 2)
        message, used2 = parse_string(self.buf, 2 + used1)
        if is_blocky_completion_display(title, message):
            self._record_evidence(
                "quest_completed",
                f"display title={title!r} message={message!r}",
            )
        elif is_blocky_quest(title) or is_blocky_quest(message):
            self._record_evidence(
                "quest_progress",
                f"display title={title!r} message={message!r}",
            )
        return 2 + used1 + used2

    def _record_evidence(self, kind: str, detail: str) -> None:
        self.log.write(f"S->C evidence {kind}: {detail}")
        first_terminal = self.state.record_evidence_signal(kind, detail)
        if first_terminal and self.state.stop_on_success_signal:
            self.log.write(f"auto-stop brute: terminal {kind} signal observed")


class C2SControlFilter:
    def __init__(self, state: SharedState, log: Log, args: argparse.Namespace):
        self.state = state
        self.log = log
        self.args = args
        self.buf = bytearray()
        self.session_done = False
        self.scanner = CircuitScanner("C->S", state, log)
        self.controls = {
            "auto",
            "auto-all",
            "blast",
            "blast-all",
            "confirmed-all",
            "help",
            "status",
            "blockyfinal",
            "brute",
            "brute-window",
            "fast-window",
            "rate-window",
            "queue-all",
            "queue-window",
            "queue",
            "sample-random",
            "sample",
            "replay",
            "send",
            "send-bits",
            "send-layout",
            "mark-wrong",
            "mark",
            "wrong",
            "baseline-wrong",
            "stop",
            "quit",
            "exit",
        }

    def feed(self, chunk: bytes) -> bytes:
        self.buf.extend(chunk)
        out = bytearray()
        while self.buf:
            try:
                consumed, payload = self._consume_one()
            except Incomplete:
                self._trim_buffer()
                break
            except InvalidMessage as exc:
                # This parser exists only to intercept chat commands. If it loses
                # framing, preserve gameplay by falling back to transparent relay.
                self.log.write(f"C->S control parser disabled; transparent relay fallback: {exc}")
                self.state.c2s_parse_enabled = False
                out.extend(self.buf)
                self.buf.clear()
                return bytes(out)
            if payload:
                out.extend(payload)
            del self.buf[:consumed]
        return bytes(out)

    def flush_remaining(self) -> bytes:
        if not self.buf:
            return b""
        leftover = bytes(self.buf)
        self.buf.clear()
        return leftover

    def _trim_buffer(self) -> None:
        if len(self.buf) > 8192:
            # If parsing lost framing, forward old bytes rather than keeping unbounded state.
            del self.buf[:-128]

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
                    return length, bytes(data[:length])

        if len(data) < 2:
            raise Incomplete
        tag = bytes(data[:2])
        if tag == b"#*":
            text, used = parse_string(data, 2)
            length = 2 + used
            payload = bytes(data[:length])
            if self._maybe_control(text):
                return length, b""
            self.scanner.feed(payload)
            return length, payload
        length = self._message_length(tag, data)
        payload = bytes(data[:length])
        self.scanner.feed(payload)
        return length, payload

    def _message_length(self, tag: bytes, data: bytearray) -> int:
        if tag == b"01":
            stage, used = parse_string(data, 2, max_len=64)
            if stage not in KNOWN_STAGE_NAMES:
                raise InvalidMessage(f"unexpected stage {stage!r}")
            length = 2 + used + 4
            if len(data) < length:
                raise Incomplete
            return length
        if tag == b"mv":
            return self._fixed_len(22)
        if tag in {b"jp", b"rn", b"pv", b"s=", b"fr"}:
            return self._fixed_len(3)
        if tag == b"ee":
            return self._fixed_len(6)
        if tag in {b"\x00\x00", b"rs"}:
            return self._fixed_len(2)
        if tag in {b"#>", b"tp", b"ky", b"q="}:
            _, used = parse_string(data, 2)
            return 2 + used
        if tag == b"ft":
            _, used1 = parse_string(data, 2)
            _, used2 = parse_string(data, 2 + used1)
            return 2 + used1 + used2
        if tag == b"*i":
            _, used = parse_string(data, 2)
            return self._fixed_len(2 + used + 12)
        raise InvalidMessage(f"unknown C->S tag {tag.hex()}")

    def _fixed_len(self, length: int) -> int:
        if len(self.buf) < length:
            raise Incomplete
        return length

    def _maybe_control(self, text: str) -> bool:
        stripped = text.strip()
        if not stripped:
            return False
        try:
            parts = shlex.split(stripped)
        except ValueError:
            return False
        if not parts:
            return False
        first = parts[0].lower()
        if first not in self.controls:
            return False
        if first == "brute" and len(parts) >= 2 and parts[1].lower() != "force":
            return False
        self.log.write(f'chat control received: "{stripped}"')
        run_control_command(stripped, self.state, self.log, self.args)
        return True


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


def count_c2s_messages(chunk: bytes) -> int:
    data = bytearray(chunk)
    count = 0
    while data:
        try:
            used = c2s_message_length_for_count(data)
        except Incomplete:
            break
        except InvalidMessage:
            return max(1, count)
        if used <= 0:
            break
        del data[:used]
        count += 1
    return max(1, count)


def c2s_message_length_for_count(data: bytearray) -> int:
    if len(data) < 2:
        raise Incomplete
    tag = bytes(data[:2])
    if tag == b"01":
        stage, used = parse_string(data, 2, max_len=64)
        if stage not in KNOWN_STAGE_NAMES:
            raise InvalidMessage(f"unexpected stage {stage!r}")
        length = 2 + used + 4
        if len(data) < length:
            raise Incomplete
        return length
    if tag == b"mv":
        return c2s_fixed_length_for_count(data, 22)
    if tag in {b"jp", b"rn", b"pv", b"s=", b"fr"}:
        return c2s_fixed_length_for_count(data, 3)
    if tag == b"ee":
        return c2s_fixed_length_for_count(data, 6)
    if tag in {b"\x00\x00", b"rs"}:
        return c2s_fixed_length_for_count(data, 2)
    if tag in {b"#*", b"#>", b"tp", b"ky", b"q="}:
        _, used = parse_string(data, 2)
        return 2 + used
    if tag == b"ft":
        _, used1 = parse_string(data, 2)
        _, used2 = parse_string(data, 2 + used1)
        return 2 + used1 + used2
    if tag == b"*i":
        _, used = parse_string(data, 2)
        return c2s_fixed_length_for_count(data, 2 + used + 12)
    raise InvalidMessage(f"unknown C->S tag {tag.hex()}")


def c2s_fixed_length_for_count(data: bytearray, length: int) -> int:
    if len(data) < length:
        raise Incomplete
    return length


def shutdown_socket(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def configure_tcp_socket(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def send_one_queued_injection(
    remote: socket.socket,
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
) -> bool:
    queued_items = state.pop_pending_injection_batch(args.queue_batch_size)
    if not queued_items:
        return False
    remote.sendall(b"".join(item.payload for item in queued_items))
    first_attempt = state.brute_status.attempts + 1
    attempts = 0
    last_seq = 0
    for queued in queued_items:
        attempts = state.record_attempt(queued.state)
        last_seq = state.record_injected_tx(queued.stage, queued.state, queued.payload)
        if state.trace is not None and state.trace_sends:
            state.trace.write(
                "TX_QUEUED",
                seq=last_seq,
                stage=queued.stage,
                state=queued.state,
                wire_hex=queued.payload.hex(),
                note=f"client-paced attempt={attempts}",
            )
    last = queued_items[-1]
    if attempts <= 3 or (args.progress_every and attempts % args.progress_every == 0):
        pending, total_enqueued, total_sent = state.pending_snapshot()
        log.write(
            f"queue progress attempts={attempts} batch={len(queued_items)} "
            f"attempt_range={first_attempt}-{attempts} "
            f"last_state=0x{last.state:08x} last_seq={last_seq} "
            f"pending={pending} total_enqueued={total_enqueued} total_sent={total_sent}"
        )
    if state.pending_injection_count() == 0:
        state.finish_brute("queued window drained")
        log.write(f"queue-window drained attempts={attempts} last=0x{last.state:08x}")
    return True


def relay_c2s(
    client: socket.socket,
    remote: socket.socket,
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
) -> None:
    control_filter = C2SControlFilter(state, log, args)
    stop_reason = "C->S relay stopped"
    try:
        while not state.proxy_stop.is_set():
            chunk = client.recv(8192)
            if not chunk:
                log.write("C->S relay stopped: client closed connection")
                stop_reason = "client closed connection"
                break
            if state.trace is not None and state.raw_trace:
                state.trace.write("RAW_C2S", wire_hex=chunk.hex())
            if state.c2s_parse_enabled:
                try:
                    chunk = control_filter.feed(chunk)
                except Exception as exc:  # noqa: BLE001 - parser must not affect forwarding.
                    log.write(f"C->S control parser disabled after error: {exc}")
                    state.c2s_parse_enabled = False
            if not chunk:
                continue
            try:
                with state.send_lock:
                    for _ in range(count_c2s_messages(chunk)):
                        if not send_one_queued_injection(remote, state, log, args):
                            break
                    remote.sendall(chunk)
            except OSError as exc:
                log.write(f"C->S relay stopped: failed to send to this connection's remote: {exc}")
                stop_reason = f"C->S send failed: {exc}"
                break
    except OSError as exc:
        log.write(f"C->S relay stopped: {exc}")
        stop_reason = f"C->S recv failed: {exc}"
    finally:
        if state.c2s_parse_enabled and not state.proxy_stop.is_set():
            leftover = control_filter.flush_remaining()
            if leftover:
                try:
                    with state.send_lock:
                        remote.sendall(leftover)
                except OSError:
                    pass
        state.request_brute_stop(stop_reason)
        shutdown_socket(remote)
        shutdown_socket(client)


def relay_s2c(remote: socket.socket, client: socket.socket, state: SharedState, log: Log) -> None:
    scanner = CircuitScanner("S->C", state, log)
    stop_reason = "S->C relay stopped"
    try:
        while not state.proxy_stop.is_set():
            chunk = remote.recv(8192)
            if not chunk:
                log.write("S->C relay stopped: remote closed connection")
                stop_reason = "remote closed connection"
                break
            client.sendall(chunk)
            if state.trace is not None and state.raw_trace:
                state.trace.write("RAW_S2C", wire_hex=chunk.hex())
            if state.s2c_parse_enabled:
                try:
                    scanner.feed(chunk)
                except Exception as exc:  # noqa: BLE001 - parser must not affect forwarding.
                    log.write(f"S->C live parser disabled after error: {exc}")
                    state.s2c_parse_enabled = False
    except OSError as exc:
        log.write(f"S->C relay stopped: {exc}")
        stop_reason = f"S->C relay failed: {exc}"
    finally:
        state.request_brute_stop(stop_reason)
        shutdown_socket(client)
        shutdown_socket(remote)


def send_state(state: SharedState, log: Log, stage: str, value: int) -> bool:
    payload = stage_packet(stage, value)
    seq = state.begin_injected_tx(stage, value, payload)
    if not state.send_to_server(payload):
        state.finish_injected_tx(seq, "failed")
        if state.trace is not None and state.trace_sends:
            state.trace.write("TX_FAILED", seq=seq, stage=stage, state=value, wire_hex=payload.hex())
        log.write("inject failed: no active server connection")
        return False
    state.finish_injected_tx(seq, "sent")
    if state.trace is not None and state.trace_sends:
        state.trace.write("TX_MANUAL", seq=seq, stage=stage, state=value, wire_hex=payload.hex())
    log.write(
        f"inject C->S circuit stage={stage} state=0x{value:08x} "
        f"bytes={state_bytes_text(value)} bits={state_bits_text(value)} "
        f"layout_left_to_right={state_layout_text(value)}"
    )
    return True


def brute_values(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    values: Iterable[int],
    mode: str,
    delay: float,
    total: int | None,
    wait_for_rx: bool | None = None,
    rate_limit: float | None = None,
    wait_for_exact_state: bool = False,
) -> None:
    started = time.monotonic()
    reason = "completed"
    pending_timeouts = 0
    pace_seq_before = state.current_server_circuit_seq()
    pace_sent = 0
    should_wait_for_rx = args.wait_for_rx if wait_for_rx is None else wait_for_rx
    next_send_at = time.monotonic()
    send_interval = None if rate_limit is None else 1.0 / rate_limit
    try:
        known = state.known_open_state
        value_iter = iter(values)
        retry_value: int | None = None
        while True:
            if retry_value is None:
                try:
                    value = next(value_iter)
                except StopIteration:
                    break
            else:
                value = retry_value
                retry_value = None
            if state.proxy_stop.is_set() or state.brute_stop.is_set():
                reason = state.brute_status.stopped_reason or "stopped"
                break
            payload = stage_packet(stage, value)
            if pace_sent == 0:
                pace_seq_before = state.current_server_circuit_seq()
            send_seq_before = state.current_server_circuit_seq()
            if not state.send_to_server(payload):
                reason = state.brute_status.stopped_reason or "send failed"
                log.write("brute stopped: failed to send to remote")
                break
            attempts = state.record_attempt(value)
            tx_seq = state.record_injected_tx(stage, value, payload)
            pace_sent += 1
            if state.trace is not None and state.trace_sends:
                state.trace.write(
                    "TX",
                    seq=tx_seq,
                    stage=stage,
                    state=value,
                    wire_hex=payload.hex(),
                )
            if attempts <= 3 or (args.progress_every and attempts % args.progress_every == 0):
                if total is None:
                    log.write(f"brute progress mode={mode} attempts={attempts} state=0x{value:08x}")
                else:
                    pct = attempts * 100.0 / total
                    log.write(
                        f"brute progress mode={mode} attempts={attempts}/{total} "
                        f"({pct:.3f}%) state=0x{value:08x}"
                    )
            if known is not None and value == known and state.stop_on_known_state:
                reason = f"known candidate sent: 0x{known:08x}"
                state.request_brute_stop(reason)
                log.write(f"auto-stop brute: {reason}")
                break
            if wait_for_exact_state:
                wait_result, observed = state.wait_for_server_state(
                    stage=stage,
                    target_state=value,
                    after_seq=send_seq_before,
                    timeout=args.rx_timeout,
                )
                if wait_result == "state":
                    pending_timeouts = 0
                elif wait_result == "timeout":
                    pending_timeouts += 1
                    observed_text = "none"
                    if observed is not None:
                        observed_text = f"{observed[0]}:0x{observed[1]:08x}"
                    log.write(
                        f"brute wait warning: no exact {stage} echo for 0x{value:08x} "
                        f"within {args.rx_timeout:g}s "
                        f"({pending_timeouts}/{args.max_rx_misses} misses, last_s2c={observed_text}); "
                        "retrying same state"
                    )
                    if pending_timeouts >= args.max_rx_misses:
                        reason = (
                            f"exact server echo missing for 0x{value:08x} "
                            f"after {pending_timeouts} sends"
                        )
                        state.request_brute_stop(reason)
                        break
                    retry_value = value
                    continue
                else:
                    reason = state.brute_status.stopped_reason or "stopped"
                    break
            if should_wait_for_rx and pace_sent >= args.rx_pace_every:
                wait_result, observed = state.wait_for_server_circuit(
                    stage=stage,
                    after_seq=pace_seq_before,
                    timeout=args.rx_timeout,
                )
                if wait_result == "stage":
                    pending_timeouts = 0
                elif wait_result == "timeout":
                    pending_timeouts += 1
                    observed_text = "none"
                    if observed is not None:
                        observed_text = f"{observed[0]}:0x{observed[1]:08x}"
                    log.write(
                        f"brute wait warning: no {stage} response for 0x{value:08x} "
                        f"within {args.rx_timeout:g}s "
                        f"({pending_timeouts}/{args.max_rx_misses} misses, last_s2c={observed_text})"
                    )
                else:
                    reason = state.brute_status.stopped_reason or "stopped"
                    break
                if pending_timeouts >= args.max_rx_misses:
                    reason = f"server responses missing after {pending_timeouts} candidates"
                    state.request_brute_stop(reason)
                    break
                pace_sent = 0
            if args.burst_size and attempts % args.burst_size == 0 and args.burst_sleep > 0:
                log.write(
                    f"brute burst pause mode={mode} attempts={attempts} sleep={args.burst_sleep:g}s"
                )
                deadline = time.monotonic() + args.burst_sleep
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if state.proxy_stop.is_set() or state.brute_stop.is_set():
                        reason = state.brute_status.stopped_reason or "stopped"
                        break
                    time.sleep(min(0.05, remaining))
                if state.proxy_stop.is_set() or state.brute_stop.is_set():
                    reason = state.brute_status.stopped_reason or reason
                    break
            if send_interval is not None:
                next_send_at += send_interval
                while True:
                    remaining = next_send_at - time.monotonic()
                    if remaining <= 0:
                        break
                    if state.proxy_stop.is_set() or state.brute_stop.is_set():
                        reason = state.brute_status.stopped_reason or "stopped"
                        break
                    time.sleep(min(0.01, remaining))
                if state.proxy_stop.is_set() or state.brute_stop.is_set():
                    reason = state.brute_status.stopped_reason or reason
                    break
            elif delay:
                deadline = time.monotonic() + delay
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if state.proxy_stop.is_set() or state.brute_stop.is_set():
                        reason = state.brute_status.stopped_reason or "stopped"
                        break
                    time.sleep(min(0.01, remaining))
                if state.proxy_stop.is_set() or state.brute_stop.is_set():
                    reason = state.brute_status.stopped_reason or reason
                    break
    except Exception as exc:  # noqa: BLE001 - keep brute failures visible in the log.
        reason = f"exception: {exc!r}"
        log.write(f"brute error mode={mode}: {exc!r}")
    finally:
        elapsed = time.monotonic() - started
        status, _, _, _ = state.snapshot()
        state.finish_brute(reason)
        rate = status.attempts / elapsed if elapsed > 0 else 0.0
        last = "none" if status.last_state is None else f"0x{status.last_state:08x}"
        log.write(
            f"brute stopped mode={mode} reason={reason} attempts={status.attempts} "
            f"elapsed={elapsed:.1f}s rate={rate:.1f}/s last={last}"
        )


def start_range_brute(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    start: int,
    end: int,
    delay: float,
    wait_for_rx: bool | None = None,
    mode: str = "range",
    rate_limit: float | None = None,
) -> None:
    step = 1 if end >= start else -1
    total = abs(end - start) + 1
    values = range(start, end + step, step)
    thread = threading.Thread(
        target=brute_values,
        args=(state, log, args),
        kwargs={
            "stage": stage,
            "values": values,
            "mode": mode,
            "delay": delay,
            "total": total,
            "wait_for_rx": wait_for_rx,
            "rate_limit": rate_limit,
        },
        daemon=True,
    )
    if not state.start_brute(thread, mode=mode, stage=stage):
        log.write("brute ignored: another brute thread is already active")
        return
    log.write(
        f"brute start mode={mode} stage={stage} start=0x{start:08x} "
        f"end=0x{end:08x} delay={delay:g}s total={total} "
        f"wait_for_rx={args.wait_for_rx if wait_for_rx is None else wait_for_rx} "
        f"rate_limit={'none' if rate_limit is None else f'{rate_limit:g}/s'}"
    )
    thread.start()


def start_byte_brute(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    minimum: int,
    maximum: int,
    delay: float,
    start_state: int | None = None,
    limit: int | None = None,
    mode: str = "bytes",
    wait_for_rx: bool | None = None,
    rate_limit: float | None = None,
    wait_for_exact_state: bool = False,
    allow_large: bool = False,
) -> None:
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    byte_count = maximum - minimum + 1
    total_space = byte_count**4
    start_index = 0 if start_state is None else byte_brute_index(start_state, minimum, maximum)
    total = total_space - start_index
    if limit is not None:
        if limit <= 0:
            raise ValueError("limit must be positive")
        total = min(total, limit)
    end_index = start_index + total
    if (
        limit is None
        and total > args.max_online_brute_states
        and not args.allow_slow_online_brute
        and not allow_large
    ):
        estimated_seconds = total * delay if delay > 0 else None
        estimate = ""
        if estimated_seconds is not None:
            estimate = f" At delay={delay:g}s this is at least {estimated_seconds / 86400:.1f} days."
        log.write(
            f"brute refused: {total} states is too large for online brute force."
            f"{estimate} Use fast-window for high-speed chunks, mark the trace when the door opens, "
            "or restart the proxy with --allow-slow-online-brute if you intentionally want an uninterrupted full scan."
        )
        return

    def values() -> Iterable[int]:
        # Enumerate transmitted bytes b0,b1,b2,b3. b0 is the low byte on the wire.
        for index in range(start_index, end_index):
            yield state_from_byte_brute_index(index, minimum, maximum)

    thread = threading.Thread(
        target=brute_values,
        args=(state, log, args),
        kwargs={
            "stage": stage,
            "values": values(),
            "mode": mode,
            "delay": delay,
            "total": total,
            "wait_for_rx": wait_for_rx,
            "rate_limit": rate_limit,
            "wait_for_exact_state": wait_for_exact_state,
        },
        daemon=True,
    )
    if not state.start_brute(thread, mode=mode, stage=stage):
        log.write("brute ignored: another brute thread is already active")
        return
    log.write(
        f"brute start mode={mode} stage={stage} min=0x{minimum:02x} max=0x{maximum:02x} "
        f"delay={delay:g}s start_index={start_index} end_index={end_index} "
        f"total_remaining={total} total_space={total_space} "
        f"start_state={'0x%08x' % start_state if start_state is not None else '0x%08x' % state_from_byte_brute_index(0, minimum, maximum)} "
        f"wait_for_rx={args.wait_for_rx if wait_for_rx is None else wait_for_rx} "
        f"rate_limit={'none' if rate_limit is None else f'{rate_limit:g}/s'} "
        f"exact_echo={wait_for_exact_state}"
    )
    thread.start()


def brute_byte_blast(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    minimum: int,
    maximum: int,
    start_index: int,
    end_index: int,
    total: int,
    total_space: int,
    delay: float,
    batch_size: int,
) -> None:
    started = time.monotonic()
    reason = "completed"
    index = start_index
    last_value = state_from_byte_brute_index(start_index, minimum, maximum)
    try:
        while index < end_index:
            if state.proxy_stop.is_set() or state.brute_stop.is_set():
                reason = state.brute_status.stopped_reason or "stopped"
                break
            remote = state.get_remote()
            if remote is None:
                reason = state.brute_status.stopped_reason or "no active server connection"
                log.write("blast stopped: no active server connection")
                break

            take = min(batch_size, end_index - index)
            items: list[tuple[int, bytes]] = []
            payloads = bytearray()
            for current_index in range(index, index + take):
                value = state_from_byte_brute_index(current_index, minimum, maximum)
                payload = stage_packet(stage, value)
                items.append((value, payload))
                payloads.extend(payload)
            last_value = items[-1][0]

            try:
                with state.send_lock:
                    remote.sendall(payloads)
            except OSError as exc:
                reason = state.brute_status.stopped_reason or f"send failed: {exc}"
                log.write(f"blast stopped: failed to send to remote: {exc}")
                break

            first_attempt, attempts, first_seq = state.record_injected_tx_batch(stage, items)
            if state.trace is not None and state.trace_sends:
                for offset, (value, payload) in enumerate(items):
                    state.trace.write(
                        "TX_BLAST",
                        seq=first_seq + offset,
                        stage=stage,
                        state=value,
                        wire_hex=payload.hex(),
                        note=f"blast attempt={first_attempt + offset}",
                    )

            if attempts <= batch_size or (args.progress_every and attempts % args.progress_every < take):
                pct = attempts * 100.0 / total
                log.write(
                    f"blast progress attempts={attempts}/{total} ({pct:.3f}%) "
                    f"state=0x{last_value:08x} batch={take}"
                )

            index += take
            if delay:
                deadline = time.monotonic() + delay
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if state.proxy_stop.is_set() or state.brute_stop.is_set():
                        reason = state.brute_status.stopped_reason or "stopped"
                        break
                    time.sleep(min(0.01, remaining))
                if state.proxy_stop.is_set() or state.brute_stop.is_set():
                    reason = state.brute_status.stopped_reason or reason
                    break
    except Exception as exc:  # noqa: BLE001 - keep brute failures visible in the log.
        reason = f"exception: {exc!r}"
        log.write(f"blast error: {exc!r}")
    finally:
        elapsed = time.monotonic() - started
        status, _, _, _ = state.snapshot()
        state.finish_brute(reason)
        rate = status.attempts / elapsed if elapsed > 0 else 0.0
        last = "none" if status.last_state is None else f"0x{status.last_state:08x}"
        log.write(
            f"blast stopped reason={reason} attempts={status.attempts} "
            f"elapsed={elapsed:.1f}s rate={rate:.1f}/s last={last}"
        )


def start_byte_blast(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    minimum: int,
    maximum: int,
    delay: float,
    start_state: int | None = None,
    batch_size: int | None = None,
) -> None:
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    byte_count = maximum - minimum + 1
    total_space = byte_count**4
    start_index = 0 if start_state is None else byte_brute_index(start_state, minimum, maximum)
    if start_index >= total_space:
        raise ValueError("START_STATE is past the end of the selected byte range")
    total = total_space - start_index
    end_index = total_space
    first = state_from_byte_brute_index(start_index, minimum, maximum)
    last = state_from_byte_brute_index(total_space - 1, minimum, maximum)
    batch = args.blast_batch_size if batch_size is None else batch_size
    if batch <= 0:
        raise ValueError("BATCH_SIZE must be positive")
    thread = threading.Thread(
        target=brute_byte_blast,
        args=(state, log, args),
        kwargs={
            "stage": stage,
            "minimum": minimum,
            "maximum": maximum,
            "start_index": start_index,
            "end_index": end_index,
            "total": total,
            "total_space": total_space,
            "delay": delay,
            "batch_size": batch,
        },
        daemon=True,
    )
    if not state.start_brute(thread, mode="blast-all", stage=stage):
        log.write("blast ignored: another brute thread or pending queue is already active")
        return
    log.write(
        f"blast start stage={stage} min=0x{minimum:02x} max=0x{maximum:02x} "
        f"start_index={start_index} remaining={total} total_space={total_space} "
        f"first=0x{first:08x} last=0x{last:08x} batch={batch} delay={delay:g}s "
        f"trace_sends={state.trace_sends}"
    )
    thread.start()


def queue_byte_window(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    minimum: int,
    maximum: int,
    start_state: int,
    limit: int,
) -> None:
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    if limit <= 0:
        raise ValueError("COUNT must be positive")
    byte_count = maximum - minimum + 1
    total_space = byte_count**4
    start_index = byte_brute_index(start_state, minimum, maximum)
    total = min(limit, total_space - start_index)
    if total <= 0:
        raise ValueError("START_STATE is past the end of the selected byte range")
    if not state.start_queued_brute(mode="queue-window", stage=stage):
        log.write("queue-window ignored: brute thread or pending queue is already active")
        return

    def items() -> Iterable[PendingInjection]:
        for index in range(start_index, start_index + total):
            value = state_from_byte_brute_index(index, minimum, maximum)
            yield PendingInjection(stage=stage, state=value, payload=stage_packet(stage, value))

    enqueued = state.enqueue_injections(items())
    first = state_from_byte_brute_index(start_index, minimum, maximum)
    last = state_from_byte_brute_index(start_index + enqueued - 1, minimum, maximum)
    log.write(
        f"queue-window enqueued stage={stage} min=0x{minimum:02x} max=0x{maximum:02x} "
        f"start_index={start_index} count={enqueued} total_space={total_space} "
        f"first=0x{first:08x} last=0x{last:08x} "
        f"mode=client-paced batch={args.queue_batch_size} candidates before each natural C->S chunk"
    )


def queue_all_bytes(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    minimum: int,
    maximum: int,
    start_state: int | None = None,
) -> None:
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    byte_count = maximum - minimum + 1
    total_space = byte_count**4
    start_index = 0 if start_state is None else byte_brute_index(start_state, minimum, maximum)
    if start_index >= total_space:
        raise ValueError("START_STATE is past the end of the selected byte range")
    if not state.start_lazy_byte_queue(
        stage=stage,
        minimum=minimum,
        maximum=maximum,
        start_index=start_index,
        end_index=total_space,
        total_space=total_space,
    ):
        log.write("queue-all ignored: brute thread or pending queue is already active")
        return
    first = state_from_byte_brute_index(start_index, minimum, maximum)
    last = state_from_byte_brute_index(total_space - 1, minimum, maximum)
    remaining = total_space - start_index
    log.write(
        f"queue-all armed stage={stage} min=0x{minimum:02x} max=0x{maximum:02x} "
        f"start_index={start_index} remaining={remaining} total_space={total_space} "
        f"first=0x{first:08x} last=0x{last:08x} "
        f"mode=lazy client-paced batch={args.queue_batch_size} candidates before each natural C->S chunk"
    )


def start_bitmask_brute(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    fixed_on: int,
    variable_bits: list[int],
    delay: float,
    mode: str,
    wait_for_rx: bool | None = None,
    rate_limit: float | None = None,
) -> None:
    variable_bits = list(dict.fromkeys(variable_bits))
    total = 1 << len(variable_bits)

    def values() -> Iterable[int]:
        for mask in range(total):
            value = fixed_on
            for index, bit in enumerate(variable_bits):
                if mask & (1 << index):
                    value |= 1 << bit
                else:
                    value &= ~(1 << bit)
            yield value

    thread = threading.Thread(
        target=brute_values,
        args=(state, log, args),
        kwargs={
            "stage": stage,
            "values": values(),
            "mode": mode,
            "delay": delay,
            "total": total,
            "wait_for_rx": wait_for_rx,
            "rate_limit": rate_limit,
        },
        daemon=True,
    )
    if not state.start_brute(thread, mode=mode, stage=stage):
        log.write("brute ignored: another brute thread is already active")
        return
    log.write(
        f"brute start mode={mode} stage={stage} fixed=0x{fixed_on:08x} "
        f"fixed_bits={state_bits_text(fixed_on)} variable_bits={','.join(map(str, variable_bits)) or 'none'} "
        f"delay={delay:g}s total={total} wait_for_rx={args.wait_for_rx if wait_for_rx is None else wait_for_rx} "
        f"rate_limit={'none' if rate_limit is None else f'{rate_limit:g}/s'}"
    )
    thread.start()


def random_u32_values(count: int, seed: int) -> Iterable[int]:
    rng = random.Random(seed)
    for _ in range(count):
        yield rng.getrandbits(32)


def start_random_sample(
    state: SharedState,
    log: Log,
    args: argparse.Namespace,
    *,
    stage: str,
    count: int,
    rate_limit: float,
    seed: int,
) -> None:
    if count <= 0:
        raise ValueError("COUNT must be positive")
    if rate_limit <= 0:
        raise ValueError("RATE_PER_SEC must be > 0")
    thread = threading.Thread(
        target=brute_values,
        args=(state, log, args),
        kwargs={
            "stage": stage,
            "values": random_u32_values(count, seed),
            "mode": "sample-random",
            "delay": 0.0,
            "total": count,
            "wait_for_rx": False,
            "rate_limit": rate_limit,
            "wait_for_exact_state": True,
        },
        daemon=True,
    )
    if not state.start_brute(thread, mode="sample-random", stage=stage):
        log.write("sample-random ignored: another brute thread or pending queue is already active")
        return
    log.write(
        f"sample-random start stage={stage} count={count} rate_limit={rate_limit:g}/s "
        f"seed=0x{seed:08x} exact_echo=True"
    )
    if state.trace is not None:
        state.trace.meta(
            "sample-random-start",
            stage=stage,
            count=count,
            rate_limit=rate_limit,
            seed=f"0x{seed:08x}",
        )
    thread.start()


def control_help(log: Log) -> None:
    log.write(
        "commands: help | status | brute force [START_STATE] | confirmed-all [DELAY] [START_STATE] | "
        "auto-all [DELAY] [START_STATE] | "
        "auto all [DELAY] [START_STATE] | blast-all BATCH_SIZE [START_STATE] | blockyfinal [START_STATE] | "
        "brute force stop | brute force status | "
        "sample-random COUNT [RATE_PER_SEC] [SEED] | "
        "brute-window MIN MAX START_STATE COUNT [DELAY] | fast-window MIN MAX START_STATE COUNT [DELAY] | "
        "rate-window MIN MAX START_STATE COUNT RATE_PER_SEC | "
        "queue-all [START_STATE] | queue-window MIN MAX START_STATE COUNT | queue status | queue clear | "
        "send STATE | replay STATE | send-bits BITS | send-layout LAYOUT | "
        "wait-move-near X Y Z RADIUS TIMEOUT | mark [NOTE] | mark-wrong [NOTE] | stop | quit"
    )
    log.write(
        "examples: brute force ; brute force 0x60606060 ; "
        "auto-all 0.02 0x60606060 (unsafe stress test) ; "
        "blast-all 5000 0x60606060 (unsafe stress test) ; "
        "sample-random 2048 50 0x626c6f78 ; "
        "queue-all ; queue-all 0x60606060 ; queue-window 0x60 0xff 0x60606060 50000 ; "
        "fast-window 0x60 0xff 0x60606060 50000 0.000001 ; "
        "rate-window 0x60 0xff 0x60606060 50000 300 ; "
        "replay 0x698fabfa (native Z3 candidate) ; brute-window 0x60 0xff 0x698fab60 512 0.05 ; "
        "wait-move-near -1505 22390 2420 1500 10 ; brute force stop ; brute force status"
    )
    log.write(
        "note: brute force/blockyfinal now follow Jai's queue model: candidates are injected in batches "
        "before natural C->S packets. confirmed-all is only a diagnostic exact-echo mode."
    )


def run_control_command(line: str, state: SharedState, log: Log, args: argparse.Namespace) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return True
    try:
        parts = shlex.split(stripped)
    except ValueError as exc:
        log.write(f"bad command {stripped!r}: {exc}")
        return True
    lowered_parts = [part.lower() for part in parts]
    if lowered_parts[:2] == ["auto", "all"]:
        parts = ["auto-all", *parts[2:]]
    elif lowered_parts[:2] == ["blast", "all"]:
        parts = ["blast-all", *parts[2:]]
    elif lowered_parts[0] == "blockyfinal":
        tail = parts[1:]
        if len(tail) == 0:
            parts = ["queue-all"]
        elif len(tail) == 1:
            if looks_like_delay_token(tail[0]):
                log.write(f"blockyfinal compatibility: ignoring delay {tail[0]!r}; queue mode is client-paced")
                parts = ["queue-all"]
            else:
                parts = ["queue-all", tail[0]]
        elif len(tail) == 2:
            log.write(f"blockyfinal compatibility: ignoring delay {tail[0]!r}; queue mode is client-paced")
            parts = ["queue-all", tail[1]]
        else:
            log.write('usage: "blockyfinal [START_STATE]"')
            return True
    elif lowered_parts[:2] == ["brute", "force"]:
        if len(lowered_parts) >= 3 and lowered_parts[2] in {"stop", "status", "start"}:
            action = lowered_parts[2]
            tail = parts[3:]
        else:
            action = "start"
            tail = parts[2:]
        if action == "start":
            if len(tail) == 0:
                parts = ["queue-all"]
            elif len(tail) == 1:
                if looks_like_delay_token(tail[0]):
                    log.write(f"brute force compatibility: ignoring delay {tail[0]!r}; queue mode is client-paced")
                    parts = ["queue-all"]
                else:
                    parts = ["queue-all", tail[0]]
            elif len(tail) == 2:
                log.write(f"brute force compatibility: ignoring delay {tail[0]!r}; queue mode is client-paced")
                parts = ["queue-all", tail[1]]
            else:
                log.write('usage: "brute force [START_STATE]"')
                return True
        elif action == "stop":
            parts = ["stop"]
        elif action == "status":
            parts = ["status"]
        else:
            log.write(f"unknown brute force action: {parts[2]}")
            log.write('supported: "brute force [START_STATE]", "brute force stop", "brute force status"')
            return True
    op = parts[0].lower()
    try:
        if op == "help":
            control_help(log)
        elif args.raw_only and op in {
            "send",
            "replay",
            "send-bits",
            "send-layout",
            "send-right-range",
            "send-left-range",
            "send-bytes",
            "known",
            "brute",
            "brute-bits",
            "brute-bytes",
            "brute-window",
            "fast-window",
            "rate-window",
            "confirmed-all",
            "auto-all",
            "auto",
            "blast-all",
            "blast",
            "queue-all",
            "queue-window",
            "queue",
            "sample-random",
            "sample",
        }:
            log.write(f"{op} ignored: proxy is running in --raw-only capture mode")
        elif op == "status":
            status, client_msg, server_msg, success = state.snapshot()
            pending, total_enqueued, total_sent = state.pending_snapshot()
            move_msg = state.client_move_snapshot()
            elapsed = 0.0 if status.started_at is None else time.monotonic() - status.started_at
            last = "none" if status.last_state is None else f"0x{status.last_state:08x}"
            client_text = "none" if client_msg is None else f"{client_msg[0]}:0x{client_msg[1]:08x}"
            move_text = "none" if move_msg is None else f"#{move_msg[0]} pos={fmt_pos(move_msg[1])}"
            if server_msg is None:
                server_text = "none"
            else:
                server_text = (
                    f"{server_msg[0]}:0x{server_msg[1]:08x} "
                    f"nodes={server_msg[2]} output={server_msg[3].hex()}"
                )
            log.write(
                f"status connected={state.get_remote() is not None} brute_active={status.active} "
                f"mode={status.mode} attempts={status.attempts} elapsed={elapsed:.1f}s "
                f"queue_pending={pending} queue_enqueued={total_enqueued} queue_sent={total_sent} "
                f"last={last} reason={status.stopped_reason!r} success={success!r} "
                f"last_c2s={client_text} last_mv={move_text} last_s2c={server_text}"
            )
        elif op in {"send", "replay"} and len(parts) in {2, 3}:
            value = parse_int(parts[1])
            stage = parts[2] if len(parts) == 3 else args.stage
            send_state(state, log, stage, value)
        elif op == "send-bits" and len(parts) in {2, 3}:
            value = state_from_bits(parse_bit_list(parts[1]))
            stage = parts[2] if len(parts) == 3 else args.stage
            send_state(state, log, stage, value)
        elif op == "send-layout" and len(parts) in {2, 3}:
            value = state_from_layout(parts[1])
            stage = parts[2] if len(parts) == 3 else args.stage
            send_state(state, log, stage, value)
        elif op == "send-right-range" and len(parts) in {3, 4}:
            first = parse_int(parts[1], max_value=31)
            last = parse_int(parts[2], max_value=31)
            lo, hi = sorted((first, last))
            value = state_from_bits(range(lo, hi + 1))
            stage = parts[3] if len(parts) == 4 else args.stage
            send_state(state, log, stage, value)
        elif op == "send-left-range" and len(parts) in {3, 4}:
            first = parse_int(parts[1], max_value=31)
            last = parse_int(parts[2], max_value=31)
            lo, hi = sorted((first, last))
            value = state_from_bits(31 - index for index in range(lo, hi + 1))
            stage = parts[3] if len(parts) == 4 else args.stage
            send_state(state, log, stage, value)
        elif op == "send-bytes" and len(parts) in {5, 6}:
            values = [parse_int(piece, max_value=0xFF) for piece in parts[1:5]]
            stage = parts[5] if len(parts) == 6 else args.stage
            send_state(state, log, stage, state_from_bytes(values))
        elif op == "wait-move-near" and len(parts) == 6:
            target = (float(parts[1]), float(parts[2]), float(parts[3]))
            radius = float(parts[4])
            timeout = float(parts[5])
            if radius < 0:
                raise ValueError("RADIUS must be >= 0")
            if timeout < 0:
                raise ValueError("TIMEOUT must be >= 0")
            # Include the most recent movement in case the DLL teleport already
            # triggered a normal C->S mv before this control command arrived.
            after_seq = max(0, state.current_client_move_seq() - 1)
            log.write(
                f"wait-move-near start target={fmt_pos(target)} radius={radius:.1f} "
                f"timeout={timeout:g}s after_seq={after_seq}"
            )
            result, observed, dist = state.wait_for_client_move_near(
                target=target,
                radius=radius,
                after_seq=after_seq,
                timeout=timeout,
            )
            if observed is None:
                observed_text = "none"
            else:
                observed_text = f"#{observed[0]} pos={fmt_pos(observed[1])}"
            dist_text = "none" if dist is None else f"{dist:.1f}"
            log.write(
                f"wait-move-near result={result} target={fmt_pos(target)} radius={radius:.1f} "
                f"observed={observed_text} distance={dist_text}"
            )
        elif op in {"mark-wrong", "wrong", "baseline-wrong"}:
            note = stripped[len(parts[0]) :].strip()
            marked = state.mark_last_wrong_output(note)
            if marked is None:
                log.write("mark-wrong ignored: no S->C circuit output has been observed yet")
            else:
                stage, value, node_count, output = marked
                log.write(
                    f"marked wrong baseline stage={stage} state=0x{value:08x} "
                    f"nodes={node_count} output={output.hex()} note={note!r}"
                )
        elif op == "mark":
            note = stripped[len(parts[0]) :].strip()
            last_tx = state.last_tx_snapshot()
            recent_tx, recent_rx = state.recent_snapshots()
            if last_tx is None:
                log.write(f"mark note={note!r} last_tx=none")
                if state.trace is not None:
                    state.trace.meta("mark", note=note)
            else:
                seq, stage, value, payload, wall_ns, mono_ns = last_tx
                log.write(
                    f"mark note={note!r} last_tx_seq={seq} stage={stage} "
                    f"state=0x{value:08x} bytes={state_bytes_text(value)} "
                    f"layout_left_to_right={state_layout_text(value)}"
                )
                if state.trace is not None:
                    state.trace.meta(
                        "mark",
                        note=note,
                        last_tx_seq=seq,
                        last_tx_stage=stage,
                        last_tx_state=f"0x{value:08x}",
                        last_tx_wire=payload.hex(),
                        last_tx_wall_ns=wall_ns,
                        last_tx_mono_ns=mono_ns,
                    )
                    for tx_seq, tx_stage, tx_value, tx_payload, tx_wall_ns, tx_mono_ns in recent_tx:
                        state.trace.write(
                            "MARK_TX",
                            seq=tx_seq,
                            stage=tx_stage,
                            state=tx_value,
                            wire_hex=tx_payload.hex(),
                            note=json.dumps(
                                {
                                    "mark": note,
                                    "tx_wall_ns": tx_wall_ns,
                                    "tx_mono_ns": tx_mono_ns,
                                },
                                sort_keys=True,
                                separators=(",", ":"),
                            ),
                        )
                    for rx_stage, rx_value, rx_node_count, rx_output, rx_wall_ns, rx_mono_ns in recent_rx:
                        state.trace.write(
                            "MARK_RX",
                            stage=rx_stage,
                            state=rx_value,
                            node_count=rx_node_count,
                            output_hex=rx_output.hex(),
                            note=json.dumps(
                                {
                                    "mark": note,
                                    "rx_wall_ns": rx_wall_ns,
                                    "rx_mono_ns": rx_mono_ns,
                                },
                                sort_keys=True,
                                separators=(",", ":"),
                            ),
                        )
                    state.trace.fp.flush()
                log.write(
                    f"mark dumped recent windows tx={len(recent_tx)} rx={len(recent_rx)} "
                    f"note={note!r}"
                )
        elif op == "known" and len(parts) in {1, 2}:
            if state.known_open_state is None:
                log.write("known ignored: --known-open-state was set to none")
            else:
                stage = parts[1] if len(parts) == 2 else args.stage
                send_state(state, log, stage, state.known_open_state)
        elif op == "brute" and len(parts) in {3, 4, 5}:
            start = parse_int(parts[1])
            end = parse_int(parts[2])
            delay = parse_delay(parts[3] if len(parts) >= 4 else None, args.delay)
            stage = parts[4] if len(parts) >= 5 else args.stage
            start_range_brute(state, log, args, stage=stage, start=start, end=end, delay=delay)
        elif op == "brute-bits" and len(parts) in {2, 3, 4}:
            variable_bits = parse_bit_list(parts[1])
            delay = parse_delay(parts[2] if len(parts) >= 3 else None, args.delay)
            stage = parts[3] if len(parts) == 4 else args.stage
            start_bitmask_brute(
                state,
                log,
                args,
                stage=stage,
                fixed_on=0,
                variable_bits=variable_bits,
                delay=delay,
                mode="bits",
            )
        elif op == "brute-bytes" and len(parts) in {3, 4, 5, 6}:
            minimum = parse_int(parts[1], max_value=0xFF)
            maximum = parse_int(parts[2], max_value=0xFF)
            delay = parse_delay(parts[3] if len(parts) >= 4 else None, args.delay)
            stage = parts[4] if len(parts) >= 5 else args.stage
            start_state = parse_int(parts[5]) if len(parts) == 6 else None
            start_byte_brute(
                state,
                log,
                args,
                stage=stage,
                minimum=minimum,
                maximum=maximum,
                delay=delay,
                start_state=start_state,
            )
        elif op == "auto-all" and len(parts) in {1, 2, 3}:
            delay = parse_delay(parts[1] if len(parts) >= 2 else None, args.auto_delay)
            start_state = parse_int(parts[2]) if len(parts) == 3 else None
            start_byte_brute(
                state,
                log,
                args,
                stage=args.stage,
                minimum=0x60,
                maximum=0xFF,
                delay=delay,
                start_state=start_state,
                mode="auto-all",
                wait_for_rx=False,
                allow_large=True,
            )
        elif op == "blast-all" and len(parts) in {1, 2, 3}:
            batch_size = parse_int(parts[1], max_value=10_000_000) if len(parts) >= 2 else None
            start_state = parse_int(parts[2]) if len(parts) == 3 else None
            start_byte_blast(
                state,
                log,
                args,
                stage=args.stage,
                minimum=0x60,
                maximum=0xFF,
                delay=args.blast_delay,
                start_state=start_state,
                batch_size=batch_size,
            )
        elif op in {"brute-window", "fast-window"} and len(parts) in {5, 6}:
            minimum = parse_int(parts[1], max_value=0xFF)
            maximum = parse_int(parts[2], max_value=0xFF)
            start_state = parse_int(parts[3])
            count = parse_int(parts[4])
            delay = parse_delay(parts[5] if len(parts) >= 6 else None, args.delay)
            fast = op == "fast-window"
            start_byte_brute(
                state,
                log,
                args,
                stage=args.stage,
                minimum=minimum,
                maximum=maximum,
                delay=delay,
                start_state=start_state,
                limit=count,
                mode="fast-window" if fast else "byte-window",
                wait_for_rx=False if fast else None,
            )
        elif op == "rate-window" and len(parts) == 6:
            minimum = parse_int(parts[1], max_value=0xFF)
            maximum = parse_int(parts[2], max_value=0xFF)
            start_state = parse_int(parts[3])
            count = parse_int(parts[4])
            rate_limit = float(parts[5])
            if rate_limit <= 0:
                raise ValueError("RATE_PER_SEC must be > 0")
            start_byte_brute(
                state,
                log,
                args,
                stage=args.stage,
                minimum=minimum,
                maximum=maximum,
                delay=0.0,
                start_state=start_state,
                limit=count,
                mode="rate-window",
                wait_for_rx=False,
                rate_limit=rate_limit,
                wait_for_exact_state=True,
            )
        elif op == "confirmed-all" and len(parts) in {1, 2, 3}:
            delay = parse_delay(parts[1] if len(parts) >= 2 else None, 0.0)
            start_state = parse_int(parts[2]) if len(parts) == 3 else None
            start_byte_brute(
                state,
                log,
                args,
                stage=args.stage,
                minimum=0x60,
                maximum=0xFF,
                delay=delay,
                start_state=start_state,
                mode="confirmed-all",
                wait_for_rx=False,
                wait_for_exact_state=True,
                allow_large=True,
            )
        elif op in {"sample-random", "sample"} and len(parts) in {2, 3, 4}:
            count = parse_int(parts[1], max_value=10_000_000)
            rate_limit = float(parts[2]) if len(parts) >= 3 else 50.0
            seed = parse_int(parts[3]) if len(parts) == 4 else int(time.time_ns() & 0xFFFFFFFF)
            start_random_sample(
                state,
                log,
                args,
                stage=args.stage,
                count=count,
                rate_limit=rate_limit,
                seed=seed,
            )
        elif op == "queue-window" and len(parts) == 5:
            minimum = parse_int(parts[1], max_value=0xFF)
            maximum = parse_int(parts[2], max_value=0xFF)
            start_state = parse_int(parts[3])
            count = parse_int(parts[4])
            queue_byte_window(
                state,
                log,
                args,
                stage=args.stage,
                minimum=minimum,
                maximum=maximum,
                start_state=start_state,
                limit=count,
            )
        elif op == "queue-all" and len(parts) in {1, 2}:
            start_state = parse_int(parts[1]) if len(parts) == 2 else None
            queue_all_bytes(
                state,
                log,
                args,
                stage=args.stage,
                minimum=0x60,
                maximum=0xFF,
                start_state=start_state,
            )
        elif op == "queue" and len(parts) in {1, 2}:
            action = parts[1].lower() if len(parts) == 2 else "status"
            pending, total_enqueued, total_sent = state.pending_snapshot()
            if action == "status":
                log.write(
                    f"queue status pending={pending} total_enqueued={total_enqueued} "
                    f"total_sent={total_sent}"
                )
            elif action in {"clear", "stop"}:
                cleared = state.clear_pending_injections()
                state.finish_brute(f"queue {action}")
                log.write(
                    f"queue {action}: cleared={cleared} total_enqueued={total_enqueued} "
                    f"total_sent={total_sent}"
                )
            else:
                log.write('usage: "queue status" or "queue clear"')
        elif op == "stop" and len(parts) == 1:
            cleared = state.clear_pending_injections()
            if state.request_brute_stop("manual stop"):
                log.write(f"manual stop requested for brute thread; cleared_queue={cleared}")
            else:
                log.write(f"manual stop requested; brute was already stopped; cleared_queue={cleared}")
        elif op in {"quit", "exit"} and len(parts) == 1:
            log.write("proxy quit requested")
            state.request_brute_stop("proxy quit")
            state.proxy_stop.set()
            remote = state.get_remote()
            if remote is not None:
                shutdown_socket(remote)
            return False
        else:
            log.write(f"unknown command: {stripped}")
            control_help(log)
    except ValueError as exc:
        log.write(f"bad command {stripped!r}: {exc}")
    return True


def control_loop(state: SharedState, log: Log, args: argparse.Namespace) -> None:
    control_help(log)
    for line in sys.stdin:
        if not run_control_command(line, state, log, args):
            return


def handle_client(client: socket.socket, addr: tuple[str, int], args: argparse.Namespace, state: SharedState, log: Log) -> None:
    active = state.begin_connection()
    if args.single_connection and active > 1:
        log.write(f"rejecting extra client {addr[0]}:{addr[1]} active_connections={active}")
        state.end_connection()
        shutdown_socket(client)
        return
    log.write(f"accepted client {addr[0]}:{addr[1]}")
    try:
        remote = socket.create_connection((args.remote_host, args.remote_port), timeout=args.connect_timeout)
    except OSError as exc:
        log.write(f"failed to connect remote {args.remote_host}:{args.remote_port}: {exc}")
        state.end_connection()
        shutdown_socket(client)
        return

    configure_tcp_socket(client)
    configure_tcp_socket(remote)
    remote.settimeout(None)
    state.set_remote(remote)
    log.write(f"connected remote {args.remote_host}:{args.remote_port}")
    threads = [
        threading.Thread(target=relay_c2s, args=(client, remote, state, log, args), daemon=True),
        threading.Thread(target=relay_s2c, args=(remote, client, state, log), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    state.set_remote(None)
    state.request_brute_stop("connection closed")
    state.end_connection()
    log.write(f"connection closed {addr[0]}:{addr[1]}")


def parse_known_state(value: str) -> int | None:
    lowered = value.strip().lower()
    if lowered in {"none", "off", "disable", "disabled"}:
        return None
    return parse_int(value)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--remote-host", default=DEFAULT_REMOTE_HOST)
    parser.add_argument("--remote-port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--connect-timeout", type=float, default=10.0)
    parser.add_argument("--stage", default=DEFAULT_STAGE)
    parser.add_argument("--delay", type=float, default=0.05, help="Default delay between brute packets.")
    parser.add_argument(
        "--auto-delay",
        type=float,
        default=0.02,
        help="Default delay for the unsafe auto-all one-packet autonomous scan.",
    )
    parser.add_argument(
        "--no-wait-for-rx",
        dest="wait_for_rx",
        action="store_false",
        help="Do not pace brute force by waiting for FinalStage server responses.",
    )
    parser.set_defaults(wait_for_rx=True)
    parser.add_argument(
        "--rx-timeout",
        type=float,
        default=2.0,
        help="Maximum time to wait for a FinalStage server response before counting a miss.",
    )
    parser.add_argument(
        "--rx-pace-every",
        type=int,
        default=16,
        help="When --wait-for-rx is enabled, wait for a server response after every N brute packets.",
    )
    parser.add_argument(
        "--max-rx-misses",
        type=int,
        default=3,
        help="Stop brute force after this many consecutive missing FinalStage responses.",
    )
    parser.add_argument(
        "--burst-size",
        type=int,
        default=0,
        help="Optional extra pause every N brute packets. 0 disables burst pauses.",
    )
    parser.add_argument(
        "--burst-sleep",
        type=float,
        default=0.0,
        help="Sleep duration for --burst-size pauses.",
    )
    parser.add_argument(
        "--blast-batch-size",
        type=int,
        default=5000,
        help="Default number of FinalStage packets concatenated into each blast-all TCP send.",
    )
    parser.add_argument(
        "--blast-delay",
        type=float,
        default=0.0,
        help="Optional sleep between blast-all batches. 0 means send batches as fast as possible.",
    )
    parser.add_argument(
        "--queue-batch-size",
        type=int,
        default=256,
        help="Jai-style queue mode: inject this many queued FinalStage candidates before each natural C->S chunk.",
    )
    parser.add_argument("--progress-every", type=int, default=1000)
    parser.add_argument(
        "--max-online-brute-states",
        type=int,
        default=DEFAULT_MAX_ONLINE_BRUTE_STATES,
        help="Refuse full online byte brute above this many states unless --allow-slow-online-brute is set.",
    )
    parser.add_argument(
        "--allow-slow-online-brute",
        action="store_true",
        help="Allow large online brute-force scans. This is intentionally off by default.",
    )
    parser.add_argument(
        "--known-open-state",
        type=parse_known_state,
        default=None,
        help=(
            "Optional reference state for auto-stop/testing. Disabled by default so "
            "the normal workflow brute-forces instead of replaying a published answer."
        ),
    )
    parser.add_argument(
        "--use-jai-reference-state",
        action="store_true",
        help="Set --known-open-state to the state reported in Jai Minton's writeup.",
    )
    parser.add_argument(
        "--stop-on-known-state",
        action="store_true",
        help="Auto-stop when the known candidate value is sent or echoed. Default is manual/observed stop only.",
    )
    parser.add_argument(
        "--stop-on-success-signal",
        action="store_true",
        help="Auto-stop on Blocky/Flag quest or item events. Default records them without stopping.",
    )
    parser.add_argument(
        "--trace-file",
        type=Path,
        help="Compact TSV file with every injected TX and parsed circuit RX for offline analysis.",
    )
    parser.add_argument("--trace-flush-every", type=int, default=1)
    parser.add_argument(
        "--recent-tx-limit",
        type=int,
        default=20000,
        help="Number of recent injected TX packets kept in memory for mark dumps.",
    )
    parser.add_argument(
        "--recent-rx-limit",
        type=int,
        default=2000,
        help="Number of recent circuit RX packets kept in memory for mark dumps.",
    )
    parser.add_argument("--no-trace-sends", action="store_true", help="Do not write injected TX rows to trace.")
    parser.add_argument("--no-trace-rx", action="store_true", help="Do not write circuit RX rows to trace.")
    parser.add_argument(
        "--log-all-circuits",
        action="store_true",
        help="Print every circuit RX to the console even while brute forcing. Default keeps brute output quiet.",
    )
    parser.add_argument(
        "--raw-trace",
        action="store_true",
        help="Also write every raw C->S and S->C TCP payload chunk to the trace file.",
    )
    parser.add_argument(
        "--raw-only",
        action="store_true",
        help="Transparent capture mode: no live parser and no injection/bruteforce commands.",
    )
    parser.add_argument(
        "--single-connection",
        action="store_true",
        help="Reject overlapping client connections. Enabled implicitly by --raw-only.",
    )
    parser.add_argument("--no-control", action="store_true", help="Disable stdin control commands.")
    parser.add_argument("--log-file", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.delay < 0:
        raise SystemExit("--delay must be >= 0")
    if args.auto_delay < 0:
        raise SystemExit("--auto-delay must be >= 0")
    if args.rx_timeout <= 0:
        raise SystemExit("--rx-timeout must be > 0")
    if args.rx_pace_every <= 0:
        raise SystemExit("--rx-pace-every must be > 0")
    if args.max_rx_misses <= 0:
        raise SystemExit("--max-rx-misses must be > 0")
    if args.burst_size < 0:
        raise SystemExit("--burst-size must be >= 0")
    if args.burst_sleep < 0:
        raise SystemExit("--burst-sleep must be >= 0")
    if args.blast_batch_size <= 0:
        raise SystemExit("--blast-batch-size must be > 0")
    if args.blast_delay < 0:
        raise SystemExit("--blast-delay must be >= 0")
    if args.queue_batch_size <= 0:
        raise SystemExit("--queue-batch-size must be > 0")
    if args.max_online_brute_states <= 0:
        raise SystemExit("--max-online-brute-states must be > 0")
    if args.recent_tx_limit <= 0:
        raise SystemExit("--recent-tx-limit must be > 0")
    if args.recent_rx_limit <= 0:
        raise SystemExit("--recent-rx-limit must be > 0")
    if args.use_jai_reference_state and args.known_open_state is None:
        args.known_open_state = JAI_REFERENCE_OPEN_STATE
    log_file = args.log_file
    if log_file is None:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        log_file = DEFAULT_LOG_DIR / f"blocky_circuit_proxy-{stamp}.log"
    log = Log(log_file)
    trace_file = args.trace_file
    if trace_file is None:
        trace_file = log_file.with_suffix(".trace.tsv")
    trace = TraceLog(trace_file, flush_every=args.trace_flush_every)
    state = SharedState(
        known_open_state=args.known_open_state,
        stop_on_known_state=args.stop_on_known_state,
        stop_on_success_signal=args.stop_on_success_signal,
        trace=trace,
        trace_sends=not args.no_trace_sends,
        trace_rx=not args.no_trace_rx,
        log_all_circuits=args.log_all_circuits,
        live_parse=not args.raw_only,
        raw_trace=args.raw_trace or args.raw_only,
        recent_tx_limit=args.recent_tx_limit,
        recent_rx_limit=args.recent_rx_limit,
    )
    try:
        log.write(
            f"starting proxy listen={args.listen_host}:{args.listen_port} "
            f"remote={args.remote_host}:{args.remote_port} stage={args.stage} log={log.path}"
        )
        log.write(f"trace file={trace.path}")
        if args.raw_only:
            args.single_connection = True
        trace.meta(
            "start",
            listen_host=args.listen_host,
            listen_port=args.listen_port,
            remote_host=args.remote_host,
            remote_port=args.remote_port,
            stage=args.stage,
            raw_only=args.raw_only,
            raw_trace=args.raw_trace or args.raw_only,
            live_parse=not args.raw_only,
            single_connection=args.single_connection,
            wait_for_rx=args.wait_for_rx,
            rx_timeout=args.rx_timeout,
            rx_pace_every=args.rx_pace_every,
            max_rx_misses=args.max_rx_misses,
            burst_size=args.burst_size,
            burst_sleep=args.burst_sleep,
            queue_batch_size=args.queue_batch_size,
        )
        if args.raw_only:
            log.write("mode=raw-only: forwarding first, recording raw chunks, parser/injection disabled")
        else:
            log.write(
                'game chat controls enabled: use "sample-random COUNT RATE SEED" for Z3 oracle sampling'
            )
            log.write(
                f"brute pacing wait_for_rx={args.wait_for_rx} rx_timeout={args.rx_timeout:g}s "
                f"rx_pace_every={args.rx_pace_every} max_rx_misses={args.max_rx_misses} "
                f"queue_batch_size={args.queue_batch_size} "
                f"burst_size={args.burst_size} "
                f"burst_sleep={args.burst_sleep:g}s default_delay={args.delay:g}s"
            )
            log.write(
                f"unsafe auto-all default_delay={args.auto_delay:g}s; auto-all/blast-all are stress tests, "
                "not reliable progress"
            )
            log.write(
                f"trace settings trace_sends={not args.no_trace_sends} trace_rx={not args.no_trace_rx} "
                f"recent_tx_limit={args.recent_tx_limit} recent_rx_limit={args.recent_rx_limit}"
            )
        if args.known_open_state is None:
            log.write("known open state disabled")
        else:
            log.write(
                f"known open state=0x{args.known_open_state:08x} "
                f"bytes={state_bytes_text(args.known_open_state)} "
                f"auto_stop={args.stop_on_known_state}"
            )

        if not args.no_control:
            threading.Thread(target=control_loop, args=(state, log, args), daemon=True).start()

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((args.listen_host, args.listen_port))
            server.listen(5)
            server.settimeout(1.0)
            while not state.proxy_stop.is_set():
                try:
                    client, addr = server.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle_client, args=(client, addr, args, state, log), daemon=True).start()
    except KeyboardInterrupt:
        log.write("received Ctrl+C")
        state.request_brute_stop("Ctrl+C")
        state.proxy_stop.set()
    finally:
        trace.meta("stop")
        log.write("proxy stopped")
        trace.close()
        log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
