#!/usr/bin/env python3
"""Analyze Blocky's Revenge circuit proxy trace files.

The proxy trace records injected FinalStage inputs (TX) and server circuit
outputs (RX). This script compares RX output bitsets against known-wrong
baseline outputs and prints candidate states whose outputs differ.
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime
from dataclasses import dataclass
from pathlib import Path


KNOWN_STAGE_NAMES = {"Stage1", "Stage2", "Stage3", "Stage4", "FinalStage"}
TX_KINDS = {"TX", "TX_BLAST", "TX_MANUAL", "TX_QUEUED", "TX_RAW", "MARK_TX", "SUCCESS_TX"}
RX_KINDS = {"RX", "RX_RAW", "MARK_RX", "SUCCESS_RX"}


@dataclass
class Row:
    index: int
    wall_ns: int
    mono_ns: int
    kind: str
    seq: int | None
    stage: str
    state: int | None
    wire_hex: str
    node_count: int | None
    output_hex: str
    note: str


def parse_int(text: str) -> int:
    text = text.strip()
    if text.lower().startswith("0x"):
        return int(text, 16)
    if any(c in "abcdefABCDEF" for c in text):
        return int(text, 16)
    return int(text, 0)


def packet_for(stage: str, state: int) -> str:
    stage_bytes = stage.encode("ascii")
    return (b"01" + len(stage_bytes).to_bytes(2, "little") + stage_bytes + state.to_bytes(4, "little")).hex()


def format_wall_ns(wall_ns: int) -> str:
    return datetime.fromtimestamp(wall_ns / 1_000_000_000).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def parse_wall_time_ns(text: str) -> int:
    text = text.strip()
    if text.isdigit():
        return int(float(text) * 1_000_000_000)
    normalized = text.replace("T", " ")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "time must be a Unix timestamp or ISO/local time like '2026-07-03 01:11:35.780'"
        ) from exc
    return int(parsed.timestamp() * 1_000_000_000)


def maybe_int(text: str, *, base: int = 10) -> int | None:
    if text == "":
        return None
    return int(text, base)


def load_rows(path: Path) -> list[Row]:
    rows: list[Row] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fp:
        reader = csv.reader((line for line in fp if not line.startswith("#")), delimiter="\t")
        for index, fields in enumerate(reader, 1):
            if len(fields) != 10:
                continue
            rows.append(
                Row(
                    index=index,
                    wall_ns=int(fields[0]),
                    mono_ns=int(fields[1]),
                    kind=fields[2],
                    seq=maybe_int(fields[3]),
                    stage=fields[4],
                    state=maybe_int(fields[5], base=16),
                    wire_hex=fields[6],
                    node_count=maybe_int(fields[7]),
                    output_hex=fields[8],
                    note=fields[9],
                )
            )
    return rows


def le16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 2], "little")


def le32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 4], "little")


def packed_bool_bytes(bit_count: int) -> int:
    return (bit_count + 7) // 8


def parse_stage(data: bytes, off: int) -> tuple[str, int] | None:
    if len(data) < off + 2:
        return None
    size = le16(data, off)
    if not (1 <= size <= 64) or len(data) < off + 2 + size:
        return None
    try:
        stage = data[off + 2 : off + 2 + size].decode("ascii")
    except UnicodeDecodeError:
        return None
    if stage not in KNOWN_STAGE_NAMES:
        return None
    return stage, 2 + size


def scan_c2s_circuits(raw_rows: list[Row]) -> list[Row]:
    parsed: list[Row] = []
    for row in raw_rows:
        data = bytes.fromhex(row.wire_hex)
        pos = 0
        while True:
            pos = data.find(b"01", pos)
            if pos < 0:
                break
            parsed_stage = parse_stage(data, pos + 2)
            if parsed_stage is None:
                pos += 1
                continue
            stage, used = parsed_stage
            state_off = pos + 2 + used
            if len(data) < state_off + 4:
                break
            state = le32(data, state_off)
            wire = data[pos : state_off + 4].hex()
            parsed.append(
                Row(
                    index=row.index * 1_000_000 + pos,
                    wall_ns=row.wall_ns,
                    mono_ns=row.mono_ns,
                    kind="TX_RAW",
                    seq=None,
                    stage=stage,
                    state=state,
                    wire_hex=wire,
                    node_count=None,
                    output_hex="",
                    note="parsed from RAW_C2S",
                )
            )
            pos = state_off + 4
    return parsed


def scan_s2c_circuits(raw_rows: list[Row]) -> list[Row]:
    parsed: list[Row] = []
    for row in raw_rows:
        data = bytes.fromhex(row.wire_hex)
        pos = 0
        while True:
            pos = data.find(b"01", pos)
            if pos < 0:
                break
            parsed_stage = parse_stage(data, pos + 2)
            if parsed_stage is None:
                pos += 1
                continue
            stage, used = parsed_stage
            off = pos + 2 + used
            if len(data) < off + 6:
                break
            state = le32(data, off)
            node_count = le16(data, off + 4)
            if not (0 <= node_count <= 4096):
                pos += 1
                continue
            output_len = packed_bool_bytes(node_count)
            end = off + 6 + output_len
            if len(data) < end:
                break
            output = data[off + 6 : end]
            parsed.append(
                Row(
                    index=row.index * 1_000_000 + pos,
                    wall_ns=row.wall_ns,
                    mono_ns=row.mono_ns,
                    kind="RX_RAW",
                    seq=None,
                    stage=stage,
                    state=state,
                    wire_hex=data[pos:end].hex(),
                    node_count=node_count,
                    output_hex=output.hex(),
                    note="parsed from RAW_S2C",
                )
            )
            pos = end
    return parsed


def find_nearest_tx(rows: list[Row], rx: Row) -> Row | None:
    tx_rows = [row for row in rows if row.kind in TX_KINDS and row.stage == rx.stage]
    before = [row for row in tx_rows if row.mono_ns <= rx.mono_ns]
    if before:
        return max(before, key=lambda row: row.mono_ns)
    after = [row for row in tx_rows if row.mono_ns > rx.mono_ns]
    if after:
        return min(after, key=lambda row: row.mono_ns)
    return None


def bit_diff(a_hex: str, b_hex: str) -> tuple[int, str]:
    a = bytes.fromhex(a_hex)
    b = bytes.fromhex(b_hex)
    max_len = max(len(a), len(b))
    a = a.ljust(max_len, b"\x00")
    b = b.ljust(max_len, b"\x00")
    diff = bytes(x ^ y for x, y in zip(a, b))
    changed = sum(byte.bit_count() for byte in diff)
    return changed, diff.hex()


def build_baseline(rows: list[Row], args: argparse.Namespace) -> set[str]:
    baseline = {
        row.output_hex
        for row in rows
        if row.kind == "BASELINE_WRONG" and row.stage == args.stage and row.output_hex
    }

    wrong_states = {parse_int(value) for value in args.wrong_state}
    if wrong_states:
        for row in rows:
            if row.kind in RX_KINDS and row.stage == args.stage and row.state in wrong_states and row.output_hex:
                baseline.add(row.output_hex)

    if args.baseline_first:
        for row in [row for row in rows if row.kind in RX_KINDS and row.stage == args.stage and row.output_hex][
            : args.baseline_first
        ]:
            baseline.add(row.output_hex)
    return baseline


def analyze(args: argparse.Namespace) -> int:
    rows = load_rows(args.trace_file)
    if args.parse_raw or not any(row.kind == "RX" for row in rows):
        rows = rows + scan_c2s_circuits([row for row in rows if row.kind == "RAW_C2S"])
        rows = rows + scan_s2c_circuits([row for row in rows if row.kind == "RAW_S2C"])
        rows.sort(key=lambda row: (row.mono_ns, row.index))
    if args.bit_summary is not None:
        return print_bit_summary(rows, args)
    tx_rows = [row for row in rows if row.kind in TX_KINDS and row.stage == args.stage]
    if args.near_seq is not None or args.near_state is not None or args.near_time_ns is not None or args.last_tx:
        return print_tx_window(rows, tx_rows, args)
    if args.near_success:
        return print_tx_window_near_meta_event(rows, tx_rows, args, event="success", note_filter=None)
    if args.near_mark is not None:
        return print_tx_window_near_mark(rows, tx_rows, args)
    rx_rows = [row for row in rows if row.kind in RX_KINDS and row.stage == args.stage and row.output_hex]
    if not rx_rows:
        raise SystemExit(f"no RX rows found for stage {args.stage!r}")

    baseline = build_baseline(rows, args)
    if not baseline:
        raise SystemExit(
            "no wrong baseline outputs found; use mark-wrong during capture, "
            "--baseline-first N, or --wrong-state STATE"
        )

    print(f"trace={args.trace_file}")
    print(f"stage={args.stage}")
    print(f"rx_rows={len(rx_rows)} baseline_outputs={len(baseline)}")
    for output in sorted(baseline):
        print(f"baseline output={output}")

    candidates: list[tuple[Row, Row | None, int, str]] = []
    for rx in rx_rows:
        if rx.output_hex in baseline:
            continue
        nearest = find_nearest_tx(rows, rx)
        min_changed = min(bit_diff(base, rx.output_hex)[0] for base in baseline)
        ref = min(baseline, key=lambda base: bit_diff(base, rx.output_hex)[0])
        _, diff_hex = bit_diff(ref, rx.output_hex)
        candidates.append((rx, nearest, min_changed, diff_hex))

    if not candidates:
        print("no candidate: every RX output matched the wrong baseline")
        return 1

    candidates.sort(key=lambda item: (item[0].mono_ns, item[0].index))
    print(f"candidates={len(candidates)}")
    for rx, tx, changed, diff_hex in candidates[: args.limit]:
        tx_text = "none"
        delta_ms = ""
        if tx is not None:
            tx_state = "none" if tx.state is None else f"0x{tx.state:08x}"
            tx_seq = "none" if tx.seq is None else str(tx.seq)
            tx_text = f"seq={tx_seq} state={tx_state} wire={tx.wire_hex}"
            delta_ms = f" delta_ms={(rx.mono_ns - tx.mono_ns) / 1_000_000:.3f}"
        rx_state = "none" if rx.state is None else f"0x{rx.state:08x}"
        print(
            f"candidate rx_index={rx.index} rx_state={rx_state} output={rx.output_hex} "
            f"changed_bits={changed} diff={diff_hex}{delta_ms} nearest_tx={tx_text}"
        )
    return 0


def output_bit(output_hex: str, bit: int) -> int:
    data = bytes.fromhex(output_hex)
    byte_index = bit // 8
    if byte_index >= len(data):
        raise ValueError(f"bit {bit} is outside output length {len(data) * 8}")
    return (data[byte_index] >> (bit % 8)) & 1


def print_bit_summary(rows: list[Row], args: argparse.Namespace) -> int:
    bit = args.bit_summary
    if bit < 0:
        raise SystemExit("--bit-summary must be >= 0")
    stages = args.summary_stages.split(",") if args.summary_stages else [args.stage]
    stages = [stage.strip() for stage in stages if stage.strip()]
    rx_rows = [
        row
        for row in rows
        if row.kind in RX_KINDS and row.stage in stages and row.output_hex and row.state is not None
    ]
    if not rx_rows:
        raise SystemExit("no matching RX rows found for bit summary")

    print(f"trace={args.trace_file}")
    print(f"bit={bit}")
    print(f"stages={','.join(stages)}")
    for stage in stages:
        stage_rows = [row for row in rx_rows if row.stage == stage]
        if not stage_rows:
            print(f"{stage}: no rows")
            continue
        print(f"{stage}: rows={len(stage_rows)}")
        for row in stage_rows:
            try:
                bit_value = output_bit(row.output_hex, bit)
            except ValueError as exc:
                print(
                    f"  wall={format_wall_ns(row.wall_ns)} state=0x{row.state:08x} "
                    f"output={row.output_hex} bit{bit}=error:{exc}"
                )
                continue
            print(
                f"  wall={format_wall_ns(row.wall_ns)} state=0x{row.state:08x} "
                f"output={row.output_hex} bit{bit}={bit_value}"
            )
    return 0


def print_tx_window(rows: list[Row], tx_rows: list[Row], args: argparse.Namespace) -> int:
    if not tx_rows:
        raise SystemExit(f"no TX rows found for stage {args.stage!r}")

    center: Row
    if args.near_seq is not None:
        matches = [row for row in tx_rows if row.seq == args.near_seq]
        if not matches:
            raise SystemExit(f"no TX row with seq={args.near_seq}")
        center = matches[0]
    elif args.near_state is not None:
        wanted = parse_int(args.near_state)
        matches = [row for row in tx_rows if row.state == wanted]
        if not matches:
            raise SystemExit(f"no TX row with state=0x{wanted:08x}")
        center = matches[0]
    elif args.near_time_ns is not None:
        center = min(tx_rows, key=lambda row: abs(row.wall_ns - args.near_time_ns))
    else:
        center = tx_rows[-1]

    indexed = {id(row): index for index, row in enumerate(tx_rows)}
    center_index = indexed[id(center)]
    before = max(0, center_index - args.window)
    after = min(len(tx_rows), center_index + args.window + 1)
    rx_rows = [row for row in rows if row.kind in RX_KINDS and row.stage == args.stage and row.output_hex]

    print(f"trace={args.trace_file}")
    print(f"stage={args.stage}")
    print(f"tx_rows={len(tx_rows)} center_index={center_index + 1}")
    for row in tx_rows[before:after]:
        marker = ">>" if row is center else "  "
        seq_text = "none" if row.seq is None else str(row.seq)
        state_text = "none" if row.state is None else f"0x{row.state:08x}"
        packet = row.wire_hex or (packet_for(row.stage, row.state) if row.state is not None else "")
        nearest_rx = find_nearest_rx(rx_rows, row)
        rx_text = ""
        if nearest_rx is not None:
            delta_ms = (nearest_rx.mono_ns - row.mono_ns) / 1_000_000
            rx_state = "none" if nearest_rx.state is None else f"0x{nearest_rx.state:08x}"
            rx_text = f" nearest_rx_state={rx_state} delta_ms={delta_ms:.3f}"
        print(
            f"{marker} seq={seq_text} wall={format_wall_ns(row.wall_ns)} "
            f"state={state_text} packet={packet} replay=\"replay {state_text}\"{rx_text}"
        )
    return 0


def print_tx_window_near_mark(rows: list[Row], tx_rows: list[Row], args: argparse.Namespace) -> int:
    return print_tx_window_near_meta_event(rows, tx_rows, args, event="mark", note_filter=args.near_mark)


def print_tx_window_near_meta_event(
    rows: list[Row],
    tx_rows: list[Row],
    args: argparse.Namespace,
    *,
    event: str,
    note_filter: str | None,
) -> int:
    if not tx_rows:
        raise SystemExit(f"no TX rows found for stage {args.stage!r}")
    matches: list[tuple[Row, dict[str, object]]] = []
    for row in rows:
        if row.kind != "META" or not row.note:
            continue
        try:
            meta = json.loads(row.note)
        except json.JSONDecodeError:
            continue
        if meta.get("event") != event:
            continue
        note = str(meta.get("note", ""))
        if note_filter is not None and note_filter not in note:
            continue
        matches.append((row, meta))
    if not matches:
        if note_filter is None:
            raise SystemExit(f"no {event!r} meta event found")
        raise SystemExit(f"no {event!r} meta event matching {note_filter!r}")
    mark_row, meta = matches[-1]
    if event == "success":
        reason = meta.get("reason", "")
        print(f"success_reason={reason!r}")
        if "last_tx_state" in meta:
            print(f"success_last_tx_state={meta.get('last_tx_state')} success_last_tx_seq={meta.get('last_tx_seq')}")
    else:
        print(f"mark_note={meta.get('note', '')!r}")
        if "last_tx_state" in meta:
            print(f"mark_last_tx_state={meta.get('last_tx_state')} mark_last_tx_seq={meta.get('last_tx_seq')}")
    print(f"{event}_wall={format_wall_ns(mark_row.wall_ns)}")
    if event != "success" and "last_tx_state" in meta:
        wanted = parse_int(str(meta["last_tx_state"]))
        exact = [row for row in tx_rows if row.state == wanted]
        if exact:
            args.near_seq = exact[-1].seq
            args.near_time_ns = None
            print_rx_window_near_time(rows, args, mark_row.wall_ns)
            return print_tx_window(rows, tx_rows, args)
    if event == "success":
        before_tx = [row for row in tx_rows if row.mono_ns <= mark_row.mono_ns]
        if before_tx:
            prev_tx = max(before_tx, key=lambda row: row.mono_ns)
            state_text = "none" if prev_tx.state is None else f"0x{prev_tx.state:08x}"
            seq_text = "none" if prev_tx.seq is None else str(prev_tx.seq)
            delta_ms = (mark_row.mono_ns - prev_tx.mono_ns) / 1_000_000
            print(
                f"success_prev_tx_seq={seq_text} success_prev_tx_state={state_text} "
                f"delta_ms={delta_ms:.3f} replay=\"replay {state_text}\""
            )
        rx_rows = [
            row
            for row in rows
            if row.kind in RX_KINDS
            and row.stage == args.stage
            and row.output_hex
            and row.state is not None
            and row.mono_ns <= mark_row.mono_ns
        ]
        if rx_rows:
            prev_rx = max(rx_rows, key=lambda row: row.mono_ns)
            state_text = f"0x{prev_rx.state:08x}"
            delta_ms = (mark_row.mono_ns - prev_rx.mono_ns) / 1_000_000
            print(
                f"success_prev_rx_state={state_text} delta_ms={delta_ms:.3f} "
                f"replay=\"replay {state_text}\""
            )
    print_rx_window_near_time(rows, args, mark_row.wall_ns)
    args.near_seq = None
    args.near_time_ns = mark_row.wall_ns
    return print_tx_window(rows, tx_rows, args)


def print_rx_window_near_time(rows: list[Row], args: argparse.Namespace, wall_ns: int) -> None:
    rx_rows = [
        row
        for row in rows
        if row.kind in RX_KINDS and row.stage == args.stage and row.output_hex and row.state is not None
    ]
    if not rx_rows:
        print("near_rx_rows=0")
        return
    center = min(rx_rows, key=lambda row: abs(row.wall_ns - wall_ns))
    indexed = {id(row): index for index, row in enumerate(rx_rows)}
    center_index = indexed[id(center)]
    before = max(0, center_index - args.window)
    after = min(len(rx_rows), center_index + args.window + 1)
    print(f"near_rx_rows={len(rx_rows)} center_index={center_index + 1}")
    for row in rx_rows[before:after]:
        marker = ">>" if row is center else "  "
        state_text = f"0x{row.state:08x}"
        delta_ms = (row.wall_ns - wall_ns) / 1_000_000
        print(
            f"{marker} rx_wall={format_wall_ns(row.wall_ns)} delta_ms={delta_ms:.3f} "
            f"rx_state={state_text} output={row.output_hex} replay=\"replay {state_text}\""
        )


def find_nearest_rx(rx_rows: list[Row], tx: Row) -> Row | None:
    if not rx_rows:
        return None
    after = [row for row in rx_rows if row.mono_ns >= tx.mono_ns]
    if after:
        return min(after, key=lambda row: row.mono_ns)
    return min(rx_rows, key=lambda row: abs(row.mono_ns - tx.mono_ns))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace_file", type=Path)
    parser.add_argument("--stage", default="FinalStage")
    parser.add_argument(
        "--parse-raw",
        action="store_true",
        help="Parse RAW_C2S/RAW_S2C rows into virtual TX/RX rows before analysis.",
    )
    parser.add_argument(
        "--baseline-first",
        type=int,
        default=0,
        help="Treat the first N RX outputs for this stage as known-wrong baseline outputs.",
    )
    parser.add_argument(
        "--wrong-state",
        action="append",
        default=[],
        help="Treat RX rows with this echoed state as known-wrong. May be repeated.",
    )
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument(
        "--last-tx",
        action="store_true",
        help="Print the last transmitted candidate and nearby TX rows, useful after stopping when the door opens.",
    )
    parser.add_argument(
        "--near-mark",
        help="Print TX rows around the latest trace mark whose note contains this text.",
    )
    parser.add_argument(
        "--near-success",
        action="store_true",
        help="Print TX rows around the latest S->C success/quest-complete signal recorded by the proxy.",
    )
    parser.add_argument("--near-seq", type=int, help="Print TX rows around this trace sequence number.")
    parser.add_argument("--near-state", help="Print TX rows around this state value.")
    parser.add_argument(
        "--near-time-ns",
        type=int,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--near-time",
        dest="near_time_ns",
        type=parse_wall_time_ns,
        help="Print TX rows around this Unix timestamp or local ISO time.",
    )
    parser.add_argument("--window", type=int, default=5, help="Number of neighboring TX rows to show on each side.")
    parser.add_argument(
        "--bit-summary",
        type=int,
        help="Print each matching RX output's bit value, useful for circuit pass-bit calibration.",
    )
    parser.add_argument(
        "--summary-stages",
        default="Stage1,Stage2,Stage3,Stage4",
        help="Comma-separated stage list for --bit-summary. Defaults to Stage1..Stage4.",
    )
    return parser.parse_args()


def main() -> int:
    return analyze(parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
