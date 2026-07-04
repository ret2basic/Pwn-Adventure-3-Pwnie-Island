#!/usr/bin/env python3
"""Summarize Blocky's Revenge FinalStage entries from a LiveLogger log."""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path


INPUT_RE = re.compile(
    r'C->S circuit input stage="(?P<stage>[^"]+)" state=0x(?P<state>[0-9a-fA-F]+) bytes=(?P<wire>[0-9a-fA-F]+)'
)
OUTPUT_RE = re.compile(
    r'S->C circuit output stage="(?P<stage>[^"]+)" state=0x(?P<state>[0-9a-fA-F]+).*'
    r'nodes=(?P<nodes>\d+) output=(?P<output>[0-9a-fA-F]+)'
)


@dataclass
class Row:
    index: int
    state: int
    wire_hex: str
    node_count: int | None = None
    output_hex: str = ""


def state_bits_text(state: int) -> str:
    bits = [str(bit) for bit in range(32) if state & (1 << bit)]
    return ",".join(bits) if bits else "none"


def state_layout_text(state: int) -> str:
    # Capture established: bit 0 is the rightmost input, bit 31 the leftmost.
    return "".join("1" if state & (1 << bit) else "." for bit in range(31, -1, -1))


def load_rows(path: Path, stage: str) -> list[Row]:
    rows: list[Row] = []
    pending_by_state: dict[int, Row] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if match := INPUT_RE.search(line):
            if match.group("stage") != stage:
                continue
            row = Row(index=len(rows) + 1, state=int(match.group("state"), 16), wire_hex=match.group("wire"))
            rows.append(row)
            pending_by_state[row.state] = row
            continue
        if match := OUTPUT_RE.search(line):
            if match.group("stage") != stage:
                continue
            state = int(match.group("state"), 16)
            row = pending_by_state.get(state)
            if row is not None:
                row.node_count = int(match.group("nodes"))
                row.output_hex = match.group("output")
    return rows


def bit_list(value: int) -> list[int]:
    return [bit for bit in range(32) if value & (1 << bit)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_file", type=Path)
    parser.add_argument("--stage", default="FinalStage")
    args = parser.parse_args()

    rows = load_rows(args.log_file, args.stage)
    if not rows:
        raise SystemExit(f"no {args.stage!r} circuit rows found in {args.log_file}")

    print(f"log={args.log_file}")
    print(f"stage={args.stage}")
    print("physical model: leftmost=bit31, rightmost=bit0")
    previous = 0
    for row in rows:
        added = row.state & ~previous
        removed = previous & ~row.state
        print(
            f"{row.index:02d} state=0x{row.state:08x} wire={row.wire_hex} "
            f"added={bit_list(added) or '-'} removed={bit_list(removed) or '-'} "
            f"bits={state_bits_text(row.state)} layout_left_to_right={state_layout_text(row.state)}"
        )
        if row.output_hex:
            print(f"   nodes={row.node_count} output={row.output_hex}")
        previous = row.state
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
