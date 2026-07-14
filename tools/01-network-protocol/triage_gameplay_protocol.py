#!/usr/bin/env python3
"""Triage Pwn Adventure 3 gameplay protocol traffic from a pcapng file.

This is intentionally not a full dissector. It extracts evidence useful for
the Step 03 article:

- gameplay TCP conversations;
- payload length and first-byte/tag distributions;
- candidate command records such as mv, mk, jp, and chat-bearing packets;
- little-endian float previews for movement-looking payloads;
- visible ASCII strings;
- Markdown and JSON reports for later review.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from scapy.all import IP, TCP, Raw, rdpcap  # type: ignore


PRINTABLE_RE = re.compile(rb"[ -~]{4,}")
REDACTED_SESSION_BYTE = 0
C2S_KNOWN_TAGS = {
    b"\x00\x00",
    b"#*",
    b"#>",
    b"#f",
    b"#s",
    b"$b",
    b"*i",
    b"01",
    b"ee",
    b"ft",
    b"i=",
    b"jp",
    b"ky",
    b"ma",
    b"mk",
    b"mv",
    b"pp",
    b"ps",
    b"pv",
    b"q=",
    b"rn",
    b"s=",
    b"st",
    b"tp",
    b"xx",
}


@dataclass
class PayloadRecord:
    packet_index: int
    time: float
    stream: str
    direction: str
    src: str
    sport: int
    dst: str
    dport: int
    length: int
    first2_hex: str
    first2_ascii: str
    hex_preview: str
    ascii_preview: str
    strings: list[dict]
    float_preview: list[float]
    candidate: str


def printable_ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def first2_ascii(data: bytes) -> str:
    if len(data) < 2:
        return ""
    a, b = data[0], data[1]
    if 32 <= a < 127 and 32 <= b < 127:
        return chr(a) + chr(b)
    return ".."


def extract_strings(data: bytes) -> list[dict]:
    result = []
    for match in PRINTABLE_RE.finditer(data):
        result.append(
            {
                "offset": match.start(),
                "length": len(match.group()),
                "text": match.group().decode("ascii", errors="replace"),
            }
        )
    return result


def session_token_span(data: bytes, direction: str) -> tuple[int, int] | None:
    """Return the token byte range for a C->S session preamble, if present."""
    if direction != "C->S" or len(data) < 6 or data[:2] in C2S_KNOWN_TAGS:
        return None
    token_length = struct.unpack_from("<H", data, 4)[0]
    token_start = 6
    token_end = token_start + token_length
    if not (0 < token_length < 256):
        return None
    return token_start, token_end


def flow_key(ip, tcp) -> tuple[str, int, str, int]:
    return (ip.src, int(tcp.sport), ip.dst, int(tcp.dport))


def find_session_token_ranges(
    packets,
    server_ip: str,
) -> dict[tuple[str, int, str, int], list[tuple[int, int]]]:
    """Find absolute TCP sequence ranges occupied by C->S session tokens."""
    ranges: dict[tuple[str, int, str, int], list[tuple[int, int]]] = defaultdict(list)
    for pkt in packets:
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]
        if ip.dst != server_ip:
            continue
        data = bytes(pkt[Raw].load)
        span = session_token_span(data, "C->S")
        if span is None:
            continue
        token_start, token_end = span
        sequence = int(tcp.seq)
        ranges[flow_key(ip, tcp)].append((sequence + token_start, sequence + token_end))
    return ranges


def redact_sequence_ranges(data: bytes, sequence: int, ranges: list[tuple[int, int]]) -> bytes:
    """Mask every byte whose absolute TCP sequence falls in a sensitive range."""
    redacted = bytearray(data)
    segment_end = sequence + len(data)
    for token_start, token_end in ranges:
        overlap_start = max(sequence, token_start)
        overlap_end = min(segment_end, token_end)
        if overlap_start >= overlap_end:
            continue
        local_start = overlap_start - sequence
        local_end = overlap_end - sequence
        redacted[local_start:local_end] = bytes([REDACTED_SESSION_BYTE]) * (local_end - local_start)
    return bytes(redacted)


def unpack_float_preview(data: bytes, start: int = 2, max_values: int = 5) -> list[float]:
    values = []
    end = min(len(data), start + max_values * 4)
    for off in range(start, end, 4):
        chunk = data[off : off + 4]
        if len(chunk) != 4:
            break
        values.append(struct.unpack("<f", chunk)[0])
    return values


def guess_candidate(data: bytes, direction: str) -> str:
    if session_token_span(data, direction) is not None:
        return "game-session-token-candidate"
    if len(data) >= 2:
        tag = data[:2]
        if tag == b"mv":
            return "movement-candidate"
        if tag == b"mk":
            return "make-or-spawn-candidate"
        if tag == b"jp":
            return "jump-candidate"
        if tag == b"#s":
            return "string-or-chat-event-candidate"
        if tag == b"#*":
            return "unknown-hash-star-candidate"
        if tag == b"#>":
            return "unknown-hash-greater-candidate"
        if tag == b"ee":
            return "unknown-ee-candidate"
        if tag == b"\x00\x00" and len(data) == 2:
            return "short-zero-status-candidate"
    if any(s["text"] for s in extract_strings(data)):
        return "string-bearing-payload"
    return "unknown"


def choose_game_port(records: Iterable[PayloadRecord], preferred_port: int | None) -> int:
    if preferred_port is not None:
        return preferred_port
    byte_counts: Counter[int] = Counter()
    for r in records:
        for port in (r.sport, r.dport):
            if 3000 <= port <= 3010:
                byte_counts[port] += r.length
    if not byte_counts:
        raise SystemExit("Could not infer gameplay port in 3000-3010; pass --game-port")
    return byte_counts.most_common(1)[0][0]


def load_payload_records(
    pcap_path: Path,
    server_ip: str,
    show_session_token: bool = False,
) -> list[PayloadRecord]:
    packets = rdpcap(str(pcap_path))
    token_ranges = {} if show_session_token else find_session_token_ranges(packets, server_ip)
    tmp_records = []
    for idx, pkt in enumerate(packets):
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]
        data = bytes(pkt[Raw].load)
        if ip.src != server_ip and ip.dst != server_ip:
            continue
        direction = "S->C" if ip.src == server_ip else "C->S"
        stream = f"{ip.src}:{tcp.sport}->{ip.dst}:{tcp.dport}"
        display_data = data
        if not show_session_token and direction == "C->S":
            display_data = redact_sequence_ranges(
                data,
                int(tcp.seq),
                token_ranges.get(flow_key(ip, tcp), []),
            )
        strings = extract_strings(display_data)
        tmp_records.append(
            PayloadRecord(
                packet_index=idx,
                time=float(pkt.time),
                stream=stream,
                direction=direction,
                src=ip.src,
                sport=int(tcp.sport),
                dst=ip.dst,
                dport=int(tcp.dport),
                length=len(data),
                first2_hex=display_data[:2].hex(),
                first2_ascii=first2_ascii(display_data),
                hex_preview=display_data[:64].hex(),
                ascii_preview=printable_ascii(display_data[:96]),
                strings=strings,
                float_preview=unpack_float_preview(display_data) if len(display_data) >= 6 else [],
                candidate=guess_candidate(data, direction),
            )
        )
    return tmp_records


def filter_game_records(records: list[PayloadRecord], server_ip: str, game_port: int) -> list[PayloadRecord]:
    return [
        r
        for r in records
        if (r.src == server_ip and r.sport == game_port)
        or (r.dst == server_ip and r.dport == game_port)
    ]


def summarize(records: list[PayloadRecord], game_port: int) -> dict:
    by_direction = defaultdict(list)
    for r in records:
        by_direction[r.direction].append(r)

    direction_summary = {}
    for direction, recs in sorted(by_direction.items()):
        direction_summary[direction] = {
            "records": len(recs),
            "bytes": sum(r.length for r in recs),
            "lengths": Counter(r.length for r in recs).most_common(20),
            "first2": [
                {
                    "hex": key[0],
                    "ascii": key[1],
                    "count": count,
                    "lengths": Counter(
                        r.length
                        for r in recs
                        if (r.first2_hex, r.first2_ascii) == key
                    ).most_common(10),
                }
                for key, count in Counter((r.first2_hex, r.first2_ascii) for r in recs).most_common(20)
            ],
            "candidates": Counter(r.candidate for r in recs).most_common(20),
        }

    strings = []
    seen = set()
    for r in records:
        for s in r.strings:
            key = (s["text"], r.direction)
            if key in seen:
                continue
            seen.add(key)
            strings.append(
                {
                    "packet_index": r.packet_index,
                    "direction": r.direction,
                    "offset": s["offset"],
                    "length": s["length"],
                    "text": s["text"],
                }
            )

    movement_records = [
        r
        for r in records
        if r.direction == "C->S" and r.first2_ascii == "mv" and r.length == 22
    ]

    mk_records = [
        r
        for r in records
        if r.direction == "S->C" and r.first2_ascii == "mk"
    ]

    return {
        "game_port": game_port,
        "total_records": len(records),
        "total_bytes": sum(r.length for r in records),
        "directions": direction_summary,
        "strings": strings[:200],
        "movement_sample": [asdict(r) for r in movement_records[:20]],
        "mk_sample": [asdict(r) for r in mk_records[:5]],
        "candidate_timeline": [
            asdict(r)
            for r in records
            if r.candidate != "unknown" or r.strings
        ][:300],
    }


def extract_mk_entries(record: PayloadRecord) -> list[dict]:
    data = bytes.fromhex(record.hex_preview)
    # The preview is not enough for full entries; this function is populated
    # from the raw record in write_reports using raw_by_packet.
    return []


def parse_mk_entries(data: bytes) -> list[dict]:
    """Best-effort parser for repeated mk object records observed in baseline.

    Observed shape per record:
      'mk' u32? u32? u8? u16 name_len name NUL then binary fields.

    The parser uses the next 'mk' offset as the end of the current record. This
    avoids pretending we know every trailing field yet.
    """
    offsets = [m.start() for m in re.finditer(b"mk", data)]
    entries = []
    for n, off in enumerate(offsets):
        end = offsets[n + 1] if n + 1 < len(offsets) else len(data)
        chunk = data[off:end]
        name = None
        name_len = None
        if len(chunk) >= 13:
            possible_len = struct.unpack("<H", chunk[11:13])[0]
            possible_name = chunk[13 : 13 + possible_len]
            if (
                0 < possible_len < 128
                and len(possible_name) == possible_len
                and all(32 <= b < 127 for b in possible_name)
            ):
                name_len = possible_len
                name = possible_name.decode("ascii", errors="replace")
        tail_hex = ""
        if name is not None:
            tail_start = 13 + name_len + 1
            tail = chunk[tail_start:]
            tail_hex = tail.hex()
        entries.append(
            {
                "offset": off,
                "record_length": len(chunk),
                "name_length": name_len,
                "name": name,
                "tail_hex": tail_hex,
                "hex_preview": chunk[:64].hex(),
            }
        )
    return entries


def write_reports(
    summary: dict,
    records: list[PayloadRecord],
    raw_by_packet: dict[int, bytes],
    json_path: Path,
    md_path: Path,
    pcap_path: Path,
    server_ip: str,
):
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)

    mk_details = []
    for r in records:
        if r.first2_ascii == "mk":
            mk_details.append(
                {
                    "packet_index": r.packet_index,
                    "direction": r.direction,
                    "length": r.length,
                    "entries": parse_mk_entries(raw_by_packet[r.packet_index]),
                }
            )
    summary["mk_details"] = mk_details

    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    lines = []
    lines.append("# 03 Gameplay Protocol Triage Output")
    lines.append("")
    lines.append(f"- PCAP: `{pcap_path}`")
    lines.append(f"- Server IP: `{server_ip}`")
    lines.append(f"- Gameplay port: `{summary['game_port']}`")
    lines.append(f"- Payload records: `{summary['total_records']}`")
    lines.append(f"- Payload bytes: `{summary['total_bytes']}`")
    lines.append("")
    lines.append("## Direction Summary")
    lines.append("")
    for direction, data in summary["directions"].items():
        lines.append(f"### {direction}")
        lines.append("")
        lines.append(f"- Records: `{data['records']}`")
        lines.append(f"- Bytes: `{data['bytes']}`")
        lines.append("- Top lengths:")
        for length, count in data["lengths"][:10]:
            lines.append(f"  - `{length}` bytes: `{count}`")
        lines.append("- Top first-two-byte buckets:")
        for row in data["first2"][:10]:
            lines.append(
                f"  - `{row['hex']}` / `{row['ascii']}`: `{row['count']}`, lengths `{row['lengths'][:5]}`"
            )
        lines.append("- Candidate labels:")
        for name, count in data["candidates"][:10]:
            lines.append(f"  - `{name}`: `{count}`")
        lines.append("")

    lines.append("## Visible Strings")
    lines.append("")
    for row in summary["strings"][:80]:
        lines.append(
            f"- pkt `{row['packet_index']}` {row['direction']} off `{row['offset']}` len `{row['length']}`: `{row['text']}`"
        )
    lines.append("")

    lines.append("## Movement Candidate Samples")
    lines.append("")
    for r in summary["movement_sample"][:10]:
        lines.append(
            f"- pkt `{r['packet_index']}` len `{r['length']}` floats `{r['float_preview']}` hex `{r['hex_preview']}`"
        )
    lines.append("")

    lines.append("## MK Candidate Details")
    lines.append("")
    if not mk_details:
        lines.append("(no `mk` packets found)")
    for detail in mk_details:
        lines.append(
            f"- pkt `{detail['packet_index']}` {detail['direction']} len `{detail['length']}` entries `{len(detail['entries'])}`"
        )
        for entry in detail["entries"][:40]:
            lines.append(
                f"  - offset `{entry['offset']}` len `{entry['record_length']}` name_len `{entry['name_length']}` name `{entry['name']}` tail `{entry['tail_hex'][:48]}`"
            )
    lines.append("")

    lines.append("## Notes")
    lines.append("")
    lines.append("- This is a triage artifact, not a complete protocol specification.")
    lines.append("- TCP payload boundaries are not treated as final application message boundaries.")
    lines.append("- Candidate labels should be verified against IDA/server code and controlled captures.")
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--server-ip", default="149.62.44.202")
    parser.add_argument("--game-port", type=int, default=None)
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--md-out", type=Path, required=True)
    parser.add_argument(
        "--show-session-token",
        action="store_true",
        help="UNSAFE: include the reusable gameplay session token in reports (default: redacted)",
    )
    args = parser.parse_args()

    all_records = load_payload_records(
        args.pcap,
        args.server_ip,
        show_session_token=args.show_session_token,
    )
    game_port = choose_game_port(all_records, args.game_port)
    game_records = filter_game_records(all_records, args.server_ip, game_port)

    # Keep raw payloads for deeper parsers.
    packets = rdpcap(str(args.pcap))
    raw_by_packet = {
        idx: bytes(pkt[Raw].load)
        for idx, pkt in enumerate(packets)
        if Raw in pkt
    }

    summary = summarize(game_records, game_port)
    write_reports(
        summary,
        game_records,
        raw_by_packet,
        args.json_out,
        args.md_out,
        args.pcap,
        args.server_ip,
    )

    print(f"Wrote {args.json_out}")
    print(f"Wrote {args.md_out}")


if __name__ == "__main__":
    main()
