#!/usr/bin/env python3
"""Parse controlled Pwn Adventure 3 gameplay captures as TCP byte streams.

The earlier triage script intentionally worked at TCP payload granularity. This
script is stricter: it reconstructs the gameplay TCP stream and then splits
application messages using the command/event formats recovered from IDA.
"""

from __future__ import annotations

import argparse
import json
import math
import struct
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from scapy.all import IP, TCP, Raw, rdpcap  # type: ignore


KNOWN_TAGS = {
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


REDACTED_SESSION_TOKEN = "<redacted>"


S2C_EVENT_TAGS = {
    b"\x00\x00",
    b"#*",
    b"#f",
    b"#s",
    b"-9",
    b"$$",
    b"++",
    b"\xe2\x18",
    b"^d",
    b"cd",
    b"ch",
    b"cp",
    b"ev",
    b"fr",
    b"la",
    b"lh",
    b"ma",
    b"mk",
    b"mv",
    b"pp",
    b"ps",
    b"pu",
    b"q>",
    b"q=",
    b"rt",
    b"rs",
    b"s=",
    b"st",
    b"tr",
    b"xx",
}


def tag_text(tag: bytes) -> str:
    if len(tag) != 2:
        return ""
    if all(32 <= b < 127 for b in tag):
        return tag.decode("ascii", errors="replace")
    return ".."


def le16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def le32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def f32(data: bytes, off: int) -> float:
    return struct.unpack_from("<f", data, off)[0]


def i8(data: bytes, off: int) -> int:
    return struct.unpack_from("<b", data, off)[0]


def decode_ascii(data: bytes) -> str:
    return data.decode("ascii", errors="replace")


def find_next_tag(data: bytes, start: int) -> int | None:
    best = None
    for tag in KNOWN_TAGS:
        pos = data.find(tag, start)
        if pos >= 0 and (best is None or pos < best):
            best = pos
    return best


@dataclass
class TcpStream:
    direction: str
    src: str
    sport: int
    dst: str
    dport: int
    payload_bytes: int
    payload_packets: int
    gaps: list[dict]
    data: bytes


@dataclass
class Message:
    direction: str
    offset: int
    length: int
    tag_hex: str
    tag_ascii: str
    kind: str
    fields: dict
    hex_preview: str


def reassemble_segments(segments: list[tuple[int, int, bytes]]) -> tuple[bytes, list[dict]]:
    """Reassemble a single TCP direction from (packet_index, seq, payload)."""
    if not segments:
        return b"", []
    ordered = sorted(segments, key=lambda row: (row[1], row[0]))
    data = bytearray()
    gaps = []
    next_seq = ordered[0][1]
    for packet_index, seq, payload in ordered:
        if not payload:
            continue
        if seq > next_seq:
            gap_len = seq - next_seq
            gaps.append(
                {
                    "after_seq": next_seq,
                    "before_seq": seq,
                    "length": gap_len,
                    "packet_index": packet_index,
                }
            )
            data.extend(b"\x00" * gap_len)
            next_seq = seq
        overlap = max(0, next_seq - seq)
        if overlap >= len(payload):
            continue
        data.extend(payload[overlap:])
        next_seq = seq + len(payload)
    return bytes(data), gaps


def infer_game_port(packets, server_ip: str, preferred: int | None) -> int:
    if preferred is not None:
        return preferred
    counts: Counter[int] = Counter()
    for pkt in packets:
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]
        if ip.src != server_ip and ip.dst != server_ip:
            continue
        payload_len = len(bytes(pkt[Raw].load))
        for port in (int(tcp.sport), int(tcp.dport)):
            if 3000 <= port <= 3010:
                counts[port] += payload_len
    if not counts:
        raise SystemExit("Could not infer gameplay port in 3000-3010")
    return counts.most_common(1)[0][0]


def extract_streams(pcap_path: Path, server_ip: str, game_port: int | None) -> tuple[int, dict[str, TcpStream]]:
    packets = rdpcap(str(pcap_path))
    port = infer_game_port(packets, server_ip, game_port)
    c2s_segments: list[tuple[int, int, bytes]] = []
    s2c_segments: list[tuple[int, int, bytes]] = []
    c2s_meta = None
    s2c_meta = None

    for idx, pkt in enumerate(packets):
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]
        payload = bytes(pkt[Raw].load)
        if ip.dst == server_ip and int(tcp.dport) == port:
            c2s_segments.append((idx, int(tcp.seq), payload))
            c2s_meta = (ip.src, int(tcp.sport), ip.dst, int(tcp.dport))
        elif ip.src == server_ip and int(tcp.sport) == port:
            s2c_segments.append((idx, int(tcp.seq), payload))
            s2c_meta = (ip.src, int(tcp.sport), ip.dst, int(tcp.dport))

    c2s_data, c2s_gaps = reassemble_segments(c2s_segments)
    s2c_data, s2c_gaps = reassemble_segments(s2c_segments)
    if c2s_meta is None or s2c_meta is None:
        raise SystemExit(f"Missing gameplay stream in {pcap_path}")

    streams = {
        "C->S": TcpStream(
            "C->S",
            c2s_meta[0],
            c2s_meta[1],
            c2s_meta[2],
            c2s_meta[3],
            len(c2s_data),
            len(c2s_segments),
            c2s_gaps,
            c2s_data,
        ),
        "S->C": TcpStream(
            "S->C",
            s2c_meta[0],
            s2c_meta[1],
            s2c_meta[2],
            s2c_meta[3],
            len(s2c_data),
            len(s2c_segments),
            s2c_gaps,
            s2c_data,
        ),
    }
    return port, streams


def make_message(direction: str, data: bytes, off: int, length: int, kind: str, fields: dict) -> Message:
    chunk = data[off : off + length]
    tag = chunk[:2]
    return Message(
        direction=direction,
        offset=off,
        length=length,
        tag_hex=tag.hex(),
        tag_ascii=tag_text(tag),
        kind=kind,
        fields=fields,
        hex_preview=chunk[:64].hex(),
    )


def parse_string(data: bytes, off: int) -> tuple[str, int] | None:
    if off + 2 > len(data):
        return None
    n = le16(data, off)
    start = off + 2
    end = start + n
    if end > len(data):
        return None
    return decode_ascii(data[start:end]), 2 + n


def parse_mv_fields(data: bytes, off: int) -> dict:
    return {
        "x": f32(data, off + 2),
        "y": f32(data, off + 6),
        "z": f32(data, off + 10),
        "rot16": [le16(data, off + 14), le16(data, off + 16), le16(data, off + 18)],
        "forward_i8": i8(data, off + 20),
        "strafe_i8": i8(data, off + 21),
    }


def parse_rotation16(data: bytes, off: int) -> list[int]:
    return [le16(data, off), le16(data, off + 2), le16(data, off + 4)]


def parse_vector16(data: bytes, off: int) -> list[int]:
    return [
        struct.unpack_from("<h", data, off)[0],
        struct.unpack_from("<h", data, off + 2)[0],
        struct.unpack_from("<h", data, off + 4)[0],
    ]


def parse_c2s(data: bytes, show_session_token: bool = False) -> list[Message]:
    messages: list[Message] = []
    off = 0
    if len(data) >= 6 and data[:2] not in KNOWN_TAGS:
        n = le16(data, 4)
        if 0 < n < 256 and 6 + n <= len(data):
            token = decode_ascii(data[6 : 6 + n])
            message = make_message(
                "C->S",
                data,
                0,
                6 + n,
                "session_token",
                {
                    "character_id": le32(data, 0),
                    "token_length": n,
                    "token": token if show_session_token else REDACTED_SESSION_TOKEN,
                },
            )
            if not show_session_token:
                # Keep the preview valid hex and preserve its shape while
                # replacing every credential byte with a zero mask.
                message.hex_preview = (data[:6] + bytes(n))[:64].hex()
            messages.append(message)
            off = 6 + n

    while off < len(data):
        if off + 2 > len(data):
            messages.append(make_message("C->S", data, off, len(data) - off, "trailing_partial", {}))
            break
        tag = data[off : off + 2]
        if tag == b"mv" and off + 22 <= len(data):
            messages.append(make_message("C->S", data, off, 22, "move", parse_mv_fields(data, off)))
            off += 22
        elif tag == b"jp" and off + 3 <= len(data):
            messages.append(make_message("C->S", data, off, 3, "jump", {"state": data[off + 2]}))
            off += 3
        elif tag == b"rn" and off + 3 <= len(data):
            messages.append(make_message("C->S", data, off, 3, "sprint", {"state": data[off + 2]}))
            off += 3
        elif tag == b"#*" and (parsed := parse_string(data, off + 2)):
            text, used = parsed
            messages.append(make_message("C->S", data, off, 2 + used, "chat", {"text": text}))
            off += 2 + used
        elif tag == b"#>" and (parsed := parse_string(data, off + 2)):
            text, used = parsed
            messages.append(make_message("C->S", data, off, 2 + used, "npc_transition", {"state": text}))
            off += 2 + used
        elif tag == b"ft" and (first := parse_string(data, off + 2)):
            origin, used1 = first
            second = parse_string(data, off + 2 + used1)
            if second:
                dest, used2 = second
                messages.append(
                    make_message("C->S", data, off, 2 + used1 + used2, "fast_travel", {"origin": origin, "dest": dest})
                )
                off += 2 + used1 + used2
            else:
                messages.append(make_message("C->S", data, off, len(data) - off, "truncated_fast_travel", {}))
                break
        elif tag in {b"tp", b"ky"} and (parsed := parse_string(data, off + 2)):
            text, used = parsed
            kind = "teleport" if tag == b"tp" else "submit_dlc_key"
            messages.append(make_message("C->S", data, off, 2 + used, kind, {"text": text}))
            off += 2 + used
        elif tag == b"ee" and off + 6 <= len(data):
            messages.append(make_message("C->S", data, off, 6, "use", {"target_id": le32(data, off + 2)}))
            off += 6
        elif tag == b"*i" and (parsed := parse_string(data, off + 2)):
            name, used = parsed
            length = 2 + used + 12
            if off + length <= len(data):
                rot_off = off + 2 + used
                messages.append(
                    make_message(
                        "C->S",
                        data,
                        off,
                        length,
                        "activate",
                        {
                            "name": name,
                            "look_rotation": [
                                f32(data, rot_off),
                                f32(data, rot_off + 4),
                                f32(data, rot_off + 8),
                            ],
                        },
                    )
                )
                off += length
            else:
                messages.append(make_message("C->S", data, off, len(data) - off, "truncated_activate", {}))
                break
        elif tag == b"pv" and off + 3 <= len(data):
            messages.append(make_message("C->S", data, off, 3, "pvp_desired", {"state": data[off + 2]}))
            off += 3
        elif tag == b"\x00\x00":
            messages.append(make_message("C->S", data, off, 2, "command_loop_end", {}))
            off += 2
        else:
            next_off = find_next_tag(data, off + 1)
            if next_off is None:
                next_off = len(data)
            messages.append(make_message("C->S", data, off, next_off - off, "unknown_or_unparsed", {}))
            off = next_off
    return messages


def parse_s2c(data: bytes) -> list[Message]:
    messages: list[Message] = []
    off = 0
    if len(data) >= 16 and data[:2] not in KNOWN_TAGS:
        initial_len = 16
        if len(data) >= 20 and data[18:20] in S2C_EVENT_TAGS:
            initial_len = 18
        elif len(data) >= 24 and data[22:24] in S2C_EVENT_TAGS:
            initial_len = 22
        fields = {
            "actor_id": le32(data, 0),
            "x": f32(data, 4),
            "y": f32(data, 8),
            "z": f32(data, 12),
        }
        if initial_len >= 18:
            fields["extra16"] = le16(data, 16)
        if initial_len >= 22:
            fields["rot16_tail"] = [le16(data, 18), le16(data, 20)]
        messages.append(make_message("S->C", data, 0, initial_len, "initial_spawn_response", fields))
        off = initial_len

    while off < len(data):
        if off + 2 > len(data):
            messages.append(make_message("S->C", data, off, len(data) - off, "trailing_partial", {}))
            break
        tag = data[off : off + 2]
        if tag == b"\x00\x00":
            messages.append(make_message("S->C", data, off, 2, "event_batch_end", {}))
            off += 2
        elif tag == b"mk" and off + 13 <= len(data):
            name_len = le16(data, off + 11)
            length = 35 + name_len
            if off + length <= len(data):
                fields = {
                    "actor_id": le32(data, off + 2),
                    "owner_id": le32(data, off + 6),
                    "is_character": data[off + 10],
                    "blueprint": decode_ascii(data[off + 13 : off + 13 + name_len]),
                    "x": f32(data, off + 13 + name_len),
                    "y": f32(data, off + 17 + name_len),
                    "z": f32(data, off + 21 + name_len),
                    "rot16": [
                        le16(data, off + 25 + name_len),
                        le16(data, off + 27 + name_len),
                        le16(data, off + 29 + name_len),
                    ],
                    "health": le32(data, off + 31 + name_len),
                }
                messages.append(make_message("S->C", data, off, length, "actor_spawn", fields))
                off += length
            else:
                messages.append(make_message("S->C", data, off, len(data) - off, "truncated_actor_spawn", {}))
                break
        elif tag == b"#*" and off + 8 <= len(data):
            n = le16(data, off + 6)
            length = 8 + n
            if off + length <= len(data):
                messages.append(
                    make_message(
                        "S->C",
                        data,
                        off,
                        length,
                        "chat_event",
                        {"player_id": le32(data, off + 2), "text": decode_ascii(data[off + 8 : off + 8 + n])},
                    )
                )
                off += length
            else:
                messages.append(make_message("S->C", data, off, len(data) - off, "truncated_chat_event", {}))
                break
        elif tag == b"#s" and off + 8 <= len(data):
            n = le16(data, off + 6)
            length = 8 + n
            if off + length <= len(data):
                messages.append(
                    make_message(
                        "S->C",
                        data,
                        off,
                        length,
                        "npc_state_event",
                        {"actor_id": le32(data, off + 2), "state": decode_ascii(data[off + 8 : off + 8 + n])},
                    )
                )
                off += length
            else:
                messages.append(make_message("S->C", data, off, len(data) - off, "truncated_npc_state_event", {}))
                break
        elif tag == b"#f":
            messages.append(make_message("S->C", data, off, 2, "npc_end_event", {}))
            off += 2
        elif tag == b"ma" and off + 6 <= len(data):
            messages.append(make_message("S->C", data, off, 6, "mana_update_event", {"mana": le32(data, off + 2)}))
            off += 6
        elif tag == b"st" and off + 9 <= len(data):
            n = le16(data, off + 6)
            length = 9 + n
            if off + length <= len(data):
                messages.append(
                    make_message(
                        "S->C",
                        data,
                        off,
                        length,
                        "state_event",
                        {
                            "actor_id": le32(data, off + 2),
                            "name": decode_ascii(data[off + 8 : off + 8 + n]),
                            "state": data[off + 8 + n],
                        },
                    )
                )
                off += length
            else:
                messages.append(make_message("S->C", data, off, len(data) - off, "truncated_state_event", {}))
                break
        elif tag == b"pp" and off + 32 <= len(data):
            messages.append(
                make_message(
                    "S->C",
                    data,
                    off,
                    32,
                    "player_position_event",
                    {
                        "actor_id": le32(data, off + 2),
                        "x": f32(data, off + 6),
                        "y": f32(data, off + 10),
                        "z": f32(data, off + 14),
                        "rot16": parse_rotation16(data, off + 18),
                        "velocity16": parse_vector16(data, off + 24),
                        "forward_i8": i8(data, off + 30),
                        "strafe_i8": i8(data, off + 31),
                    },
                )
            )
            off += 32
        elif tag == b"ps" and off + 30 <= len(data):
            messages.append(
                make_message(
                    "S->C",
                    data,
                    off,
                    30,
                    "position_velocity_event",
                    {
                        "actor_id": le32(data, off + 2),
                        "x": f32(data, off + 6),
                        "y": f32(data, off + 10),
                        "z": f32(data, off + 14),
                        "rot16": parse_rotation16(data, off + 18),
                        "velocity16": parse_vector16(data, off + 24),
                    },
                )
            )
            off += 30
        elif tag == b"mv" and off + 24 <= len(data):
            messages.append(
                make_message(
                    "S->C",
                    data,
                    off,
                    24,
                    "position_event",
                    {
                        "actor_id": le32(data, off + 2),
                        "x": f32(data, off + 6),
                        "y": f32(data, off + 10),
                        "z": f32(data, off + 14),
                        "rot16": parse_rotation16(data, off + 18),
                    },
                )
            )
            off += 24
        elif tag == b"xx" and off + 6 <= len(data):
            messages.append(make_message("S->C", data, off, 6, "actor_destroy_event", {"actor_id": le32(data, off + 2)}))
            off += 6
        else:
            next_off = find_next_tag(data, off + 1)
            if next_off is None:
                next_off = len(data)
            messages.append(make_message("S->C", data, off, next_off - off, "unknown_or_unparsed", {}))
            off = next_off
    return messages


def summarize_messages(messages: list[Message]) -> dict:
    counts = Counter(m.kind for m in messages)
    tag_counts = Counter(f"{m.tag_hex}/{m.tag_ascii}" for m in messages)
    mv = [m for m in messages if m.kind == "move"]
    mv_stats = None
    if mv:
        xs = [m.fields["x"] for m in mv]
        ys = [m.fields["y"] for m in mv]
        zs = [m.fields["z"] for m in mv]
        fwds = [m.fields["forward_i8"] for m in mv]
        strafes = [m.fields["strafe_i8"] for m in mv]
        first = mv[0].fields
        last = mv[-1].fields
        mv_stats = {
            "count": len(mv),
            "first_pos": [first["x"], first["y"], first["z"]],
            "last_pos": [last["x"], last["y"], last["z"]],
            "delta_pos": [last["x"] - first["x"], last["y"] - first["y"], last["z"] - first["z"]],
            "path_delta_xy": math.hypot(last["x"] - first["x"], last["y"] - first["y"]),
            "x_range": [min(xs), max(xs)],
            "y_range": [min(ys), max(ys)],
            "z_range": [min(zs), max(zs)],
            "forward_i8_counts": Counter(fwds).most_common(),
            "strafe_i8_counts": Counter(strafes).most_common(),
            "nonzero_forward": sum(1 for v in fwds if v),
            "nonzero_strafe": sum(1 for v in strafes if v),
        }
    interesting = [
        asdict(m)
        for m in messages
        if m.kind
        not in {
            "move",
            "event_batch_end",
            "initial_spawn_response",
            "actor_spawn",
        }
    ]
    return {
        "message_count": len(messages),
        "kind_counts": counts.most_common(),
        "tag_counts": tag_counts.most_common(),
        "mv_stats": mv_stats,
        "interesting_messages": interesting[:100],
        "unknown_messages": [asdict(m) for m in messages if m.kind in {"unknown_or_unparsed", "truncated_actor_spawn"}][:50],
    }


def parse_capture(
    pcap_path: Path,
    server_ip: str,
    game_port: int | None,
    show_session_token: bool = False,
) -> dict:
    port, streams = extract_streams(pcap_path, server_ip, game_port)
    c2s_messages = parse_c2s(
        streams["C->S"].data,
        show_session_token=show_session_token,
    )
    s2c_messages = parse_s2c(streams["S->C"].data)
    return {
        "pcap": str(pcap_path),
        "game_port": port,
        "streams": {
            name: {
                **asdict(stream),
                "data": None,
            }
            for name, stream in streams.items()
        },
        "messages": {
            "C->S": [asdict(m) for m in c2s_messages],
            "S->C": [asdict(m) for m in s2c_messages],
        },
        "summary": {
            "C->S": summarize_messages(c2s_messages),
            "S->C": summarize_messages(s2c_messages),
        },
    }


def write_markdown(results: list[dict], md_path: Path) -> None:
    lines = ["# 04 Controlled Capture Stream Parse", ""]
    lines.append("This report parses reconstructed gameplay TCP streams, not individual TCP payloads.")
    lines.append("")
    for result in results:
        pcap = Path(result["pcap"]).name
        lines.append(f"## `{pcap}`")
        lines.append("")
        lines.append(f"- Gameplay port: `{result['game_port']}`")
        for direction in ("C->S", "S->C"):
            stream = result["streams"][direction]
            summary = result["summary"][direction]
            lines.append(f"- {direction}: `{stream['payload_packets']}` payload packets, `{stream['payload_bytes']}` stream bytes, `{summary['message_count']}` parsed messages")
            if stream["gaps"]:
                lines.append(f"  - TCP gaps observed: `{len(stream['gaps'])}`")
        lines.append("")
        lines.append("### C->S message kinds")
        lines.append("")
        for kind, count in result["summary"]["C->S"]["kind_counts"]:
            lines.append(f"- `{kind}`: `{count}`")
        mv_stats = result["summary"]["C->S"]["mv_stats"]
        if mv_stats:
            lines.append("")
            lines.append("### Movement summary")
            lines.append("")
            lines.append(f"- `mv` count: `{mv_stats['count']}`")
            lines.append(f"- first position: `{mv_stats['first_pos']}`")
            lines.append(f"- last position: `{mv_stats['last_pos']}`")
            lines.append(f"- delta position: `{mv_stats['delta_pos']}`")
            lines.append(f"- XY distance between first and last sample: `{mv_stats['path_delta_xy']:.3f}`")
            lines.append(f"- forward byte counts: `{mv_stats['forward_i8_counts'][:10]}`")
            lines.append(f"- strafe byte counts: `{mv_stats['strafe_i8_counts'][:10]}`")
        interesting = result["summary"]["C->S"]["interesting_messages"]
        if interesting:
            lines.append("")
            lines.append("### Interesting C->S messages")
            lines.append("")
            for msg in interesting[:20]:
                lines.append(
                    f"- off `{msg['offset']}` len `{msg['length']}` `{msg['tag_ascii']}` `{msg['kind']}` fields `{msg['fields']}`"
                )
        s_interesting = result["summary"]["S->C"]["interesting_messages"]
        if s_interesting:
            lines.append("")
            lines.append("### Interesting S->C messages")
            lines.append("")
            for msg in s_interesting[:20]:
                lines.append(
                    f"- off `{msg['offset']}` len `{msg['length']}` `{msg['tag_ascii']}` `{msg['kind']}` fields `{msg['fields']}`"
                )
        unknown_count = len(result["summary"]["C->S"]["unknown_messages"]) + len(result["summary"]["S->C"]["unknown_messages"])
        lines.append("")
        lines.append(f"- Unknown/truncated parsed messages shown in JSON: `{unknown_count}`")
        lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("pcaps", nargs="+", type=Path)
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

    results = [
        parse_capture(
            path,
            args.server_ip,
            args.game_port,
            show_session_token=args.show_session_token,
        )
        for path in args.pcaps
    ]
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    write_markdown(results, args.md_out)
    print(f"Wrote {args.json_out}")
    print(f"Wrote {args.md_out}")


if __name__ == "__main__":
    main()
