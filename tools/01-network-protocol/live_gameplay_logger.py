#!/usr/bin/env python3
"""Live read-only gameplay protocol logger for Pwn Adventure 3.

This logger uses tshark to capture packets from the real client/server
connection. It does not proxy or modify traffic. Payload bytes are appended to
per-direction buffers and parsed with the Step 04 message formats.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from parse_controlled_captures import (
    Message,
    decode_ascii,
    f32,
    i8,
    le16,
    le32,
    parse_mv_fields,
    parse_rotation16,
    parse_string,
    parse_vector16,
    tag_text,
)

from scapy.all import IP, TCP, Raw, rdpcap  # type: ignore


DEFAULT_SERVER_IP = "149.62.44.202"
DEFAULT_GAME_PORT = 3002
DEFAULT_TSHARK_WIN = "/mnt/c/Program Files/Wireshark/tshark.exe"
DEFAULT_LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
C2S_COMMAND_TAGS = {
    b"#*",
    b"#>",
    b"*i",
    b"01",
    b"fr",
    b"ee",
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
    b"\x00\x00",
}

S2C_EVENT_TAGS = {
    b"\x00\x00",
    b"#*",
    b"#f",
    b"#s",
    b"01",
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


KNOWN_CIRCUIT_STAGES = {"Stage1", "Stage2", "Stage3", "Stage4", "FinalStage"}


def packed_bool_bytes(bit_count: int) -> int:
    return (bit_count + 7) // 8


@dataclass
class ConnectionState:
    id: int
    client_ip: str
    client_port: int
    stream_id: str
    c2s_tcp: "TcpSequenceReassembler"
    s2c_tcp: "TcpSequenceReassembler"
    c2s: "StreamParser"
    s2c: "StreamParser"
    formatter: "HumanFormatter"


class TcpSequenceReassembler:
    """Incrementally emit only contiguous, previously unseen TCP bytes.

    Packet capture APIs expose TCP *segments*, not an application byte stream.
    Segments can be retransmitted, overlap, or arrive out of order.  Feeding
    every captured payload directly to ``StreamParser`` duplicates bytes on a
    retransmission and can permanently desynchronise message framing.

    This small reassembler is deliberately direction-local.  It tracks the
    next sequence number, buffers future segments until a gap is filled, trims
    overlap, and handles 32-bit sequence-number wraparound.  A capture that
    starts in the middle of an existing connection still begins at the first
    payload it sees; bytes sent before capture started cannot be reconstructed.
    """

    _SEQ_MOD = 1 << 32
    _SEQ_HALF = 1 << 31

    def __init__(self) -> None:
        self.next_seq: int | None = None
        self.pending: list[tuple[int, bytes]] = []
        self.retransmitted_bytes = 0
        self.out_of_order_segments = 0

    def _unwrap(self, seq: int) -> int:
        seq &= 0xFFFFFFFF
        if self.next_seq is None:
            return seq
        base = self.next_seq & ~(self._SEQ_MOD - 1)
        candidate = base | seq
        if candidate - self.next_seq > self._SEQ_HALF:
            candidate -= self._SEQ_MOD
        elif self.next_seq - candidate > self._SEQ_HALF:
            candidate += self._SEQ_MOD
        return candidate

    @property
    def pending_bytes(self) -> int:
        return sum(len(payload) for _seq, payload in self.pending)

    def push(self, seq: int, payload: bytes) -> bytes:
        if not payload:
            return b""

        absolute_seq = self._unwrap(seq)
        if self.next_seq is None:
            self.next_seq = absolute_seq

        if absolute_seq > self.next_seq:
            self.out_of_order_segments += 1
            self.pending.append((absolute_seq, payload))
            self.pending.sort(key=lambda item: item[0])
            return b""

        emitted = bytearray()
        self._consume(absolute_seq, payload, emitted)

        while self.pending and self.pending[0][0] <= self.next_seq:
            pending_seq, pending_payload = self.pending.pop(0)
            self._consume(pending_seq, pending_payload, emitted)

        return bytes(emitted)

    def _consume(self, seq: int, payload: bytes, emitted: bytearray) -> None:
        assert self.next_seq is not None
        overlap = max(0, self.next_seq - seq)
        if overlap:
            self.retransmitted_bytes += min(overlap, len(payload))
        if overlap >= len(payload):
            return
        unseen = payload[overlap:]
        emitted.extend(unseen)
        self.next_seq += len(unseen)


class StreamParser:
    def __init__(self, direction: str):
        self.direction = direction
        self.buf = bytearray()
        self.stream_offset = 0
        self.initial_done = False
        self.session_done = False

    def append(self, payload: bytes) -> list[Message]:
        self.buf.extend(payload)
        messages: list[Message] = []
        while True:
            parsed = self._parse_one()
            if parsed is None:
                break
            msg, used = parsed
            messages.append(msg)
            del self.buf[:used]
            self.stream_offset += used
        return messages

    def _message(self, length: int, kind: str, fields: dict) -> Message:
        chunk = bytes(self.buf[:length])
        tag = chunk[:2]
        return Message(
            direction=self.direction,
            offset=self.stream_offset,
            length=length,
            tag_hex=tag.hex(),
            tag_ascii=tag_text(tag),
            kind=kind,
            fields=fields,
            hex_preview=chunk[:64].hex(),
        )

    def _parse_one(self) -> tuple[Message, int] | None:
        if self.direction == "C->S":
            return self._parse_c2s_one()
        return self._parse_s2c_one()

    def _parse_c2s_one(self) -> tuple[Message, int] | None:
        data = self.buf
        if not self.session_done:
            if len(data) >= 2 and bytes(data[:2]) in C2S_COMMAND_TAGS:
                self.session_done = True
            else:
                if len(data) < 6:
                    return None
                n = le16(data, 4)
                if not (0 < n < 128):
                    return self._unknown_or_resync()
                length = 6 + n
                if len(data) < length:
                    return None
                token_bytes = bytes(data[6:length])
                if any(b < 32 or b >= 127 for b in token_bytes):
                    return self._unknown_or_resync()
                token = decode_ascii(token_bytes)
                msg = self._message(
                    length,
                    "session_token",
                    {"character_id": le32(data, 0), "token_length": n, "token": token},
                )
                self.session_done = True
                return msg, length

        if len(data) < 2:
            return None
        tag = bytes(data[:2])
        if tag == b"mv":
            if len(data) < 6:
                return None
            if len(data) < 22:
                return None
            return self._message(22, "move", parse_mv_fields(data, 0)), 22
        if tag == b"jp":
            if len(data) < 3:
                return None
            return self._message(3, "jump", {"state": data[2]}), 3
        if tag == b"rn":
            if len(data) < 3:
                return None
            return self._message(3, "sprint", {"state": data[2]}), 3
        if tag == b"#*":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            text, used = parsed
            length = 2 + used
            return self._message(length, "chat", {"text": text}), length
        if tag == b"#>":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            text, used = parsed
            length = 2 + used
            return self._message(length, "npc_transition", {"state": text}), length
        if tag == b"ft":
            first = parse_string(data, 2)
            if first is None:
                return None
            origin, used1 = first
            second = parse_string(data, 2 + used1)
            if second is None:
                return None
            dest, used2 = second
            length = 2 + used1 + used2
            return self._message(length, "fast_travel", {"origin": origin, "dest": dest}), length
        if tag in {b"tp", b"ky"}:
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            text, used = parsed
            kind = "teleport" if tag == b"tp" else "submit_dlc_key"
            length = 2 + used
            return self._message(length, kind, {"text": text}), length
        if tag == b"ee":
            if len(data) < 6:
                return None
            return self._message(6, "use", {"target_id": le32(data, 2)}), 6
        if tag == b"*i":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            name, used = parsed
            length = 2 + used + 12
            if len(data) < length:
                return None
            rot_off = 2 + used
            return (
                self._message(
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
                ),
                length,
            )
        if tag == b"01":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            stage, used = parsed
            length = 2 + used + 4
            if len(data) < length:
                return None
            if stage not in KNOWN_CIRCUIT_STAGES:
                return self._unknown_or_resync()
            state = le32(data, 2 + used)
            return (
                self._message(
                    length,
                    "circuit_input",
                    {
                        "stage": stage,
                        "state": state,
                        "state_hex": f"0x{state:08x}",
                        "state_bytes": data[2 + used : 2 + used + 4].hex(),
                    },
                ),
                length,
            )
        if tag == b"pv":
            if len(data) < 3:
                return None
            return self._message(3, "pvp_desired", {"state": data[2]}), 3
        if tag == b"s=":
            if len(data) < 3:
                return None
            return self._message(3, "set_current_slot", {"slot": data[2]}), 3
        if tag == b"q=":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            quest, used = parsed
            length = 2 + used
            return self._message(length, "set_current_quest", {"quest": quest}), length
        if tag == b"fr":
            if len(data) < 3:
                return None
            return self._message(3, "fire_request", {"state": data[2]}), 3
        if tag == b"rs":
            return self._message(2, "respawn_request", {}), 2
        if tag == b"\x00\x00":
            return self._message(2, "command_loop_end", {}), 2
        return self._unknown_or_resync()

    def _parse_s2c_one(self) -> tuple[Message, int] | None:
        data = self.buf
        if not self.initial_done:
            if len(data) < 16:
                return None
            tag = bytes(data[:2])
            if tag not in S2C_EVENT_TAGS:
                initial_len = 16
                if len(data) >= 20 and bytes(data[18:20]) in S2C_EVENT_TAGS:
                    initial_len = 18
                elif len(data) >= 24 and bytes(data[22:24]) in S2C_EVENT_TAGS:
                    initial_len = 22
                elif len(data) < 24:
                    return None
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
                self.initial_done = True
                return self._message(initial_len, "initial_spawn_response", fields), initial_len
            self.initial_done = True

        if len(data) < 2:
            return None
        tag = bytes(data[:2])
        if tag == b"\x00\x00":
            return self._message(2, "event_batch_end", {}), 2
        if tag == b"mk":
            if len(data) < 13:
                return None
            name_len = le16(data, 11)
            length = 35 + name_len
            if len(data) < length:
                return None
            fields = {
                "actor_id": le32(data, 2),
                "owner_id": le32(data, 6),
                "is_character": data[10],
                "blueprint": decode_ascii(bytes(data[13 : 13 + name_len])),
                "x": f32(data, 13 + name_len),
                "y": f32(data, 17 + name_len),
                "z": f32(data, 21 + name_len),
                "rot16": [
                    le16(data, 25 + name_len),
                    le16(data, 27 + name_len),
                    le16(data, 29 + name_len),
                ],
                "health": le32(data, 31 + name_len),
            }
            return self._message(length, "actor_spawn", fields), length
        if tag == b"#*":
            if len(data) < 8:
                return None
            n = le16(data, 6)
            length = 8 + n
            if len(data) < length:
                return None
            return (
                self._message(
                    length,
                    "chat_event",
                    {"player_id": le32(data, 2), "text": decode_ascii(bytes(data[8 : 8 + n]))},
                ),
                length,
            )
        if tag == b"#s":
            if len(data) < 8:
                return None
            n = le16(data, 6)
            length = 8 + n
            if len(data) < length:
                return None
            return (
                self._message(
                    length,
                    "npc_state_event",
                    {"actor_id": le32(data, 2), "state": decode_ascii(bytes(data[8 : 8 + n]))},
                ),
                length,
            )
        if tag == b"#f":
            return self._message(2, "npc_end_event", {}), 2
        if tag == b"$$":
            if len(data) < 6:
                return None
            return self._message(6, "npc_shop_event", {"actor_id": le32(data, 2)}), 6
        if tag == b"01":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            stage, used = parsed
            if stage not in KNOWN_CIRCUIT_STAGES:
                return self._unknown_or_resync()
            off = 2 + used
            if len(data) < off + 6:
                return None
            state = le32(data, off)
            node_count = le16(data, off + 4)
            if node_count > 4096:
                return self._unknown_or_resync()
            output_len = packed_bool_bytes(node_count)
            length = off + 6 + output_len
            if len(data) < length:
                return None
            output = bytes(data[off + 6 : length])
            return (
                self._message(
                    length,
                    "circuit_output_event",
                    {
                        "stage": stage,
                        "state": state,
                        "state_hex": f"0x{state:08x}",
                        "state_bytes": data[off : off + 4].hex(),
                        "node_count": node_count,
                        "output_hex": output.hex(),
                    },
                ),
                length,
            )
        if tag == b"++":
            if len(data) < 10:
                return None
            health = le32(data, 6)
            signed_health = health if health < 0x80000000 else health - 0x100000000
            return (
                self._message(
                    10,
                    "health_update_event",
                    {"actor_id": le32(data, 2), "health": health, "signed_health": signed_health},
                ),
                10,
            )
        if tag == b"-9":
            if len(data) < 12:
                return None
            parsed = parse_string(data, 10)
            if parsed is None:
                return None
            item_name, used = parsed
            length = 10 + used
            return (
                self._message(
                    length,
                    "kill_event",
                    {
                        "actor_id": le32(data, 2),
                        "killer_id": le32(data, 6),
                        "item_name": item_name,
                    },
                ),
                length,
            )
        if tag == b"ma":
            if len(data) < 6:
                return None
            return self._message(6, "mana_update_event", {"mana": le32(data, 2)}), 6
        if tag == b"cd":
            if len(data) < 6:
                return None
            count = le32(data, 2)
            signed_count = count if count < 0x80000000 else count - 0x100000000
            return (
                self._message(
                    6,
                    "countdown_update_event",
                    {"count": count, "signed_count": signed_count},
                ),
                6,
            )
        if tag == b"\xe2\x18":
            if len(data) < 7:
                return None
            count = le32(data, 3)
            signed_count = count if count < 0x80000000 else count - 0x100000000
            return (
                self._message(
                    7,
                    "pvp_countdown_update_event",
                    {"enabled": bool(data[2]), "count": count, "signed_count": signed_count},
                ),
                7,
            )
        if tag == b"ev":
            title_parsed = parse_string(data, 2)
            if title_parsed is None:
                return None
            title, used1 = title_parsed
            msg_parsed = parse_string(data, 2 + used1)
            if msg_parsed is None:
                return None
            msg, used2 = msg_parsed
            length = 2 + used1 + used2
            return self._message(length, "display_event", {"title": title, "message": msg}), length
        if tag == b"la":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            name, used = parsed
            length = 2 + used + 4
            if len(data) < length:
                return None
            return (
                self._message(
                    length,
                    "loaded_ammo_event",
                    {"name": name, "ammo": le32(data, 2 + used)},
                ),
                length,
            )
        if tag == b"lh":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            item_name, used = parsed
            length = 2 + used
            return self._message(length, "last_hit_by_item_event", {"item_name": item_name}), length
        if tag == b"s=":
            if len(data) < 3:
                return None
            return self._message(3, "current_slot_event", {"slot": data[2]}), 3
        if tag == b"cp":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            name, used = parsed
            length = 2 + used + 4
            if len(data) < length:
                return None
            return self._message(length, "add_item_event", {"name": name, "count": le32(data, 2 + used)}), length
        if tag in {b"q=", b"^d"}:
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            quest, used = parsed
            length = 2 + used
            kind = "set_current_quest_event" if tag == b"q=" else "complete_quest_event"
            return self._message(length, kind, {"quest": quest}), length
        if tag == b"q>":
            first = parse_string(data, 2)
            if first is None:
                return None
            quest, used1 = first
            second = parse_string(data, 2 + used1)
            if second is None:
                return None
            state, used2 = second
            length = 2 + used1 + used2
            return self._message(length, "advance_quest_event", {"quest": quest, "state": state}), length
        if tag == b"ch":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            name, used = parsed
            length = 2 + used
            return self._message(length, "region_change_event", {"name": name}), length
        if tag == b"pu":
            parsed = parse_string(data, 2)
            if parsed is None:
                return None
            text, used = parsed
            length = 2 + used
            return self._message(length, "picked_up_event", {"name": text}), length
        if tag == b"st":
            if len(data) < 9:
                return None
            n = le16(data, 6)
            length = 9 + n
            if len(data) < length:
                return None
            return (
                self._message(
                    length,
                    "state_event",
                    {
                        "actor_id": le32(data, 2),
                        "name": decode_ascii(bytes(data[8 : 8 + n])),
                        "state": data[8 + n],
                    },
                ),
                length,
            )
        if tag == b"pp":
            if len(data) < 32:
                return None
            return (
                self._message(
                    32,
                    "player_position_event",
                    {
                        "actor_id": le32(data, 2),
                        "x": f32(data, 6),
                        "y": f32(data, 10),
                        "z": f32(data, 14),
                        "rot16": parse_rotation16(data, 18),
                        "velocity16": parse_vector16(data, 24),
                        "forward_i8": i8(data, 30),
                        "strafe_i8": i8(data, 31),
                    },
                ),
                32,
            )
        if tag == b"ps":
            if len(data) < 30:
                return None
            return (
                self._message(
                    30,
                    "position_velocity_event",
                    {
                        "actor_id": le32(data, 2),
                        "x": f32(data, 6),
                        "y": f32(data, 10),
                        "z": f32(data, 14),
                        "rot16": parse_rotation16(data, 18),
                        "velocity16": parse_vector16(data, 24),
                    },
                ),
                30,
            )
        if tag == b"mv":
            if len(data) < 24:
                return None
            return (
                self._message(
                    24,
                    "position_event",
                    {
                        "actor_id": le32(data, 2),
                        "x": f32(data, 6),
                        "y": f32(data, 10),
                        "z": f32(data, 14),
                        "rot16": parse_rotation16(data, 18),
                    },
                ),
                24,
            )
        if tag == b"rt":
            if len(data) < 18:
                return None
            return (
                self._message(
                    18,
                    "relative_teleport_event",
                    {
                        "actor_id": le32(data, 2),
                        "x": f32(data, 6),
                        "y": f32(data, 10),
                        "z": f32(data, 14),
                    },
                ),
                18,
            )
        if tag == b"rs":
            if len(data) < 14:
                return None
            return (
                self._message(
                    14,
                    "respawn_this_player_event",
                    {"x": f32(data, 2), "y": f32(data, 6), "z": f32(data, 10)},
                ),
                14,
            )
        if tag == b"fr":
            if len(data) < 3:
                return None
            return self._message(3, "fire_request_event", {"state": data[2]}), 3
        if tag == b"tr":
            if len(data) < 8:
                return None
            parsed = parse_string(data, 6)
            if parsed is None:
                return None
            name, used = parsed
            length = 6 + used + 4
            if len(data) < length:
                return None
            return (
                self._message(
                    length,
                    "trigger_event",
                    {
                        "actor_id": le32(data, 2),
                        "name": name,
                        "target_id": le32(data, 6 + used),
                    },
                ),
                length,
            )
        if tag == b"xx":
            if len(data) < 6:
                return None
            return self._message(6, "actor_destroy_event", {"actor_id": le32(data, 2)}), 6
        return self._unknown_or_resync()

    def _unknown_or_resync(self) -> tuple[Message, int] | None:
        if not self.buf:
            return None
        # Drop one byte at a time. This keeps live logging moving if we hit an
        # event not yet modeled, while making the loss obvious in the log.
        return self._message(1, "unknown_byte", {"byte": self.buf[0]}), 1


class HumanFormatter:
    def __init__(
        self,
        show_move_every: int,
        show_spawn: bool,
        jsonl: bool,
        raw_unknown: bool,
        show_session_token: bool = False,
    ):
        self.show_move_every = max(0, show_move_every)
        self.show_spawn = show_spawn
        self.jsonl = jsonl
        self.raw_unknown = raw_unknown
        self.show_session_token = show_session_token
        self.move_count = 0
        self.batch_end_count = 0

    def format(self, msg: Message) -> str | None:
        if self.jsonl:
            record = asdict(msg)
            if msg.kind == "session_token" and not self.show_session_token:
                record["fields"]["token"] = "<redacted>"
            return json.dumps(record, ensure_ascii=False)

        direction = msg.direction
        fields = msg.fields
        kind = msg.kind
        if kind == "session_token":
            token = fields["token"] if self.show_session_token else "<redacted>"
            return (
                f"{direction} session character={fields['character_id']} "
                f"token_len={fields['token_length']} token={token}"
            )
        if kind == "initial_spawn_response":
            return f"{direction} initial spawn actor={fields['actor_id']} pos={fmt_pos(fields)}"
        if kind == "move":
            self.move_count += 1
            if self.show_move_every == 0 or self.move_count % self.show_move_every:
                return None
            return (
                f"{direction} move #{self.move_count} pos={fmt_pos(fields)} "
                f"fwd={fields['forward_i8']} strafe={fields['strafe_i8']}"
            )
        if kind == "event_batch_end":
            self.batch_end_count += 1
            return None
        if kind == "command_loop_end":
            return f"{direction} command loop ended"
        if kind == "jump":
            state = "pressed" if fields["state"] else "released"
            return f"{direction} jump {state}"
        if kind == "sprint":
            state = "on" if fields["state"] else "off"
            return f"{direction} run/sprint toggle {state}"
        if kind == "chat":
            return f'{direction} chat send "{safe_text(fields["text"])}"'
        if kind == "chat_event":
            return f'{direction} chat from actor={fields["player_id"]}: "{safe_text(fields["text"])}"'
        if kind == "teleport":
            return f'{direction} teleport "{safe_text(fields["text"])}"'
        if kind == "submit_dlc_key":
            return f'{direction} submit_dlc_key "{safe_text(fields["text"])}"'
        if kind == "use":
            return f"{direction} use/interact target={fields['target_id']}"
        if kind == "activate":
            return f'{direction} activate "{safe_text(fields["name"])}" look={tuple(round(v, 1) for v in fields["look_rotation"])}'
        if kind == "circuit_input":
            return (
                f'{direction} circuit input stage="{safe_text(fields["stage"])}" '
                f"state={fields['state_hex']} bytes={fields['state_bytes']}"
            )
        if kind == "circuit_output_event":
            return (
                f'{direction} circuit output stage="{safe_text(fields["stage"])}" '
                f"state={fields['state_hex']} bytes={fields['state_bytes']} "
                f"nodes={fields['node_count']} output={fields['output_hex']}"
            )
        if kind == "npc_shop_event":
            return f"{direction} NPC shop actor={fields['actor_id']}"
        if kind == "health_update_event":
            if fields["health"] == fields["signed_health"]:
                return f"{direction} actor={fields['actor_id']} health now {fields['health']}"
            return (
                f"{direction} actor={fields['actor_id']} health now {fields['signed_health']} "
                f"(raw={fields['health']})"
            )
        if kind == "kill_event":
            return (
                f'{direction} kill actor={fields["actor_id"]} '
                f'killer={fields["killer_id"]} item="{safe_text(fields["item_name"])}"'
            )
        if kind == "mana_update_event":
            return f"{direction} mana now {fields['mana']}"
        if kind == "countdown_update_event":
            return f"{direction} countdown {fields['signed_count']}"
        if kind == "pvp_countdown_update_event":
            state = "enabled" if fields["enabled"] else "disabled"
            return f"{direction} PvP countdown {state} {fields['signed_count']}"
        if kind == "display_event":
            return (
                f'{direction} display title="{safe_text(fields["title"])}" '
                f'message="{safe_text(fields["message"])}"'
            )
        if kind == "loaded_ammo_event":
            return f'{direction} loaded ammo "{safe_text(fields["name"])}" count={fields["ammo"]}'
        if kind == "last_hit_by_item_event":
            return f'{direction} last hit by item "{safe_text(fields["item_name"])}"'
        if kind == "add_item_event":
            return f'{direction} add item "{safe_text(fields["name"])}" count={fields["count"]}'
        if kind == "set_current_slot":
            return f"{direction} set current slot {fields['slot']}"
        if kind == "current_slot_event":
            return f"{direction} current slot now {fields['slot']}"
        if kind == "set_current_quest":
            return f'{direction} set current quest "{safe_text(fields["quest"])}"'
        if kind == "set_current_quest_event":
            return f'{direction} current quest "{safe_text(fields["quest"])}"'
        if kind == "advance_quest_event":
            return f'{direction} quest "{safe_text(fields["quest"])}" advanced to "{safe_text(fields["state"])}"'
        if kind == "complete_quest_event":
            return f'{direction} quest "{safe_text(fields["quest"])}" completed'
        if kind == "fire_request":
            return f"{direction} fire request state={fields['state']}"
        if kind == "fire_request_event":
            return f"{direction} fire request event state={fields['state']}"
        if kind == "respawn_request":
            return f"{direction} respawn request"
        if kind == "respawn_this_player_event":
            return f"{direction} respawn self pos={fmt_pos(fields)}"
        if kind == "region_change_event":
            return f'{direction} region "{safe_text(fields["name"])}"'
        if kind == "picked_up_event":
            return f'{direction} picked up "{safe_text(fields["name"])}"'
        if kind == "npc_transition":
            return f'{direction} NPC transition "{safe_text(fields["state"])}"'
        if kind == "npc_state_event":
            return f'{direction} NPC actor={fields["actor_id"]} state="{safe_text(fields["state"])}"'
        if kind == "npc_end_event":
            return f"{direction} NPC conversation ended"
        if kind == "state_event":
            state = "on" if fields["state"] else "off"
            return f'{direction} actor={fields["actor_id"]} state {safe_text(fields["name"])}={state}'
        if kind == "actor_spawn":
            if not self.show_spawn:
                return None
            return (
                f"{direction} spawn actor={fields['actor_id']} blueprint={safe_text(fields['blueprint'])} "
                f"pos={fmt_pos(fields)} health={fields['health']}"
            )
        if kind in {"position_event", "position_velocity_event", "player_position_event"}:
            return None
        if kind == "relative_teleport_event":
            return f"{direction} relative teleport actor={fields['actor_id']} pos={fmt_pos(fields)}"
        if kind == "trigger_event":
            return f'{direction} actor={fields["actor_id"]} trigger "{safe_text(fields["name"])}" target={fields["target_id"]}'
        if kind == "actor_destroy_event":
            return f"{direction} actor destroyed id={fields['actor_id']}"
        if kind == "unknown_byte":
            if self.raw_unknown:
                return f"{direction} unknown byte 0x{fields['byte']:02x} at stream offset {msg.offset} raw={msg.hex_preview}"
            return f"{direction} unknown byte 0x{fields['byte']:02x} at stream offset {msg.offset}"
        return f"{direction} {kind} {fields}"


def fmt_pos(fields: dict) -> str:
    return f"({fields['x']:.1f}, {fields['y']:.1f}, {fields['z']:.1f})"


def safe_text(value: str) -> str:
    return value.encode("unicode_escape").decode("ascii")


class LogSink:
    def __init__(self, path: Path | None):
        self.path = path
        self._fh = None

    def __enter__(self) -> "LogSink":
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = self.path.open("a", encoding="utf-8")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh:
            self._fh.close()

    def write(self, line: str = "") -> None:
        print(line, flush=True)
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()


def safe_filename_part(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in text)


def log_path_for(args: argparse.Namespace, mode: str) -> Path | None:
    if args.no_log_file:
        return None
    if args.log_file:
        return args.log_file
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    if mode == "replay" and args.pcap:
        stem = safe_filename_part(args.pcap.stem)
        name = f"live_gameplay_logger-replay-{stem}-{timestamp}.log"
    else:
        name = f"live_gameplay_logger-live-{timestamp}.log"
    return args.log_dir / name


def find_tshark(user_path: str | None) -> str:
    if user_path:
        return user_path
    if Path(DEFAULT_TSHARK_WIN).exists():
        return DEFAULT_TSHARK_WIN
    found = shutil.which("tshark")
    if found:
        return found
    raise SystemExit("Could not find tshark. Install Wireshark or pass --tshark PATH.")


def list_interfaces(tshark: str) -> int:
    return subprocess.call([tshark, "-D"])


def report_pending_tcp(connections, sink: LogSink) -> None:
    for conn in connections:
        for direction, reassembler in (("C->S", conn.c2s_tcp), ("S->C", conn.s2c_tcp)):
            if reassembler.pending_bytes:
                sink.write(
                    f"[logger] warning connection #{conn.id} {direction}: "
                    f"{len(reassembler.pending)} out-of-order segment(s), "
                    f"{reassembler.pending_bytes} byte(s) still waiting for a TCP gap"
                )
            if reassembler.retransmitted_bytes:
                sink.write(
                    f"[logger] connection #{conn.id} {direction}: ignored "
                    f"{reassembler.retransmitted_bytes} retransmitted/overlapping byte(s)"
                )


def run_logger(args: argparse.Namespace) -> int:
    tshark = find_tshark(args.tshark)
    if args.list_interfaces:
        return list_interfaces(tshark)
    if args.pcap:
        return run_pcap_mode(args)

    capture_filter = f"host {args.server_ip} and tcp port {args.game_port}"
    cmd = [
        tshark,
        "-l",
        "-n",
        "-i",
        str(args.interface),
        "-f",
        capture_filter,
        "-T",
        "fields",
        "-E",
        "separator=,",
        "-E",
        "quote=d",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "tcp.srcport",
        "-e",
        "ip.dst",
        "-e",
        "tcp.dstport",
        "-e",
        "tcp.payload",
        "-e",
        "tcp.seq_raw",
        "-e",
        "tcp.stream",
    ]

    connections: dict[tuple[str, str, int], ConnectionState] = {}
    first_epoch = None

    with LogSink(log_path_for(args, "live")) as sink:
        sink.write(f"[logger] tshark: {tshark}")
        sink.write(f"[logger] interface: {args.interface}")
        sink.write(f"[logger] capture filter: {capture_filter}")
        if sink.path:
            sink.write(f"[logger] log file: {sink.path}")
        sink.write("[logger] start the game and enter the world. Press Ctrl+C to stop.")

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if args.quiet_tshark else None,
            text=True,
            bufsize=1,
        )
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                row = next(csv.reader([line]))
                if len(row) < 8:
                    continue
                epoch, src, sport, dst, dport, payload_hex, seq_text, stream_id = row[:8]
                if not payload_hex:
                    continue
                try:
                    payload = bytes.fromhex(payload_hex.replace(":", ""))
                    sport_i = int(sport)
                    dport_i = int(dport)
                    seq_i = int(seq_text)
                except ValueError:
                    continue
                if src == args.server_ip and sport_i == args.game_port:
                    client_ip = dst
                    client_port = dport_i
                    direction = "S->C"
                elif dst == args.server_ip and dport_i == args.game_port:
                    client_ip = src
                    client_port = sport_i
                    direction = "C->S"
                else:
                    continue
                key = (stream_id, client_ip, client_port)
                if key not in connections:
                    conn = ConnectionState(
                        id=len(connections) + 1,
                        client_ip=client_ip,
                        client_port=client_port,
                        stream_id=stream_id,
                        c2s_tcp=TcpSequenceReassembler(),
                        s2c_tcp=TcpSequenceReassembler(),
                        c2s=StreamParser("C->S"),
                        s2c=StreamParser("S->C"),
                        formatter=HumanFormatter(
                            args.show_move_every,
                            args.show_spawn,
                            args.jsonl,
                            args.raw_unknown,
                            args.show_session_token,
                        ),
                    )
                    connections[key] = conn
                    sink.write(
                        f"[logger] connection #{conn.id} tcp.stream={stream_id}: "
                        f"{client_ip}:{client_port} <-> {args.server_ip}:{args.game_port}"
                    )
                conn = connections[key]
                tcp_reassembler = conn.s2c_tcp if direction == "S->C" else conn.c2s_tcp
                parser = conn.s2c if direction == "S->C" else conn.c2s
                try:
                    epoch_f = float(epoch)
                except ValueError:
                    epoch_f = time.time()
                if first_epoch is None:
                    first_epoch = epoch_f
                contiguous = tcp_reassembler.push(seq_i, payload)
                for msg in parser.append(contiguous):
                    rendered = conn.formatter.format(msg)
                    if rendered is None:
                        continue
                    elapsed = epoch_f - first_epoch
                    sink.write(f"[{elapsed:8.3f}] {rendered}")
        except KeyboardInterrupt:
            sink.write()
            sink.write("[logger] stopping")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            report_pending_tcp(connections.values(), sink)
    return 0


def run_pcap_mode(args: argparse.Namespace) -> int:
    connections: dict[tuple[str, int], ConnectionState] = {}
    packets = rdpcap(str(args.pcap))
    first_ts = None
    with LogSink(log_path_for(args, "replay")) as sink:
        sink.write(f"[logger] replay pcap: {args.pcap}")
        sink.write(f"[logger] filter: host {args.server_ip} and tcp port {args.game_port}")
        if sink.path:
            sink.write(f"[logger] log file: {sink.path}")
        for pkt in packets:
            if IP not in pkt or TCP not in pkt or Raw not in pkt:
                continue
            ip = pkt[IP]
            tcp = pkt[TCP]
            payload = bytes(pkt[Raw].load)
            if ip.src == args.server_ip and int(tcp.sport) == args.game_port:
                client_ip = str(ip.dst)
                client_port = int(tcp.dport)
                direction = "S->C"
            elif ip.dst == args.server_ip and int(tcp.dport) == args.game_port:
                client_ip = str(ip.src)
                client_port = int(tcp.sport)
                direction = "C->S"
            else:
                continue
            key = (client_ip, client_port)
            if key not in connections:
                conn = ConnectionState(
                    id=len(connections) + 1,
                    client_ip=client_ip,
                    client_port=client_port,
                    stream_id="pcap",
                    c2s_tcp=TcpSequenceReassembler(),
                    s2c_tcp=TcpSequenceReassembler(),
                    c2s=StreamParser("C->S"),
                    s2c=StreamParser("S->C"),
                    formatter=HumanFormatter(
                        args.show_move_every,
                        args.show_spawn,
                        args.jsonl,
                        args.raw_unknown,
                        args.show_session_token,
                    ),
                )
                connections[key] = conn
                sink.write(f"[logger] connection #{conn.id}: {client_ip}:{client_port} <-> {args.server_ip}:{args.game_port}")
            conn = connections[key]
            tcp_reassembler = conn.s2c_tcp if direction == "S->C" else conn.c2s_tcp
            parser = conn.s2c if direction == "S->C" else conn.c2s
            ts = float(pkt.time)
            if first_ts is None:
                first_ts = ts
            contiguous = tcp_reassembler.push(int(tcp.seq), payload)
            for msg in parser.append(contiguous):
                rendered = conn.formatter.format(msg)
                if rendered is None:
                    continue
                sink.write(f"[{ts - first_ts:8.3f}] {rendered}")
        report_pending_tcp(connections.values(), sink)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server-ip", default=DEFAULT_SERVER_IP)
    parser.add_argument("--game-port", type=int, default=DEFAULT_GAME_PORT)
    parser.add_argument("--interface", default="9", help="tshark interface number or device name")
    parser.add_argument("--pcap", type=Path, default=None, help="Replay a pcap instead of live tshark capture")
    parser.add_argument("--tshark", default=None, help="Path to tshark executable")
    parser.add_argument("--list-interfaces", action="store_true")
    parser.add_argument("--show-move-every", type=int, default=30, help="Print every Nth movement packet; 0 hides movement")
    parser.add_argument("--show-spawn", action="store_true", help="Print actor spawn events")
    parser.add_argument("--jsonl", action="store_true", help="Print raw parsed messages as JSON Lines")
    parser.add_argument("--raw-unknown", action="store_true", help="Include raw hex previews for unknown bytes")
    parser.add_argument(
        "--show-session-token",
        action="store_true",
        help="Print the reusable gameplay session token (unsafe; default is redacted)",
    )
    parser.add_argument("--log-dir", type=Path, default=DEFAULT_LOG_DIR, help="Directory for default saved logs")
    parser.add_argument("--log-file", type=Path, default=None, help="Write terminal output to this file")
    parser.add_argument("--no-log-file", action="store_true", help="Do not save a local log file")
    parser.add_argument("--quiet-tshark", action="store_true", help="Suppress tshark stderr")
    return run_logger(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
