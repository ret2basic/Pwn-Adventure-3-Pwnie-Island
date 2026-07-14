from __future__ import annotations

import json
import struct
import sys
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools" / "01-network-protocol"
sys.path.insert(0, str(TOOLS))

from live_gameplay_logger import (  # noqa: E402
    HumanFormatter,
    StreamParser,
    TcpSequenceReassembler,
)


class TcpSequenceReassemblerTests(unittest.TestCase):
    def test_retransmission_and_overlap_are_not_emitted_twice(self) -> None:
        tcp = TcpSequenceReassembler()

        self.assertEqual(tcp.push(100, b"abc"), b"abc")
        self.assertEqual(tcp.push(100, b"abc"), b"")
        self.assertEqual(tcp.push(102, b"cdef"), b"def")
        self.assertEqual(tcp.retransmitted_bytes, 4)

    def test_out_of_order_segment_waits_for_gap(self) -> None:
        tcp = TcpSequenceReassembler()

        self.assertEqual(tcp.push(100, b"ab"), b"ab")
        self.assertEqual(tcp.push(104, b"ef"), b"")
        self.assertEqual(tcp.pending_bytes, 2)
        self.assertEqual(tcp.push(102, b"cd"), b"cdef")
        self.assertEqual(tcp.pending_bytes, 0)

    def test_sequence_number_wraparound(self) -> None:
        tcp = TcpSequenceReassembler()

        self.assertEqual(tcp.push(0xFFFFFFFE, b"ab"), b"ab")
        self.assertEqual(tcp.push(0, b"cd"), b"cd")

    def test_reassembled_fragments_feed_stream_parser_once(self) -> None:
        token = b"deadbeef"
        session = struct.pack("<IH", 7, len(token)) + token
        wire = session + b"jp\x01"
        tcp = TcpSequenceReassembler()
        parser = StreamParser("C->S")

        messages = []
        messages.extend(parser.append(tcp.push(100, wire[:5])))
        messages.extend(parser.append(tcp.push(110, wire[10:])))
        messages.extend(parser.append(tcp.push(105, wire[5:10])))

        self.assertEqual([message.kind for message in messages], ["session_token", "jump"])
        self.assertEqual(messages[0].fields["token"], "deadbeef")
        self.assertEqual(messages[1].fields["state"], 1)


class SessionTokenFormattingTests(unittest.TestCase):
    def setUp(self) -> None:
        token = b"deadbeef"
        parser = StreamParser("C->S")
        self.message = parser.append(struct.pack("<IH", 7, len(token)) + token)[0]

    def test_text_output_redacts_token_by_default(self) -> None:
        formatter = HumanFormatter(0, False, False, False)
        rendered = formatter.format(self.message)

        self.assertEqual(rendered, "C->S session character=7 token_len=8 token=<redacted>")

    def test_jsonl_output_redacts_token_by_default(self) -> None:
        formatter = HumanFormatter(0, False, True, False)
        record = json.loads(formatter.format(self.message) or "{}")

        self.assertEqual(record["fields"]["token"], "<redacted>")

    def test_explicit_opt_in_can_show_token(self) -> None:
        formatter = HumanFormatter(0, False, False, False, show_session_token=True)
        rendered = formatter.format(self.message)

        self.assertIn("token=deadbeef", rendered or "")


if __name__ == "__main__":
    unittest.main()
