from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scapy.all import IP, TCP, Raw, wrpcap  # type: ignore


REPO_ROOT = Path(__file__).resolve().parents[1]
NETWORK_TOOLS = REPO_ROOT / "tools" / "01-network-protocol"
PARSE_CONTROLLED = NETWORK_TOOLS / "parse_controlled_captures.py"
TRIAGE = NETWORK_TOOLS / "triage_gameplay_protocol.py"

SERVER_IP = "203.0.113.10"
CLIENT_IP = "192.0.2.10"
GAME_PORT = 3002
DUMMY_TOKEN = "S3ssionToken-DO-NOT-PUBLISH-1234"
DUMMY_TOKEN_HEX = DUMMY_TOKEN.encode("ascii").hex()


class ProtocolReportTokenRedactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.pcap = self.root / "session.pcap"
        self.fragmented_pcap = self.root / "fragmented-session.pcap"

        token = DUMMY_TOKEN.encode("ascii")
        session = struct.pack("<IH", 7, len(token)) + token + b"jp\x01"
        packets = [
            IP(src=CLIENT_IP, dst=SERVER_IP)
            / TCP(sport=44444, dport=GAME_PORT, seq=100, flags="PA")
            / Raw(load=session),
            IP(src=SERVER_IP, dst=CLIENT_IP)
            / TCP(sport=GAME_PORT, dport=44444, seq=200, flags="PA")
            / Raw(load=b"\x00\x00"),
        ]
        wrpcap(str(self.pcap), packets)

        split_at = 6 + 10
        fragmented_packets = [
            IP(src=CLIENT_IP, dst=SERVER_IP)
            / TCP(sport=45555, dport=GAME_PORT, seq=300, flags="PA")
            / Raw(load=session[:split_at]),
            IP(src=CLIENT_IP, dst=SERVER_IP)
            / TCP(sport=45555, dport=GAME_PORT, seq=300 + split_at, flags="PA")
            / Raw(load=session[split_at:]),
            IP(src=SERVER_IP, dst=CLIENT_IP)
            / TCP(sport=GAME_PORT, dport=45555, seq=500, flags="PA")
            / Raw(load=b"\x00\x00"),
        ]
        wrpcap(str(self.fragmented_pcap), fragmented_packets)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def run_parse_controlled(self, show_token: bool) -> tuple[str, str, dict]:
        json_out = self.root / f"controlled-{show_token}.json"
        md_out = self.root / f"controlled-{show_token}.md"
        command = [
            sys.executable,
            str(PARSE_CONTROLLED),
            str(self.pcap),
            "--server-ip",
            SERVER_IP,
            "--game-port",
            str(GAME_PORT),
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ]
        if show_token:
            command.append("--show-session-token")
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        json_text = json_out.read_text(encoding="utf-8")
        md_text = md_out.read_text(encoding="utf-8")
        return json_text, md_text, json.loads(json_text)

    def run_triage(self, show_token: bool, pcap: Path | None = None) -> tuple[str, str, dict]:
        pcap = pcap or self.pcap
        json_out = self.root / f"triage-{pcap.stem}-{show_token}.json"
        md_out = self.root / f"triage-{pcap.stem}-{show_token}.md"
        command = [
            sys.executable,
            str(TRIAGE),
            "--pcap",
            str(pcap),
            "--server-ip",
            SERVER_IP,
            "--game-port",
            str(GAME_PORT),
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ]
        if show_token:
            command.append("--show-session-token")
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        json_text = json_out.read_text(encoding="utf-8")
        md_text = md_out.read_text(encoding="utf-8")
        return json_text, md_text, json.loads(json_text)

    def assert_token_absent(self, *reports: str) -> None:
        for report in reports:
            self.assertNotIn(DUMMY_TOKEN, report)
            self.assertNotIn(DUMMY_TOKEN_HEX, report.lower())

    def test_controlled_capture_reports_redact_token_by_default(self) -> None:
        json_text, md_text, payload = self.run_parse_controlled(show_token=False)

        self.assert_token_absent(json_text, md_text)
        session = payload[0]["messages"]["C->S"][0]
        self.assertEqual(session["kind"], "session_token")
        self.assertEqual(session["fields"]["token"], "<redacted>")
        self.assertNotIn(DUMMY_TOKEN_HEX, session["hex_preview"])
        self.assertTrue(session["hex_preview"].endswith("00" * len(DUMMY_TOKEN)))

    def test_controlled_capture_unsafe_opt_in_preserves_token(self) -> None:
        json_text, md_text, payload = self.run_parse_controlled(show_token=True)

        self.assertIn(DUMMY_TOKEN, json_text)
        self.assertIn(DUMMY_TOKEN, md_text)
        session = payload[0]["messages"]["C->S"][0]
        self.assertEqual(session["fields"]["token"], DUMMY_TOKEN)
        self.assertIn(DUMMY_TOKEN_HEX, session["hex_preview"])

    def test_triage_reports_redact_hex_ascii_and_strings_by_default(self) -> None:
        json_text, md_text, payload = self.run_triage(show_token=False)

        self.assert_token_absent(json_text, md_text)
        session = next(
            row
            for row in payload["candidate_timeline"]
            if row["candidate"] == "game-session-token-candidate"
        )
        self.assertNotIn(DUMMY_TOKEN, session["ascii_preview"])
        self.assertNotIn(DUMMY_TOKEN_HEX, session["hex_preview"])
        self.assertNotIn(DUMMY_TOKEN, json.dumps(session["strings"]))
        self.assertNotIn(DUMMY_TOKEN, json.dumps(payload["strings"]))

    def test_triage_unsafe_opt_in_preserves_token(self) -> None:
        json_text, md_text, payload = self.run_triage(show_token=True)

        self.assertIn(DUMMY_TOKEN, json_text)
        self.assertIn(DUMMY_TOKEN, md_text)
        session = next(
            row
            for row in payload["candidate_timeline"]
            if row["candidate"] == "game-session-token-candidate"
        )
        self.assertIn(DUMMY_TOKEN, session["ascii_preview"])
        self.assertIn(DUMMY_TOKEN_HEX, session["hex_preview"])

    def test_triage_redacts_token_split_across_tcp_segments(self) -> None:
        json_text, md_text, _payload = self.run_triage(
            show_token=False,
            pcap=self.fragmented_pcap,
        )

        first_fragment = DUMMY_TOKEN[:10]
        second_fragment = DUMMY_TOKEN[10:]
        for report in (json_text, md_text):
            self.assertNotIn(first_fragment, report)
            self.assertNotIn(second_fragment, report)
            self.assertNotIn(first_fragment.encode("ascii").hex(), report.lower())
            self.assertNotIn(second_fragment.encode("ascii").hex(), report.lower())

    def test_cli_help_marks_token_opt_in_as_unsafe(self) -> None:
        for script in (PARSE_CONTROLLED, TRIAGE):
            completed = subprocess.run(
                (sys.executable, str(script), "--help"),
                cwd=REPO_ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("--show-session-token", completed.stdout)
            self.assertIn("unsafe", completed.stdout.lower())


if __name__ == "__main__":
    unittest.main()
