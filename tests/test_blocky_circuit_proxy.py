from __future__ import annotations

import argparse
import importlib.util
import struct
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_CANDIDATES = (
    ROOT / "scripts" / "blocky_circuit_proxy.py",
    ROOT / "challenges" / "06-blockys-revenge" / "blocky_circuit_proxy.py",
)
SCRIPT = next(path for path in SCRIPT_CANDIDATES if path.exists())
SPEC = importlib.util.spec_from_file_location("blocky_circuit_proxy_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class MemoryLog:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, message: str) -> None:
        self.lines.append(message)


def encoded(text: str) -> bytes:
    data = text.encode("ascii")
    return struct.pack("<H", len(data)) + data


def make_state(*, known: int | None = None, stop: bool = True):
    return MODULE.SharedState(
        known_open_state=known,
        stop_on_known_state=False,
        stop_on_success_signal=stop,
        trace=None,
        trace_sends=True,
        trace_rx=True,
        log_all_circuits=True,
        live_parse=True,
        raw_trace=False,
        recent_tx_limit=16,
        recent_rx_limit=16,
    )


class BlockyProxyEvidenceTests(unittest.TestCase):
    def test_c2s_failure_does_not_disable_s2c_parser(self) -> None:
        state = make_state()
        control = MODULE.C2SControlFilter(state, MemoryLog(), argparse.Namespace())
        control.session_done = True
        self.assertEqual(control.feed(b"rl"), b"rl")
        self.assertFalse(state.c2s_parse_enabled)
        self.assertTrue(state.s2c_parse_enabled)

    def test_generic_blocky_display_is_progress_not_success(self) -> None:
        state = make_state()
        scanner = MODULE.CircuitScanner("S->C", state, MemoryLog())
        scanner.feed(b"ev" + encoded("Notice") + encoded("Blocky"))
        self.assertIsNone(state.success_reason)
        self.assertEqual(state.evidence_signals[-1][1], "quest_progress")
        self.assertFalse(state.brute_stop.is_set())

    def test_exact_quest_completion_is_terminal(self) -> None:
        state = make_state()
        scanner = MODULE.CircuitScanner("S->C", state, MemoryLog())
        scanner.feed(b"ev" + encoded("Quest completed") + encoded("Blocky's Revenge"))
        self.assertIsNotNone(state.success_reason)
        self.assertIn("quest_completed", state.success_reason)
        self.assertTrue(state.brute_stop.is_set())

    def test_flag_requires_exact_item_and_positive_count(self) -> None:
        state = make_state(stop=False)
        scanner = MODULE.CircuitScanner("S->C", state, MemoryLog())
        scanner.feed(b"cp" + encoded("FlagOfTheBlock") + struct.pack("<I", 0))
        self.assertIsNone(state.success_reason)
        scanner.feed(b"cp" + encoded("FlagOfTheBlock") + struct.pack("<I", 1))
        self.assertIn("flag_awarded", state.success_reason)

    def test_candidate_echo_is_not_challenge_completion(self) -> None:
        candidate = 0x698FABFA
        state = make_state(known=candidate)
        scanner = MODULE.CircuitScanner("S->C", state, MemoryLog())
        packet = (
            b"01"
            + encoded("FinalStage")
            + struct.pack("<I", candidate)
            + struct.pack("<H", 174)
            + bytes(22)
        )
        scanner.feed(packet)
        self.assertIsNone(state.success_reason)
        self.assertEqual(state.evidence_signals[-1][1], "candidate_echo")
        self.assertFalse(state.brute_stop.is_set())

    def test_manual_tx_is_pending_before_send_and_then_sent(self) -> None:
        state = make_state()

        class Remote:
            def sendall(self, payload: bytes) -> None:
                self_payload = payload
                tx = state.last_tx_snapshot()
                if tx is None or tx[3] != self_payload:
                    raise AssertionError("pending TX was not published before sendall")
                if state.injected_tx_status(tx[0]) != "pending":
                    raise AssertionError("TX was not pending during sendall")

        state.set_remote(Remote())
        self.assertTrue(MODULE.send_state(state, MemoryLog(), "FinalStage", 0x698FABFA))
        tx = state.last_tx_snapshot()
        assert tx is not None
        self.assertEqual(state.injected_tx_status(tx[0]), "sent")

    def test_failed_manual_tx_is_retained_as_failed(self) -> None:
        state = make_state()

        class Remote:
            def sendall(self, _payload: bytes) -> None:
                raise OSError("synthetic send failure")

        state.set_remote(Remote())
        self.assertFalse(MODULE.send_state(state, MemoryLog(), "FinalStage", 1))
        tx = state.last_tx_snapshot()
        assert tx is not None
        self.assertEqual(state.injected_tx_status(tx[0]), "failed")


if __name__ == "__main__":
    unittest.main()
