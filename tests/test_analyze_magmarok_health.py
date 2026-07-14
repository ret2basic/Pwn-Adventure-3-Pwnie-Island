from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_CANDIDATES = (
    ROOT / "scripts" / "analyze_magmarok_health.py",
    ROOT / "challenges" / "05-fire-and-ice" / "analyze_magmarok_health.py",
)
SCRIPT = next(path for path in SCRIPT_CANDIDATES if path.exists())
SPEC = importlib.util.spec_from_file_location("analyze_magmarok_health_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def parse_text(text: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "run.log"
        path.write_text(text, encoding="utf-8")
        return MODULE.parse_log(path)


class MagmarokAnalyzerTests(unittest.TestCase):
    def test_in_range_fire_heal_matches_observed_delta(self) -> None:
        expression, converted, overflow = MODULE.fire_heal_conversion(520_574)
        self.assertGreater(expression, 14_000_000)
        self.assertEqual(converted, 14_107_414)
        self.assertFalse(overflow)

    def test_out_of_range_conversion_returns_int_min(self) -> None:
        expression, converted, overflow = MODULE.fire_heal_conversion(14_627_988)
        self.assertGreater(expression, MODULE.INT32_MAX)
        self.assertEqual(converted, MODULE.INT32_MIN)
        self.assertTrue(overflow)

    def test_overmax_alone_is_partial_not_success(self) -> None:
        parsed = parse_text(
            "\n".join(
                (
                    "[0.000] S->C actor=42 health now 5065",
                    "[1.000] S->C actor=42 health now 10040",
                    "[2.000] S->C actor=42 health now 10141",
                )
            )
        )
        summary = MODULE.summarize(parsed, 42)
        self.assertIn("overmax_reached=true", summary)
        self.assertIn("conversion_overflow_observed=false", summary)
        self.assertIn("verdict=partial", summary)
        self.assertNotIn("verdict: success", summary)

    def test_complete_chain_requires_death_quest_chest_and_flag(self) -> None:
        parsed = parse_text(
            "\n".join(
                (
                    "[0.000] S->C actor=42 health now 5065",
                    "[1.000] S->C actor=42 health now 10040",
                    "[2.000] S->C actor=42 health now 14627988",
                    "[3.000] S->C actor=42 health now -2132855660 (raw=2162111636)",
                    "[3.000] S->C actor=42 trigger \"Dead\" target=0",
                    "[3.000] S->C quest \"Lava\" completed",
                    "[10.000] C->S use/interact target=5",
                    "[10.100] S->C add item \"FlagOfTheLava\" count=1",
                    "[10.100] S->C picked up \"LavaChest\"",
                )
            )
        )
        summary = MODULE.summarize(parsed, 42)
        for state in (
            "conversion_overflow_observed=true",
            "boss_dead=true",
            "quest_completed=true",
            "chest_used=true",
            "flag_awarded=true",
            "chest_picked=true",
            "verdict=complete",
        ):
            self.assertIn(state, summary)

    def test_old_global_flag_is_not_correlated_to_later_actor(self) -> None:
        parsed = parse_text(
            "\n".join(
                (
                    "[0.000] S->C add item \"FlagOfTheLava\" count=1",
                    "[200.000] S->C actor=42 health now 10040",
                    "[201.000] S->C actor=42 health now 14627988",
                    "[202.000] S->C actor=42 health now -2132855660 (raw=2162111636)",
                    "[202.000] S->C actor=42 trigger \"Dead\" target=0",
                    "[202.000] S->C quest \"Lava\" completed",
                )
            )
        )
        summary = MODULE.summarize(parsed, 42)
        self.assertIn("flag_awarded=false", summary)
        self.assertIn("verdict=partial", summary)


if __name__ == "__main__":
    unittest.main()
