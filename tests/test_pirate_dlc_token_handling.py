from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_DIR_CANDIDATES = (
    ROOT / "scripts",
    ROOT / "challenges" / "07-pirates-treasure",
)
SCRIPT_DIR = next(path for path in SCRIPT_DIR_CANDIDATES if path.exists())
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))


def load(name: str):
    path = SCRIPT_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SUBMIT = load("pirate_dlc_submit")
WAIT = load("pirate_dlc_wait_session")
DUMMY_TOKEN = "0123456789abcdef0123456789abcdef"
VALID_KEY = "VPREJ-EJQF3-81TBD-0LN6F-ZANAF"


class PirateTokenHandlingTests(unittest.TestCase):
    def test_new_token_len_format_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "private.log"
            path.write_text(
                f"[0.000] C->S session character=7 token_len=32 token={DUMMY_TOKEN}\n",
                encoding="utf-8",
            )
            self.assertEqual(SUBMIT.latest_session_from_log(path), (7, DUMMY_TOKEN))

    def test_redacted_log_is_rejected_with_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "public.log"
            path.write_text(
                "[0.000] C->S session character=7 token_len=32 token=<redacted>\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit) as caught:
                SUBMIT.latest_session_from_log(path)
            self.assertIn("--show-session-token", str(caught.exception))
            with self.assertRaises(RuntimeError):
                WAIT.wait_for_session(path, timeout=0.05, include_existing=True, poll=0.005)

    def test_dry_run_redacts_token_bearing_session_packet_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "submit.log"
            completed = subprocess.run(
                (
                    sys.executable,
                    str(SCRIPT_DIR / "pirate_dlc_submit.py"),
                    "--character-id",
                    "7",
                    "--token",
                    DUMMY_TOKEN,
                    "--key",
                    VALID_KEY,
                    "--dry-run",
                    "--log-file",
                    str(log),
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            text = log.read_text(encoding="utf-8")
        self.assertNotIn(DUMMY_TOKEN, text)
        self.assertIn("session_packet_hex=<redacted>", text)
        self.assertIn("token_len=32", text)

    def test_unsafe_packet_display_requires_explicit_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "submit.log"
            completed = subprocess.run(
                (
                    sys.executable,
                    str(SCRIPT_DIR / "pirate_dlc_submit.py"),
                    "--character-id",
                    "7",
                    "--token",
                    DUMMY_TOKEN,
                    "--key",
                    VALID_KEY,
                    "--dry-run",
                    "--show-session-packet",
                    "--log-file",
                    str(log),
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            text = log.read_text(encoding="utf-8")
        self.assertIn("UNSAFE_CONTAINS_TOKEN", text)
        self.assertNotIn("session_packet_hex=<redacted>", text)


if __name__ == "__main__":
    unittest.main()
