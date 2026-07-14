from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (
    REPO_ROOT
    / "challenges"
    / "01-until-the-cows-come-home"
    / "patch_cow_fast_travel.py"
)

LOOKUP_OFFSET = 0x54C2D
BRANCH_OFFSET = 0x11470
ORIGINAL_LOOKUP = bytes.fromhex("6A 0F 68 E8 52 07 10")
PATCHED_LOOKUP = bytes.fromhex("6A 08 68 B8 51 07 10")
ORIGINAL_BRANCH = bytes.fromhex("74")
PATCHED_BRANCH = bytes.fromhex("75")
UNRELATED_OFFSET = 0x200
CURRENT_MARKER = bytes.fromhex("DE AD BE EF")
BACKUP_MARKER = bytes.fromhex("11 22 33 44")
DLL_SIZE = LOOKUP_OFFSET + len(ORIGINAL_LOOKUP) + 0x100
DLL_MODE = 0o640


class CowFastTravelPatcherCliTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.directory = Path(temporary_directory.name)
        self.dll = self.directory / "GameLogic.dll"
        self.backup = self.dll.with_suffix(self.dll.suffix + ".bak")

    def make_image(
        self,
        *,
        lookup: bytes = ORIGINAL_LOOKUP,
        branch: bytes = ORIGINAL_BRANCH,
        marker: bytes = CURRENT_MARKER,
    ) -> bytes:
        data = bytearray(DLL_SIZE)
        data[LOOKUP_OFFSET : LOOKUP_OFFSET + len(lookup)] = lookup
        data[BRANCH_OFFSET : BRANCH_OFFSET + len(branch)] = branch
        data[UNRELATED_OFFSET : UNRELATED_OFFSET + len(marker)] = marker
        return bytes(data)

    def write_dll(self, data: bytes) -> None:
        self.dll.write_bytes(data)
        if os.name != "nt":
            self.dll.chmod(DLL_MODE)

    def run_cli(self, *options: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *options, str(self.dll)],
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_success(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
        )

    def assert_no_temporary_files(self) -> None:
        self.assertEqual(list(self.directory.glob(".*.tmp")), [])

    def test_patch_creates_pre_operation_backup_and_patches_ranges(self) -> None:
        before = self.make_image()
        self.write_dll(before)

        result = self.run_cli()

        self.assert_success(result)
        after = self.dll.read_bytes()
        expected = bytearray(before)
        expected[LOOKUP_OFFSET : LOOKUP_OFFSET + len(PATCHED_LOOKUP)] = PATCHED_LOOKUP
        self.assertEqual(after, bytes(expected))
        self.assertEqual(
            after[BRANCH_OFFSET : BRANCH_OFFSET + len(ORIGINAL_BRANCH)],
            ORIGINAL_BRANCH,
        )
        self.assertEqual(
            after[UNRELATED_OFFSET : UNRELATED_OFFSET + len(CURRENT_MARKER)],
            CURRENT_MARKER,
        )
        self.assertEqual(self.backup.read_bytes(), before)
        self.assertIn("pre-operation backup written", result.stdout)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.dll.stat().st_mode), DLL_MODE)
            self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), DLL_MODE)
        self.assert_no_temporary_files()

    def test_restore_changes_only_known_ranges_and_preserves_unrelated_bytes(self) -> None:
        before = self.make_image(lookup=PATCHED_LOOKUP, branch=PATCHED_BRANCH)
        self.write_dll(before)
        backup_data = bytearray(before)
        backup_data[LOOKUP_OFFSET : LOOKUP_OFFSET + len(ORIGINAL_LOOKUP)] = ORIGINAL_LOOKUP
        backup_data[BRANCH_OFFSET : BRANCH_OFFSET + len(ORIGINAL_BRANCH)] = ORIGINAL_BRANCH
        backup_data[
            UNRELATED_OFFSET : UNRELATED_OFFSET + len(BACKUP_MARKER)
        ] = BACKUP_MARKER
        self.backup.write_bytes(backup_data)
        backup_before = self.backup.read_bytes()

        result = self.run_cli("--restore")

        self.assert_success(result)
        after = self.dll.read_bytes()
        expected = bytearray(before)
        expected[LOOKUP_OFFSET : LOOKUP_OFFSET + len(ORIGINAL_LOOKUP)] = ORIGINAL_LOOKUP
        expected[BRANCH_OFFSET : BRANCH_OFFSET + len(ORIGINAL_BRANCH)] = ORIGINAL_BRANCH
        self.assertEqual(after, bytes(expected))
        self.assertEqual(
            after[UNRELATED_OFFSET : UNRELATED_OFFSET + len(CURRENT_MARKER)],
            CURRENT_MARKER,
        )
        self.assertEqual(self.backup.read_bytes(), backup_before)
        self.assertIn("unrelated bytes were preserved", result.stdout)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.dll.stat().st_mode), DLL_MODE)
        self.assert_no_temporary_files()

    def test_restore_does_not_require_a_backup(self) -> None:
        before = self.make_image(lookup=PATCHED_LOOKUP, branch=PATCHED_BRANCH)
        self.write_dll(before)

        result = self.run_cli("--restore")

        self.assert_success(result)
        self.assertFalse(self.backup.exists())
        after = self.dll.read_bytes()
        self.assertEqual(
            after[LOOKUP_OFFSET : LOOKUP_OFFSET + len(ORIGINAL_LOOKUP)],
            ORIGINAL_LOOKUP,
        )
        self.assertEqual(
            after[BRANCH_OFFSET : BRANCH_OFFSET + len(ORIGINAL_BRANCH)],
            ORIGINAL_BRANCH,
        )
        self.assertEqual(
            after[UNRELATED_OFFSET : UNRELATED_OFFSET + len(CURRENT_MARKER)],
            CURRENT_MARKER,
        )
        self.assert_no_temporary_files()

    def test_unexpected_bytes_are_refused_without_modifying_file(self) -> None:
        for options in ((), ("--restore",)):
            with self.subTest(options=options):
                self.backup.unlink(missing_ok=True)
                corrupted = bytearray(self.make_image())
                corrupted[LOOKUP_OFFSET + 2] ^= 0xFF
                before = bytes(corrupted)
                self.write_dll(before)

                result = self.run_cli(*options)

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unexpected", (result.stdout + result.stderr).lower())
                self.assertEqual(self.dll.read_bytes(), before)
                self.assertFalse(self.backup.exists())
                self.assert_no_temporary_files()

    def test_force_backup_refused_when_any_cow_range_is_patched(self) -> None:
        before = self.make_image(lookup=PATCHED_LOOKUP)
        self.write_dll(before)
        backup_sentinel = b"existing backup must not be replaced"
        self.backup.write_bytes(backup_sentinel)

        result = self.run_cli("--force-backup")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing --force-backup", result.stdout + result.stderr)
        self.assertEqual(self.dll.read_bytes(), before)
        self.assertEqual(self.backup.read_bytes(), backup_sentinel)
        self.assert_no_temporary_files()

    def test_default_does_not_create_backup_for_already_patched_dll(self) -> None:
        before = self.make_image(lookup=PATCHED_LOOKUP)
        self.write_dll(before)

        result = self.run_cli()

        self.assert_success(result)
        self.assertEqual(self.dll.read_bytes(), before)
        self.assertFalse(self.backup.exists())
        self.assertIn("backup not created", result.stdout)
        self.assert_no_temporary_files()

    def test_force_backup_is_rejected_for_read_only_actions(self) -> None:
        before = self.make_image()
        for action in ("--check", "--restore"):
            with self.subTest(action=action):
                self.backup.unlink(missing_ok=True)
                self.write_dll(before)

                result = self.run_cli("--force-backup", action)

                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--force-backup cannot be used", result.stderr)
                self.assertEqual(self.dll.read_bytes(), before)
                self.assertFalse(self.backup.exists())
                self.assert_no_temporary_files()


if __name__ == "__main__":
    unittest.main()
