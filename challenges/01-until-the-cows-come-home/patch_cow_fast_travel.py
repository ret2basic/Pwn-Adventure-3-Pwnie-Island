#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path


DEFAULT_DLL = Path("PwnAdventure3/Binaries/Win32/GameLogic.dll")


@dataclass(frozen=True)
class Patch:
    name: str
    file_offset: int
    original: bytes
    patched: bytes
    desired: str


PATCHES = (
    Patch(
        name="replace UnbearableWoods lookup with CowLevel",
        file_offset=0x54C2D,
        original=bytes.fromhex("6A 0F 68 E8 52 07 10"),
        patched=bytes.fromhex("6A 08 68 B8 51 07 10"),
        desired="patched",
    ),
    Patch(
        name="keep fast travel availability branch in the original direction",
        file_offset=0x11470,
        original=bytes.fromhex("74"),
        patched=bytes.fromhex("75"),
        desired="original",
    ),
)


def fmt_bytes(data: bytes) -> str:
    return data.hex(" ").upper()


def read_at(data: bytes | bytearray, patch: Patch) -> bytes:
    start = patch.file_offset
    end = start + len(patch.original)
    return bytes(data[start:end])


def desired_bytes(patch: Patch) -> bytes:
    if patch.desired == "original":
        return patch.original
    if patch.desired == "patched":
        return patch.patched
    raise ValueError(f"unknown desired state: {patch.desired}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Patch GameLogic.dll so Pwnie Express can expose the CowLevel fast travel destination.",
        epilog=(
            "The .bak file is only a pre-operation/pre-Cow snapshot. It is not "
            "verified as a stock GameLogic.dll, and --restore never copies the "
            "whole backup over the DLL."
        ),
    )
    parser.add_argument(
        "dll",
        nargs="?",
        default=DEFAULT_DLL,
        type=Path,
        help=f"path to GameLogic.dll, default: {DEFAULT_DLL}",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--check",
        action="store_true",
        help="only print patch status; do not modify the DLL",
    )
    action.add_argument(
        "--restore",
        action="store_true",
        help="restore only the known Cow patch ranges to original bytes; preserve every other byte",
    )
    parser.add_argument(
        "--force-backup",
        action="store_true",
        help=(
            "overwrite .bak with the current pre-operation snapshot before patching; "
            "refused if any Cow range is already patched"
        ),
    )
    return parser.parse_args()


def atomic_write(path: Path, data: bytes | bytearray, *, mode_source: Path | None = None) -> None:
    """Atomically replace *path* with *data* while preserving its permission bits."""

    if path.exists():
        mode = stat.S_IMODE(path.stat().st_mode)
    elif mode_source is not None and mode_source.exists():
        mode = stat.S_IMODE(mode_source.stat().st_mode)
    else:
        mode = None

    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temp_path = Path(temp_name)
    try:
        output = os.fdopen(fd, "wb")
        fd = -1  # The file object owns the descriptor from this point onward.
        with output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if mode is not None:
            os.chmod(temp_path, mode)
        os.replace(temp_path, path)
    finally:
        if fd >= 0:
            os.close(fd)
        temp_path.unlink(missing_ok=True)


def check_file(path: Path) -> tuple[bytearray, list[tuple[Patch, str, bytes]]]:
    if not path.exists():
        raise SystemExit(f"missing DLL: {path}")

    data = bytearray(path.read_bytes())
    results: list[tuple[Patch, str, bytes]] = []

    for patch in PATCHES:
        current = read_at(data, patch)
        if current == patch.original:
            status = "original"
        elif current == patch.patched:
            status = "patched"
        else:
            status = "unexpected"
        results.append((patch, status, current))

    return data, results


def print_status(
    results: list[tuple[Patch, str, bytes]], *, restore_mode: bool = False
) -> None:
    for patch, status, current in results:
        desired = patch.original if restore_mode else desired_bytes(patch)
        print(f"{patch.name}:")
        print(f"  file offset: 0x{patch.file_offset:06X}")
        print(f"  status:      {status}")
        print(f"  current:     {fmt_bytes(current)}")
        print(f"  original:    {fmt_bytes(patch.original)}")
        print(f"  patched:     {fmt_bytes(patch.patched)}")
        print(f"  desired:     {fmt_bytes(desired)}")


def refuse_unexpected(
    results: list[tuple[Patch, str, bytes]], *, operation: str
) -> None:
    unexpected = [
        (patch, current)
        for patch, status, current in results
        if status == "unexpected"
    ]
    if not unexpected:
        return

    print()
    for patch, current in unexpected:
        print(
            f"refusing to {operation} {patch.name} at 0x{patch.file_offset:06X}: "
            f"got unexpected bytes {fmt_bytes(current)}"
        )
    raise SystemExit("DLL bytes do not match the expected original or patched values")


def restore(path: Path) -> None:
    data, results = check_file(path)
    print_status(results, restore_mode=True)
    refuse_unexpected(results, operation="restore")

    changed = False
    for patch, _status, _current in results:
        current = read_at(data, patch)
        if current == patch.original:
            print(f"already original: {patch.name}")
            continue
        start = patch.file_offset
        end = start + len(patch.original)
        data[start:end] = patch.original
        changed = True
        print(f"restored range: {patch.name}")

    if changed:
        atomic_write(path, data)
        print(f"restored known Cow patch ranges in {path}; unrelated bytes were preserved")
    else:
        print("no Cow patch ranges needed restoration; unrelated bytes were left unchanged")


def prepare_backup(
    path: Path,
    data: bytes | bytearray,
    results: list[tuple[Patch, str, bytes]],
    *,
    force: bool,
) -> None:
    backup = path.with_suffix(path.suffix + ".bak")
    contains_cow_patch = any(status == "patched" for _patch, status, _current in results)

    if force and contains_cow_patch:
        raise SystemExit(
            "refusing --force-backup: DLL already contains Cow patched bytes; "
            ".bak must remain a pre-operation/pre-Cow snapshot"
        )

    if backup.exists() and not force:
        print(
            f"backup already exists: {backup} "
            "(pre-operation snapshot; not verified stock)"
        )
        return

    if contains_cow_patch:
        print(
            "backup not created: DLL already contains Cow patched bytes; "
            "creating .bak now would mislabel a patched DLL as a pre-Cow snapshot"
        )
        return

    atomic_write(backup, data, mode_source=path)
    print(f"pre-operation backup written: {backup} (not verified stock)")


def main() -> None:
    args = parse_args()
    path = args.dll

    if args.force_backup and args.check:
        raise SystemExit("--force-backup cannot be used with --check")
    if args.force_backup and args.restore:
        raise SystemExit("--force-backup cannot be used with --restore")

    if args.restore:
        restore(path)
        return

    data, results = check_file(path)
    print_status(results)

    if args.check:
        return

    refuse_unexpected(results, operation="patch")
    prepare_backup(path, data, results, force=args.force_backup)

    changed = False
    for patch, status, _current in results:
        desired = desired_bytes(patch)
        current = read_at(data, patch)
        if current == desired:
            print(f"already in desired state: {patch.name}")
            continue
        start = patch.file_offset
        end = start + len(desired)
        data[start:end] = desired
        changed = True
        print(f"updated: {patch.name}")

    if changed:
        atomic_write(path, data)
        print(f"patched DLL written: {path}")
    else:
        print("no changes needed")


if __name__ == "__main__":
    main()
