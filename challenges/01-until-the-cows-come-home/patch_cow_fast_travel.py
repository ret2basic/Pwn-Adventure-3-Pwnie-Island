#!/usr/bin/env python3
from __future__ import annotations

import argparse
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
        description="Patch GameLogic.dll so Pwnie Express can expose the CowLevel fast travel destination."
    )
    parser.add_argument(
        "dll",
        nargs="?",
        default=DEFAULT_DLL,
        type=Path,
        help=f"path to GameLogic.dll, default: {DEFAULT_DLL}",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="only print patch status; do not modify the DLL",
    )
    parser.add_argument(
        "--restore",
        action="store_true",
        help="restore GameLogic.dll from the .bak file created by this script",
    )
    parser.add_argument(
        "--force-backup",
        action="store_true",
        help="overwrite the .bak file before patching",
    )
    return parser.parse_args()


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


def print_status(results: list[tuple[Patch, str, bytes]]) -> None:
    for patch, status, current in results:
        desired = desired_bytes(patch)
        print(f"{patch.name}:")
        print(f"  file offset: 0x{patch.file_offset:06X}")
        print(f"  status:      {status}")
        print(f"  current:     {fmt_bytes(current)}")
        print(f"  original:    {fmt_bytes(patch.original)}")
        print(f"  patched:     {fmt_bytes(patch.patched)}")
        print(f"  desired:     {fmt_bytes(desired)}")


def restore(path: Path) -> None:
    backup = path.with_suffix(path.suffix + ".bak")
    if not backup.exists():
        raise SystemExit(f"missing backup: {backup}")
    path.write_bytes(backup.read_bytes())
    print(f"restored {path} from {backup}")


def main() -> None:
    args = parse_args()
    path = args.dll

    if args.restore:
        restore(path)
        return

    data, results = check_file(path)
    print_status(results)

    if args.check:
        return

    unexpected = [(patch, current) for patch, status, current in results if status == "unexpected"]
    if unexpected:
        print()
        for patch, current in unexpected:
            print(
                f"refusing to patch {patch.name} at 0x{patch.file_offset:06X}: "
                f"got {fmt_bytes(current)}"
            )
        raise SystemExit("DLL bytes do not match the expected original or patched values")

    backup = path.with_suffix(path.suffix + ".bak")
    if args.force_backup or not backup.exists():
        backup.write_bytes(data)
        print(f"backup written: {backup}")
    else:
        print(f"backup already exists: {backup}")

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
        path.write_bytes(data)
        print(f"patched DLL written: {path}")
    else:
        print("no changes needed")


if __name__ == "__main__":
    main()
