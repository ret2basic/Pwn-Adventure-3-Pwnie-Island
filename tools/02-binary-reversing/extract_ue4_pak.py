#!/usr/bin/env python3
"""Minimal extractor for the unencrypted UE4 pak files shipped with PA3.

This intentionally implements only the pak layout needed by the local
PwnAdventure3 content files: version 3 index, zlib-compressed entries, and
unencrypted payloads.
"""

from __future__ import annotations

import argparse
import fnmatch
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path


PAK_MAGIC = 0x5A6F12E1


@dataclass(frozen=True)
class PakEntry:
    name: str
    offset: int
    compressed_size: int
    uncompressed_size: int
    compression_method: int
    blocks: tuple[tuple[int, int], ...]
    encrypted: bool
    block_size: int
    sha1: str


class IndexReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read_i32(self) -> int:
        value = struct.unpack_from("<i", self.data, self.pos)[0]
        self.pos += 4
        return value

    def read_u32(self) -> int:
        value = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return value

    def read_i64(self) -> int:
        value = struct.unpack_from("<q", self.data, self.pos)[0]
        self.pos += 8
        return value

    def read_string(self) -> str:
        size = self.read_i32()
        if size > 0:
            raw = self.data[self.pos : self.pos + size]
            self.pos += size
            return raw.rstrip(b"\0").decode("utf-8", errors="replace")
        if size < 0:
            raw = self.data[self.pos : self.pos + (-size * 2)]
            self.pos += -size * 2
            return raw.decode("utf-16le", errors="replace").rstrip("\0")
        return ""


def parse_index(pak_data: bytes) -> tuple[str, list[PakEntry]]:
    footer_off = pak_data.rfind(struct.pack("<I", PAK_MAGIC), max(0, len(pak_data) - 256))
    if footer_off < 0:
        raise ValueError("pak footer magic not found")
    magic, version, index_offset, index_size = struct.unpack_from("<IIQQ", pak_data, footer_off)
    if magic != PAK_MAGIC:
        raise ValueError(f"unexpected pak magic 0x{magic:08x}")
    if version != 3:
        raise ValueError(f"unsupported pak version {version}; this extractor handles version 3")

    reader = IndexReader(pak_data[index_offset : index_offset + index_size])
    mount_point = reader.read_string()
    entry_count = reader.read_i32()
    entries: list[PakEntry] = []
    for _ in range(entry_count):
        name = reader.read_string()
        offset = reader.read_i64()
        compressed_size = reader.read_i64()
        uncompressed_size = reader.read_i64()
        compression_method = reader.read_i32()
        sha1 = reader.data[reader.pos : reader.pos + 20].hex()
        reader.pos += 20
        blocks: list[tuple[int, int]] = []
        if compression_method:
            block_count = reader.read_i32()
            for _ in range(block_count):
                blocks.append((reader.read_i64(), reader.read_i64()))
        encrypted = bool(reader.data[reader.pos])
        reader.pos += 1
        block_size = reader.read_u32()
        entries.append(
            PakEntry(
                name=name,
                offset=offset,
                compressed_size=compressed_size,
                uncompressed_size=uncompressed_size,
                compression_method=compression_method,
                blocks=tuple(blocks),
                encrypted=encrypted,
                block_size=block_size,
                sha1=sha1,
            )
        )
    return mount_point, entries


def extract_entry(pak_data: bytes, entry: PakEntry) -> bytes:
    if entry.encrypted:
        raise ValueError(f"{entry.name} is encrypted")
    if entry.compression_method == 0:
        return pak_data[entry.offset : entry.offset + entry.compressed_size]
    if entry.compression_method != 1:
        raise ValueError(f"{entry.name} uses unsupported compression method {entry.compression_method}")
    chunks = [zlib.decompress(pak_data[start:end]) for start, end in entry.blocks]
    out = b"".join(chunks)
    if len(out) != entry.uncompressed_size:
        raise ValueError(
            f"{entry.name} decompressed to {len(out)} bytes, expected {entry.uncompressed_size}"
        )
    return out


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pak_file", type=Path)
    parser.add_argument("--list", action="store_true", help="List matching entries instead of extracting.")
    parser.add_argument("--pattern", action="append", default=[], help="fnmatch pattern for entry names.")
    parser.add_argument("--out-dir", type=Path, default=Path("extracted/pak"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.pattern:
        args.pattern = ["*"]
    pak_data = args.pak_file.read_bytes()
    mount_point, entries = parse_index(pak_data)
    selected = [
        entry
        for entry in entries
        if any(fnmatch.fnmatchcase(entry.name, pattern) for pattern in args.pattern)
    ]
    print(f"pak={args.pak_file}")
    print(f"mount={mount_point}")
    print(f"entries={len(entries)} selected={len(selected)}")
    for entry in selected:
        print(
            f"{entry.name}\tcompressed={entry.compressed_size}\tuncompressed={entry.uncompressed_size}\t"
            f"method={entry.compression_method}\tblocks={len(entry.blocks)}"
        )
        if args.list:
            continue
        out_path = args.out_dir / args.pak_file.stem / entry.name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(extract_entry(pak_data, entry))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
