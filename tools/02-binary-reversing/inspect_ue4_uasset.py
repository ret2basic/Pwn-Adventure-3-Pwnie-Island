#!/usr/bin/env python3
"""Inspect the small subset of UE4 uasset metadata needed for PA3 research.

This is intentionally not a full Unreal package reader. It parses the package
summary, name map, import map, and export map layout used by the PwnAdventure3
cooked assets so we can turn Blocky's circuit resources into auditable JSON.
"""

from __future__ import annotations

import argparse
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PACKAGE_FILE_TAG = 0x9E2A83C1


class ParseError(ValueError):
    pass


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def seek(self, pos: int) -> None:
        if not (0 <= pos <= len(self.data)):
            raise ParseError(f"seek outside file: 0x{pos:x}")
        self.pos = pos

    def u32(self) -> int:
        self._need(4)
        value = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return value

    def i32(self) -> int:
        self._need(4)
        value = struct.unpack_from("<i", self.data, self.pos)[0]
        self.pos += 4
        return value

    def bytes(self, size: int) -> bytes:
        self._need(size)
        value = self.data[self.pos : self.pos + size]
        self.pos += size
        return value

    def fstring(self) -> str:
        size = self.i32()
        if size > 0:
            raw = self.bytes(size)
            return raw.rstrip(b"\0").decode("utf-8", errors="replace")
        if size < 0:
            raw = self.bytes(-size * 2)
            return raw.decode("utf-16le", errors="replace").rstrip("\0")
        return ""

    def fname(self, names: list[str]) -> dict[str, Any]:
        index = self.i32()
        number = self.i32()
        name = names[index] if 0 <= index < len(names) else None
        display = name
        if name is not None and number:
            display = f"{name}_{number}"
        return {
            "index": index,
            "number": number,
            "name": name,
            "display": display,
        }

    def _need(self, size: int) -> None:
        if self.pos + size > len(self.data):
            raise ParseError(f"need {size} bytes at 0x{self.pos:x}, file has 0x{len(self.data):x}")


@dataclass(frozen=True)
class Summary:
    tag: int
    legacy_file_version: int
    legacy_ue3_version: int
    file_version_ue4: int
    file_version_licensee_ue4: int
    custom_version_count: int
    total_header_size: int
    folder_name: str
    package_flags: int
    name_count: int
    name_offset: int
    export_count: int
    export_offset: int
    import_count: int
    import_offset: int
    depends_offset: int


def package_index_text(value: int) -> str:
    if value == 0:
        return "null"
    if value > 0:
        return f"export[{value - 1}]"
    return f"import[{-value - 1}]"


def parse_summary(reader: Reader) -> Summary:
    tag = reader.u32()
    if tag != PACKAGE_FILE_TAG:
        raise ParseError(f"unexpected package tag 0x{tag:08x}")
    legacy_file_version = reader.i32()
    legacy_ue3_version = reader.i32()
    file_version_ue4 = reader.i32()
    file_version_licensee_ue4 = reader.i32()
    custom_version_count = reader.i32()
    total_header_size = reader.u32()
    folder_name = reader.fstring()
    package_flags = reader.u32()
    name_count = reader.i32()
    name_offset = reader.i32()
    export_count = reader.i32()
    export_offset = reader.i32()
    import_count = reader.i32()
    import_offset = reader.i32()
    depends_offset = reader.i32()
    return Summary(
        tag=tag,
        legacy_file_version=legacy_file_version,
        legacy_ue3_version=legacy_ue3_version,
        file_version_ue4=file_version_ue4,
        file_version_licensee_ue4=file_version_licensee_ue4,
        custom_version_count=custom_version_count,
        total_header_size=total_header_size,
        folder_name=folder_name,
        package_flags=package_flags,
        name_count=name_count,
        name_offset=name_offset,
        export_count=export_count,
        export_offset=export_offset,
        import_count=import_count,
        import_offset=import_offset,
        depends_offset=depends_offset,
    )


def parse_names(reader: Reader, summary: Summary) -> list[str]:
    reader.seek(summary.name_offset)
    names: list[str] = []
    for _ in range(summary.name_count):
        names.append(reader.fstring())
    return names


def parse_imports(reader: Reader, summary: Summary, names: list[str]) -> list[dict[str, Any]]:
    reader.seek(summary.import_offset)
    imports: list[dict[str, Any]] = []
    for index in range(summary.import_count):
        class_package = reader.fname(names)
        class_name = reader.fname(names)
        outer_index = reader.i32()
        object_name = reader.fname(names)
        imports.append(
            {
                "index": index,
                "package_index": -(index + 1),
                "class_package": class_package,
                "class_name": class_name,
                "outer_index": outer_index,
                "outer": package_index_text(outer_index),
                "object_name": object_name,
            }
        )
    return imports


def parse_exports(reader: Reader, summary: Summary, names: list[str]) -> list[dict[str, Any]]:
    reader.seek(summary.export_offset)
    exports: list[dict[str, Any]] = []
    for index in range(summary.export_count):
        class_index = reader.i32()
        super_index = reader.i32()
        outer_index = reader.i32()
        object_name = reader.fname(names)
        object_flags = reader.u32()
        serial_size = reader.i32()
        serial_offset = reader.i32()
        forced_export = reader.u32()
        not_for_client = reader.u32()
        not_for_server = reader.u32()
        package_guid = reader.bytes(16).hex()
        package_flags = reader.u32()
        not_for_editor_game = reader.u32()
        exports.append(
            {
                "index": index,
                "package_index": index + 1,
                "class_index": class_index,
                "class": package_index_text(class_index),
                "super_index": super_index,
                "super": package_index_text(super_index),
                "outer_index": outer_index,
                "outer": package_index_text(outer_index),
                "object_name": object_name,
                "object_flags": object_flags,
                "serial_size": serial_size,
                "serial_offset": serial_offset,
                "forced_export": bool(forced_export),
                "not_for_client": bool(not_for_client),
                "not_for_server": bool(not_for_server),
                "package_guid": package_guid,
                "package_flags": package_flags,
                "not_for_editor_game": bool(not_for_editor_game),
            }
        )
    return exports


def resolve_package_index(
    value: int,
    *,
    imports: list[dict[str, Any]],
    exports: list[dict[str, Any]],
) -> dict[str, Any] | None:
    if value == 0:
        return None
    if value > 0:
        index = value - 1
        if 0 <= index < len(exports):
            return exports[index]
        return None
    index = -value - 1
    if 0 <= index < len(imports):
        return imports[index]
    return None


def add_resolved_export_classes(exports: list[dict[str, Any]], imports: list[dict[str, Any]]) -> None:
    for export in exports:
        class_obj = resolve_package_index(export["class_index"], imports=imports, exports=exports)
        outer_obj = resolve_package_index(export["outer_index"], imports=imports, exports=exports)
        export["class_name"] = object_display_name(class_obj)
        export["outer_name"] = object_display_name(outer_obj)


def object_display_name(obj: dict[str, Any] | None) -> str | None:
    if obj is None:
        return None
    name = obj.get("object_name")
    if isinstance(name, dict):
        return name.get("display") or name.get("name")
    return None


def inspect_asset(path: Path, *, include_names: bool, include_serial_preview: int) -> dict[str, Any]:
    data = path.read_bytes()
    reader = Reader(data)
    summary = parse_summary(reader)
    names = parse_names(reader, summary)
    imports = parse_imports(reader, summary, names)
    exports = parse_exports(reader, summary, names)
    add_resolved_export_classes(exports, imports)
    if include_serial_preview:
        for export in exports:
            offset = export["serial_offset"]
            size = min(include_serial_preview, max(0, export["serial_size"]))
            if 0 <= offset < len(data) and offset + size <= len(data):
                export["serial_preview_hex"] = data[offset : offset + size].hex()

    interesting_names = [
        name
        for name in names
        if any(
            needle in name
            for needle in (
                "Circuit",
                "Stage",
                "Boolean",
                "Input",
                "Output",
                "Kismet",
                "Mesh",
                "Function",
                "Blueprint",
                "StaticMesh",
            )
        )
    ]
    payload: dict[str, Any] = {
        "path": str(path),
        "size": len(data),
        "summary": {
            "legacy_file_version": summary.legacy_file_version,
            "legacy_ue3_version": summary.legacy_ue3_version,
            "file_version_ue4": summary.file_version_ue4,
            "file_version_licensee_ue4": summary.file_version_licensee_ue4,
            "custom_version_count": summary.custom_version_count,
            "total_header_size": summary.total_header_size,
            "folder_name": summary.folder_name,
            "package_flags": summary.package_flags,
            "name_count": summary.name_count,
            "name_offset": summary.name_offset,
            "export_count": summary.export_count,
            "export_offset": summary.export_offset,
            "import_count": summary.import_count,
            "import_offset": summary.import_offset,
            "depends_offset": summary.depends_offset,
        },
        "interesting_names": interesting_names,
        "imports": imports,
        "exports": exports,
    }
    if include_names:
        payload["names"] = names
    return payload


def write_markdown(path: Path, assets: list[dict[str, Any]]) -> None:
    lines = [
        "# Blocky UE4 Asset Summary",
        "",
        "Generated by `tools/02-binary-reversing/inspect_ue4_uasset.py`.",
        "",
    ]
    for asset in assets:
        summary = asset["summary"]
        lines.extend(
            [
                f"## {Path(asset['path']).name}",
                "",
                f"- size: `{asset['size']}` bytes",
                f"- names/imports/exports: `{summary['name_count']}` / `{summary['import_count']}` / `{summary['export_count']}`",
                f"- header/name/import/export/depends offsets: `0x{summary['total_header_size']:x}` / `0x{summary['name_offset']:x}` / `0x{summary['import_offset']:x}` / `0x{summary['export_offset']:x}` / `0x{summary['depends_offset']:x}`",
                "",
                "Interesting names:",
                "",
            ]
        )
        interesting = asset["interesting_names"][:40]
        lines.extend(f"- `{name}`" for name in interesting)
        if len(asset["interesting_names"]) > len(interesting):
            lines.append(f"- ... {len(asset['interesting_names']) - len(interesting)} more")
        lines.extend(["", "Exports:", ""])
        for export in asset["exports"][:40]:
            name = export["object_name"]["display"]
            class_name = export.get("class_name") or export["class"]
            outer_name = export.get("outer_name") or export["outer"]
            lines.append(
                f"- `export[{export['index']}]` `{name}` class=`{class_name}` outer=`{outer_name}` "
                f"serial=`0x{export['serial_offset']:x}+0x{export['serial_size']:x}`"
            )
        if len(asset["exports"]) > 40:
            lines.append(f"- ... {len(asset['exports']) - 40} more exports")
        lines.append("")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uasset", nargs="+", type=Path)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--md-out", type=Path)
    parser.add_argument("--include-names", action="store_true")
    parser.add_argument(
        "--serial-preview",
        type=int,
        default=0,
        help="Include this many bytes of each export's serialized payload as hex.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    assets = [
        inspect_asset(path, include_names=args.include_names, include_serial_preview=args.serial_preview)
        for path in args.uasset
    ]
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(assets, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote_json={args.json_out}")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        write_markdown(args.md_out, assets)
        print(f"wrote_md={args.md_out}")
    if not args.json_out and not args.md_out:
        print(json.dumps(assets, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
