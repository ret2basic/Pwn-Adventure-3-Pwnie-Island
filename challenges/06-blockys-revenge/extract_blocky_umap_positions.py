#!/usr/bin/env python3
"""Extract useful Blocky room positions from locally extracted UE4 umaps.

This is intentionally narrow: it reads the JSON emitted by
``inspect_ue4_uasset.py --include-names`` and the matching umap bytes, then
extracts ``RelativeLocation`` vector properties for selected component exports.
The goal is to make Agent teleport targets auditable from local map assets.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


DEFAULT_UMAP = Path("extracted/pak/Maps/Center_Blocky_Final.umap")
DEFAULT_INSPECT = Path("challenges/06-blockys-revenge/generated/blocky-final-umap-inspect.json")


def load_inspect(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        if len(data) != 1:
            raise ValueError(f"expected one inspected asset in {path}, got {len(data)}")
        data = data[0]
    if not isinstance(data, dict):
        raise TypeError(f"unexpected inspect payload type: {type(data).__name__}")
    return data


def name_index(names: list[str], name: str) -> int:
    try:
        return names.index(name)
    except ValueError as exc:
        raise ValueError(f"name {name!r} not found in name map") from exc


def relative_location_pattern(names: list[str]) -> bytes:
    rel = name_index(names, "RelativeLocation")
    struct_prop = name_index(names, "StructProperty")
    vector = name_index(names, "Vector")
    return (
        struct.pack("<II", rel, 0)
        + struct.pack("<II", struct_prop, 0)
        + struct.pack("<ii", 12, 0)
        + struct.pack("<II", vector, 0)
    )


def extract_locations(umap: Path, inspect: dict[str, Any]) -> list[dict[str, Any]]:
    data = umap.read_bytes()
    names = list(inspect["names"])
    pattern = relative_location_pattern(names)
    rows: list[dict[str, Any]] = []
    for export in inspect["exports"]:
        offset = int(export["serial_offset"])
        size = int(export["serial_size"])
        blob = data[offset : offset + size]
        pos = blob.find(pattern)
        if pos < 0:
            continue
        x, y, z = struct.unpack_from("<fff", blob, pos + len(pattern))
        rows.append(
            {
                "export_index": export["index"],
                "name": export["object_name"]["display"],
                "class": export.get("class_name") or export["class"],
                "outer": export.get("outer_name") or export["outer"],
                "relative_location": [round(x, 3), round(y, 3), round(z, 3)],
                "serial_offset": offset,
                "property_offset": offset + pos,
            }
        )
    return rows


def interesting(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    keep: list[dict[str, Any]] = []
    for row in rows:
        text = " ".join(str(row.get(key, "")) for key in ("name", "class", "outer"))
        if any(
            needle.lower() in text.lower()
            for needle in (
                "BlockyDoor",
                "CircuitFinalStage",
                "InputSwitch",
                "SM_GlassWindow",
                "LevelBounds",
            )
        ):
            keep.append(row)
    return keep


def named_targets(rows: list[dict[str, Any]]) -> dict[str, list[float]]:
    def find(outer: str, name: str | None = None) -> dict[str, Any] | None:
        for row in rows:
            if row["outer"] != outer:
                continue
            if name is not None and row["name"] != name:
                continue
            return row
        return None

    switch_rows = [row for row in rows if str(row["outer"]).startswith("InputSwitch")]
    targets: dict[str, list[float]] = {}
    door = find("BlockyDoor5_81", "Scene1") or find("BlockyDoor5_81")
    if door:
        targets["BlockyFinalDoor"] = door["relative_location"]
        targets["BlockyFinalChestDoor"] = door["relative_location"]
        targets["BlockyFinal"] = door["relative_location"]
    circuit = find("CircuitFinalStage_C_2", "DefaultSceneRoot") or find("CircuitFinalStage_C_2")
    if circuit:
        targets["BlockyFinalCircuit"] = circuit["relative_location"]
    if switch_rows:
        xs = [float(row["relative_location"][0]) for row in switch_rows]
        ys = [float(row["relative_location"][1]) for row in switch_rows]
        zs = [float(row["relative_location"][2]) for row in switch_rows]
        targets["BlockyFinalSwitches"] = [
            round((min(xs) + max(xs)) / 2.0, 3),
            round(sum(ys) / len(ys), 3),
            round(sum(zs) / len(zs), 3),
        ]
    return targets


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--umap", type=Path, default=DEFAULT_UMAP)
    parser.add_argument("--inspect-json", type=Path, default=DEFAULT_INSPECT)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--all", action="store_true", help="Print all RelativeLocation rows.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    inspect = load_inspect(args.inspect_json)
    rows = extract_locations(args.umap, inspect)
    payload = {
        "umap": str(args.umap),
        "inspect_json": str(args.inspect_json),
        "relative_location_count": len(rows),
        "named_targets": named_targets(rows),
        "rows": rows if args.all else interesting(rows),
    }
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
