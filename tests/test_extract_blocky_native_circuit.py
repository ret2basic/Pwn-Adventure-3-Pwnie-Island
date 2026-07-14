from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_CANDIDATES = (
    ROOT / "scripts" / "extract_blocky_native_circuit.py",
    ROOT / "challenges" / "06-blockys-revenge" / "extract_blocky_native_circuit.py",
)
SCRIPT = next(path for path in SCRIPT_CANDIDATES if path.exists())
SPEC = importlib.util.spec_from_file_location("extract_blocky_native_circuit_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class BlockyExtractorTests(unittest.TestCase):
    def test_exact_174_bit_shape_is_accepted(self) -> None:
        bits = MODULE.parse_trace_bits("00" * 22, 174)
        self.assertEqual(len(bits), 174)

    def test_wrong_node_count_or_packed_length_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            MODULE.parse_trace_bits("00" * 22, 173)
        with self.assertRaises(ValueError):
            MODULE.parse_trace_bits("00" * 21, 174)

    def test_nonzero_padding_bits_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            MODULE.parse_trace_bits(("00" * 21) + "40", 174)

    def test_validation_never_uses_a_shorter_minimum(self) -> None:
        arena = MODULE.ExprArena()
        outputs = [arena.false_id] * MODULE.OUTPUT_COUNT
        with self.assertRaises(ValueError):
            MODULE.validate_outputs(arena, outputs, [(0, (0,) * (MODULE.OUTPUT_COUNT - 1))])

    def test_generated_solver_checks_input_uniqueness(self) -> None:
        arena = MODULE.ExprArena()
        outputs = [arena.true_id] * MODULE.OUTPUT_COUNT
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "solver.py"
            MODULE.write_z3_script(out, arena=arena, outputs=outputs, target_output=0)
            text = out.read_text(encoding="utf-8")
        self.assertIn("second_result = s.check()", text)
        self.assertIn("unique=", text)
        self.assertIn("bit != BoolVal(value)", text)

    def test_json_records_hashes_shape_and_output_selector(self) -> None:
        arena = MODULE.ExprArena()
        outputs = [arena.false_id] * MODULE.OUTPUT_COUNT
        validation = {
            "checked_samples": 1,
            "checked_outputs_per_sample": MODULE.OUTPUT_COUNT,
            "sample_shape": MODULE.validation_sample_shape(1, MODULE.OUTPUT_COUNT),
            "mismatch_count": 0,
            "first_mismatches": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            exe = directory / "client.exe"
            trace = directory / "trace.tsv"
            out = directory / "model.json"
            exe.write_bytes(b"client")
            trace.write_text("trace\n", encoding="utf-8")
            MODULE.write_json(
                out,
                exe=exe,
                start=0x4AA860,
                end=0x4AB5AD,
                arena=arena,
                outputs=outputs,
                validation=validation,
                target_output=0,
                validation_paths=[trace],
                extractor=SCRIPT,
            )
            payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(payload["source"]["exe_sha256"]), 64)
        self.assertEqual(payload["provenance"]["target_output"], 0)
        self.assertEqual(
            payload["provenance"]["final_output_index_static_basis"]["method_va"],
            "0x7d4b90",
        )
        self.assertEqual(payload["validation"]["sample_shape"]["packed_bytes_per_sample"], 22)


if __name__ == "__main__":
    unittest.main()
