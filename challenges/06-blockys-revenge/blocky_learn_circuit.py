#!/usr/bin/env python3
"""Learn a candidate Blocky's Revenge circuit netlist from trace samples.

The proxy records authoritative ``FinalStage`` circuit outputs as:

    state -> packed output bits

This script treats the 32 state bits and every observed output bit as boolean
signals.  It then searches for stable relationships of the form COPY, NOT,
AND, OR, and XOR across the collected samples.  The result is not a proof by
itself; it is an automation aid that replaces hand-copying the large circuit
with a machine-generated candidate netlist that can be validated with more
samples and then solved with Z3.

The default target output is bit 0. That is calibrated from local Stage1-Stage4
solved traces, where output bit 0 is false before the door condition and true
after the circuit is solved.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


DEFAULT_STAGE = "FinalStage"


@dataclass(frozen=True)
class Sample:
    state: int
    bits: tuple[int, ...]


@dataclass(frozen=True)
class Signal:
    name: str
    values: int
    kind: str
    index: int


@dataclass(frozen=True)
class LearnedNode:
    target: str
    op: str
    args: tuple[str, ...]


@dataclass(frozen=True)
class EvalStats:
    sample_count: int
    mismatches: int
    missing: tuple[str, ...]


def maybe_int(text: str, *, base: int = 10) -> int | None:
    if text == "":
        return None
    return int(text, base)


def cli_int(text: str) -> int:
    return int(text, 0)


def parse_output_bits(output_hex: str, node_count: int) -> tuple[int, ...]:
    data = bytes.fromhex(output_hex)
    bits: list[int] = []
    for index in range(node_count):
        bits.append((data[index // 8] >> (index % 8)) & 1)
    return tuple(bits)


def load_samples(paths: list[Path], *, stage: str, max_samples: int | None) -> list[Sample]:
    by_state: dict[int, Sample] = {}
    for path in paths:
        with path.open("r", encoding="utf-8", errors="replace", newline="") as fp:
            reader = csv.reader((line for line in fp if not line.startswith("#")), delimiter="\t")
            for fields in reader:
                if len(fields) != 10:
                    continue
                kind = fields[2]
                row_stage = fields[4]
                if kind not in {"RX", "RX_RAW", "MARK_RX", "SUCCESS_RX"} or row_stage != stage:
                    continue
                state = maybe_int(fields[5], base=16)
                node_count = maybe_int(fields[7])
                output_hex = fields[8]
                if state is None or node_count is None or not output_hex:
                    continue
                sample = Sample(state=state, bits=parse_output_bits(output_hex, node_count))
                previous = by_state.get(state)
                if previous is not None and previous.bits != sample.bits:
                    raise ValueError(f"conflicting outputs for state 0x{state:08x} in {path}")
                by_state[state] = sample
                if max_samples is not None and len(by_state) >= max_samples:
                    break
        if max_samples is not None and len(by_state) >= max_samples:
            break
    samples = list(by_state.values())
    samples.sort(key=lambda sample: sample.state)
    return samples


def pack_values(values: Iterable[int]) -> int:
    packed = 0
    for index, value in enumerate(values):
        if value:
            packed |= 1 << index
    return packed


def build_signals(samples: list[Sample]) -> tuple[list[Signal], list[Signal], int]:
    if not samples:
        raise ValueError("no samples loaded")
    node_count = len(samples[0].bits)
    if any(len(sample.bits) != node_count for sample in samples):
        raise ValueError("mixed output node counts")

    mask = (1 << len(samples)) - 1
    inputs = [
        Signal(
            name=f"i{bit}",
            values=pack_values((sample.state >> bit) & 1 for sample in samples),
            kind="input",
            index=bit,
        )
        for bit in range(32)
    ]
    outputs = [
        Signal(
            name=f"o{bit}",
            values=pack_values(sample.bits[bit] for sample in samples),
            kind="output",
            index=bit,
        )
        for bit in range(node_count)
    ]
    return inputs, outputs, mask


def build_signal_map(samples: list[Sample]) -> tuple[dict[str, Signal], int]:
    inputs, outputs, mask = build_signals(samples)
    return {signal.name: signal for signal in inputs + outputs}, mask


def node_values(node: LearnedNode, values_by_name: dict[str, int], mask: int) -> int | None:
    try:
        args = [values_by_name[name] for name in node.args]
    except KeyError:
        return None
    if node.op == "copy":
        return args[0]
    if node.op == "not":
        return args[0] ^ mask
    if node.op == "and":
        return args[0] & args[1]
    if node.op == "or":
        return args[0] | args[1]
    if node.op == "xor":
        return args[0] ^ args[1]
    raise ValueError(f"unsupported op {node.op!r}")


def candidate_validates(
    node: LearnedNode,
    validation_by_name: dict[str, Signal] | None,
    validation_mask: int,
) -> bool:
    if validation_by_name is None:
        return True
    values_by_name = {name: signal.values for name, signal in validation_by_name.items()}
    target = validation_by_name.get(node.target)
    if target is None:
        return False
    observed = node_values(node, values_by_name, validation_mask)
    return observed == target.values


def find_unary(
    target: Signal,
    available: list[Signal],
    mask: int,
    *,
    validation_by_name: dict[str, Signal] | None,
    validation_mask: int,
) -> LearnedNode | None:
    for source in available:
        if source.values == target.values:
            node = LearnedNode(target=target.name, op="copy", args=(source.name,))
            if candidate_validates(node, validation_by_name, validation_mask):
                return node
        if (source.values ^ mask) == target.values:
            node = LearnedNode(target=target.name, op="not", args=(source.name,))
            if candidate_validates(node, validation_by_name, validation_mask):
                return node
    return None


def find_binary(
    target: Signal,
    available: list[Signal],
    *,
    validation_by_name: dict[str, Signal] | None,
    validation_mask: int,
) -> LearnedNode | None:
    target_values = target.values
    # Prefer simple, explicit gates before XOR because XOR has more accidental
    # matches on tiny sample sets.
    for left_index, left in enumerate(available):
        left_values = left.values
        for right in available[left_index + 1 :]:
            right_values = right.values
            if (left_values & right_values) == target_values:
                node = LearnedNode(target=target.name, op="and", args=(left.name, right.name))
                if candidate_validates(node, validation_by_name, validation_mask):
                    return node
            if (left_values | right_values) == target_values:
                node = LearnedNode(target=target.name, op="or", args=(left.name, right.name))
                if candidate_validates(node, validation_by_name, validation_mask):
                    return node
    for left_index, left in enumerate(available):
        left_values = left.values
        for right in available[left_index + 1 :]:
            if (left_values ^ right.values) == target_values:
                node = LearnedNode(target=target.name, op="xor", args=(left.name, right.name))
                if candidate_validates(node, validation_by_name, validation_mask):
                    return node
    return None


def learn_nodes(
    inputs: list[Signal],
    outputs: list[Signal],
    *,
    target_output: int,
    mask: int,
    allow_forward_only: bool,
    validation_by_name: dict[str, Signal] | None,
    validation_mask: int,
) -> tuple[list[LearnedNode], list[Signal], list[Signal]]:
    known = {signal.name: signal for signal in inputs}
    learned: list[LearnedNode] = []
    unresolved = outputs[:]
    progress = True
    while unresolved and progress:
        progress = False
        next_unresolved: list[Signal] = []
        for target in unresolved:
            available = list(known.values())
            if allow_forward_only:
                available = [
                    signal
                    for signal in available
                    if signal.kind == "input" or signal.kind != "output" or signal.index < target.index
                ]
            node = find_unary(
                target,
                available,
                mask,
                validation_by_name=validation_by_name,
                validation_mask=validation_mask,
            )
            if node is None:
                node = find_binary(
                    target,
                    available,
                    validation_by_name=validation_by_name,
                    validation_mask=validation_mask,
                )
            if node is None:
                next_unresolved.append(target)
                continue
            learned.append(node)
            known[target.name] = target
            progress = True
        unresolved = next_unresolved

    required = {f"o{target_output}"}
    if f"o{target_output}" not in known:
        return learned, [known[name] for name in known], unresolved
    return learned, [known[name] for name in known], unresolved


def prune_to_target(nodes: list[LearnedNode], target: str) -> list[LearnedNode]:
    by_target = {node.target: node for node in nodes}
    needed: set[str] = set()

    def visit(name: str) -> None:
        if name in needed:
            return
        needed.add(name)
        node = by_target.get(name)
        if node is None:
            return
        for arg in node.args:
            visit(arg)

    visit(target)
    return [node for node in nodes if node.target in needed]


def split_samples(
    samples: list[Sample],
    *,
    validation_ratio: float,
    validation_samples: int | None,
    seed: int,
) -> tuple[list[Sample], list[Sample]]:
    if validation_ratio < 0 or validation_ratio >= 1:
        raise ValueError("--validation-ratio must be >= 0 and < 1")
    if validation_samples is not None and validation_samples < 0:
        raise ValueError("--validation-samples must be >= 0")
    count = len(samples)
    if count < 2:
        return samples, []
    if validation_samples is None:
        validation_count = int(round(count * validation_ratio))
    else:
        validation_count = validation_samples
    if validation_ratio > 0 and validation_count == 0:
        validation_count = 1
    validation_count = min(validation_count, count - 1)
    if validation_count == 0:
        return samples, []

    indices = list(range(count))
    random.Random(seed).shuffle(indices)
    validation_indexes = set(indices[:validation_count])
    train = [sample for index, sample in enumerate(samples) if index not in validation_indexes]
    validation = [sample for index, sample in enumerate(samples) if index in validation_indexes]
    return train, validation


def input_diversity(samples: list[Sample]) -> tuple[list[int], list[int]]:
    varying: list[int] = []
    constant: list[int] = []
    for bit in range(32):
        ones = sum((sample.state >> bit) & 1 for sample in samples)
        if 0 < ones < len(samples):
            varying.append(bit)
        else:
            constant.append(bit)
    return varying, constant


def evaluate_nodes(nodes: list[LearnedNode], samples: list[Sample], target: str) -> EvalStats:
    if not samples:
        return EvalStats(sample_count=0, mismatches=0, missing=(target,))
    signals_by_name, mask = build_signal_map(samples)
    computed = {
        name: signal.values
        for name, signal in signals_by_name.items()
        if signal.kind == "input"
    }
    missing: list[str] = []
    for node in nodes:
        value = node_values(node, computed, mask)
        if value is None:
            missing.append(node.target)
            continue
        computed[node.target] = value

    target_values = computed.get(target)
    actual = signals_by_name.get(target)
    if target_values is None or actual is None:
        return EvalStats(sample_count=len(samples), mismatches=len(samples), missing=tuple(missing + [target]))
    return EvalStats(
        sample_count=len(samples),
        mismatches=(target_values ^ actual.values).bit_count(),
        missing=tuple(missing),
    )


def dependency_inputs(nodes: list[LearnedNode], target: str) -> list[int]:
    by_target = {node.target: node for node in nodes}
    seen: set[str] = set()
    result: set[int] = set()

    def visit(name: str) -> None:
        if name in seen:
            return
        seen.add(name)
        if name.startswith("i") and name[1:].isdigit():
            result.add(int(name[1:]))
            return
        node = by_target.get(name)
        if node is None:
            return
        for arg in node.args:
            visit(arg)

    visit(target)
    return sorted(result)


def write_json(
    path: Path,
    *,
    samples: list[Sample],
    train_samples: list[Sample],
    validation_samples: list[Sample],
    nodes: list[LearnedNode],
    target: str,
    unresolved: list[Signal],
    train_eval: EvalStats,
    validation_eval: EvalStats,
    varying_inputs: list[int],
    constant_inputs: list[int],
    target_input_dependencies: list[int],
    target_constant_input_dependencies: list[int],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "sample_count": len(samples),
        "train_sample_count": len(train_samples),
        "validation_sample_count": len(validation_samples),
        "states": [f"0x{sample.state:08x}" for sample in samples],
        "inputs": 32,
        "varying_inputs": varying_inputs,
        "constant_inputs": constant_inputs,
        "target": target,
        "target_train_mismatches": train_eval.mismatches,
        "target_validation_mismatches": validation_eval.mismatches,
        "target_train_missing": list(train_eval.missing),
        "target_validation_missing": list(validation_eval.missing),
        "target_input_dependencies": target_input_dependencies,
        "target_constant_input_dependencies": target_constant_input_dependencies,
        "nodes": [
            {"target": node.target, "op": node.op, "args": list(node.args)}
            for node in nodes
        ],
        "unresolved": [signal.name for signal in unresolved],
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def python_expr(name: str, exprs: dict[str, str]) -> str:
    return exprs.get(name, name)


def write_z3_script(path: Path, *, nodes: list[LearnedNode], target: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "#!/usr/bin/env python3",
        '"""Generated candidate Z3 model for Blocky FinalStage."""',
        "from z3 import *",
        "",
        "inputs = [Bool(f'i{idx}') for idx in range(32)]",
        "exprs = {f'i{idx}': inputs[idx] for idx in range(32)}",
    ]
    for node in nodes:
        args = [f"exprs[{arg!r}]" for arg in node.args]
        if node.op == "copy":
            rhs = args[0]
        elif node.op == "not":
            rhs = f"Not({args[0]})"
        elif node.op == "and":
            rhs = f"And({args[0]}, {args[1]})"
        elif node.op == "or":
            rhs = f"Or({args[0]}, {args[1]})"
        elif node.op == "xor":
            rhs = f"Xor({args[0]}, {args[1]})"
        else:
            raise ValueError(f"unsupported op {node.op!r}")
        lines.append(f"exprs[{node.target!r}] = {rhs}")
    lines.extend(
        [
            "",
            "solver = Solver()",
            f"solver.add(exprs[{target!r}] == True)",
            "result = solver.check()",
            "print(result)",
            "if result == sat:",
            "    model = solver.model()",
            "    state = 0",
            "    for idx, bit in enumerate(inputs):",
            "        if is_true(model.eval(bit, model_completion=True)):",
            "            state |= 1 << idx",
            "    layout = ''.join('1' if state & (1 << bit) else '0' for bit in range(31, -1, -1))",
            "    print(f'state=0x{state:08x}')",
            "    print(f'bytes_le={state.to_bytes(4, \"little\").hex()}')",
            "    print(f'layout_left_to_right={layout}')",
            "    print(f'replay 0x{state:08x}')",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace_file", type=Path, nargs="+")
    parser.add_argument("--stage", default=DEFAULT_STAGE)
    parser.add_argument("--max-samples", type=int)
    parser.add_argument(
        "--min-samples",
        type=int,
        default=128,
        help="Refuse to learn from fewer samples unless set lower.",
    )
    parser.add_argument(
        "--validation-ratio",
        type=float,
        default=0.25,
        help="Fraction of samples held out for validating inferred gates.",
    )
    parser.add_argument(
        "--validation-samples",
        type=int,
        help="Exact number of validation samples. Overrides --validation-ratio.",
    )
    parser.add_argument(
        "--split-seed",
        type=cli_int,
        default=0x626C6F78,
        help="Deterministic train/validation split seed.",
    )
    parser.add_argument(
        "--target-output",
        type=int,
        default=0,
        help=(
            "Output bit to force true. Default 0 matches solved-state traces from Stage1-Stage4, "
            "where bit 0 is the door/pass signal."
        ),
    )
    parser.add_argument(
        "--allow-backward-edges",
        action="store_true",
        help="Allow an output bit to be defined using later output bits. Default learns forward-only dependencies.",
    )
    parser.add_argument(
        "--allow-low-diversity",
        action="store_true",
        help="Allow artifact output even when not all 32 input bits varied in the samples.",
    )
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--z3-out", type=Path)
    args = parser.parse_args()

    samples = load_samples(args.trace_file, stage=args.stage, max_samples=args.max_samples)
    if len(samples) < args.min_samples:
        raise SystemExit(f"only {len(samples)} samples loaded; need at least --min-samples {args.min_samples}")
    varying_inputs, constant_inputs = input_diversity(samples)
    low_diversity = len(varying_inputs) < 32
    train_samples, validation_samples = split_samples(
        samples,
        validation_ratio=args.validation_ratio,
        validation_samples=args.validation_samples,
        seed=args.split_seed,
    )
    inputs, outputs, mask = build_signals(train_samples)
    validation_by_name: dict[str, Signal] | None = None
    validation_mask = 0
    if validation_samples:
        validation_by_name, validation_mask = build_signal_map(validation_samples)
    if not (0 <= args.target_output < len(outputs)):
        raise SystemExit(f"--target-output must be in 0..{len(outputs) - 1}")

    nodes, _, unresolved = learn_nodes(
        inputs,
        outputs,
        target_output=args.target_output,
        mask=mask,
        allow_forward_only=not args.allow_backward_edges,
        validation_by_name=validation_by_name,
        validation_mask=validation_mask,
    )
    target = f"o{args.target_output}"
    pruned = prune_to_target(nodes, target)
    target_learned = any(node.target == target for node in nodes)
    train_eval = evaluate_nodes(pruned, train_samples, target)
    validation_eval = evaluate_nodes(pruned, validation_samples, target) if validation_samples else EvalStats(0, 0, ())
    target_input_dependencies = dependency_inputs(pruned, target)
    target_constant_input_dependencies = [
        bit for bit in target_input_dependencies if bit in constant_inputs
    ]

    print(
        f"samples={len(samples)} train={len(train_samples)} validation={len(validation_samples)} "
        f"output_bits={len(outputs)} learned={len(nodes)} unresolved={len(unresolved)}"
    )
    print(
        f"input_bits_vary={len(varying_inputs)}/32 "
        f"constant={','.join(map(str, constant_inputs)) if constant_inputs else 'none'}"
    )
    print(
        f"target={target} target_learned={target_learned} pruned_nodes={len(pruned)} "
        f"train_mismatches={train_eval.mismatches}/{train_eval.sample_count} "
        f"validation_mismatches={validation_eval.mismatches}/{validation_eval.sample_count}"
    )
    print(
        "target_input_dependencies="
        + (",".join(map(str, target_input_dependencies)) if target_input_dependencies else "none")
        + " constant_deps="
        + (
            ",".join(map(str, target_constant_input_dependencies))
            if target_constant_input_dependencies
            else "none"
        )
    )
    if low_diversity:
        print(
            "warning=low_input_diversity; collect random samples before trusting this candidate "
            "or rerun with --allow-low-diversity to write artifacts anyway"
        )
    if target_constant_input_dependencies:
        print(
            "warning=target_depends_on_constant_sample_inputs; collect samples where these bits vary before trusting "
            + ",".join(map(str, target_constant_input_dependencies))
        )
    if unresolved:
        print("unresolved=" + ",".join(signal.name for signal in unresolved[:40]))
        if len(unresolved) > 40:
            print(f"unresolved_more={len(unresolved) - 40}")
    if not target_learned:
        print("warning=target_not_learned; no Z3 model will be useful for this target")
    if train_eval.missing or validation_eval.missing:
        print(
            "warning=missing_eval_nodes train="
            + ",".join(train_eval.missing or ("none",))
            + " validation="
            + ",".join(validation_eval.missing or ("none",))
        )
    if (args.json_out or args.z3_out) and low_diversity and not args.allow_low_diversity:
        raise SystemExit("refusing to write artifacts from low-diversity samples")
    if args.z3_out and not target_learned:
        raise SystemExit("refusing to write Z3 script because the target output was not learned")
    if args.json_out:
        write_json(
            args.json_out,
            samples=samples,
            train_samples=train_samples,
            validation_samples=validation_samples,
            nodes=pruned,
            target=target,
            unresolved=unresolved,
            train_eval=train_eval,
            validation_eval=validation_eval,
            varying_inputs=varying_inputs,
            constant_inputs=constant_inputs,
            target_input_dependencies=target_input_dependencies,
            target_constant_input_dependencies=target_constant_input_dependencies,
        )
        print(f"wrote_json={args.json_out}")
    if args.z3_out:
        write_z3_script(args.z3_out, nodes=pruned, target=target)
        print(f"wrote_z3={args.z3_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
