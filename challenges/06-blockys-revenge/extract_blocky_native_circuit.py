#!/usr/bin/env python3
"""Extract Blocky's Revenge native circuit logic from the Windows client.

The final Blocky's Revenge room is implemented by a native circuit object in
``PwnAdventure3-Win32-Shipping.exe``.  The object stores 32 input bytes at
offsets 4..35 and exposes 174 output bytes at offsets 36..209.  Its update
method is a straight-line-ish x86 function with small conditional diamonds.

This script symbolically executes the x86 subset used by that method and emits:

* a JSON model containing every output expression;
* an optional standalone Z3 solver script;
* optional trace validation against previously captured server output.

The goal is to automate the "copy the giant circuit into Z3" step from local
evidence instead of copying a public writeup answer.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86 import (
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_AH,
        X86_REG_AL,
        X86_REG_BH,
        X86_REG_BL,
        X86_REG_CH,
        X86_REG_CL,
        X86_REG_DH,
        X86_REG_DL,
        X86_REG_EAX,
        X86_REG_EBP,
        X86_REG_EBX,
        X86_REG_ECX,
        X86_REG_EDI,
        X86_REG_EDX,
        X86_REG_ESI,
        X86_REG_ESP,
    )
except ImportError as exc:  # pragma: no cover - handled by CLI
    raise SystemExit("capstone is required: python3 -m pip install capstone") from exc


DEFAULT_EXE = Path("PwnAdventure3/Binaries/Win32/PwnAdventure3-Win32-Shipping.exe")
DEFAULT_STAGE = "FinalStage"
DEFAULT_EVAL_START = 0x4AA860
DEFAULT_EVAL_END = 0x4AB5AD
DEFAULT_IMAGE_BASE = 0x400000
INPUT_BASE = 4
INPUT_COUNT = 32
OUTPUT_BASE = 36
OUTPUT_COUNT = 174
OBJECT_SIZE = 212
FINAL_OUTPUT_VTABLE_SLOT = 0x18
FINAL_OUTPUT_INDEX_METHOD = 0x7D4B90
FINAL_OUTPUT_INDEX = 0


def packed_bool_bytes(bit_count: int) -> int:
    return (bit_count + 7) // 8

REG_FULL = {
    X86_REG_EAX: "eax",
    X86_REG_EBX: "ebx",
    X86_REG_ECX: "ecx",
    X86_REG_EDX: "edx",
    X86_REG_ESI: "esi",
    X86_REG_EDI: "edi",
    X86_REG_ESP: "esp",
    X86_REG_EBP: "ebp",
}
REG_LOW8 = {
    X86_REG_AL: ("eax", "lo"),
    X86_REG_BL: ("ebx", "lo"),
    X86_REG_CL: ("ecx", "lo"),
    X86_REG_DL: ("edx", "lo"),
}
REG_HIGH8 = {
    X86_REG_AH: ("eax", "hi"),
    X86_REG_BH: ("ebx", "hi"),
    X86_REG_CH: ("ecx", "hi"),
    X86_REG_DH: ("edx", "hi"),
}
REG_NAMES = {**REG_FULL}
for reg, (base, part) in REG_LOW8.items():
    REG_NAMES[reg] = base[1] + "l"
for reg, (base, part) in REG_HIGH8.items():
    REG_NAMES[reg] = base[1] + "h"


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    virtual_size: int
    raw_ptr: int
    raw_size: int


class PEImage:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.image_base, self.sections = self._parse_headers()

    def _parse_headers(self) -> tuple[int, list[Section]]:
        data = self.data
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset : pe_offset + 4] != b"PE\0\0":
            raise ValueError(f"{self.path} is not a PE file")
        machine, section_count, _, _, _, optional_size, _ = struct.unpack_from(
            "<HHIIIHH", data, pe_offset + 4
        )
        if machine != 0x14C:
            raise ValueError(f"expected 32-bit i386 PE, got machine=0x{machine:x}")
        optional_offset = pe_offset + 24
        magic = struct.unpack_from("<H", data, optional_offset)[0]
        if magic != 0x10B:
            raise ValueError(f"expected PE32 optional header, got magic=0x{magic:x}")
        image_base = struct.unpack_from("<I", data, optional_offset + 28)[0]
        section_offset = optional_offset + optional_size
        sections: list[Section] = []
        for index in range(section_count):
            offset = section_offset + index * 40
            name = data[offset : offset + 8].rstrip(b"\0").decode("ascii", errors="replace")
            virtual_size, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", data, offset + 8)
            sections.append(
                Section(
                    name=name,
                    va=image_base + rva,
                    virtual_size=virtual_size,
                    raw_ptr=raw_ptr,
                    raw_size=raw_size,
                )
            )
        return image_base, sections

    def va_to_offset(self, va: int) -> int:
        for section in self.sections:
            size = max(section.virtual_size, section.raw_size)
            if section.va <= va < section.va + size:
                return section.raw_ptr + (va - section.va)
        raise ValueError(f"VA 0x{va:x} is not inside any PE section")

    def read_va(self, start_va: int, end_va: int) -> bytes:
        if end_va <= start_va:
            raise ValueError("empty VA range")
        start = self.va_to_offset(start_va)
        end = start + (end_va - start_va)
        return self.data[start:end]


class ExprArena:
    def __init__(self) -> None:
        self.nodes: list[dict[str, object]] = []
        self.interned: dict[tuple[object, ...], int] = {}
        self.false_id = self._intern(("const", False), {"op": "const", "value": False})
        self.true_id = self._intern(("const", True), {"op": "const", "value": True})
        self.unknown_id = self._intern(("unknown",), {"op": "unknown"})
        self.input_ids: list[int] = [
            self._intern(("input", index), {"op": "input", "index": index, "name": f"i{index}"})
            for index in range(INPUT_COUNT)
        ]

    def _intern(self, key: tuple[object, ...], node: dict[str, object]) -> int:
        existing = self.interned.get(key)
        if existing is not None:
            return existing
        node_id = len(self.nodes)
        self.nodes.append(node)
        self.interned[key] = node_id
        return node_id

    def const(self, value: bool | int) -> int:
        return self.true_id if bool(value) else self.false_id

    def input(self, index: int) -> int:
        return self.input_ids[index]

    def not_(self, arg: int) -> int:
        if arg == self.false_id:
            return self.true_id
        if arg == self.true_id:
            return self.false_id
        node = self.nodes[arg]
        if node["op"] == "not":
            return int(node["arg"])
        return self._intern(("not", arg), {"op": "not", "arg": arg})

    def and_(self, *args: int) -> int:
        flat: list[int] = []
        for arg in args:
            if arg == self.false_id:
                return self.false_id
            if arg == self.true_id:
                continue
            node = self.nodes[arg]
            if node["op"] == "and":
                flat.extend(int(x) for x in node["args"])
            else:
                flat.append(arg)
        unique = sorted(set(flat))
        if not unique:
            return self.true_id
        if len(unique) == 1:
            return unique[0]
        return self._intern(("and", *unique), {"op": "and", "args": unique})

    def or_(self, *args: int) -> int:
        flat: list[int] = []
        for arg in args:
            if arg == self.true_id:
                return self.true_id
            if arg == self.false_id:
                continue
            node = self.nodes[arg]
            if node["op"] == "or":
                flat.extend(int(x) for x in node["args"])
            else:
                flat.append(arg)
        unique = sorted(set(flat))
        if not unique:
            return self.false_id
        if len(unique) == 1:
            return unique[0]
        return self._intern(("or", *unique), {"op": "or", "args": unique})

    def xor_(self, left: int, right: int) -> int:
        if left == self.false_id:
            return right
        if right == self.false_id:
            return left
        if left == self.true_id:
            return self.not_(right)
        if right == self.true_id:
            return self.not_(left)
        if left == right:
            return self.false_id
        ordered = tuple(sorted((left, right)))
        return self._intern(("xor", *ordered), {"op": "xor", "args": list(ordered)})

    def eq_(self, left: int, right: int) -> int:
        return self.not_(self.xor_(left, right))

    def neq_(self, left: int, right: int) -> int:
        return self.xor_(left, right)

    def ite(self, cond: int, if_true: int, if_false: int) -> int:
        if cond == self.true_id:
            return if_true
        if cond == self.false_id:
            return if_false
        if if_true == if_false:
            return if_true
        return self.or_(self.and_(cond, if_true), self.and_(self.not_(cond), if_false))

    def expr_to_string(self, expr_id: int) -> str:
        node = self.nodes[expr_id]
        op = str(node["op"])
        if op == "const":
            return "true" if node["value"] else "false"
        if op == "unknown":
            return "unknown"
        if op == "input":
            return str(node["name"])
        if op == "not":
            return f"(not {self.expr_to_string(int(node['arg']))})"
        args = [self.expr_to_string(int(arg)) for arg in node.get("args", [])]
        return f"({op} {' '.join(args)})"

    def eval_expr(self, expr_id: int, state: int, cache: dict[int, bool] | None = None) -> bool:
        if cache is None:
            cache = {}
        if expr_id in cache:
            return cache[expr_id]
        node = self.nodes[expr_id]
        op = str(node["op"])
        if op == "const":
            value = bool(node["value"])
        elif op == "unknown":
            raise ValueError("cannot evaluate unknown expression")
        elif op == "input":
            value = bool((state >> int(node["index"])) & 1)
        elif op == "not":
            value = not self.eval_expr(int(node["arg"]), state, cache)
        elif op == "and":
            value = all(self.eval_expr(int(arg), state, cache) for arg in node["args"])
        elif op == "or":
            value = any(self.eval_expr(int(arg), state, cache) for arg in node["args"])
        elif op == "xor":
            left, right = (int(arg) for arg in node["args"])
            value = self.eval_expr(left, state, cache) ^ self.eval_expr(right, state, cache)
        else:
            raise ValueError(f"unsupported expression op {op!r}")
        cache[expr_id] = value
        return value

    def dependencies(self, expr_id: int, seen: set[int] | None = None) -> set[int]:
        if seen is None:
            seen = set()
        if expr_id in seen:
            return set()
        seen.add(expr_id)
        node = self.nodes[expr_id]
        op = str(node["op"])
        if op == "input":
            return {int(node["index"])}
        if op in {"const", "unknown"}:
            return set()
        deps: set[int] = set()
        if op == "not":
            deps |= self.dependencies(int(node["arg"]), seen)
        else:
            for arg in node.get("args", []):
                deps |= self.dependencies(int(arg), seen)
        return deps


@dataclass(frozen=True)
class Value:
    kind: str
    expr: int | None = None
    imm: int | None = None
    reg: str | None = None

    @staticmethod
    def expr_value(expr_id: int) -> "Value":
        return Value("expr", expr=expr_id)

    @staticmethod
    def imm_value(value: int) -> "Value":
        return Value("imm", imm=value & 0xFFFFFFFF)

    @staticmethod
    def ptr(reg: str) -> "Value":
        return Value("ptr", reg=reg)


@dataclass(frozen=True)
class Flags:
    zf: int


class State:
    def __init__(self, arena: ExprArena) -> None:
        self.arena = arena
        self.regs: dict[str, Value] = {
            "eax": Value.imm_value(0),
            "ebx": Value.imm_value(0),
            "ecx": Value.ptr("obj"),
            "edx": Value.imm_value(0),
            "esi": Value.ptr("obj"),
            "edi": Value.imm_value(0),
            "esp": Value.imm_value(0),
            "ebp": Value.imm_value(0),
        }
        self.reg8: dict[str, Value] = {
            "al": Value.imm_value(0),
            "ah": Value.imm_value(0),
            "bl": Value.imm_value(0),
            "bh": Value.imm_value(0),
            "cl": Value.imm_value(0),
            "ch": Value.imm_value(0),
            "dl": Value.imm_value(0),
            "dh": Value.imm_value(0),
        }
        self.stack: dict[int, Value] = {}
        self.mem: dict[int, int] = {}
        self.flags = Flags(zf=arena.unknown_id)
        for offset in range(OBJECT_SIZE):
            self.mem[offset] = arena.const(False)
        for index in range(INPUT_COUNT):
            self.mem[INPUT_BASE + index] = arena.input(index)

    def clone(self) -> "State":
        other = State.__new__(State)
        other.arena = self.arena
        other.regs = dict(self.regs)
        other.reg8 = dict(self.reg8)
        other.stack = dict(self.stack)
        other.mem = dict(self.mem)
        other.flags = self.flags
        return other

    def read_reg32(self, name: str) -> Value:
        if name in {"eax", "ebx", "ecx", "edx"} and self.regs.get(name, Value.imm_value(0)).kind != "ptr":
            return self.reg8[name[1] + "l"]
        return self.regs.get(name, Value.imm_value(0))

    def write_reg32(self, name: str, value: Value) -> None:
        self.regs[name] = value
        if name in {"eax", "ebx", "ecx", "edx"}:
            low_name = name[1] + "l"
            high_name = name[1] + "h"
            if value.kind == "imm":
                immediate = int(value.imm or 0)
                self.reg8[low_name] = Value.imm_value(immediate & 0xFF)
                self.reg8[high_name] = Value.imm_value((immediate >> 8) & 0xFF)
            elif value.kind == "expr":
                self.reg8[low_name] = value
                self.reg8[high_name] = Value.imm_value(0)
            else:
                self.reg8[low_name] = Value.expr_value(self.arena.unknown_id)
                self.reg8[high_name] = Value.expr_value(self.arena.unknown_id)

    def read_reg8(self, reg_id: int) -> Value:
        if reg_id in REG_LOW8:
            base, _ = REG_LOW8[reg_id]
            return self.reg8[base[1] + "l"]
        if reg_id in REG_HIGH8:
            base, _ = REG_HIGH8[reg_id]
            return self.reg8[base[1] + "h"]
        raise ValueError(f"unsupported 8-bit register id={reg_id}")

    def write_reg8(self, reg_id: int, value: Value) -> None:
        if reg_id in REG_LOW8:
            base, _ = REG_LOW8[reg_id]
            self.reg8[base[1] + "l"] = boolish_value(value, self.arena)
            self.regs[base] = self.reg8[base[1] + "l"]
            return
        if reg_id in REG_HIGH8:
            base, _ = REG_HIGH8[reg_id]
            self.reg8[base[1] + "h"] = boolish_value(value, self.arena)
            self.regs[base] = self.reg8[base[1] + "l"]
            return
        raise ValueError(f"unsupported 8-bit register id={reg_id}")

    def read_obj_byte(self, offset: int) -> Value:
        return Value.expr_value(self.mem.get(offset, self.arena.unknown_id))

    def write_obj_byte(self, offset: int, value: Value) -> None:
        self.mem[offset] = value_to_bool_expr(value, self.arena)

    def read_stack_byte(self, offset: int) -> Value:
        return self.stack.get(offset, Value.imm_value(0))

    def write_stack_byte(self, offset: int, value: Value) -> None:
        self.stack[offset] = boolish_value(value, self.arena)

    def read_stack_dword(self, offset: int) -> Value:
        return self.stack.get(offset, Value.imm_value(0))

    def write_stack_dword(self, offset: int, value: Value) -> None:
        self.stack[offset] = value


def value_to_bool_expr(value: Value, arena: ExprArena) -> int:
    if value.kind == "expr":
        return int(value.expr)
    if value.kind == "imm":
        return arena.const(bool(int(value.imm or 0) & 0xFF))
    return arena.unknown_id


def boolish_value(value: Value, arena: ExprArena) -> Value:
    if value.kind == "imm":
        return Value.imm_value(1 if int(value.imm or 0) & 0xFF else 0)
    if value.kind == "expr":
        return value
    return Value.expr_value(arena.unknown_id)


def value_is_zero_expr(value: Value, arena: ExprArena) -> int:
    if value.kind == "imm":
        return arena.const((int(value.imm or 0) & 0xFFFFFFFF) == 0)
    if value.kind == "expr":
        return arena.not_(int(value.expr))
    return arena.unknown_id


def values_equal_expr(left: Value, right: Value, arena: ExprArena) -> int:
    if left.kind == "imm" and right.kind == "imm":
        return arena.const(int(left.imm or 0) == int(right.imm or 0))
    if left.kind == "expr" and right.kind == "expr":
        return arena.eq_(int(left.expr), int(right.expr))
    if left.kind == "expr" and right.kind == "imm":
        return int(left.expr) if (int(right.imm or 0) & 0xFF) else arena.not_(int(left.expr))
    if left.kind == "imm" and right.kind == "expr":
        return int(right.expr) if (int(left.imm or 0) & 0xFF) else arena.not_(int(right.expr))
    return arena.unknown_id


def merge_values(left: Value, right: Value, cond: int, arena: ExprArena) -> Value:
    if left == right:
        return left
    if left.kind == "ptr" and right.kind == "ptr" and left.reg == right.reg:
        return left
    left_expr = value_to_bool_expr(left, arena)
    right_expr = value_to_bool_expr(right, arena)
    return Value.expr_value(arena.ite(cond, left_expr, right_expr))


def merge_states(true_state: State, false_state: State, cond: int) -> State:
    arena = true_state.arena
    merged = false_state.clone()
    keys = set(true_state.regs) | set(false_state.regs)
    merged.regs = {}
    for key in keys:
        merged.regs[key] = merge_values(
            true_state.regs.get(key, Value.imm_value(0)),
            false_state.regs.get(key, Value.imm_value(0)),
            cond,
            arena,
        )
    reg8_keys = set(true_state.reg8) | set(false_state.reg8)
    merged.reg8 = {}
    for key in reg8_keys:
        merged.reg8[key] = merge_values(
            true_state.reg8.get(key, Value.imm_value(0)),
            false_state.reg8.get(key, Value.imm_value(0)),
            cond,
            arena,
        )
    stack_keys = set(true_state.stack) | set(false_state.stack)
    merged.stack = {}
    for key in stack_keys:
        merged.stack[key] = merge_values(
            true_state.stack.get(key, Value.imm_value(0)),
            false_state.stack.get(key, Value.imm_value(0)),
            cond,
            arena,
        )
    mem_keys = set(true_state.mem) | set(false_state.mem)
    merged.mem = {}
    for key in mem_keys:
        true_expr = true_state.mem.get(key, arena.false_id)
        false_expr = false_state.mem.get(key, arena.false_id)
        merged.mem[key] = arena.ite(cond, true_expr, false_expr)
    merged.flags = Flags(zf=arena.ite(cond, true_state.flags.zf, false_state.flags.zf))
    return merged


def operand_reg_name(reg_id: int) -> str:
    if reg_id in REG_FULL:
        return REG_FULL[reg_id]
    if reg_id in REG_NAMES:
        return REG_NAMES[reg_id]
    raise ValueError(f"unsupported register id={reg_id}")


def operand_mem_kind(insn, op) -> tuple[str, int]:
    mem = op.mem
    base = mem.base
    index = mem.index
    disp = mem.disp
    scale = mem.scale
    if index == 0 and base in {X86_REG_ESI, X86_REG_ECX}:
        return ("obj", disp)
    if index in {X86_REG_EAX, X86_REG_EDX} and base in {X86_REG_ESI, X86_REG_ECX} and scale == 1:
        # Only used by get-output/set-input helpers, not by the FinalStage
        # evaluator. Keep a readable error if the selected function changes.
        raise NotImplementedError(f"indexed object memory unsupported at 0x{insn.address:x}")
    if index == 0 and base == X86_REG_ESP:
        return ("stack", disp)
    raise NotImplementedError(
        f"unsupported memory operand at 0x{insn.address:x}: base={base} index={index} scale={scale} disp={disp}"
    )


def read_operand(state: State, insn, op) -> Value:
    arena = state.arena
    if op.type == X86_OP_IMM:
        return Value.imm_value(op.imm)
    if op.type == X86_OP_REG:
        if op.reg in REG_FULL:
            return state.read_reg32(REG_FULL[op.reg])
        if op.reg in REG_LOW8 or op.reg in REG_HIGH8:
            return state.read_reg8(op.reg)
        raise NotImplementedError(f"unsupported register at 0x{insn.address:x}: {op.reg}")
    if op.type == X86_OP_MEM:
        kind, offset = operand_mem_kind(insn, op)
        if kind == "obj":
            return state.read_obj_byte(offset)
        if kind == "stack":
            return state.read_stack_byte(offset) if op.size == 1 else state.read_stack_dword(offset)
        raise AssertionError(kind)
    return Value.expr_value(arena.unknown_id)


def write_operand(state: State, insn, op, value: Value) -> None:
    if op.type == X86_OP_REG:
        if op.reg in REG_FULL:
            state.write_reg32(REG_FULL[op.reg], value)
            return
        if op.reg in REG_LOW8 or op.reg in REG_HIGH8:
            state.write_reg8(op.reg, value)
            return
        raise NotImplementedError(f"unsupported destination register at 0x{insn.address:x}: {op.reg}")
    if op.type == X86_OP_MEM:
        kind, offset = operand_mem_kind(insn, op)
        if kind == "obj":
            if op.size == 1:
                state.write_obj_byte(offset, value)
                return
            if op.size == 2 and value.kind == "imm":
                immediate = int(value.imm or 0)
                state.write_obj_byte(offset, Value.imm_value(immediate & 0xFF))
                state.write_obj_byte(offset + 1, Value.imm_value((immediate >> 8) & 0xFF))
                return
            raise NotImplementedError(f"unsupported object write size={op.size} at 0x{insn.address:x}")
        if kind == "stack":
            if op.size == 1:
                state.write_stack_byte(offset, value)
            else:
                state.write_stack_dword(offset, value)
            return
    raise NotImplementedError(f"unsupported destination at 0x{insn.address:x}: {insn.op_str}")


@dataclass(frozen=True)
class Instruction:
    address: int
    mnemonic: str
    op_str: str
    size: int
    raw: bytes
    capstone: object


class SymbolicExecutor:
    def __init__(self, instructions: list[Instruction], arena: ExprArena, *, max_visits: int = 20) -> None:
        self.instructions = instructions
        self.by_addr = {instruction.address: instruction for instruction in instructions}
        self.next_addr = {
            instruction.address: instruction.address + instruction.size for instruction in instructions
        }
        self.end_addr = instructions[-1].address + instructions[-1].size
        self.exit_addr = -1
        self.arena = arena
        self.max_visits = max_visits
        self.successors = self.build_successors()
        self.ipostdom = self.compute_ipostdominators()

    def run(self, start: int) -> State:
        state = State(self.arena)
        return self.execute_from(start, state)

    def build_successors(self) -> dict[int, list[int]]:
        successors: dict[int, list[int]] = {}
        for instruction in self.instructions:
            mnemonic = instruction.mnemonic
            insn = instruction.capstone
            if mnemonic == "ret":
                successors[instruction.address] = [self.exit_addr]
            elif mnemonic == "jmp":
                successors[instruction.address] = [int(insn.operands[0].imm)]
            elif mnemonic in {"je", "jne"}:
                successors[instruction.address] = [
                    int(insn.operands[0].imm),
                    self.next_addr[instruction.address],
                ]
            else:
                successors[instruction.address] = [self.next_addr[instruction.address]]
        return successors

    def compute_ipostdominators(self) -> dict[int, int]:
        nodes = set(self.by_addr) | {self.exit_addr}
        all_nodes = set(nodes)
        postdom: dict[int, set[int]] = {self.exit_addr: {self.exit_addr}}
        for node in self.by_addr:
            postdom[node] = set(all_nodes)

        changed = True
        while changed:
            changed = False
            for node in self.by_addr:
                succs = [
                    successor if successor in nodes else self.exit_addr
                    for successor in self.successors.get(node, [self.exit_addr])
                ]
                if not succs:
                    succs = [self.exit_addr]
                intersection = set(postdom[succs[0]])
                for successor in succs[1:]:
                    intersection &= postdom[successor]
                new_postdom = {node} | intersection
                if new_postdom != postdom[node]:
                    postdom[node] = new_postdom
                    changed = True

        ipostdom: dict[int, int] = {}
        for node in self.by_addr:
            candidates = postdom[node] - {node}
            if not candidates:
                continue
            # The immediate post-dominator is the closest common future point.
            # In this acyclic function that is the candidate which itself is
            # post-dominated by the largest number of other candidates.
            ipostdom[node] = max(candidates, key=lambda candidate: len(postdom[candidate]))
        return ipostdom

    def state_fingerprint(self, state: State) -> str:
        payload = {
            "regs": {key: value.__dict__ for key, value in sorted(state.regs.items())},
            "reg8": {key: value.__dict__ for key, value in sorted(state.reg8.items())},
            "stack": {key: value.__dict__ for key, value in sorted(state.stack.items())},
            "mem": sorted(state.mem.items()),
            "zf": state.flags.zf,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    def execute_from(self, addr: int, state: State, *, stop_addr: int | None = None) -> State:
        while True:
            if stop_addr is not None and addr == stop_addr:
                return state
            if addr == self.exit_addr:
                return state
            instruction = self.by_addr.get(addr)
            if instruction is None:
                if addr >= self.end_addr:
                    return state
                raise RuntimeError(f"control reached unknown address 0x{addr:x}")

            mnemonic = instruction.mnemonic
            insn = instruction.capstone

            if mnemonic == "ret":
                return state
            if mnemonic in {"push", "pop", "sub", "add"}:
                # The evaluator prologue/epilogue only adjusts the stack or
                # saves/restores callee-saved registers. Stack-relative locals
                # are addressed using Capstone's original displacements, so the
                # symbolic stack can ignore ESP movement.
                addr = self.next_addr[addr]
                continue
            if mnemonic == "mov":
                dst, src = insn.operands
                write_operand(state, insn, dst, read_operand(state, insn, src))
                addr = self.next_addr[addr]
                continue
            if mnemonic == "movzx":
                dst, src = insn.operands
                write_operand(state, insn, dst, read_operand(state, insn, src))
                addr = self.next_addr[addr]
                continue
            if mnemonic == "xor":
                dst, src = insn.operands
                if dst.type == X86_OP_REG and src.type == X86_OP_REG and dst.reg == src.reg:
                    write_operand(state, insn, dst, Value.imm_value(0))
                    state.flags = Flags(zf=self.arena.true_id)
                else:
                    left = read_operand(state, insn, dst)
                    right = read_operand(state, insn, src)
                    left_expr = value_to_bool_expr(left, self.arena)
                    right_expr = value_to_bool_expr(right, self.arena)
                    result = self.arena.xor_(left_expr, right_expr)
                    write_operand(state, insn, dst, Value.expr_value(result))
                    state.flags = Flags(zf=self.arena.not_(result))
                addr = self.next_addr[addr]
                continue
            if mnemonic == "test":
                left, right = insn.operands
                if operands_same(left, right):
                    state.flags = Flags(zf=value_is_zero_expr(read_operand(state, insn, left), self.arena))
                else:
                    left_expr = value_to_bool_expr(read_operand(state, insn, left), self.arena)
                    right_expr = value_to_bool_expr(read_operand(state, insn, right), self.arena)
                    state.flags = Flags(zf=self.arena.not_(self.arena.and_(left_expr, right_expr)))
                addr = self.next_addr[addr]
                continue
            if mnemonic == "cmp":
                left, right = insn.operands
                state.flags = Flags(
                    zf=values_equal_expr(
                        read_operand(state, insn, left),
                        read_operand(state, insn, right),
                        self.arena,
                    )
                )
                addr = self.next_addr[addr]
                continue
            if mnemonic in {"sete", "setne"}:
                dst = insn.operands[0]
                expr = state.flags.zf
                if mnemonic == "setne":
                    expr = self.arena.not_(expr)
                write_operand(state, insn, dst, Value.expr_value(expr))
                addr = self.next_addr[addr]
                continue
            if mnemonic == "jmp":
                addr = int(insn.operands[0].imm)
                continue
            if mnemonic in {"je", "jne"}:
                target = int(insn.operands[0].imm)
                fallthrough = self.next_addr[addr]
                cond = state.flags.zf if mnemonic == "je" else self.arena.not_(state.flags.zf)
                join = self.ipostdom.get(addr)
                if join is not None and join != self.exit_addr:
                    true_state = self.execute_from(target, state.clone(), stop_addr=join)
                    false_state = self.execute_from(fallthrough, state.clone(), stop_addr=join)
                    state = merge_states(true_state, false_state, cond)
                    addr = join
                    continue
                true_state = self.execute_from(target, state.clone())
                false_state = self.execute_from(fallthrough, state.clone())
                return merge_states(true_state, false_state, cond)

            raise NotImplementedError(
                f"unsupported instruction at 0x{instruction.address:x}: {mnemonic} {instruction.op_str}"
            )


def operands_same(left, right) -> bool:
    if left.type != right.type:
        return False
    if left.type == X86_OP_REG:
        return left.reg == right.reg
    if left.type == X86_OP_MEM:
        return (
            left.mem.base == right.mem.base
            and left.mem.index == right.mem.index
            and left.mem.scale == right.mem.scale
            and left.mem.disp == right.mem.disp
        )
    if left.type == X86_OP_IMM:
        return left.imm == right.imm
    return False


def disassemble(pe: PEImage, start: int, end: int) -> list[Instruction]:
    code = pe.read_va(start, end)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    instructions: list[Instruction] = []
    for insn in md.disasm(code, start):
        if insn.address >= end:
            break
        instructions.append(
            Instruction(
                address=insn.address,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                size=insn.size,
                raw=bytes(insn.bytes),
                capstone=insn,
            )
        )
    if not instructions:
        raise ValueError(f"no instructions decoded from 0x{start:x}..0x{end:x}")
    return instructions


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_trace_bits(
    output_hex: str,
    node_count: int,
    *,
    expected_node_count: int = OUTPUT_COUNT,
) -> tuple[int, ...]:
    """Decode one packed circuit sample, rejecting partial or oversized rows.

    Validation is evidence, so silently comparing ``min(model, trace)`` bits is
    not acceptable: a 173-bit row must never be reported as a 174-output match.
    The protocol rounds 174 meaningful bits up to 22 bytes; the two padding bits
    in the last byte must remain clear.
    """

    if node_count != expected_node_count:
        raise ValueError(
            f"trace node_count={node_count} does not match expected {expected_node_count}"
        )
    try:
        data = bytes.fromhex(output_hex)
    except ValueError as exc:
        raise ValueError("trace output is not valid hexadecimal") from exc
    expected_bytes = packed_bool_bytes(expected_node_count)
    if len(data) != expected_bytes:
        raise ValueError(
            f"trace packed output has {len(data)} bytes; expected {expected_bytes} "
            f"for {expected_node_count} meaningful bits"
        )
    padding_bits = expected_bytes * 8 - expected_node_count
    if padding_bits and data[-1] >> (8 - padding_bits):
        raise ValueError(
            f"trace packed output sets one of {padding_bits} unused high padding bit(s)"
        )
    return tuple(
        (data[index // 8] >> (index % 8)) & 1
        for index in range(expected_node_count)
    )


def load_trace_samples(paths: list[Path], *, stage: str, max_samples: int | None = None) -> list[tuple[int, tuple[int, ...]]]:
    samples: dict[int, tuple[int, ...]] = {}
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
                if not fields[5] or not fields[7] or not fields[8]:
                    continue
                state = int(fields[5], 16)
                node_count = int(fields[7], 10)
                bits = parse_trace_bits(fields[8], node_count)
                if state in samples and samples[state] != bits:
                    raise ValueError(f"conflicting trace output for state=0x{state:08x} in {path}")
                samples[state] = bits
                if max_samples is not None and len(samples) >= max_samples:
                    break
        if max_samples is not None and len(samples) >= max_samples:
            break
    return sorted(samples.items())


def validate_outputs(
    arena: ExprArena,
    outputs: list[int],
    samples: list[tuple[int, tuple[int, ...]]],
) -> dict[str, object]:
    if len(outputs) != OUTPUT_COUNT:
        raise ValueError(f"model has {len(outputs)} outputs; expected {OUTPUT_COUNT}")
    mismatches: list[dict[str, object]] = []
    checked = 0
    for state, expected_bits in samples:
        if len(expected_bits) != len(outputs):
            raise ValueError(
                f"trace state=0x{state:08x} has {len(expected_bits)} bits; "
                f"model has {len(outputs)} outputs"
            )
        checked += 1
        cache: dict[int, bool] = {}
        for index in range(len(outputs)):
            actual = 1 if arena.eval_expr(outputs[index], state, cache) else 0
            expected = int(expected_bits[index])
            if actual != expected:
                mismatches.append(
                    {
                        "state": f"0x{state:08x}",
                        "output": index,
                        "expected": expected,
                        "actual": actual,
                    }
                )
                if len(mismatches) >= 20:
                    return {
                        "checked_samples": checked,
                        "checked_outputs_per_sample": len(outputs),
                        "sample_shape": validation_sample_shape(len(samples), len(outputs)),
                        "mismatch_count": len(mismatches),
                        "first_mismatches": mismatches,
                    }
    return {
        "checked_samples": checked,
        "checked_outputs_per_sample": len(outputs),
        "sample_shape": validation_sample_shape(len(samples), len(outputs)),
        "mismatch_count": len(mismatches),
        "first_mismatches": mismatches,
    }


def validation_sample_shape(sample_count: int, meaningful_bits: int) -> dict[str, int]:
    packed_bytes = packed_bool_bytes(meaningful_bits)
    return {
        "sample_count": sample_count,
        "meaningful_bits_per_sample": meaningful_bits,
        "packed_bytes_per_sample": packed_bytes,
        "padding_bits_per_sample": packed_bytes * 8 - meaningful_bits,
    }


def bitset_from_outputs(arena: ExprArena, outputs: list[int], state: int) -> tuple[int, ...]:
    cache: dict[int, bool] = {}
    return tuple(1 if arena.eval_expr(expr, state, cache) else 0 for expr in outputs)


def write_json(
    path: Path,
    *,
    exe: Path,
    start: int,
    end: int,
    arena: ExprArena,
    outputs: list[int],
    validation: dict[str, object] | None,
    target_output: int,
    validation_paths: list[Path],
    extractor: Path,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": {
            "exe": str(exe),
            "exe_sha256": sha256_file(exe),
            "eval_start": f"0x{start:x}",
            "eval_end": f"0x{end:x}",
            "input_base": INPUT_BASE,
            "input_count": INPUT_COUNT,
            "output_base": OUTPUT_BASE,
            "output_count": OUTPUT_COUNT,
        },
        "provenance": {
            "extractor": {
                "path": str(extractor),
                "sha256": sha256_file(extractor),
            },
            "validation_traces": [
                {"path": str(trace_path), "sha256": sha256_file(trace_path)}
                for trace_path in validation_paths
            ],
            "target_output": target_output,
            "final_output_index_static_basis": {
                "vtable_slot": f"0x{FINAL_OUTPUT_VTABLE_SLOT:x}",
                "method_va": f"0x{FINAL_OUTPUT_INDEX_METHOD:x}",
                "method_behavior": f"returns constant {FINAL_OUTPUT_INDEX}",
                "final_output_index": FINAL_OUTPUT_INDEX,
            },
        },
        "node_count": len(arena.nodes),
        "outputs": [
            {
                "index": index,
                "object_offset": OUTPUT_BASE + index,
                "expr": expr,
                "text": arena.expr_to_string(expr),
                "dependencies": sorted(arena.dependencies(expr)),
            }
            for index, expr in enumerate(outputs)
        ],
        "nodes": arena.nodes,
        "validation": validation,
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def z3_expr(expr_id: int, nodes: list[dict[str, object]], memo: dict[int, str]) -> str:
    if expr_id in memo:
        return memo[expr_id]
    node = nodes[expr_id]
    op = str(node["op"])
    if op == "const":
        text = "BoolVal(True)" if node["value"] else "BoolVal(False)"
    elif op == "unknown":
        text = f"unknown_{expr_id}"
    elif op == "input":
        text = f"i{int(node['index'])}"
    elif op == "not":
        text = f"Not({z3_expr(int(node['arg']), nodes, memo)})"
    elif op == "and":
        args = [z3_expr(int(arg), nodes, memo) for arg in node["args"]]
        text = "And(" + ", ".join(args) + ")"
    elif op == "or":
        args = [z3_expr(int(arg), nodes, memo) for arg in node["args"]]
        text = "Or(" + ", ".join(args) + ")"
    elif op == "xor":
        left, right = [z3_expr(int(arg), nodes, memo) for arg in node["args"]]
        text = f"Xor({left}, {right})"
    else:
        raise ValueError(f"unsupported node op {op!r}")
    memo[expr_id] = text
    return text


def reachable_nodes(outputs: Iterable[int], nodes: list[dict[str, object]]) -> set[int]:
    reachable: set[int] = set()

    def visit(expr_id: int) -> None:
        if expr_id in reachable:
            return
        reachable.add(expr_id)
        node = nodes[expr_id]
        if node["op"] == "not":
            visit(int(node["arg"]))
        for arg in node.get("args", []):
            visit(int(arg))

    for output in outputs:
        visit(output)
    return reachable


def write_z3_script(path: Path, *, arena: ExprArena, outputs: list[int], target_output: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    needed = reachable_nodes([outputs[target_output]], arena.nodes)
    unknowns = sorted(expr_id for expr_id in needed if arena.nodes[expr_id]["op"] == "unknown")
    nodes_json = json.dumps(arena.nodes, sort_keys=True)
    lines = [
        "#!/usr/bin/env python3",
        '"""Generated Z3 model for the native Blocky FinalStage circuit."""',
        "import json",
        "from z3 import *",
        "",
        f"NODES = json.loads({nodes_json!r})",
        f"TARGET = {outputs[target_output]}",
        "i = [Bool(f'i{idx}') for idx in range(32)]",
    ]
    for expr_id in unknowns:
        lines.append(f"unknown_{expr_id} = Bool('unknown_{expr_id}')")
    lines += [
        "",
        "def build(expr, cache):",
        "    if expr in cache:",
        "        return cache[expr]",
        "    node = NODES[expr]",
        "    op = node['op']",
        "    if op == 'const':",
        "        value = BoolVal(bool(node['value']))",
        "    elif op == 'unknown':",
        "        value = globals()[f'unknown_{expr}']",
        "    elif op == 'input':",
        "        value = i[node['index']]",
        "    elif op == 'not':",
        "        value = Not(build(node['arg'], cache))",
        "    elif op == 'and':",
        "        value = And([build(arg, cache) for arg in node['args']])",
        "    elif op == 'or':",
        "        value = Or([build(arg, cache) for arg in node['args']])",
        "    elif op == 'xor':",
        "        a, b = node['args']",
        "        value = Xor(build(a, cache), build(b, cache))",
        "    else:",
        "        raise ValueError(op)",
        "    cache[expr] = value",
        "    return value",
        "",
        "s = Solver()",
        "s.add(build(TARGET, {}))",
        "result = s.check()",
        "print(result)",
        "if result == sat:",
        "    m = s.model()",
        "    bits = [is_true(m.evaluate(bit, model_completion=True)) for bit in i]",
        "    state = sum((1 << idx) for idx, bit in enumerate(bits) if bit)",
        "    print(f'state=0x{state:08x}')",
        "    print('bytes_le=' + state.to_bytes(4, 'little').hex())",
        "    print('bits_lsb_first=' + ''.join('1' if bit else '0' for bit in bits))",
        "    print(f'replay 0x{state:08x}')",
        "    s.add(Or([bit != BoolVal(value) for bit, value in zip(i, bits)]))",
        "    second_result = s.check()",
        "    print(f'second={second_result}')",
        "    print('unique=' + ('true' if second_result == unsat else 'false'))",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_py_model(path: Path, *, arena: ExprArena, outputs: list[int]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    output_text = ",\n    ".join(str(expr) for expr in outputs)
    nodes_text = json.dumps(arena.nodes, sort_keys=True)
    lines = [
        "#!/usr/bin/env python3",
        '"""Standalone Python evaluator for the native Blocky FinalStage circuit."""',
        "import json",
        f"NODES = json.loads({nodes_text!r})",
        f"OUTPUTS = [\n    {output_text}\n]",
        "",
        "def eval_node(expr, state, cache):",
        "    if expr in cache:",
        "        return cache[expr]",
        "    node = NODES[expr]",
        "    op = node['op']",
        "    if op == 'const':",
        "        value = bool(node['value'])",
        "    elif op == 'input':",
        "        value = bool((state >> node['index']) & 1)",
        "    elif op == 'not':",
        "        value = not eval_node(node['arg'], state, cache)",
        "    elif op == 'and':",
        "        value = all(eval_node(arg, state, cache) for arg in node['args'])",
        "    elif op == 'or':",
        "        value = any(eval_node(arg, state, cache) for arg in node['args'])",
        "    elif op == 'xor':",
        "        a, b = node['args']",
        "        value = eval_node(a, state, cache) ^ eval_node(b, state, cache)",
        "    else:",
        "        raise ValueError(op)",
        "    cache[expr] = value",
        "    return value",
        "",
        "def outputs_for_state(state):",
        "    cache = {}",
        "    return [1 if eval_node(expr, state, cache) else 0 for expr in OUTPUTS]",
        "",
        "if __name__ == '__main__':",
        "    import sys",
        "    for text in sys.argv[1:] or ['0']:",
        "        state = int(text, 0)",
        "        bits = outputs_for_state(state)",
        "        data = bytearray((len(bits) + 7) // 8)",
        "        for idx, bit in enumerate(bits):",
        "            if bit:",
        "                data[idx // 8] |= 1 << (idx % 8)",
        "        print(f'0x{state:08x} ' + data.hex())",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_model(args: argparse.Namespace) -> tuple[ExprArena, list[int], list[Instruction], State]:
    pe = PEImage(args.exe)
    instructions = disassemble(pe, args.eval_start, args.eval_end)
    arena = ExprArena()
    executor = SymbolicExecutor(instructions, arena, max_visits=args.max_visits)
    final_state = executor.run(args.eval_start)
    outputs = [
        final_state.mem.get(OUTPUT_BASE + index, arena.unknown_id)
        for index in range(OUTPUT_COUNT)
    ]
    return arena, outputs, instructions, final_state


def parse_state_expr(text: str) -> int:
    text = text.strip()
    if re.fullmatch(r"[01]{32}", text):
        state = 0
        for index, char in enumerate(text):
            if char == "1":
                state |= 1 << index
        return state
    return int(text, 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, default=DEFAULT_EXE)
    parser.add_argument("--eval-start", type=lambda text: int(text, 0), default=DEFAULT_EVAL_START)
    parser.add_argument("--eval-end", type=lambda text: int(text, 0), default=DEFAULT_EVAL_END)
    parser.add_argument("--target-output", type=int, default=0)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--z3-out", type=Path)
    parser.add_argument("--py-out", type=Path)
    parser.add_argument("--validate-trace", nargs="*", type=Path, default=[])
    parser.add_argument("--validate-stage", default=DEFAULT_STAGE)
    parser.add_argument("--max-validate-samples", type=int)
    parser.add_argument("--eval-state", action="append", default=[])
    parser.add_argument("--max-visits", type=int, default=100)
    args = parser.parse_args(argv)

    if not (0 <= args.target_output < OUTPUT_COUNT):
        parser.error(f"--target-output must be in 0..{OUTPUT_COUNT - 1}")

    arena, outputs, instructions, _ = build_model(args)
    unknown_outputs = [
        index for index, expr in enumerate(outputs) if arena.nodes[expr]["op"] == "unknown"
    ]
    print(
        f"instructions={len(instructions)} expr_nodes={len(arena.nodes)} "
        f"outputs={len(outputs)} unknown_outputs={len(unknown_outputs)}"
    )
    target_text = arena.expr_to_string(outputs[args.target_output])
    if len(target_text) > 500:
        target_text = target_text[:500] + "...[truncated]"
    print(
        f"target=o{args.target_output} expr={target_text} "
        f"deps={','.join(str(dep) for dep in sorted(arena.dependencies(outputs[args.target_output])))}"
    )
    if unknown_outputs:
        print("warning=unknown_outputs " + ",".join(str(index) for index in unknown_outputs[:40]))

    validation = None
    if args.validate_trace:
        samples = load_trace_samples(
            args.validate_trace,
            stage=args.validate_stage,
            max_samples=args.max_validate_samples,
        )
        validation = validate_outputs(arena, outputs, samples)
        print(
            "validation "
            f"samples={validation['checked_samples']} "
            f"outputs_per_sample={validation['checked_outputs_per_sample']} "
            f"mismatches={validation['mismatch_count']}"
        )
        for mismatch in validation["first_mismatches"][:10]:
            print(
                "mismatch "
                f"state={mismatch['state']} output={mismatch['output']} "
                f"expected={mismatch['expected']} actual={mismatch['actual']}"
            )

    for text in args.eval_state:
        state = parse_state_expr(text)
        bits = bitset_from_outputs(arena, outputs, state)
        data = bytearray((len(bits) + 7) // 8)
        for index, bit in enumerate(bits):
            if bit:
                data[index // 8] |= 1 << (index % 8)
        print(
            f"eval state=0x{state:08x} target={bits[args.target_output]} output_hex={data.hex()}"
        )

    if args.json_out:
        write_json(
            args.json_out,
            exe=args.exe,
            start=args.eval_start,
            end=args.eval_end,
            arena=arena,
            outputs=outputs,
            validation=validation,
            target_output=args.target_output,
            validation_paths=args.validate_trace,
            extractor=Path(__file__),
        )
        print(f"wrote_json={args.json_out}")
    if args.z3_out:
        write_z3_script(args.z3_out, arena=arena, outputs=outputs, target_output=args.target_output)
        print(f"wrote_z3={args.z3_out}")
    if args.py_out:
        write_py_model(args.py_out, arena=arena, outputs=outputs)
        print(f"wrote_py={args.py_out}")

    if validation is not None and validation["mismatch_count"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
