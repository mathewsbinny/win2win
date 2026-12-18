"""Bottom-up call-graph & tail-call bulk recovery engine for Win32 PE32/i386 images.

Scans all direct `call rel32` (`0xE8`) targets inside a Win32 PE32/i386
executable's `.text` section, excludes VAs already covered by existing
reconstruction profiles or explicit VA ranges, symbolically analyzes short
non-leaf call-graph / tail-call / thunk / destructor / constructor wrapper
functions using Capstone (`CS_ARCH_X86`, `CS_MODE_32`), writes a
`win2win.callgraph-census.v1` JSON report, and optionally emits a
ready-to-verify `win2win.reconstruction-profile.v1` declarative profile
(`<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, `profile.json`) with
`--offset` and `--limit` sharding support.

External callee boundaries are modeled via an explicit `<Profile>Ops` callback
table in C++ and lightweight deterministic x86 `code_hex` trampoline stubs in
Unicorn emulation that record `(callee_va, ecx, arg0..argN)` into a shared
`call_log` buffer so both original x86 bytes and recovered C++ code execute
the exact same call sequence, `this` pointer adjustments, arguments, side
effects, and return values.
"""

from __future__ import annotations

import argparse
import bisect
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import re
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AH,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BH,
    X86_REG_BL,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CH,
    X86_REG_CL,
    X86_REG_CX,
    X86_REG_DH,
    X86_REG_DI,
    X86_REG_DL,
    X86_REG_DX,
    X86_REG_EAX,
    X86_REG_EBP,
    X86_REG_EBX,
    X86_REG_ECX,
    X86_REG_EDI,
    X86_REG_EDX,
    X86_REG_ESI,
    X86_REG_ESP,
    X86_REG_FS,
    X86_REG_INVALID,
    X86_REG_SI,
    X86_REG_ST0,
    X86_REG_ST1,
    X86_REG_ST2,
    X86_REG_ST3,
    X86_REG_ST4,
    X86_REG_ST5,
    X86_REG_ST6,
    X86_REG_ST7,
    X86_REG_XMM0,
    X86_REG_XMM1,
    X86_REG_XMM2,
    X86_REG_XMM3,
    X86_REG_XMM4,
    X86_REG_XMM5,
    X86_REG_XMM6,
    X86_REG_XMM7,
)
import pefile

CENSUS_SCHEMA = "win2win.callgraph-census.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

AUTO_EMITTABLE_FAMILIES: tuple[str, ...] = (
    "tail_jmp_direct",
    "tail_jmp_this_adjust",
    "tail_jmp_global_this",
    "tail_jmp_with_const_arg",
    "guarded_null_tail_jmp",
    "iat_tail_jmp",
    "iat_call_wrapper",
    "vcall_forward",
    "vcall_member_forward",
    "call_vcall_sequence",
    "atomic_refcount_release",
    "ptr_deref_call",
    "ptr2_deref_call",
    "ptr3_deref_call",
    "loop_call_unrolled",
    "loop_call_structured",
    "switch_call_dispatch",
    "sse_float_call",
    "seh_wrapper_call",
    "fnptr_call",
    "scalar_deleting_dtor",
    "static_singleton_init",
    "guarded_array_dtor",
    "call_single_forward",
    "call_with_const_arg",
    "call_global_this",
    "call_ctor_set_vtable",
    "call_ctor_init_fields",
    "call_and_return_const",
    "guarded_null_call",
    "call_pair_sequence",
    "call_multi_sequence",
    "guarded_multi_call",
)

# Virtual memory layout for Unicorn emulation & C++ virtual pointer mapping.
OBJ_READ_VA = 0x30000000
OBJ_READ_THIS_OFFSET = 0x100  # Allows negative `this` adjustments down to -0x100
OBJ_READ_THIS_VA = OBJ_READ_VA + OBJ_READ_THIS_OFFSET
OBJ_READ_SIZE = 0x2000  # 2048 u32 words (0x000..0x1EFC accessible from OBJ_READ_THIS_VA)
OBJ_MUT_BASE_VA = 0x30400000
OBJ_MUT_STRIDE = 0x2000  # 2048 u32 words per mutating function (offsets 0..0x1FFC)
AUX_READ_VA = 0x30800000
AUX_BASE_OFFSET = 0x100  # Allows negative ptr displacements down to -0x100
AUX_STRIDE = 0x2000  # 2048 u32 words per auxiliary pointed-to object (-0x100..+0x1EFC)
AUX_READ_PTR_VA = AUX_READ_VA + AUX_BASE_OFFSET
AUX_MUT_BASE_VA = 0x30900000
MIN_AUX_OFFSET = -AUX_BASE_OFFSET
MAX_AUX_OFFSET = AUX_STRIDE - AUX_BASE_OFFSET - 4
AUX2_BASE_VA = 0x30C00000
AUX2_BASE_OFFSET = 0x100
AUX2_STRIDE = 0x2000  # 2048 u32 words per level-2 pointed-to object (-0x100..+0x1EFC)
MIN_AUX2_OFFSET = -AUX2_BASE_OFFSET
MAX_AUX2_OFFSET = AUX2_STRIDE - AUX2_BASE_OFFSET - 4
AUX3_BASE_VA = 0x30D80000
AUX3_BASE_OFFSET = 0x100
AUX3_STRIDE = 0x1000  # 1024 u32 words per level-3 pointed-to object (-0x100..+0xEFC)
MIN_AUX3_OFFSET = -AUX3_BASE_OFFSET
MAX_AUX3_OFFSET = AUX3_STRIDE - AUX3_BASE_OFFSET - 4
CALL_LOG_IDX_VA = 0x30100000
CALL_LOG_VA = 0x30110000
CALL_LOG_SIZE = 0xE0000  # 229,376 u32 words (0x30110000..0x301F0000)
VTABLE_BASE_VA = 0x30200000
VTABLE_STRIDE = 0x400  # 256 u32 vtable slots per synthetic vtable (offsets 0..0x3FC)
MAX_VTABLE_OFFSET = VTABLE_STRIDE - 4
MEMBER_OBJ_BASE_VA = 0x30280000
MEMBER_OBJ_STRIDE = 0x10
OBJ_VCALL_BASE_VA = 0x30300000
TRAMP_BASE_VA = 0x20010000
FNPTR_TRAMP_BASE_VA = 0x20800000
TRAMP_STRIDE = 0x100
STACK_TOP_VA = 0x31003F00  # Matches run_profile.py STACK_TOP (16-byte aligned)

MAX_INSNS = 500
MAX_BYTES = 2400
MAX_THIS_READ_OFFSET = 0x1EFC
MIN_THIS_ADJUST = -0x100
MAX_THIS_ADJUST = 0x1EFC
MAX_MUT_OFFSET = OBJ_MUT_STRIDE - 4
MAX_CALL_ARGS = 12
MAX_CALLS = 64
MAX_BRANCHES = 64
MAX_EXEC_NODES = 4096
MAX_FUNC_ARGS = 12
MIN_SP_REF_OFFSET = -0xC00
MAX_SP_REF_OFFSET = 0x200

REG32_NAME: dict[int, str] = {
    X86_REG_EAX: "eax",
    X86_REG_ECX: "ecx",
    X86_REG_EDX: "edx",
    X86_REG_EBX: "ebx",
    X86_REG_ESI: "esi",
    X86_REG_EDI: "edi",
    X86_REG_EBP: "ebp",
    X86_REG_ESP: "esp",
}

REG8_PARENT: dict[int, str] = {
    X86_REG_AL: "eax",
    X86_REG_CL: "ecx",
    X86_REG_DL: "edx",
    X86_REG_BL: "ebx",
}

REG8_HI_PARENT: dict[int, str] = {
    X86_REG_AH: "eax",
    X86_REG_CH: "ecx",
    X86_REG_DH: "edx",
    X86_REG_BH: "ebx",
}

REG16_PARENT: dict[int, str] = {
    X86_REG_AX: "eax",
    X86_REG_CX: "ecx",
    X86_REG_DX: "edx",
    X86_REG_BX: "ebx",
    X86_REG_SI: "esi",
    X86_REG_DI: "edi",
    X86_REG_BP: "ebp",
}

CALLEE_SAVED_REGS: tuple[str, ...] = ("ebx", "esi", "edi", "ebp")

XMM_REGS: frozenset[int] = frozenset(
    {
        X86_REG_XMM0,
        X86_REG_XMM1,
        X86_REG_XMM2,
        X86_REG_XMM3,
        X86_REG_XMM4,
        X86_REG_XMM5,
        X86_REG_XMM6,
        X86_REG_XMM7,
    }
)

ST_REG_INDEX: dict[int, int] = {
    X86_REG_ST0: 0,
    X86_REG_ST1: 1,
    X86_REG_ST2: 2,
    X86_REG_ST3: 3,
    X86_REG_ST4: 4,
    X86_REG_ST5: 5,
    X86_REG_ST6: 6,
    X86_REG_ST7: 7,
}

SETCC_TO_JCC: dict[str, str] = {
    "sete": "je", "setz": "jz",
    "setne": "jne", "setnz": "jnz",
    "setl": "jl", "setnge": "jnge",
    "setle": "jle", "setng": "jng",
    "setg": "jg", "setnle": "jnle",
    "setge": "jge", "setnl": "jnl",
    "setb": "jb", "setnae": "jnae", "setc": "jc",
    "setbe": "jbe", "setna": "jna",
    "seta": "ja", "setnbe": "jnbe",
    "setae": "jae", "setnb": "jnb", "setnc": "jnc",
    "sets": "js", "setns": "jns",
    "seto": "jo", "setno": "jno",
    "setp": "jp", "setpe": "jpe",
    "setnp": "jnp", "setpo": "jpo",
}

CMOVCC_TO_JCC: dict[str, str] = {
    "cmove": "je", "cmovz": "jz",
    "cmovne": "jne", "cmovnz": "jnz",
    "cmovl": "jl", "cmovnge": "jnge",
    "cmovle": "jle", "cmovng": "jng",
    "cmovg": "jg", "cmovnle": "jnle",
    "cmovge": "jge", "cmovnl": "jnl",
    "cmovb": "jb", "cmovnae": "jnae", "cmovc": "jc",
    "cmovbe": "jbe", "cmovna": "jna",
    "cmova": "ja", "cmovnbe": "jnbe",
    "cmovae": "jae", "cmovnb": "jnb", "cmovnc": "jnc",
    "cmovs": "js", "cmovns": "jns",
}


# ---------------------------------------------------------------------------
# Helpers: parsing, PE sections, naming
# ---------------------------------------------------------------------------


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def parse_range(spec: str) -> tuple[int, int]:
    parts = spec.split(":")
    if len(parts) != 2:
        raise ValueError(f"invalid --exclude-range {spec!r}; expected LO:HI")
    lo, hi = parse_int(parts[0]), parse_int(parts[1])
    if hi <= lo:
        raise ValueError(f"invalid --exclude-range {spec!r}; HI must exceed LO")
    return (lo, hi)


def load_profile_region_vas(profile_json: Path) -> set[int]:
    data = json.loads(profile_json.read_bytes())
    vas: set[int] = set()
    for reg in data.get("regions", {}).values():
        start = reg.get("start")
        if start is not None:
            vas.add(parse_int(start))
    return vas


def load_profile_region_ranges(profile_json: Path) -> list[tuple[int, int]]:
    data = json.loads(profile_json.read_bytes())
    ranges: list[tuple[int, int]] = []
    for reg in data.get("regions", {}).values():
        start = reg.get("start")
        end = reg.get("end")
        if start is not None and end is not None:
            lo, hi = parse_int(start), parse_int(end)
            if hi > lo:
                ranges.append((lo, hi))
    return ranges


def load_profiles_dir_vas(profiles_dir: Path, *, skip_dir: Path | None = None) -> set[int]:
    vas: set[int] = set()
    if not profiles_dir.exists():
        return vas
    skip_resolved = skip_dir.resolve() if skip_dir is not None else None
    for prof_path in sorted(profiles_dir.glob("*/profile.json")):
        if skip_resolved is not None and prof_path.parent.resolve() == skip_resolved:
            continue
        vas.update(load_profile_region_vas(prof_path))
    return vas


def load_profiles_dir_ranges(profiles_dir: Path, *, skip_dir: Path | None = None) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    if not profiles_dir.exists():
        return ranges
    skip_resolved = skip_dir.resolve() if skip_dir is not None else None
    for prof_path in sorted(profiles_dir.glob("*/profile.json")):
        if skip_resolved is not None and prof_path.parent.resolve() == skip_resolved:
            continue
        ranges.extend(load_profile_region_ranges(prof_path))
    return ranges


def load_priority_vas(priority_path: Path) -> list[int]:
    """Load an ordered list of priority VAs from a `.json` (hot_path_prioritizer.py) or `.txt` file."""
    text = priority_path.read_text(encoding="utf-8")
    raw_items: list[Any] = []
    if priority_path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            raw_items = data
        elif isinstance(data, dict):
            if isinstance(data.get("priority_vas"), list):
                raw_items = data["priority_vas"]
            elif isinstance(data.get("vas"), list):
                raw_items = data["vas"]
            else:
                raise ValueError(
                    f"Unsupported priority JSON structure in {priority_path}: "
                    "expected list or dict with 'priority_vas'/'vas'"
                )
        else:
            raise ValueError(f"Unsupported priority JSON root in {priority_path}")
    else:
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean:
                raw_items.append(clean)

    ordered: list[int] = []
    seen: set[int] = set()
    for item in raw_items:
        raw_va = item.get("va") if isinstance(item, dict) else item
        if raw_va is None or isinstance(raw_va, bool):
            continue
        if isinstance(raw_va, int):
            va = raw_va & 0xFFFFFFFF
        else:
            s = str(raw_va).strip()
            if not s:
                continue
            if s.lower().startswith("0x"):
                va = int(s, 16) & 0xFFFFFFFF
            elif re.fullmatch(r"[0-9a-fA-F]{6,8}", s):
                va = int(s, 16) & 0xFFFFFFFF
            else:
                va = parse_int(s) & 0xFFFFFFFF
        if va > 0 and va not in seen:
            seen.add(va)
            ordered.append(va)
    return ordered


def _merge_ranges(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not ranges:
        return [], []
    ordered = sorted(ranges)
    starts: list[int] = [ordered[0][0]]
    ends: list[int] = [ordered[0][1]]
    for lo, hi in ordered[1:]:
        if lo <= ends[-1]:
            if hi > ends[-1]:
                ends[-1] = hi
        else:
            starts.append(lo)
            ends.append(hi)
    return starts, ends


def _va_in_merged_ranges(va: int, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, va) - 1
    return idx >= 0 and va < ends[idx]


def _range_overlaps_merged(lo: int, hi: int, starts: list[int], ends: list[int]) -> bool:
    if not starts or hi <= lo:
        return False
    idx = bisect.bisect_right(starts, lo) - 1
    if idx >= 0 and ends[idx] > lo:
        return True
    nxt = idx + 1
    return nxt < len(starts) and starts[nxt] < hi


def to_pascal_case(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    return "".join(p[0].upper() + p[1:] for p in parts) or "BulkCallgraph"


def u32(val: int) -> int:
    return val & 0xFFFFFFFF


def s32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


# ---------------------------------------------------------------------------
# Symbolic Value & IR representation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SymVal:
    kind: str  # const | this | this_field | arg | global | call_ret | saved | unknown
    a: int = 0
    b: int = 0
    s: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "a": self.a, "b": self.b, "s": self.s}

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "SymVal":
        return SymVal(d["kind"], int(d.get("a", 0)), int(d.get("b", 0)), str(d.get("s", "")))


VAL_UNKNOWN = SymVal("unknown")


def is_known(v: SymVal) -> bool:
    return v.kind != "unknown" and v.kind != "saved"


def is_valid_value_for_emit(v: SymVal) -> bool:
    if v.kind == "const":
        return True
    if v.kind == "this":
        return MIN_THIS_ADJUST <= v.a <= MAX_THIS_ADJUST
    if v.kind == "this_field":
        # a = byte offset (4-byte aligned), b = width (4)
        return v.b == 4 and -OBJ_READ_THIS_OFFSET <= v.a <= MAX_THIS_READ_OFFSET and (v.a % 4) == 0
    if v.kind == "arg":
        return 0 <= v.a < MAX_FUNC_ARGS
    if v.kind == "global":
        # a = va (4-byte aligned), b = width (4)
        return v.b == 4 and (v.a % 4) == 0
    if v.kind == "call_ret":
        return 0 <= v.a < MAX_CALLS
    if v.kind in ("snap", "tmp"):
        return v.a >= 0
    if v.kind == "sp_ref":
        return MIN_SP_REF_OFFSET <= v.a <= MAX_SP_REF_OFFSET
    if v.kind == "loop_var":
        return v.a >= 0
    return False


@dataclass
class SymCond:
    kind: str  # is_zero | is_nonzero | bit_zero | bit_nonzero | eq | ne | slt | sle | sgt | sge | ult | ule | ugt | uge
    lhs: SymVal
    mask: int = 0
    rhs: SymVal | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"kind": self.kind, "lhs": self.lhs.to_dict(), "mask": self.mask}
        if self.rhs is not None:
            d["rhs"] = self.rhs.to_dict()
        return d

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "SymCond":
        rhs_d = d.get("rhs")
        return SymCond(
            d["kind"],
            SymVal.from_dict(d["lhs"]),
            int(d.get("mask", 0)),
            SymVal.from_dict(rhs_d) if rhs_d is not None else None,
        )


def negate_cond(c: SymCond) -> SymCond:
    inv = {
        "is_zero": "is_nonzero",
        "is_nonzero": "is_zero",
        "bit_zero": "bit_nonzero",
        "bit_nonzero": "bit_zero",
        "eq": "ne",
        "ne": "eq",
        "slt": "sge",
        "sge": "slt",
        "sle": "sgt",
        "sgt": "sle",
        "ult": "uge",
        "uge": "ult",
        "ule": "ugt",
        "ugt": "ule",
        "fgt": "fle_unord",
        "fle_unord": "fgt",
        "fge": "flt_unord",
        "flt_unord": "fge",
        "feq_unord": "fne_ord",
        "fne_ord": "feq_unord",
        "funord": "ford",
        "ford": "funord",
    }
    return SymCond(inv[c.kind], c.lhs, c.mask, c.rhs)


# ---------------------------------------------------------------------------
# Symbolic execution engine for short non-leaf functions
# ---------------------------------------------------------------------------


class _SymState:
    def __init__(self) -> None:
        self.regs: dict[str, SymVal] = {
            "eax": VAL_UNKNOWN,
            "ecx": SymVal("this", 0),
            "edx": VAL_UNKNOWN,
            "ebx": SymVal("saved", s="ebx"),
            "esi": SymVal("saved", s="esi"),
            "edi": SymVal("saved", s="edi"),
            "ebp": SymVal("saved", s="ebp"),
        }
        self.reg8_lo: dict[str, SymVal] = {}
        self.reg16_lo: dict[str, SymVal] = {}
        self.sp: int = 0  # delta relative to initial ESP
        self.local_sp_floor: int = 0  # lowest SP used by locals / pending cdecl args
        self.pending_cdecl_bytes: int = 0
        self.stack: dict[int, SymVal] = {}
        self.stack_sub: dict[tuple[int, int], SymVal] = {}
        self.dirty_stack_slots: set[int] = set()
        self.flags: tuple[str, SymVal, SymVal] | None = None
        self.flags_res: SymVal | None = None
        self.cf_cond: SymCond | None = None
        self.of_cond: SymCond | None = None
        self.fs0: SymVal = SymVal("const", 0)
        self.has_seh: bool = False
        self.steps: list[dict[str, Any]] = []
        self.call_count: int = 0
        self.used_this: bool = False
        self.mutates_this: bool = False
        self.mutated_arg_slots: bool = False
        self.has_xadd: bool = False
        self.has_sse_float: bool = False
        self.max_arg_index: int = -1
        self.eax_width: int = 0  # 0=unknown, 32=full, 8=al-only
        self.next_snap_id: int = 0
        self.next_tmp_id: int = 0
        self.this_mem: dict[int, SymVal] = {}
        self.global_mem: dict[int, SymVal] = {}
        self.xmm: dict[int, SymVal] = {}
        self.xmm_vec: dict[int, tuple[SymVal, ...]] = {}
        self.fpu_stack: list[SymVal | tuple[SymVal, SymVal]] = []
        self.x87_arith_tmps: set[int] = set()
        self.deref_table: dict[int, tuple[str, SymVal, int]] = {}
        self.unconsumed_derefs: set[int] = set()
        self.snap_origins: dict[int, SymVal] = {}
        self.ptr_offsets: dict[int, tuple[SymVal, int]] = {}
        self.ptr_loads: dict[int, SymVal] = {}
        self.vptr_loads: dict[int, tuple[SymVal, SymVal]] = {}
        self.globals_read: set[int] = set()
        self.unrolled_loops: int = 0
        self.has_structured_loop: bool = False
        self.has_switch: bool = False
        self.next_loop_id: int = 0
        self.loop_ptr_origins: dict[int, SymVal] = {}
        self.idx_scaled: dict[int, tuple[SymVal, SymVal, int, int]] = {}  # tid -> (idx_val, idx_origin, mult, max_val)
        self.bounded_idx: dict[int, int] = {}  # tid -> max_val (e.g. from `and x, 7`)
        self.ptr_indexed: dict[int, tuple[SymVal, SymVal, int, SymVal, SymVal, int, int]] = {}  # tid -> (ob, po, co, idx_val, idx_origin, stride, max_val)
        self.ptr_sub_arg: dict[int, tuple[SymVal, SymVal, int, int]] = {}  # tid -> (ob, po, co, arg_a) for `ptr - arg_a`
        self.arg_diffs: dict[int, tuple[int, int]] = {}  # tid -> (arg_a, arg_b) for `arg_b - arg_a` (a < b)
        self.ptr_arg_span: dict[int, tuple[SymVal, SymVal, int, int, int]] = {}  # tid -> (ob, po, co, arg_a, arg_b) for `ptr + (arg_b - arg_a)`
        self.ptr_sub_val: dict[int, tuple[SymVal, SymVal, int, SymVal]] = {}  # tid -> (ob, po, co, sub_v) for `ptr - sub_v`
        self.small_diffs: set[int] = set()  # tid of `b - a` guaranteed in [0, 0xB0]
        self.ptr_read_info: dict[int, tuple[SymVal, int]] = {}  # tid -> (origin, disp) for non-indexed ptr_read
        self.tmp_defs: dict[int, dict[str, Any]] = {}  # tid -> defining step dict (preserved across branch step clears)
        self.in_null_branch: bool = False
        self.null_branch_args: set[int] = set()

    def clone(self) -> "_SymState":
        s = _SymState()
        s.regs = dict(self.regs)
        s.reg8_lo = dict(self.reg8_lo)
        s.reg16_lo = dict(self.reg16_lo)
        s.sp = self.sp
        s.local_sp_floor = self.local_sp_floor
        s.pending_cdecl_bytes = self.pending_cdecl_bytes
        s.stack = dict(self.stack)
        s.stack_sub = dict(self.stack_sub)
        s.dirty_stack_slots = set(self.dirty_stack_slots)
        s.flags = self.flags
        s.flags_res = self.flags_res
        s.cf_cond = self.cf_cond
        s.of_cond = self.of_cond
        s.fs0 = self.fs0
        s.has_seh = self.has_seh
        s.steps = list(self.steps)
        s.call_count = self.call_count
        s.used_this = self.used_this
        s.mutates_this = self.mutates_this
        s.mutated_arg_slots = self.mutated_arg_slots
        s.has_xadd = self.has_xadd
        s.has_sse_float = self.has_sse_float
        s.max_arg_index = self.max_arg_index
        s.eax_width = self.eax_width
        s.next_snap_id = self.next_snap_id
        s.next_tmp_id = self.next_tmp_id
        s.this_mem = dict(self.this_mem)
        s.global_mem = dict(self.global_mem)
        s.xmm = dict(self.xmm)
        s.xmm_vec = dict(self.xmm_vec)
        s.fpu_stack = list(self.fpu_stack)
        s.x87_arith_tmps = set(self.x87_arith_tmps)
        s.deref_table = dict(self.deref_table)
        s.unconsumed_derefs = set(self.unconsumed_derefs)
        s.snap_origins = dict(self.snap_origins)
        s.ptr_offsets = dict(self.ptr_offsets)
        s.ptr_loads = dict(self.ptr_loads)
        s.vptr_loads = dict(self.vptr_loads)
        s.globals_read = set(self.globals_read)
        s.unrolled_loops = self.unrolled_loops
        s.has_structured_loop = self.has_structured_loop
        s.has_switch = self.has_switch
        s.next_loop_id = self.next_loop_id
        s.loop_ptr_origins = dict(self.loop_ptr_origins)
        s.idx_scaled = dict(self.idx_scaled)
        s.bounded_idx = dict(self.bounded_idx)
        s.ptr_indexed = dict(self.ptr_indexed)
        s.ptr_sub_arg = dict(self.ptr_sub_arg)
        s.arg_diffs = dict(self.arg_diffs)
        s.ptr_arg_span = dict(self.ptr_arg_span)
        s.ptr_sub_val = dict(self.ptr_sub_val)
        s.small_diffs = set(self.small_diffs)
        s.ptr_read_info = dict(self.ptr_read_info)
        s.tmp_defs = dict(self.tmp_defs)
        s.in_null_branch = self.in_null_branch
        s.null_branch_args = set(self.null_branch_args)
        return s

    def set_reg(self, rname: str, val: SymVal) -> None:
        self.regs[rname] = val
        self.reg8_lo.pop(rname, None)
        self.reg16_lo.pop(rname, None)
        if rname == "eax":
            self.eax_width = 32 if is_valid_value_for_emit(val) else 0

    def add_deref(self, kind: str, base_val: SymVal, disp: int) -> SymVal:
        did = len(self.deref_table)
        self.deref_table[did] = (kind, base_val, disp)
        self.unconsumed_derefs.add(did)
        return SymVal(kind, did)

    def consume_deref(self, did: int) -> None:
        self.unconsumed_derefs.discard(did)

    def materialize_val(self, val: SymVal, reg_hint: str | None = None) -> SymVal:
        """If `val` is a lazy `deref1` or `deref2`, materialize it into `ptr_read` step(s)."""
        if val.kind not in ("deref1", "deref2") or val.a not in self.deref_table:
            return val
        dkind, orig_base, disp = self.deref_table[val.a]
        ptr_info = self.resolve_ptr_origin(orig_base)
        if ptr_info is None:
            return val
        p_base, p_orig, p_off = ptr_info
        if dkind == "deref1":
            mat = self.read_ptr_sub(p_base, p_orig, p_off + disp, 4)
        else:
            # deref2: first load [orig_base + 0], then load [mid + disp]
            mid = self.read_ptr_sub(p_base, p_orig, p_off, 4)
            if mid is None:
                return val
            mid_info = self.resolve_ptr_origin(mid)
            if mid_info is None:
                return val
            mat = self.read_ptr_sub(mid_info[0], mid_info[1], mid_info[2] + disp, 4)
        if mat is None:
            return val
        self.consume_deref(val.a)
        for k, v in self.regs.items():
            if v == val:
                self.regs[k] = mat
        for k, v in self.stack.items():
            if v == val:
                self.stack[k] = mat
        if reg_hint == "eax":
            self.eax_width = 32
        return mat

    def emit_cond_tmp(self, cond: SymCond) -> SymVal:
        if cond.lhs.kind in ("this", "this_field"):
            self.used_this = True
        if cond.rhs is not None and cond.rhs.kind in ("this", "this_field"):
            self.used_this = True
        tid = self.next_tmp_id
        self.next_tmp_id += 1
        self.steps.append({"op": "tmp_cond", "id": tid, "cond": cond.to_dict()})
        return SymVal("tmp", tid)

    def write_reg8(self, parent: str, val8: SymVal) -> bool:
        if not is_valid_value_for_emit(val8):
            return False
        cur = self.regs[parent]
        if is_valid_value_for_emit(cur):
            lo = self.emit_tmp("and", val8, SymVal("const", 0xFF))
            hi = self.emit_tmp("and", cur, SymVal("const", 0xFFFFFF00))
            self.regs[parent] = self.emit_tmp("or", hi, lo)
            self.reg8_lo.pop(parent, None)
            if parent == "eax":
                self.eax_width = 32
            return True
        # Upper 24 bits are unknown or clobbered saved reg: track low 8 bits explicitly
        self.regs[parent] = VAL_UNKNOWN
        self.reg16_lo.pop(parent, None)
        self.reg8_lo[parent] = self.emit_tmp("and", val8, SymVal("const", 0xFF))
        if parent == "eax":
            self.eax_width = 8
        return True

    def write_reg16(self, parent: str, val16: SymVal) -> bool:
        if not is_valid_value_for_emit(val16):
            return False
        cur = self.regs[parent]
        if is_valid_value_for_emit(cur):
            lo = self.emit_tmp("and", val16, SymVal("const", 0xFFFF))
            hi = self.emit_tmp("and", cur, SymVal("const", 0xFFFF0000))
            self.regs[parent] = self.emit_tmp("or", hi, lo)
            self.reg8_lo.pop(parent, None)
            self.reg16_lo.pop(parent, None)
            if parent == "eax":
                self.eax_width = 32
            return True
        self.regs[parent] = VAL_UNKNOWN
        self.reg8_lo.pop(parent, None)
        self.reg16_lo[parent] = self.emit_tmp("and", val16, SymVal("const", 0xFFFF))
        if parent == "eax":
            self.eax_width = 16
        return True

    def resolve_ptr_origin(self, val: SymVal) -> tuple[SymVal, SymVal, int] | None:
        """If `val` is a pointer origin (`this_field`, `global`, `arg`, `call_ret`, `snap`, or
        level-1 `ptr_read` tmp -> `ptr2`) or a constant offset from one (`tmp` in `ptr_offsets`),
        return `(base_val, origin, offset)`.
        """
        if val.kind == "loop_var" and val.a in self.loop_ptr_origins:
            return (val, self.loop_ptr_origins[val.a], 0)
        if val.kind == "tmp" and val.a in self.ptr_offsets:
            orig_base, off = self.ptr_offsets[val.a]
            if orig_base.kind == "loop_var" and orig_base.a in self.loop_ptr_origins:
                return (orig_base, self.loop_ptr_origins[orig_base.a], off)
            if orig_base.kind == "tmp" and orig_base.a in self.ptr_loads:
                return (orig_base, self.ptr_loads[orig_base.a], off)
            origin = _resolve_vcall_origin(self, orig_base, allow_arg_or_ret=True)
            if origin is not None and is_valid_value_for_emit(orig_base):
                return (orig_base, origin, off)
            return None
        if val.kind == "tmp" and val.a in self.ptr_loads:
            return (val, self.ptr_loads[val.a], 0)
        origin = _resolve_vcall_origin(self, val, allow_arg_or_ret=True)
        if origin is not None and is_valid_value_for_emit(val):
            return (val, origin, 0)
        return None

    def resolve_idx_origin(self, val: SymVal) -> tuple[SymVal, SymVal, int, int] | None:
        """If `val` is a valid bounded/overridable array index (or scaled multiple of one),
        return `(idx_val, idx_origin, mult, max_val)` where `val == idx_val * mult` and `0 <= idx_val <= max_val`.
        """
        if val.kind == "loop_var":
            return (val, val, 1, 3)
        if val.kind == "arg" and 0 <= val.a < MAX_FUNC_ARGS:
            return (val, val, 1, 2)
        if val.kind == "this_field" and val.b == 4 and 0 <= val.a <= MAX_MUT_OFFSET and (val.a % 4) == 0:
            return (val, val, 1, 2)
        if val.kind == "global" and val.b == 4 and (val.a % 4) == 0:
            return (val, val, 1, 1)
        if val.kind == "call_ret" and 0 <= val.a < MAX_CALLS:
            return (val, val, 1, 1)
        if val.kind == "snap" and val.a in self.snap_origins:
            orig = self.snap_origins[val.a]
            if orig.kind == "this_field" and orig.b == 4 and 0 <= orig.a <= MAX_MUT_OFFSET and (orig.a % 4) == 0:
                return (val, orig, 1, 2)
            if orig.kind == "global" and orig.b == 4 and (orig.a % 4) == 0:
                return (val, orig, 1, 1)
        if val.kind == "tmp":
            if val.a in self.idx_scaled:
                return self.idx_scaled[val.a]
            if val.a in self.bounded_idx:
                return (val, SymVal("const", self.bounded_idx[val.a]), 1, self.bounded_idx[val.a])
        return None

    def read_ptr_sub(
        self,
        base_val: SymVal,
        origin: SymVal,
        disp: int,
        size: int,
        *,
        signed: bool = False,
        idx_val: SymVal | None = None,
        idx_origin: SymVal | None = None,
        idx_scale: int = 0,
        idx_max: int = 3,
    ) -> SymVal | None:
        unaligned_idx = idx_val is not None and idx_scale in (1, 2)
        if unaligned_idx:
            if not ((idx_scale == 1 and size == 1) or (idx_scale == 2 and size in (1, 2) and (disp & 1) == 0)):
                return None
            w_disp = disp & ~3
            w_end = (disp + idx_max * idx_scale) & ~3
        else:
            if (disp & 3) + size > 4:
                return None
            w_disp = disp & ~3
            w_end = w_disp + (idx_max * idx_scale if idx_val is not None else 0)
        if idx_val is not None:
            if not (idx_scale in (1, 2) or (4 <= idx_scale <= 256 and (idx_scale % 4) == 0)) or idx_max < 1 or idx_max > 7:
                return None
            if origin.kind == "ptr3":
                return None
            if origin.kind == "this_idx":
                if not (0 <= w_disp and w_end <= MAX_THIS_READ_OFFSET):
                    return None
            elif origin.kind == "ptr2":
                if not (MIN_AUX2_OFFSET <= w_disp and w_end <= MAX_AUX2_OFFSET):
                    return None
            elif not (MIN_AUX_OFFSET <= w_disp and w_end <= MAX_AUX_OFFSET):
                return None
        elif origin.kind == "this_idx":
            if not (0 <= w_disp <= MAX_THIS_READ_OFFSET):
                return None
        elif origin.kind == "ptr2":
            if not (MIN_AUX2_OFFSET <= w_disp <= MAX_AUX2_OFFSET):
                return None
        elif origin.kind == "ptr3":
            if not (MIN_AUX3_OFFSET <= w_disp <= MAX_AUX3_OFFSET):
                return None
        elif not (MIN_AUX_OFFSET <= w_disp <= MAX_AUX_OFFSET):
            return None
        if base_val.kind in ("this", "this_field") or origin.kind in ("this_field", "this_idx") or (
            origin.kind == "ptr2" and origin.s == "this_field"
        ) or (
            origin.kind == "ptr3" and origin.s.startswith("this_field:")
        ) or (idx_origin is not None and idx_origin.kind == "this_field"):
            self.used_this = True
        tid = self.next_tmp_id
        self.next_tmp_id += 1
        step_d: dict[str, Any] = {
            "op": "ptr_read",
            "id": tid,
            "base": base_val.to_dict(),
            "origin": origin.to_dict(),
            "disp": disp if unaligned_idx else w_disp,
        }
        if unaligned_idx:
            step_d["unaligned_sub"] = True
            step_d["sub_size"] = size
            step_d["sub_signed"] = signed
        if idx_val is not None:
            step_d["idx"] = idx_val.to_dict()
            step_d["idx_origin"] = (idx_origin or idx_val).to_dict()
            step_d["scale"] = idx_scale
            step_d["idx_max"] = idx_max
        self.steps.append(step_d)
        self.tmp_defs[tid] = step_d
        w = SymVal("tmp", tid)
        if unaligned_idx:
            return w
        if idx_val is None:
            if size == 4 and origin.kind in ("this_field", "global", "arg", "call_ret"):
                self.ptr_read_info[tid] = (origin, w_disp)
            if size == 4 and w_disp == 0:
                self.vptr_loads[tid] = (base_val, origin)
            if size == 4 and origin.kind in ("this_field", "global", "arg", "call_ret"):
                self.ptr_loads[tid] = SymVal("ptr2", origin.a, w_disp, origin.kind)
            elif size == 4 and origin.kind == "ptr2":
                self.ptr_loads[tid] = SymVal("ptr3", origin.b, w_disp, f"{origin.s}:{origin.a}")
        else:
            if size == 4 and origin.kind in ("this_field", "global", "arg", "call_ret"):
                self.ptr_loads[tid] = SymVal("ptr2", origin.a, w_disp, origin.kind)
        if size == 4:
            return w
        shift = (disp & 3) * 8
        v = self.emit_tmp("shr", w, SymVal("const", shift)) if shift else w
        if size == 1:
            return self.emit_tmp("sext8", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFF))
        if size == 2:
            return self.emit_tmp("sext16", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFFFF))
        return None

    def write_ptr_sub(
        self,
        base_val: SymVal,
        origin: SymVal,
        disp: int,
        size: int,
        sval: SymVal,
        *,
        idx_val: SymVal | None = None,
        idx_origin: SymVal | None = None,
        idx_scale: int = 0,
        idx_max: int = 3,
    ) -> bool:
        unaligned_idx = idx_val is not None and idx_scale in (1, 2)
        if unaligned_idx:
            if not ((idx_scale == 1 and size == 1) or (idx_scale == 2 and size in (1, 2) and (disp & 1) == 0)):
                return False
            w_disp = disp & ~3
            w_end = (disp + idx_max * idx_scale) & ~3
        else:
            if (disp & 3) + size > 4:
                return False
            w_disp = disp & ~3
            w_end = w_disp + (idx_max * idx_scale if idx_val is not None else 0)
        if idx_val is not None:
            if not (idx_scale in (1, 2) or (4 <= idx_scale <= 256 and (idx_scale % 4) == 0)) or idx_max < 1 or idx_max > 7:
                return False
            if origin.kind == "ptr3":
                return False
            if origin.kind == "this_idx":
                if not (0 <= w_disp and w_end <= MAX_MUT_OFFSET):
                    return False
                self.mutates_this = True
            elif origin.kind == "ptr2":
                if not (MIN_AUX2_OFFSET <= w_disp and w_end <= MAX_AUX2_OFFSET):
                    return False
            elif not (MIN_AUX_OFFSET <= w_disp and w_end <= MAX_AUX_OFFSET):
                return False
        elif origin.kind == "this_idx":
            if not (0 <= w_disp <= MAX_MUT_OFFSET):
                return False
            self.mutates_this = True
        elif origin.kind == "ptr2":
            if not (MIN_AUX2_OFFSET <= w_disp <= MAX_AUX2_OFFSET):
                return False
        elif origin.kind == "ptr3":
            if not (MIN_AUX3_OFFSET <= w_disp <= MAX_AUX3_OFFSET):
                return False
        elif not (MIN_AUX_OFFSET <= w_disp <= MAX_AUX_OFFSET):
            return False
        if base_val.kind in ("this", "this_field") or origin.kind in ("this_field", "this_idx") or (
            origin.kind == "ptr2" and origin.s == "this_field"
        ) or (
            origin.kind == "ptr3" and origin.s.startswith("this_field:")
        ) or (idx_origin is not None and idx_origin.kind == "this_field"):
            self.used_this = True
        if self.unconsumed_derefs:
            # Materialize any non-vptr (disp != 0) lazy derefs before writing so read-before-write order is exact;
            # reject if writing offset 0 while a disp==0 vptr deref is still unconsumed.
            for did in list(self.unconsumed_derefs):
                dk, _, dd = self.deref_table[did]
                if dd == 0 and w_disp == 0:
                    return False
                if dd != 0:
                    self.materialize_val(SymVal(dk, did))
            if w_disp == 0 and any(self.deref_table[d][2] == 0 for d in self.unconsumed_derefs):
                return False
        if unaligned_idx:
            step_w: dict[str, Any] = {
                "op": "ptr_write",
                "base": base_val.to_dict(),
                "origin": origin.to_dict(),
                "disp": disp,
                "unaligned_sub": True,
                "sub_size": size,
                "val": sval.to_dict(),
            }
            step_w["idx"] = idx_val.to_dict()
            step_w["idx_origin"] = (idx_origin or idx_val).to_dict()
            step_w["scale"] = idx_scale
            step_w["idx_max"] = idx_max
            self.steps.append(step_w)
            return True
        if size == 4:
            new_w = sval
        else:
            old_w = self.read_ptr_sub(base_val, origin, w_disp, 4, idx_val=idx_val, idx_origin=idx_origin, idx_scale=idx_scale, idx_max=idx_max)
            if old_w is None:
                return False
            shift = (disp & 3) * 8
            lo_mask = 0xFF if size == 1 else 0xFFFF
            clr_mask = u32(~(lo_mask << shift))
            cleared = self.emit_tmp("and", old_w, SymVal("const", clr_mask))
            part = self.emit_tmp("and", sval, SymVal("const", lo_mask))
            if shift:
                part = self.emit_tmp("shl", part, SymVal("const", shift))
            new_w = self.emit_tmp("or", cleared, part)
        step_w: dict[str, Any] = {
            "op": "ptr_write",
            "base": base_val.to_dict(),
            "origin": origin.to_dict(),
            "disp": w_disp,
            "val": new_w.to_dict(),
        }
        if idx_val is not None:
            step_w["idx"] = idx_val.to_dict()
            step_w["idx_origin"] = (idx_origin or idx_val).to_dict()
            step_w["scale"] = idx_scale
            step_w["idx_max"] = idx_max
        self.steps.append(step_w)
        return True

    def read_null_sub(self, addr: int, size: int, *, signed: bool = False) -> SymVal | None:
        if not self.in_null_branch or not (0 <= addr < 0x1000) or (addr & 3) + size > 4:
            return None
        w_addr = addr & ~3
        tid = self.next_tmp_id
        self.next_tmp_id += 1
        step_d: dict[str, Any] = {"op": "raw_read", "id": tid, "va": w_addr}
        self.steps.append(step_d)
        self.tmp_defs[tid] = step_d
        w = SymVal("tmp", tid)
        if size == 4:
            return w
        shift = (addr & 3) * 8
        v = self.emit_tmp("shr", w, SymVal("const", shift)) if shift else w
        if size == 1:
            return self.emit_tmp("sext8", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFF))
        if size == 2:
            return self.emit_tmp("sext16", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFFFF))
        return None

    def write_null_sub(self, addr: int, size: int, sval: SymVal) -> bool:
        if not self.in_null_branch or not (0 <= addr < 0x1000) or (addr & 3) + size > 4:
            return False
        w_addr = addr & ~3
        if size == 4:
            new_w = sval
        else:
            old_w = self.read_null_sub(w_addr, 4)
            if old_w is None:
                return False
            shift = (addr & 3) * 8
            lo_mask = 0xFF if size == 1 else 0xFFFF
            clr_mask = u32(~(lo_mask << shift))
            cleared = self.emit_tmp("and", old_w, SymVal("const", clr_mask))
            part = self.emit_tmp("and", sval, SymVal("const", lo_mask))
            if shift:
                part = self.emit_tmp("shl", part, SymVal("const", shift))
            new_w = self.emit_tmp("or", cleared, part)
        self.steps.append({"op": "raw_write", "va": w_addr, "val": new_w.to_dict()})
        return True

    def emit_tmp(self, binop: str, lhs: SymVal, rhs: SymVal | None = None) -> SymVal:
        # Constant fold when possible
        if lhs.kind == "const" and (rhs is None or rhs.kind == "const"):
            a = u32(lhs.a)
            b = u32(rhs.a) if rhs is not None else 0
            if binop == "add":
                return SymVal("const", u32(a + b))
            if binop == "sub":
                return SymVal("const", u32(a - b))
            if binop == "and":
                return SymVal("const", u32(a & b))
            if binop == "or":
                return SymVal("const", u32(a | b))
            if binop == "xor":
                return SymVal("const", u32(a ^ b))
            if binop == "shl":
                return SymVal("const", u32(a << (b & 31)))
            if binop == "shr":
                return SymVal("const", u32(a >> (b & 31)))
            if binop == "sar":
                return SymVal("const", u32(s32(a) >> (b & 31)))
            if binop == "imul":
                return SymVal("const", u32(a * b))
            if binop == "imul_hi":
                return SymVal("const", u32((s32(a) * s32(b)) >> 32))
            if binop == "mul_hi":
                return SymVal("const", u32((a * b) >> 32))
            if binop == "udiv" and b != 0:
                return SymVal("const", u32(a // b))
            if binop == "urem" and b != 0:
                return SymVal("const", u32(a % b))
            if binop == "sdiv" and b != 0 and not (s32(a) == -0x80000000 and s32(b) == -1):
                sa, sb = s32(a), s32(b)
                q = int(sa / sb)
                return SymVal("const", u32(q))
            if binop == "srem" and b != 0 and not (s32(a) == -0x80000000 and s32(b) == -1):
                sa, sb = s32(a), s32(b)
                q = int(sa / sb)
                return SymVal("const", u32(sa - q * sb))
            if binop == "neg":
                return SymVal("const", u32(-a))
            if binop == "not":
                return SymVal("const", u32(~a))
            if binop == "sext8":
                v8 = a & 0xFF
                return SymVal("const", u32(v8 - 0x100 if v8 >= 0x80 else v8))
            if binop == "sext16":
                v16 = a & 0xFFFF
                return SymVal("const", u32(v16 - 0x10000 if v16 >= 0x8000 else v16))
            if binop == "bswap":
                return SymVal(
                    "const",
                    u32(((a & 0xFF) << 24) | ((a & 0xFF00) << 8) | ((a >> 8) & 0xFF00) | ((a >> 24) & 0xFF)),
                )
            if binop == "rol":
                s = b & 31
                return SymVal("const", u32((a << s) | (a >> (32 - s))) if s else a)
            if binop == "ror":
                s = b & 31
                return SymVal("const", u32((a >> s) | (a << (32 - s))) if s else a)
            if binop == "bsr" and a != 0:
                return SymVal("const", a.bit_length() - 1)
            if binop == "bsf" and a != 0:
                return SymVal("const", (a & -a).bit_length() - 1)
            if binop == "fchs":
                return SymVal("const", u32(a ^ 0x80000000))
            if binop == "fabs":
                return SymVal("const", u32(a & 0x7FFFFFFF))
            if binop in ("f32_to_f64_lo", "f32_to_f64_hi"):
                f_val = struct.unpack("<f", struct.pack("<I", a))[0]
                d_lo, d_hi = struct.unpack("<II", struct.pack("<d", f_val))
                return SymVal("const", d_lo if binop == "f32_to_f64_lo" else d_hi)
        if lhs.kind in ("this", "this_field"):
            self.used_this = True
        if rhs is not None and rhs.kind in ("this", "this_field"):
            self.used_this = True
        tid = self.next_tmp_id
        self.next_tmp_id += 1
        step: dict[str, Any] = {"op": "tmp", "id": tid, "binop": binop, "lhs": lhs.to_dict()}
        if rhs is not None:
            step["rhs"] = rhs.to_dict()
        self.steps.append(step)
        self.tmp_defs[tid] = step
        # Track constant pointer offsets (e.g. `lea ecx, [eax + 0x20]` or `add esi, 8`)
        if binop in ("add", "sub") and rhs is not None and rhs.kind == "const":
            delta = s32(rhs.a) if binop == "add" else -s32(rhs.a)
            if lhs.kind == "tmp" and lhs.a in self.ptr_indexed:
                ob, po, co, iv_p, io_p, st_s, mx_p = self.ptr_indexed[lhs.a]
                new_off = co + delta
                lo_lim = 0 if po.kind == "this_idx" else MIN_AUX_OFFSET
                hi_lim = (MAX_THIS_READ_OFFSET if po.kind == "this_idx" else MAX_AUX_OFFSET) - mx_p * st_s
                if lo_lim <= new_off <= hi_lim:
                    self.ptr_indexed[tid] = (ob, po, new_off, iv_p, io_p, st_s, mx_p)
            else:
                ptr_info = self.resolve_ptr_origin(lhs)
                if ptr_info is not None:
                    orig_base, p_orig, cur_off = ptr_info
                    new_off = cur_off + delta
                    lo_lim = 0 if p_orig.kind == "this_idx" else (MIN_AUX3_OFFSET if p_orig.kind == "ptr3" else (MIN_AUX2_OFFSET if p_orig.kind == "ptr2" else MIN_AUX_OFFSET))
                    hi_lim = MAX_THIS_READ_OFFSET if p_orig.kind == "this_idx" else (MAX_AUX3_OFFSET if p_orig.kind == "ptr3" else (MAX_AUX2_OFFSET if p_orig.kind == "ptr2" else MAX_AUX_OFFSET))
                    if lo_lim <= new_off <= hi_lim:
                        self.ptr_offsets[tid] = (orig_base, new_off)
        elif binop == "add" and rhs is not None and lhs.kind == "const":
            delta = s32(lhs.a)
            if rhs.kind == "tmp" and rhs.a in self.ptr_indexed:
                ob, po, co, iv_p, io_p, st_s, mx_p = self.ptr_indexed[rhs.a]
                new_off = co + delta
                lo_lim = 0 if po.kind == "this_idx" else MIN_AUX_OFFSET
                hi_lim = (MAX_THIS_READ_OFFSET if po.kind == "this_idx" else MAX_AUX_OFFSET) - mx_p * st_s
                if lo_lim <= new_off <= hi_lim:
                    self.ptr_indexed[tid] = (ob, po, new_off, iv_p, io_p, st_s, mx_p)
            else:
                ptr_info = self.resolve_ptr_origin(rhs)
                if ptr_info is not None:
                    orig_base, p_orig, cur_off = ptr_info
                    new_off = cur_off + delta
                    lo_lim = 0 if p_orig.kind == "this_idx" else (MIN_AUX3_OFFSET if p_orig.kind == "ptr3" else (MIN_AUX2_OFFSET if p_orig.kind == "ptr2" else MIN_AUX_OFFSET))
                    hi_lim = MAX_THIS_READ_OFFSET if p_orig.kind == "this_idx" else (MAX_AUX3_OFFSET if p_orig.kind == "ptr3" else (MAX_AUX2_OFFSET if p_orig.kind == "ptr2" else MAX_AUX_OFFSET))
                    if lo_lim <= new_off <= hi_lim:
                        self.ptr_offsets[tid] = (orig_base, new_off)
        # Track `sub(idx, 1)` / `add(idx, -1)` as bounded index (for reverse-counted loops `i = n - 1; i >= 0; --i`)
        if binop in ("sub", "add") and rhs is not None and rhs.kind == "const":
            d_idx = -s32(rhs.a) if binop == "sub" else s32(rhs.a)
            if d_idx == -1:
                ii_sub = self.resolve_idx_origin(lhs)
                if ii_sub is not None and ii_sub[2] == 1:
                    self.idx_scaled[tid] = (SymVal("tmp", tid), ii_sub[1], 1, ii_sub[3])
        # Track small bitmasked indices (`and x, 7` -> bounded in 0..7)
        if binop == "and" and rhs is not None:
            if rhs.kind == "const" and 1 <= rhs.a <= 7:
                self.bounded_idx[tid] = rhs.a
            elif lhs.kind == "const" and 1 <= lhs.a <= 7:
                self.bounded_idx[tid] = lhs.a
        # Track scaled index (loop_var / arg / this_field / global / call_ret / bounded_idx)
        if binop == "shl" and rhs is not None and rhs.kind == "const" and 1 <= rhs.a <= 6:
            mult = 1 << rhs.a
            ii = self.resolve_idx_origin(lhs)
            if ii is not None and ii[2] * mult <= 64:
                self.idx_scaled[tid] = (ii[0], ii[1], ii[2] * mult, ii[3])
        elif binop == "imul" and rhs is not None:
            if rhs.kind == "const" and 1 <= s32(rhs.a) <= 64:
                ii = self.resolve_idx_origin(lhs)
                if ii is not None and ii[2] * s32(rhs.a) <= 64:
                    self.idx_scaled[tid] = (ii[0], ii[1], ii[2] * s32(rhs.a), ii[3])
            elif lhs.kind == "const" and 1 <= s32(lhs.a) <= 64:
                ii = self.resolve_idx_origin(rhs)
                if ii is not None and ii[2] * s32(lhs.a) <= 64:
                    self.idx_scaled[tid] = (ii[0], ii[1], ii[2] * s32(lhs.a), ii[3])
        elif binop == "sub" and rhs is not None:
            l_ii = self.resolve_idx_origin(lhs)
            r_ii = self.resolve_idx_origin(rhs)
            if l_ii is not None and r_ii is not None and l_ii[0] == r_ii[0] and 1 <= (l_ii[2] - r_ii[2]) <= 64:
                self.idx_scaled[tid] = (l_ii[0], l_ii[1], l_ii[2] - r_ii[2], min(l_ii[3], r_ii[3]))
        elif binop == "add" and rhs is not None:
            l_ii = self.resolve_idx_origin(lhs)
            r_ii = self.resolve_idx_origin(rhs)
            if l_ii is not None and r_ii is not None and l_ii[0] == r_ii[0] and (l_ii[2] + r_ii[2]) <= 64:
                self.idx_scaled[tid] = (l_ii[0], l_ii[1], l_ii[2] + r_ii[2], min(l_ii[3], r_ii[3]))
            else:
                # Indexed pointer: `ptr + scaled_idx` or `this + scaled_idx` (including ptr2 and byte/word scale 1,2)
                for p_cand, s_cand in ((lhs, rhs), (rhs, lhs)):
                    ii_s = self.resolve_idx_origin(s_cand)
                    if ii_s is not None:
                        iv_p, io_p, st_s, mx_p = ii_s
                        if st_s in (1, 2) or (4 <= st_s <= 256 and (st_s % 4) == 0):
                            if p_cand.kind == "this" and 0 <= p_cand.a <= MAX_THIS_READ_OFFSET - mx_p * st_s:
                                self.ptr_indexed[tid] = (SymVal("this", 0), SymVal("this_idx", 0), p_cand.a, iv_p, io_p, st_s, mx_p)
                                break
                            p_info = self.resolve_ptr_origin(p_cand)
                            if p_info is not None and p_info[1].kind != "ptr3":
                                ob, po, co = p_info
                                lo_i = MIN_AUX2_OFFSET if po.kind == "ptr2" else MIN_AUX_OFFSET
                                hi_i = (MAX_AUX2_OFFSET if po.kind == "ptr2" else MAX_AUX_OFFSET) - mx_p * st_s
                                if lo_i <= co <= hi_i:
                                    self.ptr_indexed[tid] = (ob, po, co, iv_p, io_p, st_s, mx_p)
                                    break
        # Track `ptr - arg_a`, `arg_b - arg_a`, `this_field/ptr_read` small diffs, and `ptr + diff` (EASTL string/vector span)
        def _is_small_diff_pair(va: SymVal, vb: SymVal) -> bool:
            if va.kind == "this_field" and vb.kind == "this_field" and 0 < (vb.a - va.a) <= 0xB0:
                return True
            if (
                va.kind == "tmp" and vb.kind == "tmp"
                and va.a in self.ptr_read_info and vb.a in self.ptr_read_info
            ):
                oa, da = self.ptr_read_info[va.a]
                ob_r, db = self.ptr_read_info[vb.a]
                if oa == ob_r and 0 < (db - da) <= 0xB0:
                    return True
            return False

        if binop == "sub" and rhs is not None:
            if rhs.kind == "arg" and 0 <= rhs.a < MAX_FUNC_ARGS:
                if lhs.kind == "arg" and rhs.a < lhs.a < MAX_FUNC_ARGS:
                    self.arg_diffs[tid] = (rhs.a, lhs.a)
                else:
                    p_info_s = self.resolve_ptr_origin(lhs)
                    if p_info_s is not None and p_info_s[1].kind not in ("ptr2", "ptr3", "this_idx"):
                        ob, po, co = p_info_s
                        if MIN_AUX_OFFSET <= co <= MAX_AUX_OFFSET - 0xC0:
                            self.ptr_sub_arg[tid] = (ob, po, co, rhs.a)
            elif _is_small_diff_pair(rhs, lhs):
                self.small_diffs.add(tid)
            elif rhs.kind == "this_field" or (rhs.kind == "tmp" and rhs.a in self.ptr_read_info):
                p_info_s = self.resolve_ptr_origin(lhs)
                if p_info_s is not None and p_info_s[1].kind not in ("ptr2", "ptr3", "this_idx"):
                    ob, po, co = p_info_s
                    if MIN_AUX_OFFSET <= co <= MAX_AUX_OFFSET - 0xC0:
                        self.ptr_sub_val[tid] = (ob, po, co, rhs)
        elif binop == "add" and rhs is not None:
            for a_c, b_c in ((lhs, rhs), (rhs, lhs)):
                if a_c.kind == "tmp" and a_c.a in self.ptr_sub_arg and b_c.kind == "arg":
                    ob, po, co, arg_a = self.ptr_sub_arg[a_c.a]
                    if arg_a < b_c.a < MAX_FUNC_ARGS:
                        self.ptr_arg_span[tid] = (ob, po, co, arg_a, b_c.a)
                        break
                if a_c.kind == "tmp" and a_c.a in self.arg_diffs:
                    arg_a, arg_b = self.arg_diffs[a_c.a]
                    p_info_s = self.resolve_ptr_origin(b_c)
                    if p_info_s is not None and p_info_s[1].kind not in ("ptr2", "ptr3", "this_idx"):
                        ob, po, co = p_info_s
                        if MIN_AUX_OFFSET <= co <= MAX_AUX_OFFSET - 0xC0:
                            self.ptr_arg_span[tid] = (ob, po, co, arg_a, arg_b)
                            break
                if a_c.kind == "tmp" and a_c.a in self.ptr_sub_val:
                    ob, po, co, sub_v = self.ptr_sub_val[a_c.a]
                    if _is_small_diff_pair(sub_v, b_c):
                        self.ptr_arg_span[tid] = (ob, po, co, -1, -1)
                        break
                if a_c.kind == "tmp" and a_c.a in self.small_diffs:
                    p_info_s = self.resolve_ptr_origin(b_c)
                    if p_info_s is not None and p_info_s[1].kind not in ("ptr2", "ptr3", "this_idx"):
                        ob, po, co = p_info_s
                        if MIN_AUX_OFFSET <= co <= MAX_AUX_OFFSET - 0xC0:
                            self.ptr_arg_span[tid] = (ob, po, co, -1, -1)
                            break
        return SymVal("tmp", tid)

    def read_this_sub(self, off: int, size: int, *, signed: bool = False) -> SymVal | None:
        if off < -OBJ_READ_THIS_OFFSET or (off & 3) + size > 4:
            return None
        w_off = off & ~3
        if w_off < -OBJ_READ_THIS_OFFSET or w_off > MAX_THIS_READ_OFFSET:
            return None
        self.used_this = True
        w = self.this_mem.get(w_off, SymVal("this_field", w_off, 4))
        if size == 4:
            return w
        shift = (off & 3) * 8
        v = self.emit_tmp("shr", w, SymVal("const", shift)) if shift else w
        if size == 1:
            return self.emit_tmp("sext8", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFF))
        if size == 2:
            return self.emit_tmp("sext16", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFFFF))
        return None

    def read_global_sub(self, va: int, size: int, *, signed: bool = False) -> SymVal | None:
        if (va & 3) + size > 4:
            return None
        w_va = va & ~3
        self.globals_read.add(w_va)
        w = self.global_mem.get(w_va, SymVal("global", w_va, 4))
        if size == 4:
            return w
        shift = (va & 3) * 8
        v = self.emit_tmp("shr", w, SymVal("const", shift)) if shift else w
        if size == 1:
            return self.emit_tmp("sext8", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFF))
        if size == 2:
            return self.emit_tmp("sext16", v) if signed else self.emit_tmp("and", v, SymVal("const", 0xFFFF))
        return None

    def write_this_sub(self, off: int, size: int, sval: SymVal) -> bool:
        if off < 0 or (off & 3) + size > 4:
            return False
        w_off = off & ~3
        if w_off > MAX_MUT_OFFSET:
            return False
        self.used_this = True
        self.mutates_this = True
        self.snapshot_if_live(SymVal("this_field", w_off, 4))
        if size == 4:
            new_w = sval
        else:
            shift = (off & 3) * 8
            lo_mask = 0xFF if size == 1 else 0xFFFF
            clr_mask = u32(~(lo_mask << shift))
            old_w = self.this_mem.get(w_off, SymVal("this_field", w_off, 4))
            cleared = self.emit_tmp("and", old_w, SymVal("const", clr_mask))
            part = self.emit_tmp("and", sval, SymVal("const", lo_mask))
            if shift:
                part = self.emit_tmp("shl", part, SymVal("const", shift))
            new_w = self.emit_tmp("or", cleared, part)
        self.this_mem[w_off] = new_w
        self.steps.append({"op": "store_this", "offset": w_off, "width": 4, "val": new_w.to_dict()})
        return True

    def write_global_sub(self, va: int, size: int, sval: SymVal) -> bool:
        if (va & 3) + size > 4:
            return False
        w_va = va & ~3
        self.snapshot_if_live(SymVal("global", w_va, 4))
        if size == 4:
            new_w = sval
        else:
            shift = (va & 3) * 8
            lo_mask = 0xFF if size == 1 else 0xFFFF
            clr_mask = u32(~(lo_mask << shift))
            old_w = self.global_mem.get(w_va, SymVal("global", w_va, 4))
            cleared = self.emit_tmp("and", old_w, SymVal("const", clr_mask))
            part = self.emit_tmp("and", sval, SymVal("const", lo_mask))
            if shift:
                part = self.emit_tmp("shl", part, SymVal("const", shift))
            new_w = self.emit_tmp("or", cleared, part)
        self.global_mem[w_va] = new_w
        self.steps.append({"op": "store_global", "va": w_va, "width": 4, "val": new_w.to_dict()})
        return True

    def snapshot_if_live(self, target: SymVal) -> None:
        """If `target` is held in any register, stack slot, xmm, fpu, deref, ptr_offset, or flags, snapshot it before a store."""
        live = (
            any(v == target for v in self.regs.values())
            or any(v == target for v in self.reg8_lo.values())
            or any(v == target for v in self.reg16_lo.values())
            or any(v == target for v in self.stack.values())
            or any(v == target for v in self.stack_sub.values())
            or any(v == target for v in self.xmm.values())
            or any(target in vec for vec in self.xmm_vec.values())
            or any(v == target or (isinstance(v, tuple) and target in v) for v in self.fpu_stack)
            or any(bv == target for _, bv, _ in self.deref_table.values())
            or any(bv == target for bv, _ in self.ptr_offsets.values())
            or any(iv == target for iv, _, _, _ in self.idx_scaled.values())
            or any(ob == target or iv == target for ob, _, _, iv, _, _, _ in self.ptr_indexed.values())
            or any(bv == target for bv, _ in self.vptr_loads.values())
            or (self.flags is not None and (self.flags[1] == target or self.flags[2] == target))
            or (self.flags_res == target)
            or (self.cf_cond is not None and (self.cf_cond.lhs == target or self.cf_cond.rhs == target))
            or (self.of_cond is not None and (self.of_cond.lhs == target or self.of_cond.rhs == target))
            or (self.fs0 == target)
        )
        if not live:
            return
        sid = self.next_snap_id
        self.next_snap_id += 1
        snap_val = SymVal("snap", sid)
        self.snap_origins[sid] = self.snap_origins.get(target.a, target) if target.kind == "snap" else target
        self.steps.append({"op": "snap", "id": sid, "val": target.to_dict()})
        for k, v in self.regs.items():
            if v == target:
                self.regs[k] = snap_val
        for k, v in self.reg8_lo.items():
            if v == target:
                self.reg8_lo[k] = snap_val
        for k, v in self.reg16_lo.items():
            if v == target:
                self.reg16_lo[k] = snap_val
        for k, v in self.stack.items():
            if v == target:
                self.stack[k] = snap_val
        for k, v in self.stack_sub.items():
            if v == target:
                self.stack_sub[k] = snap_val
        for k, v in self.xmm.items():
            if v == target:
                self.xmm[k] = snap_val
        for k, vec in list(self.xmm_vec.items()):
            if target in vec:
                self.xmm_vec[k] = tuple(snap_val if x == target else x for x in vec)
        self.fpu_stack = [
            tuple(snap_val if x == target else x for x in v) if isinstance(v, tuple) else (snap_val if v == target else v)
            for v in self.fpu_stack
        ]
        for k, (dk, bv, dd) in list(self.deref_table.items()):
            if bv == target:
                self.deref_table[k] = (dk, snap_val, dd)
        for k, (bv, off) in list(self.ptr_offsets.items()):
            if bv == target:
                self.ptr_offsets[k] = (snap_val, off)
        for k, (iv, io, m, mx) in list(self.idx_scaled.items()):
            if iv == target:
                self.idx_scaled[k] = (snap_val, io, m, mx)
        for k, (ob, po, co, iv, io, st_s, mx) in list(self.ptr_indexed.items()):
            if ob == target or iv == target:
                self.ptr_indexed[k] = (
                    snap_val if ob == target else ob,
                    po,
                    co,
                    snap_val if iv == target else iv,
                    io,
                    st_s,
                    mx,
                )
        for k, (bv, orig) in list(self.vptr_loads.items()):
            if bv == target:
                self.vptr_loads[k] = (snap_val, orig)
        if self.flags is not None:
            op, a, b = self.flags
            self.flags = (
                op,
                snap_val if a == target else a,
                snap_val if b == target else b,
            )
        if self.flags_res == target:
            self.flags_res = snap_val
        if self.cf_cond is not None:
            self.cf_cond = SymCond(
                self.cf_cond.kind,
                snap_val if self.cf_cond.lhs == target else self.cf_cond.lhs,
                self.cf_cond.mask,
                snap_val if self.cf_cond.rhs == target else self.cf_cond.rhs,
            )
        if self.of_cond is not None:
            self.of_cond = SymCond(
                self.of_cond.kind,
                snap_val if self.of_cond.lhs == target else self.of_cond.lhs,
                self.of_cond.mask,
                snap_val if self.of_cond.rhs == target else self.of_cond.rhs,
            )
        if self.fs0 == target:
            self.fs0 = snap_val

    def read_stack(self, sp_off: int) -> SymVal:
        if sp_off in self.stack:
            return self.stack[sp_off]
        if sp_off >= 4 and (sp_off - 4) % 4 == 0:
            idx = (sp_off - 4) // 4
            if idx < MAX_FUNC_ARGS:
                self.max_arg_index = max(self.max_arg_index, idx)
                return SymVal("arg", idx)
        return VAL_UNKNOWN

    def push(self, val: SymVal) -> None:
        self.sp -= 4
        self.stack[self.sp] = val
        self.dirty_stack_slots.add(self.sp)
        for sk in [k for k in self.stack_sub if (k[0] & ~3) == self.sp]:
            self.stack_sub.pop(sk, None)

    def pop(self) -> SymVal:
        val = self.stack.pop(self.sp, VAL_UNKNOWN)
        for sk in [k for k in self.stack_sub if (k[0] & ~3) == self.sp]:
            self.stack_sub.pop(sk, None)
        self.sp += 4
        if self.local_sp_floor < self.sp:
            self.local_sp_floor = self.sp
        return val


def _extract_function_insns(
    md: Cs,
    tdata: bytes,
    tstart: int,
    tend: int,
    va: int,
    *,
    switch_tables: dict[int, tuple[str, list[int], int | None]] | None = None,
    exec_ranges: list[tuple[int, int]] | None = None,
) -> tuple[list[Any], int] | None:
    eff_exec_ranges = exec_ranges if exec_ranges is not None else [(tstart, tend)]
    off = va - tstart
    if off < 0 or off >= len(tdata):
        return None
    chunk = tdata[off : off + MAX_BYTES]
    insns: list[Any] = []
    max_branch = va
    table_end_va = va
    for ins in md.disasm(chunk, va, count=MAX_INSNS):
        insns.append(ins)
        mnem = ins.mnemonic
        if mnem in ("int3", "ud2", "hlt"):
            return None
        if mnem.startswith("j"):
            if len(ops := ins.operands) != 1:
                return None
            op0 = ops[0]
            if mnem == "jmp" and op0.type != X86_OP_IMM:
                # Check for switch jump-table dispatch: `jmp dword ptr [reg*4 + table_va]`
                if (
                    switch_tables is not None
                    and op0.type == X86_OP_MEM
                    and op0.size == 4
                    and op0.mem.base == X86_REG_INVALID
                    and op0.mem.index in REG32_NAME
                    and op0.mem.index != X86_REG_ESP
                    and op0.mem.scale == 4
                ):
                    jmp_reg = op0.mem.index
                    jmp_table_va = u32(op0.mem.disp)
                    sparse_va: int | None = None
                    idx_table_va: int | None = None
                    bound_reg = jmp_reg
                    look_end = len(insns) - 1
                    # Optional sparse byte-index table: `movzx jmp_reg, byte ptr [idx_reg + idx_table_va]`
                    if len(insns) >= 2:
                        prev_i = insns[-2]
                        if (
                            prev_i.mnemonic == "movzx"
                            and len(prev_i.operands) == 2
                            and prev_i.operands[0].type == X86_OP_REG
                            and prev_i.operands[0].reg == jmp_reg
                            and prev_i.operands[1].type == X86_OP_MEM
                            and prev_i.operands[1].size == 1
                        ):
                            pm = prev_i.operands[1].mem
                            cand_br = None
                            if pm.base in REG32_NAME and pm.base != X86_REG_ESP and pm.index == X86_REG_INVALID:
                                cand_br = pm.base
                            elif pm.base == X86_REG_INVALID and pm.index in REG32_NAME and pm.index != X86_REG_ESP and pm.scale == 1:
                                cand_br = pm.index
                            if cand_br is not None:
                                sparse_va = prev_i.address
                                idx_table_va = u32(pm.disp)
                                bound_reg = cand_br
                                look_end = len(insns) - 2
                    # Look back for `cmp bound_reg, max_case` followed by `ja default_va`
                    max_case: int | None = None
                    saw_ja = False
                    for back_i in range(look_end - 1, max(-1, look_end - 8), -1):
                        bi = insns[back_i]
                        if not saw_ja:
                            if bi.mnemonic == "ja":
                                saw_ja = True
                            continue
                        if (
                            bi.mnemonic == "cmp"
                            and len(bi.operands) == 2
                            and bi.operands[0].type == X86_OP_REG
                            and bi.operands[0].reg == bound_reg
                            and bi.operands[1].type == X86_OP_IMM
                        ):
                            mc = bi.operands[1].imm
                            if 1 <= mc <= 15:
                                max_case = mc
                            break
                    if max_case is not None:
                        n_cases = max_case + 1
                        targets: list[int] = []
                        ok_tbl = True
                        for k_c in range(n_cases):
                            if idx_table_va is not None:
                                b_off = idx_table_va - tstart + k_c
                                if not (0 <= b_off < len(tdata)):
                                    ok_tbl = False
                                    break
                                b_idx = tdata[b_off]
                                t_off = jmp_table_va - tstart + 4 * b_idx
                            else:
                                t_off = jmp_table_va - tstart + 4 * k_c
                            if not (0 <= t_off <= len(tdata) - 4):
                                ok_tbl = False
                                break
                            t_va = struct.unpack_from("<I", tdata, t_off)[0]
                            if not (va <= t_va < va + MAX_BYTES):
                                ok_tbl = False
                                break
                            targets.append(t_va)
                        if ok_tbl and targets:
                            if idx_table_va is not None:
                                max_b = max(tdata[idx_table_va - tstart + k_c] for k_c in range(n_cases))
                                tbl_hi = max(jmp_table_va + 4 * (max_b + 1), idx_table_va + n_cases)
                                tbl_lo = min(jmp_table_va, idx_table_va)
                            else:
                                tbl_hi = jmp_table_va + 4 * n_cases
                                tbl_lo = jmp_table_va
                            if va <= tbl_lo and tbl_hi <= va + MAX_BYTES + 256:
                                switch_tables[ins.address] = (REG32_NAME[bound_reg], targets, sparse_va)
                                max_branch = max(max_branch, max(targets))
                                table_end_va = max(table_end_va, tbl_hi)
                                continue
                # Allow indirect tail-jump (vcall or IAT): `jmp reg32` or `jmp dword ptr [base + disp]` / `[iat_va]`
                if ins.address < max_branch:
                    return None
                if op0.type == X86_OP_REG and op0.reg in REG32_NAME and op0.reg != X86_REG_ESP:
                    return insns, max(ins.address + ins.size, table_end_va)
                if op0.type == X86_OP_MEM and op0.size == 4 and op0.mem.index == X86_REG_INVALID:
                    return insns, max(ins.address + ins.size, table_end_va)
                return None
            if op0.type != X86_OP_IMM:
                return None
            tgt = op0.imm
            if mnem == "jmp":
                if va <= tgt < va + MAX_BYTES:
                    if tgt > ins.address:
                        max_branch = max(max_branch, tgt)
                    continue
                if _is_in_ranges(tgt, eff_exec_ranges):
                    if ins.address >= max_branch:
                        return insns, max(ins.address + ins.size, table_end_va)
                    continue
                return None
            else:
                # Conditional jump: inside function (forward or backward loop edge)
                if not (va <= tgt < va + MAX_BYTES):
                    return None
                if tgt > ins.address:
                    max_branch = max(max_branch, tgt)
                continue
        if mnem in ("ret", "retn"):
            if ins.address >= max_branch:
                return insns, max(ins.address + ins.size, table_end_va)
    return None


def _is_in_ranges(va: int, ranges: list[tuple[int, int]]) -> bool:
    return any(lo <= va < hi for lo, hi in ranges)


def _resolve_mem_base_disp(state: _SymState, mem: Any) -> tuple[int, int] | None:
    """Resolve `[base + index*scale + disp]` to `(base_reg, eff_disp)` when index or base is absent or a known constant."""
    disp = s32(mem.disp)
    if mem.index == X86_REG_INVALID:
        return (mem.base, disp)
    if mem.index in REG32_NAME and mem.index != X86_REG_ESP:
        iv = state.regs[REG32_NAME[mem.index]]
        if iv.kind == "const":
            return (mem.base, disp + s32(iv.a) * int(mem.scale))
        if int(mem.scale) == 1:
            if mem.base == X86_REG_INVALID:
                return (mem.index, disp)
            if mem.base in REG32_NAME and mem.base != X86_REG_ESP:
                bv = state.regs[REG32_NAME[mem.base]]
                if bv.kind == "const":
                    return (mem.index, disp + s32(bv.a))
    return None


def _eval_mem_addr(
    state: _SymState,
    mem: Any,
    writable_ranges: list[tuple[int, int]],
    readable_ranges: list[tuple[int, int]],
) -> tuple[str, int] | None:
    """Resolve a memory operand to ('stack', sp_off) | ('this', off) | ('global', va)."""
    bd = _resolve_mem_base_disp(state, mem)
    if bd is None:
        return None
    base_reg, disp = bd
    if base_reg == X86_REG_INVALID:
        va = u32(disp)
        if _is_in_ranges(va, readable_ranges) or _is_in_ranges(va, writable_ranges):
            return ("global", va)
        return None
    if base_reg == X86_REG_ESP:
        return ("stack", state.sp + disp)
    if base_reg in REG32_NAME:
        base_val = state.regs[REG32_NAME[base_reg]]
        if base_val.kind == "this":
            return ("this", base_val.a + disp)
        if base_val.kind == "sp_ref":
            return ("stack", base_val.a + disp)
        if base_val.kind == "const":
            va = u32(base_val.a + disp)
            if _is_in_ranges(va, readable_ranges) or _is_in_ranges(va, writable_ranges):
                return ("global", va)
    return None


def _eval_const_cond(cond: SymCond) -> bool | None:
    """If `cond` depends only on constants (or two `this` offsets), evaluate it statically."""
    if cond.lhs.kind == "this" and cond.rhs is not None and cond.rhs.kind == "this":
        a, b = cond.lhs.a, cond.rhs.a
        if cond.kind == "eq":
            return a == b
        if cond.kind == "ne":
            return a != b
        if cond.kind in ("ult", "slt"):
            return a < b
        if cond.kind in ("ule", "sle"):
            return a <= b
        if cond.kind in ("ugt", "sgt"):
            return a > b
        if cond.kind in ("uge", "sge"):
            return a >= b
        return None
    if cond.lhs.kind != "const":
        return None
    a = u32(cond.lhs.a)
    if cond.kind == "is_zero":
        return a == 0
    if cond.kind == "is_nonzero":
        return a != 0
    if cond.kind == "bit_zero":
        return (a & u32(cond.mask)) == 0
    if cond.kind == "bit_nonzero":
        return (a & u32(cond.mask)) != 0
    if cond.rhs is None or cond.rhs.kind != "const":
        return None
    b = u32(cond.rhs.a)
    if cond.kind == "eq":
        return a == b
    if cond.kind == "ne":
        return a != b
    if cond.kind == "ult":
        return a < b
    if cond.kind == "ule":
        return a <= b
    if cond.kind == "ugt":
        return a > b
    if cond.kind == "uge":
        return a >= b
    sa, sb = s32(a), s32(b)
    if cond.kind == "slt":
        return sa < sb
    if cond.kind == "sle":
        return sa <= sb
    if cond.kind == "sgt":
        return sa > sb
    if cond.kind == "sge":
        return sa >= sb
    return None


def _eval_cond(
    flags: tuple[str, SymVal, SymVal] | None,
    jcc: str,
    flags_res: SymVal | None = None,
    of_cond: SymCond | None = None,
    cf_cond: SymCond | None = None,
) -> SymCond | None:
    if jcc == "jo" and of_cond is not None:
        return of_cond
    if jcc == "jno" and of_cond is not None:
        return negate_cond(of_cond)
    if flags is None:
        if cf_cond is not None:
            if jcc in ("jc", "jb", "jnae"):
                return cf_cond
            if jcc in ("jnc", "jae", "jnb"):
                return negate_cond(cf_cond)
        return None
    op, a, b = flags
    if op == "test":
        # test reg, reg -> zf iff reg == 0, sf = sign, of = 0
        if a == b and is_valid_value_for_emit(a):
            if jcc in ("je", "jz"):
                return SymCond("is_zero", a)
            if jcc in ("jne", "jnz"):
                return SymCond("is_nonzero", a)
            if jcc == "js":
                return SymCond("bit_nonzero", a, 0x80000000)
            if jcc == "jns":
                return SymCond("bit_zero", a, 0x80000000)
            if jcc in ("jl", "jnge"):
                return SymCond("slt", a, 0, SymVal("const", 0))
            if jcc in ("jle", "jng"):
                return SymCond("sle", a, 0, SymVal("const", 0))
            if jcc in ("jg", "jnle"):
                return SymCond("sgt", a, 0, SymVal("const", 0))
            if jcc in ("jge", "jnl"):
                return SymCond("sge", a, 0, SymVal("const", 0))
            if jcc in ("jbe", "jna"):
                return SymCond("is_zero", a)
            if jcc in ("ja", "jnbe"):
                return SymCond("is_nonzero", a)
            if jcc in ("jb", "jc", "jnae"):
                return SymCond("eq", SymVal("const", 0), 0, SymVal("const", 1))
            if jcc in ("jae", "jnb", "jnc"):
                return SymCond("eq", SymVal("const", 0), 0, SymVal("const", 0))
        # test val, const_mask
        if is_valid_value_for_emit(a) and b.kind == "const" and b.a != 0:
            if jcc in ("je", "jz", "jbe", "jna"):
                return SymCond("bit_zero", a, b.a)
            if jcc in ("jne", "jnz", "ja", "jnbe"):
                return SymCond("bit_nonzero", a, b.a)
            if jcc in ("jb", "jc", "jnae"):
                return SymCond("eq", SymVal("const", 0), 0, SymVal("const", 1))
            if jcc in ("jae", "jnb", "jnc"):
                return SymCond("eq", SymVal("const", 0), 0, SymVal("const", 0))
    elif op == "cmp":
        if is_valid_value_for_emit(a) and is_valid_value_for_emit(b):
            if b.kind == "const" and b.a == 0:
                if jcc in ("je", "jz"):
                    return SymCond("is_zero", a)
                if jcc in ("jne", "jnz"):
                    return SymCond("is_nonzero", a)
            cmp_map = {
                "je": "eq", "jz": "eq",
                "jne": "ne", "jnz": "ne",
                "jl": "slt", "jnge": "slt",
                "jle": "sle", "jng": "sle",
                "jg": "sgt", "jnle": "sgt",
                "jge": "sge", "jnl": "sge",
                "jb": "ult", "jnae": "ult", "jc": "ult",
                "jbe": "ule", "jna": "ule",
                "ja": "ugt", "jnbe": "ugt",
                "jae": "uge", "jnb": "uge", "jnc": "uge",
            }
            if jcc in cmp_map:
                return SymCond(cmp_map[jcc], a, 0, b)
            if jcc == "js" and flags_res is not None and is_valid_value_for_emit(flags_res):
                return SymCond("bit_nonzero", flags_res, 0x80000000)
            if jcc == "jns" and flags_res is not None and is_valid_value_for_emit(flags_res):
                return SymCond("bit_zero", flags_res, 0x80000000)
            if jcc in ("js", "jns") and a.kind == "const" and b.kind == "const":
                diff_v = SymVal("const", u32(a.a - b.a))
                return SymCond("bit_nonzero" if jcc == "js" else "bit_zero", diff_v, 0x80000000)
    elif op == "zero":
        if is_valid_value_for_emit(a):
            if jcc in ("je", "jz"):
                return SymCond("is_zero", a)
            if jcc in ("jne", "jnz"):
                return SymCond("is_nonzero", a)
            if jcc == "js":
                return SymCond("bit_nonzero", a, 0x80000000)
            if jcc == "jns":
                return SymCond("bit_zero", a, 0x80000000)
    elif op == "fcmp":
        if is_valid_value_for_emit(a) and is_valid_value_for_emit(b):
            fcmp_map = {
                "ja": "fgt", "jnbe": "fgt",
                "jae": "fge", "jnb": "fge", "jnc": "fge",
                "jb": "flt_unord", "jnae": "flt_unord", "jc": "flt_unord",
                "jbe": "fle_unord", "jna": "fle_unord",
                "je": "feq_unord", "jz": "feq_unord",
                "jne": "fne_ord", "jnz": "fne_ord",
                "jp": "funord", "jpe": "funord",
                "jnp": "ford", "jpo": "ford",
            }
            if jcc in fcmp_map:
                return SymCond(fcmp_map[jcc], a, 0, b)
    return None


def _peek_post_call_cleanup(
    insns: list[Any],
    idx: int,
    state: _SymState,
    saved_sp_floor: int,
) -> tuple[int, int] | None:
    """Infer (argc, callee_stdcall_bytes) for a `call` at insns[idx].

    `saved_sp_floor` is the SP delta of the deepest callee-saved register push
    or local stack frame / pending cdecl floor (0 if none). Any bytes pushed
    below `saved_sp_floor` are candidate stack arguments for the call.
    """
    pushed_bytes = saved_sp_floor - state.sp
    if pushed_bytes < 0 or (pushed_bytes % 4) != 0:
        return None
    argc = pushed_bytes // 4
    if argc > MAX_CALL_ARGS:
        return None
    if argc == 0:
        saved_reg_floor = min((off for off, val in state.stack.items() if val.kind == "saved"), default=0)
        if state.sp < saved_reg_floor:
            ep_pops = 0
            hits_ret = False
            for j2 in range(idx + 1, min(len(insns), idx + 12)):
                m2 = insns[j2].mnemonic
                if m2 == "pop":
                    ep_pops += 1
                    continue
                if m2 in ("ret", "retn"):
                    hits_ret = True
                    break
                if m2 in ("mov", "xor", "lea", "fld", "fstp", "movss", "setne", "sete", "movzx", "or", "and"):
                    if not (insns[j2].operands and insns[j2].operands[0].type == X86_OP_REG and insns[j2].operands[0].reg == X86_REG_ESP):
                        continue
                break
            if hits_ret:
                need_clean = -(state.sp + ep_pops * 4)
                if (
                    need_clean > 0
                    and (need_clean % 4) == 0
                    and (need_clean // 4) <= MAX_CALL_ARGS
                    and state.sp + need_clean <= saved_reg_floor
                ):
                    return (need_clean // 4, need_clean)
        return (0, 0)

    # 1. Check immediate post-call cleanup (`add esp, K`, dummy `pop ecx/edx`, or `mov esp, ebp`)
    #    as well as MSVC deferred `add esp, K` across consecutive cdecl calls!
    cleaned = 0
    extra_pushed = 0
    seen_next_call = False
    for j in range(idx + 1, min(len(insns), idx + 60)):
        nxt = insns[j]
        if nxt.mnemonic == "add" and len(nxt.operands) == 2:
            if (
                nxt.operands[0].type == X86_OP_REG
                and nxt.operands[0].reg == X86_REG_ESP
                and nxt.operands[1].type == X86_OP_IMM
            ):
                k = nxt.operands[1].imm
                # Check if this `add esp, k` is immediately followed by epilogue pops + ret:
                # disambiguates combined `add esp, frame + args` (cdecl) vs `add esp, frame` (stdcall).
                ep_pops = 0
                hits_ret = False
                for j2 in range(j + 1, min(len(insns), j + 12)):
                    m2 = insns[j2].mnemonic
                    if m2 == "pop":
                        ep_pops += 1
                        continue
                    if m2 in ("ret", "retn"):
                        hits_ret = True
                        break
                    if m2 in ("mov", "xor", "lea", "fld", "fstp", "movss", "setne", "sete", "movzx", "or", "and"):
                        # epilogue return-value / cleanup instructions that don't touch esp
                        if not (insns[j2].operands and insns[j2].operands[0].type == X86_OP_REG and insns[j2].operands[0].reg == X86_REG_ESP):
                            continue
                    break
                if hits_ret:
                    if state.sp - extra_pushed + k + ep_pops * 4 == 0:
                        return (argc, 0)
                    if extra_pushed == 0 and state.sp + k + ep_pops * 4 + pushed_bytes == 0:
                        return (argc, pushed_bytes)
                if (
                    k == pushed_bytes + extra_pushed
                    or k == state.pending_cdecl_bytes + pushed_bytes + extra_pushed
                ):
                    return (argc, 0)
                # Push-ahead cdecl: immediate `add esp, K` cleans K < pushed_bytes (leaving pre-pushed args for later calls).
                # Only valid if a subsequent `call` exists before `ret`/`jmp` (otherwise `add esp, K` is local frame teardown!).
                if (
                    not seen_next_call
                    and extra_pushed == 0
                    and 0 < k < pushed_bytes
                    and (k % 4) == 0
                    and (k // 4) <= MAX_CALL_ARGS
                ):
                    has_later_call = False
                    for j2 in range(j + 1, min(len(insns), j + 16)):
                        m2 = insns[j2].mnemonic
                        if m2 == "call":
                            has_later_call = True
                            break
                        if m2 in ("ret", "retn", "jmp") or m2.startswith("j"):
                            break
                    if has_later_call:
                        return (k // 4, 0)
        if nxt.mnemonic == "mov" and len(nxt.operands) == 2:
            if (
                nxt.operands[0].type == X86_OP_REG
                and nxt.operands[0].reg == X86_REG_ESP
                and nxt.operands[1].type == X86_OP_REG
                and nxt.operands[1].reg == X86_REG_EBP
                and state.regs["ebp"].kind == "sp_ref"
            ):
                return (argc, 0)
        if nxt.mnemonic == "pop" and len(nxt.operands) == 1 and nxt.operands[0].type == X86_OP_REG:
            reg_id = nxt.operands[0].reg
            if not seen_next_call and reg_id in (X86_REG_ECX, X86_REG_EDX):
                # Dummy pop used by MSVC instead of `add esp, 4`
                cleaned += 4
                if cleaned == pushed_bytes:
                    return (argc, 0)
                continue
            # Popping a callee-saved register (or any reg after a subsequent call) means epilogue/callee cleanup!
            if reg_id not in (X86_REG_ECX, X86_REG_EDX):
                # Check if epilogue `pop`s + `ret` immediately follow, forcing by-value stack-struct arg cleanup!
                if not seen_next_call and extra_pushed == 0:
                    ep_pops = 0
                    hits_ret = False
                    for j2 in range(j, min(len(insns), j + 12)):
                        m2 = insns[j2].mnemonic
                        if m2 == "pop":
                            ep_pops += 1
                            continue
                        if m2 in ("ret", "retn"):
                            hits_ret = True
                            break
                        if m2 in ("mov", "xor", "lea", "fld", "fstp", "movss", "setne", "sete", "movzx", "or", "and"):
                            if not (insns[j2].operands and insns[j2].operands[0].type == X86_OP_REG and insns[j2].operands[0].reg == X86_REG_ESP):
                                continue
                        break
                    if hits_ret:
                        need_clean = -(state.sp + ep_pops * 4)
                        saved_reg_floor = min((off for off, val in state.stack.items() if val.kind == "saved"), default=0)
                        if (
                            need_clean > pushed_bytes
                            and (need_clean % 4) == 0
                            and (need_clean // 4) <= MAX_CALL_ARGS
                            and state.sp + need_clean <= saved_reg_floor
                        ):
                            return (need_clean // 4, need_clean)
                break
        if nxt.mnemonic == "push":
            extra_pushed += 4
            continue
        if nxt.mnemonic == "call":
            seen_next_call = True
            continue
        if nxt.mnemonic in ("jmp", "ret", "retn") or nxt.mnemonic.startswith("j"):
            break

    # Otherwise, callee cleans up all pushed_bytes (__thiscall / __stdcall)
    return (argc, pushed_bytes)


def _saved_sp_floor(state: _SymState) -> int:
    """Return the lowest sp offset holding a saved register or local/pending-cdecl floor."""
    candidates = [state.local_sp_floor]
    for off, val in state.stack.items():
        if val.kind == "saved":
            candidates.append(off)
    return min(candidates)


def _read_operand_val(
    state: _SymState,
    op: Any,
    writable_ranges: list[tuple[int, int]],
    readable_ranges: list[tuple[int, int]],
    *,
    signed_sub: bool = False,
    allow_lazy_deref: bool = False,
) -> SymVal | None:
    if op.type == X86_OP_REG:
        if op.reg == X86_REG_ESP:
            if MIN_SP_REF_OFFSET <= state.sp <= MAX_SP_REF_OFFSET:
                return SymVal("sp_ref", state.sp)
            return None
        if op.reg in REG32_NAME and op.reg != X86_REG_ESP:
            rname = REG32_NAME[op.reg]
            val = state.regs[rname]
            if not allow_lazy_deref and val.kind in ("deref1", "deref2"):
                val = state.materialize_val(val, reg_hint=rname)
            return val
        if op.reg in REG8_PARENT:
            pname = REG8_PARENT[op.reg]
            parent = state.regs[pname]
            if parent.kind in ("deref1", "deref2"):
                parent = state.materialize_val(parent, reg_hint=pname)
            if is_valid_value_for_emit(parent):
                return state.emit_tmp("sext8", parent) if signed_sub else state.emit_tmp("and", parent, SymVal("const", 0xFF))
            if pname in state.reg8_lo:
                lo8 = state.reg8_lo[pname]
                return state.emit_tmp("sext8", lo8) if signed_sub else lo8
            return None
        if op.reg in REG8_HI_PARENT:
            pname = REG8_HI_PARENT[op.reg]
            parent = state.regs[pname]
            if parent.kind in ("deref1", "deref2"):
                parent = state.materialize_val(parent, reg_hint=pname)
            if is_valid_value_for_emit(parent):
                hi8 = state.emit_tmp("shr", parent, SymVal("const", 8))
                return state.emit_tmp("sext8", hi8) if signed_sub else state.emit_tmp("and", hi8, SymVal("const", 0xFF))
            if pname in state.reg16_lo:
                hi8 = state.emit_tmp("shr", state.reg16_lo[pname], SymVal("const", 8))
                return state.emit_tmp("sext8", hi8) if signed_sub else state.emit_tmp("and", hi8, SymVal("const", 0xFF))
            return None
        if op.reg in REG16_PARENT:
            pname = REG16_PARENT[op.reg]
            parent = state.regs[pname]
            if parent.kind in ("deref1", "deref2"):
                parent = state.materialize_val(parent, reg_hint=pname)
            if is_valid_value_for_emit(parent):
                return state.emit_tmp("sext16", parent) if signed_sub else state.emit_tmp("and", parent, SymVal("const", 0xFFFF))
            if pname in state.reg16_lo:
                lo16 = state.reg16_lo[pname]
                return state.emit_tmp("sext16", lo16) if signed_sub else lo16
            return None
        return None
    if op.type == X86_OP_IMM:
        return SymVal("const", u32(op.imm))
    if op.type == X86_OP_MEM and op.size in (1, 2, 4):
        loc = _eval_mem_addr(state, op.mem, writable_ranges, readable_ranges)
        if loc is not None:
            if loc[0] == "stack":
                if op.size == 4:
                    val = state.read_stack(loc[1])
                    if not allow_lazy_deref and val.kind in ("deref1", "deref2"):
                        val = state.materialize_val(val)
                    return val
                if (loc[1], op.size) in state.stack_sub:
                    sv = state.stack_sub[(loc[1], op.size)]
                    if not is_valid_value_for_emit(sv):
                        return None
                    if op.size == 1:
                        return state.emit_tmp("sext8", sv) if signed_sub else state.emit_tmp("and", sv, SymVal("const", 0xFF))
                    return state.emit_tmp("sext16", sv) if signed_sub else state.emit_tmp("and", sv, SymVal("const", 0xFFFF))
                if (loc[1] & 3) + op.size <= 4:
                    w = state.read_stack(loc[1] & ~3)
                    if w.kind in ("deref1", "deref2"):
                        w = state.materialize_val(w)
                    if not is_valid_value_for_emit(w):
                        return None
                    shift = (loc[1] & 3) * 8
                    v = state.emit_tmp("shr", w, SymVal("const", shift)) if shift else w
                    if op.size == 1:
                        return state.emit_tmp("sext8", v) if signed_sub else state.emit_tmp("and", v, SymVal("const", 0xFF))
                    return state.emit_tmp("sext16", v) if signed_sub else state.emit_tmp("and", v, SymVal("const", 0xFFFF))
                return None
            if loc[0] == "this":
                return state.read_this_sub(loc[1], op.size, signed=signed_sub)
            if loc[0] == "global":
                return state.read_global_sub(loc[1], op.size, signed=signed_sub)
        bd = _resolve_mem_base_disp(state, op.mem)
        if bd is not None:
            base_reg, disp = bd
            if base_reg in REG32_NAME and base_reg != X86_REG_ESP:
                base_val = state.regs[REG32_NAME[base_reg]]
                if base_val.kind == "deref2":
                    base_val = state.materialize_val(base_val, reg_hint=REG32_NAME[base_reg])
                if allow_lazy_deref and op.size == 4 and 0 <= disp <= MAX_VTABLE_OFFSET and (disp % 4) == 0:
                    # Lazy vtable / member-vptr dereference tracking:
                    if base_val.kind in ("this_field", "global", "snap"):
                        return state.add_deref("deref1", base_val, disp)
                    if disp == 0 and (
                        base_val.kind in ("arg", "call_ret")
                        or (base_val.kind == "tmp" and base_val.a in state.ptr_loads)
                    ):
                        return state.add_deref("deref1", base_val, 0)
                    if base_val.kind == "deref1" and base_val.a in state.deref_table:
                        _, orig_base, d1 = state.deref_table[base_val.a]
                        if d1 == 0:
                            state.consume_deref(base_val.a)
                            return state.add_deref("deref2", orig_base, disp)
                    if base_val.kind == "tmp" and base_val.a in state.vptr_loads:
                        orig_base, _origin = state.vptr_loads[base_val.a]
                        return state.add_deref("deref2", orig_base, disp)
                # General 1-level / 2-level pointer dereference (arg / this_field / global / call_ret / ptr2 / ptr+off)
                if base_val.kind == "deref1":
                    base_val = state.materialize_val(base_val, reg_hint=REG32_NAME[base_reg])
                if base_val.kind == "tmp" and base_val.a in state.ptr_indexed:
                    ob, po, co, iv_p, io_p, st_s, mx_p = state.ptr_indexed[base_val.a]
                    return state.read_ptr_sub(ob, po, co + disp, op.size, signed=signed_sub, idx_val=iv_p, idx_origin=io_p, idx_scale=st_s, idx_max=mx_p)
                ptr_info = state.resolve_ptr_origin(base_val)
                if ptr_info is not None:
                    p_base, p_orig, p_off = ptr_info
                    return state.read_ptr_sub(p_base, p_orig, p_off + disp, op.size, signed=signed_sub)
                if state.in_null_branch and base_val.kind == "const":
                    return state.read_null_sub(u32(base_val.a + disp), op.size, signed=signed_sub)
        elif (
            op.size in (1, 2, 4)
            and op.mem.base in REG32_NAME
            and op.mem.base != X86_REG_ESP
            and op.mem.index in REG32_NAME
            and op.mem.index != X86_REG_ESP
        ):
            sc = int(op.mem.scale)
            bv_raw = state.regs[REG32_NAME[op.mem.base]]
            iv_raw = state.regs[REG32_NAME[op.mem.index]]
            cands_r = [(bv_raw, REG32_NAME[op.mem.base], iv_raw, sc)]
            if sc == 1:
                cands_r.append((iv_raw, REG32_NAME[op.mem.index], bv_raw, 1))
            for b_cand, b_hint, i_cand, sc_c in cands_r:
                if i_cand.kind in ("deref1", "deref2"):
                    continue
                ii = state.resolve_idx_origin(i_cand)
                if ii is None:
                    continue
                iv_u, io_u, mult_u, mx_u = ii
                eff_st = mult_u * sc_c
                if not (eff_st in (1, 2) or (4 <= eff_st <= 256 and (eff_st % 4) == 0)):
                    continue
                base_val = b_cand
                if base_val.kind in ("deref1", "deref2"):
                    base_val = state.materialize_val(base_val, reg_hint=b_hint)
                if base_val.kind == "this":
                    return state.read_ptr_sub(
                        SymVal("this", 0), SymVal("this_idx", 0), base_val.a + s32(op.mem.disp), op.size, signed=signed_sub, idx_val=iv_u, idx_origin=io_u, idx_scale=eff_st, idx_max=mx_u
                    )
                ptr_info = state.resolve_ptr_origin(base_val)
                if ptr_info is not None:
                    p_base, p_orig, p_off = ptr_info
                    return state.read_ptr_sub(
                        p_base, p_orig, p_off + s32(op.mem.disp), op.size, signed=signed_sub, idx_val=iv_u, idx_origin=io_u, idx_scale=eff_st, idx_max=mx_u
                    )
    return None


def _resolve_vcall_origin(state: _SymState, val: SymVal, *, allow_arg_or_ret: bool = False) -> SymVal | None:
    """Resolve `val` (possibly via snap) back to its underlying `this_field` / `global` / (`arg` / `call_ret` / `ptr2`) origin."""
    allowed = ("this_field", "global", "arg", "call_ret") if allow_arg_or_ret else ("this_field", "global")
    cur = val
    for _ in range(8):
        if cur.kind in allowed:
            return cur
        if allow_arg_or_ret and cur.kind == "loop_var" and cur.a in state.loop_ptr_origins:
            return state.loop_ptr_origins[cur.a]
        if allow_arg_or_ret and cur.kind == "tmp" and cur.a in state.ptr_loads:
            return state.ptr_loads[cur.a]
        if cur.kind == "snap" and cur.a in state.snap_origins:
            cur = state.snap_origins[cur.a]
            continue
        return None
    return None


def _resolve_indirect_target(
    state: _SymState,
    op: Any,
    writable_ranges: list[tuple[int, int]],
    readable_ranges: list[tuple[int, int]],
) -> tuple[str, Any, int, SymVal | None] | None:
    """Resolve an indirect `call`/`jmp` operand to:
      ('iat', iat_va, 0, None)
      ('vcall_direct', vptr_val, slot_off, origin)
      ('vcall_member', obj_val, slot_off, origin)
    """
    if op.type == X86_OP_MEM and op.size == 4 and op.mem.index == X86_REG_INVALID:
        if op.mem.base == X86_REG_INVALID:
            iat_va = u32(op.mem.disp)
            if (iat_va % 4) == 0 and (
                _is_in_ranges(iat_va, readable_ranges) or _is_in_ranges(iat_va, writable_ranges)
            ):
                return ("iat", iat_va, 0, None)
            return None
        if op.mem.base in REG32_NAME and op.mem.base != X86_REG_ESP:
            disp = s32(op.mem.disp)
            if not (0 <= disp <= MAX_VTABLE_OFFSET and (disp % 4) == 0):
                return None
            base_val = state.regs[REG32_NAME[op.mem.base]]
            if base_val.kind in ("this_field", "global", "snap"):
                origin = _resolve_vcall_origin(state, base_val)
                if origin is not None and is_valid_value_for_emit(base_val):
                    return ("vcall_direct", base_val, disp, origin)
            if base_val.kind == "deref1" and base_val.a in state.deref_table:
                _, orig_base, d1 = state.deref_table[base_val.a]
                if d1 == 0 and is_valid_value_for_emit(orig_base):
                    origin = _resolve_vcall_origin(state, orig_base, allow_arg_or_ret=True)
                    if origin is not None:
                        state.consume_deref(base_val.a)
                        return ("vcall_member", orig_base, disp, origin)
            if base_val.kind == "tmp" and base_val.a in state.vptr_loads:
                orig_base, origin = state.vptr_loads[base_val.a]
                if is_valid_value_for_emit(orig_base):
                    return ("vcall_member", orig_base, disp, origin)
        # Fallback: indirect function-pointer call through memory `[this + off]` / `[esp + off]` / `[ptr + disp]`
        mval = _read_operand_val(state, op, writable_ranges, readable_ranges)
        if mval is not None and is_valid_value_for_emit(mval):
            origin = _resolve_vcall_origin(state, mval, allow_arg_or_ret=True)
            if origin is not None:
                return ("fnptr", mval, 0, origin)
        return None

    if op.type == X86_OP_REG and op.reg in REG32_NAME and op.reg != X86_REG_ESP:
        rv = state.regs[REG32_NAME[op.reg]]
        if rv.kind == "global" and rv.b == 4 and (rv.a % 4) == 0:
            state.globals_read.discard(rv.a)
            return ("iat", rv.a, 0, None)
        if rv.kind == "deref1" and rv.a in state.deref_table:
            _, base_val, disp = state.deref_table[rv.a]
            origin = _resolve_vcall_origin(state, base_val)
            if origin is not None and is_valid_value_for_emit(base_val):
                state.consume_deref(rv.a)
                return ("vcall_direct", base_val, disp, origin)
        if rv.kind == "deref2" and rv.a in state.deref_table:
            _, orig_base, disp = state.deref_table[rv.a]
            origin = _resolve_vcall_origin(state, orig_base, allow_arg_or_ret=True)
            if origin is not None and is_valid_value_for_emit(orig_base):
                state.consume_deref(rv.a)
                return ("vcall_member", orig_base, disp, origin)
        # Fallback: indirect function-pointer call `call reg32` (`this_field`, `arg`, `call_ret`, `ptr_read`)
        if rv.kind in ("deref1", "deref2"):
            rv = state.materialize_val(rv, reg_hint=REG32_NAME[op.reg])
        if is_valid_value_for_emit(rv):
            origin = _resolve_vcall_origin(state, rv, allow_arg_or_ret=True)
            if origin is not None:
                return ("fnptr", rv, 0, origin)
    return None


def _collect_tail_call_args(state: _SymState) -> list[dict[str, Any]] | None:
    """Materialize incoming stack arguments when a tail-call overwrote `[esp+4..]`."""
    if not state.mutated_arg_slots:
        return []
    if any(k[0] > 0 for k in state.stack_sub):
        return None
    pos_slots = [k for k in state.stack if k > 0]
    if not pos_slots or any((k % 4) != 0 or k > 4 * MAX_CALL_ARGS for k in pos_slots):
        return None
    n_tail = max(pos_slots) // 4
    tail_args: list[dict[str, Any]] = []
    for i in range(n_tail):
        av = state.read_stack(4 * (i + 1))
        if av.kind in ("deref1", "deref2"):
            av = state.materialize_val(av)
        if not is_valid_value_for_emit(av):
            return None
        if av.kind in ("this", "this_field"):
            state.used_this = True
        tail_args.append(av.to_dict())
    state.max_arg_index = max(state.max_arg_index, n_tail - 1)
    return tail_args


def _exec_path(
    insns: list[Any],
    addr_to_idx: dict[int, int],
    start_idx: int,
    state: _SymState,
    tstart: int,
    tend: int,
    func_va: int,
    writable_ranges: list[tuple[int, int]],
    readable_ranges: list[tuple[int, int]],
    branch_budget: int,
    nodes_budget: list[int] | None = None,
    *,
    back_edges: dict[int, int] | None = None,
    stop_at_idx: int | None = None,
    in_loop: bool = False,
    loop_depth: int = 0,
    switch_tables: dict[int, tuple[str, list[int], int | None]] | None = None,
    exec_ranges: list[tuple[int, int]] | None = None,
    visited_back_targets: frozenset[int] = frozenset(),
) -> dict[str, Any] | None:
    """Symbolically execute from `start_idx` to termination (`ret` or tail `jmp`)."""
    eff_exec_ranges = exec_ranges if exec_ranges is not None else [(tstart, tend)]
    if nodes_budget is None:
        nodes_budget = [MAX_EXEC_NODES]
    nodes_budget[0] -= 1
    if nodes_budget[0] < 0:
        return None
    if back_edges is None:
        raw_be: dict[int, list[int]] = {}
        for i_bt, ins_bt in enumerate(insns):
            if ins_bt.mnemonic.startswith("j") and len(ins_bt.operands) == 1 and ins_bt.operands[0].type == X86_OP_IMM:
                t_bt = ins_bt.operands[0].imm
                if t_bt in addr_to_idx and addr_to_idx[t_bt] <= i_bt:
                    raw_be.setdefault(addr_to_idx[t_bt], []).append(i_bt)
        back_edges = {hdr: latches[0] for hdr, latches in raw_be.items() if len(latches) == 1}
    idx = start_idx
    steps_budget = MAX_INSNS * 4 + 32
    loop_budget = 40
    tried_headers: set[int] = set()
    while idx < len(insns) and steps_budget > 0:
        steps_budget -= 1
        if (
            loop_depth < 2
            and not visited_back_targets
            and idx in back_edges
            and idx not in tried_headers
            and (stop_at_idx is None or back_edges[idx] < stop_at_idx)
        ):
            tried_headers.add(idx)
            latch_idx = back_edges[idx]
            entry_state = state.clone()
            trial_res = _exec_path(
                insns, addr_to_idx, idx, entry_state.clone(),
                tstart, tend, func_va, writable_ranges, readable_ranges,
                min(branch_budget, 8), nodes_budget,
                back_edges=back_edges, stop_at_idx=latch_idx, in_loop=True, loop_depth=loop_depth + 1,
                exec_ranges=eff_exec_ranges,
            )
            if trial_res is not None:
                # DFS for the first `loop_latch` leaf (along with any top-tested exit condition
                # guarding a `loop_break`/`loop_early_exit` on the path to it).
                def _find_first_latch(
                    node: dict[str, Any], top_exit_conds: list[dict[str, Any]]
                ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
                    nk = node["kind"]
                    if nk == "loop_latch":
                        return (node, top_exit_conds)
                    if nk == "loop_branch":
                        tk = node["taken"]["kind"]
                        fl = node["fall"]["kind"]
                        if tk in ("loop_break", "loop_early_exit"):
                            res = _find_first_latch(node["fall"], top_exit_conds + [node["cond"]])
                            if res[0] is not None:
                                return res
                        if fl in ("loop_break", "loop_early_exit"):
                            neg = negate_cond(SymCond.from_dict(node["cond"])).to_dict()
                            res = _find_first_latch(node["taken"], top_exit_conds + [neg])
                            if res[0] is not None:
                                return res
                        res = _find_first_latch(node["fall"], top_exit_conds)
                        if res[0] is not None:
                            return res
                        return _find_first_latch(node["taken"], top_exit_conds)
                    return (None, [])

                first_latch, top_exit_conds = _find_first_latch(trial_res, [])
                if first_latch is not None:
                    t_state: _SymState = first_latch["end_state"]
                    is_uncond_back = first_latch["back_cond"] is None
                    cand_conds: list[tuple[SymCond, bool]] = []  # (cond, tests_ev_not_cv)
                    if not is_uncond_back:
                        cand_conds.append((SymCond.from_dict(first_latch["back_cond"]), False))
                    else:
                        for ec in top_exit_conds:
                            cand_conds.append((negate_cond(SymCond.from_dict(ec)), True))
                    def _lookup_tmp_def(tid_q: int) -> dict[str, Any] | None:
                        st_q = t_state.tmp_defs.get(tid_q)
                        if st_q is None:
                            st_q = entry_state.tmp_defs.get(tid_q)
                        return st_q

                    def _unwrap_subword_bound(bv: SymVal) -> SymVal:
                        cur_b = bv
                        for _ in range(3):
                            if cur_b.kind != "tmp":
                                break
                            st_u = _lookup_tmp_def(cur_b.a)
                            if st_u is None or st_u.get("op") != "tmp":
                                break
                            bop_u = st_u.get("binop")
                            if bop_u in ("sext8", "sext16"):
                                cur_b = SymVal.from_dict(st_u["lhs"])
                                continue
                            if bop_u == "and":
                                rhs_u = SymVal.from_dict(st_u["rhs"])
                                if rhs_u.kind == "const" and rhs_u.a in (0xFF, 0xFFFF):
                                    cur_b = SymVal.from_dict(st_u["lhs"])
                                    continue
                            break
                        return cur_b

                    def _match_vec_size_bound(bv: SymVal) -> tuple[str, Any] | None:
                        if bv.kind != "tmp":
                            return None
                        sh_st = _lookup_tmp_def(bv.a)
                        if sh_st is None or sh_st.get("op") != "tmp" or sh_st.get("binop") not in ("sar", "shr"):
                            return None
                        sh_rhs = SymVal.from_dict(sh_st["rhs"])
                        if sh_rhs.kind != "const" or not (1 <= sh_rhs.a <= 8):
                            return None
                        sh_lhs = SymVal.from_dict(sh_st["lhs"])
                        if sh_lhs.kind != "tmp":
                            return None
                        sub_st = _lookup_tmp_def(sh_lhs.a)
                        if sub_st is None or sub_st.get("op") != "tmp" or sub_st.get("binop") != "sub":
                            return None
                        end_v = SymVal.from_dict(sub_st["lhs"])
                        beg_v = SymVal.from_dict(sub_st["rhs"])
                        elem_sz = 1 << sh_rhs.a
                        if (
                            end_v.kind in ("this_field", "arg", "global")
                            and beg_v.kind in ("this_field", "arg", "global")
                            and end_v != beg_v
                        ):
                            return ("ptr_range", (beg_v, end_v, elem_sz))
                        if (
                            end_v.kind == "tmp"
                            and beg_v.kind == "tmp"
                            and end_v.a in entry_state.ptr_read_info
                            and beg_v.a in entry_state.ptr_read_info
                        ):
                            orig_beg, d_beg = entry_state.ptr_read_info[beg_v.a]
                            orig_end, d_end = entry_state.ptr_read_info[end_v.a]
                            if orig_beg == orig_end and d_beg != d_end and elem_sz <= 252:
                                return ("ptr2_range", (orig_beg, d_beg, d_end, elem_sz))
                        return None

                    lifted_spec: tuple[str, str, SymVal, dict[str, Any]] | None = None
                    for t_cond, tests_ev in cand_conds:
                        if t_state.sp != entry_state.sp:
                            continue
                        is_const_cond = _eval_const_cond(t_cond) is not None
                        for cand_reg in ("esi", "edi", "ebx", "ebp", "eax", "ecx", "edx"):
                            ev = entry_state.regs[cand_reg]
                            cv = t_state.regs[cand_reg]
                            if ev == cv or not is_valid_value_for_emit(ev) or not is_valid_value_for_emit(cv):
                                continue
                            cmp_v = ev if tests_ev else cv
                            prod_st = None
                            if cv.kind == "tmp":
                                for st_p in reversed(t_state.steps):
                                    if st_p.get("id") == cv.a:
                                        prod_st = st_p
                                        break
                            if prod_st is None:
                                # Handle constant-folded count-up & count-down steps!
                                if ev.kind == "const" and cv.kind == "const":
                                    step_c = s32(cv.a - ev.a)
                                    if 0 <= ev.a <= 16 and step_c in (1, 2, 4, 8, 12, 16, 20, 24, 32, 48, 64):
                                        nk_c, nr_c = t_cond.kind, t_cond.rhs
                                        if t_cond.lhs == cmp_v:
                                            pass
                                        elif t_cond.rhs == cmp_v:
                                            fm_c = {"ne": "ne", "eq": "eq", "ult": "ugt", "ule": "uge", "ugt": "ult", "uge": "ule", "slt": "sgt", "sle": "sge", "sgt": "slt", "sge": "sle"}
                                            nk_c = fm_c.get(t_cond.kind, "")
                                            nr_c = t_cond.lhs
                                        else:
                                            nk_c = ""
                                        if nk_c in ("ult", "ule", "slt", "sle", "ne") and nr_c is not None:
                                            nr_u = _unwrap_subword_bound(nr_c)
                                            if nr_u.kind in ("this_field", "arg", "global"):
                                                lifted_spec = (cand_reg, "counted", ev, {"stride": step_c, "bound": nr_u, "dir": "up"})
                                                break
                                            if nr_c.kind == "const" and ev.a < nr_c.a and 4 < ((nr_c.a - ev.a) // step_c) <= 64:
                                                lifted_spec = (cand_reg, "counted", ev, {"stride": step_c, "bound": nr_c, "dir": "up"})
                                                break
                                            vec_b_c = _match_vec_size_bound(nr_c)
                                            if vec_b_c is not None and step_c == 1:
                                                vb_kind, vb_data = vec_b_c
                                                if vb_kind == "ptr_range":
                                                    beg_v, end_v, elem_sz = vb_data
                                                    lifted_spec = (cand_reg, "ptr_range", ev, {"stride": elem_sz, "bound": end_v, "ptr_origin": beg_v})
                                                else:
                                                    orig_beg, d_beg, d_end, elem_sz = vb_data
                                                    lifted_spec = (
                                                        cand_reg,
                                                        "ptr2_range",
                                                        ev,
                                                        {
                                                            "stride": elem_sz,
                                                            "ptr_origin": SymVal("ptr2", orig_beg.a, d_beg, orig_beg.kind),
                                                            "aux_origin": orig_beg,
                                                            "beg_disp": d_beg,
                                                            "end_disp": d_end,
                                                        },
                                                    )
                                                break
                                            # Bound loaded from aux pointer (`p->count`):
                                            if nr_u.kind == "tmp":
                                                s_b = _lookup_tmp_def(nr_u.a)
                                                if s_b is not None and s_b.get("op") == "ptr_read" and s_b.get("idx") is None:
                                                    bo = s_b["origin"]
                                                    if bo["kind"] in ("this_field", "arg", "global", "call_ret"):
                                                        lifted_spec = (cand_reg, "counted", ev, {"stride": step_c, "bound": SymVal("aux_field", int(s_b["disp"]), 4, bo["kind"]), "ptr_origin": SymVal.from_dict(bo), "dir": "up"})
                                                if lifted_spec is not None:
                                                    break
                                    elif 4 < ev.a <= 64 and step_c == -1:
                                        if (
                                            (t_cond.kind == "is_nonzero" and t_cond.lhs == cmp_v)
                                            or (t_cond.kind in ("ne", "sgt", "sge") and t_cond.lhs == cmp_v and t_cond.rhs is not None and t_cond.rhs.kind == "const" and 0 <= t_cond.rhs.a < ev.a)
                                            or (t_cond.kind == "bit_zero" and t_cond.lhs == cmp_v and t_cond.mask == 0x80000000)
                                        ):
                                            lifted_spec = (cand_reg, "counted", ev, {"stride": 1, "bound": ev, "dir": "down"})
                                            break
                                continue
                            if is_const_cond:
                                continue
                            # Pattern 1: Linked-list chase `r = *(r + next_off); while (r != 0)` or sentinel `while (r != this + s_off | const_va | arg)`
                            if prod_st["op"] == "ptr_read" and prod_st.get("idx") is None and SymVal.from_dict(prod_st["base"]) == ev:
                                sent_off: int | None = None
                                sent_const: int | None = None
                                sent_arg: int | None = None
                                is_ll_cond = False
                                if t_cond.kind == "is_nonzero" and t_cond.lhs == cmp_v:
                                    is_ll_cond = True
                                elif t_cond.kind == "ne" and (t_cond.lhs == cmp_v or t_cond.rhs == cmp_v):
                                    other_v = t_cond.rhs if t_cond.lhs == cmp_v else t_cond.lhs
                                    if other_v is not None:
                                        if other_v.kind == "this":
                                            is_ll_cond = True
                                            sent_off = other_v.a
                                        elif other_v.kind == "const" and other_v.a != 0 and (
                                            _is_in_ranges(other_v.a, readable_ranges) or _is_in_ranges(other_v.a, writable_ranges)
                                        ):
                                            is_ll_cond = True
                                            sent_const = other_v.a
                                        elif other_v.kind == "arg" and 0 <= other_v.a < MAX_FUNC_ARGS:
                                            is_ll_cond = True
                                            sent_arg = other_v.a
                                if is_ll_cond:
                                    p_info = entry_state.resolve_ptr_origin(ev)
                                    if p_info is not None and p_info[2] == 0 and p_info[1].kind in ("this_field", "global", "arg", "call_ret"):
                                        next_off = int(prod_st["disp"])
                                        if MIN_AUX_OFFSET <= next_off <= MAX_AUX_OFFSET:
                                            if sent_off is None and sent_const is None and sent_arg is None:
                                                lifted_spec = (cand_reg, "linked_list", ev, {"next_off": next_off, "ptr_origin": p_info[1]})
                                                break
                                            if sent_off is not None and p_info[1].kind == "this_field" and 0 <= sent_off <= MAX_MUT_OFFSET:
                                                lifted_spec = (
                                                    cand_reg, "linked_list", ev,
                                                    {"next_off": next_off, "ptr_origin": p_info[1], "sentinel_off": sent_off},
                                                )
                                                break
                                            if sent_const is not None:
                                                lifted_spec = (
                                                    cand_reg, "linked_list", ev,
                                                    {"next_off": next_off, "ptr_origin": p_info[1], "sentinel_const": sent_const},
                                                )
                                                break
                                            if sent_arg is not None and not (p_info[1].kind == "arg" and p_info[1].a == sent_arg):
                                                lifted_spec = (
                                                    cand_reg, "linked_list", ev,
                                                    {"next_off": next_off, "ptr_origin": p_info[1], "sentinel_arg": sent_arg},
                                                )
                                                break
                                    elif sent_off is None and sent_const is None and sent_arg is None and p_info is not None and p_info[2] == 0 and p_info[1].kind == "ptr2":
                                        next_off = int(prod_st["disp"])
                                        if MIN_AUX2_OFFSET <= next_off <= MAX_AUX2_OFFSET:
                                            lifted_spec = (cand_reg, "linked_list", ev, {"next_off": next_off, "ptr_origin": p_info[1]})
                                            break
                            # Pattern 2 & 3: Additive/subtractive step `r = r +/- k`
                            if prod_st["op"] == "tmp" and prod_st["binop"] in ("add", "sub"):
                                plhs = SymVal.from_dict(prod_st["lhs"])
                                prhs = SymVal.from_dict(prod_st["rhs"])
                                if plhs == ev and prhs.kind == "const":
                                    step = s32(prhs.a) if prod_st["binop"] == "add" else -s32(prhs.a)
                                    norm_kind = t_cond.kind
                                    norm_rhs = t_cond.rhs
                                    if t_cond.lhs == cmp_v:
                                        pass
                                    elif t_cond.rhs == cmp_v:
                                        flip_map = {
                                            "ne": "ne", "eq": "eq",
                                            "ult": "ugt", "ule": "uge", "ugt": "ult", "uge": "ule",
                                            "slt": "sgt", "sle": "sge", "sgt": "slt", "sge": "sle",
                                        }
                                        if t_cond.kind in flip_map:
                                            norm_kind = flip_map[t_cond.kind]
                                            norm_rhs = t_cond.lhs
                                        else:
                                            norm_kind = ""
                                    else:
                                        norm_kind = ""

                                    def _match_vec_size_bound(bv: SymVal) -> tuple[SymVal, SymVal, int] | None:
                                        if bv.kind != "tmp":
                                            return None
                                        sh_st = None
                                        for s_k in reversed(entry_state.steps):
                                            if s_k.get("id") == bv.a:
                                                sh_st = s_k
                                                break
                                        if sh_st is None or sh_st.get("op") != "tmp" or sh_st.get("binop") not in ("sar", "shr"):
                                            return None
                                        sh_rhs = SymVal.from_dict(sh_st["rhs"])
                                        if sh_rhs.kind != "const" or not (1 <= sh_rhs.a <= 8):
                                            return None
                                        sh_lhs = SymVal.from_dict(sh_st["lhs"])
                                        if sh_lhs.kind != "tmp":
                                            return None
                                        sub_st = None
                                        for s_k in reversed(entry_state.steps):
                                            if s_k.get("id") == sh_lhs.a:
                                                sub_st = s_k
                                                break
                                        if sub_st is None or sub_st.get("op") != "tmp" or sub_st.get("binop") != "sub":
                                            return None
                                        end_v = SymVal.from_dict(sub_st["lhs"])
                                        beg_v = SymVal.from_dict(sub_st["rhs"])
                                        if (
                                            end_v.kind in ("this_field", "arg", "global")
                                            and beg_v.kind in ("this_field", "arg", "global")
                                            and end_v != beg_v
                                        ):
                                            return (beg_v, end_v, 1 << sh_rhs.a)
                                        return None

                                    if (
                                        (4 <= step <= 512 and (step % 4) == 0)
                                        and ev.kind in ("this_field", "arg", "global", "call_ret")
                                        and norm_kind in ("ne", "ult", "ule", "slt", "sle")
                                        and norm_rhs is not None
                                        and norm_rhs.kind in ("this_field", "arg", "global")
                                        and norm_rhs != ev
                                    ):
                                        lifted_spec = (cand_reg, "ptr_range", ev, {"stride": step, "bound": norm_rhs, "ptr_origin": ev})
                                        break
                                    # Level-2 pointer range loop (`for (p = v->begin; p != v->end; p += stride)`):
                                    if (
                                        (4 <= step <= 252 and (step % 4) == 0)
                                        and ev.kind == "tmp"
                                        and ev.a in entry_state.ptr_read_info
                                        and norm_kind in ("ne", "ult", "ule", "slt", "sle")
                                        and norm_rhs is not None
                                        and norm_rhs.kind == "tmp"
                                        and norm_rhs.a in entry_state.ptr_read_info
                                    ):
                                        orig_beg, d_beg = entry_state.ptr_read_info[ev.a]
                                        orig_end, d_end = entry_state.ptr_read_info[norm_rhs.a]
                                        if orig_beg == orig_end and d_beg != d_end:
                                            lifted_spec = (
                                                cand_reg,
                                                "ptr2_range",
                                                ev,
                                                {
                                                    "stride": step,
                                                    "ptr_origin": SymVal("ptr2", orig_beg.a, d_beg, orig_beg.kind),
                                                    "aux_origin": orig_beg,
                                                    "beg_disp": d_beg,
                                                    "end_disp": d_end,
                                                },
                                            )
                                            break
                                    if (
                                        (-512 <= step <= -4 and (step % 4) == 0)
                                        and ev.kind in ("this_field", "arg", "global")
                                        and norm_kind in ("ne", "ugt", "uge", "sgt", "sge")
                                        and norm_rhs is not None
                                        and norm_rhs.kind in ("this_field", "arg", "global")
                                        and norm_rhs != ev
                                    ):
                                        lifted_spec = (cand_reg, "ptr_range", ev, {"stride": -step, "bound": ev, "ptr_origin": norm_rhs})
                                        break
                                    if (
                                        (4 <= step <= 256 and (step % 4) == 0)
                                        and ev.kind == "this"
                                        and norm_kind in ("ne", "ult", "ule", "slt", "sle")
                                        and norm_rhs is not None
                                        and norm_rhs.kind == "this"
                                        and norm_rhs.a > ev.a
                                        and ((norm_rhs.a - ev.a) % step) == 0
                                        and 2 <= ((norm_rhs.a - ev.a) // step) <= 64
                                    ):
                                        lifted_spec = (
                                            cand_reg,
                                            "counted",
                                            ev,
                                            {"stride": step, "bound": SymVal("const", (norm_rhs.a - ev.a) // step), "ptr_origin": SymVal("this_idx", 0), "dir": "up"},
                                        )
                                        break
                                    if (
                                        step in (1, 2, 4, 8, 12, 16, 20, 24, 32, 48, 64)
                                        and ev.kind == "const"
                                        and 0 <= ev.a <= 16
                                        and norm_kind in ("ult", "ule", "slt", "sle", "ne")
                                        and norm_rhs is not None
                                    ):
                                        nr_u2 = _unwrap_subword_bound(norm_rhs)
                                        if nr_u2.kind in ("this_field", "arg", "global"):
                                            lifted_spec = (cand_reg, "counted", ev, {"stride": step, "bound": nr_u2, "dir": "up"})
                                            break
                                        if norm_rhs.kind == "const" and ev.a < norm_rhs.a and 4 < ((norm_rhs.a - ev.a) // step) <= 64:
                                            lifted_spec = (cand_reg, "counted", ev, {"stride": step, "bound": norm_rhs, "dir": "up"})
                                            break
                                        vec_b = _match_vec_size_bound(norm_rhs)
                                        if vec_b is not None and step == 1:
                                            vb_kind, vb_data = vec_b
                                            if vb_kind == "ptr_range":
                                                beg_v, end_v, elem_sz = vb_data
                                                lifted_spec = (cand_reg, "ptr_range", ev, {"stride": elem_sz, "bound": end_v, "ptr_origin": beg_v})
                                            else:
                                                orig_beg, d_beg, d_end, elem_sz = vb_data
                                                lifted_spec = (
                                                    cand_reg,
                                                    "ptr2_range",
                                                    ev,
                                                    {
                                                        "stride": elem_sz,
                                                        "ptr_origin": SymVal("ptr2", orig_beg.a, d_beg, orig_beg.kind),
                                                        "aux_origin": orig_beg,
                                                        "beg_disp": d_beg,
                                                        "end_disp": d_end,
                                                    },
                                                )
                                            break
                                        if nr_u2.kind == "tmp":
                                            s_b = _lookup_tmp_def(nr_u2.a)
                                            if s_b is not None and s_b.get("op") == "ptr_read" and s_b.get("idx") is None:
                                                bo = s_b["origin"]
                                                if bo["kind"] in ("this_field", "arg", "global", "call_ret"):
                                                    lifted_spec = (cand_reg, "counted", ev, {"stride": step, "bound": SymVal("aux_field", int(s_b["disp"]), 4, bo["kind"]), "ptr_origin": SymVal.from_dict(bo), "dir": "up"})
                                            if lifted_spec is not None:
                                                break
                                    if (
                                        step == -1
                                        and ev.kind in ("this_field", "arg", "global")
                                        and (
                                            (norm_kind == "is_nonzero")
                                            or (norm_kind in ("ne", "sgt", "sge") and norm_rhs == SymVal("const", 0))
                                            or (t_cond.kind == "bit_zero" and t_cond.lhs == cmp_v and t_cond.mask == 0x80000000)
                                        )
                                    ):
                                        lifted_spec = (cand_reg, "counted", ev, {"stride": 1, "bound": ev, "dir": "down"})
                                        break
                                    if (
                                        step == -1
                                        and ev.kind == "tmp"
                                        and (
                                            (norm_kind == "is_nonzero")
                                            or (norm_kind in ("ne", "sgt", "sge") and norm_rhs == SymVal("const", 0))
                                            or (t_cond.kind == "bit_zero" and t_cond.lhs == cmp_v and t_cond.mask == 0x80000000)
                                        )
                                    ):
                                        s_k = _lookup_tmp_def(ev.a)
                                        if s_k is not None and s_k.get("op") == "tmp" and s_k.get("binop") in ("sub", "add"):
                                            sl = SymVal.from_dict(s_k["lhs"])
                                            sr = SymVal.from_dict(s_k["rhs"])
                                            d_init = -s32(sr.a) if s_k["binop"] == "sub" else s32(sr.a)
                                            if sr.kind == "const" and d_init == -1 and sl.kind in ("this_field", "arg", "global"):
                                                lifted_spec = (cand_reg, "counted", ev, {"stride": 1, "bound": sl, "dir": "down"})
                                        elif s_k is not None and s_k.get("op") == "ptr_read" and s_k.get("idx") is None:
                                            bo = s_k["origin"]
                                            if bo["kind"] in ("this_field", "arg", "global", "call_ret"):
                                                lifted_spec = (cand_reg, "counted", ev, {"stride": 1, "bound": SymVal("aux_field", int(s_k["disp"]), 4, bo["kind"]), "ptr_origin": SymVal.from_dict(bo), "dir": "down"})
                                        if lifted_spec is not None:
                                            break
                        if lifted_spec is not None:
                            break
                    if lifted_spec is not None:
                            ind_reg, lp_kind, init_val, lp_meta = lifted_spec
                            loop_id = entry_state.next_loop_id
                            loop_var = SymVal("loop_var", loop_id)
                            lstate = entry_state.clone()
                            lstate.steps = []
                            lstate.next_loop_id = loop_id + 1
                            lstate.regs[ind_reg] = loop_var
                            extra_ind_regs: list[tuple[str, int, SymVal]] = []
                            for r_mod in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"):
                                if r_mod == ind_reg or t_state.regs[r_mod] == entry_state.regs[r_mod]:
                                    continue
                                ev2 = entry_state.regs[r_mod]
                                cv2 = t_state.regs[r_mod]
                                is_sec_ind = False
                                sec_step: int | None = None
                                if is_valid_value_for_emit(ev2) and is_valid_value_for_emit(cv2) and ev2.kind != "const":
                                    if cv2.kind == "tmp":
                                        for st_p2 in reversed(t_state.steps):
                                            if st_p2.get("id") == cv2.a:
                                                if st_p2.get("op") == "tmp" and st_p2.get("binop") in ("add", "sub"):
                                                    if SymVal.from_dict(st_p2["lhs"]) == ev2:
                                                        is_sec_ind = True
                                                        sr2 = SymVal.from_dict(st_p2["rhs"])
                                                        if sr2.kind == "const":
                                                            sec_step = s32(sr2.a) if st_p2["binop"] == "add" else -s32(sr2.a)
                                                break
                                if is_sec_ind and len(extra_ind_regs) < 2:
                                    lid2 = lstate.next_loop_id
                                    lstate.next_loop_id += 1
                                    lstate.regs[r_mod] = SymVal("loop_var", lid2)
                                    extra_ind_regs.append((r_mod, lid2, ev2))
                                    if ev2.kind in ("this_field", "arg", "global"):
                                        p2_info = entry_state.resolve_ptr_origin(ev2)
                                        if p2_info is not None and p2_info[2] == 0:
                                            lstate.loop_ptr_origins[lid2] = p2_info[1]
                                            if sec_step is not None and sec_step > 0 and (sec_step % 4) == 0 and sec_step <= 256:
                                                lp_meta.setdefault("extra_ptr_strides", []).append(sec_step)
                                else:
                                    lstate.regs[r_mod] = VAL_UNKNOWN
                                    lstate.reg8_lo.pop(r_mod, None)
                                    lstate.reg16_lo.pop(r_mod, None)
                            for sk in set(lstate.stack.keys()) | set(t_state.stack.keys()):
                                if t_state.stack.get(sk) != entry_state.stack.get(sk):
                                    lstate.stack[sk] = VAL_UNKNOWN
                                    lstate.dirty_stack_slots.add(sk)
                            for ssk in set(lstate.stack_sub.keys()) | set(t_state.stack_sub.keys()):
                                if t_state.stack_sub.get(ssk) != entry_state.stack_sub.get(ssk):
                                    lstate.stack_sub.pop(ssk, None)
                            for tk in set(lstate.this_mem.keys()) | set(t_state.this_mem.keys()):
                                if t_state.this_mem.get(tk) != entry_state.this_mem.get(tk):
                                    lstate.this_mem.pop(tk, None)
                            for gk in set(lstate.global_mem.keys()) | set(t_state.global_mem.keys()):
                                if t_state.global_mem.get(gk) != entry_state.global_mem.get(gk):
                                    lstate.global_mem.pop(gk, None)
                            if lp_kind in ("linked_list", "ptr_range", "ptr2_range") and "ptr_origin" in lp_meta and init_val.kind != "const":
                                lstate.loop_ptr_origins[loop_id] = lp_meta["ptr_origin"]
                            elif lp_kind == "counted" and lp_meta.get("ptr_origin") == SymVal("this_idx", 0):
                                lstate.loop_ptr_origins[loop_id] = SymVal("this_idx", 0)
                            body_res = _exec_path(
                                insns, addr_to_idx, idx, lstate,
                                tstart, tend, func_va, writable_ranges, readable_ranges,
                                min(branch_budget, 8), nodes_budget,
                                back_edges=back_edges, stop_at_idx=latch_idx, in_loop=True, loop_depth=loop_depth + 1,
                                exec_ranges=eff_exec_ranges,
                            )
                            if body_res is not None:
                                latch_states: list[_SymState] = []
                                break_states: list[_SymState] = []
                                early_exits: list[dict[str, Any]] = []
                                ind_reg_set = {ind_reg} | {r2 for r2, _, _ in extra_ind_regs}

                                def _finalize_loop_body(node: dict[str, Any]) -> dict[str, Any] | None:
                                    nk = node["kind"]
                                    if nk == "loop_latch":
                                        es: _SymState = node["end_state"]
                                        if es.sp != entry_state.sp or es.unconsumed_derefs:
                                            return None
                                        nv = es.regs[ind_reg]
                                        if not is_valid_value_for_emit(nv) or nv == loop_var or nv.kind == "const":
                                            return None
                                        extra_nv: list[list[Any]] = []
                                        for r2, lid2, _ in extra_ind_regs:
                                            nv2 = es.regs[r2]
                                            if not is_valid_value_for_emit(nv2):
                                                return None
                                            extra_nv.append([lid2, nv2.to_dict()])
                                        for r_cs in CALLEE_SAVED_REGS:
                                            if r_cs not in ind_reg_set and es.regs[r_cs] != entry_state.regs[r_cs]:
                                                if entry_state.regs[r_cs] != SymVal("saved", s=r_cs):
                                                    return None
                                        latch_states.append(es)
                                        latch_d: dict[str, Any] = {
                                            "kind": "loop_latch",
                                            "steps": node["steps"],
                                            "next_val": nv.to_dict(),
                                            "back_cond": node["back_cond"],
                                        }
                                        if extra_nv:
                                            latch_d["extra_next_vals"] = extra_nv
                                        return latch_d
                                    if nk == "loop_break":
                                        es = node["end_state"]
                                        if es.sp != entry_state.sp or es.unconsumed_derefs:
                                            return None
                                        for r_cs in CALLEE_SAVED_REGS:
                                            if r_cs not in ind_reg_set and es.regs[r_cs] != entry_state.regs[r_cs]:
                                                if entry_state.regs[r_cs] != SymVal("saved", s=r_cs):
                                                    return None
                                        break_states.append(es)
                                        return {
                                            "kind": "loop_break",
                                            "steps": node["steps"],
                                        }
                                    if nk == "loop_early_exit":
                                        eir = node["ir"]
                                        early_exits.append(eir)
                                        return {
                                            "kind": "loop_early_exit",
                                            "steps": node.get("steps", []),
                                            "ir": _ir_to_jsonable(eir),
                                        }
                                    if nk == "loop_branch":
                                        tk = _finalize_loop_body(node["taken"])
                                        fl = _finalize_loop_body(node["fall"])
                                        if tk is None or fl is None:
                                            return None
                                        return {
                                            "kind": "loop_branch",
                                            "prefix_steps": node["prefix_steps"],
                                            "cond": node["cond"],
                                            "taken": tk,
                                            "fall": fl,
                                        }
                                    return None

                                clean_body = _finalize_loop_body(body_res)
                                if clean_body is not None and latch_states:
                                    # If unconditional back-edge (`back_cond is None`), require at least one break/early_exit so loop terminates
                                    if is_uncond_back and not (break_states or early_exits):
                                        clean_body = None
                                if clean_body is not None and latch_states:
                                    if lp_kind == "linked_list":
                                        all_noffs: set[int] = {int(lp_meta["next_off"])}
                                        ll_valid = True
                                        for es in latch_states:
                                            nv_l = es.regs[ind_reg]
                                            if nv_l.kind == "tmp":
                                                found_pr = False
                                                for st_p in reversed(es.steps):
                                                    if st_p.get("id") == nv_l.a and st_p.get("op") == "ptr_read" and st_p.get("idx") is None:
                                                        all_noffs.add(int(st_p["disp"]))
                                                        found_pr = True
                                                        break
                                                if not found_pr:
                                                    ll_valid = False
                                                    break
                                        if not ll_valid:
                                            continue
                                        lp_meta["next_offs"] = sorted(all_noffs)
                                    exit_states = latch_states + break_states
                                    meta_json: dict[str, Any] = {}
                                    for mk, mv in lp_meta.items():
                                        meta_json[mk] = mv.to_dict() if isinstance(mv, SymVal) else mv
                                    loop_step = {
                                        "op": "loop_do_while",
                                        "loop_id": loop_id,
                                        "loop_kind": lp_kind,
                                        "init_val": init_val.to_dict(),
                                        "body": clean_body,
                                        "meta": meta_json,
                                    }
                                    if extra_ind_regs:
                                        loop_step["extra_vars"] = [[lid2, ev2.to_dict()] for _, lid2, ev2 in extra_ind_regs]
                                    post = entry_state.clone()
                                    post.steps.append(loop_step)
                                    post.next_loop_id = lstate.next_loop_id
                                    post.next_tmp_id = max(es.next_tmp_id for es in exit_states)
                                    post.next_snap_id = max(es.next_snap_id for es in exit_states)
                                    post.call_count = max(
                                        [es.call_count for es in exit_states]
                                        + [int(ee["call_count"]) for ee in early_exits]
                                    )
                                    post.max_arg_index = max(
                                        [post.max_arg_index]
                                        + [es.max_arg_index for es in exit_states]
                                        + [int(ee["max_arg_index"]) for ee in early_exits]
                                    )
                                    post.used_this = post.used_this or any(es.used_this for es in exit_states) or any(ee["used_this"] for ee in early_exits)
                                    post.mutates_this = post.mutates_this or any(es.mutates_this for es in exit_states) or any(ee["mutates_this"] for ee in early_exits)
                                    post.has_xadd = post.has_xadd or any(es.has_xadd for es in exit_states) or any(ee["has_xadd"] for ee in early_exits)
                                    post.has_sse_float = post.has_sse_float or any(es.has_sse_float for es in exit_states) or any(ee["has_sse_float"] for ee in early_exits)
                                    post.has_seh = post.has_seh or any(es.has_seh for es in exit_states) or any(ee["has_seh"] for ee in early_exits)
                                    post.has_structured_loop = True
                                    for es in exit_states:
                                        post.globals_read |= es.globals_read
                                    for ee in early_exits:
                                        post.globals_read |= set(ee.get("globals_read", ()))
                                    post.regs[ind_reg] = loop_var
                                    for r2, lid2, _ in extra_ind_regs:
                                        post.regs[r2] = SymVal("loop_var", lid2)
                                    for r_scr in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"):
                                        if r_scr not in ind_reg_set and any(es.regs[r_scr] != entry_state.regs[r_scr] for es in exit_states):
                                            post.regs[r_scr] = VAL_UNKNOWN
                                            post.reg8_lo.pop(r_scr, None)
                                            post.reg16_lo.pop(r_scr, None)
                                            if r_scr == "eax":
                                                post.eax_width = 0
                                    for sk in set(post.stack.keys()) | set().union(*(es.stack.keys() for es in exit_states)):
                                        if any(es.stack.get(sk) != entry_state.stack.get(sk) for es in exit_states):
                                            post.stack[sk] = VAL_UNKNOWN
                                            post.dirty_stack_slots.add(sk)
                                    for ssk in set(post.stack_sub.keys()) | set().union(*(es.stack_sub.keys() for es in exit_states)):
                                        if any(es.stack_sub.get(ssk) != entry_state.stack_sub.get(ssk) for es in exit_states):
                                            post.stack_sub.pop(ssk, None)
                                    for tk in set(post.this_mem.keys()) | set().union(*(es.this_mem.keys() for es in exit_states)):
                                        if any(es.this_mem.get(tk) != entry_state.this_mem.get(tk) for es in exit_states):
                                            post.this_mem.pop(tk, None)
                                    for gk in set(post.global_mem.keys()) | set().union(*(es.global_mem.keys() for es in exit_states)):
                                        if any(es.global_mem.get(gk) != entry_state.global_mem.get(gk) for es in exit_states):
                                            post.global_mem.pop(gk, None)
                                    for xk in set(post.xmm.keys()) | set().union(*(es.xmm.keys() for es in exit_states)):
                                        if any(es.xmm.get(xk) != entry_state.xmm.get(xk) for es in exit_states):
                                            post.xmm.pop(xk, None)
                                    for xvk in set(post.xmm_vec.keys()) | set().union(*(es.xmm_vec.keys() for es in exit_states)):
                                        if any(es.xmm_vec.get(xvk) != entry_state.xmm_vec.get(xvk) for es in exit_states):
                                            post.xmm_vec.pop(xvk, None)
                                    post.flags = None
                                    post.flags_res = None
                                    post.cf_cond = None
                                    post.of_cond = None
                                    state = post
                                    idx = latch_idx + 1
                                    continue
        ins = insns[idx]
        mnem = ins.mnemonic
        ops = ins.operands
        if switch_tables and any(sp_va == ins.address for _, _, sp_va in switch_tables.values()):
            idx += 1
            continue

        # --- Terminator: ret / retn ---
        if mnem in ("ret", "retn"):
            if stop_at_idx is not None:
                return None
            ret_imm = 0
            if len(ops) == 1 and ops[0].type == X86_OP_IMM:
                ret_imm = ops[0].imm
            if state.regs["eax"].kind in ("deref1", "deref2"):
                state.materialize_val(state.regs["eax"], reg_hint="eax")
            if state.unconsumed_derefs:
                for did in list(state.unconsumed_derefs):
                    dk, _, _ = state.deref_table[did]
                    if dk == "deref1":
                        state.materialize_val(SymVal(dk, did))
            if (
                state.sp != 0
                or len(state.fpu_stack) > 1
                or (len(state.fpu_stack) == 1 and not isinstance(state.fpu_stack[0], SymVal))
                or state.unconsumed_derefs
                or state.fs0 != SymVal("const", 0)
            ):
                return None
            for r in CALLEE_SAVED_REGS:
                if state.regs[r] != SymVal("saved", s=r):
                    return None
            ret_val = state.regs["eax"] if state.eax_width == 32 and is_valid_value_for_emit(state.regs["eax"]) else None
            return {
                "kind": "leaf_end",
                "steps": state.steps,
                "ret_val": ret_val,
                "ret_cleanup": 4 + ret_imm,
                "used_this": state.used_this,
                "mutates_this": state.mutates_this,
                "has_xadd": state.has_xadd,
                "has_sse_float": state.has_sse_float,
                "has_seh": state.has_seh,
                "unrolled_loops": state.unrolled_loops,
                "has_structured_loop": state.has_structured_loop,
                "has_switch": state.has_switch,
                "max_arg_index": max(state.max_arg_index, (ret_imm // 4) - 1),
                "call_count": state.call_count,
                "globals_read": sorted(state.globals_read),
                "null_branch_args": sorted(state.null_branch_args) if state.in_null_branch else [],
            }

        # --- Unconditional jump ---
        if mnem == "jmp":
            if len(ops) != 1:
                return None
            if ops[0].type != X86_OP_IMM and switch_tables and ins.address in switch_tables:
                if stop_at_idx is not None:
                    return None
                idx_rname, sw_targets, _ = switch_tables[ins.address]
                idx_val = state.regs[idx_rname]
                if idx_val.kind in ("deref1", "deref2"):
                    idx_val = state.materialize_val(idx_val, reg_hint=idx_rname)
                if idx_val.kind == "const":
                    if 0 <= idx_val.a < len(sw_targets) and sw_targets[idx_val.a] in addr_to_idx:
                        idx = addr_to_idx[sw_targets[idx_val.a]]
                        continue
                    return None
                if not is_valid_value_for_emit(idx_val) or branch_budget <= 0:
                    return None
                if any(t not in addr_to_idx or addr_to_idx[t] <= idx for t in sw_targets):
                    return None
                if idx_val.kind in ("this", "this_field"):
                    state.used_this = True
                prefix_steps = list(state.steps)
                case_irs: dict[int, dict[str, Any]] = {}
                for u_va in dict.fromkeys(sw_targets):
                    c_st = state.clone()
                    c_st.steps = []
                    c_st.has_switch = True
                    c_ir = _exec_path(
                        insns, addr_to_idx, addr_to_idx[u_va], c_st,
                        tstart, tend, func_va, writable_ranges, readable_ranges,
                        max(branch_budget - 1, 2), nodes_budget,
                        back_edges=back_edges, stop_at_idx=None, in_loop=False, loop_depth=0,
                        switch_tables=switch_tables,
                        exec_ranges=eff_exec_ranges,
                    )
                    if c_ir is None:
                        return None
                    case_irs[u_va] = c_ir
                ref_cleanup = case_irs[sw_targets[0]]["ret_cleanup"]
                if any(c_ir["ret_cleanup"] != ref_cleanup for c_ir in case_irs.values()):
                    return None
                cur_node = case_irs[sw_targets[-1]]
                for k_c in range(len(sw_targets) - 2, -1, -1):
                    tk_ir = case_irs[sw_targets[k_c]]
                    c_cond = SymCond("eq", idx_val, 0, SymVal("const", k_c))
                    cur_node = {
                        "kind": "branch_end",
                        "prefix_steps": prefix_steps if k_c == 0 else [],
                        "cond": c_cond.to_dict(),
                        "taken": tk_ir,
                        "fall": cur_node,
                        "ret_cleanup": ref_cleanup,
                        "used_this": tk_ir["used_this"] or cur_node["used_this"],
                        "mutates_this": tk_ir["mutates_this"] or cur_node["mutates_this"],
                        "has_xadd": tk_ir.get("has_xadd", False) or cur_node.get("has_xadd", False),
                        "has_sse_float": tk_ir.get("has_sse_float", False) or cur_node.get("has_sse_float", False),
                        "has_seh": tk_ir.get("has_seh", False) or cur_node.get("has_seh", False),
                        "unrolled_loops": max(tk_ir.get("unrolled_loops", 0), cur_node.get("unrolled_loops", 0)),
                        "has_structured_loop": tk_ir.get("has_structured_loop", False) or cur_node.get("has_structured_loop", False),
                        "has_switch": True,
                        "max_arg_index": max(tk_ir["max_arg_index"], cur_node["max_arg_index"]),
                        "call_count": max(tk_ir["call_count"], cur_node["call_count"]),
                        "globals_read": sorted(set(tk_ir["globals_read"]) | set(cur_node["globals_read"])),
                    }
                return cur_node
            if ops[0].type == X86_OP_IMM:
                tgt = ops[0].imm
                if tgt in addr_to_idx:
                    tgt_idx = addr_to_idx[tgt]
                    if stop_at_idx is not None:
                        if idx == stop_at_idx and tgt_idx <= idx:
                            return {
                                "kind": "loop_latch",
                                "steps": state.steps,
                                "back_cond": None,
                                "end_state": state,
                            }
                        if tgt_idx == stop_at_idx + 1:
                            return {
                                "kind": "loop_break",
                                "steps": state.steps,
                                "end_state": state,
                            }
                        if tgt_idx > stop_at_idx + 1:
                            early_st = state.clone()
                            early_st.steps = []
                            early_ir = _exec_path(
                                insns, addr_to_idx, tgt_idx, early_st,
                                tstart, tend, func_va, writable_ranges, readable_ranges,
                                branch_budget, nodes_budget,
                                back_edges=back_edges, stop_at_idx=None, in_loop=False,
                                exec_ranges=eff_exec_ranges,
                            )
                            if early_ir is None:
                                return None
                            return {
                                "kind": "loop_early_exit",
                                "steps": state.steps,
                                "ir": early_ir,
                            }
                    if tgt_idx > idx:
                        idx = tgt_idx
                        continue
                    if loop_budget > 0:
                        loop_budget -= 1
                        state.unrolled_loops += 1
                        idx = tgt_idx
                        continue
                    return None
                # External direct tail-call!
                if not _is_in_ranges(tgt, eff_exec_ranges) or tgt == func_va:
                    return None
                if state.regs["ecx"].kind in ("deref1", "deref2"):
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                if state.sp != 0 or state.fpu_stack or state.unconsumed_derefs or state.fs0 != SymVal("const", 0):
                    return None
                for r in CALLEE_SAVED_REGS:
                    if state.regs[r] != SymVal("saved", s=r):
                        return None
                if state.call_count >= MAX_CALLS:
                    return None
                tail_args = _collect_tail_call_args(state)
                if tail_args is None:
                    return None
                this_val = state.regs["ecx"]
                if not is_valid_value_for_emit(this_val):
                    return None
                if this_val.kind in ("this", "this_field"):
                    state.used_this = True
                call_step: dict[str, Any] = {
                    "op": "call",
                    "call_kind": "direct",
                    "callee_va": tgt,
                    "this_val": this_val.to_dict(),
                    "args": tail_args,
                    "stdcall_bytes": 0,
                    "is_tail": True,
                    "call_idx": state.call_count,
                }
            else:
                # Indirect tail-call (IAT or vcall)!
                if state.sp != 0 or state.fpu_stack or state.fs0 != SymVal("const", 0):
                    return None
                for r in CALLEE_SAVED_REGS:
                    if state.regs[r] != SymVal("saved", s=r):
                        return None
                if state.call_count >= MAX_CALLS:
                    return None
                resolved = _resolve_indirect_target(state, ops[0], writable_ranges, readable_ranges)
                if resolved is None:
                    return None
                if state.regs["ecx"].kind in ("deref1", "deref2"):
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                if state.unconsumed_derefs:
                    return None
                tail_args = _collect_tail_call_args(state)
                if tail_args is None:
                    return None
                ckind, target_val, slot_off, origin = resolved
                this_val = state.regs["ecx"]
                if not is_valid_value_for_emit(this_val):
                    return None
                if this_val.kind in ("this", "this_field"):
                    state.used_this = True
                if ckind == "iat":
                    call_step = {
                        "op": "call",
                        "call_kind": "iat",
                        "callee_va": int(target_val),
                        "this_val": this_val.to_dict(),
                        "args": tail_args,
                        "stdcall_bytes": 0,
                        "is_tail": True,
                        "call_idx": state.call_count,
                    }
                elif ckind == "vcall_direct":
                    if origin is not None and origin.kind == "this_field":
                        state.used_this = True
                    call_step = {
                        "op": "call",
                        "call_kind": "vcall_direct",
                        "vptr_val": target_val.to_dict(),
                        "vptr_origin": origin.to_dict() if origin is not None else None,
                        "slot_offset": slot_off,
                        "this_val": this_val.to_dict(),
                        "args": tail_args,
                        "stdcall_bytes": 0,
                        "is_tail": True,
                        "call_idx": state.call_count,
                    }
                elif ckind == "fnptr":
                    if origin is not None and (
                        origin.kind == "this_field" or (origin.kind == "ptr2" and origin.s == "this_field")
                    ):
                        state.used_this = True
                    call_step = {
                        "op": "call",
                        "call_kind": "fnptr",
                        "fnptr_val": target_val.to_dict(),
                        "fnptr_origin": origin.to_dict() if origin is not None else None,
                        "this_val": this_val.to_dict(),
                        "args": tail_args,
                        "stdcall_bytes": 0,
                        "is_tail": True,
                        "call_idx": state.call_count,
                    }
                else:
                    if origin is not None and origin.kind == "this_field":
                        state.used_this = True
                    call_step = {
                        "op": "call",
                        "call_kind": "vcall_member",
                        "obj_val": target_val.to_dict(),
                        "obj_origin": origin.to_dict() if origin is not None else None,
                        "slot_offset": slot_off,
                        "this_val": this_val.to_dict(),
                        "args": tail_args,
                        "stdcall_bytes": 0,
                        "is_tail": True,
                        "call_idx": state.call_count,
                    }
            state.steps.append(call_step)
            ret_val = SymVal("call_ret", state.call_count)
            state.call_count += 1
            return {
                "kind": "leaf_end",
                "steps": state.steps,
                "ret_val": ret_val,
                "ret_cleanup": 4,
                "ends_in_tail": True,
                "used_this": state.used_this,
                "mutates_this": state.mutates_this,
                "has_xadd": state.has_xadd,
                "has_sse_float": state.has_sse_float,
                "has_seh": state.has_seh,
                "max_arg_index": state.max_arg_index,
                "call_count": state.call_count,
                "globals_read": sorted(state.globals_read),
                "null_branch_args": sorted(state.null_branch_args) if state.in_null_branch else [],
            }

        # --- Conditional jump (constant-folded loops + up to branch_budget nested branches) ---
        if mnem.startswith("j"):
            if len(ops) != 1 or ops[0].type != X86_OP_IMM:
                return None
            tgt = ops[0].imm
            if tgt not in addr_to_idx:
                return None
            tgt_idx = addr_to_idx[tgt]
            cond = _eval_cond(state.flags, mnem, state.flags_res, state.of_cond, state.cf_cond)
            if cond is None:
                return None
            if stop_at_idx is not None and idx == stop_at_idx:
                if tgt_idx > idx:
                    return None
                return {
                    "kind": "loop_latch",
                    "steps": state.steps,
                    "back_cond": cond.to_dict(),
                    "end_state": state,
                }
            if stop_at_idx is not None and tgt_idx > stop_at_idx:
                const_dir = _eval_const_cond(cond)
                if const_dir is False:
                    idx += 1
                    continue
                if const_dir is True:
                    if tgt_idx == stop_at_idx + 1:
                        return {
                            "kind": "loop_break",
                            "steps": state.steps,
                            "end_state": state,
                        }
                    early_st = state.clone()
                    early_st.steps = []
                    early_ir = _exec_path(
                        insns, addr_to_idx, tgt_idx, early_st,
                        tstart, tend, func_va, writable_ranges, readable_ranges,
                        branch_budget, nodes_budget,
                        back_edges=back_edges, stop_at_idx=None, in_loop=False,
                        exec_ranges=eff_exec_ranges,
                    )
                    if early_ir is None:
                        return None
                    return {
                        "kind": "loop_early_exit",
                        "steps": state.steps,
                        "ir": early_ir,
                    }
                if branch_budget <= 0:
                    return None
                if cond.lhs.kind in ("this", "this_field"):
                    state.used_this = True
                if cond.rhs is not None and cond.rhs.kind in ("this", "this_field"):
                    state.used_this = True
                prefix_steps = list(state.steps)
                taken_state = state.clone()
                taken_state.steps = []
                fall_state = state.clone()
                fall_state.steps = []
                if tgt_idx == stop_at_idx + 1:
                    taken_res = {
                        "kind": "loop_break",
                        "steps": [],
                        "end_state": taken_state,
                    }
                else:
                    early_ir = _exec_path(
                        insns, addr_to_idx, tgt_idx, taken_state,
                        tstart, tend, func_va, writable_ranges, readable_ranges,
                        branch_budget - 1, nodes_budget,
                        back_edges=back_edges, stop_at_idx=None, in_loop=False,
                        exec_ranges=eff_exec_ranges,
                    )
                    if early_ir is None:
                        return None
                    taken_res = {
                        "kind": "loop_early_exit",
                        "steps": [],
                        "ir": early_ir,
                    }
                fall_res = _exec_path(
                    insns, addr_to_idx, idx + 1, fall_state,
                    tstart, tend, func_va, writable_ranges, readable_ranges,
                    branch_budget - 1, nodes_budget,
                    back_edges=back_edges, stop_at_idx=stop_at_idx, in_loop=True, loop_depth=loop_depth,
                    exec_ranges=eff_exec_ranges,
                )
                if fall_res is None:
                    return None
                return {
                    "kind": "loop_branch",
                    "prefix_steps": prefix_steps,
                    "cond": cond.to_dict(),
                    "taken": taken_res,
                    "fall": fall_res,
                }
            const_dir = _eval_const_cond(cond)
            if const_dir is not None:
                if const_dir:
                    if tgt_idx <= idx:
                        if loop_budget <= 0:
                            return None
                        loop_budget -= 1
                        state.unrolled_loops += 1
                    idx = tgt_idx
                else:
                    idx += 1
                continue
            if branch_budget <= 0:
                return None
            next_back_targets = visited_back_targets
            if tgt_idx <= idx:
                if (
                    stop_at_idx is not None
                    or tgt_idx in visited_back_targets
                    or len(visited_back_targets) >= 2
                    or not any(
                        insns[k].mnemonic in ("ret", "retn", "jmp")
                        for k in range(tgt_idx, min(idx, tgt_idx + 16))
                    )
                ):
                    return None
                next_back_targets = visited_back_targets | {tgt_idx}
            if cond.lhs.kind in ("this", "this_field"):
                state.used_this = True
            if cond.rhs is not None and cond.rhs.kind in ("this", "this_field"):
                state.used_this = True
            prefix_steps = list(state.steps)
            taken_state = state.clone()
            taken_state.steps = []
            fall_state = state.clone()
            fall_state.steps = []
            # Track unreachable null-pointer branches (`arg == 0` or `call_ret == 0`, which are always non-zero in scenarios)
            if cond.kind == "is_zero" or (cond.kind == "eq" and cond.rhs == SymVal("const", 0)):
                if cond.lhs.kind == "call_ret":
                    taken_state.in_null_branch = True
                elif cond.lhs.kind == "arg":
                    taken_state.in_null_branch = True
                    taken_state.null_branch_args.add(cond.lhs.a)
            elif cond.kind == "is_nonzero" or (cond.kind == "ne" and cond.rhs == SymVal("const", 0)):
                if cond.lhs.kind == "call_ret":
                    fall_state.in_null_branch = True
                elif cond.lhs.kind == "arg":
                    fall_state.in_null_branch = True
                    fall_state.null_branch_args.add(cond.lhs.a)

            taken_res = _exec_path(
                insns, addr_to_idx, addr_to_idx[tgt], taken_state,
                tstart, tend, func_va, writable_ranges, readable_ranges, branch_budget - 1, nodes_budget,
                back_edges=back_edges, stop_at_idx=stop_at_idx, in_loop=in_loop, loop_depth=loop_depth, switch_tables=switch_tables,
                exec_ranges=eff_exec_ranges, visited_back_targets=next_back_targets,
            )
            fall_res = _exec_path(
                insns, addr_to_idx, idx + 1, fall_state,
                tstart, tend, func_va, writable_ranges, readable_ranges, branch_budget - 1, nodes_budget,
                back_edges=back_edges, stop_at_idx=stop_at_idx, in_loop=in_loop, loop_depth=loop_depth, switch_tables=switch_tables,
                exec_ranges=eff_exec_ranges, visited_back_targets=visited_back_targets,
            )
            if taken_res is None or fall_res is None:
                return None
            if stop_at_idx is not None:
                return {
                    "kind": "loop_branch",
                    "prefix_steps": prefix_steps,
                    "cond": cond.to_dict(),
                    "taken": taken_res,
                    "fall": fall_res,
                }
            if taken_res["ret_cleanup"] != fall_res["ret_cleanup"]:
                # Reconcile tail-jmp branch with `ret N` sibling branch: the tail-called callee
                # inherits the caller's stdcall cleanup `N` and receives `arg0..arg_{N/4-1}`.
                def _patch_tail_cleanup(branch: dict[str, Any], target_cleanup: int) -> bool:
                    n_bytes = target_cleanup - 4
                    if n_bytes <= 0 or (n_bytes % 4) != 0 or (n_bytes // 4) > MAX_CALL_ARGS:
                        return False
                    n_needed = n_bytes // 4
                    if branch["kind"] == "leaf_end":
                        if not branch.get("ends_in_tail"):
                            return False
                        if not branch["steps"] or branch["steps"][-1]["op"] != "call" or not branch["steps"][-1]["is_tail"]:
                            return False
                        existing_args = list(branch["steps"][-1].get("args", ()))
                        if len(existing_args) > n_needed:
                            return False
                        for i_a in range(len(existing_args), n_needed):
                            existing_args.append(SymVal("arg", i_a).to_dict())
                        branch["steps"][-1]["stdcall_bytes"] = n_bytes
                        branch["steps"][-1]["args"] = existing_args
                        branch["ret_cleanup"] = target_cleanup
                        branch["max_arg_index"] = max(branch["max_arg_index"], n_needed - 1)
                        return True
                    if branch["kind"] == "branch_end" and branch.get("ret_cleanup") == 4:
                        if _patch_tail_cleanup(branch["taken"], target_cleanup) and _patch_tail_cleanup(branch["fall"], target_cleanup):
                            branch["ret_cleanup"] = target_cleanup
                            branch["max_arg_index"] = max(branch["max_arg_index"], n_needed - 1)
                            return True
                    return False

                if taken_res["ret_cleanup"] == 4 and fall_res["ret_cleanup"] > 4:
                    if not _patch_tail_cleanup(taken_res, fall_res["ret_cleanup"]):
                        return None
                elif fall_res["ret_cleanup"] == 4 and taken_res["ret_cleanup"] > 4:
                    if not _patch_tail_cleanup(fall_res, taken_res["ret_cleanup"]):
                        return None
                else:
                    return None
            return {
                "kind": "branch_end",
                "prefix_steps": prefix_steps,
                "cond": cond.to_dict(),
                "taken": taken_res,
                "fall": fall_res,
                "ret_cleanup": taken_res["ret_cleanup"],
                "used_this": state.used_this or taken_res["used_this"] or fall_res["used_this"],
                "mutates_this": state.mutates_this or taken_res["mutates_this"] or fall_res["mutates_this"],
                "has_xadd": state.has_xadd or taken_res.get("has_xadd", False) or fall_res.get("has_xadd", False),
                "has_sse_float": state.has_sse_float or taken_res.get("has_sse_float", False) or fall_res.get("has_sse_float", False),
                "has_seh": state.has_seh or taken_res.get("has_seh", False) or fall_res.get("has_seh", False),
                "unrolled_loops": state.unrolled_loops + max(taken_res.get("unrolled_loops", 0), fall_res.get("unrolled_loops", 0)),
                "has_structured_loop": state.has_structured_loop or taken_res.get("has_structured_loop", False) or fall_res.get("has_structured_loop", False),
                "has_switch": state.has_switch or taken_res.get("has_switch", False) or fall_res.get("has_switch", False),
                "max_arg_index": max(state.max_arg_index, taken_res["max_arg_index"], fall_res["max_arg_index"]),
                "call_count": max(taken_res["call_count"], fall_res["call_count"]),
                "globals_read": sorted(
                    state.globals_read
                    | set(taken_res.get("globals_read", ()))
                    | set(fall_res.get("globals_read", ()))
                ),
                "null_branch_args": sorted(
                    set(taken_res.get("null_branch_args", ()))
                    | set(fall_res.get("null_branch_args", ()))
                ),
            }

        # --- Direct or Indirect call (IAT / vcall) ---
        if mnem == "call":
            if len(ops) != 1 or state.call_count >= MAX_CALLS:
                return None
            floor = _saved_sp_floor(state)
            inferred = _peek_post_call_cleanup(insns, idx, state, floor)
            if inferred is None:
                return None
            argc, stdcall_bytes = inferred
            args: list[SymVal] = []
            for a_i in range(argc):
                av = state.read_stack(state.sp + 4 * a_i)
                if av.kind in ("deref1", "deref2"):
                    av = state.materialize_val(av)
                if not is_valid_value_for_emit(av):
                    return None
                if av.kind in ("this", "this_field"):
                    state.used_this = True
                args.append(av)
            if ops[0].type != X86_OP_IMM and switch_tables and ins.address in switch_tables:
                if stop_at_idx is not None:
                    return None
                idx_rname, sw_targets, _ = switch_tables[ins.address]
                idx_val = state.regs[idx_rname]
                if idx_val.kind in ("deref1", "deref2"):
                    idx_val = state.materialize_val(idx_val, reg_hint=idx_rname)
                if idx_val.kind == "const":
                    if 0 <= idx_val.a < len(sw_targets) and sw_targets[idx_val.a] in addr_to_idx:
                        idx = addr_to_idx[sw_targets[idx_val.a]]
                        continue
                    return None
                if not is_valid_value_for_emit(idx_val) or branch_budget <= 0:
                    return None
                if any(t not in addr_to_idx or addr_to_idx[t] <= idx for t in sw_targets):
                    return None
                if idx_val.kind in ("this", "this_field"):
                    state.used_this = True
                prefix_steps = list(state.steps)
                case_irs: dict[int, dict[str, Any]] = {}
                for u_va in dict.fromkeys(sw_targets):
                    c_st = state.clone()
                    c_st.steps = []
                    c_st.has_switch = True
                    c_ir = _exec_path(
                        insns, addr_to_idx, addr_to_idx[u_va], c_st,
                        tstart, tend, func_va, writable_ranges, readable_ranges,
                        max(branch_budget - 1, 2), nodes_budget,
                        back_edges=back_edges, stop_at_idx=None, in_loop=False, loop_depth=0,
                        switch_tables=switch_tables,
                        exec_ranges=eff_exec_ranges,
                    )
                    if c_ir is None:
                        return None
                    case_irs[u_va] = c_ir
                ref_cleanup = case_irs[sw_targets[0]]["ret_cleanup"]
                if any(c_ir["ret_cleanup"] != ref_cleanup for c_ir in case_irs.values()):
                    return None
                cur_node = case_irs[sw_targets[-1]]
                for k_c in range(len(sw_targets) - 2, -1, -1):
                    tk_ir = case_irs[sw_targets[k_c]]
                    c_cond = SymCond("eq", idx_val, 0, SymVal("const", k_c))
                    cur_node = {
                        "kind": "branch_end",
                        "prefix_steps": prefix_steps if k_c == 0 else [],
                        "cond": c_cond.to_dict(),
                        "taken": tk_ir,
                        "fall": cur_node,
                        "ret_cleanup": ref_cleanup,
                        "used_this": tk_ir["used_this"] or cur_node["used_this"],
                        "mutates_this": tk_ir["mutates_this"] or cur_node["mutates_this"],
                        "has_xadd": tk_ir.get("has_xadd", False) or cur_node.get("has_xadd", False),
                        "has_sse_float": tk_ir.get("has_sse_float", False) or cur_node.get("has_sse_float", False),
                        "has_seh": tk_ir.get("has_seh", False) or cur_node.get("has_seh", False),
                        "unrolled_loops": max(tk_ir.get("unrolled_loops", 0), cur_node.get("unrolled_loops", 0)),
                        "has_structured_loop": tk_ir.get("has_structured_loop", False) or cur_node.get("has_structured_loop", False),
                        "has_switch": True,
                        "max_arg_index": max(tk_ir["max_arg_index"], cur_node["max_arg_index"]),
                        "call_count": max(tk_ir["call_count"], cur_node["call_count"]),
                        "globals_read": sorted(set(tk_ir["globals_read"]) | set(cur_node["globals_read"])),
                    }
                return cur_node
            if ops[0].type == X86_OP_IMM:
                if state.regs["ecx"].kind in ("deref1", "deref2"):
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                this_val = state.regs["ecx"]
                if not is_valid_value_for_emit(this_val):
                    this_val = VAL_UNKNOWN
                if this_val.kind in ("this", "this_field"):
                    state.used_this = True
                tgt = ops[0].imm
                if not _is_in_ranges(tgt, eff_exec_ranges) or tgt == func_va:
                    return None
                call_step = {
                    "op": "call",
                    "call_kind": "direct",
                    "callee_va": tgt,
                    "this_val": this_val.to_dict(),
                    "args": [a.to_dict() for a in args],
                    "stdcall_bytes": stdcall_bytes,
                    "is_tail": False,
                    "call_idx": state.call_count,
                }
            else:
                resolved = _resolve_indirect_target(state, ops[0], writable_ranges, readable_ranges)
                if resolved is None:
                    return None
                if state.regs["ecx"].kind in ("deref1", "deref2"):
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                this_val = state.regs["ecx"]
                ckind, target_val, slot_off, origin = resolved
                if not is_valid_value_for_emit(this_val):
                    if ckind == "iat":
                        this_val = VAL_UNKNOWN
                    else:
                        return None
                if this_val.kind in ("this", "this_field"):
                    state.used_this = True
                if ckind == "iat":
                    call_step = {
                        "op": "call",
                        "call_kind": "iat",
                        "callee_va": int(target_val),
                        "this_val": this_val.to_dict(),
                        "args": [a.to_dict() for a in args],
                        "stdcall_bytes": stdcall_bytes,
                        "is_tail": False,
                        "call_idx": state.call_count,
                    }
                elif ckind == "vcall_direct":
                    if origin is not None and origin.kind == "this_field":
                        state.used_this = True
                    call_step = {
                        "op": "call",
                        "call_kind": "vcall_direct",
                        "vptr_val": target_val.to_dict(),
                        "vptr_origin": origin.to_dict() if origin is not None else None,
                        "slot_offset": slot_off,
                        "this_val": this_val.to_dict(),
                        "args": [a.to_dict() for a in args],
                        "stdcall_bytes": stdcall_bytes,
                        "is_tail": False,
                        "call_idx": state.call_count,
                    }
                elif ckind == "fnptr":
                    if origin is not None and (
                        origin.kind == "this_field" or (origin.kind == "ptr2" and origin.s == "this_field")
                    ):
                        state.used_this = True
                    call_step = {
                        "op": "call",
                        "call_kind": "fnptr",
                        "fnptr_val": target_val.to_dict(),
                        "fnptr_origin": origin.to_dict() if origin is not None else None,
                        "this_val": this_val.to_dict(),
                        "args": [a.to_dict() for a in args],
                        "stdcall_bytes": stdcall_bytes,
                        "is_tail": False,
                        "call_idx": state.call_count,
                    }
                else:
                    if origin is not None and origin.kind == "this_field":
                        state.used_this = True
                    call_step = {
                        "op": "call",
                        "call_kind": "vcall_member",
                        "obj_val": target_val.to_dict(),
                        "obj_origin": origin.to_dict() if origin is not None else None,
                        "slot_offset": slot_off,
                        "this_val": this_val.to_dict(),
                        "args": [a.to_dict() for a in args],
                        "stdcall_bytes": stdcall_bytes,
                        "is_tail": False,
                        "call_idx": state.call_count,
                    }
            state.steps.append(call_step)
            # Mark stack slots below current SP touched by callee return address / trampoline as dirty
            state.dirty_stack_slots.add(state.sp - 4)
            state.dirty_stack_slots.add(state.sp - 8)
            if stdcall_bytes > 0:
                for off_pop in range(0, stdcall_bytes, 4):
                    state.stack.pop(state.sp + off_pop, None)
                state.sp += stdcall_bytes
                if state.local_sp_floor < state.sp:
                    state.local_sp_floor = state.sp
            elif argc > 0:
                # cdecl call: pushed args remain on stack until `add esp` / `pop`
                state.pending_cdecl_bytes += argc * 4
                # Only lower `local_sp_floor` when all pushed args above `floor` were consumed;
                # for push-ahead cdecl calls (`argc * 4 < floor - state.sp`), keep pre-pushed args visible.
                if argc * 4 == floor - state.sp:
                    state.local_sp_floor = min(state.local_sp_floor, state.sp)
            state.set_reg("eax", SymVal("call_ret", state.call_count))
            state.set_reg("edx", VAL_UNKNOWN)
            state.xmm.clear()
            state.xmm_vec.clear()
            state.flags = None
            state.flags_res = None
            state.cf_cond = None
            state.of_cond = None
            state.call_count += 1
            idx += 1
            continue

        # --- push ---
        if mnem == "push" and len(ops) == 1:
            op0 = ops[0]
            if op0.type == X86_OP_REG and op0.reg in REG32_NAME and op0.reg != X86_REG_ESP:
                rname = REG32_NAME[op0.reg]
                val = state.regs[rname]
                if val.kind == "deref1":
                    val = state.materialize_val(val, reg_hint=rname)
                state.push(val)
            elif op0.type == X86_OP_IMM:
                state.push(SymVal("const", u32(op0.imm)))
            elif op0.type == X86_OP_MEM and op0.size == 4:
                if (
                    op0.mem.segment == X86_REG_FS
                    and op0.mem.base == X86_REG_INVALID
                    and op0.mem.index == X86_REG_INVALID
                    and s32(op0.mem.disp) == 0
                ):
                    state.push(state.fs0)
                    state.has_seh = True
                    idx += 1
                    continue
                val = _read_operand_val(state, op0, writable_ranges, readable_ranges)
                if val is None:
                    return None
                state.push(val)
            else:
                return None
            idx += 1
            continue

        # --- pop ---
        if mnem == "pop" and len(ops) == 1:
            op0 = ops[0]
            if op0.type == X86_OP_REG and op0.reg in REG32_NAME and op0.reg != X86_REG_ESP:
                rname = REG32_NAME[op0.reg]
                state.set_reg(rname, state.pop())
                if state.pending_cdecl_bytes >= 4:
                    state.pending_cdecl_bytes -= 4
                idx += 1
                continue
            if (
                op0.type == X86_OP_MEM
                and op0.size == 4
                and op0.mem.segment == X86_REG_FS
                and op0.mem.base == X86_REG_INVALID
                and op0.mem.index == X86_REG_INVALID
                and s32(op0.mem.disp) == 0
            ):
                state.fs0 = state.pop()
                state.has_seh = True
                idx += 1
                continue
            return None

        # --- mov ---
        if mnem == "mov" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            # mov ebp, esp (standard stack frame setup)
            if dst.type == X86_OP_REG and dst.reg == X86_REG_EBP and src.type == X86_OP_REG and src.reg == X86_REG_ESP:
                state.set_reg("ebp", SymVal("sp_ref", state.sp))
                state.local_sp_floor = min(state.local_sp_floor, state.sp)
                idx += 1
                continue
            # mov esp, ebp (standard stack frame teardown)
            if dst.type == X86_OP_REG and dst.reg == X86_REG_ESP and src.type == X86_OP_REG and src.reg == X86_REG_EBP:
                ebp_val = state.regs["ebp"]
                if ebp_val.kind == "sp_ref":
                    new_sp = ebp_val.a
                    for k in [k for k in state.stack if k < new_sp]:
                        state.stack.pop(k, None)
                    state.sp = new_sp
                    state.pending_cdecl_bytes = 0
                    if state.local_sp_floor < state.sp:
                        state.local_sp_floor = state.sp
                    idx += 1
                    continue
                return None
            # mov reg32, fs:[0] (MSVC 8.0 SEH prologue)
            if (
                dst.type == X86_OP_REG
                and dst.reg in REG32_NAME
                and dst.reg != X86_REG_ESP
                and src.type == X86_OP_MEM
                and src.size == 4
                and src.mem.segment == X86_REG_FS
                and src.mem.base == X86_REG_INVALID
                and src.mem.index == X86_REG_INVALID
                and s32(src.mem.disp) == 0
            ):
                state.set_reg(REG32_NAME[dst.reg], state.fs0)
                state.has_seh = True
                idx += 1
                continue
            # mov fs:[0], reg32 (MSVC 8.0 SEH prologue/epilogue)
            if (
                dst.type == X86_OP_MEM
                and dst.size == 4
                and dst.mem.segment == X86_REG_FS
                and dst.mem.base == X86_REG_INVALID
                and dst.mem.index == X86_REG_INVALID
                and s32(dst.mem.disp) == 0
                and src.type == X86_OP_REG
                and src.reg in REG32_NAME
            ):
                sval = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if sval is not None:
                    state.fs0 = sval
                    if src.reg == X86_REG_ESP:
                        state.local_sp_floor = min(state.local_sp_floor, state.sp)
                    state.has_seh = True
                    idx += 1
                    continue
                return None
            # mov reg32, ...
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                val = _read_operand_val(state, src, writable_ranges, readable_ranges, allow_lazy_deref=True)
                if val is None:
                    return None
                state.regs[rname] = val
                state.reg8_lo.pop(rname, None)
                if rname == "eax":
                    state.eax_width = 32
                idx += 1
                continue

            # mov reg8, ...
            if dst.type == X86_OP_REG and dst.reg in REG8_PARENT:
                val = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if val is not None and state.write_reg8(REG8_PARENT[dst.reg], val):
                    idx += 1
                    continue
                return None

            # mov reg16, ...
            if dst.type == X86_OP_REG and dst.reg in REG16_PARENT:
                val = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if val is not None and state.write_reg16(REG16_PARENT[dst.reg], val):
                    idx += 1
                    continue
                return None

            # mov [mem], reg / imm (size 1, 2, or 4)
            if dst.type == X86_OP_MEM and dst.size in (1, 2, 4):
                sval = _read_operand_val(state, src, writable_ranges, readable_ranges)
                loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                # Allow storing unknown value to local stack slot (dead/uninitialized struct field)
                if (
                    sval is not None
                    and not is_valid_value_for_emit(sval)
                    and loc is not None
                    and loc[0] == "stack"
                    and MIN_SP_REF_OFFSET <= loc[1] < 0
                    and dst.size == 4
                ):
                    state.stack[loc[1]] = VAL_UNKNOWN
                    state.dirty_stack_slots.add(loc[1])
                    for sk in [k for k in state.stack_sub if (k[0] & ~3) == loc[1]]:
                        state.stack_sub.pop(sk, None)
                    state.local_sp_floor = min(state.local_sp_floor, loc[1])
                    idx += 1
                    continue
                if sval is None or not is_valid_value_for_emit(sval):
                    return None
                if sval.kind in ("this", "this_field"):
                    state.used_this = True
                if loc is not None:
                    if loc[0] == "this":
                        if not state.write_this_sub(loc[1], dst.size, sval):
                            return None
                        idx += 1
                        continue
                    if loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                        if not state.write_global_sub(loc[1], dst.size, sval):
                            return None
                        idx += 1
                        continue
                    if loc[0] == "stack":
                        if MIN_SP_REF_OFFSET <= loc[1] < 0 and dst.size == 4:
                            state.stack[loc[1]] = sval
                            state.dirty_stack_slots.add(loc[1])
                            for sk in [k for k in state.stack_sub if (k[0] & ~3) == loc[1]]:
                                state.stack_sub.pop(sk, None)
                            state.local_sp_floor = min(state.local_sp_floor, loc[1])
                            idx += 1
                            continue
                        if loc[1] >= 4 and (loc[1] - 4) % 4 == 0 and dst.size == 4:
                            arg_idx = (loc[1] - 4) // 4
                            if arg_idx < MAX_FUNC_ARGS:
                                state.max_arg_index = max(state.max_arg_index, arg_idx)
                                state.stack[loc[1]] = sval
                                state.mutated_arg_slots = True
                                idx += 1
                                continue
                        if loc[1] >= 4 and dst.size in (1, 2) and (loc[1] & 3) + dst.size <= 4:
                            w_off = loc[1] & ~3
                            arg_idx = (w_off - 4) // 4
                            if 0 <= arg_idx < MAX_FUNC_ARGS:
                                state.max_arg_index = max(state.max_arg_index, arg_idx)
                                old_w = state.read_stack(w_off)
                                if is_valid_value_for_emit(old_w):
                                    shift = (loc[1] & 3) * 8
                                    lo_mask = 0xFF if dst.size == 1 else 0xFFFF
                                    clr_mask = u32(~(lo_mask << shift))
                                    cleared = state.emit_tmp("and", old_w, SymVal("const", clr_mask))
                                    part = state.emit_tmp("and", sval, SymVal("const", lo_mask))
                                    if shift:
                                        part = state.emit_tmp("shl", part, SymVal("const", shift))
                                    state.stack[w_off] = state.emit_tmp("or", cleared, part)
                                    state.mutated_arg_slots = True
                                    idx += 1
                                    continue
                        if MIN_SP_REF_OFFSET <= loc[1] < 0 and dst.size in (1, 2) and (loc[1] & 3) + dst.size <= 4:
                            w_off = loc[1] & ~3
                            if w_off in state.stack and is_valid_value_for_emit(state.stack[w_off]):
                                shift = (loc[1] & 3) * 8
                                lo_mask = 0xFF if dst.size == 1 else 0xFFFF
                                clr_mask = u32(~(lo_mask << shift))
                                cleared = state.emit_tmp("and", state.stack[w_off], SymVal("const", clr_mask))
                                part = state.emit_tmp("and", sval, SymVal("const", lo_mask))
                                if shift:
                                    part = state.emit_tmp("shl", part, SymVal("const", shift))
                                state.stack[w_off] = state.emit_tmp("or", cleared, part)
                                idx += 1
                                continue
                            # Uninitialized local dword: track sub-word slot soundly
                            lo_mask = 0xFF if dst.size == 1 else 0xFFFF
                            state.stack_sub[(loc[1], dst.size)] = state.emit_tmp("and", sval, SymVal("const", lo_mask))
                            state.local_sp_floor = min(state.local_sp_floor, w_off)
                            idx += 1
                            continue
                    return None
                bd = _resolve_mem_base_disp(state, dst.mem)
                if bd is not None and bd[0] in REG32_NAME and bd[0] != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[bd[0]]]
                    if base_val.kind in ("deref1", "deref2"):
                        base_val = state.materialize_val(base_val, reg_hint=REG32_NAME[bd[0]])
                    if base_val.kind == "tmp" and base_val.a in state.ptr_arg_span and bd[1] == 0 and dst.size == 1:
                        ob, po, co, arg_a, arg_b = state.ptr_arg_span[base_val.a]
                        if MIN_AUX_OFFSET <= co <= MAX_AUX_OFFSET - 0xC0:
                            if ob.kind in ("this", "this_field") or po.kind == "this_field":
                                state.used_this = True
                            state.steps.append(
                                {
                                    "op": "ptr_write_sub",
                                    "base": base_val.to_dict(),
                                    "origin": po.to_dict(),
                                    "disp": co & ~3,
                                    "span_end": (co + 0xB8) & ~3,
                                    "arg_a": arg_a,
                                    "arg_b": arg_b,
                                    "size": dst.size,
                                    "val": sval.to_dict(),
                                }
                            )
                            idx += 1
                            continue
                    if base_val.kind == "tmp" and base_val.a in state.ptr_indexed:
                        ob, po, co, iv_p, io_p, st_s, mx_p = state.ptr_indexed[base_val.a]
                        if state.write_ptr_sub(ob, po, co + bd[1], dst.size, sval, idx_val=iv_p, idx_origin=io_p, idx_scale=st_s, idx_max=mx_p):
                            idx += 1
                            continue
                    ptr_info = state.resolve_ptr_origin(base_val)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        if state.write_ptr_sub(p_base, p_orig, p_off + bd[1], dst.size, sval):
                            idx += 1
                            continue
                    if state.in_null_branch and base_val.kind == "const":
                        if state.write_null_sub(u32(base_val.a + bd[1]), dst.size, sval):
                            idx += 1
                            continue
                elif (
                    dst.mem.base in REG32_NAME
                    and dst.mem.base != X86_REG_ESP
                    and dst.mem.index in REG32_NAME
                    and dst.mem.index != X86_REG_ESP
                ):
                    sc = int(dst.mem.scale)
                    bv_raw = state.regs[REG32_NAME[dst.mem.base]]
                    iv_raw = state.regs[REG32_NAME[dst.mem.index]]
                    cands_w = [(bv_raw, REG32_NAME[dst.mem.base], iv_raw, sc)]
                    if sc == 1:
                        cands_w.append((iv_raw, REG32_NAME[dst.mem.index], bv_raw, 1))
                    wrote_idx = False
                    for b_cand, b_hint, i_cand, sc_c in cands_w:
                        if i_cand.kind in ("deref1", "deref2"):
                            continue
                        ii = state.resolve_idx_origin(i_cand)
                        if ii is None:
                            continue
                        iv_u, io_u, mult_u, mx_u = ii
                        eff_st = mult_u * sc_c
                        if not (eff_st in (1, 2) or (4 <= eff_st <= 256 and (eff_st % 4) == 0)):
                            continue
                        base_val = b_cand
                        if base_val.kind in ("deref1", "deref2"):
                            base_val = state.materialize_val(base_val, reg_hint=b_hint)
                        if base_val.kind == "this":
                            if state.write_ptr_sub(SymVal("this", 0), SymVal("this_idx", 0), base_val.a + s32(dst.mem.disp), dst.size, sval, idx_val=iv_u, idx_origin=io_u, idx_scale=eff_st, idx_max=mx_u):
                                wrote_idx = True
                                break
                        ptr_info = state.resolve_ptr_origin(base_val)
                        if ptr_info is not None:
                            p_base, p_orig, p_off = ptr_info
                            if state.write_ptr_sub(p_base, p_orig, p_off + s32(dst.mem.disp), dst.size, sval, idx_val=iv_u, idx_origin=io_u, idx_scale=eff_st, idx_max=mx_u):
                                wrote_idx = True
                                break
                    if wrote_idx:
                        idx += 1
                        continue
                return None
            return None

        # --- movzx / movsx ---
        if mnem in ("movzx", "movsx") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                val = _read_operand_val(
                    state, src, writable_ranges, readable_ranges, signed_sub=(mnem == "movsx")
                )
                if val is None or not is_valid_value_for_emit(val):
                    return None
                state.set_reg(rname, val)
                idx += 1
                continue
            return None

        # --- add / sub (including lock-prefixed atomic RMW) ---
        if mnem in ("add", "sub", "lock add", "lock sub") and len(ops) == 2:
            base_mnem = mnem[5:] if mnem.startswith("lock ") else mnem
            dst, src = ops[0], ops[1]
            if base_mnem == mnem and dst.type == X86_OP_REG and dst.reg == X86_REG_ESP and src.type == X86_OP_IMM:
                delta = s32(src.imm) if mnem == "add" else -s32(src.imm)
                if delta > 0 and (delta % 4) == 0:
                    for off_pop in range(0, delta, 4):
                        state.stack.pop(state.sp + off_pop, None)
                    state.sp += delta
                    state.pending_cdecl_bytes = max(0, state.pending_cdecl_bytes - delta)
                    if state.local_sp_floor < state.sp:
                        state.local_sp_floor = state.sp
                    state.flags = None
                    state.cf_cond = None
                    idx += 1
                    continue
                if delta < 0 and ((-delta) % 4) == 0 and (-delta) <= 0x800 and (state.sp + delta) >= MIN_SP_REF_OFFSET:
                    state.sp += delta
                    state.local_sp_floor = min(state.local_sp_floor, state.sp)
                    state.flags = None
                    state.cf_cond = None
                    idx += 1
                    continue
                return None
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                if src.type == X86_OP_IMM:
                    imm = s32(src.imm) if mnem == "add" else -s32(src.imm)
                    if cur.kind == "this":
                        new_off = cur.a + imm
                        if MIN_THIS_ADJUST <= new_off <= MAX_THIS_ADJUST:
                            state.set_reg(rname, SymVal("this", new_off))
                            state.used_this = True
                            state.flags = None
                            state.cf_cond = None
                            idx += 1
                            continue
                    if cur.kind == "sp_ref":
                        new_off = cur.a + imm
                        if MIN_SP_REF_OFFSET <= new_off <= MAX_SP_REF_OFFSET:
                            state.set_reg(rname, SymVal("sp_ref", new_off))
                            state.flags = None
                            state.cf_cond = None
                            idx += 1
                            continue
                rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if rhs is not None and is_valid_value_for_emit(cur) and is_valid_value_for_emit(rhs):
                    res = state.emit_tmp(mnem, cur, rhs)
                    state.set_reg(rname, res)
                    if mnem == "sub":
                        state.flags = ("cmp", cur, rhs)
                        state.flags_res = res
                        state.cf_cond = SymCond("ult", cur, 0, rhs)
                    else:
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.flags_res = None
                        state.cf_cond = None
                    idx += 1
                    continue
                return None
            if dst.type == X86_OP_MEM and dst.size in (1, 2, 4):
                rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if rhs is None or not is_valid_value_for_emit(rhs):
                    return None
                loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                if loc is not None:
                    if loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                        cur = state.read_global_sub(loc[1], dst.size)
                        if cur is None:
                            return None
                        res = state.emit_tmp(base_mnem, cur, rhs)
                        if not state.write_global_sub(loc[1], dst.size, res):
                            return None
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if loc[0] == "this":
                        cur = state.read_this_sub(loc[1], dst.size)
                        if cur is None:
                            return None
                        res = state.emit_tmp(base_mnem, cur, rhs)
                        if not state.write_this_sub(loc[1], dst.size, res):
                            return None
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if loc[0] == "stack" and dst.size == 4 and (loc[1] % 4) == 0:
                        if loc[1] > 0:
                            state.mutated_arg_slots = True
                        cur = state.read_stack(loc[1])
                        if cur is None or not is_valid_value_for_emit(cur):
                            return None
                        res = state.emit_tmp(base_mnem, cur, rhs)
                        if not is_valid_value_for_emit(res):
                            return None
                        state.stack[loc[1]] = res
                        state.dirty_stack_slots.add(loc[1])
                        state.local_sp_floor = min(state.local_sp_floor, loc[1])
                        if base_mnem == "sub":
                            state.flags = ("cmp", cur, rhs)
                            state.flags_res = res
                            state.cf_cond = SymCond("ult", cur, 0, rhs)
                        else:
                            state.flags = ("zero", res, SymVal("const", 0))
                            state.flags_res = None
                            state.cf_cond = None
                        idx += 1
                        continue
                    return None
                if dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[dst.mem.base]]
                    ptr_info = state.resolve_ptr_origin(base_val)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        tot_disp = p_off + s32(dst.mem.disp)
                        cur = state.read_ptr_sub(p_base, p_orig, tot_disp, dst.size)
                        if cur is not None:
                            res = state.emit_tmp(base_mnem, cur, rhs)
                            if state.write_ptr_sub(p_base, p_orig, tot_disp, dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                state.cf_cond = None
                                idx += 1
                                continue
                return None
            return None

        # --- and / or / xor (including lock-prefixed atomic RMW) ---
        if mnem in ("and", "or", "xor", "lock and", "lock or", "lock xor") and len(ops) == 2:
            base_mnem = mnem[5:] if mnem.startswith("lock ") else mnem
            dst, src = ops[0], ops[1]
            # Aligned-stack prologue: `and esp, 0xfffffff0` / `0xfffffff8` / `0xffffffe0` / `0xffffffc0`
            if (
                mnem == "and"
                and dst.type == X86_OP_REG
                and dst.reg == X86_REG_ESP
                and src.type == X86_OP_IMM
                and state.regs["ebp"].kind == "sp_ref"
            ):
                mask = u32(src.imm)
                if mask in (0xFFFFFFF8, 0xFFFFFFF0, 0xFFFFFFE0, 0xFFFFFFC0):
                    new_sp = ((STACK_TOP_VA + state.sp) & mask) - STACK_TOP_VA
                    if MIN_SP_REF_OFFSET <= new_sp <= state.sp:
                        state.sp = new_sp
                        state.local_sp_floor = min(state.local_sp_floor, new_sp)
                        state.flags = None
                        state.cf_cond = None
                        idx += 1
                        continue
            # xor reg, reg -> 0 (works even if reg was unknown!)
            if mnem == "xor" and dst.type == X86_OP_REG and src.type == X86_OP_REG and dst.reg == src.reg:
                if dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                    rname = REG32_NAME[dst.reg]
                    state.set_reg(rname, SymVal("const", 0))
                    state.flags = ("zero", SymVal("const", 0), SymVal("const", 0))
                    state.cf_cond = None
                    idx += 1
                    continue
                if dst.reg in REG8_PARENT:
                    if state.write_reg8(REG8_PARENT[dst.reg], SymVal("const", 0)):
                        state.flags = ("zero", SymVal("const", 0), SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                # `or reg, 0xffffffff` -> 0xFFFFFFFF and `and reg, 0` -> 0 even if `cur` is unknown!
                if rhs is not None and rhs.kind == "const":
                    if mnem == "or" and rhs.a == 0xFFFFFFFF:
                        res = SymVal("const", 0xFFFFFFFF)
                        state.set_reg(rname, res)
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if mnem == "and" and rhs.a == 0:
                        res = SymVal("const", 0)
                        state.set_reg(rname, res)
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                if rhs is not None and is_valid_value_for_emit(cur) and is_valid_value_for_emit(rhs):
                    res = state.emit_tmp(mnem, cur, rhs)
                    state.set_reg(rname, res)
                    state.flags = ("test", res, res)
                    state.cf_cond = None
                    idx += 1
                    continue
                return None
            if dst.type == X86_OP_REG and dst.reg in REG8_PARENT:
                cur8 = _read_operand_val(state, dst, writable_ranges, readable_ranges)
                rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if cur8 is not None and rhs is not None and is_valid_value_for_emit(cur8) and is_valid_value_for_emit(rhs):
                    rhs8 = SymVal("const", rhs.a & 0xFF) if rhs.kind == "const" else state.emit_tmp("and", rhs, SymVal("const", 0xFF))
                    res8 = state.emit_tmp("and", state.emit_tmp(mnem, cur8, rhs8), SymVal("const", 0xFF))
                    if state.write_reg8(REG8_PARENT[dst.reg], res8):
                        state.flags = ("zero", res8, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                return None
            if dst.type == X86_OP_MEM and dst.size in (1, 2, 4):
                rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if rhs is None or not is_valid_value_for_emit(rhs):
                    return None
                loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                if loc is not None:
                    if loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                        cur = state.read_global_sub(loc[1], dst.size)
                        if cur is None:
                            return None
                        res = state.emit_tmp(base_mnem, cur, rhs)
                        if not state.write_global_sub(loc[1], dst.size, res):
                            return None
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if loc[0] == "this":
                        cur = state.read_this_sub(loc[1], dst.size)
                        if cur is None:
                            return None
                        res = state.emit_tmp(base_mnem, cur, rhs)
                        if not state.write_this_sub(loc[1], dst.size, res):
                            return None
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if loc[0] == "stack" and dst.size == 4 and (loc[1] % 4) == 0:
                        if loc[1] > 0:
                            state.mutated_arg_slots = True
                        cur = state.read_stack(loc[1])
                        if cur is None or not is_valid_value_for_emit(cur):
                            return None
                        res = state.emit_tmp(base_mnem, cur, rhs)
                        if not is_valid_value_for_emit(res):
                            return None
                        state.stack[loc[1]] = res
                        state.dirty_stack_slots.add(loc[1])
                        state.local_sp_floor = min(state.local_sp_floor, loc[1])
                        if base_mnem == "sub":
                            state.flags = ("cmp", cur, rhs)
                            state.flags_res = res
                            state.cf_cond = SymCond("ult", cur, 0, rhs)
                        else:
                            state.flags = ("zero", res, SymVal("const", 0))
                            state.flags_res = None
                            state.cf_cond = None
                        idx += 1
                        continue
                    return None
                if dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[dst.mem.base]]
                    ptr_info = state.resolve_ptr_origin(base_val)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        tot_disp = p_off + s32(dst.mem.disp)
                        cur = state.read_ptr_sub(p_base, p_orig, tot_disp, dst.size)
                        if cur is not None:
                            res = state.emit_tmp(base_mnem, cur, rhs)
                            if state.write_ptr_sub(p_base, p_orig, tot_disp, dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                state.cf_cond = None
                                idx += 1
                                continue
                    elif state.in_null_branch and base_val.kind == "const":
                        n_addr = u32(base_val.a + s32(dst.mem.disp))
                        cur = state.read_null_sub(n_addr, dst.size)
                        if cur is not None:
                            res = state.emit_tmp(base_mnem, cur, rhs)
                            if state.write_null_sub(n_addr, dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                state.cf_cond = None
                                idx += 1
                                continue
                return None
            return None

        # --- rol / ror ---
        if mnem in ("rol", "ror") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            amt_val = None
            if src.type == X86_OP_IMM:
                amt_val = SymVal("const", src.imm & 31)
            elif src.type == X86_OP_REG and src.reg == X86_REG_CL:
                cl_v = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if cl_v is not None and is_valid_value_for_emit(cl_v):
                    amt_val = state.emit_tmp("and", cl_v, SymVal("const", 31))
            if amt_val is not None and dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                if is_valid_value_for_emit(cur):
                    state.set_reg(rname, state.emit_tmp(mnem, cur, amt_val))
                    state.flags = None
                    state.cf_cond = None
                    state.of_cond = None
                    idx += 1
                    continue
            return None

        # --- bt (bit test -> CF) ---
        if mnem == "bt" and len(ops) == 2:
            op0, op1 = ops[0], ops[1]
            lhs = _read_operand_val(state, op0, writable_ranges, readable_ranges)
            if lhs is not None and is_valid_value_for_emit(lhs) and op1.type == X86_OP_IMM:
                bit_mask = 1 << (op1.imm & 31)
                state.cf_cond = SymCond("bit_nonzero", lhs, bit_mask)
                state.flags = None
                idx += 1
                continue
            return None

        # --- bsr / bsf (bit scan -> dst, ZF = (src == 0)) ---
        if mnem in ("bsr", "bsf") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                sval = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if sval is not None and is_valid_value_for_emit(sval):
                    rname = REG32_NAME[dst.reg]
                    state.set_reg(rname, state.emit_tmp(mnem, sval))
                    state.flags = ("zero", sval, SymVal("const", 0))
                    state.cf_cond = None
                    idx += 1
                    continue
            return None

        # --- shl / shr / sar ---
        if mnem in ("shl", "shr", "sar") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            amt_val: SymVal | None = None
            if src.type == X86_OP_IMM:
                amt_val = SymVal("const", src.imm & 31)
            elif src.type == X86_OP_REG and src.reg == X86_REG_CL:
                cl_v = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if cl_v is not None and is_valid_value_for_emit(cl_v):
                    amt_val = state.emit_tmp("and", cl_v, SymVal("const", 31))
            if amt_val is not None:
                if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                    rname = REG32_NAME[dst.reg]
                    cur = state.regs[rname]
                    if cur.kind == "deref1":
                        cur = state.materialize_val(cur, reg_hint=rname)
                    if is_valid_value_for_emit(cur):
                        res = state.emit_tmp(mnem, cur, amt_val)
                        state.set_reg(rname, res)
                        state.flags = ("zero", res, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
                if dst.type == X86_OP_REG and dst.reg in REG8_PARENT:
                    cur8 = _read_operand_val(state, dst, writable_ranges, readable_ranges, signed_sub=(mnem == "sar"))
                    if cur8 is not None and is_valid_value_for_emit(cur8):
                        res8 = state.emit_tmp("and", state.emit_tmp(mnem, cur8, amt_val), SymVal("const", 0xFF))
                        if state.write_reg8(REG8_PARENT[dst.reg], res8):
                            state.flags = ("zero", res8, SymVal("const", 0))
                            state.cf_cond = None
                            idx += 1
                            continue
            return None

        # --- inc / dec / neg / not (including lock inc / lock dec) ---
        if mnem in ("inc", "dec", "neg", "not", "lock inc", "lock dec") and len(ops) == 1:
            base_mnem = mnem[5:] if mnem.startswith("lock ") else mnem
            dst = ops[0]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                if is_valid_value_for_emit(cur):
                    if mnem == "inc":
                        res = state.emit_tmp("add", cur, SymVal("const", 1))
                    elif mnem == "dec":
                        res = state.emit_tmp("sub", cur, SymVal("const", 1))
                    elif mnem == "neg":
                        res = state.emit_tmp("neg", cur)
                        state.cf_cond = SymCond("is_nonzero", cur)
                    else:
                        res = state.emit_tmp("not", cur)
                    state.set_reg(rname, res)
                    if mnem != "not":
                        state.flags = ("zero", res, SymVal("const", 0))
                    idx += 1
                    continue
            if mnem in ("neg", "not") and dst.type == X86_OP_REG and dst.reg in REG8_PARENT:
                cur8 = _read_operand_val(state, dst, writable_ranges, readable_ranges)
                if cur8 is not None and is_valid_value_for_emit(cur8):
                    res8 = state.emit_tmp("and", state.emit_tmp(mnem, cur8), SymVal("const", 0xFF))
                    if state.write_reg8(REG8_PARENT[dst.reg], res8):
                        if mnem == "neg":
                            state.flags = ("zero", res8, SymVal("const", 0))
                            state.cf_cond = SymCond("is_nonzero", cur8)
                        idx += 1
                        continue
            if base_mnem in ("inc", "dec") and dst.type == X86_OP_MEM and dst.size in (1, 2, 4):
                binop = "add" if base_mnem == "inc" else "sub"
                loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                if loc is not None:
                    if loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                        cur = state.read_global_sub(loc[1], dst.size)
                        if cur is not None:
                            res = state.emit_tmp(binop, cur, SymVal("const", 1))
                            if state.write_global_sub(loc[1], dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                idx += 1
                                continue
                    elif loc[0] == "this":
                        cur = state.read_this_sub(loc[1], dst.size)
                        if cur is not None:
                            res = state.emit_tmp(binop, cur, SymVal("const", 1))
                            if state.write_this_sub(loc[1], dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                idx += 1
                                continue
                    elif loc[0] == "stack" and dst.size == 4 and (loc[1] % 4) == 0:
                        if loc[1] > 0:
                            state.mutated_arg_slots = True
                        cur = state.read_stack(loc[1])
                        if cur is not None and is_valid_value_for_emit(cur):
                            res = state.emit_tmp(binop, cur, SymVal("const", 1))
                            if is_valid_value_for_emit(res):
                                state.stack[loc[1]] = res
                                state.dirty_stack_slots.add(loc[1])
                                state.local_sp_floor = min(state.local_sp_floor, loc[1])
                                state.flags = ("zero", res, SymVal("const", 0))
                                idx += 1
                                continue
                elif dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[dst.mem.base]]
                    ptr_info = state.resolve_ptr_origin(base_val)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        tot_disp = p_off + s32(dst.mem.disp)
                        cur = state.read_ptr_sub(p_base, p_orig, tot_disp, dst.size)
                        if cur is not None:
                            res = state.emit_tmp(binop, cur, SymVal("const", 1))
                            if state.write_ptr_sub(p_base, p_orig, tot_disp, dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                idx += 1
                                continue
            return None

        # --- sbb (MSVC CF-to-mask idiom: `sbb reg, reg`) ---
        if mnem == "sbb" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if (
                dst.type == X86_OP_REG
                and src.type == X86_OP_REG
                and dst.reg == src.reg
                and dst.reg in REG32_NAME
                and dst.reg != X86_REG_ESP
                and state.cf_cond is not None
            ):
                rname = REG32_NAME[dst.reg]
                cf_bit = state.emit_cond_tmp(state.cf_cond)
                res = state.emit_tmp("neg", cf_bit)
                state.set_reg(rname, res)
                state.flags = ("zero", res, SymVal("const", 0))
                state.cf_cond = None
                idx += 1
                continue
            if (
                dst.type == X86_OP_REG
                and src.type == X86_OP_REG
                and dst.reg == src.reg
                and dst.reg in REG8_PARENT
                and state.cf_cond is not None
            ):
                pname = REG8_PARENT[dst.reg]
                cf_bit = state.emit_cond_tmp(state.cf_cond)
                res8 = state.emit_tmp("and", state.emit_tmp("neg", cf_bit), SymVal("const", 0xFF))
                if state.write_reg8(pname, res8):
                    state.flags = ("zero", res8, SymVal("const", 0))
                    state.cf_cond = None
                    idx += 1
                    continue
            return None
        if mnem == "cwde" and len(ops) == 0:
            ax_v = state.regs["eax"]
            if not is_valid_value_for_emit(ax_v) and "eax" in state.reg16_lo:
                ax_v = state.reg16_lo["eax"]
            if is_valid_value_for_emit(ax_v):
                state.set_reg("eax", state.emit_tmp("sext16", ax_v))
                idx += 1
                continue
            return None

        # --- cdq (sign-extend EAX into EDX:EAX) ---
        if mnem == "cdq" and len(ops) == 0:
            eax_v = state.regs["eax"]
            if eax_v.kind == "deref1":
                eax_v = state.materialize_val(eax_v, reg_hint="eax")
            if is_valid_value_for_emit(eax_v):
                state.set_reg("edx", state.emit_tmp("sar", eax_v, SymVal("const", 31)))
                idx += 1
                continue
            return None

        # --- lock xadd / xadd (atomic refcount fetch-and-add) ---
        if mnem in ("lock xadd", "xadd") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if (
                dst.type == X86_OP_MEM
                and dst.size == 4
                and src.type == X86_OP_REG
                and src.reg in REG32_NAME
                and src.reg != X86_REG_ESP
            ):
                src_rname = REG32_NAME[src.reg]
                inc_val = state.regs[src_rname]
                if inc_val.kind == "deref1":
                    inc_val = state.materialize_val(inc_val, reg_hint=src_rname)
                if is_valid_value_for_emit(inc_val):
                    loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                    if loc is not None:
                        if loc[0] == "this":
                            old_v = state.read_this_sub(loc[1], 4)
                            if old_v is not None:
                                new_v = state.emit_tmp("add", old_v, inc_val)
                                state.set_reg(src_rname, old_v)
                                if state.write_this_sub(loc[1], 4, new_v):
                                    state.flags = ("zero", new_v, SymVal("const", 0))
                                    state.cf_cond = None
                                    state.has_xadd = True
                                    idx += 1
                                    continue
                        elif loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                            old_v = state.read_global_sub(loc[1], 4)
                            if old_v is not None:
                                new_v = state.emit_tmp("add", old_v, inc_val)
                                state.set_reg(src_rname, old_v)
                                if state.write_global_sub(loc[1], 4, new_v):
                                    state.flags = ("zero", new_v, SymVal("const", 0))
                                    state.cf_cond = None
                                    state.has_xadd = True
                                    idx += 1
                                    continue
                    elif dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                        base_val = state.regs[REG32_NAME[dst.mem.base]]
                        ptr_info = state.resolve_ptr_origin(base_val)
                        if ptr_info is not None:
                            p_base, p_orig, p_off = ptr_info
                            tot_disp = p_off + s32(dst.mem.disp)
                            old_v = state.read_ptr_sub(p_base, p_orig, tot_disp, 4)
                            if old_v is not None:
                                new_v = state.emit_tmp("add", old_v, inc_val)
                                if state.write_ptr_sub(p_base, p_orig, tot_disp, 4, new_v):
                                    state.set_reg(src_rname, old_v)
                                    state.flags = ("zero", new_v, SymVal("const", 0))
                                    state.cf_cond = None
                                    state.has_xadd = True
                                    idx += 1
                                    continue
            return None

        # --- setcc ---
        if mnem in SETCC_TO_JCC and len(ops) == 1:
            dst = ops[0]
            if dst.type == X86_OP_REG and dst.reg in REG8_PARENT:
                cond = _eval_cond(state.flags, SETCC_TO_JCC[mnem], state.flags_res, state.of_cond, state.cf_cond)
                if cond is not None:
                    bval = state.emit_cond_tmp(cond)
                    if state.write_reg8(REG8_PARENT[dst.reg], bval):
                        idx += 1
                        continue
            return None

        # --- cmovcc ---
        if mnem in CMOVCC_TO_JCC and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                sval = _read_operand_val(state, src, writable_ranges, readable_ranges)
                cond = _eval_cond(state.flags, CMOVCC_TO_JCC[mnem], state.flags_res, state.of_cond, state.cf_cond)
                if cond is not None and sval is not None and is_valid_value_for_emit(cur) and is_valid_value_for_emit(sval):
                    cbit = state.emit_cond_tmp(cond)
                    mask = state.emit_tmp("neg", cbit)
                    nmask = state.emit_tmp("not", mask)
                    res = state.emit_tmp("or", state.emit_tmp("and", sval, mask), state.emit_tmp("and", cur, nmask))
                    state.set_reg(rname, res)
                    idx += 1
                    continue
            return None

        # --- xchg reg32, reg32 ---
        if mnem == "xchg" and len(ops) == 2:
            op0, op1 = ops[0], ops[1]
            if (
                op0.type == X86_OP_REG
                and op1.type == X86_OP_REG
                and op0.reg in REG32_NAME
                and op1.reg in REG32_NAME
                and op0.reg != X86_REG_ESP
                and op1.reg != X86_REG_ESP
            ):
                r0, r1 = REG32_NAME[op0.reg], REG32_NAME[op1.reg]
                v0, v1 = state.regs[r0], state.regs[r1]
                state.set_reg(r0, v1)
                state.set_reg(r1, v0)
                idx += 1
                continue
            return None

        # --- bswap reg32 ---
        if mnem == "bswap" and len(ops) == 1:
            op0 = ops[0]
            if op0.type == X86_OP_REG and op0.reg in REG32_NAME and op0.reg != X86_REG_ESP:
                rname = REG32_NAME[op0.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                if is_valid_value_for_emit(cur):
                    state.set_reg(rname, state.emit_tmp("bswap", cur))
                    idx += 1
                    continue
            return None

        # --- adc reg32, src (when cf_cond is known) ---
        if mnem == "adc" and len(ops) == 2 and state.cf_cond is not None:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind in ("deref1", "deref2"):
                    cur = state.materialize_val(cur, reg_hint=rname)
                rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if rhs is not None and is_valid_value_for_emit(cur) and is_valid_value_for_emit(rhs):
                    cf_bit = state.emit_cond_tmp(state.cf_cond)
                    s1 = state.emit_tmp("add", cur, rhs) if not (rhs.kind == "const" and rhs.a == 0) else cur
                    res = state.emit_tmp("add", s1, cf_bit)
                    state.set_reg(rname, res)
                    state.flags = ("zero", res, SymVal("const", 0))
                    state.cf_cond = None
                    idx += 1
                    continue
            return None

        # --- mul (unsigned 32x32 -> edx:eax) ---
        if mnem == "mul" and len(ops) == 1:
            lhs = state.regs["eax"]
            if lhs.kind == "deref1":
                lhs = state.materialize_val(lhs, reg_hint="eax")
            rhs = _read_operand_val(state, ops[0], writable_ranges, readable_ranges)
            if rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                res_lo = state.emit_tmp("imul", lhs, rhs)
                res_hi = state.emit_tmp("mul_hi", lhs, rhs)
                state.set_reg("eax", res_lo)
                state.set_reg("edx", res_hi)
                state.flags = None
                state.cf_cond = SymCond("is_nonzero", res_hi)
                state.of_cond = SymCond("is_nonzero", res_hi)
                idx += 1
                continue
            return None

        # --- div / idiv (32-bit by non-zero constant divisor) ---
        if mnem in ("div", "idiv") and len(ops) == 1:
            lhs = state.regs["eax"]
            if lhs.kind == "deref1":
                lhs = state.materialize_val(lhs, reg_hint="eax")
            rhs = _read_operand_val(state, ops[0], writable_ranges, readable_ranges)
            if (
                rhs is not None
                and rhs.kind == "const"
                and rhs.a != 0
                and is_valid_value_for_emit(lhs)
            ):
                if mnem == "div" and state.regs["edx"] == SymVal("const", 0):
                    q = state.emit_tmp("udiv", lhs, rhs)
                    r = state.emit_tmp("urem", lhs, rhs)
                    state.set_reg("eax", q)
                    state.set_reg("edx", r)
                    state.flags = None
                    state.cf_cond = None
                    idx += 1
                    continue
                if mnem == "idiv" and s32(rhs.a) != -1:
                    # Sound when edx is sign-extension of eax (e.g. from `cdq` or `const` sign-extended)
                    edx_v = state.regs["edx"]
                    is_sext = (
                        (lhs.kind == "const" and edx_v == SymVal("const", 0xFFFFFFFF if s32(lhs.a) < 0 else 0))
                        or (
                            edx_v.kind == "tmp"
                            and any(
                                st.get("op") == "tmp"
                                and st.get("id") == edx_v.a
                                and st.get("binop") == "sar"
                                and SymVal.from_dict(st["lhs"]) == lhs
                                and st.get("rhs") == SymVal("const", 31).to_dict()
                                for st in state.steps
                            )
                        )
                    )
                    if is_sext:
                        q = state.emit_tmp("sdiv", lhs, rhs)
                        r = state.emit_tmp("srem", lhs, rhs)
                        state.set_reg("eax", q)
                        state.set_reg("edx", r)
                        state.flags = None
                        state.cf_cond = None
                        idx += 1
                        continue
            return None

        # --- leave (mov esp, ebp ; pop ebp) ---
        if mnem == "leave" and len(ops) == 0:
            ebp_val = state.regs["ebp"]
            if ebp_val.kind == "sp_ref":
                new_sp = ebp_val.a
                for k in [k for k in state.stack if k < new_sp]:
                    state.stack.pop(k, None)
                state.sp = new_sp
                state.pending_cdecl_bytes = 0
                if state.local_sp_floor < state.sp:
                    state.local_sp_floor = state.sp
                state.set_reg("ebp", state.pop())
                idx += 1
                continue
            return None

        # --- SSE / x87 32/64/128-bit pass-through, zero-init & scalar float arithmetic ---
        if mnem in ("xorps", "pxor", "xorpd", "andps", "orps") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if mnem in ("xorps", "pxor", "xorpd") and dst.type == X86_OP_REG and src.type == X86_OP_REG and dst.reg == src.reg and dst.reg in XMM_REGS:
                z = SymVal("const", 0)
                state.xmm[dst.reg] = z
                state.xmm_vec[dst.reg] = (z, z, z, z)
                idx += 1
                continue
            if mnem in ("xorps", "andps", "orps") and dst.type == X86_OP_REG and dst.reg in XMM_REGS:
                lhs = state.xmm.get(dst.reg)
                rhs: SymVal | None = None
                if src.type == X86_OP_REG and src.reg in XMM_REGS:
                    rhs = state.xmm.get(src.reg)
                elif src.type == X86_OP_MEM:
                    loc = _eval_mem_addr(state, src.mem, writable_ranges, readable_ranges)
                    if loc is not None and (loc[1] % 4) == 0:
                        if loc[0] == "global":
                            rhs = state.read_global_sub(loc[1], 4)
                        elif loc[0] == "this":
                            rhs = state.read_this_sub(loc[1], 4)
                        elif loc[0] == "stack":
                            rhs = state.read_stack(loc[1])
                if lhs is not None and rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                    bop = {"xorps": "xor", "andps": "and", "orps": "or"}[mnem]
                    state.xmm[dst.reg] = state.emit_tmp(bop, lhs, rhs)
                    state.xmm_vec.pop(dst.reg, None)
                    state.has_sse_float = True
                    idx += 1
                    continue
            return None

        if mnem in ("addss", "subss", "mulss", "divss", "minss", "maxss") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in XMM_REGS:
                lhs = state.xmm.get(dst.reg)
                rhs = None
                if src.type == X86_OP_REG and src.reg in XMM_REGS:
                    rhs = state.xmm.get(src.reg)
                elif src.type == X86_OP_MEM and src.size == 4:
                    rhs = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if lhs is not None and rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                    fop = {
                        "addss": "fadd", "subss": "fsub", "mulss": "fmul",
                        "divss": "fdiv", "minss": "fmin", "maxss": "fmax",
                    }[mnem]
                    state.xmm[dst.reg] = state.emit_tmp(fop, lhs, rhs)
                    state.xmm_vec.pop(dst.reg, None)
                    state.has_sse_float = True
                    idx += 1
                    continue
            return None

        if mnem in ("comiss", "ucomiss") and len(ops) == 2:
            op0, op1 = ops[0], ops[1]
            if op0.type == X86_OP_REG and op0.reg in XMM_REGS:
                lhs = state.xmm.get(op0.reg)
                rhs = None
                if op1.type == X86_OP_REG and op1.reg in XMM_REGS:
                    rhs = state.xmm.get(op1.reg)
                elif op1.type == X86_OP_MEM and op1.size == 4:
                    rhs = _read_operand_val(state, op1, writable_ranges, readable_ranges)
                if lhs is not None and rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                    state.flags = ("fcmp", lhs, rhs)
                    state.flags_res = None
                    state.cf_cond = SymCond("flt_unord", lhs, 0, rhs)
                    state.has_sse_float = True
                    idx += 1
                    continue
            return None

        if mnem == "cvtsi2ss" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in XMM_REGS:
                sval = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if sval is not None and is_valid_value_for_emit(sval):
                    state.xmm[dst.reg] = state.emit_tmp("i2f", sval)
                    state.xmm_vec.pop(dst.reg, None)
                    state.has_sse_float = True
                    idx += 1
                    continue
            return None

        if mnem == "cvttss2si" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                sval = None
                if src.type == X86_OP_REG and src.reg in XMM_REGS:
                    sval = state.xmm.get(src.reg)
                elif src.type == X86_OP_MEM and src.size == 4:
                    sval = _read_operand_val(state, src, writable_ranges, readable_ranges)
                if sval is not None and is_valid_value_for_emit(sval):
                    state.set_reg(REG32_NAME[dst.reg], state.emit_tmp("f2i", sval))
                    state.has_sse_float = True
                    idx += 1
                    continue
            return None

        if mnem in ("movaps", "movups", "movdqa", "movdqu", "movsd", "movq", "movlps") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            n_words = 2 if mnem in ("movsd", "movq", "movlps") else 4
            if dst.type == X86_OP_REG and src.type == X86_OP_REG and dst.reg in XMM_REGS and src.reg in XMM_REGS:
                if src.reg in state.xmm_vec:
                    state.xmm_vec[dst.reg] = state.xmm_vec[src.reg]
                if src.reg in state.xmm and is_valid_value_for_emit(state.xmm[src.reg]):
                    state.xmm[dst.reg] = state.xmm[src.reg]
                    idx += 1
                    continue
                if src.reg in state.xmm_vec:
                    idx += 1
                    continue
                return None
            # Load 2 or 4 dwords into xmm_vec
            if dst.type == X86_OP_REG and dst.reg in XMM_REGS and src.type == X86_OP_MEM:
                words: list[SymVal] = []
                loc = _eval_mem_addr(state, src.mem, writable_ranges, readable_ranges)
                ok_ld = True
                if loc is not None and (loc[1] % 4) == 0:
                    for k in range(n_words):
                        if loc[0] == "this":
                            w = state.read_this_sub(loc[1] + 4 * k, 4)
                        elif loc[0] == "global":
                            w = state.read_global_sub(loc[1] + 4 * k, 4)
                        elif loc[0] == "stack":
                            w = state.read_stack(loc[1] + 4 * k)
                        else:
                            w = None
                        if w is None or not is_valid_value_for_emit(w):
                            ok_ld = False
                            break
                        words.append(w)
                else:
                    bd = _resolve_mem_base_disp(state, src.mem)
                    if bd is not None and bd[0] in REG32_NAME and bd[0] != X86_REG_ESP:
                        ptr_info = state.resolve_ptr_origin(state.regs[REG32_NAME[bd[0]]])
                        if ptr_info is not None and ((ptr_info[2] + bd[1]) % 4) == 0:
                            for k in range(n_words):
                                w = state.read_ptr_sub(ptr_info[0], ptr_info[1], ptr_info[2] + bd[1] + 4 * k, 4)
                                if w is None or not is_valid_value_for_emit(w):
                                    ok_ld = False
                                    break
                                words.append(w)
                        else:
                            ok_ld = False
                    else:
                        ok_ld = False
                if ok_ld and len(words) == n_words:
                    state.xmm_vec[dst.reg] = tuple(words)
                    state.xmm[dst.reg] = words[0]
                    idx += 1
                    continue
                return None
            # Store 2 or 4 dwords from xmm_vec
            if src.type == X86_OP_REG and src.reg in XMM_REGS and dst.type == X86_OP_MEM:
                vec = state.xmm_vec.get(src.reg)
                if vec is None and state.xmm.get(src.reg) == SymVal("const", 0):
                    vec = (SymVal("const", 0),) * n_words
                if vec is not None and len(vec) >= n_words:
                    loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                    if loc is not None and (loc[1] % 4) == 0:
                        if loc[0] == "this":
                            if all(state.write_this_sub(loc[1] + 4 * k, 4, vec[k]) for k in range(n_words)):
                                idx += 1
                                continue
                        elif loc[0] == "global" and all(_is_in_ranges(loc[1] + 4 * k, writable_ranges) for k in range(n_words)):
                            if all(state.write_global_sub(loc[1] + 4 * k, 4, vec[k]) for k in range(n_words)):
                                idx += 1
                                continue
                        elif loc[0] == "stack" and MIN_SP_REF_OFFSET <= loc[1] < 0 and (loc[1] + 4 * n_words) <= 0:
                            for k in range(n_words):
                                state.stack[loc[1] + 4 * k] = vec[k]
                            state.local_sp_floor = min(state.local_sp_floor, loc[1])
                            idx += 1
                            continue
                    else:
                        bd = _resolve_mem_base_disp(state, dst.mem)
                        if bd is not None and bd[0] in REG32_NAME and bd[0] != X86_REG_ESP:
                            ptr_info = state.resolve_ptr_origin(state.regs[REG32_NAME[bd[0]]])
                            if ptr_info is not None:
                                tot_disp = ptr_info[2] + bd[1]
                                if (tot_disp % 4) == 0 and all(
                                    state.write_ptr_sub(ptr_info[0], ptr_info[1], tot_disp + 4 * k, 4, vec[k])
                                    for k in range(n_words)
                                ):
                                    idx += 1
                                    continue
            return None

        if mnem in ("movss", "movd") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in XMM_REGS:
                if src.type == X86_OP_REG and src.reg in XMM_REGS:
                    val = state.xmm.get(src.reg)
                    if val is not None and is_valid_value_for_emit(val):
                        state.xmm[dst.reg] = val
                        idx += 1
                        continue
                elif src.type == X86_OP_REG and src.reg in REG32_NAME and src.reg != X86_REG_ESP:
                    val = state.regs[REG32_NAME[src.reg]]
                    if val.kind == "deref1":
                        val = state.materialize_val(val, reg_hint=REG32_NAME[src.reg])
                    if is_valid_value_for_emit(val):
                        state.xmm[dst.reg] = val
                        idx += 1
                        continue
                elif src.type == X86_OP_MEM and src.size == 4:
                    val = _read_operand_val(state, src, writable_ranges, readable_ranges)
                    if val is not None and is_valid_value_for_emit(val):
                        state.xmm[dst.reg] = val
                        idx += 1
                        continue
                return None
            if src.type == X86_OP_REG and src.reg in XMM_REGS:
                sval = state.xmm.get(src.reg)
                if sval is None or not is_valid_value_for_emit(sval):
                    return None
                if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                    state.set_reg(REG32_NAME[dst.reg], sval)
                    idx += 1
                    continue
                if dst.type == X86_OP_MEM and dst.size == 4:
                    if sval.kind in ("this", "this_field"):
                        state.used_this = True
                    loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                    if loc is not None:
                        if loc[0] == "this":
                            if not state.write_this_sub(loc[1], 4, sval):
                                return None
                            idx += 1
                            continue
                        if loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                            if not state.write_global_sub(loc[1], 4, sval):
                                return None
                            idx += 1
                            continue
                        if loc[0] == "stack" and MIN_SP_REF_OFFSET <= loc[1] < 0:
                            state.stack[loc[1]] = sval
                            if loc[1] != state.sp:
                                state.local_sp_floor = min(state.local_sp_floor, loc[1])
                            idx += 1
                            continue
                        if loc[0] == "stack" and loc[1] >= 4 and (loc[1] - 4) % 4 == 0:
                            arg_idx = (loc[1] - 4) // 4
                            if arg_idx < MAX_FUNC_ARGS:
                                state.max_arg_index = max(state.max_arg_index, arg_idx)
                                state.stack[loc[1]] = sval
                                state.mutated_arg_slots = True
                                idx += 1
                                continue
                        return None
                    if dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                        base_val = state.regs[REG32_NAME[dst.mem.base]]
                        ptr_info = state.resolve_ptr_origin(base_val)
                        if ptr_info is not None:
                            p_base, p_orig, p_off = ptr_info
                            if state.write_ptr_sub(p_base, p_orig, p_off + s32(dst.mem.disp), 4, sval):
                                idx += 1
                                continue
                return None
            return None

        if mnem in ("fldz", "fld1") and len(ops) == 0:
            if len(state.fpu_stack) >= 8:
                return None
            state.fpu_stack.append(SymVal("const", 0x00000000 if mnem == "fldz" else 0x3F800000))
            idx += 1
            continue

        if mnem == "fld" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in ST_REG_INDEX:
            st_i = ST_REG_INDEX[ops[0].reg]
            if len(state.fpu_stack) >= 8 or st_i >= len(state.fpu_stack):
                return None
            state.fpu_stack.append(state.fpu_stack[-1 - st_i])
            idx += 1
            continue

        if mnem == "fxch" and len(ops) <= 1:
            st_i = 1
            if len(ops) == 1:
                if ops[0].type != X86_OP_REG or ops[0].reg not in ST_REG_INDEX:
                    return None
                st_i = ST_REG_INDEX[ops[0].reg]
            if st_i >= len(state.fpu_stack):
                return None
            state.fpu_stack[-1], state.fpu_stack[-1 - st_i] = state.fpu_stack[-1 - st_i], state.fpu_stack[-1]
            idx += 1
            continue

        if mnem in ("fchs", "fabs") and len(ops) == 0:
            if not state.fpu_stack or isinstance(state.fpu_stack[-1], tuple):
                return None
            top_v = state.fpu_stack[-1]
            if not is_valid_value_for_emit(top_v):
                return None
            if mnem == "fchs":
                state.fpu_stack[-1] = state.emit_tmp("xor", top_v, SymVal("const", 0x80000000))
            else:
                state.fpu_stack[-1] = state.emit_tmp("and", top_v, SymVal("const", 0x7FFFFFFF))
            idx += 1
            continue

        if mnem in ("fcomi", "fcompi", "fucomi", "fucompi") and len(ops) in (1, 2):
            st_op = ops[1] if len(ops) == 2 else ops[0]
            if st_op.type == X86_OP_REG and st_op.reg in ST_REG_INDEX:
                st_i = ST_REG_INDEX[st_op.reg]
                if st_i < len(state.fpu_stack):
                    v0 = state.fpu_stack[-1]
                    vi = state.fpu_stack[-1 - st_i]
                    if (
                        not isinstance(v0, tuple)
                        and not isinstance(vi, tuple)
                        and is_valid_value_for_emit(v0)
                        and is_valid_value_for_emit(vi)
                    ):
                        state.flags = ("fcmp", v0, vi)
                        state.flags_res = None
                        state.cf_cond = SymCond("flt_unord", v0, 0, vi)
                        if mnem in ("fcompi", "fucompi"):
                            state.fpu_stack.pop()
                        idx += 1
                        continue
            return None

        if mnem == "fld" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in ST_REG_INDEX:
            st_i = ST_REG_INDEX[ops[0].reg]
            if len(state.fpu_stack) >= 8 or st_i >= len(state.fpu_stack):
                return None
            state.fpu_stack.append(state.fpu_stack[-1 - st_i])
            idx += 1
            continue

        if mnem == "fxch":
            st_i = 1
            if len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in ST_REG_INDEX:
                st_i = ST_REG_INDEX[ops[0].reg]
            elif (
                len(ops) == 2
                and ops[0].type == X86_OP_REG
                and ops[1].type == X86_OP_REG
                and ops[0].reg == X86_REG_ST0
                and ops[1].reg in ST_REG_INDEX
            ):
                st_i = ST_REG_INDEX[ops[1].reg]
            elif len(ops) != 0:
                return None
            if st_i >= len(state.fpu_stack) or len(state.fpu_stack) < 2:
                return None
            state.fpu_stack[-1], state.fpu_stack[-1 - st_i] = state.fpu_stack[-1 - st_i], state.fpu_stack[-1]
            idx += 1
            continue

        if mnem in ("fchs", "fabs") and len(ops) == 0:
            if not state.fpu_stack or not isinstance(state.fpu_stack[-1], SymVal):
                return None
            top_v = state.fpu_stack[-1]
            if not is_valid_value_for_emit(top_v):
                return None
            state.fpu_stack[-1] = state.emit_tmp(mnem, top_v)
            state.has_sse_float = True
            idx += 1
            continue

        if mnem == "fild" and len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size in (2, 4):
            if len(state.fpu_stack) >= 8:
                return None
            val = _read_operand_val(state, ops[0], writable_ranges, readable_ranges, signed_sub=(ops[0].size == 2))
            if val is None or not is_valid_value_for_emit(val):
                return None
            state.fpu_stack.append(state.emit_tmp("i2f", val))
            state.has_sse_float = True
            idx += 1
            continue

        if mnem in (
            "fadd", "fsub", "fmul", "fdiv", "fsubr", "fdivr",
            "faddp", "fsubp", "fmulp", "fdivp", "fsubrp", "fdivrp",
        ):
            is_pop = mnem.endswith("p")
            base_fop = mnem[:-1] if is_pop else mnem
            rev = base_fop.endswith("r")
            f_binop = base_fop[:-1] if rev else base_fop  # fadd | fsub | fmul | fdiv
            if len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size == 4 and not is_pop:
                if not state.fpu_stack or not isinstance(state.fpu_stack[-1], SymVal):
                    return None
                lhs = state.fpu_stack[-1]
                rhs = _read_operand_val(state, ops[0], writable_ranges, readable_ranges)
                if rhs is None or not is_valid_value_for_emit(lhs) or not is_valid_value_for_emit(rhs):
                    return None
                if (lhs.kind == "tmp" and lhs.a in state.x87_arith_tmps) or (rhs.kind == "tmp" and rhs.a in state.x87_arith_tmps):
                    return None
                a_v, b_v = (rhs, lhs) if rev else (lhs, rhs)
                res_f = state.emit_tmp(f_binop, a_v, b_v)
                if res_f.kind == "tmp":
                    state.x87_arith_tmps.add(res_f.a)
                state.fpu_stack[-1] = res_f
                state.has_sse_float = True
                idx += 1
                continue
            if len(ops) == 0 and is_pop:
                if len(state.fpu_stack) < 2:
                    return None
                st0, st1 = state.fpu_stack[-1], state.fpu_stack[-2]
                if not isinstance(st0, SymVal) or not isinstance(st1, SymVal):
                    return None
                if not is_valid_value_for_emit(st0) or not is_valid_value_for_emit(st1):
                    return None
                if (st0.kind == "tmp" and st0.a in state.x87_arith_tmps) or (st1.kind == "tmp" and st1.a in state.x87_arith_tmps):
                    return None
                a_v, b_v = (st0, st1) if rev else (st1, st0)
                res_f = state.emit_tmp(f_binop, a_v, b_v)
                if res_f.kind == "tmp":
                    state.x87_arith_tmps.add(res_f.a)
                state.fpu_stack[-2] = res_f
                state.fpu_stack.pop()
                state.has_sse_float = True
                idx += 1
                continue
            if len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in ST_REG_INDEX:
                st_i = ST_REG_INDEX[ops[0].reg]
                if st_i >= len(state.fpu_stack) or len(state.fpu_stack) < 2:
                    return None
                st0, sti = state.fpu_stack[-1], state.fpu_stack[-1 - st_i]
                if not isinstance(st0, SymVal) or not isinstance(sti, SymVal):
                    return None
                if not is_valid_value_for_emit(st0) or not is_valid_value_for_emit(sti):
                    return None
                if (st0.kind == "tmp" and st0.a in state.x87_arith_tmps) or (sti.kind == "tmp" and sti.a in state.x87_arith_tmps):
                    return None
                if is_pop:
                    # faddp st(i) -> st(i) = st(i) op st(0); pop
                    a_v, b_v = (st0, sti) if rev else (sti, st0)
                    res_f = state.emit_tmp(f_binop, a_v, b_v)
                    if res_f.kind == "tmp":
                        state.x87_arith_tmps.add(res_f.a)
                    state.fpu_stack[-1 - st_i] = res_f
                    state.fpu_stack.pop()
                else:
                    # fadd st(i) -> st(0) = st(0) op st(i)
                    a_v, b_v = (sti, st0) if rev else (st0, sti)
                    res_f = state.emit_tmp(f_binop, a_v, b_v)
                    if res_f.kind == "tmp":
                        state.x87_arith_tmps.add(res_f.a)
                    state.fpu_stack[-1] = res_f
                state.has_sse_float = True
                idx += 1
                continue
            if len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                if ops[0].reg in ST_REG_INDEX and ops[1].reg in ST_REG_INDEX:
                    d_i = ST_REG_INDEX[ops[0].reg]
                    s_i = ST_REG_INDEX[ops[1].reg]
                    if d_i >= len(state.fpu_stack) or s_i >= len(state.fpu_stack):
                        return None
                    dst_v, src_v = state.fpu_stack[-1 - d_i], state.fpu_stack[-1 - s_i]
                    if not isinstance(dst_v, SymVal) or not isinstance(src_v, SymVal):
                        return None
                    if not is_valid_value_for_emit(dst_v) or not is_valid_value_for_emit(src_v):
                        return None
                    if (dst_v.kind == "tmp" and dst_v.a in state.x87_arith_tmps) or (src_v.kind == "tmp" and src_v.a in state.x87_arith_tmps):
                        return None
                    a_v, b_v = (src_v, dst_v) if rev else (dst_v, src_v)
                    res_f = state.emit_tmp(f_binop, a_v, b_v)
                    if res_f.kind == "tmp":
                        state.x87_arith_tmps.add(res_f.a)
                    state.fpu_stack[-1 - d_i] = res_f
                    if is_pop:
                        state.fpu_stack.pop()
                    state.has_sse_float = True
                    idx += 1
                    continue
            return None

        if mnem == "fld" and len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size in (4, 8):
            if len(state.fpu_stack) >= 8:
                return None
            if ops[0].size == 4:
                val = _read_operand_val(state, ops[0], writable_ranges, readable_ranges)
                if val is None or not is_valid_value_for_emit(val):
                    return None
                state.fpu_stack.append(val)
                idx += 1
                continue
            # 8-byte qword double pass-through
            loc = _eval_mem_addr(state, ops[0].mem, writable_ranges, readable_ranges)
            if loc is not None and (loc[1] % 4) == 0:
                if loc[0] == "this":
                    w0, w1 = state.read_this_sub(loc[1], 4), state.read_this_sub(loc[1] + 4, 4)
                elif loc[0] == "global":
                    w0, w1 = state.read_global_sub(loc[1], 4), state.read_global_sub(loc[1] + 4, 4)
                elif loc[0] == "stack":
                    w0, w1 = state.read_stack(loc[1]), state.read_stack(loc[1] + 4)
                else:
                    w0, w1 = None, None
                if w0 is not None and w1 is not None and is_valid_value_for_emit(w0) and is_valid_value_for_emit(w1):
                    state.fpu_stack.append((w0, w1))
                    idx += 1
                    continue
            bd = _resolve_mem_base_disp(state, ops[0].mem)
            if bd is not None:
                base_reg, disp = bd
                if base_reg in REG32_NAME and base_reg != X86_REG_ESP and (disp % 4) == 0:
                    bval = state.regs[REG32_NAME[base_reg]]
                    if bval.kind in ("deref1", "deref2"):
                        bval = state.materialize_val(bval, reg_hint=REG32_NAME[base_reg])
                    pinfo = state.resolve_ptr_origin(bval)
                    if pinfo is not None:
                        pb, po, poff = pinfo
                        w0 = state.read_ptr_sub(pb, po, poff + disp, 4)
                        w1 = state.read_ptr_sub(pb, po, poff + disp + 4, 4)
                        if w0 is not None and w1 is not None and is_valid_value_for_emit(w0) and is_valid_value_for_emit(w1):
                            state.fpu_stack.append((w0, w1))
                            idx += 1
                            continue
            return None

        if mnem in ("fstp", "fst") and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in ST_REG_INDEX:
            st_i = ST_REG_INDEX[ops[0].reg]
            if st_i >= len(state.fpu_stack):
                return None
            top_v = state.fpu_stack[-1]
            state.fpu_stack[-1 - st_i] = top_v
            if mnem == "fstp":
                state.fpu_stack.pop()
            idx += 1
            continue

        if mnem in ("fstp", "fst") and len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size in (4, 8):
            if not state.fpu_stack:
                return None
            raw_sv = state.fpu_stack.pop() if mnem == "fstp" else state.fpu_stack[-1]
            if ops[0].size == 8:
                if isinstance(raw_sv, tuple):
                    w0, w1 = raw_sv
                elif raw_sv == SymVal("const", 0x00000000):
                    w0, w1 = SymVal("const", 0x00000000), SymVal("const", 0x00000000)
                elif raw_sv == SymVal("const", 0x3F800000):
                    w0, w1 = SymVal("const", 0x00000000), SymVal("const", 0x3FF00000)
                elif isinstance(raw_sv, SymVal) and is_valid_value_for_emit(raw_sv):
                    w0 = state.emit_tmp("f32_to_f64_lo", raw_sv)
                    w1 = state.emit_tmp("f32_to_f64_hi", raw_sv)
                    state.has_sse_float = True
                else:
                    return None
                loc = _eval_mem_addr(state, ops[0].mem, writable_ranges, readable_ranges)
                if loc is not None and (loc[1] % 4) == 0:
                    if loc[0] == "this" and state.write_this_sub(loc[1], 4, w0) and state.write_this_sub(loc[1] + 4, 4, w1):
                        idx += 1
                        continue
                    if (
                        loc[0] == "global"
                        and _is_in_ranges(loc[1], writable_ranges)
                        and _is_in_ranges(loc[1] + 4, writable_ranges)
                        and state.write_global_sub(loc[1], 4, w0)
                        and state.write_global_sub(loc[1] + 4, 4, w1)
                    ):
                        idx += 1
                        continue
                    if loc[0] == "stack" and MIN_SP_REF_OFFSET <= loc[1] < 0 and loc[1] + 4 < 0:
                        state.stack[loc[1]] = w0
                        state.stack[loc[1] + 4] = w1
                        if loc[1] != state.sp:
                            state.local_sp_floor = min(state.local_sp_floor, loc[1])
                        idx += 1
                        continue
                bd = _resolve_mem_base_disp(state, ops[0].mem)
                if bd is not None:
                    base_reg, disp = bd
                    if base_reg in REG32_NAME and base_reg != X86_REG_ESP and (disp % 4) == 0:
                        bval = state.regs[REG32_NAME[base_reg]]
                        if bval.kind in ("deref1", "deref2"):
                            bval = state.materialize_val(bval, reg_hint=REG32_NAME[base_reg])
                        pinfo = state.resolve_ptr_origin(bval)
                        if pinfo is not None:
                            pb, po, poff = pinfo
                            if state.write_ptr_sub(pb, po, poff + disp, 4, w0) and state.write_ptr_sub(pb, po, poff + disp + 4, 4, w1):
                                idx += 1
                                continue
                return None
            if isinstance(raw_sv, tuple):
                return None
            sval = raw_sv
            if not is_valid_value_for_emit(sval):
                return None
            if sval.kind in ("this", "this_field"):
                state.used_this = True
            loc = _eval_mem_addr(state, ops[0].mem, writable_ranges, readable_ranges)
            if loc is not None:
                if loc[0] == "this":
                    if not state.write_this_sub(loc[1], 4, sval):
                        return None
                    idx += 1
                    continue
                if loc[0] == "global" and _is_in_ranges(loc[1], writable_ranges):
                    if not state.write_global_sub(loc[1], 4, sval):
                        return None
                    idx += 1
                    continue
                if loc[0] == "stack" and MIN_SP_REF_OFFSET <= loc[1] < 0:
                    state.stack[loc[1]] = sval
                    if loc[1] != state.sp:
                        state.local_sp_floor = min(state.local_sp_floor, loc[1])
                    idx += 1
                    continue
                if loc[0] == "stack" and loc[1] >= 4 and (loc[1] - 4) % 4 == 0:
                    arg_idx = (loc[1] - 4) // 4
                    if arg_idx < MAX_FUNC_ARGS:
                        state.max_arg_index = max(state.max_arg_index, arg_idx)
                        state.stack[loc[1]] = sval
                        state.mutated_arg_slots = True
                        idx += 1
                        continue
                return None
            if ops[0].mem.index == X86_REG_INVALID and ops[0].mem.base in REG32_NAME and ops[0].mem.base != X86_REG_ESP:
                base_val = state.regs[REG32_NAME[ops[0].mem.base]]
                ptr_info = state.resolve_ptr_origin(base_val)
                if ptr_info is not None:
                    p_base, p_orig, p_off = ptr_info
                    if state.write_ptr_sub(p_base, p_orig, p_off + s32(ops[0].mem.disp), 4, sval):
                        idx += 1
                        continue
            return None

        # --- rep stosd / rep movsd (constant small count) ---
        if mnem == "rep stosd":
            cnt_v = state.regs["ecx"]
            val_v = state.regs["eax"]
            dst_v = state.regs["edi"]
            if cnt_v.kind == "const" and 0 <= cnt_v.a <= 32 and is_valid_value_for_emit(val_v):
                n = cnt_v.a
                if dst_v.kind == "this" and (dst_v.a % 4) == 0:
                    if all(state.write_this_sub(dst_v.a + 4 * k, 4, val_v) for k in range(n)):
                        state.set_reg("edi", SymVal("this", dst_v.a + 4 * n))
                        state.set_reg("ecx", SymVal("const", 0))
                        idx += 1
                        continue
                else:
                    ptr_info = state.resolve_ptr_origin(dst_v)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        if (p_off % 4) == 0 and all(state.write_ptr_sub(p_base, p_orig, p_off + 4 * k, 4, val_v) for k in range(n)):
                            state.set_reg("edi", state.emit_tmp("add", dst_v, SymVal("const", 4 * n)))
                            state.set_reg("ecx", SymVal("const", 0))
                            idx += 1
                            continue
            return None

        if mnem in ("rep movsd", "rep movsb", "movsd", "movsb") and (mnem.startswith("rep ") or len(ops) == 0 or (len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_MEM)):
            is_rep = mnem.startswith("rep ")
            unit = 4 if mnem.endswith("d") else 1
            cnt_v = state.regs["ecx"] if is_rep else SymVal("const", 1)
            src_v = state.regs["esi"]
            dst_v = state.regs["edi"]
            max_n = 64 if unit == 4 else 64
            if cnt_v.kind == "const" and 0 <= cnt_v.a <= max_n:
                n = cnt_v.a
                src_ptr = state.resolve_ptr_origin(src_v) if src_v.kind not in ("this", "sp_ref", "const") else None
                dst_ptr = state.resolve_ptr_origin(dst_v) if dst_v.kind not in ("this", "sp_ref", "const") else None
                ok_copy = True
                for k in range(n):
                    off_k = unit * k
                    if src_v.kind == "this":
                        w = state.read_this_sub(src_v.a + off_k, unit)
                    elif src_v.kind == "sp_ref" and unit == 4 and ((src_v.a + off_k) % 4) == 0:
                        w = state.read_stack(src_v.a + off_k)
                    elif src_v.kind == "const" and _is_in_ranges(u32(src_v.a + off_k), readable_ranges):
                        w = state.read_global_sub(u32(src_v.a + off_k), unit)
                    elif src_ptr is not None:
                        w = state.read_ptr_sub(src_ptr[0], src_ptr[1], src_ptr[2] + off_k, unit)
                    else:
                        w = None
                    if w is None or not is_valid_value_for_emit(w):
                        ok_copy = False
                        break
                    if dst_v.kind == "this":
                        ok_w = state.write_this_sub(dst_v.a + off_k, unit, w)
                    elif dst_v.kind == "sp_ref" and unit == 4 and ((dst_v.a + off_k) % 4) == 0:
                        if dst_v.a + off_k > 0:
                            state.mutated_arg_slots = True
                        state.stack[dst_v.a + off_k] = w
                        state.dirty_stack_slots.add(dst_v.a + off_k)
                        state.local_sp_floor = min(state.local_sp_floor, dst_v.a + off_k)
                        ok_w = True
                    elif dst_v.kind == "const" and _is_in_ranges(u32(dst_v.a + off_k), writable_ranges):
                        ok_w = state.write_global_sub(u32(dst_v.a + off_k), unit, w)
                    elif dst_ptr is not None:
                        ok_w = state.write_ptr_sub(dst_ptr[0], dst_ptr[1], dst_ptr[2] + off_k, unit, w)
                    else:
                        ok_w = False
                    if not ok_w:
                        ok_copy = False
                        break
                if ok_copy:
                    tot_b = unit * n
                    if src_v.kind == "this":
                        state.set_reg("esi", SymVal("this", src_v.a + tot_b))
                    elif src_v.kind == "sp_ref":
                        state.set_reg("esi", SymVal("sp_ref", src_v.a + tot_b))
                    elif src_v.kind == "const":
                        state.set_reg("esi", SymVal("const", u32(src_v.a + tot_b)))
                    else:
                        state.set_reg("esi", state.emit_tmp("add", src_v, SymVal("const", tot_b)))
                    if dst_v.kind == "this":
                        state.set_reg("edi", SymVal("this", dst_v.a + tot_b))
                    elif dst_v.kind == "sp_ref":
                        state.set_reg("edi", SymVal("sp_ref", dst_v.a + tot_b))
                    elif dst_v.kind == "const":
                        state.set_reg("edi", SymVal("const", u32(dst_v.a + tot_b)))
                    else:
                        state.set_reg("edi", state.emit_tmp("add", dst_v, SymVal("const", tot_b)))
                    if is_rep:
                        state.set_reg("ecx", SymVal("const", 0))
                    idx += 1
                    continue
            if mnem != "movsd":
                return None

        if mnem in ("rep stosd", "rep stosb", "stosd", "stosb"):
            is_rep = mnem.startswith("rep ")
            unit = 4 if mnem.endswith("d") else 1
            cnt_v = state.regs["ecx"] if is_rep else SymVal("const", 1)
            dst_v = state.regs["edi"]
            fill_v = state.regs["eax"] if unit == 4 else (state.reg8_lo.get("eax") or state.regs["eax"])
            if cnt_v.kind == "const" and 0 <= cnt_v.a <= 64 and is_valid_value_for_emit(fill_v):
                n = cnt_v.a
                if unit == 1:
                    fill_v = SymVal("const", fill_v.a & 0xFF) if fill_v.kind == "const" else state.emit_tmp("and", fill_v, SymVal("const", 0xFF))
                dst_ptr = state.resolve_ptr_origin(dst_v) if dst_v.kind not in ("this", "sp_ref", "const") else None
                ok_fill = True
                for k in range(n):
                    off_k = unit * k
                    if dst_v.kind == "this":
                        ok_w = state.write_this_sub(dst_v.a + off_k, unit, fill_v)
                    elif dst_v.kind == "sp_ref" and unit == 4 and ((dst_v.a + off_k) % 4) == 0:
                        if dst_v.a + off_k > 0:
                            state.mutated_arg_slots = True
                        state.stack[dst_v.a + off_k] = fill_v
                        state.dirty_stack_slots.add(dst_v.a + off_k)
                        state.local_sp_floor = min(state.local_sp_floor, dst_v.a + off_k)
                        ok_w = True
                    elif dst_v.kind == "const" and _is_in_ranges(u32(dst_v.a + off_k), writable_ranges):
                        ok_w = state.write_global_sub(u32(dst_v.a + off_k), unit, fill_v)
                    elif dst_ptr is not None:
                        ok_w = state.write_ptr_sub(dst_ptr[0], dst_ptr[1], dst_ptr[2] + off_k, unit, fill_v)
                    else:
                        ok_w = False
                    if not ok_w:
                        ok_fill = False
                        break
                if ok_fill:
                    tot_b = unit * n
                    if dst_v.kind == "this":
                        state.set_reg("edi", SymVal("this", dst_v.a + tot_b))
                    elif dst_v.kind == "sp_ref":
                        state.set_reg("edi", SymVal("sp_ref", dst_v.a + tot_b))
                    elif dst_v.kind == "const":
                        state.set_reg("edi", SymVal("const", u32(dst_v.a + tot_b)))
                    else:
                        state.set_reg("edi", state.emit_tmp("add", dst_v, SymVal("const", tot_b)))
                    if is_rep:
                        state.set_reg("ecx", SymVal("const", 0))
                    idx += 1
                    continue
            return None

        # --- imul ---
        if mnem == "imul" and len(ops) in (1, 2, 3):
            if len(ops) == 1:
                lhs = state.regs["eax"]
                if lhs.kind == "deref1":
                    lhs = state.materialize_val(lhs, reg_hint="eax")
                rhs = _read_operand_val(state, ops[0], writable_ranges, readable_ranges)
                if rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                    res_lo = state.emit_tmp("imul", lhs, rhs)
                    res_hi = state.emit_tmp("imul_hi", lhs, rhs)
                    state.set_reg("eax", res_lo)
                    state.set_reg("edx", res_hi)
                    state.flags = None
                    state.cf_cond = None
                    idx += 1
                    continue
                return None
            dst = ops[0]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                if len(ops) == 2:
                    lhs = state.regs[rname]
                    if lhs.kind == "deref1":
                        lhs = state.materialize_val(lhs, reg_hint=rname)
                    rhs = _read_operand_val(state, ops[1], writable_ranges, readable_ranges)
                else:
                    lhs = _read_operand_val(state, ops[1], writable_ranges, readable_ranges)
                    rhs = _read_operand_val(state, ops[2], writable_ranges, readable_ranges)
                if lhs is not None and rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                    res = state.emit_tmp("imul", lhs, rhs)
                    state.set_reg(rname, res)
                    state.flags = None
                    state.cf_cond = None
                    idx += 1
                    continue
            return None

        # --- lea ---
        if mnem == "lea" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            # Alignment NOP: `lea esp, [esp]` / `lea ecx, [ecx]` / `lea reg, [reg + 0]`
            if (
                dst.type == X86_OP_REG
                and src.type == X86_OP_MEM
                and src.mem.base == dst.reg
                and src.mem.index == X86_REG_INVALID
                and s32(src.mem.disp) == 0
            ):
                idx += 1
                continue
            # Epilogue stack restore: `lea esp, [ebp - K]` / `lea esp, [reg + disp]`
            if (
                dst.type == X86_OP_REG
                and dst.reg == X86_REG_ESP
                and src.type == X86_OP_MEM
                and src.mem.index == X86_REG_INVALID
                and src.mem.base in REG32_NAME
            ):
                if src.mem.base == X86_REG_ESP:
                    new_sp = state.sp + s32(src.mem.disp)
                    if MIN_SP_REF_OFFSET <= new_sp <= 0:
                        state.sp = new_sp
                        idx += 1
                        continue
                else:
                    bv_esp = state.regs[REG32_NAME[src.mem.base]]
                    if bv_esp.kind == "sp_ref":
                        new_sp = bv_esp.a + s32(src.mem.disp)
                        if MIN_SP_REF_OFFSET <= new_sp <= 0:
                            state.sp = new_sp
                            idx += 1
                            continue
            if (
                dst.type == X86_OP_REG
                and dst.reg in REG32_NAME
                and dst.reg != X86_REG_ESP
                and src.type == X86_OP_MEM
            ):
                rname = REG32_NAME[dst.reg]
                mem = src.mem
                disp = s32(mem.disp)
                bd_lea = _resolve_mem_base_disp(state, mem)
                if bd_lea is not None:
                    breg_l, eff_disp = bd_lea
                    if breg_l == X86_REG_ESP:
                        new_off = state.sp + eff_disp
                        if MIN_SP_REF_OFFSET <= new_off <= MAX_SP_REF_OFFSET:
                            state.set_reg(rname, SymVal("sp_ref", new_off))
                            idx += 1
                            continue
                    elif breg_l in REG32_NAME:
                        base_val = state.regs[REG32_NAME[breg_l]]
                        if base_val.kind == "this":
                            new_off = base_val.a + eff_disp
                            if MIN_THIS_ADJUST <= new_off <= MAX_THIS_ADJUST:
                                state.set_reg(rname, SymVal("this", new_off))
                                state.used_this = True
                                idx += 1
                                continue
                        if base_val.kind == "sp_ref":
                            new_off = base_val.a + eff_disp
                            if MIN_SP_REF_OFFSET <= new_off <= MAX_SP_REF_OFFSET:
                                state.set_reg(rname, SymVal("sp_ref", new_off))
                                idx += 1
                                continue
                        if base_val.kind == "const":
                            state.set_reg(rname, SymVal("const", u32(base_val.a + eff_disp)))
                            idx += 1
                            continue
                # General arithmetic LEA: [base + index*scale + disp] (no ESP base!)
                if mem.base != X86_REG_ESP and mem.index != X86_REG_ESP:
                    acc: SymVal | None = None
                    ok_lea = True
                    if mem.base != X86_REG_INVALID:
                        if mem.base in REG32_NAME:
                            bv = state.regs[REG32_NAME[mem.base]]
                            if bv.kind in ("deref1", "deref2"):
                                bv = state.materialize_val(bv, reg_hint=REG32_NAME[mem.base])
                            if is_valid_value_for_emit(bv):
                                acc = bv
                            else:
                                ok_lea = False
                        else:
                            ok_lea = False
                    if ok_lea and mem.index != X86_REG_INVALID:
                        if mem.index in REG32_NAME:
                            iv = state.regs[REG32_NAME[mem.index]]
                            if iv.kind in ("deref1", "deref2"):
                                iv = state.materialize_val(iv, reg_hint=REG32_NAME[mem.index])
                            if is_valid_value_for_emit(iv):
                                scaled = state.emit_tmp("imul", iv, SymVal("const", mem.scale)) if mem.scale > 1 else iv
                                acc = scaled if acc is None else state.emit_tmp("add", acc, scaled)
                            else:
                                ok_lea = False
                        else:
                            ok_lea = False
                    if ok_lea:
                        if disp != 0 or acc is None:
                            dv = SymVal("const", u32(disp))
                            acc = dv if acc is None else state.emit_tmp("add", acc, dv)
                        if acc is not None and is_valid_value_for_emit(acc):
                            state.set_reg(rname, acc)
                            idx += 1
                            continue
            return None

        # --- test ---
        if mnem == "test" and len(ops) == 2:
            op0, op1 = ops[0], ops[1]
            if op0.type == X86_OP_REG and op1.type == X86_OP_REG and op0.reg == op1.reg:
                if op0.reg in REG32_NAME and op0.reg != X86_REG_ESP:
                    rname = REG32_NAME[op0.reg]
                    v = state.regs[rname]
                    if v.kind in ("deref1", "deref2"):
                        v = state.materialize_val(v, reg_hint=rname)
                    state.flags = ("test", v, v)
                    state.cf_cond = None
                    idx += 1
                    continue
                if op0.reg in REG16_PARENT:
                    pname = REG16_PARENT[op0.reg]
                    v = state.regs[pname]
                    if v.kind in ("deref1", "deref2"):
                        v = state.materialize_val(v, reg_hint=pname)
                    if is_valid_value_for_emit(v):
                        state.flags = ("test", v, SymVal("const", 0xFFFF))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if pname in state.reg16_lo:
                        state.flags = ("test", state.reg16_lo[pname], SymVal("const", 0xFFFF))
                        state.cf_cond = None
                        idx += 1
                        continue
                if op0.reg in REG8_PARENT:
                    pname = REG8_PARENT[op0.reg]
                    v = state.regs[pname]
                    if v.kind in ("deref1", "deref2"):
                        v = state.materialize_val(v, reg_hint=pname)
                    if is_valid_value_for_emit(v):
                        state.flags = ("test", v, SymVal("const", 0xFF))
                        state.cf_cond = None
                        idx += 1
                        continue
                    if pname in state.reg8_lo:
                        state.flags = ("test", state.reg8_lo[pname], SymVal("const", 0xFF))
                        state.cf_cond = None
                        idx += 1
                        continue
            if op0.type == X86_OP_REG and op1.type == X86_OP_REG and op0.reg in REG32_NAME and op1.reg in REG32_NAME and op0.reg != X86_REG_ESP and op1.reg != X86_REG_ESP:
                v0 = _read_operand_val(state, op0, writable_ranges, readable_ranges)
                v1 = _read_operand_val(state, op1, writable_ranges, readable_ranges)
                if v0 is not None and v1 is not None and is_valid_value_for_emit(v0) and is_valid_value_for_emit(v1):
                    masked = state.emit_tmp("and", v0, v1)
                    state.flags = ("test", masked, masked)
                    state.flags_res = None
                    state.cf_cond = None
                    idx += 1
                    continue
            if op0.type == X86_OP_MEM and op0.size in (1, 2, 4):
                v = _read_operand_val(state, op0, writable_ranges, readable_ranges)
                rhs = _read_operand_val(state, op1, writable_ranges, readable_ranges)
                if v is not None and rhs is not None and is_valid_value_for_emit(v) and is_valid_value_for_emit(rhs):
                    if rhs.kind == "const":
                        mask = u32(rhs.a) & ((1 << (op0.size * 8)) - 1)
                        state.flags = ("test", v, SymVal("const", mask))
                    else:
                        masked = state.emit_tmp("and", v, rhs)
                        state.flags = ("zero", masked, SymVal("const", 0))
                    state.cf_cond = None
                    idx += 1
                    continue
            if op0.type == X86_OP_REG and op0.reg in REG32_NAME and op1.type == X86_OP_IMM:
                rname = REG32_NAME[op0.reg]
                v = state.regs[rname]
                if v.kind in ("deref1", "deref2"):
                    v = state.materialize_val(v, reg_hint=rname)
                state.flags = ("test", v, SymVal("const", u32(op1.imm)))
                state.cf_cond = None
                idx += 1
                continue
            if op0.type == X86_OP_REG and op0.reg in REG8_PARENT and op1.type == X86_OP_IMM:
                pname = REG8_PARENT[op0.reg]
                v = state.regs[pname]
                if v.kind in ("deref1", "deref2"):
                    v = state.materialize_val(v, reg_hint=pname)
                if is_valid_value_for_emit(v):
                    state.flags = ("test", v, SymVal("const", op1.imm & 0xFF))
                    state.cf_cond = None
                    idx += 1
                    continue
                if pname in state.reg8_lo:
                    state.flags = ("test", state.reg8_lo[pname], SymVal("const", op1.imm & 0xFF))
                    state.cf_cond = None
                    idx += 1
                    continue
            return None

        # --- cmp ---
        if mnem == "cmp" and len(ops) == 2:
            op0, op1 = ops[0], ops[1]
            lhs = _read_operand_val(state, op0, writable_ranges, readable_ranges)
            rhs = _read_operand_val(state, op1, writable_ranges, readable_ranges)
            if lhs is not None and rhs is not None and is_valid_value_for_emit(lhs) and is_valid_value_for_emit(rhs):
                if op0.size == 1 and rhs.kind == "const":
                    rhs = SymVal("const", rhs.a & 0xFF)
                elif op0.size == 2 and rhs.kind == "const":
                    rhs = SymVal("const", rhs.a & 0xFFFF)
                state.flags = ("cmp", lhs, rhs)
                state.cf_cond = SymCond("ult", lhs, 0, rhs)
                idx += 1
                continue
            return None

        # --- nop ---
        if mnem == "nop":
            idx += 1
            continue

        # Any other instruction is unhandled -> reject soundly
        return None

    return None


def _walk_steps_all(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten steps including any nested `loop_do_while` body steps."""
    out: list[dict[str, Any]] = []
    for st in steps:
        out.append(st)
        if st["op"] == "loop_do_while":
            def _walk_lb(node: dict[str, Any]) -> None:
                nk = node["kind"]
                if nk in ("loop_latch", "loop_break"):
                    out.extend(_walk_steps_all(node["steps"]))
                elif nk == "loop_early_exit":
                    out.extend(_walk_steps_all(node.get("steps", [])))
                    def _walk_ir(sub: dict[str, Any]) -> None:
                        if sub["kind"] == "leaf_end":
                            out.extend(_walk_steps_all(sub["steps"]))
                        else:
                            out.extend(_walk_steps_all(sub["prefix_steps"]))
                            _walk_ir(sub["taken"])
                            _walk_ir(sub["fall"])
                    _walk_ir(node["ir"])
                else:
                    out.extend(_walk_steps_all(node["prefix_steps"]))
                    _walk_lb(node["taken"])
                    _walk_lb(node["fall"])
            _walk_lb(st["body"])
    return out


def _collect_ir_loops(ir: dict[str, Any]) -> list[dict[str, Any]]:
    loops: list[dict[str, Any]] = []
    if ir["kind"] == "leaf_end":
        loops.extend(s for s in _walk_steps_all(ir["steps"]) if s["op"] == "loop_do_while")
    else:
        loops.extend(s for s in _walk_steps_all(ir["prefix_steps"]) if s["op"] == "loop_do_while")
        loops.extend(_collect_ir_loops(ir["taken"]))
        loops.extend(_collect_ir_loops(ir["fall"]))
    return loops


def _collect_calls(ir: dict[str, Any]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    if ir["kind"] == "leaf_end":
        calls.extend(s for s in _walk_steps_all(ir["steps"]) if s["op"] == "call")
    else:
        calls.extend(s for s in _walk_steps_all(ir["prefix_steps"]) if s["op"] == "call")
        calls.extend(_collect_calls(ir["taken"]))
        calls.extend(_collect_calls(ir["fall"]))
    return calls


def _collect_stores(ir: dict[str, Any]) -> list[dict[str, Any]]:
    stores: list[dict[str, Any]] = []
    if ir["kind"] == "leaf_end":
        stores.extend(s for s in _walk_steps_all(ir["steps"]) if s["op"] in ("store_this", "store_global"))
    else:
        stores.extend(s for s in _walk_steps_all(ir["prefix_steps"]) if s["op"] in ("store_this", "store_global"))
        stores.extend(_collect_stores(ir["taken"]))
        stores.extend(_collect_stores(ir["fall"]))
    return stores


def _collect_this_read_offsets(ir: dict[str, Any]) -> set[int]:
    offs: set[int] = set()

    def visit_val(vd: dict[str, Any] | None) -> None:
        if not vd:
            return
        if vd["kind"] == "this_field":
            offs.add(int(vd["a"]))
        elif vd["kind"] == "ptr2" and vd.get("s") == "this_field":
            offs.add(int(vd["a"]))
        elif vd["kind"] == "ptr3" and str(vd.get("s", "")).startswith("this_field:"):
            offs.add(int(str(vd["s"]).split(":", 1)[1]))

    def visit_steps(steps: list[dict[str, Any]]) -> None:
        for st in steps:
            op = st["op"]
            if op == "call":
                visit_val(st["this_val"])
                visit_val(st.get("vptr_val"))
                visit_val(st.get("obj_val"))
                visit_val(st.get("fnptr_val"))
                for a in st["args"]:
                    visit_val(a)
            elif op in ("store_this", "store_global", "snap"):
                visit_val(st["val"])
            elif op == "tmp":
                visit_val(st["lhs"])
                visit_val(st.get("rhs"))
            elif op == "tmp_cond":
                visit_val(st["cond"]["lhs"])
                visit_val(st["cond"].get("rhs"))
            elif op == "ptr_read":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st.get("idx"))
                visit_val(st.get("idx_origin"))
                if st["origin"]["kind"] == "this_idx":
                    d0 = int(st["disp"])
                    if "scale" in st:
                        sc_i = int(st["scale"])
                        mx_i = int(st.get("idx_max", 3))
                        for k_i in range(mx_i + 1):
                            offs.add(d0 + k_i * sc_i)
                    else:
                        offs.add(d0)
            elif op == "ptr_write":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st["val"])
                visit_val(st.get("idx"))
                visit_val(st.get("idx_origin"))
            elif op == "raw_write":
                visit_val(st["val"])
            elif op == "ptr_write_sub":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st["val"])
            elif op == "loop_do_while":
                visit_val(st["init_val"])
                for _, ev2_d in st.get("extra_vars", ()):
                    visit_val(ev2_d)
                meta = st.get("meta", {})
                if isinstance(meta.get("bound"), dict):
                    visit_val(meta["bound"])
                if isinstance(meta.get("ptr_origin"), dict):
                    visit_val(meta["ptr_origin"])
                def _visit_lb(node: dict[str, Any]) -> None:
                    nk = node["kind"]
                    if nk == "loop_latch":
                        visit_steps(node["steps"])
                        visit_val(node["next_val"])
                        for _, nv2_d in node.get("extra_next_vals", ()):
                            visit_val(nv2_d)
                        if node.get("back_cond") is not None:
                            visit_val(node["back_cond"]["lhs"])
                            visit_val(node["back_cond"].get("rhs"))
                    elif nk == "loop_break":
                        visit_steps(node["steps"])
                    elif nk == "loop_early_exit":
                        visit_steps(node.get("steps", []))
                        offs.update(_collect_this_read_offsets(node["ir"]))
                    else:
                        visit_steps(node["prefix_steps"])
                        visit_val(node["cond"]["lhs"])
                        visit_val(node["cond"].get("rhs"))
                        _visit_lb(node["taken"])
                        _visit_lb(node["fall"])
                _visit_lb(st["body"])

    if ir["kind"] == "leaf_end":
        visit_steps(ir["steps"])
        rv = ir["ret_val"]
        visit_val(rv.to_dict() if isinstance(rv, SymVal) else rv)
    else:
        visit_steps(ir["prefix_steps"])
        visit_val(ir["cond"]["lhs"])
        visit_val(ir["cond"].get("rhs"))
        offs |= _collect_this_read_offsets(ir["taken"])
        offs |= _collect_this_read_offsets(ir["fall"])
    return offs


def _collect_ptr_accesses(ir: dict[str, Any]) -> tuple[list[tuple[dict[str, Any], int]], list[tuple[dict[str, Any], int]]]:
    """Return `(ptr_reads, ptr_writes)` as lists of `(origin_dict, disp)`."""
    reads: list[tuple[dict[str, Any], int]] = []
    writes: list[tuple[dict[str, Any], int]] = []

    def visit_steps(steps: list[dict[str, Any]]) -> None:
        for st in _walk_steps_all(steps):
            op = st["op"]
            if op == "ptr_read":
                if st["origin"]["kind"] == "this_idx":
                    continue
                if "scale" in st:
                    sc_i = int(st["scale"])
                    mx_i = int(st.get("idx_max", 3))
                    for k_i in range(mx_i + 1):
                        reads.append((st["origin"], (int(st["disp"]) + k_i * sc_i) & ~3))
                else:
                    reads.append((st["origin"], int(st["disp"])))
            elif op == "ptr_write":
                if st["origin"]["kind"] == "this_idx":
                    continue
                if "scale" in st:
                    sc_i = int(st["scale"])
                    mx_i = int(st.get("idx_max", 3))
                    for k_i in range(mx_i + 1):
                        writes.append((st["origin"], (int(st["disp"]) + k_i * sc_i) & ~3))
                else:
                    writes.append((st["origin"], int(st["disp"])))
            elif op == "ptr_write_sub":
                for d_s in range(int(st["disp"]), int(st["span_end"]) + 4, 4):
                    writes.append((st["origin"], d_s))

    if ir["kind"] == "leaf_end":
        visit_steps(ir["steps"])
    else:
        visit_steps(ir["prefix_steps"])
        r1, w1 = _collect_ptr_accesses(ir["taken"])
        r2, w2 = _collect_ptr_accesses(ir["fall"])
        reads.extend(r1)
        reads.extend(r2)
        writes.extend(w1)
        writes.extend(w2)
    return reads, writes


def _collect_idx_origins(ir: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect all `idx_origin` dicts from indexed `ptr_read` / `ptr_write` steps."""
    out: list[dict[str, Any]] = []

    def _visit(node: dict[str, Any]) -> None:
        steps = node["steps"] if node["kind"] == "leaf_end" else node["prefix_steps"]
        for st in _walk_steps_all(steps):
            if st["op"] in ("ptr_read", "ptr_write") and "idx" in st:
                io = st.get("idx_origin") or st["idx"]
                out.append(io)
        if node["kind"] != "leaf_end":
            _visit(node["taken"])
            _visit(node["fall"])

    _visit(ir)
    return out


def _classify_ir(ir: dict[str, Any]) -> str | None:
    calls = _collect_calls(ir)
    if not calls:
        return None  # Leaf function (belongs to bulk_leaf_recovery.py)
    stores = _collect_stores(ir)
    this_stores = [s for s in stores if s["op"] == "store_this"]
    global_stores = [s for s in stores if s["op"] == "store_global"]
    ptr_reads, ptr_writes = _collect_ptr_accesses(ir)

    call_kinds = [c.get("call_kind", "direct") for c in calls]
    vcalls = [c for c in calls if c.get("call_kind", "direct") in ("vcall_direct", "vcall_member")]
    iat_calls = [c for c in calls if c.get("call_kind", "direct") == "iat"]

    # Structured do-while call loops (linked-list / pointer-range / counted)
    if ir.get("has_structured_loop"):
        return "loop_call_structured"

    # Constant-count unrolled call loops (e.g. `for (i = 0; i < N; ++i) fn(...)`)
    if ir.get("unrolled_loops", 0) > 0:
        return "loop_call_unrolled"

    # Switch jump-table dispatch
    if ir.get("has_switch"):
        return "switch_call_dispatch"

    # Atomic refcount release / addref (`lock xadd`)
    if ir.get("has_xadd"):
        return "atomic_refcount_release"

    # MSVC 8.0 SEH (`fs:[0]`) wrapper
    if ir.get("has_seh"):
        return "seh_wrapper_call"

    # SSE scalar float call wrapper / comparison
    if ir.get("has_sse_float"):
        return "sse_float_call"

    # Indirect function-pointer call (`call reg` / `call [mem]`)
    if any(c.get("call_kind", "direct") == "fnptr" for c in calls):
        return "fnptr_call"

    # Virtual dispatch patterns (direct vcall, member/global vcall, or mixed call+vcall sequence)
    if vcalls:
        if len(calls) == 1:
            if call_kinds[0] == "vcall_direct":
                return "vcall_forward"
            return "vcall_member_forward"
        return "call_vcall_sequence"

    # IAT indirect call / tail-jmp patterns
    if iat_calls:
        if len(calls) == 1 and calls[0]["is_tail"] and ir["kind"] == "leaf_end":
            return "iat_tail_jmp"
        return "iat_call_wrapper"

    # Pointer-dereference wrapper / mutator patterns (`arg` / `this_field` / `global` / `call_ret` / `ptr2` derefs)
    if ptr_reads or ptr_writes:
        if any(o["kind"] == "ptr3" for o, _ in ptr_reads) or any(o["kind"] == "ptr3" for o, _ in ptr_writes):
            return "ptr3_deref_call"
        if any(o["kind"] == "ptr2" for o, _ in ptr_reads) or any(o["kind"] == "ptr2" for o, _ in ptr_writes):
            return "ptr2_deref_call"
        return "ptr_deref_call"

    # Guarded / branched patterns
    if ir["kind"] == "branch_end":
        cond = SymCond.from_dict(ir["cond"])
        taken_calls = _collect_calls(ir["taken"])
        fall_calls = _collect_calls(ir["fall"])
        prefix_calls = [s for s in ir["prefix_steps"] if s["op"] == "call"]

        # Scalar deleting destructor: prefix has >=1 call (dtor), cond tests arg0 bit 0
        # (possibly via tmp/and), one branch calls free(this) and the other does nothing.
        if (
            len(prefix_calls) >= 1
            and cond.kind in ("bit_zero", "bit_nonzero")
            and (cond.lhs == SymVal("arg", 0) or ir["max_arg_index"] == 0)
            and (cond.mask & 1) == 1
            and (len(taken_calls) + len(fall_calls) == 1)
        ):
            return "scalar_deleting_dtor"

        # Function-local static singleton initializer: tests global guard bit/byte,
        # sets global guard, calls ctor (+ optional atexit).
        if global_stores and (cond.lhs.kind in ("global", "tmp")) and (
            (len(taken_calls) == 0 and len(fall_calls) >= 1)
            or (len(fall_calls) == 0 and len(taken_calls) >= 1)
        ):
            return "static_singleton_init"

        # Guarded array / buffer destructor: uses signed/unsigned comparison on buffer bounds
        if cond.kind in ("slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"):
            return "guarded_array_dtor"

        # Guarded null tail-jmp: 0 prefix calls, 1 tail-jmp on one branch, 0 calls on other
        if len(prefix_calls) == 0 and (len(taken_calls) + len(fall_calls) == 1):
            only_call = taken_calls[0] if taken_calls else fall_calls[0]
            if only_call["is_tail"]:
                return "guarded_null_tail_jmp"
            return "guarded_null_call"

        # 2-call guarded sequence (e.g. singleton destroy or alloc+ctor)
        if len(calls) == 2:
            return "call_pair_sequence"

        if len(calls) >= 3:
            return "guarded_multi_call"

        return "guarded_null_call"

    # Straight-line patterns
    if len(calls) == 1:
        c = calls[0]
        this_v = SymVal.from_dict(c["this_val"])
        arg_vs = [SymVal.from_dict(a) for a in c["args"]]
        ret_v = ir["ret_val"]

        if c["is_tail"]:
            if not stores and this_v == SymVal("this", 0):
                return "tail_jmp_direct"
            if not stores and this_v.kind in ("global", "const"):
                return "tail_jmp_global_this"
            if this_v.kind in ("this", "this_field") or this_stores:
                return "tail_jmp_this_adjust"
            return "tail_jmp_with_const_arg"

        # Non-tail single call
        if len(this_stores) >= 2:
            return "call_ctor_init_fields"
        if len(this_stores) == 1:
            return "call_ctor_set_vtable"
        if this_v.kind in ("global", "const"):
            return "call_global_this"
        if ret_v is not None and ret_v.kind == "const":
            return "call_and_return_const"
        if any(a.kind == "const" for a in arg_vs):
            return "call_with_const_arg"
        return "call_single_forward"

    if len(calls) == 2:
        if len(this_stores) >= 2:
            return "call_ctor_init_fields"
        return "call_pair_sequence"

    if len(calls) >= 3:
        if len(this_stores) >= 2:
            return "call_ctor_init_fields"
        return "call_multi_sequence"

    return None


def _ir_to_jsonable(ir: dict[str, Any]) -> dict[str, Any]:
    out = dict(ir)
    if out["kind"] == "leaf_end":
        rv = out["ret_val"]
        out["ret_val"] = rv.to_dict() if rv is not None else None
    else:
        out["taken"] = _ir_to_jsonable(out["taken"])
        out["fall"] = _ir_to_jsonable(out["fall"])
    return out


def _is_plausible_function_entry(tdata: bytes, tstart: int, va: int) -> bool:
    """Return True if `va` is a plausible `.text` function entry (not mid-function padding/switch case)."""
    off = va - tstart
    if off < 0 or off >= len(tdata):
        return False
    if tdata[off] in (0xCC, 0x90, 0x00):
        return False
    if off == 0:
        return True
    prev = tdata[off - 1]
    if prev in (0xCC, 0x90, 0xC3):
        return True
    if off >= 3 and tdata[off - 3] == 0xC2 and tdata[off - 1] == 0x00:
        return True
    if (va & 0xF) == 0:
        return True
    return False


def _discover_rtti_vtable_targets(
    pe: pefile.PE,
    base: int,
    tstart: int,
    tend: int,
    tdata: bytes,
    readable_ranges: list[tuple[int, int]],
) -> set[int]:
    """Extract virtual method entries from verified MSVC x86 RTTI vtable arrays in `.rdata`."""
    rdata_sec = None
    for sec in pe.sections:
        if sec.Name.rstrip(b"\x00") == b".rdata":
            rdata_sec = sec
            break
    if rdata_sec is None:
        return set()
    rstart = base + rdata_sec.VirtualAddress
    rdata = rdata_sec.get_data()
    rend = rstart + len(rdata)
    rtti_targets: set[int] = set()
    i = 4
    limit = len(rdata) - 4
    while i <= limit:
        col_va = struct.unpack_from("<I", rdata, i - 4)[0]
        if rstart <= col_va <= rend - 20 and (col_va & 3) == 0:
            col_off = col_va - rstart
            sig, _off, _cd_off, td_va, chd_va = struct.unpack_from("<IIIII", rdata, col_off)
            if (
                sig == 0
                and rstart <= chd_va < rend
                and _is_in_ranges(td_va, readable_ranges)
            ):
                first_slot = struct.unpack_from("<I", rdata, i)[0]
                if tstart <= first_slot < tend and tdata[first_slot - tstart] not in (0xCC, 0x90, 0x00):
                    j = i
                    while j <= limit:
                        slot_va = struct.unpack_from("<I", rdata, j)[0]
                        if not (tstart <= slot_va < tend):
                            break
                        if tdata[slot_va - tstart] in (0xCC, 0x90, 0x00):
                            break
                        rtti_targets.add(slot_va)
                        j += 4
                    i = j
                    continue
        i += 4
    return rtti_targets


def _discover_rdata_data_ptr_targets(
    pe: pefile.PE,
    base: int,
    tstart: int,
    tend: int,
    tdata: bytes,
) -> set[int]:
    """Scan `.rdata` and `.data` at 4-byte alignment for valid `.text` function-entry pointers."""
    ptr_targets: set[int] = set()
    for sec in pe.sections:
        sname = sec.Name.rstrip(b"\x00")
        if sname not in (b".rdata", b".data"):
            continue
        sdata = sec.get_data()
        for off in range(0, len(sdata) - 3, 4):
            va = struct.unpack_from("<I", sdata, off)[0]
            if tstart <= va < tend and _is_plausible_function_entry(tdata, tstart, va):
                ptr_targets.add(va)
    return ptr_targets


def _discover_aligned_prologue_targets(tstart: int, tdata: bytes) -> set[int]:
    """Scan 16-byte aligned `.text` function entries immediately following `0xCC`/`0x90` padding."""
    pad_targets: set[int] = set()
    for off in range(16, len(tdata), 16):
        if tdata[off] in (0xCC, 0x90, 0x00):
            continue
        prev1 = tdata[off - 1]
        prev2 = tdata[off - 2]
        if prev1 == 0xCC and (
            prev2 in (0xCC, 0xC3, 0x90)
            or (off >= 4 and tdata[off - 4] == 0xC2 and prev2 == 0x00)
        ):
            pad_targets.add(tstart + off)
        elif prev1 == 0x90 and (
            prev2 in (0x90, 0xC3)
            or (off >= 4 and tdata[off - 4] == 0xC2 and prev2 == 0x00)
        ):
            pad_targets.add(tstart + off)
    return pad_targets


def _find_exec_sec(
    addr: int, exec_sections: list[tuple[int, int, bytes]]
) -> tuple[int, int, bytes] | None:
    for s_va, s_end, s_data in exec_sections:
        if s_va <= addr < s_end:
            return (s_va, s_end, s_data)
    return None


def _analyze_callgraph_va(
    va: int,
    md: Cs,
    exec_sections: list[tuple[int, int, bytes]],
    exec_ranges: list[tuple[int, int]],
    writable_ranges: list[tuple[int, int]],
    readable_ranges: list[tuple[int, int]],
    ex_starts: list[int],
    ex_ends: list[int],
) -> tuple[int, int, str, dict[str, Any]] | None:
    sec_info = _find_exec_sec(va, exec_sections)
    if sec_info is None:
        return None
    s_start, s_end, s_data = sec_info
    sw_tables: dict[int, tuple[str, list[int], int | None]] = {}
    extracted = _extract_function_insns(
        md, s_data, s_start, s_end, va, switch_tables=sw_tables, exec_ranges=exec_ranges
    )
    if extracted is None:
        return None
    insns, end_va = extracted
    if _range_overlaps_merged(va, end_va, ex_starts, ex_ends):
        return None
    addr_to_idx = {ins.address: i for i, ins in enumerate(insns)}
    ir = _exec_path(
        insns,
        addr_to_idx,
        0,
        _SymState(),
        s_start,
        s_end,
        va,
        writable_ranges,
        readable_ranges,
        MAX_BRANCHES,
        switch_tables=sw_tables or None,
        exec_ranges=exec_ranges,
    )
    if ir is None:
        return None
    # If the function mutates `this` (or needs a private `obj_mut` slice for `ptr_write`
    # through `this_field`), all `this_field` reads must fit within [0, MAX_MUT_OFFSET].
    _ptr_reads, _ptr_writes = _collect_ptr_accesses(ir)
    has_ptr2_ir = any(o["kind"] in ("ptr2", "ptr3") for o, _ in _ptr_reads) or any(
        o["kind"] in ("ptr2", "ptr3") for o, _ in _ptr_writes
    )
    needs_priv_this = (
        ir["mutates_this"]
        or any(
            o["kind"] == "this_field"
            or (o["kind"] == "ptr2" and o.get("s") == "this_field")
            or (o["kind"] == "ptr3" and str(o.get("s", "")).startswith("this_field:"))
            for o, _ in _ptr_writes
        )
        or (has_ptr2_ir and any(o["kind"] == "this_field" for o, _ in _ptr_reads))
    )
    if needs_priv_this:
        read_offs = _collect_this_read_offsets(ir)
        if any(off < 0 or off > MAX_MUT_OFFSET for off in read_offs):
            return None
    if ir.get("has_structured_loop"):
        def _early_exit_cleanup_ok(node: dict[str, Any], expected_cleanup: int) -> bool:
            st_list = node["steps"] if node["kind"] == "leaf_end" else node["prefix_steps"]
            for st in st_list:
                if st["op"] == "loop_do_while":
                    def _chk_lb(lb: dict[str, Any]) -> bool:
                        nk = lb["kind"]
                        if nk in ("loop_latch", "loop_break"):
                            return True
                        if nk == "loop_early_exit":
                            return lb["ir"]["ret_cleanup"] == expected_cleanup and _early_exit_cleanup_ok(
                                lb["ir"], expected_cleanup
                            )
                        return _chk_lb(lb["taken"]) and _chk_lb(lb["fall"])
                    if not _chk_lb(st["body"]):
                        return False
            if node["kind"] == "branch_end":
                return _early_exit_cleanup_ok(node["taken"], expected_cleanup) and _early_exit_cleanup_ok(
                    node["fall"], expected_cleanup
                )
            return True

        if not _early_exit_cleanup_ok(ir, ir["ret_cleanup"]):
            return None
    fam = _classify_ir(ir)
    if fam is None:
        return None

    # Reject functions whose globals are not 4-byte aligned (keeps u32 mapping clean)
    raw_bytes = s_data[va - s_start : end_va - s_start]
    func_sha = hashlib.sha256(raw_bytes).hexdigest()
    entry = {
        "va": f"0x{va:08x}",
        "end": f"0x{end_va:08x}",
        "size": end_va - va,
        "sha256": func_sha,
        "family": fam,
        "ir": _ir_to_jsonable(ir),
    }
    return (va, end_va, fam, entry)


_CG_WORKER_STATE: dict[str, Any] = {}


def _cg_worker_init(pe_path_str: str, ex_starts: list[int], ex_ends: list[int]) -> None:
    """Windows-safe multiprocessing worker initializer: load PE once per worker."""
    raw_pe = Path(pe_path_str).read_bytes()
    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        writable_ranges: list[tuple[int, int]] = []
        readable_ranges: list[tuple[int, int]] = []
        exec_sections: list[tuple[int, int, bytes]] = []
        for sec in pe.sections:
            s_va = base + sec.VirtualAddress
            s_end = s_va + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if sec.Characteristics & 0x80000000:  # IMAGE_SCN_MEM_WRITE
                writable_ranges.append((s_va, s_end))
            if sec.Characteristics & 0x40000000:  # IMAGE_SCN_MEM_READ
                readable_ranges.append((s_va, s_end))
            if sec.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                s_data = sec.get_data()
                if s_data:
                    exec_sections.append((s_va, s_va + len(s_data), s_data))
        exec_sections.sort(key=lambda item: item[0])
        exec_ranges: list[tuple[int, int]] = [(s_va, s_end) for s_va, s_end, _ in exec_sections]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    _CG_WORKER_STATE.clear()
    _CG_WORKER_STATE.update(
        {
            "md": md,
            "writable_ranges": writable_ranges,
            "readable_ranges": readable_ranges,
            "exec_sections": exec_sections,
            "exec_ranges": exec_ranges,
            "ex_starts": ex_starts,
            "ex_ends": ex_ends,
        }
    )


def _cg_worker_chunk(vas: list[int]) -> list[tuple[int, int, str, dict[str, Any]]]:
    st = _CG_WORKER_STATE
    md = st["md"]
    exec_sections = st["exec_sections"]
    exec_ranges = st["exec_ranges"]
    writable_ranges = st["writable_ranges"]
    readable_ranges = st["readable_ranges"]
    ex_starts = st["ex_starts"]
    ex_ends = st["ex_ends"]
    out: list[tuple[int, int, str, dict[str, Any]]] = []
    for va in vas:
        res = _analyze_callgraph_va(
            va,
            md,
            exec_sections,
            exec_ranges,
            writable_ranges,
            readable_ranges,
            ex_starts,
            ex_ends,
        )
        if res is not None:
            out.append(res)
    return out


def scan_callgraph_functions(
    pe_path: Path,
    *,
    exclude_ranges: list[tuple[int, int]] | None = None,
    exclude_vas: set[int] | None = None,
    include_vtables: bool = False,
    scan_mode: str = "calls",
    workers: int = 1,
) -> dict[str, Any]:
    """Scan `.text` function candidates in `pe_path` and classify non-leaf call-graph functions.

    `scan_mode`:
      - `"calls"` (default): direct `call rel32` (`0xE8`) targets in `.text` (backward-compatible).
      - `"vtables"`: `"calls"` + verified MSVC RTTI vtable slots + `.rdata`/`.data` `.text` function pointers.
      - `"full"`: `"vtables"` + 16-byte aligned `.text` function entries after `0xCC`/`0x90` padding.
    Passing `include_vtables=True` with default `scan_mode="calls"` selects `"full"`.
    """
    if include_vtables and scan_mode == "calls":
        scan_mode = "full"
    if scan_mode not in ("calls", "vtables", "full"):
        raise ValueError(f"invalid scan_mode {scan_mode!r}; expected 'calls', 'vtables', or 'full'")

    raw_pe = pe_path.read_bytes()
    image_sha = hashlib.sha256(raw_pe).hexdigest()
    ex_ranges = list(exclude_ranges or ())
    ex_starts, ex_ends = _merge_ranges(ex_ranges)
    ex_vas = set(exclude_vas or ())

    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        text_sec = None
        writable_ranges: list[tuple[int, int]] = []
        readable_ranges: list[tuple[int, int]] = []
        exec_sections: list[tuple[int, int, bytes]] = []
        for sec in pe.sections:
            sname = sec.Name.rstrip(b"\x00")
            s_va = base + sec.VirtualAddress
            s_end = s_va + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if sname == b".text":
                text_sec = sec
            if sec.Characteristics & 0x80000000:  # IMAGE_SCN_MEM_WRITE
                writable_ranges.append((s_va, s_end))
            if sec.Characteristics & 0x40000000:  # IMAGE_SCN_MEM_READ
                readable_ranges.append((s_va, s_end))
            if sec.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                s_data = sec.get_data()
                if s_data:
                    exec_sections.append((s_va, s_va + len(s_data), s_data))

        if text_sec is None:
            raise ValueError(f"{pe_path} has no .text section")
        exec_sections.sort(key=lambda item: item[0])
        exec_ranges: list[tuple[int, int]] = [(s_va, s_end) for s_va, s_end, _ in exec_sections]

        # Discover all direct `call rel32` (0xE8) targets across all executable PE sections
        call_targets: set[int] = set()
        for s_va, _s_end, s_data in exec_sections:
            for i in range(len(s_data) - 5):
                if s_data[i] == 0xE8:
                    rel = struct.unpack_from("<i", s_data, i + 1)[0]
                    dst = s_va + i + 5 + rel
                    dst_sec = _find_exec_sec(dst, exec_sections)
                    if dst_sec is not None:
                        d_start, _d_end, d_data = dst_sec
                        if d_data[dst - d_start] not in (0xCC, 0x90, 0x00):
                            call_targets.add(dst)

        targets: set[int] = set(call_targets)
        rtti_targets: set[int] = set()
        ptr_targets: set[int] = set()
        pad_targets: set[int] = set()
        if scan_mode in ("vtables", "full"):
            for s_va, s_end, s_data in exec_sections:
                rtti_targets.update(_discover_rtti_vtable_targets(pe, base, s_va, s_end, s_data, readable_ranges))
                ptr_targets.update(_discover_rdata_data_ptr_targets(pe, base, s_va, s_end, s_data))
            targets.update(rtti_targets)
            targets.update(ptr_targets)
        if scan_mode == "full":
            for s_va, _s_end, s_data in exec_sections:
                pad_targets.update(_discover_aligned_prologue_targets(s_va, s_data))
            targets.update(pad_targets)

    all_targets = sorted(targets)
    remaining: list[int] = []
    already_recovered = 0
    for va in all_targets:
        if va in ex_vas or _va_in_merged_ranges(va, ex_starts, ex_ends):
            already_recovered += 1
        else:
            remaining.append(va)

    eff_workers = (os.cpu_count() or 1) if workers == 0 else max(1, workers)
    family_counts: Counter[str] = Counter()
    functions: list[dict[str, Any]] = []
    last_accepted_end = 0

    if eff_workers > 1 and len(remaining) >= 2:
        chunk_size = max(1, min(1500, (len(remaining) + eff_workers * 4 - 1) // (eff_workers * 4)))
        chunks = [remaining[i : i + chunk_size] for i in range(0, len(remaining), chunk_size)]
        accepted_all: list[tuple[int, int, str, dict[str, Any]]] = []
        with multiprocessing.Pool(
            processes=eff_workers,
            initializer=_cg_worker_init,
            initargs=(str(pe_path), ex_starts, ex_ends),
        ) as pool:
            for chunk_out in pool.imap_unordered(_cg_worker_chunk, chunks):
                if chunk_out:
                    accepted_all.extend(chunk_out)
        accepted_all.sort(key=lambda item: item[0])
        for va, end_va, fam, entry in accepted_all:
            if va < last_accepted_end:
                continue
            family_counts[fam] += 1
            last_accepted_end = max(last_accepted_end, end_va)
            functions.append(entry)
        family_counts["other"] = len(remaining) - len(functions)
    else:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        for va in remaining:
            if va < last_accepted_end:
                family_counts["other"] += 1
                continue
            res = _analyze_callgraph_va(
                va,
                md,
                exec_sections,
                exec_ranges,
                writable_ranges,
                readable_ranges,
                ex_starts,
                ex_ends,
            )
            if res is None:
                family_counts["other"] += 1
                continue
            _va, end_va, fam, entry = res
            family_counts[fam] += 1
            last_accepted_end = max(last_accepted_end, end_va)
            functions.append(entry)

    auto_count = len(functions)
    ordered_counts: dict[str, int] = {}
    for fam in AUTO_EMITTABLE_FAMILIES:
        if family_counts[fam] > 0:
            ordered_counts[fam] = family_counts[fam]
    ordered_counts["other"] = family_counts["other"]

    pct = round(100.0 * auto_count / len(remaining), 2) if remaining else 0.0
    return {
        "schema": CENSUS_SCHEMA,
        "image": pe_path.name,
        "image_sha256": image_sha,
        "scan_mode": scan_mode,
        "candidate_source_counts": {
            "call_rel32": len(call_targets),
            "rtti_vtables": len(rtti_targets),
            "rdata_data_ptrs": len(ptr_targets),
            "aligned_prologues": len(pad_targets),
        },
        "total_candidates": len(all_targets),
        "already_recovered": already_recovered,
        "remaining_candidates": len(remaining),
        "auto_emittable_functions": auto_count,
        "classified_percent": pct,
        "family_counts": ordered_counts,
        "functions": functions,
    }


# ---------------------------------------------------------------------------
# x86 Trampoline Code-Gen for Unicorn Callee Stubs
# ---------------------------------------------------------------------------


def _build_jmp_rel32(from_va: int, to_va: int) -> bytes:
    rel = s32(to_va - (from_va + 5))
    return b"\xe9" + struct.pack("<i", rel)


def _build_callee_trampoline(
    callee_va: int,
    ret_val: int,
    argc: int,
    stdcall_bytes: int,
    *,
    ignore_ecx: bool = False,
) -> bytes:
    """Assemble x86-32 stub that logs (callee_va, ecx, arg0..arg_{argc-1}) and returns ret_val."""
    code = bytearray()
    # mov eax, dword ptr [CALL_LOG_IDX_VA]
    code += b"\xa1" + struct.pack("<I", CALL_LOG_IDX_VA)
    # mov edx, callee_va
    code += b"\xba" + struct.pack("<I", u32(callee_va))
    # mov dword ptr [eax*4 + CALL_LOG_VA], edx
    code += b"\x89\x14\x85" + struct.pack("<I", CALL_LOG_VA)
    if ignore_ecx:
        # mov dword ptr [eax*4 + CALL_LOG_VA + 4], 0
        code += b"\xc7\x04\x85" + struct.pack("<I", CALL_LOG_VA + 4) + struct.pack("<I", 0)
    else:
        # mov dword ptr [eax*4 + CALL_LOG_VA + 4], ecx
        code += b"\x89\x0c\x85" + struct.pack("<I", CALL_LOG_VA + 4)
    # For each arg i in 0..argc-1:
    #   mov edx, dword ptr [esp + 4 + 4*i]
    #   mov dword ptr [eax*4 + CALL_LOG_VA + 8 + 4*i], edx
    for i in range(argc):
        code += bytes([0x8B, 0x54, 0x24, 4 + 4 * i])
        code += b"\x89\x14\x85" + struct.pack("<I", CALL_LOG_VA + 8 + 4 * i)
    # add eax, (2 + argc)
    code += bytes([0x83, 0xC0, 2 + argc])
    # mov dword ptr [CALL_LOG_IDX_VA], eax
    code += b"\xa3" + struct.pack("<I", CALL_LOG_IDX_VA)
    # mov eax, ret_val
    code += b"\xb8" + struct.pack("<I", u32(ret_val))
    # ret / ret stdcall_bytes
    if stdcall_bytes == 0:
        code += b"\xc3"
    else:
        code += b"\xc2" + struct.pack("<H", stdcall_bytes)
    return bytes(code)


# ---------------------------------------------------------------------------
# Declarative Profile & C++ Emission
# ---------------------------------------------------------------------------


def _collect_ir_globals(ir: dict[str, Any]) -> tuple[set[int], set[int]]:
    """Return (read_global_vas, write_global_vas) referenced by `ir`."""
    reads: set[int] = set()
    writes: set[int] = set()

    def visit_val(vd: dict[str, Any] | None) -> None:
        if vd and vd["kind"] == "global":
            reads.add(int(vd["a"]))

    def visit_steps(steps: list[dict[str, Any]]) -> None:
        for st in steps:
            op = st["op"]
            if op == "call":
                visit_val(st["this_val"])
                visit_val(st.get("vptr_val"))
                visit_val(st.get("obj_val"))
                visit_val(st.get("fnptr_val"))
                for a in st["args"]:
                    visit_val(a)
            elif op == "store_this":
                visit_val(st["val"])
            elif op == "store_global":
                writes.add(int(st["va"]))
                visit_val(st["val"])
            elif op == "snap":
                visit_val(st["val"])
            elif op == "tmp":
                visit_val(st["lhs"])
                visit_val(st.get("rhs"))
            elif op == "tmp_cond":
                visit_val(st["cond"]["lhs"])
                visit_val(st["cond"].get("rhs"))
            elif op == "ptr_read":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st.get("idx"))
                visit_val(st.get("idx_origin"))
            elif op == "ptr_write":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st["val"])
                visit_val(st.get("idx"))
                visit_val(st.get("idx_origin"))
            elif op == "raw_write":
                visit_val(st["val"])
            elif op == "ptr_write_sub":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st["val"])
            elif op == "loop_do_while":
                visit_val(st["init_val"])
                for _, ev2_d in st.get("extra_vars", ()):
                    visit_val(ev2_d)
                meta = st.get("meta", {})
                if isinstance(meta.get("bound"), dict):
                    visit_val(meta["bound"])
                if isinstance(meta.get("ptr_origin"), dict):
                    visit_val(meta["ptr_origin"])
                def _visit_lb(node: dict[str, Any]) -> None:
                    nk = node["kind"]
                    if nk == "loop_latch":
                        visit_steps(node["steps"])
                        visit_val(node["next_val"])
                        for _, nv2_d in node.get("extra_next_vals", ()):
                            visit_val(nv2_d)
                        if node.get("back_cond") is not None:
                            visit_val(node["back_cond"]["lhs"])
                            visit_val(node["back_cond"].get("rhs"))
                    elif nk == "loop_break":
                        visit_steps(node["steps"])
                    elif nk == "loop_early_exit":
                        visit_steps(node.get("steps", []))
                        er, ew = _collect_ir_globals(node["ir"])
                        reads.update(er)
                        writes.update(ew)
                    else:
                        visit_steps(node["prefix_steps"])
                        visit_val(node["cond"]["lhs"])
                        visit_val(node["cond"].get("rhs"))
                        _visit_lb(node["taken"])
                        _visit_lb(node["fall"])
                _visit_lb(st["body"])

    for gva in ir.get("globals_read", ()):
        reads.add(int(gva))
    if ir["kind"] == "leaf_end":
        visit_steps(ir["steps"])
        visit_val(ir["ret_val"])
    else:
        visit_steps(ir["prefix_steps"])
        visit_val(ir["cond"]["lhs"])
        visit_val(ir["cond"].get("rhs"))
        r1, w1 = _collect_ir_globals(ir["taken"])
        r2, w2 = _collect_ir_globals(ir["fall"])
        reads |= r1 | r2
        writes |= w1 | w2
    return reads, writes


def _ir_has_deterministic_return(ir: dict[str, Any]) -> bool:
    def _check_loops(steps: list[dict[str, Any]]) -> bool:
        for st in steps:
            if st["op"] == "loop_do_while":
                def _check_lb(node: dict[str, Any]) -> bool:
                    nk = node["kind"]
                    if nk in ("loop_latch", "loop_break"):
                        return True
                    if nk == "loop_early_exit":
                        return _ir_has_deterministic_return(node["ir"])
                    return _check_lb(node["taken"]) and _check_lb(node["fall"])
                if not _check_lb(st["body"]):
                    return False
        return True

    if ir["kind"] == "leaf_end":
        return ir["ret_val"] is not None and _check_loops(ir["steps"])
    return (
        _check_loops(ir["prefix_steps"])
        and _ir_has_deterministic_return(ir["taken"])
        and _ir_has_deterministic_return(ir["fall"])
    )


def _ir_mutated_offsets(ir: dict[str, Any]) -> list[int]:
    offs: set[int] = set()
    for st in _collect_stores(ir):
        if st["op"] == "store_this":
            offs.add(int(st["offset"]))
    def _walk_this_idx_writes(node: dict[str, Any]) -> None:
        steps = node["steps"] if node["kind"] == "leaf_end" else node["prefix_steps"]
        for st in _walk_steps_all(steps):
            if st["op"] == "ptr_write" and st["origin"]["kind"] == "this_idx":
                d0 = int(st["disp"])
                if "scale" in st:
                    sc_i = int(st["scale"])
                    mx_i = int(st.get("idx_max", 3))
                    for k_i in range(mx_i + 1):
                        offs.add((d0 + k_i * sc_i) & ~3)
                else:
                    offs.add(d0)
        if node["kind"] != "leaf_end":
            _walk_this_idx_writes(node["taken"])
            _walk_this_idx_writes(node["fall"])
    _walk_this_idx_writes(ir)
    return sorted(offs)


def _cpp_expr(
    vd: dict[str, Any],
    *,
    global_var_map: dict[int, str],
) -> str:
    kind = vd["kind"]
    a = int(vd["a"])
    if kind == "const":
        return f"0x{u32(a):08X}u"
    if kind == "this":
        if a == 0:
            return "self_va"
        if a > 0:
            return f"static_cast<std::uint32_t>(self_va + 0x{a:X}u)"
        return f"static_cast<std::uint32_t>(self_va - 0x{-a:X}u)"
    if kind == "this_field":
        if a < 0:
            return f"ops->read_u32(static_cast<std::uint32_t>(self_va - 0x{-a:X}u))"
        word_idx = a // 4
        return f"self->words[{word_idx}u]"
    if kind == "arg":
        return f"arg{a}"
    if kind == "global":
        return f"(*{global_var_map[a]})"
    if kind == "call_ret":
        return f"call_ret_{a}"
    if kind == "snap":
        return f"snap_{a}"
    if kind == "tmp":
        return f"tmp_{a}"
    if kind == "sp_ref":
        if a == 0:
            return "ops->stack_base_va()"
        if a > 0:
            return f"static_cast<std::uint32_t>(ops->stack_base_va() + 0x{a:X}u)"
        return f"static_cast<std::uint32_t>(ops->stack_base_va() - 0x{-a:X}u)"
    if kind == "loop_var":
        return f"lv_{a}"
    raise ValueError(f"unexpected SymVal kind in C++ emission: {vd!r}")


def _cpp_cond(cond_d: dict[str, Any], *, global_var_map: dict[int, str]) -> str:
    lhs = _cpp_expr(cond_d["lhs"], global_var_map=global_var_map)
    kind = cond_d["kind"]
    mask = int(cond_d.get("mask", 0))
    if kind == "is_zero":
        return f"({lhs} == 0u)"
    if kind == "is_nonzero":
        return f"({lhs} != 0u)"
    if kind == "bit_zero":
        return f"(({lhs} & 0x{u32(mask):X}u) == 0u)"
    if kind == "bit_nonzero":
        return f"(({lhs} & 0x{u32(mask):X}u) != 0u)"
    rhs = _cpp_expr(cond_d["rhs"], global_var_map=global_var_map)
    if kind == "eq":
        return f"({lhs} == {rhs})"
    if kind == "ne":
        return f"({lhs} != {rhs})"
    if kind == "ult":
        return f"({lhs} < {rhs})"
    if kind == "ule":
        return f"({lhs} <= {rhs})"
    if kind == "ugt":
        return f"({lhs} > {rhs})"
    if kind == "uge":
        return f"({lhs} >= {rhs})"
    if kind == "slt":
        return f"(static_cast<std::int32_t>({lhs}) < static_cast<std::int32_t>({rhs}))"
    if kind == "sle":
        return f"(static_cast<std::int32_t>({lhs}) <= static_cast<std::int32_t>({rhs}))"
    if kind == "sgt":
        return f"(static_cast<std::int32_t>({lhs}) > static_cast<std::int32_t>({rhs}))"
    if kind == "sge":
        return f"(static_cast<std::int32_t>({lhs}) >= static_cast<std::int32_t>({rhs}))"
    if kind == "fgt":
        return f"(u32_to_f32({lhs}) > u32_to_f32({rhs}))"
    if kind == "fge":
        return f"(u32_to_f32({lhs}) >= u32_to_f32({rhs}))"
    if kind == "flt_unord":
        return f"(!(u32_to_f32({lhs}) >= u32_to_f32({rhs})))"
    if kind == "fle_unord":
        return f"(!(u32_to_f32({lhs}) > u32_to_f32({rhs})))"
    if kind == "feq_unord":
        return f"((u32_to_f32({lhs}) == u32_to_f32({rhs})) || f32_is_nan({lhs}) || f32_is_nan({rhs}))"
    if kind == "fne_ord":
        return f"((u32_to_f32({lhs}) != u32_to_f32({rhs})) && !f32_is_nan({lhs}) && !f32_is_nan({rhs}))"
    if kind == "funord":
        return f"(f32_is_nan({lhs}) || f32_is_nan({rhs}))"
    if kind == "ford":
        return f"(!f32_is_nan({lhs}) && !f32_is_nan({rhs}))"
    raise ValueError(f"unexpected SymCond kind: {kind!r}")


def _cpp_tmp_expr(st: dict[str, Any], *, global_var_map: dict[int, str]) -> str:
    op = st["binop"]
    lhs = _cpp_expr(st["lhs"], global_var_map=global_var_map)
    if op == "neg":
        return f"static_cast<std::uint32_t>(0u - {lhs})"
    if op == "not":
        return f"static_cast<std::uint32_t>(~{lhs})"
    if op == "sext8":
        return f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>({lhs} & 0xFFu)))"
    if op == "sext16":
        return f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>({lhs} & 0xFFFFu)))"
    if op == "bswap":
        return (
            f"static_cast<std::uint32_t>((({lhs} & 0x000000FFu) << 24u) | (({lhs} & 0x0000FF00u) << 8u) | "
            f"(({lhs} >> 8u) & 0x0000FF00u) | (({lhs} >> 24u) & 0x000000FFu))"
        )
    if op == "i2f":
        return f"f32_to_u32(static_cast<float>(static_cast<std::int32_t>({lhs})))"
    if op == "f2i":
        return f"static_cast<std::uint32_t>(_mm_cvtt_ss2si(_mm_set_ss(u32_to_f32({lhs}))))"
    if op == "bsr":
        return f"bsr_u32({lhs})"
    if op == "bsf":
        return f"bsf_u32({lhs})"
    if op == "fchs":
        return f"static_cast<std::uint32_t>({lhs} ^ 0x80000000u)"
    if op == "fabs":
        return f"static_cast<std::uint32_t>({lhs} & 0x7FFFFFFFu)"
    if op == "f32_to_f64_lo":
        return f"static_cast<std::uint32_t>(std::bit_cast<std::uint64_t>(static_cast<double>(u32_to_f32({lhs}))) & 0xFFFFFFFFull)"
    if op == "f32_to_f64_hi":
        return f"static_cast<std::uint32_t>(std::bit_cast<std::uint64_t>(static_cast<double>(u32_to_f32({lhs}))) >> 32u)"
    rhs = _cpp_expr(st["rhs"], global_var_map=global_var_map)
    if op == "rol":
        return f"std::rotl({lhs}, static_cast<int>({rhs} & 31u))"
    if op == "ror":
        return f"std::rotr({lhs}, static_cast<int>({rhs} & 31u))"
    if op == "add":
        return f"static_cast<std::uint32_t>({lhs} + {rhs})"
    if op == "sub":
        return f"static_cast<std::uint32_t>({lhs} - {rhs})"
    if op == "and":
        return f"static_cast<std::uint32_t>({lhs} & {rhs})"
    if op == "or":
        return f"static_cast<std::uint32_t>({lhs} | {rhs})"
    if op == "xor":
        return f"static_cast<std::uint32_t>({lhs} ^ {rhs})"
    if op == "shl":
        return f"static_cast<std::uint32_t>({lhs} << ({rhs} & 31u))"
    if op == "shr":
        return f"static_cast<std::uint32_t>({lhs} >> ({rhs} & 31u))"
    if op == "sar":
        return f"static_cast<std::uint32_t>(static_cast<std::int32_t>({lhs}) >> ({rhs} & 31u))"
    if op == "imul":
        return f"static_cast<std::uint32_t>({lhs} * {rhs})"
    if op == "imul_hi":
        return (
            f"static_cast<std::uint32_t>((static_cast<std::int64_t>(static_cast<std::int32_t>({lhs}))"
            f" * static_cast<std::int64_t>(static_cast<std::int32_t>({rhs}))) >> 32)"
        )
    if op == "mul_hi":
        return (
            f"static_cast<std::uint32_t>((static_cast<std::uint64_t>({lhs})"
            f" * static_cast<std::uint64_t>({rhs})) >> 32u)"
        )
    if op == "udiv":
        return f"static_cast<std::uint32_t>({lhs} / {rhs})"
    if op == "urem":
        return f"static_cast<std::uint32_t>({lhs} % {rhs})"
    if op == "sdiv":
        return f"static_cast<std::uint32_t>(static_cast<std::int32_t>({lhs}) / static_cast<std::int32_t>({rhs}))"
    if op == "srem":
        return f"static_cast<std::uint32_t>(static_cast<std::int32_t>({lhs}) % static_cast<std::int32_t>({rhs}))"
    if op == "fadd":
        return f"f32_to_u32(u32_to_f32({lhs}) + u32_to_f32({rhs}))"
    if op == "fsub":
        return f"f32_to_u32(u32_to_f32({lhs}) - u32_to_f32({rhs}))"
    if op == "fmul":
        return f"f32_to_u32(u32_to_f32({lhs}) * u32_to_f32({rhs}))"
    if op == "fdiv":
        return f"f32_to_u32(u32_to_f32({lhs}) / u32_to_f32({rhs}))"
    if op == "fmin":
        return f"f32_min_u32({lhs}, {rhs})"
    if op == "fmax":
        return f"f32_max_u32({lhs}, {rhs})"
    raise ValueError(f"unexpected tmp binop: {op!r}")


def _emit_cpp_steps(
    steps: list[dict[str, Any]],
    indent: str,
    *,
    global_var_map: dict[int, str],
    declared_rets: set[int],
    has_ret: bool = False,
    ignore_ecx_callees: set[int] | None = None,
) -> list[str]:
    lines: list[str] = []
    for st in steps:
        op = st["op"]
        if op == "snap":
            sid = int(st["id"])
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            lines.append(f"{indent}const std::uint32_t snap_{sid} = {val_e};")
            lines.append(f"{indent}(void)snap_{sid};")
        elif op == "tmp":
            tid = int(st["id"])
            expr = _cpp_tmp_expr(st, global_var_map=global_var_map)
            lines.append(f"{indent}const std::uint32_t tmp_{tid} = {expr};")
            lines.append(f"{indent}(void)tmp_{tid};")
        elif op == "tmp_cond":
            tid = int(st["id"])
            cexpr = _cpp_cond(st["cond"], global_var_map=global_var_map)
            lines.append(f"{indent}const std::uint32_t tmp_{tid} = ({cexpr}) ? 1u : 0u;")
            lines.append(f"{indent}(void)tmp_{tid};")
        elif op == "store_this":
            w = int(st["offset"]) // 4
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            lines.append(f"{indent}self->words[{w}u] = {val_e};")
        elif op == "store_global":
            gvar = global_var_map[int(st["va"])]
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            lines.append(f"{indent}*{gvar} = {val_e};")
        elif op == "ptr_read":
            tid = int(st["id"])
            base_e = _cpp_expr(st["base"], global_var_map=global_var_map)
            disp = int(st["disp"])
            if "idx" in st:
                idx_e = _cpp_expr(st["idx"], global_var_map=global_var_map)
                sc_i = int(st["scale"])
                scaled_e = f"({idx_e} * {sc_i}u)" if sc_i > 1 else idx_e
                if disp == 0:
                    addr_e = f"static_cast<std::uint32_t>({base_e} + {scaled_e})"
                elif disp > 0:
                    addr_e = f"static_cast<std::uint32_t>({base_e} + {scaled_e} + 0x{disp:X}u)"
                else:
                    addr_e = f"static_cast<std::uint32_t>({base_e} + {scaled_e} - 0x{-disp:X}u)"
            elif disp == 0:
                addr_e = base_e
            elif disp > 0:
                addr_e = f"static_cast<std::uint32_t>({base_e} + 0x{disp:X}u)"
            else:
                addr_e = f"static_cast<std::uint32_t>({base_e} - 0x{-disp:X}u)"
            if st.get("unaligned_sub"):
                sub_sz = int(st["sub_size"])
                sub_sg = bool(st.get("sub_signed", False))
                lines.append(f"{indent}const std::uint32_t tmp_{tid}_addr = {addr_e};")
                lines.append(f"{indent}const std::uint32_t tmp_{tid}_sh = (tmp_{tid}_addr & 3u) * 8u;")
                lines.append(f"{indent}const std::uint32_t tmp_{tid}_raw = ops->read_u32(tmp_{tid}_addr & ~3u) >> tmp_{tid}_sh;")
                if sub_sz == 1:
                    if sub_sg:
                        lines.append(f"{indent}const std::uint32_t tmp_{tid} = static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>(tmp_{tid}_raw & 0xFFu)));")
                    else:
                        lines.append(f"{indent}const std::uint32_t tmp_{tid} = tmp_{tid}_raw & 0xFFu;")
                else:
                    if sub_sg:
                        lines.append(f"{indent}const std::uint32_t tmp_{tid} = static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>(tmp_{tid}_raw & 0xFFFFu)));")
                    else:
                        lines.append(f"{indent}const std::uint32_t tmp_{tid} = tmp_{tid}_raw & 0xFFFFu;")
                lines.append(f"{indent}(void)tmp_{tid};")
            else:
                lines.append(f"{indent}const std::uint32_t tmp_{tid} = ops->read_u32({addr_e});")
                lines.append(f"{indent}(void)tmp_{tid};")
        elif op == "ptr_write":
            base_e = _cpp_expr(st["base"], global_var_map=global_var_map)
            disp = int(st["disp"])
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            if "idx" in st:
                idx_e = _cpp_expr(st["idx"], global_var_map=global_var_map)
                sc_i = int(st["scale"])
                scaled_e = f"({idx_e} * {sc_i}u)" if sc_i > 1 else idx_e
                if disp == 0:
                    addr_e = f"static_cast<std::uint32_t>({base_e} + {scaled_e})"
                elif disp > 0:
                    addr_e = f"static_cast<std::uint32_t>({base_e} + {scaled_e} + 0x{disp:X}u)"
                else:
                    addr_e = f"static_cast<std::uint32_t>({base_e} + {scaled_e} - 0x{-disp:X}u)"
            elif disp == 0:
                addr_e = base_e
            elif disp > 0:
                addr_e = f"static_cast<std::uint32_t>({base_e} + 0x{disp:X}u)"
            else:
                addr_e = f"static_cast<std::uint32_t>({base_e} - 0x{-disp:X}u)"
            if st.get("unaligned_sub"):
                sub_sz = int(st["sub_size"])
                sub_mask = "0xFFu" if sub_sz == 1 else "0xFFFFu"
                lines.append(f"{indent}{{")
                lines.append(f"{indent}    const std::uint32_t ua_va = {addr_e};")
                lines.append(f"{indent}    const std::uint32_t ua_wva = ua_va & ~3u;")
                lines.append(f"{indent}    const std::uint32_t ua_sh = (ua_va & 3u) * 8u;")
                lines.append(f"{indent}    ops->write_u32(ua_wva, (ops->read_u32(ua_wva) & ~({sub_mask} << ua_sh)) | (({val_e} & {sub_mask}) << ua_sh));")
                lines.append(f"{indent}}}")
            else:
                lines.append(f"{indent}ops->write_u32({addr_e}, {val_e});")
        elif op == "raw_read":
            tid = int(st["id"])
            va_r = int(st["va"])
            lines.append(f"{indent}const std::uint32_t tmp_{tid} = ops->read_u32(0x{va_r:08X}u);")
            lines.append(f"{indent}(void)tmp_{tid};")
        elif op == "raw_write":
            va_w = int(st["va"])
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            lines.append(f"{indent}ops->write_u32(0x{va_w:08X}u, {val_e});")
        elif op == "ptr_write_sub":
            base_e = _cpp_expr(st["base"], global_var_map=global_var_map)
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            lines.append(f"{indent}{{")
            lines.append(f"{indent}    const std::uint32_t ua_va = {base_e};")
            lines.append(f"{indent}    const std::uint32_t ua_wva = ua_va & ~3u;")
            lines.append(f"{indent}    const std::uint32_t ua_sh = (ua_va & 3u) * 8u;")
            lines.append(f"{indent}    ops->write_u32(ua_wva, (ops->read_u32(ua_wva) & ~(0xFFu << ua_sh)) | (({val_e} & 0xFFu) << ua_sh));")
            lines.append(f"{indent}}}")
        elif op == "call":
            cidx = int(st["call_idx"])
            ckind = st.get("call_kind", "direct")
            if ckind in ("direct", "iat") and ignore_ecx_callees and int(st["callee_va"]) in ignore_ecx_callees:
                this_e = "0u"
            elif st["this_val"]["kind"] == "unknown":
                this_e = "0u"
            else:
                this_e = _cpp_expr(st["this_val"], global_var_map=global_var_map)
            arg_es = [_cpp_expr(a, global_var_map=global_var_map) for a in st["args"]]
            argc = len(arg_es)
            while len(arg_es) < MAX_CALL_ARGS:
                arg_es.append("0u")
            if ckind in ("direct", "iat"):
                cva = int(st["callee_va"])
                call_str = (
                    f"ops->invoke_callee(0x{cva:08X}u, {this_e}, {argc}u, "
                    + ", ".join(arg_es)
                    + ")"
                )
            elif ckind == "fnptr":
                fnptr_e = _cpp_expr(st["fnptr_val"], global_var_map=global_var_map)
                call_str = (
                    f"ops->invoke_callee({fnptr_e}, {this_e}, {argc}u, "
                    + ", ".join(arg_es)
                    + ")"
                )
            elif ckind == "vcall_direct":
                vptr_e = _cpp_expr(st["vptr_val"], global_var_map=global_var_map)
                slot_off = int(st["slot_offset"])
                call_str = (
                    f"ops->invoke_vcall({vptr_e}, 0x{slot_off:X}u, {this_e}, {argc}u, "
                    + ", ".join(arg_es)
                    + ")"
                )
            else:
                obj_e = _cpp_expr(st["obj_val"], global_var_map=global_var_map)
                slot_off = int(st["slot_offset"])
                call_str = (
                    f"ops->invoke_vcall(ops->read_vptr({obj_e}), 0x{slot_off:X}u, {this_e}, {argc}u, "
                    + ", ".join(arg_es)
                    + ")"
                )
            if cidx not in declared_rets:
                declared_rets.add(cidx)
                lines.append(f"{indent}std::uint32_t call_ret_{cidx} = {call_str};")
                lines.append(f"{indent}(void)call_ret_{cidx};")
            else:
                lines.append(f"{indent}call_ret_{cidx} = {call_str};")
        elif op == "loop_do_while":
            lid = int(st["loop_id"])
            init_e = _cpp_expr(st["init_val"], global_var_map=global_var_map)
            lines.append(f"{indent}std::uint32_t lv_{lid} = {init_e};")
            extra_vars = st.get("extra_vars", ())
            for lid2, ev2_d in extra_vars:
                init_e2 = _cpp_expr(ev2_d, global_var_map=global_var_map)
                lines.append(f"{indent}std::uint32_t lv_{int(lid2)} = {init_e2};")
            lines.append(f"{indent}bool lp_cont_{lid} = false;")
            lines.append(f"{indent}do {{")

            def _emit_lb(node: dict[str, Any], ind: str, decl: set[int]) -> None:
                nk = node["kind"]
                if nk == "loop_latch":
                    lines.extend(
                        _emit_cpp_steps(
                            node["steps"],
                            ind,
                            global_var_map=global_var_map,
                            declared_rets=set(decl),
                            has_ret=has_ret,
                            ignore_ecx_callees=ignore_ecx_callees,
                        )
                    )
                    next_e = _cpp_expr(node["next_val"], global_var_map=global_var_map)
                    if node.get("back_cond") is not None:
                        cond_e = _cpp_cond(node["back_cond"], global_var_map=global_var_map)
                        lines.append(f"{ind}lp_cont_{lid} = ({cond_e});")
                    else:
                        lines.append(f"{ind}lp_cont_{lid} = true;")
                    lines.append(f"{ind}lv_{lid} = {next_e};")
                    for lid2, nv2_d in node.get("extra_next_vals", ()):
                        next_e2 = _cpp_expr(nv2_d, global_var_map=global_var_map)
                        lines.append(f"{ind}lv_{int(lid2)} = {next_e2};")
                elif nk == "loop_break":
                    lines.extend(
                        _emit_cpp_steps(
                            node["steps"],
                            ind,
                            global_var_map=global_var_map,
                            declared_rets=set(decl),
                            has_ret=has_ret,
                            ignore_ecx_callees=ignore_ecx_callees,
                        )
                    )
                    lines.append(f"{ind}break;")
                elif nk == "loop_early_exit":
                    loc_decl = set(decl)
                    lines.extend(
                        _emit_cpp_steps(
                            node.get("steps", []),
                            ind,
                            global_var_map=global_var_map,
                            declared_rets=loc_decl,
                            has_ret=has_ret,
                            ignore_ecx_callees=ignore_ecx_callees,
                        )
                    )
                    lines.extend(
                        _emit_cpp_ir(
                            node["ir"],
                            ind,
                            has_ret=has_ret,
                            global_var_map=global_var_map,
                            declared_rets=loc_decl,
                            force_return=True,
                            ignore_ecx_callees=ignore_ecx_callees,
                        )
                    )
                else:
                    loc_decl = set(decl)
                    lines.extend(
                        _emit_cpp_steps(
                            node["prefix_steps"],
                            ind,
                            global_var_map=global_var_map,
                            declared_rets=loc_decl,
                            has_ret=has_ret,
                            ignore_ecx_callees=ignore_ecx_callees,
                        )
                    )
                    ce = _cpp_cond(node["cond"], global_var_map=global_var_map)
                    lines.append(f"{ind}if ({ce}) {{")
                    _emit_lb(node["taken"], ind + "    ", set(loc_decl))
                    lines.append(f"{ind}}} else {{")
                    _emit_lb(node["fall"], ind + "    ", set(loc_decl))
                    lines.append(f"{ind}}}")

            _emit_lb(st["body"], indent + "    ", set(declared_rets))
            lines.append(f"{indent}}} while (lp_cont_{lid});")
            lines.append(f"{indent}(void)lv_{lid};")
            for lid2, _ in extra_vars:
                lines.append(f"{indent}(void)lv_{int(lid2)};")
    return lines


def _emit_cpp_ir(
    ir: dict[str, Any],
    indent: str,
    *,
    has_ret: bool,
    global_var_map: dict[int, str],
    declared_rets: set[int],
    force_return: bool = False,
    ignore_ecx_callees: set[int] | None = None,
) -> list[str]:
    lines: list[str] = []
    if ir["kind"] == "leaf_end":
        lines.extend(
            _emit_cpp_steps(
                ir["steps"], indent, global_var_map=global_var_map, declared_rets=declared_rets, has_ret=has_ret, ignore_ecx_callees=ignore_ecx_callees
            )
        )
        if has_ret:
            lines.append(f"{indent}return {_cpp_expr(ir['ret_val'], global_var_map=global_var_map)};")
        elif force_return:
            lines.append(f"{indent}return;")
        return lines

    lines.extend(
        _emit_cpp_steps(
            ir["prefix_steps"], indent, global_var_map=global_var_map, declared_rets=declared_rets, has_ret=has_ret, ignore_ecx_callees=ignore_ecx_callees
        )
    )
    cond_expr = _cpp_cond(ir["cond"], global_var_map=global_var_map)
    lines.append(f"{indent}if ({cond_expr}) {{")
    lines.extend(
        _emit_cpp_ir(
            ir["taken"],
            indent + "    ",
            has_ret=has_ret,
            global_var_map=global_var_map,
            declared_rets=set(declared_rets),
            force_return=force_return,
            ignore_ecx_callees=ignore_ecx_callees,
        )
    )
    lines.append(f"{indent}}} else {{")
    lines.extend(
        _emit_cpp_ir(
            ir["fall"],
            indent + "    ",
            has_ret=has_ret,
            global_var_map=global_var_map,
            declared_rets=set(declared_rets),
            force_return=force_return,
            ignore_ecx_callees=ignore_ecx_callees,
        )
    )
    lines.append(f"{indent}}}")
    return lines


def emit_declarative_profile(
    census: dict[str, Any],
    *,
    out_dir: Path,
    profile_name: str,
    offset: int = 0,
    limit: int | None = None,
    priority_vas: list[int] | tuple[int, ...] | None = None,
) -> dict[str, Any]:
    """Emit `<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, and `profile.json`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pascal = to_pascal_case(profile_name)
    obj_type = f"{pascal}Object"
    ops_type = f"{pascal}Ops"

    candidates = list(census["functions"])
    prio_rank: dict[int, int] = {}
    if priority_vas:
        for idx_p, pva in enumerate(priority_vas):
            if pva not in prio_rank:
                prio_rank[pva] = idx_p
        candidates.sort(
            key=lambda f: (0, prio_rank[parse_int(f["va"])])
            if parse_int(f["va"]) in prio_rank
            else (1, 0)
        )
    # Select shard while guaranteeing:
    #   1. No direct callee stub [callee_va, callee_va+5) overlaps any selected function region [start, end)
    #   2. No two direct callee stubs overlap within 5 bytes
    #   3. Every direct/IAT callee_va has a single consistent (argc, stdcall_bytes) across the shard
    #   4. IAT pointer VAs do not collide with data globals or code regions
    #   5. Every vcall function is assigned a compatible synthetic vtable group
    selected: list[dict[str, Any]] = []
    region_intervals: list[tuple[int, int]] = []
    direct_callee_sigs: dict[int, tuple[int, int]] = {}  # callee_va -> (argc, stdcall_bytes)
    iat_callee_sigs: dict[int, tuple[int, int]] = {}  # iat_va -> (argc, stdcall_bytes)
    fnptr_tramp_by_sig: dict[tuple[int, int], int] = {}  # (argc, stdcall_bytes) -> fnptr_tramp_va
    fnptr_tramp_sigs: dict[int, tuple[int, int]] = {}  # fnptr_tramp_va -> (argc, stdcall_bytes)
    data_global_vas: set[int] = set()
    data_global_writes: set[int] = set()
    vtable_groups: list[dict[str, Any]] = []  # [{slot_sigs, vptr_offsets, member_offsets, ptr_offsets, read_words}]
    global_override_va: dict[int, int] = {}  # gva -> fixed synthetic VA (vptr / member / aux_ptr)
    callee_ret_va: dict[int, int] = {}  # direct/iat callee_va -> fixed synthetic VA
    vslot_ret_va: dict[tuple[int, int], int] = {}  # (gid, slot_off) -> fixed synthetic VA
    fn_vcall_meta: dict[int, dict[str, Any]] = {}  # selected_idx -> {gid, vptr_this_offs, member_this_offs, member_args, ptr_this_offs, ptr_args, aux_ptr_va}
    fn_loop_meta: dict[int, dict[str, Any]] = {}  # selected_idx -> {this_bounds, arg_bounds, aux_ptr_va}
    fn_priv_this_set: set[int] = set()  # selected_idx needing private obj_mut slice
    aux_mut_plans: list[list[Any]] = []  # [fidxs, sorted_write_disps, has_xadd, vtable_va, ptr2_inits]
    aux2_plans: list[list[Any]] = []  # [fidxs, sorted_write_disps, has_xadd, vtable_va, ptr3_inits]
    aux3_plans: list[list[Any]] = []  # [fidxs, sorted_write_disps, has_xadd, vtable_va]
    fn_aux_mut_idx: dict[int, int] = {}
    uses_aux_read = False
    aux_read_disps: set[int] = set()

    def overlaps_any(lo: int, hi: int, intervals: list[tuple[int, int]]) -> bool:
        return any(lo < b and a < hi for a, b in intervals)

    skipped_for_offset = 0
    for fn in candidates:
        f_start = parse_int(fn["va"])
        f_end = parse_int(fn["end"])
        ir = fn["ir"]
        calls = _collect_calls(ir)

        # Check region vs existing direct callee stubs and existing regions
        if overlaps_any(f_start, f_end, region_intervals):
            continue
        if any(f_start < (cva + 5) and cva < f_end for cva in direct_callee_sigs):
            continue
        if any(f_start < (iva + 4) and iva < f_end for iva in iat_callee_sigs):
            continue

        # Check global read/write VAs don't overlap our synthetic virtual regions or IAT slots
        g_reads, g_writes = _collect_ir_globals(ir)
        all_g = g_reads | g_writes
        if any(0x20000000 <= g < 0x32000000 for g in all_g):
            continue
        if any((g % 4) != 0 for g in all_g):
            continue
        if g_writes & iat_callee_sigs.keys():
            continue
        if g_writes & global_override_va.keys():
            continue

        # Collect pointer dereference accesses (`ptr_read` / `ptr_write`, level 1 & level 2 `ptr2`)
        ptr_reads, ptr_writes = _collect_ptr_accesses(ir)
        has_ptr = bool(ptr_reads or ptr_writes)
        fn_ptr_this_offs: set[int] = set()
        fn_ptr_globals: set[int] = set()
        fn_ptr_args: set[int] = set()
        fn_ptr_ret_indices: set[int] = set()
        fn_ptr_write_disps: set[int] = set()
        fn_ptr_read_disps: set[int] = set()
        fn_ptr2_parent_disps: set[int] = set()
        fn_ptr2_read_disps: set[int] = set()
        fn_ptr2_write_disps: set[int] = set()
        fn_ptr2_vcall = False
        fn_ptr3_parent_disps: set[int] = set()
        fn_ptr3_read_disps: set[int] = set()
        fn_ptr3_write_disps: set[int] = set()
        fn_ptr3_vcall = False
        ptr_ok = True
        for origin, disp in ptr_reads:
            okind, oa = origin["kind"], int(origin["a"])
            if okind == "ptr2":
                fn_ptr2_parent_disps.add(int(origin["b"]))
                fn_ptr2_read_disps.add(disp)
            elif okind == "ptr3":
                fn_ptr2_parent_disps.add(int(origin["a"]))
                fn_ptr3_parent_disps.add(int(origin["b"]))
                fn_ptr3_read_disps.add(disp)
            else:
                fn_ptr_read_disps.add(disp)
                if okind == "this_field":
                    fn_ptr_this_offs.add(oa)
                elif okind == "global":
                    fn_ptr_globals.add(oa)
                elif okind == "arg":
                    fn_ptr_args.add(oa)
                elif okind == "call_ret":
                    fn_ptr_ret_indices.add(oa)
                else:
                    ptr_ok = False
                    break
        if ptr_ok:
            for origin, disp in ptr_writes:
                okind, oa = origin["kind"], int(origin["a"])
                if okind == "ptr2":
                    fn_ptr2_parent_disps.add(int(origin["b"]))
                    fn_ptr2_write_disps.add(disp)
                elif okind == "ptr3":
                    fn_ptr2_parent_disps.add(int(origin["a"]))
                    fn_ptr3_parent_disps.add(int(origin["b"]))
                    fn_ptr3_write_disps.add(disp)
                else:
                    fn_ptr_write_disps.add(disp)
                    if okind == "this_field":
                        fn_ptr_this_offs.add(oa)
                    elif okind == "global":
                        fn_ptr_globals.add(oa)
                    elif okind == "arg":
                        fn_ptr_args.add(oa)
                    elif okind == "call_ret":
                        fn_ptr_ret_indices.add(oa)
                    else:
                        ptr_ok = False
                        break
        if not ptr_ok:
            continue

        # Collect structured do-while loop constraints (linked_list / ptr_range / counted)
        ir_loops = _collect_ir_loops(ir)
        fn_loop_zero_aux_disps: set[int] = set()
        fn_loop_zero_aux2_disps: set[int] = set()
        fn_loop_sentinel_aux_disps: dict[int, int] = {}  # next_off -> sentinel_off (relative to priv this_va)
        fn_loop_sentinel_const_aux_disps: dict[int, int] = {}  # next_off -> const VA
        fn_loop_sentinel_arg_aux_disps: dict[int, int] = {}  # next_off -> arg index
        fn_loop_sentinel_this_offs: dict[int, int] = {}  # head_this_off -> sentinel_off
        fn_loop_ptr_range_strides: set[int] = set()
        fn_loop_ptr2_range_strides: set[int] = set()
        fn_loop_aux2_end_bounds: dict[int, int] = {}  # end_disp in aux_mut -> stride (relative to aux2_ptr_va)
        fn_loop_this_bounds: dict[int, tuple[str, int]] = {}
        fn_loop_arg_bounds: dict[int, tuple[str, int]] = {}
        fn_loop_global_bounds: dict[int, tuple[str, int]] = {}
        fn_loop_aux_bounds: dict[int, tuple[str, int]] = {}
        loop_ok = True
        for lp in ir_loops:
            lkind = lp["loop_kind"]
            meta = lp.get("meta", {})
            if lkind == "linked_list":
                noffs = [int(x) for x in meta.get("next_offs", [meta["next_off"]])]
                po = meta.get("ptr_origin")
                sent_off = meta.get("sentinel_off")
                sent_const = meta.get("sentinel_const")
                sent_arg = meta.get("sentinel_arg")
                if sent_off is not None:
                    for noff in noffs:
                        if noff in fn_loop_sentinel_aux_disps and fn_loop_sentinel_aux_disps[noff] != int(sent_off):
                            loop_ok = False
                            break
                        fn_loop_sentinel_aux_disps[noff] = int(sent_off)
                    if not loop_ok:
                        break
                    if po and po["kind"] == "this_field":
                        if int(po["a"]) in fn_loop_sentinel_this_offs and fn_loop_sentinel_this_offs[int(po["a"])] != int(sent_off):
                            loop_ok = False
                            break
                        fn_loop_sentinel_this_offs[int(po["a"])] = int(sent_off)
                    else:
                        loop_ok = False
                        break
                elif sent_const is not None:
                    for noff in noffs:
                        if noff in fn_loop_sentinel_const_aux_disps and fn_loop_sentinel_const_aux_disps[noff] != int(sent_const):
                            loop_ok = False
                            break
                        fn_loop_sentinel_const_aux_disps[noff] = int(sent_const)
                    if not loop_ok:
                        break
                elif sent_arg is not None:
                    for noff in noffs:
                        if noff in fn_loop_sentinel_arg_aux_disps and fn_loop_sentinel_arg_aux_disps[noff] != int(sent_arg):
                            loop_ok = False
                            break
                        fn_loop_sentinel_arg_aux_disps[noff] = int(sent_arg)
                    if not loop_ok:
                        break
                elif po and po["kind"] == "ptr2":
                    fn_loop_zero_aux2_disps.update(noffs)
                    fn_ptr2_parent_disps.add(int(po["b"]))
                    has_ptr = True
                    p2s = po.get("s", "")
                    if p2s == "this_field":
                        fn_ptr_this_offs.add(int(po["a"]))
                    elif p2s == "global":
                        fn_ptr_globals.add(int(po["a"]))
                    elif p2s == "arg":
                        fn_ptr_args.add(int(po["a"]))
                    elif p2s == "call_ret":
                        fn_ptr_ret_indices.add(int(po["a"]))
                    else:
                        loop_ok = False
                        break
                    continue
                else:
                    fn_loop_zero_aux_disps.update(noffs)
                if po:
                    has_ptr = True
                    pok, poa = po["kind"], int(po["a"])
                    if pok == "this_field":
                        fn_ptr_this_offs.add(poa)
                    elif pok == "global":
                        fn_ptr_globals.add(poa)
                    elif pok == "arg":
                        fn_ptr_args.add(poa)
                    elif pok == "call_ret":
                        fn_ptr_ret_indices.add(poa)
                    else:
                        loop_ok = False
                        break
            elif lkind == "ptr_range":
                stride = int(meta["stride"])
                fn_loop_ptr_range_strides.add(stride)
                po = meta.get("ptr_origin")
                bnd = meta.get("bound")
                if not po or not bnd:
                    loop_ok = False
                    break
                has_ptr = True
                pok, poa = po["kind"], int(po["a"])
                if pok == "this_field":
                    fn_ptr_this_offs.add(poa)
                elif pok == "global":
                    fn_ptr_globals.add(poa)
                elif pok == "arg":
                    fn_ptr_args.add(poa)
                elif pok == "call_ret":
                    fn_ptr_ret_indices.add(poa)
                else:
                    loop_ok = False
                    break
                bk, ba = bnd["kind"], int(bnd["a"])
                if bk == "this_field":
                    if ba in fn_loop_this_bounds and fn_loop_this_bounds[ba] != ("ptr_range", stride):
                        loop_ok = False; break
                    fn_loop_this_bounds[ba] = ("ptr_range", stride)
                elif bk == "arg":
                    if ba in fn_loop_arg_bounds and fn_loop_arg_bounds[ba] != ("ptr_range", stride):
                        loop_ok = False; break
                    fn_loop_arg_bounds[ba] = ("ptr_range", stride)
                elif bk == "global":
                    if ba in fn_loop_global_bounds and fn_loop_global_bounds[ba] != ("ptr_range", stride):
                        loop_ok = False; break
                    fn_loop_global_bounds[ba] = ("ptr_range", stride)
                else:
                    loop_ok = False
                    break
            elif lkind == "ptr2_range":
                stride = int(meta["stride"])
                d_beg = int(meta["beg_disp"])
                d_end = int(meta["end_disp"])
                ao = meta.get("aux_origin")
                if not ao or d_beg == d_end:
                    loop_ok = False
                    break
                has_ptr = True
                aok, aoa = ao["kind"], int(ao["a"])
                if aok == "this_field":
                    fn_ptr_this_offs.add(aoa)
                elif aok == "global":
                    fn_ptr_globals.add(aoa)
                elif aok == "arg":
                    fn_ptr_args.add(aoa)
                elif aok == "call_ret":
                    fn_ptr_ret_indices.add(aoa)
                else:
                    loop_ok = False
                    break
                fn_ptr2_parent_disps.add(d_beg)
                fn_loop_ptr2_range_strides.add(stride)
                if d_end in fn_loop_aux2_end_bounds and fn_loop_aux2_end_bounds[d_end] != stride:
                    loop_ok = False
                    break
                fn_loop_aux2_end_bounds[d_end] = stride
            elif lkind == "counted":
                stride = int(meta.get("stride", 1))
                for eps in meta.get("extra_ptr_strides", ()):
                    fn_loop_ptr_range_strides.add(int(eps))
                bnd = meta.get("bound")
                if not bnd:
                    loop_ok = False
                    break
                bk, ba = bnd["kind"], int(bnd["a"])
                if bk == "this_field":
                    if ba in fn_loop_this_bounds and fn_loop_this_bounds[ba] != ("counted", stride):
                        loop_ok = False; break
                    fn_loop_this_bounds[ba] = ("counted", stride)
                elif bk == "arg":
                    if ba in fn_loop_arg_bounds and fn_loop_arg_bounds[ba] != ("counted", stride):
                        loop_ok = False; break
                    fn_loop_arg_bounds[ba] = ("counted", stride)
                elif bk == "global":
                    if ba in fn_loop_global_bounds and fn_loop_global_bounds[ba] != ("counted", stride):
                        loop_ok = False; break
                    fn_loop_global_bounds[ba] = ("counted", stride)
                elif bk == "aux_field":
                    if ba in fn_loop_aux_bounds and fn_loop_aux_bounds[ba] != ("counted", stride):
                        loop_ok = False; break
                    fn_loop_aux_bounds[ba] = ("counted", stride)
                    po = meta.get("ptr_origin")
                    if not po:
                        loop_ok = False; break
                    has_ptr = True
                    pok, poa = po["kind"], int(po["a"])
                    if pok == "this_field":
                        fn_ptr_this_offs.add(poa)
                    elif pok == "global":
                        fn_ptr_globals.add(poa)
                    elif pok == "arg":
                        fn_ptr_args.add(poa)
                    elif pok == "call_ret":
                        fn_ptr_ret_indices.add(poa)
                    else:
                        loop_ok = False; break
                elif bk == "const":
                    pass
                else:
                    loop_ok = False
                    break
        if not loop_ok:
            continue
        all_sent_aux = fn_loop_sentinel_aux_disps.keys() | fn_loop_sentinel_const_aux_disps.keys() | fn_loop_sentinel_arg_aux_disps.keys()
        if (fn_loop_sentinel_aux_disps.keys() & fn_loop_sentinel_const_aux_disps.keys()) or (fn_loop_sentinel_aux_disps.keys() & fn_loop_sentinel_arg_aux_disps.keys()) or (fn_loop_sentinel_const_aux_disps.keys() & fn_loop_sentinel_arg_aux_disps.keys()):
            continue
        all_loop_aux_disps = fn_loop_zero_aux_disps | all_sent_aux | fn_loop_aux_bounds.keys() | fn_loop_aux2_end_bounds.keys()
        if all_loop_aux_disps & (fn_ptr2_parent_disps | fn_ptr_write_disps):
            continue
        if fn_loop_zero_aux_disps & all_sent_aux:
            continue
        if fn_loop_aux_bounds.keys() & (fn_loop_zero_aux_disps | all_sent_aux | fn_loop_aux2_end_bounds.keys()):
            continue
        if fn_loop_aux2_end_bounds.keys() & (fn_loop_zero_aux_disps | all_sent_aux):
            continue
        if set(fn_loop_sentinel_arg_aux_disps.values()) & (fn_ptr_args | fn_loop_arg_bounds.keys()):
            continue
        if fn_loop_this_bounds.keys() & fn_ptr_this_offs:
            continue
        if fn_loop_arg_bounds.keys() & fn_ptr_args:
            continue
        if fn_loop_global_bounds.keys() & (fn_ptr_globals | g_writes | data_global_writes):
            continue

        # Collect small-index constraints from indexed ptr_read/ptr_write (`base + idx*scale + disp`)
        fn_idx_args: set[int] = set()
        fn_idx_this_offs: set[int] = set()
        fn_idx_globals: set[int] = set()
        fn_idx_rets: set[int] = set()
        idx_ok = True
        for io in _collect_idx_origins(ir):
            iok = io["kind"]
            if iok in ("loop_var", "const"):
                continue
            ioa = int(io["a"])
            if iok == "arg":
                fn_idx_args.add(ioa)
            elif iok == "this_field":
                fn_idx_this_offs.add(ioa)
            elif iok == "global":
                fn_idx_globals.add(ioa)
            elif iok == "call_ret":
                fn_idx_rets.add(ioa)
            else:
                idx_ok = False
                break
        if not idx_ok:
            continue
        if fn_idx_args & (fn_ptr_args | fn_loop_arg_bounds.keys() | set(fn_loop_sentinel_arg_aux_disps.values())):
            continue
        if fn_idx_this_offs & (fn_ptr_this_offs | fn_loop_this_bounds.keys() | fn_loop_sentinel_this_offs.keys()):
            continue
        if fn_idx_globals & (fn_ptr_globals | fn_loop_global_bounds.keys() | g_writes | data_global_writes):
            continue
        # Ensure ptr_write_sub span args are not overridden by pointer/bound/index overrides
        span_args: set[int] = set()
        def _collect_span_args(node: dict[str, Any]) -> None:
            sts = node["steps"] if node["kind"] == "leaf_end" else node["prefix_steps"]
            for s_sp in _walk_steps_all(sts):
                if s_sp["op"] == "ptr_write_sub":
                    if int(s_sp["arg_a"]) >= 0:
                        span_args.add(int(s_sp["arg_a"]))
                    if int(s_sp["arg_b"]) >= 0:
                        span_args.add(int(s_sp["arg_b"]))
            if node["kind"] != "leaf_end":
                _collect_span_args(node["taken"])
                _collect_span_args(node["fall"])
        _collect_span_args(ir)
        if span_args & (fn_ptr_args | fn_loop_arg_bounds.keys() | fn_idx_args):
            continue
        null_br_args = set(int(a) for a in ir.get("null_branch_args", ()))
        if null_br_args & (fn_loop_arg_bounds.keys() | fn_idx_args):
            continue

        # Check direct & IAT callees for consistency and non-overlap
        ok = True
        new_direct: dict[int, tuple[int, int]] = {}
        new_iat: dict[int, tuple[int, int]] = {}
        fn_vslots: dict[int, tuple[int, int]] = {}
        fn_vptr_this_offs: set[int] = set()
        fn_member_this_offs: set[int] = set()
        fn_vptr_globals: set[int] = set()
        fn_member_globals: set[int] = set()
        fn_member_args: set[int] = set()
        fn_ret_vcall_indices: set[int] = set()
        has_vcall = False
        has_fnptr = False
        fn_fnptr_this_offs: dict[int, int] = {}
        fn_fnptr_globals: dict[int, int] = {}
        fn_fnptr_args: dict[int, int] = {}
        fn_fnptr_ret_indices: dict[int, int] = {}
        fn_fnptr_aux_disps: dict[int, int] = {}
        fn_fnptr_aux2_disps: dict[int, int] = {}
        new_fnptr_sigs: dict[tuple[int, int], int] = {}

        for c in calls:
            ckind = c.get("call_kind", "direct")
            sig = (len(c["args"]), int(c["stdcall_bytes"]))
            if ckind == "direct":
                cva = int(c["callee_va"])
                if cva in iat_callee_sigs or cva in new_iat:
                    ok = False
                    break
                if cva in direct_callee_sigs:
                    if direct_callee_sigs[cva] != sig:
                        ok = False
                        break
                elif cva in new_direct:
                    if new_direct[cva] != sig:
                        ok = False
                        break
                else:
                    if f_start < (cva + 5) and cva < f_end:
                        ok = False
                        break
                    if overlaps_any(cva, cva + 5, region_intervals):
                        ok = False
                        break
                    if any(abs(cva - other) < 5 for other in direct_callee_sigs) or any(
                        abs(cva - other) < 5 for other in new_direct
                    ):
                        ok = False
                        break
                    new_direct[cva] = sig
            elif ckind == "iat":
                iva = int(c["callee_va"])
                if 0x20000000 <= iva < 0x32000000 or (iva % 4) != 0:
                    ok = False
                    break
                if (
                    iva in direct_callee_sigs
                    or iva in new_direct
                    or iva in data_global_writes
                    or iva in g_writes
                    or iva in global_override_va
                    or (iva in data_global_vas and iva not in iat_callee_sigs)
                ):
                    ok = False
                    break
                if f_start < (iva + 4) and iva < f_end:
                    ok = False
                    break
                if overlaps_any(iva, iva + 4, region_intervals):
                    ok = False
                    break
                if iva in iat_callee_sigs:
                    if iat_callee_sigs[iva] != sig:
                        ok = False
                        break
                elif iva in new_iat:
                    if new_iat[iva] != sig:
                        ok = False
                        break
                else:
                    new_iat[iva] = sig
            elif ckind in ("vcall_direct", "vcall_member"):
                has_vcall = True
                slot_off = int(c["slot_offset"])
                if slot_off in fn_vslots and fn_vslots[slot_off] != sig:
                    ok = False
                    break
                fn_vslots[slot_off] = sig
                origin = c.get("vptr_origin") if ckind == "vcall_direct" else c.get("obj_origin")
                if not origin:
                    ok = False
                    break
                okind = origin["kind"]
                oa = int(origin["a"])
                if ckind == "vcall_direct":
                    if okind == "this_field":
                        fn_vptr_this_offs.add(oa)
                    elif okind == "global":
                        fn_vptr_globals.add(oa)
                    else:
                        ok = False
                        break
                else:
                    if okind == "this_field":
                        fn_member_this_offs.add(oa)
                    elif okind == "global":
                        fn_member_globals.add(oa)
                    elif okind == "arg":
                        fn_member_args.add(oa)
                    elif okind == "call_ret":
                        fn_ret_vcall_indices.add(oa)
                    elif okind == "ptr2":
                        fn_ptr2_parent_disps.add(int(origin["b"]))
                        fn_ptr2_vcall = True
                    elif okind == "ptr3":
                        fn_ptr2_parent_disps.add(int(origin["a"]))
                        fn_ptr3_parent_disps.add(int(origin["b"]))
                        fn_ptr3_vcall = True
                    else:
                        ok = False
                        break
            elif ckind == "fnptr":
                has_fnptr = True
                if sig in fnptr_tramp_by_sig:
                    ftva = fnptr_tramp_by_sig[sig]
                elif sig in new_fnptr_sigs:
                    ftva = new_fnptr_sigs[sig]
                else:
                    ftva = FNPTR_TRAMP_BASE_VA + (len(fnptr_tramp_by_sig) + len(new_fnptr_sigs)) * TRAMP_STRIDE
                    new_fnptr_sigs[sig] = ftva
                origin = c.get("fnptr_origin")
                if not origin:
                    ok = False
                    break
                okind = origin["kind"]
                oa = int(origin["a"])
                if okind == "this_field":
                    if oa in fn_fnptr_this_offs and fn_fnptr_this_offs[oa] != ftva:
                        ok = False
                        break
                    fn_fnptr_this_offs[oa] = ftva
                elif okind == "global":
                    if oa in fn_fnptr_globals and fn_fnptr_globals[oa] != ftva:
                        ok = False
                        break
                    fn_fnptr_globals[oa] = ftva
                elif okind == "arg":
                    if oa in fn_fnptr_args and fn_fnptr_args[oa] != ftva:
                        ok = False
                        break
                    fn_fnptr_args[oa] = ftva
                elif okind == "call_ret":
                    if oa in fn_fnptr_ret_indices and fn_fnptr_ret_indices[oa] != ftva:
                        ok = False
                        break
                    fn_fnptr_ret_indices[oa] = ftva
                elif okind == "ptr2":
                    d1 = int(origin["b"])
                    if d1 in fn_fnptr_aux_disps and fn_fnptr_aux_disps[d1] != ftva:
                        ok = False
                        break
                    fn_fnptr_aux_disps[d1] = ftva
                elif okind == "ptr3":
                    d1 = int(origin["a"])
                    d2 = int(origin["b"])
                    if d2 in fn_fnptr_aux2_disps and fn_fnptr_aux2_disps[d2] != ftva:
                        ok = False
                        break
                    fn_ptr2_parent_disps.add(d1)
                    fn_fnptr_aux2_disps[d2] = ftva
                else:
                    ok = False
                    break
        if not ok:
            continue

        # If both has_vcall and has_ptr, only unify vcall_member origins that actually
        # overlap with ptr_read/ptr_write origins (disjoint vcall_member origins stay on member_va!).
        overlap_vcall_ptr = False
        if has_vcall and has_ptr:
            ov_this = fn_member_this_offs & fn_ptr_this_offs
            ov_glob = fn_member_globals & fn_ptr_globals
            ov_args = fn_member_args & fn_ptr_args
            ov_rets = fn_ret_vcall_indices & fn_ptr_ret_indices
            overlap_vcall_ptr = bool(ov_this or ov_glob or ov_args or ov_rets)
            if overlap_vcall_ptr and (0 in fn_ptr_write_disps):
                # Allow writing offset +0 (vptr) AFTER all vcalls on aux (e.g. dtor resetting vtable)
                def _writes0_before_vcall(node: dict[str, Any], w0: bool, *, is_p2: bool) -> tuple[bool, bool]:
                    cur = w0
                    nk = node["kind"]
                    st_list = node.get("steps", []) if nk == "loop_early_exit" else (node["steps"] if nk in ("leaf_end", "loop_latch", "loop_break") else node["prefix_steps"])
                    for st in st_list:
                        op = st["op"]
                        if op == "loop_do_while":
                            b1, c1 = _writes0_before_vcall(st["body"], cur, is_p2=is_p2)
                            if b1:
                                return (True, cur)
                            if st.get("loop_kind") in ("ptr_range", "ptr2_range"):
                                cur = c1
                            else:
                                b2, c2 = _writes0_before_vcall(st["body"], c1, is_p2=is_p2)
                                if b2:
                                    return (True, cur)
                                cur = c2
                        elif op == "ptr_write":
                            o = st["origin"]
                            d0_w = int(st["disp"])
                            sc_w = int(st.get("scale", 0))
                            mx_w = int(st.get("idx_max", 3)) if sc_w else 0
                            hits0 = any((d0_w + k_w * sc_w) == 0 for k_w in range(mx_w + 1))
                            if is_p2:
                                if o["kind"] == "ptr2" and hits0:
                                    cur = True
                            else:
                                if o["kind"] not in ("ptr2", "ptr3", "this_idx") and hits0:
                                    cur = True
                        elif op == "ptr_read" and cur:
                            o = st["origin"]
                            if is_p2 and o["kind"] == "ptr2" and int(st["disp"]) == 0:
                                return (True, cur)
                            if (not is_p2) and o["kind"] not in ("ptr2", "ptr3", "this_idx") and int(st["disp"]) == 0:
                                return (True, cur)
                        elif op == "call" and st.get("call_kind") == "vcall_member" and cur:
                            o = st.get("obj_origin")
                            if o:
                                if is_p2 and o["kind"] == "ptr2":
                                    return (True, cur)
                                if (not is_p2) and o["kind"] not in ("ptr2", "ptr3"):
                                    return (True, cur)
                    if nk == "loop_early_exit":
                        be, _ = _writes0_before_vcall(node["ir"], cur, is_p2=is_p2)
                        return (be, cur)
                    if nk in ("branch_end", "loop_branch"):
                        bt, wt = _writes0_before_vcall(node["taken"], cur, is_p2=is_p2)
                        if bt:
                            return (True, cur)
                        bf, wf = _writes0_before_vcall(node["fall"], cur, is_p2=is_p2)
                        if bf:
                            return (True, cur)
                        return (False, wt or wf)
                    return (False, cur)
                if _writes0_before_vcall(ir, False, is_p2=False)[0]:
                    continue
            fn_member_this_offs -= ov_this
            fn_member_globals -= ov_glob
            fn_member_args -= ov_args
            fn_ret_vcall_indices -= ov_rets

        # Identify producing calls for any call_ret-based vcall_member, ptr_read/ptr_write, fnptr, or small idx
        vcall_ret_prods: list[dict[str, Any]] = []
        ptr_ret_prods: list[dict[str, Any]] = []
        fnptr_ret_prods: list[tuple[dict[str, Any], int]] = []
        idx_ret_prods: list[dict[str, Any]] = []
        if has_vcall or has_ptr or has_fnptr or fn_loop_global_bounds or fn_idx_globals or fn_idx_rets:
            if span_args & (fn_member_args | fn_fnptr_args.keys()):
                continue
            if set(fn_loop_sentinel_arg_aux_disps.values()) & (fn_member_args | fn_fnptr_args.keys()):
                continue
            for ridx in fn_ret_vcall_indices:
                prods = [c for c in calls if int(c["call_idx"]) == ridx]
                if not prods:
                    ok = False
                    break
                vcall_ret_prods.extend(prods)
            for ridx in fn_ptr_ret_indices:
                prods = [c for c in calls if int(c["call_idx"]) == ridx]
                if not prods:
                    ok = False
                    break
                ptr_ret_prods.extend(prods)
            for ridx, ftva in fn_fnptr_ret_indices.items():
                prods = [c for c in calls if int(c["call_idx"]) == ridx]
                if not prods:
                    ok = False
                    break
                for p in prods:
                    fnptr_ret_prods.append((p, ftva))
            for ridx in fn_idx_rets:
                prods = [c for c in calls if int(c["call_idx"]) == ridx]
                if not prods:
                    ok = False
                    break
                idx_ret_prods.extend(prods)
            if not ok:
                continue

        # For ptr_range loops with ptr2 or fnptr or vcall on aux, expand parent disps across 3 iterations (k=0,1,2)
        if fn_loop_ptr_range_strides:
            if len(fn_loop_ptr_range_strides) > 1:
                continue
            pr_st = next(iter(fn_loop_ptr_range_strides))
            if any(d + 2 * pr_st > MAX_AUX_OFFSET for d in (fn_ptr_read_disps | fn_ptr_write_disps | fn_ptr2_parent_disps)):
                continue
            if fn_ptr2_parent_disps:
                exp_p2: set[int] = set()
                # Reject if any write in iteration k clobbers a ptr2 slot read in a later iteration m > k
                cross_iter_clobber = False
                for d1 in fn_ptr2_parent_disps:
                    for k_it in range(3):
                        exp_p2.add(d1 + k_it * pr_st)
                    for k_it in (1, 2):
                        if (d1 + k_it * pr_st) in fn_ptr_write_disps:
                            cross_iter_clobber = True
                if cross_iter_clobber:
                    continue
                fn_ptr2_parent_disps = exp_p2
            if fn_fnptr_aux_disps:
                exp_fp = dict(fn_fnptr_aux_disps)
                for d1, ftva in list(fn_fnptr_aux_disps.items()):
                    for k_it in (1, 2):
                        exp_fp[d1 + k_it * pr_st] = ftva
                fn_fnptr_aux_disps = exp_fp
            if fn_loop_aux2_end_bounds:
                exp_e2 = dict(fn_loop_aux2_end_bounds)
                for ed, st2 in list(fn_loop_aux2_end_bounds.items()):
                    for k_it in (1, 2):
                        if ed + k_it * pr_st > MAX_AUX_OFFSET:
                            exp_e2 = {}
                            break
                        exp_e2[ed + k_it * pr_st] = st2
                    if not exp_e2:
                        break
                if not exp_e2 or (exp_e2.keys() & (fn_ptr2_parent_disps | fn_ptr_write_disps)):
                    continue
                fn_loop_aux2_end_bounds = exp_e2

        if fn_loop_ptr2_range_strides:
            if len(fn_loop_ptr2_range_strides) > 1:
                continue
            pr2_st = next(iter(fn_loop_ptr2_range_strides))
            if any(d + 3 * pr2_st > MAX_AUX2_OFFSET for d in (fn_ptr2_read_disps | fn_ptr2_write_disps | fn_ptr3_parent_disps)):
                continue
            if fn_ptr3_parent_disps:
                exp_p3: set[int] = set()
                for d2 in fn_ptr3_parent_disps:
                    for k_it in range(3):
                        exp_p3.add(d2 + k_it * pr2_st)
                if exp_p3 & fn_ptr2_write_disps:
                    continue
                fn_ptr3_parent_disps = exp_p3

        # Expand fn_ptr2_parent_disps for any indexed ptr_read that produced a ptr2!
        if fn_ptr2_parent_disps:
            def _expand_idx_p2(node: dict[str, Any]) -> None:
                sts = node["steps"] if node["kind"] == "leaf_end" else node["prefix_steps"]
                for st_p in _walk_steps_all(sts):
                    if st_p["op"] == "ptr_read" and "scale" in st_p and st_p["origin"]["kind"] != "this_idx":
                        d0 = int(st_p["disp"])
                        if d0 in fn_ptr2_parent_disps:
                            sc_i = int(st_p["scale"])
                            mx_i = int(st_p.get("idx_max", 3))
                            for k_i in range(1, mx_i + 1):
                                if d0 + k_i * sc_i <= MAX_AUX_OFFSET:
                                    fn_ptr2_parent_disps.add(d0 + k_i * sc_i)
                if node["kind"] != "leaf_end":
                    _expand_idx_p2(node["taken"])
                    _expand_idx_p2(node["fall"])
            _expand_idx_p2(ir)

        has_ptr2 = bool(fn_ptr2_parent_disps)
        if fn_fnptr_aux_disps:
            if not has_ptr:
                continue
            if fn_fnptr_aux_disps.keys() & (fn_ptr_write_disps | fn_ptr2_parent_disps):
                continue
            if overlap_vcall_ptr and (0 in fn_fnptr_aux_disps):
                continue
        if has_ptr2:
            if fn_loop_zero_aux2_disps:
                if fn_loop_zero_aux2_disps & (fn_ptr2_write_disps | fn_ptr3_parent_disps | fn_fnptr_aux2_disps.keys()):
                    continue
                if fn_ptr2_vcall and (0 in fn_loop_zero_aux2_disps):
                    continue
            if fn_fnptr_aux2_disps:
                if fn_fnptr_aux2_disps.keys() & (fn_ptr2_write_disps | fn_ptr3_parent_disps):
                    continue
                if fn_ptr2_vcall and (0 in fn_fnptr_aux2_disps):
                    continue
            if fn_ptr2_vcall and (0 in fn_ptr2_write_disps):
                def _writes0_p2_before_vcall(node: dict[str, Any], w0: bool) -> tuple[bool, bool]:
                    cur = w0
                    nk = node["kind"]
                    st_list = node.get("steps", []) if nk == "loop_early_exit" else (node["steps"] if nk in ("leaf_end", "loop_latch", "loop_break") else node["prefix_steps"])
                    for st in st_list:
                        op = st["op"]
                        if op == "loop_do_while":
                            b1, c1 = _writes0_p2_before_vcall(st["body"], cur)
                            if b1:
                                return (True, cur)
                            if st.get("loop_kind") == "ptr2_range":
                                cur = c1
                            else:
                                b2, c2 = _writes0_p2_before_vcall(st["body"], c1)
                                if b2:
                                    return (True, cur)
                                cur = c2
                        elif op == "ptr_write" and st["origin"]["kind"] == "ptr2" and int(st["disp"]) == 0:
                            cur = True
                        elif op == "ptr_read" and cur and st["origin"]["kind"] == "ptr2" and int(st["disp"]) == 0:
                            return (True, cur)
                        elif op == "call" and st.get("call_kind") == "vcall_member" and cur:
                            o = st.get("obj_origin")
                            if o and o["kind"] == "ptr2":
                                return (True, cur)
                    if nk == "loop_early_exit":
                        be, _ = _writes0_p2_before_vcall(node["ir"], cur)
                        return (be, cur)
                    if nk in ("branch_end", "loop_branch"):
                        bt, wt = _writes0_p2_before_vcall(node["taken"], cur)
                        if bt:
                            return (True, cur)
                        bf, wf = _writes0_p2_before_vcall(node["fall"], cur)
                        if bf:
                            return (True, cur)
                        return (False, wt or wf)
                    return (False, cur)
                if _writes0_p2_before_vcall(ir, False)[0]:
                    continue
            if overlap_vcall_ptr and (0 in fn_ptr2_parent_disps):
                continue
            ov_p2_wr = fn_ptr2_parent_disps & fn_ptr_write_disps
            if ov_p2_wr:
                # Allow writing `aux[+d1]` AFTER loading `aux[+d1]` (e.g. `x = p->child; p->child = 0; x->Release();`)
                # Reject only if `aux[+d1]` is re-read via level-1 `ptr_read` AFTER being written!
                def _writes_before_ptr2(node: dict[str, Any], written: set[int]) -> tuple[bool, set[int]]:
                    cur_w = set(written)
                    nk = node["kind"]
                    if nk == "loop_early_exit":
                        st_list = node.get("steps", [])
                    else:
                        st_list = node["steps"] if nk in ("leaf_end", "loop_latch", "loop_break") else node["prefix_steps"]
                    for st in st_list:
                        op = st["op"]
                        if op == "loop_do_while":
                            bad1, w1 = _writes_before_ptr2(st["body"], cur_w)
                            if bad1:
                                return (True, cur_w)
                            if st.get("loop_kind") == "ptr_range":
                                # Each iteration advances the base pointer by stride to a fresh initialized slot
                                cur_w = w1
                            else:
                                bad2, w2 = _writes_before_ptr2(st["body"], w1)
                                if bad2:
                                    return (True, cur_w)
                                cur_w = w2
                        elif op == "ptr_read":
                            o = st["origin"]
                            if o["kind"] not in ("ptr2", "ptr3", "this_idx"):
                                d0_r = int(st["disp"])
                                sc_r = int(st.get("scale", 0))
                                mx_r = int(st.get("idx_max", 3)) if sc_r else 0
                                if any((d0_r + k_r * sc_r) in cur_w for k_r in range(mx_r + 1)):
                                    return (True, cur_w)
                        elif op == "ptr_write":
                            o = st["origin"]
                            if o["kind"] not in ("ptr2", "ptr3", "this_idx"):
                                d0_w = int(st["disp"])
                                sc_w = int(st.get("scale", 0))
                                mx_w = int(st.get("idx_max", 3)) if sc_w else 0
                                for k_w in range(mx_w + 1):
                                    if (d0_w + k_w * sc_w) in ov_p2_wr:
                                        cur_w.add(d0_w + k_w * sc_w)
                    if nk == "loop_early_exit":
                        bad_e, _ = _writes_before_ptr2(node["ir"], cur_w)
                        return (bad_e, cur_w)
                    if nk in ("branch_end", "loop_branch"):
                        bad_t, wt = _writes_before_ptr2(node["taken"], cur_w)
                        if bad_t:
                            return (True, cur_w)
                        bad_f, wf = _writes_before_ptr2(node["fall"], cur_w)
                        if bad_f:
                            return (True, cur_w)
                        return (False, wt | wf)
                    return (False, cur_w)

                if _writes_before_ptr2(ir, set())[0]:
                    continue
            if len(aux2_plans) >= 500:
                continue
        has_ptr3 = bool(fn_ptr3_parent_disps)
        if has_ptr3:
            if fn_ptr3_vcall and (0 in fn_ptr3_write_disps):
                continue
            if fn_ptr2_vcall and (0 in fn_ptr3_parent_disps):
                continue
            if fn_ptr3_parent_disps & fn_ptr2_write_disps:
                continue
            if len(aux3_plans) >= 500:
                continue

        needs_aux_mut = has_ptr and (bool(ptr_writes) or overlap_vcall_ptr or has_ptr2 or has_ptr3 or bool(fn_fnptr_aux_disps) or bool(fn_loop_zero_aux_disps) or bool(fn_loop_sentinel_aux_disps) or bool(fn_loop_sentinel_const_aux_disps) or bool(fn_loop_sentinel_arg_aux_disps) or bool(fn_loop_ptr_range_strides) or bool(fn_loop_aux_bounds))
        aux_ptr_va: int | None = None
        reuse_am_idx: int | None = None
        reuse_am2_idx: int | None = None
        reuse_am3_idx: int | None = None
        if has_ptr:
            # Check if any pointer global or direct/IAT call_ret producer already maps to an aux_mut slice.
            existing_aux_vas: set[int] = set()
            for gva in fn_ptr_globals:
                if gva in global_override_va:
                    existing_aux_vas.add(global_override_va[gva])
            for prod in ptr_ret_prods:
                if prod.get("call_kind", "direct") in ("direct", "iat"):
                    pva = int(prod["callee_va"])
                    if pva in callee_ret_va:
                        existing_aux_vas.add(callee_ret_va[pva])
            if len(existing_aux_vas) > 1:
                continue
            if len(existing_aux_vas) == 1:
                cand_va = next(iter(existing_aux_vas))
                if cand_va == AUX_READ_PTR_VA:
                    if needs_aux_mut:
                        continue
                    aux_ptr_va = AUX_READ_PTR_VA
                elif cand_va >= AUX_MUT_BASE_VA + AUX_BASE_OFFSET:
                    cand_off = cand_va - AUX_BASE_OFFSET - AUX_MUT_BASE_VA
                    if (cand_off % AUX_STRIDE) != 0:
                        continue
                    cand_am_idx = cand_off // AUX_STRIDE
                    if not (0 <= cand_am_idx < len(aux_mut_plans)):
                        continue
                    existing_plan = aux_mut_plans[cand_am_idx]
                    if fn_loop_sentinel_aux_disps or fn_loop_sentinel_const_aux_disps or fn_loop_sentinel_arg_aux_disps or fn_loop_zero_aux_disps or fn_loop_ptr_range_strides or fn_loop_aux_bounds or fn_loop_zero_aux2_disps or fn_loop_aux2_end_bounds:
                        continue
                    if any(
                        pf in fn_loop_meta
                        and (fn_loop_meta[pf]["sentinel_aux_disps"] or fn_loop_meta[pf].get("sentinel_arg_aux_disps") or fn_loop_meta[pf]["ptr_range_strides"] or fn_loop_meta[pf].get("aux_bounds") or fn_loop_meta[pf].get("aux2_end_bounds"))
                        for pf in existing_plan[0]
                    ):
                        continue
                    if (0 in fn_ptr_write_disps) and existing_plan[3] is not None:
                        continue
                    if (0 in fn_ptr2_parent_disps) and existing_plan[3] is not None:
                        continue
                    if overlap_vcall_ptr and ((0 in existing_plan[1]) or (0 in existing_plan[4])):
                        continue
                    # Ensure level-1 writes don't clobber existing ptr2_inits, and vice versa
                    if fn_ptr_write_disps & existing_plan[4].keys():
                        continue
                    if fn_ptr2_parent_disps & set(existing_plan[1]):
                        continue
                    if fn_fnptr_aux_disps:
                        if (0 in fn_fnptr_aux_disps) and existing_plan[3] is not None:
                            continue
                        if fn_fnptr_aux_disps.keys() & set(existing_plan[1]):
                            continue
                        if any(
                            d1 in existing_plan[4] and existing_plan[4][d1] != ftva
                            for d1, ftva in fn_fnptr_aux_disps.items()
                        ):
                            continue
                    if has_ptr2:
                        existing_a2_vas = {existing_plan[4][d1] for d1 in fn_ptr2_parent_disps if d1 in existing_plan[4]}
                        if len(existing_a2_vas) > 1:
                            continue
                        if len(existing_a2_vas) == 1:
                            a2_va = next(iter(existing_a2_vas))
                            cand_a2_idx = (a2_va - AUX2_BASE_OFFSET - AUX2_BASE_VA) // AUX2_STRIDE
                            if not (0 <= cand_a2_idx < len(aux2_plans)):
                                continue
                            ex_a2 = aux2_plans[cand_a2_idx]
                            if (0 in fn_ptr2_write_disps) and ex_a2[3] is not None:
                                continue
                            if fn_ptr2_vcall and ((0 in ex_a2[1]) or (0 in ex_a2[4])):
                                continue
                            if fn_ptr2_write_disps & ex_a2[4].keys():
                                continue
                            if fn_ptr3_parent_disps & set(ex_a2[1]):
                                continue
                            if fn_fnptr_aux2_disps:
                                if (0 in fn_fnptr_aux2_disps) and ex_a2[3] is not None:
                                    continue
                                if fn_fnptr_aux2_disps.keys() & set(ex_a2[1]):
                                    continue
                                if any(
                                    d2 in ex_a2[4] and ex_a2[4][d2] != ftva
                                    for d2, ftva in fn_fnptr_aux2_disps.items()
                                ):
                                    continue
                            if has_ptr3:
                                existing_a3_vas = {ex_a2[4][d2] for d2 in fn_ptr3_parent_disps if d2 in ex_a2[4]}
                                if len(existing_a3_vas) > 1:
                                    continue
                                if len(existing_a3_vas) == 1:
                                    a3_va = next(iter(existing_a3_vas))
                                    cand_a3_idx = (a3_va - AUX3_BASE_OFFSET - AUX3_BASE_VA) // AUX3_STRIDE
                                    if not (0 <= cand_a3_idx < len(aux3_plans)):
                                        continue
                                    ex_a3 = aux3_plans[cand_a3_idx]
                                    if (0 in fn_ptr3_write_disps) and ex_a3[3] is not None:
                                        continue
                                    if fn_ptr3_vcall and (0 in ex_a3[1]):
                                        continue
                                    reuse_am3_idx = cand_a3_idx
                            reuse_am2_idx = cand_a2_idx
                    aux_ptr_va = cand_va
                    reuse_am_idx = cand_am_idx
                    needs_aux_mut = True
                else:
                    continue
            elif needs_aux_mut:
                if len(aux_mut_plans) >= 384:
                    continue
                if has_ptr2 and reuse_am2_idx is None and len(aux2_plans) >= 192:
                    continue
                if has_ptr3 and reuse_am3_idx is None and len(aux3_plans) >= 624:
                    continue
                aux_ptr_va = AUX_MUT_BASE_VA + len(aux_mut_plans) * AUX_STRIDE + AUX_BASE_OFFSET
            else:
                aux_ptr_va = AUX_READ_PTR_VA

        needs_priv_this = bool(ir["mutates_this"]) or (needs_aux_mut and bool(fn_ptr_this_offs)) or bool(fn_fnptr_this_offs) or bool(fn_loop_this_bounds) or bool(fn_loop_sentinel_this_offs) or bool(fn_idx_this_offs)
        if needs_priv_this:
            if any(off < 0 or off > MAX_MUT_OFFSET for off in _collect_this_read_offsets(ir)):
                continue

        needs_vgroup = has_vcall or (has_ptr and not needs_aux_mut and bool(fn_ptr_this_offs) and not needs_priv_this)
        chosen_gid: int | None = None
        new_global_ov: dict[int, int] = {}
        new_callee_ret: dict[int, int] = {}
        new_vslot_ret: dict[tuple[int, int], int] = {}

        if has_vcall or has_ptr or has_fnptr or fn_loop_global_bounds or fn_idx_globals or fn_idx_rets:
            if span_args & (fn_member_args | fn_fnptr_args.keys()):
                continue
            if set(fn_loop_sentinel_arg_aux_disps.values()) & (fn_member_args | fn_fnptr_args.keys()):
                continue
            if fn_idx_this_offs & (fn_vptr_this_offs | fn_member_this_offs | fn_fnptr_this_offs.keys()):
                continue
            if fn_idx_args & (fn_member_args | fn_fnptr_args.keys()):
                continue
            if fn_idx_globals & (fn_vptr_globals | fn_member_globals | fn_fnptr_globals.keys()):
                continue
            if fn_vptr_this_offs & (fn_member_this_offs | fn_ptr_this_offs | fn_fnptr_this_offs.keys()):
                continue
            if fn_fnptr_this_offs.keys() & (fn_member_this_offs | fn_ptr_this_offs):
                continue
            if fn_fnptr_args.keys() & (fn_member_args | fn_ptr_args):
                continue
            if fn_vptr_globals & (fn_member_globals | fn_ptr_globals | fn_fnptr_globals.keys()):
                continue
            if fn_fnptr_globals.keys() & (fn_member_globals | fn_ptr_globals):
                continue
            ptr_glob_all = fn_vptr_globals | fn_member_globals | fn_ptr_globals | fn_fnptr_globals.keys()
            if ptr_glob_all & data_global_writes:
                continue
            ov_g_wr = ptr_glob_all & g_writes
            if ov_g_wr:
                if ov_g_wr & global_override_va.keys():
                    continue
                def _writes_glob_before_use(node: dict[str, Any], written: set[int]) -> tuple[bool, set[int]]:
                    cur_w = set(written)
                    nk = node["kind"]
                    if nk == "loop_early_exit":
                        st_list = node.get("steps", [])
                    else:
                        st_list = node["steps"] if nk in ("leaf_end", "loop_latch", "loop_break") else node["prefix_steps"]
                    for st in st_list:
                        op = st["op"]
                        if op == "loop_do_while":
                            b1, w1 = _writes_glob_before_use(st["body"], cur_w)
                            if b1:
                                return (True, cur_w)
                            b2, w2 = _writes_glob_before_use(st["body"], w1)
                            if b2:
                                return (True, cur_w)
                            cur_w = w2
                        elif op == "store_global":
                            gva_w = int(st["va"])
                            if gva_w in ov_g_wr:
                                cur_w.add(gva_w)
                        elif op in ("ptr_read", "ptr_write"):
                            o = st["origin"]
                            if o["kind"] == "global" and int(o["a"]) in cur_w:
                                return (True, cur_w)
                            if o["kind"] == "ptr2" and o.get("s") == "global" and int(o["a"]) in cur_w:
                                return (True, cur_w)
                            if o["kind"] == "ptr3" and str(o.get("s", "")).startswith("global:"):
                                if int(str(o["s"]).split(":", 1)[1]) in cur_w:
                                    return (True, cur_w)
                        elif op == "call":
                            ck = st.get("call_kind", "direct")
                            for key_o in ("vptr_origin", "obj_origin", "fnptr_origin"):
                                o = st.get(key_o)
                                if o and o["kind"] == "global" and int(o["a"]) in cur_w:
                                    return (True, cur_w)
                                if o and o["kind"] == "ptr2" and o.get("s") == "global" and int(o["a"]) in cur_w:
                                    return (True, cur_w)
                                if o and o["kind"] == "ptr3" and str(o.get("s", "")).startswith("global:"):
                                    if int(str(o["s"]).split(":", 1)[1]) in cur_w:
                                        return (True, cur_w)
                    if nk == "loop_early_exit":
                        be, _ = _writes_glob_before_use(node["ir"], cur_w)
                        return (be, cur_w)
                    if nk in ("branch_end", "loop_branch"):
                        bt, wt = _writes_glob_before_use(node["taken"], cur_w)
                        if bt:
                            return (True, cur_w)
                        bf, wf = _writes_glob_before_use(node["fall"], cur_w)
                        if bf:
                            return (True, cur_w)
                        return (False, wt | wf)
                    return (False, cur_w)
                if _writes_glob_before_use(ir, set())[0]:
                    continue

            def try_group(gid: int | None, grp: dict[str, Any] | None) -> tuple[bool, dict[int, int], dict[int, int], dict[tuple[int, int], int]]:
                vt_va = (VTABLE_BASE_VA + gid * VTABLE_STRIDE) if gid is not None else 0
                mem_va = (MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE) if gid is not None else 0
                if reuse_am_idx is not None and overlap_vcall_ptr:
                    existing_vt = aux_mut_plans[reuse_am_idx][3]
                    if existing_vt is not None and existing_vt != vt_va:
                        return (False, {}, {}, {})
                if reuse_am2_idx is not None and fn_ptr2_vcall:
                    existing_vt2 = aux2_plans[reuse_am2_idx][3]
                    if existing_vt2 is not None and existing_vt2 != vt_va:
                        return (False, {}, {}, {})
                if reuse_am3_idx is not None and fn_ptr3_vcall:
                    existing_vt3 = aux3_plans[reuse_am3_idx][3]
                    if existing_vt3 is not None and existing_vt3 != vt_va:
                        return (False, {}, {}, {})
                if grp is not None:
                    for soff, ssig in fn_vslots.items():
                        if soff in grp["slot_sigs"] and grp["slot_sigs"][soff] != ssig:
                            return (False, {}, {}, {})
                    if not needs_priv_this:
                        if fn_vptr_this_offs & (grp["member_offsets"] | grp["ptr_offsets"]):
                            return (False, {}, {}, {})
                        if fn_member_this_offs & (grp["vptr_offsets"] | grp["ptr_offsets"]):
                            return (False, {}, {}, {})
                        if (not needs_aux_mut) and (fn_ptr_this_offs & (grp["vptr_offsets"] | grp["member_offsets"])):
                            return (False, {}, {}, {})
                loc_gov: dict[int, int] = {}
                for gva in fn_vptr_globals:
                    if (gva in global_override_va and global_override_va[gva] != vt_va) or (gva in loc_gov and loc_gov[gva] != vt_va):
                        return (False, {}, {}, {})
                    loc_gov[gva] = vt_va
                for gva in fn_member_globals:
                    if (gva in global_override_va and global_override_va[gva] != mem_va) or (gva in loc_gov and loc_gov[gva] != mem_va):
                        return (False, {}, {}, {})
                    loc_gov[gva] = mem_va
                for gva in fn_ptr_globals:
                    assert aux_ptr_va is not None
                    if (gva in global_override_va and global_override_va[gva] != aux_ptr_va) or (gva in loc_gov and loc_gov[gva] != aux_ptr_va):
                        return (False, {}, {}, {})
                    loc_gov[gva] = aux_ptr_va
                for gva, ftva in fn_fnptr_globals.items():
                    if (gva in global_override_va and global_override_va[gva] != ftva) or (gva in loc_gov and loc_gov[gva] != ftva):
                        return (False, {}, {}, {})
                    loc_gov[gva] = ftva
                for gva, (lb_kind, lb_stride) in fn_loop_global_bounds.items():
                    lb_val = u32((aux_ptr_va or 0) + 2 * lb_stride) if lb_kind == "ptr_range" else 2
                    if (gva in global_override_va and global_override_va[gva] != lb_val) or (gva in loc_gov and loc_gov[gva] != lb_val):
                        return (False, {}, {}, {})
                    loc_gov[gva] = lb_val
                for gva in fn_idx_globals:
                    if (gva in global_override_va and global_override_va[gva] != 1) or (gva in loc_gov and loc_gov[gva] != 1):
                        return (False, {}, {}, {})
                    loc_gov[gva] = 1
                loc_cr: dict[int, int] = {}
                loc_vr: dict[tuple[int, int], int] = {}
                for prod, target_va in (
                    [(p, mem_va) for p in vcall_ret_prods]
                    + [(p, aux_ptr_va or 0) for p in ptr_ret_prods]
                    + fnptr_ret_prods
                    + [(p, 1) for p in idx_ret_prods]
                ):
                    pk = prod.get("call_kind", "direct")
                    if pk in ("direct", "iat"):
                        pva = int(prod["callee_va"])
                        if (pva in callee_ret_va and callee_ret_va[pva] != target_va) or (pva in loc_cr and loc_cr[pva] != target_va):
                            return (False, {}, {}, {})
                        loc_cr[pva] = target_va
                    elif pk in ("vcall_direct", "vcall_member"):
                        if gid is None:
                            return (False, {}, {}, {})
                        pslot = (gid, int(prod["slot_offset"]))
                        if (pslot in vslot_ret_va and vslot_ret_va[pslot] != target_va) or (pslot in loc_vr and loc_vr[pslot] != target_va):
                            return (False, {}, {}, {})
                        loc_vr[pslot] = target_va
                    else:
                        return (False, {}, {}, {})
                return (True, loc_gov, loc_cr, loc_vr)

            if needs_vgroup:
                for gid, grp in enumerate(vtable_groups):
                    g_ok, loc_gov, loc_cr, loc_vr = try_group(gid, grp)
                    if g_ok:
                        chosen_gid = gid
                        new_global_ov, new_callee_ret, new_vslot_ret = loc_gov, loc_cr, loc_vr
                        break
                if chosen_gid is None:
                    if len(vtable_groups) >= 128:
                        continue
                    new_gid = len(vtable_groups)
                    g_ok, loc_gov, loc_cr, loc_vr = try_group(new_gid, None)
                    if not g_ok:
                        continue
                    chosen_gid = new_gid
                    new_global_ov, new_callee_ret, new_vslot_ret = loc_gov, loc_cr, loc_vr
            else:
                g_ok, loc_gov, loc_cr, loc_vr = try_group(None, None)
                if not g_ok:
                    continue
                new_global_ov, new_callee_ret, new_vslot_ret = loc_gov, loc_cr, loc_vr

        if skipped_for_offset < offset:
            skipped_for_offset += 1
            continue

        sel_idx = len(selected)
        selected.append(fn)
        region_intervals.append((f_start, f_end))
        direct_callee_sigs.update(new_direct)
        iat_callee_sigs.update(new_iat)
        for fsig, ftva in new_fnptr_sigs.items():
            fnptr_tramp_by_sig[fsig] = ftva
            fnptr_tramp_sigs[ftva] = fsig
        data_global_vas.update(all_g)
        data_global_writes.update(g_writes)
        global_override_va.update(new_global_ov)
        callee_ret_va.update(new_callee_ret)
        vslot_ret_va.update(new_vslot_ret)

        if needs_priv_this:
            fn_priv_this_set.add(sel_idx)

        if has_ptr:
            if needs_aux_mut:
                vt_for_aux = (VTABLE_BASE_VA + chosen_gid * VTABLE_STRIDE) if (overlap_vcall_ptr and chosen_gid is not None) else None
                aux2_ptr_va: int | None = None
                if has_ptr2:
                    aux3_ptr_va: int | None = None
                    if has_ptr3:
                        vt_for_aux3 = (VTABLE_BASE_VA + chosen_gid * VTABLE_STRIDE) if (fn_ptr3_vcall and chosen_gid is not None) else None
                        if reuse_am3_idx is not None:
                            plan3 = aux3_plans[reuse_am3_idx]
                            plan3[0].append(sel_idx)
                            plan3[1] = sorted(set(plan3[1]) | fn_ptr3_write_disps)
                            plan3[2] = bool(plan3[2] or ir.get("has_xadd"))
                            if vt_for_aux3 is not None:
                                plan3[3] = vt_for_aux3
                            aux3_ptr_va = AUX3_BASE_VA + reuse_am3_idx * AUX3_STRIDE + AUX3_BASE_OFFSET
                        else:
                            am3_idx = len(aux3_plans)
                            aux3_plans.append([[sel_idx], sorted(fn_ptr3_write_disps), bool(ir.get("has_xadd")), vt_for_aux3])
                            aux3_ptr_va = AUX3_BASE_VA + am3_idx * AUX3_STRIDE + AUX3_BASE_OFFSET
                    vt_for_aux2 = (VTABLE_BASE_VA + chosen_gid * VTABLE_STRIDE) if (fn_ptr2_vcall and chosen_gid is not None) else None
                    if reuse_am2_idx is not None:
                        plan2 = aux2_plans[reuse_am2_idx]
                        plan2[0].append(sel_idx)
                        plan2[1] = sorted(set(plan2[1]) | fn_ptr2_write_disps)
                        plan2[2] = bool(plan2[2] or ir.get("has_xadd"))
                        if vt_for_aux2 is not None:
                            plan2[3] = vt_for_aux2
                        if aux3_ptr_va is not None:
                            for d2 in fn_ptr3_parent_disps:
                                plan2[4][d2] = aux3_ptr_va
                        for d2, ftva in fn_fnptr_aux2_disps.items():
                            plan2[4][d2] = ftva
                        for d2 in fn_loop_zero_aux2_disps:
                            plan2[4][d2] = 0
                        aux2_ptr_va = AUX2_BASE_VA + reuse_am2_idx * AUX2_STRIDE + AUX2_BASE_OFFSET
                    else:
                        am2_idx = len(aux2_plans)
                        p3_inits = {d2: aux3_ptr_va for d2 in fn_ptr3_parent_disps} if aux3_ptr_va is not None else {}
                        for d2, ftva in fn_fnptr_aux2_disps.items():
                            p3_inits[d2] = ftva
                        for d2 in fn_loop_zero_aux2_disps:
                            p3_inits[d2] = 0
                        aux2_plans.append([[sel_idx], sorted(fn_ptr2_write_disps), bool(ir.get("has_xadd")), vt_for_aux2, p3_inits])
                        aux2_ptr_va = AUX2_BASE_VA + am2_idx * AUX2_STRIDE + AUX2_BASE_OFFSET
                if reuse_am_idx is not None:
                    fn_aux_mut_idx[sel_idx] = reuse_am_idx
                    plan = aux_mut_plans[reuse_am_idx]
                    plan[0].append(sel_idx)
                    plan[1] = sorted(set(plan[1]) | fn_ptr_write_disps)
                    plan[2] = bool(plan[2] or ir.get("has_xadd"))
                    if vt_for_aux is not None:
                        plan[3] = vt_for_aux
                    if aux2_ptr_va is not None:
                        for d1 in fn_ptr2_parent_disps:
                            plan[4][d1] = aux2_ptr_va
                    for d1, ftva in fn_fnptr_aux_disps.items():
                        plan[4][d1] = ftva
                    for d1 in fn_loop_zero_aux_disps:
                        plan[4][d1] = 0
                    for d1, cva in fn_loop_sentinel_const_aux_disps.items():
                        plan[4][d1] = cva
                else:
                    fn_aux_mut_idx[sel_idx] = len(aux_mut_plans)
                    p2_inits = {d1: aux2_ptr_va for d1 in fn_ptr2_parent_disps} if aux2_ptr_va is not None else {}
                    for d1, ftva in fn_fnptr_aux_disps.items():
                        p2_inits[d1] = ftva
                    for d1 in fn_loop_zero_aux_disps:
                        p2_inits[d1] = 0
                    for d1, cva in fn_loop_sentinel_const_aux_disps.items():
                        p2_inits[d1] = cva
                    aux_mut_plans.append([[sel_idx], sorted(fn_ptr_write_disps), bool(ir.get("has_xadd")), vt_for_aux, p2_inits])
            else:
                uses_aux_read = True
                aux_read_disps.update(fn_ptr_read_disps)

        if needs_vgroup and chosen_gid is not None:
            if chosen_gid == len(vtable_groups):
                vtable_groups.append(
                    {
                        "slot_sigs": {},
                        "vptr_offsets": set(),
                        "member_offsets": set(),
                        "ptr_offsets": set(),
                        "read_words": set(),
                    }
                )
            grp = vtable_groups[chosen_gid]
            grp["slot_sigs"].update(fn_vslots)
            if not needs_priv_this:
                grp["vptr_offsets"].update(fn_vptr_this_offs)
                grp["member_offsets"].update(fn_member_this_offs)
                if not needs_aux_mut:
                    grp["ptr_offsets"].update(fn_ptr_this_offs)
                for off in _collect_this_read_offsets(ir):
                    grp["read_words"].add((OBJ_READ_THIS_OFFSET + off) // 4)

        if has_vcall or has_ptr or has_fnptr or fn_loop_global_bounds:
            fn_vcall_meta[sel_idx] = {
                "gid": chosen_gid,
                "vptr_this_offs": sorted(fn_vptr_this_offs),
                "member_this_offs": sorted(fn_member_this_offs),
                "member_args": sorted(fn_member_args),
                "ptr_this_offs": sorted(fn_ptr_this_offs),
                "ptr_args": sorted(fn_ptr_args),
                "aux_ptr_va": aux_ptr_va,
                "fnptr_this_offs": dict(fn_fnptr_this_offs),
                "fnptr_args": dict(fn_fnptr_args),
            }

        if fn_loop_this_bounds or fn_loop_arg_bounds or fn_loop_sentinel_aux_disps or fn_loop_sentinel_arg_aux_disps or fn_loop_sentinel_this_offs or fn_loop_ptr_range_strides or fn_loop_aux_bounds or fn_idx_this_offs or fn_idx_args or fn_loop_aux2_end_bounds:
            fn_loop_meta[sel_idx] = {
                "this_bounds": dict(fn_loop_this_bounds),
                "arg_bounds": dict(fn_loop_arg_bounds),
                "aux_bounds": dict(fn_loop_aux_bounds),
                "aux2_end_bounds": dict(fn_loop_aux2_end_bounds),
                "aux2_ptr_va": aux2_ptr_va if (has_ptr and needs_aux_mut and has_ptr2) else None,
                "ptr2_range_strides": sorted(fn_loop_ptr2_range_strides),
                "idx_this_offs": sorted(fn_idx_this_offs),
                "idx_args": sorted(fn_idx_args),
                "sentinel_aux_disps": dict(fn_loop_sentinel_aux_disps),
                "sentinel_arg_aux_disps": dict(fn_loop_sentinel_arg_aux_disps),
                "sentinel_this_offs": dict(fn_loop_sentinel_this_offs),
                "ptr_range_strides": sorted(fn_loop_ptr_range_strides),
                "aux_ptr_va": aux_ptr_va,
            }

        if limit is not None and len(selected) >= limit:
            break

    # Assign deterministic trampoline indices & return values for direct, IAT, and vcall slots
    tramp_idx = 0
    sorted_direct_callees = sorted(direct_callee_sigs.keys())
    direct_callee_info: dict[int, dict[str, int]] = {}
    for cva in sorted_direct_callees:
        argc, stdcall_bytes = direct_callee_sigs[cva]
        if cva in callee_ret_va:
            ret_val = u32(callee_ret_va[cva])
        else:
            ret_val = u32(0x51000000 + tramp_idx * 0x137 + 0x11)
        direct_callee_info[cva] = {
            "idx": tramp_idx,
            "argc": argc,
            "stdcall_bytes": stdcall_bytes,
            "ret_val": ret_val,
            "tramp_va": TRAMP_BASE_VA + tramp_idx * TRAMP_STRIDE,
        }
        tramp_idx += 1

    sorted_iat_callees = sorted(iat_callee_sigs.keys())
    iat_callee_info: dict[int, dict[str, int]] = {}
    for iva in sorted_iat_callees:
        argc, stdcall_bytes = iat_callee_sigs[iva]
        if iva in callee_ret_va:
            ret_val = u32(callee_ret_va[iva])
        else:
            ret_val = u32(0x51000000 + tramp_idx * 0x137 + 0x11)
        iat_callee_info[iva] = {
            "idx": tramp_idx,
            "argc": argc,
            "stdcall_bytes": stdcall_bytes,
            "ret_val": ret_val,
            "tramp_va": TRAMP_BASE_VA + tramp_idx * TRAMP_STRIDE,
        }
        tramp_idx += 1

    # Assign vcall slot trampolines: (gid, slot_off) -> info
    vcall_slot_info: dict[tuple[int, int], dict[str, int]] = {}
    for gid, grp in enumerate(vtable_groups):
        vtable_va = VTABLE_BASE_VA + gid * VTABLE_STRIDE
        for slot_off in sorted(grp["slot_sigs"].keys()):
            argc, stdcall_bytes = grp["slot_sigs"][slot_off]
            if (gid, slot_off) in vslot_ret_va:
                ret_val = u32(vslot_ret_va[(gid, slot_off)])
            else:
                ret_val = u32(0x51000000 + tramp_idx * 0x137 + 0x11)
            vtramp_va = TRAMP_BASE_VA + tramp_idx * TRAMP_STRIDE
            vcall_slot_info[(gid, slot_off)] = {
                "idx": tramp_idx,
                "vtable_va": vtable_va,
                "slot_off": slot_off,
                "argc": argc,
                "stdcall_bytes": stdcall_bytes,
                "ret_val": ret_val,
                "tramp_va": vtramp_va,
            }
            tramp_idx += 1

    # Assign fnptr trampolines
    fnptr_callee_info: dict[int, dict[str, int]] = {}
    for ftva in sorted(fnptr_tramp_sigs.keys()):
        argc, stdcall_bytes = fnptr_tramp_sigs[ftva]
        ret_val = u32(0x51000000 + tramp_idx * 0x137 + 0x11)
        fnptr_callee_info[ftva] = {
            "idx": tramp_idx,
            "argc": argc,
            "stdcall_bytes": stdcall_bytes,
            "ret_val": ret_val,
            "tramp_va": ftva,
        }
        tramp_idx += 1

    # Unified sorted (callee_va, ret_val) table for fixture_entry.cpp
    all_callee_rets: list[tuple[int, int]] = []
    for cva in sorted_direct_callees:
        all_callee_rets.append((cva, direct_callee_info[cva]["ret_val"]))
    for iva in sorted_iat_callees:
        all_callee_rets.append((iva, iat_callee_info[iva]["ret_val"]))
    for info in vcall_slot_info.values():
        all_callee_rets.append((info["tramp_va"], info["ret_val"]))
    for ftva, info in sorted(fnptr_callee_info.items()):
        all_callee_rets.append((ftva, info["ret_val"]))
    all_callee_rets.sort(key=lambda x: x[0])

    # Collect all globals across selected functions (sorted)
    all_global_reads: set[int] = set()
    all_global_writes: set[int] = set()
    for fn in selected:
        r, w = _collect_ir_globals(fn["ir"])
        all_global_reads |= r
        all_global_writes |= w
    sorted_globals = sorted(all_global_reads | all_global_writes)
    global_idx_map = {gva: i for i, gva in enumerate(sorted_globals)}

    # Assign mutating object indices
    mut_plans: list[tuple[int, list[int]]] = []  # (fn_idx, mutated_offsets)
    fn_mut_idx: dict[int, int] = {}
    for fidx, fn in enumerate(selected):
        moffs = _ir_mutated_offsets(fn["ir"])
        if moffs or fidx in fn_priv_this_set:
            fn_mut_idx[fidx] = len(mut_plans)
            mut_plans.append((fidx, moffs))

    # Compute worst-case call_log word count per scenario
    max_log_words = 0
    for fn in selected:
        mult = 1
        if fn["ir"].get("has_structured_loop"):
            mult = 4
            for lp in _collect_ir_loops(fn["ir"]):
                bnd = lp.get("meta", {}).get("bound")
                if isinstance(bnd, dict) and bnd.get("kind") == "const":
                    mult = max(mult, min(int(bnd["a"]) + 1, 34))
        for c in _collect_calls(fn["ir"]):
            max_log_words += (2 + len(c["args"])) * mult
    max_log_words = max(max_log_words, 1)
    if max_log_words * 4 > CALL_LOG_SIZE:
        raise ValueError(f"call_log overflow: need {max_log_words * 4} bytes, cap is {CALL_LOG_SIZE}")

    # Determine object word count (covers OBJ_READ_SIZE // 4)
    obj_words = OBJ_READ_SIZE // 4  # 1024 words = 0x1000 bytes
    mut_words = OBJ_MUT_STRIDE // 4  # 512 words = 0x800 bytes
    aux_words = AUX_STRIDE // 4  # 512 words = 0x800 bytes
    aux2_words = AUX2_STRIDE // 4  # 256 words = 0x400 bytes
    aux3_words = AUX3_STRIDE // 4  # 256 words = 0x400 bytes

    # 3 deterministic scenarios:
    #   Scenario 0: non-zero fields & globals, arg0 has bit 0 set (1) -> exercises non-null & delete paths
    #   Scenario 1: zero fields & globals, arg0 has bit 0 clear (0) -> exercises null-skip & no-delete paths
    #   Scenario 2: distinct non-zero fields & globals, odd args -> cross-checks data dependence
    num_scenarios = 3

    def scenario_arg_val(sc: int, fidx: int, aidx: int) -> int:
        if fidx in fn_loop_meta:
            lm = fn_loop_meta[fidx]
            if aidx in lm["arg_bounds"]:
                lb_kind, lb_stride = lm["arg_bounds"][aidx]
                if sc == 1:
                    return u32(lm["aux_ptr_va"] or 0) if lb_kind == "ptr_range" else 0
                iters = 2 if sc == 0 else 3
                if lb_kind == "ptr_range":
                    return u32((lm["aux_ptr_va"] or 0) + iters * lb_stride)
                return u32(iters * lb_stride)
            if aidx in lm.get("idx_args", ()):
                return 0 if sc == 1 else (1 if sc == 0 else 2)
        if fidx in fn_vcall_meta:
            vm = fn_vcall_meta[fidx]
            if aidx in vm["fnptr_args"]:
                return u32(vm["fnptr_args"][aidx])
            if aidx in vm["ptr_args"] and vm["aux_ptr_va"] is not None:
                return u32(vm["aux_ptr_va"])
            if aidx in vm["member_args"] and vm["gid"] is not None:
                return u32(MEMBER_OBJ_BASE_VA + vm["gid"] * MEMBER_OBJ_STRIDE)
        if sc == 1:
            return u32(((fidx + 1) * 0x100 + (aidx + 1) * 0x10) & ~1)
        return u32((0x11000001 + sc * 0x03000000 + fidx * 0x101 + aidx * 0x17) | 1)

    def scenario_global_init(sc: int, gidx: int, gva: int) -> int:
        if gva in iat_callee_info:
            return u32(iat_callee_info[gva]["tramp_va"])
        if gva in global_override_va:
            return u32(global_override_va[gva])
        if sc == 1:
            return 0
        return u32(0x30020000 + sc * 0x1000 + gidx * 0x14)

    def scenario_read_word(sc: int, widx: int) -> int:
        if sc == 1:
            return 0
        return u32(0x30010000 + sc * 0x1000 + widx * 4)

    def scenario_aux_word(sc: int, widx: int, has_xadd: bool = False) -> int:
        if sc == 1:
            return 1 if has_xadd else 0
        return u32(0x30810000 + sc * 0x1000 + widx * 4)

    # -----------------------------------------------------------------------
    # Build profile.json
    # -----------------------------------------------------------------------
    regions: dict[str, dict[str, Any]] = {}
    for fn in selected:
        va_int = parse_int(fn["va"])
        reg_name = f"cg_{fn['family']}_{va_int:08x}"
        regions[reg_name] = {
            "start": fn["va"],
            "end": fn["end"],
            "sha256": fn["sha256"],
        }

    profile_globals: dict[str, dict[str, Any]] = {
        "call_log_idx": {
            "va": f"0x{CALL_LOG_IDX_VA:08x}",
            "width": 4,
            "initial": 0,
        }
    }
    for gva in sorted_globals:
        profile_globals[f"g_{gva:08x}"] = {
            "va": f"0x{gva:08x}",
            "width": 4,
            "initial": 0,
        }
    for iva in sorted_iat_callees:
        if iva in global_idx_map:
            continue
        profile_globals[f"iat_{iva:08x}"] = {
            "va": f"0x{iva:08x}",
            "width": 4,
            "initial": iat_callee_info[iva]["tramp_va"],
        }

    buffers: dict[str, dict[str, Any]] = {
        "obj_read": {
            "va": f"0x{OBJ_READ_VA:08x}",
            "size": f"0x{OBJ_READ_SIZE:x}",
            "fill": 0,
        },
        "call_log": {
            "va": f"0x{CALL_LOG_VA:08x}",
            "size": f"0x{CALL_LOG_SIZE:x}",
            "fill": 0,
        },
    }
    if any(fn["ir"].get("has_seh") for fn in selected):
        buffers["tib"] = {
            "va": "0x00000000",
            "size": "0x1000",
            "fill": 0,
        }
    if mut_plans:
        buffers["obj_mut"] = {
            "va": f"0x{OBJ_MUT_BASE_VA:08x}",
            "size": f"0x{len(mut_plans) * OBJ_MUT_STRIDE:x}",
            "fill": 0,
        }
    if vtable_groups:
        buffers["vtables"] = {
            "va": f"0x{VTABLE_BASE_VA:08x}",
            "size": f"0x{len(vtable_groups) * VTABLE_STRIDE:x}",
            "fill": 0,
        }
        buffers["member_objs"] = {
            "va": f"0x{MEMBER_OBJ_BASE_VA:08x}",
            "size": f"0x{len(vtable_groups) * MEMBER_OBJ_STRIDE:x}",
            "fill": 0,
        }
        buffers["obj_vcall"] = {
            "va": f"0x{OBJ_VCALL_BASE_VA:08x}",
            "size": f"0x{len(vtable_groups) * OBJ_READ_SIZE:x}",
            "fill": 0,
        }
    if uses_aux_read:
        buffers["aux_read"] = {
            "va": f"0x{AUX_READ_VA:08x}",
            "size": f"0x{AUX_STRIDE:x}",
            "fill": 0,
        }
    if aux_mut_plans:
        buffers["aux_mut"] = {
            "va": f"0x{AUX_MUT_BASE_VA:08x}",
            "size": f"0x{len(aux_mut_plans) * AUX_STRIDE:x}",
            "fill": 0,
        }
    if aux2_plans:
        buffers["aux2"] = {
            "va": f"0x{AUX2_BASE_VA:08x}",
            "size": f"0x{len(aux2_plans) * AUX2_STRIDE:x}",
            "fill": 0,
        }
    if aux3_plans:
        buffers["aux3"] = {
            "va": f"0x{AUX3_BASE_VA:08x}",
            "size": f"0x{len(aux3_plans) * AUX3_STRIDE:x}",
            "fill": 0,
        }

    # Collect direct/IAT callees that are ever called with unknown/clobbered ECX
    ignore_ecx_callees: set[int] = set()
    for fn in selected:
        for c in _collect_calls(fn["ir"]):
            if c.get("call_kind", "direct") in ("direct", "iat") and c["this_val"]["kind"] == "unknown":
                ignore_ecx_callees.add(int(c["callee_va"]))

    stubs: dict[str, dict[str, Any]] = {}
    for cva in sorted_direct_callees:
        info = direct_callee_info[cva]
        jmp_bytes = _build_jmp_rel32(cva, info["tramp_va"])
        tramp_bytes = _build_callee_trampoline(
            cva, info["ret_val"], info["argc"], info["stdcall_bytes"], ignore_ecx=(cva in ignore_ecx_callees)
        )
        stubs[f"callee_{cva:08x}"] = {
            "address": f"0x{cva:08x}",
            "code_hex": jmp_bytes.hex(),
            "preserve_eax": True,
        }
        stubs[f"tramp_{cva:08x}"] = {
            "address": f"0x{info['tramp_va']:08x}",
            "code_hex": tramp_bytes.hex(),
            "preserve_eax": True,
        }
    for iva in sorted_iat_callees:
        info = iat_callee_info[iva]
        tramp_bytes = _build_callee_trampoline(
            iva, info["ret_val"], info["argc"], info["stdcall_bytes"], ignore_ecx=(iva in ignore_ecx_callees)
        )
        stubs[f"tramp_iat_{iva:08x}"] = {
            "address": f"0x{info['tramp_va']:08x}",
            "code_hex": tramp_bytes.hex(),
            "preserve_eax": True,
        }
    for (gid, slot_off), info in sorted(vcall_slot_info.items()):
        tramp_bytes = _build_callee_trampoline(
            info["tramp_va"], info["ret_val"], info["argc"], info["stdcall_bytes"]
        )
        stubs[f"tramp_vcall_{gid}_{slot_off:03x}"] = {
            "address": f"0x{info['tramp_va']:08x}",
            "code_hex": tramp_bytes.hex(),
            "preserve_eax": True,
        }
    for ftva, info in sorted(fnptr_callee_info.items()):
        tramp_bytes = _build_callee_trampoline(
            ftva, info["ret_val"], info["argc"], info["stdcall_bytes"]
        )
        stubs[f"tramp_fnptr_{ftva:08x}"] = {
            "address": f"0x{ftva:08x}",
            "code_hex": tramp_bytes.hex(),
            "preserve_eax": True,
        }

    # Build per-scenario calls and memory writes
    # Collect which obj_read word offsets are actually read so memory_writes stays compact
    read_word_indices: set[int] = set()
    for fidx, fn in enumerate(selected):
        has_vg = fidx in fn_vcall_meta and fn_vcall_meta[fidx]["gid"] is not None
        if not has_vg and fidx not in fn_mut_idx:
            for off in _collect_this_read_offsets(fn["ir"]):
                read_word_indices.add((OBJ_READ_THIS_OFFSET + off) // 4)
    sorted_read_words = sorted(read_word_indices)
    has_extra_loop_var = any(
        any(lp.get("extra_vars") for lp in _collect_ir_loops(fn["ir"]))
        for fn in selected
    )
    sorted_aux_read_words = (
        list(range(aux_words)) if has_extra_loop_var else sorted((AUX_BASE_OFFSET + d) // 4 for d in aux_read_disps)
    )
    aux_mut_acc_words: list[list[int]] = []
    for fidxs, _wdisps, _has_xadd, _vt_for_aux, _ptr2_inits in aux_mut_plans:
        acc_words_set: set[int] = set()
        for fidx in fidxs:
            pr, pw = _collect_ptr_accesses(selected[fidx]["ir"])
            pr_strides = fn_loop_meta[fidx]["ptr_range_strides"] if fidx in fn_loop_meta else []
            for o, d in pr + pw:
                if o["kind"] not in ("ptr2", "ptr3"):
                    acc_words_set.add((AUX_BASE_OFFSET + d) // 4)
                    for st_s in pr_strides:
                        for k_it in (1, 2, 3):
                            if d + k_it * st_s <= MAX_AUX_OFFSET:
                                acc_words_set.add((AUX_BASE_OFFSET + d + k_it * st_s) // 4)
        aux_mut_acc_words.append(sorted(acc_words_set))
    aux2_acc_words: list[list[int]] = []
    for fidxs2, _wdisps2, _has_xadd2, _vt_for_aux2, _ptr3_inits in aux2_plans:
        acc2_words_set: set[int] = set()
        for fidx in fidxs2:
            pr, pw = _collect_ptr_accesses(selected[fidx]["ir"])
            pr2_strides = fn_loop_meta[fidx].get("ptr2_range_strides", []) if fidx in fn_loop_meta else []
            for o, d in pr + pw:
                if o["kind"] == "ptr2":
                    acc2_words_set.add((AUX2_BASE_OFFSET + d) // 4)
                    for st_s2 in pr2_strides:
                        for k_it in (1, 2, 3):
                            if d + k_it * st_s2 <= MAX_AUX2_OFFSET:
                                acc2_words_set.add((AUX2_BASE_OFFSET + d + k_it * st_s2) // 4)
        aux2_acc_words.append(sorted(acc2_words_set))
    aux3_acc_words: list[list[int]] = []
    for fidxs3, _wdisps3, _has_xadd3, _vt_for_aux3 in aux3_plans:
        acc3_words_set: set[int] = set()
        for fidx in fidxs3:
            pr, pw = _collect_ptr_accesses(selected[fidx]["ir"])
            for o, d in pr + pw:
                if o["kind"] == "ptr3":
                    acc3_words_set.add((AUX3_BASE_OFFSET + d) // 4)
        aux3_acc_words.append(sorted(acc3_words_set))

    scenarios: list[dict[str, Any]] = []
    for sc in range(num_scenarios):
        sc_globals: dict[str, int] = {"call_log_idx": 0}
        for gidx, gva in enumerate(sorted_globals):
            sc_globals[f"g_{gva:08x}"] = scenario_global_init(sc, gidx, gva)
        for iva in sorted_iat_callees:
            if iva in global_idx_map:
                continue
            sc_globals[f"iat_{iva:08x}"] = iat_callee_info[iva]["tramp_va"]

        mem_writes: list[dict[str, Any]] = []
        if sc != 1:
            for widx in sorted_read_words:
                mem_writes.append(
                    {
                        "va": f"0x{OBJ_READ_VA + widx * 4:08x}",
                        "width": 4,
                        "value": scenario_read_word(sc, widx),
                    }
                )
            if uses_aux_read:
                for widx in sorted_aux_read_words:
                    mem_writes.append(
                        {
                            "va": f"0x{AUX_READ_VA + widx * 4:08x}",
                            "width": 4,
                            "value": scenario_aux_word(sc, widx, False),
                        }
                    )
        # Initialize aux_mut slices
        for am_idx, (fidxs, _wdisps, has_xadd, vt_for_aux, ptr2_inits) in enumerate(aux_mut_plans):
            am_base = AUX_MUT_BASE_VA + am_idx * AUX_STRIDE
            acc_words = aux_mut_acc_words[am_idx]
            if sc != 1 or has_xadd:
                for widx in acc_words:
                    mem_writes.append(
                        {
                            "va": f"0x{am_base + widx * 4:08x}",
                            "width": 4,
                            "value": scenario_aux_word(sc, widx, has_xadd),
                        }
                    )
            if vt_for_aux is not None:
                mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET:08x}", "width": 4, "value": vt_for_aux})
                for fidx in fidxs:
                    for st_s in (fn_loop_meta[fidx]["ptr_range_strides"] if fidx in fn_loop_meta else []):
                        for k_it in (1, 2, 3):
                            if k_it * st_s <= MAX_AUX_OFFSET:
                                mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET + k_it * st_s:08x}", "width": 4, "value": vt_for_aux})
            for d1, a2_va in sorted(ptr2_inits.items()):
                mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET + d1:08x}", "width": 4, "value": a2_va})
            for fidx in fidxs:
                if fidx in fn_loop_meta and fn_loop_meta[fidx]["sentinel_aux_disps"] and fidx in fn_mut_idx:
                    this_m_va = OBJ_MUT_BASE_VA + fn_mut_idx[fidx] * OBJ_MUT_STRIDE
                    for noff, soff in sorted(fn_loop_meta[fidx]["sentinel_aux_disps"].items()):
                        mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET + noff:08x}", "width": 4, "value": u32(this_m_va + soff)})
                if fidx in fn_loop_meta and fn_loop_meta[fidx].get("sentinel_arg_aux_disps"):
                    for noff, sa_idx in sorted(fn_loop_meta[fidx]["sentinel_arg_aux_disps"].items()):
                        mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET + noff:08x}", "width": 4, "value": scenario_arg_val(sc, fidx, sa_idx)})
                if fidx in fn_loop_meta and fn_loop_meta[fidx].get("aux_bounds"):
                    for bdisp, (_lb_k, lb_st) in sorted(fn_loop_meta[fidx]["aux_bounds"].items()):
                        lb_val = 0 if sc == 1 else u32((2 if sc == 0 else 3) * lb_st)
                        mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET + bdisp:08x}", "width": 4, "value": lb_val})
                if fidx in fn_loop_meta and fn_loop_meta[fidx].get("aux2_end_bounds"):
                    a2_p = fn_loop_meta[fidx]["aux2_ptr_va"] or 0
                    for edisp, pr2_st in sorted(fn_loop_meta[fidx]["aux2_end_bounds"].items()):
                        iters2 = 0 if sc == 1 else (2 if sc == 0 else 3)
                        mem_writes.append({"va": f"0x{am_base + AUX_BASE_OFFSET + edisp:08x}", "width": 4, "value": u32(a2_p + iters2 * pr2_st)})

        # Initialize aux2 slices (level-2 pointed-to objects)
        for am2_idx, (fidxs2, _wdisps2, has_xadd2, vt_for_aux2, ptr3_inits) in enumerate(aux2_plans):
            am2_base = AUX2_BASE_VA + am2_idx * AUX2_STRIDE
            acc2_words = aux2_acc_words[am2_idx]
            if sc != 1 or has_xadd2:
                for widx in acc2_words:
                    mem_writes.append(
                        {
                            "va": f"0x{am2_base + widx * 4:08x}",
                            "width": 4,
                            "value": scenario_aux_word(sc, widx, has_xadd2),
                        }
                    )
            if vt_for_aux2 is not None:
                mem_writes.append({"va": f"0x{am2_base + AUX2_BASE_OFFSET:08x}", "width": 4, "value": vt_for_aux2})
                for fidx in fidxs2:
                    for st_s2 in (fn_loop_meta[fidx].get("ptr2_range_strides", []) if fidx in fn_loop_meta else []):
                        for k_it in (1, 2, 3):
                            if k_it * st_s2 <= MAX_AUX2_OFFSET:
                                mem_writes.append({"va": f"0x{am2_base + AUX2_BASE_OFFSET + k_it * st_s2:08x}", "width": 4, "value": vt_for_aux2})
            for d2, a3_va in sorted(ptr3_inits.items()):
                mem_writes.append({"va": f"0x{am2_base + AUX2_BASE_OFFSET + d2:08x}", "width": 4, "value": a3_va})

        # Initialize aux3 slices (level-3 pointed-to objects)
        for am3_idx, (fidxs3, _wdisps3, has_xadd3, vt_for_aux3) in enumerate(aux3_plans):
            am3_base = AUX3_BASE_VA + am3_idx * AUX3_STRIDE
            acc3_words = aux3_acc_words[am3_idx]
            if sc != 1 or has_xadd3:
                for widx in acc3_words:
                    mem_writes.append(
                        {
                            "va": f"0x{am3_base + widx * 4:08x}",
                            "width": 4,
                            "value": scenario_aux_word(sc, widx, has_xadd3),
                        }
                    )
            if vt_for_aux3 is not None:
                mem_writes.append({"va": f"0x{am3_base + AUX3_BASE_OFFSET:08x}", "width": 4, "value": vt_for_aux3})

        # Initialize synthetic vtables, member objects, and obj_vcall slices
        for gid, grp in enumerate(vtable_groups):
            vtable_va = VTABLE_BASE_VA + gid * VTABLE_STRIDE
            member_va = MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE
            obj_vcall_va = OBJ_VCALL_BASE_VA + gid * OBJ_READ_SIZE
            mem_writes.append({"va": f"0x{member_va:08x}", "width": 4, "value": vtable_va})
            for slot_off in sorted(grp["slot_sigs"].keys()):
                mem_writes.append(
                    {
                        "va": f"0x{vtable_va + slot_off:08x}",
                        "width": 4,
                        "value": vcall_slot_info[(gid, slot_off)]["tramp_va"],
                    }
                )
            if sc != 1:
                for widx in sorted(grp["read_words"]):
                    mem_writes.append(
                        {
                            "va": f"0x{obj_vcall_va + widx * 4:08x}",
                            "width": 4,
                            "value": scenario_read_word(sc, widx),
                        }
                    )
            for off in sorted(grp["vptr_offsets"]):
                mem_writes.append(
                    {
                        "va": f"0x{obj_vcall_va + OBJ_READ_THIS_OFFSET + off:08x}",
                        "width": 4,
                        "value": vtable_va,
                    }
                )
            for off in sorted(grp["member_offsets"]):
                mem_writes.append(
                    {
                        "va": f"0x{obj_vcall_va + OBJ_READ_THIS_OFFSET + off:08x}",
                        "width": 4,
                        "value": member_va,
                    }
                )
            for off in sorted(grp["ptr_offsets"]):
                mem_writes.append(
                    {
                        "va": f"0x{obj_vcall_va + OBJ_READ_THIS_OFFSET + off:08x}",
                        "width": 4,
                        "value": AUX_READ_PTR_VA,
                    }
                )
        # Initialize vptr / member_obj / aux_ptr fields in mutating objects
        for m_idx, (fidx, _moffs) in enumerate(mut_plans):
            if fidx in fn_vcall_meta:
                vmeta = fn_vcall_meta[fidx]
                gid = vmeta["gid"]
                mut_va = OBJ_MUT_BASE_VA + m_idx * OBJ_MUT_STRIDE
                if gid is not None:
                    vtable_va = VTABLE_BASE_VA + gid * VTABLE_STRIDE
                    member_va = MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE
                    for off in vmeta["vptr_this_offs"]:
                        mem_writes.append({"va": f"0x{mut_va + off:08x}", "width": 4, "value": vtable_va})
                    for off in vmeta["member_this_offs"]:
                        mem_writes.append({"va": f"0x{mut_va + off:08x}", "width": 4, "value": member_va})
                if vmeta["aux_ptr_va"] is not None:
                    for off in vmeta["ptr_this_offs"]:
                        mem_writes.append({"va": f"0x{mut_va + off:08x}", "width": 4, "value": vmeta["aux_ptr_va"]})
                for off, ftva in sorted(vmeta["fnptr_this_offs"].items()):
                    mem_writes.append({"va": f"0x{mut_va + off:08x}", "width": 4, "value": ftva})
            if fidx in fn_loop_meta:
                lm = fn_loop_meta[fidx]
                mut_va = OBJ_MUT_BASE_VA + m_idx * OBJ_MUT_STRIDE
                for off, (lb_kind, lb_stride) in sorted(lm["this_bounds"].items()):
                    if sc == 1:
                        lb_val = u32(lm["aux_ptr_va"] or 0) if lb_kind == "ptr_range" else 0
                    else:
                        iters = 2 if sc == 0 else 3
                        lb_val = u32((lm["aux_ptr_va"] or 0) + iters * lb_stride) if lb_kind == "ptr_range" else u32(iters * lb_stride)
                    mem_writes.append({"va": f"0x{mut_va + off:08x}", "width": 4, "value": lb_val})
                if sc == 1:
                    for hoff, soff in sorted(lm["sentinel_this_offs"].items()):
                        mem_writes.append({"va": f"0x{mut_va + hoff:08x}", "width": 4, "value": u32(mut_va + soff)})
                for ioff in lm.get("idx_this_offs", ()):
                    ival = 0 if sc == 1 else (1 if sc == 0 else 2)
                    mem_writes.append({"va": f"0x{mut_va + ioff:08x}", "width": 4, "value": ival})

        sc_calls: list[dict[str, Any]] = []
        for fidx, fn in enumerate(selected):
            ir = fn["ir"]
            n_args = max(ir["max_arg_index"] + 1, 0)
            args_list = [scenario_arg_val(sc, fidx, a) for a in range(n_args)]
            if fidx in fn_mut_idx:
                this_va = OBJ_MUT_BASE_VA + fn_mut_idx[fidx] * OBJ_MUT_STRIDE
            elif fidx in fn_vcall_meta and fn_vcall_meta[fidx]["gid"] is not None:
                gid = fn_vcall_meta[fidx]["gid"]
                this_va = OBJ_VCALL_BASE_VA + gid * OBJ_READ_SIZE + OBJ_READ_THIS_OFFSET
            else:
                this_va = OBJ_READ_THIS_VA
            sc_calls.append(
                {
                    "entry": fn["va"],
                    "ecx": f"0x{this_va:08x}",
                    "args": args_list,
                    "expected_cleanup": int(ir["ret_cleanup"]),
                }
            )
        scenarios.append(
            {
                "name": f"scenario_{sc}",
                "globals": sc_globals,
                "memory_writes": mem_writes,
                "calls": sc_calls,
            }
        )

    extract: list[dict[str, Any]] = [
        {"kind": "global", "name": "call_log_idx"},
        {"kind": "buffer_u32", "name": "call_log", "offset": 0, "count": max_log_words},
    ]
    extracted_return_indices: list[int] = []
    for fidx, fn in enumerate(selected):
        if _ir_has_deterministic_return(fn["ir"]):
            extract.append({"kind": "call_return", "index": fidx})
            extracted_return_indices.append(fidx)
    for m_idx, (_fidx, moffs) in enumerate(mut_plans):
        for off in moffs:
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": "obj_mut",
                    "offset": m_idx * OBJ_MUT_STRIDE + off,
                    "count": 1,
                }
            )
    for am_idx, (_fidx, wdisps, _has_xadd, _vt_for_aux, _p2) in enumerate(aux_mut_plans):
        for disp in wdisps:
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": "aux_mut",
                    "offset": am_idx * AUX_STRIDE + AUX_BASE_OFFSET + disp,
                    "count": 1,
                }
            )
    for am2_idx, (_fidx2, wdisps2, _has_xadd2, _vt2, _p3) in enumerate(aux2_plans):
        for disp in wdisps2:
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": "aux2",
                    "offset": am2_idx * AUX2_STRIDE + AUX2_BASE_OFFSET + disp,
                    "count": 1,
                }
            )
    for am3_idx, (_fidx3, wdisps3, _has_xadd3, _vt3) in enumerate(aux3_plans):
        for disp in wdisps3:
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": "aux3",
                    "offset": am3_idx * AUX3_STRIDE + AUX3_BASE_OFFSET + disp,
                    "count": 1,
                }
            )
    sorted_written_globals = sorted(all_global_writes)
    for gva in sorted_written_globals:
        extract.append({"kind": "global", "name": f"g_{gva:08x}"})

    profile_obj = {
        "schema": PROFILE_SCHEMA,
        "name": profile_name,
        "image_sha256": census["image_sha256"],
        "regions": regions,
        "globals": profile_globals,
        "buffers": buffers,
        "stubs": stubs,
        "scenarios": scenarios,
        "extract": extract,
        "build": {
            "sources": [f"{profile_name}.cpp", "fixture_entry.cpp"],
            "entry_symbol": "fixture_start",
        },
    }

    # -----------------------------------------------------------------------
    # Build <name>.hpp & <name>.cpp
    # -----------------------------------------------------------------------
    hpp_lines: list[str] = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace win2win::recovered {",
        "",
        f"struct {obj_type} {{",
        f"    std::uint32_t words[{obj_words}u];",
        "};",
        "",
        "#if defined(_M_IX86) || defined(__i386__)",
        f"static_assert(sizeof({obj_type}) == 0x{OBJ_READ_SIZE:X}u && alignof({obj_type}) == 4u);",
        "#endif",
        "",
        f"struct {ops_type} {{",
        "    std::uint32_t(__cdecl* invoke_callee)(",
        "        std::uint32_t callee_va,",
        "        std::uint32_t this_va,",
        "        std::uint32_t arg_count,",
        "        std::uint32_t arg0,",
        "        std::uint32_t arg1,",
        "        std::uint32_t arg2,",
        "        std::uint32_t arg3,",
        "        std::uint32_t arg4,",
        "        std::uint32_t arg5,",
        "        std::uint32_t arg6,",
        "        std::uint32_t arg7,",
        "        std::uint32_t arg8,",
        "        std::uint32_t arg9,",
        "        std::uint32_t arg10,",
        "        std::uint32_t arg11);",
        "    std::uint32_t(__cdecl* invoke_vcall)(",
        "        std::uint32_t vtable_va,",
        "        std::uint32_t slot_offset,",
        "        std::uint32_t this_va,",
        "        std::uint32_t arg_count,",
        "        std::uint32_t arg0,",
        "        std::uint32_t arg1,",
        "        std::uint32_t arg2,",
        "        std::uint32_t arg3,",
        "        std::uint32_t arg4,",
        "        std::uint32_t arg5,",
        "        std::uint32_t arg6,",
        "        std::uint32_t arg7,",
        "        std::uint32_t arg8,",
        "        std::uint32_t arg9,",
        "        std::uint32_t arg10,",
        "        std::uint32_t arg11);",
        "    std::uint32_t(__cdecl* read_vptr)(std::uint32_t obj_va);",
        "    std::uint32_t(__cdecl* read_u32)(std::uint32_t va);",
        "    void(__cdecl* write_u32)(std::uint32_t va, std::uint32_t val);",
        "    std::uint32_t(__cdecl* stack_base_va)();",
        "};",
        "",
        'extern "C" {',
    ]

    cpp_lines: list[str] = [
        "#include <bit>",
        "#include <xmmintrin.h>",
        f'#include "{profile_name}.hpp"',
        "",
        "namespace {",
        "",
        "inline float u32_to_f32(std::uint32_t u) noexcept { return std::bit_cast<float>(u); }",
        "inline std::uint32_t f32_to_u32(float f) noexcept { return std::bit_cast<std::uint32_t>(f); }",
        "inline bool f32_is_nan(std::uint32_t u) noexcept { return (u & 0x7FFFFFFFu) > 0x7F800000u; }",
        "inline std::uint32_t f32_min_u32(std::uint32_t a, std::uint32_t b) noexcept {",
        "    return (u32_to_f32(a) < u32_to_f32(b)) ? a : b;",
        "}",
        "inline std::uint32_t f32_max_u32(std::uint32_t a, std::uint32_t b) noexcept {",
        "    return (u32_to_f32(a) > u32_to_f32(b)) ? a : b;",
        "}",
        "inline std::uint32_t bsr_u32(std::uint32_t v) noexcept {",
        "    return (v == 0u) ? 0u : static_cast<std::uint32_t>(31 - std::countl_zero(v));",
        "}",
        "inline std::uint32_t bsf_u32(std::uint32_t v) noexcept {",
        "    return (v == 0u) ? 0u : static_cast<std::uint32_t>(std::countr_zero(v));",
        "}",
        "",
        "} // namespace",
        "",
        "namespace win2win::recovered {",
        "",
        'extern "C" {',
        "",
    ]

    fn_meta: list[dict[str, Any]] = []
    for fidx, fn in enumerate(selected):
        va_int = parse_int(fn["va"])
        ir = fn["ir"]
        sym = f"recovered_{profile_name}_{fn['family']}_{va_int:08x}"
        has_ret = _ir_has_deterministic_return(ir)
        ret_ty = "std::uint32_t" if has_ret else "void"
        g_reads, g_writes = _collect_ir_globals(ir)
        fn_globals = sorted(g_reads | g_writes)
        global_var_map = {gva: f"g_{gva:08x}" for gva in fn_globals}
        n_args = max(ir["max_arg_index"] + 1, 0)

        params: list[str] = [
            f"{obj_type}* self",
            "std::uint32_t self_va",
        ]
        for a in range(n_args):
            params.append(f"std::uint32_t arg{a}")
        for gva in fn_globals:
            params.append(f"std::uint32_t* g_{gva:08x}")
        params.append(f"const {ops_type}* ops")

        sig = f"{ret_ty} __cdecl {sym}({', '.join(params)})"
        hpp_lines.append(f"{sig};")
        cpp_lines.append(f"{sig} {{")
        cpp_lines.append("    (void)self;")
        cpp_lines.append("    (void)self_va;")
        for a in range(n_args):
            cpp_lines.append(f"    (void)arg{a};")
        for gva in fn_globals:
            cpp_lines.append(f"    (void)g_{gva:08x};")

        declared_rets: set[int] = set()
        cpp_lines.extend(
            _emit_cpp_ir(
                ir,
                "    ",
                has_ret=has_ret,
                global_var_map=global_var_map,
                declared_rets=declared_rets,
                ignore_ecx_callees=ignore_ecx_callees,
            )
        )

        cpp_lines.append("}")
        cpp_lines.append("")

        fn_meta.append(
            {
                "sym": sym,
                "has_ret": has_ret,
                "n_args": n_args,
                "globals": fn_globals,
                "mut_idx": fn_mut_idx.get(fidx),
                "mut_offs": _ir_mutated_offsets(ir),
                "vcall_meta": fn_vcall_meta.get(fidx),
            }
        )

    hpp_lines.extend(
        [
            '} // extern "C"',
            "",
            "} // namespace win2win::recovered",
            "",
        ]
    )
    cpp_lines.extend(
        [
            '} // extern "C"',
            "",
            "} // namespace win2win::recovered",
            "",
        ]
    )

    # -----------------------------------------------------------------------
    # Build fixture_entry.cpp (CRT-less Win32 x86 fixture, /W4 /WX clean)
    # -----------------------------------------------------------------------
    total_record_words = (
        1
        + max_log_words
        + len(extracted_return_indices)
        + sum(len(moffs) for _, moffs in mut_plans)
        + sum(len(wdisps) for _, wdisps, _, _, _ in aux_mut_plans)
        + sum(len(wdisps2) for _, wdisps2, _, _, _ in aux2_plans)
        + sum(len(wdisps3) for _, wdisps3, _, _ in aux3_plans)
        + len(sorted_written_globals)
    )

    fix_lines: list[str] = [
        "#include <windows.h>",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        f'#include "{profile_name}.hpp"',
        "",
        "namespace {",
        "",
        f"using win2win::recovered::{obj_type};",
        f"using win2win::recovered::{ops_type};",
        "",
        "struct CalleeRetEntry {",
        "    std::uint32_t callee_va;",
        "    std::uint32_t ret_val;",
        "};",
        "",
        "constexpr CalleeRetEntry kCalleeRets[] = {",
    ]
    if all_callee_rets:
        for cva, rv in all_callee_rets:
            fix_lines.append(f"    {{ 0x{cva:08X}u, 0x{rv:08X}u }},")
    else:
        fix_lines.append("    { 0u, 0u },")
    fix_lines.extend(
        [
            "};",
            f"constexpr std::size_t kCalleeRetCount = {len(all_callee_rets)}u;",
            "",
            "struct VcallSlotEntry {",
            "    std::uint32_t vtable_va;",
            "    std::uint32_t slot_offset;",
            "    std::uint32_t tramp_va;",
            "};",
            "",
            "constexpr VcallSlotEntry kVcallSlots[] = {",
        ]
    )
    sorted_vcall_slots = sorted(
        (info["vtable_va"], info["slot_off"], info["tramp_va"]) for info in vcall_slot_info.values()
    )
    if sorted_vcall_slots:
        for vt_va, soff, tr_va in sorted_vcall_slots:
            fix_lines.append(f"    {{ 0x{vt_va:08X}u, 0x{soff:08X}u, 0x{tr_va:08X}u }},")
    else:
        fix_lines.append("    { 0u, 0u, 0u },")
    fix_lines.extend(
        [
            "};",
            f"constexpr std::size_t kVcallSlotCount = {len(sorted_vcall_slots)}u;",
            "",
            "struct MemberObjVptrEntry {",
            "    std::uint32_t obj_va;",
            "    std::uint32_t vtable_va;",
            "};",
            "",
            "constexpr MemberObjVptrEntry kMemberObjVptrs[] = {",
        ]
    )
    member_obj_vptr_pairs: list[tuple[int, int]] = []
    for gid in range(len(vtable_groups)):
        m_va = MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE
        vt_va = VTABLE_BASE_VA + gid * VTABLE_STRIDE
        member_obj_vptr_pairs.append((m_va, vt_va))
    for am_idx, (fidxs, _wdisps, _has_xadd, vt_for_aux, _p2) in enumerate(aux_mut_plans):
        if vt_for_aux is not None:
            a_va = AUX_MUT_BASE_VA + am_idx * AUX_STRIDE + AUX_BASE_OFFSET
            member_obj_vptr_pairs.append((a_va, vt_for_aux))
            for fidx in fidxs:
                for st_s in (fn_loop_meta[fidx]["ptr_range_strides"] if fidx in fn_loop_meta else []):
                    for k_it in (1, 2):
                        if k_it * st_s <= MAX_AUX_OFFSET:
                            member_obj_vptr_pairs.append((u32(a_va + k_it * st_s), vt_for_aux))
    for am2_idx, (fidxs2, _wdisps2, _has_xadd2, vt_for_aux2, _p3) in enumerate(aux2_plans):
        if vt_for_aux2 is not None:
            a2_va = AUX2_BASE_VA + am2_idx * AUX2_STRIDE + AUX2_BASE_OFFSET
            member_obj_vptr_pairs.append((a2_va, vt_for_aux2))
            for fidx in fidxs2:
                for st_s2 in (fn_loop_meta[fidx].get("ptr2_range_strides", []) if fidx in fn_loop_meta else []):
                    for k_it in (1, 2, 3):
                        if k_it * st_s2 <= MAX_AUX2_OFFSET:
                            member_obj_vptr_pairs.append((u32(a2_va + k_it * st_s2), vt_for_aux2))
    for am3_idx, (_fidx3, _wdisps3, _has_xadd3, vt_for_aux3) in enumerate(aux3_plans):
        if vt_for_aux3 is not None:
            a3_va = AUX3_BASE_VA + am3_idx * AUX3_STRIDE + AUX3_BASE_OFFSET
            member_obj_vptr_pairs.append((a3_va, vt_for_aux3))
    member_obj_vptr_pairs.sort(key=lambda x: x[0])
    if member_obj_vptr_pairs:
        for m_va, vt_va in member_obj_vptr_pairs:
            fix_lines.append(f"    {{ 0x{m_va:08X}u, 0x{vt_va:08X}u }},")
    else:
        fix_lines.append("    { 0u, 0u },")
    fix_lines.extend(
        [
            "};",
            f"constexpr std::size_t kMemberObjVptrCount = {len(member_obj_vptr_pairs)}u;",
            f"constexpr std::uint32_t kVtableGroupCount = {len(vtable_groups)}u;",
            f"constexpr std::uint32_t kMutCount = {len(mut_plans)}u;",
            f"constexpr std::uint32_t kAuxMutCount = {len(aux_mut_plans)}u;",
            f"constexpr std::uint32_t kAux2Count = {len(aux2_plans)}u;",
            f"constexpr std::uint32_t kAux3Count = {len(aux3_plans)}u;",
            "",
            "struct FixtureState {",
            f"    {obj_type} obj_read;",
            f"    {obj_type} obj_vcall[{max(len(vtable_groups), 1)}u];",
            f"    std::uint32_t obj_mut[{max(len(mut_plans), 1)}u][{mut_words}u];",
            f"    std::uint32_t aux_read[{aux_words}u];",
            f"    std::uint32_t aux_mut[{max(len(aux_mut_plans), 1)}u][{aux_words}u];",
            f"    std::uint32_t aux2[{max(len(aux2_plans), 1)}u][{aux2_words}u];",
            f"    std::uint32_t aux3[{max(len(aux3_plans), 1)}u][{aux3_words}u];",
            f"    std::uint32_t globals[{max(len(sorted_globals), 1)}u];",
            f"    std::uint32_t call_log[{max_log_words}u];",
            "    std::uint32_t call_log_idx;",
            "};",
            "",
            "FixtureState g_state;",
            f"std::uint32_t g_record[{max(total_record_words, 1)}u];",
            f"std::uint32_t g_call_returns[{max(len(selected), 1)}u];",
            "",
            "void zero_bytes(void* ptr, std::size_t size) {",
            "    volatile std::uint8_t* p = static_cast<volatile std::uint8_t*>(ptr);",
            "    for (std::size_t i = 0u; i < size; ++i) {",
            "        p[i] = 0u;",
            "    }",
            "}",
            "",
            "void emit_u32_buffer(HANDLE out, const std::uint32_t* data, std::size_t count) {",
            "    const std::uint8_t* bytes = reinterpret_cast<const std::uint8_t*>(data);",
            "    DWORD remaining = static_cast<DWORD>(count * sizeof(std::uint32_t));",
            "    while (remaining > 0u) {",
            "        DWORD written = 0u;",
            "        if (!WriteFile(out, bytes, remaining, &written, nullptr) || written == 0u) {",
            "            ExitProcess(1u);",
            "        }",
            "        bytes += written;",
            "        remaining -= written;",
            "    }",
            "}",
            "",
            "std::uint32_t lookup_callee_ret(std::uint32_t callee_va) {",
            "    std::size_t lo = 0u;",
            "    std::size_t hi = kCalleeRetCount;",
            "    while (lo < hi) {",
            "        const std::size_t mid = lo + (hi - lo) / 2u;",
            "        if (kCalleeRets[mid].callee_va < callee_va) {",
            "            lo = mid + 1u;",
            "        } else if (kCalleeRets[mid].callee_va > callee_va) {",
            "            hi = mid;",
            "        } else {",
            "            return kCalleeRets[mid].ret_val;",
            "        }",
            "    }",
            "    return 0u;",
            "}",
            "",
            "std::uint32_t __cdecl fixture_read_vptr(std::uint32_t obj_va) {",
            "    std::size_t lo = 0u;",
            "    std::size_t hi = kMemberObjVptrCount;",
            "    while (lo < hi) {",
            "        const std::size_t mid = lo + (hi - lo) / 2u;",
            "        if (kMemberObjVptrs[mid].obj_va < obj_va) {",
            "            lo = mid + 1u;",
            "        } else if (kMemberObjVptrs[mid].obj_va > obj_va) {",
            "            hi = mid;",
            "        } else {",
            "            return kMemberObjVptrs[mid].vtable_va;",
            "        }",
            "    }",
            "    return 0u;",
            "}",
            "",
            "std::uint32_t __cdecl fixture_read_u32(std::uint32_t va) {",
            f"    if (va >= 0x{OBJ_READ_VA:08X}u && va < 0x{OBJ_READ_VA + OBJ_READ_SIZE:08X}u) {{",
            f"        return g_state.obj_read.words[(va - 0x{OBJ_READ_VA:08X}u) / 4u];",
            "    }",
            f"    if (kVtableGroupCount > 0u && va >= 0x{OBJ_VCALL_BASE_VA:08X}u && va < 0x{OBJ_VCALL_BASE_VA:08X}u + kVtableGroupCount * 0x{OBJ_READ_SIZE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{OBJ_VCALL_BASE_VA:08X}u;",
            f"        return g_state.obj_vcall[rel / 0x{OBJ_READ_SIZE:X}u].words[(rel % 0x{OBJ_READ_SIZE:X}u) / 4u];",
            "    }",
            f"    if (kMutCount > 0u && va >= 0x{OBJ_MUT_BASE_VA:08X}u && va < 0x{OBJ_MUT_BASE_VA:08X}u + kMutCount * 0x{OBJ_MUT_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{OBJ_MUT_BASE_VA:08X}u;",
            f"        return g_state.obj_mut[rel / 0x{OBJ_MUT_STRIDE:X}u][(rel % 0x{OBJ_MUT_STRIDE:X}u) / 4u];",
            "    }",
            f"    if (va >= 0x{AUX_READ_VA:08X}u && va < 0x{AUX_READ_VA + AUX_STRIDE:08X}u) {{",
            f"        return g_state.aux_read[(va - 0x{AUX_READ_VA:08X}u) / 4u];",
            "    }",
            f"    if (kAuxMutCount > 0u && va >= 0x{AUX_MUT_BASE_VA:08X}u && va < 0x{AUX_MUT_BASE_VA:08X}u + kAuxMutCount * 0x{AUX_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX_MUT_BASE_VA:08X}u;",
            f"        return g_state.aux_mut[rel / 0x{AUX_STRIDE:X}u][(rel % 0x{AUX_STRIDE:X}u) / 4u];",
            "    }",
            f"    if (kAux2Count > 0u && va >= 0x{AUX2_BASE_VA:08X}u && va < 0x{AUX2_BASE_VA:08X}u + kAux2Count * 0x{AUX2_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX2_BASE_VA:08X}u;",
            f"        return g_state.aux2[rel / 0x{AUX2_STRIDE:X}u][(rel % 0x{AUX2_STRIDE:X}u) / 4u];",
            "    }",
            f"    if (kAux3Count > 0u && va >= 0x{AUX3_BASE_VA:08X}u && va < 0x{AUX3_BASE_VA:08X}u + kAux3Count * 0x{AUX3_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX3_BASE_VA:08X}u;",
            f"        return g_state.aux3[rel / 0x{AUX3_STRIDE:X}u][(rel % 0x{AUX3_STRIDE:X}u) / 4u];",
            "    }",
            "    return fixture_read_vptr(va);",
            "}",
            "",
            "void __cdecl fixture_write_u32(std::uint32_t va, std::uint32_t val) {",
            f"    if (kMutCount > 0u && va >= 0x{OBJ_MUT_BASE_VA:08X}u && va < 0x{OBJ_MUT_BASE_VA:08X}u + kMutCount * 0x{OBJ_MUT_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{OBJ_MUT_BASE_VA:08X}u;",
            f"        g_state.obj_mut[rel / 0x{OBJ_MUT_STRIDE:X}u][(rel % 0x{OBJ_MUT_STRIDE:X}u) / 4u] = val;",
            "    }",
            f"    if (kAuxMutCount > 0u && va >= 0x{AUX_MUT_BASE_VA:08X}u && va < 0x{AUX_MUT_BASE_VA:08X}u + kAuxMutCount * 0x{AUX_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX_MUT_BASE_VA:08X}u;",
            f"        g_state.aux_mut[rel / 0x{AUX_STRIDE:X}u][(rel % 0x{AUX_STRIDE:X}u) / 4u] = val;",
            "    }",
            f"    if (kAux2Count > 0u && va >= 0x{AUX2_BASE_VA:08X}u && va < 0x{AUX2_BASE_VA:08X}u + kAux2Count * 0x{AUX2_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX2_BASE_VA:08X}u;",
            f"        g_state.aux2[rel / 0x{AUX2_STRIDE:X}u][(rel % 0x{AUX2_STRIDE:X}u) / 4u] = val;",
            "    }",
            f"    if (kAux3Count > 0u && va >= 0x{AUX3_BASE_VA:08X}u && va < 0x{AUX3_BASE_VA:08X}u + kAux3Count * 0x{AUX3_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX3_BASE_VA:08X}u;",
            f"        g_state.aux3[rel / 0x{AUX3_STRIDE:X}u][(rel % 0x{AUX3_STRIDE:X}u) / 4u] = val;",
            "    }",
            "}",
            "",
            "std::uint32_t __cdecl fixture_stack_base_va() {",
            f"    return 0x{STACK_TOP_VA:08X}u;",
            "}",
            "",
            "std::uint32_t __cdecl fixture_invoke_callee(",
            "    std::uint32_t callee_va,",
            "    std::uint32_t this_va,",
            "    std::uint32_t arg_count,",
            "    std::uint32_t arg0,",
            "    std::uint32_t arg1,",
            "    std::uint32_t arg2,",
            "    std::uint32_t arg3,",
            "    std::uint32_t arg4,",
            "    std::uint32_t arg5,",
            "    std::uint32_t arg6,",
            "    std::uint32_t arg7,",
            "    std::uint32_t arg8,",
            "    std::uint32_t arg9,",
            "    std::uint32_t arg10,",
            "    std::uint32_t arg11) {",
            "    std::uint32_t idx = g_state.call_log_idx;",
            "    g_state.call_log[idx++] = callee_va;",
            "    g_state.call_log[idx++] = this_va;",
            "    if (arg_count > 0u) g_state.call_log[idx++] = arg0;",
            "    if (arg_count > 1u) g_state.call_log[idx++] = arg1;",
            "    if (arg_count > 2u) g_state.call_log[idx++] = arg2;",
            "    if (arg_count > 3u) g_state.call_log[idx++] = arg3;",
            "    if (arg_count > 4u) g_state.call_log[idx++] = arg4;",
            "    if (arg_count > 5u) g_state.call_log[idx++] = arg5;",
            "    if (arg_count > 6u) g_state.call_log[idx++] = arg6;",
            "    if (arg_count > 7u) g_state.call_log[idx++] = arg7;",
            "    if (arg_count > 8u) g_state.call_log[idx++] = arg8;",
            "    if (arg_count > 9u) g_state.call_log[idx++] = arg9;",
            "    if (arg_count > 10u) g_state.call_log[idx++] = arg10;",
            "    if (arg_count > 11u) g_state.call_log[idx++] = arg11;",
            "    g_state.call_log_idx = idx;",
            "    return lookup_callee_ret(callee_va);",
            "}",
            "",
            "std::uint32_t __cdecl fixture_invoke_vcall(",
            "    std::uint32_t vtable_va,",
            "    std::uint32_t slot_offset,",
            "    std::uint32_t this_va,",
            "    std::uint32_t arg_count,",
            "    std::uint32_t arg0,",
            "    std::uint32_t arg1,",
            "    std::uint32_t arg2,",
            "    std::uint32_t arg3,",
            "    std::uint32_t arg4,",
            "    std::uint32_t arg5,",
            "    std::uint32_t arg6,",
            "    std::uint32_t arg7,",
            "    std::uint32_t arg8,",
            "    std::uint32_t arg9,",
            "    std::uint32_t arg10,",
            "    std::uint32_t arg11) {",
            "    std::uint32_t tramp_va = 0u;",
            "    for (std::size_t i = 0u; i < kVcallSlotCount; ++i) {",
            "        if (kVcallSlots[i].vtable_va == vtable_va && kVcallSlots[i].slot_offset == slot_offset) {",
            "            tramp_va = kVcallSlots[i].tramp_va;",
            "            break;",
            "        }",
            "    }",
            "    return fixture_invoke_callee(",
            "        tramp_va, this_va, arg_count, arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11);",
            "}",
            "",
            "std::uint32_t scenario_arg(int sc, std::uint32_t fidx, std::uint32_t aidx) {",
            "    if (sc == 1) {",
            "        return (((fidx + 1u) * 0x100u + (aidx + 1u) * 0x10u) & ~1u);",
            "    }",
            "    return (0x11000001u + static_cast<std::uint32_t>(sc) * 0x03000000u + fidx * 0x101u + aidx * 0x17u) | 1u;",
            "}",
            "",
            "void run_scenario(HANDLE out, int sc) {",
            "    zero_bytes(&g_state, sizeof(g_state));",
            "    zero_bytes(g_call_returns, sizeof(g_call_returns));",
            "    if (sc != 1) {",
            *(
                [
                    "        static const std::uint16_t kReadWords[] = {"
                    + ", ".join(f"{w}u" for w in sorted_read_words)
                    + "};",
                    f"        for (std::uint32_t i = 0u; i < {len(sorted_read_words)}u; ++i) {{",
                    "            const std::uint32_t w = kReadWords[i];",
                    "            g_state.obj_read.words[w] = 0x30010000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;",
                    "        }",
                ]
                if sorted_read_words
                else []
            ),
            f"        for (std::uint32_t g = 0u; g < {len(sorted_globals)}u; ++g) {{",
            "            g_state.globals[g] = 0x30020000u + static_cast<std::uint32_t>(sc) * 0x1000u + g * 0x14u;",
            "        }",
            *(
                [
                    f"        for (std::uint32_t w = 0u; w < {aux_words}u; ++w) {{",
                    "            g_state.aux_read[w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;",
                    "        }",
                ]
                if uses_aux_read and len(sorted_aux_read_words) == aux_words
                else (
                    [
                        "        static const std::uint16_t kAuxReadWords[] = {"
                        + ", ".join(f"{w}u" for w in sorted_aux_read_words)
                        + "};",
                        f"        for (std::uint32_t i = 0u; i < {len(sorted_aux_read_words)}u; ++i) {{",
                        "            const std::uint32_t w = kAuxReadWords[i];",
                        "            g_state.aux_read[w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;",
                        "        }",
                    ]
                    if uses_aux_read and sorted_aux_read_words
                    else []
                )
            ),
            "    }",
        ]
    )
    # Initialize aux_mut slices
    if aux_mut_plans:
        fix_lines.append("    if (sc != 1) {")
        for am_idx, acc_words in enumerate(aux_mut_acc_words):
            if acc_words:
                fix_lines.append(
                    f"        {{ static const std::uint16_t kW[] = {{{', '.join(f'{w}u' for w in acc_words)}}}; "
                    f"for (std::uint32_t i = 0u; i < {len(acc_words)}u; ++i) {{ "
                    f"const std::uint32_t w = kW[i]; "
                    f"g_state.aux_mut[{am_idx}u][w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u; }} }}"
                )
        fix_lines.append("    }")
        xadd_am_indices = [am_idx for am_idx, (_fidx, _wdisps, has_xadd, _vt, _p2) in enumerate(aux_mut_plans) if has_xadd]
        if xadd_am_indices:
            fix_lines.append("    if (sc == 1) {")
            for am_idx in xadd_am_indices:
                acc_words = aux_mut_acc_words[am_idx]
                if acc_words:
                    fix_lines.append(
                        f"        {{ static const std::uint16_t kW[] = {{{', '.join(f'{w}u' for w in acc_words)}}}; "
                        f"for (std::uint32_t i = 0u; i < {len(acc_words)}u; ++i) {{ g_state.aux_mut[{am_idx}u][kW[i]] = 1u; }} }}"
                    )
            fix_lines.append("    }")
        for am_idx, (fidxs, _wdisps, _has_xadd, vt_for_aux, ptr2_inits) in enumerate(aux_mut_plans):
            if vt_for_aux is not None:
                fix_lines.append(f"    g_state.aux_mut[{am_idx}u][{AUX_BASE_OFFSET // 4}u] = 0x{vt_for_aux:08X}u;")
                for fidx in fidxs:
                    for st_s in (fn_loop_meta[fidx]["ptr_range_strides"] if fidx in fn_loop_meta else []):
                        for k_it in (1, 2, 3):
                            if k_it * st_s <= MAX_AUX_OFFSET:
                                fix_lines.append(f"    g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + k_it * st_s) // 4}u] = 0x{vt_for_aux:08X}u;")
            for d1, a2_va in sorted(ptr2_inits.items()):
                fix_lines.append(f"    g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + d1) // 4}u] = 0x{a2_va:08X}u;")
            for fidx in fidxs:
                if fidx in fn_loop_meta and fn_loop_meta[fidx]["sentinel_aux_disps"] and fidx in fn_mut_idx:
                    this_m_va = OBJ_MUT_BASE_VA + fn_mut_idx[fidx] * OBJ_MUT_STRIDE
                    for noff, soff in sorted(fn_loop_meta[fidx]["sentinel_aux_disps"].items()):
                        fix_lines.append(
                            f"    g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + noff) // 4}u] = 0x{u32(this_m_va + soff):08X}u;"
                        )
                if fidx in fn_loop_meta and fn_loop_meta[fidx].get("sentinel_arg_aux_disps"):
                    for noff, sa_idx in sorted(fn_loop_meta[fidx]["sentinel_arg_aux_disps"].items()):
                        fix_lines.append(
                            f"    g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + noff) // 4}u] = scenario_arg(sc, {fidx}u, {sa_idx}u);"
                        )
                if fidx in fn_loop_meta and fn_loop_meta[fidx].get("aux_bounds"):
                    for bdisp, (_lb_k, lb_st) in sorted(fn_loop_meta[fidx]["aux_bounds"].items()):
                        fix_lines.append(
                            f"    g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + bdisp) // 4}u] = (sc == 1) ? 0u : ((sc == 0) ? {2 * lb_st}u : {3 * lb_st}u);"
                        )
                if fidx in fn_loop_meta and fn_loop_meta[fidx].get("aux2_end_bounds"):
                    a2_p = fn_loop_meta[fidx]["aux2_ptr_va"] or 0
                    for edisp, pr2_st in sorted(fn_loop_meta[fidx]["aux2_end_bounds"].items()):
                        v1_2 = u32(a2_p)
                        v0_2 = u32(a2_p + 2 * pr2_st)
                        v2_2 = u32(a2_p + 3 * pr2_st)
                        fix_lines.append(
                            f"    g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + edisp) // 4}u] = (sc == 1) ? 0x{v1_2:08X}u : ((sc == 0) ? 0x{v0_2:08X}u : 0x{v2_2:08X}u);"
                        )
    # Initialize aux2 slices
    if aux2_plans:
        fix_lines.append("    if (sc != 1) {")
        for am2_idx, acc2_words in enumerate(aux2_acc_words):
            if acc2_words:
                fix_lines.append(
                    f"        {{ static const std::uint16_t kW[] = {{{', '.join(f'{w}u' for w in acc2_words)}}}; "
                    f"for (std::uint32_t i = 0u; i < {len(acc2_words)}u; ++i) {{ "
                    f"const std::uint32_t w = kW[i]; "
                    f"g_state.aux2[{am2_idx}u][w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u; }} }}"
                )
        fix_lines.append("    }")
        xadd_am2_indices = [am2_idx for am2_idx, (_f2, _w2, has_xadd2, _vt2, _p3) in enumerate(aux2_plans) if has_xadd2]
        if xadd_am2_indices:
            fix_lines.append("    if (sc == 1) {")
            for am2_idx in xadd_am2_indices:
                acc2_words = aux2_acc_words[am2_idx]
                if acc2_words:
                    fix_lines.append(
                        f"        {{ static const std::uint16_t kW[] = {{{', '.join(f'{w}u' for w in acc2_words)}}}; "
                        f"for (std::uint32_t i = 0u; i < {len(acc2_words)}u; ++i) {{ g_state.aux2[{am2_idx}u][kW[i]] = 1u; }} }}"
                    )
            fix_lines.append("    }")
        for am2_idx, (fidxs2, _w2, _hx2, vt_for_aux2, ptr3_inits) in enumerate(aux2_plans):
            if vt_for_aux2 is not None:
                fix_lines.append(f"    g_state.aux2[{am2_idx}u][{AUX2_BASE_OFFSET // 4}u] = 0x{vt_for_aux2:08X}u;")
                for fidx in fidxs2:
                    for st_s2 in (fn_loop_meta[fidx].get("ptr2_range_strides", []) if fidx in fn_loop_meta else []):
                        for k_it in (1, 2, 3):
                            if k_it * st_s2 <= MAX_AUX2_OFFSET:
                                fix_lines.append(f"    g_state.aux2[{am2_idx}u][{(AUX2_BASE_OFFSET + k_it * st_s2) // 4}u] = 0x{vt_for_aux2:08X}u;")
            for d2, a3_va in sorted(ptr3_inits.items()):
                fix_lines.append(f"    g_state.aux2[{am2_idx}u][{(AUX2_BASE_OFFSET + d2) // 4}u] = 0x{a3_va:08X}u;")
    # Initialize aux3 slices
    if aux3_plans:
        fix_lines.append("    if (sc != 1) {")
        for am3_idx, acc3_words in enumerate(aux3_acc_words):
            if acc3_words:
                fix_lines.append(
                    f"        {{ static const std::uint16_t kW[] = {{{', '.join(f'{w}u' for w in acc3_words)}}}; "
                    f"for (std::uint32_t i = 0u; i < {len(acc3_words)}u; ++i) {{ "
                    f"const std::uint32_t w = kW[i]; "
                    f"g_state.aux3[{am3_idx}u][w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u; }} }}"
                )
        fix_lines.append("    }")
        xadd_am3_indices = [am3_idx for am3_idx, (_f3, _w3, has_xadd3, _vt3) in enumerate(aux3_plans) if has_xadd3]
        if xadd_am3_indices:
            fix_lines.append("    if (sc == 1) {")
            for am3_idx in xadd_am3_indices:
                acc3_words = aux3_acc_words[am3_idx]
                if acc3_words:
                    fix_lines.append(
                        f"        {{ static const std::uint16_t kW[] = {{{', '.join(f'{w}u' for w in acc3_words)}}}; "
                        f"for (std::uint32_t i = 0u; i < {len(acc3_words)}u; ++i) {{ g_state.aux3[{am3_idx}u][kW[i]] = 1u; }} }}"
                    )
            fix_lines.append("    }")
        for am3_idx, (_f3, _w3, _hx3, vt_for_aux3) in enumerate(aux3_plans):
            if vt_for_aux3 is not None:
                fix_lines.append(f"    g_state.aux3[{am3_idx}u][{AUX3_BASE_OFFSET // 4}u] = 0x{vt_for_aux3:08X}u;")
    # Apply global pointer overrides (all scenarios)
    for gva, val in sorted(global_override_va.items()):
        if gva in global_idx_map:
            fix_lines.append(f"    g_state.globals[{global_idx_map[gva]}u] = 0x{val:08X}u;")
    for iva, info in sorted(iat_callee_info.items()):
        if iva in global_idx_map:
            fix_lines.append(f"    g_state.globals[{global_idx_map[iva]}u] = 0x{info['tramp_va']:08X}u;")
    # Initialize obj_vcall slices
    if vtable_groups:
        fix_lines.append("    if (sc != 1) {")
        fix_lines.append(f"        for (std::uint32_t gid = 0u; gid < {len(vtable_groups)}u; ++gid) {{")
        fix_lines.append(f"            for (std::uint32_t w = 0u; w < {obj_words}u; ++w) {{")
        fix_lines.append("                g_state.obj_vcall[gid].words[w] = 0x30010000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;")
        fix_lines.append("            }")
        fix_lines.append("        }")
        fix_lines.append("    }")
        for gid, grp in enumerate(vtable_groups):
            vt_va = VTABLE_BASE_VA + gid * VTABLE_STRIDE
            m_va = MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE
            for off in sorted(grp["vptr_offsets"]):
                w = (OBJ_READ_THIS_OFFSET + off) // 4
                fix_lines.append(f"    g_state.obj_vcall[{gid}u].words[{w}u] = 0x{vt_va:08X}u;")
            for off in sorted(grp["member_offsets"]):
                w = (OBJ_READ_THIS_OFFSET + off) // 4
                fix_lines.append(f"    g_state.obj_vcall[{gid}u].words[{w}u] = 0x{m_va:08X}u;")
            for off in sorted(grp["ptr_offsets"]):
                w = (OBJ_READ_THIS_OFFSET + off) // 4
                fix_lines.append(f"    g_state.obj_vcall[{gid}u].words[{w}u] = 0x{AUX_READ_PTR_VA:08X}u;")
    # Initialize vptr / member_obj / aux_ptr fields in mutating objects
    for m_idx, (fidx, _moffs) in enumerate(mut_plans):
        if fidx in fn_vcall_meta:
            vmeta = fn_vcall_meta[fidx]
            gid = vmeta["gid"]
            if gid is not None:
                vt_va = VTABLE_BASE_VA + gid * VTABLE_STRIDE
                m_va = MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE
                for off in vmeta["vptr_this_offs"]:
                    fix_lines.append(f"    g_state.obj_mut[{m_idx}u][{off // 4}u] = 0x{vt_va:08X}u;")
                for off in vmeta["member_this_offs"]:
                    fix_lines.append(f"    g_state.obj_mut[{m_idx}u][{off // 4}u] = 0x{m_va:08X}u;")
            if vmeta["aux_ptr_va"] is not None:
                for off in vmeta["ptr_this_offs"]:
                    fix_lines.append(f"    g_state.obj_mut[{m_idx}u][{off // 4}u] = 0x{vmeta['aux_ptr_va']:08X}u;")
            for off, ftva in sorted(vmeta["fnptr_this_offs"].items()):
                fix_lines.append(f"    g_state.obj_mut[{m_idx}u][{off // 4}u] = 0x{ftva:08X}u;")
        if fidx in fn_loop_meta:
            lm = fn_loop_meta[fidx]
            mut_va = OBJ_MUT_BASE_VA + m_idx * OBJ_MUT_STRIDE
            for off, (lb_kind, lb_stride) in sorted(lm["this_bounds"].items()):
                if lb_kind == "ptr_range":
                    v1 = u32(lm["aux_ptr_va"] or 0)
                    v0 = u32((lm["aux_ptr_va"] or 0) + 2 * lb_stride)
                    v2 = u32((lm["aux_ptr_va"] or 0) + 3 * lb_stride)
                else:
                    v1 = 0
                    v0 = u32(2 * lb_stride)
                    v2 = u32(3 * lb_stride)
                fix_lines.append(
                    f"    g_state.obj_mut[{m_idx}u][{off // 4}u] = (sc == 1) ? 0x{v1:08X}u : ((sc == 0) ? 0x{v0:08X}u : 0x{v2:08X}u);"
                )
            for hoff, soff in sorted(lm["sentinel_this_offs"].items()):
                fix_lines.append(
                    f"    if (sc == 1) {{ g_state.obj_mut[{m_idx}u][{hoff // 4}u] = 0x{u32(mut_va + soff):08X}u; }}"
                )
            for ioff in lm.get("idx_this_offs", ()):
                fix_lines.append(
                    f"    g_state.obj_mut[{m_idx}u][{ioff // 4}u] = (sc == 1) ? 0u : ((sc == 0) ? 1u : 2u);"
                )

    fix_lines.extend(
        [
            f"    const {ops_type} ops = {{ &fixture_invoke_callee, &fixture_invoke_vcall, &fixture_read_vptr, &fixture_read_u32, &fixture_write_u32, &fixture_stack_base_va }};",
            f"    {obj_type}* const read_this = reinterpret_cast<{obj_type}*>(",
            f"        reinterpret_cast<std::uint8_t*>(&g_state.obj_read) + 0x{OBJ_READ_THIS_OFFSET:X}u);",
        ]
    )

    for fidx, meta in enumerate(fn_meta):
        sym = f"win2win::recovered::{meta['sym']}"
        vmeta = meta["vcall_meta"]
        if meta["mut_idx"] is not None:
            mi = meta["mut_idx"]
            self_ptr_e = f"reinterpret_cast<{obj_type}*>(&g_state.obj_mut[{mi}u][0u])"
            self_va_e = f"0x{OBJ_MUT_BASE_VA + mi * OBJ_MUT_STRIDE:08X}u"
        elif vmeta is not None and vmeta["gid"] is not None:
            gid = vmeta["gid"]
            self_ptr_e = (
                f"reinterpret_cast<{obj_type}*>(reinterpret_cast<std::uint8_t*>(&g_state.obj_vcall[{gid}u])"
                f" + 0x{OBJ_READ_THIS_OFFSET:X}u)"
            )
            self_va_e = f"0x{OBJ_VCALL_BASE_VA + gid * OBJ_READ_SIZE + OBJ_READ_THIS_OFFSET:08X}u"
        else:
            self_ptr_e = "read_this"
            self_va_e = f"0x{OBJ_READ_THIS_VA:08X}u"

        member_args_set = set(vmeta["member_args"]) if vmeta is not None else set()
        ptr_args_set = set(vmeta["ptr_args"]) if vmeta is not None else set()
        fnptr_args_map = vmeta["fnptr_args"] if vmeta is not None else {}
        loop_args_map = fn_loop_meta[fidx]["arg_bounds"] if fidx in fn_loop_meta else {}
        idx_args_set = set(fn_loop_meta[fidx].get("idx_args", ())) if fidx in fn_loop_meta else set()
        loop_aux_va = fn_loop_meta[fidx]["aux_ptr_va"] if fidx in fn_loop_meta else 0
        call_args = [self_ptr_e, self_va_e]
        for a in range(meta["n_args"]):
            if a in loop_args_map:
                lb_kind, lb_stride = loop_args_map[a]
                if lb_kind == "ptr_range":
                    v1 = u32(loop_aux_va or 0)
                    v0 = u32((loop_aux_va or 0) + 2 * lb_stride)
                    v2 = u32((loop_aux_va or 0) + 3 * lb_stride)
                else:
                    v1 = 0
                    v0 = u32(2 * lb_stride)
                    v2 = u32(3 * lb_stride)
                call_args.append(f"((sc == 1) ? 0x{v1:08X}u : ((sc == 0) ? 0x{v0:08X}u : 0x{v2:08X}u))")
            elif a in idx_args_set:
                call_args.append("((sc == 1) ? 0u : ((sc == 0) ? 1u : 2u))")
            elif a in fnptr_args_map:
                call_args.append(f"0x{fnptr_args_map[a]:08X}u")
            elif a in ptr_args_set and vmeta is not None and vmeta["aux_ptr_va"] is not None:
                call_args.append(f"0x{vmeta['aux_ptr_va']:08X}u")
            elif a in member_args_set and vmeta is not None and vmeta["gid"] is not None:
                m_va = MEMBER_OBJ_BASE_VA + vmeta["gid"] * MEMBER_OBJ_STRIDE
                call_args.append(f"0x{m_va:08X}u")
            else:
                call_args.append(f"scenario_arg(sc, {fidx}u, {a}u)")
        for gva in meta["globals"]:
            call_args.append(f"&g_state.globals[{global_idx_map[gva]}u]")
        call_args.append("&ops")

        call_stmt = f"{sym}({', '.join(call_args)})"
        if meta["has_ret"]:
            fix_lines.append(f"    g_call_returns[{fidx}u] = {call_stmt};")
        else:
            fix_lines.append(f"    {call_stmt};")

    fix_lines.extend(
        [
            "    std::size_t out_idx = 0u;",
            "    g_record[out_idx++] = g_state.call_log_idx;",
            f"    for (std::size_t k = 0u; k < {max_log_words}u; ++k) {{",
            "        g_record[out_idx++] = g_state.call_log[k];",
            "    }",
        ]
    )
    for fidx in extracted_return_indices:
        fix_lines.append(f"    g_record[out_idx++] = g_call_returns[{fidx}u];")
    for m_idx, (_fidx, moffs) in enumerate(mut_plans):
        for off in moffs:
            fix_lines.append(f"    g_record[out_idx++] = g_state.obj_mut[{m_idx}u][{off // 4}u];")
    for am_idx, (_fidx, wdisps, _has_xadd, _vt, _p2) in enumerate(aux_mut_plans):
        for disp in wdisps:
            fix_lines.append(f"    g_record[out_idx++] = g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + disp) // 4}u];")
    for am2_idx, (_f2, wdisps2, _hx2, _vt2, _p3) in enumerate(aux2_plans):
        for disp in wdisps2:
            fix_lines.append(f"    g_record[out_idx++] = g_state.aux2[{am2_idx}u][{(AUX2_BASE_OFFSET + disp) // 4}u];")
    for am3_idx, (_f3, wdisps3, _hx3, _vt3) in enumerate(aux3_plans):
        for disp in wdisps3:
            fix_lines.append(f"    g_record[out_idx++] = g_state.aux3[{am3_idx}u][{(AUX3_BASE_OFFSET + disp) // 4}u];")
    for gva in sorted_written_globals:
        fix_lines.append(f"    g_record[out_idx++] = g_state.globals[{global_idx_map[gva]}u];")

    fix_lines.extend(
        [
            "    emit_u32_buffer(out, g_record, out_idx);",
            "}",
            "",
            "} // namespace",
            "",
            'extern "C" void __cdecl fixture_start() {',
            "    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);",
            f"    for (int sc = 0; sc < {num_scenarios}; ++sc) {{",
            "        run_scenario(out, sc);",
            "    }",
            "    ExitProcess(0u);",
            "}",
            "",
        ]
    )

    (out_dir / f"{profile_name}.hpp").write_text("\n".join(hpp_lines), encoding="utf-8")
    (out_dir / f"{profile_name}.cpp").write_text("\n".join(cpp_lines), encoding="utf-8")
    (out_dir / "fixture_entry.cpp").write_text("\n".join(fix_lines), encoding="utf-8")
    (out_dir / "profile.json").write_text(json.dumps(profile_obj, indent=2) + "\n", encoding="utf-8")

    priority_matched_count = (
        sum(1 for fn in selected if parse_int(fn["va"]) in prio_rank) if prio_rank else 0
    )
    return {
        "out_dir": str(out_dir),
        "profile_name": profile_name,
        "offset": offset,
        "function_count": len(selected),
        "priority_matched_count": priority_matched_count,
        "unique_callee_count": len(sorted_direct_callees) + len(sorted_iat_callees) + len(vcall_slot_info),
        "family_counts": dict(Counter(fn["family"] for fn in selected)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", required=True, type=Path, help="Path to target Win32 PE32 executable")
    parser.add_argument("--census", type=Path, help="Output path for win2win.callgraph-census.v1 JSON")
    parser.add_argument("--emit-profile", type=Path, help="Directory to emit declarative profile + C++ sources")
    parser.add_argument(
        "--name",
        "--profile-name",
        dest="name",
        type=str,
        default=None,
        help="Profile name (default: --emit-profile directory name)",
    )
    parser.add_argument("--offset", type=int, default=0, help="Starting shard offset into auto-emittable functions")
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of auto-emittable functions to emit")
    parser.add_argument(
        "--exclude-range",
        action="append",
        default=[],
        metavar="LO:HI",
        help="Exclude target VAs in [LO, HI) (repeatable, hex or decimal)",
    )
    parser.add_argument(
        "--exclude-profile",
        action="append",
        default=[],
        type=Path,
        metavar="PROFILE_JSON",
        help="Exclude function VAs already present in an existing profile.json (repeatable)",
    )
    parser.add_argument(
        "--exclude-profiles-dir",
        action="append",
        default=[],
        type=Path,
        metavar="DIR",
        help="Exclude all region VAs from every */profile.json under DIR (repeatable)",
    )
    parser.add_argument(
        "--scan-mode",
        choices=("calls", "vtables", "full"),
        default="calls",
        help="Candidate discovery mode: 'calls' (0xE8 only, default), 'vtables' (+RTTI/.rdata/.data ptrs), or 'full' (+aligned 0xCC/0x90 prologues)",
    )
    parser.add_argument(
        "--include-vtables",
        action="store_true",
        help="Shorthand for --scan-mode full (includes RTTI vtables, .rdata/.data pointers, and aligned prologues)",
    )
    parser.add_argument(
        "--priority-vas",
        type=Path,
        default=None,
        metavar="FILE",
        help="Optional .json (from hot_path_prioritizer.py) or .txt hex VA list to prioritize at the front of emitted shards",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Number of worker processes for parallel census scanning (1=single-process default, 0=os.cpu_count())",
    )
    args = parser.parse_args(argv)

    exclude_ranges = [parse_range(spec) for spec in args.exclude_range]
    exclude_vas: set[int] = set()
    for prof_path in args.exclude_profile:
        exclude_vas.update(load_profile_region_vas(prof_path))
        exclude_ranges.extend(load_profile_region_ranges(prof_path))
    for prof_dir in args.exclude_profiles_dir:
        exclude_vas.update(load_profiles_dir_vas(prof_dir, skip_dir=args.emit_profile))
        exclude_ranges.extend(load_profiles_dir_ranges(prof_dir, skip_dir=args.emit_profile))
    priority_vas = load_priority_vas(args.priority_vas) if args.priority_vas is not None else None

    census = scan_callgraph_functions(
        args.pe,
        exclude_ranges=exclude_ranges,
        exclude_vas=exclude_vas,
        include_vtables=args.include_vtables,
        scan_mode=args.scan_mode,
        workers=args.workers,
    )

    if args.census is not None:
        args.census.parent.mkdir(parents=True, exist_ok=True)
        args.census.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")

    mode_label = (
        ".text call rel32 targets"
        if census["scan_mode"] == "calls"
        else f".text {census['scan_mode']} candidates"
    )
    print(
        f"Call-Graph Census ({census['image']}): "
        f"{census['total_candidates']} {mode_label}, "
        f"{census['already_recovered']} already recovered, "
        f"{census['remaining_candidates']} remaining, "
        f"{census['auto_emittable_functions']} newly auto-emittable ({census['classified_percent']}%)"
    )
    for fam, cnt in census["family_counts"].items():
        print(f"  {fam:28s} {cnt:6d}")

    if args.emit_profile is not None:
        profile_name = args.name or args.emit_profile.name
        summary = emit_declarative_profile(
            census,
            out_dir=args.emit_profile,
            profile_name=profile_name,
            offset=args.offset,
            limit=args.limit,
            priority_vas=priority_vas,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']} "
            f"(offset={summary['offset']}, count={summary['function_count']}, "
            f"callees={summary['unique_callee_count']}): {summary['family_counts']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
