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
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BL,
    X86_REG_BX,
    X86_REG_CL,
    X86_REG_CX,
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
    X86_REG_INVALID,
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
OBJ_READ_SIZE = 0x1000  # 1024 u32 words (0x000..0xEFF accessible from OBJ_READ_THIS_VA)
OBJ_MUT_BASE_VA = 0x30400000
OBJ_MUT_STRIDE = 0x800  # 512 u32 words per mutating function (offsets 0..0x7FC)
AUX_READ_VA = 0x30800000
AUX_BASE_OFFSET = 0x100  # Allows negative ptr displacements down to -0x100
AUX_STRIDE = 0x400  # 256 u32 words per auxiliary pointed-to object (-0x100..+0x2FC)
AUX_READ_PTR_VA = AUX_READ_VA + AUX_BASE_OFFSET
AUX_MUT_BASE_VA = 0x30900000
MIN_AUX_OFFSET = -AUX_BASE_OFFSET
MAX_AUX_OFFSET = AUX_STRIDE - AUX_BASE_OFFSET - 4
CALL_LOG_IDX_VA = 0x30100000
CALL_LOG_VA = 0x30110000
CALL_LOG_SIZE = 0x40000  # 65,536 u32 words
VTABLE_BASE_VA = 0x30200000
VTABLE_STRIDE = 0x400  # 256 u32 vtable slots per synthetic vtable (offsets 0..0x3FC)
MAX_VTABLE_OFFSET = VTABLE_STRIDE - 4
MEMBER_OBJ_BASE_VA = 0x30280000
MEMBER_OBJ_STRIDE = 0x10
OBJ_VCALL_BASE_VA = 0x30300000
TRAMP_BASE_VA = 0x20010000
TRAMP_STRIDE = 0x100
STACK_TOP_VA = 0x31003F00  # Matches run_profile.py STACK_TOP (16-byte aligned)

MAX_INSNS = 160
MAX_BYTES = 640
MAX_THIS_READ_OFFSET = 0xEFC
MIN_THIS_ADJUST = -0x100
MAX_THIS_ADJUST = 0xEFC
MAX_MUT_OFFSET = OBJ_MUT_STRIDE - 4
MAX_CALL_ARGS = 8
MAX_CALLS = 32
MAX_BRANCHES = 12
MAX_EXEC_NODES = 128
MAX_FUNC_ARGS = 8
MIN_SP_REF_OFFSET = -0x800
MAX_SP_REF_OFFSET = 0x100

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

REG16_PARENT: dict[int, str] = {
    X86_REG_AX: "eax",
    X86_REG_CX: "ecx",
    X86_REG_DX: "edx",
    X86_REG_BX: "ebx",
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
        return v.b == 4 and 0 <= v.a <= MAX_THIS_READ_OFFSET and (v.a % 4) == 0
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
        self.sp: int = 0  # delta relative to initial ESP
        self.local_sp_floor: int = 0  # lowest SP used by locals / pending cdecl args
        self.pending_cdecl_bytes: int = 0
        self.stack: dict[int, SymVal] = {}
        self.flags: tuple[str, SymVal, SymVal] | None = None
        self.cf_cond: SymCond | None = None
        self.steps: list[dict[str, Any]] = []
        self.call_count: int = 0
        self.used_this: bool = False
        self.mutates_this: bool = False
        self.mutated_arg_slots: bool = False
        self.has_xadd: bool = False
        self.max_arg_index: int = -1
        self.eax_width: int = 0  # 0=unknown, 32=full, 8=al-only
        self.next_snap_id: int = 0
        self.next_tmp_id: int = 0
        self.this_mem: dict[int, SymVal] = {}
        self.global_mem: dict[int, SymVal] = {}
        self.xmm: dict[int, SymVal] = {}
        self.fpu_stack: list[SymVal] = []
        self.deref_table: dict[int, tuple[str, SymVal, int]] = {}
        self.unconsumed_derefs: set[int] = set()
        self.snap_origins: dict[int, SymVal] = {}
        self.ptr_offsets: dict[int, tuple[SymVal, int]] = {}
        self.vptr_loads: dict[int, tuple[SymVal, SymVal]] = {}
        self.globals_read: set[int] = set()

    def clone(self) -> "_SymState":
        s = _SymState()
        s.regs = dict(self.regs)
        s.reg8_lo = dict(self.reg8_lo)
        s.sp = self.sp
        s.local_sp_floor = self.local_sp_floor
        s.pending_cdecl_bytes = self.pending_cdecl_bytes
        s.stack = dict(self.stack)
        s.flags = self.flags
        s.cf_cond = self.cf_cond
        s.steps = list(self.steps)
        s.call_count = self.call_count
        s.used_this = self.used_this
        s.mutates_this = self.mutates_this
        s.mutated_arg_slots = self.mutated_arg_slots
        s.has_xadd = self.has_xadd
        s.max_arg_index = self.max_arg_index
        s.eax_width = self.eax_width
        s.next_snap_id = self.next_snap_id
        s.next_tmp_id = self.next_tmp_id
        s.this_mem = dict(self.this_mem)
        s.global_mem = dict(self.global_mem)
        s.xmm = dict(self.xmm)
        s.fpu_stack = list(self.fpu_stack)
        s.deref_table = dict(self.deref_table)
        s.unconsumed_derefs = set(self.unconsumed_derefs)
        s.snap_origins = dict(self.snap_origins)
        s.ptr_offsets = dict(self.ptr_offsets)
        s.vptr_loads = dict(self.vptr_loads)
        s.globals_read = set(self.globals_read)
        return s

    def set_reg(self, rname: str, val: SymVal) -> None:
        self.regs[rname] = val
        self.reg8_lo.pop(rname, None)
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
        """If `val` is a lazy `deref1`, materialize it into a `ptr_read` step."""
        if val.kind != "deref1" or val.a not in self.deref_table:
            return val
        _, orig_base, disp = self.deref_table[val.a]
        ptr_info = self.resolve_ptr_origin(orig_base)
        if ptr_info is None:
            return val
        p_base, p_orig, p_off = ptr_info
        mat = self.read_ptr_sub(p_base, p_orig, p_off + disp, 4)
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
            if parent == "eax":
                self.eax_width = 32
            return True
        if parent == "eax":
            self.regs["eax"] = VAL_UNKNOWN
            self.reg8_lo.pop("eax", None)
            self.eax_width = 16
            return True
        return False

    def resolve_ptr_origin(self, val: SymVal) -> tuple[SymVal, SymVal, int] | None:
        """If `val` is a pointer origin (`this_field`, `global`, `arg`, `call_ret`, `snap`) or
        a constant offset from one (`tmp` in `ptr_offsets`), return `(base_val, origin, offset)`.
        """
        if val.kind == "tmp" and val.a in self.ptr_offsets:
            orig_base, off = self.ptr_offsets[val.a]
            origin = _resolve_vcall_origin(self, orig_base, allow_arg_or_ret=True)
            if origin is not None and is_valid_value_for_emit(orig_base):
                return (orig_base, origin, off)
            return None
        origin = _resolve_vcall_origin(self, val, allow_arg_or_ret=True)
        if origin is not None and is_valid_value_for_emit(val):
            return (val, origin, 0)
        return None

    def read_ptr_sub(
        self,
        base_val: SymVal,
        origin: SymVal,
        disp: int,
        size: int,
        *,
        signed: bool = False,
    ) -> SymVal | None:
        if (disp & 3) + size > 4:
            return None
        w_disp = disp & ~3
        if not (MIN_AUX_OFFSET <= w_disp <= MAX_AUX_OFFSET):
            return None
        if base_val.kind in ("this", "this_field") or origin.kind == "this_field":
            self.used_this = True
        tid = self.next_tmp_id
        self.next_tmp_id += 1
        self.steps.append(
            {
                "op": "ptr_read",
                "id": tid,
                "base": base_val.to_dict(),
                "origin": origin.to_dict(),
                "disp": w_disp,
            }
        )
        w = SymVal("tmp", tid)
        if size == 4 and w_disp == 0:
            self.vptr_loads[tid] = (base_val, origin)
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
    ) -> bool:
        if (disp & 3) + size > 4:
            return False
        w_disp = disp & ~3
        if not (MIN_AUX_OFFSET <= w_disp <= MAX_AUX_OFFSET):
            return False
        if base_val.kind in ("this", "this_field") or origin.kind == "this_field":
            self.used_this = True
        if self.unconsumed_derefs:
            return False
        if size == 4:
            new_w = sval
        else:
            old_w = self.read_ptr_sub(base_val, origin, w_disp, 4)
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
        self.steps.append(
            {
                "op": "ptr_write",
                "base": base_val.to_dict(),
                "origin": origin.to_dict(),
                "disp": w_disp,
                "val": new_w.to_dict(),
            }
        )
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
        # Track constant pointer offsets (e.g. `lea ecx, [eax + 0x20]` or `add esi, 8`)
        if binop in ("add", "sub") and rhs is not None and rhs.kind == "const":
            delta = s32(rhs.a) if binop == "add" else -s32(rhs.a)
            ptr_info = self.resolve_ptr_origin(lhs)
            if ptr_info is not None:
                orig_base, _origin, cur_off = ptr_info
                new_off = cur_off + delta
                if MIN_AUX_OFFSET <= new_off <= MAX_AUX_OFFSET:
                    self.ptr_offsets[tid] = (orig_base, new_off)
        return SymVal("tmp", tid)

    def read_this_sub(self, off: int, size: int, *, signed: bool = False) -> SymVal | None:
        if off < 0 or (off & 3) + size > 4:
            return None
        w_off = off & ~3
        if w_off > MAX_THIS_READ_OFFSET:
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
            or any(v == target for v in self.stack.values())
            or any(v == target for v in self.xmm.values())
            or any(v == target for v in self.fpu_stack)
            or any(bv == target for _, bv, _ in self.deref_table.values())
            or any(bv == target for bv, _ in self.ptr_offsets.values())
            or any(bv == target for bv, _ in self.vptr_loads.values())
            or (self.flags is not None and (self.flags[1] == target or self.flags[2] == target))
            or (self.cf_cond is not None and (self.cf_cond.lhs == target or self.cf_cond.rhs == target))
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
        for k, v in self.stack.items():
            if v == target:
                self.stack[k] = snap_val
        for k, v in self.xmm.items():
            if v == target:
                self.xmm[k] = snap_val
        self.fpu_stack = [snap_val if v == target else v for v in self.fpu_stack]
        for k, (dk, bv, dd) in list(self.deref_table.items()):
            if bv == target:
                self.deref_table[k] = (dk, snap_val, dd)
        for k, (bv, off) in list(self.ptr_offsets.items()):
            if bv == target:
                self.ptr_offsets[k] = (snap_val, off)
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
        if self.cf_cond is not None:
            self.cf_cond = SymCond(
                self.cf_cond.kind,
                snap_val if self.cf_cond.lhs == target else self.cf_cond.lhs,
                self.cf_cond.mask,
                snap_val if self.cf_cond.rhs == target else self.cf_cond.rhs,
            )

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

    def pop(self) -> SymVal:
        val = self.stack.pop(self.sp, VAL_UNKNOWN)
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
) -> tuple[list[Any], int] | None:
    off = va - tstart
    if off < 0 or off >= len(tdata):
        return None
    chunk = tdata[off : off + MAX_BYTES]
    insns: list[Any] = []
    max_branch = va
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
                # Allow indirect tail-jump (vcall or IAT): `jmp reg32` or `jmp dword ptr [base + disp]` / `[iat_va]`
                if ins.address < max_branch:
                    return None
                if op0.type == X86_OP_REG and op0.reg in REG32_NAME and op0.reg != X86_REG_ESP:
                    return insns, ins.address + ins.size
                if op0.type == X86_OP_MEM and op0.size == 4 and op0.mem.index == X86_REG_INVALID:
                    return insns, ins.address + ins.size
                return None
            if op0.type != X86_OP_IMM:
                return None
            tgt = op0.imm
            if mnem == "jmp":
                if va < tgt < va + MAX_BYTES:
                    max_branch = max(max_branch, tgt)
                    continue
                if tstart <= tgt < tend:
                    if ins.address >= max_branch:
                        return insns, ins.address + ins.size
                    continue
                return None
            else:
                # Conditional jump: must be forward inside function
                if not (ins.address < tgt < va + MAX_BYTES):
                    return None
                max_branch = max(max_branch, tgt)
                continue
        if mnem in ("ret", "retn"):
            if ins.address >= max_branch:
                return insns, ins.address + ins.size
    return None


def _is_in_ranges(va: int, ranges: list[tuple[int, int]]) -> bool:
    return any(lo <= va < hi for lo, hi in ranges)


def _eval_mem_addr(
    state: _SymState,
    mem: Any,
    writable_ranges: list[tuple[int, int]],
    readable_ranges: list[tuple[int, int]],
) -> tuple[str, int] | None:
    """Resolve a memory operand to ('stack', sp_off) | ('this', off) | ('global', va)."""
    if mem.index != X86_REG_INVALID:
        return None
    disp = s32(mem.disp)
    if mem.base == X86_REG_INVALID:
        va = u32(mem.disp)
        if _is_in_ranges(va, readable_ranges) or _is_in_ranges(va, writable_ranges):
            return ("global", va)
        return None
    if mem.base == X86_REG_ESP:
        return ("stack", state.sp + disp)
    if mem.base in REG32_NAME:
        base_val = state.regs[REG32_NAME[mem.base]]
        if base_val.kind == "this":
            return ("this", base_val.a + disp)
        if base_val.kind == "sp_ref":
            return ("stack", base_val.a + disp)
        if base_val.kind == "const":
            va = u32(base_val.a + disp)
            if _is_in_ranges(va, readable_ranges) or _is_in_ranges(va, writable_ranges):
                return ("global", va)
    return None


def _eval_cond(flags: tuple[str, SymVal, SymVal] | None, jcc: str) -> SymCond | None:
    if flags is None:
        return None
    op, a, b = flags
    if op == "test":
        # test reg, reg -> zf iff reg == 0
        if a == b and is_valid_value_for_emit(a):
            if jcc in ("je", "jz"):
                return SymCond("is_zero", a)
            if jcc in ("jne", "jnz"):
                return SymCond("is_nonzero", a)
            if jcc == "js":
                return SymCond("bit_nonzero", a, 0x80000000)
            if jcc == "jns":
                return SymCond("bit_zero", a, 0x80000000)
        # test val, const_mask
        if is_valid_value_for_emit(a) and b.kind == "const" and b.a != 0:
            if jcc in ("je", "jz"):
                return SymCond("bit_zero", a, b.a)
            if jcc in ("jne", "jnz"):
                return SymCond("bit_nonzero", a, b.a)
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
    elif op == "zero":
        if is_valid_value_for_emit(a):
            if jcc in ("je", "jz"):
                return SymCond("is_zero", a)
            if jcc in ("jne", "jnz"):
                return SymCond("is_nonzero", a)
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
        return (0, 0)

    # 1. Check immediate post-call cleanup (`add esp, K`, dummy `pop ecx/edx`, or `mov esp, ebp`)
    #    as well as MSVC deferred `add esp, K` across consecutive cdecl calls!
    cleaned = 0
    extra_pushed = 0
    seen_next_call = False
    for j in range(idx + 1, min(len(insns), idx + 20)):
        nxt = insns[j]
        if nxt.mnemonic == "add" and len(nxt.operands) == 2:
            if (
                nxt.operands[0].type == X86_OP_REG
                and nxt.operands[0].reg == X86_REG_ESP
                and nxt.operands[1].type == X86_OP_IMM
            ):
                k = nxt.operands[1].imm
                if (
                    k == pushed_bytes + extra_pushed
                    or k == state.pending_cdecl_bytes + pushed_bytes + extra_pushed
                ):
                    return (argc, 0)
        if nxt.mnemonic == "mov" and len(nxt.operands) == 2:
            if (
                nxt.operands[0].type == X86_OP_REG
                and nxt.operands[0].reg == X86_REG_ESP
                and nxt.operands[1].type == X86_OP_REG
                and nxt.operands[1].reg == X86_REG_EBP
                and state.regs["ebp"].kind == "sp_ref"
            ):
                return (argc, 0)
        if not seen_next_call and nxt.mnemonic == "pop" and len(nxt.operands) == 1 and nxt.operands[0].type == X86_OP_REG:
            reg_id = nxt.operands[0].reg
            if reg_id in (X86_REG_ECX, X86_REG_EDX):
                # Dummy pop used by MSVC instead of `add esp, 4`
                cleaned += 4
                if cleaned == pushed_bytes:
                    return (argc, 0)
                continue
            # Popping a callee-saved register means callee must have cleaned up!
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
            if not allow_lazy_deref and val.kind == "deref1":
                val = state.materialize_val(val, reg_hint=rname)
            return val
        if op.reg in REG8_PARENT:
            pname = REG8_PARENT[op.reg]
            parent = state.regs[pname]
            if parent.kind == "deref1":
                parent = state.materialize_val(parent, reg_hint=pname)
            if is_valid_value_for_emit(parent):
                return state.emit_tmp("sext8", parent) if signed_sub else state.emit_tmp("and", parent, SymVal("const", 0xFF))
            if pname in state.reg8_lo:
                lo8 = state.reg8_lo[pname]
                return state.emit_tmp("sext8", lo8) if signed_sub else lo8
            return None
        if op.reg in REG16_PARENT:
            pname = REG16_PARENT[op.reg]
            parent = state.regs[pname]
            if parent.kind == "deref1":
                parent = state.materialize_val(parent, reg_hint=pname)
            if not is_valid_value_for_emit(parent):
                return None
            return state.emit_tmp("sext16", parent) if signed_sub else state.emit_tmp("and", parent, SymVal("const", 0xFFFF))
        return None
    if op.type == X86_OP_IMM:
        return SymVal("const", u32(op.imm))
    if op.type == X86_OP_MEM and op.size in (1, 2, 4):
        loc = _eval_mem_addr(state, op.mem, writable_ranges, readable_ranges)
        if loc is not None:
            if loc[0] == "stack":
                if op.size == 4:
                    val = state.read_stack(loc[1])
                    if not allow_lazy_deref and val.kind == "deref1":
                        val = state.materialize_val(val)
                    return val
                if (loc[1] & 3) + op.size <= 4:
                    w = state.read_stack(loc[1] & ~3)
                    if w.kind == "deref1":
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
        if op.mem.index == X86_REG_INVALID and op.mem.base in REG32_NAME and op.mem.base != X86_REG_ESP:
            disp = s32(op.mem.disp)
            base_val = state.regs[REG32_NAME[op.mem.base]]
            if allow_lazy_deref and op.size == 4 and 0 <= disp <= MAX_VTABLE_OFFSET and (disp % 4) == 0:
                # Lazy vtable / member-vptr dereference tracking:
                if base_val.kind in ("this_field", "global", "snap"):
                    return state.add_deref("deref1", base_val, disp)
                if disp == 0 and base_val.kind in ("arg", "call_ret"):
                    return state.add_deref("deref1", base_val, 0)
                if base_val.kind == "deref1" and base_val.a in state.deref_table:
                    _, orig_base, d1 = state.deref_table[base_val.a]
                    if d1 == 0:
                        state.consume_deref(base_val.a)
                        return state.add_deref("deref2", orig_base, disp)
                if base_val.kind == "tmp" and base_val.a in state.vptr_loads:
                    orig_base, _origin = state.vptr_loads[base_val.a]
                    return state.add_deref("deref2", orig_base, disp)
            # General 1-level pointer dereference (arg / this_field / global / call_ret / ptr+off)
            ptr_info = state.resolve_ptr_origin(base_val)
            if ptr_info is not None:
                p_base, p_orig, p_off = ptr_info
                return state.read_ptr_sub(p_base, p_orig, p_off + disp, op.size, signed=signed_sub)
    return None


def _resolve_vcall_origin(state: _SymState, val: SymVal, *, allow_arg_or_ret: bool = False) -> SymVal | None:
    """Resolve `val` (possibly via snap) back to its underlying `this_field` / `global` / (`arg` / `call_ret`) origin."""
    allowed = ("this_field", "global", "arg", "call_ret") if allow_arg_or_ret else ("this_field", "global")
    cur = val
    for _ in range(8):
        if cur.kind in allowed:
            return cur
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
        return None

    if op.type == X86_OP_REG and op.reg in REG32_NAME and op.reg != X86_REG_ESP:
        rv = state.regs[REG32_NAME[op.reg]]
        if rv.kind == "global" and rv.b == 4 and (rv.a % 4) == 0:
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
    return None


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
) -> dict[str, Any] | None:
    """Symbolically execute from `start_idx` to termination (`ret` or tail `jmp`)."""
    if nodes_budget is None:
        nodes_budget = [MAX_EXEC_NODES]
    nodes_budget[0] -= 1
    if nodes_budget[0] < 0:
        return None
    idx = start_idx
    steps_budget = MAX_INSNS + 8
    while idx < len(insns) and steps_budget > 0:
        steps_budget -= 1
        ins = insns[idx]
        mnem = ins.mnemonic
        ops = ins.operands

        # --- Terminator: ret / retn ---
        if mnem in ("ret", "retn"):
            ret_imm = 0
            if len(ops) == 1 and ops[0].type == X86_OP_IMM:
                ret_imm = ops[0].imm
            if state.regs["eax"].kind == "deref1":
                state.materialize_val(state.regs["eax"], reg_hint="eax")
            if state.sp != 0 or state.fpu_stack or state.unconsumed_derefs:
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
                "max_arg_index": max(state.max_arg_index, (ret_imm // 4) - 1),
                "call_count": state.call_count,
                "globals_read": sorted(state.globals_read),
            }

        # --- Unconditional jump ---
        if mnem == "jmp":
            if len(ops) != 1:
                return None
            if ops[0].type == X86_OP_IMM:
                tgt = ops[0].imm
                if tgt in addr_to_idx and addr_to_idx[tgt] > idx:
                    idx = addr_to_idx[tgt]
                    continue
                # External direct tail-call!
                if not (tstart <= tgt < tend) or tgt == func_va:
                    return None
                if state.regs["ecx"].kind == "deref1":
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                if state.sp != 0 or state.fpu_stack or state.unconsumed_derefs or state.mutated_arg_slots:
                    return None
                for r in CALLEE_SAVED_REGS:
                    if state.regs[r] != SymVal("saved", s=r):
                        return None
                if state.call_count >= MAX_CALLS:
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
                    "args": [],
                    "stdcall_bytes": 0,
                    "is_tail": True,
                    "call_idx": state.call_count,
                }
            else:
                # Indirect tail-call (IAT or vcall)!
                if state.sp != 0 or state.fpu_stack or state.mutated_arg_slots:
                    return None
                for r in CALLEE_SAVED_REGS:
                    if state.regs[r] != SymVal("saved", s=r):
                        return None
                if state.call_count >= MAX_CALLS:
                    return None
                resolved = _resolve_indirect_target(state, ops[0], writable_ranges, readable_ranges)
                if resolved is None:
                    return None
                if state.regs["ecx"].kind == "deref1":
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                if state.unconsumed_derefs:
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
                        "args": [],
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
                        "args": [],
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
                        "args": [],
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
                "used_this": state.used_this,
                "mutates_this": state.mutates_this,
                "has_xadd": state.has_xadd,
                "max_arg_index": state.max_arg_index,
                "call_count": state.call_count,
                "globals_read": sorted(state.globals_read),
            }

        # --- Conditional jump (up to branch_budget nested branches) ---
        if mnem.startswith("j"):
            if branch_budget <= 0:
                return None
            if len(ops) != 1 or ops[0].type != X86_OP_IMM:
                return None
            tgt = ops[0].imm
            if tgt not in addr_to_idx or addr_to_idx[tgt] <= idx:
                return None
            cond = _eval_cond(state.flags, mnem)
            if cond is None:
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

            taken_res = _exec_path(
                insns, addr_to_idx, addr_to_idx[tgt], taken_state,
                tstart, tend, func_va, writable_ranges, readable_ranges, branch_budget - 1, nodes_budget,
            )
            fall_res = _exec_path(
                insns, addr_to_idx, idx + 1, fall_state,
                tstart, tend, func_va, writable_ranges, readable_ranges, branch_budget - 1, nodes_budget,
            )
            if taken_res is None or fall_res is None:
                return None
            if taken_res["ret_cleanup"] != fall_res["ret_cleanup"]:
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
                "max_arg_index": max(state.max_arg_index, taken_res["max_arg_index"], fall_res["max_arg_index"]),
                "call_count": max(taken_res["call_count"], fall_res["call_count"]),
                "globals_read": sorted(
                    state.globals_read
                    | set(taken_res.get("globals_read", ()))
                    | set(fall_res.get("globals_read", ()))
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
                if av.kind == "deref1":
                    av = state.materialize_val(av)
                if not is_valid_value_for_emit(av):
                    return None
                if av.kind in ("this", "this_field"):
                    state.used_this = True
                args.append(av)
            if ops[0].type == X86_OP_IMM:
                if state.regs["ecx"].kind == "deref1":
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                this_val = state.regs["ecx"]
                if not is_valid_value_for_emit(this_val):
                    return None
                if this_val.kind in ("this", "this_field"):
                    state.used_this = True
                tgt = ops[0].imm
                if not (tstart <= tgt < tend) or tgt == func_va:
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
                if state.regs["ecx"].kind == "deref1":
                    state.materialize_val(state.regs["ecx"], reg_hint="ecx")
                this_val = state.regs["ecx"]
                if not is_valid_value_for_emit(this_val):
                    return None
                if this_val.kind in ("this", "this_field"):
                    state.used_this = True
                ckind, target_val, slot_off, origin = resolved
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
            if stdcall_bytes > 0:
                for off_pop in range(0, stdcall_bytes, 4):
                    state.stack.pop(state.sp + off_pop, None)
                state.sp += stdcall_bytes
                if state.local_sp_floor < state.sp:
                    state.local_sp_floor = state.sp
            elif argc > 0:
                # cdecl call: pushed args remain on stack until `add esp` / `pop`
                state.pending_cdecl_bytes += argc * 4
                state.local_sp_floor = min(state.local_sp_floor, state.sp)
            state.set_reg("eax", SymVal("call_ret", state.call_count))
            state.set_reg("edx", VAL_UNKNOWN)
            state.xmm.clear()
            state.flags = None
            state.cf_cond = None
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
                if sval is None or not is_valid_value_for_emit(sval):
                    return None
                if sval.kind in ("this", "this_field"):
                    state.used_this = True
                loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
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
                        if loc[1] < 0 and dst.size == 4:
                            state.stack[loc[1]] = sval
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
                        if loc[1] < 0 and dst.size in (1, 2) and (loc[1] & 3) + dst.size <= 4:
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
                    return None
                if dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[dst.mem.base]]
                    ptr_info = state.resolve_ptr_origin(base_val)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        if state.write_ptr_sub(p_base, p_orig, p_off + s32(dst.mem.disp), dst.size, sval):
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

        # --- add / sub ---
        if mnem in ("add", "sub") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg == X86_REG_ESP and src.type == X86_OP_IMM:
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
                if cur.kind == "deref1":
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
                    state.flags = ("zero", res, SymVal("const", 0))
                    state.cf_cond = SymCond("ult", cur, 0, rhs) if mnem == "sub" else None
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
                        res = state.emit_tmp(mnem, cur, rhs)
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
                        res = state.emit_tmp(mnem, cur, rhs)
                        if not state.write_this_sub(loc[1], dst.size, res):
                            return None
                        state.flags = ("zero", res, SymVal("const", 0))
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
                            res = state.emit_tmp(mnem, cur, rhs)
                            if state.write_ptr_sub(p_base, p_orig, tot_disp, dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                state.cf_cond = None
                                idx += 1
                                continue
                return None
            return None

        # --- and / or / xor ---
        if mnem in ("and", "or", "xor") and len(ops) == 2:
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
                if cur.kind == "deref1":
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
                    state.flags = ("zero", res, SymVal("const", 0))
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
                        res = state.emit_tmp(mnem, cur, rhs)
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
                        res = state.emit_tmp(mnem, cur, rhs)
                        if not state.write_this_sub(loc[1], dst.size, res):
                            return None
                        state.flags = ("zero", res, SymVal("const", 0))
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
                            res = state.emit_tmp(mnem, cur, rhs)
                            if state.write_ptr_sub(p_base, p_orig, tot_disp, dst.size, res):
                                state.flags = ("zero", res, SymVal("const", 0))
                                state.cf_cond = None
                                idx += 1
                                continue
                return None
            return None

        # --- shl / shr / sar ---
        if mnem in ("shl", "shr", "sar") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP and src.type == X86_OP_IMM:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind == "deref1":
                    cur = state.materialize_val(cur, reg_hint=rname)
                if is_valid_value_for_emit(cur):
                    res = state.emit_tmp(mnem, cur, SymVal("const", src.imm & 31))
                    state.set_reg(rname, res)
                    state.flags = ("zero", res, SymVal("const", 0))
                    state.cf_cond = None
                    idx += 1
                    continue
            if dst.type == X86_OP_REG and dst.reg in REG8_PARENT and src.type == X86_OP_IMM:
                cur8 = _read_operand_val(state, dst, writable_ranges, readable_ranges, signed_sub=(mnem == "sar"))
                if cur8 is not None and is_valid_value_for_emit(cur8):
                    amt = src.imm & 31
                    res8 = state.emit_tmp("and", state.emit_tmp(mnem, cur8, SymVal("const", amt)), SymVal("const", 0xFF))
                    if state.write_reg8(REG8_PARENT[dst.reg], res8):
                        state.flags = ("zero", res8, SymVal("const", 0))
                        state.cf_cond = None
                        idx += 1
                        continue
            return None

        # --- inc / dec / neg / not ---
        if mnem in ("inc", "dec", "neg", "not") and len(ops) == 1:
            dst = ops[0]
            if dst.type == X86_OP_REG and dst.reg in REG32_NAME and dst.reg != X86_REG_ESP:
                rname = REG32_NAME[dst.reg]
                cur = state.regs[rname]
                if cur.kind == "deref1":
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
            if mnem == "neg" and dst.type == X86_OP_REG and dst.reg in REG8_PARENT:
                cur8 = _read_operand_val(state, dst, writable_ranges, readable_ranges)
                if cur8 is not None and is_valid_value_for_emit(cur8):
                    res8 = state.emit_tmp("and", state.emit_tmp("neg", cur8), SymVal("const", 0xFF))
                    if state.write_reg8(REG8_PARENT[dst.reg], res8):
                        state.flags = ("zero", res8, SymVal("const", 0))
                        state.cf_cond = SymCond("is_nonzero", cur8)
                        idx += 1
                        continue
            if mnem in ("inc", "dec") and dst.type == X86_OP_MEM and dst.size in (1, 2, 4):
                binop = "add" if mnem == "inc" else "sub"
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
                cond = _eval_cond(state.flags, SETCC_TO_JCC[mnem])
                if cond is not None:
                    bval = state.emit_cond_tmp(cond)
                    if state.write_reg8(REG8_PARENT[dst.reg], bval):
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

        # --- SSE / x87 32-bit pass-through & zero-init ---
        if mnem in ("xorps", "pxor") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG and src.type == X86_OP_REG and dst.reg == src.reg and dst.reg in XMM_REGS:
                state.xmm[dst.reg] = SymVal("const", 0)
                idx += 1
                continue
            return None

        if mnem in ("movaps", "movups", "movdqa", "movdqu") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if (
                src.type == X86_OP_REG
                and src.reg in XMM_REGS
                and state.xmm.get(src.reg) == SymVal("const", 0)
                and dst.type == X86_OP_MEM
            ):
                zero_v = SymVal("const", 0)
                loc = _eval_mem_addr(state, dst.mem, writable_ranges, readable_ranges)
                if loc is not None:
                    if loc[0] == "this" and (loc[1] % 4) == 0:
                        if all(state.write_this_sub(loc[1] + 4 * k, 4, zero_v) for k in range(4)):
                            idx += 1
                            continue
                    elif loc[0] == "global" and (loc[1] % 4) == 0 and all(_is_in_ranges(loc[1] + 4 * k, writable_ranges) for k in range(4)):
                        if all(state.write_global_sub(loc[1] + 4 * k, 4, zero_v) for k in range(4)):
                            idx += 1
                            continue
                elif dst.mem.index == X86_REG_INVALID and dst.mem.base in REG32_NAME and dst.mem.base != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[dst.mem.base]]
                    ptr_info = state.resolve_ptr_origin(base_val)
                    if ptr_info is not None:
                        p_base, p_orig, p_off = ptr_info
                        tot_disp = p_off + s32(dst.mem.disp)
                        if (tot_disp % 4) == 0 and all(state.write_ptr_sub(p_base, p_orig, tot_disp + 4 * k, 4, zero_v) for k in range(4)):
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
                        if loc[0] == "stack" and loc[1] < 0:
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

        if mnem == "fld" and len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size == 4:
            if len(state.fpu_stack) >= 8:
                return None
            val = _read_operand_val(state, ops[0], writable_ranges, readable_ranges)
            if val is None or not is_valid_value_for_emit(val):
                return None
            state.fpu_stack.append(val)
            idx += 1
            continue

        if mnem in ("fstp", "fst") and len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size == 4:
            if not state.fpu_stack:
                return None
            sval = state.fpu_stack.pop() if mnem == "fstp" else state.fpu_stack[-1]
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
                if loc[0] == "stack" and loc[1] < 0:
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

        if mnem == "rep movsd":
            cnt_v = state.regs["ecx"]
            src_v = state.regs["esi"]
            dst_v = state.regs["edi"]
            if cnt_v.kind == "const" and 0 <= cnt_v.a <= 32:
                n = cnt_v.a
                src_ptr = state.resolve_ptr_origin(src_v) if src_v.kind != "this" else None
                dst_ptr = state.resolve_ptr_origin(dst_v) if dst_v.kind != "this" else None
                ok_copy = True
                words: list[SymVal] = []
                for k in range(n):
                    if src_v.kind == "this":
                        w = state.read_this_sub(src_v.a + 4 * k, 4)
                    elif src_ptr is not None:
                        w = state.read_ptr_sub(src_ptr[0], src_ptr[1], src_ptr[2] + 4 * k, 4)
                    else:
                        w = None
                    if w is None:
                        ok_copy = False
                        break
                    words.append(w)
                if ok_copy:
                    for k, w in enumerate(words):
                        if dst_v.kind == "this":
                            ok_w = state.write_this_sub(dst_v.a + 4 * k, 4, w)
                        elif dst_ptr is not None:
                            ok_w = state.write_ptr_sub(dst_ptr[0], dst_ptr[1], dst_ptr[2] + 4 * k, 4, w)
                        else:
                            ok_w = False
                        if not ok_w:
                            ok_copy = False
                            break
                if ok_copy:
                    if src_v.kind == "this":
                        state.set_reg("esi", SymVal("this", src_v.a + 4 * n))
                    else:
                        state.set_reg("esi", state.emit_tmp("add", src_v, SymVal("const", 4 * n)))
                    if dst_v.kind == "this":
                        state.set_reg("edi", SymVal("this", dst_v.a + 4 * n))
                    else:
                        state.set_reg("edi", state.emit_tmp("add", dst_v, SymVal("const", 4 * n)))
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
                    res = state.emit_tmp("imul", lhs, rhs)
                    state.set_reg("eax", res)
                    state.set_reg("edx", VAL_UNKNOWN)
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
            if (
                dst.type == X86_OP_REG
                and dst.reg in REG32_NAME
                and dst.reg != X86_REG_ESP
                and src.type == X86_OP_MEM
            ):
                rname = REG32_NAME[dst.reg]
                mem = src.mem
                disp = s32(mem.disp)
                # Fast path: [esp + disp] -> sp_ref
                if mem.index == X86_REG_INVALID and mem.base == X86_REG_ESP:
                    new_off = state.sp + disp
                    if MIN_SP_REF_OFFSET <= new_off <= MAX_SP_REF_OFFSET:
                        state.set_reg(rname, SymVal("sp_ref", new_off))
                        idx += 1
                        continue
                # Fast path: [this + disp] or [sp_ref + disp]
                if mem.index == X86_REG_INVALID and mem.base in REG32_NAME and mem.base != X86_REG_ESP:
                    base_val = state.regs[REG32_NAME[mem.base]]
                    if base_val.kind == "this":
                        new_off = base_val.a + disp
                        if MIN_THIS_ADJUST <= new_off <= MAX_THIS_ADJUST:
                            state.set_reg(rname, SymVal("this", new_off))
                            state.used_this = True
                            idx += 1
                            continue
                    if base_val.kind == "sp_ref":
                        new_off = base_val.a + disp
                        if MIN_SP_REF_OFFSET <= new_off <= MAX_SP_REF_OFFSET:
                            state.set_reg(rname, SymVal("sp_ref", new_off))
                            idx += 1
                            continue
                # General arithmetic LEA: [base + index*scale + disp] (no ESP base!)
                if mem.base != X86_REG_ESP and mem.index != X86_REG_ESP:
                    acc: SymVal | None = None
                    ok_lea = True
                    if mem.base != X86_REG_INVALID:
                        if mem.base in REG32_NAME:
                            bv = state.regs[REG32_NAME[mem.base]]
                            if bv.kind == "deref1":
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
                            if iv.kind == "deref1":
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
                    if v.kind == "deref1":
                        v = state.materialize_val(v, reg_hint=rname)
                    state.flags = ("test", v, v)
                    state.cf_cond = None
                    idx += 1
                    continue
                if op0.reg in REG8_PARENT:
                    pname = REG8_PARENT[op0.reg]
                    v = state.regs[pname]
                    if v.kind == "deref1":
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
                if v.kind == "deref1":
                    v = state.materialize_val(v, reg_hint=rname)
                state.flags = ("test", v, SymVal("const", u32(op1.imm)))
                state.cf_cond = None
                idx += 1
                continue
            if op0.type == X86_OP_REG and op0.reg in REG8_PARENT and op1.type == X86_OP_IMM:
                pname = REG8_PARENT[op0.reg]
                v = state.regs[pname]
                if v.kind == "deref1":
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


def _collect_calls(ir: dict[str, Any]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    if ir["kind"] == "leaf_end":
        calls.extend(s for s in ir["steps"] if s["op"] == "call")
    else:
        calls.extend(s for s in ir["prefix_steps"] if s["op"] == "call")
        calls.extend(_collect_calls(ir["taken"]))
        calls.extend(_collect_calls(ir["fall"]))
    return calls


def _collect_stores(ir: dict[str, Any]) -> list[dict[str, Any]]:
    stores: list[dict[str, Any]] = []
    if ir["kind"] == "leaf_end":
        stores.extend(s for s in ir["steps"] if s["op"] in ("store_this", "store_global"))
    else:
        stores.extend(s for s in ir["prefix_steps"] if s["op"] in ("store_this", "store_global"))
        stores.extend(_collect_stores(ir["taken"]))
        stores.extend(_collect_stores(ir["fall"]))
    return stores


def _collect_this_read_offsets(ir: dict[str, Any]) -> set[int]:
    offs: set[int] = set()

    def visit_val(vd: dict[str, Any] | None) -> None:
        if vd and vd["kind"] == "this_field":
            offs.add(int(vd["a"]))

    def visit_steps(steps: list[dict[str, Any]]) -> None:
        for st in steps:
            op = st["op"]
            if op == "call":
                visit_val(st["this_val"])
                visit_val(st.get("vptr_val"))
                visit_val(st.get("obj_val"))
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
            elif op == "ptr_write":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st["val"])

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
        for st in steps:
            op = st["op"]
            if op == "ptr_read":
                reads.append((st["origin"], int(st["disp"])))
            elif op == "ptr_write":
                writes.append((st["origin"], int(st["disp"])))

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

    # Atomic refcount release / addref (`lock xadd`)
    if ir.get("has_xadd"):
        return "atomic_refcount_release"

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

    # Pointer-dereference wrapper / mutator patterns (`arg` / `this_field` / `global` / `call_ret` derefs)
    if ptr_reads or ptr_writes:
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


def scan_callgraph_functions(
    pe_path: Path,
    *,
    exclude_ranges: list[tuple[int, int]] | None = None,
    exclude_vas: set[int] | None = None,
) -> dict[str, Any]:
    """Scan all `.text` `call rel32` targets in `pe_path` and classify call-graph functions."""
    raw_pe = pe_path.read_bytes()
    image_sha = hashlib.sha256(raw_pe).hexdigest()
    ex_ranges = list(exclude_ranges or ())
    ex_vas = set(exclude_vas or ())

    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        text_sec = None
        writable_ranges: list[tuple[int, int]] = []
        readable_ranges: list[tuple[int, int]] = []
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

        if text_sec is None:
            raise ValueError(f"{pe_path} has no .text section")
        tstart = base + text_sec.VirtualAddress
        tdata = text_sec.get_data()
        tend = tstart + len(tdata)

    # Discover all direct `call rel32` (0xE8) targets inside `.text`
    targets: set[int] = set()
    for i in range(len(tdata) - 5):
        if tdata[i] == 0xE8:
            rel = struct.unpack_from("<i", tdata, i + 1)[0]
            dst = tstart + i + 5 + rel
            if tstart <= dst < tend:
                off = dst - tstart
                if tdata[off] not in (0xCC, 0x90, 0x00):
                    targets.add(dst)

    all_targets = sorted(targets)
    remaining: list[int] = []
    already_recovered = 0
    for va in all_targets:
        if va in ex_vas or any(lo <= va < hi for lo, hi in ex_ranges):
            already_recovered += 1
        else:
            remaining.append(va)

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    family_counts: Counter[str] = Counter()
    functions: list[dict[str, Any]] = []

    for va in remaining:
        extracted = _extract_function_insns(md, tdata, tstart, tend, va)
        if extracted is None:
            family_counts["other"] += 1
            continue
        insns, end_va = extracted
        addr_to_idx = {ins.address: i for i, ins in enumerate(insns)}
        ir = _exec_path(
            insns,
            addr_to_idx,
            0,
            _SymState(),
            tstart,
            tend,
            va,
            writable_ranges,
            readable_ranges,
            MAX_BRANCHES,
        )
        if ir is None:
            family_counts["other"] += 1
            continue
        # If the function mutates `this` (or needs a private `obj_mut` slice for `ptr_write`
        # through `this_field`), all `this_field` reads must fit within [0, MAX_MUT_OFFSET].
        _ptr_reads, _ptr_writes = _collect_ptr_accesses(ir)
        needs_priv_this = ir["mutates_this"] or any(o["kind"] == "this_field" for o, _ in _ptr_writes)
        if needs_priv_this:
            read_offs = _collect_this_read_offsets(ir)
            if any(off > MAX_MUT_OFFSET for off in read_offs):
                family_counts["other"] += 1
                continue
        fam = _classify_ir(ir)
        if fam is None:
            family_counts["other"] += 1
            continue

        # Reject functions whose globals are not 4-byte aligned (keeps u32 mapping clean)
        raw_bytes = tdata[va - tstart : end_va - tstart]
        func_sha = hashlib.sha256(raw_bytes).hexdigest()

        family_counts[fam] += 1
        functions.append(
            {
                "va": f"0x{va:08x}",
                "end": f"0x{end_va:08x}",
                "size": end_va - va,
                "sha256": func_sha,
                "family": fam,
                "ir": _ir_to_jsonable(ir),
            }
        )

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
) -> bytes:
    """Assemble x86-32 stub that logs (callee_va, ecx, arg0..arg_{argc-1}) and returns ret_val."""
    code = bytearray()
    # mov eax, dword ptr [CALL_LOG_IDX_VA]
    code += b"\xa1" + struct.pack("<I", CALL_LOG_IDX_VA)
    # mov edx, callee_va
    code += b"\xba" + struct.pack("<I", u32(callee_va))
    # mov dword ptr [eax*4 + CALL_LOG_VA], edx
    code += b"\x89\x14\x85" + struct.pack("<I", CALL_LOG_VA)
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
            elif op == "ptr_write":
                visit_val(st["base"])
                visit_val(st["origin"])
                visit_val(st["val"])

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
    if ir["kind"] == "leaf_end":
        return ir["ret_val"] is not None
    return _ir_has_deterministic_return(ir["taken"]) and _ir_has_deterministic_return(ir["fall"])


def _ir_mutated_offsets(ir: dict[str, Any]) -> list[int]:
    offs: set[int] = set()
    for st in _collect_stores(ir):
        if st["op"] == "store_this":
            offs.add(int(st["offset"]))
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
    rhs = _cpp_expr(st["rhs"], global_var_map=global_var_map)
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
    raise ValueError(f"unexpected tmp binop: {op!r}")


def _emit_cpp_steps(
    steps: list[dict[str, Any]],
    indent: str,
    *,
    global_var_map: dict[int, str],
    declared_rets: set[int],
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
            if disp == 0:
                addr_e = base_e
            elif disp > 0:
                addr_e = f"static_cast<std::uint32_t>({base_e} + 0x{disp:X}u)"
            else:
                addr_e = f"static_cast<std::uint32_t>({base_e} - 0x{-disp:X}u)"
            lines.append(f"{indent}const std::uint32_t tmp_{tid} = ops->read_u32({addr_e});")
            lines.append(f"{indent}(void)tmp_{tid};")
        elif op == "ptr_write":
            base_e = _cpp_expr(st["base"], global_var_map=global_var_map)
            disp = int(st["disp"])
            val_e = _cpp_expr(st["val"], global_var_map=global_var_map)
            if disp == 0:
                addr_e = base_e
            elif disp > 0:
                addr_e = f"static_cast<std::uint32_t>({base_e} + 0x{disp:X}u)"
            else:
                addr_e = f"static_cast<std::uint32_t>({base_e} - 0x{-disp:X}u)"
            lines.append(f"{indent}ops->write_u32({addr_e}, {val_e});")
        elif op == "call":
            cidx = int(st["call_idx"])
            ckind = st.get("call_kind", "direct")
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
                lines.append(f"{indent}const std::uint32_t call_ret_{cidx} = {call_str};")
                lines.append(f"{indent}(void)call_ret_{cidx};")
            else:
                lines.append(f"{indent}call_ret_{cidx} = {call_str};")
    return lines


def _emit_cpp_ir(
    ir: dict[str, Any],
    indent: str,
    *,
    has_ret: bool,
    global_var_map: dict[int, str],
    declared_rets: set[int],
) -> list[str]:
    lines: list[str] = []
    if ir["kind"] == "leaf_end":
        lines.extend(
            _emit_cpp_steps(
                ir["steps"], indent, global_var_map=global_var_map, declared_rets=declared_rets
            )
        )
        if has_ret:
            lines.append(f"{indent}return {_cpp_expr(ir['ret_val'], global_var_map=global_var_map)};")
        return lines

    lines.extend(
        _emit_cpp_steps(
            ir["prefix_steps"], indent, global_var_map=global_var_map, declared_rets=declared_rets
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
) -> dict[str, Any]:
    """Emit `<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, and `profile.json`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pascal = to_pascal_case(profile_name)
    obj_type = f"{pascal}Object"
    ops_type = f"{pascal}Ops"

    candidates = census["functions"]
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
    data_global_vas: set[int] = set()
    data_global_writes: set[int] = set()
    vtable_groups: list[dict[str, Any]] = []  # [{slot_sigs, vptr_offsets, member_offsets, ptr_offsets, read_words}]
    global_override_va: dict[int, int] = {}  # gva -> fixed synthetic VA (vptr / member / aux_ptr)
    callee_ret_va: dict[int, int] = {}  # direct/iat callee_va -> fixed synthetic VA
    vslot_ret_va: dict[tuple[int, int], int] = {}  # (gid, slot_off) -> fixed synthetic VA
    fn_vcall_meta: dict[int, dict[str, Any]] = {}  # selected_idx -> {gid, vptr_this_offs, member_this_offs, member_args, ptr_this_offs, ptr_args, aux_ptr_va}
    fn_priv_this_set: set[int] = set()  # selected_idx needing private obj_mut slice
    aux_mut_plans: list[tuple[int, list[int], bool, int | None]] = []  # (fidx, write_disps, has_xadd, vtable_va)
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
        if all_g & iat_callee_sigs.keys():
            continue
        if g_writes & global_override_va.keys():
            continue

        # Collect pointer dereference accesses (`ptr_read` / `ptr_write`)
        ptr_reads, ptr_writes = _collect_ptr_accesses(ir)
        has_ptr = bool(ptr_reads or ptr_writes)
        fn_ptr_this_offs: set[int] = set()
        fn_ptr_globals: set[int] = set()
        fn_ptr_args: set[int] = set()
        fn_ptr_ret_indices: set[int] = set()
        fn_ptr_write_disps: set[int] = set()
        fn_ptr_read_disps: set[int] = set()
        ptr_ok = True
        for origin, disp in ptr_reads:
            fn_ptr_read_disps.add(disp)
            okind, oa = origin["kind"], int(origin["a"])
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
                fn_ptr_write_disps.add(disp)
                okind, oa = origin["kind"], int(origin["a"])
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
                if iva in direct_callee_sigs or iva in new_direct or iva in data_global_vas or iva in all_g:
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
                # Writing offset +0 (vptr) on the same aux object used for a vcall would clobber synthetic vtable_va
                continue
            fn_member_this_offs -= ov_this
            fn_member_globals -= ov_glob
            fn_member_args -= ov_args
            fn_ret_vcall_indices -= ov_rets

        needs_aux_mut = has_ptr and (bool(ptr_writes) or overlap_vcall_ptr)
        aux_ptr_va: int | None = None
        if has_ptr:
            if needs_aux_mut:
                aux_ptr_va = AUX_MUT_BASE_VA + len(aux_mut_plans) * AUX_STRIDE + AUX_BASE_OFFSET
            else:
                aux_ptr_va = AUX_READ_PTR_VA

        needs_priv_this = bool(ir["mutates_this"]) or (needs_aux_mut and bool(fn_ptr_this_offs))
        if needs_priv_this:
            if any(off > MAX_MUT_OFFSET for off in _collect_this_read_offsets(ir)):
                continue

        needs_vgroup = has_vcall or (has_ptr and not needs_aux_mut and bool(fn_ptr_this_offs) and not needs_priv_this)
        chosen_gid: int | None = None
        new_global_ov: dict[int, int] = {}
        new_callee_ret: dict[int, int] = {}
        new_vslot_ret: dict[tuple[int, int], int] = {}

        if has_vcall or has_ptr:
            if fn_vptr_this_offs & (fn_member_this_offs | fn_ptr_this_offs):
                continue
            if fn_vptr_globals & (fn_member_globals | fn_ptr_globals):
                continue
            if (fn_vptr_globals | fn_member_globals | fn_ptr_globals) & (g_writes | data_global_writes):
                continue

            # Identify producing calls for any call_ret-based vcall_member or ptr_read/ptr_write
            vcall_ret_prods: list[dict[str, Any]] = []
            for ridx in fn_ret_vcall_indices:
                prods = [c for c in calls if int(c["call_idx"]) == ridx]
                if not prods:
                    ok = False
                    break
                vcall_ret_prods.extend(prods)
            ptr_ret_prods: list[dict[str, Any]] = []
            for ridx in fn_ptr_ret_indices:
                prods = [c for c in calls if int(c["call_idx"]) == ridx]
                if not prods:
                    ok = False
                    break
                ptr_ret_prods.extend(prods)
            if not ok:
                continue

            def try_group(gid: int | None, grp: dict[str, Any] | None) -> tuple[bool, dict[int, int], dict[int, int], dict[tuple[int, int], int]]:
                vt_va = (VTABLE_BASE_VA + gid * VTABLE_STRIDE) if gid is not None else 0
                mem_va = (MEMBER_OBJ_BASE_VA + gid * MEMBER_OBJ_STRIDE) if gid is not None else 0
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
                loc_cr: dict[int, int] = {}
                loc_vr: dict[tuple[int, int], int] = {}
                for prod, target_va in ([(p, mem_va) for p in vcall_ret_prods] + [(p, aux_ptr_va or 0) for p in ptr_ret_prods]):
                    pk = prod.get("call_kind", "direct")
                    if pk in ("direct", "iat"):
                        pva = int(prod["callee_va"])
                        if (pva in callee_ret_va and callee_ret_va[pva] != target_va) or (pva in loc_cr and loc_cr[pva] != target_va):
                            return (False, {}, {}, {})
                        loc_cr[pva] = target_va
                    else:
                        if gid is None:
                            return (False, {}, {}, {})
                        pslot = (gid, int(prod["slot_offset"]))
                        if (pslot in vslot_ret_va and vslot_ret_va[pslot] != target_va) or (pslot in loc_vr and loc_vr[pslot] != target_va):
                            return (False, {}, {}, {})
                        loc_vr[pslot] = target_va
                return (True, loc_gov, loc_cr, loc_vr)

            if needs_vgroup:
                for gid, grp in enumerate(vtable_groups):
                    g_ok, loc_gov, loc_cr, loc_vr = try_group(gid, grp)
                    if g_ok:
                        chosen_gid = gid
                        new_global_ov, new_callee_ret, new_vslot_ret = loc_gov, loc_cr, loc_vr
                        break
                if chosen_gid is None:
                    if len(vtable_groups) >= 200:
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
        data_global_vas.update(all_g)
        data_global_writes.update(g_writes)
        global_override_va.update(new_global_ov)
        callee_ret_va.update(new_callee_ret)
        vslot_ret_va.update(new_vslot_ret)

        if needs_priv_this:
            fn_priv_this_set.add(sel_idx)

        if has_ptr:
            if needs_aux_mut:
                fn_aux_mut_idx[sel_idx] = len(aux_mut_plans)
                vt_for_aux = (VTABLE_BASE_VA + chosen_gid * VTABLE_STRIDE) if (overlap_vcall_ptr and chosen_gid is not None) else None
                aux_mut_plans.append((sel_idx, sorted(fn_ptr_write_disps), bool(ir.get("has_xadd")), vt_for_aux))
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

        if has_vcall or has_ptr:
            fn_vcall_meta[sel_idx] = {
                "gid": chosen_gid,
                "vptr_this_offs": sorted(fn_vptr_this_offs),
                "member_this_offs": sorted(fn_member_this_offs),
                "member_args": sorted(fn_member_args),
                "ptr_this_offs": sorted(fn_ptr_this_offs),
                "ptr_args": sorted(fn_ptr_args),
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

    # Unified sorted (callee_va, ret_val) table for fixture_entry.cpp
    all_callee_rets: list[tuple[int, int]] = []
    for cva in sorted_direct_callees:
        all_callee_rets.append((cva, direct_callee_info[cva]["ret_val"]))
    for iva in sorted_iat_callees:
        all_callee_rets.append((iva, iat_callee_info[iva]["ret_val"]))
    for info in vcall_slot_info.values():
        all_callee_rets.append((info["tramp_va"], info["ret_val"]))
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
        for c in _collect_calls(fn["ir"]):
            max_log_words += 2 + len(c["args"])
    max_log_words = max(max_log_words, 1)
    if max_log_words * 4 > CALL_LOG_SIZE:
        raise ValueError(f"call_log overflow: need {max_log_words * 4} bytes, cap is {CALL_LOG_SIZE}")

    # Determine object word count (covers OBJ_READ_SIZE // 4)
    obj_words = OBJ_READ_SIZE // 4  # 1024 words = 0x1000 bytes
    mut_words = OBJ_MUT_STRIDE // 4  # 512 words = 0x800 bytes
    aux_words = AUX_STRIDE // 4  # 256 words = 0x400 bytes

    # 3 deterministic scenarios:
    #   Scenario 0: non-zero fields & globals, arg0 has bit 0 set (1) -> exercises non-null & delete paths
    #   Scenario 1: zero fields & globals, arg0 has bit 0 clear (0) -> exercises null-skip & no-delete paths
    #   Scenario 2: distinct non-zero fields & globals, odd args -> cross-checks data dependence
    num_scenarios = 3

    def scenario_arg_val(sc: int, fidx: int, aidx: int) -> int:
        if fidx in fn_vcall_meta:
            vm = fn_vcall_meta[fidx]
            if aidx in vm["ptr_args"] and vm["aux_ptr_va"] is not None:
                return u32(vm["aux_ptr_va"])
            if aidx in vm["member_args"] and vm["gid"] is not None:
                return u32(MEMBER_OBJ_BASE_VA + vm["gid"] * MEMBER_OBJ_STRIDE)
        if sc == 1:
            return u32(((fidx + 1) * 0x100 + (aidx + 1) * 0x10) & ~1)
        return u32((0x11000001 + sc * 0x03000000 + fidx * 0x101 + aidx * 0x17) | 1)

    def scenario_global_init(sc: int, gidx: int, gva: int) -> int:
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

    stubs: dict[str, dict[str, Any]] = {}
    for cva in sorted_direct_callees:
        info = direct_callee_info[cva]
        jmp_bytes = _build_jmp_rel32(cva, info["tramp_va"])
        tramp_bytes = _build_callee_trampoline(
            cva, info["ret_val"], info["argc"], info["stdcall_bytes"]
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
            iva, info["ret_val"], info["argc"], info["stdcall_bytes"]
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

    # Build per-scenario calls and memory writes
    # Collect which obj_read word offsets are actually read so memory_writes stays compact
    read_word_indices: set[int] = set()
    for fidx, fn in enumerate(selected):
        has_vg = fidx in fn_vcall_meta and fn_vcall_meta[fidx]["gid"] is not None
        if not has_vg and fidx not in fn_mut_idx:
            for off in _collect_this_read_offsets(fn["ir"]):
                read_word_indices.add((OBJ_READ_THIS_OFFSET + off) // 4)
    sorted_read_words = sorted(read_word_indices)
    sorted_aux_read_words = sorted((AUX_BASE_OFFSET + d) // 4 for d in aux_read_disps)

    scenarios: list[dict[str, Any]] = []
    for sc in range(num_scenarios):
        sc_globals: dict[str, int] = {"call_log_idx": 0}
        for gidx, gva in enumerate(sorted_globals):
            sc_globals[f"g_{gva:08x}"] = scenario_global_init(sc, gidx, gva)
        for iva in sorted_iat_callees:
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
        for am_idx, (fidx, _wdisps, has_xadd, vt_for_aux) in enumerate(aux_mut_plans):
            am_base = AUX_MUT_BASE_VA + am_idx * AUX_STRIDE
            pr, pw = _collect_ptr_accesses(selected[fidx]["ir"])
            acc_words = sorted({(AUX_BASE_OFFSET + d) // 4 for _, d in (pr + pw)})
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
    for am_idx, (_fidx, wdisps, _has_xadd, _vt_for_aux) in enumerate(aux_mut_plans):
        for disp in wdisps:
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": "aux_mut",
                    "offset": am_idx * AUX_STRIDE + AUX_BASE_OFFSET + disp,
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
        "        std::uint32_t arg7);",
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
        "        std::uint32_t arg7);",
        "    std::uint32_t(__cdecl* read_vptr)(std::uint32_t obj_va);",
        "    std::uint32_t(__cdecl* read_u32)(std::uint32_t va);",
        "    void(__cdecl* write_u32)(std::uint32_t va, std::uint32_t val);",
        "    std::uint32_t(__cdecl* stack_base_va)();",
        "};",
        "",
        'extern "C" {',
    ]

    cpp_lines: list[str] = [
        f'#include "{profile_name}.hpp"',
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
        + sum(len(wdisps) for _, wdisps, _, _ in aux_mut_plans)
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
    for am_idx, (_fidx, _wdisps, _has_xadd, vt_for_aux) in enumerate(aux_mut_plans):
        if vt_for_aux is not None:
            a_va = AUX_MUT_BASE_VA + am_idx * AUX_STRIDE + AUX_BASE_OFFSET
            member_obj_vptr_pairs.append((a_va, vt_for_aux))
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
            f"constexpr std::uint32_t kAuxMutCount = {len(aux_mut_plans)}u;",
            "",
            "struct FixtureState {",
            f"    {obj_type} obj_read;",
            f"    {obj_type} obj_vcall[{max(len(vtable_groups), 1)}u];",
            f"    std::uint32_t obj_mut[{max(len(mut_plans), 1)}u][{mut_words}u];",
            f"    std::uint32_t aux_read[{aux_words}u];",
            f"    std::uint32_t aux_mut[{max(len(aux_mut_plans), 1)}u][{aux_words}u];",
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
            f"    if (va >= 0x{AUX_READ_VA:08X}u && va < 0x{AUX_READ_VA + AUX_STRIDE:08X}u) {{",
            f"        return g_state.aux_read[(va - 0x{AUX_READ_VA:08X}u) / 4u];",
            "    }",
            f"    if (kAuxMutCount > 0u && va >= 0x{AUX_MUT_BASE_VA:08X}u && va < 0x{AUX_MUT_BASE_VA:08X}u + kAuxMutCount * 0x{AUX_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX_MUT_BASE_VA:08X}u;",
            f"        return g_state.aux_mut[rel / 0x{AUX_STRIDE:X}u][(rel % 0x{AUX_STRIDE:X}u) / 4u];",
            "    }",
            "    return fixture_read_vptr(va);",
            "}",
            "",
            "void __cdecl fixture_write_u32(std::uint32_t va, std::uint32_t val) {",
            f"    if (kAuxMutCount > 0u && va >= 0x{AUX_MUT_BASE_VA:08X}u && va < 0x{AUX_MUT_BASE_VA:08X}u + kAuxMutCount * 0x{AUX_STRIDE:X}u) {{",
            f"        const std::uint32_t rel = va - 0x{AUX_MUT_BASE_VA:08X}u;",
            f"        g_state.aux_mut[rel / 0x{AUX_STRIDE:X}u][(rel % 0x{AUX_STRIDE:X}u) / 4u] = val;",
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
            "    std::uint32_t arg7) {",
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
            "    std::uint32_t arg7) {",
            "    std::uint32_t tramp_va = 0u;",
            "    for (std::size_t i = 0u; i < kVcallSlotCount; ++i) {",
            "        if (kVcallSlots[i].vtable_va == vtable_va && kVcallSlots[i].slot_offset == slot_offset) {",
            "            tramp_va = kVcallSlots[i].tramp_va;",
            "            break;",
            "        }",
            "    }",
            "    return fixture_invoke_callee(",
            "        tramp_va, this_va, arg_count, arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7);",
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
            f"        for (std::uint32_t w = 0u; w < {obj_words}u; ++w) {{",
            "            g_state.obj_read.words[w] = 0x30010000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;",
            "        }",
            f"        for (std::uint32_t g = 0u; g < {len(sorted_globals)}u; ++g) {{",
            "            g_state.globals[g] = 0x30020000u + static_cast<std::uint32_t>(sc) * 0x1000u + g * 0x14u;",
            "        }",
            f"        for (std::uint32_t w = 0u; w < {aux_words}u; ++w) {{",
            "            g_state.aux_read[w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;",
            "        }",
            "    }",
        ]
    )
    # Initialize aux_mut slices
    if aux_mut_plans:
        fix_lines.append("    if (sc != 1) {")
        fix_lines.append(f"        for (std::uint32_t am = 0u; am < {len(aux_mut_plans)}u; ++am) {{")
        fix_lines.append(f"            for (std::uint32_t w = 0u; w < {aux_words}u; ++w) {{")
        fix_lines.append("                g_state.aux_mut[am][w] = 0x30810000u + static_cast<std::uint32_t>(sc) * 0x1000u + w * 4u;")
        fix_lines.append("            }")
        fix_lines.append("        }")
        fix_lines.append("    }")
        xadd_am_indices = [am_idx for am_idx, (_fidx, _wdisps, has_xadd, _vt) in enumerate(aux_mut_plans) if has_xadd]
        if xadd_am_indices:
            fix_lines.append("    if (sc == 1) {")
            for am_idx in xadd_am_indices:
                fix_lines.append(f"        for (std::uint32_t w = 0u; w < {aux_words}u; ++w) {{ g_state.aux_mut[{am_idx}u][w] = 1u; }}")
            fix_lines.append("    }")
        for am_idx, (_fidx, _wdisps, _has_xadd, vt_for_aux) in enumerate(aux_mut_plans):
            if vt_for_aux is not None:
                fix_lines.append(f"    g_state.aux_mut[{am_idx}u][{AUX_BASE_OFFSET // 4}u] = 0x{vt_for_aux:08X}u;")
    # Apply global pointer overrides (all scenarios)
    for gva, val in sorted(global_override_va.items()):
        if gva in global_idx_map:
            fix_lines.append(f"    g_state.globals[{global_idx_map[gva]}u] = 0x{val:08X}u;")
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
        call_args = [self_ptr_e, self_va_e]
        for a in range(meta["n_args"]):
            if a in ptr_args_set and vmeta is not None and vmeta["aux_ptr_va"] is not None:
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
    for am_idx, (_fidx, wdisps, _has_xadd, _vt) in enumerate(aux_mut_plans):
        for disp in wdisps:
            fix_lines.append(f"    g_record[out_idx++] = g_state.aux_mut[{am_idx}u][{(AUX_BASE_OFFSET + disp) // 4}u];")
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

    return {
        "out_dir": str(out_dir),
        "profile_name": profile_name,
        "offset": offset,
        "function_count": len(selected),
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
    args = parser.parse_args(argv)

    exclude_ranges = [parse_range(spec) for spec in args.exclude_range]
    exclude_vas: set[int] = set()
    for prof_path in args.exclude_profile:
        exclude_vas.update(load_profile_region_vas(prof_path))
    for prof_dir in args.exclude_profiles_dir:
        exclude_vas.update(load_profiles_dir_vas(prof_dir, skip_dir=args.emit_profile))

    census = scan_callgraph_functions(
        args.pe,
        exclude_ranges=exclude_ranges,
        exclude_vas=exclude_vas,
    )

    if args.census is not None:
        args.census.parent.mkdir(parents=True, exist_ok=True)
        args.census.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")

    print(
        f"Call-Graph Census ({census['image']}): "
        f"{census['total_candidates']} .text call rel32 targets, "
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
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']} "
            f"(offset={summary['offset']}, count={summary['function_count']}, "
            f"callees={summary['unique_callee_count']}): {summary['family_counts']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
