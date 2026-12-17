"""Whole-PE bulk non-initializer leaf & accessor function recovery engine.

Scans all direct `call rel32` (`0xE8`) targets inside a Win32 PE32/i386
executable's `.text` section, disassembles up to 16 instructions per candidate
with Capstone (`CS_ARCH_X86`, `CS_MODE_32`), classifies clean self-contained
leaf function shapes into exact machine-verified families, writes a
`win2win.leaf-function-census.v1` JSON report, and optionally auto-emits a
ready-to-verify `win2win.reconstruction-profile.v1` declarative profile
(`<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, `profile.json`) with
`--offset` and `--limit` sharding support.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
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

CENSUS_SCHEMA = "win2win.leaf-function-census.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

# Strict execution order for emitted profiles:
#   1. u8-returning families (AL-only writers) run FIRST while Unicorn EAX bits 8..31 are 0.
#   2. u16-returning family (AX-only writers) runs SECOND while Unicorn EAX bits 16..31 are 0.
#   3. Full 32-bit EAX writers, chained readers, and void/mutating families run AFTER.
#   4. Global mutators run AFTER all global readers.
AUTO_EMITTABLE_FAMILIES: tuple[str, ...] = (
    "return_bool_const",
    "return_this_field_u8",
    "return_global_u8",
    "return_this_bitfield_u8",
    "return_this_field_and_u8",
    "return_arg0_field_u8",
    "test_this_field_bool",
    "branch_cmp_return_u8",
    "return_zero",
    "return_this_field_u16",
    "return_arg0_field_u16",
    "return_const_i32",
    "return_this_field_u32",
    "return_this_field_and_u32",
    "return_this_field_add_imm",
    "return_this_field_diff",
    "return_this_field_diff_shr",
    "return_this_field_diff_div",
    "return_this_offset",
    "return_this_indexed_ptr",
    "return_arg0_field_u32",
    "return_arg_u32",
    "return_arg0_add_imm",
    "cmp_this_field_bool",
    "cmp_this_two_fields_bool",
    "return_pure_expr_u32",
    "branch_cmp_return_u32",
    "return_global_u32",
    "chain_this_ptr_field_u32",
    "chain_this_ptr_field_u8",
    "chain2_this_ptr_field_u32",
    "chain2_this_ptr_field_u8",
    "null_check_chain_u32",
    "eastl_deque_prev_ptr",
    "nop_ret",
    "set_this_field_u32",
    "set_this_field_f32",
    "set_this_field_u8",
    "set_this_field_u16",
    "set_this_field_const_u32",
    "set_this_field_const_u8",
    "bitop_this_field_const",
    "inc_dec_this_field_u32",
    "add_this_field_u32",
    "chain_this_ptr_set_u32",
    "chain_this_ptr_set_f32",
    "init_this_fields_ret_this",
    "init_this_fields_void",
    "init_arg0_fields",
    "init_arg1_fields",
    "eastl_fill_u32_loop",
    "eastl_copy_u32_loop",
    "eastl_copy_backward_u32_loop",
    "branch_guard_mutate_this",
    "branch_guard_mutate_arg0",
    "set_global_u32",
    "set_global_f32",
    "set_global_u8",
    "set_global_const_u32",
    "set_global_const_u8",
)

MUTATING_FAMILIES: frozenset[str] = frozenset(
    {
        "set_this_field_u32",
        "set_this_field_f32",
        "set_this_field_u8",
        "set_this_field_u16",
        "set_this_field_const_u32",
        "set_this_field_const_u8",
        "bitop_this_field_const",
        "inc_dec_this_field_u32",
        "add_this_field_u32",
        "chain_this_ptr_set_u32",
        "chain_this_ptr_set_f32",
        "init_this_fields_ret_this",
        "init_this_fields_void",
        "init_arg0_fields",
        "init_arg1_fields",
        "eastl_fill_u32_loop",
        "eastl_copy_u32_loop",
        "eastl_copy_backward_u32_loop",
        "branch_guard_mutate_this",
        "branch_guard_mutate_arg0",
    }
)

GLOBAL_READ_FAMILIES: frozenset[str] = frozenset(
    {
        "return_global_u32",
        "return_global_u8",
    }
)

GLOBAL_WRITE_FAMILIES: frozenset[str] = frozenset(
    {
        "set_global_u32",
        "set_global_f32",
        "set_global_u8",
        "set_global_const_u32",
        "set_global_const_u8",
    }
)

CHAIN_READ_FAMILIES: frozenset[str] = frozenset(
    {
        "chain_this_ptr_field_u32",
        "chain_this_ptr_field_u8",
    }
)

CHAIN2_READ_FAMILIES: frozenset[str] = frozenset(
    {
        "chain2_this_ptr_field_u32",
        "chain2_this_ptr_field_u8",
    }
)

REG32_GROUP: dict[int, str] = {
    X86_REG_EAX: "eax",
    X86_REG_AX: "eax",
    X86_REG_AL: "eax",
    X86_REG_ECX: "ecx",
    X86_REG_CX: "ecx",
    X86_REG_CL: "ecx",
    X86_REG_EDX: "edx",
    X86_REG_DX: "edx",
    X86_REG_DL: "edx",
    X86_REG_EBX: "ebx",
    X86_REG_BX: "ebx",
    X86_REG_BL: "ebx",
    X86_REG_ESI: "esi",
    X86_REG_EDI: "edi",
}

REG_SIZE: dict[int, int] = {
    X86_REG_EAX: 4,
    X86_REG_ECX: 4,
    X86_REG_EDX: 4,
    X86_REG_EBX: 4,
    X86_REG_ESI: 4,
    X86_REG_EDI: 4,
    X86_REG_AX: 2,
    X86_REG_CX: 2,
    X86_REG_DX: 2,
    X86_REG_BX: 2,
    X86_REG_AL: 1,
    X86_REG_CL: 1,
    X86_REG_DL: 1,
    X86_REG_BL: 1,
}

XMM_REG_NAMES: dict[int, str] = {
    X86_REG_XMM0: "xmm0",
    X86_REG_XMM1: "xmm1",
    X86_REG_XMM2: "xmm2",
    X86_REG_XMM3: "xmm3",
    X86_REG_XMM4: "xmm4",
    X86_REG_XMM5: "xmm5",
    X86_REG_XMM6: "xmm6",
    X86_REG_XMM7: "xmm7",
}

CALLEE_SAVED_REGS: frozenset[int] = frozenset({X86_REG_EBX, X86_REG_ESI, X86_REG_EDI})
CALLEE_SAVED_GROUPS: frozenset[str] = frozenset({"ebx", "esi", "edi"})

MAX_STACK_CLEANUP = 0x40
MAX_FIELD_OFFSET = 0x4000
THIS_BASE_VA = 0x30000000
CHAIN_HOST_BASE_VA = 0x30008000
CHAIN_HOST2_BASE_VA = 0x30010000
CHAIN_MUT_HOST_BASE_VA = 0x30018000
MUT_BASE_VA = 0x30020000
EMU_RESERVED_LO = 0x20000000
EMU_RESERVED_HI = 0x32000000
PADDING_FIRST_BYTES: frozenset[int] = frozenset({0xCC, 0x90, 0x00})


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def parse_range(spec: str) -> tuple[int, int]:
    if ":" not in spec:
        raise ValueError(f"expected LO:HI range, got {spec!r}")
    lo_s, hi_s = spec.split(":", 1)
    lo = parse_int(lo_s.strip())
    hi = parse_int(hi_s.strip())
    if lo >= hi:
        raise ValueError(f"invalid exclude range {spec!r}: lo ({lo:#x}) must be < hi ({hi:#x})")
    return lo, hi


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}"


def _pascal_case(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    if not parts:
        return "LeafBulk"
    out = "".join(p[0].upper() + p[1:] for p in parts)
    if out[0].isdigit():
        out = f"Leaf{out}"
    return out


def _is_reg(op: Any, reg_id: int | None = None) -> int | None:
    if op.type != X86_OP_REG:
        return None
    if reg_id is not None and op.reg != reg_id:
        return None
    return op.reg


def _is_imm(op: Any) -> int | None:
    if op.type != X86_OP_IMM:
        return None
    return op.imm & 0xFFFFFFFF


def _is_base_disp_mem(op: Any, base_reg: int, size: int | None = None) -> int | None:
    if op.type != X86_OP_MEM:
        return None
    if (
        op.mem.segment != X86_REG_INVALID
        or op.mem.base != base_reg
        or op.mem.index != X86_REG_INVALID
    ):
        return None
    if size is not None and op.size != size:
        return None
    return int(op.mem.disp)


def _is_abs_mem(op: Any, size: int | None = None) -> int | None:
    if op.type != X86_OP_MEM:
        return None
    if (
        op.mem.segment != X86_REG_INVALID
        or op.mem.base != X86_REG_INVALID
        or op.mem.index != X86_REG_INVALID
    ):
        return None
    if size is not None and op.size != size:
        return None
    return op.mem.disp & 0xFFFFFFFF


def _ret_imm(ins: Any) -> int | None:
    if ins.mnemonic not in ("ret", "retn"):
        return None
    if len(ins.operands) == 0:
        return 0
    if len(ins.operands) == 1:
        imm = _is_imm(ins.operands[0])
        if imm is not None and imm <= MAX_STACK_CLEANUP and (imm % 4) == 0:
            return imm
    return None


def _in_ranges(va: int, ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...]) -> bool:
    for lo, hi in ranges:
        if lo <= va < hi:
            return True
    return False


def _find_text_section(pe: pefile.PE) -> Any:
    for sec in pe.sections:
        if sec.Name.rstrip(b"\x00") == b".text":
            return sec
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            return sec
    raise ValueError("PE image has no .text or executable section")


def _non_exec_data_ranges(pe: pefile.PE) -> list[tuple[int, int]]:
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    ranges: list[tuple[int, int]] = []
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            continue
        size = max(int(sec.Misc_VirtualSize), int(sec.SizeOfRawData))
        if size <= 0:
            continue
        lo = base + int(sec.VirtualAddress)
        hi = lo + size
        ranges.append((lo, hi))
    return ranges


def _readonly_data_sections(pe: pefile.PE) -> list[tuple[int, int, bytes]]:
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    sections: list[tuple[int, int, bytes]] = []
    for sec in pe.sections:
        ch = int(sec.Characteristics)
        if (ch & 0x20000000) or (ch & 0x80000000):
            continue
        raw = sec.get_data()
        if not raw:
            continue
        lo = base + int(sec.VirtualAddress)
        sections.append((lo, lo + len(raw), raw))
    return sections


def _read_rdata_int(
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...],
    va: int | None,
    size: int,
) -> int | None:
    if va is None or (EMU_RESERVED_LO <= va < EMU_RESERVED_HI):
        return None
    for lo, hi, raw in rdata_secs:
        if lo <= va and va + size <= hi:
            off = va - lo
            return int.from_bytes(raw[off : off + size], "little")
    return None


def extract_text_call_targets(
    pe: pefile.PE,
    exclude_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
) -> tuple[dict[int, int], bytes, int, int]:
    """Scan `.text` for direct `call rel32` (`0xE8`) target VAs inside `.text`.

    Returns `(target_callsite_counts, text_bytes, text_va_base, text_valid_len)`.
    """
    text_sec = _find_text_section(pe)
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    text_rva = int(text_sec.VirtualAddress)
    text_va_base = base + text_rva
    text_bytes = text_sec.get_data()
    vsize = int(text_sec.Misc_VirtualSize)
    valid_len = min(len(text_bytes), vsize) if vsize > 0 else len(text_bytes)

    counts: dict[int, int] = {}
    pos = 0
    limit = valid_len - 5
    while pos <= limit:
        idx = text_bytes.find(b"\xe8", pos, limit + 1)
        if idx == -1:
            break
        pos = idx + 1
        rel32 = struct.unpack_from("<i", text_bytes, idx + 1)[0]
        dst = idx + 5 + rel32
        if 0 <= dst < valid_len and text_bytes[dst] not in PADDING_FIRST_BYTES:
            va = text_va_base + dst
            if not exclude_ranges or not _in_ranges(va, exclude_ranges):
                counts[va] = counts.get(va, 0) + 1

    return counts, text_bytes, text_va_base, valid_len


def _disasm_from_text(
    text_bytes: bytes,
    text_va_base: int,
    valid_len: int,
    md: Cs,
    va: int,
    max_bytes: int = 512,
    max_insns: int = 96,
) -> tuple[list[Any], int, bytes]:
    off = va - text_va_base
    if off < 0 or off >= valid_len:
        return [], va, b""
    chunk = text_bytes[off : min(valid_len, off + max_bytes)]
    if not chunk:
        return [], va, b""

    insns: list[Any] = []
    max_tgt = va
    branch_budget_ok = True
    for ins in md.disasm(chunk, va):
        insns.append(ins)
        m = ins.mnemonic
        if m == "call" or m == "loop" or m == "int3":
            branch_budget_ok = False
        elif m.startswith("j"):
            if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
                tgt = ins.operands[0].imm & 0xFFFFFFFF
                if ins.address < tgt < va + len(chunk):
                    if tgt > max_tgt:
                        max_tgt = tgt
                else:
                    branch_budget_ok = False
            else:
                branch_budget_ok = False
        if m in ("ret", "retn"):
            if not branch_budget_ok or (ins.address + ins.size) > max_tgt:
                break
        if len(insns) >= max_insns:
            break

    if not insns:
        return [], va, b""
    end_va = insns[-1].address + insns[-1].size
    return insns, end_va, chunk[: end_va - va]


def _valid_data_va(
    va: int | None,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...],
    align: int = 1,
) -> bool:
    return (
        va is not None
        and (va % align) == 0
        and not (EMU_RESERVED_LO <= va < EMU_RESERVED_HI)
        and (not data_ranges or _in_ranges(va, data_ranges))
    )


def _arg_slot_index(op: Any, base_reg: int, base_off: int, size: int) -> int | None:
    disp = _is_base_disp_mem(op, base_reg, size)
    if (
        disp is not None
        and disp >= base_off
        and ((disp - base_off) % 4) == 0
        and disp <= base_off + MAX_STACK_CLEANUP - 4
    ):
        return (disp - base_off) // 4
    return None


def _store_word_indices(stores: list[dict[str, Any]]) -> list[int]:
    return sorted({int(s["offset"]) // 4 for s in stores})


def _match_init_fields(
    body: list[Any],
    *,
    target_mode: str,
    arg_base_reg: int,
    arg_base_off: int,
    ret_imm: int,
    has_ebp_frame: bool = False,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...] = (),
) -> dict[str, Any] | None:
    """Abstractly interpret straight-line tiny constructors, copiers, and multi-field setters."""
    if not (1 <= len(body) <= 90):
        return None
    if target_mode == "this":
        target_tag = "this"
        target_arg_idx: int | None = None
    elif target_mode == "arg0":
        target_tag = "arg0_ptr"
        target_arg_idx = 0
    elif target_mode == "arg1":
        target_tag = "arg1_ptr"
        target_arg_idx = 1
    else:
        return None
    regs: dict[str, Any] = {
        "eax": None,
        "ecx": ("this", 0),
        "edx": None,
        "ebx": None,
        "esi": None,
        "edi": None,
        "xmm0": None,
        "xmm1": None,
        "xmm2": None,
        "xmm3": None,
        "xmm4": None,
        "xmm5": None,
        "xmm6": None,
        "xmm7": None,
    }
    fpu_stack: list[Any] = []
    saved_regs: list[int] = []
    scratch_pushes = 0
    esp_delta = 0
    stores: list[dict[str, Any]] = []
    max_arg_idx = -1
    ptr_args: set[int] = set()
    reads_this = False
    rdata_vas: set[int] = set()
    global_read_vas: list[int] = []
    global_read_set: set[int] = set()
    word_self_ptr: dict[int, bool] = {}

    def _can_write_gpr(reg_id: int) -> bool:
        g = REG32_GROUP.get(reg_id)
        if g is None:
            return False
        if g in CALLEE_SAVED_GROUPS:
            reg32 = {
                "ebx": X86_REG_EBX,
                "esi": X86_REG_ESI,
                "edi": X86_REG_EDI,
            }[g]
            return reg32 in saved_regs
        return True

    def _emit_val_store(off: int, sz: int, val: Any) -> bool:
        mask = (1 << (sz * 8)) - 1
        word_idx = off // 4
        kind = val[0]
        if kind == "const":
            stores.append({"offset": off, "size": sz, "kind": "const", "value": val[1] & mask})
            word_self_ptr[word_idx] = False
            return True
        if kind == "const8" and sz == 1:
            stores.append({"offset": off, "size": 1, "kind": "const", "value": val[1] & 0xFF})
            word_self_ptr[word_idx] = False
            return True
        if kind == "arg" and val[2] == sz:
            if val[1] in ptr_args:
                return False
            stores.append({"offset": off, "size": sz, "kind": "arg", "arg_index": val[1]})
            word_self_ptr[word_idx] = False
            return True
        if kind == "ptr_arg_field" and val[3] == sz:
            stores.append(
                {
                    "offset": off,
                    "size": sz,
                    "kind": "ptr_arg_field",
                    "arg_index": val[1],
                    "src_offset": val[2],
                }
            )
            word_self_ptr[word_idx] = False
            return True
        if kind == "this_field" and val[2] == sz:
            stores.append({"offset": off, "size": sz, "kind": "this_field", "src_offset": val[1]})
            word_self_ptr[word_idx] = False
            return True
        if kind == "global_u32" and sz == 4:
            stores.append({"offset": off, "size": 4, "kind": "global_u32", "global_va": hex32(val[1])})
            word_self_ptr[word_idx] = False
            return True
        if kind == target_tag and sz == 4:
            stores.append({"offset": off, "size": 4, "kind": "self_ptr", "ptr_offset": val[1]})
            word_self_ptr[word_idx] = True
            return True
        return False

    def _resolve_mem_read(op: Any, sz: int) -> Any:
        nonlocal max_arg_idx, reads_this
        aidx = _arg_slot_index(op, arg_base_reg, arg_base_off + esp_delta, sz)
        if aidx is not None:
            max_arg_idx = max(max_arg_idx, aidx)
            if target_arg_idx is not None and aidx == target_arg_idx:
                return (target_tag, 0) if sz == 4 else None
            return ("arg", aidx, sz)
        ava = _is_abs_mem(op, sz)
        if ava is not None:
            rv = _read_rdata_int(rdata_secs, ava, sz)
            if rv is not None:
                for b in range(0, sz, 4):
                    rdata_vas.add((ava + b) & ~3)
                return ("const", rv) if sz == 4 else ("const8", rv) if sz == 1 else ("const", rv)
            if sz == 4 and _valid_data_va(ava, data_ranges, align=4):
                if ava not in global_read_set:
                    global_read_set.add(ava)
                    global_read_vas.append(ava)
                return ("global_u32", ava)
            return None
        if (
            op.type == X86_OP_MEM
            and op.size == sz
            and op.mem.index == X86_REG_INVALID
            and op.mem.segment == X86_REG_INVALID
            and op.mem.base in REG32_GROUP
        ):
            bv = regs[REG32_GROUP[op.mem.base]]
            if bv is None:
                return None
            disp = int(op.mem.disp)
            if bv[0] == "arg" and bv[2] == 4:
                if 0 <= disp <= MAX_FIELD_OFFSET and (disp % sz) == 0:
                    ptr_args.add(bv[1])
                    return ("ptr_arg_field", bv[1], disp, sz)
            if bv[0] == "this":
                off = bv[1] + disp
                if 0 <= off <= MAX_FIELD_OFFSET and (off % sz) == 0:
                    reads_this = True
                    return ("this_field", off, sz)
        return None

    for ins in body:
        m = ins.mnemonic
        ops = ins.operands

        if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG:
            if ops[0].reg in CALLEE_SAVED_REGS:
                if ops[0].reg in saved_regs:
                    return None
                saved_regs.append(ops[0].reg)
                if not has_ebp_frame:
                    esp_delta += 4
                continue
            if ops[0].reg == X86_REG_ECX and not has_ebp_frame and scratch_pushes == 0:
                scratch_pushes = 1
                esp_delta += 4
                continue
            return None
        if m == "pop" and len(ops) == 1 and ops[0].type == X86_OP_REG:
            if saved_regs and ops[0].reg == saved_regs[-1]:
                saved_regs.pop()
                if not has_ebp_frame:
                    esp_delta -= 4
                continue
            if ops[0].reg == X86_REG_ECX and not has_ebp_frame and scratch_pushes == 1:
                scratch_pushes = 0
                esp_delta -= 4
                continue
            return None

        if m == "fldz" and len(ops) == 0:
            if len(fpu_stack) >= 8:
                return None
            fpu_stack.append(("const", 0))
            continue
        if m == "fld1" and len(ops) == 0:
            if len(fpu_stack) >= 8:
                return None
            fpu_stack.append(("const", 0x3F800000))
            continue
        if m == "fld" and len(ops) == 1:
            if len(fpu_stack) >= 8:
                return None
            val = _resolve_mem_read(ops[0], 4)
            if val is None or val[0] == "arg0_ptr":
                return None
            fpu_stack.append(val)
            continue
        if m == "fstp" and len(ops) == 1:
            if not fpu_stack:
                return None
            val = fpu_stack.pop()
            op0 = ops[0]
            if (
                op0.type == X86_OP_MEM
                and op0.size == 4
                and op0.mem.index == X86_REG_INVALID
                and op0.mem.segment == X86_REG_INVALID
                and op0.mem.base in REG32_GROUP
            ):
                bv = regs[REG32_GROUP[op0.mem.base]]
                if bv is not None and bv[0] == target_tag:
                    off = bv[1] + int(op0.mem.disp)
                    if 0 <= off <= MAX_FIELD_OFFSET and (off % 4) == 0 and _emit_val_store(off, 4, val):
                        continue
            return None

        if m == "rep movsd" and len(ops) == 0:
            cnt = regs["ecx"]
            src = regs["esi"]
            dst = regs["edi"]
            if (
                cnt is not None
                and cnt[0] == "const"
                and 1 <= cnt[1] <= 32
                and dst is not None
                and dst[0] == target_tag
                and src is not None
                and src[0] in ("arg", "this", "ptr_arg_base")
            ):
                n = cnt[1]
                dst_base = dst[1]
                if src[0] == "arg" and src[2] == 4:
                    ptr_args.add(src[1])
                    for k in range(n):
                        doff = dst_base + k * 4
                        soff = k * 4
                        if doff > MAX_FIELD_OFFSET or soff > MAX_FIELD_OFFSET:
                            return None
                        if not _emit_val_store(doff, 4, ("ptr_arg_field", src[1], soff, 4)):
                            return None
                elif src[0] == "ptr_arg_base":
                    ptr_args.add(src[1])
                    for k in range(n):
                        doff = dst_base + k * 4
                        soff = src[2] + k * 4
                        if doff > MAX_FIELD_OFFSET or soff > MAX_FIELD_OFFSET:
                            return None
                        if not _emit_val_store(doff, 4, ("ptr_arg_field", src[1], soff, 4)):
                            return None
                elif src[0] == "this":
                    reads_this = True
                    for k in range(n):
                        doff = dst_base + k * 4
                        soff = src[1] + k * 4
                        if doff > MAX_FIELD_OFFSET or soff > MAX_FIELD_OFFSET:
                            return None
                        if not _emit_val_store(doff, 4, ("this_field", soff, 4)):
                            return None
                regs["ecx"] = ("const", 0)
                regs["edi"] = (target_tag, dst_base + n * 4)
                regs["esi"] = None
                continue
            return None

        if m == "rep stosd" and len(ops) == 0:
            cnt = regs["ecx"]
            val = regs["eax"]
            dst = regs["edi"]
            if (
                cnt is not None
                and cnt[0] == "const"
                and 1 <= cnt[1] <= 32
                and dst is not None
                and dst[0] == target_tag
                and val is not None
                and val[0] == "const"
            ):
                n = cnt[1]
                dst_base = dst[1]
                for k in range(n):
                    doff = dst_base + k * 4
                    if doff > MAX_FIELD_OFFSET:
                        return None
                    if not _emit_val_store(doff, 4, val):
                        return None
                regs["ecx"] = ("const", 0)
                regs["edi"] = (target_tag, dst_base + n * 4)
                continue
            return None

        if m in ("inc", "dec") and len(ops) == 1:
            op0 = ops[0]
            if (
                op0.type == X86_OP_MEM
                and op0.size == 4
                and op0.mem.index == X86_REG_INVALID
                and op0.mem.segment == X86_REG_INVALID
                and op0.mem.base in REG32_GROUP
            ):
                bv = regs[REG32_GROUP[op0.mem.base]]
                if bv is not None and bv[0] == target_tag:
                    off = bv[1] + int(op0.mem.disp)
                    if 0 <= off <= MAX_FIELD_OFFSET and (off % 4) == 0:
                        delta = 1 if m == "inc" else 0xFFFFFFFF
                        stores.append({"offset": off, "size": 4, "kind": "add_const", "value": delta})
                        word_self_ptr[off // 4] = False
                        continue
            return None

        if len(ops) != 2:
            return None
        op0, op1 = ops

        if m in ("xor", "xorps", "pxor"):
            if op0.type == X86_OP_REG and op1.type == X86_OP_REG and op0.reg == op1.reg:
                if op0.reg in REG32_GROUP and _can_write_gpr(op0.reg):
                    g = REG32_GROUP[op0.reg]
                    sz = REG_SIZE[op0.reg]
                    if sz == 4:
                        regs[g] = ("const", 0)
                        continue
                    if sz == 1:
                        regs[g] = ("const8", 0)
                        continue
                if op0.reg in XMM_REG_NAMES:
                    regs[XMM_REG_NAMES[op0.reg]] = ("xmm_zero",)
                    continue
            return None

        if m == "lea":
            if (
                op0.type == X86_OP_REG
                and op0.reg in REG32_GROUP
                and REG_SIZE[op0.reg] == 4
                and _can_write_gpr(op0.reg)
                and op1.type == X86_OP_MEM
                and op1.mem.index == X86_REG_INVALID
                and op1.mem.segment == X86_REG_INVALID
                and op1.mem.base in REG32_GROUP
            ):
                bv = regs[REG32_GROUP[op1.mem.base]]
                disp = int(op1.mem.disp)
                if bv is not None and bv[0] in ("this", "arg0_ptr"):
                    off = bv[1] + disp
                    if 0 <= off <= MAX_FIELD_OFFSET:
                        regs[REG32_GROUP[op0.reg]] = (bv[0], off)
                        continue
                if bv is not None and bv[0] == "arg" and bv[2] == 4 and 0 <= disp <= MAX_FIELD_OFFSET:
                    ptr_args.add(bv[1])
                    regs[REG32_GROUP[op0.reg]] = ("ptr_arg_base", bv[1], disp)
                    continue
            return None

        if m in ("and", "or", "add", "sub"):
            if (
                op0.type == X86_OP_MEM
                and op0.mem.index == X86_REG_INVALID
                and op0.mem.segment == X86_REG_INVALID
                and op0.mem.base in REG32_GROUP
                and op1.type == X86_OP_IMM
            ):
                bv = regs[REG32_GROUP[op0.mem.base]]
                if bv is not None and bv[0] == target_tag:
                    off = bv[1] + int(op0.mem.disp)
                    sz = op0.size
                    if 0 <= off <= MAX_FIELD_OFFSET and sz in (1, 2, 4) and (off % sz) == 0:
                        mask = (1 << (sz * 8)) - 1
                        imm = op1.imm & mask
                        if m == "sub":
                            imm = (-imm) & mask
                            kind = "add_const"
                        elif m == "add":
                            kind = "add_const"
                        elif m == "and":
                            kind = "and_const"
                        else:
                            kind = "or_const"
                        if kind == "add_const" and sz != 4:
                            return None
                        stores.append({"offset": off, "size": sz, "kind": kind, "value": imm})
                        word_self_ptr[off // 4] = False
                        continue
            return None

        if m in ("movaps", "movups", "movdqa", "movdqu"):
            if op0.type == X86_OP_REG and op0.reg in XMM_REG_NAMES:
                xm = XMM_REG_NAMES[op0.reg]
                if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                    sv = regs[XMM_REG_NAMES[op1.reg]]
                    if sv is None:
                        return None
                    regs[xm] = sv
                    continue
                if (
                    op1.type == X86_OP_MEM
                    and op1.mem.index == X86_REG_INVALID
                    and op1.mem.segment == X86_REG_INVALID
                    and op1.mem.base in REG32_GROUP
                ):
                    bv = regs[REG32_GROUP[op1.mem.base]]
                    disp = int(op1.mem.disp)
                    if bv is not None and bv[0] == "arg" and bv[2] == 4 and 0 <= disp <= MAX_FIELD_OFFSET - 12 and (disp % 4) == 0:
                        ptr_args.add(bv[1])
                        regs[xm] = ("xmm_ptr_arg", bv[1], disp)
                        continue
                    if bv is not None and bv[0] == "this":
                        off = bv[1] + disp
                        if 0 <= off <= MAX_FIELD_OFFSET - 12 and (off % 4) == 0:
                            reads_this = True
                            regs[xm] = ("xmm_this", off)
                            continue
                return None
            if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                sv = regs[XMM_REG_NAMES[op1.reg]]
                if (
                    sv is not None
                    and op0.type == X86_OP_MEM
                    and op0.mem.index == X86_REG_INVALID
                    and op0.mem.segment == X86_REG_INVALID
                    and op0.mem.base in REG32_GROUP
                ):
                    bv = regs[REG32_GROUP[op0.mem.base]]
                    if bv is not None and bv[0] == target_tag:
                        off = bv[1] + int(op0.mem.disp)
                        if 0 <= off <= MAX_FIELD_OFFSET - 12 and (off % 4) == 0:
                            ok = True
                            for k in range(4):
                                if sv[0] == "xmm_zero":
                                    ok = ok and _emit_val_store(off + k * 4, 4, ("const", 0))
                                elif sv[0] == "xmm_ptr_arg":
                                    ok = ok and _emit_val_store(off + k * 4, 4, ("ptr_arg_field", sv[1], sv[2] + k * 4, 4))
                                elif sv[0] == "xmm_this":
                                    ok = ok and _emit_val_store(off + k * 4, 4, ("this_field", sv[1] + k * 4, 4))
                                else:
                                    ok = False
                            if ok:
                                continue
            return None

        if m == "movss":
            if op0.type == X86_OP_REG and op0.reg in XMM_REG_NAMES:
                xm = XMM_REG_NAMES[op0.reg]
                if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                    sv = regs[XMM_REG_NAMES[op1.reg]]
                    if sv is None:
                        return None
                    regs[xm] = ("const", 0) if sv[0] == "xmm_zero" else sv
                    continue
                val = _resolve_mem_read(op1, 4)
                if val is not None and val[0] != "arg0_ptr":
                    regs[xm] = val
                    continue
                return None
            if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                sv = regs[XMM_REG_NAMES[op1.reg]]
                if (
                    sv is not None
                    and op0.type == X86_OP_MEM
                    and op0.size == 4
                    and op0.mem.index == X86_REG_INVALID
                    and op0.mem.segment == X86_REG_INVALID
                    and op0.mem.base in REG32_GROUP
                ):
                    bv = regs[REG32_GROUP[op0.mem.base]]
                    if bv is not None and bv[0] == target_tag:
                        off = bv[1] + int(op0.mem.disp)
                        val = ("const", 0) if sv[0] == "xmm_zero" else sv
                        if 0 <= off <= MAX_FIELD_OFFSET and (off % 4) == 0 and _emit_val_store(off, 4, val):
                            continue
            return None

        if m == "movzx":
            if (
                op0.type == X86_OP_REG
                and op0.reg in REG32_GROUP
                and REG_SIZE[op0.reg] == 4
                and _can_write_gpr(op0.reg)
                and op1.size in (1, 2)
            ):
                val = _resolve_mem_read(op1, op1.size)
                if val is not None:
                    regs[REG32_GROUP[op0.reg]] = val
                    continue
            return None

        if m == "mov":
            # Ignore dead writes to the local scratch slot allocated by `push ecx`.
            if (
                scratch_pushes == 1
                and _is_base_disp_mem(op0, X86_REG_ESP, 4) == 0
                and op1.type == X86_OP_IMM
            ):
                continue

            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and _can_write_gpr(op0.reg):
                g0 = REG32_GROUP[op0.reg]
                sz0 = REG_SIZE[op0.reg]
                if (
                    op1.type == X86_OP_REG
                    and op1.reg in REG32_GROUP
                    and REG_SIZE[op1.reg] == sz0
                ):
                    src_val = regs[REG32_GROUP[op1.reg]]
                    if src_val is None:
                        return None
                    regs[g0] = src_val
                    continue
                if op1.type == X86_OP_IMM:
                    if sz0 == 4:
                        regs[g0] = ("const", op1.imm & 0xFFFFFFFF)
                        continue
                    if sz0 == 2:
                        regs[g0] = ("const", op1.imm & 0xFFFF)
                        continue
                    if sz0 == 1:
                        regs[g0] = ("const8", op1.imm & 0xFF)
                        continue
                val = _resolve_mem_read(op1, sz0)
                if val is not None:
                    regs[g0] = val
                    continue
                return None

            if (
                op0.type == X86_OP_MEM
                and op0.mem.index == X86_REG_INVALID
                and op0.mem.segment == X86_REG_INVALID
                and op0.mem.base in REG32_GROUP
            ):
                bv = regs[REG32_GROUP[op0.mem.base]]
                if bv is None or bv[0] != target_tag:
                    return None
                off = bv[1] + int(op0.mem.disp)
                sz = op0.size
                if not (0 <= off <= MAX_FIELD_OFFSET and sz in (1, 2, 4) and (off % sz) == 0):
                    return None
                mask = (1 << (sz * 8)) - 1
                if op1.type == X86_OP_IMM:
                    if _emit_val_store(off, sz, ("const", op1.imm & mask)):
                        continue
                if (
                    op1.type == X86_OP_REG
                    and op1.reg in REG32_GROUP
                    and REG_SIZE[op1.reg] == sz
                ):
                    src = regs[REG32_GROUP[op1.reg]]
                    if src is not None and _emit_val_store(off, sz, src):
                        continue
                return None
            return None

        return None

    if saved_regs or scratch_pushes or fpu_stack or not stores:
        return None

    # Ensure no argument is used as BOTH a pointer and a scalar.
    scalar_args = {int(s["arg_index"]) for s in stores if s["kind"] == "arg"}
    if ptr_args & scalar_args:
        return None
    if target_arg_idx is not None and target_arg_idx in ptr_args:
        return None

    self_ptr_words = sorted(w for w, is_sp in word_self_ptr.items() if is_sp)
    extra: dict[str, Any] = {}
    if ptr_args:
        extra["ptr_args"] = sorted(ptr_args)
    if rdata_vas:
        extra["rdata_vas"] = [hex32(v) for v in sorted(rdata_vas)]
    if global_read_vas:
        extra["global_read_vas"] = [hex32(v) for v in global_read_vas]
    if self_ptr_words:
        extra["self_ptr_words"] = self_ptr_words

    if target_mode == "arg0":
        if reads_this:
            extra["reads_this"] = True
        return {
            "family": "init_arg0_fields",
            "stores": stores,
            "arg_count": max(ret_imm // 4, max_arg_idx + 1, 1),
            "stack_cleanup": ret_imm,
            **extra,
        }
    if target_mode == "arg1":
        if reads_this:
            extra["reads_this"] = True
        return {
            "family": "init_arg1_fields",
            "stores": stores,
            "arg_count": max(ret_imm // 4, max_arg_idx + 1, 2),
            "stack_cleanup": ret_imm,
            **extra,
        }
    fam = (
        "init_this_fields_ret_this"
        if regs["eax"] == ("this", 0)
        else "init_this_fields_void"
    )
    return {
        "family": fam,
        "stores": stores,
        "arg_count": max(ret_imm // 4, max_arg_idx + 1),
        "stack_cleanup": ret_imm,
        **extra,
    }


def _match_pure_expr(
    body: list[Any],
    *,
    arg_base_reg: int,
    arg_base_off: int,
    ret_imm: int,
    has_ebp_frame: bool,
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...],
) -> dict[str, Any] | None:
    """Symbolically lift a pure read-only straight-line integer expression returning EAX."""
    if not (2 <= len(body) <= 36):
        return None
    regs: dict[str, Any] = {
        "eax": None,
        "ecx": ("this_ptr", 0),
        "edx": None,
        "ebx": None,
        "esi": None,
        "edi": None,
    }
    saved_regs: list[int] = []
    esp_delta = 0
    ops_out: list[dict[str, Any]] = []
    next_tmp = 0
    max_arg_idx = -1
    ptr_args: set[int] = set()
    scalar_args: set[int] = set()
    rdata_vas: set[int] = set()
    max_this_off = 0
    max_ptr_arg_off = 0
    flags_cmp: tuple[str, Any, Any] | None = None  # ("cmp"|"test", lhs_var, rhs_var)

    def _new_tmp() -> str:
        nonlocal next_tmp
        t = f"t{next_tmp}"
        next_tmp += 1
        return t

    def _can_write_gpr(reg_id: int) -> bool:
        g = REG32_GROUP.get(reg_id)
        if g is None:
            return False
        if g in CALLEE_SAVED_GROUPS:
            reg32 = {"ebx": X86_REG_EBX, "esi": X86_REG_ESI, "edi": X86_REG_EDI}[g]
            return reg32 in saved_regs
        return True

    def _as_u32_var(val: Any) -> str | None:
        if val is None:
            return None
        if val[0] == "var":
            return val[1]
        if val[0] == "const":
            t = _new_tmp()
            ops_out.append({"dst": t, "op": "const", "val": val[1] & 0xFFFFFFFF})
            return t
        if val[0] == "arg":
            scalar_args.add(val[1])
            t = _new_tmp()
            ops_out.append({"dst": t, "op": "arg", "index": val[1]})
            return t
        return None

    def _read_op(op: Any, sz: int, signed: bool = False) -> Any:
        nonlocal max_arg_idx, max_this_off, max_ptr_arg_off
        if op.type == X86_OP_IMM:
            imm = op.imm
            if signed and sz == 1:
                imm = (imm & 0xFF) - 0x100 if (imm & 0x80) else (imm & 0xFF)
            elif signed and sz == 2:
                imm = (imm & 0xFFFF) - 0x10000 if (imm & 0x8000) else (imm & 0xFFFF)
            return ("const", imm & 0xFFFFFFFF)
        if op.type == X86_OP_REG and op.reg in REG32_GROUP and REG_SIZE[op.reg] == sz:
            v = regs[REG32_GROUP[op.reg]]
            if v is None:
                return None
            if sz == 4:
                return v
            u = _as_u32_var(v)
            if u is None:
                return None
            t = _new_tmp()
            ops_out.append({"dst": t, "op": "sext" if signed else "zext", "a": u, "bits": sz * 8})
            return ("var", t)
        if op.type == X86_OP_MEM and op.size == sz:
            aidx = _arg_slot_index(op, arg_base_reg, arg_base_off + esp_delta, sz)
            if aidx is not None:
                max_arg_idx = max(max_arg_idx, aidx)
                if sz == 4:
                    return ("arg", aidx)
                scalar_args.add(aidx)
                t = _new_tmp()
                ops_out.append({"dst": t, "op": "arg_ext", "index": aidx, "bits": sz * 8, "signed": signed})
                return ("var", t)
            ava = _is_abs_mem(op, sz)
            if ava is not None:
                rv = _read_rdata_int(rdata_secs, ava, sz)
                if rv is not None:
                    rdata_vas.add(ava & ~3)
                    if signed and sz == 1 and (rv & 0x80):
                        rv = (rv - 0x100) & 0xFFFFFFFF
                    elif signed and sz == 2 and (rv & 0x8000):
                        rv = (rv - 0x10000) & 0xFFFFFFFF
                    return ("const", rv & 0xFFFFFFFF)
                return None
            if op.mem.index == X86_REG_INVALID and op.mem.segment == X86_REG_INVALID and op.mem.base in REG32_GROUP:
                bv = regs[REG32_GROUP[op.mem.base]]
                disp = int(op.mem.disp)
                if bv is not None and bv[0] == "this_ptr":
                    off = bv[1] + disp
                    if 0 <= off <= MAX_FIELD_OFFSET and (off % sz) == 0:
                        max_this_off = max(max_this_off, off + sz)
                        t = _new_tmp()
                        ops_out.append({"dst": t, "op": "load_this", "offset": off, "size": sz, "signed": signed})
                        return ("var", t)
                if bv is not None and bv[0] == "arg":
                    if 0 <= disp <= MAX_FIELD_OFFSET and (disp % sz) == 0:
                        ptr_args.add(bv[1])
                        max_ptr_arg_off = max(max_ptr_arg_off, disp + sz)
                        t = _new_tmp()
                        ops_out.append({"dst": t, "op": "load_ptr_arg", "index": bv[1], "offset": disp, "size": sz, "signed": signed})
                        return ("var", t)
        return None

    for ins in body:
        m = ins.mnemonic
        ops = ins.operands

        if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in CALLEE_SAVED_REGS:
            if ops[0].reg in saved_regs:
                return None
            saved_regs.append(ops[0].reg)
            if not has_ebp_frame:
                esp_delta += 4
            continue
        if m == "pop" and len(ops) == 1 and ops[0].type == X86_OP_REG and saved_regs and ops[0].reg == saved_regs[-1]:
            saved_regs.pop()
            if not has_ebp_frame:
                esp_delta -= 4
            continue

        if m == "cdq" and len(ops) == 0:
            av = _as_u32_var(regs["eax"])
            if av is None:
                return None
            t = _new_tmp()
            ops_out.append({"dst": t, "op": "cdq", "a": av})
            regs["edx"] = ("var", t)
            continue

        if m in ("neg", "not") and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in REG32_GROUP and REG_SIZE[ops[0].reg] == 4 and _can_write_gpr(ops[0].reg):
            g = REG32_GROUP[ops[0].reg]
            av = _as_u32_var(regs[g])
            if av is None:
                return None
            t = _new_tmp()
            ops_out.append({"dst": t, "op": m, "a": av})
            regs[g] = ("var", t)
            flags_cmp = None
            continue

        if m == "imul" and len(ops) == 1:
            av = _as_u32_var(regs["eax"])
            bv = _read_op(ops[0], 4)
            bv_var = _as_u32_var(bv)
            if av is None or bv_var is None:
                return None
            t_lo = _new_tmp()
            t_hi = _new_tmp()
            ops_out.append({"dst_lo": t_lo, "dst_hi": t_hi, "op": "imul64", "a": av, "b": bv_var})
            regs["eax"] = ("var", t_lo)
            regs["edx"] = ("var", t_hi)
            flags_cmp = None
            continue

        if m in ("sete", "setne", "setg", "setge", "setl", "setle", "seta", "setae", "setb", "setbe") and len(ops) == 1:
            if flags_cmp is None or ops[0].type != X86_OP_REG or ops[0].reg not in REG32_GROUP or REG_SIZE[ops[0].reg] != 1 or not _can_write_gpr(ops[0].reg):
                return None
            g = REG32_GROUP[ops[0].reg]
            prev = regs[g]
            prev_var = _as_u32_var(prev)
            if prev_var is None:
                return None
            t_cond = _new_tmp()
            ops_out.append({"dst": t_cond, "op": f"set_{m[3:]}", "cmp_kind": flags_cmp[0], "a": flags_cmp[1], "b": flags_cmp[2]})
            t_merge = _new_tmp()
            ops_out.append({"dst": t_merge, "op": "merge_low8", "hi": prev_var, "lo": t_cond})
            regs[g] = ("var", t_merge)
            continue

        if m == "imul" and len(ops) == 3:
            op0, op1, op2 = ops
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and REG_SIZE[op0.reg] == 4 and _can_write_gpr(op0.reg):
                v1 = _as_u32_var(_read_op(op1, 4))
                v2 = _as_u32_var(_read_op(op2, 4))
                if v1 is not None and v2 is not None:
                    t = _new_tmp()
                    ops_out.append({"dst": t, "op": "mul", "a": v1, "b": v2})
                    regs[REG32_GROUP[op0.reg]] = ("var", t)
                    flags_cmp = None
                    continue
            return None

        if len(ops) != 2:
            return None
        op0, op1 = ops

        if m == "mov":
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and _can_write_gpr(op0.reg):
                g0 = REG32_GROUP[op0.reg]
                sz0 = REG_SIZE[op0.reg]
                val = _read_op(op1, sz0)
                if val is None:
                    return None
                if sz0 == 4:
                    regs[g0] = val
                    continue
                if sz0 == 1:
                    prev_var = _as_u32_var(regs[g0])
                    lo_var = _as_u32_var(val)
                    if prev_var is None or lo_var is None:
                        return None
                    t = _new_tmp()
                    ops_out.append({"dst": t, "op": "merge_low8", "hi": prev_var, "lo": lo_var})
                    regs[g0] = ("var", t)
                    continue
            return None

        if m in ("movzx", "movsx"):
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and REG_SIZE[op0.reg] == 4 and _can_write_gpr(op0.reg):
                src_sz = op1.size
                if src_sz in (1, 2):
                    val = _read_op(op1, src_sz, signed=(m == "movsx"))
                    if val is not None:
                        regs[REG32_GROUP[op0.reg]] = val
                        continue
            return None

        if m == "lea":
            if (
                op0.type == X86_OP_REG
                and op0.reg in REG32_GROUP
                and REG_SIZE[op0.reg] == 4
                and _can_write_gpr(op0.reg)
                and op1.type == X86_OP_MEM
                and op1.mem.segment == X86_REG_INVALID
            ):
                base_r = op1.mem.base
                idx_r = op1.mem.index
                scale = int(op1.mem.scale) if idx_r != X86_REG_INVALID else 1
                disp = int(op1.mem.disp) & 0xFFFFFFFF
                # Check if pure integer arithmetic (not this_ptr unless we don't escape pointer)
                terms: list[str] = []
                ok = True
                if base_r != X86_REG_INVALID:
                    if base_r not in REG32_GROUP:
                        ok = False
                    else:
                        bv = _as_u32_var(regs[REG32_GROUP[base_r]])
                        if bv is None:
                            ok = False
                        else:
                            terms.append(bv)
                if ok and idx_r != X86_REG_INVALID:
                    if idx_r not in REG32_GROUP:
                        ok = False
                    else:
                        iv = _as_u32_var(regs[REG32_GROUP[idx_r]])
                        if iv is None:
                            ok = False
                        else:
                            if scale == 1:
                                terms.append(iv)
                            else:
                                ts = _new_tmp()
                                ops_out.append({"dst": ts, "op": "mul_imm", "a": iv, "imm": scale})
                                terms.append(ts)
                if ok and terms:
                    cur = terms[0]
                    for nxt in terms[1:]:
                        ta = _new_tmp()
                        ops_out.append({"dst": ta, "op": "add", "a": cur, "b": nxt})
                        cur = ta
                    if disp != 0:
                        td = _new_tmp()
                        ops_out.append({"dst": td, "op": "add_imm", "a": cur, "imm": disp})
                        cur = td
                    regs[REG32_GROUP[op0.reg]] = ("var", cur)
                    continue
            return None

        if m in ("xor", "and", "or", "add", "sub", "shl", "shr", "sar", "imul"):
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and REG_SIZE[op0.reg] == 4 and _can_write_gpr(op0.reg):
                g0 = REG32_GROUP[op0.reg]
                if m == "xor" and op1.type == X86_OP_REG and op1.reg == op0.reg:
                    regs[g0] = ("const", 0)
                    flags_cmp = None
                    continue
                v0 = _as_u32_var(regs[g0])
                v1_raw = _read_op(op1, 1 if m in ("shl", "shr", "sar") and op1.type == X86_OP_REG else 4)
                if m in ("shl", "shr", "sar") and op1.type == X86_OP_IMM:
                    v1_raw = ("const", op1.imm & 0x1F)
                v1 = _as_u32_var(v1_raw)
                if v0 is not None and v1 is not None:
                    t = _new_tmp()
                    op_name = "mul" if m == "imul" else m
                    ops_out.append({"dst": t, "op": op_name, "a": v0, "b": v1})
                    regs[g0] = ("var", t)
                    flags_cmp = None
                    continue
            return None

        if m in ("cmp", "test"):
            sz = op0.size
            if sz in (1, 2, 4):
                v0 = _as_u32_var(_read_op(op0, sz))
                v1 = _as_u32_var(_read_op(op1, sz))
                if v0 is not None and v1 is not None:
                    flags_cmp = (m, v0, v1)
                    continue
            return None

        return None

    if saved_regs or not ops_out:
        return None
    ret_var = _as_u32_var(regs["eax"])
    if ret_var is None:
        return None
    if ptr_args & scalar_args:
        return None

    extra: dict[str, Any] = {}
    if ptr_args:
        extra["ptr_args"] = sorted(ptr_args)
    if rdata_vas:
        extra["rdata_vas"] = [hex32(v) for v in sorted(rdata_vas)]
    return {
        "family": "return_pure_expr_u32",
        "ops": ops_out,
        "ret_var": ret_var,
        "max_this_bytes": max_this_off,
        "max_ptr_arg_bytes": max_ptr_arg_off,
        "arg_count": max(ret_imm // 4, max_arg_idx + 1),
        "stack_cleanup": ret_imm,
        **extra,
    }


def _match_branch_leaf(
    insns: list[Any],
    *,
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...] = (),
) -> dict[str, Any] | None:
    """Match clean 1-or-2 forward-branch no-call leaf functions."""
    if not (4 <= len(insns) <= 24):
        return None
    if any(i.mnemonic in ("call", "loop", "int3") for i in insns):
        return None
    j_indices = [idx for idx, i in enumerate(insns) if i.mnemonic.startswith("j")]
    if not (1 <= len(j_indices) <= 2):
        return None

    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}
    # Verify all jumps are forward and land on an instruction inside insns.
    for jidx in j_indices:
        j = insns[jidx]
        if len(j.operands) != 1 or j.operands[0].type != X86_OP_IMM:
            return None
        tgt = j.operands[0].imm & 0xFFFFFFFF
        if tgt not in addr_to_idx or addr_to_idx[tgt] <= jidx:
            return None

    # Pattern 1: null_check_chain_u32 (1-level or 2-level pointer chase with null-check -> 0/imm)
    # Form A (2-level, e.g. 0x542200):
    #   mov eax, [ecx+d1] ; test eax, eax ; je L0 ; mov eax, [eax+d2] ; test eax, eax ; je L0 ; [mov eax, [eax+d3] ;] [add eax, imm ;] ret [N] ; L0: xor eax, eax (or mov eax, imm) ; ret [N]
    # Form B (1-level, e.g. 0x519190):
    #   mov eax, [ecx+d1] ; test eax, eax ; je L0 ; mov eax, [eax+d2] ; [add eax, imm ;] ret [N] ; L0: xor eax, eax (or mov eax, imm) ; ret [N]
    def _parse_ret_zero_or_const(slice_ins: list[Any]) -> tuple[int, int] | None:
        if len(slice_ins) != 2:
            return None
        r_imm = _ret_imm(slice_ins[1])
        if r_imm is None:
            return None
        i0 = slice_ins[0]
        if i0.mnemonic == "xor" and len(i0.operands) == 2 and _is_reg(i0.operands[0], X86_REG_EAX) is not None and _is_reg(i0.operands[1], X86_REG_EAX) is not None:
            return (0, r_imm)
        if i0.mnemonic == "mov" and len(i0.operands) == 2 and _is_reg(i0.operands[0], X86_REG_EAX) is not None:
            imm = _is_imm(i0.operands[1])
            if imm is not None:
                return (imm & 0xFFFFFFFF, r_imm)
        return None

    # Check Form A (2 jumps, both je to same L0) & Form B (1 jump je to L0)
    if (
        insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
    ):
        d1 = _is_base_disp_mem(insns[0].operands[1], X86_REG_ECX, 4)
        a0 = _arg_slot_index(insns[0].operands[1], X86_REG_ESP, 4, 4)
        if (d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET and (d1 % 4) == 0) or a0 == 0:
            if (
                insns[1].mnemonic == "test"
                and len(insns[1].operands) == 2
                and _is_reg(insns[1].operands[0], X86_REG_EAX) is not None
                and _is_reg(insns[1].operands[1], X86_REG_EAX) is not None
                and insns[2].mnemonic in ("je", "jz")
            ):
                l0_idx = addr_to_idx[insns[2].operands[0].imm & 0xFFFFFFFF]
                l0_res = _parse_ret_zero_or_const(insns[l0_idx:])
                if l0_res is not None:
                    fallback_val, ret_imm = l0_res
                    mid = insns[3:l0_idx]
                    if mid and _ret_imm(mid[-1]) == ret_imm:
                        mid_body = mid[:-1]
                        # 1-level: mov eax, [eax+d2] [; add eax, imm]
                        if (
                            len(mid_body) in (1, 2)
                            and mid_body[0].mnemonic == "mov"
                            and len(mid_body[0].operands) == 2
                            and _is_reg(mid_body[0].operands[0], X86_REG_EAX) is not None
                        ):
                            d2 = _is_base_disp_mem(mid_body[0].operands[1], X86_REG_EAX, 4)
                            if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                                add_imm = 0
                                ok_tail = True
                                if len(mid_body) == 2:
                                    if (
                                        mid_body[1].mnemonic == "add"
                                        and len(mid_body[1].operands) == 2
                                        and _is_reg(mid_body[1].operands[0], X86_REG_EAX) is not None
                                        and _is_imm(mid_body[1].operands[1]) is not None
                                    ):
                                        add_imm = _is_imm(mid_body[1].operands[1]) & 0xFFFFFFFF
                                    else:
                                        ok_tail = False
                                if ok_tail:
                                    return {
                                        "family": "null_check_chain_u32",
                                        "mode": "this_1" if d1 is not None else "arg0_1",
                                        "offsets": [d1, d2] if d1 is not None else [d2],
                                        "add_imm": add_imm,
                                        "fallback_val": fallback_val,
                                        "arg_count": max(ret_imm // 4, 0 if d1 is not None else 1),
                                        "stack_cleanup": ret_imm,
                                    }
                        # 2-level: mov eax, [eax+d2] ; test eax, eax ; je L0 ; [mov eax, [eax+d3] ;] [add eax, imm]
                        if (
                            d1 is not None
                            and len(mid_body) in (4, 5)
                            and mid_body[0].mnemonic == "mov"
                            and len(mid_body[0].operands) == 2
                            and _is_reg(mid_body[0].operands[0], X86_REG_EAX) is not None
                            and mid_body[1].mnemonic == "test"
                            and len(mid_body[1].operands) == 2
                            and _is_reg(mid_body[1].operands[0], X86_REG_EAX) is not None
                            and _is_reg(mid_body[1].operands[1], X86_REG_EAX) is not None
                            and mid_body[2].mnemonic in ("je", "jz")
                            and addr_to_idx[mid_body[2].operands[0].imm & 0xFFFFFFFF] == l0_idx
                        ):
                            d2 = _is_base_disp_mem(mid_body[0].operands[1], X86_REG_EAX, 4)
                            if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                                rest = mid_body[3:]
                                if (
                                    len(rest) == 1
                                    and rest[0].mnemonic == "add"
                                    and len(rest[0].operands) == 2
                                    and _is_reg(rest[0].operands[0], X86_REG_EAX) is not None
                                    and _is_imm(rest[0].operands[1]) is not None
                                ):
                                    return {
                                        "family": "null_check_chain_u32",
                                        "mode": "this_2_ptr",
                                        "offsets": [d1, d2],
                                        "add_imm": _is_imm(rest[0].operands[1]) & 0xFFFFFFFF,
                                        "fallback_val": fallback_val,
                                        "arg_count": ret_imm // 4,
                                        "stack_cleanup": ret_imm,
                                    }
                                if (
                                    len(rest) == 1
                                    and rest[0].mnemonic == "mov"
                                    and len(rest[0].operands) == 2
                                    and _is_reg(rest[0].operands[0], X86_REG_EAX) is not None
                                ):
                                    d3 = _is_base_disp_mem(rest[0].operands[1], X86_REG_EAX, 4)
                                    if d3 is not None and 0 <= d3 <= MAX_FIELD_OFFSET and (d3 % 4) == 0:
                                        return {
                                            "family": "null_check_chain_u32",
                                            "mode": "this_2_val",
                                            "offsets": [d1, d2, d3],
                                            "add_imm": 0,
                                            "fallback_val": fallback_val,
                                            "arg_count": ret_imm // 4,
                                            "stack_cleanup": ret_imm,
                                        }

    # Pattern 2: `mov eax, [esp+4] ; test eax, eax ; jne L1 ; ret [N] ; L1: mov eax, [eax+d] ; ret [N]`
    if (
        len(insns) == 6
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(insns[0].operands[1], X86_REG_ESP, 4, 4) == 0
        and insns[1].mnemonic == "test"
        and len(insns[1].operands) == 2
        and _is_reg(insns[1].operands[0], X86_REG_EAX) is not None
        and _is_reg(insns[1].operands[1], X86_REG_EAX) is not None
        and insns[2].mnemonic in ("jne", "jnz")
        and addr_to_idx[insns[2].operands[0].imm & 0xFFFFFFFF] == 4
        and _ret_imm(insns[3]) is not None
        and _ret_imm(insns[5]) == _ret_imm(insns[3])
        and insns[4].mnemonic == "mov"
        and len(insns[4].operands) == 2
        and _is_reg(insns[4].operands[0], X86_REG_EAX) is not None
    ):
        d = _is_base_disp_mem(insns[4].operands[1], X86_REG_EAX, 4)
        ret_imm = _ret_imm(insns[3])
        if d is not None and 0 <= d <= MAX_FIELD_OFFSET and (d % 4) == 0 and ret_imm is not None:
            return {
                "family": "null_check_chain_u32",
                "mode": "arg0_1",
                "offsets": [d],
                "add_imm": 0,
                "fallback_val": 0,
                "arg_count": max(ret_imm // 4, 1),
                "stack_cleanup": ret_imm,
            }

    # Pattern 2b: `mov reg, [esp+4] ; mov reg, [reg+d1] ; xor eax, eax ; test reg, reg ; je L_ret ; mov eax, [reg+d2] ; L_ret: ret [N]`
    if (
        len(insns) == 7
        and j_indices == [4]
        and insns[0].mnemonic == "mov"
        and insns[1].mnemonic == "mov"
        and insns[2].mnemonic == "xor"
        and insns[3].mnemonic == "test"
        and insns[4].mnemonic in ("je", "jz")
        and insns[5].mnemonic == "mov"
        and addr_to_idx[insns[4].operands[0].imm & 0xFFFFFFFF] == 6
        and _ret_imm(insns[6]) is not None
        and len(insns[0].operands) == 2
        and len(insns[1].operands) == 2
        and len(insns[2].operands) == 2
        and len(insns[3].operands) == 2
        and len(insns[5].operands) == 2
    ):
        reg = _is_reg(insns[0].operands[0])
        r_imm = _ret_imm(insns[6])
        if (
            reg in (X86_REG_ECX, X86_REG_EDX)
            and r_imm is not None
            and _arg_slot_index(insns[0].operands[1], X86_REG_ESP, 4, 4) == 0
            and _is_reg(insns[1].operands[0], reg) is not None
            and _is_reg(insns[2].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[2].operands[1], X86_REG_EAX) is not None
            and _is_reg(insns[3].operands[0], reg) is not None
            and _is_reg(insns[3].operands[1], reg) is not None
            and _is_reg(insns[5].operands[0], X86_REG_EAX) is not None
        ):
            d1 = _is_base_disp_mem(insns[1].operands[1], reg, 4)
            d2 = _is_base_disp_mem(insns[5].operands[1], reg, 4)
            if (
                d1 is not None
                and d2 is not None
                and 0 <= d1 <= MAX_FIELD_OFFSET
                and 0 <= d2 <= MAX_FIELD_OFFSET
                and (d1 % 4) == 0
                and (d2 % 4) == 0
            ):
                return {
                    "family": "null_check_chain_u32",
                    "mode": "arg0_2",
                    "offsets": [d1, d2],
                    "add_imm": 0,
                    "fallback_val": 0,
                    "arg_count": max(r_imm // 4, 1),
                    "stack_cleanup": r_imm,
                }

    # Pattern 2c: EASTL deque::back / prev_ptr (e.g. 0x54c430):
    # `mov eax, [ecx+d1] ; mov edx, [ecx+d2] ; cmp eax, edx ; mov ecx, [ecx+d3] ; jne L_fast ; sub ecx, 4 ; mov ecx, [ecx] ; lea eax, [ecx+off] ; ret ; L_fast: add eax, delta ; ret`
    if (
        len(insns) == 11
        and j_indices == [4]
        and insns[0].mnemonic == "mov"
        and insns[1].mnemonic == "mov"
        and insns[2].mnemonic == "cmp"
        and insns[3].mnemonic == "mov"
        and insns[4].mnemonic in ("jne", "jnz")
        and insns[5].mnemonic == "sub"
        and insns[6].mnemonic == "mov"
        and insns[7].mnemonic == "lea"
        and _ret_imm(insns[8]) == 0
        and insns[9].mnemonic == "add"
        and _ret_imm(insns[10]) == 0
        and addr_to_idx[insns[4].operands[0].imm & 0xFFFFFFFF] == 9
    ):
        d1 = _is_base_disp_mem(insns[0].operands[1], X86_REG_ECX, 4)
        d2 = _is_base_disp_mem(insns[1].operands[1], X86_REG_ECX, 4)
        d3 = _is_base_disp_mem(insns[3].operands[1], X86_REG_ECX, 4)
        delta = _is_imm(insns[9].operands[1])
        chunk_off = _is_base_disp_mem(insns[7].operands[1], X86_REG_ECX)
        if (
            _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[1].operands[0], X86_REG_EDX) is not None
            and _is_reg(insns[2].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[2].operands[1], X86_REG_EDX) is not None
            and _is_reg(insns[3].operands[0], X86_REG_ECX) is not None
            and _is_reg(insns[9].operands[0], X86_REG_EAX) is not None
            and d1 is not None
            and d2 is not None
            and d3 is not None
            and d1 != d2
            and 0 <= d1 <= MAX_FIELD_OFFSET
            and 0 <= d2 <= MAX_FIELD_OFFSET
            and 0 <= d3 <= MAX_FIELD_OFFSET
            and (d1 % 4) == 0
            and (d2 % 4) == 0
            and (d3 % 4) == 0
            and delta is not None
            and chunk_off is not None
        ):
            return {
                "family": "eastl_deque_prev_ptr",
                "cur_offset": d1,
                "beg_offset": d2,
                "node_offset": d3,
                "delta": delta & 0xFFFFFFFF,
                "chunk_offset": chunk_off & 0xFFFFFFFF,
                "arg_count": 0,
                "stack_cleanup": 0,
            }

    # Pattern 3: `cmp [ecx+d], imm ; je/jne L1 ; <ret_expr_A> ; L1: <ret_expr_B>`
    def _parse_simple_ret(slice_ins: list[Any], expected_ret: int | None) -> tuple[dict[str, Any], int] | None:
        if len(slice_ins) != 2:
            return None
        r_imm = _ret_imm(slice_ins[1])
        if r_imm is None or (expected_ret is not None and r_imm != expected_ret):
            return None
        i0 = slice_ins[0]
        if len(i0.operands) != 2:
            return None
        op0, op1 = i0.operands
        if i0.mnemonic == "xor":
            if _is_reg(op0, X86_REG_EAX) is not None and _is_reg(op1, X86_REG_EAX) is not None:
                return ({"kind": "const", "val": 0, "width": 4}, r_imm)
            if _is_reg(op0, X86_REG_AL) is not None and _is_reg(op1, X86_REG_AL) is not None:
                return ({"kind": "const", "val": 0, "width": 1}, r_imm)
        if i0.mnemonic == "mov":
            if _is_reg(op0, X86_REG_EAX) is not None:
                imm = _is_imm(op1)
                if imm is not None:
                    return ({"kind": "const", "val": imm & 0xFFFFFFFF, "width": 4}, r_imm)
                d = _is_base_disp_mem(op1, X86_REG_ECX, 4)
                if d is not None and 0 <= d <= MAX_FIELD_OFFSET and (d % 4) == 0:
                    return ({"kind": "this_field", "offset": d, "width": 4}, r_imm)
            if _is_reg(op0, X86_REG_AL) is not None:
                imm = _is_imm(op1)
                if imm is not None:
                    return ({"kind": "const", "val": imm & 0xFF, "width": 1}, r_imm)
                d = _is_base_disp_mem(op1, X86_REG_ECX, 1)
                if d is not None and 0 <= d <= MAX_FIELD_OFFSET:
                    return ({"kind": "this_field", "offset": d, "width": 1}, r_imm)
        return None

    if len(j_indices) == 1 and j_indices[0] == 1 and insns[0].mnemonic == "cmp" and len(insns[0].operands) == 2:
        j_mnem = insns[1].mnemonic
        if j_mnem in ("je", "jz", "jne", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle"):
            d4 = _is_base_disp_mem(insns[0].operands[0], X86_REG_ECX, 4)
            d1 = _is_base_disp_mem(insns[0].operands[0], X86_REG_ECX, 1)
            imm = _is_imm(insns[0].operands[1])
            l1_idx = addr_to_idx[insns[1].operands[0].imm & 0xFFFFFFFF]
            if imm is not None and ((d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0) or (d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET)):
                p_fall = _parse_simple_ret(insns[2:l1_idx], None)
                if p_fall is not None:
                    fall_expr, ret_imm = p_fall
                    p_taken = _parse_simple_ret(insns[l1_idx:], ret_imm)
                    if p_taken is not None:
                        taken_expr, _ = p_taken
                        if fall_expr["width"] == taken_expr["width"]:
                            fam = "branch_cmp_return_u8" if fall_expr["width"] == 1 else "branch_cmp_return_u32"
                            fw = 4 if d4 is not None else 1
                            foff = d4 if d4 is not None else d1
                            return {
                                "family": fam,
                                "cmp_mode": "this_imm",
                                "cmp_offset": foff,
                                "cmp_width": fw,
                                "cmp_value": imm & ((1 << (fw * 8)) - 1),
                                "jcc": j_mnem,
                                "fall_expr": fall_expr,
                                "taken_expr": taken_expr,
                                "arg_count": ret_imm // 4,
                                "stack_cleanup": ret_imm,
                            }

    # Pattern 3b: `mov reg, <src> ; cmp/test reg, <rhs> ; jcc L1 ; <fall_ret> ; L1: <taken_ret>`
    # Also supports single-exit override: `mov eax, <src> ; cmp/test eax, <rhs> ; jcc L_ret ; mov eax, <override> ; L_ret: ret [N]`
    if len(j_indices) == 1 and j_indices[0] == 2:
        i0, i1, i2 = insns[0], insns[1], insns[2]
        j_mnem = i2.mnemonic
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic in ("cmp", "test")
            and j_mnem in ("je", "jz", "jne", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle")
            and len(i0.operands) == 2
            and len(i1.operands) == 2
        ):
            reg = _is_reg(i0.operands[0])
            if reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                # Resolve i0 source: [ecx+d] or [esp+argK]
                src_spec: dict[str, Any] | None = None
                d_src = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                a_src = _arg_slot_index(i0.operands[1], X86_REG_ESP, 4, 4)
                if d_src is not None and 0 <= d_src <= MAX_FIELD_OFFSET and (d_src % 4) == 0:
                    src_spec = {"kind": "this_field", "offset": d_src, "width": 4}
                elif a_src is not None:
                    src_spec = {"kind": "arg", "index": a_src, "width": 4}

                # Resolve i1 comparison on reg
                rhs_spec: dict[str, Any] | None = None
                if src_spec is not None and _is_reg(i1.operands[0], reg) is not None:
                    if i1.mnemonic == "test" and _is_reg(i1.operands[1], reg) is not None:
                        rhs_spec = {"kind": "const", "val": 0}
                    elif i1.mnemonic == "cmp":
                        im1 = _is_imm(i1.operands[1])
                        d_rhs = _is_base_disp_mem(i1.operands[1], X86_REG_ECX, 4)
                        a_rhs = _arg_slot_index(i1.operands[1], X86_REG_ESP, 4, 4)
                        if im1 is not None:
                            rhs_spec = {"kind": "const", "val": im1 & 0xFFFFFFFF}
                        elif d_rhs is not None and 0 <= d_rhs <= MAX_FIELD_OFFSET and (d_rhs % 4) == 0:
                            rhs_spec = {"kind": "this_field", "offset": d_rhs}
                        elif a_rhs is not None:
                            rhs_spec = {"kind": "arg", "index": a_rhs}

                if src_spec is not None and rhs_spec is not None:
                    l1_idx = addr_to_idx[i2.operands[0].imm & 0xFFFFFFFF]
                    max_a = 0
                    if src_spec["kind"] == "arg":
                        max_a = max(max_a, src_spec["index"] + 1)
                    if rhs_spec["kind"] == "arg":
                        max_a = max(max_a, rhs_spec["index"] + 1)

                    # Case 1: Single-exit override (`L1` is the final `ret [N]`, reg == eax)
                    if reg == X86_REG_EAX and l1_idx == len(insns) - 1 and _ret_imm(insns[-1]) is not None:
                        r_imm = _ret_imm(insns[-1])
                        fall_body = insns[3:l1_idx]
                        if len(fall_body) == 1 and r_imm is not None:
                            p_ov = _parse_simple_ret([fall_body[0], insns[-1]], r_imm)
                            if p_ov is not None and p_ov[0]["width"] == 4:
                                return {
                                    "family": "branch_cmp_return_u32",
                                    "cmp_mode": "reg_expr",
                                    "lhs": src_spec,
                                    "rhs": rhs_spec,
                                    "jcc": j_mnem,
                                    "fall_expr": p_ov[0],
                                    "taken_expr": src_spec,
                                    "arg_count": max(r_imm // 4, max_a),
                                    "stack_cleanup": r_imm,
                                }
                    # Case 2: Two-exit (`fall` and `taken` each end in `ret [N]`)
                    p_fall = _parse_simple_ret(insns[3:l1_idx], None)
                    if p_fall is not None:
                        fall_expr, r_imm = p_fall
                        p_taken = _parse_simple_ret(insns[l1_idx:], r_imm)
                        if p_taken is not None and fall_expr["width"] == p_taken[0]["width"]:
                            taken_expr, _ = p_taken
                            fam = "branch_cmp_return_u8" if fall_expr["width"] == 1 else "branch_cmp_return_u32"
                            if fam == "branch_cmp_return_u8" and reg == X86_REG_EAX:
                                # EAX high 24 bits would be polluted by i0; only allow u8 if reg != eax.
                                pass
                            else:
                                return {
                                    "family": fam,
                                    "cmp_mode": "reg_expr",
                                    "lhs": src_spec,
                                    "rhs": rhs_spec,
                                    "jcc": j_mnem,
                                    "fall_expr": fall_expr,
                                    "taken_expr": taken_expr,
                                    "arg_count": max(r_imm // 4, max_a),
                                    "stack_cleanup": r_imm,
                                }
                    # Case 2b: `fall` is just `ret [N]` (returns eax loaded in i0) and `taken` is simple ret
                    elif reg == X86_REG_EAX and l1_idx == 4 and _ret_imm(insns[3]) is not None:
                        r_imm = _ret_imm(insns[3])
                        p_taken = _parse_simple_ret(insns[l1_idx:], r_imm)
                        if p_taken is not None and p_taken[0]["width"] == 4 and r_imm is not None:
                            return {
                                "family": "branch_cmp_return_u32",
                                "cmp_mode": "reg_expr",
                                "lhs": src_spec,
                                "rhs": rhs_spec,
                                "jcc": j_mnem,
                                "fall_expr": src_spec,
                                "taken_expr": p_taken[0],
                                "arg_count": max(r_imm // 4, max_a),
                                "stack_cleanup": r_imm,
                            }

    # Pattern 4: 2-cmp OR/AND returning 0 or 1:
    #   cmp [ecx+d1], imm1 ; jne/je L1 ; cmp [ecx+d2], imm2 ; jne/je L1 ; xor eax/al, eax/al ; ret ; L1: mov eax/al, 1 ; ret
    if (
        len(j_indices) == 2
        and j_indices == [1, 3]
        and insns[0].mnemonic == "cmp"
        and insns[2].mnemonic == "cmp"
        and len(insns[0].operands) == 2
        and len(insns[2].operands) == 2
        and insns[1].mnemonic in ("je", "jz", "jne", "jnz")
        and insns[3].mnemonic in ("je", "jz", "jne", "jnz")
    ):
        l1_idx = addr_to_idx[insns[1].operands[0].imm & 0xFFFFFFFF]
        if addr_to_idx[insns[3].operands[0].imm & 0xFFFFFFFF] == l1_idx:
            def _cmp_this_imm(ins: Any) -> tuple[int, int, int] | None:
                d4 = _is_base_disp_mem(ins.operands[0], X86_REG_ECX, 4)
                d1 = _is_base_disp_mem(ins.operands[0], X86_REG_ECX, 1)
                imm = _is_imm(ins.operands[1])
                if imm is None:
                    return None
                if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                    return (d4, 4, imm & 0xFFFFFFFF)
                if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET:
                    return (d1, 1, imm & 0xFF)
                return None

            c1 = _cmp_this_imm(insns[0])
            c2 = _cmp_this_imm(insns[2])
            if c1 is not None and c2 is not None:
                p_fall = _parse_simple_ret(insns[4:l1_idx], None)
                if p_fall is not None:
                    fall_expr, ret_imm = p_fall
                    p_taken = _parse_simple_ret(insns[l1_idx:], ret_imm)
                    if p_taken is not None and fall_expr["width"] == p_taken[0]["width"]:
                        taken_expr, _ = p_taken
                        fam = "branch_cmp_return_u8" if fall_expr["width"] == 1 else "branch_cmp_return_u32"
                        return {
                            "family": fam,
                            "cmp_mode": "this_imm_or2",
                            "cmp1": {"offset": c1[0], "width": c1[1], "value": c1[2], "jcc": insns[1].mnemonic},
                            "cmp2": {"offset": c2[0], "width": c2[1], "value": c2[2], "jcc": insns[3].mnemonic},
                            "fall_expr": fall_expr,
                            "taken_expr": taken_expr,
                            "arg_count": ret_imm // 4,
                            "stack_cleanup": ret_imm,
                        }

    # Pattern 5: `mov eax, [esp+4] ; cmp dword ptr [eax+d1], imm ; je/jne L1 ; xor eax, eax ; ret ; L1: mov eax, [eax+d2] ; ret`
    if (
        len(j_indices) == 1
        and j_indices[0] == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(insns[0].operands[1], X86_REG_ESP, 4, 4) == 0
        and insns[1].mnemonic == "cmp"
        and len(insns[1].operands) == 2
        and insns[2].mnemonic in ("je", "jz", "jne", "jnz")
    ):
        d1 = _is_base_disp_mem(insns[1].operands[0], X86_REG_EAX, 4)
        imm = _is_imm(insns[1].operands[1])
        l1_idx = addr_to_idx[insns[2].operands[0].imm & 0xFFFFFFFF]
        if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET and (d1 % 4) == 0 and imm is not None:
            fall_s = insns[3:l1_idx]
            taken_s = insns[l1_idx:]
            if len(fall_s) == 2 and len(taken_s) == 2:
                r_imm = _ret_imm(fall_s[1])
                if r_imm is not None and _ret_imm(taken_s[1]) == r_imm:
                    def _arg0_arm(ins: Any) -> dict[str, Any] | None:
                        if len(ins.operands) != 2:
                            return None
                        if ins.mnemonic == "xor" and _is_reg(ins.operands[0], X86_REG_EAX) is not None and _is_reg(ins.operands[1], X86_REG_EAX) is not None:
                            return {"kind": "const", "val": 0, "width": 4}
                        if ins.mnemonic == "mov" and _is_reg(ins.operands[0], X86_REG_EAX) is not None:
                            im2 = _is_imm(ins.operands[1])
                            if im2 is not None:
                                return {"kind": "const", "val": im2 & 0xFFFFFFFF, "width": 4}
                            d2 = _is_base_disp_mem(ins.operands[1], X86_REG_EAX, 4)
                            if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                                return {"kind": "arg0_field", "offset": d2, "width": 4}
                        return None

                    fe = _arg0_arm(fall_s[0])
                    te = _arg0_arm(taken_s[0])
                    if fe is not None and te is not None:
                        return {
                            "family": "branch_cmp_return_u32",
                            "cmp_mode": "arg0_imm",
                            "cmp_offset": d1,
                            "cmp_width": 4,
                            "cmp_value": imm & 0xFFFFFFFF,
                            "jcc": insns[2].mnemonic,
                            "fall_expr": fe,
                            "taken_expr": te,
                            "arg_count": max(r_imm // 4, 1),
                            "stack_cleanup": r_imm,
                        }

    # Pattern 6: Guarded bitop on arg0 (`cmp byte ptr [esp+8], 0 ; mov eax, [esp+4] ; je L1 ; or [eax+d], m ; ret ; L1: and [eax+d], ~m ; ret`)
    if (
        len(insns) == 7
        and j_indices == [2]
        and insns[0].mnemonic == "cmp"
        and len(insns[0].operands) == 2
        and _arg_slot_index(insns[0].operands[0], X86_REG_ESP, 4, 1) == 1
        and _is_imm(insns[0].operands[1]) == 0
        and insns[1].mnemonic == "mov"
        and len(insns[1].operands) == 2
        and _is_reg(insns[1].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(insns[1].operands[1], X86_REG_ESP, 4, 4) == 0
        and insns[2].mnemonic in ("je", "jz", "jne", "jnz")
        and addr_to_idx[insns[2].operands[0].imm & 0xFFFFFFFF] == 5
        and _ret_imm(insns[4]) is not None
        and _ret_imm(insns[6]) == _ret_imm(insns[4])
        and insns[3].mnemonic in ("or", "and")
        and insns[5].mnemonic in ("or", "and")
        and len(insns[3].operands) == 2
        and len(insns[5].operands) == 2
    ):
        d_f = _is_base_disp_mem(insns[3].operands[0], X86_REG_EAX, 4)
        d_t = _is_base_disp_mem(insns[5].operands[0], X86_REG_EAX, 4)
        im_f = _is_imm(insns[3].operands[1])
        im_t = _is_imm(insns[5].operands[1])
        r_imm = _ret_imm(insns[4])
        if (
            d_f is not None
            and d_f == d_t
            and 0 <= d_f <= MAX_FIELD_OFFSET
            and (d_f % 4) == 0
            and im_f is not None
            and im_t is not None
            and r_imm is not None
        ):
            return {
                "family": "branch_guard_mutate_arg0",
                "guard_mode": "bitop_arg1",
                "field_offset": d_f,
                "jcc": insns[2].mnemonic,
                "fall_op": insns[3].mnemonic,
                "fall_imm": im_f & 0xFFFFFFFF,
                "taken_op": insns[5].mnemonic,
                "taken_imm": im_t & 0xFFFFFFFF,
                "arg_count": max(r_imm // 4, 2),
                "stack_cleanup": r_imm,
            }

    # Pattern 7: Guarded `this` mutation (`cmp [ecx+d1], imm ; je/jne L_ret ; <init_this_body> ; L_ret: ret [N]`)
    if (
        len(j_indices) == 1
        and j_indices[0] == 1
        and insns[0].mnemonic == "cmp"
        and len(insns[0].operands) == 2
        and insns[1].mnemonic in ("je", "jz", "jne", "jnz")
    ):
        l_ret = addr_to_idx[insns[1].operands[0].imm & 0xFFFFFFFF]
        if l_ret == len(insns) - 1 and _ret_imm(insns[-1]) is not None:
            ret_imm = _ret_imm(insns[-1])
            d4 = _is_base_disp_mem(insns[0].operands[0], X86_REG_ECX, 4)
            d1 = _is_base_disp_mem(insns[0].operands[0], X86_REG_ECX, 1)
            imm = _is_imm(insns[0].operands[1])
            if imm is not None and ret_imm is not None and ((d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0) or (d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET)):
                sub_init = _match_init_fields(
                    insns[2:l_ret],
                    target_mode="this",
                    arg_base_reg=X86_REG_ESP,
                    arg_base_off=4,
                    ret_imm=ret_imm,
                    has_ebp_frame=False,
                    rdata_secs=rdata_secs,
                )
                if sub_init is not None and sub_init["family"] == "init_this_fields_void" and not sub_init.get("self_ptr_words"):
                    fw = 4 if d4 is not None else 1
                    foff = d4 if d4 is not None else d1
                    out_d: dict[str, Any] = {
                        "family": "branch_guard_mutate_this",
                        "cmp_offset": foff,
                        "cmp_width": fw,
                        "cmp_value": imm & ((1 << (fw * 8)) - 1),
                        "jcc": insns[1].mnemonic,
                        "stores": sub_init["stores"],
                        "arg_count": sub_init["arg_count"],
                        "stack_cleanup": ret_imm,
                    }
                    if sub_init.get("ptr_args"):
                        out_d["ptr_args"] = sub_init["ptr_args"]
                    if sub_init.get("rdata_vas"):
                        out_d["rdata_vas"] = sub_init["rdata_vas"]
                    return out_d

    # Pattern 8: Guarded `arg0` non-null init (`mov eax, [esp+4] ; test eax, eax ; je L_ret ; <init_arg0_body> ; L_ret: ret [N]`)
    if (
        len(j_indices) == 1
        and j_indices[0] == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(insns[0].operands[1], X86_REG_ESP, 4, 4) == 0
        and insns[1].mnemonic == "test"
        and len(insns[1].operands) == 2
        and _is_reg(insns[1].operands[0], X86_REG_EAX) is not None
        and _is_reg(insns[1].operands[1], X86_REG_EAX) is not None
        and insns[2].mnemonic in ("je", "jz")
    ):
        l_ret = addr_to_idx[insns[2].operands[0].imm & 0xFFFFFFFF]
        if l_ret == len(insns) - 1 and _ret_imm(insns[-1]) is not None:
            ret_imm = _ret_imm(insns[-1])
            sub_init = _match_init_fields(
                [insns[0], *insns[3:l_ret]],
                target_mode="arg0",
                arg_base_reg=X86_REG_ESP,
                arg_base_off=4,
                ret_imm=ret_imm,
                has_ebp_frame=False,
                rdata_secs=rdata_secs,
            )
            if sub_init is not None and not sub_init.get("self_ptr_words") and not sub_init.get("reads_this"):
                out_d = {
                    "family": "branch_guard_mutate_arg0",
                    "guard_mode": "arg0_nonnull",
                    "stores": sub_init["stores"],
                    "arg_count": sub_init["arg_count"],
                    "stack_cleanup": ret_imm,
                }
                if sub_init.get("ptr_args"):
                    out_d["ptr_args"] = sub_init["ptr_args"]
                if sub_init.get("rdata_vas"):
                    out_d["rdata_vas"] = sub_init["rdata_vas"]
                return out_d

    return None


def _match_eastl_loop(insns: list[Any]) -> dict[str, Any] | None:
    """Match MSVC 8.0 EASTL `fill`, `copy`, and `copy_backward` 32-bit word-stride loops."""
    if not (10 <= len(insns) <= 44):
        return None
    ret_imm = _ret_imm(insns[-1])
    if ret_imm is None:
        return None
    if any(i.mnemonic in ("call", "loop", "int3") for i in insns):
        return None
    j_indices = [idx for idx, i in enumerate(insns) if i.mnemonic.startswith("j")]
    if len(j_indices) != 2:
        return None
    j0_idx, j1_idx = j_indices
    j0, j1 = insns[j0_idx], insns[j1_idx]
    if j0.mnemonic not in ("je", "jz") or j1.mnemonic not in ("jne", "jnz"):
        return None
    if (
        len(j0.operands) != 1
        or len(j1.operands) != 1
        or j0.operands[0].type != X86_OP_IMM
        or j1.operands[0].type != X86_OP_IMM
    ):
        return None
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}
    t0 = j0.operands[0].imm & 0xFFFFFFFF
    t1 = j1.operands[0].imm & 0xFFFFFFFF
    if t0 not in addr_to_idx or t1 not in addr_to_idx:
        return None
    exit_idx = addr_to_idx[t0]
    loop_idx = addr_to_idx[t1]
    if exit_idx != len(insns) - 1 or not (j0_idx < loop_idx < j1_idx):
        return None
    # Tail between jne and ret must be `pop esi` (or empty)
    tail = insns[j1_idx + 1 : exit_idx]
    has_push_esi = False
    if len(tail) == 1 and tail[0].mnemonic == "pop" and len(tail[0].operands) == 1 and _is_reg(tail[0].operands[0], X86_REG_ESI) is not None:
        has_push_esi = True
    elif len(tail) != 0:
        return None

    # Parse header before j0 and setup between j0 and loop_idx: load arg0, arg1, arg2 into eax/ecx/edx.
    arg_reg: dict[int, int] = {}  # arg_idx -> reg_id
    cmp_regs: tuple[int, int] | None = None
    saw_push = False
    for idx in range(0, loop_idx):
        if idx == j0_idx:
            continue
        ins = insns[idx]
        m = ins.mnemonic
        ops = ins.operands
        if m == "push" and len(ops) == 1 and _is_reg(ops[0], X86_REG_ESI) is not None and not saw_push:
            saw_push = True
            continue
        if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
            aidx = _arg_slot_index(ops[1], X86_REG_ESP, 4 + (4 if saw_push else 0), 4)
            if aidx in (0, 1, 2) and aidx not in arg_reg:
                arg_reg[aidx] = ops[0].reg
                continue
        if m == "cmp" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            cmp_regs = (ops[0].reg, ops[1].reg)
            continue
        return None

    if saw_push != has_push_esi or set(arg_reg.keys()) != {0, 1, 2} or cmp_regs is None:
        return None
    r0, r1, r2 = arg_reg[0], arg_reg[1], arg_reg[2]
    if len({r0, r1, r2}) != 3 or set(cmp_regs) != {r0, r1}:
        return None

    loop_body = insns[loop_idx:j1_idx]
    if not loop_body:
        return None

    # Check loop body: only mov (load/store 4 bytes), fld/fstp (4 bytes), add/sub imm on pointers, cmp r_a, r_b.
    # Track pointer deltas and word copies per iteration!
    ptr_delta: dict[int, int] = {r0: 0, r1: 0, r2: 0}
    tmp_val: dict[int, tuple[int, int] | None] = {X86_REG_ESI: None}
    fpu: list[tuple[int, int]] = []
    copies: list[tuple[int, int, int, int]] = []  # (src_reg, src_off, dst_reg, dst_off)
    saw_loop_cmp = False

    for ins in loop_body:
        m = ins.mnemonic
        ops = ins.operands
        if m in ("add", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in ptr_delta:
            imm = _is_imm(ops[1])
            if imm is None or imm == 0 or (imm % 4) != 0 or imm > 256:
                return None
            ptr_delta[ops[0].reg] += imm if m == "add" else -imm
            continue
        if m == "cmp" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            if set((ops[0].reg, ops[1].reg)) == {r0, r1}:
                saw_loop_cmp = True
                continue
            return None
        if m == "fld" and len(ops) == 1 and ops[0].type == X86_OP_MEM and ops[0].size == 4 and ops[0].mem.index == X86_REG_INVALID and ops[0].mem.segment == X86_REG_INVALID and ops[0].mem.base in ptr_delta:
            b = ops[0].mem.base
            fpu.append((b, ptr_delta[b] + int(ops[0].mem.disp)))
            continue
        if m == "fstp" and len(ops) == 1 and fpu and ops[0].type == X86_OP_MEM and ops[0].size == 4 and ops[0].mem.index == X86_REG_INVALID and ops[0].mem.segment == X86_REG_INVALID and ops[0].mem.base in ptr_delta:
            src_r, src_off = fpu.pop()
            dst_r = ops[0].mem.base
            dst_off = ptr_delta[dst_r] + int(ops[0].mem.disp)
            copies.append((src_r, src_off, dst_r, dst_off))
            continue
        if m == "mov" and len(ops) == 2:
            op0, op1 = ops
            if op0.type == X86_OP_REG and op0.reg == X86_REG_ESI and op1.type == X86_OP_MEM and op1.size == 4 and op1.mem.index == X86_REG_INVALID and op1.mem.segment == X86_REG_INVALID and op1.mem.base in ptr_delta:
                b = op1.mem.base
                tmp_val[X86_REG_ESI] = (b, ptr_delta[b] + int(op1.mem.disp))
                continue
            if op1.type == X86_OP_REG and op1.reg == X86_REG_ESI and tmp_val[X86_REG_ESI] is not None and op0.type == X86_OP_MEM and op0.size == 4 and op0.mem.index == X86_REG_INVALID and op0.mem.segment == X86_REG_INVALID and op0.mem.base in ptr_delta:
                src_r, src_off = tmp_val[X86_REG_ESI]
                dst_r = op0.mem.base
                dst_off = ptr_delta[dst_r] + int(op0.mem.disp)
                copies.append((src_r, src_off, dst_r, dst_off))
                continue
        return None

    if not saw_loop_cmp or fpu or not copies:
        return None

    d0, d1, d2 = ptr_delta[r0], ptr_delta[r1], ptr_delta[r2]
    # 1. eastl_fill_u32_loop: r0 advances by +stride, r1 & r2 unchanged; all copies are (r2, off) -> (r0, off)
    if d0 > 0 and d1 == 0 and d2 == 0:
        stride = d0
        expected = [(r2, off, r0, off) for off in range(0, stride, 4)]
        if sorted(copies, key=lambda c: c[3]) == expected:
            return {
                "family": "eastl_fill_u32_loop",
                "stride": stride,
                "arg_count": max(ret_imm // 4, 3),
                "stack_cleanup": ret_imm,
            }
    # 2. eastl_copy_u32_loop: r0 advances by +stride, r2 advances by +stride, r1 unchanged; copies (r0, off) -> (r2, off)
    if d0 > 0 and d1 == 0 and d2 == d0:
        stride = d0
        expected = [(r0, off, r2, off) for off in range(0, stride, 4)]
        if sorted(copies, key=lambda c: c[3]) == expected:
            return {
                "family": "eastl_copy_u32_loop",
                "stride": stride,
                "arg_count": max(ret_imm // 4, 3),
                "stack_cleanup": ret_imm,
            }
    # 3. eastl_copy_backward_u32_loop: r1 advances by -stride, r2 advances by -stride, r0 unchanged; copies (r1, -stride+off) -> (r2, -stride+off)
    if d0 == 0 and d1 < 0 and d2 == d1:
        stride = -d1
        expected = [(r1, -stride + off, r2, -stride + off) for off in range(0, stride, 4)]
        if sorted(copies, key=lambda c: c[3]) == expected:
            return {
                "family": "eastl_copy_backward_u32_loop",
                "stride": stride,
                "arg_count": max(ret_imm // 4, 3),
                "stack_cleanup": ret_imm,
            }
    return None


def classify_leaf_function(
    insns: list[Any],
    *,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...] = (),
) -> dict[str, Any]:
    """Classify a disassembled leaf function into an exact deterministic family or 'other'."""
    if not insns:
        return {"family": "other", "mnemonic_signature": ""}

    # Multi-exit / forward-branch leaf functions (1 or 2 forward jumps, no calls) + EASTL loops.
    if any(i.mnemonic.startswith("j") for i in insns):
        br = _match_branch_leaf(insns, rdata_secs=rdata_secs)
        if br is not None:
            return br
        eloop = _match_eastl_loop(insns)
        if eloop is not None:
            return eloop
        return {
            "family": "other",
            "mnemonic_signature": " ; ".join(ins.mnemonic for ins in insns[:8]),
        }

    ret_imm = _ret_imm(insns[-1])
    if ret_imm is None:
        return {
            "family": "other",
            "mnemonic_signature": " ; ".join(ins.mnemonic for ins in insns[:8]),
        }

    # Normalize standard `push ebp ; mov ebp, esp ; [and esp, -16] ; ... ; [mov esp, ebp] ; pop ebp ; ret [N]` frames.
    body = insns[:-1]
    has_ebp_frame = False
    if (
        len(body) >= 3
        and body[0].mnemonic == "push"
        and len(body[0].operands) == 1
        and _is_reg(body[0].operands[0], X86_REG_EBP) is not None
        and body[1].mnemonic == "mov"
        and len(body[1].operands) == 2
        and _is_reg(body[1].operands[0], X86_REG_EBP) is not None
        and _is_reg(body[1].operands[1], X86_REG_ESP) is not None
        and body[-1].mnemonic == "pop"
        and len(body[-1].operands) == 1
        and _is_reg(body[-1].operands[0], X86_REG_EBP) is not None
    ):
        has_ebp_frame = True
        body = body[2:-1]
        if (
            len(body) >= 2
            and body[0].mnemonic == "and"
            and len(body[0].operands) == 2
            and _is_reg(body[0].operands[0], X86_REG_ESP) is not None
            and _is_imm(body[0].operands[1]) is not None
            and body[-1].mnemonic == "mov"
            and len(body[-1].operands) == 2
            and _is_reg(body[-1].operands[0], X86_REG_ESP) is not None
            and _is_reg(body[-1].operands[1], X86_REG_EBP) is not None
        ):
            body = body[1:-1]

    arg_base_reg = X86_REG_EBP if has_ebp_frame else X86_REG_ESP
    arg_base_off = 8 if has_ebp_frame else 4

    # 1. nop_ret: `ret [N]` (or empty ebp frame)
    if len(body) == 0:
        return {
            "family": "nop_ret",
            "stack_cleanup": ret_imm,
        }

    # 1-instruction body forms
    if len(body) == 1:
        i0 = body[0]

        # Single-operand forms: `inc/dec dword ptr [ecx + disp] ; ret [N]`
        if len(i0.operands) == 1 and i0.mnemonic in ("inc", "dec"):
            disp = _is_base_disp_mem(i0.operands[0], X86_REG_ECX, 4)
            if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET and (disp % 4) == 0:
                return {
                    "family": "inc_dec_this_field_u32",
                    "field_offset": disp,
                    "op": i0.mnemonic,
                    "delta": 1 if i0.mnemonic == "inc" else 0xFFFFFFFF,
                    "stack_cleanup": ret_imm,
                }

        if len(i0.operands) == 2:
            op0, op1 = i0.operands

            # 2. return_zero: `xor eax, eax ; ret [N]` or `xor al, al ; ret [N]`
            if i0.mnemonic == "xor":
                if _is_reg(op0, X86_REG_EAX) is not None and _is_reg(op1, X86_REG_EAX) is not None:
                    return {
                        "family": "return_zero",
                        "width_bits": 32,
                        "stack_cleanup": ret_imm,
                    }
                if _is_reg(op0, X86_REG_AL) is not None and _is_reg(op1, X86_REG_AL) is not None:
                    return {
                        "family": "return_zero",
                        "width_bits": 8,
                        "stack_cleanup": ret_imm,
                    }

            # 3. return_bool_const: `mov al, imm8 ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_AL) is not None:
                imm = _is_imm(op1)
                if imm is not None:
                    return {
                        "family": "return_bool_const",
                        "value": imm & 0xFF,
                        "stack_cleanup": ret_imm,
                    }

            # 4. return_const_i32: `mov eax, imm32 ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_EAX) is not None:
                imm = _is_imm(op1)
                if imm is not None:
                    return {
                        "family": "return_const_i32",
                        "value": imm & 0xFFFFFFFF,
                        "stack_cleanup": ret_imm,
                    }

            # 5. return_this_field_u32: `mov eax, dword ptr [ecx + disp] ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_EAX) is not None:
                disp = _is_base_disp_mem(op1, X86_REG_ECX, 4)
                if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET and (disp % 4) == 0:
                    return {
                        "family": "return_this_field_u32",
                        "field_offset": disp,
                        "stack_cleanup": ret_imm,
                    }

            # 6. return_this_field_u8: `mov al, [ecx + disp] ; ret [N]` or `movzx eax, byte ptr [ecx + disp] ; ret [N]`
            if (
                (i0.mnemonic == "mov" and _is_reg(op0, X86_REG_AL) is not None)
                or (i0.mnemonic == "movzx" and _is_reg(op0, X86_REG_EAX) is not None)
            ):
                disp = _is_base_disp_mem(op1, X86_REG_ECX, 1)
                if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET:
                    return {
                        "family": "return_this_field_u8",
                        "field_offset": disp,
                        "stack_cleanup": ret_imm,
                    }

            # 7. return_this_field_u16: `mov ax, [ecx + disp] ; ret [N]` or `movzx eax, word ptr [ecx + disp] ; ret [N]`
            if (
                (i0.mnemonic == "mov" and _is_reg(op0, X86_REG_AX) is not None)
                or (i0.mnemonic == "movzx" and _is_reg(op0, X86_REG_EAX) is not None)
            ):
                disp = _is_base_disp_mem(op1, X86_REG_ECX, 2)
                if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET and (disp % 2) == 0:
                    return {
                        "family": "return_this_field_u16",
                        "field_offset": disp,
                        "stack_cleanup": ret_imm,
                    }

            # 8. return_this_offset: `mov eax, ecx ; ret [N]` or `lea eax, [ecx + disp] ; ret [N]`
            if (
                i0.mnemonic == "mov"
                and _is_reg(op0, X86_REG_EAX) is not None
                and _is_reg(op1, X86_REG_ECX) is not None
            ):
                return {
                    "family": "return_this_offset",
                    "this_offset": 0,
                    "stack_cleanup": ret_imm,
                }
            if i0.mnemonic == "lea" and _is_reg(op0, X86_REG_EAX) is not None:
                disp = _is_base_disp_mem(op1, X86_REG_ECX)
                if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET:
                    return {
                        "family": "return_this_offset",
                        "this_offset": disp,
                        "stack_cleanup": ret_imm,
                    }

            # 9. return_arg_u32: `mov eax, dword ptr [esp/ebp + slot] ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_EAX) is not None:
                aidx = _arg_slot_index(op1, arg_base_reg, arg_base_off, 4)
                if aidx is not None:
                    return {
                        "family": "return_arg_u32",
                        "arg_index": aidx,
                        "arg_count": max(ret_imm // 4, aidx + 1),
                        "stack_cleanup": ret_imm,
                    }

            # 10. return_global_u32: `mov eax, dword ptr [abs_va] ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_EAX) is not None:
                abs_va = _is_abs_mem(op1, 4)
                if _valid_data_va(abs_va, data_ranges, align=4):
                    return {
                        "family": "return_global_u32",
                        "global_va": hex32(int(abs_va)),
                        "global_width": 4,
                        "stack_cleanup": ret_imm,
                    }

            # 11. return_global_u8: `mov al, byte ptr [abs_va]` or `movzx eax, byte ptr [abs_va]`
            if (
                (i0.mnemonic == "mov" and _is_reg(op0, X86_REG_AL) is not None)
                or (i0.mnemonic == "movzx" and _is_reg(op0, X86_REG_EAX) is not None)
            ):
                abs_va = _is_abs_mem(op1, 1)
                if _valid_data_va(abs_va, data_ranges, align=1):
                    return {
                        "family": "return_global_u8",
                        "global_va": hex32(int(abs_va)),
                        "global_width": 1,
                        "stack_cleanup": ret_imm,
                    }

            # 12. set_this_field_const_u32 / u8 and set_global_const_u32 / u8
            if i0.mnemonic == "mov":
                imm = _is_imm(op1)
                if imm is not None:
                    disp32 = _is_base_disp_mem(op0, X86_REG_ECX, 4)
                    if disp32 is not None and 0 <= disp32 <= MAX_FIELD_OFFSET and (disp32 % 4) == 0:
                        return {
                            "family": "set_this_field_const_u32",
                            "field_offset": disp32,
                            "value": imm & 0xFFFFFFFF,
                            "stack_cleanup": ret_imm,
                        }
                    disp8 = _is_base_disp_mem(op0, X86_REG_ECX, 1)
                    if disp8 is not None and 0 <= disp8 <= MAX_FIELD_OFFSET:
                        return {
                            "family": "set_this_field_const_u8",
                            "field_offset": disp8,
                            "value": imm & 0xFF,
                            "stack_cleanup": ret_imm,
                        }
                    gva32 = _is_abs_mem(op0, 4)
                    if _valid_data_va(gva32, data_ranges, align=4):
                        return {
                            "family": "set_global_const_u32",
                            "global_va": hex32(int(gva32)),
                            "global_width": 4,
                            "value": imm & 0xFFFFFFFF,
                            "stack_cleanup": ret_imm,
                        }
                    gva8 = _is_abs_mem(op0, 1)
                    if _valid_data_va(gva8, data_ranges, align=1):
                        return {
                            "family": "set_global_const_u8",
                            "global_va": hex32(int(gva8)),
                            "global_width": 1,
                            "value": imm & 0xFF,
                            "stack_cleanup": ret_imm,
                        }

            # 13. inc_dec_this_field_u32: `add/sub dword ptr [ecx + disp], imm ; ret [N]`
            if i0.mnemonic in ("add", "sub"):
                disp = _is_base_disp_mem(op0, X86_REG_ECX, 4)
                imm = _is_imm(op1)
                if (
                    disp is not None
                    and imm is not None
                    and 0 <= disp <= MAX_FIELD_OFFSET
                    and (disp % 4) == 0
                ):
                    delta = imm & 0xFFFFFFFF if i0.mnemonic == "add" else (-imm) & 0xFFFFFFFF
                    return {
                        "family": "inc_dec_this_field_u32",
                        "field_offset": disp,
                        "op": i0.mnemonic,
                        "delta": delta,
                        "stack_cleanup": ret_imm,
                    }

            # 13b. bitop_this_field_const: `and/or dword/byte ptr [ecx + disp], imm ; ret [N]`
            if i0.mnemonic in ("and", "or"):
                imm = _is_imm(op1)
                if imm is not None:
                    d4 = _is_base_disp_mem(op0, X86_REG_ECX, 4)
                    if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                        return {
                            "family": "bitop_this_field_const",
                            "field_offset": d4,
                            "field_width": 4,
                            "op": i0.mnemonic,
                            "mask": imm & 0xFFFFFFFF,
                            "stack_cleanup": ret_imm,
                        }
                    d1 = _is_base_disp_mem(op0, X86_REG_ECX, 1)
                    if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET:
                        return {
                            "family": "bitop_this_field_const",
                            "field_offset": d1,
                            "field_width": 1,
                            "op": i0.mnemonic,
                            "mask": imm & 0xFF,
                            "stack_cleanup": ret_imm,
                        }

    # 2-instruction body forms
    if len(body) == 2:
        i0, i1 = body[0], body[1]
        if len(i0.operands) == 2 and len(i1.operands) == 2:
            if i0.mnemonic == "mov" and i1.mnemonic == "mov":
                reg = _is_reg(i0.operands[0])
                arg0_u32 = _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4)

                # 14. set_this_field_u32: `mov reg, [esp + 4] ; mov [ecx + disp], reg ; ret 4`
                if ret_imm == 4 and reg in (X86_REG_EAX, X86_REG_EDX) and arg0_u32 == 0:
                    field_disp = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 4)
                    if (
                        field_disp is not None
                        and 0 <= field_disp <= MAX_FIELD_OFFSET
                        and (field_disp % 4) == 0
                        and _is_reg(i1.operands[1], reg) is not None
                    ):
                        return {
                            "family": "set_this_field_u32",
                            "field_offset": field_disp,
                            "stack_cleanup": 4,
                        }

                # 14b. set_this_field_u8 / set_this_field_u16
                arg0_u8 = _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 1)
                if reg in (X86_REG_AL, X86_REG_DL) and arg0_u8 == 0:
                    field_disp = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 1)
                    if (
                        field_disp is not None
                        and 0 <= field_disp <= MAX_FIELD_OFFSET
                        and _is_reg(i1.operands[1], reg) is not None
                    ):
                        return {
                            "family": "set_this_field_u8",
                            "field_offset": field_disp,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }
                arg0_u16 = _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 2)
                if reg in (X86_REG_AX, X86_REG_DX) and arg0_u16 == 0:
                    field_disp = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 2)
                    if (
                        field_disp is not None
                        and 0 <= field_disp <= MAX_FIELD_OFFSET
                        and (field_disp % 2) == 0
                        and _is_reg(i1.operands[1], reg) is not None
                    ):
                        return {
                            "family": "set_this_field_u16",
                            "field_offset": field_disp,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

                # 15. return_arg0_field_u32 / u8 / u16
                if reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX) and arg0_u32 == 0:
                    if _is_reg(i1.operands[0], X86_REG_EAX) is not None:
                        field_disp = _is_base_disp_mem(i1.operands[1], reg, 4)
                        if (
                            field_disp is not None
                            and 0 <= field_disp <= MAX_FIELD_OFFSET
                            and (field_disp % 4) == 0
                        ):
                            return {
                                "family": "return_arg0_field_u32",
                                "field_offset": field_disp,
                                "arg_count": max(ret_imm // 4, 1),
                                "stack_cleanup": ret_imm,
                            }
                    if _is_reg(i1.operands[0], X86_REG_AL) is not None:
                        field_disp = _is_base_disp_mem(i1.operands[1], reg, 1)
                        if field_disp is not None and 0 <= field_disp <= MAX_FIELD_OFFSET:
                            return {
                                "family": "return_arg0_field_u8",
                                "field_offset": field_disp,
                                "zero_extend": False,
                                "eax_had_ptr": reg == X86_REG_EAX,
                                "arg_count": max(ret_imm // 4, 1),
                                "stack_cleanup": ret_imm,
                            }
                    if _is_reg(i1.operands[0], X86_REG_AX) is not None and reg != X86_REG_EAX:
                        field_disp = _is_base_disp_mem(i1.operands[1], reg, 2)
                        if field_disp is not None and 0 <= field_disp <= MAX_FIELD_OFFSET and (field_disp % 2) == 0:
                            return {
                                "family": "return_arg0_field_u16",
                                "field_offset": field_disp,
                                "arg_count": max(ret_imm // 4, 1),
                                "stack_cleanup": ret_imm,
                            }

                # 16. set_global_u32: `mov reg, [esp/ebp + arg0] ; mov [abs_va], reg ; ret [N]`
                if reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX) and arg0_u32 == 0:
                    gva32 = _is_abs_mem(i1.operands[0], 4)
                    if _valid_data_va(gva32, data_ranges, align=4) and _is_reg(i1.operands[1], reg) is not None:
                        return {
                            "family": "set_global_u32",
                            "global_va": hex32(int(gva32)),
                            "global_width": 4,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

                # 17. set_global_u8: `mov r8, byte ptr [esp/ebp + arg0] ; mov [abs_va], r8 ; ret [N]`
                if reg in (X86_REG_AL, X86_REG_CL, X86_REG_DL) and arg0_u8 == 0:
                    gva8 = _is_abs_mem(i1.operands[0], 1)
                    if _valid_data_va(gva8, data_ranges, align=1) and _is_reg(i1.operands[1], reg) is not None:
                        return {
                            "family": "set_global_u8",
                            "global_va": hex32(int(gva8)),
                            "global_width": 1,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

            # 15b. return_arg0_field_u8/u16 via movzx: `mov reg, [esp+4] ; movzx eax, byte/word ptr [reg+d]`
            if i0.mnemonic == "mov" and i1.mnemonic == "movzx":
                reg = _is_reg(i0.operands[0])
                if (
                    reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX)
                    and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
                    and _is_reg(i1.operands[0], X86_REG_EAX) is not None
                ):
                    d1 = _is_base_disp_mem(i1.operands[1], reg, 1)
                    if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET:
                        return {
                            "family": "return_arg0_field_u8",
                            "field_offset": d1,
                            "zero_extend": True,
                            "eax_had_ptr": False,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }
                    d2 = _is_base_disp_mem(i1.operands[1], reg, 2)
                    if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 2) == 0:
                        return {
                            "family": "return_arg0_field_u16",
                            "field_offset": d2,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

            # 18. chain_this_ptr_field_u32 / chain_this_ptr_field_u8
            if i0.mnemonic == "mov" and _is_reg(i0.operands[0], X86_REG_EAX) is not None:
                d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET and (d1 % 4) == 0:
                    if i1.mnemonic == "mov" and _is_reg(i1.operands[0], X86_REG_EAX) is not None:
                        d2 = _is_base_disp_mem(i1.operands[1], X86_REG_EAX, 4)
                        if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                            return {
                                "family": "chain_this_ptr_field_u32",
                                "ptr_offset": d1,
                                "field_offset": d2,
                                "stack_cleanup": ret_imm,
                            }
                    if (
                        (i1.mnemonic == "mov" and _is_reg(i1.operands[0], X86_REG_AL) is not None)
                        or (i1.mnemonic == "movzx" and _is_reg(i1.operands[0], X86_REG_EAX) is not None)
                    ):
                        d2 = _is_base_disp_mem(i1.operands[1], X86_REG_EAX, 1)
                        if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET:
                            return {
                                "family": "chain_this_ptr_field_u8",
                                "ptr_offset": d1,
                                "field_offset": d2,
                                "zero_extend": i1.mnemonic == "movzx",
                                "stack_cleanup": ret_imm,
                            }

            # 19. set_this_field_f32 / set_global_f32
            if i0.mnemonic == "movss" and i1.mnemonic == "movss":
                if (
                    _is_reg(i0.operands[0], X86_REG_XMM0) is not None
                    and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
                    and _is_reg(i1.operands[1], X86_REG_XMM0) is not None
                ):
                    if ret_imm == 4:
                        field_disp = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 4)
                        if field_disp is not None and 0 <= field_disp <= MAX_FIELD_OFFSET and (field_disp % 4) == 0:
                            return {
                                "family": "set_this_field_f32",
                                "field_offset": field_disp,
                                "stack_cleanup": 4,
                            }
                    gva32 = _is_abs_mem(i1.operands[0], 4)
                    if _valid_data_va(gva32, data_ranges, align=4):
                        return {
                            "family": "set_global_f32",
                            "global_va": hex32(int(gva32)),
                            "global_width": 4,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

            # 20. return_arg0_add_imm: `mov eax, [esp/ebp + arg0] ; add eax, imm ; ret [N]`
            if i0.mnemonic == "mov" and i1.mnemonic == "add":
                if (
                    _is_reg(i0.operands[0], X86_REG_EAX) is not None
                    and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
                    and _is_reg(i1.operands[0], X86_REG_EAX) is not None
                ):
                    imm = _is_imm(i1.operands[1])
                    if imm is not None:
                        return {
                            "family": "return_arg0_add_imm",
                            "delta": imm & 0xFFFFFFFF,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

            # 20b. return_this_field_add_imm: `mov eax, [ecx + d] ; add/sub eax, imm ; ret [N]`
            if i0.mnemonic == "mov" and i1.mnemonic in ("add", "sub"):
                if _is_reg(i0.operands[0], X86_REG_EAX) is not None and _is_reg(i1.operands[0], X86_REG_EAX) is not None:
                    d = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                    imm = _is_imm(i1.operands[1])
                    if d is not None and 0 <= d <= MAX_FIELD_OFFSET and (d % 4) == 0 and imm is not None:
                        delta = imm & 0xFFFFFFFF if i1.mnemonic == "add" else (-imm) & 0xFFFFFFFF
                        return {
                            "family": "return_this_field_add_imm",
                            "field_offset": d,
                            "delta": delta,
                            "stack_cleanup": ret_imm,
                        }

            # 20c. return_this_field_diff: `mov eax, [ecx + d2] ; sub eax, [ecx + d1] ; ret [N]`
            if i0.mnemonic == "mov" and i1.mnemonic == "sub":
                if _is_reg(i0.operands[0], X86_REG_EAX) is not None and _is_reg(i1.operands[0], X86_REG_EAX) is not None:
                    d2 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                    d1 = _is_base_disp_mem(i1.operands[1], X86_REG_ECX, 4)
                    if (
                        d1 is not None
                        and d2 is not None
                        and 0 <= d1 <= MAX_FIELD_OFFSET
                        and 0 <= d2 <= MAX_FIELD_OFFSET
                        and (d1 % 4) == 0
                        and (d2 % 4) == 0
                    ):
                        return {
                            "family": "return_this_field_diff",
                            "end_offset": d2,
                            "begin_offset": d1,
                            "stack_cleanup": ret_imm,
                        }

            # 20d. return_this_field_and_u32 / return_this_field_and_u8
            if i0.mnemonic in ("mov", "movzx") and i1.mnemonic == "and":
                imm = _is_imm(i1.operands[1])
                if imm is not None:
                    if i0.mnemonic == "mov" and _is_reg(i0.operands[0], X86_REG_EAX) is not None and _is_reg(i1.operands[0], X86_REG_EAX) is not None:
                        d4 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                        if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                            return {
                                "family": "return_this_field_and_u32",
                                "field_offset": d4,
                                "mask": imm & 0xFFFFFFFF,
                                "stack_cleanup": ret_imm,
                            }
                    if (
                        (i0.mnemonic == "mov" and _is_reg(i0.operands[0], X86_REG_AL) is not None and _is_reg(i1.operands[0], X86_REG_AL) is not None)
                        or (i0.mnemonic == "movzx" and _is_reg(i0.operands[0], X86_REG_EAX) is not None and _is_reg(i1.operands[0], X86_REG_EAX) is not None)
                    ):
                        d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 1)
                        if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET:
                            return {
                                "family": "return_this_field_and_u8",
                                "field_offset": d1,
                                "mask": imm & 0xFF,
                                "stack_cleanup": ret_imm,
                            }

            # 20e. add_this_field_u32: `mov reg, [esp + 4] ; add/sub dword ptr [ecx + d], reg ; ret [N]`
            if i0.mnemonic == "mov" and i1.mnemonic in ("add", "sub"):
                reg = _is_reg(i0.operands[0])
                if (
                    reg in (X86_REG_EAX, X86_REG_EDX)
                    and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
                    and _is_reg(i1.operands[1], reg) is not None
                ):
                    d4 = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 4)
                    if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                        return {
                            "family": "add_this_field_u32",
                            "field_offset": d4,
                            "op": i1.mnemonic,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }

            # 20f. test_this_field_bool (2-insn): `test [ecx + d], imm ; setne/sete al ; ret [N]`
            if (
                i0.mnemonic == "test"
                and i1.mnemonic in ("sete", "setne")
                and len(i1.operands) == 1
                and _is_reg(i1.operands[0], X86_REG_AL) is not None
            ):
                imm = _is_imm(i0.operands[1])
                if imm is not None:
                    d4 = _is_base_disp_mem(i0.operands[0], X86_REG_ECX, 4)
                    if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                        return {
                            "family": "test_this_field_bool",
                            "field_offset": d4,
                            "field_width": 4,
                            "mask": imm & 0xFFFFFFFF,
                            "op": i1.mnemonic,
                            "eax_high_from_field": False,
                            "stack_cleanup": ret_imm,
                        }
                    d1 = _is_base_disp_mem(i0.operands[0], X86_REG_ECX, 1)
                    if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET:
                        return {
                            "family": "test_this_field_bool",
                            "field_offset": d1,
                            "field_width": 1,
                            "mask": imm & 0xFF,
                            "op": i1.mnemonic,
                            "eax_high_from_field": False,
                            "stack_cleanup": ret_imm,
                        }

    # 3-instruction body forms
    if len(body) == 3:
        i0, i1, i2 = body[0], body[1], body[2]

        # 21. cmp_this_field_bool: `xor eax, eax ; cmp [ecx + d], eax/al/imm ; sete/setne al ; ret [N]`
        if (
            i0.mnemonic == "xor"
            and len(i0.operands) == 2
            and _is_reg(i0.operands[0], X86_REG_EAX) is not None
            and _is_reg(i0.operands[1], X86_REG_EAX) is not None
            and i1.mnemonic == "cmp"
            and len(i1.operands) == 2
            and i2.mnemonic in ("sete", "setne")
            and len(i2.operands) == 1
            and _is_reg(i2.operands[0], X86_REG_AL) is not None
        ):
            d4 = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 4)
            if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                if _is_reg(i1.operands[1], X86_REG_EAX) is not None:
                    return {
                        "family": "cmp_this_field_bool",
                        "field_offset": d4,
                        "field_width": 4,
                        "compare_value": 0,
                        "op": i2.mnemonic,
                        "stack_cleanup": ret_imm,
                    }
                imm = _is_imm(i1.operands[1])
                if imm is not None:
                    return {
                        "family": "cmp_this_field_bool",
                        "field_offset": d4,
                        "field_width": 4,
                        "compare_value": imm & 0xFFFFFFFF,
                        "op": i2.mnemonic,
                        "stack_cleanup": ret_imm,
                    }
            d1 = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 1)
            if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET:
                if _is_reg(i1.operands[1], X86_REG_AL) is not None:
                    return {
                        "family": "cmp_this_field_bool",
                        "field_offset": d1,
                        "field_width": 1,
                        "compare_value": 0,
                        "op": i2.mnemonic,
                        "stack_cleanup": ret_imm,
                    }
                imm = _is_imm(i1.operands[1])
                if imm is not None:
                    return {
                        "family": "cmp_this_field_bool",
                        "field_offset": d1,
                        "field_width": 1,
                        "compare_value": imm & 0xFF,
                        "op": i2.mnemonic,
                        "stack_cleanup": ret_imm,
                    }

        # 21b. test_this_field_bool (3-insn): `mov eax, [ecx+d] ; test eax, eax ; setne/sete al`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "test"
            and i2.mnemonic in ("sete", "setne")
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 1
            and _is_reg(i2.operands[0], X86_REG_AL) is not None
        ):
            if (
                _is_reg(i0.operands[0], X86_REG_EAX) is not None
                and _is_reg(i1.operands[0], X86_REG_EAX) is not None
                and _is_reg(i1.operands[1], X86_REG_EAX) is not None
            ):
                d4 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                if d4 is not None and 0 <= d4 <= MAX_FIELD_OFFSET and (d4 % 4) == 0:
                    return {
                        "family": "test_this_field_bool",
                        "field_offset": d4,
                        "field_width": 4,
                        "mask": 0xFFFFFFFF,
                        "op": i2.mnemonic,
                        "eax_high_from_field": True,
                        "stack_cleanup": ret_imm,
                    }

        # 22. return_this_bitfield_u8: `mov al, [ecx + d] ; shr al, k ; and al, mask ; ret [N]`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "shr"
            and i2.mnemonic == "and"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 2
            and _is_reg(i0.operands[0], X86_REG_AL) is not None
            and _is_reg(i1.operands[0], X86_REG_AL) is not None
            and _is_reg(i2.operands[0], X86_REG_AL) is not None
        ):
            d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 1)
            sh = _is_imm(i1.operands[1])
            msk = _is_imm(i2.operands[1])
            if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET and sh is not None and msk is not None and 0 <= sh <= 7:
                return {
                    "family": "return_this_bitfield_u8",
                    "field_offset": d1,
                    "shift": sh & 0xFF,
                    "mask": msk & 0xFF,
                    "stack_cleanup": ret_imm,
                }

        # 23. return_this_field_diff_shr: `mov eax, [ecx + d2] ; sub eax, [ecx + d1] ; sar eax, k ; ret [N]`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "sub"
            and i2.mnemonic == "sar"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 2
            and _is_reg(i0.operands[0], X86_REG_EAX) is not None
            and _is_reg(i1.operands[0], X86_REG_EAX) is not None
            and _is_reg(i2.operands[0], X86_REG_EAX) is not None
        ):
            d2 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
            d1 = _is_base_disp_mem(i1.operands[1], X86_REG_ECX, 4)
            sh = _is_imm(i2.operands[1])
            if (
                d1 is not None
                and d2 is not None
                and 0 <= d1 <= MAX_FIELD_OFFSET
                and 0 <= d2 <= MAX_FIELD_OFFSET
                and (d1 % 4) == 0
                and (d2 % 4) == 0
                and sh is not None
                and 1 <= sh <= 31
            ):
                return {
                    "family": "return_this_field_diff_shr",
                    "end_offset": d2,
                    "begin_offset": d1,
                    "shift": sh,
                    "stack_cleanup": ret_imm,
                }

        # 23b. chain2_this_ptr_field_u32 / u8: `mov r1, [ecx+d1] ; mov r2, [r1+d2] ; mov eax/al, [r2+d3]`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "mov"
            and i2.mnemonic in ("mov", "movzx")
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 2
        ):
            r1 = _is_reg(i0.operands[0])
            r2 = _is_reg(i1.operands[0])
            if r1 in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX) and r2 in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                d2 = _is_base_disp_mem(i1.operands[1], r1, 4)
                if (
                    d1 is not None
                    and d2 is not None
                    and 0 <= d1 <= MAX_FIELD_OFFSET
                    and 0 <= d2 <= MAX_FIELD_OFFSET
                    and (d1 % 4) == 0
                    and (d2 % 4) == 0
                ):
                    if i2.mnemonic == "mov" and _is_reg(i2.operands[0], X86_REG_EAX) is not None:
                        d3 = _is_base_disp_mem(i2.operands[1], r2, 4)
                        if d3 is not None and 0 <= d3 <= MAX_FIELD_OFFSET and (d3 % 4) == 0:
                            return {
                                "family": "chain2_this_ptr_field_u32",
                                "ptr1_offset": d1,
                                "ptr2_offset": d2,
                                "field_offset": d3,
                                "stack_cleanup": ret_imm,
                            }
                    if (
                        (i2.mnemonic == "mov" and _is_reg(i2.operands[0], X86_REG_AL) is not None and r2 == X86_REG_EAX)
                        or (i2.mnemonic == "movzx" and _is_reg(i2.operands[0], X86_REG_EAX) is not None)
                    ):
                        d3 = _is_base_disp_mem(i2.operands[1], r2, 1)
                        if d3 is not None and 0 <= d3 <= MAX_FIELD_OFFSET:
                            return {
                                "family": "chain2_this_ptr_field_u8",
                                "ptr1_offset": d1,
                                "ptr2_offset": d2,
                                "field_offset": d3,
                                "zero_extend": i2.mnemonic == "movzx",
                                "stack_cleanup": ret_imm,
                            }

        # 23c. chain_this_ptr_set_f32 / chain_this_ptr_set_u32
        if (
            i0.mnemonic == "mov"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 2
            and _is_reg(i0.operands[0]) in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX)
        ):
            r_ptr = _is_reg(i0.operands[0])
            d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
            if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET and (d1 % 4) == 0:
                if (
                    i1.mnemonic == "movss"
                    and i2.mnemonic == "movss"
                    and _is_reg(i1.operands[0], X86_REG_XMM0) is not None
                    and _arg_slot_index(i1.operands[1], arg_base_reg, arg_base_off, 4) == 0
                    and _is_reg(i2.operands[1], X86_REG_XMM0) is not None
                ):
                    d2 = _is_base_disp_mem(i2.operands[0], r_ptr, 4)
                    if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                        return {
                            "family": "chain_this_ptr_set_f32",
                            "ptr_offset": d1,
                            "field_offset": d2,
                            "arg_count": max(ret_imm // 4, 1),
                            "stack_cleanup": ret_imm,
                        }
                if i1.mnemonic == "mov" and i2.mnemonic == "mov":
                    r_val = _is_reg(i1.operands[0])
                    if (
                        r_val in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX)
                        and r_val != r_ptr
                        and _arg_slot_index(i1.operands[1], arg_base_reg, arg_base_off, 4) == 0
                        and _is_reg(i2.operands[1], r_val) is not None
                    ):
                        d2 = _is_base_disp_mem(i2.operands[0], r_ptr, 4)
                        if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                            return {
                                "family": "chain_this_ptr_set_u32",
                                "ptr_offset": d1,
                                "field_offset": d2,
                                "arg_count": max(ret_imm // 4, 1),
                                "stack_cleanup": ret_imm,
                            }

        # 23d. return_this_indexed_ptr: `mov eax, [esp+4] ; mov ecx, [ecx+d] ; lea eax, [ecx + eax*scale]`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "mov"
            and i2.mnemonic == "lea"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 2
            and _is_reg(i2.operands[0], X86_REG_EAX) is not None
            and i2.operands[1].type == X86_OP_MEM
            and i2.operands[1].mem.segment == X86_REG_INVALID
        ):
            r_idx = _is_reg(i0.operands[0])
            r_base = _is_reg(i1.operands[0])
            if (
                r_idx in (X86_REG_EAX, X86_REG_EDX)
                and r_base in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX)
                and r_idx != r_base
                and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
            ):
                d_base = _is_base_disp_mem(i1.operands[1], X86_REG_ECX, 4)
                mem = i2.operands[1].mem
                if (
                    d_base is not None
                    and 0 <= d_base <= MAX_FIELD_OFFSET
                    and (d_base % 4) == 0
                    and mem.base == r_base
                    and mem.index == r_idx
                    and mem.scale in (1, 2, 4, 8)
                ):
                    return {
                        "family": "return_this_indexed_ptr",
                        "field_offset": d_base,
                        "stride": int(mem.scale),
                        "disp": int(mem.disp) & 0xFFFFFFFF,
                        "arg_count": max(ret_imm // 4, 1),
                        "stack_cleanup": ret_imm,
                    }
            # Also handle swapped order: `mov eax, [ecx+d] ; mov ecx, [esp+4] ; lea eax, [eax + ecx*scale]`
            r_base2 = _is_reg(i0.operands[0])
            r_idx2 = _is_reg(i1.operands[0])
            if (
                r_base2 in (X86_REG_EAX, X86_REG_EDX)
                and r_idx2 in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX)
                and r_idx2 != r_base2
                and _arg_slot_index(i1.operands[1], arg_base_reg, arg_base_off, 4) == 0
            ):
                d_base = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                mem = i2.operands[1].mem
                if (
                    d_base is not None
                    and 0 <= d_base <= MAX_FIELD_OFFSET
                    and (d_base % 4) == 0
                    and mem.base == r_base2
                    and mem.index == r_idx2
                    and mem.scale in (1, 2, 4, 8)
                ):
                    return {
                        "family": "return_this_indexed_ptr",
                        "field_offset": d_base,
                        "stride": int(mem.scale),
                        "disp": int(mem.disp) & 0xFFFFFFFF,
                        "arg_count": max(ret_imm // 4, 1),
                        "stack_cleanup": ret_imm,
                    }

    # 5-instruction cmp_this_two_fields_bool: `mov eax, [ecx+d1] ; xor edx, edx ; cmp eax, [ecx+d2] ; setne/sete dl ; mov al, dl`
    if len(body) == 5:
        i0, i1, i2, i3, i4 = body
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "xor"
            and i2.mnemonic == "cmp"
            and i3.mnemonic in ("sete", "setne")
            and i4.mnemonic == "mov"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 2
            and len(i3.operands) == 1
            and len(i4.operands) == 2
            and _is_reg(i0.operands[0], X86_REG_EAX) is not None
            and _is_reg(i1.operands[0], X86_REG_EDX) is not None
            and _is_reg(i1.operands[1], X86_REG_EDX) is not None
            and _is_reg(i2.operands[0], X86_REG_EAX) is not None
            and _is_reg(i3.operands[0], X86_REG_DL) is not None
            and _is_reg(i4.operands[0], X86_REG_AL) is not None
            and _is_reg(i4.operands[1], X86_REG_DL) is not None
        ):
            d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
            d2 = _is_base_disp_mem(i2.operands[1], X86_REG_ECX, 4)
            if (
                d1 is not None
                and d2 is not None
                and 0 <= d1 <= MAX_FIELD_OFFSET
                and 0 <= d2 <= MAX_FIELD_OFFSET
                and (d1 % 4) == 0
                and (d2 % 4) == 0
            ):
                return {
                    "family": "cmp_this_two_fields_bool",
                    "field1_offset": d1,
                    "field2_offset": d2,
                    "op": i3.mnemonic,
                    "stack_cleanup": ret_imm,
                }

    # 7-or-8-instruction EASTL .size() signed division:
    # `mov edx, [ecx+d2] ; sub edx, [ecx+d1] ; mov eax, magic ; imul edx ; [sar edx, sh] ; mov eax, edx ; shr eax, 31 ; add eax, edx`
    if len(body) in (7, 8):
        if (
            body[0].mnemonic == "mov"
            and body[1].mnemonic == "sub"
            and body[2].mnemonic == "mov"
            and body[3].mnemonic == "imul"
            and len(body[0].operands) == 2
            and len(body[1].operands) == 2
            and len(body[2].operands) == 2
            and len(body[3].operands) == 1
            and _is_reg(body[0].operands[0], X86_REG_EDX) is not None
            and _is_reg(body[1].operands[0], X86_REG_EDX) is not None
            and _is_reg(body[2].operands[0], X86_REG_EAX) is not None
            and _is_reg(body[3].operands[0], X86_REG_EDX) is not None
        ):
            d2 = _is_base_disp_mem(body[0].operands[1], X86_REG_ECX, 4)
            d1 = _is_base_disp_mem(body[1].operands[1], X86_REG_ECX, 4)
            magic = _is_imm(body[2].operands[1])
            tail_idx = 4
            sh = 0
            ok_div = True
            if len(body) == 8:
                if (
                    body[4].mnemonic == "sar"
                    and len(body[4].operands) == 2
                    and _is_reg(body[4].operands[0], X86_REG_EDX) is not None
                    and _is_imm(body[4].operands[1]) is not None
                    and 1 <= _is_imm(body[4].operands[1]) <= 31
                ):
                    sh = int(_is_imm(body[4].operands[1]))
                    tail_idx = 5
                else:
                    ok_div = False
            if (
                ok_div
                and d1 is not None
                and d2 is not None
                and magic is not None
                and 0 <= d1 <= MAX_FIELD_OFFSET
                and 0 <= d2 <= MAX_FIELD_OFFSET
                and (d1 % 4) == 0
                and (d2 % 4) == 0
                and body[tail_idx].mnemonic == "mov"
                and body[tail_idx + 1].mnemonic == "shr"
                and body[tail_idx + 2].mnemonic == "add"
                and len(body[tail_idx].operands) == 2
                and len(body[tail_idx + 1].operands) == 2
                and len(body[tail_idx + 2].operands) == 2
                and _is_reg(body[tail_idx].operands[0], X86_REG_EAX) is not None
                and _is_reg(body[tail_idx].operands[1], X86_REG_EDX) is not None
                and _is_reg(body[tail_idx + 1].operands[0], X86_REG_EAX) is not None
                and _is_imm(body[tail_idx + 1].operands[1]) == 31
                and _is_reg(body[tail_idx + 2].operands[0], X86_REG_EAX) is not None
                and _is_reg(body[tail_idx + 2].operands[1], X86_REG_EDX) is not None
            ):
                return {
                    "family": "return_this_field_diff_div",
                    "end_offset": d2,
                    "begin_offset": d1,
                    "magic": magic & 0xFFFFFFFF,
                    "shift": sh,
                    "stack_cleanup": ret_imm,
                }

    # 24. Straight-line tiny constructors, copiers & multi-field setters (`init_this_fields_*`, `init_arg0_fields`)
    init_this = _match_init_fields(
        body,
        target_mode="this",
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        has_ebp_frame=has_ebp_frame,
        data_ranges=data_ranges,
        rdata_secs=rdata_secs,
    )
    if init_this is not None:
        return init_this

    init_arg0 = _match_init_fields(
        body,
        target_mode="arg0",
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        has_ebp_frame=has_ebp_frame,
        data_ranges=data_ranges,
        rdata_secs=rdata_secs,
    )
    if init_arg0 is not None:
        return init_arg0

    init_arg1 = _match_init_fields(
        body,
        target_mode="arg1",
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        has_ebp_frame=has_ebp_frame,
        data_ranges=data_ranges,
        rdata_secs=rdata_secs,
    )
    if init_arg1 is not None:
        return init_arg1

    # 25. General pure read-only straight-line integer expression returning EAX
    pure_expr = _match_pure_expr(
        body,
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        has_ebp_frame=has_ebp_frame,
        rdata_secs=rdata_secs,
    )
    if pure_expr is not None:
        return pure_expr

    return {
        "family": "other",
        "mnemonic_signature": " ; ".join(ins.mnemonic for ins in insns[:8]),
    }


def scan_leaf_functions(
    pe_path: Path,
    *,
    exclude_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
) -> dict[str, Any]:
    """Scan all `.text` `call rel32` targets in a Win32 PE32 binary and classify leaf shapes."""
    pe_bytes = pe_path.read_bytes()
    image_sha = sha256_hex(pe_bytes)
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    functions_out: list[dict[str, Any]] = []
    family_counts: Counter[str] = Counter()
    other_sigs: Counter[str] = Counter()

    try:
        call_counts, text_bytes, text_va_base, valid_len = extract_text_call_targets(
            pe, exclude_ranges=exclude_ranges
        )
        data_ranges = _non_exec_data_ranges(pe)
        rdata_secs = _readonly_data_sections(pe)

        for va in sorted(call_counts):
            insns, end_va, raw = _disasm_from_text(
                text_bytes, text_va_base, valid_len, md, va
            )
            cls_info = classify_leaf_function(
                insns, data_ranges=data_ranges, rdata_secs=rdata_secs
            )
            fam = cls_info["family"]
            family_counts[fam] += 1
            if fam == "other":
                other_sigs[cls_info.get("mnemonic_signature", "")] += 1

            entry: dict[str, Any] = {
                "va": hex32(va),
                "end_va": hex32(end_va),
                "size": len(raw),
                "sha256": sha256_hex(raw),
                "callsite_count": call_counts[va],
                "family": fam,
                "auto_emittable": fam in AUTO_EMITTABLE_FAMILIES,
                "disasm": " ; ".join(f"{ins.mnemonic} {ins.op_str}".strip() for ins in insns[:6]),
            }
            for k, v in cls_info.items():
                if k != "family":
                    entry[k] = v
            functions_out.append(entry)
    finally:
        pe.close()

    total_candidates = len(functions_out)
    classified_count = sum(cnt for fam, cnt in family_counts.items() if fam != "other")
    pct = round((100.0 * classified_count / total_candidates), 2) if total_candidates else 0.0

    ordered_counts: dict[str, int] = {}
    for fam in sorted(family_counts, key=lambda f: (-family_counts[f], f)):
        ordered_counts[fam] = family_counts[fam]

    return {
        "schema": CENSUS_SCHEMA,
        "image": pe_path.name,
        "image_sha256": image_sha,
        "exclude_ranges": [[hex32(lo), hex32(hi)] for lo, hi in exclude_ranges],
        "total_candidates": total_candidates,
        "classified_functions": classified_count,
        "auto_emittable_functions": classified_count,
        "classified_percent": pct,
        "family_counts": ordered_counts,
        "other_signatures": dict(other_sigs.most_common(25)),
        "functions": functions_out,
    }


def _symbol_name_for_function(func: dict[str, Any], used: set[str]) -> str:
    va_hex = func["va"][2:]
    base = f"bulk_leaf_{va_hex}"
    name = base
    suffix = 2
    while name in used:
        name = f"{base}_{suffix}"
        suffix += 1
    used.add(name)
    return name


def load_profile_region_vas(profile_path: Path) -> set[int]:
    """Load all region start VAs from an existing reconstruction profile JSON."""
    data = json.loads(profile_path.read_text(encoding="utf-8"))
    return {parse_int(spec["start"]) for spec in data.get("regions", {}).values()}


def _scenario_arg_val(sc_idx: int, func_idx: int, arg_idx: int) -> int:
    return (0xCAFE0000 + sc_idx * 0x10000 + func_idx * 17 + arg_idx * 131 + 3) & 0xFFFFFFFF


def _emit_read_field_expr(obj_expr: str, off: int, sz: int, signed: bool = False) -> str:
    w = off // 4
    sh = (off % 4) * 8
    if sz == 4:
        return f"{obj_expr}->words[{w}u]"
    if sz == 2:
        raw = f"({obj_expr}->words[{w}u] & 0xFFFFu)" if sh == 0 else f"(({obj_expr}->words[{w}u] >> {sh}u) & 0xFFFFu)"
        if signed:
            return f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>({raw})))"
        return raw
    raw = f"({obj_expr}->words[{w}u] & 0xFFu)" if sh == 0 else f"(({obj_expr}->words[{w}u] >> {sh}u) & 0xFFu)"
    if signed:
        return f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>({raw})))"
    return raw


def _emit_store_stmt(
    target_expr: str,
    store: dict[str, Any],
    *,
    global_va_to_param: dict[str, str] | None = None,
) -> str:
    off = int(store["offset"])
    sz = int(store["size"])
    word_idx = off // 4
    shift = (off % 4) * 8
    kind = store["kind"]

    if kind == "add_const":
        return f"    {target_expr}->words[{word_idx}u] += {hex32(int(store['value']))}u;"
    if kind == "and_const":
        if sz == 4:
            return f"    {target_expr}->words[{word_idx}u] &= {hex32(int(store['value']))}u;"
        mask = (1 << (sz * 8)) - 1
        keep = (~(mask << shift)) & 0xFFFFFFFF
        full_mask = keep | ((int(store["value"]) & mask) << shift)
        return f"    {target_expr}->words[{word_idx}u] &= {hex32(full_mask)}u;"
    if kind == "or_const":
        if sz == 4:
            return f"    {target_expr}->words[{word_idx}u] |= {hex32(int(store['value']))}u;"
        mask = (1 << (sz * 8)) - 1
        or_val = (int(store["value"]) & mask) << shift
        return f"    {target_expr}->words[{word_idx}u] |= {hex32(or_val)}u;"
    if kind == "self_ptr":
        poff = int(store["ptr_offset"])
        return (
            f"    {target_expr}->words[{word_idx}u] = "
            f"static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>({target_expr})) + {poff}u;"
        )
    if kind == "global_u32":
        gparam = (global_va_to_param or {})[store["global_va"]]
        return f"    {target_expr}->words[{word_idx}u] = *{gparam};"

    if kind == "const":
        val_expr = f"{hex32(int(store['value']))}u"
    elif kind == "arg":
        val_expr = f"arg{int(store['arg_index'])}"
    elif kind == "ptr_arg_field":
        val_expr = _emit_read_field_expr(f"arg{int(store['arg_index'])}", int(store["src_offset"]), sz)
    elif kind == "this_field":
        val_expr = _emit_read_field_expr("self", int(store["src_offset"]), sz)
    else:
        raise ValueError(f"unsupported store kind: {kind}")

    if sz == 4:
        return f"    {target_expr}->words[{word_idx}u] = {val_expr};"
    if sz == 2:
        mask = (~(0xFFFF << shift)) & 0xFFFFFFFF
        rhs = f"({val_expr} & 0xFFFFu)" if shift == 0 else f"(({val_expr} & 0xFFFFu) << {shift}u)"
        return (
            f"    {target_expr}->words[{word_idx}u] = "
            f"({target_expr}->words[{word_idx}u] & {hex32(mask)}u) | {rhs};"
        )
    mask = (~(0xFF << shift)) & 0xFFFFFFFF
    rhs = f"({val_expr} & 0xFFu)" if shift == 0 else f"(({val_expr} & 0xFFu) << {shift}u)"
    return (
        f"    {target_expr}->words[{word_idx}u] = "
        f"({target_expr}->words[{word_idx}u] & {hex32(mask)}u) | {rhs};"
    )


def _jcc_to_cpp_cond(jcc: str, lhs: str, rhs: str) -> str:
    if jcc in ("je", "jz"):
        return f"({lhs} == {rhs})"
    if jcc in ("jne", "jnz"):
        return f"({lhs} != {rhs})"
    if jcc == "ja":
        return f"({lhs} > {rhs})"
    if jcc == "jae":
        return f"({lhs} >= {rhs})"
    if jcc == "jb":
        return f"({lhs} < {rhs})"
    if jcc == "jbe":
        return f"({lhs} <= {rhs})"
    if jcc == "jg":
        return f"(static_cast<std::int32_t>({lhs}) > static_cast<std::int32_t>({rhs}))"
    if jcc == "jge":
        return f"(static_cast<std::int32_t>({lhs}) >= static_cast<std::int32_t>({rhs}))"
    if jcc == "jl":
        return f"(static_cast<std::int32_t>({lhs}) < static_cast<std::int32_t>({rhs}))"
    if jcc == "jle":
        return f"(static_cast<std::int32_t>({lhs}) <= static_cast<std::int32_t>({rhs}))"
    raise ValueError(f"unsupported jcc: {jcc}")


def _prune_pure_expr_ops(ops: list[dict[str, Any]], ret_var: str) -> tuple[list[dict[str, Any]], set[str]]:
    live: set[str] = {ret_var}
    kept_rev: list[dict[str, Any]] = []
    for op in reversed(ops):
        k = op["op"]
        if k == "imul64":
            if op["dst_lo"] in live or op["dst_hi"] in live:
                kept_rev.append(op)
                live.add(op["a"])
                live.add(op["b"])
            continue
        if op["dst"] in live:
            kept_rev.append(op)
            for ref_key in ("a", "b", "hi", "lo"):
                if ref_key in op:
                    live.add(op[ref_key])
    kept_rev.reverse()
    return kept_rev, live


def _emit_pure_expr_lines(ops: list[dict[str, Any]], live: set[str] | None = None) -> list[str]:
    lines: list[str] = []
    for op in ops:
        k = op["op"]
        if k == "imul64":
            lines.append(
                f"    const std::int64_t {op['dst_lo']}_prod = "
                f"static_cast<std::int64_t>(static_cast<std::int32_t>({op['a']})) * "
                f"static_cast<std::int64_t>(static_cast<std::int32_t>({op['b']}));"
            )
            if live is None or op["dst_lo"] in live:
                lines.append(
                    f"    const std::uint32_t {op['dst_lo']} = static_cast<std::uint32_t>({op['dst_lo']}_prod & 0xFFFFFFFFll);"
                )
            if live is None or op["dst_hi"] in live:
                lines.append(
                    f"    const std::uint32_t {op['dst_hi']} = static_cast<std::uint32_t>(static_cast<std::uint64_t>({op['dst_lo']}_prod) >> 32u);"
                )
            continue
        dst = op["dst"]
        if k == "const":
            lines.append(f"    const std::uint32_t {dst} = {hex32(int(op['val']))}u;")
        elif k == "arg":
            lines.append(f"    const std::uint32_t {dst} = arg{int(op['index'])};")
        elif k == "arg_ext":
            bits = int(op["bits"])
            aexpr = f"arg{int(op['index'])}"
            if op.get("signed"):
                t_s = "std::int8_t" if bits == 8 else "std::int16_t"
                lines.append(
                    f"    const std::uint32_t {dst} = static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<{t_s}>({aexpr})));"
                )
            else:
                msk = "0xFFu" if bits == 8 else "0xFFFFu"
                lines.append(f"    const std::uint32_t {dst} = {aexpr} & {msk};")
        elif k == "load_this":
            expr = _emit_read_field_expr("self", int(op["offset"]), int(op["size"]), bool(op.get("signed", False)))
            lines.append(f"    const std::uint32_t {dst} = {expr};")
        elif k == "load_ptr_arg":
            expr = _emit_read_field_expr(f"arg{int(op['index'])}", int(op["offset"]), int(op["size"]), bool(op.get("signed", False)))
            lines.append(f"    const std::uint32_t {dst} = {expr};")
        elif k == "zext":
            msk = "0xFFu" if int(op["bits"]) == 8 else "0xFFFFu"
            lines.append(f"    const std::uint32_t {dst} = {op['a']} & {msk};")
        elif k == "sext":
            t_s = "std::int8_t" if int(op["bits"]) == 8 else "std::int16_t"
            lines.append(
                f"    const std::uint32_t {dst} = static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<{t_s}>({op['a']})));"
            )
        elif k == "cdq":
            lines.append(
                f"    const std::uint32_t {dst} = static_cast<std::uint32_t>(static_cast<std::int32_t>({op['a']}) >> 31);"
            )
        elif k == "neg":
            lines.append(f"    const std::uint32_t {dst} = 0u - {op['a']};")
        elif k == "not":
            lines.append(f"    const std::uint32_t {dst} = ~{op['a']};")
        elif k == "add":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} + {op['b']};")
        elif k == "add_imm":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} + {hex32(int(op['imm']))}u;")
        elif k == "sub":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} - {op['b']};")
        elif k == "and":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} & {op['b']};")
        elif k == "or":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} | {op['b']};")
        elif k == "xor":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} ^ {op['b']};")
        elif k == "mul":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} * {op['b']};")
        elif k == "mul_imm":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} * {int(op['imm'])}u;")
        elif k == "shl":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} << ({op['b']} & 31u);")
        elif k == "shr":
            lines.append(f"    const std::uint32_t {dst} = {op['a']} >> ({op['b']} & 31u);")
        elif k == "sar":
            lines.append(
                f"    const std::uint32_t {dst} = static_cast<std::uint32_t>(static_cast<std::int32_t>({op['a']}) >> ({op['b']} & 31u));"
            )
        elif k == "merge_low8":
            lines.append(
                f"    const std::uint32_t {dst} = ({op['hi']} & 0xFFFFFF00u) | ({op['lo']} & 0xFFu);"
            )
        elif k.startswith("set_"):
            cc = k[4:]
            a, b = op["a"], op["b"]
            if op["cmp_kind"] == "test":
                lhs, rhs = f"({a} & {b})", "0u"
            else:
                lhs, rhs = a, b
            cond = _jcc_to_cpp_cond("j" + cc, lhs, rhs)
            lines.append(f"    const std::uint32_t {dst} = {cond} ? 1u : 0u;")
        else:
            raise ValueError(f"unsupported pure expr op: {k}")
    return lines


def emit_declarative_profile(
    census: dict[str, Any],
    *,
    out_dir: Path,
    profile_name: str,
    offset: int = 0,
    limit: int | None = None,
    exclude_vas: set[int] | frozenset[int] | None = None,
) -> dict[str, Any]:
    """Auto-emit a declarative `win2win.reconstruction-profile.v1` profile for leaf functions."""
    if offset < 0:
        raise ValueError(f"--offset must be non-negative, got {offset}")
    if limit is not None and limit <= 0:
        raise ValueError(f"--limit must be positive, got {limit}")

    matched = [
        f
        for f in census.get("functions", ())
        if f.get("auto_emittable") and (not exclude_vas or parse_int(f["va"]) not in exclude_vas)
    ]
    matched = matched[offset:] if limit is None else matched[offset : offset + limit]
    if not matched:
        raise ValueError("no auto-emittable leaf functions found to emit for the requested slice")

    # Deterministic call order: u8-returning -> u16-returning -> 32-bit/chain/nop/mutating -> global writers.
    family_rank = {fam: i for i, fam in enumerate(AUTO_EMITTABLE_FAMILIES)}
    chain_u8_rank = family_rank["chain_this_ptr_field_u8"]

    def _exec_rank(f: dict[str, Any]) -> tuple[int, int]:
        r = family_rank.get(f["family"], 99)
        if f.get("eax_had_ptr") or f.get("eax_high_from_field"):
            r = max(r, chain_u8_rank)
        return (r, parse_int(f["va"]))

    ordered = sorted(matched, key=_exec_rank)

    out_dir.mkdir(parents=True, exist_ok=True)
    struct_name = f"{_pascal_case(profile_name)}Object"
    chain_struct_name = f"{_pascal_case(profile_name)}ChainHost"
    chain2_struct_name = f"{_pascal_case(profile_name)}ChainHost2"
    chain_mut_struct_name = f"{_pascal_case(profile_name)}MutChainHost"

    # Compute required object buffer sizes in 32-bit words (minimum 16 words = 64 bytes).
    max_needed_bytes = 64
    max_chain_host_bytes = 64
    max_chain_host2_bytes = 64
    max_chain_mut_host_bytes = 64
    for f in ordered:
        fam = f["family"]
        if fam in (
            "return_this_field_u32",
            "return_this_field_and_u32",
            "return_this_field_add_imm",
            "return_this_indexed_ptr",
            "return_arg0_field_u32",
            "set_this_field_u32",
            "set_this_field_f32",
            "set_this_field_const_u32",
            "inc_dec_this_field_u32",
            "add_this_field_u32",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam in ("return_this_field_u16", "return_arg0_field_u16", "set_this_field_u16"):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 2)
        elif fam in (
            "return_this_field_u8",
            "return_this_bitfield_u8",
            "return_this_field_and_u8",
            "return_arg0_field_u8",
            "set_this_field_u8",
            "set_this_field_const_u8",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 1)
        elif fam == "return_this_offset":
            max_needed_bytes = max(max_needed_bytes, int(f["this_offset"]) + 4)
        elif fam in ("return_this_field_diff", "return_this_field_diff_shr", "return_this_field_diff_div"):
            max_needed_bytes = max(
                max_needed_bytes,
                int(f["begin_offset"]) + 4,
                int(f["end_offset"]) + 4,
            )
        elif fam in ("cmp_this_field_bool", "test_this_field_bool", "bitop_this_field_const"):
            max_needed_bytes = max(
                max_needed_bytes, int(f["field_offset"]) + int(f["field_width"])
            )
        elif fam == "cmp_this_two_fields_bool":
            max_needed_bytes = max(
                max_needed_bytes, int(f["field1_offset"]) + 4, int(f["field2_offset"]) + 4
            )
        elif fam == "return_pure_expr_u32":
            max_needed_bytes = max(
                max_needed_bytes,
                int(f.get("max_this_bytes", 0)),
                int(f.get("max_ptr_arg_bytes", 0)),
            )
        elif fam == "eastl_deque_prev_ptr":
            max_needed_bytes = max(
                max_needed_bytes,
                int(f["cur_offset"]) + 4,
                int(f["beg_offset"]) + 4,
                int(f["node_offset"]) + 4,
            )
        elif fam in ("eastl_fill_u32_loop", "eastl_copy_u32_loop", "eastl_copy_backward_u32_loop"):
            max_needed_bytes = max(max_needed_bytes, int(f["stride"]) * 3)
        elif fam == "chain_this_ptr_field_u32":
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "chain_this_ptr_field_u8":
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 1)
        elif fam in ("chain2_this_ptr_field_u32", "chain2_this_ptr_field_u8"):
            max_chain_host2_bytes = max(max_chain_host2_bytes, int(f["ptr1_offset"]) + 4)
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr2_offset"]) + 4)
            max_needed_bytes = max(
                max_needed_bytes, int(f["field_offset"]) + (4 if fam.endswith("u32") else 1)
            )
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32"):
            max_chain_mut_host_bytes = max(max_chain_mut_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "null_check_chain_u32":
            mode = f["mode"]
            offs = f["offsets"]
            if mode == "this_1":
                max_chain_host_bytes = max(max_chain_host_bytes, int(offs[0]) + 4)
                max_needed_bytes = max(max_needed_bytes, int(offs[1]) + 4)
            elif mode == "this_2_ptr":
                max_chain_host2_bytes = max(max_chain_host2_bytes, int(offs[0]) + 4)
                max_chain_host_bytes = max(max_chain_host_bytes, int(offs[1]) + 4)
            elif mode == "this_2_val":
                max_chain_host2_bytes = max(max_chain_host2_bytes, int(offs[0]) + 4)
                max_chain_host_bytes = max(max_chain_host_bytes, int(offs[1]) + 4)
                max_needed_bytes = max(max_needed_bytes, int(offs[2]) + 4)
            elif mode == "arg0_1":
                max_needed_bytes = max(max_needed_bytes, int(offs[0]) + 4)
            elif mode == "arg0_2":
                max_chain_host_bytes = max(max_chain_host_bytes, int(offs[0]) + 4)
                max_needed_bytes = max(max_needed_bytes, int(offs[1]) + 4)
        elif fam in ("branch_cmp_return_u32", "branch_cmp_return_u8"):
            cm = f["cmp_mode"]
            if cm in ("this_imm", "arg0_imm"):
                max_needed_bytes = max(max_needed_bytes, int(f["cmp_offset"]) + int(f["cmp_width"]))
            elif cm == "this_imm_or2":
                for ck in ("cmp1", "cmp2"):
                    max_needed_bytes = max(max_needed_bytes, int(f[ck]["offset"]) + int(f[ck]["width"]))
            elif cm == "reg_expr":
                for side in ("lhs", "rhs"):
                    if f[side]["kind"] == "this_field":
                        max_needed_bytes = max(max_needed_bytes, int(f[side]["offset"]) + 4)
            for arm in ("fall_expr", "taken_expr"):
                if f[arm]["kind"] in ("this_field", "arg0_field"):
                    max_needed_bytes = max(max_needed_bytes, int(f[arm]["offset"]) + int(f[arm]["width"]))
        elif fam in (
            "init_this_fields_ret_this",
            "init_this_fields_void",
            "init_arg0_fields",
            "init_arg1_fields",
            "branch_guard_mutate_this",
            "branch_guard_mutate_arg0",
        ):
            if fam == "branch_guard_mutate_this":
                max_needed_bytes = max(max_needed_bytes, int(f["cmp_offset"]) + int(f["cmp_width"]))
            if fam == "branch_guard_mutate_arg0" and f.get("guard_mode") == "bitop_arg1":
                max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
            for s in f.get("stores", ()):
                max_needed_bytes = max(max_needed_bytes, int(s["offset"]) + int(s["size"]))
                if s["kind"] in ("ptr_arg_field", "this_field"):
                    max_needed_bytes = max(max_needed_bytes, int(s["src_offset"]) + int(s["size"]))

    obj_words = (max_needed_bytes + 3) // 4
    obj_bytes = obj_words * 4
    chain_host_words = (max_chain_host_bytes + 3) // 4
    chain_host_bytes = chain_host_words * 4
    chain_host2_words = (max_chain_host2_bytes + 3) // 4
    chain_host2_bytes = chain_host2_words * 4
    chain_mut_host_words = (max_chain_mut_host_bytes + 3) // 4
    chain_mut_host_bytes = chain_mut_host_words * 4
    mut_stride = max(0x1000, (obj_bytes + 0xFFF) & ~0xFFF)
    chain_mut_stride = max(0x1000, (chain_mut_host_bytes + 0xFFF) & ~0xFFF)

    used_syms: set[str] = set()
    plans: list[dict[str, Any]] = []
    mut_idx = 0
    chain_mut_idx = 0
    global_word_va_to_idx: dict[int, int] = {}
    unique_globals: list[tuple[str, int]] = []
    written_global_indices: list[int] = []
    written_global_set: set[int] = set()
    chain_ptr_offsets: set[int] = set()
    chain2_ptr_offsets: set[int] = set()
    all_rdata_word_vas: set[int] = set()

    def _register_global(gva: int) -> tuple[int, int]:
        word_va = gva & ~3
        byte_off = gva & 3
        if word_va not in global_word_va_to_idx:
            gidx = len(unique_globals)
            global_word_va_to_idx[word_va] = gidx
            unique_globals.append((f"global_{word_va:08x}", word_va))
        return global_word_va_to_idx[word_va], byte_off

    for idx, f in enumerate(ordered):
        sym = _symbol_name_for_function(f, used_syms)
        fam = f["family"]
        stack_cleanup = int(f.get("stack_cleanup", 0))
        arg_count = max(stack_cleanup // 4, int(f.get("arg_count", 0)))
        if fam in (
            "set_this_field_u32",
            "set_this_field_f32",
            "set_this_field_u8",
            "set_this_field_u16",
            "add_this_field_u32",
            "chain_this_ptr_set_u32",
            "chain_this_ptr_set_f32",
        ):
            arg_count = max(arg_count, 1)
        plan: dict[str, Any] = {
            **f,
            "index": idx,
            "sym_name": sym,
            "region_name": sym,
            "arg_count": arg_count,
        }
        for rva_s in f.get("rdata_vas", ()):
            all_rdata_word_vas.add(parse_int(rva_s) & ~3)
        if f.get("global_read_vas"):
            g_indices: list[int] = []
            for gva_s in f["global_read_vas"]:
                gidx, _ = _register_global(parse_int(gva_s))
                g_indices.append(gidx)
            plan["global_read_indices"] = g_indices
        if fam in MUTATING_FAMILIES:
            plan["mut_idx"] = mut_idx
            plan["buf_name"] = f"obj_mut_{mut_idx}"
            plan["buf_va"] = MUT_BASE_VA + mut_idx * mut_stride
            mut_idx += 1
        if fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32"):
            plan["chain_mut_idx"] = chain_mut_idx
            plan["chain_mut_buf_name"] = f"obj_chain_mut_{chain_mut_idx}"
            plan["chain_mut_buf_va"] = CHAIN_MUT_HOST_BASE_VA + chain_mut_idx * chain_mut_stride
            chain_mut_idx += 1
        if fam in GLOBAL_READ_FAMILIES or fam in GLOBAL_WRITE_FAMILIES:
            gidx, byte_off = _register_global(parse_int(f["global_va"]))
            plan["global_idx"] = gidx
            plan["global_name"] = unique_globals[gidx][0]
            plan["global_byte_off"] = byte_off
            if fam in GLOBAL_WRITE_FAMILIES and gidx not in written_global_set:
                written_global_set.add(gidx)
                written_global_indices.append(gidx)
        if fam in CHAIN_READ_FAMILIES:
            chain_ptr_offsets.add(int(f["ptr_offset"]))
        if fam in CHAIN2_READ_FAMILIES:
            chain2_ptr_offsets.add(int(f["ptr1_offset"]))
            chain_ptr_offsets.add(int(f["ptr2_offset"]))
        if fam == "null_check_chain_u32":
            mode = f["mode"]
            offs = f["offsets"]
            if mode == "this_1" or mode == "arg0_2":
                chain_ptr_offsets.add(int(offs[0]))
            elif mode in ("this_2_ptr", "this_2_val"):
                chain2_ptr_offsets.add(int(offs[0]))
                chain_ptr_offsets.add(int(offs[1]))
        plans.append(plan)

    if mut_idx > 0 and MUT_BASE_VA + mut_idx * mut_stride >= 0x30FF0000:
        raise ValueError(
            f"mutating buffer arena overflow: {mut_idx} buffers x {mut_stride:#x} bytes exceeds stack boundary"
        )
    if chain_mut_idx > 0 and CHAIN_MUT_HOST_BASE_VA + chain_mut_idx * chain_mut_stride >= MUT_BASE_VA:
        raise ValueError(
            f"chain mutating host arena overflow: {chain_mut_idx} buffers x {chain_mut_stride:#x} bytes"
        )

    # 3 deterministic scenarios with distinct read-buffer words, global values, and setter args.
    scenario_seeds = (
        (0x11223344, 0x01020305),
        (0x55667788, 0x070B0D11),
        (0x99AABBCC, 0x13171D1F),
    )

    has_chain = len(chain_ptr_offsets) > 0
    has_chain2 = len(chain2_ptr_offsets) > 0
    has_chain_mut = chain_mut_idx > 0
    buffers: dict[str, dict[str, Any]] = {
        "obj_read": {
            "va": hex32(THIS_BASE_VA),
            "size": obj_bytes,
            "fill": 0,
        }
    }
    if has_chain:
        buffers["obj_chain_host"] = {
            "va": hex32(CHAIN_HOST_BASE_VA),
            "size": chain_host_bytes,
            "fill": 0,
        }
    if has_chain2:
        buffers["obj_chain_host2"] = {
            "va": hex32(CHAIN_HOST2_BASE_VA),
            "size": chain_host2_bytes,
            "fill": 0,
        }
    for p in plans:
        if "buf_name" in p:
            buffers[p["buf_name"]] = {
                "va": hex32(p["buf_va"]),
                "size": obj_bytes,
                "fill": 0xAA,
            }
        if "chain_mut_buf_name" in p:
            buffers[p["chain_mut_buf_name"]] = {
                "va": hex32(p["chain_mut_buf_va"]),
                "size": chain_mut_host_bytes,
                "fill": 0,
            }

    globals_spec: dict[str, dict[str, Any]] = {}
    for gname, gva in unique_globals:
        globals_spec[gname] = {
            "va": hex32(gva),
            "width": 4,
            "initial": 0,
        }

    data_regions: dict[str, dict[str, str]] = {}
    if all_rdata_word_vas:
        # Coalesce adjacent 4-byte .rdata words into contiguous data_regions.
        sorted_rvas = sorted(all_rdata_word_vas)
        run_start = sorted_rvas[0]
        run_end = run_start + 4
        for rva in sorted_rvas[1:]:
            if rva <= run_end:
                run_end = max(run_end, rva + 4)
            else:
                data_regions[f"rdata_{run_start:08x}"] = {
                    "start": hex32(run_start),
                    "end": hex32(run_end),
                }
                run_start = rva
                run_end = rva + 4
        data_regions[f"rdata_{run_start:08x}"] = {
            "start": hex32(run_start),
            "end": hex32(run_end),
        }

    regions: dict[str, dict[str, Any]] = {}
    linked_checks: list[dict[str, str]] = []
    for p in plans:
        regions[p["region_name"]] = {
            "start": p["va"],
            "end": p["end_va"],
            "sha256": p["sha256"],
        }
        linked_checks.append(
            {
                "region": p["region_name"],
                "symbol": f"_{p['sym_name']}",
            }
        )

    scenarios_json: list[dict[str, Any]] = []
    for sc_idx, (base_seed, step_seed) in enumerate(scenario_seeds):
        read_words: list[int] = []
        for w in range(obj_words):
            val = (base_seed + w * step_seed) & 0xFFFFFFFF
            # Keep every word a finite non-NaN IEEE-754 float so x87 fld/fstp is bit-exact.
            if (val & 0x7F800000) == 0x7F800000:
                val &= ~0x00800000
            read_words.append(val)
        mem_writes = [
            {
                "va": hex32(THIS_BASE_VA + w * 4),
                "width": 4,
                "value": hex32(val),
            }
            for w, val in enumerate(read_words)
        ]
        for ptr_off in sorted(chain_ptr_offsets):
            mem_writes.append(
                {
                    "va": hex32(CHAIN_HOST_BASE_VA + ptr_off),
                    "width": 4,
                    "value": hex32(THIS_BASE_VA),
                }
            )
        for ptr_off in sorted(chain2_ptr_offsets):
            mem_writes.append(
                {
                    "va": hex32(CHAIN_HOST2_BASE_VA + ptr_off),
                    "width": 4,
                    "value": hex32(CHAIN_HOST_BASE_VA),
                }
            )
        for p in plans:
            if "chain_mut_buf_va" in p:
                mem_writes.append(
                    {
                        "va": hex32(p["chain_mut_buf_va"] + int(p["ptr_offset"])),
                        "width": 4,
                        "value": hex32(p["buf_va"]),
                    }
                )

        sc_globals: dict[str, str] = {}
        for gidx, (gname, _gva) in enumerate(unique_globals):
            gval = ((base_seed ^ 0x5A5A5A5A) + gidx * step_seed) & 0xFFFFFFFF
            sc_globals[gname] = hex32(gval)

        calls: list[dict[str, Any]] = []
        for p in plans:
            fam = p["family"]
            cleanup = 4 + int(p["stack_cleanup"])
            fidx = int(p["index"])
            acount = int(p["arg_count"])
            ptr_arg_set = set(p.get("ptr_args", ()))

            if fam in ("set_this_field_u32", "set_this_field_f32", "set_this_field_u8", "set_this_field_u16", "add_this_field_u32"):
                args_list = [hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(acount)]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32"):
                args_list = [hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(acount)]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["chain_mut_buf_va"]),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in (
                "set_this_field_const_u32",
                "set_this_field_const_u8",
                "bitop_this_field_const",
                "inc_dec_this_field_u32",
            ):
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": [0] * acount,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("init_this_fields_ret_this", "init_this_fields_void", "branch_guard_mutate_this"):
                args_list = [
                    hex32(THIS_BASE_VA) if a in ptr_arg_set else hex32(_scenario_arg_val(sc_idx, fidx, a))
                    for a in range(acount)
                ]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("init_arg0_fields", "branch_guard_mutate_arg0"):
                args_list = [hex32(p["buf_va"])] + [
                    hex32(THIS_BASE_VA) if a in ptr_arg_set else hex32(_scenario_arg_val(sc_idx, fidx, a))
                    for a in range(1, acount)
                ]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "init_arg1_fields":
                args_list = []
                for a in range(acount):
                    if a == 1:
                        args_list.append(hex32(p["buf_va"]))
                    elif a in ptr_arg_set:
                        args_list.append(hex32(THIS_BASE_VA))
                    else:
                        args_list.append(hex32(_scenario_arg_val(sc_idx, fidx, a)))
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_fill_u32_loop":
                span = int(p["stride"]) * 3
                extra = max(0, acount - 3)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(p["buf_va"]), hex32(p["buf_va"] + span), hex32(THIS_BASE_VA)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_copy_u32_loop":
                span = int(p["stride"]) * 3
                extra = max(0, acount - 3)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA), hex32(THIS_BASE_VA + span), hex32(p["buf_va"])] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_copy_backward_u32_loop":
                span = int(p["stride"]) * 3
                extra = max(0, acount - 3)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA), hex32(THIS_BASE_VA + span), hex32(p["buf_va"] + span)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("return_arg0_field_u32", "return_arg0_field_u8", "return_arg0_field_u16"):
                extra = max(0, acount - 1)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in (
                "return_arg_u32",
                "return_arg0_add_imm",
                "return_this_indexed_ptr",
                "set_global_u32",
                "set_global_f32",
                "set_global_u8",
            ):
                args_list = [hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(acount)]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "return_pure_expr_u32":
                args_list = [
                    hex32(THIS_BASE_VA) if a in ptr_arg_set else hex32(_scenario_arg_val(sc_idx, fidx, a))
                    for a in range(acount)
                ]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("branch_cmp_return_u32", "branch_cmp_return_u8"):
                if p["cmp_mode"] == "arg0_imm":
                    extra = max(0, acount - 1)
                    args_list = [hex32(THIS_BASE_VA)] + [0] * extra
                else:
                    args_list = [hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(acount)]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in CHAIN_READ_FAMILIES:
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(CHAIN_HOST_BASE_VA),
                        "args": [0] * acount,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in CHAIN2_READ_FAMILIES:
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(CHAIN_HOST2_BASE_VA),
                        "args": [0] * acount,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "null_check_chain_u32":
                mode = p["mode"]
                if mode == "this_1":
                    calls.append(
                        {
                            "entry": p["va"],
                            "ecx": hex32(CHAIN_HOST_BASE_VA),
                            "args": [0] * acount,
                            "expected_cleanup": cleanup,
                        }
                    )
                elif mode in ("this_2_ptr", "this_2_val"):
                    calls.append(
                        {
                            "entry": p["va"],
                            "ecx": hex32(CHAIN_HOST2_BASE_VA),
                            "args": [0] * acount,
                            "expected_cleanup": cleanup,
                        }
                    )
                elif mode == "arg0_1":
                    extra = max(0, acount - 1)
                    calls.append(
                        {
                            "entry": p["va"],
                            "ecx": hex32(THIS_BASE_VA),
                            "args": [hex32(THIS_BASE_VA)] + [0] * extra,
                            "expected_cleanup": cleanup,
                        }
                    )
                elif mode == "arg0_2":
                    extra = max(0, acount - 1)
                    calls.append(
                        {
                            "entry": p["va"],
                            "ecx": hex32(THIS_BASE_VA),
                            "args": [hex32(CHAIN_HOST_BASE_VA)] + [0] * extra,
                            "expected_cleanup": cleanup,
                        }
                    )
            else:
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [0] * acount,
                        "expected_cleanup": cleanup,
                    }
                )

        sc_obj: dict[str, Any] = {
            "name": f"scenario_{sc_idx}",
            "memory_writes": mem_writes,
            "calls": calls,
        }
        if sc_globals:
            sc_obj["globals"] = sc_globals
        scenarios_json.append(sc_obj)

    return_extract_families = frozenset(
        {
            "return_bool_const",
            "return_this_field_u8",
            "return_global_u8",
            "return_this_bitfield_u8",
            "return_this_field_and_u8",
            "return_arg0_field_u8",
            "test_this_field_bool",
            "branch_cmp_return_u8",
            "return_zero",
            "return_this_field_u16",
            "return_arg0_field_u16",
            "return_const_i32",
            "return_this_field_u32",
            "return_this_field_and_u32",
            "return_this_field_add_imm",
            "return_this_field_diff",
            "return_this_field_diff_shr",
            "return_this_field_diff_div",
            "return_this_offset",
            "return_this_indexed_ptr",
            "return_arg0_field_u32",
            "return_arg_u32",
            "return_arg0_add_imm",
            "cmp_this_field_bool",
            "cmp_this_two_fields_bool",
            "return_pure_expr_u32",
            "branch_cmp_return_u32",
            "return_global_u32",
            "chain_this_ptr_field_u32",
            "chain_this_ptr_field_u8",
            "chain2_this_ptr_field_u32",
            "chain2_this_ptr_field_u8",
            "null_check_chain_u32",
            "eastl_deque_prev_ptr",
        }
    )

    extract: list[dict[str, Any]] = []
    for p in plans:
        fam = p["family"]
        if fam in return_extract_families:
            extract.append({"kind": "call_return", "index": p["index"]})
        elif fam in (
            "set_this_field_u32",
            "set_this_field_f32",
            "set_this_field_const_u32",
            "inc_dec_this_field_u32",
            "add_this_field_u32",
            "chain_this_ptr_set_u32",
            "chain_this_ptr_set_f32",
        ):
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": int(p["field_offset"]),
                    "count": 1,
                }
            )
        elif fam in (
            "set_this_field_const_u8",
            "set_this_field_u8",
            "set_this_field_u16",
            "bitop_this_field_const",
        ):
            aligned_off = (int(p["field_offset"]) // 4) * 4
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": aligned_off,
                    "count": 1,
                }
            )
        elif fam == "init_this_fields_ret_this":
            extract.append({"kind": "call_return", "index": p["index"]})
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                extract.append(
                    {
                        "kind": "buffer_u32",
                        "name": p["buf_name"],
                        "offset": w * 4,
                        "count": 1,
                    }
                )
        elif fam in (
            "init_this_fields_void",
            "init_arg0_fields",
            "init_arg1_fields",
            "branch_guard_mutate_this",
        ):
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                extract.append(
                    {
                        "kind": "buffer_u32",
                        "name": p["buf_name"],
                        "offset": w * 4,
                        "count": 1,
                    }
                )
        elif fam == "branch_guard_mutate_arg0":
            if p.get("guard_mode") == "bitop_arg1":
                extract.append(
                    {
                        "kind": "buffer_u32",
                        "name": p["buf_name"],
                        "offset": int(p["field_offset"]),
                        "count": 1,
                    }
                )
            else:
                for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                    extract.append(
                        {
                            "kind": "buffer_u32",
                            "name": p["buf_name"],
                            "offset": w * 4,
                            "count": 1,
                        }
                    )
        elif fam in ("eastl_fill_u32_loop", "eastl_copy_u32_loop", "eastl_copy_backward_u32_loop"):
            word_count = (int(p["stride"]) // 4) * 3
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
                    "count": word_count,
                }
            )

    for gidx in written_global_indices:
        extract.append({"kind": "global", "name": unique_globals[gidx][0]})

    has_any_extracted = len(extract) > 0
    if not has_any_extracted:
        extract.append(
            {"kind": "buffer_u32", "name": "obj_read", "offset": 0, "count": 1}
        )

    profile_obj: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "name": profile_name,
        "image_sha256": census["image_sha256"],
        "ordered_slots": [],
        "regions": regions,
        "buffers": buffers,
        "scenarios": scenarios_json,
        "extract": extract,
        "build": {
            "sources": [f"{profile_name}.cpp", "fixture_entry.cpp"],
            "entry_symbol": "fixture_start",
        },
        "linked_checks": linked_checks,
    }
    if globals_spec:
        profile_obj["globals"] = globals_spec
    if data_regions:
        profile_obj["data_regions"] = data_regions

    # --- Emit <profile_name>.hpp ---
    hpp_lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace win2win::recovered {",
        "",
        f"struct {struct_name} {{",
        f"    std::uint32_t words[{obj_words}];",
        "};",
        f'static_assert(sizeof({struct_name}) == {obj_bytes}u, "unexpected {struct_name} size");',
        "",
    ]
    if has_chain:
        hpp_lines.extend(
            [
                f"struct {chain_struct_name} {{",
                f"    const {struct_name}* ptrs[{chain_host_words}];",
                "};",
                "",
            ]
        )
    if has_chain2:
        hpp_lines.extend(
            [
                f"struct {chain2_struct_name} {{",
                f"    const {chain_struct_name}* ptrs[{chain_host2_words}];",
                "};",
                "",
            ]
        )
    if has_chain_mut:
        hpp_lines.extend(
            [
                f"struct {chain_mut_struct_name} {{",
                f"    {struct_name}* ptrs[{chain_mut_host_words}];",
                "};",
                "",
            ]
        )
    hpp_lines.extend(['extern "C" {', ""])

    def _typed_args(p: dict[str, Any], start: int = 0) -> list[str]:
        ptr_set = set(p.get("ptr_args", ()))
        out_a: list[str] = []
        for i in range(start, p["arg_count"]):
            if i in ptr_set:
                out_a.append(f"const {struct_name}* arg{i}")
            else:
                out_a.append(f"std::uint32_t arg{i}")
        return out_a

    def _global_read_params(p: dict[str, Any]) -> list[str]:
        return [f"const std::uint32_t* g{i}" for i in range(len(p.get("global_read_vas", ())))]

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        extra_args = _typed_args(p, 0)
        g_params = _global_read_params(p)
        if fam in (
            "return_bool_const",
            "return_this_field_u8",
            "return_this_bitfield_u8",
            "return_this_field_and_u8",
            "test_this_field_bool",
            "cmp_this_field_bool",
            "cmp_this_two_fields_bool",
            "branch_cmp_return_u8",
        ):
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "return_global_u8":
            params = ", ".join(["const std::uint8_t* global_slot", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "return_this_field_u16":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint16_t __cdecl {sym}({params});")
        elif fam in (
            "return_zero",
            "return_const_i32",
            "return_this_field_u32",
            "return_this_field_and_u32",
            "return_this_field_add_imm",
            "return_this_field_diff",
            "return_this_field_diff_shr",
            "return_this_field_diff_div",
            "return_this_indexed_ptr",
            "return_arg_u32",
            "return_arg0_add_imm",
            "return_pure_expr_u32",
            "eastl_deque_prev_ptr",
        ):
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "branch_cmp_return_u32":
            if p["cmp_mode"] == "arg0_imm":
                extra_after_arg0 = _typed_args(p, 1)
                params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            else:
                params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "return_this_offset":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"const std::uint8_t* __cdecl {sym}({params});")
        elif fam == "return_arg0_field_u32":
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "return_arg0_field_u8":
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "return_arg0_field_u16":
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            hpp_lines.append(f"std::uint16_t __cdecl {sym}({params});")
        elif fam == "return_global_u32":
            params = ", ".join(["const std::uint32_t* global_slot", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "chain_this_ptr_field_u32":
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "chain_this_ptr_field_u8":
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "chain2_this_ptr_field_u32":
            params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "chain2_this_ptr_field_u8":
            params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "null_check_chain_u32":
            mode = p["mode"]
            if mode == "this_1":
                params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
                hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
            elif mode == "this_2_ptr":
                params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
                hpp_lines.append(f"const {struct_name}* __cdecl {sym}({params});")
            elif mode == "this_2_val":
                params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
                hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
            elif mode == "arg0_1":
                extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
                params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
                hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
            elif mode == "arg0_2":
                extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
                params = ", ".join([f"const {chain_struct_name}* arg0", *extra_after_arg0])
                hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "nop_ret":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in ("set_this_field_u32", "set_this_field_f32"):
            hpp_lines.append(f"void __cdecl {sym}({struct_name}* self, std::uint32_t value);")
        elif fam in ("set_this_field_u8", "set_this_field_u16", "add_this_field_u32"):
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32"):
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "bitop_this_field_const",
            "inc_dec_this_field_u32",
            "init_this_fields_void",
            "branch_guard_mutate_this",
        ):
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "init_this_fields_ret_this":
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{struct_name}* __cdecl {sym}({params});")
        elif fam in ("init_arg0_fields", "branch_guard_mutate_arg0"):
            extra_after_arg0 = _typed_args(p, 1)
            head = [f"const {struct_name}* self", f"{struct_name}* arg0"] if p.get("reads_this") else [f"{struct_name}* arg0"]
            params = ", ".join([*head, *extra_after_arg0, *g_params])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "init_arg1_fields":
            ptr_set = set(p.get("ptr_args", ()))
            a_params: list[str] = []
            for i in range(max(2, p["arg_count"])):
                if i == 1:
                    a_params.append(f"{struct_name}* arg1")
                elif i in ptr_set:
                    a_params.append(f"const {struct_name}* arg{i}")
                else:
                    a_params.append(f"std::uint32_t arg{i}")
            head = [f"const {struct_name}* self"] if p.get("reads_this") else []
            params = ", ".join([*head, *a_params, *g_params])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "eastl_fill_u32_loop":
            hpp_lines.append(f"void __cdecl {sym}(std::uint32_t* first, std::uint32_t* last, const std::uint32_t* val);")
        elif fam in ("eastl_copy_u32_loop", "eastl_copy_backward_u32_loop"):
            hpp_lines.append(f"void __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst);")
        elif fam in ("set_global_u32", "set_global_f32", "set_global_const_u32"):
            params = ", ".join(["std::uint32_t* global_slot", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in ("set_global_u8", "set_global_const_u8"):
            params = ", ".join(["std::uint8_t* global_slot", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")

    hpp_lines.extend(["", '} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # --- Emit <profile_name>.cpp ---
    cpp_lines = [
        f'#include "{profile_name}.hpp"',
        "",
        "namespace win2win::recovered {",
        "",
        'extern "C" {',
        "",
    ]

    def _emit_branch_arm_expr(arm: dict[str, Any], is_u8: bool) -> str:
        k = arm["kind"]
        if k == "const":
            v = int(arm["val"])
            return f"static_cast<std::uint8_t>({v & 0xFF}u)" if is_u8 else f"{hex32(v)}u"
        if k == "this_field":
            e = _emit_read_field_expr("self", int(arm["offset"]), int(arm["width"]))
            return f"static_cast<std::uint8_t>({e})" if is_u8 else e
        if k == "arg0_field":
            e = _emit_read_field_expr("arg0", int(arm["offset"]), int(arm["width"]))
            return f"static_cast<std::uint8_t>({e})" if is_u8 else e
        if k == "arg":
            e = f"arg{int(arm['index'])}"
            return f"static_cast<std::uint8_t>({e} & 0xFFu)" if is_u8 else e
        raise ValueError(f"unsupported branch arm kind: {k}")

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        extra_args = _typed_args(p, 0)
        g_params = _global_read_params(p)
        g_va_map = {gva_s: f"g{i}" for i, gva_s in enumerate(p.get("global_read_vas", ()))}
        void_extras = [f"    (void)arg{i};" for i in range(p["arg_count"])]
        cpp_lines.append(f"// {p['va']} ({fam}, callsites={p['callsite_count']}): {p['disasm']}")

        if fam == "return_bool_const":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return static_cast<std::uint8_t>({int(p['value'])}u);")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_u8":
            off = int(p["field_offset"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return static_cast<std::uint8_t>({_emit_read_field_expr('self', off, 1)});")
            cpp_lines.extend(["}", ""])
        elif fam == "return_global_u8":
            params = ", ".join(["const std::uint8_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append("    return *global_slot;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_bitfield_u8":
            off = int(p["field_offset"])
            bit_shift = int(p["shift"])
            bit_mask = int(p["mask"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    const std::uint32_t byte_val = {_emit_read_field_expr('self', off, 1)};")
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>((byte_val >> {bit_shift}u) & {hex32(bit_mask)}u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_and_u8":
            off = int(p["field_offset"])
            msk = int(p["mask"]) & 0xFF
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>({_emit_read_field_expr('self', off, 1)} & {hex32(msk)}u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "return_arg0_field_u8":
            off = int(p["field_offset"])
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            void_after_arg0 = [f"    (void)arg{i};" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_after_arg0)
            cpp_lines.append(f"    return static_cast<std::uint8_t>({_emit_read_field_expr('arg0', off, 1)});")
            cpp_lines.extend(["}", ""])
        elif fam == "return_arg0_field_u16":
            off = int(p["field_offset"])
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            void_after_arg0 = [f"    (void)arg{i};" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            cpp_lines.append(f"__declspec(noinline) std::uint16_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_after_arg0)
            cpp_lines.append(f"    return static_cast<std::uint16_t>({_emit_read_field_expr('arg0', off, 2)});")
            cpp_lines.extend(["}", ""])
        elif fam == "test_this_field_bool":
            off = int(p["field_offset"])
            width = int(p["field_width"])
            msk = int(p["mask"])
            cmp_op = "==" if p["op"] == "sete" else "!="
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            fexpr = _emit_read_field_expr("self", off, width)
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>((({fexpr} & {hex32(msk)}u) {cmp_op} 0u) ? 1u : 0u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_u16":
            off = int(p["field_offset"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint16_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return static_cast<std::uint16_t>({_emit_read_field_expr('self', off, 2)});")
            cpp_lines.extend(["}", ""])
        elif fam == "return_zero":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            cpp_lines.extend(void_extras)
            cpp_lines.append("    return 0u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_const_i32":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return {hex32(int(p['value']))}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_u32":
            word_idx = int(p["field_offset"]) // 4
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return self->words[{word_idx}u];")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_and_u32":
            word_idx = int(p["field_offset"]) // 4
            msk = int(p["mask"]) & 0xFFFFFFFF
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return self->words[{word_idx}u] & {hex32(msk)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_add_imm":
            word_idx = int(p["field_offset"]) // 4
            delta = int(p["delta"]) & 0xFFFFFFFF
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return self->words[{word_idx}u] + {hex32(delta)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_diff":
            end_w = int(p["end_offset"]) // 4
            beg_w = int(p["begin_offset"]) // 4
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return self->words[{end_w}u] - self->words[{beg_w}u];")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_offset":
            off = int(p["this_offset"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(
                f"__declspec(noinline) const std::uint8_t* __cdecl {sym}({params}) {{"
            )
            cpp_lines.extend(void_extras)
            if off == 0:
                cpp_lines.append("    return reinterpret_cast<const std::uint8_t*>(self);")
            else:
                cpp_lines.append(f"    return reinterpret_cast<const std::uint8_t*>(self) + {off}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_indexed_ptr":
            word_idx = int(p["field_offset"]) // 4
            stride = int(p["stride"])
            disp = int(p["disp"]) & 0xFFFFFFFF
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    return self->words[{word_idx}u] + arg0 * {stride}u + {hex32(disp)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_arg0_field_u32":
            word_idx = int(p["field_offset"]) // 4
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            void_after_arg0 = [f"    (void)arg{i};" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_after_arg0)
            cpp_lines.append(f"    return arg0->words[{word_idx}u];")
            cpp_lines.extend(["}", ""])
        elif fam == "return_arg_u32":
            target_idx = int(p["arg_index"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                if i != target_idx:
                    cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    return arg{target_idx};")
            cpp_lines.extend(["}", ""])
        elif fam == "return_arg0_add_imm":
            delta = int(p["delta"]) & 0xFFFFFFFF
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    return arg0 + {hex32(delta)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_diff_shr":
            end_w = int(p["end_offset"]) // 4
            beg_w = int(p["begin_offset"]) // 4
            sh = int(p["shift"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    const std::int32_t diff = static_cast<std::int32_t>(self->words[{end_w}u] - self->words[{beg_w}u]);"
            )
            cpp_lines.append(f"    return static_cast<std::uint32_t>(diff >> {sh});")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_diff_div":
            end_w = int(p["end_offset"]) // 4
            beg_w = int(p["begin_offset"]) // 4
            magic = int(p["magic"]) & 0xFFFFFFFF
            sh = int(p["shift"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    const std::int32_t diff = static_cast<std::int32_t>(self->words[{end_w}u] - self->words[{beg_w}u]);"
            )
            cpp_lines.append(
                f"    const std::int64_t prod = static_cast<std::int64_t>(diff) * static_cast<std::int64_t>(static_cast<std::int32_t>({hex32(magic)}u));"
            )
            cpp_lines.append(
                f"    const std::int32_t hi = static_cast<std::int32_t>(static_cast<std::uint64_t>(prod) >> 32u) >> {sh};"
            )
            cpp_lines.append(
                "    return static_cast<std::uint32_t>(hi) + (static_cast<std::uint32_t>(hi) >> 31u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "cmp_this_field_bool":
            off = int(p["field_offset"])
            width = int(p["field_width"])
            cmp_val = int(p["compare_value"])
            cmp_op = "==" if p["op"] == "sete" else "!="
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            fexpr = _emit_read_field_expr("self", off, width)
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>(({fexpr} {cmp_op} {hex32(cmp_val)}u) ? 1u : 0u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "cmp_this_two_fields_bool":
            w1 = int(p["field1_offset"]) // 4
            w2 = int(p["field2_offset"]) // 4
            cmp_op = "==" if p["op"] == "sete" else "!="
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>((self->words[{w1}u] {cmp_op} self->words[{w2}u]) ? 1u : 0u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "return_pure_expr_u32":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            live_ops, live_vars = _prune_pure_expr_ops(p["ops"], p["ret_var"])
            used_self = any(op["op"] == "load_this" for op in live_ops)
            used_args = {
                int(op["index"])
                for op in live_ops
                if op["op"] in ("arg", "arg_ext", "load_ptr_arg")
            }
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            if not used_self:
                cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                if i not in used_args:
                    cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.extend(_emit_pure_expr_lines(live_ops, live_vars))
            cpp_lines.append(f"    return {p['ret_var']};")
            cpp_lines.extend(["}", ""])
        elif fam in ("branch_cmp_return_u32", "branch_cmp_return_u8"):
            is_u8 = fam == "branch_cmp_return_u8"
            ret_t = "std::uint8_t" if is_u8 else "std::uint32_t"
            cm = p["cmp_mode"]
            if cm == "arg0_imm":
                extra_after_arg0 = _typed_args(p, 1)
                params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
                cpp_lines.append(f"__declspec(noinline) {ret_t} __cdecl {sym}({params}) {{")
                for i in range(1, p["arg_count"]):
                    cpp_lines.append(f"    (void)arg{i};")
                lhs = _emit_read_field_expr("arg0", int(p["cmp_offset"]), int(p["cmp_width"]))
                cond = _jcc_to_cpp_cond(p["jcc"], lhs, f"{hex32(int(p['cmp_value']))}u")
            else:
                params = ", ".join([f"const {struct_name}* self", *extra_args])
                cpp_lines.append(f"__declspec(noinline) {ret_t} __cdecl {sym}({params}) {{")
                used_a: set[int] = set()
                if cm == "reg_expr":
                    for side in ("lhs", "rhs"):
                        if p[side]["kind"] == "arg":
                            used_a.add(int(p[side]["index"]))
                for arm in ("fall_expr", "taken_expr"):
                    if p[arm]["kind"] == "arg":
                        used_a.add(int(p[arm]["index"]))
                uses_self = (
                    cm in ("this_imm", "this_imm_or2")
                    or (cm == "reg_expr" and any(p[s]["kind"] == "this_field" for s in ("lhs", "rhs")))
                    or any(p[a]["kind"] == "this_field" for a in ("fall_expr", "taken_expr"))
                )
                if not uses_self:
                    cpp_lines.append("    (void)self;")
                for i in range(p["arg_count"]):
                    if i not in used_a:
                        cpp_lines.append(f"    (void)arg{i};")
                if cm == "this_imm":
                    lhs = _emit_read_field_expr("self", int(p["cmp_offset"]), int(p["cmp_width"]))
                    cond = _jcc_to_cpp_cond(p["jcc"], lhs, f"{hex32(int(p['cmp_value']))}u")
                elif cm == "this_imm_or2":
                    c1, c2 = p["cmp1"], p["cmp2"]
                    l1 = _emit_read_field_expr("self", int(c1["offset"]), int(c1["width"]))
                    l2 = _emit_read_field_expr("self", int(c2["offset"]), int(c2["width"]))
                    cond1 = _jcc_to_cpp_cond(c1["jcc"], l1, f"{hex32(int(c1['value']))}u")
                    cond2 = _jcc_to_cpp_cond(c2["jcc"], l2, f"{hex32(int(c2['value']))}u")
                    cond = f"({cond1} || {cond2})"
                else:
                    def _side_expr(s: dict[str, Any]) -> str:
                        if s["kind"] == "const":
                            return f"{hex32(int(s['val']))}u"
                        if s["kind"] == "this_field":
                            return _emit_read_field_expr("self", int(s["offset"]), 4)
                        return f"arg{int(s['index'])}"
                    cond = _jcc_to_cpp_cond(p["jcc"], _side_expr(p["lhs"]), _side_expr(p["rhs"]))
            cpp_lines.append(f"    if ({cond}) {{")
            cpp_lines.append(f"        return {_emit_branch_arm_expr(p['taken_expr'], is_u8)};")
            cpp_lines.append("    }")
            cpp_lines.append(f"    return {_emit_branch_arm_expr(p['fall_expr'], is_u8)};")
            cpp_lines.extend(["}", ""])
        elif fam == "return_global_u32":
            params = ", ".join(["const std::uint32_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append("    return *global_slot;")
            cpp_lines.extend(["}", ""])
        elif fam == "chain_this_ptr_field_u32":
            ptr_w = int(p["ptr_offset"]) // 4
            field_w = int(p["field_offset"]) // 4
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return self->ptrs[{ptr_w}u]->words[{field_w}u];")
            cpp_lines.extend(["}", ""])
        elif fam == "chain_this_ptr_field_u8":
            ptr_w = int(p["ptr_offset"]) // 4
            off = int(p["field_offset"])
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>({_emit_read_field_expr(f'self->ptrs[{ptr_w}u]', off, 1)});"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "chain2_this_ptr_field_u32":
            p1 = int(p["ptr1_offset"]) // 4
            p2 = int(p["ptr2_offset"]) // 4
            fw = int(p["field_offset"]) // 4
            params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return self->ptrs[{p1}u]->ptrs[{p2}u]->words[{fw}u];")
            cpp_lines.extend(["}", ""])
        elif fam == "chain2_this_ptr_field_u8":
            p1 = int(p["ptr1_offset"]) // 4
            p2 = int(p["ptr2_offset"]) // 4
            off = int(p["field_offset"])
            params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>({_emit_read_field_expr(f'self->ptrs[{p1}u]->ptrs[{p2}u]', off, 1)});"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "null_check_chain_u32":
            mode = p["mode"]
            offs = p["offsets"]
            add_imm = int(p["add_imm"]) & 0xFFFFFFFF
            fb = int(p["fallback_val"]) & 0xFFFFFFFF
            if mode == "this_1":
                params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
                cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
                cpp_lines.extend(void_extras)
                cpp_lines.append(f"    const {struct_name}* p1 = self->ptrs[{int(offs[0]) // 4}u];")
                cpp_lines.append(f"    if (p1 == nullptr) return {hex32(fb)}u;")
                cpp_lines.append(f"    return p1->words[{int(offs[1]) // 4}u] + {hex32(add_imm)}u;")
                cpp_lines.extend(["}", ""])
            elif mode == "this_2_ptr":
                params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
                cpp_lines.append(f"__declspec(noinline) const {struct_name}* __cdecl {sym}({params}) {{")
                cpp_lines.extend(void_extras)
                cpp_lines.append(f"    const {chain_struct_name}* p1 = self->ptrs[{int(offs[0]) // 4}u];")
                cpp_lines.append("    if (p1 == nullptr) return nullptr;")
                cpp_lines.append(f"    return p1->ptrs[{int(offs[1]) // 4}u];")
                cpp_lines.extend(["}", ""])
            elif mode == "this_2_val":
                params = ", ".join([f"const {chain2_struct_name}* self", *extra_args])
                cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
                cpp_lines.extend(void_extras)
                cpp_lines.append(f"    const {chain_struct_name}* p1 = self->ptrs[{int(offs[0]) // 4}u];")
                cpp_lines.append(f"    if (p1 == nullptr) return {hex32(fb)}u;")
                cpp_lines.append(f"    const {struct_name}* p2 = p1->ptrs[{int(offs[1]) // 4}u];")
                cpp_lines.append(f"    if (p2 == nullptr) return {hex32(fb)}u;")
                cpp_lines.append(f"    return p2->words[{int(offs[2]) // 4}u];")
                cpp_lines.extend(["}", ""])
            elif mode == "arg0_1":
                extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
                void_after_arg0 = [f"    (void)arg{i};" for i in range(1, max(1, p["arg_count"]))]
                params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
                cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
                cpp_lines.extend(void_after_arg0)
                cpp_lines.append(f"    if (arg0 == nullptr) return {hex32(fb)}u;")
                cpp_lines.append(f"    return arg0->words[{int(offs[0]) // 4}u] + {hex32(add_imm)}u;")
                cpp_lines.extend(["}", ""])
            elif mode == "arg0_2":
                extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
                void_after_arg0 = [f"    (void)arg{i};" for i in range(1, max(1, p["arg_count"]))]
                params = ", ".join([f"const {chain_struct_name}* arg0", *extra_after_arg0])
                cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
                cpp_lines.extend(void_after_arg0)
                cpp_lines.append(f"    const {struct_name}* p1 = arg0->ptrs[{int(offs[0]) // 4}u];")
                cpp_lines.append(f"    if (p1 == nullptr) return {hex32(fb)}u;")
                cpp_lines.append(f"    return p1->words[{int(offs[1]) // 4}u];")
                cpp_lines.extend(["}", ""])
        elif fam == "eastl_deque_prev_ptr":
            cur_w = int(p["cur_offset"]) // 4
            beg_w = int(p["beg_offset"]) // 4
            node_w = int(p["node_offset"]) // 4
            delta = int(p["delta"]) & 0xFFFFFFFF
            chunk_off = int(p["chunk_offset"]) & 0xFFFFFFFF
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    const std::uint32_t cur = self->words[{cur_w}u];")
            cpp_lines.append(f"    if (cur != self->words[{beg_w}u]) {{")
            cpp_lines.append(f"        return cur + {hex32(delta)}u;")
            cpp_lines.append("    }")
            cpp_lines.append(f"    return self->words[{node_w}u] + {hex32(chunk_off)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "nop_ret":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            cpp_lines.extend(void_extras)
            cpp_lines.extend(["}", ""])
        elif fam in ("set_this_field_u32", "set_this_field_f32"):
            word_idx = int(p["field_offset"]) // 4
            cpp_lines.append(
                f"__declspec(noinline) void __cdecl {sym}({struct_name}* self, std::uint32_t value) {{"
            )
            cpp_lines.append(f"    self->words[{word_idx}u] = value;")
            cpp_lines.extend(["}", ""])
        elif fam == "set_this_field_u8":
            off = int(p["field_offset"])
            word_idx = off // 4
            shift = (off % 4) * 8
            mask = (~(0xFF << shift)) & 0xFFFFFFFF
            rhs = "(arg0 & 0xFFu)" if shift == 0 else f"((arg0 & 0xFFu) << {shift}u)"
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    self->words[{word_idx}u] = (self->words[{word_idx}u] & {hex32(mask)}u) | {rhs};")
            cpp_lines.extend(["}", ""])
        elif fam == "set_this_field_u16":
            off = int(p["field_offset"])
            word_idx = off // 4
            shift = (off % 4) * 8
            mask = (~(0xFFFF << shift)) & 0xFFFFFFFF
            rhs = "(arg0 & 0xFFFFu)" if shift == 0 else f"((arg0 & 0xFFFFu) << {shift}u)"
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    self->words[{word_idx}u] = (self->words[{word_idx}u] & {hex32(mask)}u) | {rhs};")
            cpp_lines.extend(["}", ""])
        elif fam == "set_this_field_const_u32":
            word_idx = int(p["field_offset"]) // 4
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    self->words[{word_idx}u] = {hex32(int(p['value']))}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "set_this_field_const_u8":
            off = int(p["field_offset"])
            word_idx = off // 4
            shift = (off % 4) * 8
            val = int(p["value"]) & 0xFF
            mask = (~(0xFF << shift)) & 0xFFFFFFFF
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(
                f"    self->words[{word_idx}u] = (self->words[{word_idx}u] & {hex32(mask)}u) "
                f"| {hex32(val << shift)}u;"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "bitop_this_field_const":
            off = int(p["field_offset"])
            word_idx = off // 4
            width = int(p["field_width"])
            shift = (off % 4) * 8
            op_m = p["op"]
            msk = int(p["mask"])
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if width == 4:
                op_c = "&=" if op_m == "and" else "|="
                cpp_lines.append(f"    self->words[{word_idx}u] {op_c} {hex32(msk)}u;")
            else:
                if op_m == "and":
                    full_m = ((~(0xFF << shift)) & 0xFFFFFFFF) | ((msk & 0xFF) << shift)
                    cpp_lines.append(f"    self->words[{word_idx}u] &= {hex32(full_m)}u;")
                else:
                    cpp_lines.append(f"    self->words[{word_idx}u] |= {hex32((msk & 0xFF) << shift)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "inc_dec_this_field_u32":
            word_idx = int(p["field_offset"]) // 4
            delta = int(p["delta"]) & 0xFFFFFFFF
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    self->words[{word_idx}u] += {hex32(delta)}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "add_this_field_u32":
            word_idx = int(p["field_offset"]) // 4
            op_c = "+=" if p["op"] == "add" else "-="
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    self->words[{word_idx}u] {op_c} arg0;")
            cpp_lines.extend(["}", ""])
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32"):
            ptr_w = int(p["ptr_offset"]) // 4
            field_w = int(p["field_offset"]) // 4
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    self->ptrs[{ptr_w}u]->words[{field_w}u] = arg0;")
            cpp_lines.extend(["}", ""])
        elif fam in ("init_this_fields_ret_this", "init_this_fields_void"):
            ret_t = f"{struct_name}*" if fam == "init_this_fields_ret_this" else "void"
            used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] in ("arg", "ptr_arg_field")}
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) {ret_t} __cdecl {sym}({params}) {{")
            for i in range(p["arg_count"]):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            for s in p["stores"]:
                cpp_lines.append(_emit_store_stmt("self", s, global_va_to_param=g_va_map))
            if fam == "init_this_fields_ret_this":
                cpp_lines.append("    return self;")
            cpp_lines.extend(["}", ""])
        elif fam == "init_arg0_fields":
            used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] in ("arg", "ptr_arg_field")}
            extra_after_arg0 = _typed_args(p, 1)
            head = [f"const {struct_name}* self", f"{struct_name}* arg0"] if p.get("reads_this") else [f"{struct_name}* arg0"]
            params = ", ".join([*head, *extra_after_arg0, *g_params])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, max(1, p["arg_count"])):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            for s in p["stores"]:
                cpp_lines.append(_emit_store_stmt("arg0", s, global_va_to_param=g_va_map))
            cpp_lines.extend(["}", ""])
        elif fam == "init_arg1_fields":
            used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] in ("arg", "ptr_arg_field")}
            ptr_set = set(p.get("ptr_args", ()))
            a_params = []
            for i in range(max(2, p["arg_count"])):
                if i == 1:
                    a_params.append(f"{struct_name}* arg1")
                elif i in ptr_set:
                    a_params.append(f"const {struct_name}* arg{i}")
                else:
                    a_params.append(f"std::uint32_t arg{i}")
            head = [f"const {struct_name}* self"] if p.get("reads_this") else []
            params = ", ".join([*head, *a_params, *g_params])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(max(2, p["arg_count"])):
                if i != 1 and i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            for s in p["stores"]:
                cpp_lines.append(_emit_store_stmt("arg1", s, global_va_to_param=g_va_map))
            cpp_lines.extend(["}", ""])
        elif fam == "branch_guard_mutate_this":
            used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] in ("arg", "ptr_arg_field")}
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(p["arg_count"]):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            lhs = _emit_read_field_expr("self", int(p["cmp_offset"]), int(p["cmp_width"]))
            skip_cond = _jcc_to_cpp_cond(p["jcc"], lhs, f"{hex32(int(p['cmp_value']))}u")
            cpp_lines.append(f"    if ({skip_cond}) return;")
            for s in p["stores"]:
                cpp_lines.append(_emit_store_stmt("self", s, global_va_to_param=g_va_map))
            cpp_lines.extend(["}", ""])
        elif fam == "branch_guard_mutate_arg0":
            extra_after_arg0 = _typed_args(p, 1)
            params = ", ".join([f"{struct_name}* arg0", *extra_after_arg0, *g_params])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            if p.get("guard_mode") == "bitop_arg1":
                for i in range(2, p["arg_count"]):
                    cpp_lines.append(f"    (void)arg{i};")
                w = int(p["field_offset"]) // 4
                cond = _jcc_to_cpp_cond(p["jcc"], "(arg1 & 0xFFu)", "0u")
                t_op = "|=" if p["taken_op"] == "or" else "&="
                f_op = "|=" if p["fall_op"] == "or" else "&="
                cpp_lines.append(f"    if ({cond}) {{")
                cpp_lines.append(f"        arg0->words[{w}u] {t_op} {hex32(int(p['taken_imm']))}u;")
                cpp_lines.append("    } else {")
                cpp_lines.append(f"        arg0->words[{w}u] {f_op} {hex32(int(p['fall_imm']))}u;")
                cpp_lines.append("    }")
            else:
                used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] in ("arg", "ptr_arg_field")}
                for i in range(1, max(1, p["arg_count"])):
                    if i not in used_a:
                        cpp_lines.append(f"    (void)arg{i};")
                cpp_lines.append("    if (arg0 == nullptr) return;")
                for s in p["stores"]:
                    cpp_lines.append(_emit_store_stmt("arg0", s, global_va_to_param=g_va_map))
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_fill_u32_loop":
            words_per = int(p["stride"]) // 4
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(std::uint32_t* first, std::uint32_t* last, const std::uint32_t* val) {{")
            cpp_lines.append(f"    for (std::uint32_t* p = first; p != last; p += {words_per}u) {{")
            for k in range(words_per):
                cpp_lines.append(f"        p[{k}u] = val[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_copy_u32_loop":
            words_per = int(p["stride"]) // 4
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst) {{")
            cpp_lines.append(f"    for (const std::uint32_t* p = first; p != last; p += {words_per}u, dst += {words_per}u) {{")
            for k in range(words_per):
                cpp_lines.append(f"        dst[{k}u] = p[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_copy_backward_u32_loop":
            words_per = int(p["stride"]) // 4
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst) {{")
            cpp_lines.append("    const std::uint32_t* p = last;")
            cpp_lines.append("    while (p != first) {")
            cpp_lines.append(f"        p -= {words_per}u;")
            cpp_lines.append(f"        dst -= {words_per}u;")
            for k in range(words_per):
                cpp_lines.append(f"        dst[{k}u] = p[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam in ("set_global_u32", "set_global_f32"):
            params = ", ".join(["std::uint32_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append("    *global_slot = arg0;")
            cpp_lines.extend(["}", ""])
        elif fam == "set_global_u8":
            params = ", ".join(["std::uint8_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append("    *global_slot = static_cast<std::uint8_t>(arg0 & 0xFFu);")
            cpp_lines.extend(["}", ""])
        elif fam == "set_global_const_u32":
            params = ", ".join(["std::uint32_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    *global_slot = {hex32(int(p['value']))}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "set_global_const_u8":
            params = ", ".join(["std::uint8_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    *global_slot = static_cast<std::uint8_t>({int(p['value']) & 0xFF}u);")
            cpp_lines.extend(["}", ""])

    cpp_lines.extend(['} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # --- Emit CRT-less Win32 fixture_entry.cpp ---
    has_this_offset = any(
        p["family"] == "return_this_offset"
        or (p["family"] == "null_check_chain_u32" and p["mode"] == "this_2_ptr")
        for p in plans
    )
    has_chain_u8_non_zx = any(
        (p["family"] in ("chain_this_ptr_field_u8", "chain2_this_ptr_field_u8") and not p.get("zero_extend", False))
        or (p["family"] == "return_arg0_field_u8" and p.get("eax_had_ptr", False))
        for p in plans
    )
    has_ret_this = any(p["family"] == "init_this_fields_ret_this" for p in plans)
    has_self_ptr_words = any(bool(p.get("self_ptr_words")) for p in plans)
    has_mut = mut_idx > 0
    has_globals = len(unique_globals) > 0
    has_scenario_arg = any(
        p["family"]
        in (
            "set_this_field_u32",
            "set_this_field_f32",
            "set_this_field_u8",
            "set_this_field_u16",
            "add_this_field_u32",
            "chain_this_ptr_set_u32",
            "chain_this_ptr_set_f32",
            "return_arg_u32",
            "return_arg0_add_imm",
            "return_this_indexed_ptr",
            "set_global_u32",
            "set_global_f32",
            "set_global_u8",
        )
        or (p["family"] in ("init_this_fields_ret_this", "init_this_fields_void", "branch_guard_mutate_this", "return_pure_expr_u32", "branch_cmp_return_u32", "branch_cmp_return_u8") and p["arg_count"] > 0)
        or (p["family"] in ("init_arg0_fields", "branch_guard_mutate_arg0") and p["arg_count"] > 1)
        or (p["family"] == "init_arg1_fields" and p["arg_count"] > 0)
        for p in plans
    )
    record_len = sum(int(item.get("count", 1)) for item in extract)

    fix_lines = [
        "#define WIN32_LEAN_AND_MEAN",
        "#include <windows.h>",
        "",
        f'#include "{profile_name}.hpp"',
        "",
        "using namespace win2win::recovered;",
        "",
        "namespace {",
        "",
        f"constexpr std::size_t kObjWords = {obj_words}u;",
    ]
    if has_this_offset or has_chain_u8_non_zx:
        fix_lines.append(f"constexpr std::uint32_t kThisBaseVa = {hex32(THIS_BASE_VA)}u;")
    if has_chain:
        fix_lines.append(f"constexpr std::size_t kChainHostWords = {chain_host_words}u;")
    if has_chain2:
        fix_lines.append(f"constexpr std::size_t kChainHost2Words = {chain_host2_words}u;")
    if has_chain_mut:
        fix_lines.append(f"constexpr std::size_t kChainMutCount = {chain_mut_idx}u;")
        fix_lines.append(f"constexpr std::size_t kChainMutHostWords = {chain_mut_host_words}u;")
    if has_mut:
        fix_lines.append(f"constexpr std::size_t kMutCount = {mut_idx}u;")
    if has_ret_this or has_self_ptr_words:
        fix_lines.append(f"constexpr std::uint32_t kMutBaseVa = {hex32(MUT_BASE_VA)}u;")
        fix_lines.append(f"constexpr std::uint32_t kMutStride = {hex32(mut_stride)}u;")
    if has_globals:
        fix_lines.append(f"constexpr std::size_t kGlobalCount = {len(unique_globals)}u;")

    fix_lines.extend(
        [
            "",
            "struct ScenarioState {",
            f"    {struct_name} obj_read;",
        ]
    )
    if has_chain:
        fix_lines.append(f"    {chain_struct_name} chain_host;")
    if has_chain2:
        fix_lines.append(f"    {chain2_struct_name} chain_host2;")
    if has_chain_mut:
        fix_lines.append(f"    {chain_mut_struct_name} chain_mut_host[kChainMutCount];")
    if has_mut:
        fix_lines.append(f"    {struct_name} obj_mut[kMutCount];")
    if has_globals:
        fix_lines.append("    std::uint32_t globals[kGlobalCount];")
    fix_lines.extend(
        [
            "};",
            "",
            "ScenarioState g_state;",
            f"std::uint32_t g_record[{record_len}];",
            "",
            "void fill_memory(void* ptr, std::uint8_t value, std::size_t bytes) {",
            "    auto* p = static_cast<volatile std::uint8_t*>(ptr);",
            "    for (std::size_t i = 0; i < bytes; ++i) {",
            "        p[i] = value;",
            "    }",
            "}",
            "",
            "void emit_u32_buffer(HANDLE out, const std::uint32_t* data, std::size_t count) {",
            "    DWORD written = 0;",
            "    const DWORD bytes = static_cast<DWORD>(count * sizeof(std::uint32_t));",
            "    if (!WriteFile(out, data, bytes, &written, nullptr) || written != bytes) {",
            "        ExitProcess(2u);",
            "    }",
            "}",
            "",
        ]
    )
    if has_scenario_arg:
        fix_lines.extend(
            [
                "std::uint32_t scenario_arg(int scenario, std::uint32_t func_idx, std::uint32_t arg_idx) {",
                "    return 0xCAFE0000u + static_cast<std::uint32_t>(scenario) * 0x10000u",
                "        + func_idx * 17u + arg_idx * 131u + 3u;",
                "}",
                "",
            ]
        )
    if has_this_offset:
        fix_lines.extend(
            [
                f"std::uint32_t to_virtual_this(const std::uint8_t* ptr, const {struct_name}* base) {{",
                "    return kThisBaseVa + static_cast<std::uint32_t>(",
                "        ptr - reinterpret_cast<const std::uint8_t*>(base));",
                "}",
                "",
            ]
        )
    if has_ret_this:
        fix_lines.extend(
            [
                f"std::uint32_t to_virtual_mut(const {struct_name}* ptr, std::size_t mut_idx) {{",
                "    const std::uint32_t base_va = kMutBaseVa + static_cast<std::uint32_t>(mut_idx) * kMutStride;",
                "    return base_va + static_cast<std::uint32_t>(",
                "        reinterpret_cast<const std::uint8_t*>(ptr)",
                "        - reinterpret_cast<const std::uint8_t*>(&g_state.obj_mut[mut_idx]));",
                "}",
                "",
            ]
        )
    if has_self_ptr_words:
        fix_lines.extend(
            [
                "std::uint32_t to_virtual_mut_u32(std::uint32_t raw_ptr, std::size_t mut_idx) {",
                "    const std::uint32_t host_base = static_cast<std::uint32_t>(",
                "        reinterpret_cast<std::uintptr_t>(&g_state.obj_mut[mut_idx]));",
                "    const std::uint32_t virt_base = kMutBaseVa + static_cast<std::uint32_t>(mut_idx) * kMutStride;",
                "    return virt_base + (raw_ptr - host_base);",
                "}",
                "",
            ]
        )

    fix_lines.extend(
        [
            "void run_scenario(HANDLE out, int scenario) {",
            "    fill_memory(&g_state, 0u, sizeof(g_state));",
            "    fill_memory(g_record, 0u, sizeof(g_record));",
        ]
    )
    if has_mut:
        fix_lines.append("    fill_memory(g_state.obj_mut, 0xAAu, sizeof(g_state.obj_mut));")
    fix_lines.append("")

    fix_lines.append("    std::uint32_t base_seed = 0u;")
    fix_lines.append("    std::uint32_t step_seed = 0u;")
    for sc_idx, (base_seed, step_seed) in enumerate(scenario_seeds):
        branch = (
            "if (scenario == 0) {"
            if sc_idx == 0
            else (
                f"}} else if (scenario == {sc_idx}) {{"
                if sc_idx < len(scenario_seeds) - 1
                else "} else {"
            )
        )
        fix_lines.append(f"    {branch}")
        fix_lines.append(f"        base_seed = {hex32(base_seed)}u;")
        fix_lines.append(f"        step_seed = {hex32(step_seed)}u;")
    fix_lines.extend(
        [
            "    }",
            "    for (std::size_t w = 0u; w < kObjWords; ++w) {",
            "        std::uint32_t v = base_seed + static_cast<std::uint32_t>(w) * step_seed;",
            "        if ((v & 0x7F800000u) == 0x7F800000u) v &= ~0x00800000u;",
            "        g_state.obj_read.words[w] = v;",
            "    }",
        ]
    )
    if has_chain:
        fix_lines.extend(
            [
                "    for (std::size_t w = 0u; w < kChainHostWords; ++w) {",
                "        g_state.chain_host.ptrs[w] = &g_state.obj_read;",
                "    }",
            ]
        )
    if has_chain2:
        fix_lines.extend(
            [
                "    for (std::size_t w = 0u; w < kChainHost2Words; ++w) {",
                "        g_state.chain_host2.ptrs[w] = &g_state.chain_host;",
                "    }",
            ]
        )
    if has_chain_mut:
        for p in plans:
            if "chain_mut_idx" in p:
                pw = int(p["ptr_offset"]) // 4
                fix_lines.append(
                    f"    g_state.chain_mut_host[{p['chain_mut_idx']}u].ptrs[{pw}u] = &g_state.obj_mut[{p['mut_idx']}u];"
                )
    if has_globals:
        fix_lines.extend(
            [
                "    for (std::size_t g = 0u; g < kGlobalCount; ++g) {",
                "        g_state.globals[g] = (base_seed ^ 0x5A5A5A5Au) + static_cast<std::uint32_t>(g) * step_seed;",
                "    }",
            ]
        )
    fix_lines.extend(
        [
            "",
            "    std::size_t out_idx = 0u;",
        ]
    )

    def _call_arg_exprs(p: dict[str, Any], fidx: int, start: int = 0) -> list[str]:
        ptr_set = set(p.get("ptr_args", ()))
        return [
            "&g_state.obj_read" if a in ptr_set else f"scenario_arg(scenario, {fidx}u, {a}u)"
            for a in range(start, p["arg_count"])
        ]

    def _global_read_arg_exprs(p: dict[str, Any]) -> list[str]:
        return [f"&g_state.globals[{gidx}u]" for gidx in p.get("global_read_indices", ())]

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        fidx = int(p["index"])
        acount = int(p["arg_count"])
        zero_args = ", ".join(["&g_state.obj_read"] + ["0u"] * acount)
        self_ptr_set = set(p.get("self_ptr_words", ()))

        if fam in (
            "return_bool_const",
            "return_this_field_u8",
            "return_this_bitfield_u8",
            "return_this_field_and_u8",
            "cmp_this_field_bool",
            "return_this_field_u16",
        ):
            fix_lines.append(
                f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({zero_args}));"
            )
        elif fam == "test_this_field_bool":
            if p.get("eax_high_from_field", False):
                w = int(p["field_offset"]) // 4
                fix_lines.append(
                    f"    g_record[out_idx++] = (g_state.obj_read.words[{w}u] & 0xFFFFFF00u) | static_cast<std::uint32_t>({sym}({zero_args}));"
                )
            else:
                fix_lines.append(
                    f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({zero_args}));"
                )
        elif fam == "cmp_this_two_fields_bool":
            w1 = int(p["field1_offset"]) // 4
            fix_lines.append(
                f"    g_record[out_idx++] = (g_state.obj_read.words[{w1}u] & 0xFFFFFF00u) | static_cast<std::uint32_t>({sym}({zero_args}));"
            )
        elif fam == "return_global_u8":
            boff = int(p["global_byte_off"])
            ptr_expr = (
                f"reinterpret_cast<const std::uint8_t*>(&g_state.globals[{p['global_idx']}u])"
                if boff == 0
                else f"reinterpret_cast<const std::uint8_t*>(&g_state.globals[{p['global_idx']}u]) + {boff}u"
            )
            gcall = ", ".join([ptr_expr] + ["0u"] * acount)
            fix_lines.append(
                f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({gcall}));"
            )
        elif fam in (
            "return_zero",
            "return_const_i32",
            "return_this_field_u32",
            "return_this_field_and_u32",
            "return_this_field_add_imm",
            "return_this_field_diff",
            "return_this_field_diff_shr",
            "return_this_field_diff_div",
            "eastl_deque_prev_ptr",
        ):
            fix_lines.append(f"    g_record[out_idx++] = {sym}({zero_args});")
        elif fam == "return_this_offset":
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_this({sym}({zero_args}), &g_state.obj_read);"
            )
        elif fam == "return_arg0_field_u32":
            extra = max(0, acount - 1)
            arg0_call = ", ".join(["&g_state.obj_read"] + ["0u"] * extra)
            fix_lines.append(f"    g_record[out_idx++] = {sym}({arg0_call});")
        elif fam == "return_arg0_field_u8":
            extra = max(0, acount - 1)
            arg0_call = ", ".join(["&g_state.obj_read"] + ["0u"] * extra)
            if p.get("eax_had_ptr", False):
                fix_lines.append(
                    f"    g_record[out_idx++] = (kThisBaseVa & 0xFFFFFF00u) | static_cast<std::uint32_t>({sym}({arg0_call}));"
                )
            else:
                fix_lines.append(
                    f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({arg0_call}));"
                )
        elif fam == "return_arg0_field_u16":
            extra = max(0, acount - 1)
            arg0_call = ", ".join(["&g_state.obj_read"] + ["0u"] * extra)
            fix_lines.append(
                f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({arg0_call}));"
            )
        elif fam in ("return_arg_u32", "return_arg0_add_imm", "return_this_indexed_ptr", "return_pure_expr_u32"):
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            call_args = ", ".join(["&g_state.obj_read", *arg_exprs])
            fix_lines.append(f"    g_record[out_idx++] = {sym}({call_args});")
        elif fam in ("branch_cmp_return_u32", "branch_cmp_return_u8"):
            if p["cmp_mode"] == "arg0_imm":
                extra = max(0, acount - 1)
                call_args = ", ".join(["&g_state.obj_read"] + ["0u"] * extra)
            else:
                arg_exprs = _call_arg_exprs(p, fidx, 0)
                call_args = ", ".join(["&g_state.obj_read", *arg_exprs])
            if fam == "branch_cmp_return_u8":
                fix_lines.append(
                    f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({call_args}));"
                )
            else:
                fix_lines.append(f"    g_record[out_idx++] = {sym}({call_args});")
        elif fam == "return_global_u32":
            gcall = ", ".join([f"&g_state.globals[{p['global_idx']}u]"] + ["0u"] * acount)
            fix_lines.append(f"    g_record[out_idx++] = {sym}({gcall});")
        elif fam == "chain_this_ptr_field_u32":
            ccall = ", ".join(["&g_state.chain_host"] + ["0u"] * acount)
            fix_lines.append(f"    g_record[out_idx++] = {sym}({ccall});")
        elif fam == "chain_this_ptr_field_u8":
            ccall = ", ".join(["&g_state.chain_host"] + ["0u"] * acount)
            if p.get("zero_extend", False):
                fix_lines.append(
                    f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({ccall}));"
                )
            else:
                fix_lines.append(
                    f"    g_record[out_idx++] = (kThisBaseVa & 0xFFFFFF00u) | static_cast<std::uint32_t>({sym}({ccall}));"
                )
        elif fam == "chain2_this_ptr_field_u32":
            ccall = ", ".join(["&g_state.chain_host2"] + ["0u"] * acount)
            fix_lines.append(f"    g_record[out_idx++] = {sym}({ccall});")
        elif fam == "chain2_this_ptr_field_u8":
            ccall = ", ".join(["&g_state.chain_host2"] + ["0u"] * acount)
            if p.get("zero_extend", False):
                fix_lines.append(
                    f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({ccall}));"
                )
            else:
                fix_lines.append(
                    f"    g_record[out_idx++] = (kThisBaseVa & 0xFFFFFF00u) | static_cast<std::uint32_t>({sym}({ccall}));"
                )
        elif fam == "null_check_chain_u32":
            mode = p["mode"]
            if mode == "this_1":
                ccall = ", ".join(["&g_state.chain_host"] + ["0u"] * acount)
                fix_lines.append(f"    g_record[out_idx++] = {sym}({ccall});")
            elif mode == "this_2_ptr":
                ccall = ", ".join(["&g_state.chain_host2"] + ["0u"] * acount)
                add_imm = int(p["add_imm"]) & 0xFFFFFFFF
                fix_lines.append(
                    f"    g_record[out_idx++] = to_virtual_this(reinterpret_cast<const std::uint8_t*>({sym}({ccall})), &g_state.obj_read) + {hex32(add_imm)}u;"
                )
            elif mode == "this_2_val":
                ccall = ", ".join(["&g_state.chain_host2"] + ["0u"] * acount)
                fix_lines.append(f"    g_record[out_idx++] = {sym}({ccall});")
            elif mode == "arg0_1":
                extra = max(0, acount - 1)
                ccall = ", ".join(["&g_state.obj_read"] + ["0u"] * extra)
                fix_lines.append(f"    g_record[out_idx++] = {sym}({ccall});")
            elif mode == "arg0_2":
                extra = max(0, acount - 1)
                ccall = ", ".join(["&g_state.chain_host"] + ["0u"] * extra)
                fix_lines.append(f"    g_record[out_idx++] = {sym}({ccall});")
        elif fam == "nop_ret":
            fix_lines.append(f"    {sym}({zero_args});")
        elif fam in ("set_this_field_u32", "set_this_field_f32"):
            word_idx = int(p["field_offset"]) // 4
            fix_lines.append(
                f"    {sym}(&g_state.obj_mut[{p['mut_idx']}u], scenario_arg(scenario, {fidx}u, 0u));"
            )
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam in ("set_this_field_u8", "set_this_field_u16", "add_this_field_u32"):
            word_idx = int(p["field_offset"]) // 4
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs])
            fix_lines.append(f"    {sym}({mut_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32"):
            word_idx = int(p["field_offset"]) // 4
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            cm_args = ", ".join([f"&g_state.chain_mut_host[{p['chain_mut_idx']}u]", *arg_exprs])
            fix_lines.append(f"    {sym}({cm_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "bitop_this_field_const",
            "inc_dec_this_field_u32",
        ):
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]"] + ["0u"] * acount)
            word_idx = int(p["field_offset"]) // 4
            fix_lines.append(f"    {sym}({mut_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam == "init_this_fields_ret_this":
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs, *g_exprs])
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut({sym}({mut_args}), {p['mut_idx']}u);"
            )
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                if w in self_ptr_set:
                    fix_lines.append(
                        f"    g_record[out_idx++] = to_virtual_mut_u32(g_state.obj_mut[{p['mut_idx']}u].words[{w}u], {p['mut_idx']}u);"
                    )
                else:
                    fix_lines.append(
                        f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                    )
        elif fam in ("init_this_fields_void", "branch_guard_mutate_this"):
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs, *g_exprs])
            fix_lines.append(f"    {sym}({mut_args});")
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                if w in self_ptr_set:
                    fix_lines.append(
                        f"    g_record[out_idx++] = to_virtual_mut_u32(g_state.obj_mut[{p['mut_idx']}u].words[{w}u], {p['mut_idx']}u);"
                    )
                else:
                    fix_lines.append(
                        f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                    )
        elif fam in ("init_arg0_fields", "branch_guard_mutate_arg0"):
            arg_exprs = _call_arg_exprs(p, fidx, 1)
            g_exprs = _global_read_arg_exprs(p)
            head = ["&g_state.obj_read", f"&g_state.obj_mut[{p['mut_idx']}u]"] if p.get("reads_this") else [f"&g_state.obj_mut[{p['mut_idx']}u]"]
            mut_args = ", ".join([*head, *arg_exprs, *g_exprs])
            fix_lines.append(f"    {sym}({mut_args});")
            if fam == "branch_guard_mutate_arg0" and p.get("guard_mode") == "bitop_arg1":
                w = int(p["field_offset"]) // 4
                fix_lines.append(
                    f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                )
            else:
                for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                    if w in self_ptr_set:
                        fix_lines.append(
                            f"    g_record[out_idx++] = to_virtual_mut_u32(g_state.obj_mut[{p['mut_idx']}u].words[{w}u], {p['mut_idx']}u);"
                        )
                    else:
                        fix_lines.append(
                            f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                        )
        elif fam == "init_arg1_fields":
            ptr_set = set(p.get("ptr_args", ()))
            a_exprs = []
            for a in range(max(2, acount)):
                if a == 1:
                    a_exprs.append(f"&g_state.obj_mut[{p['mut_idx']}u]")
                elif a in ptr_set:
                    a_exprs.append("&g_state.obj_read")
                else:
                    a_exprs.append(f"scenario_arg(scenario, {fidx}u, {a}u)")
            g_exprs = _global_read_arg_exprs(p)
            head = ["&g_state.obj_read"] if p.get("reads_this") else []
            mut_args = ", ".join([*head, *a_exprs, *g_exprs])
            fix_lines.append(f"    {sym}({mut_args});")
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                if w in self_ptr_set:
                    fix_lines.append(
                        f"    g_record[out_idx++] = to_virtual_mut_u32(g_state.obj_mut[{p['mut_idx']}u].words[{w}u], {p['mut_idx']}u);"
                    )
                else:
                    fix_lines.append(
                        f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                    )
        elif fam == "eastl_fill_u32_loop":
            total_w = (int(p["stride"]) // 4) * 3
            fix_lines.append(
                f"    {sym}(g_state.obj_mut[{p['mut_idx']}u].words, g_state.obj_mut[{p['mut_idx']}u].words + {total_w}u, g_state.obj_read.words);"
            )
            fix_lines.append(f"    for (std::size_t k = 0u; k < {total_w}u; ++k) g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[k];")
        elif fam == "eastl_copy_u32_loop":
            total_w = (int(p["stride"]) // 4) * 3
            fix_lines.append(
                f"    {sym}(g_state.obj_read.words, g_state.obj_read.words + {total_w}u, g_state.obj_mut[{p['mut_idx']}u].words);"
            )
            fix_lines.append(f"    for (std::size_t k = 0u; k < {total_w}u; ++k) g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[k];")
        elif fam == "eastl_copy_backward_u32_loop":
            total_w = (int(p["stride"]) // 4) * 3
            fix_lines.append(
                f"    {sym}(g_state.obj_read.words, g_state.obj_read.words + {total_w}u, g_state.obj_mut[{p['mut_idx']}u].words + {total_w}u);"
            )
            fix_lines.append(f"    for (std::size_t k = 0u; k < {total_w}u; ++k) g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[k];")
        elif fam in ("set_global_u32", "set_global_f32"):
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(acount)]
            gcall = ", ".join([f"&g_state.globals[{p['global_idx']}u]", *arg_exprs])
            fix_lines.append(f"    {sym}({gcall});")
        elif fam == "set_global_u8":
            boff = int(p["global_byte_off"])
            ptr_expr = (
                f"reinterpret_cast<std::uint8_t*>(&g_state.globals[{p['global_idx']}u])"
                if boff == 0
                else f"reinterpret_cast<std::uint8_t*>(&g_state.globals[{p['global_idx']}u]) + {boff}u"
            )
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(acount)]
            gcall = ", ".join([ptr_expr, *arg_exprs])
            fix_lines.append(f"    {sym}({gcall});")
        elif fam == "set_global_const_u32":
            gcall = ", ".join([f"&g_state.globals[{p['global_idx']}u]"] + ["0u"] * acount)
            fix_lines.append(f"    {sym}({gcall});")
        elif fam == "set_global_const_u8":
            boff = int(p["global_byte_off"])
            ptr_expr = (
                f"reinterpret_cast<std::uint8_t*>(&g_state.globals[{p['global_idx']}u])"
                if boff == 0
                else f"reinterpret_cast<std::uint8_t*>(&g_state.globals[{p['global_idx']}u]) + {boff}u"
            )
            gcall = ", ".join([ptr_expr] + ["0u"] * acount)
            fix_lines.append(f"    {sym}({gcall});")

    for gidx in written_global_indices:
        fix_lines.append(f"    g_record[out_idx++] = g_state.globals[{gidx}u];")

    if not has_any_extracted:
        fix_lines.append("    g_record[out_idx++] = g_state.obj_read.words[0u];")

    fix_lines.extend(
        [
            "    emit_u32_buffer(out, g_record, out_idx);",
            "}",
            "",
            "} // namespace",
            "",
            'extern "C" void __cdecl fixture_start() {',
            "    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);",
            f"    for (int scenario = 0; scenario < {len(scenario_seeds)}; ++scenario) {{",
            "        run_scenario(out, scenario);",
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
        "function_count": len(plans),
        "region_count": len(regions),
        "family_counts": dict(Counter(p["family"] for p in plans)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", required=True, type=Path, help="Path to target Win32 PE32 executable")
    parser.add_argument("--census", type=Path, help="Output path for win2win.leaf-function-census.v1 JSON")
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
    args = parser.parse_args(argv)

    exclude_ranges = [parse_range(spec) for spec in args.exclude_range]
    exclude_vas: set[int] = set()
    for prof_path in args.exclude_profile:
        exclude_vas.update(load_profile_region_vas(prof_path))

    census = scan_leaf_functions(args.pe, exclude_ranges=exclude_ranges)

    if args.census is not None:
        args.census.parent.mkdir(parents=True, exist_ok=True)
        args.census.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")

    print(
        f"Leaf Census ({census['image']}): "
        f"{census['total_candidates']} .text call rel32 targets, "
        f"{census['classified_functions']} classified / {census['classified_percent']}%"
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
            exclude_vas=exclude_vas,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']} "
            f"(offset={summary['offset']}, count={summary['function_count']}): "
            f"{summary['family_counts']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
