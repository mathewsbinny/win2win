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
import multiprocessing
import os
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
    "leaf_cfg_read_u8",
    "return_zero",
    "return_this_field_u16",
    "return_arg0_field_u16",
    "leaf_cfg_read_u16",
    "return_const_i32",
    "return_this_field_u32",
    "return_this_field_and_u32",
    "return_this_field_add_imm",
    "return_this_field_diff",
    "return_this_field_diff_shr",
    "return_this_field_diff_div",
    "return_this_offset",
    "return_this_indexed_ptr",
    "return_this_indexed_field_u32",
    "return_arg0_field_u32",
    "return_arg_u32",
    "return_arg0_add_imm",
    "cmp_this_field_bool",
    "cmp_this_two_fields_bool",
    "return_pure_expr_u32",
    "branch_cmp_return_u32",
    "branch_ssa_return_u32",
    "leaf_cfg_read_u32",
    "return_global_u32",
    "return_const_f32",
    "return_this_field_f32",
    "return_arg0_field_f32",
    "leaf_cfg_read_f32",
    "chain_this_ptr_field_u32",
    "chain_this_ptr_field_f32",
    "chain_this_ptr_field_u8",
    "chain2_this_ptr_field_u32",
    "chain2_this_ptr_field_f32",
    "chain2_this_ptr_field_u8",
    "null_check_chain_u32",
    "eastl_deque_prev_ptr",
    "eastl_bsearch_u32_loop",
    "eastl_rbtree_find_u32",
    "eastl_hashtable_find_u32",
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
    "atomic_xadd_this_u32",
    "chain_this_ptr_set_u32",
    "chain_this_ptr_set_f32",
    "chain_this_ptr_set_u8",
    "chain_this_ptr_set_const",
    "init_this_fields_ret_this",
    "init_this_fields_void",
    "init_arg0_fields",
    "init_arg1_fields",
    "mutate_this_ssa",
    "mutate_arg0_ssa",
    "rep_movs_copy_struct",
    "leaf_cfg_mutate_this",
    "leaf_cfg_mutate_arg0",
    "leaf_cfg_mutate_chain",
    "eastl_fill_u32_loop",
    "eastl_copy_u32_loop",
    "eastl_copy_backward_u32_loop",
    "eastl_uninit_copy_u32_loop",
    "eastl_uninit_copy_out_u32_loop",
    "eastl_uninit_fill_n_u32_loop",
    "eastl_remove_copy_u32_loop",
    "eastl_vector_erase_u32_loop",
    "branch_guard_mutate_this",
    "branch_guard_mutate_arg0",
    "set_global_u32",
    "set_global_f32",
    "set_global_u8",
    "set_global_const_u32",
    "set_global_const_u8",
    "set_globals_multi",
    "leaf_cfg_mutate_globals",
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
        "atomic_xadd_this_u32",
        "chain_this_ptr_set_u32",
        "chain_this_ptr_set_f32",
        "chain_this_ptr_set_u8",
        "chain_this_ptr_set_const",
        "init_this_fields_ret_this",
        "init_this_fields_void",
        "init_arg0_fields",
        "init_arg1_fields",
        "mutate_this_ssa",
        "mutate_arg0_ssa",
        "rep_movs_copy_struct",
        "leaf_cfg_mutate_this",
        "leaf_cfg_mutate_arg0",
        "leaf_cfg_mutate_chain",
        "eastl_fill_u32_loop",
        "eastl_copy_u32_loop",
        "eastl_copy_backward_u32_loop",
        "eastl_uninit_copy_u32_loop",
        "eastl_uninit_copy_out_u32_loop",
        "eastl_uninit_fill_n_u32_loop",
        "eastl_remove_copy_u32_loop",
        "eastl_vector_erase_u32_loop",
        "eastl_rbtree_find_u32",
        "eastl_hashtable_find_u32",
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

MULTI_GLOBAL_WRITE_FAMILIES: frozenset[str] = frozenset(
    {
        "set_globals_multi",
    }
)

F32_TRAMPOLINE_FAMILIES: frozenset[str] = frozenset(
    {
        "return_const_f32",
        "return_this_field_f32",
        "return_arg0_field_f32",
        "leaf_cfg_read_f32",
        "chain_this_ptr_field_f32",
        "chain2_this_ptr_field_f32",
    }
)

CHAIN_READ_FAMILIES: frozenset[str] = frozenset(
    {
        "chain_this_ptr_field_u32",
        "chain_this_ptr_field_f32",
        "chain_this_ptr_field_u8",
    }
)

CHAIN2_READ_FAMILIES: frozenset[str] = frozenset(
    {
        "chain2_this_ptr_field_u32",
        "chain2_this_ptr_field_f32",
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
F32_TRAMPOLINE_BASE_VA = 0x20010000
RBTREE_BASE_VA = 0x20020000
HTABLE_BASE_VA = 0x20021000
THIS_BASE_VA = 0x30000000
CHAIN_HOST_BASE_VA = 0x30008000
CHAIN_HOST2_BASE_VA = 0x30010000
CHAIN_MUT_HOST_BASE_VA = 0x30018000
MUT_BASE_VA = 0x30100000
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


def _is_valid_func_entry_boundary(text_bytes: bytes, dst: int, va: int) -> bool:
    """Return True if `dst` looks like a 16-byte-aligned function entry, not a jump-table or mid-insn label."""
    if (va & 0xF) != 0:
        return False
    if dst == 0:
        return True
    prev = text_bytes[dst - 1]
    if prev in (0xCC, 0x90, 0xC3):
        return True
    if dst >= 3 and text_bytes[dst - 3] == 0xC2 and text_bytes[dst - 1] == 0x00:
        return True
    if dst >= 5 and text_bytes[dst - 5] == 0xE9:
        return True
    return False


def extract_data_code_pointers(
    pe: pefile.PE,
    text_bytes: bytes,
    text_va_base: int,
    valid_len: int,
    exclude_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
) -> dict[int, int]:
    """Scan `.rdata` and `.data` for 4-byte-aligned `.text` function pointers (vtables, RTTI, callbacks)."""
    counts: dict[int, int] = {}
    text_va_end = text_va_base + valid_len
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            continue
        sec_name = sec.Name.rstrip(b"\x00")
        if sec_name not in (b".rdata", b".data"):
            continue
        raw = sec.get_data()
        vsize = int(sec.Misc_VirtualSize)
        raw_len = min(len(raw), vsize) if vsize > 0 else len(raw)
        for off in range(0, raw_len - 3, 4):
            va = struct.unpack_from("<I", raw, off)[0]
            if text_va_base <= va < text_va_end:
                dst = va - text_va_base
                if text_bytes[dst] in PADDING_FIRST_BYTES:
                    continue
                if not _is_valid_func_entry_boundary(text_bytes, dst, va):
                    continue
                if exclude_ranges and _in_ranges(va, exclude_ranges):
                    continue
                counts[va] = counts.get(va, 0) + 1
    return counts


def _disasm_from_text(
    text_bytes: bytes,
    text_va_base: int,
    valid_len: int,
    md: Cs,
    va: int,
    max_bytes: int = 1024,
    max_insns: int = 160,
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
        m = ins.mnemonic
        if m == "int3":
            break
        insns.append(ins)
        if m == "call" or m == "loop":
            branch_budget_ok = False
        elif m.startswith("j"):
            if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
                tgt = ins.operands[0].imm & 0xFFFFFFFF
                if va <= tgt < va + len(chunk):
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
                if src[0] == "arg":
                    regs["esi"] = ("ptr_arg_base", src[1], n * 4)
                elif src[0] == "ptr_arg_base":
                    regs["esi"] = ("ptr_arg_base", src[1], src[2] + n * 4)
                elif src[0] == "this":
                    regs["esi"] = ("this", src[1] + n * 4)
                else:
                    regs["esi"] = None
                continue
            return None

        if m in ("movsb", "movsw") and len(ops) == 0:
            step = 1 if m == "movsb" else 2
            src = regs["esi"]
            dst = regs["edi"]
            if (
                dst is not None
                and dst[0] == target_tag
                and src is not None
                and src[0] in ("arg", "this", "ptr_arg_base")
            ):
                doff = dst[1]
                if doff <= MAX_FIELD_OFFSET and (doff % step) == 0:
                    if src[0] == "arg" and src[2] == 4:
                        ptr_args.add(src[1])
                        if _emit_val_store(doff, step, ("ptr_arg_field", src[1], 0, step)):
                            regs["edi"] = (target_tag, doff + step)
                            regs["esi"] = ("ptr_arg_base", src[1], step)
                            continue
                    elif src[0] == "ptr_arg_base" and src[2] <= MAX_FIELD_OFFSET and (src[2] % step) == 0:
                        ptr_args.add(src[1])
                        if _emit_val_store(doff, step, ("ptr_arg_field", src[1], src[2], step)):
                            regs["edi"] = (target_tag, doff + step)
                            regs["esi"] = ("ptr_arg_base", src[1], src[2] + step)
                            continue
                    elif src[0] == "this" and src[1] <= MAX_FIELD_OFFSET and (src[1] % step) == 0:
                        reads_this = True
                        if _emit_val_store(doff, step, ("this_field", src[1], step)):
                            regs["edi"] = (target_tag, doff + step)
                            regs["esi"] = ("this", src[1] + step)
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
                m in ("add", "sub")
                and op0.type == X86_OP_REG
                and op0.reg in REG32_GROUP
                and REG_SIZE[op0.reg] == 4
                and _can_write_gpr(op0.reg)
                and op1.type == X86_OP_IMM
            ):
                g0 = REG32_GROUP[op0.reg]
                bv = regs[g0]
                delta = int(op1.imm) if m == "add" else -int(op1.imm)
                if bv is not None and bv[0] in ("this", "arg0_ptr", "arg1_ptr"):
                    off = bv[1] + delta
                    if 0 <= off <= MAX_FIELD_OFFSET:
                        regs[g0] = (bv[0], off)
                        continue
                if bv is not None and bv[0] == "ptr_arg_base":
                    off = bv[2] + delta
                    if 0 <= off <= MAX_FIELD_OFFSET:
                        regs[g0] = ("ptr_arg_base", bv[1], off)
                        continue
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


def _is_nop_pad(ins: Any) -> bool:
    """Return True for MSVC 8.0 alignment padding instructions (`nop`, `lea r, [r]`, `mov edi, edi`)."""
    m = ins.mnemonic
    ops = ins.operands
    if m == "nop":
        return True
    if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
        return True
    if (
        m == "lea"
        and len(ops) == 2
        and ops[0].type == X86_OP_REG
        and ops[1].type == X86_OP_MEM
        and ops[1].mem.segment == X86_REG_INVALID
        and ops[1].mem.base == ops[0].reg
        and ops[1].mem.index == X86_REG_INVALID
        and int(ops[1].mem.disp) == 0
    ):
        return True
    return False


def _strip_ebp_frame_with_ret(insns: list[Any]) -> tuple[list[Any], bool, int] | None:
    """Strip optional `push ebp; mov ebp, esp; [and esp, -16] ... [mov esp, ebp]; pop ebp` + final `ret [N]`."""
    if not insns:
        return None
    ret_imm = _ret_imm(insns[-1])
    if ret_imm is None:
        return None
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
            # MSVC 8.0 often emits a dummy `push ecx` (or `sub esp, N`) right after `and esp, -16`
            # that is discarded by `mov esp, ebp`.
            if (
                len(body) >= 1
                and body[0].mnemonic == "push"
                and len(body[0].operands) == 1
                and _is_reg(body[0].operands[0], X86_REG_ECX) is not None
            ):
                body = body[1:]
    return body, has_ebp_frame, ret_imm


def _parse_loop_word_copies(
    slice_ins: list[Any],
    ptr_delta: dict[int, int],
    *,
    extra_base_off: dict[int, tuple[int, int]] | None = None,
    sub_pair: tuple[int, int] | None = None,
) -> tuple[list[tuple[int, int, int, int]], bool] | None:
    """Parse word copies (`mov`, `fld`/`fstp`, `rep movsd`) + pointer updates + loop cmp in a loop body.

    `extra_base_off` maps alias reg -> `(canonical_ptr_reg, extra_disp)`.
    `sub_pair` if `(r_diff, r_dst)` means `[r_diff + r_dst + disp]` reads from `(r_diff, ptr_delta[r_dst] + disp)`.
    Returns `(copies, saw_loop_cmp)` where each copy is `(src_reg, src_off, dst_reg, dst_off)`.
    """
    alias = dict(extra_base_off or {})
    tmp_regs: dict[int, tuple[int, int] | None] = {}
    fpu: list[tuple[int, int]] = []
    copies: list[tuple[int, int, int, int]] = []
    zero_stores: list[tuple[int, int]] = []
    rep_cnt: int | None = None
    rep_esi: tuple[int, int] | None = None
    rep_edi: tuple[int, int] | None = None
    saw_cmp = False
    lea_check_reg: int | None = None

    def _resolve_mem_ptr(op: Any) -> tuple[int, int] | None:
        if op.type != X86_OP_MEM or op.size != 4 or op.mem.segment != X86_REG_INVALID:
            return None
        b = op.mem.base
        idx = op.mem.index
        disp = int(op.mem.disp)
        if idx == X86_REG_INVALID:
            if b in ptr_delta:
                return (b, ptr_delta[b] + disp)
            if b in alias:
                cb, co = alias[b]
                return (cb, co + disp)
            return None
        if sub_pair is not None and op.mem.scale == 1:
            rdiff, rdst = sub_pair
            if {b, idx} == {rdiff, rdst}:
                return (rdiff, ptr_delta[rdst] + disp)
        return None

    for ins in slice_ins:
        m = ins.mnemonic
        ops = ins.operands
        if _is_nop_pad(ins):
            continue
        if m == "rep movsd":
            if rep_cnt is None or rep_esi is None or rep_edi is None or not (1 <= rep_cnt <= 256):
                return None
            sr, so = rep_esi
            dr, do = rep_edi
            for k in range(rep_cnt):
                copies.append((sr, so + k * 4, dr, do + k * 4))
            rep_cnt = None
            rep_esi = None
            rep_edi = None
            continue
        if m in ("add", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG:
            r = ops[0].reg
            imm = _is_imm(ops[1])
            if imm is None or imm == 0 or (imm % 4) != 0 or imm > 1024:
                return None
            delta = imm if m == "add" else -imm
            if r in ptr_delta:
                ptr_delta[r] += delta
                continue
            if r in alias:
                cb, co = alias[r]
                alias[r] = (cb, co + delta)
                continue
            return None
        if m == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM and sub_pair is not None:
            rdiff, rdst = sub_pair
            if ops[1].mem.segment == X86_REG_INVALID and ops[1].mem.scale == 1 and int(ops[1].mem.disp) == 0 and {ops[1].mem.base, ops[1].mem.index} == {rdiff, rdst}:
                lea_check_reg = ops[0].reg
                continue
            return None
        if m == "cmp" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            saw_cmp = True
            continue
        if m == "test" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            saw_cmp = True
            continue
        if m == "fld" and len(ops) == 1:
            mp = _resolve_mem_ptr(ops[0])
            if mp is not None:
                fpu.append(mp)
                continue
            return None
        if m == "fstp" and len(ops) == 1 and fpu:
            mp = _resolve_mem_ptr(ops[0])
            if mp is not None:
                sr, so = fpu.pop()
                copies.append((sr, so, mp[0], mp[1]))
                continue
            return None
        if m == "mov" and len(ops) == 2:
            op0, op1 = ops
            if op0.type == X86_OP_REG and op0.reg == X86_REG_ECX and op1.type == X86_OP_IMM and X86_REG_ECX not in ptr_delta:
                rep_cnt = int(op1.imm) & 0xFFFFFFFF
                continue
            if op0.type == X86_OP_REG and op1.type == X86_OP_REG and op1.reg in ptr_delta:
                if op0.reg == X86_REG_ESI and X86_REG_ESI not in ptr_delta:
                    rep_esi = (op1.reg, ptr_delta[op1.reg])
                    continue
                if op0.reg == X86_REG_EDI and X86_REG_EDI not in ptr_delta:
                    rep_edi = (op1.reg, ptr_delta[op1.reg])
                    continue
            if op0.type == X86_OP_REG and op0.reg not in ptr_delta and op0.reg not in alias:
                mp = _resolve_mem_ptr(op1)
                if mp is not None:
                    tmp_regs[op0.reg] = mp
                    continue
            if op1.type == X86_OP_REG and op1.reg in tmp_regs and tmp_regs[op1.reg] is not None:
                mp = _resolve_mem_ptr(op0)
                if mp is not None:
                    sr, so = tmp_regs[op1.reg]  # type: ignore[misc]
                    copies.append((sr, so, mp[0], mp[1]))
                    continue
            if op1.type == X86_OP_IMM and int(op1.imm) == 0:
                mp = _resolve_mem_ptr(op0)
                if mp is not None:
                    zero_stores.append(mp)
                    continue
        return None

    if fpu or not copies:
        return None
    if zero_stores:
        copied_dsts = {(c[2], c[3]) for c in copies}
        if any(zs not in copied_dsts for zs in zero_stores):
            return None
    _ = lea_check_reg
    return copies, saw_cmp


def _match_eastl_loops_v2(insns: list[Any]) -> dict[str, Any] | None:
    """Match extended MSVC 8.0 EASTL loops: EBP-framed copy/fill/copy_backward, rep-movsd loops,
    uninitialized_copy, uninitialized_copy_out, uninitialized_fill_n, vector::erase, binary search, remove_copy."""
    if not (10 <= len(insns) <= 96):
        return None
    if any(i.mnemonic in ("call", "loop", "int3") for i in insns):
        return None
    stripped = _strip_ebp_frame_with_ret(insns)
    if stripped is None:
        return None
    body, has_ebp, ret_imm = stripped
    arg_base_reg = X86_REG_EBP if has_ebp else X86_REG_ESP
    arg_base_off = 8 if has_ebp else 4
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(body)}
    exit_addr = insns[len(insns) - 1].address if not has_ebp else insns[-2].address
    # For EBP-framed functions, jumps to epilogue land on `mov esp, ebp` or `pop ebp`.
    epilogue_addrs = {insns[-1].address}
    if has_ebp:
        epilogue_addrs.add(insns[-2].address)
        if len(insns) >= 3 and insns[-3].mnemonic == "mov" and _is_reg(insns[-3].operands[0], X86_REG_ESP) is not None:
            epilogue_addrs.add(insns[-3].address)

    def _tgt_idx(jins: Any) -> int | None:
        if len(jins.operands) != 1 or jins.operands[0].type != X86_OP_IMM:
            return None
        tgt = jins.operands[0].imm & 0xFFFFFFFF
        if tgt in epilogue_addrs:
            return len(body)
        return addr_to_idx.get(tgt)

    j_indices = [idx for idx, i in enumerate(body) if i.mnemonic.startswith("j")]
    if not j_indices:
        return None

    # --- Family A: 2-jump copy / copy_backward / fill (EBP-framed, rep movsd, or partial word offsets) ---
    if len(j_indices) == 2:
        j0_idx, j1_idx = j_indices
        j0, j1 = body[j0_idx], body[j1_idx]
        t0, t1 = _tgt_idx(j0), _tgt_idx(j1)
        if (
            j0.mnemonic in ("je", "jz")
            and j1.mnemonic in ("jne", "jnz")
            and t0 is not None
            and t1 is not None
            and j0_idx < t1 < j1_idx
            and t0 >= j1_idx + 1
        ):
            # Pops between j1 and end
            saved_before_j0: list[int] = []
            saved_after_j0: list[int] = []
            arg_reg: dict[int, int] = {}
            alias_a: dict[int, tuple[int, int]] = {}
            cmp_regs: tuple[int, int] | None = None
            esp_d = 0
            ok_hdr = True
            for idx in range(0, t1):
                if idx == j0_idx:
                    continue
                ins = body[idx]
                if _is_nop_pad(ins):
                    continue
                m, ops = ins.mnemonic, ins.operands
                if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EBX, X86_REG_ESI, X86_REG_EDI, X86_REG_EBP):
                    if idx < j0_idx:
                        saved_before_j0.append(ops[0].reg)
                    else:
                        saved_after_j0.append(ops[0].reg)
                    if not has_ebp:
                        esp_d += 4
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESI, X86_REG_EDI):
                    aidx = _arg_slot_index(ops[1], arg_base_reg, arg_base_off + esp_d, 4)
                    if aidx in (0, 1, 2) and aidx not in arg_reg:
                        arg_reg[aidx] = ops[0].reg
                        continue
                if m == "cmp" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    cmp_regs = (ops[0].reg, ops[1].reg)
                    continue
                if m == "lea" and len(ops) == 2 and idx > j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM and ops[1].mem.index == X86_REG_INVALID and ops[1].mem.segment == X86_REG_INVALID:
                    alias_a[ops[0].reg] = (ops[1].mem.base, int(ops[1].mem.disp))
                    continue
                if has_ebp and m == "sub" and len(ops) == 2 and _is_reg(ops[0], X86_REG_ESP) is not None and _is_imm(ops[1]) is not None:
                    continue
                ok_hdr = False
                break
            # Check tail pops match saved_after_j0 (between j1 and t0) and saved_before_j0 (between t0 and len(body))
            pops_mid = [ins.operands[0].reg for ins in body[j1_idx + 1 : t0] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            pops_end = [ins.operands[0].reg for ins in body[t0:] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            if (
                ok_hdr
                and len(pops_mid) == len(body[j1_idx + 1 : t0])
                and len(pops_end) == len(body[t0:])
                and pops_mid == list(reversed(saved_after_j0))
                and pops_end == list(reversed(saved_before_j0))
                and set(arg_reg.keys()) == {0, 1, 2}
                and cmp_regs is not None
            ):
                r0, r1, r2 = arg_reg[0], arg_reg[1], arg_reg[2]
                if len({r0, r1, r2}) == 3 and set(cmp_regs) == {r0, r1}:
                    ptr_delta = {r0: 0, r1: 0, r2: 0}
                    res = _parse_loop_word_copies(body[t1:j1_idx], ptr_delta, extra_base_off=alias_a)
                    if res is not None and res[1]:
                        copies, _ = res
                        d0, d1, d2 = ptr_delta[r0], ptr_delta[r1], ptr_delta[r2]
                        if d0 > 0 and d1 == 0 and d2 == 0:
                            offs = sorted(c[3] for c in copies)
                            if all(c[0] == r2 and c[2] == r0 and c[1] == c[3] and 0 <= c[3] < d0 and (c[3] % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                                return {
                                    "family": "eastl_fill_u32_loop",
                                    "stride": d0,
                                    "word_offsets": offs,
                                    "arg_count": max(ret_imm // 4, 3),
                                    "stack_cleanup": ret_imm,
                                }
                        if d0 > 0 and d1 == 0 and d2 == d0:
                            offs = sorted(c[3] for c in copies)
                            if all(c[0] == r0 and c[2] == r2 and c[1] == c[3] and 0 <= c[3] < d0 and (c[3] % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                                return {
                                    "family": "eastl_copy_u32_loop",
                                    "stride": d0,
                                    "word_offsets": offs,
                                    "arg_count": max(ret_imm // 4, 3),
                                    "stack_cleanup": ret_imm,
                                }
                        if d0 == 0 and d1 < 0 and d2 == d1:
                            stride = -d1
                            offs = sorted(c[3] + stride for c in copies)
                            if all(c[0] == r1 and c[2] == r2 and c[1] == c[3] and -stride <= c[3] < 0 and ((c[3] + stride) % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                                return {
                                    "family": "eastl_copy_backward_u32_loop",
                                    "stride": stride,
                                    "word_offsets": offs,
                                    "arg_count": max(ret_imm // 4, 3),
                                    "stack_cleanup": ret_imm,
                                }

    # --- Family B: 3-jump uninitialized_copy (`0x0041a9b0`: sub ecx, eax; test eax, eax; je skip; copy; add eax, stride; lea esi, [ecx+eax]; cmp esi, edx; jne loop) ---
    if len(j_indices) == 3:
        j0_idx, j1_idx, j2_idx = j_indices
        j0, j1, j2 = body[j0_idx], body[j1_idx], body[j2_idx]
        t0, t1, t2 = _tgt_idx(j0), _tgt_idx(j1), _tgt_idx(j2)
        if (
            j0.mnemonic in ("je", "jz")
            and j1.mnemonic in ("je", "jz")
            and j2.mnemonic in ("jne", "jnz")
            and t0 is not None
            and t1 is not None
            and t2 is not None
            and j0_idx < t2 < j1_idx < t1 < j2_idx
            and t0 >= j2_idx + 1
        ):
            # Case B1: 3-arg `eastl_uninit_copy_u32_loop(first, last, dst)` with `sub r_first, r_dst`
            arg_reg = {}
            saved_before_j0 = []
            saved_after_j0 = []
            cmp_regs = None
            sub_pair = None
            esp_d = 0
            ok_hdr = True
            for idx in range(0, t2):
                if idx == j0_idx:
                    continue
                ins = body[idx]
                if _is_nop_pad(ins):
                    continue
                m, ops = ins.mnemonic, ins.operands
                if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EBX, X86_REG_ESI, X86_REG_EDI, X86_REG_EBP):
                    if idx < j0_idx:
                        saved_before_j0.append(ops[0].reg)
                    else:
                        saved_after_j0.append(ops[0].reg)
                    if not has_ebp:
                        esp_d += 4
                    continue
                if has_ebp and m == "sub" and len(ops) == 2 and _is_reg(ops[0], X86_REG_ESP) is not None and _is_imm(ops[1]) is not None:
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESI, X86_REG_EDI):
                    aidx = _arg_slot_index(ops[1], arg_base_reg, arg_base_off + esp_d, 4)
                    if aidx in (0, 1, 2) and aidx not in arg_reg:
                        arg_reg[aidx] = ops[0].reg
                        continue
                if m == "cmp" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    cmp_regs = (ops[0].reg, ops[1].reg)
                    continue
                if m == "sub" and len(ops) == 2 and idx > j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    sub_pair = (ops[0].reg, ops[1].reg)
                    continue
                ok_hdr = False
                break
            pops_mid = [ins.operands[0].reg for ins in body[j2_idx + 1 : t0] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            pops_end = [ins.operands[0].reg for ins in body[t0:] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            if (
                ok_hdr
                and len(pops_mid) == len(body[j2_idx + 1 : t0])
                and len(pops_end) == len(body[t0:])
                and pops_mid == list(reversed(saved_after_j0))
                and pops_end == list(reversed(saved_before_j0))
                and set(arg_reg.keys()) == {0, 1, 2}
                and cmp_regs is not None
                and sub_pair is not None
            ):
                r0, r1, r2 = arg_reg[0], arg_reg[1], arg_reg[2]
                if (
                    len({r0, r1, r2}) == 3
                    and set(cmp_regs) == {r0, r1}
                    and sub_pair == (r0, r2)
                    and t2 == j1_idx - 1
                    and body[t2].mnemonic == "test"
                    and len(body[t2].operands) == 2
                    and _is_reg(body[t2].operands[0], r2) is not None
                    and _is_reg(body[t2].operands[1], r2) is not None
                ):
                    ptr_delta = {r0: 0, r1: 0, r2: 0}
                    res = _parse_loop_word_copies(body[j1_idx + 1 : j2_idx], ptr_delta, sub_pair=(r0, r2))
                    if res is not None and res[1] and ptr_delta[r2] > 0 and ptr_delta[r0] == 0 and ptr_delta[r1] == 0:
                        copies, _ = res
                        stride = ptr_delta[r2]
                        offs = sorted(c[3] for c in copies)
                        if all(c[0] == r0 and c[2] == r2 and c[1] == c[3] and 0 <= c[3] < stride and (c[3] % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                            return {
                                "family": "eastl_uninit_copy_u32_loop",
                                "stride": stride,
                                "word_offsets": offs,
                                "arg_count": max(ret_imm // 4, 3),
                                "stack_cleanup": ret_imm,
                            }

            # Case B2: 4-arg `eastl_uninit_copy_out_u32_loop(out_end, first, last, dst)` (`0x004461a0`, `0x004461f0`, `0x00414b40`, `0x004c80c0`)
            arg_reg4: dict[int, int] = {}
            saved_b: list[int] = []
            saved_a: list[int] = []
            alias_map: dict[int, tuple[int, int]] = {}
            cmp_regs4: tuple[int, int] | None = None
            init_out_store: tuple[int, int] | None = None
            esp_d = 0
            ok_h4 = True
            for idx in range(0, t2):
                if idx == j0_idx:
                    continue
                ins = body[idx]
                if _is_nop_pad(ins):
                    continue
                m, ops = ins.mnemonic, ins.operands
                if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EBX, X86_REG_ESI, X86_REG_EDI, X86_REG_EBP):
                    if idx < j0_idx:
                        saved_b.append(ops[0].reg)
                    else:
                        saved_a.append(ops[0].reg)
                    if not has_ebp:
                        esp_d += 4
                    continue
                if has_ebp and m == "sub" and len(ops) == 2 and _is_reg(ops[0], X86_REG_ESP) is not None and _is_imm(ops[1]) is not None:
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESI, X86_REG_EDI, X86_REG_EBP):
                    aidx = _arg_slot_index(ops[1], arg_base_reg, arg_base_off + esp_d, 4)
                    if aidx in (0, 1, 2, 3) and aidx not in arg_reg4:
                        arg_reg4[aidx] = ops[0].reg
                        continue
                if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[0].size == 4 and ops[0].mem.index == X86_REG_INVALID and ops[0].mem.segment == X86_REG_INVALID and int(ops[0].mem.disp) == 0 and ops[1].type == X86_OP_REG:
                    init_out_store = (ops[0].mem.base, ops[1].reg)
                    continue
                if m == "cmp" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    cmp_regs4 = (ops[0].reg, ops[1].reg)
                    continue
                if m == "lea" and len(ops) == 2 and idx > j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM and ops[1].mem.index == X86_REG_INVALID and ops[1].mem.segment == X86_REG_INVALID:
                    alias_map[ops[0].reg] = (ops[1].mem.base, int(ops[1].mem.disp))
                    continue
                ok_h4 = False
                break

            if (
                ok_h4
                and set(arg_reg4.keys()) == {0, 1, 2, 3}
                and cmp_regs4 is not None
                and init_out_store is not None
            ):
                r_out, r_f, r_l, r_d = arg_reg4[0], arg_reg4[1], arg_reg4[2], arg_reg4[3]
                if (
                    len({r_out, r_f, r_l, r_d}) == 4
                    and set(cmp_regs4) == {r_f, r_l}
                    and init_out_store == (r_out, r_d)
                    and t2 == j1_idx - 1
                    and body[t2].mnemonic == "test"
                    and len(body[t2].operands) == 2
                    and _is_reg(body[t2].operands[0], r_d) is not None
                    and _is_reg(body[t2].operands[1], r_d) is not None
                ):
                    # Check tail between j2 and t0: must contain `mov [r_out], r_d` + pops of saved_a
                    saw_final_out = False
                    pops_m4: list[int] = []
                    ok_tail4 = True
                    for ins in body[j2_idx + 1 : t0]:
                        if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
                            pops_m4.append(ins.operands[0].reg)
                        elif (
                            ins.mnemonic == "mov"
                            and len(ins.operands) == 2
                            and _is_base_disp_mem(ins.operands[0], r_out, 4) == 0
                            and _is_reg(ins.operands[1], r_d) is not None
                        ):
                            saw_final_out = True
                        else:
                            ok_tail4 = False
                            break
                    pops_e4 = [ins.operands[0].reg for ins in body[t0:] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
                    if (
                        ok_tail4
                        and saw_final_out
                        and len(pops_e4) == len(body[t0:])
                        and pops_m4 == list(reversed(saved_a))
                        and pops_e4 == list(reversed(saved_b))
                    ):
                        ptr_delta = {r_f: 0, r_l: 0, r_d: 0}
                        res = _parse_loop_word_copies(body[j1_idx + 1 : j2_idx], ptr_delta, extra_base_off=alias_map)
                        if res is not None and res[1] and ptr_delta[r_f] > 0 and ptr_delta[r_d] == ptr_delta[r_f] and ptr_delta[r_l] == 0:
                            copies, _ = res
                            stride = ptr_delta[r_f]
                            offs = sorted(c[3] for c in copies)
                            if all(c[0] == r_f and c[2] == r_d and c[1] == c[3] and 0 <= c[3] < stride and (c[3] % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                                return {
                                    "family": "eastl_uninit_copy_out_u32_loop",
                                    "stride": stride,
                                    "word_offsets": offs,
                                    "arg_count": max(ret_imm // 4, 4),
                                    "stack_cleanup": ret_imm,
                                }

        # Case B3: 3-arg `eastl_uninit_fill_n_u32_loop(first, n, val_ptr)` (`0x0041a9e0`, `0x00439a50`, `0x004474c0`, `0x00590e00`)
        if (
            j0.mnemonic in ("jbe", "jle", "je", "jz")
            and j1.mnemonic in ("je", "jz")
            and j2.mnemonic in ("ja", "jg", "jne", "jnz")
            and t0 is not None
            and t1 is not None
            and t2 is not None
            and j0_idx < t2 < j1_idx < t1 < j2_idx
            and t0 >= j2_idx + 1
        ):
            arg_reg = {}
            saved_b = []
            saved_a = []
            esp_d = 0
            ok_hf = True
            test_n_reg: int | None = None
            dst_pre_shift = 0
            for idx in range(0, t2):
                if idx == j0_idx:
                    continue
                ins = body[idx]
                if _is_nop_pad(ins):
                    continue
                m, ops = ins.mnemonic, ins.operands
                if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EBX, X86_REG_ESI, X86_REG_EDI, X86_REG_EBP):
                    if idx < j0_idx:
                        saved_b.append(ops[0].reg)
                    else:
                        saved_a.append(ops[0].reg)
                    if not has_ebp:
                        esp_d += 4
                    continue
                if has_ebp and m == "sub" and len(ops) == 2 and _is_reg(ops[0], X86_REG_ESP) is not None and _is_imm(ops[1]) is not None:
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESI, X86_REG_EDI):
                    aidx = _arg_slot_index(ops[1], arg_base_reg, arg_base_off + esp_d, 4)
                    if aidx in (0, 1, 2) and aidx not in arg_reg:
                        arg_reg[aidx] = ops[0].reg
                        continue
                if m == "test" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                    test_n_reg = ops[0].reg
                    continue
                if m == "add" and len(ops) == 2 and idx > j0_idx and 0 in arg_reg and _is_reg(ops[0], arg_reg[0]) is not None:
                    sh = _is_imm(ops[1])
                    if sh is not None and 0 < sh <= 256 and (sh % 4) == 0 and dst_pre_shift == 0:
                        dst_pre_shift = sh
                        continue
                ok_hf = False
                break
            pops_mf = [ins.operands[0].reg for ins in body[j2_idx + 1 : t0] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            pops_ef = [ins.operands[0].reg for ins in body[t0:] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            if (
                ok_hf
                and len(pops_mf) == len(body[j2_idx + 1 : t0])
                and len(pops_ef) == len(body[t0:])
                and pops_mf == list(reversed(saved_a))
                and pops_ef == list(reversed(saved_b))
                and set(arg_reg.keys()) == {0, 1, 2}
                and test_n_reg == arg_reg[1]
            ):
                r_dst, r_n, r_val = arg_reg[0], arg_reg[1], arg_reg[2]
                null_chk_ok = False
                if len({r_dst, r_n, r_val}) == 3:
                    if (
                        dst_pre_shift == 0
                        and t2 == j1_idx - 1
                        and body[t2].mnemonic == "test"
                        and len(body[t2].operands) == 2
                        and _is_reg(body[t2].operands[0], r_dst) is not None
                        and _is_reg(body[t2].operands[1], r_dst) is not None
                    ):
                        null_chk_ok = True
                    elif (
                        dst_pre_shift > 0
                        and t2 == j1_idx - 2
                        and body[t2].mnemonic == "lea"
                        and len(body[t2].operands) == 2
                        and body[t2].operands[0].type == X86_OP_REG
                        and _is_base_disp_mem(body[t2].operands[1], r_dst) == -dst_pre_shift
                        and body[t2 + 1].mnemonic == "test"
                        and len(body[t2 + 1].operands) == 2
                        and _is_reg(body[t2 + 1].operands[0], body[t2].operands[0].reg) is not None
                        and _is_reg(body[t2 + 1].operands[1], body[t2].operands[0].reg) is not None
                    ):
                        null_chk_ok = True
                if null_chk_ok:
                    # Filter out `sub r_n, 1` / `dec r_n` and `test r_n, r_n` from the tail of loop body
                    loop_ins = body[j1_idx + 1 : j2_idx]
                    saw_dec = False
                    saw_test = False
                    copy_ins: list[Any] = []
                    ok_fn = True
                    for ins in loop_ins:
                        if ins.mnemonic == "sub" and len(ins.operands) == 2 and _is_reg(ins.operands[0], r_n) is not None and _is_imm(ins.operands[1]) == 1:
                            saw_dec = True
                        elif ins.mnemonic == "dec" and len(ins.operands) == 1 and _is_reg(ins.operands[0], r_n) is not None:
                            saw_dec = True
                        elif ins.mnemonic == "test" and len(ins.operands) == 2 and _is_reg(ins.operands[0], r_n) is not None and _is_reg(ins.operands[1], r_n) is not None:
                            saw_test = True
                        else:
                            copy_ins.append(ins)
                    if ok_fn and saw_dec and saw_test:
                        ptr_delta = {r_dst: dst_pre_shift, r_val: 0}
                        res = _parse_loop_word_copies(copy_ins, ptr_delta)
                        if res is not None and ptr_delta[r_dst] > dst_pre_shift and ptr_delta[r_val] == 0:
                            copies, _ = res
                            stride = ptr_delta[r_dst] - dst_pre_shift
                            offs = sorted(c[3] for c in copies)
                            if all(c[0] == r_val and c[2] == r_dst and c[1] == c[3] and 0 <= c[3] < stride and (c[3] % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                                return {
                                    "family": "eastl_uninit_fill_n_u32_loop",
                                    "stride": stride,
                                    "word_offsets": offs,
                                    "arg_count": max(ret_imm // 4, 3),
                                    "stack_cleanup": ret_imm,
                                }

        # Case B4: `eastl_remove_copy_u32_loop(first, last, dst, val_ptr)` (`0x00583740`)
        if (
            j0.mnemonic in ("je", "jz")
            and j1.mnemonic in ("je", "jz")
            and j2.mnemonic in ("jne", "jnz")
            and t0 is not None
            and t1 is not None
            and t2 is not None
            and j0_idx < t2 < j1_idx < t1 < j2_idx
            and t0 >= j2_idx + 1
            and len(body) <= 24
        ):
            # Look for: mov r_tmp, [r_f] ; cmp r_tmp, [r_val] ; je skip ; mov [r_d], r_tmp ; add r_d, 4 ; skip: add r_f, 4 ; cmp r_f, r_l ; jne loop
            arg_reg4 = {}
            saved_b = []
            saved_a = []
            cmp_regs4 = None
            esp_d = 0
            ok_hr = True
            for idx in range(0, t2):
                if idx == j0_idx:
                    continue
                ins = body[idx]
                if _is_nop_pad(ins):
                    continue
                m, ops = ins.mnemonic, ins.operands
                if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EBX, X86_REG_ESI, X86_REG_EDI):
                    if idx < j0_idx:
                        saved_b.append(ops[0].reg)
                    else:
                        saved_a.append(ops[0].reg)
                    esp_d += 4
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESI, X86_REG_EDI):
                    aidx = _arg_slot_index(ops[1], X86_REG_ESP, 4 + esp_d, 4)
                    if aidx in (0, 1, 2, 3) and aidx not in arg_reg4:
                        arg_reg4[aidx] = ops[0].reg
                        continue
                if m == "cmp" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                    cmp_regs4 = (ops[0].reg, ops[1].reg)
                    continue
                ok_hr = False
                break
            pops_mr = [ins.operands[0].reg for ins in body[j2_idx + 1 : t0] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            pops_er = [ins.operands[0].reg for ins in body[t0:] if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG]
            if (
                ok_hr
                and len(pops_mr) == len(body[j2_idx + 1 : t0])
                and len(pops_er) == len(body[t0:])
                and pops_mr == list(reversed(saved_a))
                and pops_er == list(reversed(saved_b))
                and set(arg_reg4.keys()) == {0, 1, 2, 3}
                and cmp_regs4 is not None
            ):
                r_f, r_l, r_d, r_v = arg_reg4[0], arg_reg4[1], arg_reg4[2], arg_reg4[3]
                if len({r_f, r_l, r_d, r_v}) == 4 and set(cmp_regs4) == {r_f, r_l} and r_d == X86_REG_EAX:
                    # Check exact body: [t2..j1] = mov r_tmp,[r_f]; cmp r_tmp,[r_v] ; [j1+1..t1] = mov [r_d],r_tmp; add r_d,4 ; [t1..j2] = add r_f,4; cmp r_f,r_l
                    b1 = body[t2:j1_idx]
                    b2 = body[j1_idx + 1 : t1]
                    b3 = body[t1:j2_idx]
                    if (
                        len(b1) == 2
                        and len(b2) == 2
                        and len(b3) == 2
                        and b1[0].mnemonic == "mov"
                        and b1[1].mnemonic == "cmp"
                        and b2[0].mnemonic == "mov"
                        and b2[1].mnemonic == "add"
                        and b3[0].mnemonic == "add"
                        and b3[1].mnemonic == "cmp"
                        and b1[0].operands[0].type == X86_OP_REG
                        and _is_base_disp_mem(b1[0].operands[1], r_f, 4) == 0
                        and _is_reg(b1[1].operands[0], b1[0].operands[0].reg) is not None
                        and _is_base_disp_mem(b1[1].operands[1], r_v, 4) == 0
                        and _is_base_disp_mem(b2[0].operands[0], r_d, 4) == 0
                        and _is_reg(b2[0].operands[1], b1[0].operands[0].reg) is not None
                        and _is_reg(b2[1].operands[0], r_d) is not None
                        and _is_imm(b2[1].operands[1]) == 4
                        and _is_reg(b3[0].operands[0], r_f) is not None
                        and _is_imm(b3[0].operands[1]) == 4
                        and b3[1].operands[0].type == X86_OP_REG
                        and b3[1].operands[1].type == X86_OP_REG
                        and set((b3[1].operands[0].reg, b3[1].operands[1].reg)) == {r_f, r_l}
                    ):
                        return {
                            "family": "eastl_remove_copy_u32_loop",
                            "arg_count": max(ret_imm // 4, 4),
                            "stack_cleanup": ret_imm,
                        }

    # --- Family C: `eastl_bsearch_u32_loop` (`0x0044c2d0`: upper_bound / lower_bound on u32 array) ---
    if len(j_indices) == 4 and not has_ebp and len(body) <= 28:
        j0_idx, j1_idx, j2_idx, j3_idx = j_indices
        j0, j1, j2, j3 = body[j0_idx], body[j1_idx], body[j2_idx], body[j3_idx]
        t0, t1, t2, t3 = _tgt_idx(j0), _tgt_idx(j1), _tgt_idx(j2), _tgt_idx(j3)
        if (
            j0.mnemonic == "jle"
            and j1.mnemonic in ("jb", "jbe", "jl", "jle", "ja", "jae", "jg", "jge")
            and j2.mnemonic == "jmp"
            and j3.mnemonic == "jg"
            and t0 == len(body)
            and t3 is not None
            and t1 is not None
            and t2 is not None
            and j0_idx < t3 < j1_idx < j2_idx < t1 < t2 < j3_idx
        ):
            # Verify `mov edx,[esp+8]; mov eax,[esp+4]; sub edx,eax; sar edx,2|3; test edx,edx; jle end`
            sar_shift = _is_imm(body[3].operands[1]) if j0_idx == 5 and body[3].mnemonic == "sar" and len(body[3].operands) == 2 else None
            if (
                j0_idx == 5
                and sar_shift in (2, 3)
                and body[0].mnemonic == "mov"
                and body[1].mnemonic == "mov"
                and body[2].mnemonic == "sub"
                and body[3].mnemonic == "sar"
                and body[4].mnemonic == "test"
                and _is_reg(body[0].operands[0], X86_REG_EDX) is not None
                and _arg_slot_index(body[0].operands[1], X86_REG_ESP, 4, 4) == 1
                and _is_reg(body[1].operands[0], X86_REG_EAX) is not None
                and _arg_slot_index(body[1].operands[1], X86_REG_ESP, 4, 4) == 0
                and _is_reg(body[2].operands[0], X86_REG_EDX) is not None
                and _is_reg(body[2].operands[1], X86_REG_EAX) is not None
                and _is_reg(body[3].operands[0], X86_REG_EDX) is not None
                and _is_reg(body[4].operands[0], X86_REG_EDX) is not None
                and _is_reg(body[4].operands[1], X86_REG_EDX) is not None
            ):
                bsearch_stride = 1 << sar_shift
                # Check the cmp instruction right before j1: `cmp esi, [eax + ecx*stride]` or `cmp [eax + ecx*stride], esi`
                cmp_ins = body[j1_idx - 1]
                if cmp_ins.mnemonic == "cmp" and len(cmp_ins.operands) == 2:
                    op0, op1 = cmp_ins.operands
                    val_on_left = (
                        op0.type == X86_OP_REG
                        and op0.reg == X86_REG_ESI
                        and op1.type == X86_OP_MEM
                        and op1.size == 4
                        and op1.mem.base == X86_REG_EAX
                        and op1.mem.index == X86_REG_ECX
                        and op1.mem.scale == bsearch_stride
                        and int(op1.mem.disp) == 0
                    )
                    val_on_right = (
                        op1.type == X86_OP_REG
                        and op1.reg == X86_REG_ESI
                        and op0.type == X86_OP_MEM
                        and op0.size == 4
                        and op0.mem.base == X86_REG_EAX
                        and op0.mem.index == X86_REG_ECX
                        and op0.mem.scale == bsearch_stride
                        and int(op0.mem.disp) == 0
                    )
                    if (val_on_left or val_on_right) and t1 == j2_idx + 1 and t2 == t1 + 1 and body[t1].mnemonic == "mov" and _is_reg(body[t1].operands[0], X86_REG_EDX) is not None and _is_reg(body[t1].operands[1], X86_REG_ECX) is not None:
                        # Check header loads arg2 into ecx, mov esi, [ecx]
                        hdr2 = [ins for ins in body[j0_idx + 1 : t3] if not _is_nop_pad(ins)]
                        if (
                            len(hdr2) == 4
                            and hdr2[0].mnemonic == "mov"
                            and _is_reg(hdr2[0].operands[0], X86_REG_ECX) is not None
                            and _arg_slot_index(hdr2[0].operands[1], X86_REG_ESP, 4, 4) == 2
                            and hdr2[1].mnemonic == "push"
                            and _is_reg(hdr2[1].operands[0], X86_REG_ESI) is not None
                            and hdr2[2].mnemonic == "mov"
                            and _is_reg(hdr2[2].operands[0], X86_REG_ESI) is not None
                            and _is_base_disp_mem(hdr2[2].operands[1], X86_REG_ECX, 4) == 0
                            and hdr2[3].mnemonic == "push"
                            and _is_reg(hdr2[3].operands[0], X86_REG_EDI) is not None
                        ):
                            return {
                                "family": "eastl_bsearch_u32_loop",
                                "jcc": j1.mnemonic,
                                "val_on_left": val_on_left,
                                "stride": bsearch_stride,
                                "arg_count": max(ret_imm // 4, 3),
                                "stack_cleanup": ret_imm,
                            }

    # --- Family D: `eastl_vector_erase_u32_loop(this, first, last)` (`0x0041bd00`, `0x00468e00`) ---
    if len(j_indices) == 2 and not has_ebp and ret_imm == 8:
        j0_idx, j1_idx = j_indices
        j0, j1 = body[j0_idx], body[j1_idx]
        t0, t1 = _tgt_idx(j0), _tgt_idx(j1)
        if (
            j0.mnemonic in ("je", "jz")
            and j1.mnemonic in ("jne", "jnz")
            and t0 is not None
            and t1 is not None
            and j0_idx < t1 < j1_idx < t0 < len(body)
        ):
            # Look for `add dword ptr [this_reg + end_off], r_delta` in the tail [t0..end]
            end_off: int | None = None
            r_this_tail: int | None = None
            r_delta_tail: int | None = None
            for ins in body[t0:]:
                if (
                    ins.mnemonic == "add"
                    and len(ins.operands) == 2
                    and ins.operands[0].type == X86_OP_MEM
                    and ins.operands[0].size == 4
                    and ins.operands[0].mem.index == X86_REG_INVALID
                    and ins.operands[0].mem.segment == X86_REG_INVALID
                    and ins.operands[1].type == X86_OP_REG
                ):
                    d_end = int(ins.operands[0].mem.disp)
                    if 0 <= d_end <= 16 and (d_end % 4) == 0:
                        end_off = d_end
                        r_this_tail = ins.operands[0].mem.base
                        r_delta_tail = ins.operands[1].reg
                        break
            if end_off is not None and r_this_tail == X86_REG_ECX and r_delta_tail is not None:
                # Parse header [0..t1) for mEnd = [ecx + end_off], arg0 (first), arg1 (last), and loop cursor copies
                esp_d = 0
                r_first: int | None = None
                r_last: int | None = None
                r_end: int | None = None
                r_dst_cur: int | None = None
                r_src_cur: int | None = None
                cmp_end: tuple[int, int] | None = None
                ok_ve = True
                for idx in range(0, t1):
                    if idx == j0_idx:
                        continue
                    ins = body[idx]
                    if _is_nop_pad(ins):
                        continue
                    m, ops = ins.mnemonic, ins.operands
                    if m == "push" and len(ops) == 1 and ops[0].type == X86_OP_REG:
                        esp_d += 4
                        continue
                    if m == "mov" and len(ops) == 2:
                        op0, op1 = ops
                        # Spill of ecx to local stack slot (`mov [esp + k], ecx`)
                        if op0.type == X86_OP_MEM and op0.mem.base == X86_REG_ESP and _is_reg(op1, X86_REG_ECX) is not None:
                            continue
                        if op0.type == X86_OP_REG:
                            if _is_base_disp_mem(op1, X86_REG_ECX, 4) == end_off and r_end is None:
                                r_end = op0.reg
                                continue
                            aidx = _arg_slot_index(op1, X86_REG_ESP, 4 + esp_d, 4)
                            if aidx == 0 and r_first is None:
                                r_first = op0.reg
                                r_dst_cur = op0.reg
                                continue
                            if aidx == 1 and r_last is None:
                                r_last = op0.reg
                                r_src_cur = op0.reg
                                continue
                            if op1.type == X86_OP_REG:
                                if op1.reg == r_first:
                                    r_dst_cur = op0.reg
                                    continue
                                if op1.reg == r_last:
                                    r_src_cur = op0.reg
                                    continue
                    if m == "cmp" and len(ops) == 2 and idx < j0_idx and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
                        cmp_end = (ops[0].reg, ops[1].reg)
                        continue
                    ok_ve = False
                    break
                if (
                    ok_ve
                    and r_first is not None
                    and r_last is not None
                    and r_end is not None
                    and r_dst_cur is not None
                    and r_src_cur is not None
                    and cmp_end is not None
                    and set(cmp_end) == {r_last, r_end}
                    and r_dst_cur != r_src_cur
                ):
                    # Verify tail computes `r_delta_tail = -((r_last - r_first))` (power-of-2 sar/shl OR magic imul division) and returns `r_first` in eax
                    tail_ins = body[t0:]
                    has_sub_last_first = any(
                        ins.mnemonic == "sub"
                        and len(ins.operands) == 2
                        and _is_reg(ins.operands[0], r_last) is not None
                        and _is_reg(ins.operands[1], r_first) is not None
                        for ins in tail_ins
                    )
                    has_neg_or_imul = any(
                        (ins.mnemonic == "neg" and len(ins.operands) == 1)
                        or (ins.mnemonic == "imul" and len(ins.operands) == 1 and _is_reg(ins.operands[0], r_last) is not None)
                        for ins in tail_ins
                    )
                    ret_first_ok = r_first == X86_REG_EAX or any(
                        ins.mnemonic == "mov"
                        and len(ins.operands) == 2
                        and _is_reg(ins.operands[0], X86_REG_EAX) is not None
                        and _is_reg(ins.operands[1], r_first) is not None
                        for ins in tail_ins
                    )
                    if has_sub_last_first and has_neg_or_imul and ret_first_ok:
                        ptr_delta = {r_src_cur: 0, r_dst_cur: 0, r_end: 0}
                        res = _parse_loop_word_copies(body[t1:j1_idx], ptr_delta)
                        if res is not None and res[1] and ptr_delta[r_src_cur] > 0 and ptr_delta[r_dst_cur] == ptr_delta[r_src_cur] and ptr_delta[r_end] == 0:
                            copies, _ = res
                            stride = ptr_delta[r_src_cur]
                            offs = sorted(c[3] for c in copies)
                            if all(c[0] == r_src_cur and c[2] == r_dst_cur and c[1] == c[3] and 0 <= c[3] < stride and (c[3] % 4) == 0 for c in copies) and len(set(offs)) == len(offs):
                                return {
                                    "family": "eastl_vector_erase_u32_loop",
                                    "end_offset": end_off,
                                    "stride": stride,
                                    "word_offsets": offs,
                                    "arg_count": 2,
                                    "stack_cleanup": 8,
                                }

    return None


def _match_eastl_rbtree_find(insns: list[Any]) -> dict[str, Any] | None:
    """Match MSVC 8.0 `eastl::rbtree<u32>::find(out_iter, key_ptr)` (`0x004149c0`)."""
    body = [ins for ins in insns if not _is_nop_pad(ins)]
    if len(body) != 31:
        return None
    if any(i.mnemonic in ("call", "loop", "int3") for i in body):
        return None
    if _ret_imm(body[26]) != 8 or _ret_imm(body[30]) != 8:
        return None
    # Check exact structure of 0x004149c0
    if not (
        body[0].mnemonic == "mov"
        and _is_reg(body[0].operands[0], X86_REG_EAX) is not None
        and _is_base_disp_mem(body[0].operands[1], X86_REG_ECX, 4) == 0xC
        and body[1].mnemonic == "test"
        and _is_reg(body[1].operands[0], X86_REG_EAX) is not None
        and _is_reg(body[1].operands[1], X86_REG_EAX) is not None
        and body[2].mnemonic == "lea"
        and _is_reg(body[2].operands[0], X86_REG_EDX) is not None
        and _is_base_disp_mem(body[2].operands[1], X86_REG_ECX) == 4
        and body[3].mnemonic == "push"
        and _is_reg(body[3].operands[0], X86_REG_EDI) is not None
        and body[4].mnemonic == "mov"
        and _is_reg(body[4].operands[0], X86_REG_EDI) is not None
        and _arg_slot_index(body[4].operands[1], X86_REG_ESP, 8, 4) == 1
        and body[5].mnemonic == "mov"
        and _is_reg(body[5].operands[0], X86_REG_ECX) is not None
        and _is_reg(body[5].operands[1], X86_REG_EDX) is not None
        and body[6].mnemonic in ("je", "jz")
        and body[6].operands[0].type == X86_OP_IMM
        and (body[6].operands[0].imm & 0xFFFFFFFF) == body[18].address
        and body[7].mnemonic == "push"
        and _is_reg(body[7].operands[0], X86_REG_ESI) is not None
        and body[8].mnemonic == "mov"
        and _is_reg(body[8].operands[0], X86_REG_ESI) is not None
        and _is_base_disp_mem(body[8].operands[1], X86_REG_EDI, 4) == 0
        and body[9].mnemonic == "cmp"
        and len(body[9].operands) == 2
        and body[10].mnemonic in ("jb", "jl", "ja", "jg")
        and body[10].operands[0].type == X86_OP_IMM
        and (body[10].operands[0].imm & 0xFFFFFFFF) == body[14].address
        and body[11].mnemonic == "mov"
        and _is_reg(body[11].operands[0], X86_REG_ECX) is not None
        and _is_reg(body[11].operands[1], X86_REG_EAX) is not None
        and body[12].mnemonic == "mov"
        and _is_reg(body[12].operands[0], X86_REG_EAX) is not None
        and _is_base_disp_mem(body[12].operands[1], X86_REG_EAX, 4) == 4
        and body[13].mnemonic == "jmp"
        and body[13].operands[0].type == X86_OP_IMM
        and (body[13].operands[0].imm & 0xFFFFFFFF) == body[15].address
        and body[14].mnemonic == "mov"
        and _is_reg(body[14].operands[0], X86_REG_EAX) is not None
        and _is_base_disp_mem(body[14].operands[1], X86_REG_EAX, 4) == 0
        and body[15].mnemonic == "test"
        and _is_reg(body[15].operands[0], X86_REG_EAX) is not None
        and _is_reg(body[15].operands[1], X86_REG_EAX) is not None
        and body[16].mnemonic in ("jne", "jnz")
        and body[16].operands[0].type == X86_OP_IMM
        and (body[16].operands[0].imm & 0xFFFFFFFF) == body[9].address
        and body[17].mnemonic == "pop"
        and _is_reg(body[17].operands[0], X86_REG_ESI) is not None
        and body[18].mnemonic == "cmp"
        and _is_reg(body[18].operands[0], X86_REG_ECX) is not None
        and _is_reg(body[18].operands[1], X86_REG_EDX) is not None
        and body[19].mnemonic in ("je", "jz")
        and body[19].operands[0].type == X86_OP_IMM
        and (body[19].operands[0].imm & 0xFFFFFFFF) == body[27].address
        and body[20].mnemonic == "mov"
        and _is_reg(body[20].operands[0], X86_REG_EAX) is not None
        and _is_base_disp_mem(body[20].operands[1], X86_REG_EDI, 4) == 0
        and body[21].mnemonic == "cmp"
        and len(body[21].operands) == 2
        and body[22].mnemonic == body[10].mnemonic
        and body[22].operands[0].type == X86_OP_IMM
        and (body[22].operands[0].imm & 0xFFFFFFFF) == body[27].address
        and body[23].mnemonic == "mov"
        and _is_reg(body[23].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(body[23].operands[1], X86_REG_ESP, 8, 4) == 0
        and body[24].mnemonic == "mov"
        and _is_base_disp_mem(body[24].operands[0], X86_REG_EAX, 4) == 0
        and _is_reg(body[24].operands[1], X86_REG_ECX) is not None
        and body[25].mnemonic == "pop"
        and _is_reg(body[25].operands[0], X86_REG_EDI) is not None
        and body[27].mnemonic == "mov"
        and _is_reg(body[27].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(body[27].operands[1], X86_REG_ESP, 8, 4) == 0
        and body[28].mnemonic == "mov"
        and _is_base_disp_mem(body[28].operands[0], X86_REG_EAX, 4) == 0
        and _is_reg(body[28].operands[1], X86_REG_EDX) is not None
        and body[29].mnemonic == "pop"
        and _is_reg(body[29].operands[0], X86_REG_EDI) is not None
    ):
        return None
    # Verify key offset in body[9] (`cmp [eax+key_off], esi`) and body[21] (`cmp eax, [ecx+key_off]`)
    key_off1 = _is_base_disp_mem(body[9].operands[0], X86_REG_EAX, 4)
    key_off2 = _is_base_disp_mem(body[21].operands[1], X86_REG_ECX, 4)
    if (
        key_off1 is None
        or key_off2 is None
        or key_off1 != key_off2
        or _is_reg(body[9].operands[1], X86_REG_ESI) is None
        or _is_reg(body[21].operands[0], X86_REG_EAX) is None
        or not (8 <= key_off1 <= 256 and (key_off1 % 4) == 0)
    ):
        return None
    return {
        "family": "eastl_rbtree_find_u32",
        "key_offset": key_off1,
        "jcc": body[10].mnemonic,
        "arg_count": 2,
        "stack_cleanup": 8,
    }


def _match_eastl_hashtable_find(insns: list[Any]) -> dict[str, Any] | None:
    """Match MSVC 8.0 `eastl::hashtable<u32>::find(out_iter, key_ptr)` (`0x0041b340`)."""
    body = [ins for ins in insns if not _is_nop_pad(ins)]
    if len(body) != 36:
        return None
    if any(i.mnemonic in ("call", "loop", "int3") for i in body):
        return None
    if _ret_imm(body[32]) != 8:
        return None
    if not (
        body[0].mnemonic == "mov"
        and _is_reg(body[0].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(body[0].operands[1], X86_REG_ESP, 4, 4) == 1
        and body[1].mnemonic == "sub"
        and _is_reg(body[1].operands[0], X86_REG_ESP) is not None
        and _is_imm(body[1].operands[1]) == 8
        and body[2].mnemonic == "push"
        and _is_reg(body[2].operands[0], X86_REG_ESI) is not None
        and body[3].mnemonic == "mov"
        and _is_reg(body[3].operands[0], X86_REG_ESI) is not None
        and _is_base_disp_mem(body[3].operands[1], X86_REG_EAX, 4) == 0
        and body[4].mnemonic == "xor"
        and _is_reg(body[4].operands[0], X86_REG_EDX) is not None
        and _is_reg(body[4].operands[1], X86_REG_EDX) is not None
        and body[5].mnemonic == "push"
        and _is_reg(body[5].operands[0], X86_REG_EDI) is not None
        and body[6].mnemonic == "mov"
        and _is_reg(body[6].operands[0], X86_REG_EDI) is not None
        and _is_base_disp_mem(body[6].operands[1], X86_REG_ECX, 4) == 8
        and body[7].mnemonic == "mov"
        and _is_reg(body[7].operands[0], X86_REG_EAX) is not None
        and _is_reg(body[7].operands[1], X86_REG_ESI) is not None
        and body[8].mnemonic == "div"
        and len(body[8].operands) == 1
        and _is_reg(body[8].operands[0], X86_REG_EDI) is not None
        and body[9].mnemonic == "mov"
        and _is_reg(body[9].operands[0], X86_REG_ECX) is not None
        and _is_base_disp_mem(body[9].operands[1], X86_REG_ECX, 4) == 4
        and body[10].mnemonic == "mov"
        and _is_reg(body[10].operands[0], X86_REG_EAX) is not None
        and body[10].operands[1].type == X86_OP_MEM
        and body[10].operands[1].size == 4
        and body[10].operands[1].mem.base == X86_REG_ECX
        and body[10].operands[1].mem.index == X86_REG_EDX
        and body[10].operands[1].mem.scale == 4
        and int(body[10].operands[1].mem.disp) == 0
        and body[11].mnemonic == "test"
        and _is_reg(body[11].operands[0], X86_REG_EAX) is not None
        and _is_reg(body[11].operands[1], X86_REG_EAX) is not None
        and body[12].mnemonic == "lea"
        and _is_reg(body[12].operands[0], X86_REG_EDX) is not None
        and body[13].mnemonic in ("je", "jz")
        and (body[13].operands[0].imm & 0xFFFFFFFF) == body[19].address
        and body[14].mnemonic == "cmp"
        and _is_reg(body[14].operands[0], X86_REG_ESI) is not None
        and _is_base_disp_mem(body[14].operands[1], X86_REG_EAX, 4) == 0
        and body[15].mnemonic in ("je", "jz")
        and (body[15].operands[0].imm & 0xFFFFFFFF) == body[33].address
        and body[16].mnemonic == "mov"
        and _is_reg(body[16].operands[0], X86_REG_EAX) is not None
        and body[17].mnemonic == "test"
        and _is_reg(body[17].operands[0], X86_REG_EAX) is not None
        and _is_reg(body[17].operands[1], X86_REG_EAX) is not None
        and body[18].mnemonic in ("jne", "jnz")
        and (body[18].operands[0].imm & 0xFFFFFFFF) == body[14].address
        and body[19].mnemonic == "lea"
        and _is_reg(body[19].operands[0], X86_REG_EAX) is not None
        and body[23].mnemonic == "mov"
        and _is_reg(body[23].operands[0], X86_REG_EAX) is not None
        and _arg_slot_index(body[23].operands[1], X86_REG_ESP, 20, 4) == 0
        and body[28].mnemonic == "mov"
        and _is_base_disp_mem(body[28].operands[0], X86_REG_EAX, 4) == 0
        and body[29].mnemonic == "mov"
        and _is_base_disp_mem(body[29].operands[0], X86_REG_EAX, 4) == 4
        and body[35].mnemonic == "jmp"
        and (body[35].operands[0].imm & 0xFFFFFFFF) == body[23].address
    ):
        return None
    next_off = _is_base_disp_mem(body[16].operands[1], X86_REG_EAX, 4)
    if next_off is None or not (4 <= next_off <= 128 and (next_off % 4) == 0):
        return None
    return {
        "family": "eastl_hashtable_find_u32",
        "next_offset": next_off,
        "arg_count": 2,
        "stack_cleanup": 8,
    }


def _match_mutate_ssa(
    body: list[Any],
    *,
    target_mode: str,
    arg_base_reg: int,
    arg_base_off: int,
    ret_imm: int,
    has_ebp_frame: bool,
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...],
) -> dict[str, Any] | None:
    """Symbolically lift a straight-line integer/float32 SSA mutator storing to `[ecx+d]` or `[arg0+d]`."""
    if not (2 <= len(body) <= 48):
        return None
    if target_mode == "this":
        target_tag = "this_ptr"
        target_arg_idx: int | None = None
    elif target_mode == "arg0":
        target_tag = "arg0_ptr"
        target_arg_idx = 0
    else:
        return None

    regs: dict[str, Any] = {
        "eax": None,
        "ecx": ("this_ptr", 0),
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
    esp_delta = 0
    ops_out: list[dict[str, Any]] = []
    stores_out: list[dict[str, Any]] = []
    next_tmp = 0
    max_arg_idx = -1
    ptr_args: set[int] = set()
    scalar_args: set[int] = set()
    rdata_vas: set[int] = set()
    reads_this = False
    max_this_off = 0
    max_target_off = 0
    max_ptr_arg_off = 0
    has_float_ops = False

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
        nonlocal max_arg_idx, max_this_off, max_target_off, max_ptr_arg_off, reads_this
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
                if target_arg_idx is not None and aidx == target_arg_idx:
                    return (target_tag, 0) if sz == 4 else None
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
                    return ("const", rv & 0xFFFFFFFF)
                return None
            if op.mem.index == X86_REG_INVALID and op.mem.segment == X86_REG_INVALID and op.mem.base in REG32_GROUP:
                bv = regs[REG32_GROUP[op.mem.base]]
                disp = int(op.mem.disp)
                if bv is not None and bv[0] == target_tag:
                    off = bv[1] + disp
                    if 0 <= off <= MAX_FIELD_OFFSET and (off % sz) == 0:
                        max_target_off = max(max_target_off, off + sz)
                        t = _new_tmp()
                        ops_out.append({"dst": t, "op": "load_target", "offset": off, "size": sz, "signed": signed})
                        return ("var", t)
                if bv is not None and bv[0] == "this_ptr" and target_tag != "this_ptr":
                    off = bv[1] + disp
                    if 0 <= off <= MAX_FIELD_OFFSET and (off % sz) == 0:
                        reads_this = True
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

    def _target_mem_off(op: Any) -> tuple[int, int] | None:
        if (
            op.type == X86_OP_MEM
            and op.mem.index == X86_REG_INVALID
            and op.mem.segment == X86_REG_INVALID
            and op.mem.base in REG32_GROUP
        ):
            bv = regs[REG32_GROUP[op.mem.base]]
            if bv is not None and bv[0] == target_tag:
                off = bv[1] + int(op.mem.disp)
                sz = op.size
                if 0 <= off <= MAX_FIELD_OFFSET and sz in (1, 2, 4) and (off % sz) == 0:
                    return (off, sz)
        return None

    def _emit_ssa_store(off: int, sz: int, var_name: str) -> None:
        nonlocal max_target_off
        max_target_off = max(max_target_off, off + sz)
        ops_out.append({"op": "store_target", "offset": off, "size": sz, "val": var_name})
        stores_out.append({"offset": off, "size": sz})

    for ins in body:
        m = ins.mnemonic
        ops = ins.operands
        if _is_nop_pad(ins):
            continue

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

        # x87 stack ops
        if m == "fldz" and len(ops) == 0:
            fpu_stack.append(("const", 0))
            has_float_ops = True
            continue
        if m == "fld1" and len(ops) == 0:
            fpu_stack.append(("const", 0x3F800000))
            has_float_ops = True
            continue
        if m == "fld" and len(ops) == 1:
            if ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_ST0, X86_REG_ST1, X86_REG_ST2, X86_REG_ST3):
                idx_st = {X86_REG_ST0: 0, X86_REG_ST1: 1, X86_REG_ST2: 2, X86_REG_ST3: 3}[ops[0].reg]
                if idx_st >= len(fpu_stack):
                    return None
                fpu_stack.append(fpu_stack[-1 - idx_st])
                has_float_ops = True
                continue
            val = _read_op(ops[0], 4)
            if val is None or val[0] in ("this_ptr", "arg0_ptr"):
                return None
            fpu_stack.append(val)
            has_float_ops = True
            continue
        if m == "fchs" and len(ops) == 0 and fpu_stack:
            av = _as_u32_var(fpu_stack[-1])
            if av is None:
                return None
            t = _new_tmp()
            ops_out.append({"dst": t, "op": "f32_neg", "a": av})
            fpu_stack[-1] = ("var", t)
            has_float_ops = True
            continue
        if m == "fabs" and len(ops) == 0 and fpu_stack:
            av = _as_u32_var(fpu_stack[-1])
            if av is None:
                return None
            t = _new_tmp()
            ops_out.append({"dst": t, "op": "f32_abs", "a": av})
            fpu_stack[-1] = ("var", t)
            has_float_ops = True
            continue
        if m == "fxch" and len(fpu_stack) >= 2:
            if len(ops) == 0 or (len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ST1):
                fpu_stack[-1], fpu_stack[-2] = fpu_stack[-2], fpu_stack[-1]
                continue
            return None
        if m in ("fadd", "fsub", "fsubr", "fmul") and len(ops) == 1 and fpu_stack:
            v1 = _as_u32_var(_read_op(ops[0], 4))
            v0 = _as_u32_var(fpu_stack[-1])
            if v0 is None or v1 is None:
                return None
            t = _new_tmp()
            if m == "fsubr":
                ops_out.append({"dst": t, "op": "f32_sub", "a": v1, "b": v0})
            else:
                ops_out.append({"dst": t, "op": f"f32_{m[1:]}", "a": v0, "b": v1})
            fpu_stack[-1] = ("var", t)
            has_float_ops = True
            continue
        if m in ("faddp", "fsubp", "fsubrp", "fmulp") and len(fpu_stack) >= 2:
            ok_st1 = len(ops) == 0 or (len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ST1) or (len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ST1 and ops[1].type == X86_OP_REG and ops[1].reg == X86_REG_ST0)
            if not ok_st1:
                return None
            st0 = _as_u32_var(fpu_stack.pop())
            st1 = _as_u32_var(fpu_stack[-1])
            if st0 is None or st1 is None:
                return None
            t = _new_tmp()
            if m == "faddp":
                ops_out.append({"dst": t, "op": "f32_add", "a": st1, "b": st0})
            elif m == "fmulp":
                ops_out.append({"dst": t, "op": "f32_mul", "a": st1, "b": st0})
            elif m == "fsubp":
                ops_out.append({"dst": t, "op": "f32_sub", "a": st1, "b": st0})
            else:
                ops_out.append({"dst": t, "op": "f32_sub", "a": st0, "b": st1})
            fpu_stack[-1] = ("var", t)
            has_float_ops = True
            continue
        if m == "fstp" and len(ops) == 1 and fpu_stack:
            val = fpu_stack.pop()
            if ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ST0:
                continue
            tm = _target_mem_off(ops[0])
            if tm is not None and tm[1] == 4:
                uv = _as_u32_var(val)
                if uv is not None:
                    _emit_ssa_store(tm[0], 4, uv)
                    continue
            return None

        if m in ("neg", "not") and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in REG32_GROUP and REG_SIZE[ops[0].reg] == 4 and _can_write_gpr(ops[0].reg):
            g = REG32_GROUP[ops[0].reg]
            av = _as_u32_var(regs[g])
            if av is None:
                return None
            t = _new_tmp()
            ops_out.append({"dst": t, "op": m, "a": av})
            regs[g] = ("var", t)
            continue

        if len(ops) != 2:
            return None
        op0, op1 = ops

        # SSE scalar float32 ops
        if m == "xorps" and op0.type == X86_OP_REG and op1.type == X86_OP_REG and op0.reg in XMM_REG_NAMES and op0.reg == op1.reg:
            regs[XMM_REG_NAMES[op0.reg]] = ("const", 0)
            has_float_ops = True
            continue
        if m == "movss":
            if op0.type == X86_OP_REG and op0.reg in XMM_REG_NAMES:
                xm = XMM_REG_NAMES[op0.reg]
                if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                    sv = regs[XMM_REG_NAMES[op1.reg]]
                    if sv is None:
                        return None
                    regs[xm] = sv
                    continue
                val = _read_op(op1, 4)
                if val is not None and val[0] not in ("this_ptr", "arg0_ptr"):
                    regs[xm] = val
                    has_float_ops = True
                    continue
                return None
            if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                sv = _as_u32_var(regs[XMM_REG_NAMES[op1.reg]])
                tm = _target_mem_off(op0)
                if sv is not None and tm is not None and tm[1] == 4:
                    _emit_ssa_store(tm[0], 4, sv)
                    has_float_ops = True
                    continue
            return None
        if m in ("addss", "subss", "mulss"):
            if op0.type == X86_OP_REG and op0.reg in XMM_REG_NAMES:
                xm = XMM_REG_NAMES[op0.reg]
                v0 = _as_u32_var(regs[xm])
                if op1.type == X86_OP_REG and op1.reg in XMM_REG_NAMES:
                    v1 = _as_u32_var(regs[XMM_REG_NAMES[op1.reg]])
                else:
                    v1 = _as_u32_var(_read_op(op1, 4))
                if v0 is not None and v1 is not None:
                    t = _new_tmp()
                    ops_out.append({"dst": t, "op": f"f32_{m[:-2]}", "a": v0, "b": v1})
                    regs[xm] = ("var", t)
                    has_float_ops = True
                    continue
            return None

        if m == "mov":
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and _can_write_gpr(op0.reg):
                g0 = REG32_GROUP[op0.reg]
                sz0 = REG_SIZE[op0.reg]
                val = _read_op(op1, sz0)
                if val is None:
                    return None
                regs[g0] = val
                continue
            tm = _target_mem_off(op0)
            if tm is not None:
                off, sz = tm
                val = _read_op(op1, sz)
                uv = _as_u32_var(val)
                if uv is not None:
                    _emit_ssa_store(off, sz, uv)
                    continue
            return None

        if m in ("movzx", "movsx"):
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and REG_SIZE[op0.reg] == 4 and _can_write_gpr(op0.reg) and op1.size in (1, 2):
                val = _read_op(op1, op1.size, signed=(m == "movsx"))
                if val is not None:
                    regs[REG32_GROUP[op0.reg]] = val
                    continue
            return None

        if m in ("xor", "and", "or", "add", "sub", "shl", "shr", "sar", "imul"):
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP and REG_SIZE[op0.reg] == 4 and _can_write_gpr(op0.reg):
                g0 = REG32_GROUP[op0.reg]
                if m == "xor" and op1.type == X86_OP_REG and op1.reg == op0.reg:
                    regs[g0] = ("const", 0)
                    continue
                v0 = _as_u32_var(regs[g0])
                v1_raw = _read_op(op1, 1 if m in ("shl", "shr", "sar") and op1.type == X86_OP_REG else 4)
                if m in ("shl", "shr", "sar") and op1.type == X86_OP_IMM:
                    v1_raw = ("const", op1.imm & 0x1F)
                v1 = _as_u32_var(v1_raw)
                if v0 is not None and v1 is not None:
                    t = _new_tmp()
                    ops_out.append({"dst": t, "op": "mul" if m == "imul" else m, "a": v0, "b": v1})
                    regs[g0] = ("var", t)
                    continue
            tm = _target_mem_off(op0)
            if tm is not None and m in ("xor", "and", "or", "add", "sub"):
                off, sz = tm
                if sz == 4 or m in ("and", "or", "xor"):
                    t_ld = _new_tmp()
                    ops_out.append({"dst": t_ld, "op": "load_target", "offset": off, "size": sz, "signed": False})
                    v1 = _as_u32_var(_read_op(op1, sz))
                    if v1 is not None:
                        t_res = _new_tmp()
                        ops_out.append({"dst": t_res, "op": m, "a": t_ld, "b": v1})
                        _emit_ssa_store(off, sz, t_res)
                        continue
            return None

        return None

    if saved_regs or fpu_stack or not stores_out:
        return None
    if ptr_args & scalar_args:
        return None
    if target_arg_idx is not None and target_arg_idx in ptr_args:
        return None

    extra: dict[str, Any] = {}
    if ptr_args:
        extra["ptr_args"] = sorted(ptr_args)
    if rdata_vas:
        extra["rdata_vas"] = [hex32(v) for v in sorted(rdata_vas)]
    if has_float_ops:
        extra["has_float_ops"] = True
    if target_mode == "arg0" and reads_this:
        extra["reads_this"] = True
    return {
        "family": "mutate_this_ssa" if target_mode == "this" else "mutate_arg0_ssa",
        "ops": ops_out,
        "stores": stores_out,
        "max_this_bytes": max(max_this_off, max_target_off) if target_mode == "this" else max_this_off,
        "max_target_bytes": max_target_off,
        "max_ptr_arg_bytes": max_ptr_arg_off,
        "arg_count": max(ret_imm // 4, max_arg_idx + 1, 1 if target_mode == "arg0" else 0),
        "stack_cleanup": ret_imm,
        **extra,
    }


def _match_set_globals_multi(
    body: list[Any],
    *,
    arg_base_reg: int,
    arg_base_off: int,
    ret_imm: int,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...],
) -> dict[str, Any] | None:
    """Match straight-line writes of args/consts to 2+ global u32/u8 addresses."""
    if not (2 <= len(body) <= 20):
        return None
    regs: dict[str, Any] = {"eax": None, "ecx": None, "edx": None}
    writes: list[dict[str, Any]] = []
    max_arg_idx = -1

    for ins in body:
        m, ops = ins.mnemonic, ins.operands
        if len(ops) != 2:
            return None
        op0, op1 = ops
        if m == "xor" and op0.type == X86_OP_REG and op1.type == X86_OP_REG and op0.reg == op1.reg and op0.reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
            regs[REG32_GROUP[op0.reg]] = ("const", 0, 4)
            continue
        if m == "mov":
            if op0.type == X86_OP_REG and op0.reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_AL, X86_REG_CL, X86_REG_DL):
                g0 = REG32_GROUP[op0.reg]
                sz0 = REG_SIZE[op0.reg]
                if op1.type == X86_OP_IMM:
                    regs[g0] = ("const", op1.imm & ((1 << (sz0 * 8)) - 1), sz0)
                    continue
                aidx = _arg_slot_index(op1, arg_base_reg, arg_base_off, sz0)
                if aidx is not None:
                    max_arg_idx = max(max_arg_idx, aidx)
                    regs[g0] = ("arg", aidx, sz0)
                    continue
                return None
            ava4 = _is_abs_mem(op0, 4)
            ava1 = _is_abs_mem(op0, 1)
            if ava4 is not None and _valid_data_va(ava4, data_ranges, align=4):
                if op1.type == X86_OP_IMM:
                    writes.append({"global_va": hex32(ava4), "width": 4, "kind": "const", "value": op1.imm & 0xFFFFFFFF})
                    continue
                if op1.type == X86_OP_REG and op1.reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                    v = regs[REG32_GROUP[op1.reg]]
                    if v is not None and v[2] == 4:
                        if v[0] == "const":
                            writes.append({"global_va": hex32(ava4), "width": 4, "kind": "const", "value": v[1]})
                        else:
                            writes.append({"global_va": hex32(ava4), "width": 4, "kind": "arg", "arg_index": v[1]})
                        continue
            if ava1 is not None and _valid_data_va(ava1, data_ranges, align=1):
                if op1.type == X86_OP_IMM:
                    writes.append({"global_va": hex32(ava1), "width": 1, "kind": "const", "value": op1.imm & 0xFF})
                    continue
                if op1.type == X86_OP_REG and op1.reg in (X86_REG_AL, X86_REG_CL, X86_REG_DL):
                    v = regs[REG32_GROUP[op1.reg]]
                    if v is not None and v[2] == 1:
                        if v[0] == "const":
                            writes.append({"global_va": hex32(ava1), "width": 1, "kind": "const", "value": v[1]})
                        else:
                            writes.append({"global_va": hex32(ava1), "width": 1, "kind": "arg", "arg_index": v[1]})
                        continue
        return None

    if len(writes) < 2:
        return None
    return {
        "family": "set_globals_multi",
        "writes": writes,
        "arg_count": max(ret_imm // 4, max_arg_idx + 1),
        "stack_cleanup": ret_imm,
    }


def _match_branch_ssa_return(
    insns: list[Any],
    *,
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...] = (),
) -> dict[str, Any] | None:
    """Lift a 1-forward-branch 2-way conditional return with arbitrary straight-line SSA expressions."""
    if not (5 <= len(insns) <= 28):
        return None
    if any(i.mnemonic in ("call", "loop", "int3") for i in insns):
        return None
    j_indices = [idx for idx, i in enumerate(insns) if i.mnemonic.startswith("j")]
    if len(j_indices) != 1:
        return None
    j_idx = j_indices[0]
    j_ins = insns[j_idx]
    j_mnem = j_ins.mnemonic
    if j_mnem not in ("je", "jz", "jne", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle"):
        return None
    if len(j_ins.operands) != 1 or j_ins.operands[0].type != X86_OP_IMM:
        return None
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}
    l1_idx = addr_to_idx.get(j_ins.operands[0].imm & 0xFFFFFFFF)
    if l1_idx is None or l1_idx <= j_idx:
        return None

    # Split into prefix [0..j_idx-1], fall [j_idx+1..l1_idx-1], taken [l1_idx..end]
    # Support two-exit (fall ends with ret, taken ends with ret) or single-exit (l1_idx == len(insns)-1, ret at end).
    ret_taken = _ret_imm(insns[-1])
    if ret_taken is None:
        return None
    if l1_idx == len(insns) - 1:
        fall_body = insns[j_idx + 1 : l1_idx]
        taken_body: list[Any] = []
        ret_imm = ret_taken
    else:
        if l1_idx <= j_idx + 1:
            return None
        ret_fall = _ret_imm(insns[l1_idx - 1])
        if ret_fall != ret_taken:
            return None
        fall_body = insns[j_idx + 1 : l1_idx - 1]
        taken_body = insns[l1_idx : len(insns) - 1]
        ret_imm = ret_taken

    prefix_body = insns[:j_idx]
    if not prefix_body:
        return None

    # Shared SSA state builder for prefix, then fork into fall and taken!
    next_tmp = 0
    max_arg_idx = -1
    ptr_args: set[int] = set()
    scalar_args: set[int] = set()
    rdata_vas: set[int] = set()
    max_this_off = 0
    max_ptr_arg_off = 0

    def _run_slice(
        slice_ins: list[Any],
        init_regs: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], dict[str, Any], tuple[str, str, str] | None] | None:
        nonlocal next_tmp, max_arg_idx, max_this_off, max_ptr_arg_off
        regs = dict(init_regs)
        ops_out: list[dict[str, Any]] = []
        flags_cmp: tuple[str, str, str] | None = None

        def _nt() -> str:
            nonlocal next_tmp
            t = f"t{next_tmp}"
            next_tmp += 1
            return t

        def _as_u32(val: Any) -> str | None:
            if val is None:
                return None
            if val[0] == "var":
                return val[1]
            if val[0] == "const":
                t = _nt()
                ops_out.append({"dst": t, "op": "const", "val": val[1] & 0xFFFFFFFF})
                return t
            if val[0] == "arg":
                scalar_args.add(val[1])
                t = _nt()
                ops_out.append({"dst": t, "op": "arg", "index": val[1]})
                return t
            return None

        def _rop(op: Any, sz: int, signed: bool = False) -> Any:
            nonlocal max_arg_idx, max_this_off, max_ptr_arg_off
            if op.type == X86_OP_IMM:
                imm = op.imm
                if signed and sz == 1:
                    imm = (imm & 0xFF) - 0x100 if (imm & 0x80) else (imm & 0xFF)
                elif signed and sz == 2:
                    imm = (imm & 0xFFFF) - 0x10000 if (imm & 0x8000) else (imm & 0xFFFF)
                return ("const", imm & 0xFFFFFFFF)
            if op.type == X86_OP_REG and op.reg in REG32_GROUP and REG_SIZE[op.reg] == sz and REG32_GROUP[op.reg] in regs:
                v = regs[REG32_GROUP[op.reg]]
                if v is None:
                    return None
                if sz == 4:
                    return v
                u = _as_u32(v)
                if u is None:
                    return None
                t = _nt()
                ops_out.append({"dst": t, "op": "sext" if signed else "zext", "a": u, "bits": sz * 8})
                return ("var", t)
            if op.type == X86_OP_MEM and op.size == sz:
                aidx = _arg_slot_index(op, X86_REG_ESP, 4, sz)
                if aidx is not None:
                    max_arg_idx = max(max_arg_idx, aidx)
                    if sz == 4:
                        return ("arg", aidx)
                    scalar_args.add(aidx)
                    t = _nt()
                    ops_out.append({"dst": t, "op": "arg_ext", "index": aidx, "bits": sz * 8, "signed": signed})
                    return ("var", t)
                ava = _is_abs_mem(op, sz)
                if ava is not None:
                    rv = _read_rdata_int(rdata_secs, ava, sz)
                    if rv is not None:
                        rdata_vas.add(ava & ~3)
                        return ("const", rv & 0xFFFFFFFF)
                    return None
                if op.mem.index == X86_REG_INVALID and op.mem.segment == X86_REG_INVALID and op.mem.base in REG32_GROUP and REG32_GROUP[op.mem.base] in regs:
                    bv = regs[REG32_GROUP[op.mem.base]]
                    disp = int(op.mem.disp)
                    if bv is not None and bv[0] == "this_ptr":
                        off = bv[1] + disp
                        if 0 <= off <= MAX_FIELD_OFFSET and (off % sz) == 0:
                            max_this_off = max(max_this_off, off + sz)
                            t = _nt()
                            ops_out.append({"dst": t, "op": "load_this", "offset": off, "size": sz, "signed": signed})
                            return ("var", t)
                    if bv is not None and bv[0] == "arg":
                        if 0 <= disp <= MAX_FIELD_OFFSET and (disp % sz) == 0:
                            ptr_args.add(bv[1])
                            max_ptr_arg_off = max(max_ptr_arg_off, disp + sz)
                            t = _nt()
                            ops_out.append({"dst": t, "op": "load_ptr_arg", "index": bv[1], "offset": disp, "size": sz, "signed": signed})
                            return ("var", t)
            return None

        for ins in slice_ins:
            m, ops = ins.mnemonic, ins.operands
            if _is_nop_pad(ins):
                continue
            if m in ("neg", "not") and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                g = REG32_GROUP[ops[0].reg]
                av = _as_u32(regs[g])
                if av is None:
                    return None
                t = _nt()
                ops_out.append({"dst": t, "op": m, "a": av})
                regs[g] = ("var", t)
                flags_cmp = None
                continue
            if len(ops) != 2:
                return None
            op0, op1 = ops
            if m == "mov" and op0.type == X86_OP_REG and op0.reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                val = _rop(op1, 4)
                if val is None:
                    return None
                regs[REG32_GROUP[op0.reg]] = val
                continue
            if m in ("movzx", "movsx") and op0.type == X86_OP_REG and op0.reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX) and op1.size in (1, 2):
                val = _rop(op1, op1.size, signed=(m == "movsx"))
                if val is None:
                    return None
                regs[REG32_GROUP[op0.reg]] = val
                continue
            if m in ("xor", "and", "or", "add", "sub", "shl", "shr", "sar", "imul") and op0.type == X86_OP_REG and op0.reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                g0 = REG32_GROUP[op0.reg]
                if m == "xor" and op1.type == X86_OP_REG and op1.reg == op0.reg:
                    regs[g0] = ("const", 0)
                    flags_cmp = None
                    continue
                v0 = _as_u32(regs[g0])
                v1_raw = _rop(op1, 1 if m in ("shl", "shr", "sar") and op1.type == X86_OP_REG else 4)
                if m in ("shl", "shr", "sar") and op1.type == X86_OP_IMM:
                    v1_raw = ("const", op1.imm & 0x1F)
                v1 = _as_u32(v1_raw)
                if v0 is None or v1 is None:
                    return None
                t = _nt()
                ops_out.append({"dst": t, "op": "mul" if m == "imul" else m, "a": v0, "b": v1})
                regs[g0] = ("var", t)
                flags_cmp = None
                continue
            if m in ("cmp", "test") and op0.size in (1, 2, 4):
                v0 = _as_u32(_rop(op0, op0.size))
                v1 = _as_u32(_rop(op1, op0.size))
                if v0 is None or v1 is None:
                    return None
                flags_cmp = (m, v0, v1)
                continue
            return None

        return ops_out, regs, flags_cmp

    p_res = _run_slice(prefix_body, {"eax": None, "ecx": ("this_ptr", 0), "edx": None})
    if p_res is None:
        return None
    prefix_ops, p_regs, flags_cmp = p_res
    if flags_cmp is None:
        return None

    f_res = _run_slice(fall_body, p_regs)
    t_res = _run_slice(taken_body, p_regs)
    if f_res is None or t_res is None:
        return None
    fall_ops, f_regs, _ = f_res
    taken_ops, t_regs, _ = t_res

    def _finalize_ret(arm_ops: list[dict[str, Any]], arm_regs: dict[str, Any]) -> str | None:
        nonlocal next_tmp
        av = arm_regs.get("eax")
        if av is None:
            return None
        if av[0] == "var":
            return av[1]
        if av[0] == "const":
            t = f"t{next_tmp}"
            next_tmp += 1
            arm_ops.append({"dst": t, "op": "const", "val": av[1] & 0xFFFFFFFF})
            return t
        if av[0] == "arg":
            scalar_args.add(av[1])
            t = f"t{next_tmp}"
            next_tmp += 1
            arm_ops.append({"dst": t, "op": "arg", "index": av[1]})
            return t
        return None

    fall_ret = _finalize_ret(fall_ops, f_regs)
    taken_ret = _finalize_ret(taken_ops, t_regs)
    if fall_ret is None or taken_ret is None:
        return None
    if ptr_args & scalar_args:
        return None

    extra: dict[str, Any] = {}
    if ptr_args:
        extra["ptr_args"] = sorted(ptr_args)
    if rdata_vas:
        extra["rdata_vas"] = [hex32(v) for v in sorted(rdata_vas)]
    return {
        "family": "branch_ssa_return_u32",
        "prefix_ops": prefix_ops,
        "cmp_kind": flags_cmp[0],
        "cmp_a": flags_cmp[1],
        "cmp_b": flags_cmp[2],
        "jcc": j_mnem,
        "fall_ops": fall_ops,
        "fall_ret": fall_ret,
        "taken_ops": taken_ops,
        "taken_ret": taken_ret,
        "max_this_bytes": max_this_off,
        "max_ptr_arg_bytes": max_ptr_arg_off,
        "arg_count": max(ret_imm // 4, max_arg_idx + 1),
        "stack_cleanup": ret_imm,
        **extra,
    }


_CFG_REG_INFO: dict[int, tuple[str, int, int]] = {
    X86_REG_EAX: ("eax", 4, 0),
    X86_REG_AX: ("eax", 2, 0),
    X86_REG_AL: ("eax", 1, 0),
    X86_REG_AH: ("eax", 1, 1),
    X86_REG_ECX: ("ecx", 4, 0),
    X86_REG_CX: ("ecx", 2, 0),
    X86_REG_CL: ("ecx", 1, 0),
    X86_REG_CH: ("ecx", 1, 1),
    X86_REG_EDX: ("edx", 4, 0),
    X86_REG_DX: ("edx", 2, 0),
    X86_REG_DL: ("edx", 1, 0),
    X86_REG_DH: ("edx", 1, 1),
    X86_REG_EBX: ("ebx", 4, 0),
    X86_REG_BX: ("ebx", 2, 0),
    X86_REG_BL: ("ebx", 1, 0),
    X86_REG_BH: ("ebx", 1, 1),
    X86_REG_ESI: ("esi", 4, 0),
    X86_REG_SI: ("esi", 2, 0),
    X86_REG_EDI: ("edi", 4, 0),
    X86_REG_DI: ("edi", 2, 0),
    X86_REG_EBP: ("ebp", 4, 0),
    X86_REG_BP: ("ebp", 2, 0),
    X86_REG_ESP: ("esp", 4, 0),
}

_CFG_XMM_MAP: dict[int, str] = {
    X86_REG_XMM0: "xmm0",
    X86_REG_XMM1: "xmm1",
    X86_REG_XMM2: "xmm2",
    X86_REG_XMM3: "xmm3",
    X86_REG_XMM4: "xmm4",
    X86_REG_XMM5: "xmm5",
    X86_REG_XMM6: "xmm6",
    X86_REG_XMM7: "xmm7",
}

_CFG_ST_MAP: dict[int, int] = {
    X86_REG_ST0: 0,
    X86_REG_ST1: 1,
    X86_REG_ST2: 2,
    X86_REG_ST3: 3,
    X86_REG_ST4: 4,
    X86_REG_ST5: 5,
    X86_REG_ST6: 6,
    X86_REG_ST7: 7,
}

_CFG_JCC_SET: frozenset[str] = frozenset(
    {"je", "jne", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe", "js", "jns", "jp", "jnp"}
)
_CFG_SETCC_SET: frozenset[str] = frozenset(
    {"sete", "setne", "setg", "setge", "setl", "setle", "seta", "setae", "setb", "setbe", "sets", "setns", "setp", "setnp"}
)
_CFG_CMOV_SET: frozenset[str] = frozenset(
    {"cmove", "cmovne", "cmovg", "cmovge", "cmovl", "cmovle", "cmova", "cmovae", "cmovb", "cmovbe"}
)
_CFG_SSE_OPS: frozenset[str] = frozenset(
    {
        "movss",
        "movaps",
        "movups",
        "addss",
        "subss",
        "mulss",
        "divss",
        "minss",
        "maxss",
        "sqrtss",
        "rsqrtss",
        "rcpss",
        "addps",
        "subps",
        "mulps",
        "divps",
        "minps",
        "maxps",
        "sqrtps",
        "rsqrtps",
        "rcpps",
        "xorps",
        "andps",
        "andnps",
        "orps",
        "shufps",
        "unpcklps",
        "unpckhps",
        "movlhps",
        "movhlps",
        "movlps",
        "movhps",
        "movntps",
        "movmskps",
        "cmpltps",
        "cmpeqps",
        "cmpleps",
        "cmpneqps",
        "ucomiss",
        "comiss",
        "cvtsi2ss",
        "cvttss2si",
        "movsd",
        "addsd",
        "subsd",
        "mulsd",
        "divsd",
        "minsd",
        "maxsd",
        "ucomisd",
        "comisd",
        "cvtsd2ss",
        "cvtss2sd",
        "cvtsi2sd",
        "cvttsd2si",
        "xorpd",
        "andpd",
        "andnpd",
        "orpd",
        "movd",
        "movq",
        "movdqa",
        "movdqu",
        "movntdq",
        "pxor",
        "por",
        "pand",
        "pandn",
        "pshufd",
    }
)
_CFG_FPU_OPS: frozenset[str] = frozenset(
    {
        "fld",
        "fld1",
        "fldz",
        "fst",
        "fstp",
        "fadd",
        "faddp",
        "fsub",
        "fsubp",
        "fsubr",
        "fsubrp",
        "fmul",
        "fmulp",
        "fdiv",
        "fdivp",
        "fdivr",
        "fdivrp",
        "fcom",
        "fcomp",
        "fcompp",
        "fucom",
        "fucomp",
        "fucompp",
        "fcompi",
        "fcomi",
        "fcomip",
        "fucomi",
        "fucomip",
        "fucompi",
        "fnstsw",
        "fistp",
        "fxch",
        "fabs",
        "fchs",
        "fild",
    }
)
_CFG_ALLOWED_OPS: frozenset[str] = (
    frozenset(
        {
            "mov",
            "movzx",
            "movsx",
            "lea",
            "xor",
            "and",
            "or",
            "add",
            "sub",
            "inc",
            "dec",
            "neg",
            "not",
            "shl",
            "sal",
            "shr",
            "sar",
            "rol",
            "ror",
            "shld",
            "shrd",
            "imul",
            "mul",
            "div",
            "idiv",
            "cdq",
            "cwde",
            "cbw",
            "sbb",
            "adc",
            "cmp",
            "test",
            "bt",
            "bts",
            "btr",
            "btc",
            "bsr",
            "bsf",
            "xchg",
            "xadd",
            "cmpxchg",
            "rep movsd",
            "rep movsw",
            "rep movsb",
            "movsw",
            "movsb",
            "rep stosd",
            "rep stosw",
            "rep stosb",
            "stosd",
            "stosw",
            "stosb",
            "lock xadd",
            "lock cmpxchg",
            "lock inc",
            "lock dec",
            "lock add",
            "lock sub",
            "lock or",
            "lock and",
            "push",
            "pop",
            "leave",
            "ret",
            "nop",
            "bswap",
            "lahf",
            "jmp",
        }
    )
    | _CFG_JCC_SET
    | _CFG_SETCC_SET
    | _CFG_CMOV_SET
    | _CFG_SSE_OPS
    | _CFG_FPU_OPS
)


def _match_atomic_xadd_this_u32(
    body: list[Any],
    ret_imm: int,
    arg_base_reg: int,
    arg_base_off: int,
) -> dict[str, Any] | None:
    """Match atomic `lock xadd dword ptr [ecx + off], eax` refcount add/inc/dec on `this`."""
    if not (2 <= len(body) <= 6):
        return None
    idx = 0
    ecx_off = 0
    # Optional `add ecx, imm` or `lea ecx, [ecx + imm]`
    if body[idx].mnemonic == "add" and len(body[idx].operands) == 2:
        if _is_reg(body[idx].operands[0], X86_REG_ECX) is not None:
            imm = _is_imm(body[idx].operands[1])
            if imm is not None and 0 <= imm <= MAX_FIELD_OFFSET and (imm % 4) == 0:
                ecx_off = imm
                idx += 1
    elif body[idx].mnemonic == "lea" and len(body[idx].operands) == 2:
        if _is_reg(body[idx].operands[0], X86_REG_ECX) is not None:
            disp = _is_base_disp_mem(body[idx].operands[1], X86_REG_ECX)
            if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET and (disp % 4) == 0:
                ecx_off = disp
                idx += 1
    if idx >= len(body):
        return None

    # Load delta into eax: `mov eax, imm` | `or eax, -1` | `mov eax, [esp+4]`
    delta_kind = ""
    delta_imm = 0
    delta_arg = -1
    i_load = body[idx]
    if i_load.mnemonic == "mov" and len(i_load.operands) == 2 and _is_reg(i_load.operands[0], X86_REG_EAX) is not None:
        imm = _is_imm(i_load.operands[1])
        if imm is not None:
            delta_kind = "imm"
            delta_imm = imm & 0xFFFFFFFF
            idx += 1
        else:
            disp = _is_base_disp_mem(i_load.operands[1], arg_base_reg, 4)
            if disp is not None and disp >= arg_base_off and ((disp - arg_base_off) % 4) == 0:
                delta_kind = "arg"
                delta_arg = (disp - arg_base_off) // 4
                idx += 1
    elif i_load.mnemonic == "or" and len(i_load.operands) == 2 and _is_reg(i_load.operands[0], X86_REG_EAX) is not None:
        imm = _is_imm(i_load.operands[1])
        if imm is not None and (imm & 0xFFFFFFFF) == 0xFFFFFFFF:
            delta_kind = "imm"
            delta_imm = 0xFFFFFFFF
            idx += 1
    if not delta_kind or idx >= len(body):
        return None

    # Optional `add ecx, imm` after `mov eax, ...`
    if body[idx].mnemonic == "add" and len(body[idx].operands) == 2 and _is_reg(body[idx].operands[0], X86_REG_ECX) is not None:
        imm = _is_imm(body[idx].operands[1])
        if imm is not None and 0 <= ecx_off + imm <= MAX_FIELD_OFFSET and ((ecx_off + imm) % 4) == 0:
            ecx_off += imm
            idx += 1
    if idx >= len(body):
        return None

    # `lock xadd dword ptr [ecx + disp], eax`
    i_xadd = body[idx]
    if i_xadd.mnemonic != "lock xadd" or len(i_xadd.operands) != 2:
        return None
    if _is_reg(i_xadd.operands[1], X86_REG_EAX) is None:
        return None
    xdisp = _is_base_disp_mem(i_xadd.operands[0], X86_REG_ECX, 4)
    if xdisp is None:
        return None
    field_offset = ecx_off + xdisp
    if field_offset < 0 or field_offset > MAX_FIELD_OFFSET or (field_offset % 4) != 0:
        return None
    idx += 1

    # Optional post-op on eax: `inc eax`, `dec eax`, `add eax, imm`, `sub eax, imm`, `add eax, [esp+4]`
    post_delta = 0
    post_add_arg = -1
    if idx < len(body):
        i_post = body[idx]
        if i_post.mnemonic == "inc" and len(i_post.operands) == 1 and _is_reg(i_post.operands[0], X86_REG_EAX) is not None:
            post_delta = 1
            idx += 1
        elif i_post.mnemonic == "dec" and len(i_post.operands) == 1 and _is_reg(i_post.operands[0], X86_REG_EAX) is not None:
            post_delta = 0xFFFFFFFF
            idx += 1
        elif i_post.mnemonic in ("add", "sub") and len(i_post.operands) == 2 and _is_reg(i_post.operands[0], X86_REG_EAX) is not None:
            imm = _is_imm(i_post.operands[1])
            if imm is not None:
                post_delta = (imm if i_post.mnemonic == "add" else -imm) & 0xFFFFFFFF
                idx += 1
            elif i_post.mnemonic == "add":
                disp = _is_base_disp_mem(i_post.operands[1], arg_base_reg, 4)
                if disp is not None and disp >= arg_base_off and ((disp - arg_base_off) % 4) == 0:
                    post_add_arg = (disp - arg_base_off) // 4
                    idx += 1
    if idx != len(body):
        return None

    arg_count = max(ret_imm // 4, delta_arg + 1, post_add_arg + 1)
    return {
        "family": "atomic_xadd_this_u32",
        "field_offset": field_offset,
        "delta_kind": delta_kind,
        "delta_imm": delta_imm,
        "delta_arg": delta_arg,
        "post_delta": post_delta,
        "post_add_arg": post_add_arg,
        "arg_count": arg_count,
        "stack_cleanup": ret_imm,
    }


def _match_rep_movs_copy_struct(insns: list[Any]) -> dict[str, Any] | None:
    """Match fixed-count `rep movsd`/`movsw`/`movsb` (or `rep stosd`) struct copy/zero leaves."""
    if not (5 <= len(insns) <= 32):
        return None
    if not any(i.mnemonic in ("rep movsd", "rep stosd") for i in insns):
        return None
    if any(i.mnemonic == "call" or "fs:" in i.op_str for i in insns):
        return None
    ret_imm = _ret_imm(insns[-1])
    if ret_imm is None or ret_imm > 16 or (ret_imm % 4) != 0:
        return None

    # Allow at most 1 forward guard jump (`test dst, dst ; je exit` or `cmp src, dst ; je exit`).
    jcc_insns = [i for i in insns if i.mnemonic.startswith("j")]
    if len(jcc_insns) > 1:
        return None

    # Parse simple register provenance for `this`, `arg0`, `arg1` across the function.
    esp_d = 0
    regs: dict[str, Any] = {
        "eax": ("uninit",),
        "ecx": ("this", 0),
        "edx": ("uninit",),
        "ebx": ("saved",),
        "esi": ("saved",),
        "edi": ("saved",),
        "ebp": ("saved",),
        "esp": ("saved",),
    }
    saved_stack: dict[int, tuple[str, Any]] = {}
    ops_out: list[dict[str, Any]] = []
    guard_kind = "none"
    guard_dst_base = ""
    ret_this = False
    ret_arg0 = False
    dst_base = ""
    src_base = ""
    max_dst_bytes = 0
    max_src_bytes = 0
    max_arg_idx = -1
    last_cmp: tuple[str, Any, Any] | None = None

    for idx, ins in enumerate(insns):
        m = ins.mnemonic
        if m == "nop":
            continue
        if m == "ret":
            if esp_d != 0 or _ret_imm(ins) != ret_imm:
                return None
            if idx != len(insns) - 1:
                return None
            if regs["eax"][0] == "this" and regs["eax"][1] == 0:
                ret_this = True
            elif regs["eax"][0] == "arg" and regs["eax"][1] == 0 and regs["eax"][2] == 0:
                ret_arg0 = True
            break
        if m == "push":
            if len(ins.operands) != 1 or ins.operands[0].type != X86_OP_REG or ins.operands[0].reg not in _CFG_REG_INFO:
                return None
            rn, sz, _ = _CFG_REG_INFO[ins.operands[0].reg]
            if sz != 4:
                return None
            esp_d -= 4
            saved_stack[esp_d] = (rn, regs[rn])
            continue
        if m == "pop":
            if len(ins.operands) != 1 or ins.operands[0].type != X86_OP_REG or ins.operands[0].reg not in _CFG_REG_INFO:
                return None
            rn, sz, _ = _CFG_REG_INFO[ins.operands[0].reg]
            if sz != 4 or esp_d not in saved_stack:
                return None
            _, prev_val = saved_stack.pop(esp_d)
            regs[rn] = prev_val
            esp_d += 4
            continue
        if m in ("test", "cmp") and len(ins.operands) == 2:
            o0, o1 = ins.operands
            if o0.type == X86_OP_REG and o1.type == X86_OP_REG and o0.reg in _CFG_REG_INFO and o1.reg in _CFG_REG_INFO:
                p0 = regs[_CFG_REG_INFO[o0.reg][0]]
                p1 = regs[_CFG_REG_INFO[o1.reg][0]]
                last_cmp = (m, p0, p1)
                continue
            return None
        if m == "je":
            if last_cmp is None or len(ins.operands) != 1 or ins.operands[0].type != X86_OP_IMM:
                return None
            tgt = ins.operands[0].imm & 0xFFFFFFFF
            # Must jump to epilogue pop/ret sequence near the end.
            tgt_idx = next((k for k, x in enumerate(insns) if x.address == tgt), None)
            if tgt_idx is None or tgt_idx <= idx:
                return None
            tail_mnems = [x.mnemonic for x in insns[tgt_idx:]]
            if not all(tm in ("pop", "ret", "nop") for tm in tail_mnems):
                return None
            cm, p0, p1 = last_cmp
            if cm == "test" and p0 == p1 and p0[0] in ("this", "arg"):
                guard_kind = "null"
                guard_dst_base = "this" if p0[0] == "this" else f"arg{p0[1]}"
            elif cm == "cmp" and p0[0] in ("this", "arg") and p1[0] in ("this", "arg"):
                guard_kind = "self_eq"
            else:
                return None
            continue
        if m == "xor" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_REG and ins.operands[0].reg == ins.operands[1].reg:
            if ins.operands[0].reg not in _CFG_REG_INFO:
                return None
            regs[_CFG_REG_INFO[ins.operands[0].reg][0]] = ("imm", 0)
            continue
        if m == "lea" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_MEM:
            if ins.operands[0].reg not in _CFG_REG_INFO:
                return None
            dst_r = _CFG_REG_INFO[ins.operands[0].reg][0]
            mem = ins.operands[1].mem
            if mem.base not in _CFG_REG_INFO or mem.index != X86_REG_INVALID:
                return None
            bp = regs[_CFG_REG_INFO[mem.base][0]]
            if bp[0] == "this":
                regs[dst_r] = ("this", bp[1] + mem.disp)
            elif bp[0] == "arg":
                regs[dst_r] = ("arg", bp[1], bp[2] + mem.disp)
            else:
                return None
            continue
        if m == "mov" and len(ins.operands) == 2:
            o0, o1 = ins.operands
            if o0.type == X86_OP_REG and o0.reg in _CFG_REG_INFO:
                dst_r, dst_sz, _ = _CFG_REG_INFO[o0.reg]
                if dst_sz != 4:
                    return None
                if o1.type == X86_OP_IMM:
                    regs[dst_r] = ("imm", o1.imm & 0xFFFFFFFF)
                    continue
                if o1.type == X86_OP_REG and o1.reg in _CFG_REG_INFO:
                    regs[dst_r] = regs[_CFG_REG_INFO[o1.reg][0]]
                    continue
                if o1.type == X86_OP_MEM:
                    mem = o1.mem
                    if mem.base == X86_REG_ESP and mem.index == X86_REG_INVALID:
                        slot = esp_d + mem.disp
                        if slot >= 4 and ((slot - 4) % 4) == 0:
                            aidx = (slot - 4) // 4
                            max_arg_idx = max(max_arg_idx, aidx)
                            regs[dst_r] = ("arg", aidx, 0)
                            continue
                    if mem.base in _CFG_REG_INFO and mem.index == X86_REG_INVALID:
                        bp = regs[_CFG_REG_INFO[mem.base][0]]
                        if bp[0] in ("this", "arg"):
                            off = (bp[1] if bp[0] == "this" else bp[2]) + mem.disp
                            if 0 <= off <= MAX_FIELD_OFFSET and (off % 4) == 0:
                                bname = "this" if bp[0] == "this" else f"arg{bp[1]}"
                                regs[dst_r] = ("load", bname, off)
                                continue
                return None
            if o0.type == X86_OP_MEM and o0.mem.base in _CFG_REG_INFO and o0.mem.index == X86_REG_INVALID:
                bp = regs[_CFG_REG_INFO[o0.mem.base][0]]
                if bp[0] not in ("this", "arg"):
                    return None
                doff = (bp[1] if bp[0] == "this" else bp[2]) + o0.mem.disp
                if doff < 0 or doff > MAX_FIELD_OFFSET or (doff % 4) != 0 or o0.size != 4:
                    return None
                bname = "this" if bp[0] == "this" else f"arg{bp[1]}"
                if not dst_base:
                    dst_base = bname
                elif dst_base != bname:
                    return None
                if o1.type == X86_OP_IMM:
                    ops_out.append({"op": "store_imm32", "dst_off": doff, "val": o1.imm & 0xFFFFFFFF})
                    max_dst_bytes = max(max_dst_bytes, doff + 4)
                    continue
                if o1.type == X86_OP_REG and o1.reg in _CFG_REG_INFO:
                    sp = regs[_CFG_REG_INFO[o1.reg][0]]
                    if sp[0] == "imm":
                        ops_out.append({"op": "store_imm32", "dst_off": doff, "val": sp[1]})
                        max_dst_bytes = max(max_dst_bytes, doff + 4)
                        continue
                    if sp[0] == "load" and sp[1] != bname:
                        if not src_base:
                            src_base = sp[1]
                        elif src_base != sp[1]:
                            return None
                        ops_out.append({"op": "copy_u32", "dst_off": doff, "src_off": sp[2]})
                        max_dst_bytes = max(max_dst_bytes, doff + 4)
                        max_src_bytes = max(max_src_bytes, sp[2] + 4)
                        continue
                return None
            return None
        if m in ("rep movsd", "movsd", "movsw", "movsb"):
            dp = regs["edi"]
            sp = regs["esi"]
            if dp[0] not in ("this", "arg") or sp[0] not in ("this", "arg"):
                return None
            db = "this" if dp[0] == "this" else f"arg{dp[1]}"
            sb = "this" if sp[0] == "this" else f"arg{sp[1]}"
            if db == sb:
                return None
            if not dst_base:
                dst_base = db
            elif dst_base != db:
                return None
            if not src_base:
                src_base = sb
            elif src_base != sb:
                return None
            doff = dp[1] if dp[0] == "this" else dp[2]
            soff = sp[1] if sp[0] == "this" else sp[2]
            if m == "rep movsd":
                cp = regs["ecx"]
                if cp[0] != "imm" or cp[1] <= 0 or cp[1] > 1024:
                    return None
                cnt = cp[1]
                nbytes = cnt * 4
                regs["ecx"] = ("imm", 0)
            elif m == "movsd":
                nbytes = 4
            elif m == "movsw":
                nbytes = 2
            else:
                nbytes = 1
            if doff < 0 or soff < 0 or doff + nbytes > MAX_FIELD_OFFSET or soff + nbytes > MAX_FIELD_OFFSET:
                return None
            ops_out.append({"op": "copy_bytes", "dst_off": doff, "src_off": soff, "size": nbytes})
            max_dst_bytes = max(max_dst_bytes, doff + nbytes)
            max_src_bytes = max(max_src_bytes, soff + nbytes)
            regs["edi"] = ("this", doff + nbytes) if dp[0] == "this" else ("arg", dp[1], doff + nbytes)
            regs["esi"] = ("this", soff + nbytes) if sp[0] == "this" else ("arg", sp[1], soff + nbytes)
            continue
        if m == "rep stosd":
            dp = regs["edi"]
            cp = regs["ecx"]
            ap = regs["eax"]
            if dp[0] not in ("this", "arg") or cp[0] != "imm" or ap[0] != "imm":
                return None
            cnt = cp[1]
            if cnt <= 0 or cnt > 1024:
                return None
            db = "this" if dp[0] == "this" else f"arg{dp[1]}"
            if not dst_base:
                dst_base = db
            elif dst_base != db:
                return None
            doff = dp[1] if dp[0] == "this" else dp[2]
            nbytes = cnt * 4
            if doff < 0 or (doff % 4) != 0 or doff + nbytes > MAX_FIELD_OFFSET:
                return None
            ops_out.append({"op": "fill_u32", "dst_off": doff, "count": cnt, "val": ap[1]})
            max_dst_bytes = max(max_dst_bytes, doff + nbytes)
            regs["ecx"] = ("imm", 0)
            regs["edi"] = ("this", doff + nbytes) if dp[0] == "this" else ("arg", dp[1], doff + nbytes)
            continue
        return None

    if not ops_out or dst_base not in ("this", "arg0"):
        return None
    if dst_base == "this" and src_base not in ("", "arg0"):
        return None
    if dst_base == "arg0" and src_base not in ("", "this", "arg1"):
        return None
    # Collect written word indices (cap at 64 words extracted for verification compactness).
    written_words_set: set[int] = set()
    for op in ops_out:
        if op["op"] in ("store_imm32", "copy_u32"):
            written_words_set.add(op["dst_off"] // 4)
        elif op["op"] == "copy_bytes":
            lo_w = op["dst_off"] // 4
            hi_w = (op["dst_off"] + op["size"] - 1) // 4
            for w in range(lo_w, hi_w + 1):
                written_words_set.add(w)
        elif op["op"] == "fill_u32":
            lo_w = op["dst_off"] // 4
            for w in range(lo_w, lo_w + op["count"]):
                written_words_set.add(w)
    written_words = sorted(written_words_set)
    # Sample up to 16 evenly spaced words (including first and last) if large struct copy.
    if len(written_words) > 16:
        step = max(1, len(written_words) // 15)
        sampled = sorted(set(written_words[::step]) | {written_words[0], written_words[-1]})
    else:
        sampled = written_words

    arg_count = max(ret_imm // 4, max_arg_idx + 1)
    if dst_base == "arg0":
        arg_count = max(arg_count, 1)
    if src_base == "arg0":
        arg_count = max(arg_count, 1)
    if src_base == "arg1":
        arg_count = max(arg_count, 2)
    return {
        "family": "rep_movs_copy_struct",
        "dst_base": dst_base,
        "src_base": src_base,
        "guard_kind": guard_kind,
        "ret_this": ret_this and dst_base == "this",
        "ret_arg0": ret_arg0 and dst_base == "arg0",
        "ops": ops_out,
        "written_words": sampled,
        "max_dst_bytes": max_dst_bytes,
        "max_src_bytes": max_src_bytes,
        "arg_count": arg_count,
        "stack_cleanup": ret_imm,
    }


def _backedges_safe_to_terminate(
    insns: list[Any],
    backedges: list[tuple[int, int]],
    entry_regs: dict[int, dict[str, tuple[Any, ...]]],
    scalar_args: set[int],
    range_cmp_pairs: list[tuple[int, int]] | None = None,
) -> tuple[bool, bool, list[tuple[int, int, int]]]:
    """Verify every backedge loop has a statically bounded termination condition.

    Returns `(ok, needs_zero_sentinel, verified_ranges)` where `verified_ranges` is a list
    of `(begin_aidx, end_aidx, stride)` tuples for 2-pointer-range loops.
    """
    needs_zero_sentinel = False
    verified_ranges: list[tuple[int, int, int]] = []
    for hdr, tail in backedges:
        tail_ins = insns[tail]
        body = insns[hdr : tail + 1]
        if tail_ins.mnemonic == "jmp":
            has_exit = any(
                ins.mnemonic in _CFG_JCC_SET
                and len(ins.operands) == 1
                and ins.operands[0].type == X86_OP_IMM
                and not (insns[hdr].address <= (ins.operands[0].imm & 0xFFFFFFFF) <= tail_ins.address)
                for ins in body
            )
            if not has_exit:
                return False, False, []

        # Check 1: Bit-shift loop (shr/sar/shl by imm >= 1 on a scalar reg in body)
        has_shift_term = False
        for ins in body:
            if ins.mnemonic in ("shr", "sar", "shl", "sal") and len(ins.operands) == 2:
                if ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_IMM and ins.operands[1].imm >= 1:
                    has_shift_term = True
                    break
        if has_shift_term:
            continue

        # Check 2: Counted loop — find a register stepped by dec/inc/add imm/sub imm in body
        stepped_regs: set[str] = set()
        pos_stepped_ptrs: dict[str, int] = {}
        neg_stepped_ptrs: set[str] = set()
        for ins in body:
            m = ins.mnemonic
            ops = ins.operands
            if m in ("dec", "inc") and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                stepped_regs.add(rn)
                if m == "inc":
                    pos_stepped_ptrs[rn] = pos_stepped_ptrs.get(rn, 0) + 1
                else:
                    neg_stepped_ptrs.add(rn)
            elif m in ("add", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_IMM and ops[1].imm != 0:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                stepped_regs.add(rn)
                delta = ops[1].imm if m == "add" else -ops[1].imm
                if 0 < delta <= 256:
                    pos_stepped_ptrs[rn] = pos_stepped_ptrs.get(rn, 0) + delta
                elif delta < 0:
                    neg_stepped_ptrs.add(rn)
            elif m == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_MEM:
                if ops[1].mem.base == ops[0].reg and ops[1].mem.index == X86_REG_INVALID and ops[1].mem.disp != 0:
                    rn = _CFG_REG_INFO[ops[0].reg][0]
                    stepped_regs.add(rn)
                    if 0 < ops[1].mem.disp <= 256:
                        pos_stepped_ptrs[rn] = pos_stepped_ptrs.get(rn, 0) + ops[1].mem.disp
                    elif ops[1].mem.disp < 0:
                        neg_stepped_ptrs.add(rn)

        if not stepped_regs:
            return False, False, []

        # Check 2a: 2-pointer-range loop (`for (p = begin; p != end; p += stride)`) — run BEFORE scalar counted loop
        # so pointer-range loops always record their exact stride (range_bytes = stride * 3).
        hdr_regs = entry_regs.get(hdr, {})
        if pos_stepped_ptrs and range_cmp_pairs:
            has_neg_ptr = any(
                hdr_regs.get(nr, ("",))[0] in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn")
                for nr in neg_stepped_ptrs
            )
            if not has_neg_ptr:
                range_matched = False
                for pr, stride in pos_stepped_ptrs.items():
                    if not (1 <= stride <= 256):
                        continue
                    pr_prov = hdr_regs.get(pr, ("",))
                    if pr_prov[0] in ("arg", "arg_dyn"):
                        a_beg = pr_prov[1]
                        for c_a, c_b in range_cmp_pairs:
                            if c_a == a_beg and c_b != a_beg:
                                verified_ranges.append((a_beg, c_b, stride))
                                range_matched = True
                                break
                            if c_b == a_beg and c_a != a_beg:
                                verified_ranges.append((a_beg, c_a, stride))
                                range_matched = True
                                break
                    if range_matched:
                        break
                if range_matched:
                    continue

        # Scan pre-loop instructions [0..hdr) to see which registers were initialized from a small const (<=64), arg, or base+small_const
        small_init_regs: set[str] = set()
        small_ptr_end_regs: set[str] = set()
        for ins in insns[:hdr]:
            m = ins.mnemonic
            ops = ins.operands
            if m == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg and ops[0].reg in _CFG_REG_INFO:
                small_init_regs.add(_CFG_REG_INFO[ops[0].reg][0])
            elif m in ("mov", "movzx", "movsx") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                if ops[1].type == X86_OP_IMM:
                    iv = ops[1].imm
                    if -64 <= iv <= 64:
                        small_init_regs.add(rn)
                    else:
                        small_init_regs.discard(rn)
                elif ops[1].type == X86_OP_MEM and ops[1].mem.base in (X86_REG_ESP, X86_REG_EBP) and ops[1].mem.disp >= 4:
                    small_init_regs.add(rn)
                elif ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO:
                    srn = _CFG_REG_INFO[ops[1].reg][0]
                    if srn in small_init_regs:
                        small_init_regs.add(rn)
                    else:
                        small_init_regs.discard(rn)
                    if srn in small_ptr_end_regs:
                        small_ptr_end_regs.add(rn)
                else:
                    small_init_regs.discard(rn)
            elif m == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_MEM:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                mem = ops[1].mem
                if mem.index == X86_REG_INVALID and 0 < mem.disp <= 512:
                    small_ptr_end_regs.add(rn)
                elif mem.index != X86_REG_INVALID and mem.index in _CFG_REG_INFO and _CFG_REG_INFO[mem.index][0] in small_init_regs and 0 <= mem.disp <= 256:
                    small_ptr_end_regs.add(rn)
                small_init_regs.discard(rn)

        _NO_FLAG_OPS = {"mov", "movzx", "movsx", "lea", "nop", "push", "pop", "xchg", "bswap"} | _CFG_SSE_OPS | _CFG_FPU_OPS
        flag_ins = None
        for k_idx in range(tail - 1, hdr - 1, -1):
            km = insns[k_idx].mnemonic
            if km not in _NO_FLAG_OPS or km in ("ucomiss", "comiss", "ucomisd", "comisd", "fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"):
                flag_ins = insns[k_idx]
                break

        loop_ok = False
        for ins in body:
            m = ins.mnemonic
            ops = ins.operands
            if m in ("dec", "sub", "inc", "add") and ops and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                if rn in small_init_regs and ins is flag_ins:
                    loop_ok = True
                    break
            if m == "test" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg and ops[0].reg in _CFG_REG_INFO:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                if rn in stepped_regs and rn in small_init_regs:
                    loop_ok = True
                    break
            if m == "cmp" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                rn = _CFG_REG_INFO[ops[0].reg][0]
                if rn in stepped_regs:
                    if rn in small_init_regs:
                        if ops[1].type == X86_OP_IMM and -64 <= ops[1].imm <= 64:
                            loop_ok = True
                            break
                        if ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO and _CFG_REG_INFO[ops[1].reg][0] in small_init_regs:
                            loop_ok = True
                            break
                        if ops[1].type == X86_OP_MEM and ops[1].mem.base in (X86_REG_ESP, X86_REG_EBP) and ops[1].mem.disp >= 4:
                            loop_ok = True
                            break
                    if ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO and _CFG_REG_INFO[ops[1].reg][0] in small_ptr_end_regs:
                        loop_ok = True
                        break
        if loop_ok:
            continue

        # Check 4: Null-terminated forward-scanning loop (`strlen`/`wcslen`/zero-terminated array)
        # Requires a positively-stepped pointer (stride 1/2/4) AND a zero check (`test r, r` / `cmp r, 0` / `cmp [ptr], 0`)
        # feeding `jne` back to `hdr` (or `je` exiting the loop).
        if pos_stepped_ptrs and flag_ins is not None and tail_ins.mnemonic in ("jne", "jnz"):
            fm = flag_ins.mnemonic
            fops = flag_ins.operands
            is_zero_check = (
                (fm == "test" and len(fops) == 2 and fops[0].type == X86_OP_REG and fops[1].type == X86_OP_REG and fops[0].reg == fops[1].reg)
                or (fm == "cmp" and len(fops) == 2 and fops[1].type == X86_OP_IMM and fops[1].imm == 0)
            )
            if is_zero_check:
                # Verify that the zero-checked value was read from a positively-stepped pointer
                if any(hdr_regs.get(pr, ("",))[0] in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn") for pr in pos_stepped_ptrs):
                    needs_zero_sentinel = True
                    continue

        return False, False, []
    return True, needs_zero_sentinel, verified_ranges


def _detect_custom_cc_regs(insns: list[Any]) -> tuple[list[tuple[str, int]], int] | None:
    """Detect incoming LTCG/fastcall register parameters (edx/eax/esi/edi/ebx and scalar ecx)."""
    if not insns or len(insns) > 160 or insns[-1].mnemonic not in ("ret", "jmp"):
        return None
    ret_imm: int | None = None
    pushed_regs: set[int] = set()
    has_ebp_frame = False
    for ins in insns:
        m = ins.mnemonic
        if m not in _CFG_ALLOWED_OPS or "fs:" in ins.op_str or "gs:" in ins.op_str:
            return None
        if m == "ret":
            ri = _ret_imm(ins)
            if ri is None or ri > 64 or (ri % 4) != 0:
                return None
            if ret_imm is None:
                ret_imm = ri
            elif ret_imm != ri:
                return None
        elif m == "push" and ins.operands and ins.operands[0].type == X86_OP_REG:
            pushed_regs.add(ins.operands[0].reg)
        elif m == "pop" and ins.operands and ins.operands[0].type == X86_OP_REG:
            if ins.operands[0].reg not in pushed_regs:
                return None
        elif m == "mov" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_REG:
            if ins.operands[0].reg == X86_REG_EBP and ins.operands[1].reg == X86_REG_ESP:
                has_ebp_frame = True
        elif m == "leave" and not has_ebp_frame:
            return None
    if ret_imm is None:
        return None

    written: set[str] = set()
    live_in: list[str] = []
    live_seen: set[str] = set()
    ecx_deref = False
    ecx_scalar_use = False
    esp_est = 0
    ebp_est: int | None = None
    max_stack_arg = -1

    def _mark_live(rn: str) -> None:
        if rn == "ecx":
            nonlocal ecx_scalar_use
            if "ecx" not in written:
                ecx_scalar_use = True
            return
        if rn in ("edx", "eax", "esi", "edi", "ebx") and rn not in written and rn not in live_seen:
            live_seen.add(rn)
            live_in.append(rn)

    for ins in insns:
        m = ins.mnemonic
        ops = ins.operands
        if m == "push":
            esp_est -= 4
            continue
        if m == "pop":
            esp_est += 4
            if ops and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                written.add(_CFG_REG_INFO[ops[0].reg][0])
            continue
        if m == "sub" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ESP and ops[1].type == X86_OP_IMM:
            esp_est -= ops[1].imm
            continue
        if m == "add" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ESP and ops[1].type == X86_OP_IMM:
            esp_est += ops[1].imm
            continue
        if m == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            if ops[0].reg == ops[1].reg:
                continue
            if ops[0].reg == X86_REG_EBP and ops[1].reg == X86_REG_ESP:
                ebp_est = esp_est
                continue
            if ops[0].reg == X86_REG_ESP and ops[1].reg == X86_REG_EBP and ebp_est is not None:
                esp_est = ebp_est
                continue
        if m == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
            if ops[1].mem.base == ops[0].reg and ops[1].mem.index == X86_REG_INVALID and ops[1].mem.disp == 0:
                continue
        if m == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg and ops[0].reg in _CFG_REG_INFO:
            written.add(_CFG_REG_INFO[ops[0].reg][0])
            continue
        for op in ops:
            if op.type == X86_OP_MEM:
                if op.mem.base == X86_REG_ESP or (op.mem.base == X86_REG_EBP and ebp_est is not None):
                    slot = (esp_est if op.mem.base == X86_REG_ESP else ebp_est) + op.mem.disp
                    if slot >= 4 and slot < 64:
                        max_stack_arg = max(max_stack_arg, (slot - 4) // 4)
                if op.mem.base in _CFG_REG_INFO:
                    bn = _CFG_REG_INFO[op.mem.base][0]
                    if bn == "ecx" and "ecx" not in written:
                        ecx_deref = True
                    else:
                        _mark_live(bn)
                if op.mem.index in _CFG_REG_INFO:
                    _mark_live(_CFG_REG_INFO[op.mem.index][0])
        if m in ("mov", "movzx", "movsx", "lea") and len(ops) == 2:
            if ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO:
                _mark_live(_CFG_REG_INFO[ops[1].reg][0])
            if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                rn, sz, _ = _CFG_REG_INFO[ops[0].reg]
                if sz == 4:
                    written.add(rn)
        elif m in ("cmp", "test"):
            for op in ops:
                if op.type == X86_OP_REG and op.reg in _CFG_REG_INFO:
                    _mark_live(_CFG_REG_INFO[op.reg][0])
        else:
            for op in ops:
                if op.type == X86_OP_REG and op.reg in _CFG_REG_INFO:
                    _mark_live(_CFG_REG_INFO[op.reg][0])
            if m in ("mul", "imul", "div", "idiv") and len(ops) == 1:
                _mark_live("eax")
                if m in ("div", "idiv"):
                    _mark_live("edx")
            if m in ("cdq",):
                _mark_live("eax")
                written.add("edx")
            if m in ("rep movsd", "rep movsw", "rep movsb", "movsw", "movsb"):
                _mark_live("esi")
                _mark_live("edi")
                if m.startswith("rep "):
                    _mark_live("ecx")
            elif m in ("rep stosd", "rep stosw", "rep stosb", "stosd", "stosw", "stosb"):
                _mark_live("edi")
                _mark_live("eax")
                if m.startswith("rep "):
                    _mark_live("ecx")

    if ecx_scalar_use and not ecx_deref and "ecx" not in live_seen:
        live_in.append("ecx")
    if not live_in or len(live_in) > 3:
        return None
    base_stack_args = max(ret_imm // 4, max_stack_arg + 1)
    if base_stack_args + len(live_in) > 8:
        return None
    return [(rn, base_stack_args + k) for k, rn in enumerate(live_in)], base_stack_args


def _match_leaf_cfg(
    insns: list[Any],
    *,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...] = (),
) -> dict[str, Any] | None:
    """General integer + SSE/SSE2 + x87 CFG lifter for pure-leaf functions (acyclic + bounded loops)."""
    res = _match_leaf_cfg_core(insns, data_ranges=data_ranges, rdata_secs=rdata_secs)
    if res is not None:
        return res
    cc_info = _detect_custom_cc_regs(insns)
    if cc_info is None:
        return None
    reg_args, stack_arg_count = cc_info
    res = _match_leaf_cfg_core(
        insns,
        data_ranges=data_ranges,
        rdata_secs=rdata_secs,
        custom_reg_args=reg_args,
        stack_arg_count=stack_arg_count,
    )
    if res is not None:
        res["reg_args"] = [[rn, aidx] for rn, aidx in reg_args]
        res["stack_arg_count"] = stack_arg_count
    return res


def _match_leaf_cfg_core(
    insns: list[Any],
    *,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
    rdata_secs: list[tuple[int, int, bytes]] | tuple[tuple[int, int, bytes], ...] = (),
    custom_reg_args: list[tuple[str, int]] | None = None,
    stack_arg_count: int = 0,
) -> dict[str, Any] | None:
    """Core CFG lifter with optional custom-CC incoming register parameters."""
    if not insns or len(insns) > 160 or insns[-1].mnemonic not in ("ret", "jmp"):
        return None
    addr_to_idx = {ins.address: idx for idx, ins in enumerate(insns)}
    ret_imm: int | None = None
    jump_targets: set[int] = set()
    backedges: list[tuple[int, int]] = []
    backedge_sources: set[int] = set()
    for idx_i, ins in enumerate(insns):
        m = ins.mnemonic
        if m not in _CFG_ALLOWED_OPS:
            return None
        if "fs:" in ins.op_str or "gs:" in ins.op_str:
            return None
        if m == "ret":
            ri = _ret_imm(ins)
            if ri is None or ri > 64 or (ri % 4) != 0:
                return None
            if ret_imm is None:
                ret_imm = ri
            elif ret_imm != ri:
                return None
        elif m in _CFG_JCC_SET or m == "jmp":
            if len(ins.operands) != 1 or ins.operands[0].type != X86_OP_IMM:
                return None
            tgt = ins.operands[0].imm & 0xFFFFFFFF
            if tgt not in addr_to_idx:
                return None
            if tgt <= ins.address:
                backedges.append((addr_to_idx[tgt], idx_i))
                backedge_sources.add(idx_i)
            jump_targets.add(tgt)
    if ret_imm is None or len(backedges) > 4:
        return None
    # Distinguish true cyclic loop backedges from acyclic backward jumps to shared epilogues/blocks.
    cfg_adj: dict[int, list[int]] = {i: [] for i in range(len(insns))}
    for idx_i, ins in enumerate(insns):
        m = ins.mnemonic
        if m == "ret":
            continue
        if m == "jmp":
            cfg_adj[idx_i].append(addr_to_idx[ins.operands[0].imm & 0xFFFFFFFF])
        elif m in _CFG_JCC_SET:
            cfg_adj[idx_i].append(addr_to_idx[ins.operands[0].imm & 0xFFFFFFFF])
            if idx_i + 1 < len(insns):
                cfg_adj[idx_i].append(idx_i + 1)
        elif idx_i + 1 < len(insns):
            cfg_adj[idx_i].append(idx_i + 1)
    real_backedges: list[tuple[int, int]] = []
    for tgt_i, src_i in backedges:
        seen_c: set[int] = {tgt_i}
        stack_c = [tgt_i]
        is_cycle = False
        while stack_c:
            cur_c = stack_c.pop()
            if cur_c == src_i:
                is_cycle = True
                break
            for nxt_c in cfg_adj[cur_c]:
                if nxt_c not in seen_c:
                    seen_c.add(nxt_c)
                    stack_c.append(nxt_c)
        if is_cycle:
            real_backedges.append((tgt_i, src_i))
    has_backedge = bool(backedges)
    has_real_cycle = bool(real_backedges)

    n = len(insns)
    entry_esp: dict[int, int] = {0: 0}
    entry_ebp_delta: dict[int, int | None] = {0: None}
    entry_has_align: dict[int, bool] = {0: False}
    init_regs: dict[str, tuple[Any, ...]] = {
        "eax": ("uninit", "eax"),
        "ecx": ("this", 0),
        "edx": ("uninit", "edx"),
        "ebx": ("saved", "ebx"),
        "esi": ("saved", "esi"),
        "edi": ("saved", "edi"),
        "ebp": ("saved", "ebp"),
        "esp": ("saved", "esp"),
    }
    if custom_reg_args:
        for _rn, _raidx in custom_reg_args:
            init_regs[_rn] = ("arg", _raidx, 0)
    entry_regs: dict[int, dict[str, tuple[Any, ...]]] = {0: dict(init_regs)}
    entry_eax_w: dict[int, int] = {0: 0}
    entry_fpu_d: dict[int, int] = {0: 0}
    entry_imm_ecx: dict[int, int | None] = {0: None}
    entry_stack: dict[int, dict[int, tuple[Any, ...]]] = {0: {}}

    ptr_args: set[int] = set()
    scalar_args: set[int] = set()
    bounded_args: set[int] = set()
    div_args: set[int] = set()
    chain_ptrs: set[int] = set()
    chain2_ptrs: set[tuple[int, int]] = set()
    arg_chain_ptrs: dict[int, set[int]] = {}
    arg_chain2_ptrs: dict[int, set[tuple[int, int]]] = {}
    arg_field_reads_all: dict[int, set[int]] = {}
    chain_field_reads_all: set[int] = set()
    arg_chain_field_reads_all: dict[int, set[int]] = {}
    range_cmp_pairs: list[tuple[int, int]] = []
    reads_this_non_chain = False
    uses_this_dyn = False
    uses_chain_dyn = False
    writes_this = False
    writes_arg_ptrs: set[int] = set()
    writes_arg_chains: set[int] = set()
    writes_chain = False
    writes_globals = False
    written_words_this: set[int] = set()
    written_words_arg: dict[int, set[int]] = {}
    written_words_arg_chain: dict[int, set[int]] = {}
    written_words_chain: set[int] = set()
    min_this_off = 0
    min_arg_off: dict[int, int] = {}
    written_global_indices: set[int] = set()
    written_arg_slots: set[int] = set()
    written_local_slots: set[int] = set()
    eax_had_ptr = False
    eax_ptr_dirty = False
    max_arg_idx = max((a for _, a in custom_reg_args), default=-1) if custom_reg_args else -1
    max_this_bytes = 0
    max_arg_bytes = 0
    max_chain_bytes = 0
    rdata_vas: set[int] = set()
    global_read_vas: list[str] = []
    global_read_map: dict[int, int] = {}
    local_slot_set: set[int] = set()
    uses_sse = False
    uses_fpu = False
    ret_kinds: set[str] = set()
    ir_ops: list[dict[str, Any]] = []
    deferred_nullchecks: list[tuple[int, str, Any]] = []

    def _join_prov(p1: tuple[Any, ...] | None, p2: tuple[Any, ...] | None) -> tuple[Any, ...]:
        if p1 == p2 and p1 is not None:
            return p1
        if p1 is None:
            return p2 if p2 is not None else ("uninit", "join")
        if p2 is None:
            return p1
        if p1[0] == "uninit" or p2[0] == "uninit":
            return ("uninit", "join")
        if p1[0] == "this" and p2[0] == "this":
            return ("this_dyn",)
        if (p1[0] == "this_dyn" and p2[0] in ("this", "this_dyn")) or (p2[0] == "this_dyn" and p1[0] in ("this", "this_dyn")):
            return ("this_dyn",)
        if p1[0] in ("arg", "arg_dyn") and p2[0] in ("arg", "arg_dyn") and p1[1] == p2[1]:
            return ("arg_dyn", p1[1])
        if p1[0] in ("chain", "chain_dyn") and p2[0] in ("chain", "chain_dyn") and p1[1] == p2[1]:
            return ("chain_dyn", p1[1])
        if p1[0] in ("arg_chain", "arg_chain_dyn") and p2[0] in ("arg_chain", "arg_chain_dyn") and p1[1] == p2[1] and p1[2] == p2[2]:
            return ("arg_chain_dyn", p1[1], p1[2])
        if p1[0] == "scalar" and p2[0] == "scalar":
            return ("scalar",)
        if p1[0] in ("scalar", "bounded", "bounded_const") and p2[0] in ("scalar", "bounded", "bounded_const"):
            return ("scalar",)
        if p1[0] in ("scalar", "partial_low8", "partial_low16") and p2[0] in ("scalar", "partial_low8", "partial_low16"):
            if "partial_low8" in (p1[0], p2[0]):
                return ("partial_low8",)
            return ("partial_low16",)
        return ("mixed",)

    fpu_d = 0
    imm_ecx: int | None = None
    df_changed = False
    df_pass = 0
    df_final_done = False

    def _merge(tgt_idx: int, esp_d: int, ebp_d: int | None, has_al: bool, regs: dict[str, tuple[Any, ...]], eax_w: int, stk: dict[int, tuple[Any, ...]]) -> bool:
        nonlocal df_changed
        if tgt_idx not in entry_esp:
            entry_esp[tgt_idx] = esp_d
            entry_ebp_delta[tgt_idx] = ebp_d
            entry_has_align[tgt_idx] = has_al
            entry_regs[tgt_idx] = dict(regs)
            entry_eax_w[tgt_idx] = eax_w
            entry_fpu_d[tgt_idx] = fpu_d
            entry_imm_ecx[tgt_idx] = imm_ecx
            entry_stack[tgt_idx] = dict(stk)
            df_changed = True
            return True
        if entry_esp[tgt_idx] != esp_d or entry_has_align[tgt_idx] != has_al or entry_fpu_d[tgt_idx] != fpu_d:
            return False
        if entry_imm_ecx[tgt_idx] != imm_ecx and entry_imm_ecx[tgt_idx] is not None:
            entry_imm_ecx[tgt_idx] = None
            df_changed = True
        if entry_ebp_delta[tgt_idx] != ebp_d and entry_ebp_delta[tgt_idx] is not None:
            entry_ebp_delta[tgt_idx] = None
            df_changed = True
        for r in regs:
            nv = _join_prov(entry_regs[tgt_idx][r], regs[r])
            if nv != entry_regs[tgt_idx][r]:
                entry_regs[tgt_idx][r] = nv
                df_changed = True
        ne = min(entry_eax_w[tgt_idx], eax_w)
        if ne != entry_eax_w[tgt_idx]:
            entry_eax_w[tgt_idx] = ne
            df_changed = True
        for k in list(entry_stack[tgt_idx].keys()):
            if k in stk:
                ns = _join_prov(entry_stack[tgt_idx][k], stk[k])
                if ns != entry_stack[tgt_idx][k]:
                    entry_stack[tgt_idx][k] = ns
                    df_changed = True
            else:
                del entry_stack[tgt_idx][k]
                df_changed = True
        return True

    def _add_global_read(addr: int) -> tuple[int, int] | None:
        if not _in_ranges(addr, data_ranges):
            return None
        wva = addr & ~3
        boff = addr & 3
        if wva not in global_read_map:
            global_read_map[wva] = len(global_read_vas)
            global_read_vas.append(hex32(wva))
        return global_read_map[wva], boff

    def _classify_mem(op: Any, esp_d: int, ebp_d: int | None, has_al: bool, regs: dict[str, tuple[Any, ...]], is_write: bool) -> dict[str, Any] | None:
        nonlocal reads_this_non_chain, uses_this_dyn, uses_chain_dyn, writes_this, writes_chain, writes_globals, max_arg_idx, max_this_bytes, max_arg_bytes, max_chain_bytes, min_this_off
        mem = op.mem
        base = mem.base
        index = mem.index
        disp = mem.disp
        sz = op.size
        if sz not in (1, 2, 4, 8, 16):
            return None
        if base == X86_REG_INVALID and index in _CFG_REG_INFO and not is_write and mem.scale in (1, 2, 4, 8) and sz in (1, 2, 4):
            inm = _CFG_REG_INFO[index][0]
            ip = regs[inm]
            if ip[0] == "arg" and ip[2] == 0:
                aidx = ip[1]
                base_va = disp & 0xFFFFFFFF
                lut_vals = [_read_rdata_int(rdata_secs, base_va + k * mem.scale, sz) for k in range(4)]
                if all(v is not None for v in lut_vals):
                    for k in range(4):
                        rdata_vas.add(base_va + k * mem.scale)
                    scalar_args.add(aidx)
                    bounded_args.add(aidx)
                    return {"kind": "rdata_lut", "idx_reg": inm, "vals": lut_vals, "sz": sz}
            return None
        if base == X86_REG_INVALID and index == X86_REG_INVALID:
            addr = disp & 0xFFFFFFFF
            if not is_write:
                if sz in (1, 2, 4):
                    rval = _read_rdata_int(rdata_secs, addr, sz)
                    if rval is not None:
                        rdata_vas.add(addr)
                        return {"kind": "imm", "val": rval, "sz": sz}
                elif sz == 8 and (addr % 4) == 0:
                    lo = _read_rdata_int(rdata_secs, addr, 4)
                    hi = _read_rdata_int(rdata_secs, addr + 4, 4)
                    if lo is not None and hi is not None:
                        rdata_vas.add(addr)
                        rdata_vas.add(addr + 4)
                        return {"kind": "imm64", "lo": lo, "hi": hi, "sz": 8}
                elif sz == 16 and (addr % 4) == 0:
                    ws = [_read_rdata_int(rdata_secs, addr + k * 4, 4) for k in range(4)]
                    if all(w is not None for w in ws):
                        for k in range(4):
                            rdata_vas.add(addr + k * 4)
                        return {"kind": "imm128", "words": ws, "sz": 16}
            if (sz == 1) or (sz == 2 and (addr & 3) <= 2) or (sz == 4 and (addr % 4) == 0):
                gr = _add_global_read(addr)
                if gr is not None:
                    if is_write:
                        writes_globals = True
                        written_global_indices.add(gr[0])
                        return {"kind": "global_write", "gidx": gr[0], "boff": gr[1], "sz": sz}
                    return {"kind": "global_read", "gidx": gr[0], "boff": gr[1], "sz": sz}
            if sz in (8, 16) and (addr % 4) == 0:
                nwords = sz // 4
                gidxs: list[int] = []
                for k_w in range(nwords):
                    gr = _add_global_read(addr + k_w * 4)
                    if gr is None:
                        gidxs = []
                        break
                    gidxs.append(gr[0])
                if len(gidxs) == nwords:
                    if is_write:
                        writes_globals = True
                        for gi_w in gidxs:
                            written_global_indices.add(gi_w)
                        return {"kind": "global_write_vec", "gidxs": gidxs, "sz": sz}
                    return {"kind": "global_read_vec", "gidxs": gidxs, "sz": sz}
            return None
        if base == X86_REG_ESP or (base == X86_REG_EBP and ebp_d is not None):
            if index != X86_REG_INVALID:
                return None
            if base == X86_REG_ESP and has_al:
                slot = esp_d + disp
                if slot >= 0 or (sz > 4 and (slot % 4) != 0):
                    return None
                wslot = slot & ~3
                if is_write:
                    for k in range(max(1, sz // 4)):
                        local_slot_set.add(wslot + k * 4)
                        written_local_slots.add(wslot + k * 4)
                else:
                    if any((wslot + k * 4) not in written_local_slots for k in range(max(1, sz // 4))):
                        return None
                return {"kind": "local", "slot": wslot, "boff": slot - wslot, "sz": sz}
            slot = (esp_d if base == X86_REG_ESP else ebp_d) + disp
            if slot >= 4:
                if sz == 8:
                    if is_write or ((slot - 4) % 4) != 0:
                        return None
                    aidx = (slot - 4) // 4
                    if aidx > 6 or (custom_reg_args and aidx + 1 >= stack_arg_count) or (slot & ~3) in written_arg_slots or ((slot + 4) & ~3) in written_arg_slots:
                        return None
                    max_arg_idx = max(max_arg_idx, aidx + 1)
                    scalar_args.add(aidx)
                    scalar_args.add(aidx + 1)
                    return {"kind": "arg_slot", "aidx": aidx, "boff": 0, "sz": 8}
                if sz > 4:
                    return None
                aidx = (slot - 4) // 4
                boff = (slot - 4) % 4
                if aidx > 11 or boff + sz > 4 or (custom_reg_args and aidx >= stack_arg_count):
                    return None
                max_arg_idx = max(max_arg_idx, aidx)
                wslot = slot & ~3
                if is_write:
                    written_arg_slots.add(wslot)
                    local_slot_set.add(wslot)
                    return {"kind": "local", "slot": wslot, "boff": boff, "sz": sz}
                if wslot in written_arg_slots:
                    return {"kind": "local", "slot": wslot, "boff": boff, "sz": sz}
                return {"kind": "arg_slot", "aidx": aidx, "boff": boff, "sz": sz}
            if sz > 4 and (slot % 4) != 0:
                return None
            wslot = slot & ~3
            if is_write:
                for k in range(max(1, sz // 4)):
                    local_slot_set.add(wslot + k * 4)
                    written_local_slots.add(wslot + k * 4)
            else:
                if any((wslot + k * 4) not in written_local_slots for k in range(max(1, sz // 4))):
                    return None
            return {"kind": "local", "slot": wslot, "boff": slot - wslot, "sz": sz}
        if base in _CFG_REG_INFO and index == X86_REG_INVALID and not is_write and sz in (1, 2, 4) and disp >= 0x400000:
            bnm = _CFG_REG_INFO[base][0]
            bp_lut = regs[bnm]
            if (bp_lut[0] == "arg" and bp_lut[2] == 0) or bp_lut[0] in ("bounded", "bounded_const"):
                base_va = disp & 0xFFFFFFFF
                lut_vals = [_read_rdata_int(rdata_secs, base_va + k, sz) for k in range(4)]
                if all(v is not None for v in lut_vals):
                    for k in range(4):
                        rdata_vas.add(base_va + k)
                    if bp_lut[0] == "arg":
                        scalar_args.add(bp_lut[1])
                        bounded_args.add(bp_lut[1])
                    return {"kind": "rdata_lut", "idx_reg": bnm, "vals": lut_vals, "sz": sz}
        if base in _CFG_REG_INFO and index == X86_REG_INVALID:
            bname = _CFG_REG_INFO[base][0]
            bp = regs[bname]
            if bp[0] == "this":
                off = bp[1] + disp
                if off < -512 or off + sz > MAX_FIELD_OFFSET or (sz > 4 and (off % 4) != 0):
                    return None
                if off < min_this_off:
                    min_this_off = off
                max_this_bytes = max(max_this_bytes, max(0, off + sz))
                if is_write:
                    writes_this = True
                    for w in range(off // 4, (off + sz - 1) // 4 + 1):
                        written_words_this.add(w)
                else:
                    this_field_reads_all.add(off)
                return {"kind": "this_field", "off": off, "sz": sz}
            if bp[0] == "global_ptr":
                addr = (bp[1] + disp) & 0xFFFFFFFF
                if not is_write:
                    if sz in (1, 2, 4):
                        rval = _read_rdata_int(rdata_secs, addr, sz)
                        if rval is not None:
                            rdata_vas.add(addr)
                            return {"kind": "imm", "val": rval, "sz": sz}
                    elif sz == 8 and (addr % 4) == 0:
                        lo = _read_rdata_int(rdata_secs, addr, 4)
                        hi = _read_rdata_int(rdata_secs, addr + 4, 4)
                        if lo is not None and hi is not None:
                            rdata_vas.add(addr)
                            rdata_vas.add(addr + 4)
                            return {"kind": "imm64", "lo": lo, "hi": hi, "sz": 8}
                    elif sz == 16 and (addr % 4) == 0:
                        ws = [_read_rdata_int(rdata_secs, addr + k * 4, 4) for k in range(4)]
                        if all(w is not None for w in ws):
                            for k in range(4):
                                rdata_vas.add(addr + k * 4)
                            return {"kind": "imm128", "words": ws, "sz": 16}
                if (sz == 1) or (sz == 2 and (addr & 3) <= 2) or (sz == 4 and (addr % 4) == 0):
                    gr = _add_global_read(addr)
                    if gr is not None:
                        if is_write:
                            writes_globals = True
                            written_global_indices.add(gr[0])
                            return {"kind": "global_write", "gidx": gr[0], "boff": gr[1], "sz": sz}
                        return {"kind": "global_read", "gidx": gr[0], "boff": gr[1], "sz": sz}
                return None
            if bp[0] == "local_ptr":
                slot = bp[1] + disp
                if slot >= 0 or (sz > 4 and (slot % 4) != 0):
                    return None
                wslot = slot & ~3
                if is_write:
                    for k in range(max(1, sz // 4)):
                        local_slot_set.add(wslot + k * 4)
                        written_local_slots.add(wslot + k * 4)
                else:
                    if any((wslot + k * 4) not in written_local_slots for k in range(max(1, sz // 4))):
                        return None
                return {"kind": "local", "slot": wslot, "boff": slot - wslot, "sz": sz}
            if bp[0] == "arg":
                aidx, boff = bp[1], bp[2]
                off = boff + disp
                if off < -512 or off + sz > MAX_FIELD_OFFSET or (sz > 4 and (off % 4) != 0):
                    return None
                if off < min_arg_off.get(aidx, 0):
                    min_arg_off[aidx] = off
                ptr_args.add(aidx)
                max_arg_bytes = max(max_arg_bytes, max(0, off + sz))
                if is_write:
                    if aidx > 5:
                        return None
                    writes_arg_ptrs.add(aidx)
                    ws = written_words_arg.setdefault(aidx, set())
                    for w in range(off // 4, (off + sz - 1) // 4 + 1):
                        ws.add(w)
                else:
                    arg_field_reads_all.setdefault(aidx, set()).add(off)
                return {"kind": "arg_field", "aidx": aidx, "off": off, "sz": sz}
            if bp[0] == "chain":
                poff, boff = bp[1], bp[2]
                off = boff + disp
                if off < 0 or off + sz > MAX_FIELD_OFFSET or (sz in (2, 4) and (off % sz) != 0) or (sz > 4 and (off % 4) != 0):
                    return None
                chain_ptrs.add(poff)
                max_chain_bytes = max(max_chain_bytes, off + sz)
                if is_write:
                    writes_chain = True
                    for w in range(off // 4, (off + sz - 1) // 4 + 1):
                        written_words_chain.add(w)
                else:
                    chain_field_reads_all.add(off)
                return {"kind": "chain_field", "poff": poff, "off": off, "sz": sz}
            if bp[0] == "this_dyn":
                if not (-256 <= disp <= MAX_FIELD_OFFSET - sz):
                    return None
                uses_this_dyn = True
                max_this_bytes = max(max_this_bytes, max(512, disp + sz + 256))
                if is_write:
                    writes_this = True
                    for w in range(16):
                        written_words_this.add(w)
                return {"kind": "this_dyn", "reg": bname, "disp": disp, "sz": sz}
            if bp[0] == "arg_dyn":
                aidx = bp[1]
                if not (-256 <= disp <= MAX_FIELD_OFFSET - sz):
                    return None
                if disp < min_arg_off.get(aidx, 0):
                    min_arg_off[aidx] = disp
                ptr_args.add(aidx)
                max_arg_bytes = max(max_arg_bytes, max(512, disp + sz + 256))
                if is_write:
                    if aidx > 2:
                        return None
                    writes_arg_ptrs.add(aidx)
                    ws = written_words_arg.setdefault(aidx, set())
                    for w in range(16):
                        ws.add(w)
                return {"kind": "arg_dyn", "aidx": aidx, "reg": bname, "disp": disp, "sz": sz}
            if bp[0] == "arg_chain":
                aidx, poff, boff = bp[1], bp[2], bp[3]
                off = boff + disp
                if off < 0 or off + sz > MAX_FIELD_OFFSET or (sz in (2, 4) and (off % sz) != 0) or (sz > 4 and (off % 4) != 0):
                    return None
                if is_write:
                    if aidx > 3:
                        return None
                    writes_arg_chains.add(aidx)
                    ws = written_words_arg_chain.setdefault(aidx, set())
                    for w in range(off // 4, (off + sz - 1) // 4 + 1):
                        ws.add(w)
                else:
                    arg_chain_field_reads_all.setdefault(aidx, set()).add(off)
                arg_chain_ptrs.setdefault(aidx, set()).add(poff)
                max_chain_bytes = max(max_chain_bytes, off + sz)
                return {"kind": "arg_chain_field", "aidx": aidx, "poff": poff, "off": off, "sz": sz}
            if bp[0] == "chain2":
                if is_write:
                    return None
                poff1, poff2, boff = bp[1], bp[2], bp[3]
                off = boff + disp
                if off < 0 or off + sz > MAX_FIELD_OFFSET or (sz in (2, 4) and (off % sz) != 0) or (sz > 4 and (off % 4) != 0):
                    return None
                chain2_ptrs.add((poff1, poff2))
                max_chain_bytes = max(max_chain_bytes, off + sz)
                return {"kind": "chain2_field", "poff1": poff1, "poff2": poff2, "off": off, "sz": sz}
            if bp[0] == "arg_chain2":
                if is_write:
                    return None
                aidx, poff1, poff2, boff = bp[1], bp[2], bp[3], bp[4]
                off = boff + disp
                if off < 0 or off + sz > MAX_FIELD_OFFSET or (sz in (2, 4) and (off % sz) != 0) or (sz > 4 and (off % 4) != 0):
                    return None
                arg_chain2_ptrs.setdefault(aidx, set()).add((poff1, poff2))
                max_chain_bytes = max(max_chain_bytes, off + sz)
                return {"kind": "arg_chain2_field", "aidx": aidx, "poff1": poff1, "poff2": poff2, "off": off, "sz": sz}
            if bp[0] == "chain_dyn":
                poff = bp[1]
                if not (-256 <= disp <= MAX_FIELD_OFFSET - sz):
                    return None
                uses_chain_dyn = True
                chain_ptrs.add(poff)
                max_chain_bytes = max(max_chain_bytes, max(512, disp + sz + 256))
                if is_write:
                    writes_chain = True
                    for w in range(16):
                        written_words_chain.add(w)
                return {"kind": "chain_dyn", "poff": poff, "reg": bname, "disp": disp, "sz": sz}
            if bp[0] == "arg_chain_dyn":
                aidx, poff = bp[1], bp[2]
                if not (-256 <= disp <= MAX_FIELD_OFFSET - sz):
                    return None
                uses_chain_dyn = True
                arg_chain_ptrs.setdefault(aidx, set()).add(poff)
                max_chain_bytes = max(max_chain_bytes, max(512, disp + sz + 256))
                if is_write:
                    if aidx > 3:
                        return None
                    writes_arg_chains.add(aidx)
                    ws = written_words_arg_chain.setdefault(aidx, set())
                    for w in range(16):
                        ws.add(w)
                return {"kind": "arg_chain_dyn", "aidx": aidx, "poff": poff, "reg": bname, "disp": disp, "sz": sz}
        if base in _CFG_REG_INFO and index in _CFG_REG_INFO and mem.scale in (1, 2, 4, 8) and sz in (1, 2, 4, 8, 16):
            bname = _CFG_REG_INFO[base][0]
            inm = _CFG_REG_INFO[index][0]
            bp = regs[bname]
            ip = regs[inm]
            if mem.scale == 1 and bp[0] in ("scalar", "arg", "bounded", "bounded_const") and ip[0] in ("this", "arg", "chain", "arg_chain", "chain2") and (bp[0] != "arg" or ip[0] != "arg"):
                bname, inm = inm, bname
                bp, ip = ip, bp
            if (ip[0] == "arg" and ip[2] == 0) or ip[0] in ("bounded", "bounded_const") or (has_backedge and ip[0] == "scalar"):
                iaidx = ip[1] if ip[0] in ("arg", "bounded") else -1
                stride = mem.scale
                max_k = 3 if ip[0] == "arg" else (ip[2] if ip[0] == "bounded" else (ip[1] if ip[0] == "bounded_const" else 63))
                mask3_flag = (ip[0] == "arg")
                if bp[0] == "this":
                    off = bp[1] + disp
                    if 0 <= off and off + max_k * stride + sz <= MAX_FIELD_OFFSET and (sz == 1 or (stride % min(sz, 4) == 0 and off % min(sz, 4) == 0)):
                        uses_this_dyn = True
                        if iaidx >= 0:
                            scalar_args.add(iaidx)
                            bounded_args.add(iaidx)
                        max_this_bytes = max(max_this_bytes, off + max_k * stride + sz)
                        if is_write:
                            writes_this = True
                            for k in range(min(16, max_k + 1)):
                                bo = off + k * stride
                                for w in range(bo // 4, (bo + sz - 1) // 4 + 1):
                                    written_words_this.add(w)
                        return {"kind": "this_idx", "off": off, "idx_reg": inm, "scale": stride, "sz": sz, "mask3": mask3_flag}
                elif bp[0] == "arg":
                    aidx, boff = bp[1], bp[2]
                    off = boff + disp
                    if 0 <= off and off + max_k * stride + sz <= MAX_FIELD_OFFSET and (sz == 1 or (stride % min(sz, 4) == 0 and off % min(sz, 4) == 0)):
                        if iaidx >= 0:
                            scalar_args.add(iaidx)
                            bounded_args.add(iaidx)
                        ptr_args.add(aidx)
                        max_arg_bytes = max(max_arg_bytes, off + max_k * stride + sz)
                        if is_write:
                            if aidx > 2:
                                return None
                            writes_arg_ptrs.add(aidx)
                            ws = written_words_arg.setdefault(aidx, set())
                            for k in range(min(16, max_k + 1)):
                                bo = off + k * stride
                                for w in range(bo // 4, (bo + sz - 1) // 4 + 1):
                                    ws.add(w)
                        return {"kind": "arg_idx", "aidx": aidx, "off": off, "idx_reg": inm, "scale": stride, "sz": sz, "mask3": mask3_flag}
                elif bp[0] == "chain" and (iaidx >= 0 or ip[0] == "bounded_const" or (has_backedge and not is_write)):
                    poff, boff = bp[1], bp[2]
                    off = boff + disp
                    if 0 <= off and off + max_k * stride + sz <= MAX_FIELD_OFFSET and (sz == 1 or (stride % min(sz, 4) == 0 and off % min(sz, 4) == 0)):
                        if iaidx >= 0:
                            scalar_args.add(iaidx)
                            bounded_args.add(iaidx)
                        chain_ptrs.add(poff)
                        max_chain_bytes = max(max_chain_bytes, off + max_k * stride + sz)
                        if is_write:
                            writes_chain = True
                            for k in range(min(16, max_k + 1)):
                                bo = off + k * stride
                                for w in range(bo // 4, (bo + sz - 1) // 4 + 1):
                                    written_words_chain.add(w)
                        return {"kind": "chain_idx", "poff": poff, "off": off, "idx_reg": inm, "scale": stride, "sz": sz, "mask3": mask3_flag}
                elif bp[0] == "arg_chain" and not is_write and (iaidx >= 0 or ip[0] == "bounded_const" or has_backedge):
                    aidx, poff, boff = bp[1], bp[2], bp[3]
                    off = boff + disp
                    if 0 <= off and off + max_k * stride + sz <= MAX_FIELD_OFFSET and (sz == 1 or (stride % min(sz, 4) == 0 and off % min(sz, 4) == 0)):
                        if iaidx >= 0:
                            scalar_args.add(iaidx)
                            bounded_args.add(iaidx)
                        arg_chain_ptrs.setdefault(aidx, set()).add(poff)
                        max_chain_bytes = max(max_chain_bytes, off + max_k * stride + sz)
                        return {"kind": "arg_chain_idx", "aidx": aidx, "poff": poff, "off": off, "idx_reg": inm, "scale": stride, "sz": sz, "mask3": mask3_flag}
                elif bp[0] == "chain2" and not is_write and (iaidx >= 0 or ip[0] == "bounded_const" or has_backedge):
                    poff1, poff2, boff = bp[1], bp[2], bp[3]
                    off = boff + disp
                    if 0 <= off and off + max_k * stride + sz <= MAX_FIELD_OFFSET and (sz == 1 or (stride % min(sz, 4) == 0 and off % min(sz, 4) == 0)):
                        if iaidx >= 0:
                            scalar_args.add(iaidx)
                            bounded_args.add(iaidx)
                        chain2_ptrs.add((poff1, poff2))
                        max_chain_bytes = max(max_chain_bytes, off + max_k * stride + sz)
                        return {"kind": "chain2_idx", "poff1": poff1, "poff2": poff2, "off": off, "idx_reg": inm, "scale": stride, "sz": sz, "mask3": mask3_flag}
        return None

    def _op_read(op: Any, esp_d: int, ebp_d: int | None, has_al: bool, regs: dict[str, tuple[Any, ...]], allow_ptr: bool = False) -> tuple[dict[str, Any] | None, tuple[Any, ...]]:
        if op.type == X86_OP_IMM:
            return {"kind": "imm", "val": op.imm & 0xFFFFFFFF, "sz": op.size or 4}, ("scalar",)
        if op.type == X86_OP_REG:
            if op.reg in _CFG_XMM_MAP:
                return {"kind": "xmm", "reg": _CFG_XMM_MAP[op.reg]}, ("scalar",)
            if op.reg not in _CFG_REG_INFO:
                return None, ("uninit",)
            rn, sz, boff = _CFG_REG_INFO[op.reg]
            rp = regs[rn]
            if rp[0] in ("uninit", "saved", "mixed"):
                return None, rp
            if rp[0] == "partial_low8":
                if sz != 1 or boff != 0:
                    return None, rp
                return {"kind": "reg", "reg": rn, "sz": sz, "boff": boff}, ("scalar",)
            if rp[0] == "partial_low16":
                if sz == 4:
                    return None, rp
                return {"kind": "reg", "reg": rn, "sz": sz, "boff": boff}, ("scalar",)
            if rp[0] in ("this", "this_dyn", "arg", "arg_dyn", "chain", "chain_dyn", "arg_chain", "arg_chain_dyn", "chain2", "arg_chain2") and not allow_ptr:
                if rp[0] == "arg" and rp[2] == 0:
                    scalar_args.add(rp[1])
                elif rp[0] == "chain" and rp[2] == 0:
                    pass  # 32-bit field loaded from `this` used as scalar value
                elif rp[0] == "arg_chain" and rp[3] == 0:
                    pass  # 32-bit field loaded from `arg` used as scalar value
                elif rp[0] == "chain2" and rp[3] == 0:
                    pass  # 32-bit field loaded from `chain` used as scalar value
                elif rp[0] == "arg_chain2" and rp[4] == 0:
                    pass  # 32-bit field loaded from `arg_chain` used as scalar value
                else:
                    return None, rp
            return {"kind": "reg", "reg": rn, "sz": sz, "boff": boff}, rp
        if op.type == X86_OP_MEM:
            mc = _classify_mem(op, esp_d, ebp_d, has_al, regs, is_write=False)
            if mc is None:
                return None, ("uninit",)
            if mc["kind"] == "arg_slot":
                if mc["sz"] == 4 and mc["boff"] == 0:
                    return mc, ("arg", mc["aidx"], 0)
                scalar_args.add(mc["aidx"])
                return mc, ("scalar",)
            if mc["kind"] == "this_field":
                if mc["sz"] == 4 and (mc["off"] % 4) == 0:
                    return mc, ("chain", mc["off"], 0)
                return mc, ("scalar",)
            if mc["kind"] == "arg_field":
                arg_field_reads_all.setdefault(mc["aidx"], set()).add(mc["off"])
                if mc["sz"] == 4 and (mc["off"] % 4) == 0:
                    return mc, ("arg_chain", mc["aidx"], mc["off"], 0)
                return mc, ("scalar",)
            if mc["kind"] == "chain_field":
                chain_field_reads_all.add(mc["off"])
                if mc["sz"] == 4 and (mc["off"] % 4) == 0:
                    return mc, ("chain2", mc["poff"], mc["off"], 0)
                return mc, ("scalar",)
            if mc["kind"] == "arg_chain_field":
                arg_chain_field_reads_all.setdefault(mc["aidx"], set()).add(mc["off"])
                if mc["sz"] == 4 and (mc["off"] % 4) == 0:
                    return mc, ("arg_chain2", mc["aidx"], mc["poff"], mc["off"], 0)
                return mc, ("scalar",)
            if mc["kind"] == "local":
                return mc, entry_stack_cur.get(mc["slot"], ("scalar",))
            return mc, ("scalar",)
        return None, ("uninit",)

    # Track which this_field offsets are actually dereferenced vs read as scalar.
    this_field_reads_all: set[int] = set()

    def _pass_indices() -> Any:
        nonlocal df_changed, df_pass, df_final_done
        while True:
            for i in range(n):
                yield i
            if not has_backedge or df_final_done:
                return
            if not df_changed:
                df_final_done = True
                ir_ops.clear()
                ret_kinds.clear()
                deferred_nullchecks.clear()
                continue
            df_pass += 1
            if df_pass >= 7:
                return
            df_changed = False
            ir_ops.clear()
            ret_kinds.clear()
            deferred_nullchecks.clear()

    for idx in _pass_indices():
        if idx not in entry_esp:
            continue
        ins = insns[idx]
        m = ins.mnemonic
        esp_d = entry_esp[idx]
        ebp_d = entry_ebp_delta[idx]
        has_al = entry_has_align[idx]
        regs = dict(entry_regs[idx])
        eax_w = entry_eax_w[idx]
        fpu_d = entry_fpu_d[idx]
        imm_ecx = entry_imm_ecx[idx]
        entry_stack_cur = dict(entry_stack[idx])
        stk = entry_stack_cur

        if ins.address in jump_targets:
            ir_ops.append({"op": "label", "addr": hex32(ins.address)})

        # Invalidate tracked constant ECX if this instruction modifies ECX (except mov/xor/rep which update it explicitly)
        if m not in ("mov", "xor", "nop", "cmp", "test", "jmp", "push", "ret") and m not in _CFG_JCC_SET and m not in _CFG_SSE_OPS and m not in _CFG_FPU_OPS and not m.startswith("rep ") and m not in ("movsw", "movsb", "stosd", "stosw", "stosb"):
            if ins.operands and ins.operands[0].type == X86_OP_REG and ins.operands[0].reg in (X86_REG_ECX, X86_REG_CX, X86_REG_CL, X86_REG_CH):
                imm_ecx = None

        if m == "nop":
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "ret":
            if esp_d != 0:
                return None
            if fpu_d == 1:
                ret_kinds.add("f32")
                ir_ops.append({"op": "ret", "kind": "f32"})
                continue
            if fpu_d != 0:
                return None
            ap = regs["eax"]
            if ap[0] == "uninit":
                ret_kinds.add("void")
                ir_ops.append({"op": "ret", "kind": "void"})
            elif ap[0] == "this":
                ret_kinds.add("this_ptr")
                ir_ops.append({"op": "ret", "kind": "this_ptr", "off": ap[1]})
            elif ap[0] == "arg" and ap[1] == 0 and ap[2] == 0 and 0 in ptr_args:
                ret_kinds.add("arg0_ptr")
                ir_ops.append({"op": "ret", "kind": "arg0_ptr"})
            elif ap[0] == "chain" and ap[1] in chain_ptrs:
                ret_kinds.add("void")
                ir_ops.append({"op": "ret", "kind": "void"})
            elif ap[0] == "chain2" and (ap[1], ap[2]) in chain2_ptrs:
                ret_kinds.add("void")
                ir_ops.append({"op": "ret", "kind": "void"})
            elif ap[0] == "arg_chain" and ap[2] in arg_chain_ptrs.get(ap[1], set()):
                ret_kinds.add("void")
                ir_ops.append({"op": "ret", "kind": "void"})
            elif ap[0] == "arg_chain2" and (ap[2], ap[3]) in arg_chain2_ptrs.get(ap[1], set()):
                ret_kinds.add("void")
                ir_ops.append({"op": "ret", "kind": "void"})
            elif ap[0] in ("scalar", "bounded", "bounded_const", "partial_low8", "partial_low16", "chain", "arg_chain", "chain2", "arg_chain2") or (ap[0] == "arg" and ap[1] not in ptr_args):
                if ap[0] == "arg":
                    scalar_args.add(ap[1])
                if ap[0] == "partial_low8":
                    rk = "u8"
                elif ap[0] == "partial_low16":
                    rk = "u16"
                else:
                    rk = "u8" if eax_w == 1 else ("u16" if eax_w == 2 else "u32")
                ret_kinds.add(rk)
                ir_ops.append({"op": "ret", "kind": rk})
            elif ap[0] in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn", "mixed", "saved") or (ap[0] == "arg" and ap[1] in ptr_args):
                ret_kinds.add("void_mut_only")
                ir_ops.append({"op": "ret", "kind": "void"})
            else:
                return None
            continue

        if m == "push":
            o0 = ins.operands[0]
            esp_d -= 4
            if o0.type == X86_OP_REG and o0.reg in _CFG_REG_INFO:
                rn, sz, _ = _CFG_REG_INFO[o0.reg]
                if sz != 4:
                    return None
                stk[esp_d] = regs[rn]
                # Save register to local slot only if it's not a pure callee-save prologue/epilogue
                if regs[rn][0] not in ("saved", "uninit"):
                    local_slot_set.add(esp_d)
                    written_local_slots.add(esp_d)
                    ir_ops.append({"op": "mov", "dst": {"kind": "local", "slot": esp_d, "boff": 0, "sz": 4}, "src": {"kind": "reg", "reg": rn, "sz": 4, "boff": 0}})
            elif o0.type == X86_OP_IMM:
                stk[esp_d] = ("scalar",)
                local_slot_set.add(esp_d)
                written_local_slots.add(esp_d)
                ir_ops.append({"op": "mov", "dst": {"kind": "local", "slot": esp_d, "boff": 0, "sz": 4}, "src": {"kind": "imm", "val": o0.imm & 0xFFFFFFFF, "sz": 4}})
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "pop":
            o0 = ins.operands[0]
            if o0.type != X86_OP_REG or o0.reg not in _CFG_REG_INFO:
                return None
            rn, sz, _ = _CFG_REG_INFO[o0.reg]
            if sz != 4 or esp_d not in stk:
                return None
            prev_p = stk.pop(esp_d)
            regs[rn] = prev_p
            if prev_p[0] not in ("saved", "uninit") and esp_d in local_slot_set:
                ir_ops.append({"op": "mov", "dst": {"kind": "reg", "reg": rn, "sz": 4, "boff": 0}, "src": {"kind": "local", "slot": esp_d, "boff": 0, "sz": 4}})
            esp_d += 4
            if rn == "ebp":
                ebp_d = None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "sub" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[0].reg == X86_REG_ESP:
            if ins.operands[1].type != X86_OP_IMM:
                return None
            imm = ins.operands[1].imm
            if imm <= 0 or imm > 256 or (imm % 4) != 0:
                return None
            esp_d -= imm
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "add" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[0].reg == X86_REG_ESP:
            if ins.operands[1].type != X86_OP_IMM:
                return None
            esp_d += ins.operands[1].imm
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "and" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[0].reg == X86_REG_ESP:
            if ebp_d is None or ins.operands[1].type != X86_OP_IMM:
                return None
            has_al = True
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "mov" and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_REG:
            if ins.operands[0].reg == ins.operands[1].reg:
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue
            if ins.operands[0].reg == X86_REG_EBP and ins.operands[1].reg == X86_REG_ESP:
                ebp_d = esp_d
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue
            if ins.operands[0].reg == X86_REG_ESP and ins.operands[1].reg == X86_REG_EBP:
                if ebp_d is None:
                    return None
                esp_d = ebp_d
                has_al = False
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue

        if m == "leave":
            if ebp_d is None or ebp_d not in stk:
                return None
            esp_d = ebp_d
            has_al = False
            prev_p = stk.pop(esp_d)
            regs["ebp"] = prev_p
            if prev_p[0] not in ("saved", "uninit") and esp_d in local_slot_set:
                ir_ops.append({"op": "mov", "dst": {"kind": "reg", "reg": "ebp", "sz": 4, "boff": 0}, "src": {"kind": "local", "slot": esp_d, "boff": 0, "sz": 4}})
            esp_d += 4
            ebp_d = None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "jmp":
            tgt_va = ins.operands[0].imm & 0xFFFFFFFF
            ir_ops.append({"op": "jmp", "tgt": hex32(tgt_va), "is_back": idx in backedge_sources})
            if not _merge(addr_to_idx[tgt_va], esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in _CFG_JCC_SET:
            tgt_va = ins.operands[0].imm & 0xFFFFFFFF
            ir_ops.append({"op": "jcc", "jcc": m, "tgt": hex32(tgt_va), "is_back": idx in backedge_sources})
            if not _merge(addr_to_idx[tgt_va], esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        ops = ins.operands
        if (
            m == "lea"
            and len(ops) == 2
            and ops[0].type == X86_OP_REG
            and ops[0].reg == X86_REG_ESP
            and ops[1].type == X86_OP_MEM
            and ops[1].mem.base == X86_REG_ESP
            and ops[1].mem.index == X86_REG_INVALID
            and ops[1].mem.disp == 0
        ):
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue
        if m == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_MEM:
            dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
            if dst_sz != 4:
                return None
            mem = ops[1].mem
            # Multi-byte alignment NOP: `lea reg, [reg]` (disp=0, no index)
            if mem.base == ops[0].reg and mem.index == X86_REG_INVALID and mem.disp == 0:
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue
            if (mem.base == X86_REG_ESP or (mem.base == X86_REG_EBP and ebp_d is not None)) and mem.index == X86_REG_INVALID:
                lslot = (esp_d if mem.base == X86_REG_ESP else ebp_d) + mem.disp
                if lslot < 0:
                    regs[dst_r] = ("local_ptr", lslot)
                    if dst_r == "eax":
                        eax_w = 4
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
            if mem.base in _CFG_REG_INFO and mem.index == X86_REG_INVALID:
                bn = _CFG_REG_INFO[mem.base][0]
                bp = regs[bn]
                if bp[0] == "global_ptr":
                    regs[dst_r] = ("global_ptr", (bp[1] + mem.disp) & 0xFFFFFFFF)
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if bp[0] == "local_ptr":
                    lslot = bp[1] + mem.disp
                    if lslot < 0:
                        regs[dst_r] = ("local_ptr", lslot)
                        if dst_r == "eax":
                            eax_w = 4
                        if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                            return None
                        continue
                if bp[0] in ("this", "this_dyn"):
                    regs[dst_r] = ("this", bp[1] + mem.disp) if bp[0] == "this" else ("this_dyn",)
                    if dst_r == "eax":
                        eax_w = 4
                    if has_backedge or bp[0] == "this_dyn":
                        ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if bp[0] in ("arg", "arg_dyn"):
                    regs[dst_r] = ("arg", bp[1], bp[2] + mem.disp) if bp[0] == "arg" else ("arg_dyn", bp[1])
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if bp[0] in ("chain", "chain_dyn"):
                    regs[dst_r] = ("chain_dyn", bp[1]) if (bp[0] == "chain_dyn" or has_backedge) else ("chain", bp[1], bp[2] + mem.disp)
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if bp[0] in ("arg_chain", "arg_chain_dyn"):
                    regs[dst_r] = ("arg_chain_dyn", bp[1], bp[2]) if (bp[0] == "arg_chain_dyn" or has_backedge) else ("arg_chain", bp[1], bp[2], bp[3] + mem.disp)
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if bp[0] == "chain2":
                    regs[dst_r] = ("chain2", bp[1], bp[2], bp[3] + mem.disp)
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if bp[0] == "arg_chain2":
                    regs[dst_r] = ("arg_chain2", bp[1], bp[2], bp[3], bp[4] + mem.disp)
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": "", "scale": 1, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
            # Indexed pointer arithmetic: `lea reg, [this/arg + index*scale + disp]`
            if mem.base in _CFG_REG_INFO and mem.index in _CFG_REG_INFO:
                bn = _CFG_REG_INFO[mem.base][0]
                inm = _CFG_REG_INFO[mem.index][0]
                bp = regs[bn]
                ip = regs[inm]
                if bp[0] in ("this", "this_dyn", "arg", "arg_dyn") and (ip[0] == "scalar" or (ip[0] == "arg" and ip[2] == 0)) and not (bp[0] == "arg" and ip[0] == "arg" and bp[1] == ip[1]):
                    if ip[0] == "arg":
                        scalar_args.add(ip[1])
                        bounded_args.add(ip[1])
                    if bp[0] in ("this", "this_dyn"):
                        regs[dst_r] = ("this_dyn",)
                    else:
                        regs[dst_r] = ("arg_dyn", bp[1])
                    if dst_r == "eax":
                        eax_w = 4
                    ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": bn, "index": inm, "scale": mem.scale, "disp": mem.disp & 0xFFFFFFFF})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
            # Scalar address arithmetic: `lea reg, [base + index*scale + disp]`
            b_name = ""
            i_name = ""
            if mem.base != X86_REG_INVALID:
                if mem.base not in _CFG_REG_INFO:
                    return None
                bn = _CFG_REG_INFO[mem.base][0]
                bp = regs[bn]
                if bp[0] in ("uninit", "saved", "mixed", "this", "partial_low8", "partial_low16") or (bp[0] == "chain" and bp[2] != 0) or (bp[0] == "arg_chain" and bp[3] != 0):
                    return None
                if bp[0] == "arg":
                    scalar_args.add(bp[1])
                b_name = bn
            if mem.index != X86_REG_INVALID:
                if mem.index not in _CFG_REG_INFO:
                    return None
                inm = _CFG_REG_INFO[mem.index][0]
                ip = regs[inm]
                if ip[0] in ("uninit", "saved", "mixed", "this", "partial_low8", "partial_low16") or (ip[0] == "chain" and ip[2] != 0) or (ip[0] == "arg_chain" and ip[3] != 0):
                    return None
                if ip[0] == "arg":
                    scalar_args.add(ip[1])
                i_name = inm
            new_lea_p: tuple[Any, ...] = ("scalar",)
            if b_name and i_name and regs[b_name][0] == "arg" and regs[i_name][0] == "arg" and regs[b_name][1] == regs[i_name][1] and regs[b_name][2] == 0 and regs[i_name][2] == 0 and 0 <= mem.disp <= 64:
                new_lea_p = ("bounded", regs[b_name][1], 3 * (1 + mem.scale) + mem.disp)
            elif not b_name and i_name and regs[i_name][0] == "arg" and regs[i_name][2] == 0 and 0 <= mem.disp <= 64:
                new_lea_p = ("bounded", regs[i_name][1], 3 * mem.scale + mem.disp)
            elif b_name and i_name and regs[b_name][0] == "bounded" and regs[i_name][0] == "bounded" and regs[b_name][1] == regs[i_name][1] and 0 <= mem.disp <= 64:
                mv = regs[b_name][2] + regs[i_name][2] * mem.scale + mem.disp
                if mv <= 256:
                    new_lea_p = ("bounded", regs[b_name][1], mv)
            regs[dst_r] = new_lea_p
            if dst_r == "eax":
                eax_w = 4
            ir_ops.append({"op": "lea_scalar", "dst": dst_r, "base": b_name, "index": i_name, "scale": mem.scale, "disp": mem.disp & 0xFFFFFFFF})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg and ops[0].reg in _CFG_REG_INFO:
            dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
            if dst_sz < 4:
                if dst_boff != 0:
                    if regs[dst_r][0] not in ("scalar", "partial_low16"):
                        return None
                    regs[dst_r] = ("partial_low16",) if regs[dst_r][0] == "partial_low16" else ("scalar",)
                elif regs[dst_r][0] == "scalar":
                    regs[dst_r] = ("scalar",)
                else:
                    if dst_r == "eax" and regs["eax"][0] in ("this", "arg", "chain", "arg_chain", "chain2", "arg_chain2"):
                        if dst_sz == 1 and (regs["eax"][0] == "this" or (regs["eax"][0] == "arg" and regs["eax"][1] in ptr_args)):
                            eax_had_ptr = True
                        elif regs["eax"][0] != "arg":
                            eax_ptr_dirty = True
                    regs[dst_r] = ("partial_low8",) if dst_sz == 1 else ("partial_low16",)
                if dst_r == "eax":
                    eax_w = max(eax_w, dst_sz if dst_boff == 0 else 2)
            else:
                if dst_r == "eax":
                    eax_w = 4
                if dst_r == "ecx":
                    imm_ecx = 0
                regs[dst_r] = ("scalar",)
            ir_ops.append({"op": "xor_zero", "reg": dst_r, "sz": dst_sz, "boff": dst_boff})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "or" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_IMM and (ops[1].imm & 0xFFFFFFFF) == 0xFFFFFFFF:
            dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
            if dst_sz == 4:
                regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4
                ir_ops.append({"op": "or_allones", "reg": dst_r})
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue

        if m in ("mov", "movzx", "movsx") and len(ops) == 2:
            src_ir, src_p = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=(m == "mov"))
            if src_ir is None:
                return None
            if src_ir["kind"] == "this_field":
                this_field_reads_all.add(src_ir["off"])
            if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
                if dst_r == "ecx":
                    imm_ecx = (ops[1].imm & 0xFFFFFFFF) if (m == "mov" and dst_sz == 4 and ops[1].type == X86_OP_IMM) else None
                if m == "mov" and dst_sz == 4 and src_p[0] in ("this", "this_dyn", "arg", "arg_dyn", "chain", "chain_dyn", "arg_chain", "arg_chain_dyn", "chain2", "arg_chain2", "bounded", "bounded_const"):
                    regs[dst_r] = src_p
                    if dst_r == "eax":
                        eax_w = 4
                    if src_p[0] not in ("this", "this_dyn") or has_backedge:
                        ir_ops.append({"op": "mov", "dst": {"kind": "reg", "reg": dst_r, "sz": dst_sz, "boff": dst_boff}, "src": src_ir})
                else:
                    if src_p[0] == "this":
                        return None
                    if src_p[0] == "arg":
                        scalar_args.add(src_p[1])
                    if dst_sz < 4:
                        if dst_boff != 0:
                            if regs[dst_r][0] not in ("scalar", "partial_low16"):
                                return None
                            new_p = ("partial_low16",) if regs[dst_r][0] == "partial_low16" else ("scalar",)
                        elif regs[dst_r][0] in ("uninit", "saved", "this", "arg", "chain", "arg_chain", "chain2", "arg_chain2", "mixed", "partial_low8", "partial_low16"):
                            if dst_r == "eax" and regs["eax"][0] in ("this", "arg", "chain", "arg_chain", "chain2", "arg_chain2"):
                                if dst_sz == 1 and (regs["eax"][0] == "this" or (regs["eax"][0] == "arg" and regs["eax"][1] in ptr_args)):
                                    eax_had_ptr = True
                                else:
                                    eax_ptr_dirty = True
                            new_p = ("partial_low8",) if dst_sz == 1 else ("partial_low16",)
                        else:
                            new_p = ("scalar",)
                        if dst_r == "eax":
                            eax_w = max(eax_w, dst_sz if dst_boff == 0 else 2)
                        regs[dst_r] = new_p
                    else:
                        if dst_r == "eax":
                            eax_w = 4
                        if m == "mov" and ops[1].type == X86_OP_IMM:
                            imm_v = ops[1].imm & 0xFFFFFFFF
                            if _in_ranges(imm_v, data_ranges) or _read_rdata_int(rdata_secs, imm_v, 1) is not None:
                                regs[dst_r] = ("global_ptr", imm_v)
                            else:
                                regs[dst_r] = ("scalar",)
                        else:
                            regs[dst_r] = ("scalar",)
                    ir_ops.append({"op": m, "dst": {"kind": "reg", "reg": dst_r, "sz": dst_sz, "boff": dst_boff}, "src": src_ir})
            elif ops[0].type == X86_OP_MEM and m == "mov":
                dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                if dst_ir is None:
                    return None
                if dst_ir["kind"] == "local":
                    stk[dst_ir["slot"]] = src_p
                    if src_p[0] != "this":
                        ir_ops.append({"op": "mov", "dst": dst_ir, "src": src_ir})
                else:
                    if src_p[0] == "this":
                        return None
                    if src_p[0] == "arg":
                        scalar_args.add(src_p[1])
                    ir_ops.append({"op": "mov", "dst": dst_ir, "src": src_ir})
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("rep movsd", "rep movsw", "rep movsb", "movsw", "movsb", "rep stosd", "rep stosw", "rep stosb", "stosd", "stosw", "stosb") or (
            m == "movsd" and not any(o.type == X86_OP_REG and o.reg in _CFG_XMM_MAP for o in ops)
        ):
            is_rep = m.startswith("rep ")
            is_stos = "stos" in m
            unit_sz = 4 if m.endswith("d") else (2 if m.endswith("w") else 1)
            if is_rep:
                if imm_ecx is None or not (1 <= imm_ecx <= 512):
                    return None
                cnt = imm_ecx
                regs["ecx"] = ("scalar",)
                imm_ecx = 0
            else:
                cnt = 1
            nbytes = cnt * unit_sz
            dp = regs["edi"]
            if dp[0] == "this":
                doff = dp[1]
                if doff < 0 or doff + nbytes > MAX_FIELD_OFFSET:
                    return None
                writes_this = True
                max_this_bytes = max(max_this_bytes, doff + nbytes)
                for w in range(doff // 4, (doff + nbytes - 1) // 4 + 1):
                    written_words_this.add(w)
                dst_desc: dict[str, Any] = {"kind": "this", "off": doff}
                regs["edi"] = ("this", doff + nbytes)
            elif dp[0] == "this_dyn":
                uses_this_dyn = True
                writes_this = True
                max_this_bytes = max(max_this_bytes, max(512, nbytes + 256))
                for w in range(min(16, max(16, (nbytes + 3) // 4))):
                    written_words_this.add(w)
                dst_desc = {"kind": "this_dyn"}
            elif dp[0] == "arg":
                daidx, doff = dp[1], dp[2]
                if daidx > 5 or doff < 0 or doff + nbytes > MAX_FIELD_OFFSET:
                    return None
                ptr_args.add(daidx)
                writes_arg_ptrs.add(daidx)
                max_arg_bytes = max(max_arg_bytes, doff + nbytes)
                ws = written_words_arg.setdefault(daidx, set())
                for w in range(doff // 4, (doff + nbytes - 1) // 4 + 1):
                    ws.add(w)
                dst_desc = {"kind": "arg", "aidx": daidx, "off": doff}
                regs["edi"] = ("arg", daidx, doff + nbytes)
            elif dp[0] == "arg_dyn":
                daidx = dp[1]
                if daidx > 2:
                    return None
                ptr_args.add(daidx)
                writes_arg_ptrs.add(daidx)
                max_arg_bytes = max(max_arg_bytes, max(512, nbytes + 256))
                ws = written_words_arg.setdefault(daidx, set())
                for w in range(16):
                    ws.add(w)
                dst_desc = {"kind": "arg_dyn", "aidx": daidx}
            elif dp[0] == "chain":
                dpoff, doff = dp[1], dp[2]
                if doff < 0 or doff + nbytes > MAX_FIELD_OFFSET:
                    return None
                chain_ptrs.add(dpoff)
                writes_chain = True
                max_chain_bytes = max(max_chain_bytes, doff + nbytes)
                for w in range(doff // 4, (doff + nbytes - 1) // 4 + 1):
                    written_words_chain.add(w)
                dst_desc = {"kind": "chain", "poff": dpoff, "off": doff}
                regs["edi"] = ("chain", dpoff, doff + nbytes)
            else:
                return None

            if is_stos:
                ap = regs["eax"]
                if ap[0] in ("uninit", "saved", "mixed", "this", "this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn"):
                    return None
                if ap[0] == "arg":
                    scalar_args.add(ap[1])
                ir_ops.append({"op": "rep_stos", "unit": unit_sz, "count": cnt, "dst": dst_desc, "is_rep": is_rep})
            else:
                sp = regs["esi"]
                if sp[0] == "this":
                    soff = sp[1]
                    if soff < 0 or soff + nbytes > MAX_FIELD_OFFSET:
                        return None
                    this_field_reads_all.add(soff)
                    max_this_bytes = max(max_this_bytes, soff + nbytes)
                    src_desc: dict[str, Any] = {"kind": "this", "off": soff}
                    regs["esi"] = ("this", soff + nbytes)
                elif sp[0] == "this_dyn":
                    uses_this_dyn = True
                    max_this_bytes = max(max_this_bytes, max(512, nbytes + 256))
                    src_desc = {"kind": "this_dyn"}
                elif sp[0] == "arg":
                    saidx, soff = sp[1], sp[2]
                    if soff < 0 or soff + nbytes > MAX_FIELD_OFFSET:
                        return None
                    ptr_args.add(saidx)
                    arg_field_reads_all.setdefault(saidx, set()).add(soff)
                    max_arg_bytes = max(max_arg_bytes, soff + nbytes)
                    src_desc = {"kind": "arg", "aidx": saidx, "off": soff}
                    regs["esi"] = ("arg", saidx, soff + nbytes)
                elif sp[0] == "arg_dyn":
                    saidx = sp[1]
                    ptr_args.add(saidx)
                    max_arg_bytes = max(max_arg_bytes, max(512, nbytes + 256))
                    src_desc = {"kind": "arg_dyn", "aidx": saidx}
                elif sp[0] == "chain":
                    spoff, soff = sp[1], sp[2]
                    if soff < 0 or soff + nbytes > MAX_FIELD_OFFSET:
                        return None
                    chain_ptrs.add(spoff)
                    max_chain_bytes = max(max_chain_bytes, soff + nbytes)
                    src_desc = {"kind": "chain", "poff": spoff, "off": soff}
                    regs["esi"] = ("chain", spoff, soff + nbytes)
                elif sp[0] == "arg_chain":
                    saidx, spoff, soff = sp[1], sp[2], sp[3]
                    if soff < 0 or soff + nbytes > MAX_FIELD_OFFSET:
                        return None
                    arg_chain_ptrs.setdefault(saidx, set()).add(spoff)
                    max_chain_bytes = max(max_chain_bytes, soff + nbytes)
                    src_desc = {"kind": "arg_chain", "aidx": saidx, "poff": spoff, "off": soff}
                    regs["esi"] = ("arg_chain", saidx, spoff, soff + nbytes)
                else:
                    return None
                ir_ops.append({"op": "rep_movs", "unit": unit_sz, "count": cnt, "dst": dst_desc, "src": src_desc, "is_rep": is_rep})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in _CFG_SSE_OPS:
            uses_sse = True
            if m in ("xorps", "xorpd", "pxor") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg and ops[0].reg in _CFG_XMM_MAP:
                ir_ops.append({"op": "sse_zero", "dst": _CFG_XMM_MAP[ops[0].reg]})
            elif m in ("movss", "movaps", "movups", "movdqa", "movdqu", "movntps", "movntdq") and len(ops) == 2:
                if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP and m not in ("movntps", "movntdq"):
                    src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                    if src_ir is None:
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    if m in ("movaps", "movups", "movdqa", "movdqu") and (src_ir["kind"] == "xmm" or src_ir.get("sz") == 16):
                        ir_ops.append({"op": "sse_mov128_to_xmm", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
                    elif m == "movss":
                        ir_ops.append({"op": "sse_mov_to_xmm", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
                    else:
                        return None
                elif ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_XMM_MAP:
                    dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                    if dst_ir is None:
                        return None
                    if m == "movss" and dst_ir["sz"] == 4:
                        ir_ops.append({"op": "sse_store_f32", "dst": dst_ir, "src": _CFG_XMM_MAP[ops[1].reg]})
                    elif m in ("movaps", "movups", "movdqa", "movdqu", "movntps", "movntdq") and dst_ir["sz"] == 16:
                        ir_ops.append({"op": "sse_store_f128", "dst": dst_ir, "src": _CFG_XMM_MAP[ops[1].reg]})
                    else:
                        return None
                else:
                    return None
            elif m in ("movlps", "movhps") and len(ops) == 2:
                if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP and ops[1].type == X86_OP_MEM:
                    src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                    if src_ir is None or src_ir.get("sz") != 8:
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    ir_ops.append({"op": f"sse_{m}_load", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
                elif ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_XMM_MAP:
                    dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                    if dst_ir is None or dst_ir["sz"] != 8:
                        return None
                    ir_ops.append({"op": f"sse_{m}_store", "dst": dst_ir, "src": _CFG_XMM_MAP[ops[1].reg]})
                else:
                    return None
            elif m in ("movsd", "movq") and len(ops) == 2:
                if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                    src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                    if src_ir is None or (src_ir["kind"] != "xmm" and src_ir.get("sz") != 8):
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    ir_ops.append({"op": "sse_mov64_to_xmm", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir, "zero_hi": (src_ir["kind"] != "xmm" or m == "movq")})
                elif ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_XMM_MAP:
                    dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                    if dst_ir is None or dst_ir["sz"] != 8:
                        return None
                    ir_ops.append({"op": "sse_store_f64", "dst": dst_ir, "src": _CFG_XMM_MAP[ops[1].reg]})
                else:
                    return None
            elif m == "movd" and len(ops) == 2:
                if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                    src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                    if src_ir is None or src_ir.get("sz", 4) != 4:
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    ir_ops.append({"op": "sse_movd_to_xmm", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
                elif ops[1].type == X86_OP_REG and ops[1].reg in _CFG_XMM_MAP:
                    if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                        dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
                        if dst_sz != 4:
                            return None
                        regs[dst_r] = ("scalar",)
                        if dst_r == "eax":
                            eax_w = 4
                        ir_ops.append({"op": "sse_movd_from_xmm", "dst": {"kind": "reg", "reg": dst_r, "sz": 4, "boff": 0}, "src": _CFG_XMM_MAP[ops[1].reg]})
                    elif ops[0].type == X86_OP_MEM:
                        dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                        if dst_ir is None or dst_ir["sz"] != 4:
                            return None
                        ir_ops.append({"op": "sse_store_f32", "dst": dst_ir, "src": _CFG_XMM_MAP[ops[1].reg]})
                    else:
                        return None
                else:
                    return None
            elif m in ("addss", "subss", "mulss", "divss", "minss", "maxss", "sqrtss", "rsqrtss", "rcpss", "ucomiss", "comiss") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None:
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                ir_ops.append({"op": f"sse_{m}", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
            elif m in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "ucomisd", "comisd", "cvtsd2ss") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None or (src_ir["kind"] != "xmm" and src_ir.get("sz") != 8):
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                ir_ops.append({"op": f"sse_{m}", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
            elif m in ("cvtss2sd", "cvtsi2sd") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None:
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                ir_ops.append({"op": f"sse_{m}", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
            elif m == "cvttsd2si" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
                if dst_sz != 4:
                    return None
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None or (src_ir["kind"] != "xmm" and src_ir.get("sz") != 8):
                    return None
                regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4
                ir_ops.append({"op": "sse_cvttsd2si", "dst": dst_r, "src": src_ir})
            elif m in ("addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps", "rsqrtps", "rcpps", "andps", "andnps", "orps", "xorps", "andpd", "andnpd", "orpd", "xorpd", "pand", "por", "pxor", "pandn", "unpcklps", "unpckhps", "movlhps", "movhlps", "cmpltps", "cmpeqps", "cmpleps", "cmpneqps") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None or (src_ir["kind"] != "xmm" and src_ir.get("sz") != 16):
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                norm_m = {"andpd": "andps", "andnpd": "pandn", "andnps": "pandn", "orpd": "orps", "xorpd": "xorps", "pand": "andps", "por": "orps", "pxor": "xorps"}.get(m, m)
                ir_ops.append({"op": f"sse_{norm_m}", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
            elif m == "movmskps" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_XMM_MAP:
                dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
                if dst_sz != 4:
                    return None
                regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4
                ir_ops.append({"op": "sse_movmskps", "dst": dst_r, "src": _CFG_XMM_MAP[ops[1].reg]})
            elif m in ("shufps", "pshufd") and len(ops) == 3 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP and ops[2].type == X86_OP_IMM:
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None or (src_ir["kind"] != "xmm" and src_ir.get("sz") != 16):
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                ir_ops.append({"op": f"sse_{m}", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir, "imm": ops[2].imm & 0xFF})
            elif m == "cvtsi2ss" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_XMM_MAP:
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None:
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                ir_ops.append({"op": "sse_cvtsi2ss", "dst": _CFG_XMM_MAP[ops[0].reg], "src": src_ir})
            elif m == "cvttss2si" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
                if dst_sz != 4:
                    return None
                src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if src_ir is None:
                    return None
                regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4
                ir_ops.append({"op": "sse_cvttss2si", "dst": dst_r, "src": src_ir})
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "lahf":
            regs["eax"] = ("scalar",)
            eax_w = max(eax_w, 2)
            ir_ops.append({"op": "lahf"})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in _CFG_FPU_OPS:
            uses_fpu = True
            if m in ("fldz", "fld1"):
                if fpu_d >= 8:
                    return None
                fpu_d += 1
                ir_ops.append({"op": f"fpu_{m}"})
            elif m == "fld" and len(ops) == 1:
                if fpu_d >= 8:
                    return None
                if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP:
                    sti = _CFG_ST_MAP[ops[0].reg]
                    if sti >= fpu_d:
                        return None
                    fpu_d += 1
                    ir_ops.append({"op": "fpu_fld_st", "sti": sti})
                elif ops[0].type == X86_OP_MEM:
                    src_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=False)
                    if src_ir is None or src_ir.get("sz") not in (4, 8):
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    fpu_d += 1
                    ir_ops.append({"op": "fpu_fld_mem", "src": src_ir})
                else:
                    return None
            elif m == "fild" and len(ops) == 1 and ops[0].type == X86_OP_MEM:
                if fpu_d >= 8:
                    return None
                src_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=False)
                if src_ir is None or src_ir.get("sz") not in (2, 4):
                    return None
                if src_ir["kind"] == "this_field":
                    this_field_reads_all.add(src_ir["off"])
                fpu_d += 1
                ir_ops.append({"op": "fpu_fild", "src": src_ir})
            elif m in ("fst", "fstp") and len(ops) == 1:
                if fpu_d <= 0:
                    return None
                pop = (m == "fstp")
                if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP:
                    sti = _CFG_ST_MAP[ops[0].reg]
                    if sti >= fpu_d:
                        return None
                    ir_ops.append({"op": "fpu_fst_st", "sti": sti, "pop": pop})
                    if pop:
                        fpu_d -= 1
                elif ops[0].type == X86_OP_MEM:
                    dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                    if dst_ir is None or dst_ir.get("sz") not in (4, 8):
                        return None
                    ir_ops.append({"op": "fpu_fst_mem", "dst": dst_ir, "pop": pop})
                    if pop:
                        fpu_d -= 1
                else:
                    return None
            elif m in ("fabs", "fchs"):
                if fpu_d <= 0:
                    return None
                ir_ops.append({"op": f"fpu_{m}"})
            elif m == "fxch":
                sti = 1
                if len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP:
                    sti = _CFG_ST_MAP[ops[0].reg]
                if sti >= fpu_d:
                    return None
                ir_ops.append({"op": "fpu_fxch", "sti": sti})
            elif m in ("fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp"):
                pops = 2 if m.endswith("pp") else (1 if m.endswith("p") else 0)
                if len(ops) == 1 and ops[0].type == X86_OP_MEM:
                    if fpu_d < 1 or pops > 1:
                        return None
                    src_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=False)
                    if src_ir is None or src_ir.get("sz") not in (4, 8):
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    ir_ops.append({"op": "fpu_fcom_mem", "src": src_ir, "pops": pops})
                    fpu_d -= pops
                else:
                    sti = 1
                    if len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP:
                        sti = _CFG_ST_MAP[ops[0].reg]
                    if sti >= fpu_d or fpu_d < pops:
                        return None
                    ir_ops.append({"op": "fpu_fcom_st", "sti": sti, "pops": pops})
                    fpu_d -= pops
            elif m == "fnstsw" and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_AX:
                if regs["eax"][0] in ("this", "arg", "chain", "arg_chain"):
                    eax_ptr_dirty = True
                regs["eax"] = ("scalar",) if regs["eax"][0] == "scalar" else ("partial_low16",)
                eax_w = max(eax_w, 2)
                ir_ops.append({"op": "fpu_fnstsw"})
            elif m == "fistp" and len(ops) == 1 and ops[0].type == X86_OP_MEM:
                if fpu_d <= 0:
                    return None
                dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                if dst_ir is None or dst_ir.get("sz") not in (2, 4):
                    return None
                ir_ops.append({"op": "fpu_fistp", "dst": dst_ir})
                fpu_d -= 1
            elif m in ("fcompi", "fcomi", "fcomip", "fucomi", "fucomip", "fucompi"):
                sti = 1
                if len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP:
                    sti = _CFG_ST_MAP[ops[0].reg]
                elif len(ops) == 2 and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_ST_MAP:
                    sti = _CFG_ST_MAP[ops[1].reg]
                if sti >= fpu_d:
                    return None
                pop = m in ("fcompi", "fcomip", "fucomip", "fucompi")
                ir_ops.append({"op": "fpu_fcomi", "sti": sti, "pop": pop})
                if pop:
                    fpu_d -= 1
            elif m in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp"):
                pop = m.endswith("p")
                base_op = m[:-1] if pop else m
                if len(ops) == 1 and ops[0].type == X86_OP_MEM:
                    if fpu_d <= 0 or pop:
                        return None
                    src_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=False)
                    if src_ir is None or src_ir.get("sz") not in (4, 8):
                        return None
                    if src_ir["kind"] == "this_field":
                        this_field_reads_all.add(src_ir["off"])
                    ir_ops.append({"op": "fpu_bin_mem", "fop": base_op, "src": src_ir})
                elif len(ops) == 0 and pop:
                    if fpu_d < 2:
                        return None
                    ir_ops.append({"op": "fpu_bin_st", "fop": base_op, "dst_sti": 1, "src_sti": 0, "pop": True})
                    fpu_d -= 1
                elif len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP:
                    sti = _CFG_ST_MAP[ops[0].reg]
                    if sti >= fpu_d:
                        return None
                    if pop:
                        ir_ops.append({"op": "fpu_bin_st", "fop": base_op, "dst_sti": sti, "src_sti": 0, "pop": True})
                        fpu_d -= 1
                    else:
                        ir_ops.append({"op": "fpu_bin_st", "fop": base_op, "dst_sti": 0, "src_sti": sti, "pop": False})
                elif len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg in _CFG_ST_MAP and ops[1].reg in _CFG_ST_MAP:
                    d_i = _CFG_ST_MAP[ops[0].reg]
                    s_i = _CFG_ST_MAP[ops[1].reg]
                    if d_i >= fpu_d or s_i >= fpu_d:
                        return None
                    ir_ops.append({"op": "fpu_bin_st", "fop": base_op, "dst_sti": d_i, "src_sti": s_i, "pop": pop})
                    if pop:
                        fpu_d -= 1
                else:
                    return None
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("cmp", "test") and len(ops) == 2:
            # Handle null-check on pointer registers: `test ptr, ptr` or `cmp ptr, 0`
            if (
                m == "test"
                and ops[0].type == X86_OP_REG
                and ops[1].type == X86_OP_REG
                and ops[0].reg == ops[1].reg
                and ops[0].reg in _CFG_REG_INFO
            ):
                rn, sz, _ = _CFG_REG_INFO[ops[0].reg]
                rp = regs[rn]
                if sz == 4 and (rp[0] in ("this", "this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn") or (rp[0] == "arg" and rp[1] in ptr_args) or (rp[0] == "chain" and rp[1] in chain_ptrs) or (rp[0] == "arg_chain" and rp[2] in arg_chain_ptrs.get(rp[1], set())) or (rp[0] == "chain2" and (rp[1], rp[2]) in chain2_ptrs) or (rp[0] == "arg_chain2" and (rp[2], rp[3]) in arg_chain2_ptrs.get(rp[1], set()))):
                    ir_ops.append({"op": "cmp_ptr_nonnull"})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if sz == 4 and ((rp[0] == "arg" and rp[2] == 0) or (rp[0] == "chain" and rp[2] == 0) or (rp[0] == "arg_chain" and rp[3] == 0) or (rp[0] == "chain2" and rp[3] == 0) or (rp[0] == "arg_chain2" and rp[4] == 0)):
                    deferred_nullchecks.append((len(ir_ops), rp[0], rp))
                    ir_ops.append({"op": "test", "a": {"kind": "reg", "reg": rn, "sz": 4, "boff": 0}, "b": {"kind": "reg", "reg": rn, "sz": 4, "boff": 0}, "sz": 4})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
            if m == "cmp" and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_IMM and ops[1].imm == 0:
                rn, sz, _ = _CFG_REG_INFO[ops[0].reg]
                rp = regs[rn]
                if sz == 4 and (rp[0] in ("this", "this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn") or (rp[0] == "arg" and rp[1] in ptr_args) or (rp[0] == "chain" and rp[1] in chain_ptrs) or (rp[0] == "arg_chain" and rp[2] in arg_chain_ptrs.get(rp[1], set())) or (rp[0] == "chain2" and (rp[1], rp[2]) in chain2_ptrs) or (rp[0] == "arg_chain2" and (rp[2], rp[3]) in arg_chain2_ptrs.get(rp[1], set()))):
                    ir_ops.append({"op": "cmp_ptr_nonnull"})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if sz == 4 and ((rp[0] == "arg" and rp[2] == 0) or (rp[0] == "chain" and rp[2] == 0) or (rp[0] == "arg_chain" and rp[3] == 0) or (rp[0] == "chain2" and rp[3] == 0) or (rp[0] == "arg_chain2" and rp[4] == 0)):
                    deferred_nullchecks.append((len(ir_ops), rp[0], rp))
                    ir_ops.append({"op": "cmp", "a": {"kind": "reg", "reg": rn, "sz": 4, "boff": 0}, "b": {"kind": "imm", "val": 0, "sz": 4}, "sz": 4})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
            if m == "cmp" and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].reg in _CFG_REG_INFO:
                r0, sz0, _ = _CFG_REG_INFO[ops[0].reg]
                r1, sz1, _ = _CFG_REG_INFO[ops[1].reg]
                if sz0 == 4 and sz1 == 4:
                    p0, p1 = regs[r0], regs[r1]
                    same_this = p0[0] in ("this", "this_dyn") and p1[0] in ("this", "this_dyn")
                    same_arg = p0[0] in ("arg", "arg_dyn") and p1[0] in ("arg", "arg_dyn") and p0[1] == p1[1]
                    same_chain = p0[0] in ("chain", "chain_dyn") and p1[0] in ("chain", "chain_dyn") and p0[1] == p1[1]
                    same_arg_chain = p0[0] in ("arg_chain", "arg_chain_dyn") and p1[0] in ("arg_chain", "arg_chain_dyn") and p0[1] == p1[1] and p0[2] == p1[2]
                    diff_arg_range = p0[0] in ("arg", "arg_dyn") and p1[0] in ("arg", "arg_dyn") and p0[1] != p1[1]
                    if same_this or same_arg or same_chain or same_arg_chain or diff_arg_range:
                        if diff_arg_range:
                            ptr_args.add(p0[1])
                            ptr_args.add(p1[1])
                            range_cmp_pairs.append((p0[1], p1[1]))
                        ir_ops.append({"op": "cmp", "a": {"kind": "reg", "reg": r0, "sz": 4, "boff": 0}, "b": {"kind": "reg", "reg": r1, "sz": 4, "boff": 0}, "sz": 4})
                        if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                            return None
                        continue
            if m == "cmp" and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_MEM:
                r0, sz0, _ = _CFG_REG_INFO[ops[0].reg]
                p0 = regs[r0]
                if sz0 == 4 and p0[0] in ("arg", "arg_dyn"):
                    mc1 = _classify_mem(ops[1], esp_d, ebp_d, has_al, regs, is_write=False)
                    if mc1 is not None and mc1["kind"] == "arg_slot" and mc1["sz"] == 4 and mc1["boff"] == 0 and mc1["aidx"] != p0[1]:
                        ptr_args.add(p0[1])
                        ptr_args.add(mc1["aidx"])
                        range_cmp_pairs.append((p0[1], mc1["aidx"]))
                        ir_ops.append({"op": "cmp", "a": {"kind": "reg", "reg": r0, "sz": 4, "boff": 0}, "b": mc1, "sz": 4})
                        if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                            return None
                        continue
            if m == "cmp" and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO:
                r1, sz1, _ = _CFG_REG_INFO[ops[1].reg]
                p1 = regs[r1]
                if sz1 == 4 and p1[0] in ("arg", "arg_dyn"):
                    mc0 = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=False)
                    if mc0 is not None and mc0["kind"] == "arg_slot" and mc0["sz"] == 4 and mc0["boff"] == 0 and mc0["aidx"] != p1[1]:
                        ptr_args.add(mc0["aidx"])
                        ptr_args.add(p1[1])
                        range_cmp_pairs.append((mc0["aidx"], p1[1]))
                        ir_ops.append({"op": "cmp", "a": mc0, "b": {"kind": "reg", "reg": r1, "sz": 4, "boff": 0}, "sz": 4})
                        if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                            return None
                        continue

            a_ir, _ = _op_read(ops[0], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            b_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if a_ir is None or b_ir is None:
                return None
            if a_ir["kind"] == "this_field":
                this_field_reads_all.add(a_ir["off"])
            if b_ir["kind"] == "this_field":
                this_field_reads_all.add(b_ir["off"])
            sz = a_ir.get("sz", 4)
            ir_ops.append({"op": m, "a": a_ir, "b": b_ir, "sz": sz})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in _CFG_SETCC_SET and len(ops) == 1:
            if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
                if dst_sz != 1:
                    return None
                if dst_boff != 0:
                    if regs[dst_r][0] not in ("scalar", "partial_low16"):
                        return None
                    regs[dst_r] = ("partial_low16",) if regs[dst_r][0] == "partial_low16" else ("scalar",)
                elif regs[dst_r][0] == "scalar":
                    regs[dst_r] = ("scalar",)
                else:
                    if dst_r == "eax" and regs["eax"][0] in ("this", "arg", "chain", "arg_chain", "chain2", "arg_chain2"):
                        if regs["eax"][0] == "this" or (regs["eax"][0] == "arg" and regs["eax"][1] in ptr_args):
                            eax_had_ptr = True
                        elif regs["eax"][0] != "arg":
                            eax_ptr_dirty = True
                    regs[dst_r] = ("partial_low8",)
                if dst_r == "eax":
                    eax_w = max(eax_w, 1 if dst_boff == 0 else 2)
                ir_ops.append({"op": "setcc", "cc": m[3:], "dst": {"kind": "reg", "reg": dst_r, "sz": 1, "boff": dst_boff}})
            elif ops[0].type == X86_OP_MEM:
                dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                if dst_ir is None or dst_ir["sz"] != 1:
                    return None
                ir_ops.append({"op": "setcc", "cc": m[3:], "dst": dst_ir})
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in _CFG_CMOV_SET and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
            dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
            if dst_sz != 4 or regs[dst_r][0] in ("uninit", "saved", "mixed", "this") or (regs[dst_r][0] == "chain" and regs[dst_r][2] != 0) or (regs[dst_r][0] == "arg_chain" and regs[dst_r][3] != 0):
                return None
            src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if src_ir is None:
                return None
            if src_ir["kind"] == "this_field":
                this_field_reads_all.add(src_ir["off"])
            regs[dst_r] = ("scalar",)
            if dst_r == "eax":
                eax_w = 4
            ir_ops.append({"op": "cmovcc", "cc": m[4:], "dst": dst_r, "src": src_ir})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "cdq":
            if regs["eax"][0] in ("uninit", "saved", "mixed", "this", "partial_low8", "partial_low16"):
                return None
            regs["edx"] = ("scalar",)
            ir_ops.append({"op": "cdq"})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("cwde", "cbw"):
            if m == "cwde":
                if regs["eax"][0] not in ("scalar", "partial_low16"):
                    return None
                regs["eax"] = ("scalar",)
                eax_w = 4
            else:
                if regs["eax"][0] not in ("scalar", "partial_low8", "partial_low16"):
                    return None
                regs["eax"] = ("scalar",) if regs["eax"][0] == "scalar" else ("partial_low16",)
                eax_w = max(eax_w, 2)
            ir_ops.append({"op": m})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("mul", "imul", "div", "idiv") and len(ops) == 1:
            if regs["eax"][0] in ("uninit", "saved", "mixed", "this", "partial_low8", "partial_low16"):
                return None
            if m in ("div", "idiv") and regs["edx"][0] in ("uninit", "saved", "mixed", "this", "partial_low8", "partial_low16"):
                return None
            src_ir, src_p = _op_read(ops[0], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if src_ir is None or src_ir.get("sz", 4) != 4:
                return None
            if m in ("div", "idiv") and src_p[0] == "arg":
                div_args.add(src_p[1])
            if src_ir["kind"] == "this_field":
                this_field_reads_all.add(src_ir["off"])
            regs["eax"] = ("scalar",)
            regs["edx"] = ("scalar",)
            eax_w = 4
            ir_ops.append({"op": f"{m}1", "src": src_ir})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("bsr", "bsf") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
            dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
            if dst_sz != 4:
                return None
            src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if src_ir is None or src_ir.get("sz", 4) != 4:
                return None
            if src_ir["kind"] == "this_field":
                this_field_reads_all.add(src_ir["off"])
            regs[dst_r] = ("scalar",)
            if dst_r == "eax":
                eax_w = 4
            ir_ops.append({"op": m, "dst": dst_r, "src": src_ir})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "xchg" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].reg in _CFG_REG_INFO:
            r0, sz0, bo0 = _CFG_REG_INFO[ops[0].reg]
            r1, sz1, bo1 = _CFG_REG_INFO[ops[1].reg]
            if sz0 != sz1 or sz0 != 4:
                return None
            if regs[r0][0] in ("uninit", "saved", "mixed") or regs[r1][0] in ("uninit", "saved", "mixed"):
                return None
            regs[r0], regs[r1] = regs[r1], regs[r0]
            if r0 == "eax" or r1 == "eax":
                eax_w = 4
            if regs[r0][0] != "this" and regs[r1][0] != "this":
                ir_ops.append({"op": "xchg", "r0": r0, "r1": r1})
            elif regs[r0][0] == "this" and regs[r1][0] == "this":
                pass
            else:
                # One is `this` and one is scalar/ptr: swap scalar value into the non-this reg
                if regs[r0][0] != "this":
                    ir_ops.append({"op": "mov", "dst": {"kind": "reg", "reg": r0, "sz": 4, "boff": 0}, "src": {"kind": "reg", "reg": r1, "sz": 4, "boff": 0}})
                else:
                    ir_ops.append({"op": "mov", "dst": {"kind": "reg", "reg": r1, "sz": 4, "boff": 0}, "src": {"kind": "reg", "reg": r0, "sz": 4, "boff": 0}})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("bt", "bts", "btr", "btc") and len(ops) == 2:
            if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                a_ir, _ = _op_read(ops[0], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                b_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                if a_ir is None or b_ir is None or a_ir.get("sz", 4) != 4:
                    return None
                ir_ops.append({"op": m, "dst": a_ir, "bit": b_ir})
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue
            return None

        if m in ("shld", "shrd") and len(ops) == 3 and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
            dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
            if dst_sz != 4:
                return None
            a_ir, _ = _op_read(ops[0], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            b_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            c_ir, _ = _op_read(ops[2], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if a_ir is None or b_ir is None or c_ir is None:
                return None
            regs[dst_r] = ("scalar",)
            if dst_r == "eax":
                eax_w = 4
            ir_ops.append({"op": m, "dst": dst_r, "src": b_ir, "cnt": c_ir})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("xadd", "lock xadd") and len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO:
            dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
            src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if dst_ir is None or src_ir is None or dst_ir["sz"] != src_ir["sz"]:
                return None
            dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[1].reg]
            if dst_ir["kind"] == "this_field":
                this_field_reads_all.add(dst_ir["off"])
            regs[dst_r] = ("scalar",) if dst_sz == 4 else ("partial_low8" if dst_sz == 1 else "partial_low16",)
            if dst_r == "eax":
                eax_w = max(eax_w, dst_sz)
            ir_ops.append({"op": "xadd", "dst": dst_ir, "reg": {"kind": "reg", "reg": dst_r, "sz": dst_sz, "boff": dst_boff}})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("cmpxchg", "lock cmpxchg") and len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_REG and ops[1].reg in _CFG_REG_INFO:
            if regs["eax"][0] in ("uninit", "saved", "mixed", "this"):
                return None
            dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
            src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if dst_ir is None or src_ir is None or dst_ir["sz"] != src_ir["sz"] or dst_ir["sz"] != 4:
                return None
            if dst_ir["kind"] == "this_field":
                this_field_reads_all.add(dst_ir["off"])
            regs["eax"] = ("scalar",)
            eax_w = 4
            ir_ops.append({"op": "cmpxchg", "dst": dst_ir, "src": src_ir})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("inc", "dec", "lock inc", "lock dec", "neg", "not", "bswap") and len(ops) == 1:
            base_m = m[5:] if m.startswith("lock ") else m
            if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and not m.startswith("lock "):
                dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
                if regs[dst_r][0] in ("uninit", "saved", "mixed", "this") or (regs[dst_r][0] == "chain" and regs[dst_r][2] != 0) or (regs[dst_r][0] == "arg_chain" and regs[dst_r][3] != 0):
                    return None
                if regs[dst_r][0] == "arg":
                    scalar_args.add(regs[dst_r][1])
                if dst_sz < 4 and regs[dst_r][0] in ("partial_low8", "partial_low16"):
                    pass
                elif base_m == "and" and dst_sz == 4 and ops[1].type == X86_OP_IMM and 0 <= (ops[1].imm & 0xFFFFFFFF) <= 255:
                    regs[dst_r] = ("bounded_const", ops[1].imm & 0xFFFFFFFF)
                elif base_m == "shr" and dst_sz == 4 and ops[1].type == X86_OP_IMM and 24 <= (ops[1].imm & 0xFFFFFFFF) <= 31:
                    regs[dst_r] = ("bounded_const", 0xFFFFFFFF >> (ops[1].imm & 0xFFFFFFFF))
                elif base_m in ("shl", "sal") and dst_sz == 4 and ops[1].type == X86_OP_IMM and 1 <= ops[1].imm <= 4:
                    if regs[dst_r][0] == "arg" and regs[dst_r][2] == 0:
                        regs[dst_r] = ("bounded", regs[dst_r][1], 3 << ops[1].imm)
                    elif regs[dst_r][0] == "bounded" and (regs[dst_r][2] << ops[1].imm) <= 256:
                        regs[dst_r] = ("bounded", regs[dst_r][1], regs[dst_r][2] << ops[1].imm)
                    elif regs[dst_r][0] == "bounded_const" and (regs[dst_r][1] << ops[1].imm) <= 256:
                        regs[dst_r] = ("bounded_const", regs[dst_r][1] << ops[1].imm)
                    else:
                        regs[dst_r] = ("scalar",)
                else:
                    regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4 if dst_sz == 4 else max(eax_w, 1)
                ir_ops.append({"op": base_m, "dst": {"kind": "reg", "reg": dst_r, "sz": dst_sz, "boff": dst_boff}})
            elif ops[0].type == X86_OP_MEM and base_m != "bswap":
                dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                if dst_ir is None:
                    return None
                if dst_ir["kind"] == "this_field":
                    this_field_reads_all.add(dst_ir["off"])
                ir_ops.append({"op": base_m, "dst": dst_ir})
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m == "imul" and len(ops) in (2, 3) and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
            dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
            if dst_sz != 4:
                return None
            if len(ops) == 2:
                a_ir, _ = _op_read(ops[0], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                b_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            else:
                a_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
                b_ir, _ = _op_read(ops[2], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if a_ir is None or b_ir is None:
                return None
            if a_ir["kind"] == "this_field":
                this_field_reads_all.add(a_ir["off"])
            if b_ir["kind"] == "this_field":
                this_field_reads_all.add(b_ir["off"])
            regs[dst_r] = ("scalar",)
            if dst_r == "eax":
                eax_w = 4
            ir_ops.append({"op": "imul", "dst": dst_r, "a": a_ir, "b": b_ir})
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        if m in ("add", "sub", "and", "or", "xor", "lock add", "lock sub", "lock and", "lock or", "sbb", "adc", "shl", "sal", "shr", "sar", "rol", "ror") and len(ops) == 2:
            base_m = m[5:] if m.startswith("lock ") else m
            # Handle `add/sub ptr_reg, imm` for `this`/`this_dyn`/`arg`/`arg_dyn`
            if base_m in ("add", "sub") and not m.startswith("lock ") and ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].type == X86_OP_IMM:
                dst_r, dst_sz, _ = _CFG_REG_INFO[ops[0].reg]
                if dst_sz == 4 and regs[dst_r][0] in ("this", "this_dyn", "arg_dyn"):
                    d = ops[1].imm if m == "add" else -ops[1].imm
                    if regs[dst_r][0] == "this":
                        regs[dst_r] = ("this", regs[dst_r][1] + d)
                    if has_backedge or regs[dst_r][0] in ("this_dyn", "arg_dyn"):
                        ir_ops.append({"op": m, "dst": {"kind": "reg", "reg": dst_r, "sz": 4, "boff": 0}, "src": {"kind": "imm", "val": ops[1].imm & 0xFFFFFFFF, "sz": 4}})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if dst_sz == 4 and regs[dst_r][0] == "arg":
                    d = ops[1].imm if m == "add" else -ops[1].imm
                    regs[dst_r] = ("arg", regs[dst_r][1], regs[dst_r][2] + d)
                    ir_ops.append({"op": m, "dst": {"kind": "reg", "reg": dst_r, "sz": 4, "boff": 0}, "src": {"kind": "imm", "val": ops[1].imm & 0xFFFFFFFF, "sz": 4}})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if dst_sz == 4 and regs[dst_r][0] in ("chain", "chain_dyn"):
                    d = ops[1].imm if m == "add" else -ops[1].imm
                    regs[dst_r] = ("chain_dyn", regs[dst_r][1]) if (regs[dst_r][0] == "chain_dyn" or has_backedge) else ("chain", regs[dst_r][1], regs[dst_r][2] + d)
                    ir_ops.append({"op": m, "dst": {"kind": "reg", "reg": dst_r, "sz": 4, "boff": 0}, "src": {"kind": "imm", "val": ops[1].imm & 0xFFFFFFFF, "sz": 4}})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
                if dst_sz == 4 and regs[dst_r][0] in ("arg_chain", "arg_chain_dyn"):
                    d = ops[1].imm if m == "add" else -ops[1].imm
                    regs[dst_r] = ("arg_chain_dyn", regs[dst_r][1], regs[dst_r][2]) if (regs[dst_r][0] == "arg_chain_dyn" or has_backedge) else ("arg_chain", regs[dst_r][1], regs[dst_r][2], regs[dst_r][3] + d)
                    ir_ops.append({"op": m, "dst": {"kind": "reg", "reg": dst_r, "sz": 4, "boff": 0}, "src": {"kind": "imm", "val": ops[1].imm & 0xFFFFFFFF, "sz": 4}})
                    if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                        return None
                    continue
            # Handle `sub ptr1, ptr2` when both are offsets into the same base
            if m == "sub" and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO and ops[1].reg in _CFG_REG_INFO:
                r0, sz0, _ = _CFG_REG_INFO[ops[0].reg]
                r1, sz1, _ = _CFG_REG_INFO[ops[1].reg]
                if sz0 == 4 and sz1 == 4:
                    p0, p1 = regs[r0], regs[r1]
                    same_this = p0[0] in ("this", "this_dyn") and p1[0] in ("this", "this_dyn")
                    same_arg = p0[0] in ("arg", "arg_dyn") and p1[0] in ("arg", "arg_dyn") and p0[1] == p1[1]
                    diff_arg_range = p0[0] in ("arg", "arg_dyn") and p1[0] in ("arg", "arg_dyn") and p0[1] != p1[1]
                    if same_this or same_arg or diff_arg_range:
                        if diff_arg_range:
                            ptr_args.add(p0[1])
                            ptr_args.add(p1[1])
                            range_cmp_pairs.append((p1[1], p0[1]))
                        regs[r0] = ("scalar",)
                        if r0 == "eax":
                            eax_w = 4
                        ir_ops.append({"op": "sub", "dst": {"kind": "reg", "reg": r0, "sz": 4, "boff": 0}, "src": {"kind": "reg", "reg": r1, "sz": 4, "boff": 0}})
                        if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                            return None
                        continue
            # Special idiom: `sbb reg, reg` (does not depend on reg's prior value!)
            if m == "sbb" and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg and ops[0].reg in _CFG_REG_INFO:
                dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
                regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4 if dst_sz == 4 else max(eax_w, 1)
                ir_ops.append({"op": "sbb_self", "reg": dst_r, "sz": dst_sz, "boff": dst_boff})
                if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                    return None
                continue

            src_ir, _ = _op_read(ops[1], esp_d, ebp_d, has_al, regs, allow_ptr=False)
            if src_ir is None:
                return None
            if src_ir["kind"] == "this_field":
                this_field_reads_all.add(src_ir["off"])
            if ops[0].type == X86_OP_REG and ops[0].reg in _CFG_REG_INFO:
                dst_r, dst_sz, dst_boff = _CFG_REG_INFO[ops[0].reg]
                if regs[dst_r][0] in ("uninit", "saved", "mixed", "this") or (regs[dst_r][0] == "chain" and regs[dst_r][2] != 0) or (regs[dst_r][0] == "arg_chain" and regs[dst_r][3] != 0):
                    return None
                if regs[dst_r][0] == "arg":
                    scalar_args.add(regs[dst_r][1])
                if dst_sz < 4 and regs[dst_r][0] in ("partial_low8", "partial_low16"):
                    pass
                elif base_m == "and" and dst_sz == 4 and ops[1].type == X86_OP_IMM and 0 <= (ops[1].imm & 0xFFFFFFFF) <= 255:
                    regs[dst_r] = ("bounded_const", ops[1].imm & 0xFFFFFFFF)
                elif base_m == "shr" and dst_sz == 4 and ops[1].type == X86_OP_IMM and 24 <= (ops[1].imm & 0xFFFFFFFF) <= 31:
                    regs[dst_r] = ("bounded_const", 0xFFFFFFFF >> (ops[1].imm & 0xFFFFFFFF))
                elif base_m in ("shl", "sal") and dst_sz == 4 and ops[1].type == X86_OP_IMM and 1 <= ops[1].imm <= 4:
                    if regs[dst_r][0] == "arg" and regs[dst_r][2] == 0:
                        regs[dst_r] = ("bounded", regs[dst_r][1], 3 << ops[1].imm)
                    elif regs[dst_r][0] == "bounded" and (regs[dst_r][2] << ops[1].imm) <= 256:
                        regs[dst_r] = ("bounded", regs[dst_r][1], regs[dst_r][2] << ops[1].imm)
                    elif regs[dst_r][0] == "bounded_const" and (regs[dst_r][1] << ops[1].imm) <= 256:
                        regs[dst_r] = ("bounded_const", regs[dst_r][1] << ops[1].imm)
                    else:
                        regs[dst_r] = ("scalar",)
                else:
                    regs[dst_r] = ("scalar",)
                if dst_r == "eax":
                    eax_w = 4 if dst_sz == 4 else max(eax_w, 1)
                ir_ops.append({"op": m, "dst": {"kind": "reg", "reg": dst_r, "sz": dst_sz, "boff": dst_boff}, "src": src_ir})
            elif ops[0].type == X86_OP_MEM:
                dst_ir = _classify_mem(ops[0], esp_d, ebp_d, has_al, regs, is_write=True)
                if dst_ir is None:
                    return None
                if dst_ir["kind"] == "this_field":
                    this_field_reads_all.add(dst_ir["off"])
                ir_ops.append({"op": base_m, "dst": dst_ir, "src": src_ir})
            else:
                return None
            if idx + 1 < n and not _merge(idx + 1, esp_d, ebp_d, has_al, regs, eax_w, stk):
                return None
            continue

        return None

    # Final validation checks
    needs_zero_sentinel = False
    verified_ranges: list[tuple[int, int, int]] = []
    if has_backedge:
        if not df_final_done:
            return None
        if has_real_cycle:
            loop_safe, needs_zero_sentinel, verified_ranges = _backedges_safe_to_terminate(
                insns, real_backedges, entry_regs, scalar_args, range_cmp_pairs
            )
            if not loop_safe:
                return None
            if needs_zero_sentinel and (writes_this or writes_arg_ptrs):
                return None
            for a_i in range(max(ret_imm // 4, max_arg_idx + 1)):
                if a_i not in ptr_args:
                    bounded_args.add(a_i)
    if div_args:
        bounded_args -= div_args
    arg_range_ends: dict[int, tuple[int, int]] = {}
    for a_beg, a_end, stride in verified_ranges:
        rbytes = stride * 3
        if a_end in arg_range_ends and arg_range_ends[a_end] != (a_beg, rbytes):
            return None
        arg_range_ends[a_end] = (a_beg, rbytes)
    for a0, a1 in range_cmp_pairs:
        if a1 in arg_range_ends and arg_range_ends[a1][0] == a0:
            continue
        if a0 in arg_range_ends and arg_range_ends[a0][0] == a1:
            continue
        if a1 not in arg_range_ends and a1 not in writes_arg_ptrs:
            arg_range_ends[a1] = (a0, 16)
        elif a0 not in arg_range_ends and a0 not in writes_arg_ptrs:
            arg_range_ends[a0] = (a1, 16)
        else:
            return None
    if arg_range_ends:
        beg_set = {v[0] for v in arg_range_ends.values()}
        for end_a, (beg_a, rbytes) in arg_range_ends.items():
            if end_a in writes_arg_ptrs or end_a in beg_set or end_a in arg_chain_ptrs or end_a in arg_chain2_ptrs:
                return None
            if beg_a in arg_chain_ptrs or beg_a in arg_chain2_ptrs:
                return None
            max_arg_bytes = max(max_arg_bytes, rbytes + 256)
    for nc_idx, nc_kind, nc_rp in deferred_nullchecks:
        is_ptr_nc = (
            (nc_kind == "arg" and nc_rp[1] in ptr_args)
            or (nc_kind == "chain" and nc_rp[1] in chain_ptrs)
            or (nc_kind == "arg_chain" and nc_rp[2] in arg_chain_ptrs.get(nc_rp[1], set()))
            or (nc_kind == "chain2" and (nc_rp[1], nc_rp[2]) in chain2_ptrs)
            or (nc_kind == "arg_chain2" and (nc_rp[2], nc_rp[3]) in arg_chain2_ptrs.get(nc_rp[1], set()))
        )
        if is_ptr_nc:
            ir_ops[nc_idx] = {"op": "cmp_ptr_nonnull"}
        elif nc_kind == "arg":
            scalar_args.add(nc_rp[1])
    if ptr_args & scalar_args:
        return None
    if (writes_chain and len(chain_ptrs) > 1) or len(chain_ptrs) > 8 or len(chain2_ptrs) > 1:
        return None
    if chain2_ptrs:
        c2_p1, c2_p2 = next(iter(chain2_ptrs))
        if (chain_ptrs and chain_ptrs != {c2_p1}) or writes_this or writes_chain:
            return None
        if any(off != c2_p1 for off in this_field_reads_all):
            return None
        if any(off != c2_p2 for off in chain_field_reads_all):
            return None
    elif chain_ptrs:
        # Ensure we didn't read non-chain scalar fields from `this` when `self` is a ChainHost.
        if any(off not in chain_ptrs for off in this_field_reads_all) or writes_this:
            return None
    for aidx_c2, pairs_c2 in arg_chain2_ptrs.items():
        if len(pairs_c2) > 1 or aidx_c2 in writes_arg_ptrs:
            return None
        ac2_p1, ac2_p2 = next(iter(pairs_c2))
        if aidx_c2 in arg_chain_ptrs and arg_chain_ptrs[aidx_c2] != {ac2_p1}:
            return None
        if any(off != ac2_p1 for off in arg_field_reads_all.get(aidx_c2, set())):
            return None
        if any(off != ac2_p2 for off in arg_chain_field_reads_all.get(aidx_c2, set())):
            return None
    for aidx_c, poffs_c in arg_chain_ptrs.items():
        if aidx_c in arg_chain2_ptrs:
            continue
        if len(poffs_c) > 8 or (aidx_c in writes_arg_chains and len(poffs_c) > 1) or aidx_c in writes_arg_ptrs:
            return None
        if any(off not in poffs_c for off in arg_field_reads_all.get(aidx_c, set())):
            return None
    if writes_this and (writes_arg_ptrs or writes_chain or writes_arg_chains):
        return None
    if writes_chain and (writes_arg_ptrs or writes_arg_chains):
        return None
    if writes_arg_chains and (writes_arg_ptrs or len(writes_arg_chains) > 1):
        return None
    if len(writes_arg_ptrs) > 4:
        return None
    this_base_pad = 0
    if min_this_off < 0:
        if chain_ptrs or chain2_ptrs or uses_this_dyn:
            return None
        this_base_pad = ((-min_this_off + 3) // 4) * 4
        max_this_bytes = max(max_this_bytes + this_base_pad, this_base_pad + 4)
        written_words_this = {w + (this_base_pad // 4) for w in written_words_this}
    arg_base_pads: dict[int, int] = {}
    for a_pad_idx, m_off in min_arg_off.items():
        if m_off < 0:
            if a_pad_idx in arg_chain_ptrs or a_pad_idx in arg_chain2_ptrs or a_pad_idx in arg_range_ends or a_pad_idx in {v[0] for v in arg_range_ends.values()}:
                return None
            apad = ((-m_off + 3) // 4) * 4
            arg_base_pads[a_pad_idx] = apad
            max_arg_bytes = max(max_arg_bytes + apad, apad + 256)
            if a_pad_idx in written_words_arg:
                written_words_arg[a_pad_idx] = {w + (apad // 4) for w in written_words_arg[a_pad_idx]}
    if not ret_kinds:
        return None

    # Determine unified return kind
    is_mut = writes_this or bool(writes_arg_ptrs) or writes_chain or bool(writes_arg_chains)
    if len(ret_kinds) == 1:
        ret_kind = next(iter(ret_kinds))
    elif ret_kinds == {"u8", "u32"}:
        # Mixed al-only and full-eax returns -> treat as u8 if read-only, void if mutator
        ret_kind = "u8"
    elif (is_mut or writes_globals) and "f32" not in ret_kinds:
        ret_kind = "void"
    else:
        return None
    if ret_kind == "void_mut_only":
        if not (is_mut or writes_globals):
            return None
        ret_kind = "void"

    if writes_globals and is_mut:
        return None
    mut_arg_indices = sorted(writes_arg_ptrs)
    mut_arg_idx = mut_arg_indices[0] if mut_arg_indices else -1
    mut_arg_chain_idx = next(iter(writes_arg_chains)) if writes_arg_chains else -1
    if writes_globals:
        if ret_kind not in ("void", "u32", "u16", "u8"):
            return None
        if ret_kind in ("u8", "u16"):
            ret_kind = "void"
        fam = "leaf_cfg_mutate_globals"
        written_words = []
    elif is_mut:
        if ret_kind == "f32":
            return None
        # For mutators, only extract return value if full 32-bit or pointer; treat al/ax-only as void.
        if ret_kind in ("u8", "u16"):
            ret_kind = "void"
        if writes_this:
            fam = "leaf_cfg_mutate_this"
            written_words = sorted(written_words_this)
            if ret_kind == "arg0_ptr":
                ret_kind = "void"
        elif writes_chain:
            fam = "leaf_cfg_mutate_chain"
            written_words = sorted(written_words_chain)
            if ret_kind in ("this_ptr", "arg0_ptr"):
                ret_kind = "void"
        elif writes_arg_chains:
            fam = "leaf_cfg_mutate_arg0"
            written_words = sorted(written_words_arg_chain.get(mut_arg_chain_idx, set()))
            if ret_kind in ("this_ptr", "arg0_ptr"):
                ret_kind = "void"
        else:
            fam = "leaf_cfg_mutate_arg0"
            all_w: set[int] = set()
            for ma_i in mut_arg_indices:
                all_w |= written_words_arg.get(ma_i, set())
            written_words = sorted(all_w)
            if ret_kind == "this_ptr" or (ret_kind == "arg0_ptr" and (len(mut_arg_indices) != 1 or mut_arg_idx != 0)):
                ret_kind = "void"
        if not written_words:
            return None
        if len(written_words) > 24:
            step_w = max(1, len(written_words) // 15)
            written_words = sorted(set(written_words[::step_w]) | {written_words[0], written_words[-1]})
    else:
        if ret_kind not in ("u32", "u16", "u8", "f32", "this_ptr"):
            return None
        if ret_kind == "f32" and max(ret_imm // 4, max_arg_idx + 1) > 4:
            return None
        if ret_kind in ("u8", "u16") and eax_ptr_dirty:
            return None
        if ret_kind == "u16" and eax_had_ptr:
            return None
        if ret_kind == "u8" and eax_had_ptr and (chain_ptrs or chain2_ptrs):
            return None
        fam = (
            "leaf_cfg_read_u8"
            if ret_kind == "u8"
            else ("leaf_cfg_read_u16" if ret_kind == "u16" else ("leaf_cfg_read_f32" if ret_kind == "f32" else "leaf_cfg_read_u32"))
        )
        written_words = []

    arg_count = max(ret_imm // 4, max_arg_idx + 1)
    if ptr_args:
        arg_count = max(arg_count, max(ptr_args) + 1)
    if fam == "leaf_cfg_mutate_arg0":
        if mut_arg_chain_idx >= 0:
            arg_count = max(arg_count, mut_arg_chain_idx + 1)
        elif mut_arg_indices:
            arg_count = max(arg_count, max(mut_arg_indices) + 1)

    extra: dict[str, Any] = {}
    if ptr_args:
        extra["ptr_args"] = sorted(ptr_args)
    if bounded_args:
        extra["bounded_args"] = sorted(bounded_args)
    if chain2_ptrs:
        c2_p1, c2_p2 = next(iter(chain2_ptrs))
        extra["chain2_ptr1_offset"] = c2_p1
        extra["chain2_ptr2_offset"] = c2_p2
    elif chain_ptrs:
        extra["chain_ptr_offset"] = min(chain_ptrs)
        extra["ptr_offset"] = extra["chain_ptr_offset"]
        if len(chain_ptrs) > 1:
            extra["chain_ptr_offsets"] = sorted(chain_ptrs)
    if arg_chain_ptrs:
        pure_ach = {str(k): min(v) for k, v in sorted(arg_chain_ptrs.items()) if k not in arg_chain2_ptrs}
        if pure_ach:
            extra["arg_chain_ptrs"] = pure_ach
        multi_ach = {str(k): sorted(v) for k, v in sorted(arg_chain_ptrs.items()) if k not in arg_chain2_ptrs and len(v) > 1}
        if multi_ach:
            extra["arg_chain_ptr_offsets"] = multi_ach
    if arg_chain2_ptrs:
        extra["arg_chain2_ptrs"] = {str(k): list(next(iter(v))) for k, v in sorted(arg_chain2_ptrs.items())}
    if uses_chain_dyn:
        extra["uses_chain_dyn"] = True
    if arg_range_ends:
        extra["arg_range_ends"] = {str(k): [v[0], v[1]] for k, v in sorted(arg_range_ends.items())}
    if rdata_vas:
        extra["rdata_vas"] = [hex32(v) for v in sorted(rdata_vas)]
    if global_read_vas:
        extra["global_read_vas"] = global_read_vas
    if written_global_indices:
        extra["written_global_indices"] = sorted(written_global_indices)
    if written_words:
        extra["written_words"] = written_words
    if mut_arg_idx >= 0:
        extra["mut_arg_idx"] = mut_arg_idx
        if len(mut_arg_indices) > 1:
            extra["mut_arg_indices"] = mut_arg_indices
    if mut_arg_chain_idx >= 0:
        extra["mut_arg_chain_idx"] = mut_arg_chain_idx
        extra["ptr_offset"] = next(iter(arg_chain_ptrs[mut_arg_chain_idx]))
    if this_base_pad > 0:
        extra["this_base_pad"] = this_base_pad
    if arg_base_pads:
        extra["arg_base_pads"] = {str(k): v for k, v in sorted(arg_base_pads.items())}
    if needs_zero_sentinel:
        extra["needs_zero_sentinel"] = True
    if eax_had_ptr and fam == "leaf_cfg_read_u8":
        extra["eax_had_ptr"] = True

    return {
        "family": fam,
        "ret_kind": ret_kind,
        "ir_ops": ir_ops,
        "local_slots": sorted(local_slot_set),
        "uses_sse": uses_sse,
        "uses_fpu": uses_fpu,
        "has_backedge": has_backedge,
        "reads_this": bool(this_field_reads_all or chain_ptrs or chain2_ptrs or writes_this or ret_kind == "this_ptr" or uses_this_dyn),
        "max_this_bytes": max(max_this_bytes, max_arg_bytes),
        "max_chain_bytes": max_chain_bytes,
        "arg_count": arg_count,
        "stack_cleanup": ret_imm,
        **extra,
    }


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
        eloop2 = _match_eastl_loops_v2(insns)
        if eloop2 is not None:
            return eloop2
        rbt = _match_eastl_rbtree_find(insns)
        if rbt is not None:
            return rbt
        ht = _match_eastl_hashtable_find(insns)
        if ht is not None:
            return ht
        br_ssa = _match_branch_ssa_return(insns, rdata_secs=rdata_secs)
        if br_ssa is not None:
            return br_ssa
        rep_cp = _match_rep_movs_copy_struct(insns)
        if rep_cp is not None:
            return rep_cp
        cfg_br = _match_leaf_cfg(insns, data_ranges=data_ranges, rdata_secs=rdata_secs)
        if cfg_br is not None:
            return cfg_br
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
            # MSVC 8.0 often emits a dummy `push ecx` (or `sub esp, N`) right after `and esp, -16`
            # that is discarded by `mov esp, ebp`.
            if (
                len(body) >= 1
                and body[0].mnemonic == "push"
                and len(body[0].operands) == 1
                and _is_reg(body[0].operands[0], X86_REG_ECX) is not None
            ):
                body = body[1:]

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

        # 0-operand x87 constant float returns: `fldz ; ret [N]` and `fld1 ; ret [N]`
        if len(i0.operands) == 0 and i0.mnemonic in ("fldz", "fld1"):
            return {
                "family": "return_const_f32",
                "value_u32": 0x00000000 if i0.mnemonic == "fldz" else 0x3F800000,
                "stack_cleanup": ret_imm,
            }

        # Single-operand forms: `inc/dec dword ptr [ecx + disp] ; ret [N]` and `fld dword ptr [ecx + disp] / [rdata] ; ret [N]`
        if len(i0.operands) == 1 and i0.mnemonic == "fld":
            disp = _is_base_disp_mem(i0.operands[0], X86_REG_ECX, 4)
            if disp is not None and 0 <= disp <= MAX_FIELD_OFFSET and (disp % 4) == 0:
                return {
                    "family": "return_this_field_f32",
                    "field_offset": disp,
                    "stack_cleanup": ret_imm,
                }
            abs_va = _is_abs_mem(i0.operands[0], 4)
            if abs_va is not None:
                rval = _read_rdata_int(rdata_secs, abs_va, 4)
                if rval is not None:
                    return {
                        "family": "return_const_f32",
                        "value_u32": rval & 0xFFFFFFFF,
                        "rdata_vas": [hex32(abs_va)],
                        "stack_cleanup": ret_imm,
                    }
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

            # 4. return_const_i32: `mov eax, imm32 ; ret [N]` or `or eax, 0xffffffff ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_EAX) is not None:
                imm = _is_imm(op1)
                if imm is not None:
                    return {
                        "family": "return_const_i32",
                        "value": imm & 0xFFFFFFFF,
                        "stack_cleanup": ret_imm,
                    }
            if i0.mnemonic == "or" and _is_reg(op0, X86_REG_EAX) is not None:
                imm = _is_imm(op1)
                if imm is not None and (imm & 0xFFFFFFFF) == 0xFFFFFFFF:
                    return {
                        "family": "return_const_i32",
                        "value": 0xFFFFFFFF,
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
        # 2a. f32 getters: `mov r, [esp+4]; fld dword ptr [r+d]` and `mov r, [ecx+d1]; fld dword ptr [r+d2]`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "fld"
            and len(i0.operands) == 2
            and len(i1.operands) == 1
            and _is_reg(i0.operands[0]) in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX)
        ):
            r_ptr = _is_reg(i0.operands[0])
            if _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0:
                d_f32 = _is_base_disp_mem(i1.operands[0], r_ptr, 4)
                if d_f32 is not None and 0 <= d_f32 <= MAX_FIELD_OFFSET and (d_f32 % 4) == 0:
                    return {
                        "family": "return_arg0_field_f32",
                        "field_offset": d_f32,
                        "arg_count": max(ret_imm // 4, 1),
                        "stack_cleanup": ret_imm,
                    }
            d1_f32 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
            if d1_f32 is not None and 0 <= d1_f32 <= MAX_FIELD_OFFSET and (d1_f32 % 4) == 0:
                d2_f32 = _is_base_disp_mem(i1.operands[0], r_ptr, 4)
                if d2_f32 is not None and 0 <= d2_f32 <= MAX_FIELD_OFFSET and (d2_f32 % 4) == 0:
                    return {
                        "family": "chain_this_ptr_field_f32",
                        "ptr_offset": d1_f32,
                        "field_offset": d2_f32,
                        "stack_cleanup": ret_imm,
                    }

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

            # 18. chain_this_ptr_field_u32 / chain_this_ptr_field_u8 / chain_this_ptr_set_const
            if i0.mnemonic == "mov" and _is_reg(i0.operands[0]) in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                r_ch = _is_reg(i0.operands[0])
                d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                if d1 is not None and 0 <= d1 <= MAX_FIELD_OFFSET and (d1 % 4) == 0:
                    if i1.mnemonic == "mov" and _is_reg(i1.operands[0], X86_REG_EAX) is not None:
                        d2 = _is_base_disp_mem(i1.operands[1], r_ch, 4)
                        if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0:
                            return {
                                "family": "chain_this_ptr_field_u32",
                                "ptr_offset": d1,
                                "field_offset": d2,
                                "stack_cleanup": ret_imm,
                            }
                    if (
                        (i1.mnemonic == "mov" and _is_reg(i1.operands[0], X86_REG_AL) is not None and r_ch == X86_REG_EAX)
                        or (i1.mnemonic == "movzx" and _is_reg(i1.operands[0], X86_REG_EAX) is not None)
                    ):
                        d2 = _is_base_disp_mem(i1.operands[1], r_ch, 1)
                        if d2 is not None and 0 <= d2 <= MAX_FIELD_OFFSET:
                            return {
                                "family": "chain_this_ptr_field_u8",
                                "ptr_offset": d1,
                                "field_offset": d2,
                                "zero_extend": i1.mnemonic == "movzx",
                                "stack_cleanup": ret_imm,
                            }
                    if i1.mnemonic == "mov":
                        imm_c = _is_imm(i1.operands[1])
                        if imm_c is not None:
                            d2_4 = _is_base_disp_mem(i1.operands[0], r_ch, 4)
                            if d2_4 is not None and 0 <= d2_4 <= MAX_FIELD_OFFSET and (d2_4 % 4) == 0:
                                return {
                                    "family": "chain_this_ptr_set_const",
                                    "ptr_offset": d1,
                                    "field_offset": d2_4,
                                    "field_width": 4,
                                    "value": imm_c & 0xFFFFFFFF,
                                    "stack_cleanup": ret_imm,
                                }
                            d2_1 = _is_base_disp_mem(i1.operands[0], r_ch, 1)
                            if d2_1 is not None and 0 <= d2_1 <= MAX_FIELD_OFFSET:
                                return {
                                    "family": "chain_this_ptr_set_const",
                                    "ptr_offset": d1,
                                    "field_offset": d2_1,
                                    "field_width": 1,
                                    "value": imm_c & 0xFF,
                                    "stack_cleanup": ret_imm,
                                }

            # 18b. return_this_indexed_field_u32: `mov r_idx, [esp+4] ; mov eax, [ecx + r_idx*4 + disp]`
            if (
                i0.mnemonic == "mov"
                and i1.mnemonic == "mov"
                and _is_reg(i0.operands[0]) in (X86_REG_EAX, X86_REG_EDX)
                and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
                and _is_reg(i1.operands[0], X86_REG_EAX) is not None
                and i1.operands[1].type == X86_OP_MEM
                and i1.operands[1].size == 4
                and i1.operands[1].mem.segment == X86_REG_INVALID
                and i1.operands[1].mem.base == X86_REG_ECX
                and i1.operands[1].mem.index == _is_reg(i0.operands[0])
                and i1.operands[1].mem.scale in (4, 8)
            ):
                disp_ix = int(i1.operands[1].mem.disp)
                if 0 <= disp_ix <= MAX_FIELD_OFFSET and (disp_ix % 4) == 0:
                    return {
                        "family": "return_this_indexed_field_u32",
                        "field_offset": disp_ix,
                        "stride": int(i1.operands[1].mem.scale),
                        "arg_count": max(ret_imm // 4, 1),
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

        # 23b2. chain2_this_ptr_field_f32: `mov r1, [ecx+d1]; mov r2, [r1+d2]; fld dword ptr [r2+d3]`
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "mov"
            and i2.mnemonic == "fld"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
            and len(i2.operands) == 1
        ):
            r1 = _is_reg(i0.operands[0])
            r2 = _is_reg(i1.operands[0])
            if r1 in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX) and r2 in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX):
                d1 = _is_base_disp_mem(i0.operands[1], X86_REG_ECX, 4)
                d2 = _is_base_disp_mem(i1.operands[1], r1, 4)
                d3 = _is_base_disp_mem(i2.operands[0], r2, 4)
                if (
                    d1 is not None and d2 is not None and d3 is not None
                    and 0 <= d1 <= MAX_FIELD_OFFSET and (d1 % 4) == 0
                    and 0 <= d2 <= MAX_FIELD_OFFSET and (d2 % 4) == 0
                    and 0 <= d3 <= MAX_FIELD_OFFSET and (d3 % 4) == 0
                ):
                    return {
                        "family": "chain2_this_ptr_field_f32",
                        "ptr1_offset": d1,
                        "ptr2_offset": d2,
                        "field_offset": d3,
                        "stack_cleanup": ret_imm,
                    }

        # 23c. chain_this_ptr_set_f32 / chain_this_ptr_set_u32 / chain_this_ptr_set_u8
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
                    if (
                        r_val in (X86_REG_AL, X86_REG_CL, X86_REG_DL)
                        and REG32_GROUP[r_val] != REG32_GROUP[r_ptr]
                        and _arg_slot_index(i1.operands[1], arg_base_reg, arg_base_off, 1) == 0
                        and _is_reg(i2.operands[1], r_val) is not None
                    ):
                        d2_1 = _is_base_disp_mem(i2.operands[0], r_ptr, 1)
                        if d2_1 is not None and 0 <= d2_1 <= MAX_FIELD_OFFSET:
                            return {
                                "family": "chain_this_ptr_set_u8",
                                "ptr_offset": d1,
                                "field_offset": d2_1,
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

    # 26. Straight-line integer/float32 SSA mutators on `this` or `arg0`
    mut_this_ssa = _match_mutate_ssa(
        body,
        target_mode="this",
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        has_ebp_frame=has_ebp_frame,
        rdata_secs=rdata_secs,
    )
    if mut_this_ssa is not None:
        return mut_this_ssa

    mut_arg0_ssa = _match_mutate_ssa(
        body,
        target_mode="arg0",
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        has_ebp_frame=has_ebp_frame,
        rdata_secs=rdata_secs,
    )
    if mut_arg0_ssa is not None:
        return mut_arg0_ssa

    # 27. Multi-global straight-line writers
    multi_glob = _match_set_globals_multi(
        body,
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
        data_ranges=data_ranges,
    )
    if multi_glob is not None:
        return multi_glob

    # 28. Atomic `lock xadd` refcount add/inc/dec on `this`
    xadd_m = _match_atomic_xadd_this_u32(body, ret_imm, arg_base_reg, arg_base_off)
    if xadd_m is not None:
        return xadd_m

    # 29. Fixed-count `rep movsd`/`rep stosd` struct copy/zero
    rep_m = _match_rep_movs_copy_struct(insns)
    if rep_m is not None:
        return rep_m

    # 30. General acyclic integer + scalar-SSE CFG fallback (straight-line)
    cfg_m = _match_leaf_cfg(insns, data_ranges=data_ranges, rdata_secs=rdata_secs)
    if cfg_m is not None:
        return cfg_m

    return {
        "family": "other",
        "mnemonic_signature": " ; ".join(ins.mnemonic for ins in insns[:8]),
    }


_LEAF_WORKER_STATE: dict[str, Any] = {}


def _leaf_worker_init(pe_path_str: str) -> None:
    """Windows-safe multiprocessing worker initializer: load PE once per worker."""
    pe_bytes = Path(pe_path_str).read_bytes()
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    try:
        text_sec = _find_text_section(pe)
        base = int(pe.OPTIONAL_HEADER.ImageBase)
        text_va_base = base + int(text_sec.VirtualAddress)
        text_bytes = text_sec.get_data()
        vsize = int(text_sec.Misc_VirtualSize)
        valid_len = min(len(text_bytes), vsize) if vsize > 0 else len(text_bytes)
        data_ranges = _non_exec_data_ranges(pe)
        rdata_secs = _readonly_data_sections(pe)
    finally:
        pe.close()
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    _LEAF_WORKER_STATE.clear()
    _LEAF_WORKER_STATE.update(
        {
            "md": md,
            "text_bytes": text_bytes,
            "text_va_base": text_va_base,
            "valid_len": valid_len,
            "data_ranges": data_ranges,
            "rdata_secs": rdata_secs,
        }
    )


def _analyze_leaf_va(
    va: int,
    callsite_count: int,
    vtable_ref_count: int | None,
    text_bytes: bytes,
    text_va_base: int,
    valid_len: int,
    md: Cs,
    data_ranges: list[tuple[int, int]],
    rdata_secs: list[tuple[int, int, bytes]],
) -> tuple[dict[str, Any], str, str | None]:
    insns, end_va, raw = _disasm_from_text(
        text_bytes, text_va_base, valid_len, md, va
    )
    cls_info = classify_leaf_function(
        insns, data_ranges=data_ranges, rdata_secs=rdata_secs
    )
    fam = cls_info["family"]
    other_sig = cls_info.get("mnemonic_signature", "") if fam == "other" else None

    entry: dict[str, Any] = {
        "va": hex32(va),
        "end_va": hex32(end_va),
        "size": len(raw),
        "sha256": sha256_hex(raw),
        "callsite_count": callsite_count,
        "family": fam,
        "auto_emittable": fam in AUTO_EMITTABLE_FAMILIES,
        "disasm": " ; ".join(f"{ins.mnemonic} {ins.op_str}".strip() for ins in insns[:6]),
    }
    if vtable_ref_count is not None:
        entry["vtable_ref_count"] = vtable_ref_count
    for k, v in cls_info.items():
        if k != "family":
            entry[k] = v
    return (entry, fam, other_sig)


def _leaf_worker_chunk(
    items: list[tuple[int, int, int | None]]
) -> list[tuple[dict[str, Any], str, str | None]]:
    st = _LEAF_WORKER_STATE
    md = st["md"]
    text_bytes = st["text_bytes"]
    text_va_base = st["text_va_base"]
    valid_len = st["valid_len"]
    data_ranges = st["data_ranges"]
    rdata_secs = st["rdata_secs"]
    out: list[tuple[dict[str, Any], str, str | None]] = []
    for va, callsite_count, vtable_ref_count in items:
        out.append(
            _analyze_leaf_va(
                va,
                callsite_count,
                vtable_ref_count,
                text_bytes,
                text_va_base,
                valid_len,
                md,
                data_ranges,
                rdata_secs,
            )
        )
    return out


def scan_leaf_functions(
    pe_path: Path,
    *,
    exclude_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
    include_vtables: bool = False,
    exclude_vas: set[int] | None = None,
    workers: int = 1,
) -> dict[str, Any]:
    """Scan `.text` `call rel32` targets (and optionally `.rdata`/`.data` vtable pointers) and classify leaf shapes."""
    pe_bytes = pe_path.read_bytes()
    image_sha = sha256_hex(pe_bytes)
    pe = pefile.PE(data=pe_bytes, fast_load=True)

    functions_out: list[dict[str, Any]] = []
    family_counts: Counter[str] = Counter()
    other_sigs: Counter[str] = Counter()

    try:
        call_counts, text_bytes, text_va_base, valid_len = extract_text_call_targets(
            pe, exclude_ranges=exclude_ranges
        )
        vtable_counts: dict[int, int] = {}
        if include_vtables:
            vtable_counts = extract_data_code_pointers(
                pe, text_bytes, text_va_base, valid_len, exclude_ranges=exclude_ranges
            )
            candidate_vas = sorted(set(call_counts) | set(vtable_counts))
        else:
            candidate_vas = sorted(call_counts)
        if exclude_vas:
            candidate_vas = [va for va in candidate_vas if va not in exclude_vas]

        data_ranges = _non_exec_data_ranges(pe)
        rdata_secs = _readonly_data_sections(pe)
    finally:
        pe.close()

    eff_workers = (os.cpu_count() or 1) if workers == 0 else max(1, workers)
    if eff_workers > 1 and len(candidate_vas) >= 2:
        chunk_size = max(1, min(1500, (len(candidate_vas) + eff_workers * 4 - 1) // (eff_workers * 4)))
        work_items: list[tuple[int, int, int | None]] = [
            (va, call_counts.get(va, 0), vtable_counts.get(va, 0) if include_vtables else None)
            for va in candidate_vas
        ]
        chunks = [work_items[i : i + chunk_size] for i in range(0, len(work_items), chunk_size)]
        with multiprocessing.Pool(
            processes=eff_workers,
            initializer=_leaf_worker_init,
            initargs=(str(pe_path),),
        ) as pool:
            for chunk_out in pool.map(_leaf_worker_chunk, chunks):
                for entry, fam, other_sig in chunk_out:
                    family_counts[fam] += 1
                    if other_sig is not None:
                        other_sigs[other_sig] += 1
                    functions_out.append(entry)
    else:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        for va in candidate_vas:
            entry, fam, other_sig = _analyze_leaf_va(
                va,
                call_counts.get(va, 0),
                vtable_counts.get(va, 0) if include_vtables else None,
                text_bytes,
                text_va_base,
                valid_len,
                md,
                data_ranges,
                rdata_secs,
            )
            family_counts[fam] += 1
            if other_sig is not None:
                other_sigs[other_sig] += 1
            functions_out.append(entry)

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


def load_profiles_dir_vas(profiles_dir: Path, skip_dir: Path | None = None) -> set[int]:
    """Load all region start VAs from every `*/profile.json` under `profiles_dir`."""
    vas: set[int] = set()
    skip_resolved = skip_dir.resolve() if skip_dir is not None else None
    for prof_path in sorted(profiles_dir.glob("*/profile.json")):
        if skip_resolved is not None and prof_path.parent.resolve() == skip_resolved:
            continue
        vas.update(load_profile_region_vas(prof_path))
    return vas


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


def _scenario_arg_val(sc_idx: int, func_idx: int, arg_idx: int) -> int:
    return (0xCAFE0000 + sc_idx * 0x10000 + func_idx * 17 + arg_idx * 131 + 3) & 0xFFFFFFFF


def _emit_read_field_expr(obj_expr: str, off: int, sz: int, signed: bool = False) -> str:
    w = off // 4
    sh = (off % 4) * 8
    if sz == 4:
        if sh == 0:
            return f"{obj_expr}->words[{w}u]"
        return f"(({obj_expr}->words[{w}u] >> {sh}u) | ({obj_expr}->words[{w + 1}u] << {32 - sh}u))"
    if sz == 2:
        if sh == 24:
            raw = f"((({obj_expr}->words[{w}u] >> 24u) & 0xFFu) | (({obj_expr}->words[{w + 1}u] & 0xFFu) << 8u))"
        else:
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


def _build_f32_trampoline_hex(tramp_va: int, target_va: int, arg_count: int, stack_cleanup: int) -> str:
    """Assemble a tiny x86 trampoline: forwards args, calls `target_va`, pops x87 ST(0) as f32 bits into EAX."""
    code = bytearray()
    for _ in range(arg_count):
        disp = 4 * arg_count
        code.extend((0xFF, 0x74, 0x24, disp & 0xFF))  # push dword ptr [esp + 4*arg_count]
    call_next_va = tramp_va + len(code) + 5
    rel32 = (target_va - call_next_va) & 0xFFFFFFFF
    code.append(0xE8)
    code.extend(struct.pack("<I", rel32))
    rem_clean = 4 * arg_count - stack_cleanup
    if rem_clean > 0:
        code.extend((0x83, 0xC4, rem_clean & 0xFF))  # add esp, rem_clean
    code.extend((0x83, 0xEC, 0x04))  # sub esp, 4
    code.extend((0xD9, 0x1C, 0x24))  # fstp dword ptr [esp]
    code.append(0x58)                # pop eax
    if stack_cleanup == 0:
        code.append(0xC3)            # ret
    else:
        code.append(0xC2)            # ret imm16
        code.extend(struct.pack("<H", stack_cleanup))
    return code.hex()


def _build_custom_cc_trampoline_hex(
    tramp_va: int,
    target_va: int,
    stack_arg_count: int,
    stack_cleanup: int,
    reg_args: list[list[Any]] | list[tuple[str, int]],
    *,
    is_f32: bool = False,
    ret_kind: str = "u32",
) -> str:
    """Assemble an x86 cdecl trampoline that loads custom-CC registers (`edx`/`eax`/`esi`/`edi`/`ebx`/`ecx`)
    from trailing stack arguments, forwards `stack_arg_count` real stack args, calls `target_va`,
    optionally pops x87 ST(0) or zero-extends AL/AX, restores callee-saved regs, and returns."""
    reg_code_map = {"eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esi": 6, "edi": 7}
    code = bytearray()
    # Save callee-saved regs: push ebx; push esi; push edi (esp -= 12)
    code.extend((0x53, 0x56, 0x57))
    # Incoming stack layout at this point:
    #   [esp + 12] = return address
    #   [esp + 16 + 4*i] = caller arg i (0..stack_arg_count-1 = real stack args, >= stack_arg_count = reg args)
    # Repush real stack args in reverse order (i = stack_arg_count - 1 down to 0).
    for pushed in range(stack_arg_count):
        i = stack_arg_count - 1 - pushed
        disp = 16 + 4 * pushed + 4 * i
        if disp <= 127:
            code.extend((0xFF, 0x74, 0x24, disp & 0xFF))  # push dword ptr [esp + disp8]
        else:
            code.extend((0xFF, 0xB4, 0x24))
            code.extend(struct.pack("<I", disp))
    # Load custom-CC registers from trailing caller args
    for rn, aidx in reg_args:
        rc = reg_code_map[rn]
        disp = 16 + 4 * stack_arg_count + 4 * int(aidx)
        if disp <= 127:
            code.extend((0x8B, 0x44 | (rc << 3), 0x24, disp & 0xFF))  # mov reg, [esp + disp8]
        else:
            code.extend((0x8B, 0x84 | (rc << 3), 0x24))
            code.extend(struct.pack("<I", disp))
    call_next_va = tramp_va + len(code) + 5
    rel32 = (target_va - call_next_va) & 0xFFFFFFFF
    code.append(0xE8)
    code.extend(struct.pack("<I", rel32))
    rem_clean = 4 * stack_arg_count - stack_cleanup
    if rem_clean > 0:
        code.extend((0x83, 0xC4, rem_clean & 0xFF))  # add esp, rem_clean
    if is_f32:
        code.extend((0x83, 0xEC, 0x04))  # sub esp, 4
        code.extend((0xD9, 0x1C, 0x24))  # fstp dword ptr [esp]
        code.append(0x58)                # pop eax
    elif ret_kind == "u8":
        code.extend((0x0F, 0xB6, 0xC0))  # movzx eax, al
    elif ret_kind == "u16":
        code.extend((0x0F, 0xB7, 0xC0))  # movzx eax, ax
    # Restore callee-saved regs: pop edi; pop esi; pop ebx; ret
    code.extend((0x5F, 0x5E, 0x5B, 0xC3))
    return code.hex()


def _prune_ssa_ops(ops: list[dict[str, Any]], roots: set[str]) -> tuple[list[dict[str, Any]], set[str]]:
    """Backward-prune dead SSA ops given a set of live root temp names (always keeping `store_target`)."""
    live: set[str] = set(roots)
    kept_rev: list[dict[str, Any]] = []
    for op in reversed(ops):
        k = op["op"]
        if k == "store_target":
            kept_rev.append(op)
            live.add(op["val"])
            continue
        if op.get("dst") in live:
            kept_rev.append(op)
            for rk in ("a", "b", "hi", "lo"):
                if rk in op:
                    live.add(op[rk])
    kept_rev.reverse()
    return kept_rev, live


def _emit_ssa_mutator_lines(ops: list[dict[str, Any]], target_expr: str, indent: str = "    ") -> list[str]:
    """Emit C++ statements for SSA mutator / branch SSA ops (integer + float32 + stores)."""
    lines: list[str] = []
    for op in ops:
        k = op["op"]
        if k == "store_target":
            off = int(op["offset"])
            sz = int(op["size"])
            w = off // 4
            shift = (off % 4) * 8
            v = op["val"]
            if sz == 4:
                lines.append(f"{indent}{target_expr}->words[{w}u] = {v};")
            elif sz == 2:
                msk = (~(0xFFFF << shift)) & 0xFFFFFFFF
                rhs = f"({v} & 0xFFFFu)" if shift == 0 else f"(({v} & 0xFFFFu) << {shift}u)"
                lines.append(f"{indent}{target_expr}->words[{w}u] = ({target_expr}->words[{w}u] & {hex32(msk)}u) | {rhs};")
            else:
                msk = (~(0xFF << shift)) & 0xFFFFFFFF
                rhs = f"({v} & 0xFFu)" if shift == 0 else f"(({v} & 0xFFu) << {shift}u)"
                lines.append(f"{indent}{target_expr}->words[{w}u] = ({target_expr}->words[{w}u] & {hex32(msk)}u) | {rhs};")
            continue
        dst = op["dst"]
        if k == "load_target":
            expr = _emit_read_field_expr(target_expr, int(op["offset"]), int(op["size"]), bool(op.get("signed", False)))
            lines.append(f"{indent}const std::uint32_t {dst} = {expr};")
        elif k == "f32_neg":
            lines.append(f"{indent}const std::uint32_t {dst} = {op['a']} ^ 0x80000000u;")
        elif k == "f32_abs":
            lines.append(f"{indent}const std::uint32_t {dst} = {op['a']} & 0x7FFFFFFFu;")
        elif k in ("f32_add", "f32_sub", "f32_mul"):
            cop = {"f32_add": "+", "f32_sub": "-", "f32_mul": "*"}[k]
            lines.append(f"{indent}const std::uint32_t {dst} = f32_to_u32(u32_to_f32({op['a']}) {cop} u32_to_f32({op['b']}));")
        else:
            for ln in _emit_pure_expr_lines([op]):
                lines.append(indent + ln.lstrip())
    return lines


def _cfg_cc_expr(cc: str) -> str:
    """Return C++ boolean expression for an x86 condition code using (f_zf, f_sf, f_cf, f_of)."""
    return {
        "e": "f_zf",
        "ne": "!f_zf",
        "b": "f_cf",
        "ae": "!f_cf",
        "be": "(f_cf || f_zf)",
        "a": "(!f_cf && !f_zf)",
        "l": "(f_sf != f_of)",
        "ge": "(f_sf == f_of)",
        "le": "(f_zf || (f_sf != f_of))",
        "g": "(!f_zf && (f_sf == f_of))",
        "s": "f_sf",
        "ns": "!f_sf",
        "p": "f_pf",
        "np": "!f_pf",
    }[cc]


def _emit_leaf_cfg_cpp_body(p: dict[str, Any]) -> list[str]:
    """Emit zero-warning C++17 body lines for a `leaf_cfg_*` plan."""
    lines: list[str] = []
    ir_ops: list[dict[str, Any]] = p["ir_ops"]
    local_slots: list[int] = p.get("local_slots", [])
    slot_to_idx = {s: i for i, s in enumerate(local_slots)}
    uses_sse = bool(p.get("uses_sse", False))
    uses_fpu = bool(p.get("uses_fpu", False))
    has_backedge = bool(p.get("has_backedge", False))
    ret_kind = p["ret_kind"]
    chain_poff = p.get("chain_ptr_offset")
    chain_poff_set: set[int] = {int(x) for x in p.get("chain_ptr_offsets", ())} | ({int(chain_poff)} if chain_poff is not None else set())
    has_chain = bool(chain_poff_set)
    chain2_poff1 = p.get("chain2_ptr1_offset")
    chain2_poff2 = p.get("chain2_ptr2_offset")
    has_chain2 = chain2_poff1 is not None and chain2_poff2 is not None
    uses_chain_dyn = bool(p.get("uses_chain_dyn", False))
    arg_chain_map: dict[int, int] = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
    arg_chain_sets: dict[int, set[int]] = {k: {v} for k, v in arg_chain_map.items()}
    for k_ac, offs_ac in p.get("arg_chain_ptr_offsets", {}).items():
        arg_chain_sets.setdefault(int(k_ac), set()).update(int(x) for x in offs_ac)
    arg_chain2_map: dict[int, tuple[int, int]] = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_chain2_ptrs", {}).items()}
    arg_range_ends: dict[int, tuple[int, int]] = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_range_ends", {}).items()}
    arg_range_begins: set[int] = {v[0] for v in arg_range_ends.values()}
    this_pad = int(p.get("this_base_pad", 0))
    arg_pads: dict[int, int] = {int(k): int(v) for k, v in p.get("arg_base_pads", {}).items()}
    ptr_set_all = set(p.get("ptr_args", ())) | set(arg_chain_map.keys()) | set(arg_chain2_map.keys())

    lines.append("    std::uint32_t r_eax = 0u, r_ecx = 0u, r_edx = 0u, r_ebx = 0u, r_esi = 0u, r_edi = 0u, r_ebp = 0u;")
    lines.append("    (void)r_eax; (void)r_ecx; (void)r_edx; (void)r_ebx; (void)r_esi; (void)r_edi; (void)r_ebp;")
    for rn_in, aidx_in in p.get("reg_args", ()):
        ai_in = int(aidx_in)
        if ai_in in arg_range_ends:
            beg_a = arg_range_ends[ai_in][0]
            lines.append(f"    r_{rn_in} = static_cast<std::uint32_t>(reinterpret_cast<const std::uint8_t*>(arg{ai_in}) - reinterpret_cast<const std::uint8_t*>(arg{beg_a}));")
        elif ai_in in arg_range_begins or ai_in in ptr_set_all:
            lines.append(f"    r_{rn_in} = 0u;")
        else:
            lines.append(f"    r_{rn_in} = arg{ai_in};")
    lines.append("    bool f_zf = false, f_sf = false, f_cf = false, f_of = false, f_pf = false;")
    lines.append("    (void)f_zf; (void)f_sf; (void)f_cf; (void)f_of; (void)f_pf;")
    if has_backedge:
        lines.append("    std::uint32_t _loop_iters = 0u; (void)_loop_iters;")
    if local_slots:
        lines.append(f"    std::uint32_t lstack[{len(local_slots)}u] = {{}};")
        lines.append("    (void)lstack;")
        ptr_set_init = set(p.get("ptr_args", ())) | set(arg_chain_map.keys()) | set(arg_chain2_map.keys())
        for s_slot in local_slots:
            if s_slot >= 4:
                ai_s = (s_slot - 4) // 4
                if ai_s < int(p["arg_count"]) and ai_s not in ptr_set_init:
                    lines.append(f"    lstack[{slot_to_idx[s_slot]}u] = arg{ai_s};")
    if uses_sse:
        lines.append("    float x_xmm0[4] = {}, x_xmm1[4] = {}, x_xmm2[4] = {}, x_xmm3[4] = {}, x_xmm4[4] = {}, x_xmm5[4] = {}, x_xmm6[4] = {}, x_xmm7[4] = {};")
        lines.append("    (void)x_xmm0; (void)x_xmm1; (void)x_xmm2; (void)x_xmm3; (void)x_xmm4; (void)x_xmm5; (void)x_xmm6; (void)x_xmm7;")
    if uses_fpu:
        lines.append("    double fpu_st[8] = {}; int fpu_top = 0; std::uint32_t fpu_sw = 0u;")
        lines.append("    (void)fpu_st; (void)fpu_top; (void)fpu_sw;")

    def _mask(sz: int) -> str:
        return {1: "0xFFu", 2: "0xFFFFu", 4: "0xFFFFFFFFu"}[sz]

    def _sign_bit(sz: int) -> str:
        return {1: "0x80u", 2: "0x8000u", 4: "0x80000000u"}[sz]

    def _read_op(op: dict[str, Any]) -> str:
        k = op["kind"]
        if k == "imm":
            sz = int(op.get("sz", 4))
            v = int(op["val"]) & ((1 << (sz * 8)) - 1)
            return f"{hex32(v)}u"
        if k == "reg":
            rn = op["reg"]
            sz = int(op["sz"])
            boff = int(op.get("boff", 0))
            if sz == 4:
                return f"r_{rn}"
            if sz == 2:
                return f"(r_{rn} & 0xFFFFu)"
            return f"(r_{rn} & 0xFFu)" if boff == 0 else f"((r_{rn} >> 8u) & 0xFFu)"
        if k == "xmm":
            return f"f32_to_u32(x_{op['reg']}[0u])"
        if k == "arg_slot":
            aidx = int(op["aidx"])
            if aidx in arg_range_ends:
                beg_a = arg_range_ends[aidx][0]
                return f"static_cast<std::uint32_t>(reinterpret_cast<const std::uint8_t*>(arg{aidx}) - reinterpret_cast<const std::uint8_t*>(arg{beg_a}))"
            if aidx in arg_range_begins:
                return "0u"
            if aidx in set(p.get("ptr_args", ())) or aidx in arg_chain_map or aidx in arg_chain2_map:
                return f"(arg{aidx} != nullptr ? 1u : 0u)"
            boff = int(op.get("boff", 0))
            sz = int(op["sz"])
            if sz == 4:
                return f"arg{aidx}"
            if sz == 2:
                return f"((arg{aidx} >> {boff * 8}u) & 0xFFFFu)" if boff else f"(arg{aidx} & 0xFFFFu)"
            return f"((arg{aidx} >> {boff * 8}u) & 0xFFu)" if boff else f"(arg{aidx} & 0xFFu)"
        if k == "local":
            si = slot_to_idx[int(op["slot"])]
            boff = int(op.get("boff", 0))
            sz = int(op["sz"])
            if sz == 4:
                return f"lstack[{si}u]"
            if sz == 2:
                return f"((lstack[{si}u] >> {boff * 8}u) & 0xFFFFu)" if boff else f"(lstack[{si}u] & 0xFFFFu)"
            return f"((lstack[{si}u] >> {boff * 8}u) & 0xFFu)" if boff else f"(lstack[{si}u] & 0xFFu)"
        if k == "this_field":
            if has_chain2 and int(op["off"]) == int(chain2_poff1):
                return f"(self->ptrs[{int(chain2_poff1) // 4}u] != nullptr ? 1u : 0u)"
            if has_chain and int(op["off"]) in chain_poff_set:
                return f"(self->ptrs[{int(op['off']) // 4}u] != nullptr ? 1u : 0u)"
            return _emit_read_field_expr("self", int(op["off"]) + this_pad, int(op["sz"]))
        if k == "arg_field":
            ai = int(op["aidx"])
            if ai in arg_chain2_map and int(op["off"]) == arg_chain2_map[ai][0]:
                return f"(arg{ai}->ptrs[{arg_chain2_map[ai][0] // 4}u] != nullptr ? 1u : 0u)"
            if ai in arg_chain_sets and int(op["off"]) in arg_chain_sets[ai]:
                return f"(arg{ai}->ptrs[{int(op['off']) // 4}u] != nullptr ? 1u : 0u)"
            return _emit_read_field_expr(f"arg{ai}", int(op["off"]) + arg_pads.get(ai, 0), int(op["sz"]))
        if k == "chain_field":
            poff = int(op["poff"])
            if has_chain2 and int(op["off"]) == int(chain2_poff2):
                return f"(self->ptrs[{int(chain2_poff1) // 4}u]->ptrs[{int(chain2_poff2) // 4}u] != nullptr ? 1u : 0u)"
            return _emit_read_field_expr(f"self->ptrs[{poff // 4}u]", int(op["off"]), int(op["sz"]))
        if k == "arg_chain_field":
            ai = int(op["aidx"])
            poff = int(op["poff"])
            if ai in arg_chain2_map and int(op["off"]) == arg_chain2_map[ai][1]:
                return f"(arg{ai}->ptrs[{arg_chain2_map[ai][0] // 4}u]->ptrs[{arg_chain2_map[ai][1] // 4}u] != nullptr ? 1u : 0u)"
            return _emit_read_field_expr(f"arg{ai}->ptrs[{poff // 4}u]", int(op["off"]), int(op["sz"]))
        if k == "chain2_field":
            poff1 = int(op["poff1"])
            poff2 = int(op["poff2"])
            return _emit_read_field_expr(f"self->ptrs[{poff1 // 4}u]->ptrs[{poff2 // 4}u]", int(op["off"]), int(op["sz"]))
        if k == "arg_chain2_field":
            ai = int(op["aidx"])
            poff1 = int(op["poff1"])
            poff2 = int(op["poff2"])
            return _emit_read_field_expr(f"arg{ai}->ptrs[{poff1 // 4}u]->ptrs[{poff2 // 4}u]", int(op["off"]), int(op["sz"]))
        if k == "rdata_lut":
            vals = op["vals"]
            idx_e = f"(r_{op['idx_reg']} & 3u)"
            return f"(({idx_e} == 0u) ? {hex32(vals[0])}u : ({idx_e} == 1u) ? {hex32(vals[1])}u : ({idx_e} == 2u) ? {hex32(vals[2])}u : {hex32(vals[3])}u)"
        if k in ("this_idx", "arg_idx", "chain_idx", "arg_chain_idx", "chain2_idx"):
            if k == "this_idx":
                base_e = "self"
            elif k == "arg_idx":
                base_e = f"arg{int(op['aidx'])}"
            elif k == "chain_idx":
                base_e = f"self->ptrs[{int(op['poff']) // 4}u]"
            elif k == "arg_chain_idx":
                base_e = f"arg{int(op['aidx'])}->ptrs[{int(op['poff']) // 4}u]"
            else:
                base_e = f"self->ptrs[{int(op['poff1']) // 4}u]->ptrs[{int(op['poff2']) // 4}u]"
            off = int(op["off"])
            sc = int(op["scale"])
            sz = int(op["sz"])
            idx_e = f"(r_{op['idx_reg']} & 3u)" if op.get("mask3", True) else f"r_{op['idx_reg']}"
            if sz == 4 and (off % 4) == 0 and (sc % 4) == 0:
                return f"{base_e}->words[{off // 4}u + {idx_e} * {sc // 4}u]"
            bo = f"({off}u + {idx_e} * {sc}u)"
            if sz == 1:
                return f"((({base_e}->words[{bo} >> 2u]) >> (({bo} & 3u) * 8u)) & 0xFFu)"
            return f"((({base_e}->words[{bo} >> 2u]) >> (({bo} & 3u) * 8u)) & 0xFFFFu)"
        if k in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn"):
            if k == "this_dyn":
                base_e = "self"
                pad_d = this_pad
            elif k == "arg_dyn":
                base_e = f"arg{int(op['aidx'])}"
                pad_d = arg_pads.get(int(op["aidx"]), 0)
            elif k == "chain_dyn":
                base_e = f"self->ptrs[{int(op['poff']) // 4}u]"
                pad_d = 0
            else:
                base_e = f"arg{int(op['aidx'])}->ptrs[{int(op['poff']) // 4}u]"
                pad_d = 0
            disp_u = (int(op["disp"]) + pad_d) & 0xFFFFFFFF
            sz = int(op["sz"])
            bo = f"(r_{op['reg']} + {hex32(disp_u)}u)" if disp_u else f"r_{op['reg']}"
            if sz == 4:
                return f"{base_e}->words[({bo}) >> 2u]"
            if sz == 1:
                return f"((({base_e}->words[({bo}) >> 2u]) >> ((({bo}) & 3u) * 8u)) & 0xFFu)"
            return f"((({base_e}->words[({bo}) >> 2u]) >> ((({bo}) & 3u) * 8u)) & 0xFFFFu)"
        if k in ("global_read", "global_write"):
            gi = int(op["gidx"])
            boff = int(op.get("boff", 0))
            sz = int(op["sz"])
            if sz == 4:
                return f"(*g{gi})"
            if sz == 2:
                return f"((*g{gi} >> {boff * 8}u) & 0xFFFFu)" if boff else f"(*g{gi} & 0xFFFFu)"
            return f"((*g{gi} >> {boff * 8}u) & 0xFFu)" if boff else f"(*g{gi} & 0xFFu)"
        raise ValueError(f"unsupported cfg read op: {op}")

    def _read_word_at(op: dict[str, Any], word_delta: int) -> str:
        k = op["kind"]
        if k == "imm64":
            return f"{hex32(int(op['lo'] if word_delta == 0 else op['hi']))}u"
        if k == "imm128":
            return f"{hex32(int(op['words'][word_delta]))}u"
        if k == "xmm":
            return f"f32_to_u32(x_{op['reg']}[{word_delta}u])"
        if k == "local":
            si = slot_to_idx[int(op["slot"]) + word_delta * 4]
            return f"lstack[{si}u]"
        if k == "this_field":
            return f"self->words[{((int(op['off']) + this_pad) // 4) + word_delta}u]"
        if k == "arg_field":
            ai = int(op["aidx"])
            return f"arg{ai}->words[{((int(op['off']) + arg_pads.get(ai, 0)) // 4) + word_delta}u]"
        if k == "chain_field":
            return f"self->ptrs[{int(op['poff']) // 4}u]->words[{(int(op['off']) // 4) + word_delta}u]"
        if k == "global_read_vec":
            return f"(*g{int(op['gidxs'][word_delta])})"
        if k == "arg_slot" and int(op.get("sz", 4)) == 8:
            return f"arg{int(op['aidx']) + word_delta}"
        if k in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn"):
            if k == "this_dyn":
                base_e = "self"
                pad_d = this_pad
            elif k == "arg_dyn":
                base_e = f"arg{int(op['aidx'])}"
                pad_d = arg_pads.get(int(op["aidx"]), 0)
            elif k == "chain_dyn":
                base_e = f"self->ptrs[{int(op['poff']) // 4}u]"
                pad_d = 0
            else:
                base_e = f"arg{int(op['aidx'])}->ptrs[{int(op['poff']) // 4}u]"
                pad_d = 0
            disp_u = (int(op["disp"]) + pad_d + word_delta * 4) & 0xFFFFFFFF
            bo = f"(r_{op['reg']} + {hex32(disp_u)}u)" if disp_u else f"r_{op['reg']}"
            return f"{base_e}->words[({bo}) >> 2u]"
        if k == "arg_chain_field":
            return f"arg{int(op['aidx'])}->ptrs[{int(op['poff']) // 4}u]->words[{(int(op['off']) // 4) + word_delta}u]"
        if k == "chain2_field":
            return f"self->ptrs[{int(op['poff1']) // 4}u]->ptrs[{int(op['poff2']) // 4}u]->words[{(int(op['off']) // 4) + word_delta}u]"
        if k == "arg_chain2_field":
            return f"arg{int(op['aidx'])}->ptrs[{int(op['poff1']) // 4}u]->ptrs[{int(op['poff2']) // 4}u]->words[{(int(op['off']) // 4) + word_delta}u]"
        if k in ("this_idx", "arg_idx", "chain_idx", "arg_chain_idx", "chain2_idx"):
            if k == "this_idx":
                base_e = "self"
            elif k == "arg_idx":
                base_e = f"arg{int(op['aidx'])}"
            elif k == "chain_idx":
                base_e = f"self->ptrs[{int(op['poff']) // 4}u]"
            elif k == "arg_chain_idx":
                base_e = f"arg{int(op['aidx'])}->ptrs[{int(op['poff']) // 4}u]"
            else:
                base_e = f"self->ptrs[{int(op['poff1']) // 4}u]->ptrs[{int(op['poff2']) // 4}u]"
            off = int(op["off"])
            sc = int(op["scale"])
            idx_e = f"(r_{op['idx_reg']} & 3u)" if op.get("mask3", True) else f"r_{op['idx_reg']}"
            return f"{base_e}->words[{(off // 4) + word_delta}u + {idx_e} * {sc // 4}u]"
        if word_delta == 0:
            return _read_op(op)
        raise ValueError(f"unsupported multi-word read op: {op} +{word_delta}")

    def _write_word_at(dst: dict[str, Any], word_delta: int, val_expr: str) -> None:
        k = dst["kind"]
        if k == "local":
            si = slot_to_idx[int(dst["slot"]) + word_delta * 4]
            lines.append(f"    lstack[{si}u] = {val_expr};")
            return
        if k == "this_field":
            lines.append(f"    self->words[{((int(dst['off']) + this_pad) // 4) + word_delta}u] = {val_expr};")
            return
        if k == "arg_field":
            ai = int(dst["aidx"])
            lines.append(f"    arg{ai}->words[{((int(dst['off']) + arg_pads.get(ai, 0)) // 4) + word_delta}u] = {val_expr};")
            return
        if k in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn"):
            if k == "this_dyn":
                base_e = "self"
                pad_d = this_pad
            elif k == "arg_dyn":
                base_e = f"arg{int(dst['aidx'])}"
                pad_d = arg_pads.get(int(dst["aidx"]), 0)
            elif k == "chain_dyn":
                base_e = f"self->ptrs[{int(dst['poff']) // 4}u]"
                pad_d = 0
            else:
                base_e = f"arg{int(dst['aidx'])}->ptrs[{int(dst['poff']) // 4}u]"
                pad_d = 0
            disp_u = (int(dst["disp"]) + pad_d + word_delta * 4) & 0xFFFFFFFF
            bo = f"(r_{dst['reg']} + {hex32(disp_u)}u)" if disp_u else f"r_{dst['reg']}"
            lines.append(f"    {base_e}->words[({bo}) >> 2u] = {val_expr};")
            return
        if k == "chain_field":
            lines.append(f"    self->ptrs[{int(dst['poff']) // 4}u]->words[{(int(dst['off']) // 4) + word_delta}u] = {val_expr};")
            return
        if k == "arg_chain_field":
            lines.append(f"    arg{int(dst['aidx'])}->ptrs[{int(dst['poff']) // 4}u]->words[{(int(dst['off']) // 4) + word_delta}u] = {val_expr};")
            return
        if k in ("this_idx", "arg_idx", "chain_idx"):
            base_e = "self" if k == "this_idx" else (f"arg{int(dst['aidx'])}" if k == "arg_idx" else f"self->ptrs[{int(dst['poff']) // 4}u]")
            off = int(dst["off"])
            sc = int(dst["scale"])
            idx_e = f"(r_{dst['idx_reg']} & 3u)" if dst.get("mask3", True) else f"r_{dst['idx_reg']}"
            lines.append(f"    {base_e}->words[{(off // 4) + word_delta}u + {idx_e} * {sc // 4}u] = {val_expr};")
            return
        if k == "global_write_vec":
            lines.append(f"    *g{int(dst['gidxs'][word_delta])} = {val_expr};")
            return
        raise ValueError(f"unsupported multi-word write dst: {dst} +{word_delta}")

    def _read_f32(op: dict[str, Any]) -> str:
        if op["kind"] == "xmm":
            return f"x_{op['reg']}[0u]"
        return f"u32_to_f32({_read_op(op)})"

    def _read_f64_or_f32(op: dict[str, Any]) -> str:
        if int(op.get("sz", 4)) == 8:
            return f"u64_to_f64((static_cast<std::uint64_t>({_read_word_at(op, 1)}) << 32u) | static_cast<std::uint64_t>({_read_word_at(op, 0)}))"
        return f"static_cast<double>(u32_to_f32({_read_op(op)}))"

    def _write_op(dst: dict[str, Any], val_expr: str) -> None:
        k = dst["kind"]
        sz = int(dst["sz"])
        if k == "reg":
            rn = dst["reg"]
            boff = int(dst.get("boff", 0))
            if sz == 4:
                lines.append(f"    r_{rn} = {val_expr};")
            elif sz == 2:
                lines.append(f"    r_{rn} = (r_{rn} & 0xFFFF0000u) | ({val_expr} & 0xFFFFu);")
            elif boff == 0:
                lines.append(f"    r_{rn} = (r_{rn} & 0xFFFFFF00u) | ({val_expr} & 0xFFu);")
            else:
                lines.append(f"    r_{rn} = (r_{rn} & 0xFFFF00FFu) | (({val_expr} & 0xFFu) << 8u);")
            return
        if k == "local":
            si = slot_to_idx[int(dst["slot"])]
            boff = int(dst.get("boff", 0))
            if sz == 4:
                lines.append(f"    lstack[{si}u] = {val_expr};")
            elif sz == 2:
                sh = boff * 8
                msk = (~(0xFFFF << sh)) & 0xFFFFFFFF
                rhs = f"({val_expr} & 0xFFFFu)" if sh == 0 else f"(({val_expr} & 0xFFFFu) << {sh}u)"
                lines.append(f"    lstack[{si}u] = (lstack[{si}u] & {hex32(msk)}u) | {rhs};")
            else:
                sh = boff * 8
                msk = (~(0xFF << sh)) & 0xFFFFFFFF
                rhs = f"({val_expr} & 0xFFu)" if sh == 0 else f"(({val_expr} & 0xFFu) << {sh}u)"
                lines.append(f"    lstack[{si}u] = (lstack[{si}u] & {hex32(msk)}u) | {rhs};")
            return
        if k in ("this_field", "arg_field", "chain_field", "arg_chain_field"):
            if k == "this_field":
                base_expr = "self"
                off = int(dst["off"]) + this_pad
            elif k == "arg_field":
                ai = int(dst["aidx"])
                base_expr = f"arg{ai}"
                off = int(dst["off"]) + arg_pads.get(ai, 0)
            elif k == "arg_chain_field":
                base_expr = f"arg{int(dst['aidx'])}->ptrs[{int(dst['poff']) // 4}u]"
                off = int(dst["off"])
            else:
                base_expr = f"self->ptrs[{int(dst['poff']) // 4}u]"
                off = int(dst["off"])
            w = off // 4
            sh = (off % 4) * 8
            if sz == 4:
                if sh == 0:
                    lines.append(f"    {base_expr}->words[{w}u] = {val_expr};")
                else:
                    lo_msk = ((1 << sh) - 1) & 0xFFFFFFFF
                    hi_msk = (~((1 << sh) - 1)) & 0xFFFFFFFF
                    lines.append(f"    {{ const std::uint32_t _uv = {val_expr}; {base_expr}->words[{w}u] = ({base_expr}->words[{w}u] & {hex32(lo_msk)}u) | (_uv << {sh}u); {base_expr}->words[{w + 1}u] = ({base_expr}->words[{w + 1}u] & {hex32(hi_msk)}u) | (_uv >> {32 - sh}u); }}")
            elif sz == 2:
                if sh == 24:
                    lines.append(f"    {{ const std::uint32_t _uv = ({val_expr}) & 0xFFFFu; {base_expr}->words[{w}u] = ({base_expr}->words[{w}u] & 0x00FFFFFFu) | ((_uv & 0xFFu) << 24u); {base_expr}->words[{w + 1}u] = ({base_expr}->words[{w + 1}u] & 0xFFFFFF00u) | ((_uv >> 8u) & 0xFFu); }}")
                else:
                    msk = (~(0xFFFF << sh)) & 0xFFFFFFFF
                    rhs = f"({val_expr} & 0xFFFFu)" if sh == 0 else f"(({val_expr} & 0xFFFFu) << {sh}u)"
                    lines.append(f"    {base_expr}->words[{w}u] = ({base_expr}->words[{w}u] & {hex32(msk)}u) | {rhs};")
            else:
                msk = (~(0xFF << sh)) & 0xFFFFFFFF
                rhs = f"({val_expr} & 0xFFu)" if sh == 0 else f"(({val_expr} & 0xFFu) << {sh}u)"
                lines.append(f"    {base_expr}->words[{w}u] = ({base_expr}->words[{w}u] & {hex32(msk)}u) | {rhs};")
            return
        if k in ("this_idx", "arg_idx", "chain_idx"):
            base_e = "self" if k == "this_idx" else (f"arg{int(dst['aidx'])}" if k == "arg_idx" else f"self->ptrs[{int(dst['poff']) // 4}u]")
            off = int(dst["off"])
            sc = int(dst["scale"])
            idx_e = f"(r_{dst['idx_reg']} & 3u)" if dst.get("mask3", True) else f"r_{dst['idx_reg']}"
            if sz == 4 and (off % 4) == 0 and (sc % 4) == 0:
                lines.append(f"    {base_e}->words[{off // 4}u + {idx_e} * {sc // 4}u] = {val_expr};")
            else:
                bo = f"({off}u + {idx_e} * {sc}u)"
                msk_b = "0xFFu" if sz == 1 else "0xFFFFu"
                lines.append(f"    {{ const std::uint32_t _bo = {bo}; const std::uint32_t _sh = (_bo & 3u) * 8u; {base_e}->words[_bo >> 2u] = ({base_e}->words[_bo >> 2u] & ~({msk_b} << _sh)) | ((({val_expr}) & {msk_b}) << _sh); }}")
            return
        if k in ("this_dyn", "arg_dyn", "chain_dyn", "arg_chain_dyn"):
            if k == "this_dyn":
                base_e = "self"
                pad_d = this_pad
            elif k == "arg_dyn":
                base_e = f"arg{int(dst['aidx'])}"
                pad_d = arg_pads.get(int(dst["aidx"]), 0)
            elif k == "chain_dyn":
                base_e = f"self->ptrs[{int(dst['poff']) // 4}u]"
                pad_d = 0
            else:
                base_e = f"arg{int(dst['aidx'])}->ptrs[{int(dst['poff']) // 4}u]"
                pad_d = 0
            disp_u = (int(dst["disp"]) + pad_d) & 0xFFFFFFFF
            bo = f"(r_{dst['reg']} + {hex32(disp_u)}u)" if disp_u else f"r_{dst['reg']}"
            if sz == 4:
                lines.append(f"    {base_e}->words[({bo}) >> 2u] = {val_expr};")
            else:
                msk_b = "0xFFu" if sz == 1 else "0xFFFFu"
                lines.append(f"    {{ const std::uint32_t _bo = {bo}; const std::uint32_t _sh = (_bo & 3u) * 8u; {base_e}->words[_bo >> 2u] = ({base_e}->words[_bo >> 2u] & ~({msk_b} << _sh)) | ((({val_expr}) & {msk_b}) << _sh); }}")
            return
        if k == "global_write":
            gi = int(dst["gidx"])
            boff = int(dst.get("boff", 0))
            if sz == 4:
                lines.append(f"    *g{gi} = {val_expr};")
            elif sz == 2:
                sh = boff * 8
                msk = (~(0xFFFF << sh)) & 0xFFFFFFFF
                rhs = f"({val_expr} & 0xFFFFu)" if sh == 0 else f"(({val_expr} & 0xFFFFu) << {sh}u)"
                lines.append(f"    *g{gi} = (*g{gi} & {hex32(msk)}u) | {rhs};")
            else:
                sh = boff * 8
                msk = (~(0xFF << sh)) & 0xFFFFFFFF
                rhs = f"({val_expr} & 0xFFu)" if sh == 0 else f"(({val_expr} & 0xFFu) << {sh}u)"
                lines.append(f"    *g{gi} = (*g{gi} & {hex32(msk)}u) | {rhs};")
            return
        raise ValueError(f"unsupported cfg write dst: {dst}")

    def _emit_logic_flags(res_var: str, sz: int) -> None:
        sb = _sign_bit(sz)
        lines.append(f"    f_zf = ({res_var} == 0u); f_sf = (({res_var} & {sb}) != 0u); f_cf = false; f_of = false;")

    for op in ir_ops:
        k = op["op"]
        if k == "label":
            lines.append(f"L_{op['addr'][2:]}:")
        elif k == "jmp":
            if op.get("is_back"):
                lines.append(f"    if (++_loop_iters <= 4096u) goto L_{op['tgt'][2:]};")
            else:
                lines.append(f"    goto L_{op['tgt'][2:]};")
        elif k == "jcc":
            if op.get("is_back"):
                lines.append(f"    if ({_cfg_cc_expr(op['jcc'][1:])} && ++_loop_iters <= 4096u) goto L_{op['tgt'][2:]};")
            else:
                lines.append(f"    if ({_cfg_cc_expr(op['jcc'][1:])}) goto L_{op['tgt'][2:]};")
        elif k == "ret":
            rk = op["kind"]
            if ret_kind == "void":
                lines.append("    return;")
            elif ret_kind == "u8":
                lines.append("    return static_cast<std::uint8_t>(r_eax & 0xFFu);")
            elif ret_kind == "u16":
                lines.append("    return static_cast<std::uint16_t>(r_eax & 0xFFFFu);")
            elif ret_kind == "f32":
                lines.append("    return f32_to_u32(static_cast<float>(fpu_st[fpu_top - 1]));")
            elif ret_kind == "u32":
                lines.append("    return r_eax;")
            elif ret_kind == "this_ptr":
                off = int(op.get("off", 0)) + this_pad
                if p["family"] == "leaf_cfg_mutate_this":
                    if off == 0:
                        lines.append("    return self;")
                    elif off > 0:
                        lines.append(f"    return reinterpret_cast<decltype(self)>(reinterpret_cast<std::uint8_t*>(self) + {off}u);")
                    else:
                        lines.append(f"    return reinterpret_cast<decltype(self)>(reinterpret_cast<std::uint8_t*>(self) - {-off}u);")
                else:
                    if off == 0:
                        lines.append("    return reinterpret_cast<const std::uint8_t*>(self);")
                    elif off > 0:
                        lines.append(f"    return reinterpret_cast<const std::uint8_t*>(self) + {off}u;")
                    else:
                        lines.append(f"    return reinterpret_cast<const std::uint8_t*>(self) - {-off}u;")
            elif ret_kind == "arg0_ptr":
                lines.append("    return arg0;")
        elif k == "cmp_ptr_nonnull":
            lines.append("    f_zf = false; f_sf = false; f_cf = false; f_of = false;")
        elif k == "xor_zero":
            _write_op({"kind": "reg", "reg": op["reg"], "sz": op["sz"], "boff": op["boff"]}, "0u")
            lines.append("    f_zf = true; f_sf = false; f_cf = false; f_of = false;")
        elif k == "or_allones":
            lines.append(f"    r_{op['reg']} = 0xFFFFFFFFu;")
            lines.append("    f_zf = false; f_sf = true; f_cf = false; f_of = false;")
        elif k == "lea_scalar":
            terms: list[str] = []
            if op["base"]:
                terms.append(f"r_{op['base']}")
            if op["index"]:
                sc = int(op["scale"])
                terms.append(f"r_{op['index']}" if sc == 1 else f"(r_{op['index']} * {sc}u)")
            d = int(op["disp"]) & 0xFFFFFFFF
            if d != 0 or not terms:
                terms.append(f"{hex32(d)}u")
            lines.append(f"    r_{op['dst']} = {' + '.join(terms)};")
        elif k == "mov":
            if op["src"]["kind"] == "arg_slot" and int(op["src"]["aidx"]) in set(p.get("ptr_args", ())) and op["dst"]["kind"] == "reg":
                aidx_m = int(op["src"]["aidx"])
                if aidx_m in arg_range_ends:
                    _write_op(op["dst"], _read_op(op["src"]))
                elif aidx_m in arg_range_begins:
                    _write_op(op["dst"], "0u")
                else:
                    # Pointer argument moved to register: 0u byte offset when used in dynamic/loop pointer arithmetic, 1u otherwise.
                    _write_op(op["dst"], "0u" if has_backedge else "1u")
            elif uses_chain_dyn and op["dst"]["kind"] == "reg" and (
                (op["src"]["kind"] == "this_field" and has_chain and int(op["src"]["off"]) == int(chain_poff))
                or (op["src"]["kind"] == "arg_field" and int(op["src"]["aidx"]) in arg_chain_sets and int(op["src"]["off"]) in arg_chain_sets[int(op["src"]["aidx"])])
            ):
                _write_op(op["dst"], "0u")
            else:
                _write_op(op["dst"], _read_op(op["src"]))
        elif k == "rep_movs":
            unit = int(op["unit"])
            cnt = int(op["count"])
            nbytes = cnt * unit
            d_desc = op["dst"]
            s_desc = op["src"]
            def _rep_ptr(desc: dict[str, Any], dyn_reg: str) -> tuple[str, str]:
                dk = desc["kind"]
                if dk == "this":
                    return "self", f"{int(desc['off'])}u"
                if dk == "this_dyn":
                    return "self", f"r_{dyn_reg}"
                if dk == "arg":
                    return f"arg{int(desc['aidx'])}", f"{int(desc['off'])}u"
                if dk == "arg_dyn":
                    return f"arg{int(desc['aidx'])}", f"r_{dyn_reg}"
                if dk == "chain":
                    return f"self->ptrs[{int(desc['poff']) // 4}u]", f"{int(desc['off'])}u"
                if dk == "arg_chain":
                    return f"arg{int(desc['aidx'])}->ptrs[{int(desc['poff']) // 4}u]", f"{int(desc['off'])}u"
                raise ValueError(f"unsupported rep ptr: {desc}")
            dbase, doff_e = _rep_ptr(d_desc, "edi")
            sbase, soff_e = _rep_ptr(s_desc, "esi")
            lines.append(
                f"    for (std::uint32_t _rb = 0u; _rb < {nbytes}u; ++_rb) {{ "
                f"const std::uint32_t _sb = ({soff_e}) + _rb; const std::uint32_t _db = ({doff_e}) + _rb; "
                f"const std::uint32_t _bv = ({sbase}->words[_sb >> 2u] >> ((_sb & 3u) * 8u)) & 0xFFu; "
                f"const std::uint32_t _dsh = (_db & 3u) * 8u; "
                f"{dbase}->words[_db >> 2u] = ({dbase}->words[_db >> 2u] & ~(0xFFu << _dsh)) | (_bv << _dsh); }}"
            )
            if d_desc["kind"].endswith("_dyn"):
                lines.append(f"    r_edi += {nbytes}u;")
            if s_desc["kind"].endswith("_dyn"):
                lines.append(f"    r_esi += {nbytes}u;")
            if op.get("is_rep"):
                lines.append("    r_ecx = 0u;")
        elif k == "rep_stos":
            unit = int(op["unit"])
            cnt = int(op["count"])
            nbytes = cnt * unit
            d_desc = op["dst"]
            dk = d_desc["kind"]
            if dk == "this":
                dbase, doff_e = "self", f"{int(d_desc['off'])}u"
            elif dk == "this_dyn":
                dbase, doff_e = "self", "r_edi"
            elif dk == "arg":
                dbase, doff_e = f"arg{int(d_desc['aidx'])}", f"{int(d_desc['off'])}u"
            elif dk == "arg_dyn":
                dbase, doff_e = f"arg{int(d_desc['aidx'])}", "r_edi"
            else:
                dbase, doff_e = f"self->ptrs[{int(d_desc['poff']) // 4}u]", f"{int(d_desc['off'])}u"
            lines.append(
                f"    for (std::uint32_t _rb = 0u; _rb < {nbytes}u; ++_rb) {{ "
                f"const std::uint32_t _db = ({doff_e}) + _rb; "
                f"const std::uint32_t _bv = (r_eax >> ((_rb % {unit}u) * 8u)) & 0xFFu; "
                f"const std::uint32_t _dsh = (_db & 3u) * 8u; "
                f"{dbase}->words[_db >> 2u] = ({dbase}->words[_db >> 2u] & ~(0xFFu << _dsh)) | (_bv << _dsh); }}"
            )
            if dk.endswith("_dyn"):
                lines.append(f"    r_edi += {nbytes}u;")
            if op.get("is_rep"):
                lines.append("    r_ecx = 0u;")
        elif k == "movzx":
            _write_op(op["dst"], _read_op(op["src"]))
        elif k == "movsx":
            ssz = int(op["src"]["sz"])
            se = _read_op(op["src"])
            if ssz == 1:
                expr = f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>({se} & 0xFFu)))"
            else:
                expr = f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>({se} & 0xFFFFu)))"
            _write_op(op["dst"], expr)
        elif k == "cmp":
            sz = int(op["sz"])
            m = _mask(sz)
            sb = _sign_bit(sz)
            lines.append(f"    {{ const std::uint32_t _a = ({_read_op(op['a'])}) & {m}; const std::uint32_t _b = ({_read_op(op['b'])}) & {m}; const std::uint32_t _r = (_a - _b) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_a < _b); f_of = (((_a ^ _b) & (_a ^ _r) & {sb}) != 0u); }}")
        elif k == "test":
            sz = int(op["sz"])
            m = _mask(sz)
            sb = _sign_bit(sz)
            lines.append(f"    {{ const std::uint32_t _r = (({_read_op(op['a'])}) & ({_read_op(op['b'])})) & {m}; std::uint32_t _p = _r & 0xFFu; _p ^= _p >> 4u; _p ^= _p >> 2u; _p ^= _p >> 1u; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = false; f_of = false; f_pf = ((_p & 1u) == 0u); }}")
        elif k == "setcc":
            _write_op(op["dst"], f"({_cfg_cc_expr(op['cc'])} ? 1u : 0u)")
        elif k == "cmovcc":
            lines.append(f"    if ({_cfg_cc_expr(op['cc'])}) {{ r_{op['dst']} = {_read_op(op['src'])}; }}")
        elif k == "cdq":
            lines.append("    r_edx = ((r_eax & 0x80000000u) != 0u) ? 0xFFFFFFFFu : 0u;")
        elif k == "cwde":
            lines.append("    r_eax = static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>(r_eax & 0xFFFFu)));")
        elif k == "cbw":
            lines.append("    r_eax = (r_eax & 0xFFFF0000u) | (static_cast<std::uint32_t>(static_cast<std::int16_t>(static_cast<std::int8_t>(r_eax & 0xFFu))) & 0xFFFFu);")
        elif k == "mul1":
            lines.append(f"    {{ const std::uint64_t _p = static_cast<std::uint64_t>(r_eax) * static_cast<std::uint64_t>({_read_op(op['src'])}); r_eax = static_cast<std::uint32_t>(_p & 0xFFFFFFFFu); r_edx = static_cast<std::uint32_t>(_p >> 32u); f_cf = (r_edx != 0u); f_of = f_cf; }}")
        elif k == "imul1":
            lines.append(f"    {{ const std::int64_t _p = static_cast<std::int64_t>(static_cast<std::int32_t>(r_eax)) * static_cast<std::int64_t>(static_cast<std::int32_t>({_read_op(op['src'])})); r_eax = static_cast<std::uint32_t>(_p & 0xFFFFFFFFll); r_edx = static_cast<std::uint32_t>((static_cast<std::uint64_t>(_p)) >> 32u); const bool _ov = (_p != static_cast<std::int64_t>(static_cast<std::int32_t>(r_eax))); f_cf = _ov; f_of = _ov; }}")
        elif k == "div1":
            lines.append(f"    {{ const std::uint32_t _d = {_read_op(op['src'])}; if (_d != 0u) {{ const std::uint64_t _n = (static_cast<std::uint64_t>(r_edx) << 32u) | static_cast<std::uint64_t>(r_eax); r_eax = static_cast<std::uint32_t>(_n / static_cast<std::uint64_t>(_d)); r_edx = static_cast<std::uint32_t>(_n % static_cast<std::uint64_t>(_d)); }} }}")
        elif k == "idiv1":
            lines.append(f"    {{ const std::int32_t _d = static_cast<std::int32_t>({_read_op(op['src'])}); if (_d != 0) {{ const std::int64_t _n = static_cast<std::int64_t>((static_cast<std::uint64_t>(r_edx) << 32u) | static_cast<std::uint64_t>(r_eax)); if (!(_n == (-9223372036854775807ll - 1ll) && _d == -1)) {{ r_eax = static_cast<std::uint32_t>(_n / static_cast<std::int64_t>(_d)); r_edx = static_cast<std::uint32_t>(_n % static_cast<std::int64_t>(_d)); }} }} }}")
        elif k == "bsr":
            lines.append(f"    {{ const std::uint32_t _v = {_read_op(op['src'])}; f_zf = (_v == 0u); if (_v != 0u) {{ std::uint32_t _i = 31u; while ((_v & (1u << _i)) == 0u) {{ --_i; }} r_{op['dst']} = _i; }} }}")
        elif k == "bsf":
            lines.append(f"    {{ const std::uint32_t _v = {_read_op(op['src'])}; f_zf = (_v == 0u); if (_v != 0u) {{ std::uint32_t _i = 0u; while ((_v & (1u << _i)) == 0u) {{ ++_i; }} r_{op['dst']} = _i; }} }}")
        elif k == "xchg":
            lines.append(f"    {{ const std::uint32_t _t = r_{op['r0']}; r_{op['r0']} = r_{op['r1']}; r_{op['r1']} = _t; }}")
        elif k == "xadd":
            dst = op["dst"]
            reg_op = op["reg"]
            sz = int(dst["sz"])
            m = _mask(sz)
            sb = _sign_bit(sz)
            lines.append(f"    {{ const std::uint32_t _old = ({_read_op(dst)}) & {m}; const std::uint32_t _add = ({_read_op(reg_op)}) & {m}; const std::uint32_t _r = (_old + _add) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_r < _old); f_of = (((~(_old ^ _add)) & (_old ^ _r) & {sb}) != 0u);")
            _write_op(dst, "_r")
            _write_op(reg_op, "_old")
            lines.append("    }")
        elif k == "cmpxchg":
            dst = op["dst"]
            lines.append(f"    {{ const std::uint32_t _old = {_read_op(dst)}; const std::uint32_t _r = r_eax - _old; f_zf = (_r == 0u); f_sf = ((_r & 0x80000000u) != 0u); f_cf = (r_eax < _old); f_of = (((r_eax ^ _old) & (r_eax ^ _r) & 0x80000000u) != 0u); if (f_zf) {{")
            _write_op(dst, _read_op(op["src"]))
            lines.append("    } else { r_eax = _old; } }")
        elif k in ("bt", "bts", "btr", "btc"):
            rn = op["dst"]["reg"]
            lines.append(f"    {{ const std::uint32_t _m = 1u << (({_read_op(op['bit'])}) & 31u); f_cf = ((r_{rn} & _m) != 0u);")
            if k == "bts":
                lines.append(f"    r_{rn} |= _m;")
            elif k == "btr":
                lines.append(f"    r_{rn} &= ~_m;")
            elif k == "btc":
                lines.append(f"    r_{rn} ^= _m;")
            lines.append("    }")
        elif k == "shld":
            rn = op["dst"]
            lines.append(f"    {{ const std::uint32_t _sh = ({_read_op(op['cnt'])}) & 31u; if (_sh != 0u) {{ const std::uint32_t _a = r_{rn}; const std::uint32_t _b = {_read_op(op['src'])}; const std::uint32_t _r = (_a << _sh) | (_b >> (32u - _sh)); r_{rn} = _r; f_zf = (_r == 0u); f_sf = ((_r & 0x80000000u) != 0u); f_cf = (((_a >> (32u - _sh)) & 1u) != 0u); }} }}")
        elif k == "shrd":
            rn = op["dst"]
            lines.append(f"    {{ const std::uint32_t _sh = ({_read_op(op['cnt'])}) & 31u; if (_sh != 0u) {{ const std::uint32_t _a = r_{rn}; const std::uint32_t _b = {_read_op(op['src'])}; const std::uint32_t _r = (_a >> _sh) | (_b << (32u - _sh)); r_{rn} = _r; f_zf = (_r == 0u); f_sf = ((_r & 0x80000000u) != 0u); f_cf = (((_a >> (_sh - 1u)) & 1u) != 0u); }} }}")
        elif k == "bswap":
            rn = op["dst"]["reg"]
            lines.append(f"    r_{rn} = ((r_{rn} & 0x000000FFu) << 24u) | ((r_{rn} & 0x0000FF00u) << 8u) | ((r_{rn} & 0x00FF0000u) >> 8u) | ((r_{rn} & 0xFF000000u) >> 24u);")
        elif k == "sbb_self":
            sz = int(op["sz"])
            m = _mask(sz)
            lines.append(f"    {{ const std::uint32_t _r = f_cf ? {m} : 0u; f_zf = (_r == 0u); f_sf = f_cf; f_of = false;")
            _write_op({"kind": "reg", "reg": op["reg"], "sz": sz, "boff": op["boff"]}, "_r")
            lines.append("    }")
        elif k in ("inc", "dec", "neg", "not"):
            dst = op["dst"]
            sz = int(dst["sz"])
            m = _mask(sz)
            sb = _sign_bit(sz)
            cur = _read_op(dst)
            lines.append(f"    {{ const std::uint32_t _a = ({cur}) & {m};")
            if k == "inc":
                lines.append(f"    const std::uint32_t _r = (_a + 1u) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_of = (_r == {sb});")
            elif k == "dec":
                lines.append(f"    const std::uint32_t _r = (_a - 1u) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_of = (_a == {sb});")
            elif k == "neg":
                lines.append(f"    const std::uint32_t _r = (0u - _a) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_a != 0u); f_of = (_a == {sb});")
            else:
                lines.append(f"    const std::uint32_t _r = (~_a) & {m};")
            _write_op(dst, "_r")
            lines.append("    }")
        elif k == "imul":
            lines.append(f"    r_{op['dst']} = static_cast<std::uint32_t>(static_cast<std::int32_t>({_read_op(op['a'])}) * static_cast<std::int32_t>({_read_op(op['b'])}));")
        elif k in ("add", "sub", "and", "or", "xor", "sbb", "adc", "shl", "sal", "shr", "sar", "rol", "ror"):
            dst = op["dst"]
            sz = int(dst["sz"])
            m = _mask(sz)
            sb = _sign_bit(sz)
            lines.append(f"    {{ const std::uint32_t _a = ({_read_op(dst)}) & {m}; const std::uint32_t _b = ({_read_op(op['src'])}) & {m};")
            if k == "add":
                lines.append(f"    const std::uint32_t _r = (_a + _b) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_r < _a); f_of = (((~(_a ^ _b)) & (_a ^ _r) & {sb}) != 0u);")
            elif k == "sub":
                lines.append(f"    const std::uint32_t _r = (_a - _b) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_a < _b); f_of = (((_a ^ _b) & (_a ^ _r) & {sb}) != 0u);")
            elif k == "adc":
                lines.append(f"    const std::uint32_t _c = f_cf ? 1u : 0u; const std::uint32_t _r = (_a + _b + _c) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_c ? (_r <= _a) : (_r < _a)); f_of = (((~(_a ^ _b)) & (_a ^ _r) & {sb}) != 0u);")
            elif k == "sbb":
                lines.append(f"    const std::uint32_t _c = f_cf ? 1u : 0u; const std::uint32_t _r = (_a - _b - _c) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (_c ? (_a <= _b) : (_a < _b)); f_of = (((_a ^ _b) & (_a ^ _r) & {sb}) != 0u);")
            elif k in ("and", "or", "xor"):
                cop = {"and": "&", "or": "|", "xor": "^"}[k]
                lines.append(f"    const std::uint32_t _r = (_a {cop} _b) & {m}; f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = false; f_of = false;")
            elif k in ("shl", "sal"):
                lines.append(f"    const std::uint32_t _sh = _b & 31u; const std::uint32_t _r = (_a << _sh) & {m}; if (_sh != 0u) {{ f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (((_a >> ({sz * 8}u - _sh)) & 1u) != 0u); }}")
            elif k == "shr":
                lines.append(f"    const std::uint32_t _sh = _b & 31u; const std::uint32_t _r = (_a >> _sh) & {m}; if (_sh != 0u) {{ f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (((_a >> (_sh - 1u)) & 1u) != 0u); }}")
            elif k == "sar":
                st = {1: "std::int8_t", 2: "std::int16_t", 4: "std::int32_t"}[sz]
                lines.append(f"    const std::uint32_t _sh = _b & 31u; const std::uint32_t _r = static_cast<std::uint32_t>(static_cast<{st}>(_a) >> _sh) & {m}; if (_sh != 0u) {{ f_zf = (_r == 0u); f_sf = ((_r & {sb}) != 0u); f_cf = (((_a >> (_sh - 1u)) & 1u) != 0u); }}")
            elif k == "rol":
                bw = sz * 8
                lines.append(f"    const std::uint32_t _sh = _b & {bw - 1}u; const std::uint32_t _r = _sh ? (((_a << _sh) | (_a >> ({bw}u - _sh))) & {m}) : _a;")
            elif k == "ror":
                bw = sz * 8
                lines.append(f"    const std::uint32_t _sh = _b & {bw - 1}u; const std::uint32_t _r = _sh ? (((_a >> _sh) | (_a << ({bw}u - _sh))) & {m}) : _a;")
            _write_op(dst, "_r")
            lines.append("    }")
        elif k == "sse_zero":
            d = op["dst"]
            lines.append(f"    x_{d}[0u] = 0.0f; x_{d}[1u] = 0.0f; x_{d}[2u] = 0.0f; x_{d}[3u] = 0.0f;")
        elif k == "sse_mov_to_xmm":
            lines.append(f"    x_{op['dst']}[0u] = {_read_f32(op['src'])};")
        elif k == "sse_mov128_to_xmm":
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = u32_to_f32({_read_word_at(op['src'], lane)});")
        elif k == "sse_store_f32":
            _write_op(op["dst"], f"f32_to_u32(x_{op['src']}[0u])")
        elif k == "sse_store_f128":
            s = op["src"]
            for lane in range(4):
                _write_word_at(op["dst"], lane, f"f32_to_u32(x_{s}[{lane}u])")
        elif k == "sse_mov64_to_xmm":
            d = op["dst"]
            lines.append(f"    x_{d}[0u] = u32_to_f32({_read_word_at(op['src'], 0)});")
            lines.append(f"    x_{d}[1u] = u32_to_f32({_read_word_at(op['src'], 1)});")
            if op.get("zero_hi"):
                lines.append(f"    x_{d}[2u] = 0.0f; x_{d}[3u] = 0.0f;")
        elif k == "sse_store_f64":
            s = op["src"]
            _write_word_at(op["dst"], 0, f"f32_to_u32(x_{s}[0u])")
            _write_word_at(op["dst"], 1, f"f32_to_u32(x_{s}[1u])")
        elif k == "sse_movlps_load":
            d = op["dst"]
            lines.append(f"    x_{d}[0u] = u32_to_f32({_read_word_at(op['src'], 0)});")
            lines.append(f"    x_{d}[1u] = u32_to_f32({_read_word_at(op['src'], 1)});")
        elif k == "sse_movlps_store":
            s = op["src"]
            _write_word_at(op["dst"], 0, f"f32_to_u32(x_{s}[0u])")
            _write_word_at(op["dst"], 1, f"f32_to_u32(x_{s}[1u])")
        elif k == "sse_movhps_load":
            d = op["dst"]
            lines.append(f"    x_{d}[2u] = u32_to_f32({_read_word_at(op['src'], 0)});")
            lines.append(f"    x_{d}[3u] = u32_to_f32({_read_word_at(op['src'], 1)});")
        elif k == "sse_movhps_store":
            s = op["src"]
            _write_word_at(op["dst"], 0, f"f32_to_u32(x_{s}[2u])")
            _write_word_at(op["dst"], 1, f"f32_to_u32(x_{s}[3u])")
        elif k == "sse_movd_to_xmm":
            d = op["dst"]
            lines.append(f"    x_{d}[0u] = u32_to_f32({_read_op(op['src'])}); x_{d}[1u] = 0.0f; x_{d}[2u] = 0.0f; x_{d}[3u] = 0.0f;")
        elif k == "sse_movd_from_xmm":
            _write_op(op["dst"], f"f32_to_u32(x_{op['src']}[0u])")
        elif k in ("sse_addsd", "sse_subsd", "sse_mulsd", "sse_divsd", "sse_minsd", "sse_maxsd"):
            d = op["dst"]
            a_e = f"u64_to_f64((static_cast<std::uint64_t>(f32_to_u32(x_{d}[1u])) << 32u) | static_cast<std::uint64_t>(f32_to_u32(x_{d}[0u])))"
            b_e = f"u64_to_f64((static_cast<std::uint64_t>({_read_word_at(op['src'], 1)}) << 32u) | static_cast<std::uint64_t>({_read_word_at(op['src'], 0)}))"
            if k in ("sse_minsd", "sse_maxsd"):
                cmp_c = "<" if k == "sse_minsd" else ">"
                lines.append(f"    {{ const double _a = {a_e}; const double _b = {b_e}; const std::uint64_t _q = f64_to_u64((_a {cmp_c} _b) ? _a : _b); x_{d}[0u] = u32_to_f32(static_cast<std::uint32_t>(_q & 0xFFFFFFFFu)); x_{d}[1u] = u32_to_f32(static_cast<std::uint32_t>(_q >> 32u)); }}")
            else:
                cop = {"sse_addsd": "+", "sse_subsd": "-", "sse_mulsd": "*", "sse_divsd": "/"}[k]
                lines.append(f"    {{ const std::uint64_t _q = f64_to_u64(({a_e}) {cop} ({b_e})); x_{d}[0u] = u32_to_f32(static_cast<std::uint32_t>(_q & 0xFFFFFFFFu)); x_{d}[1u] = u32_to_f32(static_cast<std::uint32_t>(_q >> 32u)); }}")
        elif k in ("sse_ucomisd", "sse_comisd"):
            d = op["dst"]
            a_e = f"u64_to_f64((static_cast<std::uint64_t>(f32_to_u32(x_{d}[1u])) << 32u) | static_cast<std::uint64_t>(f32_to_u32(x_{d}[0u])))"
            b_e = f"u64_to_f64((static_cast<std::uint64_t>({_read_word_at(op['src'], 1)}) << 32u) | static_cast<std::uint64_t>({_read_word_at(op['src'], 0)}))"
            lines.append(f"    {{ const double _a = {a_e}; const double _b = {b_e}; const bool _un = (_a != _a) || (_b != _b); f_zf = _un || (_a == _b); f_cf = _un || (_a < _b); f_pf = _un; f_sf = false; f_of = false; }}")
        elif k == "sse_cvtsd2ss":
            b_e = f"u64_to_f64((static_cast<std::uint64_t>({_read_word_at(op['src'], 1)}) << 32u) | static_cast<std::uint64_t>({_read_word_at(op['src'], 0)}))"
            lines.append(f"    x_{op['dst']}[0u] = static_cast<float>({b_e});")
        elif k == "sse_cvtss2sd":
            d = op["dst"]
            lines.append(f"    {{ const std::uint64_t _q = f64_to_u64(static_cast<double>({_read_f32(op['src'])})); x_{d}[0u] = u32_to_f32(static_cast<std::uint32_t>(_q & 0xFFFFFFFFu)); x_{d}[1u] = u32_to_f32(static_cast<std::uint32_t>(_q >> 32u)); }}")
        elif k == "sse_cvtsi2sd":
            d = op["dst"]
            lines.append(f"    {{ const std::uint64_t _q = f64_to_u64(static_cast<double>(static_cast<std::int32_t>({_read_op(op['src'])}))); x_{d}[0u] = u32_to_f32(static_cast<std::uint32_t>(_q & 0xFFFFFFFFu)); x_{d}[1u] = u32_to_f32(static_cast<std::uint32_t>(_q >> 32u)); }}")
        elif k == "sse_cvttsd2si":
            b_e = f"u64_to_f64((static_cast<std::uint64_t>({_read_word_at(op['src'], 1)}) << 32u) | static_cast<std::uint64_t>({_read_word_at(op['src'], 0)}))"
            lines.append(f"    r_{op['dst']} = static_cast<std::uint32_t>(static_cast<std::int32_t>({b_e}));")
        elif k == "sse_pandn":
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = u32_to_f32((~f32_to_u32(x_{d}[{lane}u])) & ({_read_word_at(op['src'], lane)}));")
        elif k == "sse_unpcklps":
            d = op["dst"]
            lines.append(f"    {{ const float _a0 = x_{d}[0u]; const float _a1 = x_{d}[1u]; const float _b0 = u32_to_f32({_read_word_at(op['src'], 0)}); const float _b1 = u32_to_f32({_read_word_at(op['src'], 1)}); x_{d}[0u] = _a0; x_{d}[1u] = _b0; x_{d}[2u] = _a1; x_{d}[3u] = _b1; }}")
        elif k == "sse_unpckhps":
            d = op["dst"]
            lines.append(f"    {{ const float _a2 = x_{d}[2u]; const float _a3 = x_{d}[3u]; const float _b2 = u32_to_f32({_read_word_at(op['src'], 2)}); const float _b3 = u32_to_f32({_read_word_at(op['src'], 3)}); x_{d}[0u] = _a2; x_{d}[1u] = _b2; x_{d}[2u] = _a3; x_{d}[3u] = _b3; }}")
        elif k == "sse_movlhps":
            d = op["dst"]
            lines.append(f"    {{ const float _b0 = u32_to_f32({_read_word_at(op['src'], 0)}); const float _b1 = u32_to_f32({_read_word_at(op['src'], 1)}); x_{d}[2u] = _b0; x_{d}[3u] = _b1; }}")
        elif k == "sse_movhlps":
            d = op["dst"]
            lines.append(f"    {{ const float _b2 = u32_to_f32({_read_word_at(op['src'], 2)}); const float _b3 = u32_to_f32({_read_word_at(op['src'], 3)}); x_{d}[0u] = _b2; x_{d}[1u] = _b3; }}")
        elif k in ("sse_cmpltps", "sse_cmpeqps", "sse_cmpleps", "sse_cmpneqps"):
            cop = {"sse_cmpltps": "<", "sse_cmpeqps": "==", "sse_cmpleps": "<=", "sse_cmpneqps": "!="}[k]
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    {{ const float _b = u32_to_f32({_read_word_at(op['src'], lane)}); x_{d}[{lane}u] = u32_to_f32((x_{d}[{lane}u] {cop} _b) ? 0xFFFFFFFFu : 0u); }}")
        elif k == "sse_movmskps":
            s = op["src"]
            lines.append(f"    r_{op['dst']} = ((f32_to_u32(x_{s}[0u]) >> 31u) & 1u) | (((f32_to_u32(x_{s}[1u]) >> 31u) & 1u) << 1u) | (((f32_to_u32(x_{s}[2u]) >> 31u) & 1u) << 2u) | (((f32_to_u32(x_{s}[3u]) >> 31u) & 1u) << 3u);")
        elif k == "sse_pshufd":
            d = op["dst"]
            imm = int(op["imm"]) & 0xFF
            i0, i1, i2, i3 = imm & 3, (imm >> 2) & 3, (imm >> 4) & 3, (imm >> 6) & 3
            lines.append(f"    {{ const float _t0 = u32_to_f32({_read_word_at(op['src'], i0)}); const float _t1 = u32_to_f32({_read_word_at(op['src'], i1)}); const float _t2 = u32_to_f32({_read_word_at(op['src'], i2)}); const float _t3 = u32_to_f32({_read_word_at(op['src'], i3)}); x_{d}[0u] = _t0; x_{d}[1u] = _t1; x_{d}[2u] = _t2; x_{d}[3u] = _t3; }}")
        elif k in ("sse_addss", "sse_subss", "sse_mulss", "sse_divss"):
            cop = {"sse_addss": "+", "sse_subss": "-", "sse_mulss": "*", "sse_divss": "/"}[k]
            lines.append(f"    x_{op['dst']}[0u] = x_{op['dst']}[0u] {cop} {_read_f32(op['src'])};")
        elif k == "sse_minss":
            lines.append(f"    {{ const float _b = {_read_f32(op['src'])}; x_{op['dst']}[0u] = (x_{op['dst']}[0u] < _b) ? x_{op['dst']}[0u] : _b; }}")
        elif k == "sse_maxss":
            lines.append(f"    {{ const float _b = {_read_f32(op['src'])}; x_{op['dst']}[0u] = (x_{op['dst']}[0u] > _b) ? x_{op['dst']}[0u] : _b; }}")
        elif k == "sse_sqrtss":
            lines.append(f"    x_{op['dst']}[0u] = f32_sqrt({_read_f32(op['src'])});")
        elif k == "sse_rsqrtss":
            lines.append(f"    x_{op['dst']}[0u] = 1.0f / f32_sqrt({_read_f32(op['src'])});")
        elif k == "sse_rcpss":
            lines.append(f"    x_{op['dst']}[0u] = 1.0f / ({_read_f32(op['src'])});")
        elif k == "sse_sqrtps":
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = f32_sqrt(u32_to_f32({_read_word_at(op['src'], lane)}));")
        elif k == "sse_rsqrtps":
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = 1.0f / f32_sqrt(u32_to_f32({_read_word_at(op['src'], lane)}));")
        elif k == "sse_rcpps":
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = 1.0f / u32_to_f32({_read_word_at(op['src'], lane)});")
        elif k in ("sse_addps", "sse_subps", "sse_mulps", "sse_divps"):
            cop = {"sse_addps": "+", "sse_subps": "-", "sse_mulps": "*", "sse_divps": "/"}[k]
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = x_{d}[{lane}u] {cop} u32_to_f32({_read_word_at(op['src'], lane)});")
        elif k in ("sse_minps", "sse_maxps"):
            cmp_c = "<" if k == "sse_minps" else ">"
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    {{ const float _b = u32_to_f32({_read_word_at(op['src'], lane)}); x_{d}[{lane}u] = (x_{d}[{lane}u] {cmp_c} _b) ? x_{d}[{lane}u] : _b; }}")
        elif k in ("sse_andps", "sse_orps", "sse_xorps"):
            cop = {"sse_andps": "&", "sse_orps": "|", "sse_xorps": "^"}[k]
            d = op["dst"]
            for lane in range(4):
                lines.append(f"    x_{d}[{lane}u] = u32_to_f32(f32_to_u32(x_{d}[{lane}u]) {cop} ({_read_word_at(op['src'], lane)}));")
        elif k == "sse_shufps":
            d = op["dst"]
            imm = int(op["imm"]) & 0xFF
            i0, i1, i2, i3 = imm & 3, (imm >> 2) & 3, (imm >> 4) & 3, (imm >> 6) & 3
            lines.append(f"    {{ const float _t0 = x_{d}[{i0}u]; const float _t1 = x_{d}[{i1}u]; const float _t2 = u32_to_f32({_read_word_at(op['src'], i2)}); const float _t3 = u32_to_f32({_read_word_at(op['src'], i3)}); x_{d}[0u] = _t0; x_{d}[1u] = _t1; x_{d}[2u] = _t2; x_{d}[3u] = _t3; }}")
        elif k in ("sse_ucomiss", "sse_comiss"):
            lines.append(f"    {{ const float _a = x_{op['dst']}[0u]; const float _b = {_read_f32(op['src'])}; const bool _un = (_a != _a) || (_b != _b); f_zf = _un || (_a == _b); f_cf = _un || (_a < _b); f_pf = _un; f_sf = false; f_of = false; }}")
        elif k == "sse_cvtsi2ss":
            lines.append(f"    x_{op['dst']}[0u] = static_cast<float>(static_cast<std::int32_t>({_read_op(op['src'])}));")
        elif k == "sse_cvttss2si":
            lines.append(f"    r_{op['dst']} = static_cast<std::uint32_t>(static_cast<std::int32_t>({_read_f32(op['src'])}));")
        elif k == "lahf":
            lines.append("    { const std::uint32_t _ah = (f_sf ? 0x80u : 0u) | (f_zf ? 0x40u : 0u) | (f_pf ? 0x04u : 0u) | (f_cf ? 0x01u : 0u) | 0x02u; r_eax = (r_eax & 0xFFFF00FFu) | (_ah << 8u); }")
        elif k == "fpu_fldz":
            lines.append("    fpu_st[fpu_top++] = 0.0;")
        elif k == "fpu_fld1":
            lines.append("    fpu_st[fpu_top++] = 1.0;")
        elif k == "fpu_fld_st":
            lines.append(f"    {{ const double _v = fpu_st[fpu_top - 1 - {int(op['sti'])}]; fpu_st[fpu_top++] = _v; }}")
        elif k == "fpu_fld_mem":
            lines.append(f"    fpu_st[fpu_top++] = {_read_f64_or_f32(op['src'])};")
        elif k == "fpu_fild":
            ssz = int(op["src"]["sz"])
            se = _read_op(op["src"])
            if ssz == 2:
                lines.append(f"    fpu_st[fpu_top++] = static_cast<double>(static_cast<std::int16_t>({se} & 0xFFFFu));")
            else:
                lines.append(f"    fpu_st[fpu_top++] = static_cast<double>(static_cast<std::int32_t>({se}));")
        elif k == "fpu_fst_st":
            sti = int(op["sti"])
            lines.append(f"    fpu_st[fpu_top - 1 - {sti}] = fpu_st[fpu_top - 1];")
            if op["pop"]:
                lines.append("    --fpu_top;")
        elif k == "fpu_fst_mem":
            dst = op["dst"]
            if int(dst["sz"]) == 8:
                lines.append("    { const std::uint64_t _q = f64_to_u64(fpu_st[fpu_top - 1]);")
                _write_word_at(dst, 0, "static_cast<std::uint32_t>(_q & 0xFFFFFFFFu)")
                _write_word_at(dst, 1, "static_cast<std::uint32_t>(_q >> 32u)")
                lines.append("    }")
            else:
                _write_op(dst, "f32_to_u32(static_cast<float>(fpu_st[fpu_top - 1]))")
            if op["pop"]:
                lines.append("    --fpu_top;")
        elif k == "fpu_fabs":
            lines.append("    fpu_st[fpu_top - 1] = u64_to_f64(f64_to_u64(fpu_st[fpu_top - 1]) & 0x7FFFFFFFFFFFFFFFull);")
        elif k == "fpu_fchs":
            lines.append("    fpu_st[fpu_top - 1] = -fpu_st[fpu_top - 1];")
        elif k == "fpu_fxch":
            sti = int(op["sti"])
            lines.append(f"    {{ const double _t = fpu_st[fpu_top - 1]; fpu_st[fpu_top - 1] = fpu_st[fpu_top - 1 - {sti}]; fpu_st[fpu_top - 1 - {sti}] = _t; }}")
        elif k == "fpu_fcom_mem":
            lines.append(f"    {{ const double _a = fpu_st[fpu_top - 1]; const double _b = {_read_f64_or_f32(op['src'])}; const bool _un = (_a != _a) || (_b != _b); fpu_sw = (_un ? 0x4500u : ((_a == _b) ? 0x4000u : ((_a < _b) ? 0x0100u : 0u))); }}")
            for _ in range(int(op.get("pops", 0))):
                lines.append("    --fpu_top;")
        elif k == "fpu_fcom_st":
            sti = int(op["sti"])
            lines.append(f"    {{ const double _a = fpu_st[fpu_top - 1]; const double _b = fpu_st[fpu_top - 1 - {sti}]; const bool _un = (_a != _a) || (_b != _b); fpu_sw = (_un ? 0x4500u : ((_a == _b) ? 0x4000u : ((_a < _b) ? 0x0100u : 0u))); }}")
            for _ in range(int(op.get("pops", 0))):
                lines.append("    --fpu_top;")
        elif k == "fpu_fnstsw":
            lines.append("    r_eax = (r_eax & 0xFFFF0000u) | (fpu_sw & 0xFFFFu);")
        elif k == "fpu_fistp":
            dst = op["dst"]
            lines.append("    { const double _v = fpu_st[fpu_top - 1]; const std::int32_t _iv = static_cast<std::int32_t>(_v >= 0.0 ? (_v + 0.5) : (_v - 0.5));")
            _write_op(dst, "static_cast<std::uint32_t>(_iv)")
            lines.append("    --fpu_top; }")
        elif k == "fpu_fcomi":
            sti = int(op["sti"])
            lines.append(f"    {{ const double _a = fpu_st[fpu_top - 1]; const double _b = fpu_st[fpu_top - 1 - {sti}]; const bool _un = (_a != _a) || (_b != _b); f_zf = _un || (_a == _b); f_cf = _un || (_a < _b); f_pf = _un; f_sf = false; f_of = false; }}")
            if op["pop"]:
                lines.append("    --fpu_top;")
        elif k == "fpu_bin_mem":
            fop = op["fop"]
            rhs = _read_f64_or_f32(op["src"])
            if fop == "fadd":
                lines.append(f"    fpu_st[fpu_top - 1] += {rhs};")
            elif fop == "fsub":
                lines.append(f"    fpu_st[fpu_top - 1] -= {rhs};")
            elif fop == "fsubr":
                lines.append(f"    fpu_st[fpu_top - 1] = ({rhs}) - fpu_st[fpu_top - 1];")
            elif fop == "fmul":
                lines.append(f"    fpu_st[fpu_top - 1] *= {rhs};")
            elif fop == "fdiv":
                lines.append(f"    fpu_st[fpu_top - 1] /= {rhs};")
            elif fop == "fdivr":
                lines.append(f"    fpu_st[fpu_top - 1] = ({rhs}) / fpu_st[fpu_top - 1];")
        elif k == "fpu_bin_st":
            fop = op["fop"]
            di = int(op["dst_sti"])
            si = int(op["src_sti"])
            d_e = f"fpu_st[fpu_top - 1 - {di}]"
            s_e = f"fpu_st[fpu_top - 1 - {si}]"
            if fop == "fadd":
                lines.append(f"    {d_e} = {d_e} + {s_e};")
            elif fop == "fsub":
                lines.append(f"    {d_e} = {d_e} - {s_e};")
            elif fop == "fsubr":
                lines.append(f"    {d_e} = {s_e} - {d_e};")
            elif fop == "fmul":
                lines.append(f"    {d_e} = {d_e} * {s_e};")
            elif fop == "fdiv":
                lines.append(f"    {d_e} = {d_e} / {s_e};")
            elif fop == "fdivr":
                lines.append(f"    {d_e} = {s_e} / {d_e};")
            if op["pop"]:
                lines.append("    --fpu_top;")
        else:
            raise ValueError(f"unsupported leaf_cfg IR op: {k}")

    return lines


def emit_declarative_profile(
    census: dict[str, Any],
    *,
    out_dir: Path,
    profile_name: str,
    offset: int = 0,
    limit: int | None = None,
    exclude_vas: set[int] | frozenset[int] | None = None,
    priority_vas: list[int] | tuple[int, ...] | None = None,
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
    prio_rank: dict[int, int] = {}
    if priority_vas:
        for idx_p, pva in enumerate(priority_vas):
            if pva not in prio_rank:
                prio_rank[pva] = idx_p
        matched.sort(
            key=lambda f: (0, prio_rank[parse_int(f["va"])])
            if parse_int(f["va"]) in prio_rank
            else (1, 0)
        )
    matched = matched[offset:] if limit is None else matched[offset : offset + limit]
    if not matched:
        raise ValueError("no auto-emittable leaf functions found to emit for the requested slice")
    priority_matched_count = (
        sum(1 for f in matched if parse_int(f["va"]) in prio_rank) if prio_rank else 0
    )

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
            "return_this_field_f32",
            "return_this_field_and_u32",
            "return_this_field_add_imm",
            "return_this_indexed_ptr",
            "return_arg0_field_u32",
            "return_arg0_field_f32",
            "set_this_field_u32",
            "set_this_field_f32",
            "set_this_field_const_u32",
            "inc_dec_this_field_u32",
            "add_this_field_u32",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "return_this_indexed_field_u32":
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + int(f["stride"]) * 4)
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
        elif fam in ("return_pure_expr_u32", "branch_ssa_return_u32", "mutate_this_ssa", "mutate_arg0_ssa"):
            max_needed_bytes = max(
                max_needed_bytes,
                int(f.get("max_this_bytes", 0)),
                int(f.get("max_target_bytes", 0)),
                int(f.get("max_ptr_arg_bytes", 0)),
            )
        elif fam == "atomic_xadd_this_u32":
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "rep_movs_copy_struct":
            max_needed_bytes = max(
                max_needed_bytes,
                int(f.get("max_dst_bytes", 0)),
                int(f.get("max_src_bytes", 0)),
            )
        elif fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32", "leaf_cfg_mutate_this", "leaf_cfg_mutate_arg0", "leaf_cfg_mutate_chain", "leaf_cfg_mutate_globals"):
            max_needed_bytes = max(
                max_needed_bytes,
                int(f.get("max_this_bytes", 0)),
                int(f.get("max_chain_bytes", 0)),
            )
            if "chain2_ptr1_offset" in f:
                max_chain_host2_bytes = max(max_chain_host2_bytes, int(f["chain2_ptr1_offset"]) + 4)
                max_chain_host_bytes = max(max_chain_host_bytes, int(f["chain2_ptr2_offset"]) + 4)
            elif "chain_ptr_offset" in f:
                if fam == "leaf_cfg_mutate_chain":
                    max_chain_mut_host_bytes = max(max_chain_mut_host_bytes, int(f["chain_ptr_offset"]) + 4)
                else:
                    for cp_o in f.get("chain_ptr_offsets", [f["chain_ptr_offset"]]):
                        max_chain_host_bytes = max(max_chain_host_bytes, int(cp_o) + 4)
            for k_a, poff_a in f.get("arg_chain_ptrs", {}).items():
                if int(k_a) == int(f.get("mut_arg_chain_idx", -1)):
                    max_chain_mut_host_bytes = max(max_chain_mut_host_bytes, int(poff_a) + 4)
                else:
                    max_chain_host_bytes = max(max_chain_host_bytes, int(poff_a) + 4)
            for offs_a in f.get("arg_chain_ptr_offsets", {}).values():
                for poff_a in offs_a:
                    max_chain_host_bytes = max(max_chain_host_bytes, int(poff_a) + 4)
            for pair_a in f.get("arg_chain2_ptrs", {}).values():
                max_chain_host2_bytes = max(max_chain_host2_bytes, int(pair_a[0]) + 4)
                max_chain_host_bytes = max(max_chain_host_bytes, int(pair_a[1]) + 4)
        elif fam == "eastl_deque_prev_ptr":
            max_needed_bytes = max(
                max_needed_bytes,
                int(f["cur_offset"]) + 4,
                int(f["beg_offset"]) + 4,
                int(f["node_offset"]) + 4,
            )
        elif fam in (
            "eastl_fill_u32_loop",
            "eastl_copy_u32_loop",
            "eastl_copy_backward_u32_loop",
            "eastl_uninit_copy_u32_loop",
            "eastl_uninit_fill_n_u32_loop",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["stride"]) * 3)
        elif fam == "eastl_uninit_copy_out_u32_loop":
            max_needed_bytes = max(max_needed_bytes, int(f["stride"]) * 3 + 4)
        elif fam == "eastl_vector_erase_u32_loop":
            max_needed_bytes = max(max_needed_bytes, 16 + int(f["stride"]) * 3)
        elif fam == "eastl_bsearch_u32_loop":
            max_needed_bytes = max(max_needed_bytes, int(f.get("stride", 4)) * 4)
        elif fam in ("chain_this_ptr_field_u32", "chain_this_ptr_field_f32"):
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "chain_this_ptr_field_u8":
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 1)
        elif fam in ("chain2_this_ptr_field_u32", "chain2_this_ptr_field_f32", "chain2_this_ptr_field_u8"):
            max_chain_host2_bytes = max(max_chain_host2_bytes, int(f["ptr1_offset"]) + 4)
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr2_offset"]) + 4)
            max_needed_bytes = max(
                max_needed_bytes, int(f["field_offset"]) + (1 if fam.endswith("u8") else 4)
            )
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32", "chain_this_ptr_set_u8", "chain_this_ptr_set_const"):
            max_chain_mut_host_bytes = max(max_chain_mut_host_bytes, int(f["ptr_offset"]) + 4)
            fw = int(f.get("field_width", 1 if fam.endswith("u8") else 4))
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + fw)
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
            "chain_this_ptr_set_u8",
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
        if fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32", "chain_this_ptr_set_u8", "chain_this_ptr_set_const", "leaf_cfg_mutate_chain") or "mut_arg_chain_idx" in f:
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
        if fam in MULTI_GLOBAL_WRITE_FAMILIES:
            mg_entries: list[dict[str, Any]] = []
            for w_spec in f["writes"]:
                gidx, byte_off = _register_global(parse_int(w_spec["global_va"]))
                if gidx not in written_global_set:
                    written_global_set.add(gidx)
                    written_global_indices.append(gidx)
                mg_entries.append({**w_spec, "global_idx": gidx, "global_byte_off": byte_off})
            plan["multi_global_writes"] = mg_entries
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
        if fam == "leaf_cfg_mutate_globals":
            g_indices_list = plan.get("global_read_indices", [])
            for wi in f.get("written_global_indices", ()):
                gidx_w = g_indices_list[int(wi)]
                if gidx_w not in written_global_set:
                    written_global_set.add(gidx_w)
                    written_global_indices.append(gidx_w)
        if fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32", "leaf_cfg_mutate_arg0", "leaf_cfg_mutate_globals"):
            if "chain2_ptr1_offset" in f:
                chain2_ptr_offsets.add(int(f["chain2_ptr1_offset"]))
                chain_ptr_offsets.add(int(f["chain2_ptr2_offset"]))
            elif "chain_ptr_offset" in f:
                for cp_o in f.get("chain_ptr_offsets", [f["chain_ptr_offset"]]):
                    chain_ptr_offsets.add(int(cp_o))
        for poff_a in f.get("arg_chain_ptrs", {}).values():
            chain_ptr_offsets.add(int(poff_a))
        for offs_a in f.get("arg_chain_ptr_offsets", {}).values():
            for poff_a in offs_a:
                chain_ptr_offsets.add(int(poff_a))
        for pair_a in f.get("arg_chain2_ptrs", {}).values():
            chain2_ptr_offsets.add(int(pair_a[0]))
            chain_ptr_offsets.add(int(pair_a[1]))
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
    has_rbtree = any(p["family"] == "eastl_rbtree_find_u32" for p in plans)
    has_htable = any(p["family"] == "eastl_hashtable_find_u32" for p in plans)
    stubs_spec: dict[str, dict[str, Any]] = {}
    tramp_idx = 0
    for p in plans:
        if p.get("reg_args"):
            t_va = F32_TRAMPOLINE_BASE_VA + tramp_idx * 96
            tramp_idx += 1
            p["tramp_va"] = t_va
            p["tramp_cleanup"] = 4
            stubs_spec[f"cc_tramp_{p['index']}"] = {
                "address": hex32(t_va),
                "code_hex": _build_custom_cc_trampoline_hex(
                    t_va,
                    parse_int(p["va"]),
                    int(p.get("stack_arg_count", 0)),
                    int(p.get("stack_cleanup", 0)),
                    p["reg_args"],
                    is_f32=(p["family"] in F32_TRAMPOLINE_FAMILIES),
                    ret_kind=str(p.get("ret_kind", "u32")),
                ),
                "preserve_eax": True,
            }
        elif p["family"] in F32_TRAMPOLINE_FAMILIES:
            t_va = F32_TRAMPOLINE_BASE_VA + tramp_idx * 96
            tramp_idx += 1
            p["tramp_va"] = t_va
            stubs_spec[f"f32_tramp_{p['index']}"] = {
                "address": hex32(t_va),
                "code_hex": _build_f32_trampoline_hex(
                    t_va, parse_int(p["va"]), int(p["arg_count"]), int(p.get("stack_cleanup", 0))
                ),
                "preserve_eax": True,
            }
    buffers: dict[str, dict[str, Any]] = {
        "obj_read": {
            "va": hex32(THIS_BASE_VA),
            "size": obj_bytes,
            "fill": 0,
        }
    }
    if has_rbtree:
        buffers["obj_rbtree"] = {
            "va": hex32(RBTREE_BASE_VA),
            "size": 1024,
            "fill": 0,
        }
    if has_htable:
        buffers["obj_htable"] = {
            "va": hex32(HTABLE_BASE_VA),
            "size": 1024,
            "fill": 0,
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

    has_null_term_loop = any(p.get("needs_zero_sentinel", False) for p in plans)
    scenarios_json: list[dict[str, Any]] = []
    for sc_idx, (base_seed, step_seed) in enumerate(scenario_seeds):
        read_words: list[int] = []
        for w in range(obj_words):
            val = (base_seed + w * step_seed) & 0xFFFFFFFF
            # Keep every word a finite non-NaN IEEE-754 float so x87 fld/fstp is bit-exact.
            if (val & 0x7F800000) == 0x7F800000:
                val &= ~0x00800000
            read_words.append(val)
        if has_null_term_loop and read_words:
            read_words[min(63, len(read_words) - 1)] = 0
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
            if p["family"] == "eastl_vector_erase_u32_loop":
                stride_ve = int(p["stride"])
                mem_writes.append(
                    {
                        "va": hex32(p["buf_va"] + int(p["end_offset"])),
                        "width": 4,
                        "value": hex32(p["buf_va"] + 16 + stride_ve * 3),
                    }
                )
                for kw in range((stride_ve // 4) * 3):
                    mem_writes.append(
                        {
                            "va": hex32(p["buf_va"] + 16 + kw * 4),
                            "width": 4,
                            "value": hex32(read_words[kw]),
                        }
                    )
        if has_rbtree:
            key_lo = (0x20000000 + sc_idx * 0x1000) & 0xFFFFFFFF
            key_mid = (0x50000000 + sc_idx * 0x1000) & 0xFFFFFFFF
            key_hi = (0x80000000 + sc_idx * 0x1000) & 0xFFFFFFFF
            rbt_writes: list[tuple[int, int]] = [
                (0x0C, RBTREE_BASE_VA + 64),
                (0x10, key_lo),
                (0x14, key_hi),
                (0x18, key_mid + 1),
                (64 + 0, RBTREE_BASE_VA + 704),
                (64 + 4, RBTREE_BASE_VA + 384),
                (384 + 0, 0),
                (384 + 4, 0),
                (704 + 0, 0),
                (704 + 4, 0),
            ]
            for ko in range(8, 260, 4):
                rbt_writes.append((64 + ko, key_mid))
                rbt_writes.append((384 + ko, key_lo))
                rbt_writes.append((704 + ko, key_hi))
            for roff, rval in rbt_writes:
                mem_writes.append({"va": hex32(RBTREE_BASE_VA + roff), "width": 4, "value": hex32(rval)})
        if has_htable:
            k0 = (0x00000100 + sc_idx * 4) & 0xFFFFFFFF
            k1 = (0x00000202 + sc_idx * 4) & 0xFFFFFFFF
            k2 = (0x00000300 + sc_idx * 4) & 0xFFFFFFFF
            kmiss = (0x00000101 + sc_idx * 4) & 0xFFFFFFFF
            ht_writes: list[tuple[int, int]] = [
                (4, HTABLE_BASE_VA + 32),
                (8, 4),
                (16, k2),
                (20, k1),
                (24, kmiss),
                (32, HTABLE_BASE_VA + 128),
                (36, 0),
                (40, HTABLE_BASE_VA + 384),
                (44, 0),
                (48, 0xDEADBEEF),
                (128, k0),
                (384, k1),
                (640, k2),
            ]
            for noff in range(4, 132, 4):
                ht_writes.append((128 + noff, HTABLE_BASE_VA + 640))
                ht_writes.append((384 + noff, 0))
                ht_writes.append((640 + noff, 0))
            for hoff, hval in ht_writes:
                mem_writes.append({"va": hex32(HTABLE_BASE_VA + hoff), "width": 4, "value": hex32(hval)})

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
                        "ecx": hex32(p["buf_va"] + int(p.get("this_base_pad", 0))),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32", "chain_this_ptr_set_u8"):
                args_list = [hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(acount)]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["chain_mut_buf_va"]),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "chain_this_ptr_set_const":
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["chain_mut_buf_va"]),
                        "args": [0] * acount,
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
            elif fam in ("init_this_fields_ret_this", "init_this_fields_void", "branch_guard_mutate_this", "mutate_this_ssa", "atomic_xadd_this_u32", "leaf_cfg_mutate_this"):
                bnd_set = set(p.get("bounded_args", ()))
                ach_map = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
                ach2_map = {int(k): v for k, v in p.get("arg_chain2_ptrs", {}).items()}
                rng_map = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_range_ends", {}).items()}
                apads = {int(k): int(v) for k, v in p.get("arg_base_pads", {}).items()}
                args_list = [
                    hex32(THIS_BASE_VA + rng_map[a][1]) if a in rng_map
                    else (hex32(CHAIN_HOST2_BASE_VA) if a in ach2_map
                          else (hex32(CHAIN_HOST_BASE_VA) if a in ach_map
                                else (hex32(THIS_BASE_VA + apads.get(a, 0)) if a in ptr_arg_set
                                      else (hex32((sc_idx + fidx) & 3) if a in bnd_set
                                            else hex32(_scenario_arg_val(sc_idx, fidx, a))))))
                    for a in range(acount)
                ]
                c_entry: dict[str, Any] = {
                    "entry": hex32(p["tramp_va"]) if "tramp_va" in p else p["va"],
                    "ecx": hex32(p["buf_va"] + int(p.get("this_base_pad", 0))),
                    "args": args_list,
                    "expected_cleanup": int(p.get("tramp_cleanup", cleanup)),
                }
                if p.get("has_backedge"):
                    c_entry["count"] = 16384
                calls.append(c_entry)
            elif fam == "leaf_cfg_mutate_chain":
                bnd_set = set(p.get("bounded_args", ()))
                ach_map = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
                ach2_map = {int(k): v for k, v in p.get("arg_chain2_ptrs", {}).items()}
                rng_map = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_range_ends", {}).items()}
                apads = {int(k): int(v) for k, v in p.get("arg_base_pads", {}).items()}
                args_list = [
                    hex32(THIS_BASE_VA + rng_map[a][1]) if a in rng_map
                    else (hex32(CHAIN_HOST2_BASE_VA) if a in ach2_map
                          else (hex32(CHAIN_HOST_BASE_VA) if a in ach_map
                                else (hex32(THIS_BASE_VA + apads.get(a, 0)) if a in ptr_arg_set
                                      else (hex32((sc_idx + fidx) & 3) if a in bnd_set
                                            else hex32(_scenario_arg_val(sc_idx, fidx, a))))))
                    for a in range(acount)
                ]
                calls.append(
                    {
                        "entry": hex32(p["tramp_va"]) if "tramp_va" in p else p["va"],
                        "ecx": hex32(p["chain_mut_buf_va"]),
                        "args": args_list,
                        "expected_cleanup": int(p.get("tramp_cleanup", cleanup)),
                    }
                )
            elif fam in ("init_arg0_fields", "branch_guard_mutate_arg0", "mutate_arg0_ssa", "leaf_cfg_mutate_arg0"):
                mai = int(p.get("mut_arg_idx", 0))
                maci = int(p.get("mut_arg_chain_idx", -1))
                mut_set = set() if maci >= 0 else set(p.get("mut_arg_indices", (mai,)))
                bnd_set = set(p.get("bounded_args", ()))
                ach_map = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
                ach2_map = {int(k): v for k, v in p.get("arg_chain2_ptrs", {}).items()}
                rng_map = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_range_ends", {}).items()}
                apads = {int(k): int(v) for k, v in p.get("arg_base_pads", {}).items()}
                args_list = [
                    hex32(p["chain_mut_buf_va"]) if a == maci
                    else (hex32((p["buf_va"] if rng_map[a][0] in mut_set else THIS_BASE_VA) + rng_map[a][1]) if a in rng_map
                          else (hex32(p["buf_va"] + apads.get(a, 0)) if a in mut_set
                                else (hex32(CHAIN_HOST2_BASE_VA) if a in ach2_map
                                      else (hex32(CHAIN_HOST_BASE_VA) if a in ach_map
                                            else (hex32(THIS_BASE_VA + apads.get(a, 0)) if a in ptr_arg_set
                                                  else (hex32((sc_idx + fidx) & 3) if a in bnd_set
                                                        else hex32(_scenario_arg_val(sc_idx, fidx, a))))))))
                    for a in range(acount)
                ]
                ecx_va = hex32(CHAIN_HOST2_BASE_VA) if "chain2_ptr1_offset" in p else (hex32(CHAIN_HOST_BASE_VA) if "chain_ptr_offset" in p else hex32(THIS_BASE_VA + int(p.get("this_base_pad", 0))))
                c_entry = {
                    "entry": hex32(p["tramp_va"]) if "tramp_va" in p else p["va"],
                    "ecx": ecx_va,
                    "args": args_list,
                    "expected_cleanup": int(p.get("tramp_cleanup", cleanup)),
                }
                if p.get("has_backedge"):
                    c_entry["count"] = 16384
                calls.append(c_entry)
            elif fam == "rep_movs_copy_struct":
                if p["dst_base"] == "this":
                    args_list = [hex32(THIS_BASE_VA) if a == 0 and p["src_base"] == "arg0" else 0 for a in range(acount)]
                    ecx_va = hex32(p["buf_va"])
                else:
                    args_list = [hex32(p["buf_va"])] + [
                        hex32(THIS_BASE_VA) if a == 1 and p["src_base"] == "arg1" else 0
                        for a in range(1, acount)
                    ]
                    ecx_va = hex32(THIS_BASE_VA)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": ecx_va,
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
            elif fam in ("eastl_copy_u32_loop", "eastl_uninit_copy_u32_loop"):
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
            elif fam == "eastl_uninit_copy_out_u32_loop":
                span = int(p["stride"]) * 3
                extra = max(0, acount - 4)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(p["buf_va"] + span), hex32(THIS_BASE_VA), hex32(THIS_BASE_VA + span), hex32(p["buf_va"])] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_uninit_fill_n_u32_loop":
                extra = max(0, acount - 3)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(p["buf_va"]), hex32(sc_idx + 1), hex32(THIS_BASE_VA)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_remove_copy_u32_loop":
                extra = max(0, acount - 4)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA), hex32(THIS_BASE_VA + 16), hex32(p["buf_va"]), hex32(THIS_BASE_VA + (sc_idx % 4) * 4)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_vector_erase_u32_loop":
                stride_ve = int(p["stride"])
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": [hex32(p["buf_va"] + 16), hex32(p["buf_va"] + 16 + stride_ve)],
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_bsearch_u32_loop":
                stride_bs = int(p.get("stride", 4))
                extra = max(0, acount - 3)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA), hex32(THIS_BASE_VA + stride_bs * 4), hex32(THIS_BASE_VA + (sc_idx % 4) * stride_bs)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_rbtree_find_u32":
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(RBTREE_BASE_VA),
                        "args": [hex32(p["buf_va"]), hex32(RBTREE_BASE_VA + 16 + sc_idx * 4)],
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "eastl_hashtable_find_u32":
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(HTABLE_BASE_VA),
                        "args": [hex32(p["buf_va"]), hex32(HTABLE_BASE_VA + 16 + sc_idx * 4)],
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
            elif fam in ("return_arg0_field_u32", "return_arg0_field_u8", "return_arg0_field_u16", "return_arg0_field_f32"):
                extra = max(0, acount - 1)
                calls.append(
                    {
                        "entry": hex32(p["tramp_va"]) if fam in F32_TRAMPOLINE_FAMILIES else p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "return_this_indexed_field_u32":
                extra = max(0, acount - 1)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32((sc_idx + fidx) & 3)] + [0] * extra,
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
                "set_globals_multi",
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
            elif fam in ("return_pure_expr_u32", "branch_ssa_return_u32", "leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32", "leaf_cfg_mutate_globals"):
                bnd_set = set(p.get("bounded_args", ()))
                ach_map = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
                ach2_map = {int(k): v for k, v in p.get("arg_chain2_ptrs", {}).items()}
                rng_map = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_range_ends", {}).items()}
                apads = {int(k): int(v) for k, v in p.get("arg_base_pads", {}).items()}
                args_list = [
                    hex32(THIS_BASE_VA + rng_map[a][1]) if a in rng_map
                    else (hex32(CHAIN_HOST2_BASE_VA) if a in ach2_map
                          else (hex32(CHAIN_HOST_BASE_VA) if a in ach_map
                                else (hex32(THIS_BASE_VA + apads.get(a, 0)) if a in ptr_arg_set
                                      else (hex32((sc_idx + fidx) & 3) if a in bnd_set
                                            else hex32(_scenario_arg_val(sc_idx, fidx, a))))))
                    for a in range(acount)
                ]
                ecx_va = hex32(CHAIN_HOST2_BASE_VA) if "chain2_ptr1_offset" in p else (hex32(CHAIN_HOST_BASE_VA) if "chain_ptr_offset" in p else hex32(THIS_BASE_VA + int(p.get("this_base_pad", 0))))
                c_entry = {
                    "entry": hex32(p["tramp_va"]) if ("tramp_va" in p or fam in F32_TRAMPOLINE_FAMILIES) else p["va"],
                    "ecx": ecx_va,
                    "args": args_list,
                    "expected_cleanup": int(p.get("tramp_cleanup", cleanup)),
                }
                if p.get("has_backedge"):
                    c_entry["count"] = 16384
                calls.append(c_entry)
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
                        "entry": hex32(p["tramp_va"]) if fam in F32_TRAMPOLINE_FAMILIES else p["va"],
                        "ecx": hex32(CHAIN_HOST_BASE_VA),
                        "args": [0] * acount,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in CHAIN2_READ_FAMILIES:
                calls.append(
                    {
                        "entry": hex32(p["tramp_va"]) if fam in F32_TRAMPOLINE_FAMILIES else p["va"],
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
                        "entry": hex32(p["tramp_va"]) if fam in F32_TRAMPOLINE_FAMILIES else p["va"],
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
            "return_this_indexed_field_u32",
            "return_arg0_field_u32",
            "return_arg_u32",
            "return_arg0_add_imm",
            "cmp_this_field_bool",
            "cmp_this_two_fields_bool",
            "return_pure_expr_u32",
            "branch_cmp_return_u32",
            "branch_ssa_return_u32",
            "leaf_cfg_read_u32",
            "leaf_cfg_read_u16",
            "leaf_cfg_read_u8",
            "leaf_cfg_read_f32",
            "return_global_u32",
            "return_const_f32",
            "return_this_field_f32",
            "return_arg0_field_f32",
            "chain_this_ptr_field_u32",
            "chain_this_ptr_field_f32",
            "chain_this_ptr_field_u8",
            "chain2_this_ptr_field_u32",
            "chain2_this_ptr_field_f32",
            "chain2_this_ptr_field_u8",
            "null_check_chain_u32",
            "eastl_deque_prev_ptr",
            "eastl_bsearch_u32_loop",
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
            "chain_this_ptr_set_u8",
            "chain_this_ptr_set_const",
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
        elif fam == "atomic_xadd_this_u32":
            extract.append({"kind": "call_return", "index": p["index"]})
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": int(p["field_offset"]),
                    "count": 1,
                }
            )
        elif fam == "rep_movs_copy_struct":
            if p.get("ret_this") or p.get("ret_arg0"):
                extract.append({"kind": "call_return", "index": p["index"]})
            for w in p["written_words"]:
                extract.append(
                    {
                        "kind": "buffer_u32",
                        "name": p["buf_name"],
                        "offset": int(w) * 4,
                        "count": 1,
                    }
                )
        elif fam in ("leaf_cfg_mutate_this", "leaf_cfg_mutate_arg0", "leaf_cfg_mutate_chain"):
            if p["ret_kind"] in ("u32", "this_ptr", "arg0_ptr"):
                extract.append({"kind": "call_return", "index": p["index"]})
            for w in p["written_words"]:
                extract.append(
                    {
                        "kind": "buffer_u32",
                        "name": p["buf_name"],
                        "offset": int(w) * 4,
                        "count": 1,
                    }
                )
        elif fam == "leaf_cfg_mutate_globals":
            if p["ret_kind"] == "u32":
                extract.append({"kind": "call_return", "index": p["index"]})
        elif fam in (
            "init_this_fields_void",
            "init_arg0_fields",
            "init_arg1_fields",
            "branch_guard_mutate_this",
            "mutate_this_ssa",
            "mutate_arg0_ssa",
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
        elif fam in (
            "eastl_fill_u32_loop",
            "eastl_copy_u32_loop",
            "eastl_copy_backward_u32_loop",
            "eastl_uninit_copy_u32_loop",
            "eastl_uninit_fill_n_u32_loop",
        ):
            word_count = (int(p["stride"]) // 4) * 3
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
                    "count": word_count,
                }
            )
        elif fam == "eastl_uninit_copy_out_u32_loop":
            word_count = (int(p["stride"]) // 4) * 3
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
                    "count": word_count + 1,
                }
            )
        elif fam == "eastl_remove_copy_u32_loop":
            extract.append({"kind": "call_return", "index": p["index"]})
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
                    "count": 4,
                }
            )
        elif fam == "eastl_vector_erase_u32_loop":
            word_count = (int(p["stride"]) // 4) * 3
            extract.append({"kind": "call_return", "index": p["index"]})
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": int(p["end_offset"]),
                    "count": 1,
                }
            )
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 16,
                    "count": word_count,
                }
            )
        elif fam == "eastl_rbtree_find_u32":
            extract.append({"kind": "call_return", "index": p["index"]})
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
                    "count": 1,
                }
            )
        elif fam == "eastl_hashtable_find_u32":
            extract.append({"kind": "call_return", "index": p["index"]})
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
                    "count": 2,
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
    if stubs_spec:
        profile_obj["stubs"] = stubs_spec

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
        ach_map = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
        ach2_map = {int(k): v for k, v in p.get("arg_chain2_ptrs", {}).items()}
        mai = int(p.get("mut_arg_idx", -1)) if p["family"] == "leaf_cfg_mutate_arg0" else -1
        maci = int(p.get("mut_arg_chain_idx", -1)) if p["family"] == "leaf_cfg_mutate_arg0" else -1
        mut_set = set(p.get("mut_arg_indices", (mai,))) if mai >= 0 else set()
        out_a: list[str] = []
        for i in range(start, p["arg_count"]):
            if i == maci:
                out_a.append(f"{chain_mut_struct_name}* arg{i}")
            elif i in mut_set:
                out_a.append(f"{struct_name}* arg{i}")
            elif i in ach2_map:
                out_a.append(f"const {chain2_struct_name}* arg{i}")
            elif i in ach_map:
                out_a.append(f"const {chain_struct_name}* arg{i}")
            elif i in ptr_set:
                out_a.append(f"const {struct_name}* arg{i}")
            else:
                out_a.append(f"std::uint32_t arg{i}")
        return out_a

    def _global_read_params(p: dict[str, Any]) -> list[str]:
        if p["family"] == "leaf_cfg_mutate_globals":
            return [f"std::uint32_t* g{i}" for i in range(len(p.get("global_read_vas", ())))]
        return [f"const std::uint32_t* g{i}" for i in range(len(p.get("global_read_vas", ())))]

    def _multi_global_params(p: dict[str, Any]) -> tuple[list[str], dict[str, str]]:
        params_out: list[str] = []
        va_to_param: dict[str, str] = {}
        for w in p.get("multi_global_writes", ()):
            gva_s = w["global_va"]
            if gva_s in va_to_param:
                continue
            pname = f"g{len(params_out)}"
            va_to_param[gva_s] = pname
            if int(w["width"]) == 1:
                params_out.append(f"std::uint8_t* {pname}")
            else:
                params_out.append(f"std::uint32_t* {pname}")
        return params_out, va_to_param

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
            "return_const_f32",
            "return_this_field_u32",
            "return_this_field_f32",
            "return_this_field_and_u32",
            "return_this_field_add_imm",
            "return_this_field_diff",
            "return_this_field_diff_shr",
            "return_this_field_diff_div",
            "return_this_indexed_ptr",
            "return_this_indexed_field_u32",
            "return_arg_u32",
            "return_arg0_add_imm",
            "return_pure_expr_u32",
            "branch_ssa_return_u32",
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
        elif fam in ("return_arg0_field_u32", "return_arg0_field_f32"):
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
        elif fam in ("chain_this_ptr_field_u32", "chain_this_ptr_field_f32"):
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "chain_this_ptr_field_u8":
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam in ("chain2_this_ptr_field_u32", "chain2_this_ptr_field_f32"):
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
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32", "chain_this_ptr_set_u8", "chain_this_ptr_set_const"):
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "bitop_this_field_const",
            "inc_dec_this_field_u32",
            "init_this_fields_void",
            "branch_guard_mutate_this",
            "mutate_this_ssa",
        ):
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "init_this_fields_ret_this":
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{struct_name}* __cdecl {sym}({params});")
        elif fam in ("init_arg0_fields", "branch_guard_mutate_arg0", "mutate_arg0_ssa"):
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
        elif fam in ("eastl_copy_u32_loop", "eastl_copy_backward_u32_loop", "eastl_uninit_copy_u32_loop"):
            hpp_lines.append(f"void __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst);")
        elif fam == "eastl_uninit_copy_out_u32_loop":
            hpp_lines.append(f"void __cdecl {sym}(std::uint32_t** out_end, const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst);")
        elif fam == "eastl_uninit_fill_n_u32_loop":
            hpp_lines.append(f"void __cdecl {sym}(std::uint32_t* first, std::uint32_t n, const std::uint32_t* val);")
        elif fam == "eastl_remove_copy_u32_loop":
            hpp_lines.append(f"std::uint32_t* __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst, const std::uint32_t* val);")
        elif fam == "eastl_vector_erase_u32_loop":
            hpp_lines.append(f"std::uint32_t* __cdecl {sym}({struct_name}* self, std::uint32_t* first, std::uint32_t* last);")
        elif fam == "eastl_bsearch_u32_loop":
            hpp_lines.append(f"const std::uint32_t* __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, const std::uint32_t* val);")
        elif fam == "eastl_rbtree_find_u32":
            hpp_lines.append(f"std::uint32_t* __cdecl {sym}(const std::uint32_t* tree, std::uint32_t* out_iter, const std::uint32_t* key);")
        elif fam == "eastl_hashtable_find_u32":
            hpp_lines.append(f"std::uint32_t* __cdecl {sym}(const std::uint32_t* htable, std::uint32_t* out_iter, const std::uint32_t* key);")
        elif fam in ("set_global_u32", "set_global_f32", "set_global_const_u32"):
            params = ", ".join(["std::uint32_t* global_slot", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in ("set_global_u8", "set_global_const_u8"):
            params = ", ".join(["std::uint8_t* global_slot", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "atomic_xadd_this_u32":
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "rep_movs_copy_struct":
            if p["dst_base"] == "this":
                r_params = [f"{struct_name}* self"]
                for i in range(p["arg_count"]):
                    r_params.append(f"const {struct_name}* arg{i}" if i == 0 and p["src_base"] == "arg0" else f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_this") else "void"
            else:
                r_params = [f"const {struct_name}* self"] if p["src_base"] == "this" else []
                for i in range(p["arg_count"]):
                    if i == 0:
                        r_params.append(f"{struct_name}* arg0")
                    elif i == 1 and p["src_base"] == "arg1":
                        r_params.append(f"const {struct_name}* arg1")
                    else:
                        r_params.append(f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_arg0") else "void"
            hpp_lines.append(f"{rt} __cdecl {sym}({', '.join(r_params)});")
        elif fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32"):
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint8_t" if fam == "leaf_cfg_read_u8" else ("std::uint16_t" if fam == "leaf_cfg_read_u16" else ("const std::uint8_t*" if p["ret_kind"] == "this_ptr" else "std::uint32_t"))
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_this":
            rt = f"{struct_name}*" if p["ret_kind"] == "this_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_chain":
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_arg0":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            head = [f"{self_t} self"] if p.get("reads_this") else []
            rt = f"{struct_name}*" if p["ret_kind"] == "arg0_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([*head, *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_globals":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "set_globals_multi":
            mg_params, _ = _multi_global_params(p)
            params = ", ".join([*mg_params, *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")

    hpp_lines.extend(["", '} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # --- Emit <profile_name>.cpp ---
    has_ssa_float = any(p.get("has_float_ops") or p.get("uses_sse") or p.get("uses_fpu") for p in plans)
    has_ssa_f64 = any(p.get("uses_fpu") or p.get("uses_sse") for p in plans)
    cpp_lines = [
        f'#include "{profile_name}.hpp"',
    ]
    if has_ssa_float:
        cpp_lines.extend(
            [
                "#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE__)",
                "#include <xmmintrin.h>",
                "#else",
                "#include <cmath>",
                "#endif",
            ]
        )
    cpp_lines.extend(
        [
            "",
            "namespace win2win::recovered {",
            "",
        ]
    )
    if has_ssa_float:
        cpp_lines.extend(
            [
                "namespace {",
                "inline float f32_sqrt(float x) {",
                "#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE__)",
                "    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x)));",
                "#else",
                "    return std::sqrt(x);",
                "#endif",
                "}",
                "inline float u32_to_f32(std::uint32_t u) {",
                "    union { std::uint32_t u; float f; } c;",
                "    c.u = u;",
                "    return c.f;",
                "}",
                "inline std::uint32_t f32_to_u32(float f) {",
                "    union { std::uint32_t u; float f; } c;",
                "    c.f = f;",
                "    return c.u;",
                "}",
            ]
        )
        if has_ssa_f64:
            cpp_lines.extend(
                [
                    "inline double u64_to_f64(std::uint64_t u) {",
                    "    union { std::uint64_t u; double d; } c;",
                    "    c.u = u;",
                    "    return c.d;",
                    "}",
                    "inline std::uint64_t f64_to_u64(double d) {",
                    "    union { std::uint64_t u; double d; } c;",
                    "    c.d = d;",
                    "    return c.u;",
                    "}",
                ]
            )
        cpp_lines.extend(["} // namespace", ""])
    cpp_lines.extend(['extern "C" {', ""])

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
        elif fam == "return_const_f32":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    return {hex32(int(p['value_u32']))}u;")
            cpp_lines.extend(["}", ""])
        elif fam == "atomic_xadd_this_u32":
            w = int(p["field_offset"]) // 4
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            used_a: set[int] = set()
            if p["delta_kind"] == "arg":
                used_a.add(int(p["delta_arg"]))
            if int(p["post_add_arg"]) >= 0:
                used_a.add(int(p["post_add_arg"]))
            for i in range(p["arg_count"]):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            delta_e = f"arg{int(p['delta_arg'])}" if p["delta_kind"] == "arg" else f"{hex32(int(p['delta_imm']))}u"
            cpp_lines.append(f"    const std::uint32_t prev = self->words[{w}u];")
            cpp_lines.append(f"    self->words[{w}u] = prev + {delta_e};")
            if int(p["post_add_arg"]) >= 0:
                cpp_lines.append(f"    return prev + arg{int(p['post_add_arg'])};")
            elif int(p["post_delta"]) != 0:
                cpp_lines.append(f"    return prev + {hex32(int(p['post_delta']))}u;")
            else:
                cpp_lines.append("    return prev;")
            cpp_lines.extend(["}", ""])
        elif fam == "rep_movs_copy_struct":
            if p["dst_base"] == "this":
                r_params = [f"{struct_name}* self"]
                for i in range(p["arg_count"]):
                    r_params.append(f"const {struct_name}* arg{i}" if i == 0 and p["src_base"] == "arg0" else f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_this") else "void"
                dst_e = "self"
                src_e = "arg0" if p["src_base"] == "arg0" else ""
            else:
                r_params = [f"const {struct_name}* self"] if p["src_base"] == "this" else []
                for i in range(p["arg_count"]):
                    if i == 0:
                        r_params.append(f"{struct_name}* arg0")
                    elif i == 1 and p["src_base"] == "arg1":
                        r_params.append(f"const {struct_name}* arg1")
                    else:
                        r_params.append(f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_arg0") else "void"
                dst_e = "arg0"
                src_e = "self" if p["src_base"] == "this" else ("arg1" if p["src_base"] == "arg1" else "")
            cpp_lines.append(f"__declspec(noinline) {rt} __cdecl {sym}({', '.join(r_params)}) {{")
            for i in range(p["arg_count"]):
                if (p["dst_base"] == "this" and not (i == 0 and p["src_base"] == "arg0")) or (
                    p["dst_base"] == "arg0" and i != 0 and not (i == 1 and p["src_base"] == "arg1")
                ):
                    cpp_lines.append(f"    (void)arg{i};")
            gk = p["guard_kind"]
            if gk == "null":
                cpp_lines.append(f"    if ({dst_e} == nullptr) return{' ' + dst_e if rt != 'void' else ''};")
            elif gk == "self_eq" and src_e:
                cpp_lines.append(f"    if (reinterpret_cast<const void*>({dst_e}) == reinterpret_cast<const void*>({src_e})) return{' ' + dst_e if rt != 'void' else ''};")
            for op in p["ops"]:
                if op["op"] == "store_imm32":
                    cpp_lines.append(f"    {dst_e}->words[{int(op['dst_off']) // 4}u] = {hex32(int(op['val']))}u;")
                elif op["op"] == "copy_u32":
                    cpp_lines.append(f"    {dst_e}->words[{int(op['dst_off']) // 4}u] = {src_e}->words[{int(op['src_off']) // 4}u];")
                elif op["op"] == "copy_bytes":
                    doff = int(op["dst_off"])
                    soff = int(op["src_off"])
                    sz = int(op["size"])
                    if (doff % 4) == 0 and (soff % 4) == 0 and (sz % 4) == 0:
                        dw = doff // 4
                        sw = soff // 4
                        cnt = sz // 4
                        cpp_lines.append(f"    for (std::size_t k = 0u; k < {cnt}u; ++k) {{ {dst_e}->words[{dw}u + k] = {src_e}->words[{sw}u + k]; }}")
                    else:
                        cpp_lines.append(f"    {{ auto* d = reinterpret_cast<std::uint8_t*>({dst_e}->words) + {doff}u; const auto* s = reinterpret_cast<const std::uint8_t*>({src_e}->words) + {soff}u; for (std::size_t k = 0u; k < {sz}u; ++k) d[k] = s[k]; }}")
                elif op["op"] == "fill_u32":
                    dw = int(op["dst_off"]) // 4
                    cnt = int(op["count"])
                    cpp_lines.append(f"    for (std::size_t k = 0u; k < {cnt}u; ++k) {{ {dst_e}->words[{dw}u + k] = {hex32(int(op['val']))}u; }}")
            if rt != "void":
                cpp_lines.append(f"    return {dst_e};")
            cpp_lines.extend(["}", ""])
        elif fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32"):
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint8_t" if fam == "leaf_cfg_read_u8" else ("std::uint16_t" if fam == "leaf_cfg_read_u16" else ("const std::uint8_t*" if p["ret_kind"] == "this_ptr" else "std::uint32_t"))
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) {rt} __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            for gi in range(len(p.get("global_read_indices", ()))):
                cpp_lines.append(f"    (void)g{gi};")
            cpp_lines.extend(_emit_leaf_cfg_cpp_body(p))
            cpp_lines.extend(["}", ""])
        elif fam == "leaf_cfg_mutate_this":
            rt = f"{struct_name}*" if p["ret_kind"] == "this_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) {rt} __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            for gi in range(len(p.get("global_read_indices", ()))):
                cpp_lines.append(f"    (void)g{gi};")
            cpp_lines.extend(_emit_leaf_cfg_cpp_body(p))
            cpp_lines.extend(["}", ""])
        elif fam == "leaf_cfg_mutate_chain":
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) {rt} __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            for gi in range(len(p.get("global_read_indices", ()))):
                cpp_lines.append(f"    (void)g{gi};")
            cpp_lines.extend(_emit_leaf_cfg_cpp_body(p))
            cpp_lines.extend(["}", ""])
        elif fam == "leaf_cfg_mutate_arg0":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            head = [f"{self_t} self"] if p.get("reads_this") else []
            rt = f"{struct_name}*" if p["ret_kind"] == "arg0_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([*head, *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) {rt} __cdecl {sym}({params}) {{")
            if p.get("reads_this"):
                cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            for gi in range(len(p.get("global_read_indices", ()))):
                cpp_lines.append(f"    (void)g{gi};")
            cpp_lines.extend(_emit_leaf_cfg_cpp_body(p))
            cpp_lines.extend(["}", ""])
        elif fam == "leaf_cfg_mutate_globals":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            cpp_lines.append(f"__declspec(noinline) {rt} __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            for gi in range(len(p.get("global_read_indices", ()))):
                cpp_lines.append(f"    (void)g{gi};")
            cpp_lines.extend(_emit_leaf_cfg_cpp_body(p))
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
        elif fam in ("return_this_field_u32", "return_this_field_f32"):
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
        elif fam == "return_this_indexed_field_u32":
            base_w = int(p["field_offset"]) // 4
            stride_w = int(p["stride"]) // 4
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(f"    return self->words[{base_w}u + arg0 * {stride_w}u];")
            cpp_lines.extend(["}", ""])
        elif fam in ("return_arg0_field_u32", "return_arg0_field_f32"):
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
        elif fam == "branch_ssa_return_u32":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            f_ops, f_live = _prune_ssa_ops(p["fall_ops"], {p["fall_ret"]})
            t_ops, t_live = _prune_ssa_ops(p["taken_ops"], {p["taken_ret"]})
            p_roots = {p["cmp_a"], p["cmp_b"]} | f_live | t_live
            p_ops, _ = _prune_ssa_ops(p["prefix_ops"], p_roots)
            all_live = p_ops + f_ops + t_ops
            used_self = any(op["op"] == "load_this" for op in all_live)
            used_args = {int(op["index"]) for op in all_live if op["op"] in ("arg", "arg_ext", "load_ptr_arg")}
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            if not used_self:
                cpp_lines.append("    (void)self;")
            for i in range(p["arg_count"]):
                if i not in used_args:
                    cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.extend(_emit_ssa_mutator_lines(p_ops, "self"))
            if p["cmp_kind"] == "test":
                cond = _jcc_to_cpp_cond(p["jcc"], f"({p['cmp_a']} & {p['cmp_b']})", "0u")
            else:
                cond = _jcc_to_cpp_cond(p["jcc"], p["cmp_a"], p["cmp_b"])
            cpp_lines.append(f"    if ({cond}) {{")
            cpp_lines.extend(_emit_ssa_mutator_lines(t_ops, "self", indent="        "))
            cpp_lines.append(f"        return {p['taken_ret']};")
            cpp_lines.append("    }")
            cpp_lines.extend(_emit_ssa_mutator_lines(f_ops, "self"))
            cpp_lines.append(f"    return {p['fall_ret']};")
            cpp_lines.extend(["}", ""])
        elif fam == "return_global_u32":
            params = ", ".join(["const std::uint32_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append("    return *global_slot;")
            cpp_lines.extend(["}", ""])
        elif fam in ("chain_this_ptr_field_u32", "chain_this_ptr_field_f32"):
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
        elif fam in ("chain2_this_ptr_field_u32", "chain2_this_ptr_field_f32"):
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
        elif fam == "chain_this_ptr_set_u8":
            ptr_w = int(p["ptr_offset"]) // 4
            off = int(p["field_offset"])
            word_idx = off // 4
            shift = (off % 4) * 8
            mask = (~(0xFF << shift)) & 0xFFFFFFFF
            rhs = "(arg0 & 0xFFu)" if shift == 0 else f"((arg0 & 0xFFu) << {shift}u)"
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, p["arg_count"]):
                cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.append(
                f"    self->ptrs[{ptr_w}u]->words[{word_idx}u] = "
                f"(self->ptrs[{ptr_w}u]->words[{word_idx}u] & {hex32(mask)}u) | {rhs};"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "chain_this_ptr_set_const":
            ptr_w = int(p["ptr_offset"]) // 4
            off = int(p["field_offset"])
            fw = int(p["field_width"])
            val = int(p["value"])
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if fw == 4:
                cpp_lines.append(f"    self->ptrs[{ptr_w}u]->words[{off // 4}u] = {hex32(val)}u;")
            else:
                word_idx = off // 4
                shift = (off % 4) * 8
                mask = (~(0xFF << shift)) & 0xFFFFFFFF
                cpp_lines.append(
                    f"    self->ptrs[{ptr_w}u]->words[{word_idx}u] = "
                    f"(self->ptrs[{ptr_w}u]->words[{word_idx}u] & {hex32(mask)}u) | {hex32((val & 0xFF) << shift)}u;"
                )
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
        elif fam == "mutate_this_ssa":
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            live_ops, _ = _prune_ssa_ops(p["ops"], set())
            used_args = {int(op["index"]) for op in live_ops if op["op"] in ("arg", "arg_ext", "load_ptr_arg")}
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(p["arg_count"]):
                if i not in used_args:
                    cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.extend(_emit_ssa_mutator_lines(live_ops, "self"))
            cpp_lines.extend(["}", ""])
        elif fam == "mutate_arg0_ssa":
            extra_after_arg0 = _typed_args(p, 1)
            head = [f"const {struct_name}* self", f"{struct_name}* arg0"] if p.get("reads_this") else [f"{struct_name}* arg0"]
            params = ", ".join([*head, *extra_after_arg0, *g_params])
            live_ops, _ = _prune_ssa_ops(p["ops"], set())
            used_self = any(op["op"] == "load_this" for op in live_ops)
            used_args = {int(op["index"]) for op in live_ops if op["op"] in ("arg", "arg_ext", "load_ptr_arg")}
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            if p.get("reads_this") and not used_self:
                cpp_lines.append("    (void)self;")
            for i in range(1, max(1, p["arg_count"])):
                if i not in used_args:
                    cpp_lines.append(f"    (void)arg{i};")
            cpp_lines.extend(_emit_ssa_mutator_lines(live_ops, "arg0"))
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_fill_u32_loop":
            words_per = int(p["stride"]) // 4
            w_offs = [off // 4 for off in p["word_offsets"]] if "word_offsets" in p else list(range(words_per))
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(std::uint32_t* first, std::uint32_t* last, const std::uint32_t* val) {{")
            cpp_lines.append(f"    for (std::uint32_t* p = first; p != last; p += {words_per}u) {{")
            for k in w_offs:
                cpp_lines.append(f"        p[{k}u] = val[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam in ("eastl_copy_u32_loop", "eastl_uninit_copy_u32_loop"):
            words_per = int(p["stride"]) // 4
            w_offs = [off // 4 for off in p["word_offsets"]] if "word_offsets" in p else list(range(words_per))
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst) {{")
            cpp_lines.append(f"    for (const std::uint32_t* p = first; p != last; p += {words_per}u, dst += {words_per}u) {{")
            for k in w_offs:
                cpp_lines.append(f"        dst[{k}u] = p[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_copy_backward_u32_loop":
            words_per = int(p["stride"]) // 4
            w_offs = [off // 4 for off in p["word_offsets"]] if "word_offsets" in p else list(range(words_per))
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst) {{")
            cpp_lines.append("    const std::uint32_t* p = last;")
            cpp_lines.append("    while (p != first) {")
            cpp_lines.append(f"        p -= {words_per}u;")
            cpp_lines.append(f"        dst -= {words_per}u;")
            for k in w_offs:
                cpp_lines.append(f"        dst[{k}u] = p[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_uninit_copy_out_u32_loop":
            words_per = int(p["stride"]) // 4
            w_offs = [off // 4 for off in p["word_offsets"]] if "word_offsets" in p else list(range(words_per))
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(std::uint32_t** out_end, const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst) {{")
            cpp_lines.append("    *out_end = dst;")
            cpp_lines.append(f"    for (const std::uint32_t* p = first; p != last; p += {words_per}u, dst += {words_per}u) {{")
            cpp_lines.append("        if (dst != nullptr) {")
            for k in w_offs:
                cpp_lines.append(f"            dst[{k}u] = p[{k}u];")
            cpp_lines.append("        }")
            cpp_lines.append("    }")
            cpp_lines.append("    *out_end = dst;")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_uninit_fill_n_u32_loop":
            words_per = int(p["stride"]) // 4
            w_offs = [off // 4 for off in p["word_offsets"]] if "word_offsets" in p else list(range(words_per))
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}(std::uint32_t* first, std::uint32_t n, const std::uint32_t* val) {{")
            cpp_lines.append(f"    for (std::uint32_t i = 0u; i < n; ++i, first += {words_per}u) {{")
            cpp_lines.append("        if (first != nullptr) {")
            for k in w_offs:
                cpp_lines.append(f"            first[{k}u] = val[{k}u];")
            cpp_lines.append("        }")
            cpp_lines.append("    }")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_remove_copy_u32_loop":
            cpp_lines.append(f"__declspec(noinline) std::uint32_t* __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, std::uint32_t* dst, const std::uint32_t* val) {{")
            cpp_lines.append("    for (const std::uint32_t* p = first; p != last; ++p) {")
            cpp_lines.append("        if (*p != *val) {")
            cpp_lines.append("            *dst = *p;")
            cpp_lines.append("            ++dst;")
            cpp_lines.append("        }")
            cpp_lines.append("    }")
            cpp_lines.append("    return dst;")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_vector_erase_u32_loop":
            words_per = int(p["stride"]) // 4
            w_offs = [off // 4 for off in p["word_offsets"]] if "word_offsets" in p else list(range(words_per))
            end_w = int(p["end_offset"]) // 4
            cpp_lines.append(f"__declspec(noinline) std::uint32_t* __cdecl {sym}({struct_name}* self, std::uint32_t* first, std::uint32_t* last) {{")
            cpp_lines.append(f"    auto* end_ptr = reinterpret_cast<std::uint32_t*>(static_cast<std::uintptr_t>(self->words[{end_w}u]));")
            cpp_lines.append("    std::uint32_t* dst = first;")
            cpp_lines.append(f"    for (std::uint32_t* src = last; src != end_ptr; src += {words_per}u, dst += {words_per}u) {{")
            for k in w_offs:
                cpp_lines.append(f"        dst[{k}u] = src[{k}u];")
            cpp_lines.append("    }")
            cpp_lines.append("    const std::ptrdiff_t diff_bytes = reinterpret_cast<const std::uint8_t*>(last) - reinterpret_cast<const std::uint8_t*>(first);")
            cpp_lines.append(f"    self->words[{end_w}u] -= static_cast<std::uint32_t>(diff_bytes);")
            cpp_lines.append("    return first;")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_bsearch_u32_loop":
            stride_w = int(p.get("stride", 4)) // 4
            val_on_left = bool(p["val_on_left"])
            jcc = p["jcc"]
            lhs_expr = "key" if val_on_left else f"first[static_cast<std::size_t>(half) * {stride_w}u]"
            rhs_expr = f"first[static_cast<std::size_t>(half) * {stride_w}u]" if val_on_left else "key"
            cond_shrink = _jcc_to_cpp_cond(jcc, lhs_expr, rhs_expr)
            cpp_lines.append(f"__declspec(noinline) const std::uint32_t* __cdecl {sym}(const std::uint32_t* first, const std::uint32_t* last, const std::uint32_t* val) {{")
            cpp_lines.append(f"    std::int32_t len = static_cast<std::int32_t>((last - first) / {stride_w});")
            cpp_lines.append("    if (len <= 0) return first;")
            cpp_lines.append("    const std::uint32_t key = *val;")
            cpp_lines.append("    while (len > 0) {")
            cpp_lines.append("        const std::int32_t half = len >> 1;")
            cpp_lines.append(f"        if ({cond_shrink}) {{")
            cpp_lines.append("            len = half;")
            cpp_lines.append("        } else {")
            cpp_lines.append(f"            first += static_cast<std::size_t>(half + 1) * {stride_w}u;")
            cpp_lines.append("            len -= half + 1;")
            cpp_lines.append("        }")
            cpp_lines.append("    }")
            cpp_lines.append("    return first;")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_rbtree_find_u32":
            kw = int(p["key_offset"]) // 4
            jcc = p["jcc"]
            cond1 = _jcc_to_cpp_cond(jcc, f"cur[{kw}u]", "k")
            cond2 = _jcc_to_cpp_cond(jcc, "k", f"best[{kw}u]")
            cpp_lines.append(f"__declspec(noinline) std::uint32_t* __cdecl {sym}(const std::uint32_t* tree, std::uint32_t* out_iter, const std::uint32_t* key) {{")
            cpp_lines.append("    const auto* sentinel = tree + 1u;")
            cpp_lines.append("    const auto* best = sentinel;")
            cpp_lines.append("    const auto* cur = reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(tree[3u]));")
            cpp_lines.append("    const std::uint32_t k = *key;")
            cpp_lines.append("    while (cur != nullptr) {")
            cpp_lines.append(f"        if ({cond1}) {{")
            cpp_lines.append("            cur = reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(cur[0u]));")
            cpp_lines.append("        } else {")
            cpp_lines.append("            best = cur;")
            cpp_lines.append("            cur = reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(cur[1u]));")
            cpp_lines.append("        }")
            cpp_lines.append("    }")
            cpp_lines.append(f"    if (best == sentinel || {cond2}) {{")
            cpp_lines.append("        *out_iter = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(sentinel));")
            cpp_lines.append("    } else {")
            cpp_lines.append("        *out_iter = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(best));")
            cpp_lines.append("    }")
            cpp_lines.append("    return out_iter;")
            cpp_lines.extend(["}", ""])
        elif fam == "eastl_hashtable_find_u32":
            nw = int(p["next_offset"]) // 4
            cpp_lines.append(f"__declspec(noinline) std::uint32_t* __cdecl {sym}(const std::uint32_t* htable, std::uint32_t* out_iter, const std::uint32_t* key) {{")
            cpp_lines.append("    const std::uint32_t k = *key;")
            cpp_lines.append("    const std::uint32_t bcount = htable[2u];")
            cpp_lines.append("    const auto* buckets = reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(htable[1u]));")
            cpp_lines.append("    const std::uint32_t bidx = k % bcount;")
            cpp_lines.append("    const auto* bptr = buckets + bidx;")
            cpp_lines.append("    const auto* node = reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(*bptr));")
            cpp_lines.append("    while (node != nullptr) {")
            cpp_lines.append("        if (node[0u] == k) {")
            cpp_lines.append("            out_iter[0u] = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(node));")
            cpp_lines.append("            out_iter[1u] = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(bptr));")
            cpp_lines.append("            return out_iter;")
            cpp_lines.append("        }")
            cpp_lines.append(f"        node = reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(node[{nw}u]));")
            cpp_lines.append("    }")
            cpp_lines.append("    const auto* end_b = buckets + bcount;")
            cpp_lines.append("    out_iter[0u] = *end_b;")
            cpp_lines.append("    out_iter[1u] = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(end_b));")
            cpp_lines.append("    return out_iter;")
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
        elif fam == "atomic_xadd_this_u32":
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "rep_movs_copy_struct":
            if p["dst_base"] == "this":
                r_params = [f"{struct_name}* self"]
                for i in range(p["arg_count"]):
                    r_params.append(f"const {struct_name}* arg{i}" if i == 0 and p["src_base"] == "arg0" else f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_this") else "void"
            else:
                r_params = [f"const {struct_name}* self"] if p["src_base"] == "this" else []
                for i in range(p["arg_count"]):
                    if i == 0:
                        r_params.append(f"{struct_name}* arg0")
                    elif i == 1 and p["src_base"] == "arg1":
                        r_params.append(f"const {struct_name}* arg1")
                    else:
                        r_params.append(f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_arg0") else "void"
            hpp_lines.append(f"{rt} __cdecl {sym}({', '.join(r_params)});")
        elif fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32"):
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint8_t" if fam == "leaf_cfg_read_u8" else ("std::uint16_t" if fam == "leaf_cfg_read_u16" else ("const std::uint8_t*" if p["ret_kind"] == "this_ptr" else "std::uint32_t"))
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_this":
            rt = f"{struct_name}*" if p["ret_kind"] == "this_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_chain":
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_arg0":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            head = [f"{self_t} self"] if p.get("reads_this") else []
            rt = f"{struct_name}*" if p["ret_kind"] == "arg0_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([*head, *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_globals":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "set_globals_multi":
            mg_params, va_to_p = _multi_global_params(p)
            params = ", ".join([*mg_params, *extra_args])
            used_a = {int(w["arg_index"]) for w in p["multi_global_writes"] if w["kind"] == "arg"}
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(p["arg_count"]):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            for w in p["multi_global_writes"]:
                gp = va_to_p[w["global_va"]]
                if int(w["width"]) == 1:
                    if w["kind"] == "const":
                        cpp_lines.append(f"    *{gp} = static_cast<std::uint8_t>({int(w['value']) & 0xFF}u);")
                    else:
                        cpp_lines.append(f"    *{gp} = static_cast<std::uint8_t>(arg{int(w['arg_index'])} & 0xFFu);")
                else:
                    if w["kind"] == "const":
                        cpp_lines.append(f"    *{gp} = {hex32(int(w['value']))}u;")
                    else:
                        cpp_lines.append(f"    *{gp} = arg{int(w['arg_index'])};")
            cpp_lines.extend(["}", ""])

    cpp_lines.extend(['} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # --- Emit CRT-less Win32 fixture_entry.cpp ---
    has_this_offset = any(
        p["family"] in ("return_this_offset", "eastl_bsearch_u32_loop")
        or (p["family"] == "null_check_chain_u32" and p["mode"] == "this_2_ptr")
        or (p["family"] == "leaf_cfg_read_u32" and p["ret_kind"] == "this_ptr")
        for p in plans
    )
    has_chain_u8_non_zx = any(
        (p["family"] in ("chain_this_ptr_field_u8", "chain2_this_ptr_field_u8") and not p.get("zero_extend", False))
        or (p["family"] in ("return_arg0_field_u8", "leaf_cfg_read_u8") and p.get("eax_had_ptr", False))
        for p in plans
    )
    has_ret_this = any(
        p["family"] == "init_this_fields_ret_this"
        or (p["family"] == "rep_movs_copy_struct" and (p.get("ret_this") or p.get("ret_arg0")))
        or (p["family"] in ("leaf_cfg_mutate_this", "leaf_cfg_mutate_arg0") and p["ret_kind"] in ("this_ptr", "arg0_ptr"))
        for p in plans
    )
    has_self_ptr_words = any(
        bool(p.get("self_ptr_words"))
        or p["family"] in (
            "eastl_uninit_copy_out_u32_loop",
            "eastl_remove_copy_u32_loop",
            "eastl_vector_erase_u32_loop",
            "eastl_rbtree_find_u32",
            "eastl_hashtable_find_u32",
        )
        for p in plans
    )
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
            "chain_this_ptr_set_u8",
            "return_arg_u32",
            "return_arg0_add_imm",
            "return_this_indexed_ptr",
            "set_global_u32",
            "set_global_f32",
            "set_global_u8",
        )
        or (p["family"] in ("init_this_fields_ret_this", "init_this_fields_void", "branch_guard_mutate_this", "mutate_this_ssa", "return_pure_expr_u32", "branch_cmp_return_u32", "branch_cmp_return_u8", "branch_ssa_return_u32", "set_globals_multi", "atomic_xadd_this_u32", "leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32", "leaf_cfg_mutate_this", "leaf_cfg_mutate_chain", "leaf_cfg_mutate_globals") and p["arg_count"] > 0)
        or (p["family"] in ("init_arg0_fields", "branch_guard_mutate_arg0", "mutate_arg0_ssa", "leaf_cfg_mutate_arg0") and p["arg_count"] > 1)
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
    if has_rbtree:
        fix_lines.append(f"constexpr std::uint32_t kRbtreeBaseVa = {hex32(RBTREE_BASE_VA)}u;")
    if has_htable:
        fix_lines.append(f"constexpr std::uint32_t kHtableBaseVa = {hex32(HTABLE_BASE_VA)}u;")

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
    if has_rbtree:
        fix_lines.append("    std::uint32_t obj_rbtree[256u];")
    if has_htable:
        fix_lines.append("    std::uint32_t obj_htable[256u];")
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
    if has_rbtree:
        fix_lines.extend(
            [
                "std::uint32_t to_virtual_rbtree_u32(std::uint32_t raw_ptr) {",
                "    const std::uint32_t host_base = static_cast<std::uint32_t>(",
                "        reinterpret_cast<std::uintptr_t>(g_state.obj_rbtree));",
                "    return kRbtreeBaseVa + (raw_ptr - host_base);",
                "}",
                "",
            ]
        )
    if has_htable:
        fix_lines.extend(
            [
                "std::uint32_t to_virtual_htable_u32(std::uint32_t raw_ptr) {",
                "    const std::uint32_t host_base = static_cast<std::uint32_t>(",
                "        reinterpret_cast<std::uintptr_t>(g_state.obj_htable));",
                "    return kHtableBaseVa + (raw_ptr - host_base);",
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
            *(["    g_state.obj_read.words[kObjWords > 63u ? 63u : (kObjWords - 1u)] = 0u;"] if has_null_term_loop else []),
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
    if has_rbtree:
        fix_lines.extend(
            [
                "    {",
                "        const std::uint32_t rbase = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_state.obj_rbtree));",
                "        const std::uint32_t sc_u = static_cast<std::uint32_t>(scenario);",
                "        const std::uint32_t key_lo = 0x20000000u + sc_u * 0x1000u;",
                "        const std::uint32_t key_mid = 0x50000000u + sc_u * 0x1000u;",
                "        const std::uint32_t key_hi = 0x80000000u + sc_u * 0x1000u;",
                "        g_state.obj_rbtree[3u] = rbase + 64u;",
                "        g_state.obj_rbtree[4u] = key_lo;",
                "        g_state.obj_rbtree[5u] = key_hi;",
                "        g_state.obj_rbtree[6u] = key_mid + 1u;",
                "        g_state.obj_rbtree[16u] = rbase + 704u;",
                "        g_state.obj_rbtree[17u] = rbase + 384u;",
                "        g_state.obj_rbtree[96u] = 0u;",
                "        g_state.obj_rbtree[97u] = 0u;",
                "        g_state.obj_rbtree[176u] = 0u;",
                "        g_state.obj_rbtree[177u] = 0u;",
                "        for (std::size_t kw = 2u; kw < 65u; ++kw) {",
                "            g_state.obj_rbtree[16u + kw] = key_mid;",
                "            g_state.obj_rbtree[96u + kw] = key_lo;",
                "            g_state.obj_rbtree[176u + kw] = key_hi;",
                "        }",
                "    }",
            ]
        )
    if has_htable:
        fix_lines.extend(
            [
                "    {",
                "        const std::uint32_t hbase = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_state.obj_htable));",
                "        const std::uint32_t sc_u = static_cast<std::uint32_t>(scenario);",
                "        const std::uint32_t k0 = 0x00000100u + sc_u * 4u;",
                "        const std::uint32_t k1 = 0x00000202u + sc_u * 4u;",
                "        const std::uint32_t k2 = 0x00000300u + sc_u * 4u;",
                "        const std::uint32_t kmiss = 0x00000101u + sc_u * 4u;",
                "        g_state.obj_htable[1u] = hbase + 32u;",
                "        g_state.obj_htable[2u] = 4u;",
                "        g_state.obj_htable[4u] = k2;",
                "        g_state.obj_htable[5u] = k1;",
                "        g_state.obj_htable[6u] = kmiss;",
                "        g_state.obj_htable[8u] = hbase + 128u;",
                "        g_state.obj_htable[9u] = 0u;",
                "        g_state.obj_htable[10u] = hbase + 384u;",
                "        g_state.obj_htable[11u] = 0u;",
                "        g_state.obj_htable[12u] = 0xDEADBEEFu;",
                "        g_state.obj_htable[32u] = k0;",
                "        g_state.obj_htable[96u] = k1;",
                "        g_state.obj_htable[160u] = k2;",
                "        for (std::size_t nw = 1u; nw < 33u; ++nw) {",
                "            g_state.obj_htable[32u + nw] = hbase + 640u;",
                "            g_state.obj_htable[96u + nw] = 0u;",
                "            g_state.obj_htable[160u + nw] = 0u;",
                "        }",
                "    }",
            ]
        )
    for p in plans:
        if p["family"] == "eastl_vector_erase_u32_loop":
            stride_ve = int(p["stride"])
            end_w = int(p["end_offset"]) // 4
            total_w = (stride_ve // 4) * 3
            mi = p["mut_idx"]
            fix_lines.append(
                f"    g_state.obj_mut[{mi}u].words[{end_w}u] = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_state.obj_mut[{mi}u].words + 4u + {total_w}u));"
            )
            fix_lines.append(
                f"    for (std::size_t kw = 0u; kw < {total_w}u; ++kw) g_state.obj_mut[{mi}u].words[4u + kw] = g_state.obj_read.words[kw];"
            )
    fix_lines.extend(
        [
            "",
            "    std::size_t out_idx = 0u;",
        ]
    )

    def _call_arg_exprs(p: dict[str, Any], fidx: int, start: int = 0) -> list[str]:
        ptr_set = set(p.get("ptr_args", ()))
        bnd_set = set(p.get("bounded_args", ()))
        ach_map = {int(k): int(v) for k, v in p.get("arg_chain_ptrs", {}).items()}
        ach2_map = {int(k): v for k, v in p.get("arg_chain2_ptrs", {}).items()}
        rng_map = {int(k): (int(v[0]), int(v[1])) for k, v in p.get("arg_range_ends", {}).items()}
        mai = int(p.get("mut_arg_idx", -1)) if p["family"] == "leaf_cfg_mutate_arg0" else -1
        maci = int(p.get("mut_arg_chain_idx", -1)) if p["family"] == "leaf_cfg_mutate_arg0" else -1
        mut_set = set(p.get("mut_arg_indices", (mai,))) if mai >= 0 else set()
        out_e: list[str] = []
        for a in range(start, p["arg_count"]):
            if a == maci:
                out_e.append(f"&g_state.chain_mut_host[{p['chain_mut_idx']}u]")
            elif a in rng_map:
                beg_a, rbytes = rng_map[a]
                base_e = f"&g_state.obj_mut[{p['mut_idx']}u]" if beg_a in mut_set else "&g_state.obj_read"
                out_e.append(f"reinterpret_cast<const {struct_name}*>(reinterpret_cast<const std::uint8_t*>({base_e}) + {rbytes}u)")
            elif a in mut_set:
                out_e.append(f"&g_state.obj_mut[{p['mut_idx']}u]")
            elif a in ach2_map:
                out_e.append("&g_state.chain_host2")
            elif a in ach_map:
                out_e.append("&g_state.chain_host")
            elif a in ptr_set:
                out_e.append("&g_state.obj_read")
            elif a in bnd_set:
                out_e.append(f"((static_cast<std::uint32_t>(scenario) + {fidx}u) & 3u)")
            else:
                out_e.append(f"scenario_arg(scenario, {fidx}u, {a}u)")
        return out_e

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
            "return_const_f32",
            "return_this_field_u32",
            "return_this_field_f32",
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
        elif fam == "return_this_indexed_field_u32":
            extra = max(0, acount - 1)
            idx_call = ", ".join(["&g_state.obj_read", f"((static_cast<std::uint32_t>(scenario) + {fidx}u) & 3u)"] + ["0u"] * extra)
            fix_lines.append(f"    g_record[out_idx++] = {sym}({idx_call});")
        elif fam in ("return_arg0_field_u32", "return_arg0_field_f32"):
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
        elif fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32"):
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            self_e = "&g_state.chain_host2" if "chain2_ptr1_offset" in p else ("&g_state.chain_host" if "chain_ptr_offset" in p else "&g_state.obj_read")
            call_args = ", ".join([self_e, *arg_exprs, *g_exprs])
            if fam == "leaf_cfg_read_u8":
                if p.get("eax_had_ptr", False):
                    fix_lines.append(f"    g_record[out_idx++] = (kThisBaseVa & 0xFFFFFF00u) | static_cast<std::uint32_t>({sym}({call_args}));")
                else:
                    fix_lines.append(f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({call_args}));")
            elif fam == "leaf_cfg_read_u16":
                fix_lines.append(f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({call_args}));")
            elif p["ret_kind"] == "this_ptr":
                fix_lines.append(f"    g_record[out_idx++] = to_virtual_this({sym}({call_args}), &g_state.obj_read);")
            else:
                fix_lines.append(f"    g_record[out_idx++] = {sym}({call_args});")
        elif fam == "leaf_cfg_mutate_chain":
            mi = p["mut_idx"]
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            mut_args = ", ".join([f"&g_state.chain_mut_host[{p['chain_mut_idx']}u]", *arg_exprs, *g_exprs])
            if p["ret_kind"] == "u32":
                fix_lines.append(f"    g_record[out_idx++] = {sym}({mut_args});")
            else:
                fix_lines.append(f"    {sym}({mut_args});")
            for w in p["written_words"]:
                fix_lines.append(f"    g_record[out_idx++] = g_state.obj_mut[{mi}u].words[{int(w)}u];")
        elif fam == "leaf_cfg_mutate_globals":
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            self_e = "&g_state.chain_host2" if "chain2_ptr1_offset" in p else ("&g_state.chain_host" if "chain_ptr_offset" in p else "&g_state.obj_read")
            call_args = ", ".join([self_e, *arg_exprs, *g_exprs])
            if p["ret_kind"] == "u32":
                fix_lines.append(f"    g_record[out_idx++] = {sym}({call_args});")
            else:
                fix_lines.append(f"    {sym}({call_args});")
        elif fam == "atomic_xadd_this_u32":
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs])
            w = int(p["field_offset"]) // 4
            fix_lines.append(f"    g_record[out_idx++] = {sym}({mut_args});")
            fix_lines.append(f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];")
        elif fam == "rep_movs_copy_struct":
            mi = p["mut_idx"]
            if p["dst_base"] == "this":
                rcall = [f"&g_state.obj_mut[{mi}u]"] + [
                    "&g_state.obj_read" if i == 0 and p["src_base"] == "arg0" else "0u"
                    for i in range(p["arg_count"])
                ]
            else:
                rcall = (["&g_state.obj_read"] if p["src_base"] == "this" else []) + [
                    f"&g_state.obj_mut[{mi}u]" if i == 0 else ("&g_state.obj_read" if i == 1 and p["src_base"] == "arg1" else "0u")
                    for i in range(p["arg_count"])
                ]
            if p.get("ret_this") or p.get("ret_arg0"):
                fix_lines.append(f"    g_record[out_idx++] = to_virtual_mut({sym}({', '.join(rcall)}), {mi}u);")
            else:
                fix_lines.append(f"    {sym}({', '.join(rcall)});")
            for w in p["written_words"]:
                fix_lines.append(f"    g_record[out_idx++] = g_state.obj_mut[{mi}u].words[{int(w)}u];")
        elif fam == "leaf_cfg_mutate_this":
            mi = p["mut_idx"]
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            mut_args = ", ".join([f"&g_state.obj_mut[{mi}u]", *arg_exprs, *g_exprs])
            if p["ret_kind"] == "this_ptr":
                fix_lines.append(f"    g_record[out_idx++] = to_virtual_mut({sym}({mut_args}), {mi}u);")
            elif p["ret_kind"] == "u32":
                fix_lines.append(f"    g_record[out_idx++] = {sym}({mut_args});")
            else:
                fix_lines.append(f"    {sym}({mut_args});")
            for w in p["written_words"]:
                fix_lines.append(f"    g_record[out_idx++] = g_state.obj_mut[{mi}u].words[{int(w)}u];")
        elif fam == "leaf_cfg_mutate_arg0":
            mi = p["mut_idx"]
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            g_exprs = _global_read_arg_exprs(p)
            self_e = "&g_state.chain_host2" if "chain2_ptr1_offset" in p else ("&g_state.chain_host" if "chain_ptr_offset" in p else "&g_state.obj_read")
            head = [self_e] if p.get("reads_this") else []
            mut_args = ", ".join([*head, *arg_exprs, *g_exprs])
            if p["ret_kind"] == "arg0_ptr":
                fix_lines.append(f"    g_record[out_idx++] = to_virtual_mut({sym}({mut_args}), {mi}u);")
            elif p["ret_kind"] == "u32":
                fix_lines.append(f"    g_record[out_idx++] = {sym}({mut_args});")
            else:
                fix_lines.append(f"    {sym}({mut_args});")
            for w in p["written_words"]:
                fix_lines.append(f"    g_record[out_idx++] = g_state.obj_mut[{mi}u].words[{int(w)}u];")
        elif fam in ("return_arg_u32", "return_arg0_add_imm", "return_this_indexed_ptr", "return_pure_expr_u32", "branch_ssa_return_u32"):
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
        elif fam in ("chain_this_ptr_field_u32", "chain_this_ptr_field_f32"):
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
        elif fam in ("chain2_this_ptr_field_u32", "chain2_this_ptr_field_f32"):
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
        elif fam in ("chain_this_ptr_set_u32", "chain_this_ptr_set_f32", "chain_this_ptr_set_u8"):
            word_idx = int(p["field_offset"]) // 4
            arg_exprs = _call_arg_exprs(p, fidx, 0)
            cm_args = ", ".join([f"&g_state.chain_mut_host[{p['chain_mut_idx']}u]", *arg_exprs])
            fix_lines.append(f"    {sym}({cm_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam == "chain_this_ptr_set_const":
            word_idx = int(p["field_offset"]) // 4
            cm_args = ", ".join([f"&g_state.chain_mut_host[{p['chain_mut_idx']}u]"] + ["0u"] * acount)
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
        elif fam in ("init_this_fields_void", "branch_guard_mutate_this", "mutate_this_ssa"):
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
        elif fam in ("init_arg0_fields", "branch_guard_mutate_arg0", "mutate_arg0_ssa"):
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
        elif fam in ("eastl_copy_u32_loop", "eastl_uninit_copy_u32_loop"):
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
        elif fam == "eastl_uninit_copy_out_u32_loop":
            total_w = (int(p["stride"]) // 4) * 3
            mi = p["mut_idx"]
            fix_lines.append(f"    {{ std::uint32_t* out_end_ptr = nullptr; {sym}(&out_end_ptr, g_state.obj_read.words, g_state.obj_read.words + {total_w}u, g_state.obj_mut[{mi}u].words); g_state.obj_mut[{mi}u].words[{total_w}u] = to_virtual_mut_u32(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(out_end_ptr)), {mi}u); }}")
            fix_lines.append(f"    for (std::size_t k = 0u; k < {total_w + 1}u; ++k) g_record[out_idx++] = g_state.obj_mut[{mi}u].words[k];")
        elif fam == "eastl_uninit_fill_n_u32_loop":
            total_w = (int(p["stride"]) // 4) * 3
            mi = p["mut_idx"]
            fix_lines.append(
                f"    {sym}(g_state.obj_mut[{mi}u].words, static_cast<std::uint32_t>(scenario + 1), g_state.obj_read.words);"
            )
            fix_lines.append(f"    for (std::size_t k = 0u; k < {total_w}u; ++k) g_record[out_idx++] = g_state.obj_mut[{mi}u].words[k];")
        elif fam == "eastl_remove_copy_u32_loop":
            mi = p["mut_idx"]
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut_u32(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>({sym}(g_state.obj_read.words, g_state.obj_read.words + 4u, g_state.obj_mut[{mi}u].words, g_state.obj_read.words + static_cast<std::size_t>(scenario & 3)))), {mi}u);"
            )
            fix_lines.append(f"    for (std::size_t k = 0u; k < 4u; ++k) g_record[out_idx++] = g_state.obj_mut[{mi}u].words[k];")
        elif fam == "eastl_vector_erase_u32_loop":
            stride_w = int(p["stride"]) // 4
            total_w = stride_w * 3
            end_w = int(p["end_offset"]) // 4
            mi = p["mut_idx"]
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut_u32(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>({sym}(&g_state.obj_mut[{mi}u], g_state.obj_mut[{mi}u].words + 4u, g_state.obj_mut[{mi}u].words + 4u + {stride_w}u))), {mi}u);"
            )
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut_u32(g_state.obj_mut[{mi}u].words[{end_w}u], {mi}u);"
            )
            fix_lines.append(f"    for (std::size_t k = 0u; k < {total_w}u; ++k) g_record[out_idx++] = g_state.obj_mut[{mi}u].words[4u + k];")
        elif fam == "eastl_bsearch_u32_loop":
            stride_w = int(p.get("stride", 4)) // 4
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_this(reinterpret_cast<const std::uint8_t*>({sym}(g_state.obj_read.words, g_state.obj_read.words + {stride_w * 4}u, g_state.obj_read.words + static_cast<std::size_t>(scenario & 3) * {stride_w}u)), &g_state.obj_read);"
            )
        elif fam == "eastl_rbtree_find_u32":
            mi = p["mut_idx"]
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut_u32(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>({sym}(g_state.obj_rbtree, g_state.obj_mut[{mi}u].words, g_state.obj_rbtree + 4u + static_cast<std::size_t>(scenario)))), {mi}u);"
            )
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_rbtree_u32(g_state.obj_mut[{mi}u].words[0u]);"
            )
        elif fam == "eastl_hashtable_find_u32":
            mi = p["mut_idx"]
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut_u32(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>({sym}(g_state.obj_htable, g_state.obj_mut[{mi}u].words, g_state.obj_htable + 4u + static_cast<std::size_t>(scenario)))), {mi}u);"
            )
            fix_lines.append(
                f"    g_record[out_idx++] = (g_state.obj_mut[{mi}u].words[0u] == 0xDEADBEEFu) ? 0xDEADBEEFu : to_virtual_htable_u32(g_state.obj_mut[{mi}u].words[0u]);"
            )
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_htable_u32(g_state.obj_mut[{mi}u].words[1u]);"
            )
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
        elif fam == "atomic_xadd_this_u32":
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "rep_movs_copy_struct":
            if p["dst_base"] == "this":
                r_params = [f"{struct_name}* self"]
                for i in range(p["arg_count"]):
                    r_params.append(f"const {struct_name}* arg{i}" if i == 0 and p["src_base"] == "arg0" else f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_this") else "void"
            else:
                r_params = [f"const {struct_name}* self"] if p["src_base"] == "this" else []
                for i in range(p["arg_count"]):
                    if i == 0:
                        r_params.append(f"{struct_name}* arg0")
                    elif i == 1 and p["src_base"] == "arg1":
                        r_params.append(f"const {struct_name}* arg1")
                    else:
                        r_params.append(f"std::uint32_t arg{i}")
                rt = f"{struct_name}*" if p.get("ret_arg0") else "void"
            hpp_lines.append(f"{rt} __cdecl {sym}({', '.join(r_params)});")
        elif fam in ("leaf_cfg_read_u32", "leaf_cfg_read_u16", "leaf_cfg_read_u8", "leaf_cfg_read_f32"):
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint8_t" if fam == "leaf_cfg_read_u8" else ("std::uint16_t" if fam == "leaf_cfg_read_u16" else ("const std::uint8_t*" if p["ret_kind"] == "this_ptr" else "std::uint32_t"))
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_this":
            rt = f"{struct_name}*" if p["ret_kind"] == "this_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([f"{struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_chain":
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{chain_mut_struct_name}* self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_arg0":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            head = [f"{self_t} self"] if p.get("reads_this") else []
            rt = f"{struct_name}*" if p["ret_kind"] == "arg0_ptr" else ("std::uint32_t" if p["ret_kind"] == "u32" else "void")
            params = ", ".join([*head, *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "leaf_cfg_mutate_globals":
            self_t = f"const {chain2_struct_name}*" if "chain2_ptr1_offset" in p else (f"const {chain_struct_name}*" if "chain_ptr_offset" in p else f"const {struct_name}*")
            rt = "std::uint32_t" if p["ret_kind"] == "u32" else "void"
            params = ", ".join([f"{self_t} self", *extra_args, *g_params])
            hpp_lines.append(f"{rt} __cdecl {sym}({params});")
        elif fam == "set_globals_multi":
            mg_exprs: list[str] = []
            seen_gvas: set[str] = set()
            for w in p["multi_global_writes"]:
                if w["global_va"] in seen_gvas:
                    continue
                seen_gvas.add(w["global_va"])
                gidx = int(w["global_idx"])
                boff = int(w["global_byte_off"])
                if int(w["width"]) == 1:
                    if boff == 0:
                        mg_exprs.append(f"reinterpret_cast<std::uint8_t*>(&g_state.globals[{gidx}u])")
                    else:
                        mg_exprs.append(f"reinterpret_cast<std::uint8_t*>(&g_state.globals[{gidx}u]) + {boff}u")
                else:
                    mg_exprs.append(f"&g_state.globals[{gidx}u]")
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(acount)]
            gcall = ", ".join([*mg_exprs, *arg_exprs])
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
        "priority_matched_count": priority_matched_count,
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
    parser.add_argument(
        "--exclude-profiles-dir",
        action="append",
        default=[],
        type=Path,
        metavar="DIR",
        help="Exclude all region VAs from every */profile.json under DIR (repeatable)",
    )
    parser.add_argument(
        "--include-vtables",
        action="store_true",
        help="Also scan .rdata and .data for 16-byte-aligned .text function pointers (vtables/RTTI/callbacks)",
    )
    parser.add_argument(
        "--scan-mode",
        choices=("calls", "full"),
        default=None,
        help="Candidate discovery mode: 'calls' (call rel32 only) or 'full' (calls + .rdata/.data vtable pointers)",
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

    include_vtables = bool(args.include_vtables or args.scan_mode == "full")
    exclude_ranges = [parse_range(spec) for spec in args.exclude_range]
    exclude_vas: set[int] = set()
    for prof_path in args.exclude_profile:
        exclude_vas.update(load_profile_region_vas(prof_path))
    for prof_dir in args.exclude_profiles_dir:
        exclude_vas.update(load_profiles_dir_vas(prof_dir, skip_dir=args.emit_profile))
    priority_vas = load_priority_vas(args.priority_vas) if args.priority_vas is not None else None

    census = scan_leaf_functions(
        args.pe,
        exclude_ranges=exclude_ranges,
        include_vtables=include_vtables,
        exclude_vas=exclude_vas if exclude_vas else None,
        workers=args.workers,
    )

    if args.census is not None:
        args.census.parent.mkdir(parents=True, exist_ok=True)
        args.census.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")

    mode_label = "full-index (calls + vtables)" if include_vtables else ".text call rel32 targets"
    print(
        f"Leaf Census ({census['image']}): "
        f"{census['total_candidates']} {mode_label}, "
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
            priority_vas=priority_vas,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']} "
            f"(offset={summary['offset']}, count={summary['function_count']}): "
            f"{summary['family_counts']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
