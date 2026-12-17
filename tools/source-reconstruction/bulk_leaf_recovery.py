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
    X86_REG_CL,
    X86_REG_CX,
    X86_REG_DL,
    X86_REG_DX,
    X86_REG_EAX,
    X86_REG_EBP,
    X86_REG_ECX,
    X86_REG_EDX,
    X86_REG_ESP,
    X86_REG_INVALID,
    X86_REG_XMM0,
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
    "return_zero",
    "return_this_field_u16",
    "return_const_i32",
    "return_this_field_u32",
    "return_this_offset",
    "return_arg0_field_u32",
    "return_arg_u32",
    "return_arg0_add_imm",
    "return_this_field_diff_shr",
    "cmp_this_field_bool",
    "return_global_u32",
    "chain_this_ptr_field_u32",
    "chain_this_ptr_field_u8",
    "nop_ret",
    "set_this_field_u32",
    "set_this_field_f32",
    "set_this_field_const_u32",
    "set_this_field_const_u8",
    "inc_dec_this_field_u32",
    "init_this_fields_ret_this",
    "init_this_fields_void",
    "init_arg0_fields",
    "set_global_u32",
    "set_global_u8",
    "set_global_const_u32",
    "set_global_const_u8",
)

MUTATING_FAMILIES: frozenset[str] = frozenset(
    {
        "set_this_field_u32",
        "set_this_field_f32",
        "set_this_field_const_u32",
        "set_this_field_const_u8",
        "inc_dec_this_field_u32",
        "init_this_fields_ret_this",
        "init_this_fields_void",
        "init_arg0_fields",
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
}

REG_SIZE: dict[int, int] = {
    X86_REG_EAX: 4,
    X86_REG_ECX: 4,
    X86_REG_EDX: 4,
    X86_REG_AX: 2,
    X86_REG_CX: 2,
    X86_REG_DX: 2,
    X86_REG_AL: 1,
    X86_REG_CL: 1,
    X86_REG_DL: 1,
}

MAX_STACK_CLEANUP = 0x40
MAX_FIELD_OFFSET = 0x4000
THIS_BASE_VA = 0x30000000
CHAIN_HOST_BASE_VA = 0x30008000
CHAIN_BASE_VA = 0x30010000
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
    max_bytes: int = 192,
    max_insns: int = 24,
) -> tuple[list[Any], int, bytes]:
    off = va - text_va_base
    if off < 0 or off >= valid_len:
        return [], va, b""
    chunk = text_bytes[off : min(valid_len, off + max_bytes)]
    if not chunk:
        return [], va, b""

    insns: list[Any] = []
    for ins in md.disasm(chunk, va):
        insns.append(ins)
        if ins.mnemonic in ("ret", "retn"):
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


def _match_init_fields(
    body: list[Any],
    *,
    target_mode: str,
    arg_base_reg: int,
    arg_base_off: int,
    ret_imm: int,
) -> dict[str, Any] | None:
    """Abstractly interpret straight-line tiny constructors / multi-field setters."""
    if not (2 <= len(body) <= 23):
        return None
    target_tag = "this" if target_mode == "this" else "arg0_ptr"
    regs: dict[str, Any] = {
        "eax": None,
        "ecx": ("this",) if target_mode == "this" else None,
        "edx": None,
        "xmm0": None,
    }
    stores: list[dict[str, Any]] = []
    max_arg_idx = -1

    for ins in body:
        m = ins.mnemonic
        ops = ins.operands
        if len(ops) != 2:
            return None
        op0, op1 = ops
        if m == "xor":
            if (
                op0.type == X86_OP_REG
                and op1.type == X86_OP_REG
                and op0.reg == op1.reg
                and op0.reg in REG32_GROUP
            ):
                g = REG32_GROUP[op0.reg]
                sz = REG_SIZE[op0.reg]
                if sz == 4:
                    regs[g] = ("const", 0)
                    continue
                if sz == 1:
                    regs[g] = ("const8", 0)
                    continue
            return None

        if m == "movss":
            if _is_reg(op0, X86_REG_XMM0) is not None:
                aidx = _arg_slot_index(op1, arg_base_reg, arg_base_off, 4)
                if aidx is not None and not (target_mode == "arg0" and aidx == 0):
                    regs["xmm0"] = ("arg", aidx, 4)
                    max_arg_idx = max(max_arg_idx, aidx)
                    continue
                return None
            if _is_reg(op1, X86_REG_XMM0) is not None and regs["xmm0"] is not None:
                if (
                    op0.type == X86_OP_MEM
                    and op0.mem.index == X86_REG_INVALID
                    and op0.mem.segment == X86_REG_INVALID
                    and op0.mem.base in REG32_GROUP
                    and regs[REG32_GROUP[op0.mem.base]] == (target_tag,)
                    and op0.size == 4
                ):
                    disp = int(op0.mem.disp)
                    if 0 <= disp <= MAX_FIELD_OFFSET and (disp % 4) == 0:
                        stores.append(
                            {
                                "offset": disp,
                                "size": 4,
                                "kind": "arg",
                                "arg_index": regs["xmm0"][1],
                            }
                        )
                        continue
            return None

        if m == "mov":
            # Register destination
            if op0.type == X86_OP_REG and op0.reg in REG32_GROUP:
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
                if op1.type == X86_OP_IMM and sz0 == 4:
                    regs[g0] = ("const", op1.imm & 0xFFFFFFFF)
                    continue
                aidx = _arg_slot_index(op1, arg_base_reg, arg_base_off, sz0)
                if aidx is not None:
                    max_arg_idx = max(max_arg_idx, aidx)
                    if target_mode == "arg0" and aidx == 0:
                        if sz0 != 4:
                            return None
                        regs[g0] = ("arg0_ptr",)
                    else:
                        regs[g0] = ("arg", aidx, sz0)
                    continue
                return None

            # Memory store into [target + disp]
            if (
                op0.type == X86_OP_MEM
                and op0.mem.index == X86_REG_INVALID
                and op0.mem.segment == X86_REG_INVALID
                and op0.mem.base in REG32_GROUP
            ):
                if regs[REG32_GROUP[op0.mem.base]] != (target_tag,):
                    return None
                disp = int(op0.mem.disp)
                sz = op0.size
                if not (0 <= disp <= MAX_FIELD_OFFSET and sz in (1, 2, 4) and (disp % sz) == 0):
                    return None
                mask = (1 << (sz * 8)) - 1
                if op1.type == X86_OP_IMM:
                    stores.append(
                        {
                            "offset": disp,
                            "size": sz,
                            "kind": "const",
                            "value": op1.imm & mask,
                        }
                    )
                    continue
                if (
                    op1.type == X86_OP_REG
                    and op1.reg in REG32_GROUP
                    and REG_SIZE[op1.reg] == sz
                ):
                    src = regs[REG32_GROUP[op1.reg]]
                    if src is None:
                        return None
                    if src[0] == "const":
                        stores.append(
                            {
                                "offset": disp,
                                "size": sz,
                                "kind": "const",
                                "value": src[1] & mask,
                            }
                        )
                        continue
                    if src[0] == "const8" and sz == 1:
                        stores.append(
                            {
                                "offset": disp,
                                "size": 1,
                                "kind": "const",
                                "value": src[1] & 0xFF,
                            }
                        )
                        continue
                    if src[0] == "arg" and src[2] == sz:
                        stores.append(
                            {
                                "offset": disp,
                                "size": sz,
                                "kind": "arg",
                                "arg_index": src[1],
                            }
                        )
                        continue
                return None
            return None

        return None

    if not stores:
        return None
    if target_mode == "arg0":
        return {
            "family": "init_arg0_fields",
            "stores": stores,
            "arg_count": max(ret_imm // 4, max_arg_idx + 1, 1),
            "stack_cleanup": ret_imm,
        }
    fam = "init_this_fields_ret_this" if regs["eax"] == ("this",) else "init_this_fields_void"
    return {
        "family": fam,
        "stores": stores,
        "arg_count": max(ret_imm // 4, max_arg_idx + 1),
        "stack_cleanup": ret_imm,
    }


def classify_leaf_function(
    insns: list[Any],
    *,
    data_ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = (),
) -> dict[str, Any]:
    """Classify a disassembled leaf function into an exact deterministic family or 'other'."""
    if not insns:
        return {"family": "other", "mnemonic_signature": ""}

    ret_imm = _ret_imm(insns[-1])
    if ret_imm is None:
        return {
            "family": "other",
            "mnemonic_signature": " ; ".join(ins.mnemonic for ins in insns[:8]),
        }

    # Normalize standard `push ebp ; mov ebp, esp ; ... ; pop ebp ; ret [N]` frames.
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

                # 15. return_arg0_field_u32: `mov reg, [esp/ebp + arg0] ; mov eax, [reg + disp] ; ret [N]`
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
                arg0_u8 = _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 1)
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

            # 19. set_this_field_f32: `movss xmm0, [esp + 4] ; movss [ecx + disp], xmm0 ; ret 4`
            if i0.mnemonic == "movss" and i1.mnemonic == "movss" and ret_imm == 4:
                if (
                    _is_reg(i0.operands[0], X86_REG_XMM0) is not None
                    and _arg_slot_index(i0.operands[1], arg_base_reg, arg_base_off, 4) == 0
                    and _is_reg(i1.operands[1], X86_REG_XMM0) is not None
                ):
                    field_disp = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 4)
                    if field_disp is not None and 0 <= field_disp <= MAX_FIELD_OFFSET and (field_disp % 4) == 0:
                        return {
                            "family": "set_this_field_f32",
                            "field_offset": field_disp,
                            "stack_cleanup": 4,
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

    # 24. Straight-line tiny constructors & multi-field setters (`init_this_fields_*`, `init_arg0_fields`)
    if not has_ebp_frame:
        init_this = _match_init_fields(
            body,
            target_mode="this",
            arg_base_reg=arg_base_reg,
            arg_base_off=arg_base_off,
            ret_imm=ret_imm,
        )
        if init_this is not None:
            return init_this

    init_arg0 = _match_init_fields(
        body,
        target_mode="arg0",
        arg_base_reg=arg_base_reg,
        arg_base_off=arg_base_off,
        ret_imm=ret_imm,
    )
    if init_arg0 is not None:
        return init_arg0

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

        for va in sorted(call_counts):
            insns, end_va, raw = _disasm_from_text(
                text_bytes, text_va_base, valid_len, md, va
            )
            cls_info = classify_leaf_function(insns, data_ranges=data_ranges)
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


def _emit_store_stmt(target_expr: str, store: dict[str, Any]) -> str:
    off = int(store["offset"])
    sz = int(store["size"])
    word_idx = off // 4
    shift = (off % 4) * 8
    kind = store["kind"]
    if sz == 4:
        if kind == "const":
            return f"    {target_expr}->words[{word_idx}u] = {hex32(int(store['value']))}u;"
        return f"    {target_expr}->words[{word_idx}u] = arg{int(store['arg_index'])};"
    if sz == 2:
        mask = (~(0xFFFF << shift)) & 0xFFFFFFFF
        if kind == "const":
            val = (int(store["value"]) & 0xFFFF) << shift
            return (
                f"    {target_expr}->words[{word_idx}u] = "
                f"({target_expr}->words[{word_idx}u] & {hex32(mask)}u) | {hex32(val)}u;"
            )
        aidx = int(store["arg_index"])
        rhs = f"(arg{aidx} & 0xFFFFu)" if shift == 0 else f"((arg{aidx} & 0xFFFFu) << {shift}u)"
        return (
            f"    {target_expr}->words[{word_idx}u] = "
            f"({target_expr}->words[{word_idx}u] & {hex32(mask)}u) | {rhs};"
        )
    mask = (~(0xFF << shift)) & 0xFFFFFFFF
    if kind == "const":
        val = (int(store["value"]) & 0xFF) << shift
        return (
            f"    {target_expr}->words[{word_idx}u] = "
            f"({target_expr}->words[{word_idx}u] & {hex32(mask)}u) | {hex32(val)}u;"
        )
    aidx = int(store["arg_index"])
    rhs = f"(arg{aidx} & 0xFFu)" if shift == 0 else f"((arg{aidx} & 0xFFu) << {shift}u)"
    return (
        f"    {target_expr}->words[{word_idx}u] = "
        f"({target_expr}->words[{word_idx}u] & {hex32(mask)}u) | {rhs};"
    )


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
    ordered = sorted(
        matched,
        key=lambda f: (family_rank.get(f["family"], 99), parse_int(f["va"])),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    struct_name = f"{_pascal_case(profile_name)}Object"
    chain_struct_name = f"{_pascal_case(profile_name)}ChainHost"

    # Compute required object buffer sizes in 32-bit words (minimum 16 words = 64 bytes).
    max_needed_bytes = 64
    max_chain_host_bytes = 64
    for f in ordered:
        fam = f["family"]
        if fam in (
            "return_this_field_u32",
            "return_arg0_field_u32",
            "set_this_field_u32",
            "set_this_field_f32",
            "set_this_field_const_u32",
            "inc_dec_this_field_u32",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "return_this_field_u16":
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 2)
        elif fam in (
            "return_this_field_u8",
            "return_this_bitfield_u8",
            "set_this_field_const_u8",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 1)
        elif fam == "return_this_offset":
            max_needed_bytes = max(max_needed_bytes, int(f["this_offset"]) + 4)
        elif fam == "return_this_field_diff_shr":
            max_needed_bytes = max(
                max_needed_bytes,
                int(f["begin_offset"]) + 4,
                int(f["end_offset"]) + 4,
            )
        elif fam == "cmp_this_field_bool":
            max_needed_bytes = max(
                max_needed_bytes, int(f["field_offset"]) + int(f["field_width"])
            )
        elif fam == "chain_this_ptr_field_u32":
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "chain_this_ptr_field_u8":
            max_chain_host_bytes = max(max_chain_host_bytes, int(f["ptr_offset"]) + 4)
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 1)
        elif fam in ("init_this_fields_ret_this", "init_this_fields_void", "init_arg0_fields"):
            for s in f["stores"]:
                max_needed_bytes = max(max_needed_bytes, int(s["offset"]) + int(s["size"]))

    obj_words = (max_needed_bytes + 3) // 4
    obj_bytes = obj_words * 4
    chain_host_words = (max_chain_host_bytes + 3) // 4
    chain_host_bytes = chain_host_words * 4
    mut_stride = max(0x1000, (obj_bytes + 0xFFF) & ~0xFFF)

    used_syms: set[str] = set()
    plans: list[dict[str, Any]] = []
    mut_idx = 0
    global_word_va_to_idx: dict[int, int] = {}
    unique_globals: list[tuple[str, int]] = []
    written_global_indices: list[int] = []
    written_global_set: set[int] = set()
    chain_ptr_offsets: set[int] = set()

    for idx, f in enumerate(ordered):
        sym = _symbol_name_for_function(f, used_syms)
        fam = f["family"]
        stack_cleanup = int(f.get("stack_cleanup", 0))
        arg_count = max(stack_cleanup // 4, int(f.get("arg_count", 0)))
        if fam in ("set_this_field_u32", "set_this_field_f32"):
            arg_count = max(arg_count, 1)
        plan: dict[str, Any] = {
            **f,
            "index": idx,
            "sym_name": sym,
            "region_name": sym,
            "arg_count": arg_count,
        }
        if fam in MUTATING_FAMILIES:
            plan["mut_idx"] = mut_idx
            plan["buf_name"] = f"obj_mut_{mut_idx}"
            plan["buf_va"] = MUT_BASE_VA + mut_idx * mut_stride
            mut_idx += 1
        if fam in GLOBAL_READ_FAMILIES or fam in GLOBAL_WRITE_FAMILIES:
            gva = parse_int(f["global_va"])
            word_va = gva & ~3
            byte_off = gva & 3
            if word_va not in global_word_va_to_idx:
                gidx = len(unique_globals)
                global_word_va_to_idx[word_va] = gidx
                unique_globals.append((f"global_{word_va:08x}", word_va))
            gidx = global_word_va_to_idx[word_va]
            plan["global_idx"] = gidx
            plan["global_name"] = unique_globals[gidx][0]
            plan["global_byte_off"] = byte_off
            if fam in GLOBAL_WRITE_FAMILIES and gidx not in written_global_set:
                written_global_set.add(gidx)
                written_global_indices.append(gidx)
        if fam in CHAIN_READ_FAMILIES:
            chain_ptr_offsets.add(int(f["ptr_offset"]))
        plans.append(plan)

    if mut_idx > 0 and MUT_BASE_VA + mut_idx * mut_stride >= 0x30FF0000:
        raise ValueError(
            f"mutating buffer arena overflow: {mut_idx} buffers x {mut_stride:#x} bytes exceeds stack boundary"
        )

    # 3 deterministic scenarios with distinct read-buffer words, global values, and setter args.
    scenario_seeds = (
        (0x11223344, 0x01020305),
        (0x55667788, 0x070B0D11),
        (0x99AABBCC, 0x13171D1F),
    )

    has_chain = len(chain_ptr_offsets) > 0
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
    for p in plans:
        if "buf_name" in p:
            buffers[p["buf_name"]] = {
                "va": hex32(p["buf_va"]),
                "size": obj_bytes,
                "fill": 0xAA,
            }

    globals_spec: dict[str, dict[str, Any]] = {}
    for gname, gva in unique_globals:
        globals_spec[gname] = {
            "va": hex32(gva),
            "width": 4,
            "initial": 0,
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
        read_words = [
            (base_seed + w * step_seed) & 0xFFFFFFFF for w in range(obj_words)
        ]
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

            if fam in ("set_this_field_u32", "set_this_field_f32"):
                val = _scenario_arg_val(sc_idx, fidx, 0)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": [hex32(val)],
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in (
                "set_this_field_const_u32",
                "set_this_field_const_u8",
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
            elif fam in ("init_this_fields_ret_this", "init_this_fields_void"):
                args_list = [hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(acount)]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "init_arg0_fields":
                args_list = [hex32(p["buf_va"])] + [
                    hex32(_scenario_arg_val(sc_idx, fidx, a)) for a in range(1, acount)
                ]
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": args_list,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "return_arg0_field_u32":
                extra = max(0, acount - 1)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam in ("return_arg_u32", "return_arg0_add_imm", "set_global_u32", "set_global_u8"):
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
            "return_zero",
            "return_this_field_u16",
            "return_const_i32",
            "return_this_field_u32",
            "return_this_offset",
            "return_arg0_field_u32",
            "return_arg_u32",
            "return_arg0_add_imm",
            "return_this_field_diff_shr",
            "cmp_this_field_bool",
            "return_global_u32",
            "chain_this_ptr_field_u32",
            "chain_this_ptr_field_u8",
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
        ):
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": int(p["field_offset"]),
                    "count": 1,
                }
            )
        elif fam == "set_this_field_const_u8":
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
        elif fam in ("init_this_fields_void", "init_arg0_fields"):
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                extract.append(
                    {
                        "kind": "buffer_u32",
                        "name": p["buf_name"],
                        "offset": w * 4,
                        "count": 1,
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
    hpp_lines.extend(['extern "C" {', ""])

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        extra_args = [f"std::uint32_t arg{i}" for i in range(p["arg_count"])]
        if fam in (
            "return_bool_const",
            "return_this_field_u8",
            "return_this_bitfield_u8",
            "cmp_this_field_bool",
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
            "return_arg_u32",
            "return_arg0_add_imm",
            "return_this_field_diff_shr",
        ):
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "return_this_offset":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"const std::uint8_t* __cdecl {sym}({params});")
        elif fam == "return_arg0_field_u32":
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"const {struct_name}* arg0", *extra_after_arg0])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "return_global_u32":
            params = ", ".join(["const std::uint32_t* global_slot", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "chain_this_ptr_field_u32":
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "chain_this_ptr_field_u8":
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "nop_ret":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in ("set_this_field_u32", "set_this_field_f32"):
            hpp_lines.append(f"void __cdecl {sym}({struct_name}* self, std::uint32_t value);")
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "inc_dec_this_field_u32",
            "init_this_fields_void",
        ):
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "init_this_fields_ret_this":
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"{struct_name}* __cdecl {sym}({params});")
        elif fam == "init_arg0_fields":
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"{struct_name}* arg0", *extra_after_arg0])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam in ("set_global_u32", "set_global_const_u32"):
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

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        extra_args = [f"std::uint32_t arg{i}" for i in range(p["arg_count"])]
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
            word_idx = off // 4
            shift = (off % 4) * 8
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if shift == 0:
                cpp_lines.append(
                    f"    return static_cast<std::uint8_t>(self->words[{word_idx}u] & 0xFFu);"
                )
            else:
                cpp_lines.append(
                    f"    return static_cast<std::uint8_t>((self->words[{word_idx}u] >> {shift}u) & 0xFFu);"
                )
            cpp_lines.extend(["}", ""])
        elif fam == "return_global_u8":
            params = ", ".join(["const std::uint8_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append("    return *global_slot;")
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_bitfield_u8":
            off = int(p["field_offset"])
            word_idx = off // 4
            byte_shift = (off % 4) * 8
            bit_shift = int(p["shift"])
            bit_mask = int(p["mask"])
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            byte_expr = (
                f"(self->words[{word_idx}u] & 0xFFu)"
                if byte_shift == 0
                else f"((self->words[{word_idx}u] >> {byte_shift}u) & 0xFFu)"
            )
            cpp_lines.append(
                f"    const std::uint32_t byte_val = {byte_expr};"
            )
            cpp_lines.append(
                f"    return static_cast<std::uint8_t>((byte_val >> {bit_shift}u) & {hex32(bit_mask)}u);"
            )
            cpp_lines.extend(["}", ""])
        elif fam == "return_this_field_u16":
            off = int(p["field_offset"])
            word_idx = off // 4
            shift = (off % 4) * 8
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint16_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if shift == 0:
                cpp_lines.append(
                    f"    return static_cast<std::uint16_t>(self->words[{word_idx}u] & 0xFFFFu);"
                )
            else:
                cpp_lines.append(
                    f"    return static_cast<std::uint16_t>((self->words[{word_idx}u] >> {shift}u) & 0xFFFFu);"
                )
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
        elif fam == "cmp_this_field_bool":
            off = int(p["field_offset"])
            word_idx = off // 4
            width = int(p["field_width"])
            cmp_val = int(p["compare_value"])
            cmp_op = "==" if p["op"] == "sete" else "!="
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if width == 4:
                cpp_lines.append(
                    f"    return static_cast<std::uint8_t>((self->words[{word_idx}u] {cmp_op} {hex32(cmp_val)}u) ? 1u : 0u);"
                )
            else:
                byte_shift = (off % 4) * 8
                byte_expr = (
                    f"(self->words[{word_idx}u] & 0xFFu)"
                    if byte_shift == 0
                    else f"((self->words[{word_idx}u] >> {byte_shift}u) & 0xFFu)"
                )
                cpp_lines.append(
                    f"    return static_cast<std::uint8_t>(({byte_expr} {cmp_op} {cmp_val}u) ? 1u : 0u);"
                )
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
            field_w = off // 4
            shift = (off % 4) * 8
            params = ", ".join([f"const {chain_struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint8_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if shift == 0:
                cpp_lines.append(
                    f"    return static_cast<std::uint8_t>(self->ptrs[{ptr_w}u]->words[{field_w}u] & 0xFFu);"
                )
            else:
                cpp_lines.append(
                    f"    return static_cast<std::uint8_t>((self->ptrs[{ptr_w}u]->words[{field_w}u] >> {shift}u) & 0xFFu);"
                )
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
        elif fam == "inc_dec_this_field_u32":
            word_idx = int(p["field_offset"]) // 4
            delta = int(p["delta"]) & 0xFFFFFFFF
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    self->words[{word_idx}u] += {hex32(delta)}u;")
            cpp_lines.extend(["}", ""])
        elif fam in ("init_this_fields_ret_this", "init_this_fields_void"):
            ret_t = f"{struct_name}*" if fam == "init_this_fields_ret_this" else "void"
            used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] == "arg"}
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) {ret_t} __cdecl {sym}({params}) {{")
            for i in range(p["arg_count"]):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            for s in p["stores"]:
                cpp_lines.append(_emit_store_stmt("self", s))
            if fam == "init_this_fields_ret_this":
                cpp_lines.append("    return self;")
            cpp_lines.extend(["}", ""])
        elif fam == "init_arg0_fields":
            used_a = {int(s["arg_index"]) for s in p["stores"] if s["kind"] == "arg"}
            extra_after_arg0 = [f"std::uint32_t arg{i}" for i in range(1, max(1, p["arg_count"]))]
            params = ", ".join([f"{struct_name}* arg0", *extra_after_arg0])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            for i in range(1, max(1, p["arg_count"])):
                if i not in used_a:
                    cpp_lines.append(f"    (void)arg{i};")
            for s in p["stores"]:
                cpp_lines.append(_emit_store_stmt("arg0", s))
            cpp_lines.extend(["}", ""])
        elif fam == "set_global_u32":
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
    has_this_offset = any(p["family"] == "return_this_offset" for p in plans)
    has_chain_u8_non_zx = any(
        p["family"] == "chain_this_ptr_field_u8" and not p.get("zero_extend", False) for p in plans
    )
    has_ret_this = any(p["family"] == "init_this_fields_ret_this" for p in plans)
    has_mut = mut_idx > 0
    has_globals = len(unique_globals) > 0
    has_scenario_arg = any(
        p["family"]
        in (
            "set_this_field_u32",
            "set_this_field_f32",
            "return_arg_u32",
            "return_arg0_add_imm",
            "set_global_u32",
            "set_global_u8",
        )
        or (p["family"] in ("init_this_fields_ret_this", "init_this_fields_void") and p["arg_count"] > 0)
        or (p["family"] == "init_arg0_fields" and p["arg_count"] > 1)
        for p in plans
    )
    record_len = len(extract)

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
    if has_mut:
        fix_lines.append(f"constexpr std::size_t kMutCount = {mut_idx}u;")
    if has_ret_this:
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
            "        g_state.obj_read.words[w] = base_seed + static_cast<std::uint32_t>(w) * step_seed;",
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

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        fidx = int(p["index"])
        acount = int(p["arg_count"])
        zero_args = ", ".join(["&g_state.obj_read"] + ["0u"] * acount)

        if fam in (
            "return_bool_const",
            "return_this_field_u8",
            "return_this_bitfield_u8",
            "cmp_this_field_bool",
            "return_this_field_u16",
        ):
            fix_lines.append(
                f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({zero_args}));"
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
            "return_this_field_diff_shr",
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
        elif fam in ("return_arg_u32", "return_arg0_add_imm"):
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(acount)]
            call_args = ", ".join(["&g_state.obj_read", *arg_exprs])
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
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "inc_dec_this_field_u32",
        ):
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]"] + ["0u"] * acount)
            word_idx = int(p["field_offset"]) // 4
            fix_lines.append(f"    {sym}({mut_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam == "init_this_fields_ret_this":
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(acount)]
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs])
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_mut({sym}({mut_args}), {p['mut_idx']}u);"
            )
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                fix_lines.append(
                    f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                )
        elif fam == "init_this_fields_void":
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(acount)]
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs])
            fix_lines.append(f"    {sym}({mut_args});")
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                fix_lines.append(
                    f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                )
        elif fam == "init_arg0_fields":
            arg_exprs = [f"scenario_arg(scenario, {fidx}u, {a}u)" for a in range(1, acount)]
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]", *arg_exprs])
            fix_lines.append(f"    {sym}({mut_args});")
            for w in sorted({int(s["offset"]) // 4 for s in p["stores"]}):
                fix_lines.append(
                    f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{w}u];"
                )
        elif fam == "set_global_u32":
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
