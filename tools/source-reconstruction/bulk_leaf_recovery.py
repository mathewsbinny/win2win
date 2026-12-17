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
    X86_REG_EAX,
    X86_REG_ECX,
    X86_REG_EDX,
    X86_REG_ESP,
    X86_REG_INVALID,
)
import pefile

CENSUS_SCHEMA = "win2win.leaf-function-census.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

# Strict execution order for emitted profiles:
#   1. u8-returning families (AL-only writers) run FIRST while Unicorn EAX bits 8..31 are 0.
#   2. u16-returning family (AX-only writers) runs SECOND while Unicorn EAX bits 16..31 are 0.
#   3. Full 32-bit EAX writers and void/mutating families run AFTER.
AUTO_EMITTABLE_FAMILIES: tuple[str, ...] = (
    "return_bool_const",
    "return_this_field_u8",
    "return_zero",
    "return_this_field_u16",
    "return_const_i32",
    "return_this_field_u32",
    "return_this_offset",
    "return_arg0_field_u32",
    "return_global_u32",
    "nop_ret",
    "set_this_field_u32",
    "set_this_field_const_u32",
    "set_this_field_const_u8",
    "inc_dec_this_field_u32",
)

MUTATING_FAMILIES: frozenset[str] = frozenset(
    {
        "set_this_field_u32",
        "set_this_field_const_u32",
        "set_this_field_const_u8",
        "inc_dec_this_field_u32",
    }
)

MAX_STACK_CLEANUP = 0x40
MAX_FIELD_OFFSET = 0x1000
THIS_BASE_VA = 0x30000000
MUT_BASE_VA = 0x30010000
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
    max_bytes: int = 64,
    max_insns: int = 16,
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

    # 1. nop_ret: `ret [N]`
    if len(insns) == 1:
        return {
            "family": "nop_ret",
            "stack_cleanup": ret_imm,
        }

    # 2-instruction leaf forms
    if len(insns) == 2:
        i0 = insns[0]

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

            # 9. return_global_u32: `mov eax, dword ptr [abs_va] ; ret [N]`
            if i0.mnemonic == "mov" and _is_reg(op0, X86_REG_EAX) is not None:
                abs_va = _is_abs_mem(op1, 4)
                if (
                    abs_va is not None
                    and (abs_va % 4) == 0
                    and not (EMU_RESERVED_LO <= abs_va < EMU_RESERVED_HI)
                    and (not data_ranges or _in_ranges(abs_va, data_ranges))
                ):
                    return {
                        "family": "return_global_u32",
                        "global_va": hex32(abs_va),
                        "stack_cleanup": ret_imm,
                    }

            # 10. set_this_field_const_u32: `mov dword ptr [ecx + disp], imm32 ; ret [N]`
            if i0.mnemonic == "mov":
                disp32 = _is_base_disp_mem(op0, X86_REG_ECX, 4)
                imm = _is_imm(op1)
                if (
                    disp32 is not None
                    and imm is not None
                    and 0 <= disp32 <= MAX_FIELD_OFFSET
                    and (disp32 % 4) == 0
                ):
                    return {
                        "family": "set_this_field_const_u32",
                        "field_offset": disp32,
                        "value": imm & 0xFFFFFFFF,
                        "stack_cleanup": ret_imm,
                    }

                # 11. set_this_field_const_u8: `mov byte ptr [ecx + disp], imm8 ; ret [N]`
                disp8 = _is_base_disp_mem(op0, X86_REG_ECX, 1)
                if disp8 is not None and imm is not None and 0 <= disp8 <= MAX_FIELD_OFFSET:
                    return {
                        "family": "set_this_field_const_u8",
                        "field_offset": disp8,
                        "value": imm & 0xFF,
                        "stack_cleanup": ret_imm,
                    }

            # 12. inc_dec_this_field_u32: `add/sub dword ptr [ecx + disp], imm ; ret [N]`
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

    # 3-instruction leaf forms
    if len(insns) == 3:
        i0, i1 = insns[0], insns[1]
        if (
            i0.mnemonic == "mov"
            and i1.mnemonic == "mov"
            and len(i0.operands) == 2
            and len(i1.operands) == 2
        ):
            reg = _is_reg(i0.operands[0])
            esp_disp = _is_base_disp_mem(i0.operands[1], X86_REG_ESP, 4)

            # 13. set_this_field_u32: `mov reg, [esp + 4] ; mov [ecx + disp], reg ; ret 4`
            if ret_imm == 4 and reg in (X86_REG_EAX, X86_REG_EDX) and esp_disp == 4:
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

            # 14. return_arg0_field_u32: `mov reg, [esp + 4] ; mov eax, [reg + disp] ; ret [N]`
            if reg in (X86_REG_EAX, X86_REG_ECX, X86_REG_EDX) and esp_disp == 4:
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
                            "stack_cleanup": ret_imm,
                        }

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


def emit_declarative_profile(
    census: dict[str, Any],
    *,
    out_dir: Path,
    profile_name: str,
    offset: int = 0,
    limit: int | None = None,
) -> dict[str, Any]:
    """Auto-emit a declarative `win2win.reconstruction-profile.v1` profile for leaf functions."""
    if offset < 0:
        raise ValueError(f"--offset must be non-negative, got {offset}")
    if limit is not None and limit <= 0:
        raise ValueError(f"--limit must be positive, got {limit}")

    matched = [f for f in census.get("functions", ()) if f.get("auto_emittable")]
    matched = matched[offset:] if limit is None else matched[offset : offset + limit]
    if not matched:
        raise ValueError("no auto-emittable leaf functions found to emit for the requested slice")

    # Deterministic call order: u8-returning -> u16-returning -> 32-bit/mutating/nop.
    family_rank = {fam: i for i, fam in enumerate(AUTO_EMITTABLE_FAMILIES)}
    ordered = sorted(
        matched,
        key=lambda f: (family_rank.get(f["family"], 99), parse_int(f["va"])),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    struct_name = f"{_pascal_case(profile_name)}Object"

    # Compute required object buffer size in 32-bit words (minimum 16 words = 64 bytes).
    max_needed_bytes = 64
    for f in ordered:
        fam = f["family"]
        if fam in (
            "return_this_field_u32",
            "return_arg0_field_u32",
            "set_this_field_u32",
            "set_this_field_const_u32",
            "inc_dec_this_field_u32",
        ):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 4)
        elif fam == "return_this_field_u16":
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 2)
        elif fam in ("return_this_field_u8", "set_this_field_const_u8"):
            max_needed_bytes = max(max_needed_bytes, int(f["field_offset"]) + 1)
        elif fam == "return_this_offset":
            max_needed_bytes = max(max_needed_bytes, int(f["this_offset"]) + 4)
    obj_words = (max_needed_bytes + 3) // 4
    obj_bytes = obj_words * 4
    mut_stride = max(0x1000, (obj_bytes + 0xFFF) & ~0xFFF)

    used_syms: set[str] = set()
    plans: list[dict[str, Any]] = []
    mut_idx = 0
    global_va_to_idx: dict[int, int] = {}
    unique_globals: list[tuple[str, int]] = []

    for idx, f in enumerate(ordered):
        sym = _symbol_name_for_function(f, used_syms)
        fam = f["family"]
        stack_cleanup = int(f.get("stack_cleanup", 0))
        plan: dict[str, Any] = {
            **f,
            "index": idx,
            "sym_name": sym,
            "region_name": sym,
            "arg_count": stack_cleanup // 4,
        }
        if fam in MUTATING_FAMILIES:
            plan["mut_idx"] = mut_idx
            plan["buf_name"] = f"obj_mut_{mut_idx}"
            plan["buf_va"] = MUT_BASE_VA + mut_idx * mut_stride
            mut_idx += 1
        elif fam == "return_global_u32":
            gva = parse_int(f["global_va"])
            if gva not in global_va_to_idx:
                gidx = len(unique_globals)
                global_va_to_idx[gva] = gidx
                unique_globals.append((f"global_{gva:08x}", gva))
            plan["global_idx"] = global_va_to_idx[gva]
            plan["global_name"] = unique_globals[plan["global_idx"]][0]
        plans.append(plan)

    # 3 deterministic scenarios with distinct read-buffer words, global values, and setter args.
    scenario_seeds = (
        (0x11223344, 0x01020305),
        (0x55667788, 0x070B0D11),
        (0x99AABBCC, 0x13171D1F),
    )

    buffers: dict[str, dict[str, Any]] = {
        "obj_read": {
            "va": hex32(THIS_BASE_VA),
            "size": obj_bytes,
            "fill": 0,
        }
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
    scenario_set_vals: list[list[int]] = []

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

        sc_globals: dict[str, str] = {}
        for gidx, (gname, _gva) in enumerate(unique_globals):
            gval = (base_seed ^ 0x5A5A5A5A) + gidx * step_seed
            sc_globals[gname] = hex32(gval)

        calls: list[dict[str, Any]] = []
        set_vals_this_sc: list[int] = []
        for p in plans:
            fam = p["family"]
            cleanup = 4 + int(p["stack_cleanup"])
            if fam == "set_this_field_u32":
                val = (0xCAFE0000 + sc_idx * 0x1000 + p["index"] * 17 + 3) & 0xFFFFFFFF
                set_vals_this_sc.append(val)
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
                        "args": [0] * p["arg_count"],
                        "expected_cleanup": cleanup,
                    }
                )
            elif fam == "return_arg0_field_u32":
                extra = max(0, p["arg_count"] - 1)
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [hex32(THIS_BASE_VA)] + [0] * extra,
                        "expected_cleanup": cleanup,
                    }
                )
            else:
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(THIS_BASE_VA),
                        "args": [0] * p["arg_count"],
                        "expected_cleanup": cleanup,
                    }
                )

        scenario_set_vals.append(set_vals_this_sc)
        sc_obj: dict[str, Any] = {
            "name": f"scenario_{sc_idx}",
            "memory_writes": mem_writes,
            "calls": calls,
        }
        if sc_globals:
            sc_obj["globals"] = sc_globals
        scenarios_json.append(sc_obj)

    extract: list[dict[str, Any]] = []
    for p in plans:
        fam = p["family"]
        if fam in (
            "return_bool_const",
            "return_this_field_u8",
            "return_zero",
            "return_this_field_u16",
            "return_const_i32",
            "return_this_field_u32",
            "return_this_offset",
            "return_arg0_field_u32",
            "return_global_u32",
        ):
            extract.append({"kind": "call_return", "index": p["index"]})
        elif fam in (
            "set_this_field_u32",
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
    if not extract:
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
        'extern "C" {',
        "",
    ]

    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        extra_args = [f"std::uint32_t arg{i}" for i in range(p["arg_count"])]
        if fam in ("return_bool_const", "return_this_field_u8"):
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "return_this_field_u16":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint16_t __cdecl {sym}({params});")
        elif fam in ("return_zero", "return_const_i32", "return_this_field_u32"):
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
        elif fam == "nop_ret":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "set_this_field_u32":
            hpp_lines.append(f"void __cdecl {sym}({struct_name}* self, std::uint32_t value);")
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "inc_dec_this_field_u32",
        ):
            params = ", ".join([f"{struct_name}* self", *extra_args])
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
        elif fam == "return_global_u32":
            params = ", ".join(["const std::uint32_t* global_slot", *extra_args])
            cpp_lines.append(f"__declspec(noinline) std::uint32_t __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append("    return *global_slot;")
            cpp_lines.extend(["}", ""])
        elif fam == "nop_ret":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.append("    (void)self;")
            cpp_lines.extend(void_extras)
            cpp_lines.extend(["}", ""])
        elif fam == "set_this_field_u32":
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

    cpp_lines.extend(['} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # --- Emit CRT-less Win32 fixture_entry.cpp ---
    has_this_offset = any(p["family"] == "return_this_offset" for p in plans)
    has_mut = mut_idx > 0
    has_globals = len(unique_globals) > 0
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
    if has_this_offset:
        fix_lines.append(f"constexpr std::uint32_t kThisBaseVa = {hex32(THIS_BASE_VA)}u;")
    if has_mut:
        fix_lines.append(f"constexpr std::size_t kMutCount = {mut_idx}u;")
    if has_globals:
        fix_lines.append(f"constexpr std::size_t kGlobalCount = {len(unique_globals)}u;")

    fix_lines.extend(
        [
            "",
            "struct ScenarioState {",
            f"    {struct_name} obj_read;",
        ]
    )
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

    set_counter = 0
    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        zero_args = ", ".join(["&g_state.obj_read"] + ["0u"] * p["arg_count"])
        if fam in ("return_bool_const", "return_this_field_u8", "return_this_field_u16"):
            fix_lines.append(
                f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({zero_args}));"
            )
        elif fam in ("return_zero", "return_const_i32", "return_this_field_u32"):
            fix_lines.append(f"    g_record[out_idx++] = {sym}({zero_args});")
        elif fam == "return_this_offset":
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_this({sym}({zero_args}), &g_state.obj_read);"
            )
        elif fam == "return_arg0_field_u32":
            extra = max(0, p["arg_count"] - 1)
            arg0_call = ", ".join(["&g_state.obj_read"] + ["0u"] * extra)
            fix_lines.append(f"    g_record[out_idx++] = {sym}({arg0_call});")
        elif fam == "return_global_u32":
            gcall = ", ".join([f"&g_state.globals[{p['global_idx']}u]"] + ["0u"] * p["arg_count"])
            fix_lines.append(f"    g_record[out_idx++] = {sym}({gcall});")
        elif fam == "nop_ret":
            fix_lines.append(f"    {sym}({zero_args});")
        elif fam == "set_this_field_u32":
            sc0_val = scenario_set_vals[0][set_counter]
            sc1_val = scenario_set_vals[1][set_counter]
            sc2_val = scenario_set_vals[2][set_counter]
            set_counter += 1
            val_expr = (
                f"(scenario == 0 ? {hex32(sc0_val)}u "
                f": (scenario == 1 ? {hex32(sc1_val)}u : {hex32(sc2_val)}u))"
            )
            word_idx = int(p["field_offset"]) // 4
            fix_lines.append(
                f"    {sym}(&g_state.obj_mut[{p['mut_idx']}u], {val_expr});"
            )
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )
        elif fam in (
            "set_this_field_const_u32",
            "set_this_field_const_u8",
            "inc_dec_this_field_u32",
        ):
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]"] + ["0u"] * p["arg_count"])
            word_idx = int(p["field_offset"]) // 4
            fix_lines.append(f"    {sym}({mut_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[{word_idx}u];"
            )

    if not any(p["family"] != "nop_ret" for p in plans):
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
    args = parser.parse_args(argv)

    exclude_ranges = [parse_range(spec) for spec in args.exclude_range]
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
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']} "
            f"(offset={summary['offset']}, count={summary['function_count']}): "
            f"{summary['family_counts']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
