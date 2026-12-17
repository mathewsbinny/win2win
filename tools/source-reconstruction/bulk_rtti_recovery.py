"""Bulk non-initializer MSVC RTTI virtual method classifier and declarative profile emitter.

Extracts all MSVC x86 RTTI vtables and unique virtual methods from a Win32
PE32/i386 executable (reusing `plan_from_cfg.extract_pe_index()`), disassembles
each unique method with Capstone (`CS_ARCH_X86`, `CS_MODE_32`), classifies clean
self-contained leaf virtual method shapes into exact machine-verified families,
writes a `win2win.rtti-method-census.v1` JSON report, and optionally auto-emits
a ready-to-verify `win2win.reconstruction-profile.v1` declarative profile
(`<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, `profile.json`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AL,
    X86_REG_EAX,
    X86_REG_ECX,
    X86_REG_EDX,
    X86_REG_ESP,
    X86_REG_INVALID,
)
import pefile

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import plan_from_cfg  # noqa: E402

CENSUS_SCHEMA = "win2win.rtti-method-census.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

AUTO_EMITTABLE_FAMILIES: tuple[str, ...] = (
    "return_bool_const",
    "return_this_field_u8",
    "return_zero",
    "return_const_i32",
    "return_this_field_u32",
    "return_this_offset",
    "nop_ret",
    "set_this_field_u32",
    "vtable_reset_dtor",
)

# Read-only u8-returning families run first while Unicorn's EAX upper 24 bits are 0.
U8_RETURN_FAMILIES: frozenset[str] = frozenset(
    {"return_bool_const", "return_this_field_u8"}
)

MAX_STACK_CLEANUP = 0x40
MAX_FIELD_OFFSET = 0x1000
THIS_BASE_VA = 0x30000000
MUT_BASE_VA = 0x30010000
MUT_STRIDE = 0x1000


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}"


def _pascal_case(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    if not parts:
        return "RttiBulk"
    out = "".join(p[0].upper() + p[1:] for p in parts)
    if out[0].isdigit():
        out = f"Rtti{out}"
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
    if op.mem.base != base_reg or op.mem.index != X86_REG_INVALID:
        return None
    if size is not None and op.size != size:
        return None
    return int(op.mem.disp)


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


def _disasm_method(
    pe: pefile.PE,
    md: Cs,
    va: int,
    max_bytes: int = 64,
    max_insns: int = 16,
) -> tuple[list[Any], int, bytes]:
    base = int(pe.OPTIONAL_HEADER.ImageBase)
    rva = va - base
    if rva < 0:
        return [], va, b""
    try:
        raw = pe.get_data(rva, max_bytes)
    except Exception:
        return [], va, b""
    if not raw:
        return [], va, b""

    insns: list[Any] = []
    for ins in md.disasm(raw, va):
        insns.append(ins)
        if ins.mnemonic in ("ret", "retn"):
            break
        if len(insns) >= max_insns:
            break

    if not insns:
        return [], va, b""
    end_va = insns[-1].address + insns[-1].size
    return insns, end_va, raw[: end_va - va]


def classify_rtti_method(insns: list[Any]) -> dict[str, Any]:
    """Classify a disassembled RTTI virtual method into a clean leaf family or 'other'."""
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
        if len(i0.operands) == 2:
            op0, op1 = i0.operands

            # 2. return_zero: `xor eax, eax ; ret [N]`
            if (
                i0.mnemonic == "xor"
                and _is_reg(op0, X86_REG_EAX) is not None
                and _is_reg(op1, X86_REG_EAX) is not None
            ):
                return {
                    "family": "return_zero",
                    "stack_cleanup": ret_imm,
                }

            # 3. return_bool_const: `xor al, al ; ret [N]` or `mov al, imm8 ; ret [N]`
            if (
                i0.mnemonic == "xor"
                and _is_reg(op0, X86_REG_AL) is not None
                and _is_reg(op1, X86_REG_AL) is not None
            ):
                return {
                    "family": "return_bool_const",
                    "value": 0,
                    "stack_cleanup": ret_imm,
                }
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

            # 7. return_this_offset: `mov eax, ecx ; ret [N]` or `lea eax, [ecx + disp] ; ret [N]`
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

            # 8. vtable_reset_dtor: `mov dword ptr [ecx], imm32 ; ret [N]`
            if i0.mnemonic == "mov":
                disp = _is_base_disp_mem(op0, X86_REG_ECX, 4)
                imm = _is_imm(op1)
                if disp == 0 and imm is not None:
                    return {
                        "family": "vtable_reset_dtor",
                        "vtable_va": hex32(imm),
                        "stack_cleanup": ret_imm,
                    }

    # 9. set_this_field_u32: `mov reg, [esp + 4] ; mov [ecx + disp], reg ; ret 4`
    if len(insns) == 3 and ret_imm == 4:
        i0, i1 = insns[0], insns[1]
        if i0.mnemonic == "mov" and i1.mnemonic == "mov" and len(i0.operands) == 2 and len(i1.operands) == 2:
            reg = _is_reg(i0.operands[0])
            esp_disp = _is_base_disp_mem(i0.operands[1], X86_REG_ESP, 4)
            field_disp = _is_base_disp_mem(i1.operands[0], X86_REG_ECX, 4)
            if (
                reg in (X86_REG_EAX, X86_REG_EDX)
                and esp_disp == 4
                and field_disp is not None
                and 0 <= field_disp <= MAX_FIELD_OFFSET
                and (field_disp % 4) == 0
                and _is_reg(i1.operands[1], reg) is not None
            ):
                return {
                    "family": "set_this_field_u32",
                    "field_offset": field_disp,
                    "stack_cleanup": 4,
                }

    return {
        "family": "other",
        "mnemonic_signature": " ; ".join(ins.mnemonic for ins in insns[:8]),
    }


def scan_rtti_methods(pe_path: Path) -> dict[str, Any]:
    """Extract and classify all unique MSVC RTTI vtable methods from a Win32 PE32 binary."""
    idx = plan_from_cfg.extract_pe_index(pe_path)
    vtables = idx.get("rtti_vtables", [])
    image_sha = idx["image_sha256"]

    all_classes: set[str] = set()
    method_owners: dict[int, list[dict[str, Any]]] = {}
    for vt in vtables:
        cls = vt["class_name"]
        ns = vt.get("namespace", "")
        vt_va = int(vt["vtable_va"])
        all_classes.add(cls)
        for m in vt.get("methods", ()):
            m_va = int(m["preferred_va"])
            slot = int(m["slot"])
            rec = {
                "class_name": cls,
                "namespace": ns,
                "vtable_va": vt_va,
                "slot": slot,
                "slot_va": vt_va + slot * 4,
            }
            owners = method_owners.setdefault(m_va, [])
            if rec not in owners:
                owners.append(rec)

    pe_bytes = pe_path.read_bytes()
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    methods_out: list[dict[str, Any]] = []
    family_counts: Counter[str] = Counter()
    other_sigs: Counter[str] = Counter()
    auto_classes: set[str] = set()

    try:
        for va in sorted(method_owners):
            owners = sorted(
                method_owners[va],
                key=lambda o: (o["class_name"], o["vtable_va"], o["slot"]),
            )
            primary = owners[0]
            insns, end_va, raw = _disasm_method(pe, md, va)
            cls_info = classify_rtti_method(insns)
            fam = cls_info["family"]
            family_counts[fam] += 1
            if fam == "other":
                other_sigs[cls_info.get("mnemonic_signature", "")] += 1
            else:
                for owner in owners:
                    auto_classes.add(owner["class_name"])

            entry: dict[str, Any] = {
                "va": hex32(va),
                "end_va": hex32(end_va),
                "size": len(raw),
                "sha256": sha256_hex(raw),
                "family": fam,
                "auto_emittable": fam in AUTO_EMITTABLE_FAMILIES,
                "primary_class": primary["class_name"],
                "primary_vtable_va": hex32(primary["vtable_va"]),
                "primary_slot": primary["slot"],
                "primary_slot_va": hex32(primary["slot_va"]),
                "owner_classes": sorted({o["class_name"] for o in owners}),
                "disasm": " ; ".join(f"{ins.mnemonic} {ins.op_str}".strip() for ins in insns[:6]),
            }
            for k, v in cls_info.items():
                if k != "family":
                    entry[k] = v
            methods_out.append(entry)
    finally:
        pe.close()

    unique_count = len(methods_out)
    classified_count = sum(cnt for fam, cnt in family_counts.items() if fam != "other")
    pct = round((100.0 * classified_count / unique_count), 2) if unique_count else 0.0

    ordered_counts: dict[str, int] = {}
    for fam in sorted(family_counts, key=lambda f: (-family_counts[f], f)):
        ordered_counts[fam] = family_counts[fam]

    return {
        "schema": CENSUS_SCHEMA,
        "image": pe_path.name,
        "image_sha256": image_sha,
        "total_classes": len(all_classes),
        "total_vtables": len(vtables),
        "unique_methods": unique_count,
        "classified_methods": classified_count,
        "auto_emittable_methods": classified_count,
        "classified_percent": pct,
        "auto_emittable_classes": len(auto_classes),
        "family_counts": ordered_counts,
        "other_signatures": dict(other_sigs.most_common(25)),
        "methods": methods_out,
    }


def _symbol_name_for_method(method: dict[str, Any], used: set[str]) -> str:
    cls_clean = plan_from_cfg.sanitize_identifier(method["primary_class"], "RttiClass")
    if len(cls_clean) > 40:
        cls_clean = cls_clean[:40].rstrip("_")
    va_hex = method["va"][2:]
    base = f"rtti_{cls_clean}_v{method['primary_slot']}_{va_hex}"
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
    limit: int | None = None,
) -> dict[str, Any]:
    """Auto-emit a declarative `win2win.reconstruction-profile.v1` profile for RTTI methods."""
    if limit is not None and limit <= 0:
        raise ValueError(f"--limit must be positive, got {limit}")

    matched = [m for m in census.get("methods", ()) if m.get("auto_emittable")]
    if limit is not None:
        matched = matched[:limit]
    if not matched:
        raise ValueError("no auto-emittable RTTI methods found to emit")

    # Deterministic call order: u8-returning methods FIRST so Unicorn EAX upper 24 bits stay 0.
    family_rank = {fam: i for i, fam in enumerate(AUTO_EMITTABLE_FAMILIES)}
    ordered = sorted(
        matched,
        key=lambda m: (family_rank.get(m["family"], 99), parse_int(m["va"])),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    struct_name = f"{_pascal_case(profile_name)}Object"

    # Compute required object buffer size in 32-bit words (minimum 16 words = 64 bytes).
    max_needed_bytes = 64
    for m in ordered:
        fam = m["family"]
        if fam in ("return_this_field_u32", "set_this_field_u32"):
            max_needed_bytes = max(max_needed_bytes, int(m["field_offset"]) + 4)
        elif fam == "return_this_field_u8":
            max_needed_bytes = max(max_needed_bytes, int(m["field_offset"]) + 1)
        elif fam == "return_this_offset":
            max_needed_bytes = max(max_needed_bytes, int(m["this_offset"]) + 4)
    obj_words = (max_needed_bytes + 3) // 4
    obj_bytes = obj_words * 4

    used_syms: set[str] = set()
    plans: list[dict[str, Any]] = []
    mut_idx = 0
    for idx, m in enumerate(ordered):
        sym = _symbol_name_for_method(m, used_syms)
        fam = m["family"]
        plan: dict[str, Any] = {
            **m,
            "index": idx,
            "sym_name": sym,
            "region_name": sym,
            "arg_count": int(m.get("stack_cleanup", 0)) // 4,
        }
        if fam in ("set_this_field_u32", "vtable_reset_dtor"):
            plan["mut_idx"] = mut_idx
            plan["buf_name"] = f"obj_mut_{mut_idx}"
            plan["buf_va"] = MUT_BASE_VA + mut_idx * MUT_STRIDE
            mut_idx += 1
        plans.append(plan)

    # 3 deterministic scenarios with distinct read-buffer words and setter arguments.
    scenario_seeds = (
        (0x11223344, 0x01020305),
        (0x55667788, 0x070B0D11),
        (0x99AABBCC, 0x13171D1F),
    )

    # Build buffers, regions, ordered_slots, linked_checks, scenarios, extract.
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

    ordered_slots: list[dict[str, Any]] = []
    regions: dict[str, dict[str, Any]] = {}
    linked_checks: list[dict[str, str]] = []
    for p in plans:
        ordered_slots.append(
            {
                "slot_va": p["primary_slot_va"],
                "target_va": p["va"],
                "description": (
                    f"{p['primary_class']} vtable slot {p['primary_slot']} "
                    f"({p['family']})"
                ),
            }
        )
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

    # Build scenarios and extract spec.
    scenarios_json: list[dict[str, Any]] = []
    scenario_read_words: list[list[int]] = []
    scenario_set_vals: list[list[int]] = []

    for sc_idx, (base_seed, step_seed) in enumerate(scenario_seeds):
        read_words = [
            (base_seed + w * step_seed) & 0xFFFFFFFF for w in range(obj_words)
        ]
        scenario_read_words.append(read_words)

        mem_writes: list[dict[str, Any]] = []
        for w, val in enumerate(read_words):
            mem_writes.append(
                {
                    "va": hex32(THIS_BASE_VA + w * 4),
                    "width": 4,
                    "value": hex32(val),
                }
            )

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
            elif fam == "vtable_reset_dtor":
                calls.append(
                    {
                        "entry": p["va"],
                        "ecx": hex32(p["buf_va"]),
                        "args": [0] * p["arg_count"],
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
        scenarios_json.append(
            {
                "name": f"scenario_{sc_idx}",
                "memory_writes": mem_writes,
                "calls": calls,
            }
        )

    extract: list[dict[str, Any]] = []
    for p in plans:
        fam = p["family"]
        if fam in (
            "return_bool_const",
            "return_this_field_u8",
            "return_zero",
            "return_const_i32",
            "return_this_field_u32",
            "return_this_offset",
        ):
            extract.append({"kind": "call_return", "index": p["index"]})
        elif fam == "set_this_field_u32":
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": int(p["field_offset"]),
                    "count": 1,
                }
            )
        elif fam == "vtable_reset_dtor":
            extract.append(
                {
                    "kind": "buffer_u32",
                    "name": p["buf_name"],
                    "offset": 0,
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
        "ordered_slots": ordered_slots,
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
        if fam == "return_bool_const":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam == "return_this_field_u8":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint8_t __cdecl {sym}({params});")
        elif fam in ("return_zero", "return_const_i32", "return_this_field_u32"):
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"std::uint32_t __cdecl {sym}({params});")
        elif fam == "return_this_offset":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"const std::uint8_t* __cdecl {sym}({params});")
        elif fam == "nop_ret":
            params = ", ".join([f"const {struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")
        elif fam == "set_this_field_u32":
            hpp_lines.append(f"void __cdecl {sym}({struct_name}* self, std::uint32_t value);")
        elif fam == "vtable_reset_dtor":
            params = ", ".join([f"{struct_name}* self", *extra_args])
            hpp_lines.append(f"void __cdecl {sym}({params});")

    hpp_lines.extend(['', '} // extern "C"', "", "} // namespace win2win::recovered", ""])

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
        cpp_lines.append(
            f"// {p['va']} ({p['primary_class']} vtable slot {p['primary_slot']}): {p['disasm']}"
        )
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
            cpp_lines.append(f"__declspec(noinline) const std::uint8_t* __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            if off == 0:
                cpp_lines.append("    return reinterpret_cast<const std::uint8_t*>(self);")
            else:
                cpp_lines.append(f"    return reinterpret_cast<const std::uint8_t*>(self) + {off}u;")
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
        elif fam == "vtable_reset_dtor":
            params = ", ".join([f"{struct_name}* self", *extra_args])
            cpp_lines.append(f"__declspec(noinline) void __cdecl {sym}({params}) {{")
            cpp_lines.extend(void_extras)
            cpp_lines.append(f"    self->words[0u] = {p['vtable_va']}u;")
            cpp_lines.extend(["}", ""])

    cpp_lines.extend(['} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # --- Emit CRT-less Win32 fixture_entry.cpp ---
    has_this_offset = any(p["family"] == "return_this_offset" for p in plans)
    has_mut = mut_idx > 0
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

    fix_lines.extend(
        [
            "",
            "struct ScenarioState {",
            f"    {struct_name} obj_read;",
        ]
    )
    if has_mut:
        fix_lines.append(f"    {struct_name} obj_mut[kMutCount];")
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

    # Populate obj_read words using the exact same formula per scenario.
    fix_lines.append("    std::uint32_t base_seed = 0u;")
    fix_lines.append("    std::uint32_t step_seed = 0u;")
    for sc_idx, (base_seed, step_seed) in enumerate(scenario_seeds):
        branch = (
            "if (scenario == 0) {"
            if sc_idx == 0
            else (f"}} else if (scenario == {sc_idx}) {{" if sc_idx < len(scenario_seeds) - 1 else "} else {")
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
            "",
            "    std::size_t out_idx = 0u;",
        ]
    )

    set_counter = 0
    for p in plans:
        fam = p["family"]
        sym = p["sym_name"]
        zero_args = ", ".join(["&g_state.obj_read"] + ["0u"] * p["arg_count"])
        if fam in ("return_bool_const", "return_this_field_u8"):
            fix_lines.append(
                f"    g_record[out_idx++] = static_cast<std::uint32_t>({sym}({zero_args}));"
            )
        elif fam in ("return_zero", "return_const_i32", "return_this_field_u32"):
            fix_lines.append(f"    g_record[out_idx++] = {sym}({zero_args});")
        elif fam == "return_this_offset":
            fix_lines.append(
                f"    g_record[out_idx++] = to_virtual_this({sym}({zero_args}), &g_state.obj_read);"
            )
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
        elif fam == "vtable_reset_dtor":
            mut_args = ", ".join([f"&g_state.obj_mut[{p['mut_idx']}u]"] + ["0u"] * p["arg_count"])
            fix_lines.append(f"    {sym}({mut_args});")
            fix_lines.append(
                f"    g_record[out_idx++] = g_state.obj_mut[{p['mut_idx']}u].words[0u];"
            )

    if not any(
        p["family"] != "nop_ret" for p in plans
    ):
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

    emitted_classes = {
        cls for p in plans for cls in p.get("owner_classes", (p["primary_class"],))
    }
    return {
        "out_dir": str(out_dir),
        "profile_name": profile_name,
        "method_count": len(plans),
        "class_count": len(emitted_classes),
        "region_count": len(regions),
        "family_counts": dict(Counter(p["family"] for p in plans)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", required=True, type=Path, help="Path to target Win32 PE32 executable")
    parser.add_argument("--census", type=Path, help="Output path for win2win.rtti-method-census.v1 JSON")
    parser.add_argument("--emit-profile", type=Path, help="Directory to emit declarative profile + C++ sources")
    parser.add_argument(
        "--name",
        "--profile-name",
        dest="name",
        type=str,
        default=None,
        help="Profile name (default: --emit-profile directory name)",
    )
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of auto-emittable methods to emit")
    args = parser.parse_args(argv)

    census = scan_rtti_methods(args.pe)

    if args.census is not None:
        args.census.parent.mkdir(parents=True, exist_ok=True)
        args.census.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")

    print(
        f"RTTI Census ({census['image']}): "
        f"{census['total_classes']} classes, {census['total_vtables']} vtables, "
        f"{census['unique_methods']} unique methods "
        f"({census['classified_methods']} classified / {census['classified_percent']}%, "
        f"{census['auto_emittable_classes']} classes covered)"
    )
    for fam, cnt in census["family_counts"].items():
        print(f"  {fam:24s} {cnt:5d}")

    if args.emit_profile is not None:
        profile_name = args.name or args.emit_profile.name
        summary = emit_declarative_profile(
            census,
            out_dir=args.emit_profile,
            profile_name=profile_name,
            limit=args.limit,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']}: "
            f"{summary['method_count']} methods across {summary['class_count']} classes "
            f"({summary['family_counts']})"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
