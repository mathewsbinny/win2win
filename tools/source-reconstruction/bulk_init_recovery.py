"""Pattern-driven bulk C++ initializer classifier and declarative profile auto-emitter.

Scans a Win32 PE32/i386 static C++ initializer table (e.g. BFBC2's `_initterm`
range `0x01405c0c`..`0x01408a50`), disassembles every non-null initializer slot
with Capstone, classifies each slot into exact machine-verified pattern
families, writes a `win2win.initializer-census.v1` JSON census, and optionally
auto-emits a ready-to-verify `win2win.reconstruction-profile.v1` declarative
profile (`<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, `profile.json`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_EAX, X86_REG_ECX, X86_REG_ESP, X86_REG_INVALID
import pefile

CENSUS_SCHEMA = "win2win.initializer-census.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

DEFAULT_TABLE_START = 0x01405C0C
DEFAULT_TABLE_END = 0x01408A50

AUTO_EMITTABLE_FAMILIES = (
    "flag_zero",
    "dword_zero",
    "pod_copy_dword",
    "tls_alloc_atexit",
    "atexit_only",
)

GPR32_NAMES = {"eax", "ecx", "edx", "ebx", "esi", "edi"}


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hex32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}"


def resolve_iat_map(pe: pefile.PE) -> dict[int, str]:
    """Return {iat_va: 'DLL!Symbol'} for all named imports in the PE."""
    iat: dict[int, str] = {}
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return iat
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("ascii", errors="replace")
        for imp in entry.imports:
            if imp.name:
                sym = imp.name.decode("ascii", errors="replace")
                iat[imp.address] = f"{dll}!{sym}"
    return iat


def _is_abs_mem(op: Any, size: int | None = None) -> int | None:
    """If operand is an absolute memory reference `[disp]` with optional size, return disp."""
    if op.type != X86_OP_MEM:
        return None
    if op.mem.base != X86_REG_INVALID or op.mem.index != X86_REG_INVALID:
        return None
    if size is not None and op.size != size:
        return None
    return op.mem.disp & 0xFFFFFFFF


def _is_imm(op: Any) -> int | None:
    if op.type != X86_OP_IMM:
        return None
    return op.imm & 0xFFFFFFFF


def _is_reg(op: Any, reg_id: int | None = None) -> int | None:
    if op.type != X86_OP_REG:
        return None
    if reg_id is not None and op.reg != reg_id:
        return None
    return op.reg


def _is_ret(ins: Any) -> bool:
    return ins.mnemonic in ("ret", "retn") and len(ins.operands) == 0


def _is_stack_pop4(ins: Any) -> bool:
    """Match `pop reg32` or `add esp, 4` used to clean 1 cdecl argument."""
    if ins.mnemonic == "pop" and len(ins.operands) == 1 and ins.operands[0].type == X86_OP_REG:
        return True
    if (
        ins.mnemonic == "add"
        and len(ins.operands) == 2
        and _is_reg(ins.operands[0], X86_REG_ESP) is not None
        and _is_imm(ins.operands[1]) == 4
    ):
        return True
    return False


def _disasm_function(
    pe: pefile.PE,
    md: Cs,
    va: int,
    max_bytes: int = 256,
    max_insns: int = 64,
) -> tuple[list[Any], int, bytes]:
    """Disassemble a linear/small initializer function from `va` through its first `ret` or tail `jmp`."""
    base = pe.OPTIONAL_HEADER.ImageBase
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
        if ins.mnemonic == "jmp" and len(insns) <= 4:
            break
        if len(insns) >= max_insns:
            break

    if not insns:
        return [], va, b""
    end_va = insns[-1].address + insns[-1].size
    func_bytes = raw[: end_va - va]
    return insns, end_va, func_bytes


def _mnemonic_signature(insns: list[Any]) -> str:
    return " ; ".join(ins.mnemonic for ins in insns)


def _iat_symbol_matches(iat_map: dict[int, str], iat_va: int, expected_func: str) -> bool:
    sym = iat_map.get(iat_va)
    if sym is None:
        return False
    return sym.lower().endswith(f"!{expected_func.lower()}")


def _inspect_tls_cleanup(
    pe: pefile.PE,
    md: Cs,
    iat_map: dict[int, str],
    cleanup_va: int,
    slot_va: int,
    flag_va: int | None,
) -> dict[str, Any] | None:
    """Verify a TlsFree cleanup function matches the expected machine pattern."""
    insns, end_va, raw = _disasm_function(pe, md, cleanup_va, max_bytes=64, max_insns=16)
    if not insns or not _is_ret(insns[-1]):
        return None

    idx = 0
    if flag_va is not None:
        # Expect: cmp byte ptr [flag_va], 0 ; jne <ret_addr>
        if len(insns) != 6:
            return None
        if insns[0].mnemonic != "cmp" or len(insns[0].operands) != 2:
            return None
        if _is_abs_mem(insns[0].operands[0], 1) != flag_va or _is_imm(insns[0].operands[1]) != 0:
            return None
        if insns[1].mnemonic != "jne" or len(insns[1].operands) != 1:
            return None
        if _is_imm(insns[1].operands[0]) != insns[-1].address:
            return None
        idx = 2
    else:
        if len(insns) != 4:
            return None

    # Expect: mov reg, dword ptr [slot_va] ; push reg ; call dword ptr [tls_free_iat] ; ret
    mov_ins, push_ins, call_ins, ret_ins = insns[idx : idx + 4]
    if mov_ins.mnemonic != "mov" or len(mov_ins.operands) != 2:
        return None
    reg = _is_reg(mov_ins.operands[0])
    if reg is None or _is_abs_mem(mov_ins.operands[1], 4) != slot_va:
        return None
    if push_ins.mnemonic != "push" or len(push_ins.operands) != 1 or _is_reg(push_ins.operands[0], reg) is None:
        return None
    if call_ins.mnemonic != "call" or len(call_ins.operands) != 1:
        return None
    tls_free_iat = _is_abs_mem(call_ins.operands[0], 4)
    if tls_free_iat is None:
        return None
    if iat_map and not _iat_symbol_matches(iat_map, tls_free_iat, "TlsFree"):
        return None
    if not _is_ret(ret_ins):
        return None

    return {
        "cleanup_va": hex32(cleanup_va),
        "cleanup_end_va": hex32(end_va),
        "cleanup_size": len(raw),
        "cleanup_sha256": sha256_hex(raw),
        "tls_free_iat": hex32(tls_free_iat),
        "tls_free_symbol": iat_map.get(tls_free_iat, "KERNEL32.dll!TlsFree"),
    }


def classify_slot(
    pe: pefile.PE,
    md: Cs,
    iat_map: dict[int, str],
    slot_va: int,
    target_va: int,
) -> dict[str, Any]:
    """Disassemble and classify a single initializer slot."""
    insns, end_va, raw = _disasm_function(pe, md, target_va)
    sig = _mnemonic_signature(insns)
    base_entry: dict[str, Any] = {
        "slot_va": hex32(slot_va),
        "target_va": hex32(target_va),
        "end_va": hex32(end_va),
        "size": len(raw),
        "sha256": sha256_hex(raw),
        "family": "other",
        "auto_emittable": False,
        "mnemonic_signature": sig,
        "details": {},
    }
    if not insns or not _is_ret(insns[-1]):
        return base_entry

    n = len(insns)

    # 1. flag_zero: mov byte ptr [addr], 0 ; ret
    # 2. dword_zero: mov dword ptr [addr], 0 ; ret
    if n == 2 and insns[0].mnemonic == "mov" and len(insns[0].operands) == 2:
        dst_op, src_op = insns[0].operands
        imm = _is_imm(src_op)
        if imm == 0:
            addr_b = _is_abs_mem(dst_op, 1)
            if addr_b is not None:
                base_entry["family"] = "flag_zero"
                base_entry["auto_emittable"] = True
                base_entry["details"] = {"addr": hex32(addr_b), "width": 1}
                return base_entry
            addr_d = _is_abs_mem(dst_op, 4)
            if addr_d is not None:
                base_entry["family"] = "dword_zero"
                base_entry["auto_emittable"] = True
                base_entry["details"] = {"addr": hex32(addr_d), "width": 4}
                return base_entry

    # 2b. dword_zero via xor reg, reg ; mov dword ptr [addr], reg ; ret
    if (
        n == 3
        and insns[0].mnemonic == "xor"
        and len(insns[0].operands) == 2
        and insns[1].mnemonic == "mov"
        and len(insns[1].operands) == 2
    ):
        r0 = _is_reg(insns[0].operands[0])
        r1 = _is_reg(insns[0].operands[1])
        addr_d = _is_abs_mem(insns[1].operands[0], 4)
        if r0 is not None and r0 == r1 and addr_d is not None and _is_reg(insns[1].operands[1], r0) is not None:
            base_entry["family"] = "dword_zero"
            base_entry["auto_emittable"] = True
            base_entry["details"] = {"addr": hex32(addr_d), "width": 4}
            return base_entry

    # 3. pod_copy_dword: mov reg32, dword ptr [src] ; mov dword ptr [dst], reg32 ; ret
    if (
        n == 3
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and insns[1].mnemonic == "mov"
        and len(insns[1].operands) == 2
    ):
        reg = _is_reg(insns[0].operands[0])
        src_va = _is_abs_mem(insns[0].operands[1], 4)
        dst_va = _is_abs_mem(insns[1].operands[0], 4)
        if (
            reg is not None
            and insns[0].reg_name(reg) in GPR32_NAMES
            and src_va is not None
            and dst_va is not None
            and _is_reg(insns[1].operands[1], reg) is not None
        ):
            base_entry["family"] = "pod_copy_dword"
            base_entry["auto_emittable"] = True
            base_entry["details"] = {"src_va": hex32(src_va), "dst_va": hex32(dst_va), "width": 4}
            return base_entry

    # 4. atexit_only: push cleanup ; call _atexit ; pop ecx (or add esp, 4) ; ret
    if (
        n == 4
        and insns[0].mnemonic == "push"
        and len(insns[0].operands) == 1
        and insns[1].mnemonic == "call"
        and len(insns[1].operands) == 1
        and _is_stack_pop4(insns[2])
    ):
        cleanup_va = _is_imm(insns[0].operands[0])
        atexit_va = _is_imm(insns[1].operands[0])
        if cleanup_va is not None and atexit_va is not None:
            c_insns, c_end, c_raw = _disasm_function(pe, md, cleanup_va, max_bytes=32, max_insns=8)
            is_noop = len(c_insns) == 1 and _is_ret(c_insns[0])
            details: dict[str, Any] = {
                "cleanup_va": hex32(cleanup_va),
                "atexit_va": hex32(atexit_va),
                "cleanup_kind": "noop" if is_noop else "other",
            }
            if is_noop:
                details["cleanup_end_va"] = hex32(c_end)
                details["cleanup_size"] = len(c_raw)
                details["cleanup_sha256"] = sha256_hex(c_raw)
            base_entry["family"] = "atexit_only"
            base_entry["auto_emittable"] = True
            base_entry["details"] = details
            return base_entry

    # 5. tls_alloc_atexit (with or without byte skip_free flag):
    #   call dword ptr [TlsAlloc]
    #   {push cleanup, mov dword ptr [slot], eax, [mov byte ptr [flag], 0]}
    #   call _atexit ; pop ecx ; ret
    if n in (6, 7) and insns[0].mnemonic == "call" and len(insns[0].operands) == 1:
        tls_alloc_iat = _is_abs_mem(insns[0].operands[0], 4)
        if (
            tls_alloc_iat is not None
            and (not iat_map or _iat_symbol_matches(iat_map, tls_alloc_iat, "TlsAlloc"))
            and insns[-3].mnemonic == "call"
            and len(insns[-3].operands) == 1
            and _is_stack_pop4(insns[-2])
        ):
            atexit_va = _is_imm(insns[-3].operands[0])
            middle = insns[1:-3]
            cleanup_va = None
            slot_addr = None
            flag_addr = None
            valid_middle = atexit_va is not None
            for mi in middle:
                if mi.mnemonic == "push" and len(mi.operands) == 1 and cleanup_va is None:
                    cleanup_va = _is_imm(mi.operands[0])
                    if cleanup_va is None:
                        valid_middle = False
                elif mi.mnemonic == "mov" and len(mi.operands) == 2:
                    m_slot = _is_abs_mem(mi.operands[0], 4)
                    m_flag = _is_abs_mem(mi.operands[0], 1)
                    if m_slot is not None and _is_reg(mi.operands[1], X86_REG_EAX) is not None and slot_addr is None:
                        slot_addr = m_slot
                    elif m_flag is not None and _is_imm(mi.operands[1]) == 0 and flag_addr is None:
                        flag_addr = m_flag
                    else:
                        valid_middle = False
                else:
                    valid_middle = False

            if valid_middle and cleanup_va is not None and slot_addr is not None:
                cleanup_info = _inspect_tls_cleanup(pe, md, iat_map, cleanup_va, slot_addr, flag_addr)
                if cleanup_info is not None:
                    base_entry["family"] = "tls_alloc_atexit"
                    base_entry["auto_emittable"] = True
                    base_entry["details"] = {
                        "slot_va": hex32(slot_addr),
                        "flag_va": hex32(flag_addr) if flag_addr is not None else None,
                        "atexit_va": hex32(atexit_va),
                        "tls_alloc_iat": hex32(tls_alloc_iat),
                        "tls_alloc_symbol": iat_map.get(tls_alloc_iat, "KERNEL32.dll!TlsAlloc"),
                        **cleanup_info,
                    }
                    return base_entry

    # 6/7/8. thiscall_ctor_atexit / cs_init_atexit / typeinfo_register:
    #   [push imm]*k ; mov ecx, imm(obj_va) ; call imm(ctor_va) ; push imm(cleanup_va) ; call imm(atexit_va) ; pop reg ; ret
    if n >= 6 and _is_stack_pop4(insns[-2]):
        if (
            insns[-3].mnemonic == "call"
            and len(insns[-3].operands) == 1
            and insns[-4].mnemonic == "push"
            and len(insns[-4].operands) == 1
            and insns[-5].mnemonic == "call"
            and len(insns[-5].operands) == 1
            and insns[-6].mnemonic == "mov"
            and len(insns[-6].operands) == 2
            and _is_reg(insns[-6].operands[0], X86_REG_ECX) is not None
        ):
            obj_va = _is_imm(insns[-6].operands[1])
            ctor_va = _is_imm(insns[-5].operands[0])
            cleanup_va = _is_imm(insns[-4].operands[0])
            atexit_va = _is_imm(insns[-3].operands[0])
            prefix = insns[:-6]
            push_imms = [
                _is_imm(p.operands[0])
                for p in prefix
                if p.mnemonic == "push" and len(p.operands) == 1
            ]
            if (
                len(push_imms) == len(prefix)
                and all(v is not None for v in push_imms)
                and obj_va is not None
                and ctor_va is not None
                and cleanup_va is not None
                and atexit_va is not None
            ):
                k = len(push_imms)
                details = {
                    "arg_count": k,
                    "args": [hex32(v) for v in push_imms],
                    "obj_va": hex32(obj_va),
                    "ctor_va": hex32(ctor_va),
                    "cleanup_va": hex32(cleanup_va),
                    "atexit_va": hex32(atexit_va),
                }
                if k == 2 and push_imms[0] <= 0x10000:
                    base_entry["family"] = "cs_init_atexit"
                elif k == 4:
                    base_entry["family"] = "typeinfo_register"
                    details["variant"] = "4arg_atexit"
                else:
                    base_entry["family"] = "thiscall_ctor_atexit"
                base_entry["details"] = details
                return base_entry

    # 7b. Static 12-arg Frostbite TypeInfo / FieldInfo registration without atexit:
    #   [push imm]*12 ; mov ecx, imm(obj_va) ; call imm(ctor_va) ; ret
    if (
        n == 15
        and insns[-2].mnemonic == "call"
        and len(insns[-2].operands) == 1
        and insns[-3].mnemonic == "mov"
        and len(insns[-3].operands) == 2
        and _is_reg(insns[-3].operands[0], X86_REG_ECX) is not None
    ):
        obj_va = _is_imm(insns[-3].operands[1])
        ctor_va = _is_imm(insns[-2].operands[0])
        prefix = insns[:-3]
        push_imms = [
            _is_imm(p.operands[0])
            for p in prefix
            if p.mnemonic == "push" and len(p.operands) == 1
        ]
        if (
            len(push_imms) == 12
            and all(v is not None for v in push_imms)
            and obj_va is not None
            and ctor_va is not None
        ):
            base_entry["family"] = "typeinfo_register"
            base_entry["details"] = {
                "variant": "12arg_static",
                "arg_count": 12,
                "obj_va": hex32(obj_va),
                "ctor_va": hex32(ctor_va),
            }
            return base_entry

    return base_entry


def scan_initializer_table(
    pe_path: Path,
    table_start: int = DEFAULT_TABLE_START,
    table_end: int = DEFAULT_TABLE_END,
) -> dict[str, Any]:
    """Scan and classify every non-null initializer slot in `[table_start, table_end)`."""
    raw_pe = pe_path.read_bytes()
    image_sha = sha256_hex(raw_pe)

    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        iat_map = resolve_iat_map(pe)
        base = pe.OPTIONAL_HEADER.ImageBase
        table_raw = pe.get_data(table_start - base, table_end - table_start)
        total_entries = len(table_raw) // 4

        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True

        slots: list[dict[str, Any]] = []
        family_counts: Counter[str] = Counter()
        other_sigs: Counter[str] = Counter()
        other_examples: dict[str, tuple[str, str]] = {}

        for off in range(0, total_entries * 4, 4):
            target_va = struct.unpack_from("<I", table_raw, off)[0]
            if target_va == 0:
                continue
            slot_va = table_start + off
            entry = classify_slot(pe, md, iat_map, slot_va, target_va)
            slots.append(entry)
            fam = entry["family"]
            family_counts[fam] += 1
            if fam == "other":
                sig = entry["mnemonic_signature"]
                other_sigs[sig] += 1
                if sig not in other_examples:
                    other_examples[sig] = (entry["slot_va"], entry["target_va"])

    non_null = len(slots)
    classified = non_null - family_counts.get("other", 0)
    auto_emittable = sum(1 for s in slots if s["auto_emittable"])

    top_other = [
        {
            "signature": sig,
            "count": count,
            "example_slot_va": other_examples[sig][0],
            "example_target_va": other_examples[sig][1],
        }
        for sig, count in other_sigs.most_common(25)
    ]

    return {
        "schema": CENSUS_SCHEMA,
        "pe_path": str(pe_path),
        "image_sha256": image_sha,
        "table_start": hex32(table_start),
        "table_end": hex32(table_end),
        "total_table_entries": total_entries,
        "non_null_slots": non_null,
        "classified_slots": classified,
        "classified_percent": round((100.0 * classified / non_null) if non_null else 0.0, 2),
        "auto_emittable_slots": auto_emittable,
        "family_counts": dict(family_counts.most_common()),
        "top_other_signatures": top_other,
        "slots": slots,
    }


def _select_emittable_slots(
    census: dict[str, Any],
    families: list[str],
    limit: int | None,
) -> list[dict[str, Any]]:
    """Select compatible auto-emittable slots for profile emission."""
    fam_set = set(families)
    explicit_atexit_only = fam_set == {"atexit_only"}

    selected: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    # Track VA byte ownership to prevent conflicting widths on the same global VA.
    va_widths: dict[int, int] = {}
    atexit_va_seen: int | None = None

    for slot in census["slots"]:
        fam = slot["family"]
        if fam not in fam_set or not slot["auto_emittable"]:
            continue
        if slot["target_va"] in seen_targets:
            continue

        d = slot["details"]
        # When combining families, prefer atexit_only slots with noop cleanups so
        # run_registered_cleanups=true can verify every single cleanup end-to-end.
        if fam == "atexit_only" and not explicit_atexit_only and d.get("cleanup_kind") != "noop":
            continue

        # Ensure a single consistent atexit VA across the batch.
        if fam in ("tls_alloc_atexit", "atexit_only"):
            av = parse_int(d["atexit_va"])
            if atexit_va_seen is not None and av != atexit_va_seen:
                continue

        # Check global VA width compatibility.
        needed_globals: list[tuple[int, int]] = []
        if fam == "flag_zero":
            needed_globals.append((parse_int(d["addr"]), 1))
        elif fam == "dword_zero":
            needed_globals.append((parse_int(d["addr"]), 4))
        elif fam == "pod_copy_dword":
            needed_globals.append((parse_int(d["src_va"]), 4))
            needed_globals.append((parse_int(d["dst_va"]), 4))
        elif fam == "tls_alloc_atexit":
            needed_globals.append((parse_int(d["slot_va"]), 4))
            if d.get("flag_va") is not None:
                needed_globals.append((parse_int(d["flag_va"]), 1))

        conflict = False
        for gva, gw in needed_globals:
            if gva in va_widths and va_widths[gva] != gw:
                conflict = True
                break
        if conflict:
            continue

        for gva, gw in needed_globals:
            va_widths[gva] = gw
        if fam in ("tls_alloc_atexit", "atexit_only"):
            atexit_va_seen = parse_int(d["atexit_va"])
        seen_targets.add(slot["target_va"])
        selected.append(slot)
        if limit is not None and len(selected) >= limit:
            break

    return selected


def emit_declarative_profile(
    census: dict[str, Any],
    out_dir: Path,
    profile_name: str,
    families: list[str],
    limit: int | None = None,
) -> dict[str, Any]:
    """Emit `<profile_name>.hpp`, `<profile_name>.cpp`, `fixture_entry.cpp`, and `profile.json`."""
    selected = _select_emittable_slots(census, families, limit)
    if not selected:
        raise ValueError(f"no auto-emittable slots matched families={families}")

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    has_tls = any(s["family"] == "tls_alloc_atexit" for s in selected)
    has_atexit = any(s["family"] in ("tls_alloc_atexit", "atexit_only") for s in selected)
    all_cleanups_emittable = all(
        s["details"].get("cleanup_kind") == "noop"
        for s in selected
        if s["family"] == "atexit_only"
    )
    run_cleanups = has_atexit and all_cleanups_emittable

    # Collect unique globals in deterministic order.
    globals_meta: dict[str, dict[str, Any]] = {}
    va_to_gname: dict[int, str] = {}
    output_global_names: list[str] = []
    output_global_set: set[str] = set()

    def ensure_global(va_hex: str, width: int, is_output: bool) -> str:
        va = parse_int(va_hex)
        if va not in va_to_gname:
            prefix = "g_u8" if width == 1 else "g_u32"
            gname = f"{prefix}_{va:08x}"
            va_to_gname[va] = gname
            globals_meta[gname] = {
                "va": hex32(va),
                "width": width,
                "initial": 0,
            }
        gname = va_to_gname[va]
        if is_output and gname not in output_global_set:
            output_global_set.add(gname)
            output_global_names.append(gname)
        return gname

    ordered_slots: list[dict[str, Any]] = []
    regions: dict[str, dict[str, Any]] = {}
    linked_checks: list[dict[str, str]] = []
    slot_plans: list[dict[str, Any]] = []

    tls_alloc_iat: str | None = None
    tls_alloc_sym: str | None = None
    tls_free_iat: str | None = None
    tls_free_sym: str | None = None
    atexit_va: str | None = None

    for idx, slot in enumerate(selected):
        fam = slot["family"]
        d = slot["details"]
        tva = parse_int(slot["target_va"])
        reg_name = f"init_{fam}_{tva:08x}"
        sym_name = f"recovered_{reg_name}"

        ordered_slots.append(
            {
                "slot_va": slot["slot_va"],
                "target_va": slot["target_va"],
                "description": f"Auto-recovered {fam} initializer at {slot['target_va']}",
            }
        )
        regions[reg_name] = {
            "start": slot["target_va"],
            "end": slot["end_va"],
            "sha256": slot["sha256"],
        }
        linked_checks.append({"region": reg_name, "symbol": f"_{sym_name}"})

        plan: dict[str, Any] = {
            "index": idx,
            "family": fam,
            "slot_va": slot["slot_va"],
            "target_va": slot["target_va"],
            "reg_name": reg_name,
            "sym_name": sym_name,
        }

        if fam == "flag_zero":
            plan["dst"] = ensure_global(d["addr"], 1, is_output=True)
        elif fam == "dword_zero":
            plan["dst"] = ensure_global(d["addr"], 4, is_output=True)
        elif fam == "pod_copy_dword":
            plan["src"] = ensure_global(d["src_va"], 4, is_output=False)
            plan["dst"] = ensure_global(d["dst_va"], 4, is_output=True)
        elif fam == "tls_alloc_atexit":
            tls_alloc_iat = d["tls_alloc_iat"]
            tls_alloc_sym = d["tls_alloc_symbol"]
            tls_free_iat = d["tls_free_iat"]
            tls_free_sym = d["tls_free_symbol"]
            atexit_va = d["atexit_va"]
            plan["slot_global"] = ensure_global(d["slot_va"], 4, is_output=True)
            plan["flag_global"] = (
                ensure_global(d["flag_va"], 1, is_output=True)
                if d.get("flag_va") is not None
                else None
            )
            cva = parse_int(d["cleanup_va"])
            c_reg = f"cleanup_tls_{cva:08x}"
            c_sym = f"recovered_{c_reg}"
            plan["cleanup_va"] = d["cleanup_va"]
            plan["cleanup_reg"] = c_reg
            plan["cleanup_sym"] = c_sym
            regions[c_reg] = {
                "start": d["cleanup_va"],
                "end": d["cleanup_end_va"],
                "sha256": d["cleanup_sha256"],
            }
            linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})
        elif fam == "atexit_only":
            atexit_va = d["atexit_va"]
            plan["cleanup_va"] = d["cleanup_va"]
            plan["cleanup_kind"] = d["cleanup_kind"]
            if d["cleanup_kind"] == "noop":
                cva = parse_int(d["cleanup_va"])
                c_reg = f"cleanup_noop_{cva:08x}"
                c_sym = f"recovered_{c_reg}"
                plan["cleanup_reg"] = c_reg
                plan["cleanup_sym"] = c_sym
                if c_reg not in regions:
                    regions[c_reg] = {
                        "start": d["cleanup_va"],
                        "end": d["cleanup_end_va"],
                        "sha256": d["cleanup_sha256"],
                    }
                    linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})

        slot_plans.append(plan)

    # Build imports & stubs.
    imports_dict: dict[str, Any] = {}
    stubs_dict: dict[str, Any] = {}
    if has_tls:
        assert tls_alloc_iat and tls_alloc_sym and tls_free_iat and tls_free_sym
        imports_dict["tls_alloc"] = {"iat_va": tls_alloc_iat, "symbol": tls_alloc_sym}
        imports_dict["tls_free"] = {"iat_va": tls_free_iat, "symbol": tls_free_sym}
        stubs_dict["tls_alloc"] = {
            "import": "tls_alloc",
            "stdcall_bytes": 0,
            "event_id": "0xf0000001",
            "return": 41,
        }
        stubs_dict["tls_free"] = {
            "import": "tls_free",
            "stdcall_bytes": 4,
            "event_id": "0xf0000002",
            "trace_args": [0],
            "return": 1,
        }
    if has_atexit:
        assert atexit_va is not None
        stubs_dict["atexit"] = {
            "address": atexit_va,
            "stdcall_bytes": 0,
            "event_id": "0xf0000010",
            "register_cleanup_arg": 0,
            "return": 0,
        }

    # Build extract list.
    tls_count = sum(1 for p in slot_plans if p["family"] == "tls_alloc_atexit")
    atexit_count = sum(1 for p in slot_plans if p["family"] in ("tls_alloc_atexit", "atexit_only"))
    max_trace = max(32, tls_count * 4 + atexit_count * 2 + 16)

    extract: list[dict[str, Any]] = [
        {"kind": "global", "name": gname} for gname in output_global_names
    ]
    if has_tls:
        extract.append({"kind": "call_count", "name": "tls_alloc"})
        extract.append({"kind": "call_count", "name": "tls_free"})
    if has_atexit:
        extract.append({"kind": "cleanup_count"})
        extract.append({"kind": "trace_padded", "max_len": max_trace})

    # Build 3 scenarios with deterministic non-trivial initial values.
    calls_list = [{"entry": p["target_va"], "expected_cleanup": 4} for p in slot_plans]
    scenario_specs = [
        ("batch_init_and_cleanup_a", 0x10000000, 41, run_cleanups),
        ("batch_init_and_cleanup_b", 0x5A000000, 77, run_cleanups),
        ("batch_init_only", 0x9E000000, 105, False),
    ]
    scenarios: list[dict[str, Any]] = []
    scenario_init_maps: list[dict[str, int]] = []
    scenario_tls_returns: list[list[int]] = []

    for sc_idx, (sc_name, seed_base, tls_base, do_cleanup) in enumerate(scenario_specs):
        sc_globals: dict[str, int | str] = {}
        init_ints: dict[str, int] = {}
        for g_idx, (gname, gspec) in enumerate(globals_meta.items()):
            w = gspec["width"]
            if w == 1:
                val = ((sc_idx * 37 + g_idx * 13 + 1) & 0x7F) | 1
                sc_globals[gname] = val
                init_ints[gname] = val
            else:
                val = (seed_base + (g_idx + 1) * 0x010103 + sc_idx * 0x1111) & 0xFFFFFFFF
                sc_globals[gname] = hex32(val)
                init_ints[gname] = val
        scenario_init_maps.append(init_ints)

        sc_obj: dict[str, Any] = {
            "name": sc_name,
            "globals": sc_globals,
            "calls": calls_list,
            "run_registered_cleanups": do_cleanup,
        }
        if has_tls:
            rets = [tls_base + i for i in range(tls_count)]
            scenario_tls_returns.append(rets)
            sc_obj["stubs"] = {"tls_alloc": {"returns": rets}}
        else:
            scenario_tls_returns.append([])
        scenarios.append(sc_obj)

    # Assemble profile.json.
    profile_obj: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "name": profile_name,
        "image_sha256": census["image_sha256"],
        "ordered_slots": ordered_slots,
    }
    if imports_dict:
        profile_obj["imports"] = imports_dict
    profile_obj["regions"] = regions
    profile_obj["globals"] = globals_meta
    if stubs_dict:
        profile_obj["stubs"] = stubs_dict
    profile_obj["build"] = {
        "sources": [f"{profile_name}.cpp", "fixture_entry.cpp"],
        "entry_symbol": "fixture_start",
    }
    profile_obj["linked_checks"] = linked_checks
    profile_obj["extract"] = extract
    profile_obj["scenarios"] = scenarios

    # Emit C++ header (<profile_name>.hpp).
    ops_struct_name = "BulkAutoOps"
    hpp_lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace win2win::recovered {",
        "",
    ]
    if has_atexit or has_tls:
        hpp_lines.append(f"struct {ops_struct_name} {{")
        if has_tls:
            hpp_lines.append("    std::uint32_t(__stdcall* tls_alloc)();")
            hpp_lines.append("    int(__stdcall* tls_free)(std::uint32_t);")
        if has_atexit:
            hpp_lines.append("    int(__cdecl* register_atexit)(void(__cdecl*)());")
        hpp_lines.append("};")
        hpp_lines.append("")

    hpp_lines.append('extern "C" {')
    emitted_cleanups: set[str] = set()
    for p in slot_plans:
        fam = p["family"]
        sym = p["sym_name"]
        if fam == "flag_zero":
            hpp_lines.append(f"void __cdecl {sym}(std::uint8_t* flag_ptr);")
        elif fam == "dword_zero":
            hpp_lines.append(f"void __cdecl {sym}(std::uint32_t* dword_ptr);")
        elif fam == "pod_copy_dword":
            hpp_lines.append(f"void __cdecl {sym}(const std::uint32_t* src_ptr, std::uint32_t* dst_ptr);")
        elif fam == "tls_alloc_atexit":
            if p["flag_global"] is not None:
                hpp_lines.append(
                    f"void __cdecl {sym}(std::uint32_t* slot_ptr, std::uint8_t* skip_free_ptr, "
                    f"const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
                )
                hpp_lines.append(
                    f"void __cdecl {p['cleanup_sym']}(const std::uint32_t* slot_ptr, "
                    f"const std::uint8_t* skip_free_ptr, const {ops_struct_name}* ops);"
                )
            else:
                hpp_lines.append(
                    f"void __cdecl {sym}(std::uint32_t* slot_ptr, "
                    f"const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
                )
                hpp_lines.append(
                    f"void __cdecl {p['cleanup_sym']}(const std::uint32_t* slot_ptr, "
                    f"const {ops_struct_name}* ops);"
                )
        elif fam == "atexit_only":
            hpp_lines.append(
                f"void __cdecl {sym}(const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
            )
            if p.get("cleanup_sym") and p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                hpp_lines.append(f"void __cdecl {p['cleanup_sym']}();")
    hpp_lines.extend(["}", "", "} // namespace win2win::recovered", ""])

    # Emit C++ implementation (<profile_name>.cpp).
    cpp_lines = [
        f'#include "{profile_name}.hpp"',
        "",
        "namespace win2win::recovered {",
        "",
        'extern "C" {',
        "",
    ]
    emitted_cleanups.clear()
    for p in slot_plans:
        fam = p["family"]
        sym = p["sym_name"]
        if fam == "flag_zero":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(std::uint8_t* flag_ptr) {{",
                    "    *flag_ptr = 0u;",
                    "}",
                    "",
                ]
            )
        elif fam == "dword_zero":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(std::uint32_t* dword_ptr) {{",
                    "    *dword_ptr = 0u;",
                    "}",
                    "",
                ]
            )
        elif fam == "pod_copy_dword":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(const std::uint32_t* src_ptr, std::uint32_t* dst_ptr) {{",
                    "    *dst_ptr = *src_ptr;",
                    "}",
                    "",
                ]
            )
        elif fam == "tls_alloc_atexit":
            if p["flag_global"] is not None:
                cpp_lines.extend(
                    [
                        f"__declspec(noinline) void __cdecl {sym}(",
                        "    std::uint32_t* slot_ptr,",
                        "    std::uint8_t* skip_free_ptr,",
                        f"    const {ops_struct_name}* ops,",
                        "    void(__cdecl* cleanup)()) {",
                        "    *slot_ptr = ops->tls_alloc();",
                        "    *skip_free_ptr = 0u;",
                        "    ops->register_atexit(cleanup);",
                        "}",
                        "",
                        f"__declspec(noinline) void __cdecl {p['cleanup_sym']}(",
                        "    const std::uint32_t* slot_ptr,",
                        "    const std::uint8_t* skip_free_ptr,",
                        f"    const {ops_struct_name}* ops) {{",
                        "    if (*skip_free_ptr == 0u) {",
                        "        ops->tls_free(*slot_ptr);",
                        "    }",
                        "}",
                        "",
                    ]
                )
            else:
                cpp_lines.extend(
                    [
                        f"__declspec(noinline) void __cdecl {sym}(",
                        "    std::uint32_t* slot_ptr,",
                        f"    const {ops_struct_name}* ops,",
                        "    void(__cdecl* cleanup)()) {",
                        "    *slot_ptr = ops->tls_alloc();",
                        "    ops->register_atexit(cleanup);",
                        "}",
                        "",
                        f"__declspec(noinline) void __cdecl {p['cleanup_sym']}(",
                        "    const std::uint32_t* slot_ptr,",
                        f"    const {ops_struct_name}* ops) {{",
                        "    ops->tls_free(*slot_ptr);",
                        "}",
                        "",
                    ]
                )
        elif fam == "atexit_only":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(",
                    f"    const {ops_struct_name}* ops,",
                    "    void(__cdecl* cleanup)()) {",
                    "    ops->register_atexit(cleanup);",
                    "}",
                    "",
                ]
            )
            if p.get("cleanup_sym") and p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                cpp_lines.extend(
                    [
                        f"__declspec(noinline) void __cdecl {p['cleanup_sym']}() {{",
                        "}",
                        "",
                    ]
                )
    cpp_lines.extend(['} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # Emit CRT-less Win32 fixture (`fixture_entry.cpp`).
    record_len = len(output_global_names)
    if has_tls:
        record_len += 2
    if has_atexit:
        record_len += 2 + max_trace
    max_cleanups = max(8, atexit_count + 4)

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
    ]
    if has_atexit:
        fix_lines.append(f"constexpr std::uint32_t kMaxTrace = {max_trace}u;")
        fix_lines.append(f"constexpr std::uint32_t kMaxCleanups = {max_cleanups}u;")
    if has_tls:
        fix_lines.append("constexpr std::uint32_t kEvTlsAlloc = 0xF0000001u;")
        fix_lines.append("constexpr std::uint32_t kEvTlsFree = 0xF0000002u;")
    if has_atexit:
        fix_lines.append("constexpr std::uint32_t kEvAtexit = 0xF0000010u;")
    fix_lines.extend(["", "struct ScenarioState {"])
    for gname, gspec in globals_meta.items():
        ctype = "std::uint8_t" if gspec["width"] == 1 else "std::uint32_t"
        fix_lines.append(f"    {ctype} {gname};")
    if has_tls:
        fix_lines.append(f"    std::uint32_t tls_alloc_returns[{max(1, tls_count)}];")
        fix_lines.append("    std::uint32_t tls_alloc_count;")
        fix_lines.append("    std::uint32_t tls_free_count;")
    if has_atexit:
        fix_lines.append("    std::uint32_t trace[kMaxTrace];")
        fix_lines.append("    std::uint32_t trace_len;")
        fix_lines.append("    std::uint32_t cleanup_count;")
        fix_lines.append("    void(__cdecl* cleanups[kMaxCleanups])();")
    fix_lines.extend(
        [
            "};",
            "",
            "ScenarioState g_state;",
            f"std::uint32_t g_record[{max(1, record_len)}];",
            "",
        ]
    )

    if has_atexit:
        fix_lines.extend(
            [
                "void push_trace(std::uint32_t v) {",
                "    if (g_state.trace_len < kMaxTrace) {",
                "        g_state.trace[g_state.trace_len++] = v;",
                "    }",
                "}",
                "",
            ]
        )
    if has_tls:
        fix_lines.extend(
            [
                "std::uint32_t __stdcall mock_tls_alloc() {",
                "    push_trace(kEvTlsAlloc);",
                "    const std::uint32_t idx = g_state.tls_alloc_count;",
                "    ++g_state.tls_alloc_count;",
                f"    const std::uint32_t clamped = idx < {max(1, tls_count)}u ? idx : {max(1, tls_count) - 1}u;",
                "    return g_state.tls_alloc_returns[clamped];",
                "}",
                "",
                "int __stdcall mock_tls_free(std::uint32_t tls_index) {",
                "    push_trace(kEvTlsFree);",
                "    push_trace(tls_index);",
                "    ++g_state.tls_free_count;",
                "    return 1;",
                "}",
                "",
            ]
        )
    if has_atexit:
        fix_lines.extend(
            [
                "int __cdecl mock_atexit(void(__cdecl* fn)()) {",
                "    push_trace(kEvAtexit);",
                "    if (g_state.cleanup_count < kMaxCleanups) {",
                "        g_state.cleanups[g_state.cleanup_count++] = fn;",
                "    }",
                "    return 0;",
                "}",
                "",
            ]
        )
    if has_atexit or has_tls:
        fix_lines.append(f"const {ops_struct_name} g_ops = {{")
        if has_tls:
            fix_lines.append("    mock_tls_alloc,")
            fix_lines.append("    mock_tls_free,")
        if has_atexit:
            fix_lines.append("    mock_atexit,")
        fix_lines.extend(["};", ""])

    # Cleanup callback thunks.
    for p in slot_plans:
        fam = p["family"]
        if fam == "tls_alloc_atexit":
            cb = f"cleanup_cb_{p['index']}"
            p["cb_name"] = cb
            if p["flag_global"] is not None:
                fix_lines.extend(
                    [
                        f"void __cdecl {cb}() {{",
                        f"    {p['cleanup_sym']}(&g_state.{p['slot_global']}, &g_state.{p['flag_global']}, &g_ops);",
                        "}",
                        "",
                    ]
                )
            else:
                fix_lines.extend(
                    [
                        f"void __cdecl {cb}() {{",
                        f"    {p['cleanup_sym']}(&g_state.{p['slot_global']}, &g_ops);",
                        "}",
                        "",
                    ]
                )
        elif fam == "atexit_only":
            cb = f"cleanup_cb_{p['index']}"
            p["cb_name"] = cb
            if p.get("cleanup_sym"):
                fix_lines.extend(
                    [
                        f"void __cdecl {cb}() {{",
                        f"    {p['cleanup_sym']}();",
                        "}",
                        "",
                    ]
                )
            else:
                fix_lines.extend(
                    [
                        f"void __cdecl {cb}() {{",
                        "}",
                        "",
                    ]
                )

    fix_lines.extend(
        [
            "void zero_memory(void* ptr, std::size_t bytes) {",
            "    auto* p = static_cast<volatile std::uint8_t*>(ptr);",
            "    for (std::size_t i = 0; i < bytes; ++i) {",
            "        p[i] = 0u;",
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
            "void run_scenario(HANDLE out, int scenario) {",
            "    zero_memory(&g_state, sizeof(g_state));",
            "    zero_memory(g_record, sizeof(g_record));",
            "",
        ]
    )

    for sc_idx in range(len(scenarios)):
        branch = "if (scenario == 0) {" if sc_idx == 0 else (f"}} else if (scenario == {sc_idx}) {{" if sc_idx < len(scenarios) - 1 else "} else {")
        fix_lines.append(f"    {branch}")
        for gname, val in scenario_init_maps[sc_idx].items():
            fix_lines.append(f"        g_state.{gname} = {val:#x}u;")
        if has_tls:
            for r_i, r_val in enumerate(scenario_tls_returns[sc_idx]):
                fix_lines.append(f"        g_state.tls_alloc_returns[{r_i}] = {r_val}u;")
    fix_lines.extend(["    }", ""])

    for p in slot_plans:
        fam = p["family"]
        sym = p["sym_name"]
        if fam == "flag_zero":
            fix_lines.append(f"    {sym}(&g_state.{p['dst']});")
        elif fam == "dword_zero":
            fix_lines.append(f"    {sym}(&g_state.{p['dst']});")
        elif fam == "pod_copy_dword":
            fix_lines.append(f"    {sym}(&g_state.{p['src']}, &g_state.{p['dst']});")
        elif fam == "tls_alloc_atexit":
            if p["flag_global"] is not None:
                fix_lines.append(
                    f"    {sym}(&g_state.{p['slot_global']}, &g_state.{p['flag_global']}, &g_ops, {p['cb_name']});"
                )
            else:
                fix_lines.append(f"    {sym}(&g_state.{p['slot_global']}, &g_ops, {p['cb_name']});")
        elif fam == "atexit_only":
            fix_lines.append(f"    {sym}(&g_ops, {p['cb_name']});")

    fix_lines.append("")
    if run_cleanups:
        fix_lines.extend(
            [
                "    if (scenario != 2) {",
                "        for (std::uint32_t i = g_state.cleanup_count; i > 0u; --i) {",
                "            g_state.cleanups[i - 1u]();",
                "        }",
                "    }",
                "",
            ]
        )

    fix_lines.append("    std::size_t out_idx = 0u;")
    for gname in output_global_names:
        fix_lines.append(f"    g_record[out_idx++] = g_state.{gname};")
    if has_tls:
        fix_lines.append("    g_record[out_idx++] = g_state.tls_alloc_count;")
        fix_lines.append("    g_record[out_idx++] = g_state.tls_free_count;")
    if has_atexit:
        fix_lines.append("    g_record[out_idx++] = g_state.cleanup_count;")
        fix_lines.append("    g_record[out_idx++] = g_state.trace_len;")
        fix_lines.extend(
            [
                "    for (std::uint32_t i = 0u; i < kMaxTrace; ++i) {",
                "        g_record[out_idx++] = g_state.trace[i];",
                "    }",
            ]
        )
    fix_lines.extend(
        [
            "    emit_u32_buffer(out, g_record, out_idx);",
            "}",
            "",
            "} // namespace",
            "",
            'extern "C" void __cdecl fixture_start() {',
            "    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);",
            f"    for (int scenario = 0; scenario < {len(scenarios)}; ++scenario) {{",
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
        "slot_count": len(slot_plans),
        "region_count": len(regions),
        "family_counts": dict(Counter(p["family"] for p in slot_plans)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", required=True, type=Path, help="Path to target Win32 PE32 executable")
    parser.add_argument(
        "--table-start",
        default=hex32(DEFAULT_TABLE_START),
        help="Start VA of initializer pointer table (default: 0x01405c0c)",
    )
    parser.add_argument(
        "--table-end",
        default=hex32(DEFAULT_TABLE_END),
        help="End VA (exclusive) of initializer pointer table (default: 0x01408a50)",
    )
    parser.add_argument("--census", type=Path, help="Output path for win2win.initializer-census.v1 JSON")
    parser.add_argument("--emit-profile", type=Path, help="Directory to emit declarative profile + C++ sources")
    parser.add_argument("--profile-name", type=str, help="Profile name (default: --emit-profile directory name)")
    parser.add_argument(
        "--family",
        default="all",
        help="Auto-emittable family name, comma-separated list, or 'all'",
    )
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of slots to emit")
    args = parser.parse_args()

    census = scan_initializer_table(
        args.pe,
        table_start=parse_int(args.table_start),
        table_end=parse_int(args.table_end),
    )

    if args.census is not None:
        args.census.parent.mkdir(parents=True, exist_ok=True)
        args.census.write_text(json.dumps(census, indent=2) + "\n", encoding="utf-8")

    print(
        f"Census [{census['table_start']}..{census['table_end']}): "
        f"{census['non_null_slots']} non-null slots "
        f"({census['classified_slots']} classified / {census['classified_percent']}%, "
        f"{census['auto_emittable_slots']} auto-emittable)"
    )
    for fam, cnt in census["family_counts"].items():
        print(f"  {fam:24s} {cnt:5d}")

    if args.emit_profile is not None:
        if args.family.strip().lower() == "all":
            families = list(AUTO_EMITTABLE_FAMILIES)
        else:
            families = [f.strip() for f in args.family.split(",") if f.strip()]
            unknown = [f for f in families if f not in AUTO_EMITTABLE_FAMILIES]
            if unknown:
                raise ValueError(
                    f"non-auto-emittable or unknown families: {unknown}; "
                    f"supported: {list(AUTO_EMITTABLE_FAMILIES)}"
                )
        profile_name = args.profile_name or args.emit_profile.name
        summary = emit_declarative_profile(
            census,
            out_dir=args.emit_profile,
            profile_name=profile_name,
            families=families,
            limit=args.limit,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']}: "
            f"{summary['slot_count']} slots, {summary['region_count']} regions "
            f"({summary['family_counts']})"
        )


if __name__ == "__main__":
    main()
