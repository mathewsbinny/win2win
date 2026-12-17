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
from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_EAX,
    X86_REG_ECX,
    X86_REG_EDX,
    X86_REG_ESI,
    X86_REG_ESP,
    X86_REG_INVALID,
)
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
    "cs_init_atexit",
    "typeinfo_register",
    "typeinfo_1arg_atexit",
    "descriptor_quad_init",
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


def _is_ret_imm(ins: Any, imm_val: int) -> bool:
    return (
        ins.mnemonic in ("ret", "retn")
        and len(ins.operands) == 1
        and _is_imm(ins.operands[0]) == imm_val
    )


def _is_base_disp_mem(op: Any, base_reg: int, size: int | None = None) -> int | None:
    """If operand is `[base_reg + disp]` with no index register, return disp."""
    if op.type != X86_OP_MEM:
        return None
    if op.mem.base != base_reg or op.mem.index != X86_REG_INVALID:
        return None
    if size is not None and op.size != size:
        return None
    return int(op.mem.disp)


def _disasm_bytes(pe: pefile.PE, md: Cs, va: int, max_bytes: int = 128) -> tuple[list[Any], bytes]:
    """Disassemble up to `max_bytes` starting at `va` without stopping at the first `ret`."""
    base = pe.OPTIONAL_HEADER.ImageBase
    rva = va - base
    if rva < 0:
        return [], b""
    try:
        raw = pe.get_data(rva, max_bytes)
    except Exception:
        return [], b""
    if not raw:
        return [], b""
    return list(md.disasm(raw, va)), raw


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


def _inspect_cs_init(
    pe: pefile.PE,
    md: Cs,
    iat_map: dict[int, str],
    ctor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify a CRITICAL_SECTION initializer with optional spin count (2-branch ret 8)."""
    key = ("cs_init", ctor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, raw = _disasm_bytes(pe, md, ctor_va, max_bytes=64)
    result: dict[str, Any] | None = None
    if len(insns) >= 16:
        # 0: mov eax, [esp+8] ; 1: test eax, eax ; 2: push esi ; 3: mov esi, ecx ; 4: je <no_spin>
        # 5: push eax ; 6: push esi ; 7: call [init_cs_spin_iat] ; 8: mov eax, esi ; 9: pop esi ; 10: ret 8
        # 11: push esi ; 12: call [init_cs_iat] ; 13: mov eax, esi ; 14: pop esi ; 15: ret 8
        ok = (
            insns[0].mnemonic == "mov"
            and len(insns[0].operands) == 2
            and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(insns[0].operands[1], X86_REG_ESP, 4) == 8
            and insns[1].mnemonic == "test"
            and len(insns[1].operands) == 2
            and _is_reg(insns[1].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[1].operands[1], X86_REG_EAX) is not None
            and insns[2].mnemonic == "push"
            and len(insns[2].operands) == 1
            and _is_reg(insns[2].operands[0], X86_REG_ESI) is not None
            and insns[3].mnemonic == "mov"
            and len(insns[3].operands) == 2
            and _is_reg(insns[3].operands[0], X86_REG_ESI) is not None
            and _is_reg(insns[3].operands[1], X86_REG_ECX) is not None
            and insns[4].mnemonic == "je"
            and len(insns[4].operands) == 1
            and _is_imm(insns[4].operands[0]) == insns[11].address
            and insns[5].mnemonic == "push"
            and len(insns[5].operands) == 1
            and _is_reg(insns[5].operands[0], X86_REG_EAX) is not None
            and insns[6].mnemonic == "push"
            and len(insns[6].operands) == 1
            and _is_reg(insns[6].operands[0], X86_REG_ESI) is not None
            and insns[7].mnemonic == "call"
            and len(insns[7].operands) == 1
            and insns[8].mnemonic == "mov"
            and len(insns[8].operands) == 2
            and _is_reg(insns[8].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[8].operands[1], X86_REG_ESI) is not None
            and insns[9].mnemonic == "pop"
            and len(insns[9].operands) == 1
            and _is_reg(insns[9].operands[0], X86_REG_ESI) is not None
            and _is_ret_imm(insns[10], 8)
            and insns[11].mnemonic == "push"
            and len(insns[11].operands) == 1
            and _is_reg(insns[11].operands[0], X86_REG_ESI) is not None
            and insns[12].mnemonic == "call"
            and len(insns[12].operands) == 1
            and insns[13].mnemonic == "mov"
            and len(insns[13].operands) == 2
            and _is_reg(insns[13].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[13].operands[1], X86_REG_ESI) is not None
            and insns[14].mnemonic == "pop"
            and len(insns[14].operands) == 1
            and _is_reg(insns[14].operands[0], X86_REG_ESI) is not None
            and _is_ret_imm(insns[15], 8)
        )
        if ok:
            spin_iat = _is_abs_mem(insns[7].operands[0], 4)
            init_iat = _is_abs_mem(insns[12].operands[0], 4)
            if (
                spin_iat is not None
                and init_iat is not None
                and (not iat_map or _iat_symbol_matches(iat_map, spin_iat, "InitializeCriticalSectionAndSpinCount"))
                and (not iat_map or _iat_symbol_matches(iat_map, init_iat, "InitializeCriticalSection"))
            ):
                end_va = insns[15].address + insns[15].size
                fn_raw = raw[: end_va - ctor_va]
                result = {
                    "ctor_va": hex32(ctor_va),
                    "ctor_end_va": hex32(end_va),
                    "ctor_size": len(fn_raw),
                    "ctor_sha256": sha256_hex(fn_raw),
                    "init_cs_iat": hex32(init_iat),
                    "init_cs_symbol": iat_map.get(init_iat, "KERNEL32.dll!InitializeCriticalSection"),
                    "init_cs_spin_iat": hex32(spin_iat),
                    "init_cs_spin_symbol": iat_map.get(
                        spin_iat, "KERNEL32.dll!InitializeCriticalSectionAndSpinCount"
                    ),
                }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_cs_delete(
    pe: pefile.PE,
    md: Cs,
    iat_map: dict[int, str],
    dtor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify `push ecx ; call [DeleteCriticalSection] ; ret`."""
    key = ("cs_delete", dtor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, dtor_va, max_bytes=32, max_insns=8)
    result: dict[str, Any] | None = None
    if (
        len(insns) == 3
        and insns[0].mnemonic == "push"
        and len(insns[0].operands) == 1
        and _is_reg(insns[0].operands[0], X86_REG_ECX) is not None
        and insns[1].mnemonic == "call"
        and len(insns[1].operands) == 1
        and _is_ret(insns[2])
    ):
        del_iat = _is_abs_mem(insns[1].operands[0], 4)
        if del_iat is not None and (not iat_map or _iat_symbol_matches(iat_map, del_iat, "DeleteCriticalSection")):
            result = {
                "dtor_va": hex32(dtor_va),
                "dtor_end_va": hex32(end_va),
                "dtor_size": len(raw),
                "dtor_sha256": sha256_hex(raw),
                "delete_cs_iat": hex32(del_iat),
                "delete_cs_symbol": iat_map.get(del_iat, "KERNEL32.dll!DeleteCriticalSection"),
            }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_cs_cleanup(
    pe: pefile.PE,
    md: Cs,
    iat_map: dict[int, str],
    cleanup_va: int,
    obj_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify a CRITICAL_SECTION atexit cleanup (simple tail-jmp or delete + conditional free)."""
    insns, end_va, raw = _disasm_function(pe, md, cleanup_va, max_bytes=64, max_insns=16)
    if not insns:
        return None

    # Pattern 1: mov ecx, obj_va ; jmp cs_delete
    if (
        len(insns) == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_ECX) is not None
        and _is_imm(insns[0].operands[1]) == obj_va
        and insns[1].mnemonic == "jmp"
        and len(insns[1].operands) == 1
    ):
        dtor_va = _is_imm(insns[1].operands[0])
        if dtor_va is not None:
            dtor_info = _inspect_cs_delete(pe, md, iat_map, dtor_va, cache)
            if dtor_info is not None:
                return {
                    "cleanup_kind": "simple_delete",
                    "cleanup_va": hex32(cleanup_va),
                    "cleanup_end_va": hex32(end_va),
                    "cleanup_size": len(raw),
                    "cleanup_sha256": sha256_hex(raw),
                    **dtor_info,
                }

    # Pattern 2: mov ecx, obj_va ; call cs_delete ; mov reg, [ptr_va] ; test reg, reg ;
    #            je ret ; cmp reg, [cmp_va] ; je ret ; push reg ; call free_va ; pop4 ; ret
    if (
        len(insns) == 11
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_ECX) is not None
        and _is_imm(insns[0].operands[1]) == obj_va
        and insns[1].mnemonic == "call"
        and len(insns[1].operands) == 1
        and insns[2].mnemonic == "mov"
        and len(insns[2].operands) == 2
        and insns[3].mnemonic == "test"
        and len(insns[3].operands) == 2
        and insns[4].mnemonic == "je"
        and len(insns[4].operands) == 1
        and insns[5].mnemonic == "cmp"
        and len(insns[5].operands) == 2
        and insns[6].mnemonic == "je"
        and len(insns[6].operands) == 1
        and insns[7].mnemonic == "push"
        and len(insns[7].operands) == 1
        and insns[8].mnemonic == "call"
        and len(insns[8].operands) == 1
        and _is_stack_pop4(insns[9])
        and _is_ret(insns[10])
    ):
        dtor_va = _is_imm(insns[1].operands[0])
        reg = _is_reg(insns[2].operands[0])
        ptr_va = _is_abs_mem(insns[2].operands[1], 4)
        cmp_va = _is_abs_mem(insns[5].operands[1], 4)
        free_va = _is_imm(insns[8].operands[0])
        ret_va = insns[10].address
        if (
            dtor_va is not None
            and reg is not None
            and ptr_va is not None
            and cmp_va is not None
            and free_va is not None
            and _is_reg(insns[3].operands[0], reg) is not None
            and _is_reg(insns[3].operands[1], reg) is not None
            and _is_imm(insns[4].operands[0]) == ret_va
            and _is_reg(insns[5].operands[0], reg) is not None
            and _is_imm(insns[6].operands[0]) == ret_va
            and _is_reg(insns[7].operands[0], reg) is not None
        ):
            dtor_info = _inspect_cs_delete(pe, md, iat_map, dtor_va, cache)
            if dtor_info is not None:
                return {
                    "cleanup_kind": "delete_and_free_if_ne",
                    "cleanup_va": hex32(cleanup_va),
                    "cleanup_end_va": hex32(end_va),
                    "cleanup_size": len(raw),
                    "cleanup_sha256": sha256_hex(raw),
                    "free_ptr_va": hex32(ptr_va),
                    "free_cmp_va": hex32(cmp_va),
                    "free_va": hex32(free_va),
                    **dtor_info,
                }

    return None


def _inspect_typeinfo_12arg_ctor(
    pe: pefile.PE,
    md: Cs,
    ctor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify a pure leaf 12-arg __thiscall struct initializer (`ret 0x30`) and extract field map."""
    key = ("ti12_ctor", ctor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, ctor_va, max_bytes=128, max_insns=36)
    result: dict[str, Any] | None = None
    if insns and _is_ret_imm(insns[-1], 0x30):
        regs: dict[int, tuple[str, int]] = {X86_REG_ECX: ("this", 0)}
        stores: dict[int, list[Any]] = {}
        ok = True
        for ins in insns[:-1]:
            if ins.mnemonic != "mov" or len(ins.operands) != 2:
                ok = False
                break
            dst, src = ins.operands
            dst_reg = _is_reg(dst)
            if dst_reg is not None:
                src_reg = _is_reg(src)
                if src_reg is not None:
                    if src_reg not in regs:
                        ok = False
                        break
                    regs[dst_reg] = regs[src_reg]
                else:
                    disp = _is_base_disp_mem(src, X86_REG_ESP, 4)
                    if disp is None or disp < 4 or disp > 0x30 or (disp % 4) != 0:
                        ok = False
                        break
                    regs[dst_reg] = ("arg", (disp // 4) - 1)
            elif dst.type == X86_OP_MEM and dst.mem.index == X86_REG_INVALID and dst.size == 4:
                base_reg = dst.mem.base
                if regs.get(base_reg) != ("this", 0):
                    ok = False
                    break
                off = int(dst.mem.disp)
                if off < 0 or off >= 0x30 or (off % 4) != 0:
                    ok = False
                    break
                src_reg = _is_reg(src)
                src_imm = _is_imm(src)
                if src_reg is not None:
                    if src_reg not in regs or regs[src_reg][0] != "arg":
                        ok = False
                        break
                    stores[off // 4] = ["arg", regs[src_reg][1]]
                elif src_imm is not None:
                    stores[off // 4] = ["imm", src_imm]
                else:
                    ok = False
                    break
            else:
                ok = False
                break

        if ok and len(stores) == 12 and all(i in stores for i in range(12)) and regs.get(X86_REG_EAX) == ("this", 0):
            result = {
                "ctor_va": hex32(ctor_va),
                "ctor_end_va": hex32(end_va),
                "ctor_size": len(raw),
                "ctor_sha256": sha256_hex(raw),
                "field_sources": [stores[i] for i in range(12)],
            }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_class_info_list_prepend(
    pe: pefile.PE,
    md: Cs,
    prepend_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify `mov eax, [esp+4] ; mov ecx, [head] ; mov [eax+8], ecx ; mov [head], eax ; ret`."""
    key = ("ti4_prepend", prepend_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, prepend_va, max_bytes=32, max_insns=8)
    result: dict[str, Any] | None = None
    if (
        len(insns) == 5
        and insns[0].mnemonic == "mov"
        and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
        and _is_base_disp_mem(insns[0].operands[1], X86_REG_ESP, 4) == 4
        and insns[1].mnemonic == "mov"
        and _is_reg(insns[1].operands[0], X86_REG_ECX) is not None
        and insns[2].mnemonic == "mov"
        and _is_base_disp_mem(insns[2].operands[0], X86_REG_EAX, 4) == 8
        and _is_reg(insns[2].operands[1], X86_REG_ECX) is not None
        and insns[3].mnemonic == "mov"
        and _is_reg(insns[3].operands[1], X86_REG_EAX) is not None
        and _is_ret(insns[4])
    ):
        head1 = _is_abs_mem(insns[1].operands[1], 4)
        head2 = _is_abs_mem(insns[3].operands[0], 4)
        if head1 is not None and head1 == head2:
            result = {
                "prepend_va": hex32(prepend_va),
                "prepend_end_va": hex32(end_va),
                "prepend_size": len(raw),
                "prepend_sha256": sha256_hex(raw),
                "list_head_va": hex32(head1),
            }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_class_info_list_unlink(
    pe: pefile.PE,
    md: Cs,
    unlink_va: int,
    expected_list_head_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify the singly-linked ClassInfo unlink routine (`0x00429410` shape)."""
    key = ("ti4_unlink", unlink_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, raw = _disasm_bytes(pe, md, unlink_va, max_bytes=64)
    result: dict[str, Any] | None = None
    # Strip optional alignment NOP(s) when matching indices.
    core = [i for i in insns[:22] if i.mnemonic != "nop"]
    if len(core) >= 20:
        ok = (
            core[0].mnemonic == "mov"
            and _is_reg(core[0].operands[0], X86_REG_EAX) is not None
            and _is_abs_mem(core[0].operands[1], 4) == expected_list_head_va
            and core[1].mnemonic == "xor"
            and _is_reg(core[1].operands[0], X86_REG_ECX) is not None
            and _is_reg(core[1].operands[1], X86_REG_ECX) is not None
            and core[2].mnemonic == "test"
            and _is_reg(core[2].operands[0], X86_REG_EAX) is not None
            and _is_reg(core[2].operands[1], X86_REG_EAX) is not None
            and core[3].mnemonic == "je"
            and _is_imm(core[3].operands[0]) == core[19].address
            and core[4].mnemonic == "mov"
            and _is_reg(core[4].operands[0], X86_REG_EDX) is not None
            and _is_base_disp_mem(core[4].operands[1], X86_REG_ESP, 4) == 4
            and core[5].mnemonic == "cmp"
            and _is_reg(core[5].operands[0], X86_REG_EAX) is not None
            and _is_reg(core[5].operands[1], X86_REG_EDX) is not None
            and core[6].mnemonic == "je"
            and _is_imm(core[6].operands[0]) == core[12].address
            and core[7].mnemonic == "mov"
            and _is_reg(core[7].operands[0], X86_REG_ECX) is not None
            and _is_reg(core[7].operands[1], X86_REG_EAX) is not None
            and core[8].mnemonic == "mov"
            and _is_reg(core[8].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(core[8].operands[1], X86_REG_EAX, 4) == 8
            and core[9].mnemonic == "test"
            and _is_reg(core[9].operands[0], X86_REG_EAX) is not None
            and _is_reg(core[9].operands[1], X86_REG_EAX) is not None
            and core[10].mnemonic == "jne"
            and _is_imm(core[10].operands[0]) == core[5].address
            and _is_ret(core[11])
            and core[12].mnemonic == "test"
            and _is_reg(core[12].operands[0], X86_REG_ECX) is not None
            and _is_reg(core[12].operands[1], X86_REG_ECX) is not None
            and core[13].mnemonic == "jne"
            and _is_imm(core[13].operands[0]) == core[17].address
            and core[14].mnemonic == "mov"
            and _is_reg(core[14].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(core[14].operands[1], X86_REG_EDX, 4) == 8
            and core[15].mnemonic == "mov"
            and _is_abs_mem(core[15].operands[0], 4) == expected_list_head_va
            and _is_reg(core[15].operands[1], X86_REG_EAX) is not None
            and _is_ret(core[16])
            and core[17].mnemonic == "mov"
            and _is_reg(core[17].operands[0], X86_REG_EDX) is not None
            and _is_base_disp_mem(core[17].operands[1], X86_REG_EDX, 4) == 8
            and core[18].mnemonic == "mov"
            and _is_base_disp_mem(core[18].operands[0], X86_REG_ECX, 4) == 8
            and _is_reg(core[18].operands[1], X86_REG_EDX) is not None
            and _is_ret(core[19])
        )
        if ok:
            end_va = core[19].address + core[19].size
            fn_raw = raw[: end_va - unlink_va]
            result = {
                "unlink_va": hex32(unlink_va),
                "unlink_end_va": hex32(end_va),
                "unlink_size": len(fn_raw),
                "unlink_sha256": sha256_hex(fn_raw),
            }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_class_info_ctor(
    pe: pefile.PE,
    md: Cs,
    ctor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify the base Frostbite ClassInfo 4-arg __thiscall constructor (`0x00500660` shape)."""
    key = ("ti4_ctor", ctor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, ctor_va, max_bytes=160, max_insns=48)
    result: dict[str, Any] | None = None
    if len(insns) == 36 and _is_ret_imm(insns[35], 0x10):
        base_ctor_va = _is_imm(insns[4].operands[0]) if insns[4].mnemonic == "call" else None
        init_flag_va = _is_abs_mem(insns[10].operands[0], 1) if insns[10].mnemonic == "cmp" else None
        vtable_va = _is_imm(insns[11].operands[1]) if insns[11].mnemonic == "mov" else None
        init_flag_set = _is_abs_mem(insns[22].operands[0], 1) if insns[22].mnemonic == "mov" else None
        prepend_va = _is_imm(insns[31].operands[0]) if insns[31].mnemonic == "call" else None
        if (
            base_ctor_va is not None
            and init_flag_va is not None
            and init_flag_va == init_flag_set
            and vtable_va is not None
            and prepend_va is not None
            and insns[0].mnemonic == "mov"
            and _is_base_disp_mem(insns[0].operands[1], X86_REG_ESP, 4) == 4
            and insns[3].mnemonic == "mov"
            and _is_reg(insns[3].operands[0], X86_REG_ESI) is not None
            and _is_reg(insns[3].operands[1], X86_REG_ECX) is not None
            and _is_base_disp_mem(insns[11].operands[0], X86_REG_ESI, 4) == 0
            and insns[22].mnemonic == "mov"
            and _is_imm(insns[22].operands[1]) == 1
            and insns[33].mnemonic == "mov"
            and _is_reg(insns[33].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[33].operands[1], X86_REG_ESI) is not None
        ):
            prepend_info = _inspect_class_info_list_prepend(pe, md, prepend_va, cache)
            if prepend_info is not None:
                result = {
                    "ctor_kind": "base",
                    "ctor_va": hex32(ctor_va),
                    "ctor_end_va": hex32(end_va),
                    "ctor_size": len(raw),
                    "ctor_sha256": sha256_hex(raw),
                    "base_ctor_va": hex32(base_ctor_va),
                    "vtable_va": hex32(vtable_va),
                    "init_flag_va": hex32(init_flag_va),
                    **prepend_info,
                }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_class_info_subclass_ctor(
    pe: pefile.PE,
    md: Cs,
    ctor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify a subclass ClassInfo 4-arg ctor that forwards to base ctor and sets vtable (`0x00500880`)."""
    key = ("ti4_subctor", ctor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, ctor_va, max_bytes=64, max_insns=24)
    result: dict[str, Any] | None = None
    if len(insns) == 16 and _is_ret_imm(insns[15], 0x10):
        inner_ctor_va = _is_imm(insns[11].operands[0]) if insns[11].mnemonic == "call" else None
        sub_vtable_va = (
            _is_imm(insns[12].operands[1])
            if insns[12].mnemonic == "mov" and _is_base_disp_mem(insns[12].operands[0], X86_REG_ESI, 4) == 0
            else None
        )
        if (
            inner_ctor_va is not None
            and sub_vtable_va is not None
            and insns[13].mnemonic == "mov"
            and _is_reg(insns[13].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[13].operands[1], X86_REG_ESI) is not None
            and insns[14].mnemonic == "pop"
            and _is_reg(insns[14].operands[0], X86_REG_ESI) is not None
        ):
            inner_info = _inspect_class_info_ctor(pe, md, inner_ctor_va, cache)
            if inner_info is not None:
                result = {
                    **inner_info,
                    "ctor_kind": "subclass",
                    "sub_ctor_va": hex32(ctor_va),
                    "sub_ctor_end_va": hex32(end_va),
                    "sub_ctor_size": len(raw),
                    "sub_ctor_sha256": sha256_hex(raw),
                    "sub_vtable_va": hex32(sub_vtable_va),
                }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_class_info_dtor(
    pe: pefile.PE,
    md: Cs,
    dtor_va: int,
    expected_vtable_va: int,
    expected_list_head_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify ClassInfo destructor (`0x004eb070` / `0x004ebd50` shape)."""
    key = ("ti4_dtor", dtor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, dtor_va, max_bytes=48, max_insns=16)
    result: dict[str, Any] | None = None
    if (
        len(insns) == 9
        and insns[0].mnemonic == "push"
        and _is_reg(insns[0].operands[0], X86_REG_ESI) is not None
        and insns[1].mnemonic == "mov"
        and _is_reg(insns[1].operands[0], X86_REG_ESI) is not None
        and _is_reg(insns[1].operands[1], X86_REG_ECX) is not None
        and insns[2].mnemonic == "push"
        and _is_reg(insns[2].operands[0], X86_REG_ESI) is not None
        and insns[3].mnemonic == "mov"
        and _is_base_disp_mem(insns[3].operands[0], X86_REG_ESI, 4) == 0
        and _is_imm(insns[3].operands[1]) == expected_vtable_va
        and insns[4].mnemonic == "call"
        and len(insns[4].operands) == 1
        and _is_stack_pop4(insns[5])
        and insns[6].mnemonic == "mov"
        and _is_base_disp_mem(insns[6].operands[0], X86_REG_ESI, 4) == 0
        and insns[7].mnemonic == "pop"
        and _is_reg(insns[7].operands[0], X86_REG_ESI) is not None
        and _is_ret(insns[8])
    ):
        unlink_va = _is_imm(insns[4].operands[0])
        dtor_vtable_va = _is_imm(insns[6].operands[1])
        if unlink_va is not None and dtor_vtable_va is not None:
            unlink_info = _inspect_class_info_list_unlink(pe, md, unlink_va, expected_list_head_va, cache)
            if unlink_info is not None:
                result = {
                    "dtor_va": hex32(dtor_va),
                    "dtor_end_va": hex32(end_va),
                    "dtor_size": len(raw),
                    "dtor_sha256": sha256_hex(raw),
                    "dtor_vtable_va": hex32(dtor_vtable_va),
                    **unlink_info,
                }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_class_info_cleanup(
    pe: pefile.PE,
    md: Cs,
    cleanup_va: int,
    obj_va: int,
    expected_vtable_va: int,
    expected_list_head_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify `mov ecx, obj_va ; jmp class_info_dtor`."""
    insns, end_va, raw = _disasm_function(pe, md, cleanup_va, max_bytes=32, max_insns=8)
    if (
        len(insns) == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_ECX) is not None
        and _is_imm(insns[0].operands[1]) == obj_va
        and insns[1].mnemonic == "jmp"
        and len(insns[1].operands) == 1
    ):
        dtor_va = _is_imm(insns[1].operands[0])
        if dtor_va is not None:
            dtor_info = _inspect_class_info_dtor(
                pe, md, dtor_va, expected_vtable_va, expected_list_head_va, cache
            )
            if dtor_info is not None:
                return {
                    "cleanup_va": hex32(cleanup_va),
                    "cleanup_end_va": hex32(end_va),
                    "cleanup_size": len(raw),
                    "cleanup_sha256": sha256_hex(raw),
                    **dtor_info,
                }
    return None


def _inspect_ti1_base_dtor(
    pe: pefile.PE,
    md: Cs,
    base_dtor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify `mov dword ptr [ecx], dtor_vtable_va ; ret` (`0x004e5f70` shape)."""
    key = ("ti1_base_dtor", base_dtor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, base_dtor_va, max_bytes=16, max_insns=4)
    result: dict[str, Any] | None = None
    if (
        len(insns) == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_base_disp_mem(insns[0].operands[0], X86_REG_ECX, 4) == 0
        and _is_ret(insns[1])
    ):
        dtor_vtable_va = _is_imm(insns[0].operands[1])
        if dtor_vtable_va is not None:
            result = {
                "base_dtor_va": hex32(base_dtor_va),
                "base_dtor_end_va": hex32(end_va),
                "base_dtor_size": len(raw),
                "base_dtor_sha256": sha256_hex(raw),
                "dtor_vtable_va": hex32(dtor_vtable_va),
            }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_ti1_inline_dtor(
    pe: pefile.PE,
    md: Cs,
    dtor_va: int,
    expected_vtable_va: int,
    expected_list_head_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify 1-arg TypeInfo inline-unlink destructor (`0x00429ba0` shape)."""
    key = ("ti1_inline_dtor", dtor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, raw = _disasm_bytes(pe, md, dtor_va, max_bytes=80)
    result: dict[str, Any] | None = None
    core = [i for i in insns[:22] if i.mnemonic != "nop"]
    if len(core) >= 19:
        jmp1 = _is_imm(core[11].operands[0]) if core[11].mnemonic == "jmp" and len(core[11].operands) == 1 else None
        jmp2 = _is_imm(core[16].operands[0]) if core[16].mnemonic == "jmp" and len(core[16].operands) == 1 else None
        jmp3 = _is_imm(core[18].operands[0]) if core[18].mnemonic == "jmp" and len(core[18].operands) == 1 else None
        ok = (
            jmp1 is not None
            and jmp1 == jmp2 == jmp3
            and core[0].mnemonic == "mov"
            and _is_base_disp_mem(core[0].operands[0], X86_REG_ECX, 4) == 0
            and _is_imm(core[0].operands[1]) == expected_vtable_va
            and core[1].mnemonic == "mov"
            and _is_reg(core[1].operands[0], X86_REG_EAX) is not None
            and _is_abs_mem(core[1].operands[1], 4) == expected_list_head_va
            and core[2].mnemonic == "xor"
            and _is_reg(core[2].operands[0], X86_REG_EDX) is not None
            and _is_reg(core[2].operands[1], X86_REG_EDX) is not None
            and core[3].mnemonic == "test"
            and _is_reg(core[3].operands[0], X86_REG_EAX) is not None
            and _is_reg(core[3].operands[1], X86_REG_EAX) is not None
            and core[4].mnemonic == "je"
            and _is_imm(core[4].operands[0]) == core[18].address
            and core[5].mnemonic == "cmp"
            and _is_reg(core[5].operands[0], X86_REG_EAX) is not None
            and _is_reg(core[5].operands[1], X86_REG_ECX) is not None
            and core[6].mnemonic == "je"
            and _is_imm(core[6].operands[0]) == core[12].address
            and core[7].mnemonic == "mov"
            and _is_reg(core[7].operands[0], X86_REG_EDX) is not None
            and _is_reg(core[7].operands[1], X86_REG_EAX) is not None
            and core[8].mnemonic == "mov"
            and _is_reg(core[8].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(core[8].operands[1], X86_REG_EAX, 4) == 8
            and core[9].mnemonic == "test"
            and _is_reg(core[9].operands[0], X86_REG_EAX) is not None
            and _is_reg(core[9].operands[1], X86_REG_EAX) is not None
            and core[10].mnemonic == "jne"
            and _is_imm(core[10].operands[0]) == core[5].address
            and core[12].mnemonic == "test"
            and _is_reg(core[12].operands[0], X86_REG_EDX) is not None
            and _is_reg(core[12].operands[1], X86_REG_EDX) is not None
            and core[13].mnemonic == "mov"
            and _is_reg(core[13].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(core[13].operands[1], X86_REG_ECX, 4) == 8
            and core[14].mnemonic == "jne"
            and _is_imm(core[14].operands[0]) == core[17].address
            and core[15].mnemonic == "mov"
            and _is_abs_mem(core[15].operands[0], 4) == expected_list_head_va
            and _is_reg(core[15].operands[1], X86_REG_EAX) is not None
            and core[17].mnemonic == "mov"
            and _is_base_disp_mem(core[17].operands[0], X86_REG_EDX, 4) == 8
            and _is_reg(core[17].operands[1], X86_REG_EAX) is not None
        )
        if ok:
            base_dtor_info = _inspect_ti1_base_dtor(pe, md, jmp1, cache)
            if base_dtor_info is not None:
                end_va = core[18].address + core[18].size
                fn_raw = raw[: end_va - dtor_va]
                result = {
                    "dtor_va": hex32(dtor_va),
                    "dtor_end_va": hex32(end_va),
                    "dtor_size": len(fn_raw),
                    "dtor_sha256": sha256_hex(fn_raw),
                    **base_dtor_info,
                }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_ti1_inline_ctor(
    pe: pefile.PE,
    md: Cs,
    ctor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify 1-arg TypeInfo inline-prepend constructor (`0x0043c390` shape)."""
    key = ("ti1_inline_ctor", ctor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, ctor_va, max_bytes=64, max_insns=16)
    result: dict[str, Any] | None = None
    if len(insns) == 13 and _is_ret_imm(insns[12], 4):
        base_ctor_va = (
            _is_imm(insns[4].operands[0])
            if insns[4].mnemonic == "call" and len(insns[4].operands) == 1
            else None
        )
        vtable_va = (
            _is_imm(insns[5].operands[1])
            if insns[5].mnemonic == "mov" and len(insns[5].operands) == 2
            else None
        )
        head1 = (
            _is_abs_mem(insns[7].operands[1], 4)
            if insns[7].mnemonic == "mov" and len(insns[7].operands) == 2
            else None
        )
        head2 = (
            _is_abs_mem(insns[9].operands[0], 4)
            if insns[9].mnemonic == "mov" and len(insns[9].operands) == 2
            else None
        )
        ok = (
            base_ctor_va is not None
            and vtable_va is not None
            and head1 is not None
            and head1 == head2
            and insns[0].mnemonic == "mov"
            and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(insns[0].operands[1], X86_REG_ESP, 4) == 4
            and insns[1].mnemonic == "push"
            and _is_reg(insns[1].operands[0], X86_REG_ESI) is not None
            and insns[2].mnemonic == "push"
            and _is_reg(insns[2].operands[0], X86_REG_EAX) is not None
            and insns[3].mnemonic == "mov"
            and _is_reg(insns[3].operands[0], X86_REG_ESI) is not None
            and _is_reg(insns[3].operands[1], X86_REG_ECX) is not None
            and _is_base_disp_mem(insns[5].operands[0], X86_REG_ESI, 4) == 0
            and insns[6].mnemonic == "mov"
            and _is_base_disp_mem(insns[6].operands[0], X86_REG_ESI, 4) == 0x10
            and _is_imm(insns[6].operands[1]) == 0
            and _is_reg(insns[7].operands[0], X86_REG_ECX) is not None
            and insns[8].mnemonic == "mov"
            and _is_base_disp_mem(insns[8].operands[0], X86_REG_ESI, 4) == 8
            and _is_reg(insns[8].operands[1], X86_REG_ECX) is not None
            and _is_reg(insns[9].operands[1], X86_REG_ESI) is not None
            and insns[10].mnemonic == "mov"
            and _is_reg(insns[10].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[10].operands[1], X86_REG_ESI) is not None
            and insns[11].mnemonic == "pop"
            and _is_reg(insns[11].operands[0], X86_REG_ESI) is not None
        )
        if ok:
            result = {
                "variant": "1arg_inline",
                "ctor_va": hex32(ctor_va),
                "ctor_end_va": hex32(end_va),
                "ctor_size": len(raw),
                "ctor_sha256": sha256_hex(raw),
                "base_ctor_va": hex32(base_ctor_va),
                "vtable_va": hex32(vtable_va),
                "list_head_va": hex32(head1),
                "node_size": 0x14,
            }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_ti1_inline_cleanup(
    pe: pefile.PE,
    md: Cs,
    cleanup_va: int,
    obj_va: int,
    expected_vtable_va: int,
    expected_list_head_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify `mov ecx, obj_va ; jmp ti1_inline_dtor`."""
    insns, end_va, raw = _disasm_function(pe, md, cleanup_va, max_bytes=32, max_insns=8)
    if (
        len(insns) == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_ECX) is not None
        and _is_imm(insns[0].operands[1]) == obj_va
        and insns[1].mnemonic == "jmp"
        and len(insns[1].operands) == 1
    ):
        dtor_va = _is_imm(insns[1].operands[0])
        if dtor_va is not None:
            dtor_info = _inspect_ti1_inline_dtor(
                pe, md, dtor_va, expected_vtable_va, expected_list_head_va, cache
            )
            if dtor_info is not None:
                return {
                    "cleanup_va": hex32(cleanup_va),
                    "cleanup_end_va": hex32(end_va),
                    "cleanup_size": len(raw),
                    "cleanup_sha256": sha256_hex(raw),
                    **dtor_info,
                }
    return None


def _inspect_ti1_helper_ctor(
    pe: pefile.PE,
    md: Cs,
    ctor_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify 1-arg TypeInfo helper-prepend constructor (`0x005008e0` shape)."""
    key = ("ti1_helper_ctor", ctor_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, ctor_va, max_bytes=64, max_insns=20)
    result: dict[str, Any] | None = None
    if len(insns) == 15 and _is_ret_imm(insns[14], 4):
        base_ctor_va = (
            _is_imm(insns[4].operands[0])
            if insns[4].mnemonic == "call" and len(insns[4].operands) == 1
            else None
        )
        vtable_va = (
            _is_imm(insns[7].operands[1])
            if insns[7].mnemonic == "mov" and len(insns[7].operands) == 2
            else None
        )
        prepend_va = (
            _is_imm(insns[10].operands[0])
            if insns[10].mnemonic == "call" and len(insns[10].operands) == 1
            else None
        )
        ok = (
            base_ctor_va is not None
            and vtable_va is not None
            and prepend_va is not None
            and insns[0].mnemonic == "mov"
            and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
            and _is_base_disp_mem(insns[0].operands[1], X86_REG_ESP, 4) == 4
            and insns[1].mnemonic == "push"
            and _is_reg(insns[1].operands[0], X86_REG_ESI) is not None
            and insns[2].mnemonic == "push"
            and _is_reg(insns[2].operands[0], X86_REG_EAX) is not None
            and insns[3].mnemonic == "mov"
            and _is_reg(insns[3].operands[0], X86_REG_ESI) is not None
            and _is_reg(insns[3].operands[1], X86_REG_ECX) is not None
            and insns[5].mnemonic == "xor"
            and _is_reg(insns[5].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[5].operands[1], X86_REG_EAX) is not None
            and insns[6].mnemonic == "push"
            and _is_reg(insns[6].operands[0], X86_REG_ESI) is not None
            and _is_base_disp_mem(insns[7].operands[0], X86_REG_ESI, 4) == 0
            and insns[8].mnemonic == "mov"
            and _is_base_disp_mem(insns[8].operands[0], X86_REG_ESI, 4) == 0x10
            and _is_reg(insns[8].operands[1], X86_REG_EAX) is not None
            and insns[9].mnemonic == "mov"
            and _is_base_disp_mem(insns[9].operands[0], X86_REG_ESI, 4) == 0x14
            and _is_reg(insns[9].operands[1], X86_REG_EAX) is not None
            and _is_stack_pop4(insns[11])
            and insns[12].mnemonic == "mov"
            and _is_reg(insns[12].operands[0], X86_REG_EAX) is not None
            and _is_reg(insns[12].operands[1], X86_REG_ESI) is not None
            and insns[13].mnemonic == "pop"
            and _is_reg(insns[13].operands[0], X86_REG_ESI) is not None
        )
        if ok:
            prepend_info = _inspect_class_info_list_prepend(pe, md, prepend_va, cache)
            if prepend_info is not None:
                result = {
                    "variant": "1arg_helper",
                    "ctor_va": hex32(ctor_va),
                    "ctor_end_va": hex32(end_va),
                    "ctor_size": len(raw),
                    "ctor_sha256": sha256_hex(raw),
                    "base_ctor_va": hex32(base_ctor_va),
                    "vtable_va": hex32(vtable_va),
                    "node_size": 0x18,
                    **prepend_info,
                }

    if cache is not None:
        cache[key] = result
    return result


def _inspect_imm32_getter(
    pe: pefile.PE,
    md: Cs,
    getter_va: int,
    cache: dict[tuple[str, int], Any] | None = None,
) -> dict[str, Any] | None:
    """Verify pure leaf `mov eax, imm32 ; ret` getter (`0x00c5b790` shape)."""
    key = ("imm32_getter", getter_va)
    if cache is not None and key in cache:
        return cache[key]

    insns, end_va, raw = _disasm_function(pe, md, getter_va, max_bytes=16, max_insns=4)
    result: dict[str, Any] | None = None
    if (
        len(insns) == 2
        and insns[0].mnemonic == "mov"
        and len(insns[0].operands) == 2
        and _is_reg(insns[0].operands[0], X86_REG_EAX) is not None
        and _is_ret(insns[1])
    ):
        ret_val = _is_imm(insns[0].operands[1])
        if ret_val is not None:
            result = {
                "getter_va": hex32(getter_va),
                "getter_end_va": hex32(end_va),
                "getter_size": len(raw),
                "getter_sha256": sha256_hex(raw),
                "getter_ret_val": hex32(ret_val),
            }

    if cache is not None:
        cache[key] = result
    return result


def classify_slot(
    pe: pefile.PE,
    md: Cs,
    iat_map: dict[int, str],
    slot_va: int,
    target_va: int,
    inspect_cache: dict[tuple[str, int], Any] | None = None,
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
                    ctor_info = _inspect_cs_init(pe, md, iat_map, ctor_va, inspect_cache)
                    cleanup_info = (
                        _inspect_cs_cleanup(pe, md, iat_map, cleanup_va, obj_va, inspect_cache)
                        if ctor_info is not None
                        else None
                    )
                    if ctor_info is not None and cleanup_info is not None:
                        base_entry["auto_emittable"] = True
                        details.update(ctor_info)
                        details.update(cleanup_info)
                        details["spin_count"] = push_imms[0]
                        details["name_va"] = hex32(push_imms[1])
                elif k == 4:
                    base_entry["family"] = "typeinfo_register"
                    details["variant"] = "4arg_atexit"
                    ctor_info = _inspect_class_info_ctor(pe, md, ctor_va, inspect_cache)
                    if ctor_info is None:
                        ctor_info = _inspect_class_info_subclass_ctor(pe, md, ctor_va, inspect_cache)
                    if ctor_info is not None:
                        cleanup_info = _inspect_class_info_cleanup(
                            pe,
                            md,
                            cleanup_va,
                            obj_va,
                            parse_int(ctor_info["vtable_va"]),
                            parse_int(ctor_info["list_head_va"]),
                            inspect_cache,
                        )
                        if cleanup_info is not None:
                            base_entry["auto_emittable"] = True
                            details.update(ctor_info)
                            details.update(cleanup_info)
                elif k == 1:
                    ctor_info = _inspect_ti1_inline_ctor(pe, md, ctor_va, inspect_cache)
                    cleanup_info = None
                    if ctor_info is not None:
                        cleanup_info = _inspect_ti1_inline_cleanup(
                            pe,
                            md,
                            cleanup_va,
                            obj_va,
                            parse_int(ctor_info["vtable_va"]),
                            parse_int(ctor_info["list_head_va"]),
                            inspect_cache,
                        )
                    else:
                        ctor_info = _inspect_ti1_helper_ctor(pe, md, ctor_va, inspect_cache)
                        if ctor_info is not None:
                            cleanup_info = _inspect_class_info_cleanup(
                                pe,
                                md,
                                cleanup_va,
                                obj_va,
                                parse_int(ctor_info["vtable_va"]),
                                parse_int(ctor_info["list_head_va"]),
                                inspect_cache,
                            )
                    if ctor_info is not None and cleanup_info is not None:
                        base_entry["family"] = "typeinfo_1arg_atexit"
                        base_entry["auto_emittable"] = True
                        details.update(ctor_info)
                        details.update(cleanup_info)
                    else:
                        base_entry["family"] = "thiscall_ctor_atexit"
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
            ti12_details: dict[str, Any] = {
                "variant": "12arg_static",
                "arg_count": 12,
                "args": [hex32(v) for v in push_imms],
                "obj_va": hex32(obj_va),
                "ctor_va": hex32(ctor_va),
            }
            ctor_info = _inspect_typeinfo_12arg_ctor(pe, md, ctor_va, inspect_cache)
            if ctor_info is not None:
                base_entry["auto_emittable"] = True
                ti12_details.update(ctor_info)
            base_entry["details"] = ti12_details
            return base_entry

    # 8. Pure-leaf descriptor quad initializer:
    #   call getter_va (mov eax, imm32 ; ret)
    #   mov dword ptr [dst+0], imm0 ; mov [dst+4], imm1 ; mov [dst+8], imm2 ; mov [dst+12], eax ; ret
    if (
        n == 6
        and insns[0].mnemonic == "call"
        and len(insns[0].operands) == 1
        and all(insns[i].mnemonic == "mov" and len(insns[i].operands) == 2 for i in range(1, 5))
    ):
        getter_va = _is_imm(insns[0].operands[0])
        dst0 = _is_abs_mem(insns[1].operands[0], 4)
        dst1 = _is_abs_mem(insns[2].operands[0], 4)
        dst2 = _is_abs_mem(insns[3].operands[0], 4)
        dst3 = _is_abs_mem(insns[4].operands[0], 4)
        imm0 = _is_imm(insns[1].operands[1])
        imm1 = _is_imm(insns[2].operands[1])
        imm2 = _is_imm(insns[3].operands[1])
        if (
            getter_va is not None
            and dst0 is not None
            and dst1 == dst0 + 4
            and dst2 == dst0 + 8
            and dst3 == dst0 + 12
            and imm0 is not None
            and imm1 is not None
            and imm2 is not None
            and _is_reg(insns[4].operands[1], X86_REG_EAX) is not None
        ):
            getter_info = _inspect_imm32_getter(pe, md, getter_va, inspect_cache)
            if getter_info is not None:
                base_entry["family"] = "descriptor_quad_init"
                base_entry["auto_emittable"] = True
                base_entry["details"] = {
                    "dst_va": hex32(dst0),
                    "imm0": hex32(imm0),
                    "imm1": hex32(imm1),
                    "imm2": hex32(imm2),
                    **getter_info,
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
        inspect_cache: dict[tuple[str, int], Any] = {}

        for off in range(0, total_entries * 4, 4):
            target_va = struct.unpack_from("<I", table_raw, off)[0]
            if target_va == 0:
                continue
            slot_va = table_start + off
            entry = classify_slot(pe, md, iat_map, slot_va, target_va, inspect_cache=inspect_cache)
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
    typeinfo_variant: str = "all",
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Select compatible auto-emittable slots for profile emission."""
    if offset < 0:
        raise ValueError(f"offset must be >= 0, got {offset}")
    if limit is not None and limit < 0:
        raise ValueError(f"limit must be >= 0, got {limit}")
    fam_set = set(families)
    explicit_atexit_only = fam_set == {"atexit_only"}

    selected: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    # Track VA byte ownership to prevent conflicting widths on the same global VA.
    va_widths: dict[int, int] = {}
    atexit_va_seen: int | None = None
    free_va_seen: int | None = None
    ti4_base_ctor_seen: int | None = None
    ti4_init_flag_seen: int | None = None
    ti4_list_head_seen: int | None = None
    ti1_base_ctor_seen: int | None = None
    ti1_list_head_seen: int | None = None

    for slot in census["slots"]:
        fam = slot["family"]
        if fam not in fam_set or not slot["auto_emittable"]:
            continue
        if slot["target_va"] in seen_targets:
            continue

        d = slot["details"]
        if fam == "typeinfo_register" and typeinfo_variant != "all":
            if d.get("variant") != typeinfo_variant:
                continue

        # When combining families, prefer atexit_only slots with noop cleanups so
        # run_registered_cleanups=true can verify every single cleanup end-to-end.
        if fam == "atexit_only" and not explicit_atexit_only and d.get("cleanup_kind") != "noop":
            continue

        uses_atexit = fam in ("tls_alloc_atexit", "atexit_only", "cs_init_atexit", "typeinfo_1arg_atexit") or (
            fam == "typeinfo_register" and d.get("variant") == "4arg_atexit"
        )
        # Ensure a single consistent atexit VA across the batch.
        if uses_atexit:
            av = parse_int(d["atexit_va"])
            if atexit_va_seen is not None and av != atexit_va_seen:
                continue

        if fam == "cs_init_atexit" and d.get("cleanup_kind") == "delete_and_free_if_ne":
            fv = parse_int(d["free_va"])
            if free_va_seen is not None and fv != free_va_seen:
                continue

        if fam == "typeinfo_register" and d.get("variant") == "4arg_atexit":
            bcv = parse_int(d["base_ctor_va"])
            ifv = parse_int(d["init_flag_va"])
            lhv = parse_int(d["list_head_va"])
            if ti4_base_ctor_seen is not None and bcv != ti4_base_ctor_seen:
                continue
            if ti4_init_flag_seen is not None and ifv != ti4_init_flag_seen:
                continue
            if ti4_list_head_seen is not None and lhv != ti4_list_head_seen:
                continue

        if fam == "typeinfo_1arg_atexit":
            bcv = parse_int(d["base_ctor_va"])
            lhv = parse_int(d["list_head_va"])
            if ti1_base_ctor_seen is not None and bcv != ti1_base_ctor_seen:
                continue
            if ti1_list_head_seen is not None and lhv != ti1_list_head_seen:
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
        elif fam == "cs_init_atexit" and d.get("cleanup_kind") == "delete_and_free_if_ne":
            needed_globals.append((parse_int(d["free_ptr_va"]), 4))
            needed_globals.append((parse_int(d["free_cmp_va"]), 4))
        elif fam == "typeinfo_register" and d.get("variant") == "4arg_atexit":
            needed_globals.append((parse_int(d["init_flag_va"]), 1))
            needed_globals.append((parse_int(d["list_head_va"]), 4))
        elif fam == "typeinfo_1arg_atexit":
            needed_globals.append((parse_int(d["list_head_va"]), 4))

        conflict = False
        for gva, gw in needed_globals:
            if gva in va_widths and va_widths[gva] != gw:
                conflict = True
                break
        if conflict:
            continue

        for gva, gw in needed_globals:
            va_widths[gva] = gw
        if uses_atexit:
            atexit_va_seen = parse_int(d["atexit_va"])
        if fam == "cs_init_atexit" and d.get("cleanup_kind") == "delete_and_free_if_ne":
            free_va_seen = parse_int(d["free_va"])
        if fam == "typeinfo_register" and d.get("variant") == "4arg_atexit":
            ti4_base_ctor_seen = parse_int(d["base_ctor_va"])
            ti4_init_flag_seen = parse_int(d["init_flag_va"])
            ti4_list_head_seen = parse_int(d["list_head_va"])
        if fam == "typeinfo_1arg_atexit":
            ti1_base_ctor_seen = parse_int(d["base_ctor_va"])
            ti1_list_head_seen = parse_int(d["list_head_va"])
        seen_targets.add(slot["target_va"])
        selected.append(slot)

    if offset:
        selected = selected[offset:]
    if limit is not None:
        selected = selected[:limit]
    return selected


def _camel_ops_name(profile_name: str) -> str:
    parts = [p for p in profile_name.replace("-", "_").split("_") if p]
    if not parts:
        return "BulkAutoOps"
    return "".join(p[:1].upper() + p[1:] for p in parts) + "Ops"


def emit_declarative_profile(
    census: dict[str, Any],
    out_dir: Path,
    profile_name: str,
    families: list[str],
    limit: int | None = None,
    typeinfo_variant: str = "all",
    offset: int = 0,
) -> dict[str, Any]:
    """Emit `<profile_name>.hpp`, `<profile_name>.cpp`, `fixture_entry.cpp`, and `profile.json`."""
    selected = _select_emittable_slots(
        census,
        families,
        limit,
        typeinfo_variant=typeinfo_variant,
        offset=offset,
    )
    if not selected:
        raise ValueError(
            f"no auto-emittable slots matched families={families}, offset={offset}, limit={limit}"
        )

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    has_tls = any(s["family"] == "tls_alloc_atexit" for s in selected)
    has_cs = any(s["family"] == "cs_init_atexit" for s in selected)
    has_cs_free = any(
        s["family"] == "cs_init_atexit" and s["details"].get("cleanup_kind") == "delete_and_free_if_ne"
        for s in selected
    )
    has_ti12 = any(
        s["family"] == "typeinfo_register" and s["details"].get("variant") == "12arg_static"
        for s in selected
    )
    has_ti4 = any(
        s["family"] == "typeinfo_register" and s["details"].get("variant") == "4arg_atexit"
        for s in selected
    )
    has_ti1 = any(s["family"] == "typeinfo_1arg_atexit" for s in selected)
    has_ti1_inline = any(
        s["family"] == "typeinfo_1arg_atexit" and s["details"].get("variant") == "1arg_inline"
        for s in selected
    )
    has_ti1_helper = any(
        s["family"] == "typeinfo_1arg_atexit" and s["details"].get("variant") == "1arg_helper"
        for s in selected
    )
    has_dq = any(s["family"] == "descriptor_quad_init" for s in selected)
    if has_ti4 and has_ti1:
        raise ValueError(
            "typeinfo_register (4arg_atexit) and typeinfo_1arg_atexit share list_head_va; "
            "emit them in separate profiles"
        )
    has_atexit = any(
        s["family"] in ("tls_alloc_atexit", "atexit_only", "cs_init_atexit", "typeinfo_1arg_atexit")
        or (s["family"] == "typeinfo_register" and s["details"].get("variant") == "4arg_atexit")
        for s in selected
    )
    has_ops = has_atexit or has_tls or has_cs or has_ti4 or has_ti1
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
    buffers_meta: dict[str, dict[str, Any]] = {}
    slot_plans: list[dict[str, Any]] = []

    # Shared helper registries (deduplicated per VA, uniquely named per profile to avoid CMake ODR collisions).
    cs_init_helpers: dict[str, dict[str, Any]] = {}
    cs_delete_helpers: dict[str, dict[str, Any]] = {}
    cs_virtual_vas: list[str] = []
    cs_va_to_idx: dict[str, int] = {}

    ti12_ctors: dict[str, dict[str, Any]] = {}
    ti12_buf_names: list[str] = []

    ti4_prepends: dict[str, dict[str, Any]] = {}
    ti4_unlinks: dict[str, dict[str, Any]] = {}
    ti4_base_ctors: dict[str, dict[str, Any]] = {}
    ti4_sub_ctors: dict[str, dict[str, Any]] = {}
    ti4_dtors: dict[str, dict[str, Any]] = {}
    ti4_virtual_vas: list[str] = []
    ti4_va_to_idx: dict[str, int] = {}
    ti4_va_to_buf: dict[str, str] = {}

    ti1_inline_ctors: dict[str, dict[str, Any]] = {}
    ti1_inline_dtors: dict[str, dict[str, Any]] = {}
    ti1_base_dtors: dict[str, dict[str, Any]] = {}
    ti1_helper_ctors: dict[str, dict[str, Any]] = {}
    ti1_helper_dtors: dict[str, dict[str, Any]] = {}
    ti1_prepends: dict[str, dict[str, Any]] = {}
    ti1_unlinks: dict[str, dict[str, Any]] = {}
    ti1_20_vas: list[str] = []
    ti1_20_va_to_idx: dict[str, int] = {}
    ti1_24_vas: list[str] = []
    ti1_24_va_to_idx: dict[str, int] = {}
    dq_getters: dict[str, dict[str, Any]] = {}
    dq_buf_names: list[str] = []

    def ensure_ti4_node(va_hex: str) -> int:
        if va_hex not in ti4_va_to_idx:
            idx = len(ti4_virtual_vas)
            ti4_va_to_idx[va_hex] = idx
            ti4_virtual_vas.append(va_hex)
            bname = f"buf_ti4_{parse_int(va_hex):08x}"
            ti4_va_to_buf[va_hex] = bname
            buffers_meta[bname] = {"va": va_hex, "size": "0x38", "fill": 0}
        return ti4_va_to_idx[va_hex]

    tls_alloc_iat: str | None = None
    tls_alloc_sym: str | None = None
    tls_free_iat: str | None = None
    tls_free_sym: str | None = None
    init_cs_iat: str | None = None
    init_cs_sym: str | None = None
    init_cs_spin_iat: str | None = None
    init_cs_spin_sym: str | None = None
    delete_cs_iat: str | None = None
    delete_cs_sym: str | None = None
    free_va: str | None = None
    ti4_base_ctor_va: str | None = None
    ti4_init_flag_global: str | None = None
    ti4_list_head_global: str | None = None
    ti1_base_ctor_va: str | None = None
    ti1_list_head_global: str | None = None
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
        elif fam == "cs_init_atexit":
            atexit_va = d["atexit_va"]
            init_cs_iat = d["init_cs_iat"]
            init_cs_sym = d["init_cs_symbol"]
            init_cs_spin_iat = d["init_cs_spin_iat"]
            init_cs_spin_sym = d["init_cs_spin_symbol"]
            delete_cs_iat = d["delete_cs_iat"]
            delete_cs_sym = d["delete_cs_symbol"]

            obj_va_hex = d["obj_va"]
            if obj_va_hex not in cs_va_to_idx:
                cs_va_to_idx[obj_va_hex] = len(cs_virtual_vas)
                cs_virtual_vas.append(obj_va_hex)
            plan["cs_idx"] = cs_va_to_idx[obj_va_hex]
            plan["obj_va"] = obj_va_hex
            plan["spin_count"] = int(d["spin_count"])

            ctor_va_hex = d["ctor_va"]
            if ctor_va_hex not in cs_init_helpers:
                ci_va = parse_int(ctor_va_hex)
                ci_reg = f"cs_init_{ci_va:08x}"
                ci_sym = f"recovered_{profile_name}_cs_init_{ci_va:08x}"
                cs_init_helpers[ctor_va_hex] = {"reg": ci_reg, "sym": ci_sym}
                regions[ci_reg] = {
                    "start": d["ctor_va"],
                    "end": d["ctor_end_va"],
                    "sha256": d["ctor_sha256"],
                }
                linked_checks.append({"region": ci_reg, "symbol": f"_{ci_sym}"})
            plan["cs_init_sym"] = cs_init_helpers[ctor_va_hex]["sym"]

            dtor_va_hex = d["dtor_va"]
            if dtor_va_hex not in cs_delete_helpers:
                cd_va = parse_int(dtor_va_hex)
                cd_reg = f"cs_delete_{cd_va:08x}"
                cd_sym = f"recovered_{profile_name}_cs_delete_{cd_va:08x}"
                cs_delete_helpers[dtor_va_hex] = {"reg": cd_reg, "sym": cd_sym}
                regions[cd_reg] = {
                    "start": d["dtor_va"],
                    "end": d["dtor_end_va"],
                    "sha256": d["dtor_sha256"],
                }
                linked_checks.append({"region": cd_reg, "symbol": f"_{cd_sym}"})
            plan["cs_delete_sym"] = cs_delete_helpers[dtor_va_hex]["sym"]

            cva = parse_int(d["cleanup_va"])
            c_reg = f"cleanup_cs_{cva:08x}"
            c_sym = f"recovered_{c_reg}"
            plan["cleanup_va"] = d["cleanup_va"]
            plan["cleanup_reg"] = c_reg
            plan["cleanup_sym"] = c_sym
            plan["cleanup_kind"] = d["cleanup_kind"]
            if c_reg not in regions:
                regions[c_reg] = {
                    "start": d["cleanup_va"],
                    "end": d["cleanup_end_va"],
                    "sha256": d["cleanup_sha256"],
                }
                linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})
            if d["cleanup_kind"] == "delete_and_free_if_ne":
                free_va = d["free_va"]
                plan["free_ptr_global"] = ensure_global(d["free_ptr_va"], 4, is_output=False)
                plan["free_cmp_global"] = ensure_global(d["free_cmp_va"], 4, is_output=False)
        elif fam == "typeinfo_register" and d.get("variant") == "12arg_static":
            plan["variant"] = "12arg_static"
            ctor_va_hex = d["ctor_va"]
            if ctor_va_hex not in ti12_ctors:
                c_va = parse_int(ctor_va_hex)
                c_reg = f"typeinfo_12arg_ctor_{c_va:08x}"
                c_sym = f"recovered_{profile_name}_ti12_ctor_{c_va:08x}"
                ti12_ctors[ctor_va_hex] = {
                    "reg": c_reg,
                    "sym": c_sym,
                    "field_sources": d["field_sources"],
                }
                regions[c_reg] = {
                    "start": d["ctor_va"],
                    "end": d["ctor_end_va"],
                    "sha256": d["ctor_sha256"],
                }
                linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})
            plan["ctor_sym"] = ti12_ctors[ctor_va_hex]["sym"]
            # Reverse push_imms (right-to-left stack push order -> arg0..arg11).
            plan["call_args"] = [parse_int(v) for v in reversed(d["args"])]
            obj_va_hex = d["obj_va"]
            bname = f"buf_ti12_{parse_int(obj_va_hex):08x}"
            buffers_meta[bname] = {"va": obj_va_hex, "size": "0x30", "fill": 0xAA}
            plan["buf_name"] = bname
            plan["obj_va"] = obj_va_hex
            plan["ti12_idx"] = len(ti12_buf_names)
            ti12_buf_names.append(bname)
        elif fam == "typeinfo_register" and d.get("variant") == "4arg_atexit":
            plan["variant"] = "4arg_atexit"
            atexit_va = d["atexit_va"]
            ti4_base_ctor_va = d["base_ctor_va"]
            ti4_init_flag_global = ensure_global(d["init_flag_va"], 1, is_output=True)
            ti4_list_head_global = ensure_global(d["list_head_va"], 4, is_output=True)

            # Register prepend, unlink, base ctor, optional subclass ctor, dtor.
            p_va_hex = d["prepend_va"]
            if p_va_hex not in ti4_prepends:
                pva = parse_int(p_va_hex)
                p_reg = f"ti4_prepend_{pva:08x}"
                p_sym = f"recovered_{profile_name}_ti4_prepend_{pva:08x}"
                ti4_prepends[p_va_hex] = {"reg": p_reg, "sym": p_sym}
                regions[p_reg] = {
                    "start": d["prepend_va"],
                    "end": d["prepend_end_va"],
                    "sha256": d["prepend_sha256"],
                }
                linked_checks.append({"region": p_reg, "symbol": f"_{p_sym}"})

            u_va_hex = d["unlink_va"]
            if u_va_hex not in ti4_unlinks:
                uva = parse_int(u_va_hex)
                u_reg = f"ti4_unlink_{uva:08x}"
                u_sym = f"recovered_{profile_name}_ti4_unlink_{uva:08x}"
                ti4_unlinks[u_va_hex] = {"reg": u_reg, "sym": u_sym}
                regions[u_reg] = {
                    "start": d["unlink_va"],
                    "end": d["unlink_end_va"],
                    "sha256": d["unlink_sha256"],
                }
                linked_checks.append({"region": u_reg, "symbol": f"_{u_sym}"})

            bc_va_hex = d["ctor_va"]
            if bc_va_hex not in ti4_base_ctors:
                bcva = parse_int(bc_va_hex)
                bc_reg = f"ti4_ctor_{bcva:08x}"
                bc_sym = f"recovered_{profile_name}_ti4_ctor_{bcva:08x}"
                ti4_base_ctors[bc_va_hex] = {
                    "reg": bc_reg,
                    "sym": bc_sym,
                    "vtable_va": parse_int(d["vtable_va"]),
                    "prepend_sym": ti4_prepends[p_va_hex]["sym"],
                }
                regions[bc_reg] = {
                    "start": d["ctor_va"],
                    "end": d["ctor_end_va"],
                    "sha256": d["ctor_sha256"],
                }
                linked_checks.append({"region": bc_reg, "symbol": f"_{bc_sym}"})

            if d["ctor_kind"] == "subclass":
                sc_va_hex = d["sub_ctor_va"]
                if sc_va_hex not in ti4_sub_ctors:
                    scva = parse_int(sc_va_hex)
                    sc_reg = f"ti4_subctor_{scva:08x}"
                    sc_sym = f"recovered_{profile_name}_ti4_subctor_{scva:08x}"
                    ti4_sub_ctors[sc_va_hex] = {
                        "reg": sc_reg,
                        "sym": sc_sym,
                        "base_sym": ti4_base_ctors[bc_va_hex]["sym"],
                        "sub_vtable_va": parse_int(d["sub_vtable_va"]),
                    }
                    regions[sc_reg] = {
                        "start": d["sub_ctor_va"],
                        "end": d["sub_ctor_end_va"],
                        "sha256": d["sub_ctor_sha256"],
                    }
                    linked_checks.append({"region": sc_reg, "symbol": f"_{sc_sym}"})
                plan["ctor_sym"] = ti4_sub_ctors[sc_va_hex]["sym"]
            else:
                plan["ctor_sym"] = ti4_base_ctors[bc_va_hex]["sym"]

            dt_va_hex = d["dtor_va"]
            if dt_va_hex not in ti4_dtors:
                dtva = parse_int(dt_va_hex)
                dt_reg = f"ti4_dtor_{dtva:08x}"
                dt_sym = f"recovered_{profile_name}_ti4_dtor_{dtva:08x}"
                ti4_dtors[dt_va_hex] = {
                    "reg": dt_reg,
                    "sym": dt_sym,
                    "vtable_va": parse_int(d["vtable_va"]),
                    "dtor_vtable_va": parse_int(d["dtor_vtable_va"]),
                    "unlink_sym": ti4_unlinks[u_va_hex]["sym"],
                }
                regions[dt_reg] = {
                    "start": d["dtor_va"],
                    "end": d["dtor_end_va"],
                    "sha256": d["dtor_sha256"],
                }
                linked_checks.append({"region": dt_reg, "symbol": f"_{dt_sym}"})
            plan["dtor_sym"] = ti4_dtors[dt_va_hex]["sym"]

            cva = parse_int(d["cleanup_va"])
            c_reg = f"cleanup_ti4_{cva:08x}"
            c_sym = f"recovered_{c_reg}"
            plan["cleanup_va"] = d["cleanup_va"]
            plan["cleanup_reg"] = c_reg
            plan["cleanup_sym"] = c_sym
            if c_reg not in regions:
                regions[c_reg] = {
                    "start": d["cleanup_va"],
                    "end": d["cleanup_end_va"],
                    "sha256": d["cleanup_sha256"],
                }
                linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})

            # args push order: [arg4, arg3, parent_va, info_ptr_va]
            plan["arg4"] = parse_int(d["args"][0])
            plan["arg3"] = parse_int(d["args"][1])
            plan["parent_va"] = d["args"][2]
            plan["info_ptr"] = parse_int(d["args"][3])
            plan["obj_va"] = d["obj_va"]
            plan["node_idx"] = ensure_ti4_node(d["obj_va"])
            plan["parent_idx"] = ensure_ti4_node(d["args"][2])
            plan["buf_name"] = ti4_va_to_buf[d["obj_va"]]
        elif fam == "typeinfo_1arg_atexit":
            variant = d["variant"]
            plan["variant"] = variant
            atexit_va = d["atexit_va"]
            ti1_base_ctor_va = d["base_ctor_va"]
            ti1_list_head_global = ensure_global(d["list_head_va"], 4, is_output=True)
            plan["info_ptr"] = parse_int(d["args"][0])
            obj_va_hex = d["obj_va"]
            plan["obj_va"] = obj_va_hex

            if variant == "1arg_inline":
                if obj_va_hex not in ti1_20_va_to_idx:
                    ti1_20_va_to_idx[obj_va_hex] = len(ti1_20_vas)
                    ti1_20_vas.append(obj_va_hex)
                plan["node_idx"] = ti1_20_va_to_idx[obj_va_hex]
                bname = f"buf_ti1_{parse_int(obj_va_hex):08x}"
                buffers_meta[bname] = {"va": obj_va_hex, "size": "0x14", "fill": 0}
                plan["buf_name"] = bname

                bd_va_hex = d["base_dtor_va"]
                if bd_va_hex not in ti1_base_dtors:
                    bdva = parse_int(bd_va_hex)
                    bd_reg = f"ti1_base_dtor_{bdva:08x}"
                    bd_sym = f"recovered_{profile_name}_ti1_base_dtor_{bdva:08x}"
                    ti1_base_dtors[bd_va_hex] = {
                        "reg": bd_reg,
                        "sym": bd_sym,
                        "dtor_vtable_va": parse_int(d["dtor_vtable_va"]),
                    }
                    regions[bd_reg] = {
                        "start": d["base_dtor_va"],
                        "end": d["base_dtor_end_va"],
                        "sha256": d["base_dtor_sha256"],
                    }
                    linked_checks.append({"region": bd_reg, "symbol": f"_{bd_sym}"})

                c_va_hex = d["ctor_va"]
                if c_va_hex not in ti1_inline_ctors:
                    cva = parse_int(c_va_hex)
                    c_reg = f"ti1_inline_ctor_{cva:08x}"
                    c_sym = f"recovered_{profile_name}_ti1_inline_ctor_{cva:08x}"
                    ti1_inline_ctors[c_va_hex] = {
                        "reg": c_reg,
                        "sym": c_sym,
                        "vtable_va": parse_int(d["vtable_va"]),
                    }
                    regions[c_reg] = {
                        "start": d["ctor_va"],
                        "end": d["ctor_end_va"],
                        "sha256": d["ctor_sha256"],
                    }
                    linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})
                plan["ctor_sym"] = ti1_inline_ctors[c_va_hex]["sym"]

                dt_va_hex = d["dtor_va"]
                if dt_va_hex not in ti1_inline_dtors:
                    dtva = parse_int(dt_va_hex)
                    dt_reg = f"ti1_inline_dtor_{dtva:08x}"
                    dt_sym = f"recovered_{profile_name}_ti1_inline_dtor_{dtva:08x}"
                    ti1_inline_dtors[dt_va_hex] = {
                        "reg": dt_reg,
                        "sym": dt_sym,
                        "vtable_va": parse_int(d["vtable_va"]),
                        "base_dtor_sym": ti1_base_dtors[bd_va_hex]["sym"],
                    }
                    regions[dt_reg] = {
                        "start": d["dtor_va"],
                        "end": d["dtor_end_va"],
                        "sha256": d["dtor_sha256"],
                    }
                    linked_checks.append({"region": dt_reg, "symbol": f"_{dt_sym}"})
                plan["dtor_sym"] = ti1_inline_dtors[dt_va_hex]["sym"]
            else:
                if obj_va_hex not in ti1_24_va_to_idx:
                    ti1_24_va_to_idx[obj_va_hex] = len(ti1_24_vas)
                    ti1_24_vas.append(obj_va_hex)
                plan["node_idx"] = ti1_24_va_to_idx[obj_va_hex]
                bname = f"buf_ti1_{parse_int(obj_va_hex):08x}"
                buffers_meta[bname] = {"va": obj_va_hex, "size": "0x18", "fill": 0}
                plan["buf_name"] = bname

                p_va_hex = d["prepend_va"]
                if p_va_hex not in ti1_prepends:
                    pva = parse_int(p_va_hex)
                    p_reg = f"ti1_prepend_{pva:08x}"
                    p_sym = f"recovered_{profile_name}_ti1_prepend_{pva:08x}"
                    ti1_prepends[p_va_hex] = {"reg": p_reg, "sym": p_sym}
                    regions[p_reg] = {
                        "start": d["prepend_va"],
                        "end": d["prepend_end_va"],
                        "sha256": d["prepend_sha256"],
                    }
                    linked_checks.append({"region": p_reg, "symbol": f"_{p_sym}"})

                u_va_hex = d["unlink_va"]
                if u_va_hex not in ti1_unlinks:
                    uva = parse_int(u_va_hex)
                    u_reg = f"ti1_unlink_{uva:08x}"
                    u_sym = f"recovered_{profile_name}_ti1_unlink_{uva:08x}"
                    ti1_unlinks[u_va_hex] = {"reg": u_reg, "sym": u_sym}
                    regions[u_reg] = {
                        "start": d["unlink_va"],
                        "end": d["unlink_end_va"],
                        "sha256": d["unlink_sha256"],
                    }
                    linked_checks.append({"region": u_reg, "symbol": f"_{u_sym}"})

                c_va_hex = d["ctor_va"]
                if c_va_hex not in ti1_helper_ctors:
                    cva = parse_int(c_va_hex)
                    c_reg = f"ti1_helper_ctor_{cva:08x}"
                    c_sym = f"recovered_{profile_name}_ti1_helper_ctor_{cva:08x}"
                    ti1_helper_ctors[c_va_hex] = {
                        "reg": c_reg,
                        "sym": c_sym,
                        "vtable_va": parse_int(d["vtable_va"]),
                        "prepend_sym": ti1_prepends[p_va_hex]["sym"],
                    }
                    regions[c_reg] = {
                        "start": d["ctor_va"],
                        "end": d["ctor_end_va"],
                        "sha256": d["ctor_sha256"],
                    }
                    linked_checks.append({"region": c_reg, "symbol": f"_{c_sym}"})
                plan["ctor_sym"] = ti1_helper_ctors[c_va_hex]["sym"]

                dt_va_hex = d["dtor_va"]
                if dt_va_hex not in ti1_helper_dtors:
                    dtva = parse_int(dt_va_hex)
                    dt_reg = f"ti1_helper_dtor_{dtva:08x}"
                    dt_sym = f"recovered_{profile_name}_ti1_helper_dtor_{dtva:08x}"
                    ti1_helper_dtors[dt_va_hex] = {
                        "reg": dt_reg,
                        "sym": dt_sym,
                        "vtable_va": parse_int(d["vtable_va"]),
                        "dtor_vtable_va": parse_int(d["dtor_vtable_va"]),
                        "unlink_sym": ti1_unlinks[u_va_hex]["sym"],
                    }
                    regions[dt_reg] = {
                        "start": d["dtor_va"],
                        "end": d["dtor_end_va"],
                        "sha256": d["dtor_sha256"],
                    }
                    linked_checks.append({"region": dt_reg, "symbol": f"_{dt_sym}"})
                plan["dtor_sym"] = ti1_helper_dtors[dt_va_hex]["sym"]

            clva = parse_int(d["cleanup_va"])
            cl_reg = f"cleanup_ti1_{clva:08x}"
            cl_sym = f"recovered_{cl_reg}"
            plan["cleanup_va"] = d["cleanup_va"]
            plan["cleanup_reg"] = cl_reg
            plan["cleanup_sym"] = cl_sym
            if cl_reg not in regions:
                regions[cl_reg] = {
                    "start": d["cleanup_va"],
                    "end": d["cleanup_end_va"],
                    "sha256": d["cleanup_sha256"],
                }
                linked_checks.append({"region": cl_reg, "symbol": f"_{cl_sym}"})
        elif fam == "descriptor_quad_init":
            g_va_hex = d["getter_va"]
            if g_va_hex not in dq_getters:
                gva = parse_int(g_va_hex)
                g_reg = f"getter_imm32_{gva:08x}"
                g_sym = f"recovered_{profile_name}_getter_{gva:08x}"
                dq_getters[g_va_hex] = {
                    "reg": g_reg,
                    "sym": g_sym,
                    "ret_val": parse_int(d["getter_ret_val"]),
                }
                regions[g_reg] = {
                    "start": d["getter_va"],
                    "end": d["getter_end_va"],
                    "sha256": d["getter_sha256"],
                }
                linked_checks.append({"region": g_reg, "symbol": f"_{g_sym}"})
            plan["getter_sym"] = dq_getters[g_va_hex]["sym"]
            plan["imm0"] = parse_int(d["imm0"])
            plan["imm1"] = parse_int(d["imm1"])
            plan["imm2"] = parse_int(d["imm2"])
            dst_va_hex = d["dst_va"]
            bname = f"buf_quad_{parse_int(dst_va_hex):08x}"
            buffers_meta[bname] = {"va": dst_va_hex, "size": "0x10", "fill": 0xAA}
            plan["buf_name"] = bname
            plan["dst_va"] = dst_va_hex
            plan["dq_idx"] = len(dq_buf_names)
            dq_buf_names.append(bname)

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
    if has_cs:
        assert init_cs_iat and init_cs_sym and init_cs_spin_iat and init_cs_spin_sym and delete_cs_iat and delete_cs_sym
        imports_dict["init_cs"] = {"iat_va": init_cs_iat, "symbol": init_cs_sym}
        imports_dict["init_cs_spin"] = {"iat_va": init_cs_spin_iat, "symbol": init_cs_spin_sym}
        imports_dict["delete_cs"] = {"iat_va": delete_cs_iat, "symbol": delete_cs_sym}
        stubs_dict["init_cs"] = {
            "import": "init_cs",
            "stdcall_bytes": 4,
            "event_id": "0xf0000003",
            "trace_args": [0],
            "return": 0,
        }
        stubs_dict["init_cs_spin"] = {
            "import": "init_cs_spin",
            "stdcall_bytes": 8,
            "event_id": "0xf0000004",
            "trace_args": [0, 1],
            "return": 1,
        }
        stubs_dict["delete_cs"] = {
            "import": "delete_cs",
            "stdcall_bytes": 4,
            "event_id": "0xf0000005",
            "trace_args": [0],
            "return": 0,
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
    if has_cs_free:
        assert free_va is not None
        stubs_dict["free_memory"] = {
            "address": free_va,
            "stdcall_bytes": 0,
            "event_id": "0xf0000020",
            "trace_args": [0],
            "return": 0,
        }
    if has_ti4 or has_ti1:
        bc_va = ti4_base_ctor_va if has_ti4 else ti1_base_ctor_va
        assert bc_va is not None
        stubs_dict["type_info_base_ctor"] = {
            "address": bc_va,
            "stdcall_bytes": 4,
            "event_id": "0xf0000030",
            "trace_args": [0],
            "return": 0,
        }

    # Build extract list.
    tls_count = sum(1 for p in slot_plans if p["family"] == "tls_alloc_atexit")
    cs_count = sum(1 for p in slot_plans if p["family"] == "cs_init_atexit")
    ti12_count = sum(1 for p in slot_plans if p["family"] == "typeinfo_register" and p.get("variant") == "12arg_static")
    ti4_count = sum(1 for p in slot_plans if p["family"] == "typeinfo_register" and p.get("variant") == "4arg_atexit")
    ti1_inline_count = sum(1 for p in slot_plans if p["family"] == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_inline")
    ti1_helper_count = sum(1 for p in slot_plans if p["family"] == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_helper")
    ti1_count = ti1_inline_count + ti1_helper_count
    dq_count = sum(1 for p in slot_plans if p["family"] == "descriptor_quad_init")
    atexit_count = sum(
        1
        for p in slot_plans
        if p["family"] in ("tls_alloc_atexit", "atexit_only", "cs_init_atexit", "typeinfo_1arg_atexit")
        or (p["family"] == "typeinfo_register" and p.get("variant") == "4arg_atexit")
    )
    max_trace = max(32, tls_count * 4 + cs_count * 8 + (ti4_count + ti1_count) * 4 + atexit_count * 2 + 16)

    extract: list[dict[str, Any]] = [
        {"kind": "global", "name": gname} for gname in output_global_names
    ]
    for p in slot_plans:
        if p["family"] == "typeinfo_register" and p.get("variant") == "12arg_static":
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": 0, "count": 12})
        elif p["family"] == "typeinfo_register" and p.get("variant") == "4arg_atexit":
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": 0, "count": 1})
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": "0x14", "count": 1})
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": "0x28", "count": 2})
        elif p["family"] == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_inline":
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": 0, "count": 1})
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": "0x08", "count": 1})
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": "0x10", "count": 1})
        elif p["family"] == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_helper":
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": 0, "count": 1})
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": "0x08", "count": 1})
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": "0x10", "count": 2})
        elif p["family"] == "descriptor_quad_init":
            extract.append({"kind": "buffer_u32", "name": p["buf_name"], "offset": 0, "count": 4})
    if has_tls:
        extract.append({"kind": "call_count", "name": "tls_alloc"})
        extract.append({"kind": "call_count", "name": "tls_free"})
    if has_cs:
        extract.append({"kind": "call_count", "name": "init_cs"})
        extract.append({"kind": "call_count", "name": "init_cs_spin"})
        extract.append({"kind": "call_count", "name": "delete_cs"})
    if has_cs_free:
        extract.append({"kind": "call_count", "name": "free_memory"})
    if has_ti4 or has_ti1:
        extract.append({"kind": "call_count", "name": "type_info_base_ctor"})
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
    scenario_ti12_seeds: list[int] = [0x11111111, 0x22222222, 0x33333333]

    # Track any delete_and_free_if_ne global pairs so scenario 0 exercises free and scenario 1 skips free.
    cs_free_pairs = [
        (p["free_ptr_global"], p["free_cmp_global"])
        for p in slot_plans
        if p["family"] == "cs_init_atexit" and p.get("cleanup_kind") == "delete_and_free_if_ne"
    ]

    for sc_idx, (sc_name, seed_base, tls_base, do_cleanup) in enumerate(scenario_specs):
        sc_globals: dict[str, int | str] = {}
        init_ints: dict[str, int] = {}
        for g_idx, (gname, gspec) in enumerate(globals_meta.items()):
            w = gspec["width"]
            if gname == ti4_init_flag_global:
                val = 1 if sc_idx == 1 else 0
                sc_globals[gname] = val
                init_ints[gname] = val
            elif gname in (ti4_list_head_global, ti1_list_head_global):
                val = 0
                sc_globals[gname] = hex32(val)
                init_ints[gname] = val
            elif w == 1:
                val = ((sc_idx * 37 + g_idx * 13 + 1) & 0x7F) | 1
                sc_globals[gname] = val
                init_ints[gname] = val
            else:
                val = (seed_base + (g_idx + 1) * 0x010103 + sc_idx * 0x1111) & 0xFFFFFFFF
                sc_globals[gname] = hex32(val)
                init_ints[gname] = val
        # In scenario 1, set free_ptr == free_cmp so conditional free branch is skipped.
        if sc_idx == 1:
            for ptr_g, cmp_g in cs_free_pairs:
                same_val = init_ints[cmp_g]
                sc_globals[ptr_g] = hex32(same_val)
                init_ints[ptr_g] = same_val
        scenario_init_maps.append(init_ints)

        sc_obj: dict[str, Any] = {
            "name": sc_name,
            "globals": sc_globals,
            "calls": calls_list,
            "run_registered_cleanups": do_cleanup,
        }
        mem_writes: list[dict[str, Any]] = []
        if has_ti12:
            first_ti12 = next(p for p in slot_plans if p["family"] == "typeinfo_register" and p.get("variant") == "12arg_static")
            first_va = parse_int(first_ti12["obj_va"])
            mem_writes.append(
                {"va": hex32(first_va + 0x2C), "width": 4, "value": hex32(scenario_ti12_seeds[sc_idx])}
            )
        if has_dq:
            first_dq = next(p for p in slot_plans if p["family"] == "descriptor_quad_init")
            first_dq_va = parse_int(first_dq["dst_va"])
            mem_writes.append(
                {"va": hex32(first_dq_va + 0x0C), "width": 4, "value": hex32(scenario_ti12_seeds[sc_idx])}
            )
        if mem_writes:
            sc_obj["memory_writes"] = mem_writes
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
    if buffers_meta:
        profile_obj["buffers"] = buffers_meta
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
    ops_struct_name = _camel_ops_name(profile_name)
    cs_storage_type = f"{ops_struct_name[:-3]}CriticalSectionStorage32"
    ti12_storage_type = f"{ops_struct_name[:-3]}TypeInfoStatic12Storage32"
    ti4_node_type = f"{ops_struct_name[:-3]}ClassInfoNode32"
    ti1_node20_type = f"{ops_struct_name[:-3]}TypeInfo1ArgNode32"
    ti1_node24_type = f"{ops_struct_name[:-3]}TypeInfo1ArgNode24_32"
    dq_storage_type = f"{ops_struct_name[:-3]}DescriptorQuad32"

    hpp_lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace win2win::recovered {",
        "",
    ]
    if has_cs:
        hpp_lines.extend(
            [
                f"struct {cs_storage_type} {{",
                "    std::uint32_t words[6];",
                "};",
                "",
                "#if defined(_M_IX86) || defined(__i386__)",
                f"static_assert(sizeof({cs_storage_type}) == 0x18 && alignof({cs_storage_type}) == 4);",
                "#endif",
                "",
            ]
        )
    if has_ti12:
        hpp_lines.extend(
            [
                f"struct {ti12_storage_type} {{",
                "    std::uint32_t words[12];",
                "};",
                "",
                "#if defined(_M_IX86) || defined(__i386__)",
                f"static_assert(sizeof({ti12_storage_type}) == 0x30 && alignof({ti12_storage_type}) == 4);",
                "#endif",
                "",
            ]
        )
    if has_ti4:
        hpp_lines.extend(
            [
                f"struct {ti4_node_type} {{",
                "    std::uint32_t vtable;",
                "    std::uint32_t info_ptr;",
                f"    {ti4_node_type}* next_registered;",
                "    std::uint32_t field_0c;",
                "    std::uint32_t field_10;",
                f"    {ti4_node_type}* parent;",
                "    std::uint32_t field_18;",
                "    std::uint16_t field_1c;",
                "    std::uint16_t field_1e;",
                "    std::uint32_t field_20;",
                "    std::uint32_t field_24;",
                f"    {ti4_node_type}* first_child;",
                f"    {ti4_node_type}* next_sibling;",
                "    std::uint32_t field_30;",
                "    std::uint32_t field_34;",
                "};",
                "",
                "#if defined(_M_IX86) || defined(__i386__)",
                f"static_assert(sizeof({ti4_node_type}) == 0x38 && alignof({ti4_node_type}) == 4);",
                f"static_assert(offsetof({ti4_node_type}, next_registered) == 0x08);",
                f"static_assert(offsetof({ti4_node_type}, parent) == 0x14);",
                f"static_assert(offsetof({ti4_node_type}, first_child) == 0x28);",
                f"static_assert(offsetof({ti4_node_type}, next_sibling) == 0x2C);",
                "#endif",
                "",
            ]
        )
    if has_ti1:
        hpp_lines.extend(
            [
                f"struct {ti1_node20_type} {{",
                "    std::uint32_t vtable;",
                "    std::uint32_t info_ptr;",
                f"    {ti1_node20_type}* next_registered;",
                "    std::uint32_t field_0c;",
                "    std::uint32_t field_10;",
                "};",
                "",
                "#if defined(_M_IX86) || defined(__i386__)",
                f"static_assert(sizeof({ti1_node20_type}) == 0x14 && alignof({ti1_node20_type}) == 4);",
                f"static_assert(offsetof({ti1_node20_type}, next_registered) == 0x08);",
                "#endif",
                "",
            ]
        )
    if has_ti1_helper:
        hpp_lines.extend(
            [
                f"struct {ti1_node24_type} {{",
                "    std::uint32_t vtable;",
                "    std::uint32_t info_ptr;",
                f"    {ti1_node20_type}* next_registered;",
                "    std::uint32_t field_0c;",
                "    std::uint32_t field_10;",
                "    std::uint32_t field_14;",
                "};",
                "",
                "#if defined(_M_IX86) || defined(__i386__)",
                f"static_assert(sizeof({ti1_node24_type}) == 0x18 && alignof({ti1_node24_type}) == 4);",
                f"static_assert(offsetof({ti1_node24_type}, next_registered) == 0x08);",
                "#endif",
                "",
            ]
        )
    if has_dq:
        hpp_lines.extend(
            [
                f"struct {dq_storage_type} {{",
                "    std::uint32_t words[4];",
                "};",
                "",
                "#if defined(_M_IX86) || defined(__i386__)",
                f"static_assert(sizeof({dq_storage_type}) == 0x10 && alignof({dq_storage_type}) == 4);",
                "#endif",
                "",
            ]
        )
    if has_ops:
        hpp_lines.append(f"struct {ops_struct_name} {{")
        if has_tls:
            hpp_lines.append("    std::uint32_t(__stdcall* tls_alloc)();")
            hpp_lines.append("    int(__stdcall* tls_free)(std::uint32_t);")
        if has_cs:
            hpp_lines.append("    void(__stdcall* init_cs)(void* cs);")
            hpp_lines.append("    int(__stdcall* init_cs_spin)(void* cs, std::uint32_t spin_count);")
            hpp_lines.append("    void(__stdcall* delete_cs)(void* cs);")
        if has_atexit:
            hpp_lines.append("    int(__cdecl* register_atexit)(void(__cdecl*)());")
        if has_cs_free:
            hpp_lines.append("    void(__cdecl* free_memory)(std::uint32_t ptr_val);")
        if has_ti4:
            hpp_lines.append(f"    void(__cdecl* type_info_base_ctor)({ti4_node_type}* node, std::uint32_t info_ptr);")
        if has_ti1:
            hpp_lines.append(f"    void(__cdecl* type_info_base_ctor)({ti1_node20_type}* node, std::uint32_t info_ptr);")
        hpp_lines.append("};")
        hpp_lines.append("")

    hpp_lines.append('extern "C" {')
    for info in cs_init_helpers.values():
        hpp_lines.append(
            f"{cs_storage_type}* __cdecl {info['sym']}("
            f"{cs_storage_type}* cs, const char* name, std::uint32_t spin_count, const {ops_struct_name}* ops);"
        )
    for info in cs_delete_helpers.values():
        hpp_lines.append(
            f"void __cdecl {info['sym']}({cs_storage_type}* cs, const {ops_struct_name}* ops);"
        )
    for info in ti12_ctors.values():
        arg_decls = ", ".join(f"std::uint32_t a{i}" for i in range(12))
        hpp_lines.append(f"{ti12_storage_type}* __cdecl {info['sym']}({ti12_storage_type}* obj, {arg_decls});")
    for info in ti4_prepends.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti4_node_type}** list_head, {ti4_node_type}* node);")
    for info in ti4_unlinks.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti4_node_type}** list_head, {ti4_node_type}* node);")
    for info in ti4_base_ctors.values():
        hpp_lines.append(
            f"{ti4_node_type}* __cdecl {info['sym']}("
            f"{ti4_node_type}* node, std::uint32_t info_ptr, {ti4_node_type}* parent, "
            f"std::uint32_t arg3, std::uint32_t arg4, std::uint8_t* init_flag, "
            f"{ti4_node_type}** list_head, const {ops_struct_name}* ops);"
        )
    for info in ti4_sub_ctors.values():
        hpp_lines.append(
            f"{ti4_node_type}* __cdecl {info['sym']}("
            f"{ti4_node_type}* node, std::uint32_t info_ptr, {ti4_node_type}* parent, "
            f"std::uint32_t arg3, std::uint32_t arg4, std::uint8_t* init_flag, "
            f"{ti4_node_type}** list_head, const {ops_struct_name}* ops);"
        )
    for info in ti4_dtors.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti4_node_type}* node, {ti4_node_type}** list_head);")
    for info in ti1_base_dtors.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti1_node20_type}* node);")
    for info in ti1_inline_ctors.values():
        hpp_lines.append(
            f"{ti1_node20_type}* __cdecl {info['sym']}("
            f"{ti1_node20_type}* node, std::uint32_t info_ptr, "
            f"{ti1_node20_type}** list_head, const {ops_struct_name}* ops);"
        )
    for info in ti1_inline_dtors.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti1_node20_type}* node, {ti1_node20_type}** list_head);")
    for info in ti1_prepends.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti1_node20_type}** list_head, {ti1_node20_type}* node);")
    for info in ti1_unlinks.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti1_node20_type}** list_head, {ti1_node20_type}* node);")
    for info in ti1_helper_ctors.values():
        hpp_lines.append(
            f"{ti1_node24_type}* __cdecl {info['sym']}("
            f"{ti1_node24_type}* node, std::uint32_t info_ptr, "
            f"{ti1_node20_type}** list_head, const {ops_struct_name}* ops);"
        )
    for info in ti1_helper_dtors.values():
        hpp_lines.append(f"void __cdecl {info['sym']}({ti1_node24_type}* node, {ti1_node20_type}** list_head);")
    for info in dq_getters.values():
        hpp_lines.append(f"std::uint32_t __cdecl {info['sym']}();")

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
        elif fam == "cs_init_atexit":
            hpp_lines.append(
                f"void __cdecl {sym}({cs_storage_type}* cs, const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                if p["cleanup_kind"] == "delete_and_free_if_ne":
                    hpp_lines.append(
                        f"void __cdecl {p['cleanup_sym']}({cs_storage_type}* cs, "
                        f"const std::uint32_t* free_ptr, const std::uint32_t* cmp_ptr, const {ops_struct_name}* ops);"
                    )
                else:
                    hpp_lines.append(
                        f"void __cdecl {p['cleanup_sym']}({cs_storage_type}* cs, const {ops_struct_name}* ops);"
                    )
        elif fam == "typeinfo_register" and p.get("variant") == "12arg_static":
            hpp_lines.append(f"void __cdecl {sym}({ti12_storage_type}* obj);")
        elif fam == "typeinfo_register" and p.get("variant") == "4arg_atexit":
            hpp_lines.append(
                f"void __cdecl {sym}({ti4_node_type}* node, {ti4_node_type}* parent, "
                f"std::uint8_t* init_flag, {ti4_node_type}** list_head, "
                f"const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                hpp_lines.append(
                    f"void __cdecl {p['cleanup_sym']}({ti4_node_type}* node, {ti4_node_type}** list_head);"
                )
        elif fam == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_inline":
            hpp_lines.append(
                f"void __cdecl {sym}({ti1_node20_type}* node, {ti1_node20_type}** list_head, "
                f"const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                hpp_lines.append(
                    f"void __cdecl {p['cleanup_sym']}({ti1_node20_type}* node, {ti1_node20_type}** list_head);"
                )
        elif fam == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_helper":
            hpp_lines.append(
                f"void __cdecl {sym}({ti1_node24_type}* node, {ti1_node20_type}** list_head, "
                f"const {ops_struct_name}* ops, void(__cdecl* cleanup)());"
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                hpp_lines.append(
                    f"void __cdecl {p['cleanup_sym']}({ti1_node24_type}* node, {ti1_node20_type}** list_head);"
                )
        elif fam == "descriptor_quad_init":
            hpp_lines.append(f"void __cdecl {sym}({dq_storage_type}* dst);")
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
    for info in cs_init_helpers.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) {cs_storage_type}* __cdecl {info['sym']}(",
                f"    {cs_storage_type}* cs,",
                "    const char*,",
                "    std::uint32_t spin_count,",
                f"    const {ops_struct_name}* ops) {{",
                "    if (spin_count != 0u) {",
                "        ops->init_cs_spin(cs, spin_count);",
                "    } else {",
                "        ops->init_cs(cs);",
                "    }",
                "    return cs;",
                "}",
                "",
            ]
        )
    for info in cs_delete_helpers.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}(",
                f"    {cs_storage_type}* cs,",
                f"    const {ops_struct_name}* ops) {{",
                "    ops->delete_cs(cs);",
                "}",
                "",
            ]
        )
    for info in ti12_ctors.values():
        arg_decls = ", ".join(f"std::uint32_t a{i}" for i in range(12))
        used_args = {src[1] for src in info["field_sources"] if src[0] == "arg"}
        cpp_lines.append(f"__declspec(noinline) {ti12_storage_type}* __cdecl {info['sym']}(")
        cpp_lines.append(f"    {ti12_storage_type}* obj, {arg_decls}) {{")
        for i in range(12):
            if i not in used_args:
                cpp_lines.append(f"    (void)a{i};")
        for w_idx, (kind, val) in enumerate(info["field_sources"]):
            rhs = f"a{val}" if kind == "arg" else f"0x{val:08x}u"
            cpp_lines.append(f"    obj->words[{w_idx}] = {rhs};")
        cpp_lines.extend(["    return obj;", "}", ""])
    for info in ti4_prepends.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti4_node_type}** list_head, {ti4_node_type}* node) {{",
                "    node->next_registered = *list_head;",
                "    *list_head = node;",
                "}",
                "",
            ]
        )
    for info in ti4_unlinks.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti4_node_type}** list_head, {ti4_node_type}* node) {{",
                f"    {ti4_node_type}* cur = *list_head;",
                f"    {ti4_node_type}* prev = nullptr;",
                "    while (cur != nullptr) {",
                "        if (cur == node) {",
                "            if (prev == nullptr) {",
                "                *list_head = node->next_registered;",
                "            } else {",
                "                prev->next_registered = node->next_registered;",
                "            }",
                "            return;",
                "        }",
                "        prev = cur;",
                "        cur = cur->next_registered;",
                "    }",
                "}",
                "",
            ]
        )
    for info in ti4_base_ctors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) {ti4_node_type}* __cdecl {info['sym']}(",
                f"    {ti4_node_type}* node,",
                "    std::uint32_t info_ptr,",
                f"    {ti4_node_type}* parent,",
                "    std::uint32_t arg3,",
                "    std::uint32_t arg4,",
                "    std::uint8_t* init_flag,",
                f"    {ti4_node_type}** list_head,",
                f"    const {ops_struct_name}* ops) {{",
                "    ops->type_info_base_ctor(node, info_ptr);",
                "    node->field_10 = arg3;",
                f"    node->vtable = 0x{info['vtable_va']:08x}u;",
                "    node->parent = parent;",
                "    node->field_18 = 0u;",
                "    node->field_1c = 0u;",
                "    node->field_1e = 0u;",
                "    node->field_20 = 0u;",
                "    node->field_24 = arg4;",
                "    node->next_sibling = nullptr;",
                "    node->field_30 = 0u;",
                "    node->field_34 = 0u;",
                "    if (*init_flag == 0u) {",
                "        *init_flag = 1u;",
                "    }",
                "    if (parent != node) {",
                "        if (parent->first_child != nullptr) {",
                "            node->next_sibling = parent->first_child;",
                "        }",
                "        parent->first_child = node;",
                "    }",
                f"    {info['prepend_sym']}(list_head, node);",
                "    return node;",
                "}",
                "",
            ]
        )
    for info in ti4_sub_ctors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) {ti4_node_type}* __cdecl {info['sym']}(",
                f"    {ti4_node_type}* node,",
                "    std::uint32_t info_ptr,",
                f"    {ti4_node_type}* parent,",
                "    std::uint32_t arg3,",
                "    std::uint32_t arg4,",
                "    std::uint8_t* init_flag,",
                f"    {ti4_node_type}** list_head,",
                f"    const {ops_struct_name}* ops) {{",
                f"    {info['base_sym']}(node, info_ptr, parent, arg3, arg4, init_flag, list_head, ops);",
                f"    node->vtable = 0x{info['sub_vtable_va']:08x}u;",
                "    return node;",
                "}",
                "",
            ]
        )
    for info in ti4_dtors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti4_node_type}* node, {ti4_node_type}** list_head) {{",
                f"    node->vtable = 0x{info['vtable_va']:08x}u;",
                f"    {info['unlink_sym']}(list_head, node);",
                f"    node->vtable = 0x{info['dtor_vtable_va']:08x}u;",
                "}",
                "",
            ]
        )
    for info in ti1_base_dtors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti1_node20_type}* node) {{",
                f"    node->vtable = 0x{info['dtor_vtable_va']:08x}u;",
                "}",
                "",
            ]
        )
    for info in ti1_inline_ctors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) {ti1_node20_type}* __cdecl {info['sym']}(",
                f"    {ti1_node20_type}* node,",
                "    std::uint32_t info_ptr,",
                f"    {ti1_node20_type}** list_head,",
                f"    const {ops_struct_name}* ops) {{",
                "    ops->type_info_base_ctor(node, info_ptr);",
                f"    node->vtable = 0x{info['vtable_va']:08x}u;",
                "    node->field_10 = 0u;",
                "    node->next_registered = *list_head;",
                "    *list_head = node;",
                "    return node;",
                "}",
                "",
            ]
        )
    for info in ti1_inline_dtors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti1_node20_type}* node, {ti1_node20_type}** list_head) {{",
                f"    node->vtable = 0x{info['vtable_va']:08x}u;",
                f"    {ti1_node20_type}* cur = *list_head;",
                f"    {ti1_node20_type}* prev = nullptr;",
                "    while (cur != nullptr) {",
                "        if (cur == node) {",
                "            if (prev == nullptr) {",
                "                *list_head = node->next_registered;",
                "            } else {",
                "                prev->next_registered = node->next_registered;",
                "            }",
                "            break;",
                "        }",
                "        prev = cur;",
                "        cur = cur->next_registered;",
                "    }",
                f"    {info['base_dtor_sym']}(node);",
                "}",
                "",
            ]
        )
    for info in ti1_prepends.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti1_node20_type}** list_head, {ti1_node20_type}* node) {{",
                "    node->next_registered = *list_head;",
                "    *list_head = node;",
                "}",
                "",
            ]
        )
    for info in ti1_unlinks.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti1_node20_type}** list_head, {ti1_node20_type}* node) {{",
                f"    {ti1_node20_type}* cur = *list_head;",
                f"    {ti1_node20_type}* prev = nullptr;",
                "    while (cur != nullptr) {",
                "        if (cur == node) {",
                "            if (prev == nullptr) {",
                "                *list_head = node->next_registered;",
                "            } else {",
                "                prev->next_registered = node->next_registered;",
                "            }",
                "            return;",
                "        }",
                "        prev = cur;",
                "        cur = cur->next_registered;",
                "    }",
                "}",
                "",
            ]
        )
    for info in ti1_helper_ctors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) {ti1_node24_type}* __cdecl {info['sym']}(",
                f"    {ti1_node24_type}* node,",
                "    std::uint32_t info_ptr,",
                f"    {ti1_node20_type}** list_head,",
                f"    const {ops_struct_name}* ops) {{",
                f"    ops->type_info_base_ctor(reinterpret_cast<{ti1_node20_type}*>(node), info_ptr);",
                f"    node->vtable = 0x{info['vtable_va']:08x}u;",
                "    node->field_10 = 0u;",
                "    node->field_14 = 0u;",
                f"    {info['prepend_sym']}(list_head, reinterpret_cast<{ti1_node20_type}*>(node));",
                "    return node;",
                "}",
                "",
            ]
        )
    for info in ti1_helper_dtors.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) void __cdecl {info['sym']}({ti1_node24_type}* node, {ti1_node20_type}** list_head) {{",
                f"    node->vtable = 0x{info['vtable_va']:08x}u;",
                f"    {info['unlink_sym']}(list_head, reinterpret_cast<{ti1_node20_type}*>(node));",
                f"    node->vtable = 0x{info['dtor_vtable_va']:08x}u;",
                "}",
                "",
            ]
        )
    for info in dq_getters.values():
        cpp_lines.extend(
            [
                f"__declspec(noinline) std::uint32_t __cdecl {info['sym']}() {{",
                f"    return 0x{info['ret_val']:08x}u;",
                "}",
                "",
            ]
        )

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
        elif fam == "cs_init_atexit":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(",
                    f"    {cs_storage_type}* cs,",
                    f"    const {ops_struct_name}* ops,",
                    "    void(__cdecl* cleanup)()) {",
                    f"    {p['cs_init_sym']}(cs, nullptr, {p['spin_count']}u, ops);",
                    "    ops->register_atexit(cleanup);",
                    "}",
                    "",
                ]
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                if p["cleanup_kind"] == "delete_and_free_if_ne":
                    cpp_lines.extend(
                        [
                            f"__declspec(noinline) void __cdecl {p['cleanup_sym']}(",
                            f"    {cs_storage_type}* cs,",
                            "    const std::uint32_t* free_ptr,",
                            "    const std::uint32_t* cmp_ptr,",
                            f"    const {ops_struct_name}* ops) {{",
                            f"    {p['cs_delete_sym']}(cs, ops);",
                            "    const std::uint32_t ptr_val = *free_ptr;",
                            "    if (ptr_val != 0u && ptr_val != *cmp_ptr) {",
                            "        ops->free_memory(ptr_val);",
                            "    }",
                            "}",
                            "",
                        ]
                    )
                else:
                    cpp_lines.extend(
                        [
                            f"__declspec(noinline) void __cdecl {p['cleanup_sym']}(",
                            f"    {cs_storage_type}* cs,",
                            f"    const {ops_struct_name}* ops) {{",
                            f"    {p['cs_delete_sym']}(cs, ops);",
                            "}",
                            "",
                        ]
                    )
        elif fam == "typeinfo_register" and p.get("variant") == "12arg_static":
            args_lit = ", ".join(f"0x{v:08x}u" for v in p["call_args"])
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}({ti12_storage_type}* obj) {{",
                    f"    {p['ctor_sym']}(obj, {args_lit});",
                    "}",
                    "",
                ]
            )
        elif fam == "typeinfo_register" and p.get("variant") == "4arg_atexit":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(",
                    f"    {ti4_node_type}* node,",
                    f"    {ti4_node_type}* parent,",
                    "    std::uint8_t* init_flag,",
                    f"    {ti4_node_type}** list_head,",
                    f"    const {ops_struct_name}* ops,",
                    "    void(__cdecl* cleanup)()) {",
                    f"    {p['ctor_sym']}(node, 0x{p['info_ptr']:08x}u, parent, 0x{p['arg3']:08x}u, 0x{p['arg4']:08x}u, init_flag, list_head, ops);",
                    "    ops->register_atexit(cleanup);",
                    "}",
                    "",
                ]
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                cpp_lines.extend(
                    [
                        f"__declspec(noinline) void __cdecl {p['cleanup_sym']}({ti4_node_type}* node, {ti4_node_type}** list_head) {{",
                        f"    {p['dtor_sym']}(node, list_head);",
                        "}",
                        "",
                    ]
                )
        elif fam == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_inline":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(",
                    f"    {ti1_node20_type}* node,",
                    f"    {ti1_node20_type}** list_head,",
                    f"    const {ops_struct_name}* ops,",
                    "    void(__cdecl* cleanup)()) {",
                    f"    {p['ctor_sym']}(node, 0x{p['info_ptr']:08x}u, list_head, ops);",
                    "    ops->register_atexit(cleanup);",
                    "}",
                    "",
                ]
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                cpp_lines.extend(
                    [
                        f"__declspec(noinline) void __cdecl {p['cleanup_sym']}({ti1_node20_type}* node, {ti1_node20_type}** list_head) {{",
                        f"    {p['dtor_sym']}(node, list_head);",
                        "}",
                        "",
                    ]
                )
        elif fam == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_helper":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}(",
                    f"    {ti1_node24_type}* node,",
                    f"    {ti1_node20_type}** list_head,",
                    f"    const {ops_struct_name}* ops,",
                    "    void(__cdecl* cleanup)()) {",
                    f"    {p['ctor_sym']}(node, 0x{p['info_ptr']:08x}u, list_head, ops);",
                    "    ops->register_atexit(cleanup);",
                    "}",
                    "",
                ]
            )
            if p["cleanup_sym"] not in emitted_cleanups:
                emitted_cleanups.add(p["cleanup_sym"])
                cpp_lines.extend(
                    [
                        f"__declspec(noinline) void __cdecl {p['cleanup_sym']}({ti1_node24_type}* node, {ti1_node20_type}** list_head) {{",
                        f"    {p['dtor_sym']}(node, list_head);",
                        "}",
                        "",
                    ]
                )
        elif fam == "descriptor_quad_init":
            cpp_lines.extend(
                [
                    f"__declspec(noinline) void __cdecl {sym}({dq_storage_type}* dst) {{",
                    f"    const std::uint32_t w3 = {p['getter_sym']}();",
                    f"    dst->words[0] = 0x{p['imm0']:08x}u;",
                    f"    dst->words[1] = 0x{p['imm1']:08x}u;",
                    f"    dst->words[2] = 0x{p['imm2']:08x}u;",
                    "    dst->words[3] = w3;",
                    "}",
                    "",
                ]
            )
    cpp_lines.extend(['} // extern "C"', "", "} // namespace win2win::recovered", ""])

    # Emit CRT-less Win32 fixture (`fixture_entry.cpp`).
    record_len = (
        len(output_global_names)
        + ti12_count * 12
        + ti4_count * 4
        + ti1_inline_count * 3
        + ti1_helper_count * 4
        + dq_count * 4
    )
    if has_tls:
        record_len += 2
    if has_cs:
        record_len += 3
    if has_cs_free:
        record_len += 1
    if has_ti4 or has_ti1:
        record_len += 1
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
    if has_cs:
        fix_lines.append("constexpr std::uint32_t kEvInitCs = 0xF0000003u;")
        fix_lines.append("constexpr std::uint32_t kEvInitCsSpin = 0xF0000004u;")
        fix_lines.append("constexpr std::uint32_t kEvDeleteCs = 0xF0000005u;")
        fix_lines.append(f"constexpr std::size_t kCsCount = {len(cs_virtual_vas)}u;")
        va_list = ", ".join(f"{parse_int(v):#010x}u" for v in cs_virtual_vas)
        fix_lines.append(f"constexpr std::uint32_t kCsVirtualVAs[kCsCount] = {{ {va_list} }};")
    if has_atexit:
        fix_lines.append("constexpr std::uint32_t kEvAtexit = 0xF0000010u;")
    if has_cs_free:
        fix_lines.append("constexpr std::uint32_t kEvFreeMem = 0xF0000020u;")
    if has_ti4:
        fix_lines.append("constexpr std::uint32_t kEvTypeInfoBaseCtor = 0xF0000030u;")
        fix_lines.append(f"constexpr std::size_t kTi4NodeCount = {len(ti4_virtual_vas)}u;")
        va_list = ", ".join(f"{parse_int(v):#010x}u" for v in ti4_virtual_vas)
        fix_lines.append(f"constexpr std::uint32_t kTi4VirtualVAs[kTi4NodeCount] = {{ {va_list} }};")
    if has_ti1:
        fix_lines.append("constexpr std::uint32_t kEvTypeInfoBaseCtor = 0xF0000030u;")
        if has_ti1_inline:
            fix_lines.append(f"constexpr std::size_t kTi1_20Count = {len(ti1_20_vas)}u;")
            va_list = ", ".join(f"{parse_int(v):#010x}u" for v in ti1_20_vas)
            fix_lines.append(f"constexpr std::uint32_t kTi1_20VirtualVAs[kTi1_20Count] = {{ {va_list} }};")
        if has_ti1_helper:
            fix_lines.append(f"constexpr std::size_t kTi1_24Count = {len(ti1_24_vas)}u;")
            va_list = ", ".join(f"{parse_int(v):#010x}u" for v in ti1_24_vas)
            fix_lines.append(f"constexpr std::uint32_t kTi1_24VirtualVAs[kTi1_24Count] = {{ {va_list} }};")

    fix_lines.extend(["", "struct ScenarioState {"])
    for gname, gspec in globals_meta.items():
        if gname == ti4_list_head_global:
            fix_lines.append(f"    {ti4_node_type}* {gname};")
        elif gname == ti1_list_head_global:
            fix_lines.append(f"    {ti1_node20_type}* {gname};")
        else:
            ctype = "std::uint8_t" if gspec["width"] == 1 else "std::uint32_t"
            fix_lines.append(f"    {ctype} {gname};")
    if has_tls:
        fix_lines.append(f"    std::uint32_t tls_alloc_returns[{max(1, tls_count)}];")
        fix_lines.append("    std::uint32_t tls_alloc_count;")
        fix_lines.append("    std::uint32_t tls_free_count;")
    if has_cs:
        fix_lines.append(f"    {cs_storage_type} cs_storage[kCsCount];")
        fix_lines.append("    std::uint32_t init_cs_count;")
        fix_lines.append("    std::uint32_t init_cs_spin_count;")
        fix_lines.append("    std::uint32_t delete_cs_count;")
    if has_cs_free:
        fix_lines.append("    std::uint32_t free_mem_count;")
    if has_ti12:
        fix_lines.append(f"    {ti12_storage_type} ti12_objs[{ti12_count}];")
    if has_ti4:
        fix_lines.append(f"    {ti4_node_type} ti4_nodes[kTi4NodeCount];")
        fix_lines.append("    std::uint32_t base_ctor_count;")
    if has_ti1:
        if has_ti1_inline:
            fix_lines.append(f"    {ti1_node20_type} ti1_20_nodes[kTi1_20Count];")
        if has_ti1_helper:
            fix_lines.append(f"    {ti1_node24_type} ti1_24_nodes[kTi1_24Count];")
        fix_lines.append("    std::uint32_t base_ctor_count;")
    if has_dq:
        fix_lines.append(f"    {dq_storage_type} dq_objs[{dq_count}];")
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
    if has_cs:
        fix_lines.extend(
            [
                "std::uint32_t to_virtual_cs(void* cs) {",
                f"    const auto* p = static_cast<const {cs_storage_type}*>(cs);",
                "    if (p >= &g_state.cs_storage[0] && p < &g_state.cs_storage[kCsCount]) {",
                "        return kCsVirtualVAs[static_cast<std::size_t>(p - &g_state.cs_storage[0])];",
                "    }",
                "    return 0u;",
                "}",
                "",
            ]
        )
    if has_ti4:
        fix_lines.extend(
            [
                f"std::uint32_t to_virtual_ti4(const {ti4_node_type}* ptr) {{",
                "    if (ptr == nullptr) {",
                "        return 0u;",
                "    }",
                "    if (ptr >= &g_state.ti4_nodes[0] && ptr < &g_state.ti4_nodes[kTi4NodeCount]) {",
                "        return kTi4VirtualVAs[static_cast<std::size_t>(ptr - &g_state.ti4_nodes[0])];",
                "    }",
                "    return 0u;",
                "}",
                "",
            ]
        )
    if has_ti1:
        fix_lines.extend(
            [
                f"std::uint32_t to_virtual_ti1(const {ti1_node20_type}* ptr) {{",
                "    if (ptr == nullptr) {",
                "        return 0u;",
                "    }",
            ]
        )
        if has_ti1_inline:
            fix_lines.extend(
                [
                    "    if (ptr >= &g_state.ti1_20_nodes[0] && ptr < &g_state.ti1_20_nodes[kTi1_20Count]) {",
                    "        return kTi1_20VirtualVAs[static_cast<std::size_t>(ptr - &g_state.ti1_20_nodes[0])];",
                    "    }",
                ]
            )
        if has_ti1_helper:
            fix_lines.extend(
                [
                    "    for (std::size_t i = 0u; i < kTi1_24Count; ++i) {",
                    f"        if (ptr == reinterpret_cast<const {ti1_node20_type}*>(&g_state.ti1_24_nodes[i])) {{",
                    "            return kTi1_24VirtualVAs[i];",
                    "        }",
                    "    }",
                ]
            )
        fix_lines.extend(["    return 0u;", "}", ""])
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
    if has_cs:
        fix_lines.extend(
            [
                "void __stdcall mock_init_cs(void* cs) {",
                "    push_trace(kEvInitCs);",
                "    push_trace(to_virtual_cs(cs));",
                "    ++g_state.init_cs_count;",
                "}",
                "",
                "int __stdcall mock_init_cs_spin(void* cs, std::uint32_t spin_count) {",
                "    push_trace(kEvInitCsSpin);",
                "    push_trace(to_virtual_cs(cs));",
                "    push_trace(spin_count);",
                "    ++g_state.init_cs_spin_count;",
                "    return 1;",
                "}",
                "",
                "void __stdcall mock_delete_cs(void* cs) {",
                "    push_trace(kEvDeleteCs);",
                "    push_trace(to_virtual_cs(cs));",
                "    ++g_state.delete_cs_count;",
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
    if has_cs_free:
        fix_lines.extend(
            [
                "void __cdecl mock_free_memory(std::uint32_t ptr_val) {",
                "    push_trace(kEvFreeMem);",
                "    push_trace(ptr_val);",
                "    ++g_state.free_mem_count;",
                "}",
                "",
            ]
        )
    if has_ti4:
        fix_lines.extend(
            [
                f"void __cdecl mock_type_info_base_ctor({ti4_node_type}*, std::uint32_t info_ptr) {{",
                "    push_trace(kEvTypeInfoBaseCtor);",
                "    push_trace(info_ptr);",
                "    ++g_state.base_ctor_count;",
                "}",
                "",
            ]
        )
    if has_ti1:
        fix_lines.extend(
            [
                f"void __cdecl mock_type_info_base_ctor({ti1_node20_type}*, std::uint32_t info_ptr) {{",
                "    push_trace(kEvTypeInfoBaseCtor);",
                "    push_trace(info_ptr);",
                "    ++g_state.base_ctor_count;",
                "}",
                "",
            ]
        )
    if has_ops:
        fix_lines.append(f"const {ops_struct_name} g_ops = {{")
        if has_tls:
            fix_lines.append("    mock_tls_alloc,")
            fix_lines.append("    mock_tls_free,")
        if has_cs:
            fix_lines.append("    mock_init_cs,")
            fix_lines.append("    mock_init_cs_spin,")
            fix_lines.append("    mock_delete_cs,")
        if has_atexit:
            fix_lines.append("    mock_atexit,")
        if has_cs_free:
            fix_lines.append("    mock_free_memory,")
        if has_ti4 or has_ti1:
            fix_lines.append("    mock_type_info_base_ctor,")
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
        elif fam == "cs_init_atexit":
            cb = f"cleanup_cb_{p['index']}"
            p["cb_name"] = cb
            if p["cleanup_kind"] == "delete_and_free_if_ne":
                fix_lines.extend(
                    [
                        f"void __cdecl {cb}() {{",
                        f"    {p['cleanup_sym']}(&g_state.cs_storage[{p['cs_idx']}], "
                        f"&g_state.{p['free_ptr_global']}, &g_state.{p['free_cmp_global']}, &g_ops);",
                        "}",
                        "",
                    ]
                )
            else:
                fix_lines.extend(
                    [
                        f"void __cdecl {cb}() {{",
                        f"    {p['cleanup_sym']}(&g_state.cs_storage[{p['cs_idx']}], &g_ops);",
                        "}",
                        "",
                    ]
                )
        elif fam == "typeinfo_register" and p.get("variant") == "4arg_atexit":
            cb = f"cleanup_cb_{p['index']}"
            p["cb_name"] = cb
            assert ti4_list_head_global is not None
            fix_lines.extend(
                [
                    f"void __cdecl {cb}() {{",
                    f"    {p['cleanup_sym']}(&g_state.ti4_nodes[{p['node_idx']}], &g_state.{ti4_list_head_global});",
                    "}",
                    "",
                ]
            )
        elif fam == "typeinfo_1arg_atexit":
            cb = f"cleanup_cb_{p['index']}"
            p["cb_name"] = cb
            assert ti1_list_head_global is not None
            arr = "ti1_20_nodes" if p["variant"] == "1arg_inline" else "ti1_24_nodes"
            fix_lines.extend(
                [
                    f"void __cdecl {cb}() {{",
                    f"    {p['cleanup_sym']}(&g_state.{arr}[{p['node_idx']}], &g_state.{ti1_list_head_global});",
                    "}",
                    "",
                ]
            )

    fix_lines.extend(
        [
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
    if has_cs:
        fix_lines.extend(
            [
                "void verify_real_win32_cs() {",
                "    CRITICAL_SECTION cs;",
                "    InitializeCriticalSection(&cs);",
                "    DeleteCriticalSection(&cs);",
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
    if has_ti12:
        fix_lines.append("    fill_memory(g_state.ti12_objs, 0xAAu, sizeof(g_state.ti12_objs));")
    if has_dq:
        fix_lines.append("    fill_memory(g_state.dq_objs, 0xAAu, sizeof(g_state.dq_objs));")
    fix_lines.append("")

    has_scenario_init = bool(globals_meta) or has_tls or has_ti12 or has_dq
    if has_scenario_init:
        for sc_idx in range(len(scenarios)):
            branch = (
                "if (scenario == 0) {"
                if sc_idx == 0
                else (f"}} else if (scenario == {sc_idx}) {{" if sc_idx < len(scenarios) - 1 else "} else {")
            )
            fix_lines.append(f"    {branch}")
            for gname, val in scenario_init_maps[sc_idx].items():
                if gname in (ti4_list_head_global, ti1_list_head_global):
                    fix_lines.append(f"        g_state.{gname} = nullptr;")
                else:
                    fix_lines.append(f"        g_state.{gname} = {val:#x}u;")
            if has_tls:
                for r_i, r_val in enumerate(scenario_tls_returns[sc_idx]):
                    fix_lines.append(f"        g_state.tls_alloc_returns[{r_i}] = {r_val}u;")
            if has_ti12:
                fix_lines.append(f"        g_state.ti12_objs[0].words[11] = {scenario_ti12_seeds[sc_idx]:#x}u;")
            if has_dq:
                fix_lines.append(f"        g_state.dq_objs[0].words[3] = {scenario_ti12_seeds[sc_idx]:#x}u;")
        fix_lines.extend(["    }", ""])
    else:
        fix_lines.extend(["    (void)scenario;", ""])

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
        elif fam == "cs_init_atexit":
            fix_lines.append(f"    {sym}(&g_state.cs_storage[{p['cs_idx']}], &g_ops, {p['cb_name']});")
        elif fam == "typeinfo_register" and p.get("variant") == "12arg_static":
            fix_lines.append(f"    {sym}(&g_state.ti12_objs[{p['ti12_idx']}]);")
        elif fam == "typeinfo_register" and p.get("variant") == "4arg_atexit":
            assert ti4_init_flag_global is not None and ti4_list_head_global is not None
            fix_lines.append(
                f"    {sym}(&g_state.ti4_nodes[{p['node_idx']}], &g_state.ti4_nodes[{p['parent_idx']}], "
                f"&g_state.{ti4_init_flag_global}, &g_state.{ti4_list_head_global}, &g_ops, {p['cb_name']});"
            )
        elif fam == "typeinfo_1arg_atexit":
            assert ti1_list_head_global is not None
            arr = "ti1_20_nodes" if p["variant"] == "1arg_inline" else "ti1_24_nodes"
            fix_lines.append(
                f"    {sym}(&g_state.{arr}[{p['node_idx']}], &g_state.{ti1_list_head_global}, &g_ops, {p['cb_name']});"
            )
        elif fam == "descriptor_quad_init":
            fix_lines.append(f"    {sym}(&g_state.dq_objs[{p['dq_idx']}]);")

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
        if gname == ti4_list_head_global:
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti4(g_state.{gname});")
        elif gname == ti1_list_head_global:
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti1(g_state.{gname});")
        else:
            fix_lines.append(f"    g_record[out_idx++] = g_state.{gname};")
    for p in slot_plans:
        if p["family"] == "typeinfo_register" and p.get("variant") == "12arg_static":
            fix_lines.append(f"    for (std::size_t w = 0u; w < 12u; ++w) {{")
            fix_lines.append(f"        g_record[out_idx++] = g_state.ti12_objs[{p['ti12_idx']}].words[w];")
            fix_lines.append("    }")
        elif p["family"] == "typeinfo_register" and p.get("variant") == "4arg_atexit":
            n_expr = f"g_state.ti4_nodes[{p['node_idx']}]"
            fix_lines.append(f"    g_record[out_idx++] = {n_expr}.vtable;")
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti4({n_expr}.parent);")
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti4({n_expr}.first_child);")
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti4({n_expr}.next_sibling);")
        elif p["family"] == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_inline":
            n_expr = f"g_state.ti1_20_nodes[{p['node_idx']}]"
            fix_lines.append(f"    g_record[out_idx++] = {n_expr}.vtable;")
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti1({n_expr}.next_registered);")
            fix_lines.append(f"    g_record[out_idx++] = {n_expr}.field_10;")
        elif p["family"] == "typeinfo_1arg_atexit" and p.get("variant") == "1arg_helper":
            n_expr = f"g_state.ti1_24_nodes[{p['node_idx']}]"
            fix_lines.append(f"    g_record[out_idx++] = {n_expr}.vtable;")
            fix_lines.append(f"    g_record[out_idx++] = to_virtual_ti1({n_expr}.next_registered);")
            fix_lines.append(f"    g_record[out_idx++] = {n_expr}.field_10;")
            fix_lines.append(f"    g_record[out_idx++] = {n_expr}.field_14;")
        elif p["family"] == "descriptor_quad_init":
            fix_lines.append("    for (std::size_t w = 0u; w < 4u; ++w) {")
            fix_lines.append(f"        g_record[out_idx++] = g_state.dq_objs[{p['dq_idx']}].words[w];")
            fix_lines.append("    }")
    if has_tls:
        fix_lines.append("    g_record[out_idx++] = g_state.tls_alloc_count;")
        fix_lines.append("    g_record[out_idx++] = g_state.tls_free_count;")
    if has_cs:
        fix_lines.append("    g_record[out_idx++] = g_state.init_cs_count;")
        fix_lines.append("    g_record[out_idx++] = g_state.init_cs_spin_count;")
        fix_lines.append("    g_record[out_idx++] = g_state.delete_cs_count;")
    if has_cs_free:
        fix_lines.append("    g_record[out_idx++] = g_state.free_mem_count;")
    if has_ti4 or has_ti1:
        fix_lines.append("    g_record[out_idx++] = g_state.base_ctor_count;")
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
        ]
    )
    if has_cs:
        fix_lines.append("    verify_real_win32_cs();")
    fix_lines.extend(
        [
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
    parser.add_argument(
        "--typeinfo-variant",
        choices=("all", "12arg_static", "4arg_atexit"),
        default="all",
        help="Optional sub-variant filter when emitting typeinfo_register slots",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Number of matched slots to skip before emitting (default: 0)",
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
            typeinfo_variant=args.typeinfo_variant,
            offset=args.offset,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' to {summary['out_dir']}: "
            f"{summary['slot_count']} slots, {summary['region_count']} regions "
            f"({summary['family_counts']})"
        )


if __name__ == "__main__":
    main()
