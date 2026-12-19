#!/usr/bin/env python3
"""Direct C++ Callee & Typed-Struct Linker for Win2Win source reconstruction.

Replaces indirect harness calls (`ops->invoke_callee(0x..., ...)` and
`ops->call_fn(0x..., ...)`) across verified reconstructed modules with direct
typed C++ function calls (`win2win::linked::w2w_direct_00XXXXXX(...)`).

Supports:
  1. Symbol indexing (`index_recovered_profiles`) across `profiles/*`.
  2. Cross-module link auditing (`--audit-links`, emitting
     `win2win.direct-link-audit.v1` JSON).
  3. Multi-module direct C++ call rewriting (`--link-modules ... --out-dir ...`)
     with generated `win2win_linked_decls.hpp`, typed adapters, and a
     `/W4 /WX /std:c++20` `CMakeLists.txt`.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import shutil
import struct
import sys
from typing import Iterable, Sequence

DEFAULT_PROFILES_ROOT = Path(__file__).resolve().parent / "profiles"

_SRC_RECON_DIR = Path(__file__).resolve().parent
if str(_SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_RECON_DIR))

import safe_pe_parser as _safe_pe  # noqa: E402

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

_CALL_SITE_RE = re.compile(r"\bops\s*->\s*(invoke_callee|call_fn)\s*\(")
_HEX_LITERAL_RE = re.compile(r"^\s*0[xX]([0-9a-fA-F]+)[uUlL]*\s*$")
_VA_SUFFIX_RE = re.compile(r"_([0-9a-fA-F]{8})$")
_COMMENT_VA_RE = re.compile(r"0[xX]([0-9a-fA-F]{6,8})\b")
_DECL_RE = re.compile(
    r"^(?P<ret>.+?)\s+"
    r"(?:(?P<cc>__cdecl|__stdcall|__fastcall|__thiscall)\s+)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>.*)\)\s*(?:noexcept\s*)?;$"
)
_DECL_PTR_RET_RE = re.compile(
    r"^(?P<ret>.+?[*&])\s*"
    r"(?:(?P<cc>__cdecl|__stdcall|__fastcall|__thiscall)\s+)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>.*)\)\s*(?:noexcept\s*)?;$"
)


@dataclass(frozen=True)
class RecoveredSymbol:
    """Metadata for a single recovered C++ function indexed by original VA."""

    va: int
    name: str
    header_path: Path
    profile_name: str
    signature: str
    calling_convention: str
    param_count: int
    return_type: str
    ops_type: str | None
    params: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    is_extern_c: bool = False
    namespace: str = ""
    source_path: Path | None = None


@dataclass(frozen=True)
class CallSiteMatch:
    """A parsed `ops->invoke_callee(...)` or `ops->call_fn(...)` call site."""

    kind: str  # "invoke_callee" or "call_fn"
    start: int
    end: int
    callee_va: int
    args: tuple[str, ...]


@dataclass(frozen=True)
class IatSymbol:
    """Metadata for a PE32 imported API/CRT slot or `FF 25` jmp-thunk."""

    va: int
    dll_name: str
    symbol_name: str
    iat_slot_va: int
    is_thunk: bool = False

    @property
    def qualified_name(self) -> str:
        return f"{self.dll_name}!{self.symbol_name}"


@dataclass(frozen=True)
class DataFnPtrSlot:
    """Metadata for an initialized `.data`/`.rdata` 32-bit global function-pointer slot."""

    slot_va: int
    section_name: str
    initial_target_va: int
    is_writable: bool
    target_kind: str  # "direct" or "iat"
    target_symbol: str


@dataclass(frozen=True)
class BssFnPtrSlot:
    """Metadata for a runtime-initialized `.bss`/zero-`.data` 32-bit global function-pointer slot."""

    slot_va: int
    section_name: str
    init_site_va: int
    target_va: int
    target_kind: str  # "direct" or "iat"
    target_symbol: str
    init_pattern: str  # "mov_mem_imm32", "mov_reg_imm32", "mov_eax_iat", "mov_reg_iat", "recovered_write"
    candidate_targets: tuple[int, ...] = field(default_factory=tuple)


# Canonical bridge kinds shared between win2win_linked_decls.hpp and win2win_win32_runtime.hpp
IAT_BRIDGE_ENUM: tuple[tuple[str, int], ...] = (
    ("Generic", 0),
    ("Memmove", 1),
    ("Memcpy", 2),
    ("Memset", 3),
    ("Memcmp", 4),
    ("Strlen", 5),
    ("Strcpy", 6),
    ("Strncpy", 7),
    ("Strcmp", 8),
    ("Strncmp", 9),
    ("Malloc", 10),
    ("Calloc", 11),
    ("Realloc", 12),
    ("Free", 13),
    ("TlsGetValue", 14),
    ("TlsSetValue", 15),
    ("TlsAlloc", 16),
    ("TlsFree", 17),
    ("EnterCriticalSection", 18),
    ("LeaveCriticalSection", 19),
    ("InitializeCriticalSection", 20),
    ("InitializeCriticalSectionAndSpinCount", 21),
    ("DeleteCriticalSection", 22),
    ("TryEnterCriticalSection", 23),
    ("InterlockedIncrement", 24),
    ("InterlockedDecrement", 25),
    ("InterlockedExchange", 26),
    ("InterlockedCompareExchange", 27),
    ("QueryPerformanceCounter", 28),
    ("QueryPerformanceFrequency", 29),
    ("GetTickCount", 30),
    ("GetCurrentThreadId", 31),
    ("GetCurrentProcessId", 32),
    ("GetLastError", 33),
    ("SetLastError", 34),
    ("Sleep", 35),
    ("CloseHandle", 36),
    ("GetProcessHeap", 37),
    ("HeapAlloc", 38),
    ("HeapFree", 39),
)

_IAT_SYMBOL_TO_BRIDGE: dict[str, str] = {
    "memmove": "Memmove",
    "memmove_s": "Memmove",
    "memcpy": "Memcpy",
    "memcpy_s": "Memcpy",
    "memset": "Memset",
    "memcmp": "Memcmp",
    "strlen": "Strlen",
    "strcpy": "Strcpy",
    "strncpy": "Strncpy",
    "strcmp": "Strcmp",
    "strncmp": "Strncmp",
    "malloc": "Malloc",
    "_aligned_malloc": "Malloc",
    "??2@YAPAXI@Z": "Malloc",
    "??_U@YAPAXI@Z": "Malloc",
    "calloc": "Calloc",
    "realloc": "Realloc",
    "free": "Free",
    "_aligned_free": "Free",
    "??3@YAXPAX@Z": "Free",
    "??_V@YAXPAX@Z": "Free",
    "TlsGetValue": "TlsGetValue",
    "TlsSetValue": "TlsSetValue",
    "TlsAlloc": "TlsAlloc",
    "TlsFree": "TlsFree",
    "EnterCriticalSection": "EnterCriticalSection",
    "LeaveCriticalSection": "LeaveCriticalSection",
    "InitializeCriticalSection": "InitializeCriticalSection",
    "InitializeCriticalSectionAndSpinCount": "InitializeCriticalSectionAndSpinCount",
    "DeleteCriticalSection": "DeleteCriticalSection",
    "TryEnterCriticalSection": "TryEnterCriticalSection",
    "InterlockedIncrement": "InterlockedIncrement",
    "InterlockedDecrement": "InterlockedDecrement",
    "InterlockedExchange": "InterlockedExchange",
    "InterlockedCompareExchange": "InterlockedCompareExchange",
    "QueryPerformanceCounter": "QueryPerformanceCounter",
    "QueryPerformanceFrequency": "QueryPerformanceFrequency",
    "GetTickCount": "GetTickCount",
    "GetCurrentThreadId": "GetCurrentThreadId",
    "GetCurrentProcessId": "GetCurrentProcessId",
    "GetLastError": "GetLastError",
    "SetLastError": "SetLastError",
    "Sleep": "Sleep",
    "CloseHandle": "CloseHandle",
    "GetProcessHeap": "GetProcessHeap",
    "HeapAlloc": "HeapAlloc",
    "HeapFree": "HeapFree",
}


def classify_iat_bridge(dll_name: str, symbol_name: str) -> str:
    """Map an imported `DLL!Symbol` to a canonical `IatBridgeKind` enum name."""
    (void_dll := dll_name)
    _ = void_dll
    if symbol_name in _IAT_SYMBOL_TO_BRIDGE:
        return _IAT_SYMBOL_TO_BRIDGE[symbol_name]
    low = symbol_name.lower()
    for key, kind in _IAT_SYMBOL_TO_BRIDGE.items():
        if key.lower() == low:
            return kind
    return "Generic"


def parse_pe32_iat_map(pe_path: Path) -> dict[int, IatSymbol]:
    """Parse a PE32 Import Directory and direct/multi-hop IAT jmp-thunks into `va -> IatSymbol`.

    Recognizes:
      - Direct IAT slots (`va == iat_slot_va`, `is_thunk=False`)
      - MSVC `FF 25 <u32 iat_va>` indirect jmp thunks
      - Register-indirect IAT thunks (`A1 <u32> FF E0` and `8B <modrm> <u32> FF <E0..E7>`)
      - Multi-hop `E9 <s32>` (and boundary-aligned `EB <s8>`) jump chains to IAT thunks
    """
    pe = _safe_pe.SafePE.from_file(pe_path)
    if pe.is_pe32_plus:
        raise ValueError(f"Expected PE32 x86 image for IAT resolution, got PE32+: {pe_path}")

    iat_by_slot: dict[int, IatSymbol] = {}
    for desc in pe.parse_imports():
        if desc.first_thunk == 0:
            continue
        for idx, sym in enumerate(desc.symbols):
            iat_va = pe.image_base + desc.first_thunk + idx * 4
            sym_name = sym.name if sym.name is not None else f"ordinal_{sym.ordinal}"
            iat_by_slot[iat_va] = IatSymbol(
                va=iat_va,
                dll_name=desc.dll_name,
                symbol_name=sym_name,
                iat_slot_va=iat_va,
                is_thunk=False,
            )

    result: dict[int, IatSymbol] = dict(iat_by_slot)
    exec_sections: list[tuple[int, bytes]] = []
    for sec in pe.sections:
        if not (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) or sec.size_of_raw_data < 2:
            continue
        raw = pe.read_bytes_at_offset(sec.pointer_to_raw_data, sec.size_of_raw_data)
        sec_va = pe.image_base + sec.virtual_address
        exec_sections.append((sec_va, raw))

    def _add_thunk(thunk_va: int, base: IatSymbol) -> bool:
        if thunk_va in result:
            return False
        result[thunk_va] = IatSymbol(
            va=thunk_va,
            dll_name=base.dll_name,
            symbol_name=base.symbol_name,
            iat_slot_va=base.iat_slot_va,
            is_thunk=True,
        )
        return True

    # Pass 1: Direct IAT jump thunks (`FF 25 <u32>`, `A1 <u32> FF E0`, `8B <modrm> <u32> FF <E0..E7>`)
    _reg_jmp_patterns: tuple[tuple[int, bytes], ...] = (
        (0x05, b"\xff\xe0"),  # mov eax, [iat]; jmp eax
        (0x0D, b"\xff\xe1"),  # mov ecx, [iat]; jmp ecx
        (0x15, b"\xff\xe2"),  # mov edx, [iat]; jmp edx
        (0x1D, b"\xff\xe3"),  # mov ebx, [iat]; jmp ebx
        (0x35, b"\xff\xe6"),  # mov esi, [iat]; jmp esi
        (0x3D, b"\xff\xe7"),  # mov edi, [iat]; jmp edi
    )
    for sec_va, raw in exec_sections:
        raw_len = len(raw)
        # 1a. `FF 25 <u32 iat_va>`
        pos = 0
        while True:
            pos = raw.find(b"\xff\x25", pos)
            if pos == -1 or pos + 6 > raw_len:
                break
            target_va = struct.unpack_from("<I", raw, pos + 2)[0]
            base = iat_by_slot.get(target_va)
            if base is not None:
                _add_thunk(sec_va + pos, base)
            pos += 1

        # 1b. `A1 <u32 iat_va>; FF E0` (`mov eax, [iat_va]; jmp eax`)
        pos = 0
        while True:
            pos = raw.find(b"\xff\xe0", pos)
            if pos == -1:
                break
            if pos >= 5 and raw[pos - 5] == 0xA1:
                target_va = struct.unpack_from("<I", raw, pos - 4)[0]
                base = iat_by_slot.get(target_va)
                if base is not None:
                    _add_thunk(sec_va + pos - 5, base)
            pos += 1

        # 1c. `8B <modrm> <u32 iat_va>; FF <E0..E7>` (`mov r32, [iat_va]; jmp r32`)
        for modrm, jmp_seq in _reg_jmp_patterns:
            pos = 0
            while True:
                pos = raw.find(jmp_seq, pos)
                if pos == -1:
                    break
                if pos >= 6 and raw[pos - 6] == 0x8B and raw[pos - 5] == modrm:
                    target_va = struct.unpack_from("<I", raw, pos - 4)[0]
                    base = iat_by_slot.get(target_va)
                    if base is not None:
                        _add_thunk(sec_va + pos - 6, base)
                pos += 1

    # Pass 2: Multi-hop `E9 <s32>` and boundary-aligned `EB <s8>` jump chains -> IAT thunks
    for _hop in range(4):
        thunk_vas = {va for va, sym in result.items() if sym.is_thunk}
        if not thunk_vas:
            break
        added = 0
        for sec_va, raw in exec_sections:
            raw_len = len(raw)
            # 2a. `E9 <s32 rel32>`
            pos = 0
            while True:
                pos = raw.find(b"\xe9", pos)
                if pos == -1 or pos + 5 > raw_len:
                    break
                va = sec_va + pos
                if va not in result:
                    rel32 = struct.unpack_from("<i", raw, pos + 1)[0]
                    target_va = (va + 5 + rel32) & 0xFFFFFFFF
                    if target_va in thunk_vas and _add_thunk(va, result[target_va]):
                        added += 1
                pos += 1

            # 2b. Boundary-aligned `EB <s8 rel8>` (guard against mid-instruction false positives)
            pos = 0
            while True:
                pos = raw.find(b"\xeb", pos)
                if pos == -1 or pos + 2 > raw_len:
                    break
                va = sec_va + pos
                if va not in result and (
                    pos == 0 or (va & 0xF) == 0 or raw[pos - 1] in (0xCC, 0x90, 0xC3)
                ):
                    rel8 = struct.unpack_from("<b", raw, pos + 1)[0]
                    target_va = (va + 2 + rel8) & 0xFFFFFFFF
                    if target_va in thunk_vas and _add_thunk(va, result[target_va]):
                        added += 1
                pos += 1
        if added == 0:
            break

    return result


def resolve_pe32_data_fnptr_slots(
    pe_path: Path,
    candidate_vas: Iterable[int],
    sym_index: dict[int, RecoveredSymbol],
    iat_map: dict[int, IatSymbol] | None = None,
) -> dict[int, DataFnPtrSlot]:
    """Resolve initialized `.data`/`.rdata` 32-bit global function-pointer slots.

    For each candidate VA that lies inside a non-executable initialized PE32 section
    (and is not already an IAT slot), reads its initial little-endian 32-bit value.
    If that initial value points directly to a recovered symbol in `sym_index` or an
    imported API/thunk in `iat_map`, returns a `DataFnPtrSlot` mapping `slot_va -> slot`.
    """
    pe = _safe_pe.SafePE.from_file(pe_path)
    if pe.is_pe32_plus:
        raise ValueError(f"Expected PE32 x86 image for data fnptr resolution, got PE32+: {pe_path}")

    data_sections: list[tuple[int, int, str, int, bytes]] = []
    for sec in pe.sections:
        if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) or sec.size_of_raw_data < 4:
            continue
        raw = pe.read_bytes_at_offset(sec.pointer_to_raw_data, sec.size_of_raw_data)
        sec_va = pe.image_base + sec.virtual_address
        data_sections.append((sec_va, sec_va + len(raw), sec.name, sec.characteristics, raw))

    resolved: dict[int, DataFnPtrSlot] = {}
    iat_lookup = iat_map or {}
    for va in candidate_vas:
        if va in resolved or va in sym_index or va in iat_lookup:
            continue
        for sec_va, sec_end, sec_name, chars, raw in data_sections:
            if sec_va <= va and va + 4 <= sec_end:
                off = va - sec_va
                target_va = struct.unpack_from("<I", raw, off)[0]
                if target_va in sym_index:
                    sym = sym_index[target_va]
                    resolved[va] = DataFnPtrSlot(
                        slot_va=va,
                        section_name=sec_name,
                        initial_target_va=target_va,
                        is_writable=bool(chars & IMAGE_SCN_MEM_WRITE),
                        target_kind="direct",
                        target_symbol=f"{sym.profile_name}!{sym.name}",
                    )
                elif target_va in iat_lookup:
                    iat_sym = iat_lookup[target_va]
                    resolved[va] = DataFnPtrSlot(
                        slot_va=va,
                        section_name=sec_name,
                        initial_target_va=target_va,
                        is_writable=bool(chars & IMAGE_SCN_MEM_WRITE),
                        target_kind="iat",
                        target_symbol=iat_sym.qualified_name,
                    )
                break
    return resolved


_RECOVERED_BSS_WRITE_RE = re.compile(
    r"\bwrite_u32\s*\(\s*(?:[^,]+,\s*)?0[xX]([0-9a-fA-F]{6,8})[uUlL]*\s*,\s*0[xX]([0-9a-fA-F]{6,8})[uUlL]*\s*\)"
)


def resolve_pe32_bss_fnptr_slots(
    pe_path: Path,
    candidate_vas: Iterable[int],
    sym_index: dict[int, RecoveredSymbol],
    iat_map: dict[int, IatSymbol] | None = None,
    data_fnptr_map: dict[int, DataFnPtrSlot] | None = None,
    recovered_cpp_texts: Iterable[str] | None = None,
) -> dict[int, BssFnPtrSlot]:
    """Resolve runtime-initialized `.bss` (or null-initialized writable `.data`) fnptr slots.

    Scans PE32 executable sections for x86-32 initialization stores to each candidate
    writable non-executable slot VA:
      - `C7 05 <bss_va> <imm32>` (`mov dword ptr [bss_va], imm32_code_va`)
      - `B8+r <imm32>; 89 <modrm> <bss_va>` / `B8 <imm32>; A3 <bss_va>`
      - `A1 <iat_va>; A3 <bss_va>` / `A1 <iat_va>; 89 05 <bss_va>` (`mov eax, [iat_va]; mov [bss_va], eax`)
      - `8B <modrm> <iat_va>; 89 <modrm> <bss_va>` / `8B 05 <iat_va>; A3 <bss_va>`

    Also optionally scans recovered C++ sources (`write_u32(..., 0x<bss_va>, 0x<code_va>)`).
    """
    pe = _safe_pe.SafePE.from_file(pe_path)
    if pe.is_pe32_plus:
        raise ValueError(f"Expected PE32 x86 image for BSS fnptr resolution, got PE32+: {pe_path}")

    iat_lookup = iat_map or {}
    dfp_lookup = data_fnptr_map or {}

    # Identify candidate VAs that live in writable, non-executable BSS / zero-initialized .data
    writable_sections: list[tuple[int, int, int, str, bytes]] = []
    exec_sections: list[tuple[int, bytes]] = []
    for sec in pe.sections:
        sec_va = pe.image_base + sec.virtual_address
        vsize = max(sec.virtual_size, sec.size_of_raw_data)
        if sec.characteristics & IMAGE_SCN_MEM_EXECUTE:
            if sec.size_of_raw_data >= 6:
                raw = pe.read_bytes_at_offset(sec.pointer_to_raw_data, sec.size_of_raw_data)
                exec_sections.append((sec_va, raw))
        elif sec.characteristics & IMAGE_SCN_MEM_WRITE:
            raw = (
                pe.read_bytes_at_offset(sec.pointer_to_raw_data, sec.size_of_raw_data)
                if sec.size_of_raw_data > 0
                else b""
            )
            writable_sections.append((sec_va, sec_va + len(raw), sec_va + vsize, sec.name, raw))

    bss_candidates: dict[int, str] = {}
    for va in candidate_vas:
        if va in bss_candidates or va in sym_index or va in iat_lookup or va in dfp_lookup:
            continue
        for sec_va, raw_end, virt_end, sec_name, raw in writable_sections:
            if sec_va <= va and va + 4 <= virt_end:
                if va >= raw_end:
                    # Uninitialized .bss section or virtual tail of .data
                    bss_name = sec_name if sec_name.lower() == ".bss" else f"{sec_name}(bss)"
                    bss_candidates[va] = bss_name
                elif va + 4 <= raw_end:
                    init_val = struct.unpack_from("<I", raw, va - sec_va)[0]
                    if init_val == 0:
                        bss_candidates[va] = sec_name
                break

    if not bss_candidates:
        return {}

    def _classify_target(target_va: int, is_mem_load: bool) -> tuple[int, str, str] | None:
        if is_mem_load:
            iat_sym = iat_lookup.get(target_va)
            if iat_sym is not None and not iat_sym.is_thunk:
                return target_va, "iat", iat_sym.qualified_name
            dfp_slot = dfp_lookup.get(target_va)
            if dfp_slot is not None:
                return dfp_slot.initial_target_va, dfp_slot.target_kind, dfp_slot.target_symbol
            return None
        sym = sym_index.get(target_va)
        if sym is not None:
            return target_va, "direct", f"{sym.profile_name}!{sym.name}"
        iat_sym = iat_lookup.get(target_va)
        if iat_sym is not None:
            return target_va, "iat", iat_sym.qualified_name
        return None

    # Map slot_va -> list of (init_site_va, target_va, target_kind, target_symbol, init_pattern)
    hits_by_slot: dict[int, list[tuple[int, int, str, str, str]]] = defaultdict(list)

    # Valid ModRM bytes for [disp32] with GPR (excluding ESP=4): 0x05,0x0D,0x15,0x1D,0x2D,0x35,0x3D
    _valid_modrm = {0x05, 0x0D, 0x15, 0x1D, 0x2D, 0x35, 0x3D}
    _modrm_to_mov_imm = {
        0x05: 0xB8,  # eax
        0x0D: 0xB9,  # ecx
        0x15: 0xBA,  # edx
        0x1D: 0xBB,  # ebx
        0x2D: 0xBD,  # ebp
        0x35: 0xBE,  # esi
        0x3D: 0xBF,  # edi
    }

    for slot_va in sorted(bss_candidates):
        pat = struct.pack("<I", slot_va)
        for sec_va, raw in exec_sections:
            raw_len = len(raw)
            pos = 0
            while True:
                pos = raw.find(pat, pos)
                if pos == -1:
                    break

                # Pattern 1: C7 05 <slot_va> <imm32> (mov dword ptr [slot_va], imm32)
                if pos >= 2 and raw[pos - 2] == 0xC7 and raw[pos - 1] == 0x05 and pos + 8 <= raw_len:
                    imm32 = struct.unpack_from("<I", raw, pos + 4)[0]
                    cl = _classify_target(imm32, is_mem_load=False)
                    if cl is not None:
                        hits_by_slot[slot_va].append((sec_va + pos - 2, cl[0], cl[1], cl[2], "mov_mem_imm32"))

                # Pattern 2 & 3: A3 <slot_va> (mov dword ptr [slot_va], eax)
                elif pos >= 1 and raw[pos - 1] == 0xA3:
                    # 2a: A1 <iat_va>; A3 <slot_va>
                    if pos >= 6 and raw[pos - 6] == 0xA1:
                        src_va = struct.unpack_from("<I", raw, pos - 5)[0]
                        cl = _classify_target(src_va, is_mem_load=True)
                        if cl is not None:
                            hits_by_slot[slot_va].append((sec_va + pos - 6, cl[0], cl[1], cl[2], "mov_eax_iat"))
                    # 2b: 8B 05 <iat_va>; A3 <slot_va>
                    elif pos >= 7 and raw[pos - 7] == 0x8B and raw[pos - 6] == 0x05:
                        src_va = struct.unpack_from("<I", raw, pos - 5)[0]
                        cl = _classify_target(src_va, is_mem_load=True)
                        if cl is not None:
                            hits_by_slot[slot_va].append((sec_va + pos - 7, cl[0], cl[1], cl[2], "mov_reg_iat"))
                    # 2c: B8 <imm32>; A3 <slot_va>
                    elif pos >= 6 and raw[pos - 6] == 0xB8:
                        imm32 = struct.unpack_from("<I", raw, pos - 5)[0]
                        cl = _classify_target(imm32, is_mem_load=False)
                        if cl is not None:
                            hits_by_slot[slot_va].append((sec_va + pos - 6, cl[0], cl[1], cl[2], "mov_reg_imm32"))

                # Pattern 4: 89 <modrm> <slot_va> (mov dword ptr [slot_va], r32)
                elif pos >= 2 and raw[pos - 2] == 0x89 and raw[pos - 1] in _valid_modrm:
                    modrm = raw[pos - 1]
                    # 4a: 8B <modrm> <iat_va>; 89 <modrm> <slot_va>
                    if pos >= 8 and raw[pos - 8] == 0x8B and raw[pos - 7] == modrm:
                        src_va = struct.unpack_from("<I", raw, pos - 6)[0]
                        cl = _classify_target(src_va, is_mem_load=True)
                        if cl is not None:
                            hits_by_slot[slot_va].append((sec_va + pos - 8, cl[0], cl[1], cl[2], "mov_reg_iat"))
                    # 4b: A1 <iat_va>; 89 05 <slot_va>
                    elif modrm == 0x05 and pos >= 7 and raw[pos - 7] == 0xA1:
                        src_va = struct.unpack_from("<I", raw, pos - 6)[0]
                        cl = _classify_target(src_va, is_mem_load=True)
                        if cl is not None:
                            hits_by_slot[slot_va].append((sec_va + pos - 7, cl[0], cl[1], cl[2], "mov_eax_iat"))
                    # 4c: B8+r <imm32>; 89 <modrm> <slot_va>
                    elif pos >= 7 and raw[pos - 7] == _modrm_to_mov_imm[modrm]:
                        imm32 = struct.unpack_from("<I", raw, pos - 6)[0]
                        cl = _classify_target(imm32, is_mem_load=False)
                        if cl is not None:
                            hits_by_slot[slot_va].append((sec_va + pos - 7, cl[0], cl[1], cl[2], "mov_reg_imm32"))

                pos += 1

    # Optional secondary pass over recovered C++ write_u32(slot_va, code_va) sites
    if recovered_cpp_texts is not None:
        unresolved_bss = {va for va in bss_candidates if va not in hits_by_slot}
        if unresolved_bss:
            for cpp_text in recovered_cpp_texts:
                if "write_u32" not in cpp_text:
                    continue
                for m in _RECOVERED_BSS_WRITE_RE.finditer(cpp_text):
                    slot_va = int(m.group(1), 16)
                    if slot_va not in unresolved_bss:
                        continue
                    imm32 = int(m.group(2), 16)
                    cl = _classify_target(imm32, is_mem_load=False)
                    if cl is not None:
                        hits_by_slot[slot_va].append((0, cl[0], cl[1], cl[2], "recovered_write"))

    resolved: dict[int, BssFnPtrSlot] = {}
    for slot_va, hits in hits_by_slot.items():
        hits.sort(key=lambda h: (h[0], h[1]))
        primary = hits[0]
        unique_targets: list[int] = []
        for _, tgt_va, _, _, _ in hits:
            if tgt_va not in unique_targets:
                unique_targets.append(tgt_va)
        resolved[slot_va] = BssFnPtrSlot(
            slot_va=slot_va,
            section_name=bss_candidates[slot_va],
            init_site_va=primary[0],
            target_va=primary[1],
            target_kind=primary[2],
            target_symbol=primary[3],
            init_pattern=primary[4],
            candidate_targets=tuple(unique_targets),
        )
    return resolved


def _split_top_level_commas(text: str) -> list[str]:
    """Split a C++ argument/parameter list by top-level commas."""
    if not text.strip():
        return []
    parts: list[str] = []
    cur: list[str] = []
    paren = 0
    angle = 0
    bracket = 0
    brace = 0
    in_str: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str is not None:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                cur.append(text[i])
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            cur.append(ch)
        elif ch == "(":
            paren += 1
            cur.append(ch)
        elif ch == ")":
            paren = max(0, paren - 1)
            cur.append(ch)
        elif ch == "<":
            angle += 1
            cur.append(ch)
        elif ch == ">":
            angle = max(0, angle - 1)
            cur.append(ch)
        elif ch == "[":
            bracket += 1
            cur.append(ch)
        elif ch == "]":
            bracket = max(0, bracket - 1)
            cur.append(ch)
        elif ch == "{":
            brace += 1
            cur.append(ch)
        elif ch == "}":
            brace = max(0, brace - 1)
            cur.append(ch)
        elif ch == "," and paren == 0 and angle == 0 and bracket == 0 and brace == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_param_list(params_str: str) -> tuple[tuple[str, str], ...]:
    """Parse a C++ parameter list into `(param_type, param_name)` tuples."""
    stripped = params_str.strip()
    if not stripped or stripped == "void":
        return ()
    result: list[tuple[str, str]] = []
    for idx, raw in enumerate(_split_top_level_commas(stripped)):
        # Remove default values if present
        if "=" in raw:
            raw = raw.split("=", 1)[0].strip()
        # Handle function pointer parameters like `void (*cb)(int)`
        if "(*" in raw or "(__" in raw:
            result.append((raw, f"p{idx}"))
            continue
        m = re.match(r"^(?P<ptype>.+?)\s*(?P<pname>[A-Za-z_][A-Za-z0-9_]*)$", raw)
        if m:
            ptype = m.group("ptype").strip()
            pname = m.group("pname").strip()
            # Guard against unnamed primitive like `std::uint32_t` or `const Foo*`
            if ptype and pname not in ("const", "volatile", "struct", "class", "unsigned", "signed", "int", "long", "short", "char", "float", "double", "void", "bool"):
                result.append((ptype, pname))
                continue
        result.append((raw, f"p{idx}"))
    return tuple(result)


def _detect_ops_type(params: Sequence[tuple[str, str]]) -> str | None:
    """Return the ops struct type name if the function takes a `*Ops*` parameter."""
    for ptype, pname in params:
        clean = ptype.replace("const", "").replace("*", "").replace("&", "").strip()
        if pname == "ops" or clean.endswith("Ops"):
            if "*" in ptype:
                return clean
    return None


def _parse_hpp_declarations(header_path: Path) -> list[dict[str, object]]:
    """Parse top-level / namespace-level C++ function declarations from a `.hpp` file."""
    text = header_path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    decls: list[dict[str, object]] = []

    in_block_comment = False
    in_struct = False
    struct_brace_depth = 0
    namespace_stack: list[str] = []
    brace_kind_stack: list[str] = []  # "ns", "extern_c", "other"
    in_extern_c = False
    stmt_buf: list[str] = []
    last_comment_va: int | None = None

    for raw_line in lines:
        line = raw_line
        # Strip block comments
        if in_block_comment:
            end_idx = line.find("*/")
            if end_idx == -1:
                continue
            line = line[end_idx + 2 :]
            in_block_comment = False
        while "/*" in line:
            start_idx = line.find("/*")
            end_idx = line.find("*/", start_idx + 2)
            if end_idx == -1:
                line = line[:start_idx]
                in_block_comment = True
                break
            line = line[:start_idx] + " " + line[end_idx + 2 :]

        # Check line comments for VA annotations before stripping
        if "//" in line:
            code_part, comment_part = line.split("//", 1)
            if not code_part.strip():
                m_va = _COMMENT_VA_RE.search(comment_part)
                if m_va:
                    last_comment_va = int(m_va.group(1), 16)
                continue
            line = code_part

        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            continue

        if in_struct:
            struct_brace_depth += s.count("{") - s.count("}")
            if struct_brace_depth <= 0:
                in_struct = False
                struct_brace_depth = 0
            continue

        if (
            s.startswith("static_assert")
            or s.startswith("inline constexpr")
            or s.startswith("constexpr")
            or s.startswith("using ")
            or s.startswith("typedef ")
        ):
            # Skip multi-line constexpr/static_assert until semicolon
            if not s.endswith(";"):
                stmt_buf = []
            continue

        if re.match(r"^(struct|class|enum|union)\b", s) and not s.endswith(";"):
            in_struct = True
            struct_brace_depth = s.count("{") - s.count("}")
            if struct_brace_depth <= 0 and "{" not in s:
                # Opening brace on next line
                struct_brace_depth = 1
            stmt_buf = []
            continue

        m_ns = re.match(r"^namespace\s+([A-Za-z0-9_:]*)\s*\{", s)
        if m_ns:
            ns_name = m_ns.group(1).strip()
            namespace_stack.append(ns_name)
            brace_kind_stack.append("ns")
            stmt_buf = []
            continue

        if re.match(r'^extern\s+"C"\s*\{', s):
            in_extern_c = True
            brace_kind_stack.append("extern_c")
            stmt_buf = []
            continue

        if s in ("}", "};"):
            if brace_kind_stack:
                kind = brace_kind_stack.pop()
                if kind == "ns" and namespace_stack:
                    namespace_stack.pop()
                elif kind == "extern_c":
                    in_extern_c = "extern_c" in brace_kind_stack
            stmt_buf = []
            continue

        # Skip inline function definitions in headers
        if "{" in s and not s.startswith('extern "C"'):
            in_struct = True
            struct_brace_depth = s.count("{") - s.count("}")
            if struct_brace_depth <= 0:
                in_struct = False
            stmt_buf = []
            continue

        stmt_buf.append(s)
        if s.endswith(";"):
            stmt = " ".join(stmt_buf)
            stmt_buf = []
            stmt = re.sub(r"\s+", " ", stmt).strip()
            # Strip leading `extern "C"` single-declaration prefix
            local_extern_c = in_extern_c
            if stmt.startswith('extern "C" '):
                stmt = stmt[len('extern "C" ') :].strip()
                local_extern_c = True
            if stmt.startswith("__declspec("):
                stmt = re.sub(r"^__declspec\([^)]*\)\s*", "", stmt)
            m = _DECL_RE.match(stmt) or _DECL_PTR_RET_RE.match(stmt)
            if m:
                ret = m.group("ret").strip()
                cc = (m.group("cc") or "").strip()
                name = m.group("name").strip()
                params_raw = m.group("params").strip()
                # Skip function-pointer typedefs / variables
                if "(" in ret or ")" in ret:
                    continue
                params = _parse_param_list(params_raw)
                ns_full = "::".join(p for p in namespace_stack if p)
                decls.append(
                    {
                        "name": name,
                        "return_type": ret,
                        "calling_convention": cc,
                        "params": params,
                        "signature": stmt,
                        "ops_type": _detect_ops_type(params),
                        "comment_va": last_comment_va,
                        "is_extern_c": local_extern_c,
                        "namespace": ns_full,
                        "header_path": header_path,
                    }
                )
                last_comment_va = None

    return decls


def _load_profile_regions(profile_dir: Path) -> tuple[dict[str, int], dict[int, str]]:
    """Load `region_name -> start_va` and `start_va -> region_name` from `profile.json`."""
    pj_path = profile_dir / "profile.json"
    if not pj_path.exists():
        return {}, {}
    try:
        data = json.loads(pj_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}, {}
    regions = data.get("regions", {})
    if not isinstance(regions, dict):
        return {}, {}
    by_name: dict[str, int] = {}
    by_va: dict[int, str] = {}
    for rname, rinfo in regions.items():
        if not isinstance(rinfo, dict):
            continue
        start = rinfo.get("start")
        if start is None:
            continue
        try:
            va = int(start, 16) if isinstance(start, str) else int(start)
        except ValueError:
            continue
        by_name[rname] = va
        by_va[va] = rname
    return by_name, by_va


def _find_profile_cpp(profile_dir: Path, header_path: Path) -> Path | None:
    """Locate the primary `.cpp` file corresponding to a profile header."""
    candidate = header_path.with_suffix(".cpp")
    if candidate.exists():
        return candidate
    cpps = [c for c in sorted(profile_dir.glob("*.cpp")) if c.name != "fixture_entry.cpp"]
    return cpps[0] if cpps else None


def index_recovered_profiles(
    profile_dirs: Sequence[Path] | None = None,
    profiles_root: Path = DEFAULT_PROFILES_ROOT,
) -> dict[int, RecoveredSymbol]:
    """Scan recovered profiles and build a `va -> RecoveredSymbol` index."""
    if profile_dirs is not None:
        dirs = [Path(d).resolve() for d in profile_dirs]
    else:
        root = Path(profiles_root).resolve()
        if not root.exists():
            return {}
        dirs = sorted(p for p in root.iterdir() if p.is_dir())

    index: dict[int, RecoveredSymbol] = {}
    for pdir in dirs:
        if not pdir.is_dir():
            continue
        profile_name = pdir.name
        reg_by_name, reg_by_va = _load_profile_regions(pdir)
        for hpp in sorted(pdir.glob("*.hpp")):
            src_cpp = _find_profile_cpp(pdir, hpp)
            for decl in _parse_hpp_declarations(hpp):
                name = str(decl["name"])
                comment_va = decl["comment_va"]
                va: int | None = None

                if name in reg_by_name:
                    va = reg_by_name[name]
                elif name.startswith("recovered_") and name[len("recovered_") :] in reg_by_name:
                    va = reg_by_name[name[len("recovered_") :]]
                else:
                    m_va = _VA_SUFFIX_RE.search(name)
                    if m_va:
                        cand = int(m_va.group(1), 16)
                        if cand in reg_by_va or cand >= 0x00400000:
                            va = cand
                    if va is None and isinstance(comment_va, int):
                        if comment_va in reg_by_va or comment_va >= 0x00400000:
                            va = comment_va

                if va is None or va in index:
                    continue

                params = decl["params"]
                assert isinstance(params, tuple)
                index[va] = RecoveredSymbol(
                    va=va,
                    name=name,
                    header_path=hpp.resolve(),
                    profile_name=profile_name,
                    signature=str(decl["signature"]),
                    calling_convention=str(decl["calling_convention"]),
                    param_count=len(params),
                    return_type=str(decl["return_type"]),
                    ops_type=decl["ops_type"] if isinstance(decl["ops_type"], str) else None,
                    params=params,
                    is_extern_c=bool(decl["is_extern_c"]),
                    namespace=str(decl["namespace"]),
                    source_path=src_cpp.resolve() if src_cpp else None,
                )
    return index


def find_harness_call_sites(cpp_text: str) -> list[CallSiteMatch]:
    """Find all `ops->invoke_callee(0x..., ...)` and `ops->call_fn(0x..., ...)` calls."""
    matches: list[CallSiteMatch] = []
    n = len(cpp_text)
    for m in _CALL_SITE_RE.finditer(cpp_text):
        kind = m.group(1)
        open_paren = m.end() - 1
        depth = 1
        i = open_paren + 1
        in_str: str | None = None
        while i < n and depth > 0:
            ch = cpp_text[i]
            if in_str is not None:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ('"', "'"):
                    in_str = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        if depth != 0:
            continue
        close_paren = i - 1
        arg_str = cpp_text[open_paren + 1 : close_paren]
        args = _split_top_level_commas(arg_str)
        if not args:
            continue
        m_hex = _HEX_LITERAL_RE.match(args[0])
        if not m_hex:
            continue
        callee_va = int(m_hex.group(1), 16)
        matches.append(
            CallSiteMatch(
                kind=kind,
                start=m.start(),
                end=close_paren + 1,
                callee_va=callee_va,
                args=tuple(args),
            )
        )
    return matches


def audit_links(
    profile_dirs: Sequence[Path] | None = None,
    profiles_root: Path = DEFAULT_PROFILES_ROOT,
    iat_pe: Path | None = None,
) -> dict[str, object]:
    """Audit all indirect harness call sites against the recovered symbol index (and optional PE32 IAT)."""
    if profile_dirs is not None:
        dirs = [Path(d).resolve() for d in profile_dirs]
    else:
        root = Path(profiles_root).resolve()
        dirs = sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []

    sym_index = index_recovered_profiles(profile_dirs=dirs)
    iat_map: dict[int, IatSymbol] = parse_pe32_iat_map(Path(iat_pe)) if iat_pe is not None else {}

    total_sites = 0
    invoke_callee_sites = 0
    call_fn_sites = 0
    direct_linkable_sites = 0
    iat_bridged_sites = 0
    remaining_stub_sites = 0

    called_vas: set[int] = set()
    resolved_vas: set[int] = set()
    iat_resolved_vas: set[int] = set()
    iat_symbol_counts: Counter[str] = Counter()
    remaining_va_counts: Counter[int] = Counter()
    remaining_va_callers: dict[int, set[str]] = defaultdict(set)
    cross_module_pairs: Counter[tuple[str, str]] = Counter()
    same_module_calls = 0
    cross_module_calls = 0

    for pdir in dirs:
        if not pdir.is_dir():
            continue
        for cpp in sorted(pdir.glob("*.cpp")):
            if cpp.name == "fixture_entry.cpp":
                continue
            text = cpp.read_text(encoding="utf-8", errors="ignore")
            if "invoke_callee" not in text and "call_fn" not in text:
                continue
            sites = find_harness_call_sites(text)
            for site in sites:
                total_sites += 1
                if site.kind == "invoke_callee":
                    invoke_callee_sites += 1
                else:
                    call_fn_sites += 1
                called_vas.add(site.callee_va)
                sym = sym_index.get(site.callee_va)
                if sym is not None:
                    direct_linkable_sites += 1
                    resolved_vas.add(site.callee_va)
                    if sym.profile_name == pdir.name:
                        same_module_calls += 1
                    else:
                        cross_module_calls += 1
                        cross_module_pairs[(pdir.name, sym.profile_name)] += 1
                elif site.callee_va in iat_map:
                    iat_sym = iat_map[site.callee_va]
                    iat_bridged_sites += 1
                    iat_resolved_vas.add(site.callee_va)
                    iat_symbol_counts[iat_sym.qualified_name] += 1
                else:
                    remaining_stub_sites += 1
                    remaining_va_counts[site.callee_va] += 1
                    remaining_va_callers[site.callee_va].add(pdir.name)

    pct = round((100.0 * direct_linkable_sites / total_sites), 2) if total_sites else 0.0
    iat_pct = round((100.0 * iat_bridged_sites / total_sites), 2) if total_sites else 0.0

    # Resolve remaining `.data` / `.rdata` initialized global function-pointer slots
    data_fnptr_map: dict[int, DataFnPtrSlot] = (
        resolve_pe32_data_fnptr_slots(
            Path(iat_pe),
            remaining_va_counts.keys(),
            sym_index=sym_index,
            iat_map=iat_map,
        )
        if iat_pe is not None and remaining_va_counts
        else {}
    )
    data_fnptr_resolved_sites = 0
    data_fnptr_counts: list[tuple[int, int]] = []
    if data_fnptr_map:
        for slot_va in list(data_fnptr_map.keys()):
            cnt = remaining_va_counts.pop(slot_va, 0)
            remaining_va_callers.pop(slot_va, None)
            if cnt > 0:
                data_fnptr_resolved_sites += cnt
                remaining_stub_sites -= cnt
                data_fnptr_counts.append((slot_va, cnt))
        data_fnptr_counts.sort(key=lambda item: (-item[1], item[0]))

    # Resolve remaining `.bss` / null-initialized `.data` runtime function-pointer slots
    bss_fnptr_map: dict[int, BssFnPtrSlot] = (
        resolve_pe32_bss_fnptr_slots(
            Path(iat_pe),
            remaining_va_counts.keys(),
            sym_index=sym_index,
            iat_map=iat_map,
            data_fnptr_map=data_fnptr_map,
        )
        if iat_pe is not None and remaining_va_counts
        else {}
    )
    bss_fnptr_resolved_sites = 0
    bss_fnptr_counts: list[tuple[int, int]] = []
    if bss_fnptr_map:
        for slot_va in list(bss_fnptr_map.keys()):
            cnt = remaining_va_counts.pop(slot_va, 0)
            remaining_va_callers.pop(slot_va, None)
            if cnt > 0:
                bss_fnptr_resolved_sites += cnt
                remaining_stub_sites -= cnt
                bss_fnptr_counts.append((slot_va, cnt))
        bss_fnptr_counts.sort(key=lambda item: (-item[1], item[0]))

    data_fnptr_pct = (
        round((100.0 * data_fnptr_resolved_sites / total_sites), 2) if total_sites else 0.0
    )
    bss_fnptr_pct = (
        round((100.0 * bss_fnptr_resolved_sites / total_sites), 2) if total_sites else 0.0
    )
    combined_resolved_sites = (
        direct_linkable_sites
        + iat_bridged_sites
        + data_fnptr_resolved_sites
        + bss_fnptr_resolved_sites
    )
    combined_resolved_pct = (
        round((100.0 * combined_resolved_sites / total_sites), 2) if total_sites else 0.0
    )
    top_data_fnptr = [
        {
            "slot_va": f"0x{slot_va:08X}",
            "section": data_fnptr_map[slot_va].section_name,
            "is_writable": data_fnptr_map[slot_va].is_writable,
            "initial_target_va": f"0x{data_fnptr_map[slot_va].initial_target_va:08X}",
            "target_kind": data_fnptr_map[slot_va].target_kind,
            "target_symbol": data_fnptr_map[slot_va].target_symbol,
            "call_count": cnt,
        }
        for slot_va, cnt in data_fnptr_counts[:15]
    ]
    top_bss_fnptr = [
        {
            "slot_va": f"0x{slot_va:08X}",
            "section": bss_fnptr_map[slot_va].section_name,
            "init_site_va": f"0x{bss_fnptr_map[slot_va].init_site_va:08X}",
            "target_va": f"0x{bss_fnptr_map[slot_va].target_va:08X}",
            "target_kind": bss_fnptr_map[slot_va].target_kind,
            "target_symbol": bss_fnptr_map[slot_va].target_symbol,
            "init_pattern": bss_fnptr_map[slot_va].init_pattern,
            "candidate_targets": [f"0x{t:08X}" for t in bss_fnptr_map[slot_va].candidate_targets],
            "call_count": cnt,
        }
        for slot_va, cnt in bss_fnptr_counts[:15]
    ]
    top_remaining = [
        {
            "va": f"0x{va:08X}",
            "call_count": count,
            "caller_profile_count": len(remaining_va_callers[va]),
            "sample_caller_profiles": sorted(remaining_va_callers[va])[:5],
        }
        for va, count in remaining_va_counts.most_common(10)
    ]
    top_iat = [
        {
            "symbol": sym_name,
            "bridge_kind": classify_iat_bridge(
                sym_name.split("!", 1)[0],
                sym_name.split("!", 1)[1] if "!" in sym_name else sym_name,
            ),
            "call_count": count,
        }
        for sym_name, count in iat_symbol_counts.most_common(15)
    ]
    top_pairs = [
        {
            "caller_profile": caller,
            "callee_profile": callee,
            "direct_call_sites": count,
        }
        for (caller, callee), count in cross_module_pairs.most_common(15)
    ]

    return {
        "schema": "win2win.direct-link-audit.v1",
        "profiles_scanned": len(dirs),
        "indexed_symbols": len(sym_index),
        "iat_pe": str(iat_pe) if iat_pe is not None else None,
        "iat_indexed_entries": len(iat_map),
        "total_call_sites": total_sites,
        "invoke_callee_sites": invoke_callee_sites,
        "call_fn_sites": call_fn_sites,
        "direct_linkable_sites": direct_linkable_sites,
        "direct_linkable_pct": pct,
        "iat_bridged_sites": iat_bridged_sites,
        "iat_bridged_pct": iat_pct,
        "data_fnptr_resolved_sites": data_fnptr_resolved_sites,
        "data_fnptr_resolved_pct": data_fnptr_pct,
        "bss_fnptr_resolved": bss_fnptr_resolved_sites,
        "bss_fnptr_resolved_sites": bss_fnptr_resolved_sites,
        "bss_fnptr_resolved_pct": bss_fnptr_pct,
        "combined_resolved_sites": combined_resolved_sites,
        "combined_resolved_pct": combined_resolved_pct,
        "same_module_direct_sites": same_module_calls,
        "cross_module_direct_sites": cross_module_calls,
        "remaining_stub_sites": remaining_stub_sites,
        "unique_called_vas": len(called_vas),
        "unique_resolved_vas": len(resolved_vas),
        "unique_iat_resolved_vas": len(iat_resolved_vas),
        "unique_data_fnptr_resolved_vas": len(data_fnptr_counts),
        "unique_bss_fnptr_resolved_vas": len(bss_fnptr_counts),
        "unique_remaining_vas": len(remaining_va_counts),
        "top_iat_bridged_symbols": top_iat,
        "top_data_fnptr_slots": top_data_fnptr,
        "top_bss_fnptr_slots": top_bss_fnptr,
        "top_remaining_vas": top_remaining,
        "top_cross_module_pairs": top_pairs,
    }


def _qualify_type(type_str: str, namespace: str) -> str:
    """Qualify a non-primitive type with `namespace::` when needed."""
    t = type_str.strip()
    if not namespace:
        return t
    # Preserve leading const / trailing pointers
    prefix = ""
    if t.startswith("const "):
        prefix = "const "
        t = t[len("const ") :].strip()
    suffix = ""
    while t.endswith("*") or t.endswith("&") or t.endswith("const"):
        if t.endswith("*"):
            suffix = "*" + suffix
            t = t[:-1].strip()
        elif t.endswith("&"):
            suffix = "&" + suffix
            t = t[:-1].strip()
        elif t.endswith("const"):
            suffix = " const" + suffix
            t = t[: -len("const")].strip()
    builtins = {
        "void",
        "bool",
        "char",
        "signed char",
        "unsigned char",
        "short",
        "unsigned short",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "long long",
        "unsigned long long",
        "float",
        "double",
    }
    if t in builtins or t.startswith("std::") or "::" in t:
        return f"{prefix}{t}{suffix}"
    return f"{prefix}{namespace}::{t}{suffix}"


def _is_scalar_u32_compatible(base_type: str) -> bool:
    """Return True if `base_type` can be marshaled cleanly from/to a `uint32_t` slot."""
    t = base_type.replace("const", "").strip()
    if t.endswith("*"):
        return True
    return t in {
        "bool",
        "char",
        "signed char",
        "unsigned char",
        "short",
        "unsigned short",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "float",
        "std::uint8_t",
        "std::int8_t",
        "std::uint16_t",
        "std::int16_t",
        "std::uint32_t",
        "std::int32_t",
        "std::uintptr_t",
        "std::size_t",
    }


def is_symbol_adaptable(sym: RecoveredSymbol) -> bool:
    """Check whether a `RecoveredSymbol` can be safely wrapped by a typed direct adapter."""
    ret_clean = sym.return_type.strip()
    if ret_clean != "void" and not _is_scalar_u32_compatible(ret_clean):
        return False

    non_self_non_ops = 0
    for idx, (ptype, pname) in enumerate(sym.params):
        clean_no_ptr = ptype.replace("const", "").replace("*", "").replace("&", "").strip()
        if pname == "ops" or (clean_no_ptr.endswith("Ops") and ("*" in ptype or "&" in ptype)):
            continue
        if idx == 0 and pname in ("self", "this_va", "self_va"):
            if not _is_scalar_u32_compatible(ptype):
                return False
            continue
        if idx == 1 and pname in ("self_va", "this_va") and sym.params[0][1] == "self":
            if not _is_scalar_u32_compatible(ptype):
                return False
            continue
        if not _is_scalar_u32_compatible(ptype):
            return False
        non_self_non_ops += 1

    return non_self_non_ops <= 8


def _marshal_u32_to_param(arg_expr: str, param_type: str, namespace: str) -> str:
    """Emit a warning-free C++20 conversion from `std::uint32_t` to `param_type`."""
    qtype = _qualify_type(param_type, namespace)
    clean = param_type.replace("const", "").strip()
    if clean.endswith("*"):
        return f"safe_ptr_cast<{qtype}>({arg_expr})"
    if clean == "bool":
        return f"({arg_expr} != 0u)"
    if clean == "float":
        return f"std::bit_cast<float>({arg_expr})"
    if clean == "std::uint32_t":
        return arg_expr
    return f"static_cast<{qtype}>({arg_expr})"


def _emit_ops_adapter_setup(ops_type: str, namespace: str) -> list[str]:
    """Emit typed ops setup forwarding compatible fields from `caller_ops`."""
    q_ops = _qualify_type(ops_type, namespace)
    return [
        f"    {q_ops} callee_ops{{}};",
        "    copy_compatible_ops(callee_ops, caller_ops);",
    ]


def _emit_direct_adapter(sym: RecoveredSymbol) -> str:
    """Generate a templated inline C++20 direct-call adapter for `sym`."""
    va_hex = f"{sym.va:08X}"
    qualified_callee = f"{sym.namespace}::{sym.name}" if sym.namespace else f"::{sym.name}"

    call_args: list[str] = []
    used_vars: set[str] = set()
    arg_slot = 0
    needs_ops = False
    ops_type_name: str | None = None

    for idx, (ptype, pname) in enumerate(sym.params):
        clean_no_ptr = ptype.replace("const", "").replace("*", "").replace("&", "").strip()
        if pname == "ops" or (clean_no_ptr.endswith("Ops") and ("*" in ptype or "&" in ptype)):
            needs_ops = True
            ops_type_name = clean_no_ptr
            call_args.append("&callee_ops" if "*" in ptype else "callee_ops")
            used_vars.add("caller_ops")
            continue
        if idx == 0 and pname in ("self", "this_va", "self_va"):
            call_args.append(_marshal_u32_to_param("this_va", ptype, sym.namespace))
            used_vars.add("this_va")
            continue
        if idx == 1 and pname in ("self_va", "this_va") and sym.params[0][1] == "self":
            call_args.append(_marshal_u32_to_param("this_va", ptype, sym.namespace))
            used_vars.add("this_va")
            continue
        slot_var = f"arg{arg_slot}"
        arg_slot += 1
        call_args.append(_marshal_u32_to_param(slot_var, ptype, sym.namespace))
        used_vars.add(slot_var)

    all_params = [
        "caller_ops",
        "this_va",
        "arg_count",
        "arg0",
        "arg1",
        "arg2",
        "arg3",
        "arg4",
        "arg5",
        "arg6",
        "arg7",
    ]
    unused_lines = [f"    (void){v};" for v in all_params if v not in used_vars]

    lines: list[str] = [
        f"// Direct C++ adapter for 0x{va_hex} -> {qualified_callee} ({sym.profile_name})",
        "template <typename CallerOps>",
        f"inline std::uint32_t w2w_direct_{va_hex}(",
        "    const CallerOps* caller_ops,",
        "    std::uint32_t this_va,",
        "    std::uint32_t arg_count,",
        "    std::uint32_t arg0 = 0u,",
        "    std::uint32_t arg1 = 0u,",
        "    std::uint32_t arg2 = 0u,",
        "    std::uint32_t arg3 = 0u,",
        "    std::uint32_t arg4 = 0u,",
        "    std::uint32_t arg5 = 0u,",
        "    std::uint32_t arg6 = 0u,",
        "    std::uint32_t arg7 = 0u) {",
    ]
    lines.extend(unused_lines)
    lines.append("#ifndef WIN2WIN_DIRECT_CALL_NO_TELEMETRY")
    lines.append("    g_direct_calls_executed.fetch_add(1u, std::memory_order_relaxed);")
    lines.append("#endif")
    if needs_ops and ops_type_name is not None:
        lines.extend(_emit_ops_adapter_setup(ops_type_name, sym.namespace))

    call_expr = f"{qualified_callee}({', '.join(call_args)})"
    ret_clean = sym.return_type.strip()
    if ret_clean == "void":
        lines.append(f"    {call_expr};")
        lines.append("    return 0u;")
    elif ret_clean.endswith("*"):
        lines.append(f"    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>({call_expr}));")
    elif ret_clean == "float":
        lines.append(f"    return std::bit_cast<std::uint32_t>({call_expr});")
    elif ret_clean == "std::uint32_t":
        lines.append(f"    return {call_expr};")
    else:
        lines.append(f"    return static_cast<std::uint32_t>({call_expr});")
    lines.append("}")
    return "\n".join(lines)


def _emit_iat_adapter(iat_sym: IatSymbol) -> str:
    """Generate a templated inline C++20 IAT/CRT/Win32 bridge adapter for `iat_sym`."""
    va_hex = f"{iat_sym.va:08X}"
    kind_name = classify_iat_bridge(iat_sym.dll_name, iat_sym.symbol_name)
    escaped_sym = iat_sym.qualified_name.replace("\\", "\\\\").replace('"', '\\"')
    thunk_note = " (FF 25 thunk)" if iat_sym.is_thunk else " (IAT slot)"
    lines = [
        f"// IAT/CRT/Win32 bridge adapter for 0x{va_hex} -> {iat_sym.qualified_name}{thunk_note}",
        "template <typename CallerOps>",
        f"inline std::uint32_t w2w_iat_{va_hex}(",
        "    const CallerOps* caller_ops,",
        "    std::uint32_t this_va,",
        "    std::uint32_t arg_count,",
        "    std::uint32_t arg0 = 0u,",
        "    std::uint32_t arg1 = 0u,",
        "    std::uint32_t arg2 = 0u,",
        "    std::uint32_t arg3 = 0u,",
        "    std::uint32_t arg4 = 0u,",
        "    std::uint32_t arg5 = 0u,",
        "    std::uint32_t arg6 = 0u,",
        "    std::uint32_t arg7 = 0u) {",
        "    (void)arg4;",
        "    (void)arg5;",
        "    (void)arg6;",
        "    (void)arg7;",
        "#ifndef WIN2WIN_DIRECT_CALL_NO_TELEMETRY",
        "    g_iat_bridged_calls_executed.fetch_add(1u, std::memory_order_relaxed);",
        "#endif",
        "    if (g_fallback_hooks.iat_dispatch != nullptr) {",
        f'        return g_fallback_hooks.iat_dispatch(0x{va_hex}u, "{escaped_sym}", '
        f"static_cast<std::uint32_t>(IatBridgeKind::k{kind_name}), "
        "this_va, arg_count, arg0, arg1, arg2, arg3);",
        "    }",
        "    if (caller_ops != nullptr) {",
        "        if constexpr (requires { caller_ops->invoke_callee(0u, 0u, 0u, 0u, 0u, 0u, 0u); }) {",
        "            if (caller_ops->invoke_callee != nullptr) {",
        f"                return caller_ops->invoke_callee(0x{va_hex}u, this_va, arg_count, arg0, arg1, arg2, arg3);",
        "            }",
        "        }",
        "    }",
        "    return 0u;",
        "}",
    ]
    return "\n".join(lines)


def _emit_data_fnptr_adapter(slot: DataFnPtrSlot) -> str:
    """Generate a templated inline C++20 adapter for an initialized `.data`/`.rdata` fnptr slot."""
    slot_hex = f"{slot.slot_va:08X}"
    tgt_hex = f"{slot.initial_target_va:08X}"
    tgt_fn = f"w2w_direct_{tgt_hex}" if slot.target_kind == "direct" else f"w2w_iat_{tgt_hex}"
    mut_note = "writable .data" if slot.is_writable else f"read-only {slot.section_name}"
    lines = [
        f"// Global function-pointer slot adapter for 0x{slot_hex} ({mut_note}) -> 0x{tgt_hex} ({slot.target_symbol})",
        "template <typename CallerOps>",
        f"inline std::uint32_t w2w_data_fnptr_{slot_hex}(",
        "    const CallerOps* caller_ops,",
        "    std::uint32_t this_va,",
        "    std::uint32_t arg_count,",
        "    std::uint32_t arg0 = 0u,",
        "    std::uint32_t arg1 = 0u,",
        "    std::uint32_t arg2 = 0u,",
        "    std::uint32_t arg3 = 0u,",
        "    std::uint32_t arg4 = 0u,",
        "    std::uint32_t arg5 = 0u,",
        "    std::uint32_t arg6 = 0u,",
        "    std::uint32_t arg7 = 0u) {",
        "#ifndef WIN2WIN_DIRECT_CALL_NO_TELEMETRY",
        "    g_data_fnptr_calls_executed.fetch_add(1u, std::memory_order_relaxed);",
        "#endif",
    ]
    if slot.is_writable:
        lines.extend(
            [
                "    if (g_fallback_hooks.read_u32_1 != nullptr) {",
                f"        const std::uint32_t live_va = g_fallback_hooks.read_u32_1(0x{slot_hex}u);",
                f"        if (live_va != 0u && live_va != 0x{tgt_hex}u) {{",
                "            if (caller_ops != nullptr) {",
                "                if constexpr (requires { caller_ops->invoke_callee(0u, 0u, 0u, 0u, 0u, 0u, 0u); }) {",
                "                    if (caller_ops->invoke_callee != nullptr) {",
                "                        return caller_ops->invoke_callee(live_va, this_va, arg_count, arg0, arg1, arg2, arg3);",
                "                    }",
                "                }",
                "            }",
                "            return 0u;",
                "        }",
                "    }",
            ]
        )
    lines.append(
        f"    return {tgt_fn}(caller_ops, this_va, arg_count, arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7);"
    )
    lines.append("}")
    return "\n".join(lines)


def _emit_bss_fnptr_adapter(slot: BssFnPtrSlot) -> str:
    """Generate a templated inline C++20 adapter for a runtime-initialized `.bss` fnptr slot."""
    slot_hex = f"{slot.slot_va:08X}"
    tgt_hex = f"{slot.target_va:08X}"
    tgt_fn = f"w2w_direct_{tgt_hex}" if slot.target_kind == "direct" else f"w2w_iat_{tgt_hex}"
    lines = [
        f"// Runtime-initialized {slot.section_name} fnptr slot adapter for 0x{slot_hex} "
        f"(init@0x{slot.init_site_va:08X}, {slot.init_pattern}) -> 0x{tgt_hex} ({slot.target_symbol})",
        "template <typename CallerOps>",
        f"inline std::uint32_t w2w_bss_fnptr_{slot_hex}(",
        "    const CallerOps* caller_ops,",
        "    std::uint32_t this_va,",
        "    std::uint32_t arg_count,",
        "    std::uint32_t arg0 = 0u,",
        "    std::uint32_t arg1 = 0u,",
        "    std::uint32_t arg2 = 0u,",
        "    std::uint32_t arg3 = 0u,",
        "    std::uint32_t arg4 = 0u,",
        "    std::uint32_t arg5 = 0u,",
        "    std::uint32_t arg6 = 0u,",
        "    std::uint32_t arg7 = 0u) {",
        "#ifndef WIN2WIN_DIRECT_CALL_NO_TELEMETRY",
        "    g_bss_fnptr_calls_executed.fetch_add(1u, std::memory_order_relaxed);",
        "#endif",
        "    if (g_fallback_hooks.read_u32_1 != nullptr) {",
        f"        const std::uint32_t live_va = g_fallback_hooks.read_u32_1(0x{slot_hex}u);",
        f"        if (live_va != 0u && live_va != 0x{tgt_hex}u) {{",
        "            if (caller_ops != nullptr) {",
        "                if constexpr (requires { caller_ops->invoke_callee(0u, 0u, 0u, 0u, 0u, 0u, 0u); }) {",
        "                    if (caller_ops->invoke_callee != nullptr) {",
        "                        return caller_ops->invoke_callee(live_va, this_va, arg_count, arg0, arg1, arg2, arg3);",
        "                    }",
        "                }",
        "            }",
        "            return 0u;",
        "        }",
        "    }",
        f"    return {tgt_fn}(caller_ops, this_va, arg_count, arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7);",
        "}",
    ]
    return "\n".join(lines)


def _rewrite_cpp_call_sites_full(
    cpp_text: str,
    adaptable_symbols: dict[int, RecoveredSymbol],
    iat_map: dict[int, IatSymbol] | None = None,
    data_fnptr_map: dict[int, DataFnPtrSlot] | None = None,
    bss_fnptr_map: dict[int, BssFnPtrSlot] | None = None,
) -> tuple[str, list[int], list[int], list[int], list[int], list[int]]:
    """Rewrite resolvable `ops->invoke_callee`/`ops->call_fn` calls to direct/IAT/data-fnptr/bss-fnptr C++ calls.

    Returns `(rewritten_text, resolved_direct_vas, resolved_iat_vas, resolved_data_fnptr_vas, resolved_bss_fnptr_vas, remaining_vas)`.
    """
    sites = find_harness_call_sites(cpp_text)
    if not sites:
        return cpp_text, [], [], [], [], []

    out_parts: list[str] = []
    last_pos = 0
    resolved_vas: list[int] = []
    iat_bridged_vas: list[int] = []
    data_fnptr_vas: list[int] = []
    bss_fnptr_vas: list[int] = []
    remaining_vas: list[int] = []

    for site in sites:
        sym = adaptable_symbols.get(site.callee_va)
        iat_sym = iat_map.get(site.callee_va) if (sym is None and iat_map) else None
        dfp_slot = (
            data_fnptr_map.get(site.callee_va)
            if (sym is None and iat_sym is None and data_fnptr_map)
            else None
        )
        bss_slot = (
            bss_fnptr_map.get(site.callee_va)
            if (sym is None and iat_sym is None and dfp_slot is None and bss_fnptr_map)
            else None
        )
        if sym is None and iat_sym is None and dfp_slot is None and bss_slot is None:
            remaining_vas.append(site.callee_va)
            continue

        va_hex = f"{site.callee_va:08X}"
        if sym is not None:
            fn_prefix = "w2w_direct_"
        elif iat_sym is not None:
            fn_prefix = "w2w_iat_"
        elif dfp_slot is not None:
            fn_prefix = "w2w_data_fnptr_"
        else:
            fn_prefix = "w2w_bss_fnptr_"
        if site.kind == "invoke_callee" and 3 <= len(site.args) <= 11:
            # ops->invoke_callee(va, this_va, arg_count, arg0, ..., argN)
            forwarded = ", ".join(site.args[1:])
            replacement = f"win2win::linked::{fn_prefix}{va_hex}(ops, {forwarded})"
        elif site.kind == "call_fn" and 2 <= len(site.args) <= 10:
            # ops->call_fn(va, ecx_va, arg0, ..., argN)
            ecx_va = site.args[1]
            rest = site.args[2:]
            arg_count = f"{len(rest)}u"
            if rest:
                replacement = (
                    f"win2win::linked::{fn_prefix}{va_hex}"
                    f"(ops, {ecx_va}, {arg_count}, {', '.join(rest)})"
                )
            else:
                replacement = (
                    f"win2win::linked::{fn_prefix}{va_hex}"
                    f"(ops, {ecx_va}, 0u)"
                )
        else:
            remaining_vas.append(site.callee_va)
            continue

        out_parts.append(cpp_text[last_pos : site.start])
        out_parts.append(replacement)
        last_pos = site.end
        if sym is not None:
            resolved_vas.append(site.callee_va)
        elif iat_sym is not None:
            iat_bridged_vas.append(site.callee_va)
        elif dfp_slot is not None:
            data_fnptr_vas.append(site.callee_va)
        else:
            bss_fnptr_vas.append(site.callee_va)

    out_parts.append(cpp_text[last_pos:])
    return "".join(out_parts), resolved_vas, iat_bridged_vas, data_fnptr_vas, bss_fnptr_vas, remaining_vas


def _rewrite_cpp_call_sites(
    cpp_text: str,
    adaptable_symbols: dict[int, RecoveredSymbol],
    iat_map: dict[int, IatSymbol] | None = None,
    data_fnptr_map: dict[int, DataFnPtrSlot] | None = None,
) -> tuple[str, list[int], list[int], list[int], list[int]]:
    """Rewrite resolvable `ops->invoke_callee`/`ops->call_fn` calls to direct/IAT/data-fnptr C++ calls.

    Returns `(rewritten_text, resolved_direct_vas, resolved_iat_vas, resolved_data_fnptr_vas, remaining_vas)`.
    """
    text, direct_vas, iat_vas, dfp_vas, _bss_vas, rem_vas = _rewrite_cpp_call_sites_full(
        cpp_text=cpp_text,
        adaptable_symbols=adaptable_symbols,
        iat_map=iat_map,
        data_fnptr_map=data_fnptr_map,
        bss_fnptr_map=None,
    )
    return text, direct_vas, iat_vas, dfp_vas, rem_vas


def rewrite_direct_calls_source(
    cpp_text: str,
    adaptable_symbols: dict[int, RecoveredSymbol],
    iat_map: dict[int, IatSymbol] | None = None,
    data_fnptr_map: dict[int, DataFnPtrSlot] | None = None,
) -> tuple[str, list[int], list[int], list[int], list[int]]:
    """Public source-to-source pass rewriting resolved `ops->invoke_callee`/`ops->call_fn` sites
    into direct typed C++ adapter calls (`win2win::linked::w2w_direct_*`, `w2w_iat_*`,
    `w2w_data_fnptr_*`) with zero virtual/function-pointer dispatch indirection.
    """
    return _rewrite_cpp_call_sites(
        cpp_text=cpp_text,
        adaptable_symbols=adaptable_symbols,
        iat_map=iat_map,
        data_fnptr_map=data_fnptr_map,
    )


def _inject_linked_header_include(cpp_text: str, own_header_name: str) -> str:
    """Inject `#include "win2win_linked_decls.hpp"` right after the module's own header."""
    inc_line = '#include "win2win_linked_decls.hpp"'
    if inc_line in cpp_text:
        return cpp_text
    pattern = re.compile(rf'(#include\s+"{re.escape(own_header_name)}"[^\n]*\n)')
    m = pattern.search(cpp_text)
    if m:
        pos = m.end()
        return cpp_text[:pos] + inc_line + "\n" + cpp_text[pos:]
    return inc_line + "\n" + cpp_text


def _resolve_module_dirs(
    module_specs: Sequence[str],
    profiles_root: Path,
) -> list[Path]:
    """Resolve CLI module arguments (paths or profile names) to concrete directories."""
    resolved: list[Path] = []
    seen: set[Path] = set()
    for spec in module_specs:
        cand = Path(spec)
        if not cand.is_dir():
            cand = profiles_root / spec
        if not cand.is_dir():
            raise FileNotFoundError(f"Profile directory not found: {spec}")
        full = cand.resolve()
        if full not in seen:
            seen.add(full)
            resolved.append(full)
    return resolved


_STRUCT_DEF_RE = re.compile(
    r"(?P<head>^\s*struct\s+(?:alignas\([^)]+\)\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{)",
    re.MULTILINE,
)
_CONSTEXPR_DEF_RE = re.compile(
    r"^(?P<line>\s*(?:inline\s+)?constexpr\s+[^;=]+\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=[^;]+;)",
    re.MULTILINE,
)


def _guard_duplicate_constexprs_in_header(text: str, duplicate_constexprs: set[str]) -> str:
    """Wrap duplicate namespace-level `constexpr` definitions in include-guard macros."""
    if not duplicate_constexprs:
        return text

    def _repl(m: re.Match[str]) -> str:
        cname = m.group("name")
        if cname not in duplicate_constexprs:
            return m.group(0)
        macro = f"WIN2WIN_CONSTEXPR_{cname}_DEFINED"
        return f"#ifndef {macro}\n#define {macro}\n{m.group('line')}\n#endif  // {macro}"

    return _CONSTEXPR_DEF_RE.sub(_repl, text)


def _guard_duplicate_structs_in_header(text: str, duplicate_structs: set[str]) -> str:
    """Wrap duplicate `struct Name { ... };` definitions in include-guard macros."""
    if not duplicate_structs:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _STRUCT_DEF_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        sname = m.group("name")
        if sname not in duplicate_structs:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        # Walk balanced braces from the '{' at m.end() - 1 to matching '};'
        brace_depth = 1
        i = m.end()
        while i < n and brace_depth > 0:
            ch = text[i]
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
            i += 1
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i < n and text[i] == ";":
            i += 1
        macro = f"WIN2WIN_STRUCT_{sname}_DEFINED"
        out.append(text[pos : m.start()])
        out.append(f"\n#ifndef {macro}\n#define {macro}\n")
        out.append(text[m.start() : i])
        out.append(f"\n#endif  // {macro}\n")
        pos = i
    return "".join(out)


def emit_linked_decls_header(
    out_path: Path,
    copied_headers: Sequence[str],
    adaptable_symbols: dict[int, RecoveredSymbol],
    used_adapter_vas: Iterable[int],
    iat_map: dict[int, IatSymbol],
    used_iat_vas: Iterable[int],
    data_fnptr_map: dict[int, DataFnPtrSlot] | None = None,
    used_data_fnptr_vas: Iterable[int] | None = None,
    bss_fnptr_map: dict[int, BssFnPtrSlot] | None = None,
    used_bss_fnptr_vas: Iterable[int] | None = None,
) -> Path:
    """Emit `win2win_linked_decls.hpp` with direct C++, IAT bridge, data-fnptr, and bss-fnptr adapters."""
    adapter_vas_set = set(used_adapter_vas)
    iat_vas_set = set(used_iat_vas)
    data_fnptr_vas_set = set(used_data_fnptr_vas or ())
    dfp_lookup = data_fnptr_map or {}
    bss_lookup: dict[int, BssFnPtrSlot] = dict(bss_fnptr_map) if bss_fnptr_map else {}
    bss_fnptr_vas_set = set(used_bss_fnptr_vas or ())

    # Backward-compatible preservation when downstream builders re-emit decls without passing bss_fnptr_map
    if bss_fnptr_map is None and used_bss_fnptr_vas is None:
        manifest_path = out_path / "link_manifest.json"
        if manifest_path.exists():
            try:
                mdata = json.loads(manifest_path.read_text(encoding="utf-8"))
                for entry in mdata.get("resolved_bss_fnptr_entries", []):
                    if isinstance(entry, dict):
                        s_va = int(str(entry["slot_va"]), 16)
                        bss_fnptr_vas_set.add(s_va)
                        bss_lookup[s_va] = BssFnPtrSlot(
                            slot_va=s_va,
                            section_name=str(entry.get("section", ".bss")),
                            init_site_va=int(str(entry.get("init_site_va", "0x0")), 16),
                            target_va=int(str(entry["target_va"]), 16),
                            target_kind=str(entry["target_kind"]),
                            target_symbol=str(entry["target_symbol"]),
                            init_pattern=str(entry.get("init_pattern", "mov_mem_imm32")),
                        )
            except (OSError, json.JSONDecodeError, KeyError, ValueError):
                pass

    for slot_va in data_fnptr_vas_set:
        slot = dfp_lookup.get(slot_va)
        if slot is None:
            continue
        if slot.target_kind == "direct" and slot.initial_target_va in adaptable_symbols:
            adapter_vas_set.add(slot.initial_target_va)
        elif slot.target_kind == "iat" and slot.initial_target_va in iat_map:
            iat_vas_set.add(slot.initial_target_va)

    for slot_va in bss_fnptr_vas_set:
        bslot = bss_lookup.get(slot_va)
        if bslot is None:
            continue
        if bslot.target_kind == "direct" and bslot.target_va in adaptable_symbols:
            adapter_vas_set.add(bslot.target_va)
        elif bslot.target_kind == "iat" and bslot.target_va in iat_map:
            iat_vas_set.add(bslot.target_va)

    # Determine which headers need to be included in win2win_linked_decls.hpp.
    # For large builds (>16 headers), only include headers owning emitted direct adapters
    # plus known runtime entry headers so MSVC /MP compiles 100+ TUs rapidly.
    if len(copied_headers) > 16:
        needed_headers: set[str] = {
            adaptable_symbols[va].header_path.name
            for va in adapter_vas_set
            if va in adaptable_symbols
        }
        for special in ("thread_handle_table.hpp", "startup_bulk_auto.hpp"):
            if special in copied_headers:
                needed_headers.add(special)
        included_headers = [h for h in copied_headers if h in needed_headers]
    else:
        included_headers = list(copied_headers)

    header_lines: list[str] = [
        "#pragma once",
        "",
        "// Auto-generated by tools/source-reconstruction/direct_call_linker.py",
        "// Direct C++ cross-module callee declarations, typed call adapters, and IAT bridges.",
        "",
        "#include <atomic>",
        "#include <bit>",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
    ]
    for hname in included_headers:
        header_lines.append(f'#include "{hname}"')
    header_lines.extend(
        [
            "",
            "namespace win2win::linked {",
            "",
            "inline std::atomic<std::uint64_t> g_direct_calls_executed{0u};",
            "inline std::atomic<std::uint64_t> g_iat_bridged_calls_executed{0u};",
            "inline std::atomic<std::uint64_t> g_data_fnptr_calls_executed{0u};",
            "inline std::atomic<std::uint64_t> g_bss_fnptr_calls_executed{0u};",
            "",
            "inline alignas(16) std::uint8_t g_null_ptr_guard[4096]{};",
            "",
            "template <typename PtrT>",
            "inline PtrT safe_ptr_cast(std::uint32_t va) noexcept {",
            "    if (va >= 0x00010000u && va < 0x7FFF0000u) {",
            "        return reinterpret_cast<PtrT>(static_cast<std::uintptr_t>(va));",
            "    }",
            "    return reinterpret_cast<PtrT>(g_null_ptr_guard);",
            "}",
            "",
            "enum class IatBridgeKind : std::uint32_t {",
        ]
    )
    for enum_name, enum_val in IAT_BRIDGE_ENUM:
        header_lines.append(f"    k{enum_name} = {enum_val}u,")
    header_lines.extend(
        [
            "};",
            "",
            "struct FallbackHooks {",
            "    std::uint32_t(__cdecl* invoke_callee_7)(",
            "        std::uint32_t, std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* invoke_callee_11)(",
            "        std::uint32_t, std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* invoke_vcall_12)(",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* call_fn_6)(",
            "        std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* read_vptr)(std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* iat_dispatch)(",
            "        std::uint32_t, const char*, std::uint32_t,",
            "        std::uint32_t, std::uint32_t,",
            "        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint32_t(__stdcall* tls_alloc)() = nullptr;",
            "    int(__stdcall* tls_free)(std::uint32_t) = nullptr;",
            "    void(__stdcall* init_cs)(void*) = nullptr;",
            "    int(__stdcall* init_cs_spin)(void*, std::uint32_t) = nullptr;",
            "    void(__stdcall* delete_cs)(void*) = nullptr;",
            "    int(__cdecl* register_atexit)(void(__cdecl*)()) = nullptr;",
            "    void(__cdecl* free_memory)(void*) = nullptr;",
            "    void* context = nullptr;",
            "    std::uint8_t (*read_u8)(void*, std::uint32_t) = nullptr;",
            "    std::uint16_t (*read_u16)(void*, std::uint32_t) = nullptr;",
            "    std::uint32_t (*read_u32)(void*, std::uint32_t) = nullptr;",
            "    void (*write_u8)(void*, std::uint32_t, std::uint8_t) = nullptr;",
            "    void (*write_u16)(void*, std::uint32_t, std::uint16_t) = nullptr;",
            "    void (*write_u32)(void*, std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint8_t(__cdecl* read_u8_1)(std::uint32_t) = nullptr;",
            "    std::uint16_t(__cdecl* read_u16_1)(std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* read_u32_1)(std::uint32_t) = nullptr;",
            "    void(__cdecl* write_u8_2)(std::uint32_t, std::uint8_t) = nullptr;",
            "    void(__cdecl* write_u16_2)(std::uint32_t, std::uint16_t) = nullptr;",
            "    void(__cdecl* write_u32_2)(std::uint32_t, std::uint32_t) = nullptr;",
            "    std::uint32_t(__cdecl* stack_base_va)() = nullptr;",
            "};",
            "",
            "inline FallbackHooks g_fallback_hooks{};",
            "",
            "template <typename DstOps, typename SrcOps>",
            "inline void copy_compatible_ops(DstOps& dst, const SrcOps* src) {",
            "    if (src != nullptr) {",
            "        if constexpr (requires { dst.invoke_callee = src->invoke_callee; }) {",
            "            dst.invoke_callee = src->invoke_callee;",
            "        }",
            "        if constexpr (requires { dst.invoke_vcall = src->invoke_vcall; }) {",
            "            dst.invoke_vcall = src->invoke_vcall;",
            "        }",
            "        if constexpr (requires { dst.call_fn = src->call_fn; }) {",
            "            dst.call_fn = src->call_fn;",
            "        }",
            "        if constexpr (requires { dst.read_vptr = src->read_vptr; }) {",
            "            dst.read_vptr = src->read_vptr;",
            "        }",
            "        if constexpr (requires { dst.read_u8 = src->read_u8; }) {",
            "            dst.read_u8 = src->read_u8;",
            "        }",
            "        if constexpr (requires { dst.read_u16 = src->read_u16; }) {",
            "            dst.read_u16 = src->read_u16;",
            "        }",
            "        if constexpr (requires { dst.read_u32 = src->read_u32; }) {",
            "            dst.read_u32 = src->read_u32;",
            "        }",
            "        if constexpr (requires { dst.write_u8 = src->write_u8; }) {",
            "            dst.write_u8 = src->write_u8;",
            "        }",
            "        if constexpr (requires { dst.write_u16 = src->write_u16; }) {",
            "            dst.write_u16 = src->write_u16;",
            "        }",
            "        if constexpr (requires { dst.write_u32 = src->write_u32; }) {",
            "            dst.write_u32 = src->write_u32;",
            "        }",
            "        if constexpr (requires { dst.stack_base_va = src->stack_base_va; }) {",
            "            dst.stack_base_va = src->stack_base_va;",
            "        }",
            "        if constexpr (requires { dst.context = src->context; }) {",
            "            dst.context = src->context;",
            "        }",
            "    }",
            "    // Populate any unmatched/null hooks from global standalone Win32 fallbacks.",
            "    if constexpr (requires { dst.invoke_callee = g_fallback_hooks.invoke_callee_7; }) {",
            "        if (dst.invoke_callee == nullptr) dst.invoke_callee = g_fallback_hooks.invoke_callee_7;",
            "    }",
            "    if constexpr (requires { dst.invoke_callee = g_fallback_hooks.invoke_callee_11; }) {",
            "        if (dst.invoke_callee == nullptr) dst.invoke_callee = g_fallback_hooks.invoke_callee_11;",
            "    }",
            "    if constexpr (requires { dst.invoke_vcall = g_fallback_hooks.invoke_vcall_12; }) {",
            "        if (dst.invoke_vcall == nullptr) dst.invoke_vcall = g_fallback_hooks.invoke_vcall_12;",
            "    }",
            "    if constexpr (requires { dst.call_fn = g_fallback_hooks.call_fn_6; }) {",
            "        if (dst.call_fn == nullptr) dst.call_fn = g_fallback_hooks.call_fn_6;",
            "    }",
            "    if constexpr (requires { dst.read_vptr = g_fallback_hooks.read_vptr; }) {",
            "        if (dst.read_vptr == nullptr) dst.read_vptr = g_fallback_hooks.read_vptr;",
            "    }",
            "    if constexpr (requires { dst.tls_alloc = g_fallback_hooks.tls_alloc; }) {",
            "        if (dst.tls_alloc == nullptr) dst.tls_alloc = g_fallback_hooks.tls_alloc;",
            "    }",
            "    if constexpr (requires { dst.tls_free = g_fallback_hooks.tls_free; }) {",
            "        if (dst.tls_free == nullptr) dst.tls_free = g_fallback_hooks.tls_free;",
            "    }",
            "    if constexpr (requires { dst.init_cs = g_fallback_hooks.init_cs; }) {",
            "        if (dst.init_cs == nullptr) dst.init_cs = g_fallback_hooks.init_cs;",
            "    }",
            "    if constexpr (requires { dst.init_cs_spin = g_fallback_hooks.init_cs_spin; }) {",
            "        if (dst.init_cs_spin == nullptr) dst.init_cs_spin = g_fallback_hooks.init_cs_spin;",
            "    }",
            "    if constexpr (requires { dst.delete_cs = g_fallback_hooks.delete_cs; }) {",
            "        if (dst.delete_cs == nullptr) dst.delete_cs = g_fallback_hooks.delete_cs;",
            "    }",
            "    if constexpr (requires { dst.register_atexit = g_fallback_hooks.register_atexit; }) {",
            "        if (dst.register_atexit == nullptr) dst.register_atexit = g_fallback_hooks.register_atexit;",
            "    }",
            "    if constexpr (requires { dst.free_memory = g_fallback_hooks.free_memory; }) {",
            "        if (dst.free_memory == nullptr) dst.free_memory = g_fallback_hooks.free_memory;",
            "    }",
            "    if constexpr (requires { dst.context = g_fallback_hooks.context; }) {",
            "        if (dst.context == nullptr) dst.context = g_fallback_hooks.context;",
            "    }",
            "    if constexpr (requires { dst.read_u8 = g_fallback_hooks.read_u8; }) {",
            "        if (dst.read_u8 == nullptr) dst.read_u8 = g_fallback_hooks.read_u8;",
            "    }",
            "    if constexpr (requires { dst.read_u16 = g_fallback_hooks.read_u16; }) {",
            "        if (dst.read_u16 == nullptr) dst.read_u16 = g_fallback_hooks.read_u16;",
            "    }",
            "    if constexpr (requires { dst.read_u32 = g_fallback_hooks.read_u32; }) {",
            "        if (dst.read_u32 == nullptr) dst.read_u32 = g_fallback_hooks.read_u32;",
            "    }",
            "    if constexpr (requires { dst.write_u8 = g_fallback_hooks.write_u8; }) {",
            "        if (dst.write_u8 == nullptr) dst.write_u8 = g_fallback_hooks.write_u8;",
            "    }",
            "    if constexpr (requires { dst.write_u16 = g_fallback_hooks.write_u16; }) {",
            "        if (dst.write_u16 == nullptr) dst.write_u16 = g_fallback_hooks.write_u16;",
            "    }",
            "    if constexpr (requires { dst.write_u32 = g_fallback_hooks.write_u32; }) {",
            "        if (dst.write_u32 == nullptr) dst.write_u32 = g_fallback_hooks.write_u32;",
            "    }",
            "    if constexpr (requires { dst.read_u8 = g_fallback_hooks.read_u8_1; }) {",
            "        if (dst.read_u8 == nullptr) dst.read_u8 = g_fallback_hooks.read_u8_1;",
            "    }",
            "    if constexpr (requires { dst.read_u16 = g_fallback_hooks.read_u16_1; }) {",
            "        if (dst.read_u16 == nullptr) dst.read_u16 = g_fallback_hooks.read_u16_1;",
            "    }",
            "    if constexpr (requires { dst.read_u32 = g_fallback_hooks.read_u32_1; }) {",
            "        if (dst.read_u32 == nullptr) dst.read_u32 = g_fallback_hooks.read_u32_1;",
            "    }",
            "    if constexpr (requires { dst.write_u8 = g_fallback_hooks.write_u8_2; }) {",
            "        if (dst.write_u8 == nullptr) dst.write_u8 = g_fallback_hooks.write_u8_2;",
            "    }",
            "    if constexpr (requires { dst.write_u16 = g_fallback_hooks.write_u16_2; }) {",
            "        if (dst.write_u16 == nullptr) dst.write_u16 = g_fallback_hooks.write_u16_2;",
            "    }",
            "    if constexpr (requires { dst.write_u32 = g_fallback_hooks.write_u32_2; }) {",
            "        if (dst.write_u32 == nullptr) dst.write_u32 = g_fallback_hooks.write_u32_2;",
            "    }",
            "    if constexpr (requires { dst.stack_base_va = g_fallback_hooks.stack_base_va; }) {",
            "        if (dst.stack_base_va == nullptr) dst.stack_base_va = g_fallback_hooks.stack_base_va;",
            "    }",
            "}",
            "",
        ]
    )
    for va in sorted(adapter_vas_set):
        if va in adaptable_symbols:
            header_lines.append(_emit_direct_adapter(adaptable_symbols[va]))
            header_lines.append("")
    for va in sorted(iat_vas_set):
        if va in iat_map:
            header_lines.append(_emit_iat_adapter(iat_map[va]))
            header_lines.append("")
    for va in sorted(data_fnptr_vas_set):
        if va in dfp_lookup:
            header_lines.append(_emit_data_fnptr_adapter(dfp_lookup[va]))
            header_lines.append("")
    for va in sorted(bss_fnptr_vas_set):
        if va in bss_lookup:
            header_lines.append(_emit_bss_fnptr_adapter(bss_lookup[va]))
            header_lines.append("")
    header_lines.append("}  // namespace win2win::linked")
    header_lines.append("")

    decls_path = out_path / "win2win_linked_decls.hpp"
    decls_path.write_text("\n".join(header_lines), encoding="utf-8", newline="\n")
    return decls_path


def link_modules(
    module_dirs: Sequence[Path],
    out_dir: Path,
    extra_adapter_vas: Iterable[int] | None = None,
    iat_pe: Path | None = None,
    sym_index: dict[int, RecoveredSymbol] | None = None,
    iat_map: dict[int, IatSymbol] | None = None,
    rewrite_direct_calls: bool = True,
    use_lto: bool = False,
) -> dict[str, object]:
    """Link multiple reconstructed profile directories with direct C++ and IAT bridge calls.

    Copies headers, rewrites `.cpp` call sites to `win2win::linked::w2w_direct_00XXXXXX`
    (and `win2win::linked::w2w_iat_00XXXXXX` when `iat_pe` is provided),
    generates `win2win_linked_decls.hpp`, `CMakeLists.txt`, and `link_manifest.json`.
    """
    dirs = [Path(d).resolve() for d in module_dirs]
    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)

    if sym_index is None:
        sym_index = index_recovered_profiles(profile_dirs=dirs)
    adaptable_symbols = {
        va: sym for va, sym in sym_index.items() if is_symbol_adaptable(sym)
    }
    if iat_map is None:
        iat_map = parse_pe32_iat_map(Path(iat_pe)) if iat_pe is not None else {}

    # Pre-scan candidate call-site VAs to resolve initialized `.data`/`.rdata` and runtime `.bss` fnptr slots
    data_fnptr_map: dict[int, DataFnPtrSlot] = {}
    bss_fnptr_map: dict[int, BssFnPtrSlot] = {}
    if iat_pe is not None and rewrite_direct_calls:
        candidate_vas: set[int] = set()
        for pdir in dirs:
            for cpp in sorted(pdir.glob("*.cpp")):
                if cpp.name == "fixture_entry.cpp":
                    continue
                ctext = cpp.read_text(encoding="utf-8", errors="ignore")
                if "invoke_callee" not in ctext and "call_fn" not in ctext:
                    continue
                for site in find_harness_call_sites(ctext):
                    if site.callee_va not in adaptable_symbols and site.callee_va not in iat_map:
                        candidate_vas.add(site.callee_va)
        if candidate_vas:
            data_fnptr_map = resolve_pe32_data_fnptr_slots(
                Path(iat_pe),
                candidate_vas,
                sym_index=adaptable_symbols,
                iat_map=iat_map,
            )
            rem_candidates = candidate_vas - set(data_fnptr_map.keys())
            if rem_candidates:
                bss_fnptr_map = resolve_pe32_bss_fnptr_slots(
                    Path(iat_pe),
                    rem_candidates,
                    sym_index=adaptable_symbols,
                    iat_map=iat_map,
                    data_fnptr_map=data_fnptr_map,
                )

    # Detect struct and constexpr definitions duplicated across multiple profile headers
    struct_owners: dict[str, set[str]] = defaultdict(set)
    constexpr_owners: dict[str, set[str]] = defaultdict(set)
    all_hpps: list[Path] = []
    for pdir in dirs:
        for hpp in sorted(pdir.glob("*.hpp")):
            all_hpps.append(hpp)
            htext = hpp.read_text(encoding="utf-8", errors="ignore")
            for sm in _STRUCT_DEF_RE.finditer(htext):
                struct_owners[sm.group("name")].add(hpp.name)
            for cm in _CONSTEXPR_DEF_RE.finditer(htext):
                constexpr_owners[cm.group("name")].add(hpp.name)
    duplicate_structs = {name for name, owners in struct_owners.items() if len(owners) > 1}
    duplicate_constexprs = {name for name, owners in constexpr_owners.items() if len(owners) > 1}

    copied_headers: list[str] = []
    rewritten_cpps: list[str] = []
    used_adapter_vas: set[int] = set()
    used_iat_vas: set[int] = set()
    used_data_fnptr_vas: set[int] = set()
    used_bss_fnptr_vas: set[int] = set()
    if extra_adapter_vas:
        for va in extra_adapter_vas:
            if va in adaptable_symbols:
                used_adapter_vas.add(va)
    total_rewritten = 0
    total_iat_bridged = 0
    total_data_fnptr = 0
    total_bss_fnptr = 0
    total_remaining = 0
    module_reports: list[dict[str, object]] = []

    for pdir in dirs:
        for hpp in sorted(pdir.glob("*.hpp")):
            dst_hpp = out_path / hpp.name
            if duplicate_structs or duplicate_constexprs:
                htext = hpp.read_text(encoding="utf-8", errors="ignore")
                guarded = _guard_duplicate_structs_in_header(htext, duplicate_structs)
                guarded = _guard_duplicate_constexprs_in_header(guarded, duplicate_constexprs)
                dst_hpp.write_text(guarded, encoding="utf-8", newline="\n")
            else:
                shutil.copy2(hpp, dst_hpp)
            if hpp.name not in copied_headers:
                copied_headers.append(hpp.name)

        for cpp in sorted(pdir.glob("*.cpp")):
            if cpp.name == "fixture_entry.cpp":
                continue
            orig_text = cpp.read_text(encoding="utf-8", errors="ignore")
            if rewrite_direct_calls:
                new_text, resolved_vas, iat_vas, dfp_vas, bss_vas, remaining_vas = _rewrite_cpp_call_sites_full(
                    orig_text,
                    adaptable_symbols,
                    iat_map=iat_map,
                    data_fnptr_map=data_fnptr_map,
                    bss_fnptr_map=bss_fnptr_map,
                )
            else:
                sites = find_harness_call_sites(orig_text)
                new_text = orig_text
                resolved_vas = []
                iat_vas = []
                dfp_vas = []
                bss_vas = []
                remaining_vas = [site.callee_va for site in sites]
            if resolved_vas or iat_vas or dfp_vas or bss_vas:
                own_hpp = cpp.with_suffix(".hpp").name
                new_text = _inject_linked_header_include(new_text, own_hpp)
                used_adapter_vas.update(resolved_vas)
                used_iat_vas.update(iat_vas)
                used_data_fnptr_vas.update(dfp_vas)
                used_bss_fnptr_vas.update(bss_vas)

            dst_cpp = out_path / cpp.name
            dst_cpp.write_text(new_text, encoding="utf-8", newline="\n")
            rewritten_cpps.append(cpp.name)
            total_rewritten += len(resolved_vas)
            total_iat_bridged += len(iat_vas)
            total_data_fnptr += len(dfp_vas)
            total_bss_fnptr += len(bss_vas)
            total_remaining += len(remaining_vas)
            module_reports.append(
                {
                    "profile": pdir.name,
                    "source": cpp.name,
                    "rewritten_direct_calls": len(resolved_vas),
                    "iat_bridged_calls": len(iat_vas),
                    "data_fnptr_calls": len(dfp_vas),
                    "bss_fnptr_calls": len(bss_vas),
                    "remaining_stub_calls": len(remaining_vas),
                    "resolved_vas": sorted({f"0x{v:08X}" for v in resolved_vas}),
                    "iat_bridged_vas": sorted({f"0x{v:08X}" for v in iat_vas}),
                    "data_fnptr_vas": sorted({f"0x{v:08X}" for v in dfp_vas}),
                    "bss_fnptr_vas": sorted({f"0x{v:08X}" for v in bss_vas}),
                }
            )

    decls_path = emit_linked_decls_header(
        out_path=out_path,
        copied_headers=copied_headers,
        adaptable_symbols=adaptable_symbols,
        used_adapter_vas=used_adapter_vas,
        iat_map=iat_map,
        used_iat_vas=used_iat_vas,
        data_fnptr_map=data_fnptr_map,
        used_data_fnptr_vas=used_data_fnptr_vas,
        bss_fnptr_map=bss_fnptr_map,
        used_bss_fnptr_vas=used_bss_fnptr_vas,
    )

    # Emit CMakeLists.txt
    cmake_sources = "\n    ".join(rewritten_cpps)
    msvc_opts = "/W4 /WX /EHsc /GL" if use_lto else "/W4 /WX /EHsc"
    gcc_opts = "-Wall -Wextra -Werror -flto=thin" if use_lto else "-Wall -Wextra -Werror"
    cmake_text = (
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(win2win_linked_modules LANGUAGES CXX)\n\n"
        "add_library(win2win_linked_modules STATIC\n"
        f"    {cmake_sources}\n"
        ")\n"
        "target_include_directories(win2win_linked_modules PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})\n"
        "target_compile_features(win2win_linked_modules PUBLIC cxx_std_20)\n"
        "if(MSVC)\n"
        f"    target_compile_options(win2win_linked_modules PRIVATE {msvc_opts})\n"
        "else()\n"
        f"    target_compile_options(win2win_linked_modules PRIVATE {gcc_opts})\n"
        "endif()\n"
    )
    (out_path / "CMakeLists.txt").write_text(cmake_text, encoding="utf-8", newline="\n")

    resolved_iat_entries = [
        {
            "va": f"0x{va:08X}",
            "iat_slot_va": f"0x{iat_map[va].iat_slot_va:08X}",
            "symbol": iat_map[va].qualified_name,
            "bridge_kind": classify_iat_bridge(iat_map[va].dll_name, iat_map[va].symbol_name),
            "is_thunk": iat_map[va].is_thunk,
        }
        for va in sorted(used_iat_vas)
    ]

    resolved_data_fnptr_entries = [
        {
            "slot_va": f"0x{va:08X}",
            "section": data_fnptr_map[va].section_name,
            "is_writable": data_fnptr_map[va].is_writable,
            "initial_target_va": f"0x{data_fnptr_map[va].initial_target_va:08X}",
            "target_kind": data_fnptr_map[va].target_kind,
            "target_symbol": data_fnptr_map[va].target_symbol,
        }
        for va in sorted(used_data_fnptr_vas)
    ]

    resolved_bss_fnptr_entries = [
        {
            "slot_va": f"0x{va:08X}",
            "section": bss_fnptr_map[va].section_name,
            "init_site_va": f"0x{bss_fnptr_map[va].init_site_va:08X}",
            "target_va": f"0x{bss_fnptr_map[va].target_va:08X}",
            "target_kind": bss_fnptr_map[va].target_kind,
            "target_symbol": bss_fnptr_map[va].target_symbol,
            "init_pattern": bss_fnptr_map[va].init_pattern,
        }
        for va in sorted(used_bss_fnptr_vas)
    ]

    manifest: dict[str, object] = {
        "schema": "win2win.direct-link-manifest.v1",
        "out_dir": str(out_path),
        "modules": [d.name for d in dirs],
        "rewrite_direct_calls": rewrite_direct_calls,
        "lto": use_lto,
        "iat_pe": str(iat_pe) if iat_pe is not None else None,
        "indexed_symbols": len(sym_index),
        "adaptable_symbols": len(adaptable_symbols),
        "unique_direct_adapters_emitted": len(used_adapter_vas),
        "unique_iat_adapters_emitted": len(used_iat_vas),
        "unique_data_fnptr_adapters_emitted": len(used_data_fnptr_vas),
        "unique_bss_fnptr_adapters_emitted": len(used_bss_fnptr_vas),
        "total_rewritten_direct_calls": total_rewritten,
        "total_iat_bridged_calls": total_iat_bridged,
        "total_data_fnptr_calls": total_data_fnptr,
        "total_bss_fnptr_calls": total_bss_fnptr,
        "total_remaining_stub_calls": total_remaining,
        "resolved_iat_entries": resolved_iat_entries,
        "resolved_data_fnptr_entries": resolved_data_fnptr_entries,
        "resolved_bss_fnptr_entries": resolved_bss_fnptr_entries,
        "headers": copied_headers,
        "sources": rewritten_cpps,
        "decls_header": decls_path.name,
        "module_reports": module_reports,
    }
    (out_path / "link_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Direct C++ Callee & Typed-Struct Linker for Win2Win reconstructed profiles."
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_ROOT,
        help="Root directory containing reconstructed profile subdirectories.",
    )
    parser.add_argument(
        "--audit-links",
        action="store_true",
        help="Audit all ops->invoke_callee / ops->call_fn call sites across profiles.",
    )
    parser.add_argument(
        "--link-modules",
        nargs="+",
        metavar="PROFILE_DIR",
        help="Profile directories (or names under --profiles-dir) to direct-link together.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        help="Output directory for --link-modules.",
    )
    parser.add_argument(
        "--iat-pe",
        type=Path,
        default=None,
        help="Optional PE32 executable to resolve IAT slots and FF 25 thunks to Win32/CRT bridges.",
    )
    parser.add_argument(
        "--rewrite-direct-calls",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Rewrite resolved ops->invoke_callee / ops->call_fn sites directly into typed C++ "
            "direct calls (enabled by default with --link-modules; pass --no-rewrite-direct-calls "
            "to keep indirect ops-> dispatch, or pass --rewrite-direct-calls with --profiles-dir "
            "and --out-dir to rewrite all profiles)."
        ),
    )
    parser.add_argument(
        "--lto",
        action="store_true",
        default=False,
        help="Emit LTO/ThinLTO flags (/GL for MSVC, -flto=thin for Clang/GCC) in generated CMakeLists.txt.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional path to write JSON output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if not args.audit_links and not args.link_modules and not args.rewrite_direct_calls:
        parser.error("Specify --audit-links, --link-modules, or --rewrite-direct-calls.")

    if args.audit_links:
        dirs = (
            _resolve_module_dirs(args.link_modules, args.profiles_dir)
            if args.link_modules
            else None
        )
        report = audit_links(
            profile_dirs=dirs,
            profiles_root=args.profiles_dir,
            iat_pe=args.iat_pe,
        )
        payload = json.dumps(report, indent=2)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(payload + "\n", encoding="utf-8")
        print(payload)
        return 0

    if not args.out_dir:
        parser.error("--out-dir is required when using --link-modules or --rewrite-direct-calls.")

    if args.link_modules:
        dirs = _resolve_module_dirs(args.link_modules, args.profiles_dir)
    else:
        root = Path(args.profiles_dir).resolve()
        dirs = sorted(
            p for p in root.iterdir()
            if p.is_dir() and (any(p.glob("*.hpp")) or any(p.glob("*.cpp")))
        )
        if not dirs:
            parser.error(f"No profile directories found under {args.profiles_dir}.")

    rewrite_flag = True if args.rewrite_direct_calls is None else bool(args.rewrite_direct_calls)
    manifest = link_modules(
        module_dirs=dirs,
        out_dir=args.out_dir,
        iat_pe=args.iat_pe,
        rewrite_direct_calls=rewrite_flag,
        use_lto=bool(args.lto),
    )
    payload = json.dumps(manifest, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
