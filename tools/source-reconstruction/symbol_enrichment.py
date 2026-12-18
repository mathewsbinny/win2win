"""Verified Readability & Symbol-Enrichment Pass for Win2Win source reconstruction.

Schema: ``win2win.symbol-enrichment.v1``

Mines semantic symbol evidence from four prioritized sources:
1. Overlay hints (``overlay_hints.py``, priority 1.0)
2. MSVC x86 RTTI ``CompleteObjectLocator`` / ``TypeDescriptor`` class names & vtables
3. PE ``.rdata`` log / assertion strings referenced by functions
   (e.g. ``"ResourceManager::load failed"`` -> ``ResourceManager_load``)
4. Win32 IAT API calls (``CreateFileA``, ``QueryPerformanceCounter``,
   ``EnterCriticalSection``, etc.)

Performs safe, semantics-preserving C++ readability cleanups on generated
``.hpp`` / ``.cpp`` / ``fixture_entry.cpp`` / ``profile.json`` files:
- Word-boundary, string/comment-aware identifier renaming across all profile files
- Trivial dead ``(void)tmp_N;`` and single-use temporary collapsing
- Optional ``clang-format`` pass (``--format``)
- Optional post-cleanup verification via ``run_profile.py`` (``--verify-profile``)
  so readability passes can never break 1:1 verified behavior.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import overlay_hints  # noqa: E402

SCHEMA = "win2win.symbol-enrichment.v1"

# Source priority weights (higher wins when merging evidence for the same VA)
SOURCE_PRIORITY: dict[str, float] = {
    "overlay_hint": 1.00,
    "rtti": 0.90,
    "string_log": 0.80,
    "iat_api": 0.60,
}

# Semantic naming table for common Win32 IAT imports
IAT_SEMANTIC_NAMES: dict[str, str] = {
    "CreateFileA": "win32_open_file",
    "CreateFileW": "win32_open_file_w",
    "ReadFile": "win32_read_file",
    "WriteFile": "win32_write_file",
    "SetFilePointer": "win32_seek_file",
    "SetFilePointerEx": "win32_seek_file_ex",
    "GetFileSize": "win32_get_file_size",
    "GetFileSizeEx": "win32_get_file_size_ex",
    "CloseHandle": "win32_close_handle",
    "QueryPerformanceCounter": "win32_query_perf_counter",
    "QueryPerformanceFrequency": "win32_query_perf_freq",
    "GetTickCount": "win32_get_tick_count",
    "timeGetTime": "win32_time_get_time",
    "EnterCriticalSection": "win32_lock_critical_section",
    "LeaveCriticalSection": "win32_unlock_critical_section",
    "InitializeCriticalSection": "win32_init_critical_section",
    "InitializeCriticalSectionAndSpinCount": "win32_init_critical_section",
    "DeleteCriticalSection": "win32_delete_critical_section",
    "WaitForSingleObject": "win32_wait_single_object",
    "WaitForMultipleObjects": "win32_wait_multiple_objects",
    "SetEvent": "win32_set_event",
    "ResetEvent": "win32_reset_event",
    "CreateThread": "win32_create_thread",
    "Sleep": "win32_sleep",
    "VirtualAlloc": "win32_virtual_alloc",
    "VirtualFree": "win32_virtual_free",
    "HeapAlloc": "win32_heap_alloc",
    "HeapFree": "win32_heap_free",
    "LoadLibraryA": "win32_load_library",
    "LoadLibraryW": "win32_load_library_w",
    "GetProcAddress": "win32_get_proc_address",
    "OutputDebugStringA": "win32_debug_log",
    "OutputDebugStringW": "win32_debug_log_w",
    "D3D11CreateDevice": "d3d11_create_device",
    "D3D11CreateDeviceAndSwapChain": "d3d11_create_device_swapchain",
    "CreateDXGIFactory": "dxgi_create_factory",
    "DirectInput8Create": "dinput8_create",
    "WSAStartup": "winsock_startup",
    "socket": "winsock_create_socket",
    "sendto": "winsock_send_to",
    "recvfrom": "winsock_recv_from",
}

# Patterns for mining Class::Method or subsystem names from log/assertion strings
_QUALIFIED_METHOD_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)+)\b"
)
_BRACKET_TAG_ACTION_RE = re.compile(
    r"\[([A-Za-z_][A-Za-z0-9_]{2,40})\]\s*([A-Za-z_][A-Za-z0-9_]{2,40})?"
)
_ASSERT_FUNC_RE = re.compile(
    r"(?:Assertion failed|ASSERT|VERIFY|CHECK|ERROR|FATAL)[^:\n]*:\s*([A-Za-z_][A-Za-z0-9_:]{2,64})"
)
_NON_IDENT_CHARS_RE = re.compile(r"[^A-Za-z0-9_]+")

# Patterns for safe C++ temporary collapsing
_TMP_DECL_RE = re.compile(
    r"^(?P<indent>[ \t]*)"
    r"(?:const[ \t]+)?"
    r"(?P<type>(?:std::)?(?:u?int(?:8|16|32|64)_t|size_t|float|double|bool|int|unsigned|char|void\s*\*))"
    r"[ \t]+(?P<var>(?:tmp|call_ret|val|res)_[0-9]+)"
    r"[ \t]*=[ \t]*(?P<expr>[^;]+);[ \t]*$"
)
_VOID_CAST_RE = re.compile(
    r"^[ \t]*\(void\)[ \t]*(?P<var>[A-Za-z_][A-Za-z0-9_]*)[ \t]*;[ \t]*$"
)
_RETURN_VAR_RE = re.compile(
    r"^(?P<indent>[ \t]*)return[ \t]+(?P<var>[A-Za-z_][A-Za-z0-9_]*)[ \t]*;[ \t]*$"
)
_PURE_SIDE_EFFECT_CALL_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:->|\.|::)[A-Za-z_][A-Za-z0-9_]*\s*\(.*\)$"
)


@dataclass
class SymbolEvidence:
    va: int
    proposed_name: str
    source: str  # "overlay_hint" | "rtti" | "string_log" | "iat_api"
    confidence: float
    evidence: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "va": overlay_hints.format_va(self.va),
            "proposed_name": self.proposed_name,
            "source": self.source,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence,
            "metadata": self.metadata,
        }


def sanitize_identifier(raw: str, *, fallback: str = "sym") -> str:
    """Convert arbitrary symbol/class/string text into a valid C++ identifier."""
    text = raw.strip()
    text = text.replace("::~", "_dtor_").replace("::", "_").replace("~", "dtor_")
    text = _NON_IDENT_CHARS_RE.sub("_", text).strip("_")
    text = re.sub(r"_+", "_", text)
    if not text:
        text = fallback
    if text[0].isdigit():
        text = f"fn_{text}"
    if text in overlay_hints.CPP_KEYWORDS:
        text = f"{text}_fn"
    return text


def demangle_msvc_rtti_name(mangled: str) -> str | None:
    """Demangle an MSVC x86 RTTI TypeDescriptor name into a readable class name.

    Examples:
        ``".?AVCHeuristicEuclidianDistance@Kaim@@"`` -> ``"Kaim::CHeuristicEuclidianDistance"``
        ``".?AUhkpMoppCode@@"`` -> ``"hkpMoppCode"``
        ``".?AV?$CVarRestorer@E@Kaim@@"`` -> ``"Kaim::CVarRestorer_E"``
    """
    text = mangled.strip().rstrip("\x00")
    if not text.startswith(".?A"):
        return None
    # Strip leading .?AV / .?AU / .?AT / .?AW4 etc.
    body = text[4:]
    if body.endswith("@@"):
        body = body[:-2]
    if not body:
        return None

    # Handle simple MSVC template encoding ?$Name@Arg1@Arg2@ -> Name_Arg1_Arg2
    parts = [p for p in body.split("@") if p]
    if not parts:
        return None

    rebuilt: list[str] = []
    i = 0
    while i < len(parts):
        part = parts[i]
        if part.startswith("?$"):
            tname = part[2:]
            targs: list[str] = []
            i += 1
            # Consume simple single-letter/identifier template args until next namespace
            while i < len(parts) and len(parts[i]) <= 2 and parts[i].isalnum():
                targs.append(parts[i])
                i += 1
            rebuilt.append(f"{tname}_{'_'.join(targs)}" if targs else tname)
        else:
            rebuilt.append(part)
            i += 1

    # MSVC lists innermost class first, outer namespaces after
    rebuilt.reverse()
    return "::".join(rebuilt)


def extract_symbol_from_string(text: str) -> tuple[str, float] | None:
    """Mine a candidate C++ symbol name and confidence from a log/assertion string."""
    s = text.strip()
    if len(s) < 4:
        return None

    # 1. Explicit C++ qualified Class::Method (highest string confidence)
    m = _QUALIFIED_METHOD_RE.search(s)
    if m:
        ident = sanitize_identifier(m.group(1))
        if len(ident) >= 4:
            return ident, 0.85

    # 2. Assertion / error prefix referencing a function or subsystem
    m = _ASSERT_FUNC_RE.search(s)
    if m:
        ident = sanitize_identifier(m.group(1))
        if len(ident) >= 4:
            return ident, 0.78

    # 3. Log tag "[Subsystem] action ..."
    m = _BRACKET_TAG_ACTION_RE.search(s)
    if m:
        tag = m.group(1)
        action = m.group(2)
        if action and action.lower() not in {"the", "for", "with", "from", "that", "this"}:
            return sanitize_identifier(f"{tag}_{action}"), 0.74
        return sanitize_identifier(tag), 0.68

    return None


def mine_string_evidence(
    func_strings: dict[int, list[str]],
) -> list[SymbolEvidence]:
    """Mine symbol evidence from a mapping of ``{func_va: [referenced_rdata_strings]}``."""
    results: list[SymbolEvidence] = []
    for va, strings in sorted(func_strings.items()):
        best: tuple[str, float, str] | None = None
        for s in strings:
            extracted = extract_symbol_from_string(s)
            if extracted is None:
                continue
            name, conf = extracted
            if best is None or conf > best[1]:
                best = (name, conf, s)
        if best is not None:
            results.append(
                SymbolEvidence(
                    va=va,
                    proposed_name=best[0],
                    source="string_log",
                    confidence=best[1],
                    evidence=best[2],
                )
            )
    return results


def mine_rtti_evidence(
    rtti_entries: list[dict[str, Any]],
) -> list[SymbolEvidence]:
    """Mine symbol evidence from MSVC RTTI vtable/method descriptors.

    Each entry may contain:
      - ``va`` or ``target_va`` (int or hex str)
      - ``mangled_type`` (e.g. ``".?AVCHeuristicEuclidianDistance@Kaim@@"``)
        OR ``class_name`` (e.g. ``"Kaim::CHeuristicEuclidianDistance"``)
      - ``vslot`` (optional int slot index; 0 -> ``scalar_dtor``)
      - ``method_hint`` (optional method name or description)
    """
    results: list[SymbolEvidence] = []
    for entry in rtti_entries:
        va = overlay_hints.parse_va(entry.get("va") or entry.get("target_va"))
        if va is None:
            continue
        cls_name = entry.get("class_name")
        if not cls_name and entry.get("mangled_type"):
            cls_name = demangle_msvc_rtti_name(str(entry["mangled_type"]))
        if not cls_name:
            continue

        method_hint = entry.get("method_hint")
        vslot = entry.get("vslot")
        if method_hint:
            raw_name = f"{cls_name}_{method_hint}"
        elif vslot == 0:
            raw_name = f"{cls_name}_scalar_dtor"
        elif isinstance(vslot, int):
            raw_name = f"{cls_name}_vslot_{vslot}"
        else:
            raw_name = cls_name

        results.append(
            SymbolEvidence(
                va=va,
                proposed_name=sanitize_identifier(raw_name),
                source="rtti",
                confidence=SOURCE_PRIORITY["rtti"],
                evidence=str(entry.get("mangled_type") or cls_name),
                metadata={"class_name": cls_name, "vslot": vslot},
            )
        )
    return results


def mine_rtti_from_profile(profile_data: dict[str, Any]) -> list[SymbolEvidence]:
    """Extract RTTI vtable slot evidence directly from a ``profile.json`` ``ordered_slots`` list."""
    entries: list[dict[str, Any]] = []
    slot_desc_re = re.compile(
        r"^(?P<cls>[A-Za-z_][A-Za-z0-9_:<>]*)\s+vslot\[(?P<slot>\d+)\]:\s*(?P<desc>.+)$"
    )
    for slot in profile_data.get("ordered_slots", ()):
        if not isinstance(slot, dict):
            continue
        target_va = slot.get("target_va")
        desc = str(slot.get("description", "")).strip()
        m = slot_desc_re.match(desc)
        if not m:
            continue
        cls_name = m.group("cls")
        vslot = int(m.group("slot"))
        detail = m.group("desc").strip()
        if "scalar deleting destructor" in detail.lower():
            method_hint = "scalar_dtor"
        else:
            method_hint = sanitize_identifier(detail.split("(")[0])
        entries.append(
            {
                "va": target_va,
                "class_name": cls_name,
                "vslot": vslot,
                "method_hint": method_hint,
            }
        )
    return mine_rtti_evidence(entries)


def mine_iat_evidence(
    func_iat_calls: dict[int, list[str]],
) -> list[SymbolEvidence]:
    """Mine symbol evidence from Win32 IAT API calls referenced by each function VA."""
    results: list[SymbolEvidence] = []
    for va, apis in sorted(func_iat_calls.items()):
        matched_base: str | None = None
        matched_api: str | None = None
        for api in apis:
            # Strip module prefix if present (e.g. "kernel32.dll!CreateFileA")
            short = api.split("!")[-1].strip()
            if short in IAT_SEMANTIC_NAMES:
                matched_base = IAT_SEMANTIC_NAMES[short]
                matched_api = short
                break
        if matched_base is None and apis:
            short = apis[0].split("!")[-1].strip()
            if short:
                matched_base = f"win32_call_{sanitize_identifier(short)}"
                matched_api = short
        if matched_base is not None and matched_api is not None:
            results.append(
                SymbolEvidence(
                    va=va,
                    proposed_name=f"{matched_base}_{va & 0xFFFFFFFF:08x}",
                    source="iat_api",
                    confidence=SOURCE_PRIORITY["iat_api"],
                    evidence=f"IAT:{matched_api}",
                    metadata={"apis": list(apis)},
                )
            )
    return results


def mine_overlay_hint_evidence(hints: dict[str, Any] | None) -> list[SymbolEvidence]:
    """Convert ``win2win.overlay-hints.v1`` function entries into top-priority evidence."""
    if not hints:
        return []
    results: list[SymbolEvidence] = []
    for va_hex, entry in hints.get("functions", {}).items():
        va = overlay_hints.parse_va(va_hex)
        if va is None or not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not name:
            continue
        results.append(
            SymbolEvidence(
                va=va,
                proposed_name=name,
                source="overlay_hint",
                confidence=SOURCE_PRIORITY["overlay_hint"],
                evidence=entry.get("comment") or f"overlay hint for {va_hex}",
                metadata=dict(entry),
            )
        )
    return results


def mine_from_pe_bytes(
    image_base: int,
    code_va: int,
    code_bytes: bytes,
    rdata_va: int,
    rdata_bytes: bytes,
    *,
    func_ranges: list[tuple[int, int]] | None = None,
    iat_map: dict[int, str] | None = None,
) -> dict[str, Any]:
    """Mine string references, MSVC RTTI TypeDescriptors, and IAT calls from PE buffers.

    Works on raw section buffers (no external ``BFBC2Game.exe`` required) and is
    also used by ``mine_from_pe_file()``.
    """
    rdata_end = rdata_va + len(rdata_bytes)
    code_end = code_va + len(code_bytes)

    if not func_ranges:
        func_ranges = [(code_va, code_end)]

    def _read_cstr(va: int, max_len: int = 256) -> str | None:
        if not (rdata_va <= va < rdata_end):
            return None
        off = va - rdata_va
        end = rdata_bytes.find(b"\x00", off, min(len(rdata_bytes), off + max_len))
        if end == -1 or end - off < 4:
            return None
        raw = rdata_bytes[off:end]
        if all(32 <= b <= 126 or b in (9, 10, 13) for b in raw):
            return raw.decode("ascii", errors="ignore")
        return None

    # 1. Scan each function's machine code for 32-bit immediate pointers into .rdata and IAT
    func_strings: dict[int, list[str]] = defaultdict(list)
    func_iats: dict[int, list[str]] = defaultdict(list)
    iat_map = iat_map or {}

    for fstart, fend in func_ranges:
        if fstart < code_va or fend > code_end or fend <= fstart:
            continue
        slice_bytes = code_bytes[fstart - code_va : fend - code_va]
        # Scan for 32-bit little-endian VA references (push imm32, mov reg imm32, call [iat])
        for i in range(0, max(0, len(slice_bytes) - 3)):
            imm = struct.unpack_from("<I", slice_bytes, i)[0]
            if rdata_va <= imm < rdata_end:
                s = _read_cstr(imm)
                if s and s not in func_strings[fstart]:
                    func_strings[fstart].append(s)
            elif imm in iat_map:
                api = iat_map[imm]
                if api not in func_iats[fstart]:
                    func_iats[fstart].append(api)

    # 2. Scan .rdata for MSVC RTTI CompleteObjectLocator -> TypeDescriptor -> vtable slots
    rtti_entries: list[dict[str, Any]] = []
    # Find all .?A... TypeDescriptor names in .rdata; in x86 MSVC TypeDescriptor layout:
    # +0x00: pVFTable, +0x04: spare, +0x08: char name[]
    td_va_to_mangled: dict[int, str] = {}
    search_pos = 0
    while True:
        idx = rdata_bytes.find(b".?A", search_pos)
        if idx == -1:
            break
        end = rdata_bytes.find(b"\x00", idx, min(len(rdata_bytes), idx + 256))
        if end != -1 and idx >= 8:
            mangled = rdata_bytes[idx:end].decode("ascii", errors="ignore")
            td_va = rdata_va + (idx - 8)
            td_va_to_mangled[td_va] = mangled
        search_pos = idx + 3

    # Match CompleteObjectLocator: signature(0), offset, cdOffset, pTypeDescriptor, pClassDescriptor
    col_va_to_mangled: dict[int, str] = {}
    for off in range(0, max(0, len(rdata_bytes) - 19), 4):
        sig, _voff, _cdoff, p_td, _p_cd = struct.unpack_from("<5I", rdata_bytes, off)
        if sig == 0 and p_td in td_va_to_mangled:
            col_va_to_mangled[rdata_va + off] = td_va_to_mangled[p_td]

    # Match vtable meta-pointer (vtable[-1] == col_va) -> vtable[0..N] in code range
    for off in range(0, max(0, len(rdata_bytes) - 7), 4):
        ptr = struct.unpack_from("<I", rdata_bytes, off)[0]
        if ptr in col_va_to_mangled:
            mangled = col_va_to_mangled[ptr]
            slot = 0
            v_off = off + 4
            while v_off + 4 <= len(rdata_bytes) and slot < 32:
                fn_va = struct.unpack_from("<I", rdata_bytes, v_off)[0]
                if not (code_va <= fn_va < code_end):
                    break
                rtti_entries.append(
                    {
                        "va": fn_va,
                        "mangled_type": mangled,
                        "vslot": slot,
                    }
                )
                slot += 1
                v_off += 4

    return {
        "string_evidence": mine_string_evidence(func_strings),
        "rtti_evidence": mine_rtti_evidence(rtti_entries),
        "iat_evidence": mine_iat_evidence(func_iats),
    }


def mine_from_pe_file(
    pe_path: Path | str,
    *,
    func_ranges: list[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Mine string, RTTI, and IAT symbol evidence from a Win32 PE32 file using ``pefile``."""
    import pefile

    pe = pefile.PE(str(pe_path), fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase

    code_va = 0
    code_bytes = b""
    rdata_va = 0
    rdata_bytes = b""

    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore").lower()
        va = image_base + sec.VirtualAddress
        data = sec.get_data()
        if name == ".text" or (not code_bytes and (sec.Characteristics & 0x20000000)):
            code_va = va
            code_bytes = data
        elif name in {".rdata", ".rodata"} or (not rdata_bytes and name == ".data"):
            rdata_va = va
            rdata_bytes = data

    iat_map: dict[int, str] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="ignore")
            for imp in entry.imports:
                if imp.name:
                    sym = imp.name.decode("ascii", errors="ignore")
                    iat_map[imp.address] = f"{dll}!{sym}"

    return mine_from_pe_bytes(
        image_base=image_base,
        code_va=code_va,
        code_bytes=code_bytes,
        rdata_va=rdata_va,
        rdata_bytes=rdata_bytes,
        func_ranges=func_ranges,
        iat_map=iat_map,
    )


def resolve_symbol_evidence(
    evidence_items: list[SymbolEvidence],
) -> dict[str, Any]:
    """Merge multi-source symbol evidence by VA, picking highest-priority winner and deduplicating names.

    Returns a ``win2win.symbol-enrichment.v1`` report dictionary.
    """
    by_va: dict[int, list[SymbolEvidence]] = defaultdict(list)
    for item in evidence_items:
        by_va[item.va].append(item)

    resolved: list[dict[str, Any]] = []
    used_names: set[str] = set()
    source_counts: dict[str, int] = defaultdict(int)

    for va in sorted(by_va.keys()):
        candidates = sorted(
            by_va[va],
            key=lambda e: (SOURCE_PRIORITY.get(e.source, 0.0), e.confidence),
            reverse=True,
        )
        winner = candidates[0]
        final_name = winner.proposed_name
        if final_name in used_names:
            final_name = f"{final_name}_{va & 0xFFFFFFFF:08x}"
        used_names.add(final_name)
        source_counts[winner.source] += 1

        resolved.append(
            {
                "va": overlay_hints.format_va(va),
                "name": final_name,
                "source": winner.source,
                "confidence": round(winner.confidence, 3),
                "evidence": winner.evidence,
                "candidates": [c.to_dict() for c in candidates],
            }
        )

    return {
        "schema": SCHEMA,
        "total_symbols": len(resolved),
        "source_counts": dict(sorted(source_counts.items())),
        "symbols": resolved,
    }


def collapse_trivial_temporaries(cpp_text: str) -> tuple[str, int]:
    """Safely collapse dead ``(void)tmp_N;`` and single-use temporary boilerplate.

    Semantics-preserving transformations performed within each function body:
    1. ``const T call_ret_0 = expr;`` + ``(void)call_ret_0;`` + ``return call_ret_0;``
       -> ``return expr;`` (when ``call_ret_0`` is not used elsewhere)
    2. ``const T tmp_0 = expr;`` + ``return tmp_0;``
       -> ``return expr;`` (when ``tmp_0`` is not used elsewhere)
    3. ``const T call_ret_0 = obj->fn(...);`` + ``(void)call_ret_0;`` (where ``call_ret_0``
       is never read anywhere else) -> ``obj->fn(...);`` (preserves call side effects!)
    4. Redundant ``(void)var;`` when ``var`` is referenced elsewhere in the same function body
       (removing compiler-warning noise without touching unused parameter casts).

    Returns ``(cleaned_cpp_text, num_collapses)``.
    """
    lines = cpp_text.splitlines(keepends=True)
    total_collapses = 0
    out_lines: list[str] = []

    # Process function-by-function using brace depth so variable usage counts are local
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        # Detect start of a function body (line ending with '{' at top or namespace scope)
        stripped = line.strip()
        if (
            stripped.endswith("{")
            and "(" in stripped
            and ")" in stripped
            and not stripped.startswith(("if", "else", "for", "while", "switch", "namespace", "struct", "class", "extern"))
        ):
            # Gather full function block by brace depth
            block = [line]
            depth = line.count("{") - line.count("}")
            j = i + 1
            while j < n and depth > 0:
                block.append(lines[j])
                depth += lines[j].count("{") - lines[j].count("}")
                j += 1
            cleaned_block, count = _collapse_temps_in_function_block(block)
            out_lines.extend(cleaned_block)
            total_collapses += count
            i = j
        else:
            out_lines.append(line)
            i += 1

    return "".join(out_lines), total_collapses


def _collapse_temps_in_function_block(block: list[str]) -> tuple[list[str], int]:
    """Apply safe temporary collapsing inside a single function's lines."""
    collapses = 0
    lines = list(block)

    def _count_ident_occurrences(body_lines: list[str], var: str) -> int:
        pat = re.compile(rf"\b{re.escape(var)}\b")
        return sum(len(pat.findall(ln)) for ln in body_lines)

    # Pass 1: Collapse decl + optional (void)var; + return var; OR unused side-effect call
    idx = 0
    while idx < len(lines):
        m_decl = _TMP_DECL_RE.match(lines[idx].rstrip("\r\n"))
        if not m_decl:
            idx += 1
            continue

        indent = m_decl.group("indent")
        var = m_decl.group("var")
        expr = m_decl.group("expr").strip()
        eol = "\r\n" if lines[idx].endswith("\r\n") else "\n"

        # Case A: decl; (void)var; return var;
        if idx + 2 < len(lines):
            m_void = _VOID_CAST_RE.match(lines[idx + 1].rstrip("\r\n"))
            m_ret = _RETURN_VAR_RE.match(lines[idx + 2].rstrip("\r\n"))
            if (
                m_void
                and m_void.group("var") == var
                and m_ret
                and m_ret.group("var") == var
                and _count_ident_occurrences(lines, var) == 3
            ):
                lines[idx : idx + 3] = [f"{indent}return {expr};{eol}"]
                collapses += 1
                continue

        # Case B: decl; return var;
        if idx + 1 < len(lines):
            m_ret = _RETURN_VAR_RE.match(lines[idx + 1].rstrip("\r\n"))
            if (
                m_ret
                and m_ret.group("var") == var
                and _count_ident_occurrences(lines, var) == 2
            ):
                lines[idx : idx + 2] = [f"{indent}return {expr};{eol}"]
                collapses += 1
                continue

        # Case C: decl = side_effect_call(...); (void)var; (var never used elsewhere)
        if idx + 1 < len(lines):
            m_void = _VOID_CAST_RE.match(lines[idx + 1].rstrip("\r\n"))
            if (
                m_void
                and m_void.group("var") == var
                and _count_ident_occurrences(lines, var) == 2
                and _PURE_SIDE_EFFECT_CALL_RE.match(expr)
            ):
                lines[idx : idx + 2] = [f"{indent}{expr};{eol}"]
                collapses += 1
                continue

        # Case D: decl; (void)var; where var IS used later (redundant (void) cast)
        if idx + 1 < len(lines):
            m_void = _VOID_CAST_RE.match(lines[idx + 1].rstrip("\r\n"))
            if (
                m_void
                and m_void.group("var") == var
                and _count_ident_occurrences(lines, var) > 2
            ):
                del lines[idx + 1]
                collapses += 1
                continue

        idx += 1

    return lines, collapses


def run_clang_format(paths: list[Path]) -> dict[str, Any]:
    """Run ``clang-format -i`` on the provided files if available on PATH."""
    exe = shutil.which("clang-format")
    if not exe:
        return {"ran": False, "skipped": True, "reason": "clang-format not found on PATH"}
    if not paths:
        return {"ran": False, "skipped": True, "reason": "no C++ files to format"}

    cmd = [exe, "-i", *[str(p) for p in paths]]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return {
        "ran": True,
        "skipped": False,
        "returncode": proc.returncode,
        "files_formatted": len(paths) if proc.returncode == 0 else 0,
        "stderr": proc.stderr.strip(),
    }


def verify_profile_with_runner(
    profile_json_path: Path,
    *,
    pe_path: Path | None = None,
    graph_dir: Path | None = None,
    launches: int = 1,
    runner_script: Path | None = None,
) -> dict[str, Any]:
    """Re-run ``run_profile.py`` after readability cleanup to guarantee 1:1 behavior."""
    script = runner_script or (HERE / "run_profile.py")
    if not script.is_file():
        return {
            "verified": False,
            "returncode": -1,
            "error": f"run_profile.py not found at {script}",
        }

    cmd = [sys.executable, "-B", str(script), "--profile", str(profile_json_path)]
    if pe_path is not None:
        cmd.extend(["--pe", str(pe_path)])
    if graph_dir is not None:
        cmd.extend(["--graph-dir", str(graph_dir)])
    if launches > 0:
        cmd.extend(["--launches", str(launches)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return {
        "verified": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "command": cmd,
    }


def enrich_profile_directory(
    src_dir: Path | str,
    out_dir: Path | str,
    *,
    hints: dict[str, Any] | None = None,
    hints_base_dir: Path | None = None,
    extra_evidence: list[SymbolEvidence] | None = None,
    pe_path: Path | None = None,
    collapse_temps: bool = True,
    format_code: bool = False,
    verify_profile: bool = False,
    verify_graph_dir: Path | None = None,
    verify_launches: int = 1,
    verify_runner_script: Path | None = None,
) -> dict[str, Any]:
    """End-to-end verified readability & symbol-enrichment pass on a profile directory.

    1. Non-destructively copies ``src_dir`` to ``out_dir`` (applying overlay hints if provided).
    2. Mines RTTI / string / IAT / overlay evidence and resolves final symbol names.
    3. Safely renames opaque identifiers across ``.hpp``, ``.cpp``, ``fixture_entry.cpp``,
       and ``profile.json``.
    4. Optionally collapses trivial dead ``(void)tmp_N;`` and single-use temporaries.
    5. Optionally runs ``clang-format``.
    6. Optionally re-runs ``run_profile.py`` (``--verify-profile``) to prove 1:1 parity.
    """
    src_path = Path(src_dir).resolve()
    out_path = Path(out_dir).resolve()
    if not src_path.is_dir():
        raise FileNotFoundError(f"Profile source directory not found: {src_path}")

    # Step 1: Copy or merge overlay hints non-destructively
    overlay_summary: dict[str, Any] | None = None
    if hints is not None:
        overlay_summary = overlay_hints.merge_hints_into_profile_sources(
            src_path, out_path, hints, hints_base_dir=hints_base_dir
        )
    elif out_path != src_path:
        if out_path.exists():
            shutil.rmtree(out_path)
        shutil.copytree(src_path, out_path)

    profile_json_path = out_path / "profile.json"
    profile_data: dict[str, Any] = {}
    if profile_json_path.is_file():
        profile_data = json.loads(profile_json_path.read_text(encoding="utf-8"))

    # Step 2: Gather multi-source evidence
    all_evidence: list[SymbolEvidence] = []
    all_evidence.extend(mine_overlay_hint_evidence(hints))
    all_evidence.extend(mine_rtti_from_profile(profile_data))
    if extra_evidence:
        all_evidence.extend(extra_evidence)

    if pe_path is not None and Path(pe_path).is_file():
        func_ranges: list[tuple[int, int]] = []
        for reg in profile_data.get("regions", {}).values():
            if isinstance(reg, dict):
                s = overlay_hints.parse_va(reg.get("start"))
                e = overlay_hints.parse_va(reg.get("end"))
                if s is not None and e is not None and e > s:
                    func_ranges.append((s, e))
        pe_mined = mine_from_pe_file(pe_path, func_ranges=func_ranges or None)
        all_evidence.extend(pe_mined["string_evidence"])
        all_evidence.extend(pe_mined["rtti_evidence"])
        all_evidence.extend(pe_mined["iat_evidence"])

    enrichment_report = resolve_symbol_evidence(all_evidence)

    # Step 3: Build rename map from opaque profile symbols -> resolved enriched names
    cpp_files = sorted(
        p for p in out_path.iterdir() if p.is_file() and p.suffix in {".hpp", ".h", ".cpp", ".cc"}
    )
    source_texts: dict[str, str] = {p.name: p.read_text(encoding="utf-8") for p in cpp_files}

    rename_map: dict[str, str] = {}
    region_rename_map: dict[str, str] = {}

    for sym in enrichment_report["symbols"]:
        va = overlay_hints.parse_va(sym["va"])
        if va is None:
            continue
        target_name = sym["name"]
        if not overlay_hints.is_valid_cpp_identifier(target_name):
            continue
        cpp_name, region_name = overlay_hints._discover_function_symbol_for_va(
            va, {}, profile_data, source_texts
        )
        if cpp_name and cpp_name != target_name and cpp_name not in rename_map:
            rename_map[cpp_name] = target_name
        if region_name and region_name != target_name and region_name not in region_rename_map:
            region_rename_map[region_name] = target_name

    identifiers_replaced = 0
    if rename_map:
        for fname in list(source_texts.keys()):
            updated, count = overlay_hints.replace_cpp_identifiers(source_texts[fname], rename_map)
            source_texts[fname] = updated
            identifiers_replaced += count

    # Step 4: Collapse trivial dead temporaries
    temps_collapsed = 0
    if collapse_temps:
        for fname in list(source_texts.keys()):
            if fname.endswith((".cpp", ".cc")):
                updated, count = collapse_trivial_temporaries(source_texts[fname])
                source_texts[fname] = updated
                temps_collapsed += count

    # Write updated C++ files and profile.json
    for fname, content in source_texts.items():
        (out_path / fname).write_text(content, encoding="utf-8")

    if profile_data and region_rename_map and isinstance(profile_data.get("regions"), dict):
        new_regions: dict[str, Any] = {}
        for rname, rspec in profile_data["regions"].items():
            new_regions[region_rename_map.get(rname, rname)] = rspec
        profile_data["regions"] = new_regions
        profile_json_path.write_text(
            json.dumps(profile_data, indent=2) + "\n", encoding="utf-8"
        )

    # Step 5: Optional clang-format
    format_result: dict[str, Any] | None = None
    if format_code:
        format_result = run_clang_format([out_path / fname for fname in source_texts])

    # Step 6: Optional post-cleanup verification via run_profile.py
    verify_result: dict[str, Any] | None = None
    if verify_profile:
        verify_result = verify_profile_with_runner(
            profile_json_path,
            pe_path=pe_path,
            graph_dir=verify_graph_dir,
            launches=verify_launches,
            runner_script=verify_runner_script,
        )

    enrichment_report.update(
        {
            "src_dir": str(src_path),
            "out_dir": str(out_path),
            "rename_map": rename_map,
            "identifiers_replaced": identifiers_replaced,
            "temporaries_collapsed": temps_collapsed,
            "overlay_summary": overlay_summary,
            "format_result": format_result,
            "verify_result": verify_result,
        }
    )
    return enrichment_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verified readability and symbol-enrichment pass for Win2Win profiles."
    )
    parser.add_argument("--src-dir", required=True, help="Input generated profile directory")
    parser.add_argument("--out-dir", required=True, help="Output enriched profile directory")
    parser.add_argument("--hints", help="Optional path to win2win.overlay-hints.v1 JSON")
    parser.add_argument("--pe", help="Optional path to original Win32 PE32 binary for mining/verify")
    parser.add_argument("--report-out", help="Optional path to write win2win.symbol-enrichment.v1 JSON")
    parser.add_argument("--no-collapse-temps", action="store_true", help="Disable temporary collapsing")
    parser.add_argument("--format", action="store_true", help="Run clang-format if installed")
    parser.add_argument(
        "--verify-profile",
        action="store_true",
        help="Re-run run_profile.py after cleanup to verify 1:1 behavior",
    )
    parser.add_argument("--graph-dir", help="Optional graph dir passed to run_profile.py")
    parser.add_argument("--launches", type=int, default=1, help="Native launches for --verify-profile")
    args = parser.parse_args(argv)

    hints_data: dict[str, Any] | None = None
    hints_base: Path | None = None
    if args.hints:
        hp = Path(args.hints)
        hints_data = overlay_hints.load_hints(hp)
        hints_base = hp.parent

    report = enrich_profile_directory(
        Path(args.src_dir),
        Path(args.out_dir),
        hints=hints_data,
        hints_base_dir=hints_base,
        pe_path=Path(args.pe) if args.pe else None,
        collapse_temps=not args.no_collapse_temps,
        format_code=args.format,
        verify_profile=args.verify_profile,
        verify_graph_dir=Path(args.graph_dir) if args.graph_dir else None,
        verify_launches=args.launches,
    )

    if args.report_out:
        out_p = Path(args.report_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    if args.verify_profile and report.get("verify_result") and not report["verify_result"]["verified"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
