#!/usr/bin/env python3
"""Self-contained Win2Win Native PE32/PE32+ Inspector.

Zero external dependencies beyond the existing Win2Win stack:
  - ``safe_pe_parser`` (bounded pure-Python PE32/PE32+ parser)
  - ``capstone`` (x86/x64 disassembly)
  - ``program_db.sqlite`` (optional SQLite recovery index)
  - ``--ghidra-cache`` JSON (optional cached Ghidra decompilations)

Subcommands:
  - ``inspect-exports <dll_or_exe> [--json]``
  - ``inspect-func <exe> <va> [--profiles-dir ...] [--program-db ...] [--ghidra-cache ...] [--json]``
  - ``trace-chain <exe> <start_va> [--depth 3] [--profiles-dir ...] [--program-db ...] [--json]``
"""

from __future__ import annotations

import argparse
from collections import Counter, deque
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys
import time
from typing import Any, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from safe_pe_parser import SafePE, SafePEError, SectionHeader  # noqa: E402

try:
    from capstone import (
        CS_ARCH_X86,
        CS_GRP_CALL,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_32,
        CS_MODE_64,
        Cs,
    )
    from capstone.x86 import (
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_CX,
        X86_REG_DX,
        X86_REG_ECX,
        X86_REG_EDX,
        X86_REG_RIP,
    )
except ImportError as exc:  # pragma: no cover - capstone is part of Win2Win env
    raise RuntimeError(
        "capstone is required for native_inspector.py"
    ) from exc

INSPECT_EXPORTS_SCHEMA = "win2win.inspect-exports.v1"
INSPECT_FUNC_SCHEMA = "win2win.inspect-func.v1"
TRACE_CHAIN_SCHEMA = "win2win.trace-chain.v1"

DEFAULT_PROFILES_DIR = HERE / "profiles"

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_DLL = 0x2000

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

_STDCALL_DECORATED_RE = re.compile(r"^_?([A-Za-z_][A-Za-z0-9_]*)@(\d+)$")
_FASTCALL_DECORATED_RE = re.compile(r"^@([A-Za-z_][A-Za-z0-9_]*)@(\d+)$")

_ECX_REGS = {X86_REG_ECX, X86_REG_CX}
_EDX_REGS = {X86_REG_EDX, X86_REG_DX}

_CONDITIONAL_JUMPS = frozenset(
    {
        "jo", "jno", "jb", "jnae", "jc", "jnb", "jae", "jnc",
        "jz", "je", "jnz", "jne", "jbe", "jna", "jnbe", "ja",
        "js", "jns", "jp", "jpe", "jnp", "jpo", "jl", "jnge",
        "jge", "jnl", "jle", "jng", "jnle", "jg", "jcxz", "jecxz", "jrcxz",
        "loop", "loope", "loopne", "loopz", "loopnz",
    }
)


def parse_va(raw: Any) -> int | None:
    """Parse a virtual address from hex string or integer."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            if s.lower().startswith("0x"):
                val = int(s, 16)
            elif all(c in "0123456789abcdefABCDEF" for c in s) and any(
                c in "abcdefABCDEF" for c in s
            ):
                val = int(s, 16)
            elif s.isdigit():
                val = int(s, 10)
            else:
                return None
            return val if val >= 0 else None
        except ValueError:
            return None
    return None


def format_va(va: int, is_64: bool = False) -> str:
    return f"0x{va:016x}" if is_64 or va > 0xFFFFFFFF else f"0x{va:08x}"


def machine_arch_name(machine: int) -> str:
    if machine == IMAGE_FILE_MACHINE_I386:
        return "x86-32"
    if machine == IMAGE_FILE_MACHINE_AMD64:
        return "x64-AMD64"
    if machine == IMAGE_FILE_MACHINE_ARM:
        return "ARM"
    if machine == IMAGE_FILE_MACHINE_ARM64:
        return "ARM64"
    return f"0x{machine:04x}"


def is_section_executable(sec: SectionHeader) -> bool:
    return bool(sec.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE))


def find_section_for_rva(pe: SafePE, rva: int) -> SectionHeader | None:
    for sec in pe.sections:
        span = sec.virtual_span
        if span > 0 and sec.virtual_address <= rva < sec.virtual_address + span:
            return sec
    return None


def find_section_for_va(pe: SafePE, va: int) -> SectionHeader | None:
    rva = pe.va_to_rva(va)
    if rva is None:
        return None
    return find_section_for_rva(pe, rva)


def make_disassembler(pe: SafePE) -> Cs:
    mode = CS_MODE_64 if pe.is_pe32_plus else CS_MODE_32
    md = Cs(CS_ARCH_X86, mode)
    md.detail = True
    return md


def _read_bounded_section_bytes(pe: SafePE, va: int, max_bytes: int) -> bytes:
    """Read up to ``max_bytes`` starting at ``va`` without crossing the section end."""
    rva = pe.va_to_rva(va)
    if rva is None:
        return b""
    sec = find_section_for_rva(pe, rva)
    if sec is None:
        return b""
    delta = rva - sec.virtual_address
    if sec.size_of_raw_data == 0 or delta >= sec.size_of_raw_data:
        return b""
    avail = min(max_bytes, sec.size_of_raw_data - delta)
    off = sec.pointer_to_raw_data + delta
    if off < 0 or off >= pe.file_size:
        return b""
    avail = min(avail, pe.file_size - off)
    if avail <= 0:
        return b""
    return pe.read_bytes_at_offset(off, avail)


def build_iat_map(pe: SafePE) -> tuple[dict[int, str], list[dict[str, Any]]]:
    """Parse PE imports and return ``(iat_va -> 'DLL!Symbol', structured_imports)``."""
    iat_map: dict[int, str] = {}
    structured: list[dict[str, Any]] = []
    thunk_size = 8 if pe.is_pe32_plus else 4

    try:
        descriptors = pe.parse_imports()
    except SafePEError:
        return iat_map, structured

    for desc in descriptors:
        syms_out: list[dict[str, Any]] = []
        for idx, sym in enumerate(desc.symbols):
            iat_rva = (
                desc.first_thunk + idx * thunk_size
                if desc.first_thunk != 0
                else sym.thunk_rva
            )
            iat_va = pe.image_base + iat_rva
            sym_label = sym.name if sym.name is not None else f"Ordinal#{sym.ordinal}"
            full_label = f"{desc.dll_name}!{sym_label}"
            iat_map[iat_va] = full_label
            # Also map OFT slot in case a synthetic binary references it directly.
            if desc.original_first_thunk != 0 and desc.original_first_thunk != desc.first_thunk:
                oft_va = pe.image_base + sym.thunk_rva
                iat_map.setdefault(oft_va, full_label)
            syms_out.append(
                {
                    "name": sym.name,
                    "ordinal": sym.ordinal,
                    "hint": sym.hint,
                    "iat_rva": f"0x{iat_rva:08x}",
                    "iat_va": format_va(iat_va, pe.is_pe32_plus),
                }
            )
        structured.append(
            {
                "dll_name": desc.dll_name,
                "symbol_count": len(syms_out),
                "symbols": syms_out,
            }
        )
    return iat_map, structured


def build_export_va_map(pe: SafePE) -> dict[int, str]:
    """Return ``va -> export_name`` for non-forwarded exports."""
    out: dict[int, str] = {}
    try:
        table = pe.parse_exports()
    except SafePEError:
        return out
    if table is None:
        return out
    for sym in table.symbols:
        if sym.forwarder is not None or sym.rva == 0:
            continue
        va = pe.image_base + sym.rva
        out[va] = sym.name if sym.name else f"Ordinal#{sym.ordinal}"
    return out


# ---------------------------------------------------------------------------
# Recovery Index (profiles/*/profile.json + optional program_db.sqlite)
# ---------------------------------------------------------------------------

class RecoveryIndex:
    """Fast lookup of recovered function VAs across Win2Win profiles and optional DB."""

    def __init__(self) -> None:
        # exact start VA -> list of (profile_name, region_name, start_va, end_va)
        self.by_start: dict[int, list[dict[str, Any]]] = {}
        self.ranges: list[tuple[int, int, str, str]] = []

    def add_region(
        self,
        profile_name: str,
        region_name: str,
        start_va: int,
        end_va: int | None,
    ) -> None:
        entry = {
            "profile": profile_name,
            "region": region_name,
            "start": format_va(start_va),
            "end": format_va(end_va) if end_va is not None else None,
        }
        existing = self.by_start.setdefault(start_va, [])
        if not any(
            e["profile"] == profile_name and e["region"] == region_name
            for e in existing
        ):
            existing.append(entry)
        if end_va is not None and end_va > start_va:
            self.ranges.append((start_va, end_va, profile_name, region_name))

    @classmethod
    def load(
        cls,
        profiles_dir: Path | None = None,
        program_db: Path | None = None,
    ) -> RecoveryIndex:
        idx = cls()
        if profiles_dir is not None and profiles_dir.is_dir():
            for prof_json in sorted(profiles_dir.glob("*/profile.json")):
                try:
                    data = json.loads(prof_json.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(data, dict):
                    continue
                prof_name = str(data.get("name") or prof_json.parent.name)
                regions = data.get("regions")
                if not isinstance(regions, dict):
                    continue
                for rname, rmeta in regions.items():
                    if not isinstance(rmeta, dict):
                        continue
                    s_va = parse_va(rmeta.get("start"))
                    e_va = parse_va(rmeta.get("end"))
                    if s_va is not None:
                        idx.add_region(prof_name, str(rname), s_va, e_va)

        if program_db is not None and program_db.is_file():
            idx._merge_program_db(program_db)
        return idx

    def _merge_program_db(self, db_path: Path) -> None:
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        except sqlite3.Error:
            try:
                conn = sqlite3.connect(str(db_path))
            except sqlite3.Error:
                return
        try:
            cur = conn.cursor()
            tables = {
                row[0]
                for row in cur.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "functions" not in tables:
                return
            cols = {
                row[1]
                for row in cur.execute("PRAGMA table_info(functions)").fetchall()
            }
            va_col = "va" if "va" in cols else ("start_va" if "start_va" in cols else None)
            if va_col is None:
                return
            prof_col = "profile" if "profile" in cols else (
                "profile_name" if "profile_name" in cols else None
            )
            name_col = "name" if "name" in cols else (
                "region_name" if "region_name" in cols else None
            )
            end_col = "end_va" if "end_va" in cols else None
            sel = [
                va_col,
                prof_col or "''",
                name_col or "''",
                end_col or "NULL",
            ]
            for row in cur.execute(f"SELECT {', '.join(sel)} FROM functions"):
                s_va = parse_va(row[0])
                if s_va is None:
                    continue
                prof_name = str(row[1] or "program_db")
                reg_name = str(row[2] or f"fn_{s_va:08x}")
                e_va = parse_va(row[3])
                self.add_region(prof_name, reg_name, s_va, e_va)
        except sqlite3.Error:
            return
        finally:
            conn.close()

    def lookup(self, va: int) -> dict[str, Any]:
        """Look up recovery status for ``va`` (exact match or containing region)."""
        exact = self.by_start.get(va)
        if exact:
            return {
                "recovered": True,
                "match_type": "exact",
                "primary_profile": exact[0]["profile"],
                "matches": list(exact),
            }
        containing = [
            {
                "profile": prof,
                "region": reg,
                "start": format_va(s),
                "end": format_va(e),
            }
            for s, e, prof, reg in self.ranges
            if s <= va < e
        ]
        if containing:
            return {
                "recovered": True,
                "match_type": "containing",
                "primary_profile": containing[0]["profile"],
                "matches": containing,
            }
        return {
            "recovered": False,
            "match_type": "none",
            "primary_profile": None,
            "matches": [],
        }


# ---------------------------------------------------------------------------
# Ghidra Cache Loader (zero Ghidra runtime required)
# ---------------------------------------------------------------------------

def lookup_ghidra_cache(cache_path: Path | None, va: int) -> dict[str, Any]:
    """Look up cached Ghidra C decompilation for ``va`` from a JSON file."""
    if cache_path is None:
        return {"requested": False, "found": False}
    if not cache_path.is_file():
        return {
            "requested": True,
            "found": False,
            "error": f"Ghidra cache file not found: {cache_path}",
        }
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "requested": True,
            "found": False,
            "error": f"Failed to parse Ghidra cache JSON: {exc}",
        }

    if not isinstance(raw, dict):
        return {"requested": True, "found": False}

    def _match_entry(entry: Any) -> dict[str, Any] | None:
        if isinstance(entry, str):
            return {
                "requested": True,
                "found": True,
                "status": "ok",
                "name": None,
                "signature": None,
                "decompiled_c": entry,
            }
        if isinstance(entry, dict):
            code = entry.get("decompiled_c") or entry.get("c_code") or entry.get("code")
            return {
                "requested": True,
                "found": True,
                "status": str(entry.get("status") or ("ok" if code else "empty")),
                "name": entry.get("name"),
                "signature": entry.get("signature"),
                "decompiled_c": code,
            }
        return None

    # 1. Check "functions" (dict or list)
    funcs = raw.get("functions")
    if isinstance(funcs, dict):
        for k, v in funcs.items():
            k_va = parse_va(v.get("va", k) if isinstance(v, dict) else k)
            if k_va == va:
                res = _match_entry(v)
                if res is not None:
                    return res
    elif isinstance(funcs, list):
        for item in funcs:
            if isinstance(item, dict) and parse_va(item.get("va")) == va:
                res = _match_entry(item)
                if res is not None:
                    return res

    # 2. Check "by_va" dict
    by_va = raw.get("by_va")
    if isinstance(by_va, dict):
        for k, v in by_va.items():
            k_va = parse_va(v.get("va", k) if isinstance(v, dict) else k)
            if k_va == va:
                res = _match_entry(v)
                if res is not None:
                    return res

    # 3. Direct top-level VA-keyed dict fallback
    for k, v in raw.items():
        if parse_va(k) == va:
            res = _match_entry(v)
            if res is not None:
                return res

    return {"requested": True, "found": False}


# ---------------------------------------------------------------------------
# Command 1: inspect-exports
# ---------------------------------------------------------------------------

def _analyze_export_calling_convention(
    pe: SafePE,
    md: Cs,
    va: int,
    raw_name: str | None,
    *,
    max_insns: int = 64,
) -> dict[str, Any]:
    """Bounded Capstone scan of an executable export to detect ``ret N`` & CC."""
    if pe.is_pe32_plus:
        code = _read_bounded_section_bytes(pe, va, min(512, max_insns * 15))
        scanned = 0
        ret_bytes: int | None = None
        for insn in md.disasm(code, va):
            scanned += 1
            if insn.mnemonic in ("ret", "retn", "retf"):
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    ret_bytes = int(insn.operands[0].imm)
                else:
                    ret_bytes = 0
                break
            if insn.mnemonic == "int3" or scanned >= max_insns:
                break
        return {
            "ret_bytes": ret_bytes,
            "calling_convention": "x64-fastcall",
            "arg_count_hint": None,
            "insn_count_scanned": scanned,
        }

    # Check MSVC x86 export decoration hints
    deco_cc: str | None = None
    deco_bytes: int | None = None
    if raw_name:
        m_fast = _FASTCALL_DECORATED_RE.match(raw_name)
        if m_fast:
            deco_cc = "__fastcall"
            deco_bytes = int(m_fast.group(2))
        else:
            m_std = _STDCALL_DECORATED_RE.match(raw_name)
            if m_std:
                deco_cc = "__stdcall"
                deco_bytes = int(m_std.group(2))

    # Follow up to 2 direct unconditional jmp thunks
    cur_va = va
    total_scanned = 0
    ret_bytes_found: int | None = None
    ecx_read_before_write = False
    edx_read_before_write = False
    ecx_written = False
    edx_written = False

    for _hop in range(3):
        code = _read_bounded_section_bytes(pe, cur_va, min(1024, max_insns * 15))
        if not code:
            break
        jumped_to: int | None = None
        hop_insns = 0
        for insn in md.disasm(code, cur_va):
            hop_insns += 1
            total_scanned += 1

            # Follow leading unconditional direct jump thunk (e.g., incremental link / wrapper)
            if (
                hop_insns == 1
                and insn.mnemonic == "jmp"
                and insn.operands
                and insn.operands[0].type == X86_OP_IMM
            ):
                target = int(insn.operands[0].imm)
                sec = find_section_for_va(pe, target)
                if sec is not None and is_section_executable(sec):
                    jumped_to = target
                    break

            # Track ecx / edx read-before-write for __thiscall / __fastcall detection
            try:
                regs_read, regs_write = insn.regs_access()
            except Exception:
                regs_read, regs_write = ([], [])

            # Note: `xor ecx, ecx` is a zeroing idiom, not a live incoming argument read
            is_self_zero = (
                insn.mnemonic in ("xor", "sub")
                and len(insn.operands) == 2
                and insn.operands[0].type == X86_OP_REG
                and insn.operands[1].type == X86_OP_REG
                and insn.operands[0].reg == insn.operands[1].reg
            )
            if not is_self_zero:
                if not ecx_written and any(r in _ECX_REGS for r in regs_read):
                    ecx_read_before_write = True
                if not edx_written and any(r in _EDX_REGS for r in regs_read):
                    edx_read_before_write = True
            if any(r in _ECX_REGS for r in regs_write):
                ecx_written = True
            if any(r in _EDX_REGS for r in regs_write):
                edx_written = True

            if insn.mnemonic in ("ret", "retn", "retf"):
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    ret_bytes_found = int(insn.operands[0].imm)
                else:
                    ret_bytes_found = 0
                break

            if insn.mnemonic == "int3" or total_scanned >= max_insns:
                break

        if ret_bytes_found is not None or jumped_to is None:
            break
        cur_va = jumped_to

    # Combine disassembly evidence with decoration hints
    if ret_bytes_found is not None:
        if ret_bytes_found > 0:
            if deco_cc == "__fastcall" or (ecx_read_before_write and edx_read_before_write):
                cc = "__fastcall"
                arg_hint = (ret_bytes_found // 4) + 2
            elif deco_cc == "__stdcall":
                cc = "__stdcall"
                arg_hint = ret_bytes_found // 4
            elif ecx_read_before_write:
                cc = "__thiscall"
                arg_hint = (ret_bytes_found // 4) + 1
            else:
                cc = "__stdcall"
                arg_hint = ret_bytes_found // 4
        else:
            # Plain `ret` (0 stack cleanup bytes)
            if deco_cc is not None:
                cc = deco_cc
                arg_hint = (deco_bytes // 4) if deco_bytes is not None else 0
            elif ecx_read_before_write and edx_read_before_write:
                cc = "__fastcall"
                arg_hint = 2
            elif ecx_read_before_write:
                cc = "__thiscall"
                arg_hint = 1
            else:
                cc = "__cdecl"
                arg_hint = None
    elif deco_cc is not None:
        cc = deco_cc
        ret_bytes_found = deco_bytes
        arg_hint = (deco_bytes // 4) if deco_bytes is not None else None
    else:
        cc = "unknown"
        arg_hint = None

    return {
        "ret_bytes": ret_bytes_found,
        "calling_convention": cc,
        "arg_count_hint": arg_hint,
        "insn_count_scanned": total_scanned,
    }


def inspect_exports(pe_path: Path, *, max_insns: int = 64) -> dict[str, Any]:
    """Parse PE32/PE32+ exports & imports and detect x86 ``ret N`` conventions."""
    t0 = time.perf_counter()
    resolved = Path(pe_path).resolve()
    pe = SafePE.from_file(resolved)
    md = make_disassembler(pe)

    arch = machine_arch_name(pe.machine)
    is_dll = bool(pe.characteristics & IMAGE_FILE_DLL)
    entry_va = (
        pe.image_base + pe.address_of_entry_point
        if pe.address_of_entry_point
        else None
    )

    exp_table = pe.parse_exports()
    exports_out: list[dict[str, Any]] = []
    cc_counts: Counter[str] = Counter()

    if exp_table is not None:
        for sym in exp_table.symbols:
            if sym.forwarder is not None:
                cc_counts["forwarded"] += 1
                exports_out.append(
                    {
                        "ordinal": sym.ordinal,
                        "name": sym.name,
                        "rva": f"0x{sym.rva:08x}",
                        "va": None,
                        "section": None,
                        "is_executable": False,
                        "forwarder": sym.forwarder,
                        "ret_bytes": None,
                        "calling_convention": "forwarded",
                        "arg_count_hint": None,
                        "insn_count_scanned": 0,
                    }
                )
                continue

            va = pe.image_base + sym.rva if sym.rva else 0
            sec = find_section_for_rva(pe, sym.rva) if sym.rva else None
            is_exec = sec is not None and is_section_executable(sec)

            if is_exec and va != 0:
                cc_info = _analyze_export_calling_convention(
                    pe, md, va, sym.name, max_insns=max_insns
                )
            else:
                cc_info = {
                    "ret_bytes": None,
                    "calling_convention": "data",
                    "arg_count_hint": None,
                    "insn_count_scanned": 0,
                }

            cc_counts[cc_info["calling_convention"]] += 1
            exports_out.append(
                {
                    "ordinal": sym.ordinal,
                    "name": sym.name,
                    "rva": f"0x{sym.rva:08x}",
                    "va": format_va(va, pe.is_pe32_plus) if va else None,
                    "section": sec.name if sec else None,
                    "is_executable": is_exec,
                    "forwarder": None,
                    "ret_bytes": cc_info["ret_bytes"],
                    "calling_convention": cc_info["calling_convention"],
                    "arg_count_hint": cc_info["arg_count_hint"],
                    "insn_count_scanned": cc_info["insn_count_scanned"],
                }
            )

    exports_out.sort(key=lambda e: e["ordinal"])
    _iat_map, imports_out = build_iat_map(pe)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "schema": INSPECT_EXPORTS_SCHEMA,
        "path": str(resolved),
        "file_name": resolved.name,
        "file_size": pe.file_size,
        "arch": arch,
        "machine": f"0x{pe.machine:04x}",
        "is_pe32_plus": pe.is_pe32_plus,
        "is_dll": is_dll,
        "image_base": format_va(pe.image_base, pe.is_pe32_plus),
        "entry_point_va": (
            format_va(entry_va, pe.is_pe32_plus) if entry_va is not None else None
        ),
        "export_dll_name": exp_table.dll_name if exp_table is not None else None,
        "exports": exports_out,
        "imports": imports_out,
        "summary": {
            "export_count": len(exports_out),
            "named_exports": sum(1 for e in exports_out if e["name"] is not None),
            "ordinal_only_exports": sum(1 for e in exports_out if e["name"] is None),
            "forwarded_exports": sum(
                1 for e in exports_out if e["forwarder"] is not None
            ),
            "executable_exports": sum(1 for e in exports_out if e["is_executable"]),
            "import_dll_count": len(imports_out),
            "import_symbol_count": sum(d["symbol_count"] for d in imports_out),
            "calling_conventions": dict(sorted(cc_counts.items())),
            "elapsed_ms": elapsed_ms,
        },
    }


def _render_inspect_exports_human(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"PE Exports & Imports: {report['file_name']} ({report['arch']}, "
        f"ImageBase={report['image_base']}, {'DLL' if report['is_dll'] else 'EXE'})",
        f"  Exports : {s['export_count']} total "
        f"({s['named_exports']} named, {s['ordinal_only_exports']} ordinal-only, "
        f"{s['forwarded_exports']} forwarded, {s['executable_exports']} executable)",
        f"  Imports : {s['import_dll_count']} DLLs, {s['import_symbol_count']} symbols",
        f"  CC Mix  : {', '.join(f'{k}={v}' for k, v in s['calling_conventions'].items()) or 'none'}",
        f"  Elapsed : {s['elapsed_ms']:.2f} ms",
    ]
    if report["exports"]:
        lines.append("")
        lines.append(
            f"  {'Ord':>5}  {'VA':<12}  {'Ret':>6}  {'Convention':<13}  {'Name / Forwarder'}"
        )
        lines.append(
            f"  {'---':>5}  {'--':<12}  {'---':>6}  {'----------':<13}  {'----------------'}"
        )
        for exp in report["exports"]:
            va_s = exp["va"] or "forwarded"
            ret_s = (
                f"ret {exp['ret_bytes']}"
                if exp["ret_bytes"] is not None
                else "-"
            )
            name_s = exp["name"] or f"(ordinal #{exp['ordinal']})"
            if exp["forwarder"]:
                name_s = f"{name_s} -> {exp['forwarder']}"
            lines.append(
                f"  {exp['ordinal']:>5}  {va_s:<12}  {ret_s:>6}  "
                f"{exp['calling_convention']:<13}  {name_s}"
            )
    if report["imports"]:
        lines.append("")
        lines.append("  Imported DLLs:")
        for imp in report["imports"]:
            preview = ", ".join(
                (sym["name"] or f"#{sym['ordinal']}") for sym in imp["symbols"][:6]
            )
            suffix = (
                f", ... (+{imp['symbol_count'] - 6} more)"
                if imp["symbol_count"] > 6
                else ""
            )
            lines.append(
                f"    - {imp['dll_name']} ({imp['symbol_count']}): {preview}{suffix}"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Shared Function CFG Disassembly & Reference Extraction
# ---------------------------------------------------------------------------

def _try_decode_ascii(buf: bytes, max_len: int = 160) -> str | None:
    nul = buf.find(b"\x00", 0, min(len(buf), max_len))
    if nul < 3:
        return None
    raw = buf[:nul]
    printable = sum(1 for b in raw if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if printable < len(raw):
        return None
    text = raw.decode("ascii")
    if not any(ch.isalnum() for ch in text):
        return None
    return text


def _try_decode_utf16le(buf: bytes, max_chars: int = 120) -> str | None:
    chars: list[str] = []
    limit = min(len(buf) - 1, max_chars * 2)
    for i in range(0, limit, 2):
        code = buf[i] | (buf[i + 1] << 8)
        if code == 0:
            break
        if 0x20 <= code <= 0x7E or code in (9, 10, 13):
            chars.append(chr(code))
        else:
            return None
    else:
        return None
    if len(chars) < 3:
        return None
    text = "".join(chars)
    if not any(ch.isalnum() for ch in text):
        return None
    return text


def _resolve_iat_thunk(pe: SafePE, md: Cs, target_va: int, iat_map: dict[int, str]) -> str | None:
    """If ``target_va`` is a 1-instruction ``jmp [iat_va]`` thunk, return its IAT label."""
    code = _read_bounded_section_bytes(pe, target_va, 16)
    if not code:
        return None
    for insn in md.disasm(code, target_va, count=1):
        if insn.mnemonic == "jmp" and insn.operands and insn.operands[0].type == X86_OP_MEM:
            mem = insn.operands[0].mem
            if pe.is_pe32_plus and mem.base == X86_REG_RIP and mem.index == 0:
                slot_va = insn.address + insn.size + mem.disp
                return iat_map.get(slot_va)
            if not pe.is_pe32_plus and mem.base == 0 and mem.index == 0:
                slot_va = mem.disp & 0xFFFFFFFF
                return iat_map.get(slot_va)
    return None


def _disassemble_function_cfg(
    pe: SafePE,
    md: Cs,
    start_va: int,
    iat_map: dict[int, str],
    *,
    max_insns: int = 200,
    max_span: int = 0x10000,
) -> dict[str, Any]:
    """Bounded CFG disassembly of a function starting at ``start_va``."""
    sec = find_section_for_va(pe, start_va)
    if sec is None:
        return {
            "insns": [],
            "blocks": [],
            "estimated_size": 0,
            "direct_calls": [],
            "iat_calls": [],
            "referenced_strings": [],
            "referenced_globals": [],
        }

    sec_start_va = pe.image_base + sec.virtual_address
    sec_end_va = sec_start_va + min(sec.virtual_span, sec.size_of_raw_data)
    window_hi = min(sec_end_va, start_va + max_span)

    worklist: deque[int] = deque([start_va])
    visited_starts: set[int] = set()
    insns_by_addr: dict[int, Any] = {}
    blocks: list[dict[str, Any]] = []
    direct_calls: dict[int, str] = {}  # target_va -> kind ("call"|"tail_jmp")
    iat_calls: dict[int, str] = {}  # iat_va -> "DLL!Sym"
    data_refs: set[int] = set()

    while worklist and len(insns_by_addr) < max_insns:
        blk_va = worklist.popleft()
        if blk_va in visited_starts:
            continue
        if not (start_va <= blk_va < window_hi):
            continue
        visited_starts.add(blk_va)

        code = _read_bounded_section_bytes(pe, blk_va, min(2048, window_hi - blk_va))
        if not code:
            continue

        blk_insns: list[Any] = []
        successors: list[int] = []
        terminator = "fallthrough"

        for insn in md.disasm(code, blk_va):
            if insn.address in insns_by_addr and blk_insns:
                successors.append(insn.address)
                terminator = "merge"
                break
            if insn.mnemonic == "int3":
                terminator = "int3"
                break

            insns_by_addr[insn.address] = insn
            blk_insns.append(insn)
            next_va = insn.address + insn.size

            # Collect operand references (data strings/globals + calls)
            for op in insn.operands:
                if op.type == X86_OP_IMM:
                    cand = int(op.imm) & (0xFFFFFFFFFFFFFFFF if pe.is_pe32_plus else 0xFFFFFFFF)
                    cand_sec = find_section_for_va(pe, cand)
                    if cand_sec is not None and not is_section_executable(cand_sec):
                        data_refs.add(cand)
                elif op.type == X86_OP_MEM:
                    mem = op.mem
                    mem_va: int | None = None
                    if pe.is_pe32_plus and mem.base == X86_REG_RIP and mem.index == 0:
                        mem_va = next_va + mem.disp
                    elif not pe.is_pe32_plus and mem.base == 0 and mem.index == 0 and mem.disp != 0:
                        mem_va = mem.disp & 0xFFFFFFFF
                    if mem_va is not None:
                        if mem_va in iat_map and insn.mnemonic in ("call", "jmp"):
                            iat_calls[mem_va] = iat_map[mem_va]
                        else:
                            cand_sec = find_section_for_va(pe, mem_va)
                            if cand_sec is not None and not is_section_executable(cand_sec):
                                data_refs.add(mem_va)

            mn = insn.mnemonic.lower()
            if mn == "call":
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    t_va = int(insn.operands[0].imm) & (
                        0xFFFFFFFFFFFFFFFF if pe.is_pe32_plus else 0xFFFFFFFF
                    )
                    if t_va in iat_map:
                        iat_calls[t_va] = iat_map[t_va]
                    else:
                        thunk_iat = _resolve_iat_thunk(pe, md, t_va, iat_map)
                        if thunk_iat is not None:
                            iat_calls[t_va] = thunk_iat
                        else:
                            direct_calls.setdefault(t_va, "call")
            elif mn in ("ret", "retn", "retf", "ud2"):
                terminator = mn
                break
            elif mn == "jmp":
                terminator = "jmp"
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    t_va = int(insn.operands[0].imm) & (
                        0xFFFFFFFFFFFFFFFF if pe.is_pe32_plus else 0xFFFFFFFF
                    )
                    # Leading jmp at start_va or out-of-window jmp is a tail-call / thunk
                    if (
                        insn.address == start_va
                        or t_va < start_va
                        or t_va >= window_hi
                    ):
                        thunk_iat = _resolve_iat_thunk(pe, md, t_va, iat_map)
                        if thunk_iat is not None:
                            iat_calls[t_va] = thunk_iat
                        else:
                            direct_calls.setdefault(t_va, "tail_jmp")
                    else:
                        successors.append(t_va)
                        if t_va not in visited_starts:
                            worklist.append(t_va)
                break
            elif mn in _CONDITIONAL_JUMPS or (CS_GRP_JUMP in insn.groups):
                terminator = mn
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    t_va = int(insn.operands[0].imm) & (
                        0xFFFFFFFFFFFFFFFF if pe.is_pe32_plus else 0xFFFFFFFF
                    )
                    if start_va <= t_va < window_hi:
                        successors.append(t_va)
                        if t_va not in visited_starts:
                            worklist.append(t_va)
                if start_va <= next_va < window_hi:
                    successors.append(next_va)
                    if next_va not in visited_starts:
                        worklist.append(next_va)
                break

            if len(insns_by_addr) >= max_insns:
                terminator = "budget_cap"
                break

        if blk_insns:
            blk_end = blk_insns[-1].address + blk_insns[-1].size
            blocks.append(
                {
                    "start_va": format_va(blk_insns[0].address, pe.is_pe32_plus),
                    "end_va": format_va(blk_end, pe.is_pe32_plus),
                    "insn_count": len(blk_insns),
                    "terminator": terminator,
                    "successors": [format_va(s, pe.is_pe32_plus) for s in successors],
                }
            )

    ordered_insns = [insns_by_addr[a] for a in sorted(insns_by_addr)]
    estimated_size = (
        (ordered_insns[-1].address + ordered_insns[-1].size - start_va)
        if ordered_insns
        else 0
    )

    # Decode referenced strings & globals
    referenced_strings: list[dict[str, Any]] = []
    referenced_globals: list[dict[str, Any]] = []
    for ref_va in sorted(data_refs):
        ref_sec = find_section_for_va(pe, ref_va)
        if ref_sec is None:
            continue
        raw_bytes = _read_bounded_section_bytes(pe, ref_va, 256)
        if not raw_bytes:
            referenced_globals.append(
                {
                    "va": format_va(ref_va, pe.is_pe32_plus),
                    "section": ref_sec.name,
                    "u32_value": None,
                }
            )
            continue
        s_ascii = _try_decode_ascii(raw_bytes)
        if s_ascii is not None:
            referenced_strings.append(
                {
                    "va": format_va(ref_va, pe.is_pe32_plus),
                    "section": ref_sec.name,
                    "encoding": "ascii",
                    "value": s_ascii,
                }
            )
            continue
        s_u16 = _try_decode_utf16le(raw_bytes)
        if s_u16 is not None:
            referenced_strings.append(
                {
                    "va": format_va(ref_va, pe.is_pe32_plus),
                    "section": ref_sec.name,
                    "encoding": "utf-16le",
                    "value": s_u16,
                }
            )
            continue
        u32_val = (
            struct.unpack_from("<I", raw_bytes, 0)[0] if len(raw_bytes) >= 4 else None
        )
        referenced_globals.append(
            {
                "va": format_va(ref_va, pe.is_pe32_plus),
                "section": ref_sec.name,
                "u32_value": f"0x{u32_val:08x}" if u32_val is not None else None,
            }
        )

    blocks.sort(key=lambda b: parse_va(b["start_va"]) or 0)
    return {
        "insns": ordered_insns,
        "blocks": blocks,
        "estimated_size": estimated_size,
        "direct_calls": sorted(direct_calls.items()),
        "iat_calls": sorted(iat_calls.items()),
        "referenced_strings": referenced_strings,
        "referenced_globals": referenced_globals,
    }


# ---------------------------------------------------------------------------
# Command 2: inspect-func
# ---------------------------------------------------------------------------

def inspect_func(
    pe_path: Path,
    va: int,
    *,
    profiles_dir: Path | None = DEFAULT_PROFILES_DIR,
    program_db: Path | None = None,
    ghidra_cache: Path | None = None,
    max_insns: int = 200,
) -> dict[str, Any]:
    """Deep-dive inspection of a function VA in a PE32/PE32+ image."""
    t0 = time.perf_counter()
    resolved = Path(pe_path).resolve()
    pe = SafePE.from_file(resolved)
    md = make_disassembler(pe)

    sec = find_section_for_va(pe, va)
    if sec is None:
        raise SafePEError(
            f"VA {format_va(va, pe.is_pe32_plus)} is not mapped in any PE section of {resolved.name}"
        )

    iat_map, _ = build_iat_map(pe)
    export_map = build_export_va_map(pe)
    recovery_idx = RecoveryIndex.load(profiles_dir=profiles_dir, program_db=program_db)

    cfg = _disassemble_function_cfg(pe, md, va, iat_map, max_insns=max_insns)

    disasm_lines = [
        {
            "va": format_va(insn.address, pe.is_pe32_plus),
            "bytes": insn.bytes.hex(),
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
        }
        for insn in cfg["insns"]
    ]

    direct_call_entries: list[dict[str, Any]] = []
    for target_va, kind in cfg["direct_calls"]:
        rec = recovery_idx.lookup(target_va)
        if rec["recovered"]:
            status = "RECOVERED"
            detail = rec["primary_profile"]
        elif target_va in export_map:
            status = "EXPORT"
            detail = export_map[target_va]
        else:
            status = "UNRECOVERED"
            detail = None
        direct_call_entries.append(
            {
                "va": format_va(target_va, pe.is_pe32_plus),
                "kind": kind,
                "status": status,
                "detail": detail,
            }
        )

    iat_call_entries = [
        {
            "va": format_va(slot_va, pe.is_pe32_plus),
            "symbol": sym,
        }
        for slot_va, sym in cfg["iat_calls"]
    ]

    recovery_status = recovery_idx.lookup(va)
    ghidra_info = lookup_ghidra_cache(ghidra_cache, va)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "schema": INSPECT_FUNC_SCHEMA,
        "path": str(resolved),
        "file_name": resolved.name,
        "arch": machine_arch_name(pe.machine),
        "va": format_va(va, pe.is_pe32_plus),
        "rva": f"0x{va - pe.image_base:08x}",
        "export_name": export_map.get(va),
        "section": {
            "name": sec.name,
            "virtual_address": f"0x{sec.virtual_address:08x}",
            "virtual_size": sec.virtual_span,
            "characteristics": f"0x{sec.characteristics:08x}",
            "is_executable": is_section_executable(sec),
        },
        "estimated_size": cfg["estimated_size"],
        "insn_count": len(disasm_lines),
        "basic_block_count": len(cfg["blocks"]),
        "basic_blocks": cfg["blocks"],
        "direct_calls": direct_call_entries,
        "iat_calls": iat_call_entries,
        "referenced_strings": cfg["referenced_strings"],
        "referenced_globals": cfg["referenced_globals"],
        "recovery": recovery_status,
        "ghidra_cache": ghidra_info,
        "disassembly": disasm_lines,
        "elapsed_ms": elapsed_ms,
    }


def _render_inspect_func_human(report: dict[str, Any]) -> str:
    sec = report["section"]
    rec = report["recovery"]
    rec_str = (
        f"RECOVERED ({rec['primary_profile']}, {rec['match_type']})"
        if rec["recovered"]
        else "UNRECOVERED"
    )
    lines = [
        f"Function {report['va']} in {report['file_name']} ({report['arch']})",
        f"  Section  : {sec['name']} (RVA={report['rva']}, exec={sec['is_executable']})",
        f"  Size/CFG : ~{report['estimated_size']} bytes, "
        f"{report['insn_count']} insns, {report['basic_block_count']} basic blocks",
        f"  Recovery : {rec_str}",
        f"  Elapsed  : {report['elapsed_ms']:.2f} ms",
    ]
    if report["export_name"]:
        lines.append(f"  Export   : {report['export_name']}")

    if report["direct_calls"]:
        lines.append("")
        lines.append("  Direct Calls:")
        for c in report["direct_calls"]:
            tag = f"{c['status']} ({c['detail']})" if c["detail"] else c["status"]
            lines.append(f"    - {c['va']} [{c['kind']}] -> {tag}")

    if report["iat_calls"]:
        lines.append("")
        lines.append("  IAT Calls:")
        for c in report["iat_calls"]:
            lines.append(f"    - {c['va']} -> IAT ({c['symbol']})")

    if report["referenced_strings"]:
        lines.append("")
        lines.append("  Referenced Strings:")
        for st in report["referenced_strings"]:
            lines.append(
                f"    - {st['va']} ({st['section']}, {st['encoding']}): {st['value']!r}"
            )

    if report["referenced_globals"]:
        lines.append("")
        lines.append("  Referenced Globals:")
        for gl in report["referenced_globals"][:20]:
            lines.append(
                f"    - {gl['va']} ({gl['section']}): u32={gl['u32_value']}"
            )

    gh = report["ghidra_cache"]
    if gh.get("found") and gh.get("decompiled_c"):
        lines.append("")
        lines.append(
            f"  Ghidra Cached C ({gh.get('name') or report['va']}, status={gh.get('status')}):"
        )
        for cl in str(gh["decompiled_c"]).splitlines():
            lines.append(f"    {cl}")

    if report["disassembly"]:
        lines.append("")
        lines.append("  Disassembly:")
        for insn in report["disassembly"]:
            lines.append(
                f"    {insn['va']}: {insn['bytes']:<18} {insn['mnemonic']:<8} {insn['op_str']}".rstrip()
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Command 3: trace-chain
# ---------------------------------------------------------------------------

def trace_chain(
    pe_path: Path,
    start_va: int,
    *,
    depth: int = 3,
    profiles_dir: Path | None = DEFAULT_PROFILES_DIR,
    program_db: Path | None = None,
    max_insns: int = 200,
) -> dict[str, Any]:
    """BFS call-graph walk from ``start_va`` up to ``depth`` tagging RECOVERED/IAT/BLOCKER."""
    t0 = time.perf_counter()
    if depth < 0:
        raise ValueError("--depth must be >= 0")

    resolved = Path(pe_path).resolve()
    pe = SafePE.from_file(resolved)
    md = make_disassembler(pe)

    if find_section_for_va(pe, start_va) is None:
        raise SafePEError(
            f"Start VA {format_va(start_va, pe.is_pe32_plus)} is not mapped in {resolved.name}"
        )

    iat_map, _ = build_iat_map(pe)
    recovery_idx = RecoveryIndex.load(profiles_dir=profiles_dir, program_db=program_db)

    def _classify_node(node_va: int, iat_override: str | None = None) -> dict[str, Any]:
        if iat_override is not None:
            return {
                "va": format_va(node_va, pe.is_pe32_plus),
                "status": "IAT",
                "tag": f"IAT ({iat_override})",
                "profile": None,
                "symbol": iat_override,
            }
        if node_va in iat_map:
            sym = iat_map[node_va]
            return {
                "va": format_va(node_va, pe.is_pe32_plus),
                "status": "IAT",
                "tag": f"IAT ({sym})",
                "profile": None,
                "symbol": sym,
            }
        thunk_sym = _resolve_iat_thunk(pe, md, node_va, iat_map)
        if thunk_sym is not None:
            return {
                "va": format_va(node_va, pe.is_pe32_plus),
                "status": "IAT",
                "tag": f"IAT ({thunk_sym})",
                "profile": None,
                "symbol": thunk_sym,
            }
        rec = recovery_idx.lookup(node_va)
        if rec["recovered"]:
            prof = rec["primary_profile"]
            return {
                "va": format_va(node_va, pe.is_pe32_plus),
                "status": "RECOVERED",
                "tag": f"RECOVERED ({prof})",
                "profile": prof,
                "symbol": None,
            }
        return {
            "va": format_va(node_va, pe.is_pe32_plus),
            "status": "UNRECOVERED_BLOCKER",
            "tag": "UNRECOVERED_BLOCKER",
            "profile": None,
            "symbol": None,
        }

    # BFS discovery
    nodes: dict[int, dict[str, Any]] = {}
    edges: dict[int, list[int]] = {}
    queue: deque[tuple[int, int]] = deque([(start_va, 0)])
    nodes[start_va] = {**_classify_node(start_va), "depth": 0}

    while queue:
        cur_va, cur_depth = queue.popleft()
        cur_info = nodes[cur_va]
        edges.setdefault(cur_va, [])
        if cur_depth >= depth or cur_info["status"] == "IAT":
            continue
        sec = find_section_for_va(pe, cur_va)
        if sec is None or not is_section_executable(sec):
            continue

        cfg = _disassemble_function_cfg(pe, md, cur_va, iat_map, max_insns=max_insns)
        children: list[int] = []

        for target_va, _kind in cfg["direct_calls"]:
            if target_va not in children:
                children.append(target_va)
            if target_va not in nodes:
                nodes[target_va] = {
                    **_classify_node(target_va),
                    "depth": cur_depth + 1,
                }
                if cur_depth + 1 < depth and nodes[target_va]["status"] != "IAT":
                    queue.append((target_va, cur_depth + 1))

        for slot_va, sym in cfg["iat_calls"]:
            if slot_va not in children:
                children.append(slot_va)
            if slot_va not in nodes:
                nodes[slot_va] = {
                    **_classify_node(slot_va, iat_override=sym),
                    "depth": cur_depth + 1,
                }

        edges[cur_va] = children

    # Build bounded cycle-safe tree representation for human & JSON output
    def _build_tree(node_va: int, cur_depth: int, path: set[int]) -> dict[str, Any]:
        info = nodes[node_va]
        node_out: dict[str, Any] = {
            "va": info["va"],
            "status": info["status"],
            "tag": info["tag"],
            "depth": cur_depth,
            "children": [],
        }
        if cur_depth >= depth or info["status"] == "IAT":
            return node_out
        next_path = path | {node_va}
        for child_va in edges.get(node_va, []):
            c_info = nodes[child_va]
            if child_va in next_path:
                node_out["children"].append(
                    {
                        "va": c_info["va"],
                        "status": c_info["status"],
                        "tag": f"{c_info['tag']} [cycle]",
                        "depth": cur_depth + 1,
                        "cycle": True,
                        "children": [],
                    }
                )
            else:
                node_out["children"].append(
                    _build_tree(child_va, cur_depth + 1, next_path)
                )
        return node_out

    tree = _build_tree(start_va, 0, set())

    recovered_vas = sorted(
        n["va"] for n in nodes.values() if n["status"] == "RECOVERED"
    )
    iat_vas = sorted(n["va"] for n in nodes.values() if n["status"] == "IAT")
    blocker_vas = sorted(
        n["va"] for n in nodes.values() if n["status"] == "UNRECOVERED_BLOCKER"
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "schema": TRACE_CHAIN_SCHEMA,
        "path": str(resolved),
        "file_name": resolved.name,
        "arch": machine_arch_name(pe.machine),
        "start_va": format_va(start_va, pe.is_pe32_plus),
        "max_depth": depth,
        "tree": tree,
        "nodes": [nodes[k] for k in sorted(nodes)],
        "summary": {
            "total_reachable": len(nodes),
            "recovered": len(recovered_vas),
            "iat": len(iat_vas),
            "blockers": len(blocker_vas),
            "recovered_vas": recovered_vas,
            "iat_vas": iat_vas,
            "blocker_vas": blocker_vas,
            "elapsed_ms": elapsed_ms,
        },
    }


def _render_trace_tree_lines(
    node: dict[str, Any],
    prefix: str = "",
    is_last: bool = True,
    is_root: bool = True,
) -> list[str]:
    label = f"{node['va']} [{node['tag']}]"
    if is_root:
        lines = [label]
        child_prefix = ""
    else:
        connector = "`-- " if is_last else "|-- "
        lines = [f"{prefix}{connector}{label}"]
        child_prefix = prefix + ("    " if is_last else "|   ")

    children = node.get("children", [])
    for idx, child in enumerate(children):
        lines.extend(
            _render_trace_tree_lines(
                child,
                prefix=child_prefix,
                is_last=(idx == len(children) - 1),
                is_root=False,
            )
        )
    return lines


def _render_trace_chain_human(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"Call-Graph Trace: {report['start_va']} in {report['file_name']} "
        f"({report['arch']}, depth={report['max_depth']})",
        f"  Summary : {s['total_reachable']} reachable | "
        f"recovered={s['recovered']} | iat={s['iat']} | blockers={s['blockers']} "
        f"({s['elapsed_ms']:.2f} ms)",
        "",
    ]
    lines.extend("  " + ln for ln in _render_trace_tree_lines(report["tree"]))
    if s["blocker_vas"]:
        lines.append("")
        lines.append("  Unrecovered Blockers: " + ", ".join(s["blocker_vas"]))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="native_inspector.py",
        description="Self-contained Win2Win PE32/PE32+ native inspector (zero REA dependency).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_exp = sub.add_parser(
        "inspect-exports",
        help="Parse PE32/PE32+ exports, imports, and detect x86 ret-N calling conventions.",
    )
    p_exp.add_argument("binary", type=Path, help="Path to PE32 or PE32+ DLL/EXE.")
    p_exp.add_argument(
        "--max-insns",
        type=int,
        default=64,
        help="Maximum instructions to disassemble per export (default: 64).",
    )
    p_exp.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_fn = sub.add_parser(
        "inspect-func",
        help="Deep-dive disassemble a VA with strings, globals, recovery status, and Ghidra cache.",
    )
    p_fn.add_argument("exe", type=Path, help="Path to PE32 or PE32+ executable/DLL.")
    p_fn.add_argument("va", type=str, help="Target virtual address (e.g. 0x00401000).")
    p_fn.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory of reconstruction profiles (default: tools/source-reconstruction/profiles).",
    )
    p_fn.add_argument(
        "--program-db",
        type=Path,
        default=None,
        help="Optional path to program_db.sqlite recovery index.",
    )
    p_fn.add_argument(
        "--ghidra-cache",
        type=Path,
        default=None,
        help="Optional path to Ghidra decompilation cache JSON.",
    )
    p_fn.add_argument(
        "--max-insns",
        type=int,
        default=200,
        help="Maximum instructions to disassemble (default: 200).",
    )
    p_fn.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_tr = sub.add_parser(
        "trace-chain",
        help="Walk call-graph chains from a start VA tagging RECOVERED, IAT, and UNRECOVERED_BLOCKER.",
    )
    p_tr.add_argument("exe", type=Path, help="Path to PE32 or PE32+ executable/DLL.")
    p_tr.add_argument("start_va", type=str, help="Starting virtual address (e.g. 0x00401000).")
    p_tr.add_argument(
        "--depth",
        type=int,
        default=3,
        help="Maximum call-graph traversal depth (default: 3).",
    )
    p_tr.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory of reconstruction profiles (default: tools/source-reconstruction/profiles).",
    )
    p_tr.add_argument(
        "--program-db",
        type=Path,
        default=None,
        help="Optional path to program_db.sqlite recovery index.",
    )
    p_tr.add_argument(
        "--max-insns",
        type=int,
        default=200,
        help="Maximum instructions to disassemble per function (default: 200).",
    )
    p_tr.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "inspect-exports":
            report = inspect_exports(args.binary, max_insns=args.max_insns)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(_render_inspect_exports_human(report))
            return 0

        if args.command == "inspect-func":
            va = parse_va(args.va)
            if va is None:
                print(f"native_inspector: invalid VA '{args.va}'", file=sys.stderr)
                return 2
            report = inspect_func(
                args.exe,
                va,
                profiles_dir=args.profiles_dir,
                program_db=args.program_db,
                ghidra_cache=args.ghidra_cache,
                max_insns=args.max_insns,
            )
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(_render_inspect_func_human(report))
            return 0

        if args.command == "trace-chain":
            va = parse_va(args.start_va)
            if va is None:
                print(
                    f"native_inspector: invalid start VA '{args.start_va}'",
                    file=sys.stderr,
                )
                return 2
            report = trace_chain(
                args.exe,
                va,
                depth=args.depth,
                profiles_dir=args.profiles_dir,
                program_db=args.program_db,
                max_insns=args.max_insns,
            )
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(_render_trace_chain_human(report))
            return 0
    except (SafePEError, ValueError, OSError) as exc:
        print(f"native_inspector: error: {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
