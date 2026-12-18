"""Real MSVC .pdb debug symbols, VA-to-source mapping, and Win32 crash minidump resolution.

Provides:
  1. VA-to-file:line source map generation (`win2win.va-source-map.v1`) from
     recovered profile `.cpp` sources and `profile.json` VA regions.
  2. Strict `/Zi /DEBUG:FULL /MT` MSVC x86 compilation with real Windows `.pdb`
     verification (`Microsoft C/C++ MSF 7.00` header + PE RSDS debug directory)
     and strict `imports == ['kernel32.dll']` enforcement.
  3. Crash resolution (`resolve_crash_to_source`) mapping live crash RVAs,
     original x86 VAs, or symbols back to exact recovered C++ `file:line` and
     original x86 VA ranges (using `dbghelp.dll` against the real `.pdb` when a
     compiled binary is supplied).
  4. End-to-end `--self-test` that compiles a real recovered profile
     (`havok_mopp_assembler`) with `hybrid_loader/minidump_handler.hpp`, triggers
     a controlled crash in a child Win32 process, verifies a valid `MDMP`
     minidump (>1 KB) and JSON crash receipt, and resolves the crash back to the
     exact recovered C++ `file:line` and original x86 VA.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
HYBRID_LOADER_DIR = SCRIPT_DIR / "hybrid_loader"
PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import classify_widths  # noqa: E402

VA_SOURCE_MAP_SCHEMA = "win2win.va-source-map.v1"
CRASH_RECEIPT_SCHEMA = "win2win.crash-receipt.v1"
SELF_TEST_SCHEMA = "win2win.pdb-minidump-selftest.v1"

PDB_MSF70_PREFIX = b"Microsoft C/C++ MSF 7.00"
MINIDUMP_MAGIC = b"MDMP"

RECOVERED_COMMENT_RE = re.compile(
    r"Recovered\s+from\s+(0x[0-9a-fA-F]+)\s*\.\.\s*(0x[0-9a-fA-F]+)"
)
FUNC_DECL_NAME_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*)\)\s*(?:const\s*)?(?:noexcept\s*)?(?:override\s*)?$"
)
CONTROL_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "sizeof", "alignof", "decltype", "static_assert"}
)

MAP_BASE_RE = re.compile(r"Preferred load address is\s+([0-9a-fA-F]+)")
MAP_SYMBOL_RE = re.compile(
    r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+"
)

SELF_TEST_DRIVER_CPP = r"""#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "minidump_handler.hpp"
#include "havok_mopp_assembler.hpp"

#include <cstdint>

namespace {

__declspec(noinline) void trigger_controlled_recovered_crash() {
    // Deliberately pass a null MoppNodeBounds32* into the real recovered
    // Havok MOPP calcCodeInfo function (0x00d35d80..0x00d35e4a) so the crash
    // faults directly inside havok_mopp_assembler.cpp.
    win2win::recovered::MoppCodeInfo32 out_info = {};
    const win2win::recovered::MoppNodeBounds32* volatile null_bounds = nullptr;
    win2win::recovered::MoppCodeInfo32* volatile out_ptr = &out_info;
    win2win::recovered::recovered_mopp_default_assembler_calc_code_info(
        nullptr,
        null_bounds,
        out_ptr);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        return 2;
    }
    if (!w2w::install_minidump_handler(argv[1])) {
        return 3;
    }
    trigger_controlled_recovered_crash();
    return 0;
}
"""


def _parse_int(value: int | str) -> int:
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def _format_va(value: int) -> str:
    return f"0x{value:08x}"


def _strip_leading_underscore(symbol: str) -> str:
    return symbol[1:] if symbol.startswith("_") else symbol


def crash_receipt_path_for(dump_path: Path | str) -> Path:
    """Return the companion crash receipt JSON path for a given `.dmp` path."""
    p = Path(dump_path)
    return Path(str(p) + ".json")


def _strip_comments_and_strings_from_line(
    line: str,
    in_block_comment: bool,
) -> tuple[str, bool]:
    """Return code-only characters for brace/signature scanning while tracking /* */ state."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_string: str | None = None
    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_string is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_string:
                in_string = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            break
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ('"', "'"):
            in_string = ch
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def parse_cpp_functions(cpp_path: Path, *, repo_root: Path = REPO_ROOT) -> list[dict[str, Any]]:
    """Parse C++ function definitions and their 1-based line ranges from a `.cpp` file."""
    cpp_abs = cpp_path.resolve()
    try:
        rel_path = cpp_abs.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        rel_path = cpp_abs.as_posix()

    raw_lines = cpp_abs.read_text(encoding="utf-8", errors="replace").splitlines()
    functions: list[dict[str, Any]] = []

    brace_depth = 0
    # Track namespace / extern "C" wrapper brace depths so functions inside them are recognized.
    scope_depths: set[int] = set()
    active_func: dict[str, Any] | None = None
    in_block_comment = False

    pending_lines: list[tuple[int, str]] = []
    last_comment_va: tuple[int, int] | None = None
    last_comment_line = -10

    for line_no, raw_line in enumerate(raw_lines, start=1):
        m_comment = RECOVERED_COMMENT_RE.search(raw_line)
        if m_comment:
            last_comment_va = (int(m_comment.group(1), 16), int(m_comment.group(2), 16))
            last_comment_line = line_no

        code, in_block_comment = _strip_comments_and_strings_from_line(raw_line, in_block_comment)
        stripped = code.strip()

        if active_func is not None:
            brace_depth += code.count("{") - code.count("}")
            if brace_depth <= active_func["_exit_depth"]:
                active_func["end_line"] = line_no
                del active_func["_exit_depth"]
                functions.append(active_func)
                active_func = None
                pending_lines.clear()
            continue

        if not stripped or stripped.startswith("#"):
            continue

        # Check for namespace / extern "C" opening braces at current scope depth.
        open_braces = code.count("{")
        close_braces = code.count("}")

        if open_braces == 0 and close_braces > 0:
            brace_depth = max(0, brace_depth - close_braces)
            scope_depths = {d for d in scope_depths if d <= brace_depth}
            pending_lines.clear()
            continue

        if open_braces == 0:
            if stripped.endswith(";"):
                pending_lines.clear()
            else:
                pending_lines.append((line_no, stripped))
            continue

        # Line contains '{': inspect accumulated declaration before the first '{'.
        before_brace = code.split("{", 1)[0].strip()
        decl_parts = [txt for _, txt in pending_lines]
        if before_brace:
            decl_parts.append(before_brace)
        decl_start_line = pending_lines[0][0] if pending_lines else line_no
        decl_text = " ".join(decl_parts).strip()
        pending_lines.clear()

        is_wrapper_scope = (
            decl_text.startswith("namespace")
            or re.match(r'^extern\s+"[^"]*"\s*$', decl_text) is not None
            or decl_text.startswith("extern") and "(" not in decl_text
            or decl_text.startswith("struct ")
            or decl_text.startswith("class ")
            or decl_text.startswith("enum ")
            or decl_text.startswith("union ")
        )

        prev_depth = brace_depth
        brace_depth += open_braces - close_braces

        if is_wrapper_scope:
            if open_braces > close_braces:
                scope_depths.add(brace_depth)
            continue

        # Match a function definition at top-level or inside namespace / extern "C" scopes.
        m_func = FUNC_DECL_NAME_RE.search(decl_text)
        if m_func:
            func_name = m_func.group(1)
            if func_name not in CONTROL_KEYWORDS:
                va_comment = (
                    last_comment_va
                    if (last_comment_va is not None and 0 <= decl_start_line - last_comment_line <= 4)
                    else None
                )
                func_entry: dict[str, Any] = {
                    "name": func_name,
                    "file": rel_path,
                    "file_abs": str(cpp_abs),
                    "start_line": decl_start_line,
                    "body_start_line": line_no,
                    "end_line": line_no,
                    "comment_va_start": _format_va(va_comment[0]) if va_comment else None,
                    "comment_va_end": _format_va(va_comment[1]) if va_comment else None,
                }
                if brace_depth <= prev_depth:
                    # Single-line function body `{ ... }`
                    functions.append(func_entry)
                else:
                    func_entry["_exit_depth"] = prev_depth
                    active_func = func_entry

    return functions


def _resolve_profile_json(profile_dir_or_json: Path) -> Path:
    p = Path(profile_dir_or_json).resolve()
    if p.is_dir():
        candidate = p / "profile.json"
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"profile.json not found in {p}")
    if p.is_file():
        return p
    # Convenience: allow passing a profile directory name under profiles/
    under_profiles = PROFILES_DIR / str(profile_dir_or_json) / "profile.json"
    if under_profiles.is_file():
        return under_profiles.resolve()
    raise FileNotFoundError(f"Profile not found: {profile_dir_or_json}")


def build_va_source_map(
    profile_dir_or_json: Path | str,
    *,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Build a `win2win.va-source-map.v1` map linking profile VA regions to recovered C++ file:line."""
    profile_json_path = _resolve_profile_json(Path(profile_dir_or_json))
    profile_dir = profile_json_path.parent
    profile = json.loads(profile_json_path.read_text(encoding="utf-8"))

    build_sources: list[str] = list(profile.get("build", {}).get("sources", []))
    # Prioritize recovered implementation .cpp files before fixture_entry.cpp.
    ordered_cpp_paths: list[Path] = []
    for src_name in build_sources:
        if src_name.lower().endswith((".cpp", ".cc", ".cxx", ".c")) and src_name != "fixture_entry.cpp":
            cand = (profile_dir / src_name).resolve()
            if cand.is_file():
                ordered_cpp_paths.append(cand)
    if not ordered_cpp_paths:
        for cand in sorted(profile_dir.glob("*.cpp")):
            if cand.name != "fixture_entry.cpp":
                ordered_cpp_paths.append(cand.resolve())

    all_funcs: list[dict[str, Any]] = []
    for cpp_path in ordered_cpp_paths:
        all_funcs.extend(parse_cpp_functions(cpp_path, repo_root=repo_root))

    funcs_by_name: dict[str, dict[str, Any]] = {}
    funcs_by_va: dict[tuple[int, int], dict[str, Any]] = {}
    for fn in all_funcs:
        funcs_by_name.setdefault(fn["name"], fn)
        if fn["comment_va_start"] and fn["comment_va_end"]:
            key = (_parse_int(fn["comment_va_start"]), _parse_int(fn["comment_va_end"]))
            funcs_by_va.setdefault(key, fn)

    linked_checks: dict[str, str] = {}
    for chk in profile.get("linked_checks", []):
        region = chk.get("region")
        symbol = chk.get("symbol")
        if region and symbol:
            linked_checks[region] = _strip_leading_underscore(symbol)

    regions: dict[str, dict[str, Any]] = profile.get("regions", {})
    entries: list[dict[str, Any]] = []
    unmapped_regions: list[str] = []

    for region_name, region_info in regions.items():
        va_start = _parse_int(region_info["start"])
        va_end = _parse_int(region_info["end"])

        matched_fn: dict[str, Any] | None = None
        if region_name in linked_checks:
            matched_fn = funcs_by_name.get(linked_checks[region_name])
        if matched_fn is None:
            matched_fn = funcs_by_va.get((va_start, va_end))
        if matched_fn is None:
            for candidate_name in (
                f"recovered_{region_name}",
                region_name,
                f"recovered_{region_name}_va",
            ):
                if candidate_name in funcs_by_name:
                    matched_fn = funcs_by_name[candidate_name]
                    break

        if matched_fn is None:
            unmapped_regions.append(region_name)
            continue

        entries.append(
            {
                "region": region_name,
                "symbol": matched_fn["name"],
                "va_start": _format_va(va_start),
                "va_end": _format_va(va_end),
                "va_start_int": va_start,
                "va_end_int": va_end,
                "file": matched_fn["file"],
                "file_abs": matched_fn["file_abs"],
                "start_line": matched_fn["start_line"],
                "end_line": matched_fn["end_line"],
                "rva_start": None,
                "rva_end": None,
            }
        )

    entries.sort(key=lambda e: e["va_start_int"])

    try:
        profile_rel = profile_json_path.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        profile_rel = profile_json_path.as_posix()

    source_rels: list[str] = []
    for p in ordered_cpp_paths:
        try:
            source_rels.append(p.relative_to(repo_root.resolve()).as_posix())
        except ValueError:
            source_rels.append(p.as_posix())

    return {
        "schema": VA_SOURCE_MAP_SCHEMA,
        "profile_name": profile.get("name", profile_dir.name),
        "profile_path": profile_rel,
        "image_sha256": profile.get("image_sha256", ""),
        "sources": source_rels,
        "region_count": len(regions),
        "mapped_count": len(entries),
        "unmapped_regions": unmapped_regions,
        "entries": entries,
    }


def capture_vcvars32_env() -> dict[str, str]:
    """Capture the MSVC x86 build environment via vcvars32.bat."""
    if (
        shutil.which("cl.exe") is not None
        and os.environ.get("VSCMD_ARG_TGT_ARCH", "").lower() == "x86"
    ):
        return dict(os.environ)

    vcvars = classify_widths.find_vcvars("x86")
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".cmd",
        prefix="w2w_pdb_env_",
        delete=False,
        encoding="utf-8",
    ) as tf:
        tf.write("@echo off\r\n")
        tf.write(f'call "{vcvars}" >nul\r\n')
        tf.write("if errorlevel 1 exit /b %errorlevel%\r\n")
        tf.write("set\r\n")
        bat_path = Path(tf.name)
    try:
        res = subprocess.run(
            ["cmd", "/d", "/c", str(bat_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to initialize vcvars32.bat:\n{res.stdout}\n{res.stderr}")
        env: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k:
                    env[k] = v
        return env
    finally:
        bat_path.unlink(missing_ok=True)


def verify_pdb_file(pdb_path: Path) -> dict[str, Any]:
    """Verify a `.pdb` file exists and starts with the `Microsoft C/C++ MSF 7.00` header."""
    p = Path(pdb_path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"PDB file not found: {p}")
    data = p.read_bytes()
    valid = data.startswith(PDB_MSF70_PREFIX)
    return {
        "path": str(p),
        "size_bytes": len(data),
        "valid_msf70": valid,
        "header_preview": data[:32].decode("ascii", errors="replace"),
    }


def verify_minidump_file(dump_path: Path) -> dict[str, Any]:
    """Verify a `.dmp` file has valid `MDMP` magic header and >1 KB payload."""
    p = Path(dump_path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Minidump file not found: {p}")
    data = p.read_bytes()
    if len(data) < 32:
        raise ValueError(f"Minidump too small ({len(data)} bytes): {p}")
    magic = data[:4]
    version, num_streams, stream_dir_rva, checksum, timestamp, flags = struct.unpack_from(
        "<IIIIII", data, 4
    )
    return {
        "path": str(p),
        "size_bytes": len(data),
        "valid_magic": magic == MINIDUMP_MAGIC,
        "magic": magic.decode("ascii", errors="replace"),
        "size_gt_1kb": len(data) > 1024,
        "version": version,
        "stream_count": num_streams,
        "stream_dir_rva": stream_dir_rva,
        "timestamp": timestamp,
        "flags": flags,
    }


def inspect_pe_imports_and_debug(exe_path: Path) -> dict[str, Any]:
    """Inspect PE32/i386 headers, static import DLLs, and CodeView RSDS debug info."""
    imports: list[str] = []
    rsds_pdb: str | None = None
    with pefile.PE(str(exe_path), fast_load=False) as pe:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("ascii", errors="replace").lower()
                if dll_name not in imports:
                    imports.append(dll_name)
        if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                entry = getattr(dbg, "entry", None)
                if entry is not None and hasattr(entry, "PdbFileName"):
                    raw_pdb = entry.PdbFileName
                    if isinstance(raw_pdb, bytes):
                        rsds_pdb = raw_pdb.rstrip(b"\x00").decode("utf-8", errors="replace")
                    else:
                        rsds_pdb = str(raw_pdb)
                    break

    return {
        "machine_raw": machine,
        "magic_raw": magic,
        "is_i386": machine == 0x014C,
        "is_pe32": magic == 0x010B,
        "imports": imports,
        "kernel32_only": imports == ["kernel32.dll"],
        "rsds_pdb": rsds_pdb,
    }


def parse_msvc_map_file(map_path: Path) -> list[dict[str, Any]]:
    """Parse an MSVC `/MAP` file into sorted text-section symbol RVA ranges."""
    text = Path(map_path).read_text(encoding="utf-8", errors="replace")
    m_base = MAP_BASE_RE.search(text)
    preferred_base = int(m_base.group(1), 16) if m_base else 0x00400000

    symbols: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = MAP_SYMBOL_RE.match(line)
        if not m:
            continue
        section = int(m.group(1), 16)
        raw_sym = m.group(3)
        va = int(m.group(4), 16)
        if section != 1 or va < preferred_base:
            continue
        rva = va - preferred_base
        symbols.append(
            {
                "raw_symbol": raw_sym,
                "symbol": _strip_leading_underscore(raw_sym),
                "rva_start": rva,
                "rva_end": rva + 1,
            }
        )

    symbols.sort(key=lambda s: s["rva_start"])
    for idx, sym in enumerate(symbols):
        if idx + 1 < len(symbols) and symbols[idx + 1]["rva_start"] > sym["rva_start"]:
            sym["rva_end"] = symbols[idx + 1]["rva_start"]
        else:
            sym["rva_end"] = sym["rva_start"] + 0x1000
    return symbols


def enrich_va_map_with_linker_map(
    va_map: dict[str, Any],
    map_path: Path,
) -> dict[str, Any]:
    """Attach compiled `rva_start` / `rva_end` ranges from an MSVC `.map` file onto `va_map`."""
    map_syms = parse_msvc_map_file(map_path)
    by_sym: dict[str, dict[str, Any]] = {}
    for s in map_syms:
        by_sym.setdefault(s["symbol"], s)
        by_sym.setdefault(s["raw_symbol"], s)

    for entry in va_map.get("entries", []):
        sym_name = entry["symbol"]
        matched = by_sym.get(sym_name) or by_sym.get("_" + sym_name)
        if matched is not None:
            entry["rva_start"] = _format_va(matched["rva_start"])
            entry["rva_end"] = _format_va(matched["rva_end"])
            entry["rva_start_int"] = matched["rva_start"]
            entry["rva_end_int"] = matched["rva_end"]
    return va_map


def compile_with_pdb(
    sources: list[Path],
    out_exe: Path,
    *,
    include_dirs: list[Path] | None = None,
    env: dict[str, str] | None = None,
    optimize: bool = False,
) -> dict[str, Any]:
    """Compile Win32 x86 C++ sources with MSVC `/Zi /DEBUG:FULL /MT` and verify `.pdb` + imports."""
    out_exe = Path(out_exe).resolve()
    out_dir = out_exe.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    pdb_path = out_exe.with_suffix(".pdb")
    map_path = out_exe.with_suffix(".map")
    vc_pdb_path = out_dir / f"{out_exe.stem}_vc.pdb"

    build_env = env if env is not None else capture_vcvars32_env()
    cl_exe = shutil.which("cl.exe", path=build_env.get("PATH") or build_env.get("Path")) or "cl.exe"

    opt_flag = "/O2" if optimize else "/Od"
    cmd = [
        cl_exe,
        "/nologo",
        "/std:c++20",
        "/Zi",
        opt_flag,
        "/Oy-",
        "/W4",
        "/WX",
        "/EHsc",
        "/MT",
        f"/Fd{vc_pdb_path}",
    ]
    for inc in include_dirs or []:
        cmd.append(f"/I{Path(inc).resolve()}")
    for src in sources:
        cmd.append(str(Path(src).resolve()))
    cmd.extend(
        [
            f"/Fe{out_exe}",
            "/link",
            "/MACHINE:X86",
            "/DEBUG:FULL",
            f"/PDB:{pdb_path}",
            f"/MAP:{map_path}",
            "/INCREMENTAL:NO",
            "/OPT:NOICF",
            "/OPT:NOREF",
            "kernel32.lib",
        ]
    )

    res = subprocess.run(
        cmd,
        cwd=out_dir,
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if res.returncode != 0 or not out_exe.is_file():
        raise RuntimeError(
            f"MSVC x86 /Zi /DEBUG:FULL /MT compilation failed (rc={res.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )

    pe_info = inspect_pe_imports_and_debug(out_exe)
    pdb_info = verify_pdb_file(pdb_path)

    if not (pe_info["is_i386"] and pe_info["is_pe32"]):
        raise RuntimeError(f"Expected PE32/i386 binary, got: {pe_info}")
    if not pe_info["kernel32_only"]:
        raise RuntimeError(
            f"Strict kernel32.dll-only import check failed: imports={pe_info['imports']}"
        )
    if not pdb_info["valid_msf70"]:
        raise RuntimeError(f"PDB missing MSF 7.00 magic header: {pdb_info}")

    return {
        "exe_path": str(out_exe),
        "pdb_path": str(pdb_path),
        "map_path": str(map_path),
        "pe": pe_info,
        "pdb": pdb_info,
    }


# ---------------------------------------------------------------------------
# DbgHelp PDB symbol & line lookup (reads the real emitted .pdb via dbghelp.dll)
# ---------------------------------------------------------------------------

SYMOPT_UNDNAME = 0x00000002
SYMOPT_LOAD_LINES = 0x00000010


class _SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wintypes.ULONG),
        ("TypeIndex", wintypes.ULONG),
        ("Reserved", ctypes.c_uint64 * 2),
        ("Index", wintypes.ULONG),
        ("Size", wintypes.ULONG),
        ("ModBase", ctypes.c_uint64),
        ("Flags", wintypes.ULONG),
        ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64),
        ("Register", wintypes.ULONG),
        ("Scope", wintypes.ULONG),
        ("Tag", wintypes.ULONG),
        ("NameLen", wintypes.ULONG),
        ("MaxNameLen", wintypes.ULONG),
        ("Name", ctypes.c_char * 256),
    ]


class _IMAGEHLP_LINE64(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wintypes.DWORD),
        ("Key", ctypes.c_void_p),
        ("LineNumber", wintypes.DWORD),
        ("FileName", ctypes.c_char_p),
        ("Address", ctypes.c_uint64),
    ]


def lookup_rva_in_pdb(binary_path: Path, rva: int) -> dict[str, Any] | None:
    """Resolve an RVA inside `binary_path` to (symbol, file, line) using Windows dbghelp.dll."""
    if sys.platform != "win32":
        return None
    exe = Path(binary_path).resolve()
    if not exe.is_file():
        return None

    dbghelp = ctypes.WinDLL("dbghelp.dll")
    dbghelp.SymSetOptions.argtypes = [wintypes.DWORD]
    dbghelp.SymSetOptions.restype = wintypes.DWORD
    dbghelp.SymInitialize.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.BOOL]
    dbghelp.SymInitialize.restype = wintypes.BOOL
    dbghelp.SymLoadModuleEx.argtypes = [
        wintypes.HANDLE,
        wintypes.HANDLE,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    dbghelp.SymLoadModuleEx.restype = ctypes.c_uint64
    dbghelp.SymFromAddr.argtypes = [
        wintypes.HANDLE,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(_SYMBOL_INFO),
    ]
    dbghelp.SymFromAddr.restype = wintypes.BOOL
    dbghelp.SymGetLineFromAddr64.argtypes = [
        wintypes.HANDLE,
        ctypes.c_uint64,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_IMAGEHLP_LINE64),
    ]
    dbghelp.SymGetLineFromAddr64.restype = wintypes.BOOL
    dbghelp.SymUnloadModule64.argtypes = [wintypes.HANDLE, ctypes.c_uint64]
    dbghelp.SymUnloadModule64.restype = wintypes.BOOL
    dbghelp.SymCleanup.argtypes = [wintypes.HANDLE]
    dbghelp.SymCleanup.restype = wintypes.BOOL

    fake_proc = wintypes.HANDLE(0x57325701)
    search_path = str(exe.parent).encode("mbcs", errors="replace")
    dbghelp.SymSetOptions(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES)
    if not dbghelp.SymInitialize(fake_proc, search_path, False):
        return None

    base_addr = 0x00400000
    loaded_base = 0
    try:
        loaded_base = dbghelp.SymLoadModuleEx(
            fake_proc,
            None,
            str(exe).encode("mbcs", errors="replace"),
            None,
            base_addr,
            0,
            None,
            0,
        )
        if not loaded_base:
            return None

        target_addr = loaded_base + rva
        sym_info = _SYMBOL_INFO()
        # SizeOfStruct must be sizeof(SYMBOL_INFO) with 1-byte Name[1] = 88 bytes on x86/x64.
        sym_info.SizeOfStruct = 88
        sym_info.MaxNameLen = 255
        displacement64 = ctypes.c_uint64(0)

        symbol_name: str | None = None
        if dbghelp.SymFromAddr(
            fake_proc, target_addr, ctypes.byref(displacement64), ctypes.byref(sym_info)
        ):
            symbol_name = sym_info.Name.decode("utf-8", errors="replace")

        line_info = _IMAGEHLP_LINE64()
        line_info.SizeOfStruct = ctypes.sizeof(_IMAGEHLP_LINE64)
        displacement32 = wintypes.DWORD(0)

        file_name: str | None = None
        line_number: int | None = None
        if dbghelp.SymGetLineFromAddr64(
            fake_proc, target_addr, ctypes.byref(displacement32), ctypes.byref(line_info)
        ):
            if line_info.FileName:
                file_name = line_info.FileName.decode("mbcs", errors="replace")
            line_number = int(line_info.LineNumber)

        if symbol_name is None and file_name is None:
            return None

        return {
            "symbol": symbol_name,
            "symbol_displacement": int(displacement64.value),
            "file": file_name,
            "line": line_number,
            "line_displacement": int(displacement32.value),
        }
    finally:
        if loaded_base:
            dbghelp.SymUnloadModule64(fake_proc, loaded_base)
        dbghelp.SymCleanup(fake_proc)


def _match_entry_by_symbol_or_region(
    entries: list[dict[str, Any]],
    query: str,
) -> tuple[dict[str, Any] | None, str]:
    norm = _strip_leading_underscore(query.strip())
    # Strip any C++ namespace prefix (e.g. win2win::recovered::foo -> foo).
    short = norm.split("::")[-1]
    for entry in entries:
        if entry["symbol"] == norm or entry["symbol"] == short:
            return entry, "symbol"
    for entry in entries:
        if entry["region"] == norm or entry["region"] == short:
            return entry, "region"
    return None, ""


def resolve_crash_to_source(
    va_map: dict[str, Any],
    rva_or_symbol: int | str,
    *,
    binary_path: Path | str | None = None,
) -> dict[str, Any]:
    """Resolve a crash RVA, original x86 VA, or symbol/region name to recovered C++ file:line + VA."""
    entries: list[dict[str, Any]] = va_map.get("entries", [])

    # Determine whether query is numeric (RVA or original VA) or a symbol/region name.
    numeric_val: int | None = None
    if isinstance(rva_or_symbol, int):
        numeric_val = rva_or_symbol
    elif isinstance(rva_or_symbol, str):
        s = rva_or_symbol.strip()
        if s.lower().startswith("0x") or s.isdigit():
            try:
                numeric_val = int(s, 0)
            except ValueError:
                numeric_val = None

    if numeric_val is not None:
        # 1. If a compiled binary with .pdb is provided, query the real .pdb via dbghelp.dll first!
        if binary_path is not None:
            pdb_hit = lookup_rva_in_pdb(Path(binary_path), numeric_val)
            if pdb_hit is not None:
                entry = None
                if pdb_hit.get("symbol"):
                    entry, _ = _match_entry_by_symbol_or_region(entries, pdb_hit["symbol"])
                if entry is None and pdb_hit.get("file") and pdb_hit.get("line"):
                    pdb_file_norm = Path(pdb_hit["file"]).resolve().as_posix().lower()
                    pdb_line = int(pdb_hit["line"])
                    for cand in entries:
                        cand_abs = Path(cand["file_abs"]).resolve().as_posix().lower()
                        if cand_abs == pdb_file_norm and cand["start_line"] <= pdb_line <= cand["end_line"]:
                            entry = cand
                            break
                if entry is not None:
                    return {
                        "matched": True,
                        "query": _format_va(numeric_val),
                        "match_kind": "pdb_rva",
                        "symbol": entry["symbol"],
                        "region": entry["region"],
                        "file": entry["file"],
                        "file_abs": entry["file_abs"],
                        "line": pdb_hit["line"] if pdb_hit.get("line") is not None else entry["start_line"],
                        "start_line": entry["start_line"],
                        "end_line": entry["end_line"],
                        "va_start": entry["va_start"],
                        "va_end": entry["va_end"],
                        "rva": _format_va(numeric_val),
                        "pdb_resolved": True,
                        "pdb_symbol": pdb_hit.get("symbol"),
                        "pdb_file": pdb_hit.get("file"),
                    }

        # 2. Match against enriched compiled RVA ranges in va_map.
        for entry in entries:
            r_start = entry.get("rva_start_int")
            r_end = entry.get("rva_end_int")
            if r_start is not None and r_end is not None and r_start <= numeric_val < r_end:
                return {
                    "matched": True,
                    "query": _format_va(numeric_val),
                    "match_kind": "map_rva",
                    "symbol": entry["symbol"],
                    "region": entry["region"],
                    "file": entry["file"],
                    "file_abs": entry["file_abs"],
                    "line": entry["start_line"],
                    "start_line": entry["start_line"],
                    "end_line": entry["end_line"],
                    "va_start": entry["va_start"],
                    "va_end": entry["va_end"],
                    "rva": _format_va(numeric_val),
                    "pdb_resolved": False,
                }

        # 3. Match against original x86 VA ranges in va_map.
        for entry in entries:
            if entry["va_start_int"] <= numeric_val < entry["va_end_int"]:
                return {
                    "matched": True,
                    "query": _format_va(numeric_val),
                    "match_kind": "va",
                    "symbol": entry["symbol"],
                    "region": entry["region"],
                    "file": entry["file"],
                    "file_abs": entry["file_abs"],
                    "line": entry["start_line"],
                    "start_line": entry["start_line"],
                    "end_line": entry["end_line"],
                    "va_start": entry["va_start"],
                    "va_end": entry["va_end"],
                    "rva": None,
                    "pdb_resolved": False,
                }

        return {
            "matched": False,
            "query": _format_va(numeric_val),
            "match_kind": "none",
            "pdb_resolved": False,
        }

    # String query: symbol or region name.
    entry, kind = _match_entry_by_symbol_or_region(entries, str(rva_or_symbol))
    if entry is not None:
        return {
            "matched": True,
            "query": str(rva_or_symbol),
            "match_kind": kind,
            "symbol": entry["symbol"],
            "region": entry["region"],
            "file": entry["file"],
            "file_abs": entry["file_abs"],
            "line": entry["start_line"],
            "start_line": entry["start_line"],
            "end_line": entry["end_line"],
            "va_start": entry["va_start"],
            "va_end": entry["va_end"],
            "rva": entry.get("rva_start"),
            "pdb_resolved": False,
        }

    return {
        "matched": False,
        "query": str(rva_or_symbol),
        "match_kind": "none",
        "pdb_resolved": False,
    }


def run_self_test(out_dir: Path | None = None) -> dict[str, Any]:
    """Compile a real recovered profile with `/Zi /DEBUG:FULL /MT`, trigger a controlled
    child crash, verify `.pdb` + `kernel32.dll`-only + `MDMP` minidump + crash receipt,
    and map the crash back to the exact recovered C++ `file:line` and original x86 VA.
    """
    cleanup_dir: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is None:
        cleanup_dir = tempfile.TemporaryDirectory(prefix="w2w_pdb_minidump_selftest_")
        work_dir = Path(cleanup_dir.name)
    else:
        work_dir = Path(out_dir).resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        profile_dir = PROFILES_DIR / "havok_mopp_assembler"
        va_map = build_va_source_map(profile_dir)

        driver_cpp = work_dir / "crash_selftest_driver.cpp"
        driver_cpp.write_text(SELF_TEST_DRIVER_CPP, encoding="utf-8")

        recovered_cpp = profile_dir / "havok_mopp_assembler.cpp"
        exe_path = work_dir / "crash_selftest.exe"
        build_info = compile_with_pdb(
            sources=[recovered_cpp, driver_cpp],
            out_exe=exe_path,
            include_dirs=[HYBRID_LOADER_DIR, profile_dir],
            optimize=False,
        )

        enrich_va_map_with_linker_map(va_map, Path(build_info["map_path"]))
        va_map_path = work_dir / "va_source_map.json"
        va_map_path.write_text(json.dumps(va_map, indent=2), encoding="utf-8")

        dump_path = work_dir / "controlled_crash.dmp"
        receipt_path = crash_receipt_path_for(dump_path)

        proc = subprocess.run(
            [str(exe_path), str(dump_path)],
            cwd=work_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

        # Verify child crashed (EXCEPTION_ACCESS_VIOLATION = 0xC0000005).
        exit_code_u32 = proc.returncode & 0xFFFFFFFF
        crashed_with_av = exit_code_u32 == 0xC0000005

        dump_info = verify_minidump_file(dump_path)
        if not receipt_path.is_file():
            raise FileNotFoundError(f"Crash receipt JSON missing: {receipt_path}")
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

        crash_rva = _parse_int(receipt["rva"])
        resolution = resolve_crash_to_source(va_map, crash_rva, binary_path=exe_path)

        expected_symbol = "recovered_mopp_default_assembler_calc_code_info"
        expected_va_start = "0x00d35d80"
        expected_va_end = "0x00d35e4a"

        all_passed = bool(
            build_info["pe"]["is_i386"]
            and build_info["pe"]["is_pe32"]
            and build_info["pe"]["kernel32_only"]
            and build_info["pdb"]["valid_msf70"]
            and crashed_with_av
            and dump_info["valid_magic"]
            and dump_info["size_gt_1kb"]
            and receipt.get("schema") == CRASH_RECEIPT_SCHEMA
            and receipt.get("minidump_written") is True
            and _parse_int(receipt["exception_code"]) == 0xC0000005
            and resolution.get("matched") is True
            and resolution.get("pdb_resolved") is True
            and resolution.get("symbol") == expected_symbol
            and resolution.get("va_start") == expected_va_start
            and resolution.get("va_end") == expected_va_end
            and str(resolution.get("file", "")).endswith("havok_mopp_assembler.cpp")
            and resolution["start_line"] <= resolution["line"] <= resolution["end_line"]
        )

        return {
            "schema": SELF_TEST_SCHEMA,
            "all_passed": all_passed,
            "build": build_info,
            "child_exit_code": f"0x{exit_code_u32:08x}",
            "crashed_with_av": crashed_with_av,
            "minidump": dump_info,
            "crash_receipt": receipt,
            "resolution": resolution,
            "va_map_summary": {
                "schema": va_map["schema"],
                "profile_name": va_map["profile_name"],
                "region_count": va_map["region_count"],
                "mapped_count": va_map["mapped_count"],
            },
        }
    finally:
        if cleanup_dir is not None:
            cleanup_dir.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        type=Path,
        help="Build a win2win.va-source-map.v1 JSON from a profile directory or profile.json.",
    )
    parser.add_argument(
        "--va-map",
        type=Path,
        help="Path to an existing win2win.va-source-map.v1 JSON for --resolve.",
    )
    parser.add_argument(
        "--resolve",
        help="Resolve an RVA, original x86 VA, or symbol/region name to recovered C++ file:line + VA.",
    )
    parser.add_argument(
        "--binary",
        type=Path,
        help="Optional compiled Win32 binary (with adjacent .pdb) for exact DbgHelp line lookup.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run end-to-end controlled crash + .pdb + MDMP minidump + source-line resolution self-test.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Optional output directory for --self-test build and crash artifacts.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional path to write JSON output.",
    )
    args = parser.parse_args(argv)

    result: dict[str, Any]
    exit_code = 0

    if args.self_test:
        result = run_self_test(out_dir=args.out)
        if not result["all_passed"]:
            exit_code = 1
    elif args.resolve is not None:
        if args.va_map is not None:
            va_map = json.loads(args.va_map.read_text(encoding="utf-8"))
        elif args.profile is not None:
            va_map = build_va_source_map(args.profile)
        else:
            parser.error("--resolve requires --va-map or --profile")
        result = resolve_crash_to_source(va_map, args.resolve, binary_path=args.binary)
        if not result["matched"]:
            exit_code = 1
    elif args.profile is not None:
        result = build_va_source_map(args.profile)
    else:
        parser.error("Specify --self-test, --profile, or --resolve")

    rendered = json.dumps(result, indent=2)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
