"""Generalized, data-driven Clang AST x86->x64 widening and verification tool.

Reads a `win2win.x64-widening-manifest.v1` JSON manifest, rewrites C++ sources
for native x64 compilation (host address typedef widening, 32-bit Win32 API
upgrades, x86 calling convention stripping), verifies dual-arch (i686 & x86_64)
Clang AST semantics, and fails closed on:
  - PointerToIntegral narrowing to 32-bit integers on x64
  - Layout/size divergence for any struct listed in `fixed_wire_structs`
  - Unprotected 32-bit-only `static_assert` failures under x86_64
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

MANIFEST_SCHEMA = "win2win.x64-widening-manifest.v1"
REPORT_SCHEMA = "win2win.x64-widening-report.v1"

WIDEN_MODES: tuple[str, ...] = ("guest32", "hybrid", "native64")
DEFAULT_WIDEN_MODE = "guest32"
WIDEN_MODE_COMPILE_DEFS: dict[str, str] = {
    "guest32": "WIN2WIN_WIDEN_MODE_GUEST32",
    "hybrid": "WIN2WIN_WIDEN_MODE_HYBRID",
    "native64": "WIN2WIN_WIDEN_MODE_NATIVE64",
}

I386_TARGET = "i686-pc-windows-msvc"
AMD64_TARGET = "x86_64-pc-windows-msvc"

WIN32_API_REWRITES: dict[str, str] = {
    "SetWindowLongA": "SetWindowLongPtrA",
    "SetWindowLongW": "SetWindowLongPtrW",
    "GetWindowLongA": "GetWindowLongPtrA",
    "GetWindowLongW": "GetWindowLongPtrW",
    "SetClassLongA": "SetClassLongPtrA",
    "SetClassLongW": "SetClassLongPtrW",
    "GetClassLongA": "GetClassLongPtrA",
    "GetClassLongW": "GetClassLongPtrW",
    "GWL_WNDPROC": "GWLP_WNDPROC",
    "GWL_USERDATA": "GWLP_USERDATA",
    "GWL_HINSTANCE": "GWLP_HINSTANCE",
    "GWL_HWNDPARENT": "GWLP_HWNDPARENT",
    "GWL_ID": "GWLP_ID",
    "DWL_DLGPROC": "DWLP_DLGPROC",
    "DWL_MSGRESULT": "DWLP_MSGRESULT",
    "DWL_USER": "DWLP_USER",
    "GCL_WNDPROC": "GCLP_WNDPROC",
}

X86_CALLING_CONVENTIONS: tuple[str, ...] = (
    "__thiscall",
    "__stdcall",
    "__cdecl",
    "__fastcall",
)

NARROW_INT_TYPES: frozenset[str] = frozenset(
    {
        "unsigned int",
        "int",
        "unsigned long",
        "long",
        "unsigned short",
        "short",
        "unsigned char",
        "signed char",
        "char",
        "uint32_t",
        "int32_t",
        "std::uint32_t",
        "std::int32_t",
        "uint16_t",
        "int16_t",
        "uint8_t",
        "int8_t",
        "DWORD",
        "LONG",
        "ULONG",
        "UINT",
        "INT",
    }
)

# ---------------------------------------------------------------------------
# Toolchain & Windows SDK discovery
# ---------------------------------------------------------------------------


def _parse_clang_major_minor(clang: Path) -> tuple[int, int]:
    ver = get_clang_version(clang)
    m = re.search(r"clang version (\d+)\.(\d+)", ver)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def find_clang(explicit: Path | None = None) -> Path | None:
    """Discover the newest local clang++ / clang / clang-cl installation."""
    if explicit is not None:
        resolved = explicit.resolve()
        return resolved if resolved.is_file() else None

    candidates: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path) -> None:
        if p.is_file():
            r = p.resolve()
            if r not in seen:
                seen.add(r)
                candidates.append(r)

    for name in ("clang++", "clang", "clang-cl"):
        located = shutil.which(name)
        if located is not None:
            add(Path(located))

    program_dirs: list[Path] = []
    for env_var in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(env_var)
        if val:
            p = Path(val)
            if p not in program_dirs:
                program_dirs.append(p)
    default_pf = Path(r"C:\Program Files")
    if default_pf not in program_dirs:
        program_dirs.append(default_pf)

    # Standard LLVM install
    for pf in program_dirs:
        for exe in ("clang++.exe", "clang.exe", "clang-cl.exe"):
            add(pf / "LLVM" / "bin" / exe)

    # Visual Studio 18 (and earlier 2022/2019 as fallback)
    for pf in program_dirs:
        vs_root = pf / "Microsoft Visual Studio"
        if not vs_root.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            year_dir = vs_root / year
            if not year_dir.is_dir():
                continue
            for edition in sorted(year_dir.iterdir()):
                llvm_bin = edition / "VC" / "Tools" / "Llvm" / "x64" / "bin"
                for exe in ("clang++.exe", "clang.exe", "clang-cl.exe"):
                    add(llvm_bin / exe)

    if not candidates:
        return None

    def rank(p: Path) -> tuple[int, int, int]:
        maj, minor = _parse_clang_major_minor(p)
        pref = 2 if p.stem.lower() == "clang++" else (1 if p.stem.lower() == "clang" else 0)
        return (maj, minor, pref)

    return max(candidates, key=rank)


def _version_sort_key(path: Path) -> tuple[int, ...]:
    parts: list[int] = []
    for piece in path.name.split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            parts.append(0)
    return tuple(parts)


_WINDOWS_SYSTEM_INCLUDES_CACHE: dict[str, list[Path]] = {}
_CLANG_VERSION_CACHE: dict[Path, str] = {}


def discover_windows_system_includes() -> list[Path]:
    """Locate MSVC STL and Windows SDK include directories if available."""
    env_inc = os.environ.get("INCLUDE", "")
    cached = _WINDOWS_SYSTEM_INCLUDES_CACHE.get(env_inc)
    if cached is not None:
        return list(cached)

    includes: list[Path] = []

    if env_inc:
        for item in env_inc.split(os.pathsep):
            p = Path(item.strip())
            if item.strip() and p.is_dir() and p not in includes:
                includes.append(p)
        if includes:
            _WINDOWS_SYSTEM_INCLUDES_CACHE[env_inc] = list(includes)
            return includes

    # Locate newest MSVC STL include directory
    msvc_candidates: list[Path] = []
    for base in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not base.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            year_dir = base / year
            if not year_dir.is_dir():
                continue
            for edition in year_dir.iterdir():
                msvc_root = edition / "VC" / "Tools" / "MSVC"
                if not msvc_root.is_dir():
                    continue
                for ver in msvc_root.iterdir():
                    inc = ver / "include"
                    if inc.is_dir():
                        msvc_candidates.append(inc)
    if msvc_candidates:
        msvc_candidates.sort(key=lambda p: _version_sort_key(p.parent), reverse=True)
        includes.append(msvc_candidates[0])

    # Locate newest Windows 10/11 SDK include directories
    sdk_root = Path(r"C:\Program Files (x86)\Windows Kits\10\Include")
    if sdk_root.is_dir():
        versions = [d for d in sdk_root.iterdir() if d.is_dir()]
        versions.sort(key=_version_sort_key, reverse=True)
        if versions:
            latest = versions[0]
            for sub in ("ucrt", "um", "shared"):
                sub_dir = latest / sub
                if sub_dir.is_dir():
                    includes.append(sub_dir)

    _WINDOWS_SYSTEM_INCLUDES_CACHE[env_inc] = list(includes)
    return includes


def get_clang_version(clang: Path) -> str:
    resolved = clang.resolve()
    cached = _CLANG_VERSION_CACHE.get(resolved)
    if cached is not None:
        return cached
    try:
        out = subprocess.check_output([str(resolved), "--version"], text=True, timeout=10)
        ver = out.splitlines()[0].strip() if out else ""
    except Exception:
        ver = ""
    _CLANG_VERSION_CACHE[resolved] = ver
    return ver


# ---------------------------------------------------------------------------
# C++ source tokenizer (separates code from comments & string/char literals)
# ---------------------------------------------------------------------------


def split_cpp_segments(source: str) -> list[tuple[str, str, int, int]]:
    """Split C++ source into ('code' | 'trivia', text, start, end) spans.

    'trivia' covers // line comments, /* block comments */, string literals
    (including raw string literals R"delim(...)delim"), and character literals.
    """
    segments: list[tuple[str, str, int, int]] = []
    n = len(source)
    i = 0
    code_start = 0

    def flush_code(end_pos: int) -> None:
        nonlocal code_start
        if end_pos > code_start:
            segments.append(("code", source[code_start:end_pos], code_start, end_pos))
        code_start = end_pos

    while i < n:
        ch = source[i]

        # Single-line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            flush_code(i)
            start = i
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            segments.append(("trivia", source[start:i], start, i))
            code_start = i
            continue

        # Block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            flush_code(i)
            start = i
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            segments.append(("trivia", source[start:i], start, i))
            code_start = i
            continue

        # Raw string literal: R"delim(...)delim" (optionally prefixed with u8/u/U/L)
        if ch == "R" and i + 1 < n and source[i + 1] == '"':
            if i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"):
                flush_code(i)
                start = i
                i += 2
                delim_start = i
                while i < n and source[i] != "(" and source[i] != "\n":
                    i += 1
                if i < n and source[i] == "(":
                    delim = source[delim_start:i]
                    closing = f'){delim}"'
                    close_idx = source.find(closing, i + 1)
                    if close_idx == -1:
                        i = n
                    else:
                        i = close_idx + len(closing)
                    segments.append(("trivia", source[start:i], start, i))
                    code_start = i
                    continue
                else:
                    # Malformed raw string; treat normally
                    i = start + 1
                    continue

        # String or character literal
        if ch in ('"', "'"):
            flush_code(i)
            quote = ch
            start = i
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                if c == "\n":
                    break
                i += 1
            segments.append(("trivia", source[start:i], start, i))
            code_start = i
            continue

        i += 1

    flush_code(n)
    return segments


# ---------------------------------------------------------------------------
# Source-level rewriting engine
# ---------------------------------------------------------------------------


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def rewrite_source(
    source: str,
    *,
    host_address_typedefs: list[str],
    rewrite_win32_apis: bool = True,
    strip_x86_calling_conventions: bool = True,
) -> tuple[str, list[dict[str, Any]], dict[str, int]]:
    """Apply deterministic x64 widening rewrites to C++ source text.

    Returns (rewritten_source, edits_list, counts_by_kind).
    """
    edits: list[dict[str, Any]] = []
    counts: dict[str, int] = {
        "host_address_typedef": 0,
        "win32_api": 0,
        "calling_convention": 0,
        "include_cstdint": 0,
    }

    segments = split_cpp_segments(source)
    code_ranges = [(s, e) for k, _, s, e in segments if k == "code"]

    def _in_code(pos: int) -> bool:
        return any(s <= pos < e for s, e in code_ranges)

    typedef_names = [t.strip() for t in host_address_typedefs if t.strip()]
    win32_pattern = (
        re.compile(
            r"\b(" + "|".join(re.escape(k) for k in WIN32_API_REWRITES) + r")\b"
        )
        if rewrite_win32_apis
        else None
    )
    cc_pattern = (
        re.compile(
            r"([ \t]*)\b("
            + "|".join(re.escape(c) for c in X86_CALLING_CONVENTIONS)
            + r")\b([ \t]*)"
        )
        if strip_x86_calling_conventions
        else None
    )

    using_patterns = [
        (
            name,
            re.compile(
                r"(\busing\s+"
                + re.escape(name)
                + r"(?:\s*\[\[[^\]]*\]\])?\s*=\s*)"
                + r"(?:std::)?(?:u?int(?:8|16|32)_t|unsigned\s+(?:int|long)|int|long|DWORD|ULONG|UINT)"
                + r"(\s*;)"
            ),
        )
        for name in typedef_names
    ]
    typedef_patterns = [
        (
            name,
            re.compile(
                r"(\btypedef\s+)"
                + r"(?:std::)?(?:u?int(?:8|16|32)_t|unsigned\s+(?:int|long)|int|long|DWORD|ULONG|UINT)"
                + r"(\s+"
                + re.escape(name)
                + r"(?:\s*\[\[[^\]]*\]\])?\s*;)"
            ),
        )
        for name in typedef_names
    ]

    introduced_uintptr = False

    # 1. Host address typedef widening (matched on full source so attributes like
    #    [[clang::annotate("w2w.host-address")]] stay intact, while ignoring matches
    #    that begin inside comments or string literals).
    working = source
    for name, pat in using_patterns:
        def _sub_using(m: re.Match[str], _name: str = name) -> str:
            nonlocal introduced_uintptr
            if not _in_code(m.start()):
                return m.group(0)
            matched = m.group(0)
            if "w2w.guest-word" in matched:
                return matched
            replacement = f"{m.group(1)}std::uintptr_t{m.group(2)}"
            edits.append(
                {
                    "line": _line_number_at(source, m.start()),
                    "kind": "host_address_typedef",
                    "before": matched.strip(),
                    "after": replacement.strip(),
                }
            )
            counts["host_address_typedef"] += 1
            introduced_uintptr = True
            return replacement

        working = pat.sub(_sub_using, working)

    # Recompute code ranges after step 1 before typedef pass
    segments = split_cpp_segments(working)
    code_ranges = [(s, e) for k, _, s, e in segments if k == "code"]

    for name, pat in typedef_patterns:
        def _sub_typedef(m: re.Match[str], _name: str = name) -> str:
            nonlocal introduced_uintptr
            if not _in_code(m.start()):
                return m.group(0)
            matched = m.group(0)
            if "w2w.guest-word" in matched:
                return matched
            replacement = f"{m.group(1)}std::uintptr_t{m.group(2)}"
            edits.append(
                {
                    "line": _line_number_at(working, m.start()),
                    "kind": "host_address_typedef",
                    "before": matched.strip(),
                    "after": replacement.strip(),
                }
            )
            counts["host_address_typedef"] += 1
            introduced_uintptr = True
            return replacement

        working = pat.sub(_sub_typedef, working)

    # 2 & 3. Win32 API rewrites and x86 calling convention stripping strictly in code segments
    segments = split_cpp_segments(working)
    out_parts: list[str] = []

    for kind, text, seg_start, _seg_end in segments:
        if kind != "code":
            out_parts.append(text)
            continue

        updated = text

        # 2. Win32 32-bit API -> 64-bit safe Ptr API rewrites
        if win32_pattern is not None:
            def _sub_win32(m: re.Match[str]) -> str:
                old_sym = m.group(1)
                new_sym = WIN32_API_REWRITES[old_sym]
                edits.append(
                    {
                        "line": _line_number_at(working, seg_start + m.start()),
                        "kind": "win32_api",
                        "before": old_sym,
                        "after": new_sym,
                    }
                )
                counts["win32_api"] += 1
                return new_sym

            updated = win32_pattern.sub(_sub_win32, updated)

        # 3. Strip x86 calling conventions cleanly
        if cc_pattern is not None:
            def _sub_cc(m: re.Match[str]) -> str:
                lead_ws, token, trail_ws = m.group(1), m.group(2), m.group(3)
                edits.append(
                    {
                        "line": _line_number_at(working, seg_start + m.start()),
                        "kind": "calling_convention",
                        "before": token,
                        "after": "",
                    }
                )
                counts["calling_convention"] += 1
                if lead_ws and trail_ws:
                    return " "
                if lead_ws and not trail_ws:
                    return lead_ws
                return ""

            updated = cc_pattern.sub(_sub_cc, updated)

        out_parts.append(updated)

    result = "".join(out_parts)

    # Ensure <cstdint> is included if we introduced std::uintptr_t
    if introduced_uintptr and not re.search(r"#\s*include\s*<cstdint>", result):
        pragma_match = re.search(r"^[ \t]*#\s*pragma\s+once[ \t]*\r?\n", result, re.M)
        if pragma_match:
            pos = pragma_match.end()
            result = result[:pos] + "#include <cstdint>\n" + result[pos:]
            line = _line_number_at(result, pos)
        else:
            result = "#include <cstdint>\n" + result
            line = 1
        edits.append(
            {
                "line": line,
                "kind": "include_cstdint",
                "before": "",
                "after": "#include <cstdint>",
            }
        )
        counts["include_cstdint"] += 1

    edits.sort(key=lambda e: (e["line"], e["kind"], e["before"]))
    return result, edits, counts


# ---------------------------------------------------------------------------
# Clang AST invocation & inspection helpers
# ---------------------------------------------------------------------------


def _is_clang_cl(clang: Path) -> bool:
    return clang.stem.lower() == "clang-cl"


def run_clang_ast(
    clang: Path,
    target: str,
    source_path: Path,
    include_dirs: list[Path],
    system_includes: list[Path],
    *,
    dump_ast: bool = True,
) -> tuple[int, dict[str, Any] | None, str]:
    """Run Clang syntax check (and optionally JSON AST dump) for a target triple."""
    if _is_clang_cl(clang):
        cmd = [
            str(clang),
            f"/clang:--target={target}",
            "/TP",
            "/std:c++20",
            "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            "/clang:-Wno-pragma-once-outside-header",
            "/clang:-Werror=pointer-to-int-cast",
            "/clang:-Werror=void-pointer-to-int-cast",
            "/clang:-fsyntax-only",
        ]
        if dump_ast:
            cmd.extend(["/clang:-Xclang", "/clang:-ast-dump=json"])
        for inc in include_dirs:
            cmd.extend(["/I", str(inc)])
        for sys_inc in system_includes:
            cmd.extend(["-imsvc", str(sys_inc)])
        cmd.append(str(source_path))
    else:
        cmd = [
            str(clang),
            "-x",
            "c++",
            f"--target={target}",
            "-std=c++20",
            "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            "-Wno-pragma-once-outside-header",
            "-Werror=pointer-to-int-cast",
            "-Werror=void-pointer-to-int-cast",
            "-fsyntax-only",
        ]
        if dump_ast:
            cmd.extend(["-Xclang", "-ast-dump=json"])
        for inc in include_dirs:
            cmd.extend(["-I", str(inc)])
        for sys_inc in system_includes:
            cmd.extend(["-isystem", str(sys_inc)])
        cmd.append(str(source_path))

    proc = subprocess.run(cmd, check=False, capture_output=True, timeout=180)
    stderr = proc.stderr.decode("utf-8", errors="replace")
    ast_obj: dict[str, Any] | None = None
    if dump_ast and proc.stdout:
        try:
            ast_obj = json.loads(proc.stdout.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            ast_obj = None
    return proc.returncode, ast_obj, stderr


def walk_ast(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield node
    for child in node.get("inner", []):
        if isinstance(child, dict):
            yield from walk_ast(child)


def find_pointer_to_int_narrowing_in_ast(
    ast: dict[str, Any], target_file_norm: str
) -> list[dict[str, Any]]:
    """Find PointerToIntegral casts targeting 32-bit or smaller integer types."""
    findings: list[dict[str, Any]] = []
    cast_kinds = {
        "CStyleCastExpr",
        "CXXReinterpretCastExpr",
        "CXXFunctionalCastExpr",
        "ImplicitCastExpr",
        "CXXStaticCastExpr",
    }

    def _visit(node: dict[str, Any], current_file: str) -> None:
        loc = node.get("loc") or {}
        if "file" in loc:
            current_file = str(loc["file"])
        elif "begin" in (node.get("range") or {}) and "file" in node["range"]["begin"]:
            current_file = str(node["range"]["begin"]["file"])

        norm_cur = current_file.replace("\\", "/").lower()
        in_target = (not current_file) or (norm_cur == target_file_norm) or norm_cur.endswith(
            "/" + Path(target_file_norm).name
        )

        if (
            in_target
            and node.get("kind") in cast_kinds
            and node.get("castKind") == "PointerToIntegral"
        ):
            type_info = node.get("type") or {}
            qual = type_info.get("qualType", "")
            desugared = type_info.get("desugaredQualType", qual)
            if desugared in NARROW_INT_TYPES or qual in NARROW_INT_TYPES:
                line = (
                    loc.get("line")
                    or (node.get("range") or {}).get("begin", {}).get("line")
                )
                findings.append(
                    {
                        "line": line,
                        "destination_type": qual,
                        "canonical_type": desugared,
                        "cast_expr": node.get("kind"),
                    }
                )

        for child in node.get("inner", []):
            if isinstance(child, dict):
                _visit(child, current_file)

    _visit(ast, "")
    return findings


def find_complete_structs_in_ast(
    ast: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Return mapping from struct name (both unqualified and qualified) to info."""
    results: dict[str, list[dict[str, Any]]] = {}

    def _visit(node: dict[str, Any], ns_stack: list[str]) -> None:
        kind = node.get("kind")
        if kind == "NamespaceDecl":
            ns_name = node.get("name", "")
            next_ns = ns_stack + ([ns_name] if ns_name else [])
            for child in node.get("inner", []):
                if isinstance(child, dict):
                    _visit(child, next_ns)
            return

        if kind == "CXXRecordDecl" and node.get("completeDefinition") and node.get("name"):
            name = node["name"]
            qualified = "::".join([*ns_stack, name]) if ns_stack else name
            pointer_fields: list[dict[str, str]] = []
            for child in node.get("inner", []):
                if isinstance(child, dict) and child.get("kind") == "FieldDecl":
                    ftype = (child.get("type") or {}).get("qualType", "")
                    if "*" in ftype:
                        pointer_fields.append(
                            {"name": child.get("name", ""), "type": ftype}
                        )
            entry = {
                "name": name,
                "qualified_name": qualified,
                "pointer_fields": pointer_fields,
            }
            results.setdefault(name, []).append(entry)
            if qualified != name:
                results.setdefault(qualified, []).append(entry)

            # Also visit nested records
            next_ns = ns_stack + [name]
            for child in node.get("inner", []):
                if isinstance(child, dict):
                    _visit(child, next_ns)
            return

        for child in node.get("inner", []):
            if isinstance(child, dict):
                _visit(child, ns_stack)

    _visit(ast, [])
    return results


def _extract_enum_constants(ast: dict[str, Any]) -> dict[str, int]:
    constants: dict[str, int] = {}
    for node in walk_ast(ast):
        if node.get("kind") == "EnumConstantDecl" and node.get("name"):
            for sub in walk_ast(node):
                if sub.get("kind") == "ConstantExpr" and "value" in sub:
                    try:
                        constants[node["name"]] = int(sub["value"])
                    except (TypeError, ValueError):
                        pass
                    break
    return constants


def probe_fixed_wire_structs(
    clang: Path,
    source_path: Path,
    struct_entries: list[tuple[str, dict[str, Any]]],
    include_dirs: list[Path],
    system_includes: list[Path],
    scratch_dir: Path,
) -> dict[str, dict[str, Any]]:
    """Measure sizeof and alignof on both i686 and x86_64 via Clang AST probe."""
    if not struct_entries:
        return {}

    lines = [f'#include "{source_path.as_posix()}"', ""]
    for idx, (_req_name, info) in enumerate(struct_entries):
        qname = f"::{info['qualified_name']}"
        lines.append(f"enum __w2w_layout_probe_{idx} {{")
        lines.append(f"    __w2w_sizeof_{idx} = sizeof({qname}),")
        lines.append(f"    __w2w_alignof_{idx} = alignof({qname}),")
        lines.append("};")

    probe_file = scratch_dir / f"layout_probe_{source_path.stem}.cpp"
    probe_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    probe_includes = [source_path.parent, *include_dirs]
    rc32, ast32, err32 = run_clang_ast(
        clang, I386_TARGET, probe_file, probe_includes, system_includes, dump_ast=True
    )
    rc64, ast64, err64 = run_clang_ast(
        clang, AMD64_TARGET, probe_file, probe_includes, system_includes, dump_ast=True
    )

    consts32 = _extract_enum_constants(ast32) if ast32 else {}
    consts64 = _extract_enum_constants(ast64) if ast64 else {}

    measurements: dict[str, dict[str, Any]] = {}
    for idx, (req_name, info) in enumerate(struct_entries):
        s32 = consts32.get(f"__w2w_sizeof_{idx}")
        a32 = consts32.get(f"__w2w_alignof_{idx}")
        s64 = consts64.get(f"__w2w_sizeof_{idx}")
        a64 = consts64.get(f"__w2w_alignof_{idx}")
        matched = (
            rc32 == 0
            and rc64 == 0
            and s32 is not None
            and s64 is not None
            and s32 == s64
            and a32 == a64
        )
        measurements[req_name] = {
            "status": "passed" if matched else "rejected",
            "qualified_name": info["qualified_name"],
            "i386_size": s32,
            "amd64_size": s64,
            "i386_align": a32,
            "amd64_align": a64,
            "pointer_fields": info["pointer_fields"],
            "i386_probe_rc": rc32,
            "amd64_probe_rc": rc64,
            "i386_stderr": err32.strip() if rc32 != 0 else "",
            "amd64_stderr": err64.strip() if rc64 != 0 else "",
        }
    return measurements


def classify_x64_stderr(stderr: str) -> list[dict[str, Any]]:
    """Classify Clang x64 diagnostic stderr into structured fail-closed violations."""
    violations: list[dict[str, Any]] = []
    if not stderr.strip():
        return violations

    has_narrowing = (
        "-Wpointer-to-int-cast" in stderr
        or "-Wvoid-pointer-to-int-cast" in stderr
        or "cast from pointer to smaller type" in stderr
        or "cast to smaller integer type" in stderr
    )
    has_static_assert = (
        "static assertion failed" in stderr
        or "static_assert failed" in stderr
    )

    if has_narrowing:
        violations.append(
            {
                "rule": "pointer_to_int_narrowing",
                "message": "Clang x64 rejected pointer-to-integer narrowing cast",
                "details": stderr.strip(),
            }
        )
    if has_static_assert:
        violations.append(
            {
                "rule": "unprotected_32bit_static_assert",
                "message": "Clang x64 rejected an unprotected 32-bit static_assert",
                "details": stderr.strip(),
            }
        )
    if not has_narrowing and not has_static_assert:
        violations.append(
            {
                "rule": "x64_compile_error",
                "message": "Clang x64 syntax check failed",
                "details": stderr.strip(),
            }
        )
    return violations


# ---------------------------------------------------------------------------
# Fallback heuristic checks (when Clang is unavailable)
# ---------------------------------------------------------------------------


def heuristic_check_source(source: str) -> list[dict[str, Any]]:
    """Lightweight rule check when Clang is not installed."""
    violations: list[dict[str, Any]] = []
    code_only = "".join(t for k, t, _, _ in split_cpp_segments(source) if k == "code")
    if re.search(
        r"reinterpret_cast\s*<\s*(?:std::)?(?:u?int32_t|unsigned\s+int|unsigned\s+long|DWORD)\s*>",
        code_only,
    ):
        violations.append(
            {
                "rule": "pointer_to_int_narrowing",
                "message": "Heuristic detected 32-bit reinterpret_cast narrowing",
                "details": "Clang unavailable; rejected conservatively",
            }
        )
    return violations


# ---------------------------------------------------------------------------
# Widening mode eligibility analysis & hybrid_bridge generation
# ---------------------------------------------------------------------------

_EXPLICIT_GUEST32_RE = re.compile(
    r'w2w\.guest32[-_]required|\bWIN2WIN_GUEST32_REQUIRED\b|\bguest32_required\b'
)
_BIT_TAGGED_CAST_RE = re.compile(
    r"reinterpret_cast\s*<\s*(?:std::)?(?:u?intptr_t|u?int32_t|unsigned\s+(?:int|long)|DWORD)\s*>"
    r"\s*\([^)]*\)\s*(?:&|\||\^|>>|<<)"
)
_BIT_TAGGED_VA_RE = re.compile(
    r"\b[A-Za-z_]\w*(?:_va|Va|VA|_ptr|Ptr)\b\s*(?:"
    r"(?:&|\||\^)\s*(?:~?\s*0x(?:[0-7]|FFFFFFF[0-9A-Fa-f]|FFFFF000|80000000)[uUlL]*|[1-7][uUlL]*)"
    r"|(?:>>|<<)\s*[1-3][uUlL]?\b)"
)
_GUEST32_BRIDGE_CALL_RE = re.compile(
    r"\b(?:ops\s*->\s*|rt_)(?:read|write)_u(?:8|16|32)\s*\(|\bsafe_ptr_cast\s*<"
)
_RAW_OFFSET_VA_DEREF_RE = re.compile(
    r"reinterpret_cast\s*<[^>]*\*>\s*\(\s*(?:static_cast\s*<\s*(?:std::)?uintptr_t\s*>\s*\()?"
    r"\s*[A-Za-z_]\w*(?:_va|Va|VA)\s*\+\s*(?:0x[0-9A-Fa-f]+|\d+)"
)
_PTR_TRUNC_32_RE = re.compile(
    r"static_cast\s*<\s*(?:std::)?u?int32_t\s*>\s*\(\s*reinterpret_cast\s*<\s*(?:std::)?uintptr_t\s*>"
)


def validate_widen_mode(widen_mode: str) -> str:
    """Validate and normalize `--widen-mode` value."""
    normalized = str(widen_mode).strip().lower()
    if normalized not in WIDEN_MODES:
        raise ValueError(
            f"unsupported widen_mode {widen_mode!r}; expected one of {', '.join(WIDEN_MODES)}"
        )
    return normalized


def _try_import_optional_tool(module_name: str) -> Any | None:
    """Lazily import a sibling Wave 59 tool if present on disk."""
    tool_dir = Path(__file__).resolve().parent
    if not (tool_dir / f"{module_name}.py").is_file():
        return None
    if str(tool_dir) not in sys.path:
        sys.path.insert(0, str(tool_dir))
    try:
        return importlib.import_module(module_name)
    except Exception:
        return None


def classify_widen_eligibility(
    source: str,
    *,
    file_name: str = "",
) -> dict[str, Any]:
    """Classify a C++ source as `native64` (promotable) vs `guest32` (`guest32_required`).

    Uses clean lazy integration with `pointer_promoter.py` and `struct_reoffset.py`
    when available, backed by a deterministic static code-segment analyzer for
    bit-tagged pointers, raw-offset guest-VA accesses, and explicit annotations.
    """
    reasons: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int]] = set()

    def _add_reason(kind: str, line: int, snippet: str) -> None:
        key = (kind, line)
        if key not in seen_keys:
            seen_keys.add(key)
            reasons.append(
                {
                    "kind": kind,
                    "line": line,
                    "snippet": snippet.strip()[:120],
                }
            )

    # Check explicit annotations across full source (e.g., [[clang::annotate("w2w.guest32-required")]])
    for m in _EXPLICIT_GUEST32_RE.finditer(source):
        # Ignore matches inside line/block comments
        line_start = source.rfind("\n", 0, m.start()) + 1
        prefix = source[line_start : m.start()]
        if "//" in prefix:
            continue
        _add_reason("explicit_guest32_required", _line_number_at(source, m.start()), m.group(0))

    # Scan strictly in code segments (ignoring comments and string literals)
    for seg_kind, text, seg_start, _seg_end in split_cpp_segments(source):
        if seg_kind != "code":
            continue
        for kind, pat in (
            ("bit_tagged_pointer", _BIT_TAGGED_CAST_RE),
            ("bit_tagged_pointer", _BIT_TAGGED_VA_RE),
            ("guest32_bridge_access", _GUEST32_BRIDGE_CALL_RE),
            ("raw_offset_guest_va", _RAW_OFFSET_VA_DEREF_RE),
            ("pointer_truncation", _PTR_TRUNC_32_RE),
        ):
            for m in pat.finditer(text):
                _add_reason(kind, _line_number_at(source, seg_start + m.start()), m.group(0))

    # Optional lazy integration with Wave 59A pointer_promoter / Wave 59B struct_reoffset
    promoter_mod = _try_import_optional_tool("pointer_promoter")
    if promoter_mod is not None:
        for fn_name in ("classify_source", "analyze_source", "check_promotability"):
            fn = getattr(promoter_mod, fn_name, None)
            if callable(fn):
                try:
                    res = fn(source)
                    if isinstance(res, dict) and res.get("guest32_required"):
                        for item in res.get("reasons", []) or []:
                            _add_reason(
                                "pointer_promoter_guest32_required",
                                int(item.get("line", 1)) if isinstance(item, dict) else 1,
                                str(item.get("snippet", item)) if isinstance(item, dict) else str(item),
                            )
                        if not res.get("reasons"):
                            _add_reason(
                                "pointer_promoter_guest32_required",
                                1,
                                f"pointer_promoter flagged {file_name or 'source'} as guest32_required",
                            )
                except Exception:
                    pass
                break

    reoffset_mod = _try_import_optional_tool("struct_reoffset")
    if reoffset_mod is not None:
        for fn_name in ("analyze_source", "check_source"):
            fn = getattr(reoffset_mod, fn_name, None)
            if callable(fn):
                try:
                    res = fn(source)
                    if isinstance(res, dict) and res.get("guest32_required"):
                        _add_reason(
                            "struct_reoffset_guest32_required",
                            1,
                            f"struct_reoffset flagged {file_name or 'source'} as guest32_required",
                        )
                except Exception:
                    pass
                break

    reasons.sort(key=lambda r: (r["line"], r["kind"], r["snippet"]))
    guest32_required = len(reasons) > 0
    return {
        "classification": "guest32" if guest32_required else "native64",
        "promotable": not guest32_required,
        "guest32_required": guest32_required,
        "reasons": reasons,
        "pointer_promoter_available": promoter_mod is not None,
        "struct_reoffset_available": reoffset_mod is not None,
    }


def render_hybrid_bridge_header(
    native64_units: Sequence[str],
    guest32_units: Sequence[str],
) -> str:
    """Render clean-room `win2win_hybrid_bridge.hpp` isolating guest32 units behind a thunk boundary."""
    n64_comment = ", ".join(native64_units) if native64_units else "(none)"
    g32_comment = ", ".join(guest32_units) if guest32_units else "(none)"
    return (
        "#pragma once\n"
        "\n"
        "// Auto-generated by Win2Win (hybrid widening mode).\n"
        "// Isolates guest32-required units behind a typed win2win::hybrid_bridge thunk boundary.\n"
        f"// native64 units ({len(native64_units)}): {n64_comment}\n"
        f"// guest32  units ({len(guest32_units)}): {g32_comment}\n"
        "\n"
        "#include <cstddef>\n"
        "#include <cstdint>\n"
        "\n"
        "namespace win2win::hybrid_bridge {\n"
        "\n"
        f"inline constexpr std::uint32_t kNative64UnitCount = {len(native64_units)}u;\n"
        f"inline constexpr std::uint32_t kGuest32UnitCount = {len(guest32_units)}u;\n"
        "inline constexpr std::uint32_t kGuestArenaBaseVa = 0x10000000u;\n"
        "\n"
        "struct HybridBoundaryContext {\n"
        "    std::uint8_t* arena_base = nullptr;\n"
        "    std::size_t arena_size = 0u;\n"
        "    std::uint64_t thunks_invoked = 0u;\n"
        "};\n"
        "\n"
        "inline HybridBoundaryContext g_hybrid_ctx{};\n"
        "\n"
        "inline void configure_arena(std::uint8_t* base, std::size_t size) noexcept {\n"
        "    g_hybrid_ctx.arena_base = base;\n"
        "    g_hybrid_ctx.arena_size = size;\n"
        "}\n"
        "\n"
        "template <typename PtrT>\n"
        "inline PtrT guest32_to_native64(std::uint32_t guest_va) noexcept {\n"
        "    if (g_hybrid_ctx.arena_base == nullptr || guest_va < kGuestArenaBaseVa) {\n"
        "        return nullptr;\n"
        "    }\n"
        "    const std::size_t offset = static_cast<std::size_t>(guest_va - kGuestArenaBaseVa);\n"
        "    if (offset >= g_hybrid_ctx.arena_size) {\n"
        "        return nullptr;\n"
        "    }\n"
        "    return reinterpret_cast<PtrT>(g_hybrid_ctx.arena_base + offset);\n"
        "}\n"
        "\n"
        "inline std::uint32_t native64_to_guest32(const void* native_ptr) noexcept {\n"
        "    if (g_hybrid_ctx.arena_base == nullptr || native_ptr == nullptr) {\n"
        "        return 0u;\n"
        "    }\n"
        "    const auto base_addr = reinterpret_cast<std::uintptr_t>(g_hybrid_ctx.arena_base);\n"
        "    const auto ptr_addr = reinterpret_cast<std::uintptr_t>(native_ptr);\n"
        "    if (ptr_addr < base_addr) {\n"
        "        return 0u;\n"
        "    }\n"
        "    const std::uintptr_t offset = ptr_addr - base_addr;\n"
        "    if (offset >= g_hybrid_ctx.arena_size) {\n"
        "        return 0u;\n"
        "    }\n"
        "    return kGuestArenaBaseVa + static_cast<std::uint32_t>(offset);\n"
        "}\n"
        "\n"
        "template <typename Fn, typename... Args>\n"
        "inline auto invoke_guest32_thunk(Fn&& fn, Args&&... args)\n"
        "    -> decltype(fn(static_cast<Args&&>(args)...)) {\n"
        "    ++g_hybrid_ctx.thunks_invoked;\n"
        "    return fn(static_cast<Args&&>(args)...);\n"
        "}\n"
        "\n"
        "}  // namespace win2win::hybrid_bridge\n"
    )


# ---------------------------------------------------------------------------
# Manifest loading & main orchestration
# ---------------------------------------------------------------------------


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    if data.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(
            f"unsupported manifest schema {data.get('schema')!r}; expected {MANIFEST_SCHEMA!r}"
        )
    if not isinstance(data.get("module"), str) or not data["module"].strip():
        raise ValueError("manifest 'module' must be a non-empty string")
    sources = data.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("manifest 'sources' must be a non-empty list")
    return data


def _resolve_path(raw: str, base_dir: Path) -> Path:
    p = Path(raw)
    if p.is_absolute():
        return p.resolve()
    return (base_dir / p).resolve()


def _relative_output_subpath(source_path: Path, base_dir: Path, used: set[str]) -> Path:
    try:
        rel = source_path.relative_to(base_dir)
    except ValueError:
        rel = Path(source_path.name)
    key = rel.as_posix().lower()
    if key not in used:
        used.add(key)
        return rel
    stem, suffix = rel.stem, rel.suffix
    idx = 1
    while True:
        candidate = rel.with_name(f"{stem}_{idx}{suffix}")
        ckey = candidate.as_posix().lower()
        if ckey not in used:
            used.add(ckey)
            return candidate
        idx += 1


def run_widening(
    manifest_path: Path,
    out_dir: Path,
    *,
    clang_path: Path | None = None,
    check_only: bool = False,
    widen_mode: str = DEFAULT_WIDEN_MODE,
) -> dict[str, Any]:
    """Execute the full widening & dual-arch verification pipeline."""
    widen_mode = validate_widen_mode(widen_mode)
    manifest_path = manifest_path.resolve()
    base_dir = manifest_path.parent
    manifest = load_manifest(manifest_path)

    module_name: str = manifest["module"]
    source_paths = [_resolve_path(s, base_dir) for s in manifest["sources"]]
    include_dirs = [
        _resolve_path(d, base_dir) for d in manifest.get("include_dirs", [])
    ]
    host_address_typedefs: list[str] = list(manifest.get("host_address_typedefs", []))
    fixed_wire_structs: list[str] = list(manifest.get("fixed_wire_structs", []))
    rewrite_win32_apis: bool = bool(manifest.get("rewrite_win32_apis", True))
    strip_x86_cc: bool = bool(manifest.get("strip_x86_calling_conventions", True))

    for sp in source_paths:
        if not sp.is_file():
            raise FileNotFoundError(f"source file not found: {sp}")

    clang = find_clang(clang_path)
    clang_version = get_clang_version(clang) if clang is not None else ""
    system_includes = discover_windows_system_includes() if clang is not None else []

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    file_reports: list[dict[str, Any]] = []
    all_violations: list[dict[str, Any]] = []
    fixed_wire_results: dict[str, dict[str, Any]] = {}
    rewritten_payloads: list[tuple[Path, str]] = []
    used_subpaths: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="w2w_x64_") as tmp_str:
        tmp_dir = Path(tmp_str)

        for sp in source_paths:
            raw_text = sp.read_text(encoding="utf-8")
            rewritten_text, edits, counts = rewrite_source(
                raw_text,
                host_address_typedefs=host_address_typedefs,
                rewrite_win32_apis=rewrite_win32_apis,
                strip_x86_calling_conventions=strip_x86_cc,
            )

            subpath = _relative_output_subpath(sp, base_dir, used_subpaths)
            staged_file = tmp_dir / "staged" / subpath
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            staged_file.write_text(rewritten_text, encoding="utf-8")

            file_violations: list[dict[str, Any]] = []
            i386_passed: bool | None = None
            x64_passed: bool | None = None

            eligibility = classify_widen_eligibility(raw_text, file_name=sp.name)
            if widen_mode == "guest32":
                file_widen_cls = "guest32"
            elif widen_mode == "native64":
                file_widen_cls = eligibility["classification"]
                if eligibility["guest32_required"]:
                    file_violations.append(
                        {
                            "rule": "native64_guest32_required",
                            "file": sp.as_posix(),
                            "message": (
                                f"widen_mode=native64 rejected '{sp.name}': detected "
                                f"{len(eligibility['reasons'])} unpromotable guest32_required "
                                "bit-tagged/raw-offset guest-VA access(es)"
                            ),
                            "details": eligibility["reasons"],
                        }
                    )
            else:
                # hybrid mode: classify each unit as native64 vs guest32 (isolated via hybrid_bridge)
                file_widen_cls = eligibility["classification"]

            if clang is not None:
                per_file_includes = [staged_file.parent, sp.parent, *include_dirs]

                # Parse under i686 (syntax-only first; AST is taken from x86_64
                # unless x86_64 fails to produce an AST).
                rc32, ast32, err32 = run_clang_ast(
                    clang,
                    I386_TARGET,
                    staged_file,
                    per_file_includes,
                    system_includes,
                    dump_ast=False,
                )
                i386_passed = rc32 == 0
                if rc32 != 0:
                    file_violations.append(
                        {
                            "rule": "i386_compile_error",
                            "file": sp.as_posix(),
                            "message": "Clang i686 syntax check failed",
                            "details": err32.strip(),
                        }
                    )

                # Parse & verify under x86_64 with -Werror=pointer-to-int-cast.
                # Only dump the full JSON AST when needed (headers or remaining
                # unprobed fixed_wire_structs); Clang already enforces
                # -Werror=pointer-to-int-cast and -Werror=void-pointer-to-int-cast
                # on every translation unit.
                remaining_fixed_wire = [
                    s for s in fixed_wire_structs if s not in fixed_wire_results
                ]
                need_ast_dump = (
                    sp.suffix.lower() in (".h", ".hpp", ".hh", ".hxx")
                    or bool(remaining_fixed_wire)
                )
                rc64, ast64, err64 = run_clang_ast(
                    clang,
                    AMD64_TARGET,
                    staged_file,
                    per_file_includes,
                    system_includes,
                    dump_ast=need_ast_dump,
                )
                x64_passed = rc64 == 0
                if rc64 != 0:
                    for v in classify_x64_stderr(err64):
                        file_violations.append(
                            {
                                "rule": v["rule"],
                                "file": sp.as_posix(),
                                "message": v["message"],
                                "details": v["details"],
                            }
                        )

                # Fall back to i686 AST only if we needed an AST and x86_64 failed to emit one
                if need_ast_dump and ast64 is None:
                    _, ast32, _ = run_clang_ast(
                        clang,
                        I386_TARGET,
                        staged_file,
                        per_file_includes,
                        system_includes,
                        dump_ast=True,
                    )

                # AST-level PointerToIntegral narrowing check (catches even if
                # x64 failed earlier or if a target-specific cast slipped through)
                ast_for_casts = ast64 or ast32
                if ast_for_casts is not None:
                    staged_norm = staged_file.as_posix().lower()
                    ast_narrowings = find_pointer_to_int_narrowing_in_ast(
                        ast_for_casts, staged_norm
                    )
                    already_reported = any(
                        v["rule"] == "pointer_to_int_narrowing" for v in file_violations
                    )
                    if ast_narrowings and not already_reported:
                        file_violations.append(
                            {
                                "rule": "pointer_to_int_narrowing",
                                "file": sp.as_posix(),
                                "message": (
                                    f"AST detected {len(ast_narrowings)} PointerToIntegral "
                                    "narrowing cast(s) to 32-bit integer"
                                ),
                                "details": ast_narrowings,
                            }
                        )
                        x64_passed = False

                # Check fixed_wire_structs defined in this file
                if fixed_wire_structs and (ast32 is not None or ast64 is not None):
                    found_structs = find_complete_structs_in_ast(ast32 or ast64 or {})
                    to_probe: list[tuple[str, dict[str, Any]]] = []
                    for sname in fixed_wire_structs:
                        if sname in fixed_wire_results:
                            continue
                        matches = found_structs.get(sname)
                        if matches:
                            to_probe.append((sname, matches[0]))
                    if to_probe:
                        probe_res = probe_fixed_wire_structs(
                            clang,
                            staged_file,
                            to_probe,
                            per_file_includes,
                            system_includes,
                            tmp_dir,
                        )
                        for sname, info in probe_res.items():
                            fixed_wire_results[sname] = info
                            if info["status"] != "passed":
                                file_violations.append(
                                    {
                                        "rule": "fixed_wire_struct_layout_changed",
                                        "file": sp.as_posix(),
                                        "message": (
                                            f"fixed wire struct '{sname}' layout diverged "
                                            f"between i386 (size={info['i386_size']}, "
                                            f"align={info['i386_align']}) and amd64 "
                                            f"(size={info['amd64_size']}, align={info['amd64_align']})"
                                        ),
                                        "details": info,
                                    }
                                )
            else:
                for v in heuristic_check_source(rewritten_text):
                    file_violations.append(
                        {
                            "rule": v["rule"],
                            "file": sp.as_posix(),
                            "message": v["message"],
                            "details": v["details"],
                        }
                    )

            all_violations.extend(file_violations)
            rewritten_payloads.append((subpath, rewritten_text))
            file_reports.append(
                {
                    "source": sp.as_posix(),
                    "output": None,  # populated below if emitted
                    "source_sha256": hashlib.sha256(
                        raw_text.encode("utf-8")
                    ).hexdigest(),
                    "rewritten_sha256": hashlib.sha256(
                        rewritten_text.encode("utf-8")
                    ).hexdigest(),
                    "edits": edits,
                    "applied_rewrites": counts,
                    "widen_classification": file_widen_cls,
                    "widen_eligibility": eligibility,
                    "isolated_via_hybrid_bridge": (
                        widen_mode == "hybrid" and file_widen_cls == "guest32"
                    ),
                    "clang_i386_passed": i386_passed,
                    "clang_x64_passed": x64_passed,
                    "violations": file_violations,
                }
            )

    # Verify every requested fixed_wire_struct was actually found and checked
    if clang is not None:
        for sname in fixed_wire_structs:
            if sname not in fixed_wire_results:
                fixed_wire_results[sname] = {
                    "status": "rejected",
                    "qualified_name": None,
                    "i386_size": None,
                    "amd64_size": None,
                    "i386_align": None,
                    "amd64_align": None,
                    "pointer_fields": [],
                }
                all_violations.append(
                    {
                        "rule": "fixed_wire_struct_not_found",
                        "file": None,
                        "message": f"fixed wire struct '{sname}' was not found in any manifest source",
                        "details": {"struct": sname},
                    }
                )

    passed = len(all_violations) == 0
    x64_syntax_passed = (
        passed
        and clang is not None
        and all(fr["clang_x64_passed"] is True for fr in file_reports)
    )

    native64_files = [
        Path(fr["source"]).name
        for fr in file_reports
        if fr["widen_classification"] == "native64"
    ]
    guest32_files = [
        Path(fr["source"]).name
        for fr in file_reports
        if fr["widen_classification"] == "guest32"
    ]
    module_classification = (
        "guest32"
        if (widen_mode == "guest32" or len(guest32_files) > 0)
        else "native64"
    )
    hybrid_bridge_output: str | None = None

    # Emit widened x64 files only when passed and not --check-only (fail-closed!)
    if passed and not check_only:
        x64_dir = out_dir / "x64"
        x64_dir.mkdir(parents=True, exist_ok=True)
        for fr, (subpath, payload) in zip(file_reports, rewritten_payloads):
            dest = x64_dir / subpath
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            fr["output"] = dest.as_posix()
        if widen_mode == "hybrid":
            hb_path = x64_dir / "win2win_hybrid_bridge.hpp"
            hb_path.write_text(
                render_hybrid_bridge_header(native64_files, guest32_files),
                encoding="utf-8",
                newline="\n",
            )
            hybrid_bridge_output = hb_path.as_posix()

    widen_mode_summary: dict[str, Any] = {
        "mode": widen_mode,
        "compile_definition": WIDEN_MODE_COMPILE_DEFS[widen_mode],
        "total_files": len(file_reports),
        "native64_files": len(native64_files),
        "guest32_files": len(guest32_files),
        "native64_file_names": native64_files,
        "guest32_file_names": guest32_files,
        "total_modules": 1,
        "native64_modules": 1 if module_classification == "native64" else 0,
        "guest32_modules": 1 if module_classification == "guest32" else 0,
        "hybrid_bridge_header": hybrid_bridge_output,
        "per_module": {
            module_name: {
                "classification": module_classification,
                "total_files": len(file_reports),
                "native64_files": len(native64_files),
                "guest32_files": len(guest32_files),
                "isolated_via_hybrid_bridge": (
                    widen_mode == "hybrid" and len(guest32_files) > 0
                ),
            }
        },
    }

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "module": module_name,
        "widen_mode": widen_mode,
        "widen_mode_summary": widen_mode_summary,
        "status": "passed" if passed else "rejected",
        "check_only": check_only,
        "clang": {
            "available": clang is not None,
            "path": clang.as_posix() if clang is not None else None,
            "version": clang_version,
        },
        "x64_syntax_check_passed": x64_syntax_passed,
        "files": file_reports,
        "fixed_wire_structs": fixed_wire_results,
        "rejected_violations": all_violations,
    }

    report_path = out_dir / "widening-report.json"
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Win2Win Clang AST x86->x64 widening and verification tool."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to win2win.x64-widening-manifest.v1 JSON file.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory for x64/ sources and widening-report.json.",
    )
    parser.add_argument(
        "--clang",
        type=Path,
        default=None,
        help="Optional explicit path to clang / clang++ / clang-cl.",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Verify and write widening-report.json without emitting x64/ files.",
    )
    parser.add_argument(
        "--widen-mode",
        choices=WIDEN_MODES,
        default=DEFAULT_WIDEN_MODE,
        help=(
            "x64 widening mode: guest32 (default, 32-bit guest-VA bridge allowed), "
            "hybrid (auto-partition native64 vs guest32 behind win2win::hybrid_bridge), "
            "or native64 (fail closed on unpromotable guest32_required accesses)."
        ),
    )
    args = parser.parse_args(argv)

    try:
        report = run_widening(
            args.manifest,
            args.out,
            clang_path=args.clang,
            check_only=args.check_only,
            widen_mode=args.widen_mode,
        )
    except Exception as exc:
        print(f"widen_x64 error: {exc}", file=sys.stderr)
        return 2

    status = report["status"]
    n_files = len(report["files"])
    n_violations = len(report["rejected_violations"])
    print(
        f"widen_x64 [{report['module']}] ({report['widen_mode']}): {status} "
        f"({n_files} file(s), {n_violations} violation(s), "
        f"x64_syntax_check_passed={report['x64_syntax_check_passed']})"
    )
    return 0 if status == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
