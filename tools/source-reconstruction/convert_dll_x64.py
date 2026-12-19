#!/usr/bin/env python3
"""Standalone 32-bit PE32 DLL -> Native 64-bit PE32+ DLL Converter for Win2Win.

Parses any 32-bit Win32 PE32 `.dll` export table (`IMAGE_DIRECTORY_ENTRY_EXPORT`)
using pure-Python `struct` parsing (fail-closed against malformed/truncated
headers), generates a clean native 64-bit C++20 DLL project (`<name>_x64_dll.cpp`,
`<name>_x64.def`, `CMakeLists.txt`), optionally links custom widened 64-bit C++
implementations (`--impl-cpp`), compiles and links a native AMD64 PE32+ DLL via
MSVC x64 (`/LD /W4 /WX /O2 /std:c++20 /EHsc /link /MACHINE:X64 /HIGHENTROPYVA
/DYNAMICBASE /DEF:<def> /Brepro`), verifies PE32+ DLL headers and 100% export
table parity (every name, ordinal, ordinal-only `NONAME`, and forwarder), and
emits a `win2win.dll-x64-convert.v1` JSON report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
from typing import Any, Sequence

SCHEMA_VERSION = "win2win.dll-x64-convert.v1"

PE_MACHINE_I386 = 0x014C
PE_MACHINE_AMD64 = 0x8664
PE32_OPT_MAGIC = 0x010B
PE32_PLUS_OPT_MAGIC = 0x020B
IMAGE_FILE_DLL = 0x2000
IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040

MAX_SECTIONS = 256
MAX_EXPORT_FUNCTIONS = 65536
MAX_CSTRING_LEN = 4096

_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CPP_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CPP_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_CPP_FUNC_DEF_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:noexcept\s*)?\{"
)
_CPP_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "else",
        "do",
        "try",
        "sizeof",
        "alignof",
        "decltype",
        "namespace",
        "struct",
        "class",
        "union",
        "enum",
        "extern",
        "return",
    }
)


def _read_c_string(data: bytes, offset: int, *, max_len: int = MAX_CSTRING_LEN) -> str:
    """Safely read a NUL-terminated ASCII/UTF-8 string from `data` at `offset`."""
    n = len(data)
    if offset < 0 or offset >= n:
        raise ValueError(f"String offset 0x{offset:x} out of file bounds (size=0x{n:x})")
    end_limit = min(n, offset + max_len)
    nul_pos = data.find(b"\x00", offset, end_limit)
    if nul_pos == -1:
        raise ValueError(f"Unterminated C string at file offset 0x{offset:x}")
    raw = data[offset:nul_pos]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def _rva_to_offset(
    rva: int,
    sections: list[tuple[int, int, int, int]],
    file_size: int,
) -> int | None:
    """Convert an RVA to a raw file offset using parsed PE section headers."""
    for vaddr, vsize, raw_size, raw_ptr in sections:
        if raw_size == 0:
            continue
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta >= raw_size:
                return None
            off = raw_ptr + delta
            if 0 <= off < file_size:
                return off
            return None
    return None


def parse_pe_exports(
    dll_path: Path | str,
    *,
    require_pe32: bool = False,
    require_pe32_plus: bool = False,
    require_dll: bool = False,
) -> dict[str, Any]:
    """Parse PE32 or PE32+ headers and `IMAGE_DIRECTORY_ENTRY_EXPORT` safely.

    Fails closed with `ValueError` on any malformed, truncated, or out-of-bounds
    header or export table structure.
    """
    path = Path(dll_path)
    if not path.is_file():
        raise FileNotFoundError(f"PE file does not exist: {path}")

    data = path.read_bytes()
    file_size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path} is not a valid MZ/PE binary (size={file_size})")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > file_size:
        raise ValueError(
            f"{path} has invalid or truncated PE header offset e_lfanew=0x{e_lfanew:x}"
        )
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{path} missing PE\\0\\0 signature at 0x{e_lfanew:x}")

    coff_off = e_lfanew + 4
    (
        machine,
        num_sections,
        time_date_stamp,
        _ptr_symtab,
        _num_syms,
        opt_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_off)

    if num_sections > MAX_SECTIONS:
        raise ValueError(f"{path} has unreasonable section count {num_sections}")

    opt_off = coff_off + 20
    if opt_size < 2 or opt_off + opt_size > file_size:
        raise ValueError(
            f"{path} has invalid optional header size {opt_size} (file_size={file_size})"
        )

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == PE32_OPT_MAGIC:
        if opt_size < 96:
            raise ValueError(f"{path} has truncated PE32 optional header ({opt_size} bytes)")
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        dll_characteristics = struct.unpack_from("<H", data, opt_off + 70)[0]
        num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
        data_dir_off = opt_off + 96
        is_pe32 = True
        is_pe32_plus = False
    elif magic == PE32_PLUS_OPT_MAGIC:
        if opt_size < 112:
            raise ValueError(
                f"{path} has truncated PE32+ optional header ({opt_size} bytes)"
            )
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        dll_characteristics = struct.unpack_from("<H", data, opt_off + 70)[0]
        num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
        data_dir_off = opt_off + 112
        is_pe32 = False
        is_pe32_plus = True
    else:
        raise ValueError(f"{path} has unsupported optional header magic 0x{magic:04x}")

    is_dll = bool(characteristics & IMAGE_FILE_DLL)
    high_entropy_va = bool(
        dll_characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
    )
    dynamic_base = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)

    if require_pe32 and not (is_pe32 and machine == PE_MACHINE_I386):
        raise ValueError(
            f"{path} is not a 32-bit x86 PE32 binary "
            f"(Machine=0x{machine:04x}, Magic=0x{magic:04x})"
        )
    if require_pe32_plus and not (is_pe32_plus and machine == PE_MACHINE_AMD64):
        raise ValueError(
            f"{path} is not a 64-bit AMD64 PE32+ binary "
            f"(Machine=0x{machine:04x}, Magic=0x{magic:04x})"
        )
    if require_dll and not is_dll:
        raise ValueError(
            f"{path} does not have IMAGE_FILE_DLL set "
            f"(Characteristics=0x{characteristics:04x})"
        )

    sec_off = opt_off + opt_size
    sec_table_end = sec_off + num_sections * 40
    if sec_table_end > file_size:
        raise ValueError(
            f"{path} has truncated section table (end=0x{sec_table_end:x}, size=0x{file_size:x})"
        )

    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sections):
        entry_off = sec_off + i * 40
        _sec_name, vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
            "<8sIIII", data, entry_off
        )
        if raw_size > 0 and raw_ptr + raw_size > file_size:
            raise ValueError(
                f"{path} section {i} raw range exceeds file size "
                f"(ptr=0x{raw_ptr:x}, size=0x{raw_size:x}, file_size=0x{file_size:x})"
            )
        sections.append((vaddr, vsize, raw_size, raw_ptr))

    exports: list[dict[str, Any]] = []
    export_dll_name: str | None = None
    ordinal_base = 1

    has_export_dir = num_rva_and_sizes > 0 and (data_dir_off + 8 <= opt_off + opt_size)
    if has_export_dir:
        export_rva, export_size = struct.unpack_from("<II", data, data_dir_off)
        if export_rva != 0 and export_size != 0:
            exp_off = _rva_to_offset(export_rva, sections, file_size)
            if exp_off is None or exp_off + 40 > file_size:
                raise ValueError(
                    f"{path} has invalid or truncated export directory at RVA 0x{export_rva:x}"
                )
            (
                _exp_chars,
                _exp_ts,
                _exp_major,
                _exp_minor,
                name_rva,
                ordinal_base,
                num_functions,
                num_names,
                addr_funcs_rva,
                addr_names_rva,
                addr_ords_rva,
            ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)

            if num_functions > MAX_EXPORT_FUNCTIONS or num_names > MAX_EXPORT_FUNCTIONS:
                raise ValueError(
                    f"{path} has unreasonable export counts "
                    f"(functions={num_functions}, names={num_names})"
                )

            if name_rva != 0:
                name_off = _rva_to_offset(name_rva, sections, file_size)
                if name_off is None:
                    raise ValueError(
                        f"{path} has invalid export DLL name RVA 0x{name_rva:x}"
                    )
                export_dll_name = _read_c_string(data, name_off)

            index_to_names: dict[int, list[str]] = {}
            if num_names > 0:
                names_off = _rva_to_offset(addr_names_rva, sections, file_size)
                ords_off = _rva_to_offset(addr_ords_rva, sections, file_size)
                if names_off is None or names_off + num_names * 4 > file_size:
                    raise ValueError(
                        f"{path} has invalid AddressOfNames table at RVA 0x{addr_names_rva:x}"
                    )
                if ords_off is None or ords_off + num_names * 2 > file_size:
                    raise ValueError(
                        f"{path} has invalid AddressOfNameOrdinals table at RVA 0x{addr_ords_rva:x}"
                    )
                for i in range(num_names):
                    sym_name_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
                    func_idx = struct.unpack_from("<H", data, ords_off + i * 2)[0]
                    if func_idx >= num_functions:
                        raise ValueError(
                            f"{path} export name index {i} references out-of-range "
                            f"function index {func_idx} >= {num_functions}"
                        )
                    sym_name_off = _rva_to_offset(sym_name_rva, sections, file_size)
                    if sym_name_off is None:
                        raise ValueError(
                            f"{path} export name {i} has invalid RVA 0x{sym_name_rva:x}"
                        )
                    sym_name = _read_c_string(data, sym_name_off)
                    index_to_names.setdefault(func_idx, []).append(sym_name)

            if num_functions > 0:
                funcs_off = _rva_to_offset(addr_funcs_rva, sections, file_size)
                if funcs_off is None or funcs_off + num_functions * 4 > file_size:
                    raise ValueError(
                        f"{path} has invalid AddressOfFunctions table at RVA 0x{addr_funcs_rva:x}"
                    )
                export_end_rva = export_rva + export_size
                for func_idx in range(num_functions):
                    func_rva = struct.unpack_from("<I", data, funcs_off + func_idx * 4)[0]
                    if func_rva == 0:
                        continue
                    ordinal = ordinal_base + func_idx
                    is_forwarder = export_rva <= func_rva < export_end_rva
                    forwarder_target: str | None = None
                    if is_forwarder:
                        fwd_off = _rva_to_offset(func_rva, sections, file_size)
                        if fwd_off is None:
                            raise ValueError(
                                f"{path} forwarder at ordinal {ordinal} has invalid RVA 0x{func_rva:x}"
                            )
                        forwarder_target = _read_c_string(data, fwd_off)

                    names_for_idx = index_to_names.get(func_idx)
                    if names_for_idx:
                        for sym_name in names_for_idx:
                            exports.append(
                                {
                                    "name": sym_name,
                                    "ordinal": ordinal,
                                    "rva": func_rva,
                                    "va": image_base + func_rva,
                                    "is_forwarder": is_forwarder,
                                    "forwarder_target": forwarder_target,
                                }
                            )
                    else:
                        exports.append(
                            {
                                "name": None,
                                "ordinal": ordinal,
                                "rva": func_rva,
                                "va": image_base + func_rva,
                                "is_forwarder": is_forwarder,
                                "forwarder_target": forwarder_target,
                            }
                        )

    exports.sort(key=lambda e: (e["ordinal"], "" if e["name"] is None else e["name"]))
    named_count = sum(1 for e in exports if e["name"] is not None)
    ordinal_only_count = sum(1 for e in exports if e["name"] is None)
    forwarder_count = sum(1 for e in exports if e["is_forwarder"])

    return {
        "path": str(path.resolve()),
        "file_size_bytes": file_size,
        "sha256": sha256,
        "machine": f"0x{machine:04x}",
        "machine_int": machine,
        "magic": f"0x{magic:04x}",
        "magic_int": magic,
        "is_pe32": is_pe32,
        "is_pe32_plus": is_pe32_plus,
        "is_dll": is_dll,
        "characteristics": f"0x{characteristics:04x}",
        "characteristics_int": characteristics,
        "dll_characteristics": f"0x{dll_characteristics:04x}",
        "dll_characteristics_int": dll_characteristics,
        "high_entropy_va": high_entropy_va,
        "dynamic_base": dynamic_base,
        "image_base": f"0x{image_base:016x}" if is_pe32_plus else f"0x{image_base:08x}",
        "image_base_int": image_base,
        "num_sections": num_sections,
        "time_date_stamp": f"0x{time_date_stamp:08x}",
        "export_dll_name": export_dll_name,
        "ordinal_base": ordinal_base,
        "export_count": len(exports),
        "named_export_count": named_count,
        "ordinal_only_export_count": ordinal_only_count,
        "forwarder_export_count": forwarder_count,
        "exports": exports,
    }


def find_vcvars64() -> Path | None:
    """Locate MSVC `vcvars64.bat` via `vswhere.exe` or standard VS install paths."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.exists():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        inst = proc.stdout.strip()
        if inst:
            vcvars = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if vcvars.is_file():
                return vcvars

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
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                cand = (
                    year_dir / edition / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                )
                if cand.is_file():
                    return cand
    return None


def _sanitize_module_name(raw_name: str) -> str:
    stem = Path(raw_name).stem
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", stem)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"dll_{cleaned}"
    return cleaned


def _scan_defined_symbols(cpp_source: str) -> set[str]:
    """Extract function names defined in a custom `--impl-cpp` source file."""
    no_block = _CPP_BLOCK_COMMENT_RE.sub(" ", cpp_source)
    no_comments = _CPP_LINE_COMMENT_RE.sub(" ", no_block)
    found: set[str] = set()
    for match in _CPP_FUNC_DEF_RE.finditer(no_comments):
        sym = match.group(1)
        if sym not in _CPP_CONTROL_KEYWORDS:
            found.add(sym)
    return found


def _internal_symbol_for_export(exp: dict[str, Any]) -> str:
    """Choose a clean C-linkage internal symbol name for a non-forwarded export."""
    name = exp["name"]
    ordinal = exp["ordinal"]
    if isinstance(name, str) and _C_IDENT_RE.match(name):
        return name
    return f"w2w_export_ord_{ordinal}"


def generate_x64_dll_project(
    *,
    module_name: str,
    parsed_x86: dict[str, Any],
    out_dir: Path,
    impl_cpp: Path | None = None,
    disable_thread_library_calls: bool = True,
) -> dict[str, Any]:
    """Generate `<name>_x64_dll.cpp`, `<name>_x64.def`, and `CMakeLists.txt`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _sanitize_module_name(module_name)
    exports: list[dict[str, Any]] = parsed_x86["exports"]

    impl_defined_symbols: set[str] = set()
    staged_impl_path: Path | None = None
    if impl_cpp is not None:
        impl_src_path = Path(impl_cpp)
        if not impl_src_path.is_file():
            raise FileNotFoundError(f"Custom --impl-cpp file not found: {impl_src_path}")
        impl_text = impl_src_path.read_text(encoding="utf-8")
        impl_defined_symbols = _scan_defined_symbols(impl_text)
        staged_impl_path = out_dir / f"{safe_name}_x64_impl.cpp"
        shutil.copyfile(impl_src_path, staged_impl_path)

    # Assign internal C symbols per ordinal for non-forwarded exports (handling aliases).
    ordinal_to_internal: dict[int, str] = {}
    for exp in exports:
        if exp["is_forwarder"]:
            continue
        ord_num = int(exp["ordinal"])
        if ord_num not in ordinal_to_internal:
            ordinal_to_internal[ord_num] = _internal_symbol_for_export(exp)

    # 1. Generate <name>_x64_dll.cpp
    cpp_lines: list[str] = [
        f"// Auto-generated by Win2Win convert_dll_x64.py ({SCHEMA_VERSION})",
        f"// Source 32-bit DLL: {Path(parsed_x86['path']).name}",
        "",
        "#ifndef WIN32_LEAN_AND_MEAN",
        "#define WIN32_LEAN_AND_MEAN",
        "#endif",
        "#ifndef NOMINMAX",
        "#define NOMINMAX",
        "#endif",
        "#include <windows.h>",
        "#include <atomic>",
        "#include <cstdint>",
        "",
        f"#define W2W_DISABLE_THREAD_LIBRARY_CALLS {1 if disable_thread_library_calls else 0}",
        "",
        "namespace win2win_dll_bridge {",
        "inline std::atomic<std::uint32_t> g_process_attach_count{0};",
        "inline std::atomic<std::uint32_t> g_process_detach_count{0};",
        "inline std::atomic<std::uint32_t> g_thread_attach_count{0};",
        "inline std::atomic<std::uint32_t> g_thread_detach_count{0};",
        "inline std::atomic<std::uint32_t> g_stub_call_count{0};",
        "inline std::atomic<bool> g_thread_calls_disabled{false};",
        "}  // namespace win2win_dll_bridge",
        "",
        "BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {",
        "    (void)lpvReserved;",
        "    switch (fdwReason) {",
        "        case DLL_PROCESS_ATTACH:",
        "            win2win_dll_bridge::g_process_attach_count.fetch_add(1, std::memory_order_relaxed);",
        "#if W2W_DISABLE_THREAD_LIBRARY_CALLS",
        "            if (hinstDLL != nullptr && DisableThreadLibraryCalls(hinstDLL)) {",
        "                win2win_dll_bridge::g_thread_calls_disabled.store(true, std::memory_order_relaxed);",
        "            }",
        "#else",
        "            (void)hinstDLL;",
        "#endif",
        "            return TRUE;",
        "        case DLL_THREAD_ATTACH:",
        "            win2win_dll_bridge::g_thread_attach_count.fetch_add(1, std::memory_order_relaxed);",
        "            return TRUE;",
        "        case DLL_THREAD_DETACH:",
        "            win2win_dll_bridge::g_thread_detach_count.fetch_add(1, std::memory_order_relaxed);",
        "            return TRUE;",
        "        case DLL_PROCESS_DETACH:",
        "            win2win_dll_bridge::g_process_detach_count.fetch_add(1, std::memory_order_relaxed);",
        "            return TRUE;",
        "        default:",
        "            return TRUE;",
        "    }",
        "}",
        "",
        "// --- Exported C-linkage bridge functions ---",
    ]

    emitted_stubs: list[str] = []
    impl_provided: list[str] = []
    emitted_syms: set[str] = set()

    for ord_num in sorted(ordinal_to_internal):
        internal_sym = ordinal_to_internal[ord_num]
        if internal_sym in emitted_syms:
            continue
        emitted_syms.add(internal_sym)
        if internal_sym in impl_defined_symbols:
            impl_provided.append(internal_sym)
            cpp_lines.append(
                f"// Export @{ord_num} ({internal_sym}): implemented in {staged_impl_path.name if staged_impl_path else 'impl-cpp'}"
            )
        else:
            emitted_stubs.append(internal_sym)
            cpp_lines.extend(
                [
                    f'extern "C" std::intptr_t {internal_sym}(void) noexcept {{',
                    "    win2win_dll_bridge::g_stub_call_count.fetch_add(1, std::memory_order_relaxed);",
                    "    return 0;",
                    "}",
                ]
            )
    cpp_lines.append("")

    dll_cpp_path = out_dir / f"{safe_name}_x64_dll.cpp"
    dll_cpp_path.write_text("\n".join(cpp_lines), encoding="utf-8")

    # 2. Generate <name>_x64.def
    lib_name = f"{safe_name}_x64"
    def_lines: list[str] = [
        f"; Auto-generated by Win2Win convert_dll_x64.py ({SCHEMA_VERSION})",
        f"LIBRARY {lib_name}",
        "EXPORTS",
    ]
    for exp in exports:
        ord_num = int(exp["ordinal"])
        name = exp["name"]
        if exp["is_forwarder"]:
            target = exp["forwarder_target"]
            if name is not None:
                def_lines.append(f"    {name} = {target} @{ord_num}")
            else:
                def_lines.append(f"    w2w_fwd_ord_{ord_num} = {target} @{ord_num} NONAME")
        else:
            internal_sym = ordinal_to_internal[ord_num]
            if name is None:
                def_lines.append(f"    {internal_sym} @{ord_num} NONAME")
            elif name == internal_sym:
                def_lines.append(f"    {name} @{ord_num}")
            else:
                def_lines.append(f"    {name} = {internal_sym} @{ord_num}")
    def_lines.append("")

    def_path = out_dir / f"{safe_name}_x64.def"
    def_path.write_text("\n".join(def_lines), encoding="utf-8")

    # 3. Generate CMakeLists.txt
    sources_list = [f"{safe_name}_x64_dll.cpp"]
    if staged_impl_path is not None:
        sources_list.append(staged_impl_path.name)
    sources_list.append(def_path.name)

    cmake_lines: list[str] = [
        "cmake_minimum_required(VERSION 3.20)",
        f"project({safe_name}_x64 LANGUAGES CXX)",
        "",
        f"add_library({safe_name}_x64 SHARED",
        *[f"    {src}" for src in sources_list],
        ")",
        f"target_compile_features({safe_name}_x64 PRIVATE cxx_std_20)",
        "if(MSVC)",
        f"    target_compile_options({safe_name}_x64 PRIVATE /W4 /WX /O2 /EHsc)",
        f"    target_link_options({safe_name}_x64 PRIVATE",
        "        /MACHINE:X64",
        "        /HIGHENTROPYVA",
        "        /DYNAMICBASE",
        "        /Brepro",
        "    )",
        "endif()",
        "",
    ]
    cmake_path = out_dir / "CMakeLists.txt"
    cmake_path.write_text("\n".join(cmake_lines), encoding="utf-8")

    return {
        "module_name": safe_name,
        "dll_cpp": str(dll_cpp_path.resolve()),
        "def_file": str(def_path.resolve()),
        "cmake_file": str(cmake_path.resolve()),
        "impl_cpp_staged": str(staged_impl_path.resolve()) if staged_impl_path else None,
        "disable_thread_library_calls": disable_thread_library_calls,
        "impl_provided_exports": sorted(impl_provided),
        "stub_exports": sorted(emitted_stubs),
    }


def compile_x64_dll(
    *,
    module_name: str,
    dll_cpp: Path,
    def_file: Path,
    out_dir: Path,
    impl_cpp_staged: Path | None = None,
    vcvars64_path: Path | None = None,
) -> dict[str, Any]:
    """Compile and link the native AMD64 PE32+ DLL via MSVC x64 (`vcvars64.bat`)."""
    vcvars = Path(vcvars64_path) if vcvars64_path else find_vcvars64()
    if vcvars is None or not vcvars.is_file():
        raise RuntimeError(
            "MSVC x64 vcvars64.bat not found; install Visual Studio C++ x64 build tools."
        )

    safe_name = _sanitize_module_name(module_name)
    out_dll = out_dir / f"{safe_name}_x64.dll"
    out_lib = out_dir / f"{safe_name}_x64.lib"
    obj_dir = out_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)

    sources = [f'"{dll_cpp}"']
    if impl_cpp_staged is not None:
        sources.append(f'"{impl_cpp_staged}"')

    cl_cmd = (
        f'cl.exe /nologo /LD /W4 /WX /O2 /std:c++20 /EHsc {" ".join(sources)} '
        f'/Fo:"{obj_dir}\\\\" /Fe:"{out_dll}" '
        f'/link /MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE '
        f'/DEF:"{def_file}" /Brepro /IMPLIB:"{out_lib}"'
    )

    build_bat = out_dir / f"build_{safe_name}_x64.cmd"
    build_bat.write_text(
        "@echo off\r\n"
        f'call "{vcvars}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f"{cl_cmd}\r\n"
        "exit /b %errorlevel%\r\n",
        encoding="utf-8",
    )

    t0 = time.perf_counter()
    proc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_bat)],
        cwd=str(out_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_sec = round(time.perf_counter() - t0, 3)

    if proc.returncode != 0 or not out_dll.is_file():
        raise RuntimeError(
            f"MSVC x64 DLL build failed (exit={proc.returncode}):\n"
            f"CMD: {cl_cmd}\n"
            f"STDOUT:\n{proc.stdout}\n"
            f"STDERR:\n{proc.stderr}"
        )

    return {
        "ok": True,
        "vcvars64": str(vcvars),
        "command": cl_cmd,
        "out_dll": str(out_dll.resolve()),
        "out_lib": str(out_lib.resolve()) if out_lib.is_file() else None,
        "elapsed_sec": elapsed_sec,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def _export_parity_key(exp: dict[str, Any]) -> tuple[int, str | None, bool, str | None]:
    return (
        int(exp["ordinal"]),
        exp["name"],
        bool(exp["is_forwarder"]),
        exp["forwarder_target"],
    )


def verify_x64_dll_exports(
    x86_source: Path | str | dict[str, Any],
    x64_dll_path: Path | str,
) -> dict[str, Any]:
    """Verify PE32+ DLL headers and 100% export table parity against the 32-bit DLL."""
    if isinstance(x86_source, dict):
        x86_parsed = x86_source
    else:
        x86_parsed = parse_pe_exports(x86_source, require_pe32=True, require_dll=True)

    x64_parsed = parse_pe_exports(x64_dll_path)

    header_checks = {
        "machine_amd64": x64_parsed["machine_int"] == PE_MACHINE_AMD64,
        "magic_pe32_plus": x64_parsed["magic_int"] == PE32_PLUS_OPT_MAGIC,
        "characteristics_dll": bool(x64_parsed["characteristics_int"] & IMAGE_FILE_DLL),
        "high_entropy_va": bool(x64_parsed["high_entropy_va"]),
        "dynamic_base": bool(x64_parsed["dynamic_base"]),
    }
    headers_ok = all(header_checks.values())

    x86_keys = {_export_parity_key(e): e for e in x86_parsed["exports"]}
    x64_keys = {_export_parity_key(e): e for e in x64_parsed["exports"]}

    missing_keys = sorted(set(x86_keys) - set(x64_keys), key=lambda k: (k[0], k[1] or ""))
    extra_keys = sorted(set(x64_keys) - set(x86_keys), key=lambda k: (k[0], k[1] or ""))

    missing_exports = [x86_keys[k] for k in missing_keys]
    extra_exports = [x64_keys[k] for k in extra_keys]
    matched_count = len(set(x86_keys) & set(x64_keys))
    total_x86 = len(x86_keys)
    parity_ok = len(missing_exports) == 0 and len(extra_exports) == 0
    parity_pct = 100.0 if total_x86 == 0 and parity_ok else (
        round(100.0 * matched_count / total_x86, 2) if total_x86 > 0 else 0.0
    )

    return {
        "ok": headers_ok and parity_ok,
        "headers_ok": headers_ok,
        "header_checks": header_checks,
        "parity_ok": parity_ok,
        "parity_pct": parity_pct,
        "x86_export_count": total_x86,
        "x64_export_count": len(x64_keys),
        "matched_export_count": matched_count,
        "missing_exports": missing_exports,
        "extra_exports": extra_exports,
        "x64_pe_info": {
            "path": x64_parsed["path"],
            "file_size_bytes": x64_parsed["file_size_bytes"],
            "sha256": x64_parsed["sha256"],
            "machine": x64_parsed["machine"],
            "magic": x64_parsed["magic"],
            "characteristics": x64_parsed["characteristics"],
            "dll_characteristics": x64_parsed["dll_characteristics"],
            "high_entropy_va": x64_parsed["high_entropy_va"],
            "dynamic_base": x64_parsed["dynamic_base"],
            "image_base": x64_parsed["image_base"],
            "export_dll_name": x64_parsed["export_dll_name"],
        },
        "x64_exports": x64_parsed["exports"],
    }


def convert_dll_to_x64(
    input_dll: Path | str,
    out_dir: Path | str,
    *,
    impl_cpp: Path | str | None = None,
    build: bool = True,
    disable_thread_library_calls: bool = True,
    report_out: Path | str | None = None,
    vcvars64_path: Path | str | None = None,
) -> dict[str, Any]:
    """Convert a 32-bit PE32 `.dll` into a native 64-bit PE32+ `.dll` project & binary."""
    in_path = Path(input_dll)
    out_path = Path(out_dir)

    parsed_x86 = parse_pe_exports(in_path, require_pe32=True, require_dll=True)
    module_name = _sanitize_module_name(in_path.name)

    generated = generate_x64_dll_project(
        module_name=module_name,
        parsed_x86=parsed_x86,
        out_dir=out_path,
        impl_cpp=Path(impl_cpp) if impl_cpp is not None else None,
        disable_thread_library_calls=disable_thread_library_calls,
    )

    build_info: dict[str, Any] | None = None
    verification: dict[str, Any] | None = None

    if build:
        build_info = compile_x64_dll(
            module_name=generated["module_name"],
            dll_cpp=Path(generated["dll_cpp"]),
            def_file=Path(generated["def_file"]),
            out_dir=out_path,
            impl_cpp_staged=(
                Path(generated["impl_cpp_staged"])
                if generated["impl_cpp_staged"]
                else None
            ),
            vcvars64_path=Path(vcvars64_path) if vcvars64_path else None,
        )
        verification = verify_x64_dll_exports(parsed_x86, Path(build_info["out_dll"]))

    overall_ok = True if not build else bool(verification and verification["ok"])

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ok": overall_ok,
        "input_dll": parsed_x86,
        "generated_project": generated,
        "build": build_info,
        "verification": verification,
    }

    report_path = (
        Path(report_out)
        if report_out is not None
        else out_path / f"{generated['module_name']}_x64_convert_report.json"
    )
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    report["report_path"] = str(report_path.resolve())

    if build and not overall_ok:
        raise RuntimeError(
            f"Built x64 DLL failed verification: headers_ok={verification['headers_ok']}, "
            f"parity_ok={verification['parity_ok']}"
        )

    return report


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="convert_dll_x64.py",
        description=(
            "Convert a 32-bit PE32 .dll into a standalone native 64-bit PE32+ "
            "C++20 DLL with 100% export table parity."
        ),
    )
    parser.add_argument(
        "--input-dll",
        required=True,
        help="Path to the input 32-bit PE32 .dll.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Output directory for the generated x64 C++20 DLL project and built binary.",
    )
    parser.add_argument(
        "--impl-cpp",
        default=None,
        help="Optional widened 64-bit C++ implementation file supplying exported functions.",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Generate the x64 DLL C++/.def/CMake project without invoking MSVC.",
    )
    parser.add_argument(
        "--keep-thread-library-calls",
        action="store_true",
        help="Do not call DisableThreadLibraryCalls(hinstDLL) in DLL_PROCESS_ATTACH.",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path for the win2win.dll-x64-convert.v1 JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    try:
        report = convert_dll_to_x64(
            input_dll=args.input_dll,
            out_dir=args.out_dir,
            impl_cpp=args.impl_cpp,
            build=not args.no_build,
            disable_thread_library_calls=not args.keep_thread_library_calls,
            report_out=args.report_out,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    ver = report.get("verification")
    summary = {
        "schema_version": report["schema_version"],
        "ok": report["ok"],
        "x86_exports": report["input_dll"]["export_count"],
        "out_dll": report["build"]["out_dll"] if report.get("build") else None,
        "parity_pct": ver["parity_pct"] if ver else None,
        "report_path": report["report_path"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
