#!/usr/bin/env python3
"""Phase 2 Standalone Native x64 Multi-Module Direct-Link Builder for Win2Win.

Takes recovered x86 C++ modules, direct-links cross-module calls (via
`direct_call_linker.py`), widens every `.hpp`/`.cpp` via `widen_x64.py` into a
self-contained inspectable native x64 C++20 source tree (`<out-dir>/widened_src/`
+ `CMakeLists.txt`), generates a real native Win64 runtime/IAT bridge
(`win2win_win64_runtime.hpp` with Win64 CriticalSection, TLS, >4 GB
`VirtualAlloc(..., MEM_TOP_DOWN)` heap arena, QPC, and telemetry), compiles and
links with MSVC x64 (`/W4 /WX /O2 /EHsc /std:c++20 /MP /bigobj /MACHINE:X64
/HIGHENTROPYVA /DYNAMICBASE /Brepro`), verifies PE32+ headers (`Machine=0x8664`,
`Magic=0x20B`, `HIGHENTROPYVA`), runs `--launches` fresh native Win64 launches
verifying 100% determinism, `sizeof(void*) == 8`, and >4 GB pointer execution,
and emits a `win2win.standalone-x64-build.v1` JSON receipt.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import inspect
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

SRC_RECON_DIR = Path(__file__).resolve().parent
REPO_ROOT = SRC_RECON_DIR.parents[1]
RUNTIME_INCLUDE_DIR = REPO_ROOT / "src" / "runtime"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import direct_call_linker as dcl  # noqa: E402
import pe_image_bridge  # noqa: E402
import widen_x64  # noqa: E402

SCHEMA_VERSION = "win2win.standalone-x64-build.v1"
PE_MACHINE_AMD64 = 0x8664
PE32_PLUS_OPT_MAGIC = 0x020B
IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

DEFAULT_HOST_ADDRESS_TYPEDEFS: tuple[str, ...] = (
    "HostAddr",
    "HostAddress",
    "HostPtr",
    "NativeAddr",
    "NativePtr",
)

_DIRECT_CALL_RE = re.compile(r"\bwin2win::linked::w2w_direct_([0-9A-Fa-f]{8})\s*\(")
_TELEMETRY_LINE_RE = re.compile(
    r"WIN2WIN_STANDALONE_X64_OK\s+"
    r"ptr_size=(?P<ptr_size>\d+)\s+"
    r"above_4gb=(?P<above_4gb>[01])\s+"
    r"modules=(?P<modules>\d+)\s+"
    r"functions=(?P<functions>\d+)\s+"
    r"probes=(?P<probes>\d+)\s+"
    r"direct_calls_executed=(?P<direct_calls>\d+)\s+"
    r"(?:iat_bridged_calls_executed=(?P<iat_bridged>\d+)\s+)?"
    r"external_stub_calls_executed=(?P<external_stubs>\d+)\s+"
    r"win64_api_calls=(?P<win64_api_calls>\d+)\s+"
    r"state_checksum=0x(?P<state_checksum>[0-9A-Fa-f]+)"
    r"(?:\s+pe_image_bridge_loaded=(?P<pe_bridge_loaded>true|false)\s+"
    r"pe_image_sections_mapped=(?P<pe_sections_mapped>\d+))?"
    r"(?:\s+boot_bridge=(?P<boot_bridge>[01]))?"
)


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
            if vcvars.exists():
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
                cand = year_dir / edition / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if cand.is_file():
                    return cand
    return None


def find_lld_link() -> Path | None:
    """Locate LLVM `lld-link.exe` on PATH or in standard LLVM installation directories."""
    for name in ("lld-link", "lld-link.exe"):
        found = shutil.which(name)
        if found:
            return Path(found)
    for env_var, default_root in (
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ):
        cand = Path(os.environ.get(env_var, default_root)) / "LLVM" / "bin" / "lld-link.exe"
        if cand.is_file():
            return cand
    return None


def verify_pe32_plus_x64(exe_path: Path) -> dict[str, object]:
    """Parse and validate that `exe_path` is a valid Win64 AMD64 PE32+ executable with HIGHENTROPYVA."""
    data = exe_path.read_bytes()
    file_size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{exe_path} is not a valid MZ executable")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 72 > file_size:
        raise ValueError(f"{exe_path} has truncated PE headers (e_lfanew=0x{e_lfanew:X})")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{exe_path} missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, time_date_stamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_size < 72 or opt_off + opt_size > file_size:
        raise ValueError(f"{exe_path} has invalid optional header size {opt_size}")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    size_of_code = struct.unpack_from("<I", data, opt_off + 4)[0]
    entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0] if opt_size >= 32 else 0
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0] if opt_size >= 60 else 0
    dll_characteristics = struct.unpack_from("<H", data, opt_off + 70)[0] if opt_size >= 72 else 0

    is_amd64 = machine == PE_MACHINE_AMD64
    is_pe32_plus = magic == PE32_PLUS_OPT_MAGIC
    if not (is_amd64 and is_pe32_plus):
        raise ValueError(
            f"{exe_path} is not AMD64 PE32+: Machine=0x{machine:04x}, Magic=0x{magic:04x}"
        )

    high_entropy_va = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA)
    dynamic_base = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
    guard_cf = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF)
    if not high_entropy_va:
        raise ValueError(
            f"{exe_path} missing IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA (DllCharacteristics=0x{dll_characteristics:04x})"
        )

    return {
        "valid_pe32_plus_x64": True,
        "machine": f"0x{machine:04x}",
        "magic": f"0x{magic:03x}",
        "machine_int": machine,
        "magic_int": magic,
        "dll_characteristics": f"0x{dll_characteristics:04x}",
        "dll_characteristics_int": dll_characteristics,
        "high_entropy_va": high_entropy_va,
        "dynamic_base": dynamic_base,
        "guard_cf": guard_cf,
        "num_sections": num_sections,
        "characteristics": f"0x{characteristics:04x}",
        "time_date_stamp": f"0x{time_date_stamp:08x}",
        "size_of_code_bytes": size_of_code,
        "size_of_image_bytes": size_of_image,
        "image_base": f"0x{image_base:016x}",
        "entry_point_rva": f"0x{entry_point_rva:08x}",
        "file_size_bytes": file_size,
        "sha256": sha256,
    }


def _find_pointer_bearing_structs(hpp_text: str) -> set[str]:
    """Identify structs in a header that contain pointer fields (directly or transitively)."""
    struct_re = re.compile(
        r"\bstruct\s+(?:alignas\s*\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\{"
    )
    bodies: dict[str, str] = {}
    n = len(hpp_text)
    for m in struct_re.finditer(hpp_text):
        sname = m.group(1)
        brace_pos = m.end() - 1
        depth = 0
        end_brace = -1
        for i in range(brace_pos, n):
            ch = hpp_text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_brace = i
                    break
        if end_brace != -1:
            bodies[sname] = hpp_text[brace_pos + 1 : end_brace]

    ptr_structs: set[str] = set()
    for sname, body in bodies.items():
        # Strip comments inside body before checking for pointer '*'
        clean = re.sub(r"//[^\n]*", "", body)
        clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.DOTALL)
        if "*" in clean:
            ptr_structs.add(sname)

    # Fixed-point propagation for structs embedding pointer-bearing structs
    changed = True
    while changed:
        changed = False
        for sname, body in bodies.items():
            if sname in ptr_structs:
                continue
            for ps in list(ptr_structs):
                if re.search(rf"\b{re.escape(ps)}\b", body):
                    ptr_structs.add(sname)
                    changed = True
                    break
    return ptr_structs


def _guard_x86_pointer_static_asserts(hpp_text: str) -> tuple[str, int]:
    """Guard unguarded x86-only `static_assert` statements on pointer-bearing structs."""
    ptr_structs = _find_pointer_bearing_structs(hpp_text)
    if not ptr_structs:
        return hpp_text, 0

    names_alt = "|".join(re.escape(n) for n in sorted(ptr_structs))
    pat = re.compile(
        rf"^[ \t]*(static_assert\s*\([^;\n]*\b(?:{names_alt})\b[^;\n]*\)\s*;)[ \t]*$"
    )
    lines = hpp_text.splitlines(keepends=True)
    out: list[str] = []
    guarded_count = 0
    in_x86_guard = 0

    for line in lines:
        stripped = line.strip()
        if re.match(r"^#\s*if\b.*(?:_M_IX86|__i386__)", stripped):
            in_x86_guard += 1
            out.append(line)
            continue
        if in_x86_guard > 0 and re.match(r"^#\s*endif\b", stripped):
            in_x86_guard -= 1
            out.append(line)
            continue
        if in_x86_guard == 0:
            m = pat.match(line.rstrip("\r\n"))
            if m:
                stmt = m.group(1)
                out.append(f"#if defined(_M_IX86) || defined(__i386__)\n{stmt}\n#endif\n")
                guarded_count += 1
                continue
        out.append(line)

    return "".join(out), guarded_count


def _lower_x86_inline_asm_for_x64(cpp_text: str) -> tuple[str, int]:
    """Lower x86-only MSVC __asm x87 trig fallbacks in widened x64 sources to `<cmath>`."""
    count = 0
    sin_pat = re.compile(
        r"(inline\s+float\s+x87_sinf\s*\(\s*float\s+angle\s*\)\s*\{.*?#else\s*\r?\n)"
        r"([ \t]*\(void\)angle;[ \t]*\r?\n)"
        r"(#endif)",
        re.DOTALL,
    )
    cos_pat = re.compile(
        r"(inline\s+float\s+x87_cosf\s*\(\s*float\s+angle\s*\)\s*\{.*?#else\s*\r?\n)"
        r"([ \t]*\(void\)angle;[ \t]*\r?\n)"
        r"(#endif)",
        re.DOTALL,
    )
    updated = cpp_text
    if sin_pat.search(updated):
        updated = sin_pat.sub(r"\1    result = std::sinf(angle);\n\3", updated, count=1)
        count += 1
    if cos_pat.search(updated):
        updated = cos_pat.sub(r"\1    result = std::cosf(angle);\n\3", updated, count=1)
        count += 1
    if count > 0 and not re.search(r"#\s*include\s*<cmath>", updated):
        updated = "#include <cmath>\n" + updated
    return updated, count


def _patch_linked_decls_for_x64_arena(decls_text: str) -> str:
    """Upgrade `safe_ptr_cast` in `win2win_linked_decls.hpp` to translate guest VAs to the >4 GB x64 arena."""
    old_block = (
        "template <typename PtrT>\n"
        "inline PtrT safe_ptr_cast(std::uint32_t va) noexcept {\n"
        "    if (va >= 0x00010000u && va < 0x7FFF0000u) {\n"
        "        return reinterpret_cast<PtrT>(static_cast<std::uintptr_t>(va));\n"
        "    }\n"
        "    return reinterpret_cast<PtrT>(g_null_ptr_guard);\n"
        "}"
    )
    new_block = (
        "inline std::uint8_t* g_x64_arena_base = nullptr;\n"
        "inline std::size_t g_x64_arena_size = 0u;\n"
        "inline constexpr std::uint32_t kGuestArenaBaseVa = 0x10000000u;\n"
        "\n"
        "template <typename PtrT>\n"
        "inline PtrT safe_ptr_cast(std::uint32_t va) noexcept {\n"
        "    if (g_x64_arena_base != nullptr &&\n"
        "        va >= kGuestArenaBaseVa &&\n"
        "        static_cast<std::size_t>(va - kGuestArenaBaseVa) < g_x64_arena_size) {\n"
        "        return reinterpret_cast<PtrT>(g_x64_arena_base + (va - kGuestArenaBaseVa));\n"
        "    }\n"
        "    return reinterpret_cast<PtrT>(g_null_ptr_guard);\n"
        "}"
    )
    if old_block in decls_text:
        return decls_text.replace(old_block, new_block, 1)
    return decls_text


def _emit_win64_runtime_header(enable_pe_image_bridge: bool = False) -> str:
    """Return C++20 source for `win2win_win64_runtime.hpp`."""
    pe_include = '#include "win2win_pe_image_bridge.hpp"\n' if enable_pe_image_bridge else ""
    pe_bridge_globals = (
        r"""
inline win2win::pe_bridge::PeImageBridge g_pe_bridge{};

inline win2win::pe_bridge::BridgeError load_pe_image_bridge(const char* default_pe_path) {
    char env_path[4096]{};
    const DWORD env_len = ::GetEnvironmentVariableA(
        "WIN2WIN_PE_IMAGE_PATH", env_path, static_cast<DWORD>(sizeof(env_path)));
    const char* target_path =
        (env_len > 0u && env_len < sizeof(env_path)) ? env_path : default_pe_path;
    win2win::pe_bridge::LoadOptions opts{};
    opts.prefer_fixed_image_base = false;
    opts.top_down_allocation = true;
    opts.verify_sha256 = true;
    return g_pe_bridge.load_from_file(target_path, opts);
}

inline bool is_va_in_mapped_pe_section(std::uint32_t va, std::size_t access_size) noexcept {
    if (!g_pe_bridge.is_loaded() || va < win2win::pe_bridge::kImageBase) {
        return false;
    }
    const std::uint64_t rva =
        static_cast<std::uint64_t>(va) - static_cast<std::uint64_t>(win2win::pe_bridge::kImageBase);
    const std::uint64_t rva_end = rva + static_cast<std::uint64_t>(access_size);
    for (std::size_t i = 0u; i < win2win::pe_bridge::kMappedSectionCount; ++i) {
        const auto& sec = win2win::pe_bridge::kMappedSections[i];
        const std::uint64_t s_start = sec.virtual_address;
        const std::uint64_t s_end = s_start + sec.virtual_span;
        if (rva >= s_start && rva_end <= s_end) {
            return true;
        }
    }
    return false;
}
"""
        if enable_pe_image_bridge
        else ""
    )
    pe_read_u8 = (
        """    if (is_va_in_mapped_pe_section(addr, sizeof(std::uint8_t))) {
        std::uint8_t out = 0u;
        if (g_pe_bridge.guest_read_u8(addr, out)) {
            return out;
        }
    }
"""
        if enable_pe_image_bridge
        else ""
    )
    pe_read_u16 = (
        """    if (is_va_in_mapped_pe_section(addr, sizeof(std::uint16_t))) {
        std::uint16_t out = 0u;
        if (g_pe_bridge.guest_read_u16(addr, out)) {
            return out;
        }
    }
"""
        if enable_pe_image_bridge
        else ""
    )
    pe_read_u32 = (
        """    if (is_va_in_mapped_pe_section(addr, sizeof(std::uint32_t))) {
        std::uint32_t out = 0u;
        if (g_pe_bridge.guest_read_u32(addr, out)) {
            return out;
        }
    }
"""
        if enable_pe_image_bridge
        else ""
    )
    pe_write_u8 = (
        """    if (is_va_in_mapped_pe_section(addr, sizeof(std::uint8_t))) {
        (void)g_pe_bridge.guest_write_u8(addr, value);
        return;
    }
"""
        if enable_pe_image_bridge
        else ""
    )
    pe_write_u16 = (
        """    if (is_va_in_mapped_pe_section(addr, sizeof(std::uint16_t))) {
        (void)g_pe_bridge.guest_write_u16(addr, value);
        return;
    }
"""
        if enable_pe_image_bridge
        else ""
    )
    pe_write_u32 = (
        """    if (is_va_in_mapped_pe_section(addr, sizeof(std::uint32_t))) {
        (void)g_pe_bridge.guest_write_u32(addr, value);
        return;
    }
"""
        if enable_pe_image_bridge
        else ""
    )
    return (
        r"""#pragma once

// Auto-generated by tools/source-reconstruction/build_standalone_x64.py
// Real native Win64 AMD64 runtime: CriticalSection pool, TLS, >4 GB MEM_TOP_DOWN
// heap arena, QPC, CRT/Win64 IAT bridges, and telemetry.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "win2win_linked_decls.hpp"
"""
        + pe_include
        + r"""
static_assert(sizeof(void*) == 8, "Win2Win standalone x64 runtime requires 64-bit pointers");
static_assert(sizeof(std::uintptr_t) == 8, "Win2Win standalone x64 runtime requires 64-bit uintptr_t");

namespace win2win::runtime {

struct RuntimeTelemetry {
    std::atomic<std::uint64_t> external_stub_calls{0u};
    std::atomic<std::uint64_t> iat_bridged_calls{0u};
    std::atomic<std::uint64_t> win64_api_calls{0u};
    std::atomic<std::uint64_t> atexit_registered{0u};
    std::atomic<std::uint64_t> high_arena_allocs{0u};
    std::atomic<std::uint64_t> last_stub_va{0u};
};

inline RuntimeTelemetry g_telemetry{};
"""
        + pe_bridge_globals
        + r"""
inline constexpr std::size_t kMaxAtexitCallbacks = 128u;
inline void (*g_atexit_callbacks[kMaxAtexitCallbacks])() = {};
inline std::size_t g_atexit_count = 0u;

// Side-table of real Win64 CRITICAL_SECTION objects (40 bytes on AMD64) keyed by
// recovered guest CriticalSection32* pointers (24 bytes), preventing any overflow.
struct CsPoolEntry {
    void* key = nullptr;
    CRITICAL_SECTION cs{};
    bool active = false;
};

inline constexpr std::size_t kMaxCsPoolEntries = 64u;
inline CsPoolEntry g_cs_pool[kMaxCsPoolEntries]{};

inline CsPoolEntry* find_or_alloc_cs_entry(void* key, bool create) noexcept {
    if (key == nullptr) {
        return nullptr;
    }
    for (std::size_t i = 0u; i < kMaxCsPoolEntries; ++i) {
        if (g_cs_pool[i].active && g_cs_pool[i].key == key) {
            return &g_cs_pool[i];
        }
    }
    if (!create) {
        return nullptr;
    }
    for (std::size_t i = 0u; i < kMaxCsPoolEntries; ++i) {
        if (!g_cs_pool[i].active) {
            g_cs_pool[i].key = key;
            g_cs_pool[i].active = true;
            return &g_cs_pool[i];
        }
    }
    return nullptr;
}

// Native Win64 >4 GB heap arena allocated via VirtualAlloc(..., MEM_TOP_DOWN).
struct HighAddressArena {
    void* base = nullptr;
    std::size_t size = 0u;
    bool above_4gb = false;

    bool allocate(std::size_t bytes = 65536u) noexcept {
        g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
        base = ::VirtualAlloc(
            nullptr,
            bytes,
            MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,
            PAGE_READWRITE);
        if (base == nullptr) {
            return false;
        }
        size = bytes;
        const auto addr = reinterpret_cast<std::uintptr_t>(base);
        above_4gb = (addr > 0x0000000100000000ULL);
        g_telemetry.high_arena_allocs.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    void release() noexcept {
        if (base != nullptr) {
            g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
            ::VirtualFree(base, 0u, MEM_RELEASE);
            base = nullptr;
            size = 0u;
            above_4gb = false;
        }
    }
};

inline std::uint64_t fnv1a_mix(std::uint64_t h, std::uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ull;
    return h;
}

inline std::uint32_t fallback_invoke_callee_7(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)this_va;
    (void)arg_count;
    (void)arg1;
    (void)arg2;
    (void)arg3;
    g_telemetry.external_stub_calls.fetch_add(1u, std::memory_order_relaxed);
    g_telemetry.last_stub_va.store(callee_va, std::memory_order_relaxed);
    return (callee_va ^ (arg0 * 0x9E3779B1u)) & 0x00FFFFFFu;
}

inline std::uint32_t fallback_invoke_callee_11(
    std::uint32_t callee_va,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3,
    std::uint32_t arg4,
    std::uint32_t arg5,
    std::uint32_t arg6,
    std::uint32_t arg7) {
    (void)arg4;
    (void)arg5;
    (void)arg6;
    (void)arg7;
    return fallback_invoke_callee_7(callee_va, this_va, arg_count, arg0, arg1, arg2, arg3);
}

inline std::uint32_t fallback_invoke_vcall_12(
    std::uint32_t vtable_va,
    std::uint32_t slot_offset,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3,
    std::uint32_t arg4,
    std::uint32_t arg5,
    std::uint32_t arg6,
    std::uint32_t arg7) {
    (void)slot_offset;
    return fallback_invoke_callee_11(
        vtable_va, this_va, arg_count, arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7);
}

inline std::uint32_t fallback_call_fn_6(
    std::uint32_t callee_va,
    std::uint32_t ecx_va,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    return fallback_invoke_callee_7(callee_va, ecx_va, 4u, arg0, arg1, arg2, arg3);
}

inline std::uint32_t fallback_read_vptr(std::uint32_t obj_va) {
    (void)obj_va;
    return 0u;
}

inline std::uint32_t rt_tls_alloc() {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<std::uint32_t>(::TlsAlloc());
}

inline int rt_tls_free(std::uint32_t idx) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<int>(::TlsFree(static_cast<DWORD>(idx)));
}

inline void rt_init_cs_void(void* cs) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (auto* entry = find_or_alloc_cs_entry(cs, true)) {
        ::InitializeCriticalSection(&entry->cs);
    }
}

inline int rt_init_cs_spin_void(void* cs, std::uint32_t spin_count) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    auto* entry = find_or_alloc_cs_entry(cs, true);
    if (entry == nullptr) {
        return 0;
    }
    return static_cast<int>(
        ::InitializeCriticalSectionAndSpinCount(&entry->cs, static_cast<DWORD>(spin_count)));
}

inline void rt_delete_cs_void(void* cs) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (auto* entry = find_or_alloc_cs_entry(cs, false)) {
        ::DeleteCriticalSection(&entry->cs);
        entry->key = nullptr;
        entry->active = false;
    }
}

inline void rt_enter_cs_void(void* cs) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (auto* entry = find_or_alloc_cs_entry(cs, false)) {
        ::EnterCriticalSection(&entry->cs);
    }
}

inline void rt_leave_cs_void(void* cs) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (auto* entry = find_or_alloc_cs_entry(cs, false)) {
        ::LeaveCriticalSection(&entry->cs);
    }
}

inline int rt_register_atexit(void (*fn)()) {
    g_telemetry.atexit_registered.fetch_add(1u, std::memory_order_relaxed);
    if (fn != nullptr && g_atexit_count < kMaxAtexitCallbacks) {
        g_atexit_callbacks[g_atexit_count++] = fn;
    }
    return 0;
}

inline void flush_atexit_callbacks() {
    while (g_atexit_count > 0u) {
        void (*fn)() = g_atexit_callbacks[--g_atexit_count];
        if (fn != nullptr) {
            fn();
        }
    }
}

inline void rt_free_memory(void* ptr) {
    std::free(ptr);
}

inline std::uint32_t rt_get_current_process_id() {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<std::uint32_t>(::GetCurrentProcessId());
}

inline int rt_close_handle(std::uint32_t handle_val) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (handle_val == 0u) {
        return 0;
    }
    return 1;
}

inline int rt_get_exit_code_thread(std::uint32_t handle_val, std::uint32_t* out_code) {
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);
    (void)handle_val;
    if (out_code != nullptr) {
        *out_code = 0u;
    }
    return 1;
}

// Bounds-checked flat scratch memory for read_u8/u16/u32 / write_u8/u16/u32 ops.
struct FlatMemoryBridge {
    static constexpr std::size_t kCapacity = 65536u;
    std::uint8_t bytes[kCapacity]{};
};

inline FlatMemoryBridge g_flat_mem{};

inline std::uint8_t rt_read_u8(void* ctx, std::uint32_t addr) {
"""
        + pe_read_u8
        + r"""    const auto* mem = (ctx != nullptr) ? static_cast<const FlatMemoryBridge*>(ctx) : &g_flat_mem;
    return mem->bytes[addr % FlatMemoryBridge::kCapacity];
}

inline std::uint16_t rt_read_u16(void* ctx, std::uint32_t addr) {
"""
        + pe_read_u16
        + r"""    const auto* mem = (ctx != nullptr) ? static_cast<const FlatMemoryBridge*>(ctx) : &g_flat_mem;
    const std::size_t off = addr % (FlatMemoryBridge::kCapacity - 1u);
    std::uint16_t v = 0u;
    std::memcpy(&v, &mem->bytes[off], sizeof(v));
    return v;
}

inline std::uint32_t rt_read_u32(void* ctx, std::uint32_t addr) {
"""
        + pe_read_u32
        + r"""    const auto* mem = (ctx != nullptr) ? static_cast<const FlatMemoryBridge*>(ctx) : &g_flat_mem;
    const std::size_t off = addr % (FlatMemoryBridge::kCapacity - 3u);
    std::uint32_t v = 0u;
    std::memcpy(&v, &mem->bytes[off], sizeof(v));
    return v;
}

inline void rt_write_u8(void* ctx, std::uint32_t addr, std::uint8_t value) {
"""
        + pe_write_u8
        + r"""    auto* mem = (ctx != nullptr) ? static_cast<FlatMemoryBridge*>(ctx) : &g_flat_mem;
    mem->bytes[addr % FlatMemoryBridge::kCapacity] = value;
}

inline void rt_write_u16(void* ctx, std::uint32_t addr, std::uint16_t value) {
"""
        + pe_write_u16
        + r"""    auto* mem = (ctx != nullptr) ? static_cast<FlatMemoryBridge*>(ctx) : &g_flat_mem;
    const std::size_t off = addr % (FlatMemoryBridge::kCapacity - 1u);
    std::memcpy(&mem->bytes[off], &value, sizeof(value));
}

inline void rt_write_u32(void* ctx, std::uint32_t addr, std::uint32_t value) {
"""
        + pe_write_u32
        + r"""    auto* mem = (ctx != nullptr) ? static_cast<FlatMemoryBridge*>(ctx) : &g_flat_mem;
    const std::size_t off = addr % (FlatMemoryBridge::kCapacity - 3u);
    std::memcpy(&mem->bytes[off], &value, sizeof(value));
}

inline std::uint8_t rt_read_u8_flat(std::uint32_t addr) {
    return rt_read_u8(&g_flat_mem, addr);
}

inline std::uint16_t rt_read_u16_flat(std::uint32_t addr) {
    return rt_read_u16(&g_flat_mem, addr);
}

inline std::uint32_t rt_read_u32_flat(std::uint32_t addr) {
    return rt_read_u32(&g_flat_mem, addr);
}

inline void rt_write_u8_flat(std::uint32_t addr, std::uint8_t value) {
    rt_write_u8(&g_flat_mem, addr, value);
}

inline void rt_write_u16_flat(std::uint32_t addr, std::uint16_t value) {
    rt_write_u16(&g_flat_mem, addr, value);
}

inline void rt_write_u32_flat(std::uint32_t addr, std::uint32_t value) {
    rt_write_u32(&g_flat_mem, addr, value);
}

inline std::uint32_t rt_stack_base_va() {
    return win2win::linked::kGuestArenaBaseVa + 0x8000u;
}

struct UnifiedStandaloneOps {
    std::uint32_t (*invoke_callee)(
        std::uint32_t, std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = &fallback_invoke_callee_7;
    std::uint32_t (*invoke_vcall)(
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = &fallback_invoke_vcall_12;
    std::uint32_t (*call_fn)(
        std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = &fallback_call_fn_6;
    std::uint32_t (*read_vptr)(std::uint32_t) = &fallback_read_vptr;
    void* context = &g_flat_mem;
    std::uint8_t (*read_u8)(void*, std::uint32_t) = &rt_read_u8;
    std::uint16_t (*read_u16)(void*, std::uint32_t) = &rt_read_u16;
    std::uint32_t (*read_u32)(void*, std::uint32_t) = &rt_read_u32;
    void (*write_u8)(void*, std::uint32_t, std::uint8_t) = &rt_write_u8;
    void (*write_u16)(void*, std::uint32_t, std::uint16_t) = &rt_write_u16;
    void (*write_u32)(void*, std::uint32_t, std::uint32_t) = &rt_write_u32;
};

// Crash-safe real Win64 / CRT IAT auto-bridge dispatch operating over the >4 GB arena.
inline void* translate_guest_ptr(std::uint32_t guest_va, std::size_t access_len) noexcept {
    if (win2win::linked::g_x64_arena_base == nullptr ||
        guest_va < win2win::linked::kGuestArenaBaseVa) {
        return nullptr;
    }
    const std::size_t off = static_cast<std::size_t>(guest_va - win2win::linked::kGuestArenaBaseVa);
    if (off > win2win::linked::g_x64_arena_size ||
        access_len > (win2win::linked::g_x64_arena_size - off)) {
        return nullptr;
    }
    return win2win::linked::g_x64_arena_base + off;
}

inline std::uint32_t rt_iat_dispatch(
    std::uint32_t iat_va,
    const char* symbol_name,
    std::uint32_t bridge_id,
    std::uint32_t this_va,
    std::uint32_t arg_count,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    (void)symbol_name;
    (void)this_va;
    (void)arg_count;
    (void)arg3;
    g_telemetry.iat_bridged_calls.fetch_add(1u, std::memory_order_relaxed);
    g_telemetry.win64_api_calls.fetch_add(1u, std::memory_order_relaxed);

    using Kind = win2win::linked::IatBridgeKind;
    switch (static_cast<Kind>(bridge_id)) {
        case Kind::kMemmove: {
            void* dst = translate_guest_ptr(arg0, arg2);
            void* src = translate_guest_ptr(arg1, arg2);
            if (dst != nullptr && src != nullptr && arg2 <= 4096u) {
                std::memmove(dst, src, static_cast<std::size_t>(arg2));
            }
            return arg0;
        }
        case Kind::kMemcpy: {
            void* dst = translate_guest_ptr(arg0, arg2);
            void* src = translate_guest_ptr(arg1, arg2);
            if (dst != nullptr && src != nullptr && arg2 <= 4096u) {
                std::memcpy(dst, src, static_cast<std::size_t>(arg2));
            }
            return arg0;
        }
        case Kind::kMemset: {
            void* dst = translate_guest_ptr(arg0, arg2);
            if (dst != nullptr && arg2 <= 4096u) {
                std::memset(dst, static_cast<int>(arg1 & 0xFFu), static_cast<std::size_t>(arg2));
            }
            return arg0;
        }
        case Kind::kMemcmp: {
            void* a = translate_guest_ptr(arg0, arg2);
            void* b = translate_guest_ptr(arg1, arg2);
            if (a != nullptr && b != nullptr && arg2 <= 4096u) {
                return static_cast<std::uint32_t>(std::memcmp(a, b, static_cast<std::size_t>(arg2)));
            }
            return 0u;
        }
        case Kind::kTlsAlloc:
            return static_cast<std::uint32_t>(::TlsAlloc());
        case Kind::kTlsFree:
            return (arg0 < 1088u) ? static_cast<std::uint32_t>(::TlsFree(static_cast<DWORD>(arg0))) : 0u;
        case Kind::kTlsGetValue:
            return (arg0 < 1088u)
                ? static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(::TlsGetValue(static_cast<DWORD>(arg0))))
                : 0u;
        case Kind::kTlsSetValue:
            return (arg0 < 1088u)
                ? static_cast<std::uint32_t>(::TlsSetValue(
                    static_cast<DWORD>(arg0),
                    reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(arg1))))
                : 0u;
        case Kind::kQueryPerformanceCounter: {
            if (void* p = translate_guest_ptr(arg0, sizeof(LARGE_INTEGER))) {
                return static_cast<std::uint32_t>(::QueryPerformanceCounter(static_cast<LARGE_INTEGER*>(p)));
            }
            return 1u;
        }
        case Kind::kQueryPerformanceFrequency: {
            if (void* p = translate_guest_ptr(arg0, sizeof(LARGE_INTEGER))) {
                return static_cast<std::uint32_t>(::QueryPerformanceFrequency(static_cast<LARGE_INTEGER*>(p)));
            }
            return 1u;
        }
        case Kind::kGetTickCount:
            return static_cast<std::uint32_t>(::GetTickCount());
        case Kind::kGetCurrentThreadId:
            return static_cast<std::uint32_t>(::GetCurrentThreadId());
        case Kind::kGetCurrentProcessId:
            return static_cast<std::uint32_t>(::GetCurrentProcessId());
        case Kind::kGetLastError:
            return static_cast<std::uint32_t>(::GetLastError());
        case Kind::kSetLastError:
            ::SetLastError(static_cast<DWORD>(arg0));
            return 0u;
        case Kind::kSleep:
            return 0u;
        case Kind::kCloseHandle:
            return 1u;
        case Kind::kGeneric:
        default:
            return (iat_va ^ (arg0 * 0x9E3779B1u)) & 0x00FFFFFFu;
    }
}

inline void install_global_linked_fallbacks() {
    auto& hooks = win2win::linked::g_fallback_hooks;
    hooks.invoke_callee_7 = &fallback_invoke_callee_7;
    hooks.invoke_callee_11 = &fallback_invoke_callee_11;
    hooks.invoke_vcall_12 = &fallback_invoke_vcall_12;
    hooks.call_fn_6 = &fallback_call_fn_6;
    hooks.read_vptr = &fallback_read_vptr;
    hooks.iat_dispatch = &rt_iat_dispatch;
    hooks.tls_alloc = &rt_tls_alloc;
    hooks.tls_free = &rt_tls_free;
    hooks.init_cs = &rt_init_cs_void;
    hooks.init_cs_spin = &rt_init_cs_spin_void;
    hooks.delete_cs = &rt_delete_cs_void;
    hooks.register_atexit = &rt_register_atexit;
    hooks.free_memory = &rt_free_memory;
    hooks.context = &g_flat_mem;
    hooks.read_u8 = &rt_read_u8;
    hooks.read_u16 = &rt_read_u16;
    hooks.read_u32 = &rt_read_u32;
    hooks.write_u8 = &rt_write_u8;
    hooks.write_u16 = &rt_write_u16;
    hooks.write_u32 = &rt_write_u32;
    hooks.read_u8_1 = &rt_read_u8_flat;
    hooks.read_u16_1 = &rt_read_u16_flat;
    hooks.read_u32_1 = &rt_read_u32_flat;
    hooks.write_u8_2 = &rt_write_u8_flat;
    hooks.write_u16_2 = &rt_write_u16_flat;
    hooks.write_u32_2 = &rt_write_u32_flat;
    hooks.stack_base_va = &rt_stack_base_va;
}

inline bool verify_win64_core_primitives(HighAddressArena& arena) {
    // 1. Verify native 64-bit pointer width and >4 GB MEM_TOP_DOWN heap arena
    if (sizeof(void*) != 8u || sizeof(std::uintptr_t) != 8u) {
        return false;
    }
    if (arena.base == nullptr || !arena.above_4gb) {
        return false;
    }
    auto* arena_u64 = static_cast<std::uint64_t*>(arena.base);
    arena_u64[0] = 0x5732573634424954ULL;
    arena_u64[1] = 0xCAFEBABE00000064ULL;
    if (arena_u64[0] != 0x5732573634424954ULL || arena_u64[1] != 0xCAFEBABE00000064ULL) {
        return false;
    }
    std::memset(arena.base, 0, 64u);

    // 2. Real Win64 CRITICAL_SECTION (40-byte native struct) round-trip
    CRITICAL_SECTION native_cs{};
    g_telemetry.win64_api_calls.fetch_add(4u, std::memory_order_relaxed);
    ::InitializeCriticalSection(&native_cs);
    ::EnterCriticalSection(&native_cs);
    ::LeaveCriticalSection(&native_cs);
    ::DeleteCriticalSection(&native_cs);

    // 3. Real Win64 TLS round-trip storing a full >4 GB 64-bit pointer!
    const std::uint32_t tls_idx = rt_tls_alloc();
    if (tls_idx == static_cast<std::uint32_t>(TLS_OUT_OF_INDEXES)) {
        return false;
    }
    g_telemetry.win64_api_calls.fetch_add(2u, std::memory_order_relaxed);
    ::TlsSetValue(static_cast<DWORD>(tls_idx), arena.base);
    void* got_ptr = ::TlsGetValue(static_cast<DWORD>(tls_idx));
    const int freed = rt_tls_free(tls_idx);
    if (got_ptr != arena.base || freed == 0) {
        return false;
    }

    // 4. Real Win64 ProcessHeap alloc / write / free
    g_telemetry.win64_api_calls.fetch_add(3u, std::memory_order_relaxed);
    HANDLE heap_h = ::GetProcessHeap();
    void* mem = ::HeapAlloc(heap_h, HEAP_ZERO_MEMORY, 256u);
    if (mem == nullptr) {
        return false;
    }
    static_cast<std::uint64_t*>(mem)[0] = 0x5732573634ULL;
    if (!::HeapFree(heap_h, 0u, mem)) {
        return false;
    }

    // 5. Real Win64 QueryPerformanceFrequency / QueryPerformanceCounter + PID sanity
    LARGE_INTEGER freq{};
    LARGE_INTEGER t0{};
    LARGE_INTEGER t1{};
    g_telemetry.win64_api_calls.fetch_add(3u, std::memory_order_relaxed);
    if (!::QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) {
        return false;
    }
    if (!::QueryPerformanceCounter(&t0) || !::QueryPerformanceCounter(&t1) || t1.QuadPart < t0.QuadPart) {
        return false;
    }
    if (rt_get_current_process_id() == 0u) {
        return false;
    }
    return true;
}

}  // namespace win2win::runtime
"""
    )


def _has_unsafe_non_self_pointer_params(sym: dcl.RecoveredSymbol) -> bool:
    """Return True if `sym` takes any pointer parameter other than `self` or `ops`."""
    for idx, (ptype, pname) in enumerate(sym.params):
        clean_no_ptr = ptype.replace("const", "").replace("*", "").strip()
        if pname == "ops" or (clean_no_ptr.endswith("Ops") and "*" in ptype):
            continue
        if idx == 0 and pname in ("self", "this_va", "self_va"):
            continue
        if "*" in ptype:
            return True
    return False


def _select_auto_probe_vas(
    src_dir: Path,
    sym_index: dict[int, dcl.RecoveredSymbol],
    adaptable_symbols: dict[int, dcl.RecoveredSymbol],
    rewritten_cpps: Sequence[str],
    max_probes: int,
) -> list[int]:
    """Select memory-safe adaptable functions that trigger direct C++ calls."""
    by_name: dict[str, dcl.RecoveredSymbol] = {s.name: s for s in adaptable_symbols.values()}
    candidates: list[int] = []
    seen: set[int] = set()

    func_hdr_re = re.compile(
        r"^[A-Za-z0-9_:*&\s]+?\s+(?:__cdecl|__stdcall|__fastcall|__thiscall)?\s*"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{",
        re.MULTILINE,
    )

    for cpp_name in rewritten_cpps:
        cpp_path = src_dir / cpp_name
        text = cpp_path.read_text(encoding="utf-8", errors="ignore")
        if "win2win::linked::w2w_direct_" not in text:
            continue
        matches = list(func_hdr_re.finditer(text))
        for idx, m in enumerate(matches):
            fname = m.group(1)
            sym = by_name.get(fname)
            if sym is None or sym.va in seen:
                continue
            if _has_unsafe_non_self_pointer_params(sym):
                continue
            body_start = m.end()
            body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            body = text[body_start:body_end]

            direct_vas = [int(x, 16) for x in _DIRECT_CALL_RE.findall(body)]
            if not direct_vas:
                continue

            safe = True
            for dcall in re.finditer(r"win2win::linked::w2w_direct_([0-9A-Fa-f]{8})\s*\(([^;]*)\)", body):
                target_va = int(dcall.group(1), 16)
                target_sym = sym_index.get(target_va)
                if target_sym is None or _has_unsafe_non_self_pointer_params(target_sym):
                    safe = False
                    break
                args_text = dcall.group(2)
                arg_parts = dcl._split_top_level_commas(args_text)
                if len(arg_parts) >= 2:
                    this_arg = arg_parts[1].strip()
                    if this_arg not in ("self_va", "this_va", "ecx_va"):
                        safe = False
                        break
            if not safe:
                continue

            seen.add(sym.va)
            candidates.append(sym.va)
            if len(candidates) >= max_probes:
                return candidates

    if not candidates:
        for va in sorted(adaptable_symbols.keys()):
            sym = adaptable_symbols[va]
            if not _has_unsafe_non_self_pointer_params(sym):
                candidates.append(va)
                if len(candidates) >= min(max_probes, 8):
                    break
    return candidates


def _c_escape_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _emit_standalone_x64_main_cpp(
    module_names: Sequence[str],
    total_functions: int,
    probe_vas: Sequence[int],
    copied_headers: Sequence[str],
    image_bridge_pe_path: Path | None = None,
    boot_bridge: bool = False,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
) -> str:
    """Generate `standalone_x64_main.cpp` exercising Win64 runtime + widened linked C++ modules."""
    header_set = set(copied_headers)
    is_hybrid = widen_mode == "hybrid"
    lines: list[str] = [
        "// Auto-generated by tools/source-reconstruction/build_standalone_x64.py",
        "// Standalone native Win64 AMD64 entry harness with direct cross-module C++ execution.",
        "",
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <cstring>",
        "",
        '#include "win2win_linked_decls.hpp"',
        '#include "win2win_win64_runtime.hpp"',
        *(('#include "win2win_hybrid_bridge.hpp"',) if is_hybrid else ()),
        *(('#include "win2win_boot_bridge.hpp"',) if boot_bridge else ()),
        "",
        "namespace {",
        "",
        "std::uint32_t normalize_x64_value(",
        "    std::uint32_t val,",
        "    std::uintptr_t arena_base,",
        "    std::size_t arena_size) noexcept {",
        "    const std::uint32_t low_base = static_cast<std::uint32_t>(arena_base & 0xFFFFFFFFULL);",
        "    const std::uint32_t diff = val - low_base;",
        "    if (diff < static_cast<std::uint32_t>(arena_size)) {",
        "        return win2win::linked::kGuestArenaBaseVa + diff;",
        "    }",
        "    const std::uint32_t guard_low = static_cast<std::uint32_t>(",
        "        reinterpret_cast<std::uintptr_t>(win2win::linked::g_null_ptr_guard) & 0xFFFFFFFFULL);",
        "    const std::uint32_t gdiff = val - guard_low;",
        "    if (gdiff < static_cast<std::uint32_t>(sizeof(win2win::linked::g_null_ptr_guard))) {",
        "        return 0x20000000u + gdiff;",
        "    }",
        "    return val;",
        "}",
        "",
        "using ProbeFn = std::uint32_t (*)(",
        "    const win2win::runtime::UnifiedStandaloneOps*,",
        "    std::uint32_t, std::uint32_t,",
        "    std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,",
        "    std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t);",
        "",
        "std::uint32_t safe_call_probe(",
        "    ProbeFn fn,",
        "    const win2win::runtime::UnifiedStandaloneOps* ops,",
        "    std::uint32_t base_va,",
        "    std::uint32_t arg0,",
        "    std::uint32_t arg1) {",
        "    __try {",
        "        return fn(ops, base_va, 2u, arg0, arg1, 0u, 0u, 0u, 0u, 0u, 0u);",
        "    } __except (EXCEPTION_EXECUTE_HANDLER) {",
        "        return 0x57325764u;",
        "    }",
        "}",
        "",
    ]

    if "thread_handle_table.hpp" in header_set:
        lines.extend(
            [
                "void rt_cs_init_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_init_cs_void(cs);",
                "}",
                "void rt_cs_del_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_delete_cs_void(cs);",
                "}",
                "void rt_cs_enter_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_enter_cs_void(cs);",
                "}",
                "void rt_cs_leave_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_leave_cs_void(cs);",
                "}",
                "void noop_cleanup_tht() {}",
                "",
            ]
        )

    if boot_bridge:
        lines.extend(
            [
                "}  // namespace",
                "",
                'extern "C" std::int32_t win2win_recovered_winmain(',
                "    void* hinstance,",
                "    void* hprev_instance,",
                "    const char* cmd_line,",
                "    std::int32_t cmd_show) {",
                "    (void)hinstance;",
                "    (void)hprev_instance;",
                "    (void)cmd_line;",
                "    (void)cmd_show;",
                "    win2win::boot::BootContext* boot_ctx = win2win::boot::get_boot_context();",
                "    if (boot_ctx == nullptr ||",
                "        boot_ctx->pointer_size != 8u ||",
                "        boot_ctx->arch_bits != 64u ||",
                "        boot_ctx->pe_bridge.initialized == 0u ||",
                "        boot_ctx->crash_diag.veh_installed == 0u) {",
                "        return 4;",
                "    }",
                "    win2win::runtime::HighAddressArena high_arena{};",
                "    if (!high_arena.allocate(65536u)) {",
                '        std::fprintf(stderr, "WIN2WIN_STANDALONE_X64_ERR: MEM_TOP_DOWN VirtualAlloc failed\\n");',
                "        return 2;",
                "    }",
                "    win2win::linked::g_x64_arena_base = static_cast<std::uint8_t*>(high_arena.base);",
                "    win2win::linked::g_x64_arena_size = high_arena.size;",
                *(
                    (
                        "    win2win::hybrid_bridge::configure_arena(",
                        "        static_cast<std::uint8_t*>(high_arena.base), high_arena.size);",
                    )
                    if is_hybrid
                    else ()
                ),
                "",
                "    win2win::runtime::install_global_linked_fallbacks();",
                "    if (!win2win::runtime::verify_win64_core_primitives(high_arena)) {",
                '        std::fprintf(stderr, "WIN2WIN_STANDALONE_X64_ERR: Win64 core primitives or >4 GB arena check failed\\n");',
                "        high_arena.release();",
                "        return 2;",
                "    }",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "}  // namespace",
                "",
                "int main() {",
                "    win2win::runtime::HighAddressArena high_arena{};",
                "    if (!high_arena.allocate(65536u)) {",
                '        std::fprintf(stderr, "WIN2WIN_STANDALONE_X64_ERR: MEM_TOP_DOWN VirtualAlloc failed\\n");',
                "        return 2;",
                "    }",
                "    win2win::linked::g_x64_arena_base = static_cast<std::uint8_t*>(high_arena.base);",
                "    win2win::linked::g_x64_arena_size = high_arena.size;",
                *(
                    (
                        "    win2win::hybrid_bridge::configure_arena(",
                        "        static_cast<std::uint8_t*>(high_arena.base), high_arena.size);",
                    )
                    if is_hybrid
                    else ()
                ),
                "",
                "    win2win::runtime::install_global_linked_fallbacks();",
                "    if (!win2win::runtime::verify_win64_core_primitives(high_arena)) {",
                '        std::fprintf(stderr, "WIN2WIN_STANDALONE_X64_ERR: Win64 core primitives or >4 GB arena check failed\\n");',
                "        high_arena.release();",
                "        return 2;",
                "    }",
                "",
            ]
        )

    if image_bridge_pe_path is not None:
        escaped_pe = _c_escape_str(str(image_bridge_pe_path.resolve()))
        lines.extend(
            [
                f'    static constexpr char kDefaultPeImagePath[] = "{escaped_pe}";',
                "    const auto pe_bridge_err = win2win::runtime::load_pe_image_bridge(kDefaultPeImagePath);",
                "    if (pe_bridge_err != win2win::pe_bridge::BridgeError::Ok) {",
                "        std::fprintf(",
                "            stderr,",
                '            "WIN2WIN_STANDALONE_X64_ERR: PeImageBridge load failed (err=%u)\\n",',
                "            static_cast<unsigned int>(pe_bridge_err));",
                "        win2win::linked::g_x64_arena_base = nullptr;",
                "        win2win::linked::g_x64_arena_size = 0u;",
                "        high_arena.release();",
                "        return 3;",
                "    }",
                "",
            ]
        )

    lines.extend(
        [
            "    std::uint64_t state_checksum = 14695981039346656037ull;",
            "    win2win::runtime::UnifiedStandaloneOps ops{};",
            "",
        ]
    )

    if "thread_handle_table.hpp" in header_set:
        lines.extend(
            [
                "    // Exercise real widened ThreadHandleTable startup & cleanup over Win64 CS pool + TLS.",
                "    {",
                "        win2win::recovered::ThreadHandleTable32 table{};",
                "        win2win::recovered::StartupRuntimeOps tht_ops{};",
                "        tht_ops.initialize_cs = &rt_cs_init_tht;",
                "        tht_ops.delete_cs = &rt_cs_del_tht;",
                "        tht_ops.enter_cs = &rt_cs_enter_tht;",
                "        tht_ops.leave_cs = &rt_cs_leave_tht;",
                "        tht_ops.get_exit_code_thread = &win2win::runtime::rt_get_exit_code_thread;",
                "        tht_ops.close_handle = &win2win::runtime::rt_close_handle;",
                "        tht_ops.tls_alloc = &win2win::runtime::rt_tls_alloc;",
                "        tht_ops.register_atexit = &win2win::runtime::rt_register_atexit;",
                "        win2win::recovered::recovered_init_thread_table(&table, &tht_ops, &noop_cleanup_tht);",
                "        std::uint32_t tls_slot = 0u;",
                "        win2win::recovered::recovered_init_tls_slot(&tls_slot, &tht_ops);",
                "        if (tls_slot != 0xFFFFFFFFu) {",
                "            (void)win2win::runtime::rt_tls_free(tls_slot);",
                "        }",
                "        volatile long atomic_flag = 1;",
                "        const std::uint32_t prev = win2win::recovered::recovered_init_atomic_reset(&atomic_flag);",
                "        state_checksum = win2win::runtime::fnv1a_mix(state_checksum, prev);",
                "        win2win::recovered::recovered_cleanup_thread_table(&table, &tht_ops);",
                "    }",
                "",
            ]
        )

    if "startup_bulk_auto.hpp" in header_set:
        lines.extend(
            [
                "    // Exercise real widened Startup Bulk Auto initializers.",
                "    {",
                "        std::uint8_t flag = 0xFFu;",
                "        win2win::recovered::recovered_init_flag_zero_013700d0(&flag);",
                "        const std::uint32_t src_dword = 0x42464243u;",
                "        std::uint32_t dst_dword = 0u;",
                "        win2win::recovered::recovered_init_pod_copy_dword_01376b40(&src_dword, &dst_dword);",
                "        state_checksum = win2win::runtime::fnv1a_mix(state_checksum, flag);",
                "        state_checksum = win2win::runtime::fnv1a_mix(state_checksum, dst_dword);",
                "    }",
                "",
            ]
        )

    if probe_vas:
        lines.extend(
            [
                "    // Execute direct-linked widened x64 C++ functions backed by the >4 GB MEM_TOP_DOWN arena.",
                "    auto* arena_words = static_cast<std::uint32_t*>(high_arena.base);",
                "    const std::uintptr_t arena_addr = reinterpret_cast<std::uintptr_t>(high_arena.base);",
                "    constexpr std::uint32_t base_va = win2win::linked::kGuestArenaBaseVa;",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "    (void)ops;",
                "",
            ]
        )

    for idx, va in enumerate(probe_vas):
        va_hex = f"{va:08X}"
        lines.extend(
            [
                "    {",
                "        std::memset(high_arena.base, 0, 4096u);",
                f"        arena_words[0] = {100 + idx}u;",
                f"        arena_words[1] = {200 + idx}u;",
                "        const std::uint32_t rv = safe_call_probe(",
                f"            &win2win::linked::w2w_direct_{va_hex}<win2win::runtime::UnifiedStandaloneOps>,",
                f"            &ops, base_va, {4 + (idx % 7)}u, {6 + (idx % 5)}u);",
                "        state_checksum = win2win::runtime::fnv1a_mix(",
                "            state_checksum, normalize_x64_value(rv, arena_addr, high_arena.size));",
                "        state_checksum = win2win::runtime::fnv1a_mix(",
                "            state_checksum, normalize_x64_value(arena_words[0], arena_addr, high_arena.size));",
                "        state_checksum = win2win::runtime::fnv1a_mix(",
                "            state_checksum, normalize_x64_value(arena_words[1], arena_addr, high_arena.size));",
                "    }",
            ]
        )

    lines.extend(
        [
            "",
            "    win2win::runtime::flush_atexit_callbacks();",
            "    const unsigned int above_4gb_flag = high_arena.above_4gb ? 1u : 0u;",
            "    win2win::linked::g_x64_arena_base = nullptr;",
            "    win2win::linked::g_x64_arena_size = 0u;",
            *(
                ("    win2win::hybrid_bridge::configure_arena(nullptr, 0u);",)
                if is_hybrid
                else ()
            ),
            "    high_arena.release();",
            "",
        ]
    )

    if image_bridge_pe_path is not None:
        lines.extend(
            [
                "    const bool pe_bridge_loaded = win2win::runtime::g_pe_bridge.is_loaded();",
                "    const std::size_t pe_sections_mapped = pe_bridge_loaded ? win2win::pe_bridge::kMappedSectionCount : 0u;",
                "    win2win::runtime::g_pe_bridge.unload();",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "    const bool pe_bridge_loaded = false;",
                "    const std::size_t pe_sections_mapped = 0u;",
                "",
            ]
        )

    if boot_bridge:
        lines.extend(
            [
                "    const std::uint64_t direct_calls = win2win::linked::g_direct_calls_executed.load(std::memory_order_relaxed);",
                "    const std::uint64_t iat_calls = win2win::linked::g_iat_bridged_calls_executed.load(std::memory_order_relaxed);",
                "    const std::uint64_t ext_stubs = win2win::runtime::g_telemetry.external_stub_calls.load(std::memory_order_relaxed);",
                "    const std::uint64_t win64_calls = win2win::runtime::g_telemetry.win64_api_calls.load(std::memory_order_relaxed);",
                "    char telemetry_line[768]{};",
                "    std::snprintf(",
                "        telemetry_line,",
                "        sizeof(telemetry_line),",
                '        "WIN2WIN_STANDALONE_X64_OK ptr_size=%zu above_4gb=%u modules=%u functions=%u probes=%u "',
                '        "direct_calls_executed=%llu iat_bridged_calls_executed=%llu external_stub_calls_executed=%llu "',
                '        "win64_api_calls=%llu state_checksum=0x%016llX "',
                '        "pe_image_bridge_loaded=%s pe_image_sections_mapped=%zu boot_bridge=1",',
                "        sizeof(void*),",
                "        above_4gb_flag,",
                f"        {len(module_names)}u,",
                f"        {total_functions}u,",
                f"        {len(probe_vas)}u,",
                "        static_cast<unsigned long long>(direct_calls),",
                "        static_cast<unsigned long long>(iat_calls),",
                "        static_cast<unsigned long long>(ext_stubs),",
                "        static_cast<unsigned long long>(win64_calls),",
                "        static_cast<unsigned long long>(state_checksum),",
                '        pe_bridge_loaded ? "true" : "false",',
                "        pe_sections_mapped);",
                "    win2win::boot::write_stdout_line(telemetry_line);",
                "    return 0;",
                "}",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "    const std::uint64_t direct_calls = win2win::linked::g_direct_calls_executed.load(std::memory_order_relaxed);",
                "    const std::uint64_t iat_calls = win2win::linked::g_iat_bridged_calls_executed.load(std::memory_order_relaxed);",
                "    const std::uint64_t ext_stubs = win2win::runtime::g_telemetry.external_stub_calls.load(std::memory_order_relaxed);",
                "    const std::uint64_t win64_calls = win2win::runtime::g_telemetry.win64_api_calls.load(std::memory_order_relaxed);",
                "    std::printf(",
                '        "WIN2WIN_STANDALONE_X64_OK ptr_size=%zu above_4gb=%u modules=%u functions=%u probes=%u "',
                '        "direct_calls_executed=%llu iat_bridged_calls_executed=%llu external_stub_calls_executed=%llu "',
                '        "win64_api_calls=%llu state_checksum=0x%016llX "',
                '        "pe_image_bridge_loaded=%s pe_image_sections_mapped=%zu\\n",',
                "        sizeof(void*),",
                "        above_4gb_flag,",
                f"        {len(module_names)}u,",
                f"        {total_functions}u,",
                f"        {len(probe_vas)}u,",
                "        static_cast<unsigned long long>(direct_calls),",
                "        static_cast<unsigned long long>(iat_calls),",
                "        static_cast<unsigned long long>(ext_stubs),",
                "        static_cast<unsigned long long>(win64_calls),",
                "        static_cast<unsigned long long>(state_checksum),",
                '        pe_bridge_loaded ? "true" : "false",',
                "        pe_sections_mapped);",
                "    return 0;",
                "}",
                "",
            ]
        )
    return "\n".join(lines)


def resolve_modernization_flags(
    *,
    harden: bool = False,
    modernize_y2038: bool = False,
    modernize_large_files: bool = False,
    modernize_unicode: bool = False,
    modernize_all: bool = False,
) -> dict[str, bool]:
    """Resolve opt-in Wave 61 modernization flags with strict 1:1 default when all are False."""
    eff_harden = bool(harden or modernize_all)
    eff_y2038 = bool(modernize_y2038 or modernize_all)
    eff_large_files = bool(modernize_large_files or modernize_all)
    eff_unicode = bool(modernize_unicode or modernize_all)
    any_enabled = eff_harden or eff_y2038 or eff_large_files or eff_unicode
    return {
        "harden": eff_harden,
        "y2038": eff_y2038,
        "large_files": eff_large_files,
        "unicode": eff_unicode,
        "strict_1to1_default": not any_enabled,
    }


def _load_security_modernizer() -> Any | None:
    """Lazily import `security_modernizer` if available on disk."""
    try:
        import security_modernizer  # type: ignore[import-not-found]
        return security_modernizer
    except ImportError:
        return None


def _build_modernizer_kwargs(
    fn: Any,
    mod_flags: dict[str, bool],
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build keyword arguments matching `fn`'s signature for resilient lazy integration."""
    sig = inspect.signature(fn)
    kwargs: dict[str, Any] = {}
    flag_aliases: dict[str, Any] = {
        "harden": mod_flags["harden"],
        "enable_harden": mod_flags["harden"],
        "y2038": mod_flags["y2038"],
        "modernize_y2038": mod_flags["y2038"],
        "large_files": mod_flags["large_files"],
        "modernize_large_files": mod_flags["large_files"],
        "unicode": mod_flags["unicode"],
        "modernize_unicode": mod_flags["unicode"],
        "modernize_all": (
            mod_flags["harden"]
            and mod_flags["y2038"]
            and mod_flags["large_files"]
            and mod_flags["unicode"]
        ),
    }
    if extra:
        flag_aliases.update(extra)
    for pname in sig.parameters:
        if pname in flag_aliases:
            kwargs[pname] = flag_aliases[pname]
    return kwargs


def _run_security_modernizer_on_tree(
    *,
    root_dir: Path,
    files: Sequence[Path],
    mod_flags: dict[str, bool],
) -> dict[str, object]:
    """Run opt-in `security_modernizer.py` source pass on `files` with graceful fallback."""
    if mod_flags.get("strict_1to1_default", True):
        return {
            "requested": False,
            "available": False,
            "applied": False,
            "files_scanned": 0,
            "files_modified": 0,
            "rewrites": 0,
        }

    mod = _load_security_modernizer()
    if mod is None:
        return {
            "requested": True,
            "available": False,
            "applied": False,
            "files_scanned": len(files),
            "files_modified": 0,
            "rewrites": 0,
        }

    # Try per-source transform first so we only touch the exact staged module files.
    for fn_name in ("modernize_source", "rewrite_source", "transform_source"):
        fn = getattr(mod, fn_name, None)
        if not callable(fn):
            continue
        files_modified = 0
        total_rewrites = 0
        for fpath in files:
            if not fpath.is_file():
                continue
            orig_text = fpath.read_text(encoding="utf-8", errors="ignore")
            try:
                kwargs = _build_modernizer_kwargs(
                    fn,
                    mod_flags,
                    extra={"file_name": fpath.name, "filename": fpath.name, "path": fpath},
                )
                result = fn(orig_text, **kwargs)
            except (TypeError, ValueError):
                continue

            new_text: str | None = None
            file_rewrites = 0
            if isinstance(result, str):
                new_text = result
            elif isinstance(result, tuple) and result and isinstance(result[0], str):
                new_text = result[0]
                if len(result) >= 2:
                    second = result[1]
                    if isinstance(second, int):
                        file_rewrites = second
                    elif isinstance(second, (list, tuple)):
                        file_rewrites = len(second)
                    elif isinstance(second, dict):
                        file_rewrites = sum(
                            int(v) for v in second.values() if isinstance(v, int)
                        )
            elif isinstance(result, dict):
                for key in ("source", "rewritten", "text", "code"):
                    if isinstance(result.get(key), str):
                        new_text = result[key]
                        break
                for rkey in ("rewrites", "edit_count", "changes"):
                    if isinstance(result.get(rkey), int):
                        file_rewrites = result[rkey]
                        break

            if new_text is not None and new_text != orig_text:
                fpath.write_text(new_text, encoding="utf-8", newline="\n")
                files_modified += 1
                total_rewrites += max(1, file_rewrites)
        return {
            "requested": True,
            "available": True,
            "applied": True,
            "entrypoint": fn_name,
            "files_scanned": len(files),
            "files_modified": files_modified,
            "rewrites": total_rewrites,
        }

    # Fallback to directory-level entry points if provided by security_modernizer.
    for fn_name in ("modernize_directory", "modernize_tree", "run_modernizer"):
        fn = getattr(mod, fn_name, None)
        if not callable(fn):
            continue
        try:
            kwargs = _build_modernizer_kwargs(
                fn,
                mod_flags,
                extra={
                    "root_dir": root_dir,
                    "src_dir": root_dir,
                    "directory": root_dir,
                    "in_place": True,
                },
            )
            res = fn(**kwargs) if any(k in kwargs for k in ("root_dir", "src_dir", "directory")) else fn(root_dir, **kwargs)
            modified = int(res.get("files_modified", 0)) if isinstance(res, dict) else 0
            rewrites = int(res.get("rewrites", 0)) if isinstance(res, dict) else 0
            return {
                "requested": True,
                "available": True,
                "applied": True,
                "entrypoint": fn_name,
                "files_scanned": len(files),
                "files_modified": modified,
                "rewrites": rewrites,
            }
        except (TypeError, ValueError, OSError):
            continue

    return {
        "requested": True,
        "available": True,
        "applied": False,
        "files_scanned": len(files),
        "files_modified": 0,
        "rewrites": 0,
    }


def _emit_widened_cmake(
    exe_target: str,
    sources: Sequence[str],
    use_lto: bool = False,
    boot_bridge: bool = False,
    runtime_include_dir: Path | None = None,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
    harden: bool = False,
) -> str:
    """Emit a self-contained native x64 C++20 `CMakeLists.txt` in `widened_src/`."""
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    widen_macro = widen_x64.WIDEN_MODE_COMPILE_DEFS[widen_mode]
    cmake_sources = "\n    ".join(sources)
    compile_opts = "/W4 /WX /wd4324 /O2 /EHsc /MP /bigobj /GL" if use_lto else "/W4 /WX /wd4324 /O2 /EHsc /MP /bigobj"
    if boot_bridge:
        compile_opts += " /D_CRT_SECURE_NO_WARNINGS"
    if harden:
        compile_opts += " /guard:cf /GS"
    link_opts = "/MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE /Brepro /LTCG" if use_lto else "/MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE /Brepro"
    if boot_bridge:
        link_opts += " /SUBSYSTEM:WINDOWS"
    if harden:
        link_opts += " /GUARD:CF /CETCOMPAT /NXCOMPAT"
    include_dirs = ["${CMAKE_CURRENT_SOURCE_DIR}"]
    if boot_bridge and runtime_include_dir is not None and runtime_include_dir.is_dir():
        include_dirs.append(f'"{runtime_include_dir.as_posix()}"')
    inc_str = " ".join(include_dirs)
    libs_str = "kernel32 user32 winmm" if boot_bridge else "kernel32"
    win32_kw = " WIN32" if boot_bridge else ""
    return (
        "cmake_minimum_required(VERSION 3.20)\n"
        f"project({exe_target} LANGUAGES CXX)\n\n"
        f"add_executable({exe_target}{win32_kw}\n"
        f"    {cmake_sources}\n"
        ")\n"
        f"target_include_directories({exe_target} PRIVATE {inc_str})\n"
        f"target_compile_features({exe_target} PRIVATE cxx_std_20)\n"
        f"target_compile_definitions({exe_target} PRIVATE {widen_macro}=1)\n"
        "if(MSVC)\n"
        f"    target_compile_options({exe_target} PRIVATE {compile_opts})\n"
        f"    target_link_options({exe_target} PRIVATE {link_opts})\n"
        f"    target_link_libraries({exe_target} PRIVATE {libs_str})\n"
        "endif()\n"
    )


def _classify_modules_for_widen_mode(
    dirs: Sequence[Path],
    widen_mode: str,
) -> dict[str, object]:
    """Classify each module directory for `guest32`, `hybrid`, or `native64` widening."""
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    native64_mods: list[str] = []
    guest32_mods: list[str] = []
    per_module: dict[str, dict[str, object]] = {}
    ignored_names = {"fixture_entry.cpp", "fixture_entry.hpp", "main.cpp"}

    for mod_dir in dirs:
        mod_reasons: list[dict[str, object]] = []
        files_checked = 0
        for pat in ("*.hpp", "*.h", "*.cpp", "*.cc", "*.cxx"):
            for fpath in sorted(mod_dir.glob(pat)):
                low = fpath.name.lower()
                if low in ignored_names or low.startswith("test_") or low.endswith("_test.cpp"):
                    continue
                files_checked += 1
                text = fpath.read_text(encoding="utf-8", errors="ignore")
                elig = widen_x64.classify_widen_eligibility(text, file_name=fpath.name)
                if elig["guest32_required"]:
                    for r in elig["reasons"]:
                        mod_reasons.append({"file": fpath.name, **r})

        is_guest32_required = len(mod_reasons) > 0
        if widen_mode == "guest32":
            cls = "guest32"
        else:
            cls = "guest32" if is_guest32_required else "native64"

        if cls == "native64":
            native64_mods.append(mod_dir.name)
        else:
            guest32_mods.append(mod_dir.name)

        per_module[mod_dir.name] = {
            "classification": cls,
            "guest32_required": is_guest32_required,
            "files_checked": files_checked,
            "isolated_via_hybrid_bridge": (widen_mode == "hybrid" and cls == "guest32"),
            "reasons": mod_reasons,
        }

    summary: dict[str, object] = {
        "mode": widen_mode,
        "compile_definition": widen_x64.WIDEN_MODE_COMPILE_DEFS[widen_mode],
        "total_modules": len(dirs),
        "native64_modules": len(native64_mods),
        "guest32_modules": len(guest32_mods),
        "native64_module_names": native64_mods,
        "guest32_module_names": guest32_mods,
        "hybrid_bridge_header": "win2win_hybrid_bridge.hpp" if widen_mode == "hybrid" else None,
        "per_module": per_module,
    }

    if widen_mode == "native64" and guest32_mods:
        raise RuntimeError(
            f"widen_mode=native64 fail-closed: {len(guest32_mods)} module(s) require guest32 "
            f"(bit-tagged or raw-offset guest-VA accesses): {', '.join(guest32_mods)}"
        )

    return summary


def _widen_single_file(
    task: tuple[str, bool, bool, list[str]],
) -> tuple[str, dict[str, int]]:
    """Worker to widen a single staged `.hpp` or `.cpp` file for native x64."""
    path_str, is_header, is_decls_header, host_typedefs = task
    fpath = Path(path_str)
    text = fpath.read_text(encoding="utf-8", errors="ignore")
    guarded = 0
    asm_lowered = 0
    if is_header:
        if is_decls_header:
            text = _patch_linked_decls_for_x64_arena(text)
        text, guarded = _guard_x86_pointer_static_asserts(text)
    else:
        text, asm_lowered = _lower_x86_inline_asm_for_x64(text)

    rewritten, _edits, counts = widen_x64.rewrite_source(
        text,
        host_address_typedefs=host_typedefs,
        rewrite_win32_apis=True,
        strip_x86_calling_conventions=True,
    )
    fpath.write_text(rewritten, encoding="utf-8", newline="\n")
    return fpath.name, {
        "files_widened": 1,
        "calling_conventions_stripped": counts["calling_convention"],
        "win32_apis_rewritten": counts["win32_api"],
        "host_address_typedefs_widened": counts["host_address_typedef"],
        "x86_static_asserts_guarded": guarded,
        "x86_inline_asm_lowered": asm_lowered,
    }


def _widen_staged_source_tree(
    widened_src_dir: Path,
    headers: Sequence[str],
    sources: Sequence[str],
    decls_header: str,
    workers: int | None = None,
) -> dict[str, int]:
    """Run `widen_x64.py` rewrites + x64 safety lowerings across every staged `.hpp`/`.cpp`."""
    stats = {
        "files_widened": 0,
        "calling_conventions_stripped": 0,
        "win32_apis_rewritten": 0,
        "host_address_typedefs_widened": 0,
        "x86_static_asserts_guarded": 0,
        "x86_inline_asm_lowered": 0,
    }
    host_typedefs = list(DEFAULT_HOST_ADDRESS_TYPEDEFS)

    tasks: list[tuple[str, bool, bool, list[str]]] = []
    all_headers = list(dict.fromkeys([*headers, decls_header]))
    for hname in all_headers:
        hpath = widened_src_dir / hname
        if hpath.is_file():
            tasks.append((str(hpath), True, hname == decls_header, host_typedefs))

    for cname in sources:
        cpath = widened_src_dir / cname
        if cpath.is_file():
            tasks.append((str(cpath), False, False, host_typedefs))

    effective_workers = (
        max(1, int(workers))
        if workers is not None
        else min(max(1, os.cpu_count() or 4), 8)
    )

    if effective_workers > 1 and len(tasks) >= 16:
        try:
            with concurrent.futures.ProcessPoolExecutor(max_workers=effective_workers) as pool:
                results = list(pool.map(_widen_single_file, tasks))
        except (OSError, PermissionError):
            with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as pool:
                results = list(pool.map(_widen_single_file, tasks))
    else:
        results = [_widen_single_file(t) for t in tasks]

    for _fname, fstats in results:
        for k, v in fstats.items():
            stats[k] += v

    return stats


def _parse_msvc_failing_files(build_output: str) -> dict[str, str]:
    """Extract failing source/header basenames (lowercased) -> first MSVC error line."""
    err_re = re.compile(
        r"^\s*(?P<path>[^(\r\n]+?)\(\d+(?:,\d+)?\)\s*:\s*(?:fatal\s+)?error\s+C\d+\s*:\s*(?P<msg>.+)$"
    )
    failing: dict[str, str] = {}
    for line in build_output.splitlines():
        m = err_re.match(line)
        if not m:
            continue
        raw_path = m.group("path").strip().strip('"')
        basename = Path(raw_path).name.lower()
        if basename and basename not in failing:
            failing[basename] = line.strip()
    return failing


def _compile_standalone_msvc_x64(
    out_dir: Path,
    widened_src_dir: Path,
    sources: Sequence[str],
    exe_name: str,
    compile_batch_size: int = 40,
    continue_on_compile_error: bool = False,
    use_lld_link: bool = False,
    use_lto: bool = False,
    use_pch: bool = False,
    boot_bridge: bool = False,
    runtime_include_dir: Path | None = None,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
    harden: bool = False,
) -> tuple[subprocess.CompletedProcess[str], float, int, str]:
    """Compile and link all widened x64 `.cpp` TUs into a Win64 PE32+ `.exe` with MSVC `/W4 /WX`."""
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    widen_macro = widen_x64.WIDEN_MODE_COMPILE_DEFS[widen_mode]
    obj_dir = out_dir / "obj"
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True, exist_ok=True)

    # Remove any stale batch response files from previous runs
    for old_rsp in out_dir.glob("msvc_x64_compile_batch_*.rsp"):
        old_rsp.unlink(missing_ok=True)
    (out_dir / "msvc_x64_boot_bridge.rsp").unlink(missing_ok=True)

    common_flags = [
        "/nologo",
        "/c",
        "/MD",
        "/W4",
        "/WX",
        "/wd4324",
        "/O2",
        "/EHsc",
        "/std:c++20",
        "/bigobj",
        f"/D{widen_macro}=1",
        f'/I"{widened_src_dir}"',
    ]
    if boot_bridge:
        common_flags.append("/D_CRT_SECURE_NO_WARNINGS")
        if runtime_include_dir is not None and runtime_include_dir.is_dir():
            common_flags.append(f'/I"{runtime_include_dir}"')
    if use_lto:
        common_flags.append("/GL")
    if harden:
        common_flags.extend(["/guard:cf", "/GS"])

    pch_rsp: Path | None = None
    pch_obj: Path | None = None
    pch_use_flags: list[str] = []
    if use_pch:
        pch_cpp = widened_src_dir / "win2win_pch.cpp"
        pch_cpp.write_text('#include "win2win_linked_decls.hpp"\n', encoding="utf-8", newline="\n")
        pch_file = obj_dir / "win2win_linked_decls.pch"
        pch_obj = obj_dir / "win2win_pch.obj"
        pch_rsp = out_dir / "msvc_x64_pch.rsp"
        pch_lines = [
            *common_flags,
            '/Yc"win2win_linked_decls.hpp"',
            f'/Fp"{pch_file}"',
            f'/Fo"{obj_dir}\\\\"',
            f'"{pch_cpp}"',
        ]
        pch_rsp.write_text("\r\n".join(pch_lines) + "\r\n", encoding="utf-8")
        pch_use_flags = [
            '/Yu"win2win_linked_decls.hpp"',
            f'/Fp"{pch_file}"',
            '/FI"win2win_linked_decls.hpp"',
        ]

    base_compile_flags = [
        *common_flags,
        "/MP",
        *pch_use_flags,
        f'/Fo"{obj_dir}\\\\"',
    ]

    compile_rsp = out_dir / "msvc_x64_compile.rsp"
    all_compile_lines = list(base_compile_flags)
    obj_paths: list[Path] = []
    if pch_obj is not None:
        obj_paths.append(pch_obj)
    boot_bridge_rsp: Path | None = None
    src_paths: list[Path] = []
    for src in sources:
        src_path = widened_src_dir / src
        if boot_bridge and use_pch and src == "win2win_boot_bridge.cpp":
            # Compile standalone boot bridge without /Yu /FI PCH injection
            boot_bridge_rsp = out_dir / "msvc_x64_boot_bridge.rsp"
            bb_lines = [
                *common_flags,
                f'/Fo"{obj_dir}\\\\"',
                f'"{src_path}"',
            ]
            boot_bridge_rsp.write_text("\r\n".join(bb_lines) + "\r\n", encoding="utf-8")
            obj_paths.append(obj_dir / f"{src_path.stem}.obj")
            continue
        src_paths.append(src_path)
        all_compile_lines.append(f'"{src_path}"')
        obj_paths.append(obj_dir / f"{src_path.stem}.obj")
    compile_rsp.write_text("\r\n".join(all_compile_lines) + "\r\n", encoding="utf-8")

    # Chunk large multi-module builds into bounded cl.exe /MP batches to stay well
    # within compiler memory limits across 200+ translation units.
    batch_rsps: list[Path] = []
    effective_batch = max(1, int(compile_batch_size))
    if len(src_paths) <= effective_batch:
        batch_rsps.append(compile_rsp)
    else:
        for batch_idx in range(0, len(src_paths), effective_batch):
            chunk = src_paths[batch_idx : batch_idx + effective_batch]
            brsp = out_dir / f"msvc_x64_compile_batch_{batch_idx // effective_batch:03d}.rsp"
            blines = list(base_compile_flags) + [f'"{p}"' for p in chunk]
            brsp.write_text("\r\n".join(blines) + "\r\n", encoding="utf-8")
            batch_rsps.append(brsp)

    link_rsp = out_dir / "msvc_x64_link.rsp"
    link_lines = [
        "/NOLOGO",
        "/MACHINE:X64",
        "/HIGHENTROPYVA",
        "/DYNAMICBASE",
        "/Brepro",
        "/OPT:NOREF",
    ]
    if boot_bridge:
        link_lines.append("/SUBSYSTEM:WINDOWS")
    if use_lto:
        link_lines.append("/LTCG")
    if harden:
        link_lines.extend(["/GUARD:CF", "/CETCOMPAT", "/NXCOMPAT"])
    link_lines.extend(
        [
            f'/OUT:"{out_dir / exe_name}"',
            "kernel32.lib",
            *(("user32.lib", "winmm.lib") if boot_bridge else ()),
        ]
    )
    for obj in obj_paths:
        link_lines.append(f'"{obj}"')
    link_rsp.write_text("\r\n".join(link_lines) + "\r\n", encoding="utf-8")

    t0 = time.monotonic()

    vcvars = find_vcvars64()
    bat = out_dir / "_build_standalone_x64.bat"
    bat_lines = ["@echo off"]
    if vcvars is not None:
        bat_lines.append(f'call "{vcvars}" >nul')
    elif shutil.which("cl.exe") is None:
        raise RuntimeError("MSVC x64 toolchain (vcvars64.bat / cl.exe) not found")

    if pch_rsp is not None:
        bat_lines.append(f'cl.exe @"{pch_rsp}"')
        bat_lines.append("if errorlevel 1 exit /b %errorlevel%")

    if boot_bridge_rsp is not None:
        bat_lines.append(f'cl.exe @"{boot_bridge_rsp}"')
        bat_lines.append("if errorlevel 1 exit /b %errorlevel%")

    if continue_on_compile_error and len(batch_rsps) > 1:
        bat_lines.append("set COMPILE_ERR=0")
        for brsp in batch_rsps:
            bat_lines.append(f'cl.exe @"{brsp}"')
            bat_lines.append("if errorlevel 1 set COMPILE_ERR=1")
        bat_lines.append('if not "%COMPILE_ERR%"=="0" exit /b 1')
    else:
        for brsp in batch_rsps:
            bat_lines.append(f'cl.exe @"{brsp}"')
            bat_lines.append("if errorlevel 1 exit /b %errorlevel%")

    linker_used = "link.exe"
    link_cmd = f'link.exe @"{link_rsp}"'
    if use_lld_link and use_lto:
        print(
            "[build_standalone_x64] --lto uses MSVC /GL+/LTCG which is incompatible with lld-link; "
            "using MSVC link.exe.",
            file=sys.stderr,
        )
    elif use_lld_link:
        lld_path = find_lld_link()
        if lld_path is not None:
            linker_used = "lld-link"
            link_cmd = f'"{lld_path}" @"{link_rsp}"'
        else:
            print(
                "[build_standalone_x64] --use-lld-link requested, but lld-link.exe was not found; "
                "falling back to MSVC link.exe.",
                file=sys.stderr,
            )

    bat_lines.extend(
        [
            link_cmd,
            "exit /b %errorlevel%",
        ]
    )
    bat.write_text("\r\n".join(bat_lines) + "\r\n", encoding="utf-8")
    proc = subprocess.run(
        ["cmd.exe", "/c", str(bat)],
        cwd=out_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.monotonic() - t0
    return proc, elapsed, len(batch_rsps), linker_used


def _run_determinism_launches(
    exe_path: Path,
    launches: int,
    expect_pe_image_bridge: bool = False,
    boot_bridge: bool = False,
) -> dict[str, object]:
    """Execute `exe_path` across `launches` fresh native Win64 processes and verify determinism."""
    outputs: list[str] = []
    checksums: list[str] = []
    exit_codes: list[int] = []
    parsed_telemetry: dict[str, object] | None = None
    launch_cmd = [str(exe_path), "--headless"] if boot_bridge else [str(exe_path)]

    for i in range(launches):
        proc = subprocess.run(
            launch_cmd,
            cwd=exe_path.parent,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        exit_codes.append(proc.returncode)
        outputs.append(proc.stdout)
        digest = hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()
        checksums.append(digest)

        if proc.returncode != 0:
            raise RuntimeError(
                f"Launch {i + 1}/{launches} failed with exit code {proc.returncode}:\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        if parsed_telemetry is None:
            m = _TELEMETRY_LINE_RE.search(proc.stdout)
            if not m:
                raise RuntimeError(
                    f"Launch {i + 1}/{launches} did not emit WIN2WIN_STANDALONE_X64_OK:\n{proc.stdout}"
                )
            ptr_size = int(m.group("ptr_size"))
            above_4gb = int(m.group("above_4gb")) == 1
            if ptr_size != 8:
                raise RuntimeError(f"Expected sizeof(void*) == 8, got {ptr_size}")
            if not above_4gb:
                raise RuntimeError("MEM_TOP_DOWN VirtualAlloc did not allocate above 4 GB (>0x1'0000'0000)")
            pe_bridge_loaded = m.group("pe_bridge_loaded") == "true"
            pe_sections_mapped = int(m.group("pe_sections_mapped") or 0)
            boot_bridge_active = m.group("boot_bridge") == "1"
            if expect_pe_image_bridge and (not pe_bridge_loaded or pe_sections_mapped <= 0):
                raise RuntimeError(
                    f"Launch {i + 1}/{launches} expected pe_image_bridge_loaded=true and >0 mapped sections, "
                    f"got loaded={pe_bridge_loaded}, sections={pe_sections_mapped}:\n{proc.stdout}"
                )
            if boot_bridge and not boot_bridge_active:
                raise RuntimeError(
                    f"Launch {i + 1}/{launches} expected boot_bridge=1 in telemetry:\n{proc.stdout}"
                )
            parsed_telemetry = {
                "ptr_size": ptr_size,
                "above_4gb_verified": above_4gb,
                "modules": int(m.group("modules")),
                "functions": int(m.group("functions")),
                "probes_executed": int(m.group("probes")),
                "direct_calls_executed": int(m.group("direct_calls")),
                "iat_bridged_calls_executed": int(m.group("iat_bridged") or 0),
                "external_stub_calls_executed": int(m.group("external_stubs")),
                "win64_api_calls_executed": int(m.group("win64_api_calls")),
                "state_checksum": f"0x{m.group('state_checksum').upper()}",
                "pe_image_bridge_loaded": pe_bridge_loaded,
                "pe_image_sections_mapped": pe_sections_mapped,
                "boot_bridge": boot_bridge_active,
            }

    unique_checksums = sorted(set(checksums))
    deterministic = len(unique_checksums) == 1 and all(c == 0 for c in exit_codes)
    if not deterministic:
        raise RuntimeError(
            f"Non-deterministic output across {launches} launches: "
            f"unique_checksums={unique_checksums}"
        )

    return {
        "launches_requested": launches,
        "launches_passed": launches,
        "deterministic": True,
        "output_sha256": unique_checksums[0],
        "sample_stdout": outputs[0].strip() if outputs else "",
        "telemetry": parsed_telemetry or {},
    }


def _map_files_to_modules(dirs: Sequence[Path]) -> dict[str, Path]:
    """Map lowercased `.cpp`/`.hpp` basenames to their owning profile directory."""
    file_map: dict[str, Path] = {}
    for d in dirs:
        for pat in ("*.cpp", "*.hpp"):
            for p in d.glob(pat):
                file_map[p.name.lower()] = d
    return file_map


def build_standalone_x64(
    module_dirs: Sequence[Path],
    out_dir: Path,
    exe_name: str = "win2win_standalone_x64.exe",
    launches: int = 10,
    entry_vas: Sequence[int] | None = None,
    max_auto_probes: int = 32,
    iat_pe: Path | None = None,
    compile_batch_size: int = 40,
    widen_workers: int | None = None,
    skip_unwidenable: bool = False,
    excluded_modules: Sequence[str] | None = None,
    image_bridge_pe: Path | None = None,
    use_lld_link: bool = False,
    rewrite_direct_calls: bool = True,
    use_lto: bool = False,
    use_pch: bool = False,
    boot_bridge: bool = False,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
    harden: bool = False,
    modernize_y2038: bool = False,
    modernize_large_files: bool = False,
    modernize_unicode: bool = False,
    modernize_all: bool = False,
) -> dict[str, object]:
    """Direct-link & widen modules via `widen_x64.py`, compile native AMD64 PE32+, and verify."""
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    mod_flags = resolve_modernization_flags(
        harden=harden,
        modernize_y2038=modernize_y2038,
        modernize_large_files=modernize_large_files,
        modernize_unicode=modernize_unicode,
        modernize_all=modernize_all,
    )
    eff_harden = mod_flags["harden"]
    any_modernize = not mod_flags["strict_1to1_default"]
    if not exe_name.lower().endswith(".exe"):
        exe_name = f"{exe_name}.exe"

    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    widened_src_dir = out_path / "widened_src"
    dirs = [Path(d).resolve() for d in module_dirs]

    # Parse IAT and optional PE image layout once across retries
    iat_map = dcl.parse_pe32_iat_map(Path(iat_pe)) if iat_pe is not None else {}
    resolved_bridge_pe: Path | None = Path(image_bridge_pe).resolve() if image_bridge_pe is not None else None
    pe_layout = (
        pe_image_bridge.extract_pe_image_layout(resolved_bridge_pe)
        if resolved_bridge_pe is not None
        else None
    )
    pe_bridge_hpp_text = pe_image_bridge.emit_cpp_header(pe_layout) if pe_layout is not None else None
    pe_bridge_info: dict[str, object] | None = None
    explicit_vas = list(entry_vas) if entry_vas else []

    skipped_modules: list[dict[str, str]] = []
    max_attempts = 5 if skip_unwidenable else 1

    sym_index: dict[int, dcl.RecoveredSymbol] = {}
    adaptable_symbols: dict[int, dcl.RecoveredSymbol] = {}
    manifest: dict[str, object] = {}
    probe_vas: list[int] = []
    widening_stats: dict[str, int] = {}
    build_proc: subprocess.CompletedProcess[str] | None = None
    compile_sec = 0.0
    compile_batches = 0
    linker_used = "link.exe"
    boot_bridge_manifest: dict[str, object] | None = None
    widen_mode_summary: dict[str, object] = {}
    modernization_pass_stats: dict[str, object] = {
        "requested": False,
        "available": False,
        "applied": False,
        "files_scanned": 0,
        "files_modified": 0,
        "rewrites": 0,
    }

    for attempt in range(max_attempts):
        if not dirs:
            raise RuntimeError("No eligible modules remaining to build.")

        widen_mode_summary = _classify_modules_for_widen_mode(dirs, widen_mode)

        if widened_src_dir.exists():
            shutil.rmtree(widened_src_dir)
        widened_src_dir.mkdir(parents=True, exist_ok=True)

        # Step 1: Index and direct-link modules once into widened_src/
        sym_index = dcl.index_recovered_profiles(profile_dirs=dirs)
        adaptable_symbols = {
            va: sym for va, sym in sym_index.items() if dcl.is_symbol_adaptable(sym)
        }

        manifest = dcl.link_modules(
            module_dirs=dirs,
            out_dir=widened_src_dir,
            extra_adapter_vas=explicit_vas,
            iat_pe=iat_pe,
            sym_index=sym_index,
            iat_map=iat_map,
            rewrite_direct_calls=rewrite_direct_calls,
            use_lto=use_lto,
        )

        rewritten_cpps = list(manifest["sources"])  # type: ignore[arg-type]
        copied_headers = list(manifest["headers"])  # type: ignore[arg-type]
        decls_header = str(manifest["decls_header"])

        if explicit_vas:
            probe_vas = [va for va in explicit_vas if va in adaptable_symbols]
        else:
            probe_vas = _select_auto_probe_vas(
                src_dir=widened_src_dir,
                sym_index=sym_index,
                adaptable_symbols=adaptable_symbols,
                rewritten_cpps=rewritten_cpps,
                max_probes=max_auto_probes,
            )
            # Re-emit ONLY win2win_linked_decls.hpp including adapters for the selected probe entry VAs
            # while preserving all resolved direct, IAT, and data_fnptr adapters from manifest.
            used_adapter_vas: set[int] = set(probe_vas)
            used_iat_vas: set[int] = set()
            used_data_fnptr_vas: set[int] = set()
            for mrep in manifest.get("module_reports", []):  # type: ignore[union-attr]
                if isinstance(mrep, dict):
                    for va_str in mrep.get("resolved_vas", []):
                        used_adapter_vas.add(int(va_str, 16))
                    for va_str in mrep.get("iat_bridged_vas", []):
                        used_iat_vas.add(int(va_str, 16))
                    for va_str in mrep.get("data_fnptr_vas", []):
                        used_data_fnptr_vas.add(int(va_str, 16))
            data_fnptr_map: dict[int, dcl.DataFnPtrSlot] = {}
            for entry in manifest.get("resolved_data_fnptr_entries", []):  # type: ignore[union-attr]
                if isinstance(entry, dict):
                    slot_va = int(str(entry["slot_va"]), 16)
                    used_data_fnptr_vas.add(slot_va)
                    data_fnptr_map[slot_va] = dcl.DataFnPtrSlot(
                        slot_va=slot_va,
                        section_name=str(entry["section"]),
                        initial_target_va=int(str(entry["initial_target_va"]), 16),
                        is_writable=bool(entry["is_writable"]),
                        target_kind=str(entry["target_kind"]),
                        target_symbol=str(entry["target_symbol"]),
                    )
            used_adapter_vas = {va for va in used_adapter_vas if va in adaptable_symbols}
            dcl.emit_linked_decls_header(
                out_path=widened_src_dir,
                copied_headers=copied_headers,
                adaptable_symbols=adaptable_symbols,
                used_adapter_vas=used_adapter_vas,
                iat_map=iat_map,
                used_iat_vas=used_iat_vas,
                data_fnptr_map=data_fnptr_map,
                used_data_fnptr_vas=used_data_fnptr_vas,
            )
            manifest["unique_direct_adapters_emitted"] = len(used_adapter_vas)
            manifest["unique_data_fnptr_adapters_emitted"] = len(used_data_fnptr_vas)

        # Step 2: Parallel-widen every staged .hpp/.cpp via widen_x64.py into a clean native x64 C++20 tree
        widening_stats = _widen_staged_source_tree(
            widened_src_dir=widened_src_dir,
            headers=copied_headers,
            sources=rewritten_cpps,
            decls_header=decls_header,
            workers=widen_workers,
        )

        # Step 2b: Opt-in Wave 61 security/modernization source pass (strictly skipped when all flags are False)
        if any_modernize:
            modern_shims_src = RUNTIME_INCLUDE_DIR / "win2win_modern_shims.hpp"
            if modern_shims_src.is_file():
                shutil.copy2(modern_shims_src, widened_src_dir / "win2win_modern_shims.hpp")
            staged_mod_files = [
                widened_src_dir / fname
                for fname in [*copied_headers, *rewritten_cpps]
                if (widened_src_dir / fname).is_file()
            ]
            modernization_pass_stats = _run_security_modernizer_on_tree(
                root_dir=widened_src_dir,
                files=staged_mod_files,
                mod_flags=mod_flags,
            )

        # Step 3: Emit optional PE32 image-section bridge, native Win64 runtime header, standalone x64 main harness, and CMakeLists.txt
        if pe_layout is not None and pe_bridge_hpp_text is not None:
            bridge_hpp_path = widened_src_dir / "win2win_pe_image_bridge.hpp"
            bridge_hpp_path.write_text(pe_bridge_hpp_text, encoding="utf-8", newline="\n")
            mapped_secs = [s for s in pe_layout.sections if s.map_into_bridge]
            pe_bridge_info = {
                "header_path": str(bridge_hpp_path),
                "pe_filename": pe_layout.pe_filename,
                "pe_sha256": pe_layout.pe_sha256,
                "image_base": f"0x{pe_layout.image_base:08X}",
                "size_of_image": pe_layout.size_of_image,
                "sections_mapped": len(mapped_secs),
                "mapped_sections": [
                    {
                        "name": s.name,
                        "role": s.role,
                        "va_start": f"0x{s.va_start:08X}",
                        "va_end": f"0x{s.va_end:08X}",
                        "protection": s.protection,
                    }
                    for s in mapped_secs
                ],
            }

        runtime_hpp_path = widened_src_dir / "win2win_win64_runtime.hpp"
        runtime_hpp_path.write_text(
            _emit_win64_runtime_header(enable_pe_image_bridge=(resolved_bridge_pe is not None)),
            encoding="utf-8",
            newline="\n",
        )

        if widen_mode == "hybrid":
            hb_path = widened_src_dir / "win2win_hybrid_bridge.hpp"
            hb_path.write_text(
                widen_x64.render_hybrid_bridge_header(
                    list(widen_mode_summary.get("native64_module_names", [])),  # type: ignore[arg-type]
                    list(widen_mode_summary.get("guest32_module_names", [])),  # type: ignore[arg-type]
                ),
                encoding="utf-8",
                newline="\n",
            )

        if boot_bridge:
            import standalone_boot_bridge as sbb  # noqa: E402

            boot_bridge_manifest = sbb.emit_boot_bridge(
                emit_dir=widened_src_dir,
                arch="x64",
                entry_symbol="win2win_recovered_winmain",
                headless=True,
            )

        main_cpp_path = widened_src_dir / "standalone_x64_main.cpp"
        main_cpp_path.write_text(
            _emit_standalone_x64_main_cpp(
                module_names=[d.name for d in dirs],
                total_functions=len(sym_index),
                probe_vas=probe_vas,
                copied_headers=copied_headers,
                image_bridge_pe_path=resolved_bridge_pe,
                boot_bridge=boot_bridge,
                widen_mode=widen_mode,
            ),
            encoding="utf-8",
            newline="\n",
        )

        all_sources = [*rewritten_cpps, "standalone_x64_main.cpp"]
        if boot_bridge:
            all_sources.append("win2win_boot_bridge.cpp")
        cmake_target = re.sub(r"[^A-Za-z0-9_]", "_", Path(exe_name).stem) or "win2win_standalone_x64"
        (widened_src_dir / "CMakeLists.txt").write_text(
            _emit_widened_cmake(
                cmake_target,
                all_sources,
                use_lto=use_lto,
                boot_bridge=boot_bridge,
                runtime_include_dir=RUNTIME_INCLUDE_DIR if boot_bridge else None,
                widen_mode=widen_mode,
                harden=eff_harden,
            ),
            encoding="utf-8",
            newline="\n",
        )

        # Step 4: Compile & link with chunked /MP MSVC x64 /W4 /WX /MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE /Brepro
        build_proc, compile_sec, compile_batches, linker_used = _compile_standalone_msvc_x64(
            out_dir=out_path,
            widened_src_dir=widened_src_dir,
            sources=all_sources,
            exe_name=exe_name,
            compile_batch_size=compile_batch_size,
            continue_on_compile_error=skip_unwidenable,
            use_lld_link=use_lld_link,
            use_lto=use_lto,
            use_pch=use_pch,
            boot_bridge=boot_bridge,
            runtime_include_dir=RUNTIME_INCLUDE_DIR if boot_bridge else None,
            widen_mode=widen_mode,
            harden=eff_harden,
        )
        if build_proc.returncode == 0:
            break

        if skip_unwidenable and attempt + 1 < max_attempts:
            combined = build_proc.stdout + "\n" + build_proc.stderr
            failing_files = _parse_msvc_failing_files(combined)
            file_to_mod = _map_files_to_modules(dirs)
            bad_mods: dict[Path, str] = {}
            for fname, reason in failing_files.items():
                mod_dir = file_to_mod.get(fname)
                if mod_dir is not None and mod_dir not in bad_mods:
                    bad_mods[mod_dir] = reason
            if bad_mods:
                for mod_dir, reason in sorted(bad_mods.items(), key=lambda kv: kv[0].name):
                    skipped_modules.append({"module": mod_dir.name, "reason": reason})
                dirs = [d for d in dirs if d not in bad_mods]
                continue

        raise RuntimeError(
            f"MSVC x64 /W4 /WX build failed (rc={build_proc.returncode}):\n"
            f"STDOUT:\n{build_proc.stdout}\nSTDERR:\n{build_proc.stderr}"
        )

    assert build_proc is not None
    combined_build_out = build_proc.stdout + "\n" + build_proc.stderr
    warn_lines = [
        ln.strip()
        for ln in combined_build_out.splitlines()
        if re.search(r":\s*warning\s+C\d+:", ln)
    ]
    if warn_lines:
        raise RuntimeError(
            f"MSVC x64 build emitted {len(warn_lines)} warning(s):\n" + "\n".join(warn_lines[:20])
        )

    exe_path = out_path / exe_name
    if not exe_path.exists():
        raise RuntimeError(f"Expected output executable not found: {exe_path}")

    # Step 5: Verify PE32+ headers and execute deterministic native Win64 launches
    pe_info = verify_pe32_plus_x64(exe_path)
    launch_info = _run_determinism_launches(
        exe_path,
        launches=launches,
        expect_pe_image_bridge=(resolved_bridge_pe is not None),
        boot_bridge=boot_bridge,
    )
    tel_dict = launch_info.get("telemetry", {})
    bridge_loaded_flag = bool(
        isinstance(tel_dict, dict) and tel_dict.get("pe_image_bridge_loaded", False)
    )
    bridge_sections_count = int(
        tel_dict.get("pe_image_sections_mapped", 0) if isinstance(tel_dict, dict) else 0
    )

    report: dict[str, object] = {
        "schema": SCHEMA_VERSION,
        "exe_path": str(exe_path),
        "exe_name": exe_name,
        "out_dir": str(out_path),
        "widened_src_dir": str(widened_src_dir),
        "module_count": len(dirs),
        "modules": [d.name for d in dirs],
        "excluded_modules": list(excluded_modules) if excluded_modules else [],
        "skipped_modules": skipped_modules,
        "total_linked_functions": len(sym_index),
        "adaptable_functions": len(adaptable_symbols),
        "widen_mode": widen_mode,
        "widen_mode_summary": widen_mode_summary,
        "widening": widening_stats,
        "rewritten_direct_call_sites": manifest["total_rewritten_direct_calls"],
        "iat_bridged_call_sites": manifest.get("total_iat_bridged_calls", 0),
        "data_fnptr_call_sites": manifest.get("total_data_fnptr_calls", 0),
        "remaining_stub_call_sites": manifest["total_remaining_stub_calls"],
        "unique_direct_adapters_emitted": manifest["unique_direct_adapters_emitted"],
        "unique_iat_adapters_emitted": manifest.get("unique_iat_adapters_emitted", 0),
        "unique_data_fnptr_adapters_emitted": manifest.get("unique_data_fnptr_adapters_emitted", 0),
        "rewrite_direct_calls": rewrite_direct_calls,
        "lto": use_lto,
        "use_pch": use_pch,
        "boot_bridge": boot_bridge,
        "boot_bridge_manifest": boot_bridge_manifest,
        "runtime_include_dir": str(RUNTIME_INCLUDE_DIR) if (boot_bridge and RUNTIME_INCLUDE_DIR.is_dir()) else None,
        "iat_pe": str(iat_pe) if iat_pe is not None else None,
        "image_bridge_pe": str(resolved_bridge_pe) if resolved_bridge_pe is not None else None,
        "pe_image_bridge_loaded": bridge_loaded_flag,
        "pe_image_sections_mapped": bridge_sections_count,
        "pe_image_bridge": pe_bridge_info,
        "probe_entry_vas": [f"0x{va:08X}" for va in probe_vas],
        "compiler_flags": [
            "/W4",
            "/WX",
            "/O2",
            "/EHsc",
            "/std:c++20",
            "/MP",
            "/bigobj",
            f"/D{widen_x64.WIDEN_MODE_COMPILE_DEFS[widen_mode]}=1",
            *(["/GL", "/LTCG"] if use_lto else []),
            *(["/Yc", "/Yu"] if use_pch else []),
            *(["/SUBSYSTEM:WINDOWS"] if boot_bridge else []),
            *(["/guard:cf", "/GS"] if eff_harden else []),
            "/MACHINE:X64",
            "/HIGHENTROPYVA",
            "/DYNAMICBASE",
            "/Brepro",
            *(["/GUARD:CF", "/CETCOMPAT", "/NXCOMPAT"] if eff_harden else []),
        ],
        "modernization_flags": mod_flags,
        "modernization_pass": modernization_pass_stats,
        "compile_batch_size": max(1, int(compile_batch_size)),
        "compile_batches": compile_batches,
        "linker": linker_used,
        "compiler_warnings": 0,
        "compile_seconds": round(compile_sec, 2),
        "pe32_plus": pe_info,
        "verification": launch_info,
    }
    (out_path / "standalone_x64_build.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    return report


def _parse_hex_va(raw: str) -> int:
    return int(raw.strip(), 16)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build a standalone native AMD64 PE32+ .exe from widened, direct-linked Win2Win modules."
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        metavar="PROFILE_DIR",
        help="Profile directories (or names under --profiles-dir) to widen and link.",
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=dcl.DEFAULT_PROFILES_ROOT,
        help="Root directory containing reconstructed profile subdirectories.",
    )
    parser.add_argument(
        "--include-modules",
        nargs="+",
        metavar="MODULE_NAME",
        help="Module names under --profiles-dir to include.",
    )
    parser.add_argument(
        "--exclude-modules",
        nargs="+",
        metavar="MODULE_NAME",
        default=None,
        help="Module names to exclude from auto-discovery or explicit lists.",
    )
    parser.add_argument(
        "--skip-unwidenable",
        action="store_true",
        help="Cleanly skip any module whose x64 widening/compilation fails fail-closed and record it in the receipt.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory for widened_src/, binary, and JSON receipt.",
    )
    parser.add_argument(
        "--exe-name",
        type=str,
        default="win2win_standalone_x64.exe",
        help="Output Win64 AMD64 PE32+ executable filename.",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native Win64 launches for determinism verification (default: 10).",
    )
    parser.add_argument(
        "--entry-va",
        action="append",
        dest="entry_vas",
        help="Optional hex VA to invoke as an explicit entry point (may be repeated).",
    )
    parser.add_argument(
        "--max-auto-probes",
        type=int,
        default=32,
        help="Max auto-selected direct-calling entry functions when --entry-va is omitted.",
    )
    parser.add_argument(
        "--iat-pe",
        type=Path,
        default=None,
        help="Optional PE32 executable to resolve IAT slots and FF 25 thunks to Win64/CRT bridges.",
    )
    parser.add_argument(
        "--image-bridge-pe",
        type=Path,
        default=None,
        help="Optional PE32 executable to map .rdata/.data/.bss sections at runtime via clean-room PeImageBridge.",
    )
    parser.add_argument(
        "--compile-batch-size",
        type=int,
        default=40,
        help="Max translation units per MSVC /MP cl.exe batch (default: 40).",
    )
    parser.add_argument(
        "--widen-workers",
        type=int,
        default=None,
        help="Parallel worker count for x64 source widening (default: auto up to 8).",
    )
    parser.add_argument(
        "--use-lld-link",
        action="store_true",
        default=False,
        help="Use LLVM lld-link instead of MSVC link.exe when available (cleanly falls back to link.exe if not installed).",
    )
    parser.add_argument(
        "--rewrite-direct-calls",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Rewrite resolved ops->invoke_callee / ops->call_fn sites directly into typed C++ calls (default: enabled; pass --no-rewrite-direct-calls to keep indirect ops-> dispatch).",
    )
    parser.add_argument(
        "--lto",
        action="store_true",
        default=False,
        help="Enable MSVC Whole Program Optimization (/GL) + Link-Time Code Generation (/LTCG) for cross-TU inlining.",
    )
    parser.add_argument(
        "--use-pch",
        action="store_true",
        default=False,
        help="Precompile win2win_linked_decls.hpp once via /Yc and reuse via /Yu across all module TUs.",
    )
    parser.add_argument(
        "--boot-bridge",
        action="store_true",
        default=False,
        help=(
            "Emit Wave 49B standalone_boot_bridge (win2win_boot_bridge.hpp/.cpp, headless-safe) "
            "and link it into the standalone AMD64 PE32+ executable with /SUBSYSTEM:WINDOWS "
            "and src/runtime/ include path."
        ),
    )
    parser.add_argument(
        "--widen-mode",
        choices=widen_x64.WIDEN_MODES,
        default=widen_x64.DEFAULT_WIDEN_MODE,
        help=(
            "x64 widening mode: guest32 (default), hybrid (auto-partition native64 vs guest32 "
            "behind win2win::hybrid_bridge), or native64 (fail closed on guest32_required modules)."
        ),
    )
    parser.add_argument(
        "--harden",
        action="store_true",
        default=False,
        help="Opt-in: enable MSVC x64 security hardening (/guard:cf /GS, /GUARD:CF /CETCOMPAT /NXCOMPAT) and security_modernizer pass.",
    )
    parser.add_argument(
        "--modernize-y2038",
        action="store_true",
        default=False,
        help="Opt-in: enable Y2038 64-bit time modernization pass on widened sources.",
    )
    parser.add_argument(
        "--modernize-large-files",
        action="store_true",
        default=False,
        help="Opt-in: enable >2 GB 64-bit file I/O modernization pass on widened sources.",
    )
    parser.add_argument(
        "--modernize-unicode",
        action="store_true",
        default=False,
        help="Opt-in: enable UTF-8 / Unicode modernization pass on widened sources.",
    )
    parser.add_argument(
        "--modernize-all",
        action="store_true",
        default=False,
        help="Opt-in: enable all Wave 61 modernization & hardening flags (--harden, --modernize-y2038, --modernize-large-files, --modernize-unicode).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional additional path to write win2win.standalone-x64-build.v1 JSON.",
    )
    return parser


def _discover_all_profile_dirs(profiles_dir: Path) -> list[Path]:
    """Discover all profile subdirectories under `profiles_dir` containing `.hpp` or `.cpp`."""
    root = Path(profiles_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Profiles directory not found: {profiles_dir}")
    dirs: list[Path] = []
    for cand in sorted(p for p in root.iterdir() if p.is_dir()):
        if any(cand.glob("*.hpp")) or any(cand.glob("*.cpp")):
            dirs.append(cand.resolve())
    return dirs


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    specs: list[str] = []
    if args.profiles:
        specs.extend(args.profiles)
    if args.include_modules:
        specs.extend(args.include_modules)
    if specs:
        module_dirs = dcl._resolve_module_dirs(specs, args.profiles_dir)
    else:
        module_dirs = _discover_all_profile_dirs(args.profiles_dir)
        if not module_dirs:
            parser.error(
                f"No profile subdirectories found under {args.profiles_dir}. "
                "Specify --profiles, --include-modules, or a populated --profiles-dir."
            )

    excluded = list(dict.fromkeys(args.exclude_modules or []))
    if excluded:
        excluded_set = set(excluded)
        module_dirs = [d for d in module_dirs if d.name not in excluded_set]
        if not module_dirs:
            parser.error("All discovered modules were excluded via --exclude-modules.")

    entry_vas = [_parse_hex_va(v) for v in args.entry_vas] if args.entry_vas else None

    report = build_standalone_x64(
        module_dirs=module_dirs,
        out_dir=args.out_dir,
        exe_name=args.exe_name,
        launches=args.launches,
        entry_vas=entry_vas,
        max_auto_probes=args.max_auto_probes,
        iat_pe=args.iat_pe,
        compile_batch_size=args.compile_batch_size,
        widen_workers=args.widen_workers,
        skip_unwidenable=args.skip_unwidenable,
        excluded_modules=excluded,
        image_bridge_pe=args.image_bridge_pe,
        use_lld_link=args.use_lld_link,
        rewrite_direct_calls=args.rewrite_direct_calls,
        use_lto=args.lto,
        use_pch=args.use_pch,
        boot_bridge=args.boot_bridge,
        widen_mode=args.widen_mode,
        harden=args.harden,
        modernize_y2038=args.modernize_y2038,
        modernize_large_files=args.modernize_large_files,
        modernize_unicode=args.modernize_unicode,
        modernize_all=args.modernize_all,
    )
    payload = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
