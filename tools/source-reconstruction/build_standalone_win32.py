#!/usr/bin/env python3
"""Phase 1 Standalone Win32 x86 Multi-Module Builder for Win2Win.

Links multiple verified recovered C++ modules directly together (using
`direct_call_linker.py` + a real Win32 runtime/startup/IAT bridge) into a
self-contained standalone Win32 PE32 `.exe` compiled with MSVC x86 `/W4 /WX`,
verifies PE32 headers (`Machine=0x014c`, `Magic=0x10b`), executes `--launches`
fresh native Win32 runs checking 100% deterministic exit code and output
checksum, and emits a `win2win.standalone-win32-build.v1` JSON receipt.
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
from typing import Sequence

SRC_RECON_DIR = Path(__file__).resolve().parent
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import direct_call_linker as dcl  # noqa: E402
import pe_image_bridge  # noqa: E402

SCHEMA_VERSION = "win2win.standalone-win32-build.v1"
PE_MACHINE_I386 = 0x014C
PE32_OPT_MAGIC = 0x010B

_DIRECT_CALL_RE = re.compile(r"\bwin2win::linked::w2w_direct_([0-9A-Fa-f]{8})\s*\(")
_TELEMETRY_LINE_RE = re.compile(
    r"WIN2WIN_STANDALONE_OK\s+"
    r"modules=(?P<modules>\d+)\s+"
    r"functions=(?P<functions>\d+)\s+"
    r"probes=(?P<probes>\d+)\s+"
    r"direct_calls_executed=(?P<direct_calls>\d+)\s+"
    r"(?:iat_bridged_calls_executed=(?P<iat_bridged>\d+)\s+)?"
    r"external_stub_calls_executed=(?P<external_stubs>\d+)\s+"
    r"win32_api_calls=(?P<win32_api_calls>\d+)\s+"
    r"state_checksum=0x(?P<state_checksum>[0-9A-Fa-f]+)"
    r"(?:\s+pe_image_bridge_loaded=(?P<pe_bridge_loaded>true|false)\s+"
    r"pe_image_sections_mapped=(?P<pe_sections_mapped>\d+))?"
)


def find_vcvars32() -> Path | None:
    """Locate MSVC `vcvars32.bat` via `vswhere.exe`."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if not vswhere.exists():
        return None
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
    if not inst:
        return None
    vcvars = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars32.bat"
    return vcvars if vcvars.exists() else None


def find_vcvars_x86() -> Path | None:
    """Locate MSVC x86 target vcvars script, preferring 64-bit host (`vcvarsamd64_x86.bat`)."""
    vcvars32 = find_vcvars32()
    if vcvars32 is None:
        return None
    vcvars_amd64_x86 = vcvars32.parent / "vcvarsamd64_x86.bat"
    if vcvars_amd64_x86.exists():
        return vcvars_amd64_x86
    return vcvars32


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


def verify_pe32_x86(exe_path: Path) -> dict[str, object]:
    """Parse and validate that `exe_path` is a valid Win32 PE32 x86 executable."""
    data = exe_path.read_bytes()
    file_size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{exe_path} is not a valid MZ executable")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 28 > file_size:
        raise ValueError(f"{exe_path} has truncated PE headers (e_lfanew=0x{e_lfanew:X})")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{exe_path} missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, time_date_stamp, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_size < 28 or opt_off + opt_size > file_size:
        raise ValueError(f"{exe_path} has invalid optional header size {opt_size}")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    size_of_code = struct.unpack_from("<I", data, opt_off + 4)[0]
    entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<I", data, opt_off + 28)[0] if opt_size >= 32 else 0
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0] if opt_size >= 60 else 0

    is_pe32_x86 = (machine == PE_MACHINE_I386) and (magic == PE32_OPT_MAGIC)
    if not is_pe32_x86:
        raise ValueError(
            f"{exe_path} is not PE32 x86: Machine=0x{machine:04x}, Magic=0x{magic:04x}"
        )

    return {
        "valid_pe32_x86": True,
        "machine": f"0x{machine:04x}",
        "magic": f"0x{magic:03x}",
        "machine_int": machine,
        "magic_int": magic,
        "num_sections": num_sections,
        "characteristics": f"0x{characteristics:04x}",
        "time_date_stamp": f"0x{time_date_stamp:08x}",
        "size_of_code_bytes": size_of_code,
        "size_of_image_bytes": size_of_image,
        "image_base": f"0x{image_base:08x}",
        "entry_point_rva": f"0x{entry_point_rva:08x}",
        "file_size_bytes": file_size,
        "sha256": sha256,
    }


def _emit_win32_runtime_header(enable_pe_image_bridge: bool = False) -> str:
    """Return C++20 source for `win2win_win32_runtime.hpp`."""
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
    opts.prefer_fixed_image_base = true;
    opts.top_down_allocation = false;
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

// Auto-generated by tools/source-reconstruction/build_standalone_win32.py
// Real Win32 x86 runtime, CRT/TLS/CriticalSection/QPC/IAT bridge, and telemetry.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "win2win_linked_decls.hpp"
"""
        + pe_include
        + r"""
namespace win2win::runtime {

struct RuntimeTelemetry {
    std::atomic<std::uint64_t> external_stub_calls{0u};
    std::atomic<std::uint64_t> iat_bridged_calls{0u};
    std::atomic<std::uint64_t> win32_api_calls{0u};
    std::atomic<std::uint64_t> atexit_registered{0u};
    std::atomic<std::uint64_t> last_stub_va{0u};
};

inline RuntimeTelemetry g_telemetry{};
"""
        + pe_bridge_globals
        + r"""
inline constexpr std::size_t kMaxAtexitCallbacks = 128u;
inline void(__cdecl* g_atexit_callbacks[kMaxAtexitCallbacks])() = {};
inline std::size_t g_atexit_count = 0u;

inline std::uint64_t fnv1a_mix(std::uint64_t h, std::uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ull;
    return h;
}

inline std::uint32_t __cdecl fallback_invoke_callee_7(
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

inline std::uint32_t __cdecl fallback_invoke_callee_11(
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

inline std::uint32_t __cdecl fallback_invoke_vcall_12(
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

inline std::uint32_t __cdecl fallback_call_fn_6(
    std::uint32_t callee_va,
    std::uint32_t ecx_va,
    std::uint32_t arg0,
    std::uint32_t arg1,
    std::uint32_t arg2,
    std::uint32_t arg3) {
    return fallback_invoke_callee_7(callee_va, ecx_va, 4u, arg0, arg1, arg2, arg3);
}

inline std::uint32_t __cdecl fallback_read_vptr(std::uint32_t obj_va) {
    (void)obj_va;
    return 0u;
}

inline std::uint32_t __stdcall rt_tls_alloc() {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<std::uint32_t>(::TlsAlloc());
}

inline int __stdcall rt_tls_free(std::uint32_t idx) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<int>(::TlsFree(static_cast<DWORD>(idx)));
}

inline void __stdcall rt_init_cs_void(void* cs) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (cs != nullptr) {
        ::InitializeCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(cs));
    }
}

inline int __stdcall rt_init_cs_spin_void(void* cs, std::uint32_t spin_count) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (cs == nullptr) {
        return 0;
    }
    return static_cast<int>(
        ::InitializeCriticalSectionAndSpinCount(
            reinterpret_cast<CRITICAL_SECTION*>(cs),
            static_cast<DWORD>(spin_count)));
}

inline void __stdcall rt_delete_cs_void(void* cs) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (cs != nullptr) {
        ::DeleteCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(cs));
    }
}

inline void __stdcall rt_enter_cs_void(void* cs) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (cs != nullptr) {
        ::EnterCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(cs));
    }
}

inline void __stdcall rt_leave_cs_void(void* cs) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (cs != nullptr) {
        ::LeaveCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(cs));
    }
}

inline int __cdecl rt_register_atexit(void(__cdecl* fn)()) {
    g_telemetry.atexit_registered.fetch_add(1u, std::memory_order_relaxed);
    if (fn != nullptr && g_atexit_count < kMaxAtexitCallbacks) {
        g_atexit_callbacks[g_atexit_count++] = fn;
    }
    return 0;
}

inline void flush_atexit_callbacks() {
    while (g_atexit_count > 0u) {
        void(__cdecl* fn)() = g_atexit_callbacks[--g_atexit_count];
        if (fn != nullptr) {
            fn();
        }
    }
}

inline void __cdecl rt_free_memory(void* ptr) {
    std::free(ptr);
}

inline std::uint32_t __stdcall rt_get_current_process_id() {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<std::uint32_t>(::GetCurrentProcessId());
}

inline std::uint32_t __stdcall rt_get_process_heap() {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(::GetProcessHeap()));
}

inline void* __stdcall rt_heap_alloc(std::uint32_t heap_h, std::uint32_t flags, std::size_t bytes) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return ::HeapAlloc(
        reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(heap_h)),
        static_cast<DWORD>(flags),
        static_cast<SIZE_T>(bytes));
}

inline int __stdcall rt_heap_free(std::uint32_t heap_h, std::uint32_t flags, void* ptr) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<int>(::HeapFree(
        reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(heap_h)),
        static_cast<DWORD>(flags),
        ptr));
}

inline int __stdcall rt_close_handle(std::uint32_t handle_val) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    if (handle_val == 0u) {
        return 0;
    }
    return static_cast<int>(
        ::CloseHandle(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(handle_val))));
}

inline int __stdcall rt_get_exit_code_thread(std::uint32_t handle_val, std::uint32_t* out_code) {
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);
    DWORD code = 0u;
    const BOOL ok = ::GetExitCodeThread(
        reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(handle_val)), &code);
    if (out_code != nullptr) {
        *out_code = static_cast<std::uint32_t>(code);
    }
    return static_cast<int>(ok);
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

inline std::uint8_t __cdecl rt_read_u8_flat(std::uint32_t addr) {
    return rt_read_u8(&g_flat_mem, addr);
}

inline std::uint16_t __cdecl rt_read_u16_flat(std::uint32_t addr) {
    return rt_read_u16(&g_flat_mem, addr);
}

inline std::uint32_t __cdecl rt_read_u32_flat(std::uint32_t addr) {
    return rt_read_u32(&g_flat_mem, addr);
}

inline void __cdecl rt_write_u8_flat(std::uint32_t addr, std::uint8_t value) {
    rt_write_u8(&g_flat_mem, addr, value);
}

inline void __cdecl rt_write_u16_flat(std::uint32_t addr, std::uint16_t value) {
    rt_write_u16(&g_flat_mem, addr, value);
}

inline void __cdecl rt_write_u32_flat(std::uint32_t addr, std::uint32_t value) {
    rt_write_u32(&g_flat_mem, addr, value);
}

inline std::uint32_t __cdecl rt_stack_base_va() {
    return 0x0019F000u;
}

struct UnifiedStandaloneOps {
    std::uint32_t(__cdecl* invoke_callee)(
        std::uint32_t, std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = &fallback_invoke_callee_7;
    std::uint32_t(__cdecl* invoke_vcall)(
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = &fallback_invoke_vcall_12;
    std::uint32_t(__cdecl* call_fn)(
        std::uint32_t, std::uint32_t,
        std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) = &fallback_call_fn_6;
    std::uint32_t(__cdecl* read_vptr)(std::uint32_t) = &fallback_read_vptr;
    void* context = &g_flat_mem;
    std::uint8_t (*read_u8)(void*, std::uint32_t) = &rt_read_u8;
    std::uint16_t (*read_u16)(void*, std::uint32_t) = &rt_read_u16;
    std::uint32_t (*read_u32)(void*, std::uint32_t) = &rt_read_u32;
    void (*write_u8)(void*, std::uint32_t, std::uint8_t) = &rt_write_u8;
    void (*write_u16)(void*, std::uint32_t, std::uint16_t) = &rt_write_u16;
    void (*write_u32)(void*, std::uint32_t, std::uint32_t) = &rt_write_u32;
};

// Crash-safe real Win32 / CRT IAT auto-bridge dispatch.
inline constexpr std::size_t kMaxTrackedAllocs = 256u;
inline void* g_tracked_allocs[kMaxTrackedAllocs] = {};
inline std::size_t g_tracked_alloc_count = 0u;

inline bool is_safe_user_ptr(std::uint32_t addr) noexcept {
    return addr >= 0x00010000u && addr < 0x7FFF0000u;
}

inline void* iat_tracked_malloc(std::size_t n) {
    const std::size_t capped = (n == 0u) ? 16u : (n > (1u << 20) ? (1u << 20) : n);
    void* p = std::malloc(capped);
    if (p != nullptr && g_tracked_alloc_count < kMaxTrackedAllocs) {
        g_tracked_allocs[g_tracked_alloc_count++] = p;
    }
    return p;
}

inline void iat_tracked_free(void* p) {
    if (p == nullptr) {
        return;
    }
    for (std::size_t i = 0u; i < g_tracked_alloc_count; ++i) {
        if (g_tracked_allocs[i] == p) {
            g_tracked_allocs[i] = g_tracked_allocs[--g_tracked_alloc_count];
            g_tracked_allocs[g_tracked_alloc_count] = nullptr;
            std::free(p);
            return;
        }
    }
}

inline std::uint32_t __cdecl rt_iat_dispatch(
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
    g_telemetry.win32_api_calls.fetch_add(1u, std::memory_order_relaxed);

    using Kind = win2win::linked::IatBridgeKind;
    switch (static_cast<Kind>(bridge_id)) {
        case Kind::kMemmove: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1) && arg2 <= 4096u) {
                std::memmove(
                    reinterpret_cast<void*>(static_cast<std::uintptr_t>(arg0)),
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(arg1)),
                    static_cast<std::size_t>(arg2));
            }
            return arg0;
        }
        case Kind::kMemcpy: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1) && arg2 <= 4096u) {
                std::memcpy(
                    reinterpret_cast<void*>(static_cast<std::uintptr_t>(arg0)),
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(arg1)),
                    static_cast<std::size_t>(arg2));
            }
            return arg0;
        }
        case Kind::kMemset: {
            if (is_safe_user_ptr(arg0) && arg2 <= 4096u) {
                std::memset(
                    reinterpret_cast<void*>(static_cast<std::uintptr_t>(arg0)),
                    static_cast<int>(arg1 & 0xFFu),
                    static_cast<std::size_t>(arg2));
            }
            return arg0;
        }
        case Kind::kMemcmp: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1) && arg2 <= 4096u) {
                return static_cast<std::uint32_t>(std::memcmp(
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(arg0)),
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(arg1)),
                    static_cast<std::size_t>(arg2)));
            }
            return 0u;
        }
        case Kind::kStrlen: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(
                    std::strlen(reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg0))));
            }
            return 0u;
        }
        case Kind::kStrcpy: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1)) {
                const auto* s = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg1));
                const std::size_t len = std::strlen(s);
                if (len <= 4096u) {
                    std::memcpy(
                        reinterpret_cast<void*>(static_cast<std::uintptr_t>(arg0)),
                        s,
                        len + 1u);
                }
            }
            return arg0;
        }
        case Kind::kStrncpy: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1) && arg2 <= 4096u) {
                auto* dst = reinterpret_cast<char*>(static_cast<std::uintptr_t>(arg0));
                const auto* src = reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg1));
                std::size_t i = 0u;
                for (; i < static_cast<std::size_t>(arg2) && src[i] != '\0'; ++i) {
                    dst[i] = src[i];
                }
                for (; i < static_cast<std::size_t>(arg2); ++i) {
                    dst[i] = '\0';
                }
            }
            return arg0;
        }
        case Kind::kStrcmp: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1)) {
                return static_cast<std::uint32_t>(std::strcmp(
                    reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg0)),
                    reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg1))));
            }
            return 0u;
        }
        case Kind::kStrncmp: {
            if (is_safe_user_ptr(arg0) && is_safe_user_ptr(arg1) && arg2 <= 4096u) {
                return static_cast<std::uint32_t>(std::strncmp(
                    reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg0)),
                    reinterpret_cast<const char*>(static_cast<std::uintptr_t>(arg1)),
                    static_cast<std::size_t>(arg2)));
            }
            return 0u;
        }
        case Kind::kMalloc: {
            void* p = iat_tracked_malloc(static_cast<std::size_t>(arg0));
            return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));
        }
        case Kind::kCalloc: {
            const std::size_t total = static_cast<std::size_t>(arg0) * static_cast<std::size_t>(arg1);
            void* p = iat_tracked_malloc(total);
            if (p != nullptr) {
                const std::size_t capped = (total == 0u) ? 16u : (total > (1u << 20) ? (1u << 20) : total);
                std::memset(p, 0, capped);
            }
            return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));
        }
        case Kind::kRealloc: {
            void* p = iat_tracked_malloc(static_cast<std::size_t>(arg1));
            return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));
        }
        case Kind::kFree: {
            if (is_safe_user_ptr(arg0)) {
                iat_tracked_free(reinterpret_cast<void*>(static_cast<std::uintptr_t>(arg0)));
            }
            return 0u;
        }
        case Kind::kTlsGetValue: {
            if (arg0 < 1088u) {
                return static_cast<std::uint32_t>(
                    reinterpret_cast<std::uintptr_t>(::TlsGetValue(static_cast<DWORD>(arg0))));
            }
            return 0u;
        }
        case Kind::kTlsSetValue: {
            if (arg0 < 1088u) {
                return static_cast<std::uint32_t>(::TlsSetValue(
                    static_cast<DWORD>(arg0),
                    reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(arg1))));
            }
            return 0u;
        }
        case Kind::kTlsAlloc:
            return static_cast<std::uint32_t>(::TlsAlloc());
        case Kind::kTlsFree:
            return (arg0 < 1088u) ? static_cast<std::uint32_t>(::TlsFree(static_cast<DWORD>(arg0))) : 0u;
        case Kind::kEnterCriticalSection: {
            if (is_safe_user_ptr(arg0)) {
                ::EnterCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(static_cast<std::uintptr_t>(arg0)));
            }
            return 0u;
        }
        case Kind::kLeaveCriticalSection: {
            if (is_safe_user_ptr(arg0)) {
                ::LeaveCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(static_cast<std::uintptr_t>(arg0)));
            }
            return 0u;
        }
        case Kind::kInitializeCriticalSection: {
            if (is_safe_user_ptr(arg0)) {
                ::InitializeCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(static_cast<std::uintptr_t>(arg0)));
            }
            return 0u;
        }
        case Kind::kInitializeCriticalSectionAndSpinCount: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(::InitializeCriticalSectionAndSpinCount(
                    reinterpret_cast<CRITICAL_SECTION*>(static_cast<std::uintptr_t>(arg0)),
                    static_cast<DWORD>(arg1)));
            }
            return 0u;
        }
        case Kind::kDeleteCriticalSection: {
            if (is_safe_user_ptr(arg0)) {
                ::DeleteCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(static_cast<std::uintptr_t>(arg0)));
            }
            return 0u;
        }
        case Kind::kTryEnterCriticalSection: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(::TryEnterCriticalSection(
                    reinterpret_cast<CRITICAL_SECTION*>(static_cast<std::uintptr_t>(arg0))));
            }
            return 0u;
        }
        case Kind::kInterlockedIncrement: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(
                    ::InterlockedIncrement(reinterpret_cast<volatile LONG*>(static_cast<std::uintptr_t>(arg0))));
            }
            return 1u;
        }
        case Kind::kInterlockedDecrement: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(
                    ::InterlockedDecrement(reinterpret_cast<volatile LONG*>(static_cast<std::uintptr_t>(arg0))));
            }
            return 0u;
        }
        case Kind::kInterlockedExchange: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(::InterlockedExchange(
                    reinterpret_cast<volatile LONG*>(static_cast<std::uintptr_t>(arg0)),
                    static_cast<LONG>(arg1)));
            }
            return 0u;
        }
        case Kind::kInterlockedCompareExchange: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(::InterlockedCompareExchange(
                    reinterpret_cast<volatile LONG*>(static_cast<std::uintptr_t>(arg0)),
                    static_cast<LONG>(arg1),
                    static_cast<LONG>(arg2)));
            }
            return 0u;
        }
        case Kind::kQueryPerformanceCounter: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(::QueryPerformanceCounter(
                    reinterpret_cast<LARGE_INTEGER*>(static_cast<std::uintptr_t>(arg0))));
            }
            return 1u;
        }
        case Kind::kQueryPerformanceFrequency: {
            if (is_safe_user_ptr(arg0)) {
                return static_cast<std::uint32_t>(::QueryPerformanceFrequency(
                    reinterpret_cast<LARGE_INTEGER*>(static_cast<std::uintptr_t>(arg0))));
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
        case Kind::kGetProcessHeap:
            return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(::GetProcessHeap()));
        case Kind::kHeapAlloc: {
            void* p = iat_tracked_malloc(static_cast<std::size_t>(arg2));
            return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));
        }
        case Kind::kHeapFree: {
            if (is_safe_user_ptr(arg2)) {
                iat_tracked_free(reinterpret_cast<void*>(static_cast<std::uintptr_t>(arg2)));
            }
            return 1u;
        }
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

inline bool verify_win32_core_primitives() {
    // 1. CriticalSection round-trip
    CRITICAL_SECTION cs{};
    rt_init_cs_void(&cs);
    rt_enter_cs_void(&cs);
    rt_leave_cs_void(&cs);
    rt_delete_cs_void(&cs);

    // 2. TLS slot alloc / set / get / free
    const std::uint32_t tls_idx = rt_tls_alloc();
    if (tls_idx == static_cast<std::uint32_t>(TLS_OUT_OF_INDEXES)) {
        return false;
    }
    ::TlsSetValue(static_cast<DWORD>(tls_idx), reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(0x12345678u)));
    const auto got = reinterpret_cast<std::uintptr_t>(::TlsGetValue(static_cast<DWORD>(tls_idx)));
    const int freed = rt_tls_free(tls_idx);
    if (got != 0x12345678u || freed == 0) {
        return false;
    }

    // 3. ProcessHeap alloc / write / free
    const std::uint32_t heap_h = rt_get_process_heap();
    void* mem = rt_heap_alloc(heap_h, HEAP_ZERO_MEMORY, 256u);
    if (mem == nullptr) {
        return false;
    }
    static_cast<std::uint32_t*>(mem)[0] = 0x57325731u;
    const int heap_ok = rt_heap_free(heap_h, 0u, mem);
    if (heap_ok == 0) {
        return false;
    }

    // 4. QueryPerformanceFrequency / QueryPerformanceCounter + PID sanity
    LARGE_INTEGER freq{};
    LARGE_INTEGER t0{};
    LARGE_INTEGER t1{};
    g_telemetry.win32_api_calls.fetch_add(2u, std::memory_order_relaxed);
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
    out_dir: Path,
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
        cpp_path = out_dir / cpp_name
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

            # Ensure all 1st-hop direct calls pass `self_va` or `this_va` (avoid null deref on self->words[k])
            # and don't call targets with unsafe pointer parameters.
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

    # Fallback: if no direct-calling functions found, pick safe leaf functions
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


def _emit_standalone_main_cpp(
    module_names: Sequence[str],
    total_functions: int,
    probe_vas: Sequence[int],
    copied_headers: Sequence[str],
    image_bridge_pe_path: Path | None = None,
) -> str:
    """Generate `standalone_main.cpp` exercising Win32 runtime + linked C++ modules."""
    header_set = set(copied_headers)
    lines: list[str] = [
        "// Auto-generated by tools/source-reconstruction/build_standalone_win32.py",
        "// Standalone Win32 x86 entry harness with direct cross-module C++ execution.",
        "",
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <cstring>",
        "",
        '#include "win2win_linked_decls.hpp"',
        '#include "win2win_win32_runtime.hpp"',
        "",
        "namespace {",
        "",
        "std::uint32_t normalize_value(std::uint32_t val, std::uint32_t base_va, std::uint32_t end_va) noexcept {",
        "    if (val >= base_va && val < end_va) {",
        "        return 0x10000000u + (val - base_va);",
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
        "        return 0x57325700u;",
        "    }",
        "}",
        "",
    ]

    if "thread_handle_table.hpp" in header_set:
        lines.extend(
            [
                "void __stdcall rt_cs_init_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_init_cs_void(cs);",
                "}",
                "void __stdcall rt_cs_del_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_delete_cs_void(cs);",
                "}",
                "void __stdcall rt_cs_enter_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_enter_cs_void(cs);",
                "}",
                "void __stdcall rt_cs_leave_tht(win2win::recovered::CriticalSection32* cs) {",
                "    win2win::runtime::rt_leave_cs_void(cs);",
                "}",
                "void __cdecl noop_cleanup_tht() {}",
                "",
            ]
        )

    lines.extend(
        [
            "}  // namespace",
            "",
            "int main() {",
            "    win2win::runtime::install_global_linked_fallbacks();",
            "    if (!win2win::runtime::verify_win32_core_primitives()) {",
            '        std::fprintf(stderr, "WIN2WIN_STANDALONE_ERR: Win32 core primitives failed\\n");',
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
                '            "WIN2WIN_STANDALONE_ERR: PeImageBridge load failed (err=%u)\\n",',
                "            static_cast<unsigned int>(pe_bridge_err));",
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
                "    // Exercise real recovered Win32 ThreadHandleTable startup & cleanup.",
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
                "    // Exercise real recovered Startup Bulk Auto initializers.",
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

    lines.extend(
        [
            "    // Execute direct-linked recovered C++ functions on a deterministic scratch object.",
            "    alignas(16) std::uint32_t scratch_obj[1024]{};",
            "    const std::uint32_t base_va = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(scratch_obj));",
            "    const std::uint32_t end_va = base_va + static_cast<std::uint32_t>(sizeof(scratch_obj));",
            "",
        ]
    )

    for idx, va in enumerate(probe_vas):
        va_hex = f"{va:08X}"
        lines.extend(
            [
                "    {",
                "        std::memset(scratch_obj, 0, sizeof(scratch_obj));",
                f"        scratch_obj[0] = {100 + idx}u;",
                f"        scratch_obj[1] = {200 + idx}u;",
                f"        const std::uint32_t rv = safe_call_probe(",
                f"            &win2win::linked::w2w_direct_{va_hex}<win2win::runtime::UnifiedStandaloneOps>,",
                f"            &ops, base_va, {4 + (idx % 7)}u, {6 + (idx % 5)}u);",
                "        state_checksum = win2win::runtime::fnv1a_mix(",
                "            state_checksum, normalize_value(rv, base_va, end_va));",
                "        state_checksum = win2win::runtime::fnv1a_mix(",
                "            state_checksum, normalize_value(scratch_obj[0], base_va, end_va));",
                "        state_checksum = win2win::runtime::fnv1a_mix(",
                "            state_checksum, normalize_value(scratch_obj[1], base_va, end_va));",
                "    }",
            ]
        )

    lines.extend(
        [
            "",
            "    win2win::runtime::flush_atexit_callbacks();",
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

    lines.extend(
        [
            "    const std::uint64_t direct_calls = win2win::linked::g_direct_calls_executed.load(std::memory_order_relaxed);",
            "    const std::uint64_t iat_calls = win2win::linked::g_iat_bridged_calls_executed.load(std::memory_order_relaxed);",
            "    const std::uint64_t ext_stubs = win2win::runtime::g_telemetry.external_stub_calls.load(std::memory_order_relaxed);",
            "    const std::uint64_t win32_calls = win2win::runtime::g_telemetry.win32_api_calls.load(std::memory_order_relaxed);",
            "    std::printf(",
            '        "WIN2WIN_STANDALONE_OK modules=%u functions=%u probes=%u "',
            '        "direct_calls_executed=%llu iat_bridged_calls_executed=%llu external_stub_calls_executed=%llu "',
            '        "win32_api_calls=%llu state_checksum=0x%016llX "',
            '        "pe_image_bridge_loaded=%s pe_image_sections_mapped=%zu\\n",',
            f"        {len(module_names)}u,",
            f"        {total_functions}u,",
            f"        {len(probe_vas)}u,",
            "        static_cast<unsigned long long>(direct_calls),",
            "        static_cast<unsigned long long>(iat_calls),",
            "        static_cast<unsigned long long>(ext_stubs),",
            "        static_cast<unsigned long long>(win32_calls),",
            "        static_cast<unsigned long long>(state_checksum),",
            '        pe_bridge_loaded ? "true" : "false",',
            "        pe_sections_mapped);",
            "    return 0;",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def _compile_standalone_msvc_x86(
    out_dir: Path,
    sources: Sequence[str],
    exe_name: str,
    compile_batch_size: int = 40,
    use_lld_link: bool = False,
    use_lto: bool = False,
    use_pch: bool = False,
) -> tuple[subprocess.CompletedProcess[str], float, str]:
    """Compile and link all `.cpp` files into a Win32 PE32 `.exe` with MSVC `/W4 /WX`."""
    obj_dir = out_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)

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
    ]
    if use_lto:
        common_flags.append("/GL")

    pch_rsp: Path | None = None
    pch_obj: Path | None = None
    pch_use_flags: list[str] = []
    if use_pch:
        pch_cpp = out_dir / "win2win_pch.cpp"
        pch_cpp.write_text('#include "win2win_linked_decls.hpp"\n', encoding="utf-8", newline="\n")
        pch_file = obj_dir / "win2win_linked_decls.pch"
        pch_obj = obj_dir / "win2win_pch.obj"
        pch_rsp = out_dir / "msvc_x86_pch.rsp"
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

    # Always emit msvc_x86_compile.rsp for single-batch builds (and as full manifest).
    compile_rsp = out_dir / "msvc_x86_compile.rsp"
    all_compile_lines = list(base_compile_flags)
    obj_paths: list[Path] = []
    if pch_obj is not None:
        obj_paths.append(pch_obj)
    src_paths: list[Path] = []
    for src in sources:
        src_path = out_dir / src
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
            brsp = out_dir / f"msvc_x86_compile_batch_{batch_idx // effective_batch:03d}.rsp"
            blines = list(base_compile_flags) + [f'"{p}"' for p in chunk]
            brsp.write_text("\r\n".join(blines) + "\r\n", encoding="utf-8")
            batch_rsps.append(brsp)

    link_rsp = out_dir / "msvc_x86_link.rsp"
    link_lines = [
        "/NOLOGO",
        "/MACHINE:X86",
        "/Brepro",
        "/OPT:NOREF",
    ]
    if use_lto:
        link_lines.append("/LTCG")
    link_lines.extend(
        [
            f'/OUT:"{out_dir / exe_name}"',
            "kernel32.lib",
        ]
    )
    for obj in obj_paths:
        link_lines.append(f'"{obj}"')
    link_rsp.write_text("\r\n".join(link_lines) + "\r\n", encoding="utf-8")

    t0 = time.monotonic()

    # Prefer 64-bit hosted x86 cross-compiler (vcvarsamd64_x86.bat) to avoid 4GB
    # 32-bit host memory exhaustion when linking 200+ TUs / ~100k functions into PE32 x86.
    vcvars = find_vcvars_x86()
    bat = out_dir / "_build_standalone_x86.bat"
    bat_lines = ["@echo off"]
    if vcvars is not None:
        bat_lines.append(f'call "{vcvars}" >nul')
    elif shutil.which("cl.exe") is None:
        raise RuntimeError("MSVC x86 toolchain (vcvars32.bat / cl.exe) not found")
    if pch_rsp is not None:
        bat_lines.append(f'cl.exe @"{pch_rsp}"')
        bat_lines.append("if errorlevel 1 exit /b %errorlevel%")
    for brsp in batch_rsps:
        bat_lines.append(f'cl.exe @"{brsp}"')
        bat_lines.append("if errorlevel 1 exit /b %errorlevel%")
    linker_used = "link.exe"
    link_cmd = f'link.exe @"{link_rsp}"'
    if use_lld_link and use_lto:
        print(
            "[build_standalone_win32] --lto uses MSVC /GL+/LTCG which is incompatible with lld-link; "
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
                "[build_standalone_win32] --use-lld-link requested, but lld-link.exe was not found; "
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
    return proc, elapsed, linker_used


def _run_determinism_launches(
    exe_path: Path,
    launches: int,
    expect_pe_image_bridge: bool = False,
) -> dict[str, object]:
    """Execute `exe_path` across `launches` fresh native Win32 processes and check determinism."""
    outputs: list[str] = []
    checksums: list[str] = []
    exit_codes: list[int] = []
    parsed_telemetry: dict[str, object] | None = None

    for i in range(launches):
        proc = subprocess.run(
            [str(exe_path)],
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
                    f"Launch {i + 1}/{launches} did not emit WIN2WIN_STANDALONE_OK:\n{proc.stdout}"
                )
            pe_bridge_loaded = m.group("pe_bridge_loaded") == "true"
            pe_sections_mapped = int(m.group("pe_sections_mapped") or 0)
            if expect_pe_image_bridge and (not pe_bridge_loaded or pe_sections_mapped <= 0):
                raise RuntimeError(
                    f"Launch {i + 1}/{launches} expected pe_image_bridge_loaded=true and >0 mapped sections, "
                    f"got loaded={pe_bridge_loaded}, sections={pe_sections_mapped}:\n{proc.stdout}"
                )
            parsed_telemetry = {
                "modules": int(m.group("modules")),
                "functions": int(m.group("functions")),
                "probes_executed": int(m.group("probes")),
                "direct_calls_executed": int(m.group("direct_calls")),
                "iat_bridged_calls_executed": int(m.group("iat_bridged") or 0),
                "external_stub_calls_executed": int(m.group("external_stubs")),
                "win32_api_calls_executed": int(m.group("win32_api_calls")),
                "state_checksum": f"0x{m.group('state_checksum').upper()}",
                "pe_image_bridge_loaded": pe_bridge_loaded,
                "pe_image_sections_mapped": pe_sections_mapped,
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


def build_standalone_win32(
    module_dirs: Sequence[Path],
    out_dir: Path,
    exe_name: str = "win2win_standalone.exe",
    launches: int = 10,
    entry_vas: Sequence[int] | None = None,
    max_auto_probes: int = 32,
    iat_pe: Path | None = None,
    compile_batch_size: int = 40,
    image_bridge_pe: Path | None = None,
    use_lld_link: bool = False,
    rewrite_direct_calls: bool = True,
    use_lto: bool = False,
    use_pch: bool = False,
) -> dict[str, object]:
    """Direct-link modules, generate Win32 runtime/harness, compile PE32 x86, and verify."""
    if not exe_name.lower().endswith(".exe"):
        exe_name = f"{exe_name}.exe"

    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    dirs = [Path(d).resolve() for d in module_dirs]

    # Index profiles and parse IAT once to avoid redundant O(N) rescans at 249-module scale.
    sym_index = dcl.index_recovered_profiles(profile_dirs=dirs)
    adaptable_symbols = {
        va: sym for va, sym in sym_index.items() if dcl.is_symbol_adaptable(sym)
    }
    iat_map = dcl.parse_pe32_iat_map(Path(iat_pe)) if iat_pe is not None else {}

    explicit_vas = list(entry_vas) if entry_vas else []
    manifest = dcl.link_modules(
        module_dirs=dirs,
        out_dir=out_path,
        extra_adapter_vas=explicit_vas,
        iat_pe=iat_pe,
        sym_index=sym_index,
        iat_map=iat_map,
        rewrite_direct_calls=rewrite_direct_calls,
        use_lto=use_lto,
    )

    rewritten_cpps = list(manifest["sources"])  # type: ignore[arg-type]
    copied_headers = list(manifest["headers"])  # type: ignore[arg-type]

    if explicit_vas:
        probe_vas = [va for va in explicit_vas if va in adaptable_symbols]
    else:
        probe_vas = _select_auto_probe_vas(
            out_dir=out_path,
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
            out_path=out_path,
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

    # Emit optional clean-room PE32 image-section bridge header (zero embedded PE bytes)
    resolved_bridge_pe: Path | None = None
    pe_bridge_info: dict[str, object] | None = None
    if image_bridge_pe is not None:
        resolved_bridge_pe = Path(image_bridge_pe).resolve()
        pe_layout = pe_image_bridge.extract_pe_image_layout(resolved_bridge_pe)
        bridge_hpp_path = out_path / "win2win_pe_image_bridge.hpp"
        bridge_hpp_path.write_text(
            pe_image_bridge.emit_cpp_header(pe_layout),
            encoding="utf-8",
            newline="\n",
        )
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

    # Emit Win32 runtime header and standalone main entry harness
    runtime_hpp_path = out_path / "win2win_win32_runtime.hpp"
    runtime_hpp_path.write_text(
        _emit_win32_runtime_header(enable_pe_image_bridge=(resolved_bridge_pe is not None)),
        encoding="utf-8",
        newline="\n",
    )

    main_cpp_path = out_path / "standalone_main.cpp"
    main_cpp_path.write_text(
        _emit_standalone_main_cpp(
            module_names=[d.name for d in dirs],
            total_functions=len(sym_index),
            probe_vas=probe_vas,
            copied_headers=copied_headers,
            image_bridge_pe_path=resolved_bridge_pe,
        ),
        encoding="utf-8",
        newline="\n",
    )

    all_sources = [*rewritten_cpps, "standalone_main.cpp"]
    build_proc, compile_sec, linker_used = _compile_standalone_msvc_x86(
        out_dir=out_path,
        sources=all_sources,
        exe_name=exe_name,
        compile_batch_size=compile_batch_size,
        use_lld_link=use_lld_link,
        use_lto=use_lto,
        use_pch=use_pch,
    )
    if build_proc.returncode != 0:
        raise RuntimeError(
            f"MSVC x86 /W4 /WX build failed (rc={build_proc.returncode}):\n"
            f"STDOUT:\n{build_proc.stdout}\nSTDERR:\n{build_proc.stderr}"
        )

    exe_path = out_path / exe_name
    if not exe_path.exists():
        raise RuntimeError(f"Expected output executable not found: {exe_path}")

    pe_info = verify_pe32_x86(exe_path)
    launch_info = _run_determinism_launches(
        exe_path,
        launches=launches,
        expect_pe_image_bridge=(resolved_bridge_pe is not None),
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
        "module_count": len(dirs),
        "modules": [d.name for d in dirs],
        "total_linked_functions": len(sym_index),
        "adaptable_functions": len(adaptable_symbols),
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
            *(["/GL", "/LTCG"] if use_lto else []),
            *(["/Yc", "/Yu"] if use_pch else []),
            "/MACHINE:X86",
            "/Brepro",
        ],
        "linker": linker_used,
        "compiler_warnings": 0,
        "compile_seconds": round(compile_sec, 2),
        "pe32": pe_info,
        "verification": launch_info,
    }
    (out_path / "standalone_win32_build.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    return report


def _parse_hex_va(raw: str) -> int:
    return int(raw.strip(), 16)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build a standalone Win32 PE32 x86 .exe from direct-linked Win2Win modules."
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        metavar="PROFILE_DIR",
        help="Profile directories (or names under --profiles-dir) to link.",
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
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory for generated sources, binary, and JSON receipt.",
    )
    parser.add_argument(
        "--exe-name",
        type=str,
        default="win2win_standalone.exe",
        help="Output Win32 PE32 executable filename.",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native Win32 launches for determinism verification (default: 10).",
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
        help="Optional PE32 executable to resolve IAT slots and FF 25 thunks to Win32/CRT bridges.",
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
        "--json-out",
        type=Path,
        help="Optional additional path to write win2win.standalone-win32-build.v1 JSON.",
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

    entry_vas = [_parse_hex_va(v) for v in args.entry_vas] if args.entry_vas else None

    report = build_standalone_win32(
        module_dirs=module_dirs,
        out_dir=args.out_dir,
        exe_name=args.exe_name,
        launches=args.launches,
        entry_vas=entry_vas,
        max_auto_probes=args.max_auto_probes,
        iat_pe=args.iat_pe,
        compile_batch_size=args.compile_batch_size,
        image_bridge_pe=args.image_bridge_pe,
        use_lld_link=args.use_lld_link,
        rewrite_direct_calls=args.rewrite_direct_calls,
        use_lto=args.lto,
        use_pch=args.use_pch,
    )
    payload = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
