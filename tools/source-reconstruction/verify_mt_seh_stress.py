"""Tier 2 SEH4 / __CxxFrameHandler3 & Multithreaded Job-System Contention Stress Verifier.

Compiles and executes a standalone Win32 PE32/i386 native C++ stress harness
linked directly against `hybrid_loader/hybrid_detour.cpp` (strictly CI-portable;
does not require BFBC2Game.exe or any external game binary).

Verifies:
  1. Live 5-byte E9 JMP detour installation via `DetourRegistry` across multiple
     calling conventions (`__cdecl`, `__stdcall`, `__fastcall`) + fail-closed
     prefix mismatch rejection.
  2. 8 concurrent Win32 worker threads executing 100,000+ detoured calls under
     heavy contention with exact atomic hit accounting (`total_recovered_hits`,
     `total_fallback_hits`), per-thread `TlsAlloc`/`TlsSetValue`/`TlsGetValue`
     isolation, and bit-exact return values.
  3. Cross-boundary C++ exceptions (`throw`/`catch`, `__CxxFrameHandler3`)
     unwinding cleanly through single and chained detoured frames while running
     all RAII destructors (both single-threaded and across all 8 worker threads).
  4. Win32 SEH4 (`__try`/`__except` + `__try`/`__finally` local unwind)
     containment of `EXCEPTION_ACCESS_VIOLATION` (0xC0000005) and
     `EXCEPTION_INT_DIVIDE_BY_ZERO` (0xC0000094) raised inside detoured
     functions without corrupting detour tables, TLS, or telemetry.
  5. Clean `DetourRegistry::uninstall_all()` prologue restoration and
     `win2win.hybrid-telemetry.v1` JSON schema verification.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import classify_widths  # noqa: E402

HYBRID_LOADER_DIR = SCRIPT_DIR / "hybrid_loader"
HYBRID_DETOUR_CPP = HYBRID_LOADER_DIR / "hybrid_detour.cpp"
HYBRID_DETOUR_HPP = HYBRID_LOADER_DIR / "hybrid_detour.hpp"

REPORT_SCHEMA = "win2win.mt-seh-stress-report.v1"
TELEMETRY_SCHEMA = "win2win.hybrid-telemetry.v1"

DEFAULT_THREADS = 8
DEFAULT_CALLS_PER_THREAD = 16000
DEFAULT_FALLBACK_PER_THREAD = 2000
DEFAULT_CPP_EH_PER_THREAD = 250
DEFAULT_SEH_AV_PER_THREAD = 250
DEFAULT_SEH_DIV0_PER_THREAD = 250

STRESS_HARNESS_CPP = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "hybrid_detour.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

constexpr std::uint32_t kThreadMagic = 0x57325754u; // "W2WT"
constexpr std::uint32_t kOriginalSentinelCdecl = 0xDEAD0001u;
constexpr std::uint32_t kOriginalSentinelStdcall = 0xDEAD0002u;
constexpr std::uint32_t kOriginalSentinelFastcall = 0xDEAD0003u;
constexpr std::uint32_t kOriginalSentinelCppEh = 0xDEAD0004u;
constexpr std::uint32_t kOriginalSentinelSehAv = 0xDEAD0005u;
constexpr std::uint32_t kOriginalSentinelSehDiv0 = 0xDEAD0006u;
constexpr std::uint32_t kOriginalSentinelChained = 0xDEAD0007u;

win2win::hybrid::DetourRegistry g_registry;
DWORD g_tls_index = TLS_OUT_OF_INDEXES;

int g_hook_cdecl = -1;
int g_hook_stdcall = -1;
int g_hook_fastcall = -1;
int g_hook_cpp_eh = -1;
int g_hook_chained_eh = -1;
int g_hook_seh_av = -1;
int g_hook_seh_div0 = -1;

volatile long g_raii_inner_dtors = 0;
volatile long g_raii_outer_dtors = 0;
volatile long g_seh_finally_runs = 0;
volatile long g_tls_mismatch_errors = 0;
volatile long g_value_mismatch_errors = 0;
volatile long g_eh_mismatch_errors = 0;
volatile long g_seh_mismatch_errors = 0;

volatile std::uint32_t g_anti_fold_sink = 0;

struct ThreadContext {
    std::uint32_t magic;
    std::uint32_t thread_index;
    std::uint32_t calls_per_thread;
    std::uint32_t fallback_per_thread;
    std::uint32_t cpp_eh_per_thread;
    std::uint32_t seh_av_per_thread;
    std::uint32_t seh_div0_per_thread;
    std::uint32_t observed_tls_calls;
    std::uint32_t observed_cpp_catches;
    std::uint32_t observed_seh_av_catches;
    std::uint32_t observed_seh_div0_catches;
    std::uint32_t local_checksum;
    HANDLE start_event;
};

struct DetourException {
    std::uint32_t code;
    std::uint32_t thread_index;
    std::uint32_t payload;
};

struct RaiiUnwindGuard {
    volatile long* counter;
    explicit RaiiUnwindGuard(volatile long* c) noexcept : counter(c) {}
    ~RaiiUnwindGuard() noexcept {
        InterlockedIncrement(counter);
    }
    RaiiUnwindGuard(const RaiiUnwindGuard&) = delete;
    RaiiUnwindGuard& operator=(const RaiiUnwindGuard&) = delete;
};

std::uint32_t expected_cdecl_value(std::uint32_t a, std::uint32_t b, std::uint32_t tid) noexcept {
    return ((a * 2654435761u) ^ (b + 0x9E3779B9u)) + (tid * 0x10001u);
}

std::uint32_t expected_stdcall_value(std::uint32_t a, std::uint32_t b, std::uint32_t tid) noexcept {
    return ((a << 5) | (a >> 27)) ^ (b * 0x45D9F3Bu) ^ (tid + 0x55AA1122u);
}

std::uint32_t expected_fastcall_value(std::uint32_t a, std::uint32_t b, std::uint32_t tid) noexcept {
    return (a ^ (b * 0x27D4EB2Du)) + ((tid + 1u) * 0x7F4A7C15u);
}

std::uint32_t expected_fallback_value(std::uint32_t a, std::uint32_t tid) noexcept {
    return (a ^ 0xF00DBA5Eu) + (tid * 17u);
}

// ---------------------------------------------------------------------------
// Original target functions (distinct bodies >= 16 bytes, noinline, no ICF).
// ---------------------------------------------------------------------------

__declspec(noinline) std::uint32_t __cdecl target_cdecl_job(std::uint32_t a, std::uint32_t b) {
    volatile std::uint32_t x = a ^ 0x11111111u;
    volatile std::uint32_t y = b + 0x22222222u;
    g_anti_fold_sink = x ^ y;
    return kOriginalSentinelCdecl + (x & 0u) + (y & 0u);
}

__declspec(noinline) std::uint32_t __stdcall target_stdcall_job(std::uint32_t a, std::uint32_t b) {
    volatile std::uint32_t x = a + 0x33333333u;
    volatile std::uint32_t y = b ^ 0x44444444u;
    g_anti_fold_sink = x + y;
    return kOriginalSentinelStdcall + (x & 0u) + (y & 0u);
}

__declspec(noinline) std::uint32_t __fastcall target_fastcall_job(std::uint32_t a, std::uint32_t b) {
    volatile std::uint32_t x = a ^ 0x55555555u;
    volatile std::uint32_t y = b + 0x66666666u;
    g_anti_fold_sink = x - y;
    return kOriginalSentinelFastcall + (x & 0u) + (y & 0u);
}

__declspec(noinline) std::uint32_t __cdecl target_cpp_throw(std::uint32_t code, std::uint32_t payload) {
    volatile std::uint32_t x = code + 0x77777777u;
    volatile std::uint32_t y = payload ^ 0x88888888u;
    g_anti_fold_sink = x ^ y;
    return kOriginalSentinelCppEh + (x & 0u) + (y & 0u);
}

__declspec(noinline) std::uint32_t __cdecl target_chained_cpp_throw(std::uint32_t code, std::uint32_t payload) {
    volatile std::uint32_t x = code ^ 0x99999999u;
    volatile std::uint32_t y = payload + 0xAAAAAAAAu;
    g_anti_fold_sink = x + y;
    return kOriginalSentinelChained + (x & 0u) + (y & 0u);
}

__declspec(noinline) std::uint32_t __cdecl target_seh_av(volatile std::uint32_t* ptr) {
    volatile std::uint32_t x = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(ptr)) ^ 0xBBBBBBBBu;
    g_anti_fold_sink = x;
    return kOriginalSentinelSehAv + (x & 0u);
}

__declspec(noinline) std::uint32_t __cdecl target_seh_div0(std::uint32_t numerator, volatile std::uint32_t divisor) {
    volatile std::uint32_t x = numerator + 0xCCCCCCCCu;
    volatile std::uint32_t y = divisor ^ 0xDDDDDDDDu;
    g_anti_fold_sink = x ^ y;
    return kOriginalSentinelSehDiv0 + (x & 0u) + (y & 0u);
}

__declspec(noinline) std::uint32_t __cdecl fallback_unhooked_job(std::uint32_t a, std::uint32_t tid) {
    g_registry.record_fallback_hit();
    return expected_fallback_value(a, tid);
}

// ---------------------------------------------------------------------------
// Detour replacement functions (executed via 5-byte E9 JMP from targets).
// ---------------------------------------------------------------------------

ThreadContext* checked_tls_context() noexcept {
    auto* ctx = static_cast<ThreadContext*>(TlsGetValue(g_tls_index));
    if (!ctx || ctx->magic != kThreadMagic) {
        InterlockedIncrement(&g_tls_mismatch_errors);
        return nullptr;
    }
    ctx->observed_tls_calls += 1u;
    return ctx;
}

std::uint32_t __cdecl replacement_cdecl_job(std::uint32_t a, std::uint32_t b) {
    g_registry.record_hit(g_hook_cdecl);
    ThreadContext* ctx = checked_tls_context();
    const std::uint32_t tid = ctx ? ctx->thread_index : 0xFFFFFFFFu;
    return expected_cdecl_value(a, b, tid);
}

std::uint32_t __stdcall replacement_stdcall_job(std::uint32_t a, std::uint32_t b) {
    g_registry.record_hit(g_hook_stdcall);
    ThreadContext* ctx = checked_tls_context();
    const std::uint32_t tid = ctx ? ctx->thread_index : 0xFFFFFFFFu;
    return expected_stdcall_value(a, b, tid);
}

std::uint32_t __fastcall replacement_fastcall_job(std::uint32_t a, std::uint32_t b) {
    g_registry.record_hit(g_hook_fastcall);
    ThreadContext* ctx = checked_tls_context();
    const std::uint32_t tid = ctx ? ctx->thread_index : 0xFFFFFFFFu;
    return expected_fastcall_value(a, b, tid);
}

std::uint32_t __cdecl replacement_cpp_throw(std::uint32_t code, std::uint32_t payload) {
    g_registry.record_hit(g_hook_cpp_eh);
    RaiiUnwindGuard inner_guard(&g_raii_inner_dtors);
    ThreadContext* ctx = checked_tls_context();
    const std::uint32_t tid = ctx ? ctx->thread_index : 0xFFFFFFFFu;
    throw DetourException{code, tid, payload ^ (tid * 0x101u)};
}

using TargetCppThrowFn = std::uint32_t(__cdecl*)(std::uint32_t, std::uint32_t);
volatile TargetCppThrowFn g_call_cpp_throw = &target_cpp_throw;

std::uint32_t __cdecl replacement_chained_cpp_throw(std::uint32_t code, std::uint32_t payload) {
    g_registry.record_hit(g_hook_chained_eh);
    RaiiUnwindGuard outer_guard(&g_raii_outer_dtors);
    return g_call_cpp_throw(code, payload);
}

std::uint32_t __cdecl replacement_seh_av(volatile std::uint32_t* ptr) {
    g_registry.record_hit(g_hook_seh_av);
    ThreadContext* ctx = checked_tls_context();
    std::uint32_t val = 0u;
    __try {
        // Trigger hardware access violation when ptr == nullptr.
        val = *ptr + (ctx ? ctx->thread_index : 0u);
    } __finally {
        InterlockedIncrement(&g_seh_finally_runs);
    }
    return val;
}

std::uint32_t __cdecl replacement_seh_div0(std::uint32_t numerator, volatile std::uint32_t divisor) {
    g_registry.record_hit(g_hook_seh_div0);
    ThreadContext* ctx = checked_tls_context();
    std::uint32_t result = 0u;
    __try {
        // Trigger hardware integer divide-by-zero when divisor == 0.
        result = (numerator / divisor) + (ctx ? ctx->thread_index : 0u);
    } __finally {
        InterlockedIncrement(&g_seh_finally_runs);
    }
    return result;
}

// Volatile function pointers prevent devirtualization/inlining of detoured calls.
using CdeclJobFn = std::uint32_t(__cdecl*)(std::uint32_t, std::uint32_t);
using StdcallJobFn = std::uint32_t(__stdcall*)(std::uint32_t, std::uint32_t);
using FastcallJobFn = std::uint32_t(__fastcall*)(std::uint32_t, std::uint32_t);
using SehAvFn = std::uint32_t(__cdecl*)(volatile std::uint32_t*);
using SehDiv0Fn = std::uint32_t(__cdecl*)(std::uint32_t, volatile std::uint32_t);

volatile CdeclJobFn g_call_cdecl = &target_cdecl_job;
volatile StdcallJobFn g_call_stdcall = &target_stdcall_job;
volatile FastcallJobFn g_call_fastcall = &target_fastcall_job;
volatile TargetCppThrowFn g_call_chained_cpp_throw = &target_chained_cpp_throw;
volatile SehAvFn g_call_seh_av = &target_seh_av;
volatile SehDiv0Fn g_call_seh_div0 = &target_seh_div0;

// ---------------------------------------------------------------------------
// Dedicated SEH4 containment wrappers (no C++ unwindable objects in scope).
// ---------------------------------------------------------------------------

__declspec(noinline) bool invoke_seh_av_contained(DWORD* out_code) noexcept {
    DWORD caught = 0;
    volatile std::uint32_t* null_ptr = nullptr;
    __try {
        volatile std::uint32_t v = g_call_seh_av(null_ptr);
        g_anti_fold_sink = v;
        return false;
    } __except (
        (caught = GetExceptionCode()) == EXCEPTION_ACCESS_VIOLATION
            ? EXCEPTION_EXECUTE_HANDLER
            : EXCEPTION_CONTINUE_SEARCH) {
        if (out_code) {
            *out_code = caught;
        }
        return true;
    }
}

__declspec(noinline) bool invoke_seh_div0_contained(std::uint32_t numerator, DWORD* out_code) noexcept {
    DWORD caught = 0;
    volatile std::uint32_t zero = 0u;
    __try {
        volatile std::uint32_t v = g_call_seh_div0(numerator, zero);
        g_anti_fold_sink = v;
        return false;
    } __except (
        (caught = GetExceptionCode()) == EXCEPTION_INT_DIVIDE_BY_ZERO
            ? EXCEPTION_EXECUTE_HANDLER
            : EXCEPTION_CONTINUE_SEARCH) {
        if (out_code) {
            *out_code = caught;
        }
        return true;
    }
}

// ---------------------------------------------------------------------------
// Dedicated C++ EH (__CxxFrameHandler3) wrapper.
// ---------------------------------------------------------------------------

__declspec(noinline) bool invoke_cpp_eh_contained(
    std::uint32_t code,
    std::uint32_t payload,
    std::uint32_t expected_tid) noexcept {
    try {
        RaiiUnwindGuard caller_guard(&g_raii_outer_dtors);
        volatile std::uint32_t v = g_call_chained_cpp_throw(code, payload);
        g_anti_fold_sink = v;
        return false;
    } catch (const DetourException& ex) {
        const std::uint32_t expected_payload = payload ^ (expected_tid * 0x101u);
        return ex.code == code && ex.thread_index == expected_tid && ex.payload == expected_payload;
    } catch (...) {
        return false;
    }
}

// ---------------------------------------------------------------------------
// Worker thread entry point (8 concurrent job-system threads).
// ---------------------------------------------------------------------------

DWORD WINAPI worker_thread_proc(LPVOID param) {
    auto* ctx = static_cast<ThreadContext*>(param);
    if (!TlsSetValue(g_tls_index, ctx)) {
        InterlockedIncrement(&g_tls_mismatch_errors);
        return 1u;
    }

    // Wait on start barrier so all 8 threads contend simultaneously.
    WaitForSingleObject(ctx->start_event, INFINITE);

    const std::uint32_t tid = ctx->thread_index;
    std::uint32_t checksum = 0u;

    // 1. High-volume detoured calls across all three x86 calling conventions.
    for (std::uint32_t i = 0; i < ctx->calls_per_thread; ++i) {
        const std::uint32_t a = (tid << 20) ^ (i * 1315423911u + 7u);
        const std::uint32_t b = (i * 2654435761u) ^ (tid + 0x12345u);
        std::uint32_t got = 0u;
        std::uint32_t want = 0u;
        const std::uint32_t lane = i % 3u;
        if (lane == 0u) {
            got = g_call_cdecl(a, b);
            want = expected_cdecl_value(a, b, tid);
        } else if (lane == 1u) {
            got = g_call_stdcall(a, b);
            want = expected_stdcall_value(a, b, tid);
        } else {
            got = g_call_fastcall(a, b);
            want = expected_fastcall_value(a, b, tid);
        }
        if (got != want) {
            InterlockedIncrement(&g_value_mismatch_errors);
        }
        checksum ^= got;
    }

    // 2. Concurrent fallback path hits.
    for (std::uint32_t i = 0; i < ctx->fallback_per_thread; ++i) {
        const std::uint32_t a = (tid << 16) ^ i;
        const std::uint32_t got = fallback_unhooked_job(a, tid);
        const std::uint32_t want = expected_fallback_value(a, tid);
        if (got != want) {
            InterlockedIncrement(&g_value_mismatch_errors);
        }
        checksum ^= got;
    }

    // 3. Concurrent cross-boundary C++ exceptions (__CxxFrameHandler3).
    for (std::uint32_t i = 0; i < ctx->cpp_eh_per_thread; ++i) {
        const std::uint32_t code = 0xE0000000u + (tid << 12) + i;
        const std::uint32_t payload = 0xCAFE0000u ^ (i * 0x1003u);
        if (invoke_cpp_eh_contained(code, payload, tid)) {
            ctx->observed_cpp_catches += 1u;
        } else {
            InterlockedIncrement(&g_eh_mismatch_errors);
        }
    }

    // 4. Concurrent Win32 SEH4 access-violation containment across detoured frame.
    for (std::uint32_t i = 0; i < ctx->seh_av_per_thread; ++i) {
        DWORD code = 0;
        if (invoke_seh_av_contained(&code) && code == EXCEPTION_ACCESS_VIOLATION) {
            ctx->observed_seh_av_catches += 1u;
        } else {
            InterlockedIncrement(&g_seh_mismatch_errors);
        }
    }

    // 5. Concurrent Win32 SEH4 divide-by-zero containment across detoured frame.
    for (std::uint32_t i = 0; i < ctx->seh_div0_per_thread; ++i) {
        DWORD code = 0;
        if (invoke_seh_div0_contained(0x1000u + i, &code) && code == EXCEPTION_INT_DIVIDE_BY_ZERO) {
            ctx->observed_seh_div0_catches += 1u;
        } else {
            InterlockedIncrement(&g_seh_mismatch_errors);
        }
    }

    // Verify TLS slot remained intact throughout the entire stress run.
    auto* verify_ctx = static_cast<ThreadContext*>(TlsGetValue(g_tls_index));
    if (verify_ctx != ctx || verify_ctx->magic != kThreadMagic || verify_ctx->thread_index != tid) {
        InterlockedIncrement(&g_tls_mismatch_errors);
    }

    ctx->local_checksum = checksum;
    return 0u;
}

int install_checked(const char* name, std::uintptr_t target, void* replacement) noexcept {
    std::uint8_t prefix[5]{};
    std::memcpy(prefix, reinterpret_cast<const void*>(target), sizeof(prefix));
    win2win::hybrid::HookSpec spec{};
    spec.name = name;
    spec.target_address = target;
    spec.replacement = replacement;
    spec.expected_prefix = prefix;
    spec.expected_prefix_len = sizeof(prefix);
    return g_registry.install(spec);
}

bool verify_jmp_intact(int hook_index) noexcept {
    if (hook_index < 0 || static_cast<std::size_t>(hook_index) >= g_registry.count()) {
        return false;
    }
    const auto& rec = g_registry.record(static_cast<std::size_t>(hook_index));
    if (!rec.installed) {
        return false;
    }
    const auto* code = reinterpret_cast<const std::uint8_t*>(rec.target_address);
    return code[0] == 0xE9u;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 8) {
        std::fprintf(
            stderr,
            "Usage: %s <telemetry.json> <threads> <calls_per_thread> <fallback_per_thread> "
            "<cpp_eh_per_thread> <seh_av_per_thread> <seh_div0_per_thread>\n",
            argv[0]);
        return 2;
    }

    const char* telemetry_path = argv[1];
    const std::uint32_t num_threads = static_cast<std::uint32_t>(std::strtoul(argv[2], nullptr, 10));
    const std::uint32_t calls_per_thread = static_cast<std::uint32_t>(std::strtoul(argv[3], nullptr, 10));
    const std::uint32_t fallback_per_thread = static_cast<std::uint32_t>(std::strtoul(argv[4], nullptr, 10));
    const std::uint32_t cpp_eh_per_thread = static_cast<std::uint32_t>(std::strtoul(argv[5], nullptr, 10));
    const std::uint32_t seh_av_per_thread = static_cast<std::uint32_t>(std::strtoul(argv[6], nullptr, 10));
    const std::uint32_t seh_div0_per_thread = static_cast<std::uint32_t>(std::strtoul(argv[7], nullptr, 10));

    if (num_threads == 0u || num_threads > 64u) {
        std::fprintf(stderr, "Invalid thread count: %u\n", num_threads);
        return 3;
    }

    // 1. Pre-detour baseline: verify targets return their original sentinels.
    const bool pre_detour_ok =
        (g_call_cdecl(1u, 2u) == kOriginalSentinelCdecl) &&
        (g_call_stdcall(1u, 2u) == kOriginalSentinelStdcall) &&
        (g_call_fastcall(1u, 2u) == kOriginalSentinelFastcall) &&
        (g_call_cpp_throw(1u, 2u) == kOriginalSentinelCppEh) &&
        (g_call_chained_cpp_throw(1u, 2u) == kOriginalSentinelChained) &&
        (g_call_seh_av(nullptr) == kOriginalSentinelSehAv) &&
        (g_call_seh_div0(10u, 0u) == kOriginalSentinelSehDiv0);

    // 2. Fail-closed prefix mismatch check: inverted prefix must be rejected (-1).
    std::uint8_t wrong_prefix[5]{};
    std::memcpy(wrong_prefix, reinterpret_cast<const void*>(&target_cdecl_job), sizeof(wrong_prefix));
    wrong_prefix[0] ^= 0xFFu;
    win2win::hybrid::HookSpec bad_spec{};
    bad_spec.name = "bad_prefix_should_reject";
    bad_spec.target_address = reinterpret_cast<std::uintptr_t>(&target_cdecl_job);
    bad_spec.replacement = reinterpret_cast<void*>(&replacement_cdecl_job);
    bad_spec.expected_prefix = wrong_prefix;
    bad_spec.expected_prefix_len = sizeof(wrong_prefix);
    const bool fail_closed_prefix_rejected = (g_registry.install(bad_spec) == -1);

    // 3. Install all 7 live detours.
    g_hook_cdecl = install_checked(
        "target_cdecl_job",
        reinterpret_cast<std::uintptr_t>(&target_cdecl_job),
        reinterpret_cast<void*>(&replacement_cdecl_job));
    g_hook_stdcall = install_checked(
        "target_stdcall_job",
        reinterpret_cast<std::uintptr_t>(&target_stdcall_job),
        reinterpret_cast<void*>(&replacement_stdcall_job));
    g_hook_fastcall = install_checked(
        "target_fastcall_job",
        reinterpret_cast<std::uintptr_t>(&target_fastcall_job),
        reinterpret_cast<void*>(&replacement_fastcall_job));
    g_hook_cpp_eh = install_checked(
        "target_cpp_throw",
        reinterpret_cast<std::uintptr_t>(&target_cpp_throw),
        reinterpret_cast<void*>(&replacement_cpp_throw));
    g_hook_chained_eh = install_checked(
        "target_chained_cpp_throw",
        reinterpret_cast<std::uintptr_t>(&target_chained_cpp_throw),
        reinterpret_cast<void*>(&replacement_chained_cpp_throw));
    g_hook_seh_av = install_checked(
        "target_seh_av",
        reinterpret_cast<std::uintptr_t>(&target_seh_av),
        reinterpret_cast<void*>(&replacement_seh_av));
    g_hook_seh_div0 = install_checked(
        "target_seh_div0",
        reinterpret_cast<std::uintptr_t>(&target_seh_div0),
        reinterpret_cast<void*>(&replacement_seh_div0));

    const bool all_hooks_installed =
        (g_hook_cdecl >= 0) && (g_hook_stdcall >= 0) && (g_hook_fastcall >= 0) &&
        (g_hook_cpp_eh >= 0) && (g_hook_chained_eh >= 0) &&
        (g_hook_seh_av >= 0) && (g_hook_seh_div0 >= 0) &&
        (g_registry.count() == 7u);

    g_tls_index = TlsAlloc();
    if (g_tls_index == TLS_OUT_OF_INDEXES) {
        std::fprintf(stderr, "TlsAlloc failed\n");
        return 4;
    }

    HANDLE start_event = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    if (!start_event) {
        TlsFree(g_tls_index);
        std::fprintf(stderr, "CreateEventA failed\n");
        return 5;
    }

    ThreadContext contexts[64]{};
    HANDLE threads[64]{};

    for (std::uint32_t t = 0; t < num_threads; ++t) {
        contexts[t].magic = kThreadMagic;
        contexts[t].thread_index = t;
        contexts[t].calls_per_thread = calls_per_thread;
        contexts[t].fallback_per_thread = fallback_per_thread;
        contexts[t].cpp_eh_per_thread = cpp_eh_per_thread;
        contexts[t].seh_av_per_thread = seh_av_per_thread;
        contexts[t].seh_div0_per_thread = seh_div0_per_thread;
        contexts[t].start_event = start_event;
        threads[t] = CreateThread(nullptr, 0, &worker_thread_proc, &contexts[t], 0, nullptr);
        if (!threads[t]) {
            std::fprintf(stderr, "CreateThread failed for worker %u\n", t);
            return 6;
        }
    }

    // Release all worker threads simultaneously.
    SetEvent(start_event);
    const DWORD wait_rc = WaitForMultipleObjects(num_threads, threads, TRUE, 120000u);
    const bool all_threads_joined = (wait_rc == WAIT_OBJECT_0);

    bool all_thread_exit_zero = true;
    std::uint64_t total_tls_calls = 0u;
    std::uint64_t total_cpp_catches = 0u;
    std::uint64_t total_seh_av_catches = 0u;
    std::uint64_t total_seh_div0_catches = 0u;
    for (std::uint32_t t = 0; t < num_threads; ++t) {
        DWORD exit_code = 1u;
        if (!GetExitCodeThread(threads[t], &exit_code) || exit_code != 0u) {
            all_thread_exit_zero = false;
        }
        CloseHandle(threads[t]);
        total_tls_calls += contexts[t].observed_tls_calls;
        total_cpp_catches += contexts[t].observed_cpp_catches;
        total_seh_av_catches += contexts[t].observed_seh_av_catches;
        total_seh_div0_catches += contexts[t].observed_seh_div0_catches;
    }
    CloseHandle(start_event);
    TlsFree(g_tls_index);

    // 4. Verify detour tables are completely intact after concurrent stress + EH/SEH.
    const bool detours_intact_post_stress =
        verify_jmp_intact(g_hook_cdecl) &&
        verify_jmp_intact(g_hook_stdcall) &&
        verify_jmp_intact(g_hook_fastcall) &&
        verify_jmp_intact(g_hook_cpp_eh) &&
        verify_jmp_intact(g_hook_chained_eh) &&
        verify_jmp_intact(g_hook_seh_av) &&
        verify_jmp_intact(g_hook_seh_div0);

    // 5. Write hybrid telemetry JSON while hooks are active.
    const bool telemetry_written = g_registry.write_telemetry_json(telemetry_path);

    // 6. Uninstall all detours and verify original pre-detour behavior is restored.
    g_registry.uninstall_all();
    const bool post_uninstall_restored =
        (g_call_cdecl(1u, 2u) == kOriginalSentinelCdecl) &&
        (g_call_stdcall(1u, 2u) == kOriginalSentinelStdcall) &&
        (g_call_fastcall(1u, 2u) == kOriginalSentinelFastcall) &&
        (g_call_cpp_throw(1u, 2u) == kOriginalSentinelCppEh) &&
        (g_call_chained_cpp_throw(1u, 2u) == kOriginalSentinelChained) &&
        (g_call_seh_av(nullptr) == kOriginalSentinelSehAv) &&
        (g_call_seh_div0(10u, 0u) == kOriginalSentinelSehDiv0);

    // Expected exact counts.
    const std::uint64_t expected_job_calls =
        static_cast<std::uint64_t>(num_threads) * static_cast<std::uint64_t>(calls_per_thread);
    const std::uint64_t expected_fallback_hits =
        static_cast<std::uint64_t>(num_threads) * static_cast<std::uint64_t>(fallback_per_thread);
    const std::uint64_t expected_cpp_eh =
        static_cast<std::uint64_t>(num_threads) * static_cast<std::uint64_t>(cpp_eh_per_thread);
    const std::uint64_t expected_seh_av =
        static_cast<std::uint64_t>(num_threads) * static_cast<std::uint64_t>(seh_av_per_thread);
    const std::uint64_t expected_seh_div0 =
        static_cast<std::uint64_t>(num_threads) * static_cast<std::uint64_t>(seh_div0_per_thread);

    // Chained C++ throw hits BOTH g_hook_chained_eh and g_hook_cpp_eh per throw.
    const std::uint64_t expected_recovered_hits =
        expected_job_calls + (2u * expected_cpp_eh) + expected_seh_av + expected_seh_div0;
    // TLS is checked in cdecl/stdcall/fastcall + inner cpp_throw + seh_av + seh_div0.
    const std::uint64_t expected_tls_calls =
        expected_job_calls + expected_cpp_eh + expected_seh_av + expected_seh_div0;
    // Outer RAII guard runs in invoke_cpp_eh_contained AND replacement_chained_cpp_throw (2x).
    const std::uint64_t expected_raii_outer = 2u * expected_cpp_eh;
    const std::uint64_t expected_raii_inner = expected_cpp_eh;
    const std::uint64_t expected_seh_finally = expected_seh_av + expected_seh_div0;

    std::uint64_t observed_recovered_hits = 0u;
    for (std::size_t i = 0; i < g_registry.count(); ++i) {
        observed_recovered_hits += static_cast<std::uint64_t>(g_registry.record(i).hits);
    }
    const std::uint64_t observed_fallback_hits = static_cast<std::uint64_t>(g_registry.fallback_hits());

    const bool all_passed =
        pre_detour_ok &&
        fail_closed_prefix_rejected &&
        all_hooks_installed &&
        all_threads_joined &&
        all_thread_exit_zero &&
        detours_intact_post_stress &&
        telemetry_written &&
        post_uninstall_restored &&
        (g_tls_mismatch_errors == 0) &&
        (g_value_mismatch_errors == 0) &&
        (g_eh_mismatch_errors == 0) &&
        (g_seh_mismatch_errors == 0) &&
        (observed_recovered_hits == expected_recovered_hits) &&
        (observed_fallback_hits == expected_fallback_hits) &&
        (total_tls_calls == expected_tls_calls) &&
        (total_cpp_catches == expected_cpp_eh) &&
        (total_seh_av_catches == expected_seh_av) &&
        (total_seh_div0_catches == expected_seh_div0) &&
        (static_cast<std::uint64_t>(g_raii_inner_dtors) == expected_raii_inner) &&
        (static_cast<std::uint64_t>(g_raii_outer_dtors) == expected_raii_outer) &&
        (static_cast<std::uint64_t>(g_seh_finally_runs) == expected_seh_finally);

    std::printf(
        "{\n"
        "  \"is_32bit\": %s,\n"
        "  \"threads\": %u,\n"
        "  \"pre_detour_ok\": %s,\n"
        "  \"fail_closed_prefix_rejected\": %s,\n"
        "  \"all_hooks_installed\": %s,\n"
        "  \"all_threads_joined\": %s,\n"
        "  \"all_thread_exit_zero\": %s,\n"
        "  \"detours_intact_post_stress\": %s,\n"
        "  \"telemetry_written\": %s,\n"
        "  \"post_uninstall_restored\": %s,\n"
        "  \"expected_recovered_hits\": %llu,\n"
        "  \"observed_recovered_hits\": %llu,\n"
        "  \"expected_fallback_hits\": %llu,\n"
        "  \"observed_fallback_hits\": %llu,\n"
        "  \"expected_tls_calls\": %llu,\n"
        "  \"observed_tls_calls\": %llu,\n"
        "  \"expected_cpp_catches\": %llu,\n"
        "  \"observed_cpp_catches\": %llu,\n"
        "  \"expected_raii_inner_dtors\": %llu,\n"
        "  \"observed_raii_inner_dtors\": %ld,\n"
        "  \"expected_raii_outer_dtors\": %llu,\n"
        "  \"observed_raii_outer_dtors\": %ld,\n"
        "  \"expected_seh_av_catches\": %llu,\n"
        "  \"observed_seh_av_catches\": %llu,\n"
        "  \"expected_seh_div0_catches\": %llu,\n"
        "  \"observed_seh_div0_catches\": %llu,\n"
        "  \"expected_seh_finally_runs\": %llu,\n"
        "  \"observed_seh_finally_runs\": %ld,\n"
        "  \"tls_mismatch_errors\": %ld,\n"
        "  \"value_mismatch_errors\": %ld,\n"
        "  \"eh_mismatch_errors\": %ld,\n"
        "  \"seh_mismatch_errors\": %ld,\n"
        "  \"all_passed\": %s\n"
        "}\n",
        (sizeof(void*) == 4u) ? "true" : "false",
        num_threads,
        pre_detour_ok ? "true" : "false",
        fail_closed_prefix_rejected ? "true" : "false",
        all_hooks_installed ? "true" : "false",
        all_threads_joined ? "true" : "false",
        all_thread_exit_zero ? "true" : "false",
        detours_intact_post_stress ? "true" : "false",
        telemetry_written ? "true" : "false",
        post_uninstall_restored ? "true" : "false",
        static_cast<unsigned long long>(expected_recovered_hits),
        static_cast<unsigned long long>(observed_recovered_hits),
        static_cast<unsigned long long>(expected_fallback_hits),
        static_cast<unsigned long long>(observed_fallback_hits),
        static_cast<unsigned long long>(expected_tls_calls),
        static_cast<unsigned long long>(total_tls_calls),
        static_cast<unsigned long long>(expected_cpp_eh),
        static_cast<unsigned long long>(total_cpp_catches),
        static_cast<unsigned long long>(expected_raii_inner),
        g_raii_inner_dtors,
        static_cast<unsigned long long>(expected_raii_outer),
        g_raii_outer_dtors,
        static_cast<unsigned long long>(expected_seh_av),
        static_cast<unsigned long long>(total_seh_av_catches),
        static_cast<unsigned long long>(expected_seh_div0),
        static_cast<unsigned long long>(total_seh_div0_catches),
        static_cast<unsigned long long>(expected_seh_finally),
        g_seh_finally_runs,
        g_tls_mismatch_errors,
        g_value_mismatch_errors,
        g_eh_mismatch_errors,
        g_seh_mismatch_errors,
        all_passed ? "true" : "false");

    return all_passed ? 0 : 1;
}
"""


def capture_vcvars32_env() -> dict[str, str]:
    """Capture the MSVC x86 build environment via vcvars32.bat if cl.exe is not in PATH."""
    if shutil.which("cl.exe") is not None:
        return dict(os.environ)
    vcvars = classify_widths.find_vcvars("x86")
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".cmd",
        prefix="w2w_mt_seh_env_",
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


def inspect_pe32(exe_path: Path) -> dict[str, Any]:
    """Verify the built stress executable is a valid Win32 PE32/i386 image."""
    with pefile.PE(str(exe_path), fast_load=True) as pe:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
    return {
        "machine_raw": machine,
        "magic_raw": magic,
        "is_i386": machine == 0x14C,
        "is_pe32": magic == 0x10B,
    }


def compile_stress_harness(out_dir: Path, env: dict[str, str]) -> Path:
    """Emit and compile the standalone Win32 x86 MT + SEH4 / C++ EH stress executable."""
    out_dir.mkdir(parents=True, exist_ok=True)
    src_path = out_dir / "mt_seh_stress.cpp"
    src_path.write_text(STRESS_HARNESS_CPP.lstrip("\n"), encoding="utf-8")
    exe_path = out_dir / "mt_seh_stress.exe"

    cl_exe = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path")) or "cl.exe"
    cmd = [
        cl_exe,
        "/nologo",
        "/std:c++17",
        "/O2",
        "/Oy-",
        "/W4",
        "/WX",
        "/EHsc",
        "/MT",
        f"/I{HYBRID_LOADER_DIR}",
        str(src_path),
        str(HYBRID_DETOUR_CPP),
        f"/Fe{exe_path}",
        "/link",
        "/MACHINE:X86",
        "/INCREMENTAL:NO",
        "/OPT:NOICF",
        "/Brepro",
        "kernel32.lib",
    ]
    res = subprocess.run(
        cmd,
        cwd=out_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if res.returncode != 0 or not exe_path.is_file():
        raise RuntimeError(
            f"MSVC x86 compilation failed (rc={res.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return exe_path


def run_stress_verification(
    out_dir: Path,
    *,
    threads: int = DEFAULT_THREADS,
    calls_per_thread: int = DEFAULT_CALLS_PER_THREAD,
    fallback_per_thread: int = DEFAULT_FALLBACK_PER_THREAD,
    cpp_eh_per_thread: int = DEFAULT_CPP_EH_PER_THREAD,
    seh_av_per_thread: int = DEFAULT_SEH_AV_PER_THREAD,
    seh_div0_per_thread: int = DEFAULT_SEH_DIV0_PER_THREAD,
    launches: int = 3,
) -> dict[str, Any]:
    """Compile and execute the Tier 2 MT + SEH4 / __CxxFrameHandler3 stress harness."""
    env = capture_vcvars32_env()
    exe_path = compile_stress_harness(out_dir, env)
    pe_info = inspect_pe32(exe_path)
    if not (pe_info["is_i386"] and pe_info["is_pe32"]):
        raise RuntimeError(f"Expected PE32/i386 binary, got: {pe_info}")

    launch_results: list[dict[str, Any]] = []
    all_passed = True

    for idx in range(launches):
        telemetry_path = out_dir / f"telemetry_launch_{idx}.json"
        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                str(exe_path),
                str(telemetry_path),
                str(threads),
                str(calls_per_thread),
                str(fallback_per_thread),
                str(cpp_eh_per_thread),
                str(seh_av_per_thread),
                str(seh_div0_per_thread),
            ],
            cwd=out_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Stress harness launch {idx} failed (rc={proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        harness_data = json.loads(proc.stdout)
        if not telemetry_path.is_file():
            raise RuntimeError(f"Missing telemetry JSON at {telemetry_path}")
        telemetry_data = json.loads(telemetry_path.read_text(encoding="utf-8"))

        telemetry_ok = (
            telemetry_data.get("schema") == TELEMETRY_SCHEMA
            and telemetry_data.get("hooks_registered") == 7
            and telemetry_data.get("hooks_active") == 7
            and telemetry_data.get("total_recovered_hits") == harness_data["expected_recovered_hits"]
            and telemetry_data.get("total_fallback_hits") == harness_data["expected_fallback_hits"]
            and len(telemetry_data.get("hooks", [])) == 7
            and all(h.get("installed") is True and h.get("hits", 0) > 0 for h in telemetry_data["hooks"])
        )
        launch_ok = bool(harness_data.get("all_passed")) and telemetry_ok
        if not launch_ok:
            all_passed = False

        launch_results.append(
            {
                "launch": idx,
                "elapsed_ms": elapsed_ms,
                "passed": launch_ok,
                "telemetry_ok": telemetry_ok,
                "harness": harness_data,
                "telemetry": telemetry_data,
            }
        )

    report = {
        "schema": REPORT_SCHEMA,
        "executable": str(exe_path),
        "executable_sha256": sha256(exe_path.read_bytes()).hexdigest(),
        "pe": pe_info,
        "config": {
            "threads": threads,
            "calls_per_thread": calls_per_thread,
            "fallback_per_thread": fallback_per_thread,
            "cpp_eh_per_thread": cpp_eh_per_thread,
            "seh_av_per_thread": seh_av_per_thread,
            "seh_div0_per_thread": seh_div0_per_thread,
            "launches": launches,
        },
        "launches": launches,
        "launch_results": launch_results,
        "all_passed": all_passed,
    }
    report_path = out_dir / "mt-seh-stress-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output directory for compiled binary, telemetry, and JSON report (default: temp dir)",
    )
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS)
    parser.add_argument("--calls-per-thread", type=int, default=DEFAULT_CALLS_PER_THREAD)
    parser.add_argument("--fallback-per-thread", type=int, default=DEFAULT_FALLBACK_PER_THREAD)
    parser.add_argument("--cpp-eh-per-thread", type=int, default=DEFAULT_CPP_EH_PER_THREAD)
    parser.add_argument("--seh-av-per-thread", type=int, default=DEFAULT_SEH_AV_PER_THREAD)
    parser.add_argument("--seh-div0-per-thread", type=int, default=DEFAULT_SEH_DIV0_PER_THREAD)
    parser.add_argument("--launches", type=int, default=3)
    args = parser.parse_args(argv)

    if args.out is not None:
        report = run_stress_verification(
            args.out.resolve(),
            threads=args.threads,
            calls_per_thread=args.calls_per_thread,
            fallback_per_thread=args.fallback_per_thread,
            cpp_eh_per_thread=args.cpp_eh_per_thread,
            seh_av_per_thread=args.seh_av_per_thread,
            seh_div0_per_thread=args.seh_div0_per_thread,
            launches=args.launches,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="w2w_mt_seh_stress_") as tmp:
            report = run_stress_verification(
                Path(tmp),
                threads=args.threads,
                calls_per_thread=args.calls_per_thread,
                fallback_per_thread=args.fallback_per_thread,
                cpp_eh_per_thread=args.cpp_eh_per_thread,
                seh_av_per_thread=args.seh_av_per_thread,
                seh_div0_per_thread=args.seh_div0_per_thread,
                launches=args.launches,
            )

    first = report["launch_results"][0]["harness"]
    print(
        f"MT+SEH4 stress verification {'PASSED' if report['all_passed'] else 'FAILED'}: "
        f"{report['config']['threads']} threads x {report['launches']} launches, "
        f"recovered_hits={first['observed_recovered_hits']}, "
        f"fallback_hits={first['observed_fallback_hits']}, "
        f"cpp_eh={first['observed_cpp_catches']}, "
        f"seh_av={first['observed_seh_av_catches']}, "
        f"seh_div0={first['observed_seh_div0_catches']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
