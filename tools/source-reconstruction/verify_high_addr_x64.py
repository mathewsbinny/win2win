"""High-address (>4 GB / MEM_TOP_DOWN) native x64 torture verifier.

Widens selected recovered Win2Win C++ profiles (`havok_mopp_assembler`,
`frostbite_math_and_io`, `frostbite_memory_and_streams`, `thread_handle_table`)
with `widen_x64.py`, compiles them together with a native AMD64 PE32+ torture
harness using MSVC x64 (`vcvars64.bat`, `/O2 /W4 /WX`), verifies the PE header
(`Machine == 0x8664`, `Magic == 0x20B`) via `pefile`, and executes every
widened x64 function with ALL heap/object/input/output buffers allocated above
`0x1'0000'0000` (4 GB) via `VirtualAlloc(..., MEM_RESERVE | MEM_COMMIT |
MEM_TOP_DOWN, PAGE_READWRITE)` (with explicit high-address fallback probing).

Every single buffer is hard-asserted to satisfy `(uintptr_t)ptr >= 0x100000000ULL`,
so any silent 32-bit pointer truncation crashes immediately and deterministically.

Includes a built-in `--self-test` negative probe that allocates a >4 GB buffer,
deliberately truncates its pointer via `(uint32_t)(uintptr_t)ptr`, dereferences
the truncated address inside Win32 SEH (`__try`/`__except`), and proves it
triggers `EXCEPTION_ACCESS_VIOLATION` (`0xC0000005`) deterministically.

Emits a `win2win.high-addr-x64.v1` JSON report.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.high-addr-x64.v1"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B
HIGH_ADDR_THRESHOLD = 0x1_0000_0000
EXCEPTION_ACCESS_VIOLATION = 0xC0000005

DEFAULT_PROFILES: tuple[str, ...] = (
    "havok_mopp_assembler",
    "frostbite_math_and_io",
    "frostbite_memory_and_streams",
    "thread_handle_table",
)

PROFILE_REGISTRY: dict[str, dict[str, Any]] = {
    "havok_mopp_assembler": {
        "module": "havok_mopp_assembler",
        "sources": [
            PROFILES_DIR / "havok_mopp_assembler" / "havok_mopp_assembler.hpp",
            PROFILES_DIR / "havok_mopp_assembler" / "havok_mopp_assembler.cpp",
        ],
        "fixed_wire_structs": [
            "MoppCodeInfo32",
            "MoppNodeBounds32",
            "HkpMoppDefaultAssembler32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP",
    },
    "frostbite_math_and_io": {
        "module": "frostbite_math_and_io",
        "sources": [
            PROFILES_DIR / "frostbite_math_and_io" / "frostbite_math_and_io.hpp",
            PROFILES_DIR / "frostbite_math_and_io" / "frostbite_math_and_io.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteMathIoVec3",
            "FrostbiteMathIoVec4",
            "FrostbiteMathIoMat4",
            "FrostbiteMathIoMat3x4",
            "FrostbiteMathIoLinearTransform",
            "FrostbiteMathIoAxisAlignedBox",
            "FrostbiteMathIoCStringSlot32",
            "FrostbiteMathIoHashResult32",
            "FrostbiteMathIoGuid32",
            "FrostbiteMathIoGuidStream32",
            "FrostbiteMathIoBitStream32",
            "FrostbiteMathIoBitStreamHandle32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO",
    },
    "frostbite_memory_and_streams": {
        "module": "frostbite_memory_and_streams",
        "sources": [
            PROFILES_DIR / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.hpp",
            PROFILES_DIR / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.cpp",
        ],
        "fixed_wire_structs": [
            "FrostbiteCoreFixedBuffer32",
            "FrostbiteCoreIdOwner32",
            "FrostbiteCoreUniqueIdSet64_32",
            "FrostbiteCoreBitArray32",
            "FrostbiteCorePoolHeader32",
            "FrostbiteCorePoolState32",
            "FrostbiteCoreFieldKey13_32",
            "FrostbiteCoreStringBuilder32",
            "FrostbiteCoreBitStream32",
            "FrostbiteCoreBitStreamHandle32",
            "FrostbiteCoreHashTable32",
            "FrostbiteCoreStringRange32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS",
    },
    "thread_handle_table": {
        "module": "thread_handle_table",
        "sources": [
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.hpp",
            PROFILES_DIR / "thread_handle_table" / "thread_handle_table.cpp",
        ],
        "fixed_wire_structs": [
            "CriticalSection32",
            "ThreadHandleTable32",
        ],
        "define": "W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE",
    },
}


HIGH_ADDR_DRIVER_SOURCE = r"""#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP
#include "havok_mopp_assembler.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO
#include "frostbite_math_and_io.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS
#include "frostbite_memory_and_streams.hpp"
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE
#include "thread_handle_table.hpp"
#endif

using namespace win2win::recovered;

namespace {

static_assert(sizeof(void*) == 8, "High-address torture harness must compile as 64-bit AMD64");
static_assert(sizeof(std::uintptr_t) == 8, "uintptr_t must be 64-bit");

constexpr std::uintptr_t kHighAddrThreshold = 0x100000000ULL;
constexpr std::uintptr_t kExplicitProbeBase = 0x0000010000000000ULL;
constexpr std::uintptr_t kExplicitProbeStep = 0x0000000100000000ULL;
constexpr std::size_t kExplicitProbeAttempts = 64u;

struct HighAllocStats {
    std::uint64_t alloc_count = 0;
    std::uint64_t free_count = 0;
    std::uint64_t top_down_hits = 0;
    std::uint64_t fallback_probe_hits = 0;
    std::uint64_t total_bytes_requested = 0;
    std::uintptr_t min_addr = (std::numeric_limits<std::uintptr_t>::max)();
    std::uintptr_t max_addr = 0;
    bool all_above_4gb = true;
};

HighAllocStats g_alloc_stats{};

void* high_alloc_raw(std::size_t size_bytes) {
    const std::size_t alloc_size = size_bytes == 0u ? 16u : size_bytes;
    void* ptr = ::VirtualAlloc(
        nullptr,
        alloc_size,
        MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,
        PAGE_READWRITE);

    bool used_fallback = false;
    if (ptr != nullptr && reinterpret_cast<std::uintptr_t>(ptr) < kHighAddrThreshold) {
        ::VirtualFree(ptr, 0, MEM_RELEASE);
        ptr = nullptr;
    }

    if (ptr == nullptr) {
        used_fallback = true;
        for (std::size_t attempt = 0; attempt < kExplicitProbeAttempts; ++attempt) {
            const std::uintptr_t hint = kExplicitProbeBase + attempt * kExplicitProbeStep;
            ptr = ::VirtualAlloc(
                reinterpret_cast<LPVOID>(hint),
                alloc_size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE);
            if (ptr != nullptr) {
                if (reinterpret_cast<std::uintptr_t>(ptr) >= kHighAddrThreshold) {
                    break;
                }
                ::VirtualFree(ptr, 0, MEM_RELEASE);
                ptr = nullptr;
            }
        }
    }

    if (ptr == nullptr) {
        std::fprintf(stderr, "FATAL: VirtualAlloc failed to allocate >4GB buffer (%zu bytes)\n", alloc_size);
        std::exit(2);
    }

    const std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(ptr);
    if (addr < kHighAddrThreshold) {
        g_alloc_stats.all_above_4gb = false;
        std::fprintf(
            stderr,
            "FATAL: hard-assert failed: ptr=0x%016llX < 0x100000000\n",
            static_cast<unsigned long long>(addr));
        ::VirtualFree(ptr, 0, MEM_RELEASE);
        std::exit(3);
    }

    ++g_alloc_stats.alloc_count;
    if (used_fallback) {
        ++g_alloc_stats.fallback_probe_hits;
    } else {
        ++g_alloc_stats.top_down_hits;
    }
    g_alloc_stats.total_bytes_requested += static_cast<std::uint64_t>(alloc_size);
    if (addr < g_alloc_stats.min_addr) {
        g_alloc_stats.min_addr = addr;
    }
    if (addr > g_alloc_stats.max_addr) {
        g_alloc_stats.max_addr = addr;
    }
    return ptr;
}

void high_free_raw(void* ptr) {
    if (ptr != nullptr) {
        if (::VirtualFree(ptr, 0, MEM_RELEASE) == 0) {
            std::fprintf(stderr, "FATAL: VirtualFree failed for %p\n", ptr);
            std::exit(4);
        }
        ++g_alloc_stats.free_count;
    }
}

template <typename T>
class HighObj {
public:
    HighObj() {
        void* raw = high_alloc_raw(sizeof(T));
        ptr_ = ::new (raw) T();
    }

    explicit HighObj(const T& init_val) {
        void* raw = high_alloc_raw(sizeof(T));
        ptr_ = ::new (raw) T(init_val);
    }

    ~HighObj() {
        if (ptr_ != nullptr) {
            ptr_->~T();
            high_free_raw(ptr_);
            ptr_ = nullptr;
        }
    }

    HighObj(const HighObj&) = delete;
    HighObj& operator=(const HighObj&) = delete;

    T* get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    T& operator*() const noexcept { return *ptr_; }

private:
    T* ptr_ = nullptr;
};

template <typename T>
class HighArray {
public:
    explicit HighArray(std::size_t count) : count_(count) {
        const std::size_t bytes = count * sizeof(T);
        void* raw = high_alloc_raw(bytes);
        ptr_ = static_cast<T*>(raw);
        std::memset(ptr_, 0, bytes);
    }

    ~HighArray() {
        if (ptr_ != nullptr) {
            high_free_raw(ptr_);
            ptr_ = nullptr;
        }
    }

    HighArray(const HighArray&) = delete;
    HighArray& operator=(const HighArray&) = delete;

    T* data() const noexcept { return ptr_; }
    std::size_t size() const noexcept { return count_; }
    T& operator[](std::size_t idx) const noexcept { return ptr_[idx]; }

private:
    T* ptr_ = nullptr;
    std::size_t count_ = 0;
};

class HighCString {
public:
    explicit HighCString(const char* src) {
        const std::size_t len = std::strlen(src);
        buf_ = static_cast<char*>(high_alloc_raw(len + 1u));
        std::memcpy(buf_, src, len + 1u);
    }

    ~HighCString() {
        if (buf_ != nullptr) {
            high_free_raw(buf_);
            buf_ = nullptr;
        }
    }

    HighCString(const HighCString&) = delete;
    HighCString& operator=(const HighCString&) = delete;

    char* data() const noexcept { return buf_; }
    const char* c_str() const noexcept { return buf_; }

private:
    char* buf_ = nullptr;
};

bool approx_eq(float a, float b, float tol = 1e-4f) {
    return std::fabs(a - b) <= tol;
}

// ---------------------------------------------------------------------------
// Built-in negative probe: deliberate 32-bit pointer truncation -> 0xC0000005
// ---------------------------------------------------------------------------

struct SelfTestResult {
    bool executed = false;
    bool passed = false;
    bool caught_access_violation = false;
    std::uint32_t exception_code = 0u;
    std::uintptr_t original_ptr = 0u;
    std::uintptr_t truncated_ptr = 0u;
    std::uint32_t high_bits_lost = 0u;
    std::uint8_t sentinel_verified = 0u;
};

__declspec(noinline) std::uint8_t deref_truncated_probe(
    std::uintptr_t truncated_addr,
    std::uint32_t* out_exception_code,
    int* out_caught) {
    *out_exception_code = 0u;
    *out_caught = 0;
    volatile std::uint8_t observed = 0u;
    __try {
        volatile std::uint8_t* bad_ptr =
            reinterpret_cast<volatile std::uint8_t*>(truncated_addr);
        observed = *bad_ptr;
    } __except (
        GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
            ? EXCEPTION_EXECUTE_HANDLER
            : EXCEPTION_CONTINUE_SEARCH) {
        *out_exception_code = static_cast<std::uint32_t>(GetExceptionCode());
        *out_caught = 1;
    }
    return observed;
}

SelfTestResult run_negative_truncation_probe() {
    SelfTestResult res{};
    res.executed = true;

    // Allocate a >4 GB buffer whose truncated 32-bit address is guaranteed unmapped
    // (MEM_FREE or PAGE_NOACCESS) so dereferencing it deterministically faults.
    void* held[16] = {};
    std::size_t held_count = 0u;
    void* chosen = nullptr;
    std::uintptr_t chosen_addr = 0u;
    std::uintptr_t chosen_trunc = 0u;

    for (std::size_t attempt = 0; attempt < 16u; ++attempt) {
        void* p = high_alloc_raw(4096u);
        const std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(p);
        const std::uint32_t low32 = static_cast<std::uint32_t>(addr);
        const std::uintptr_t trunc = static_cast<std::uintptr_t>(low32);

        MEMORY_BASIC_INFORMATION mbi{};
        const SIZE_T q = ::VirtualQuery(reinterpret_cast<LPCVOID>(trunc), &mbi, sizeof(mbi));
        const bool unmapped = (q == 0u) || (mbi.State == MEM_FREE) ||
                              (mbi.State == MEM_RESERVE) ||
                              ((mbi.Protect & PAGE_NOACCESS) != 0u);
        if (unmapped) {
            chosen = p;
            chosen_addr = addr;
            chosen_trunc = trunc;
            break;
        }
        held[held_count++] = p;
    }

    for (std::size_t i = 0; i < held_count; ++i) {
        high_free_raw(held[i]);
    }

    if (chosen == nullptr) {
        res.passed = false;
        return res;
    }

    volatile std::uint8_t* good_ptr = static_cast<volatile std::uint8_t*>(chosen);
    good_ptr[0] = 0xA5u;
    res.sentinel_verified = good_ptr[0];
    res.original_ptr = chosen_addr;
    res.truncated_ptr = chosen_trunc;
    res.high_bits_lost = static_cast<std::uint32_t>(chosen_addr >> 32);

    std::uint32_t exc_code = 0u;
    int caught = 0;
    (void)deref_truncated_probe(chosen_trunc, &exc_code, &caught);

    high_free_raw(chosen);

    res.caught_access_violation = (caught == 1 && exc_code == EXCEPTION_ACCESS_VIOLATION);
    res.exception_code = exc_code;
    res.passed = (res.original_ptr >= kHighAddrThreshold) &&
                 (res.high_bits_lost != 0u) &&
                 (res.sentinel_verified == 0xA5u) &&
                 res.caught_access_violation;
    return res;
}

// ---------------------------------------------------------------------------
// Profile 1: havok_mopp_assembler
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP
struct MoppMockState {
    std::uint32_t tls_slots[16] = {};
    int tls_get_calls = 0;
    int dealloc_calls = 0;
    std::uint32_t last_mgr_va = 0u;
    HkpMoppDefaultAssembler32* last_obj = nullptr;
    std::uint32_t last_num_bytes = 0u;
    std::uint32_t last_mem_class = 0u;
};

MoppMockState* g_mopp_mock = nullptr;

std::uint32_t mopp_mock_tls_get(std::uint32_t slot) {
    ++g_mopp_mock->tls_get_calls;
    if (slot < 16u) {
        return g_mopp_mock->tls_slots[slot];
    }
    return 0u;
}

void mopp_mock_dealloc(
    std::uint32_t memory_mgr_va,
    HkpMoppDefaultAssembler32* obj,
    std::uint32_t num_bytes,
    std::uint32_t mem_class) {
    ++g_mopp_mock->dealloc_calls;
    g_mopp_mock->last_mgr_va = memory_mgr_va;
    g_mopp_mock->last_obj = obj;
    g_mopp_mock->last_num_bytes = num_bytes;
    g_mopp_mock->last_mem_class = mem_class;
}

bool check_havok_mopp_assembler() {
    HighObj<MoppMockState> mock_state;
    g_mopp_mock = mock_state.get();

    HighObj<HkpMoppDefaultAssembler32> asm_obj;
    std::memset(asm_obj.get(), 0, sizeof(HkpMoppDefaultAssembler32));
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj->mem_size_and_flags = 0x0064u;
    asm_obj->reference_count = 1u;

    if (recovered_mopp_default_assembler_get_num_splits(asm_obj.get()) != 13u ||
        recovered_mopp_default_assembler_get_split_dirs_va(asm_obj.get()) != 0x0187E3B0u) {
        g_mopp_mock = nullptr;
        return false;
    }

    constexpr double kQuantRange = 254.0;
    constexpr double kScaleMult = 65536.0;

    HighObj<MoppNodeBounds32> bounds;
    HighObj<MoppCodeInfo32> out_info;

    // X-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, -10.0f, 90.0f, 2.0f, 12.0f, -5.0f, 15.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_x = static_cast<float>((kQuantRange / 100.0) * kScaleMult);
    if (!approx_eq(out_info->offset[0], -10.0f) ||
        !approx_eq(out_info->offset[1], 2.0f) ||
        !approx_eq(out_info->offset[2], -5.0f) ||
        !approx_eq(out_info->offset[3], exp_x, 1e-1f)) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Y-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, 1.0f, 6.0f, -20.0f, 60.0f, 3.0f, 13.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_y = static_cast<float>((kQuantRange / 80.0) * kScaleMult);
    if (!approx_eq(out_info->offset[1], -20.0f) || !approx_eq(out_info->offset[3], exp_y, 1e-1f)) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Z-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, 0.5f, 2.5f, 1.5f, 4.5f, -50.0f, 200.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_z = static_cast<float>((kQuantRange / 250.0) * kScaleMult);
    if (!approx_eq(out_info->offset[2], -50.0f) || !approx_eq(out_info->offset[3], exp_z, 1e-1f)) {
        g_mopp_mock = nullptr;
        return false;
    }

    HighObj<HavokMoppRuntimeOps> ops;
    ops->tls_get_value = &mopp_mock_tls_get;
    ops->deallocate_chunk = &mopp_mock_dealloc;

    // Non-deleting dtor
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    HkpMoppDefaultAssembler32* r0 =
        recovered_mopp_default_assembler_scalar_dtor(asm_obj.get(), 0u, 3u, ops.get());
    if (r0 != asm_obj.get() ||
        reinterpret_cast<std::uintptr_t>(r0) < kHighAddrThreshold ||
        asm_obj->vtable_va != kHkBaseObjectVtableVa ||
        g_mopp_mock->tls_get_calls != 0 ||
        g_mopp_mock->dealloc_calls != 0) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Deleting dtor (verifies full 64-bit >4GB pointer round-trip through dealloc callback)
    g_mopp_mock->tls_slots[3] = 0x01A2B3C4u;
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj->mem_size_and_flags = 0x0064u;
    HkpMoppDefaultAssembler32* r1 =
        recovered_mopp_default_assembler_scalar_dtor(asm_obj.get(), 1u, 3u, ops.get());
    if (r1 != asm_obj.get() ||
        reinterpret_cast<std::uintptr_t>(r1) < kHighAddrThreshold ||
        asm_obj->vtable_va != kHkBaseObjectVtableVa ||
        g_mopp_mock->tls_get_calls != 1 ||
        g_mopp_mock->dealloc_calls != 1 ||
        g_mopp_mock->last_mgr_va != 0x01A2B3C4u ||
        g_mopp_mock->last_obj != asm_obj.get() ||
        g_mopp_mock->last_num_bytes != 0x0064u ||
        g_mopp_mock->last_mem_class != kHkMemoryClassCdinfo) {
        g_mopp_mock = nullptr;
        return false;
    }

    // Direct dtor
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    recovered_mopp_assembler_dtor(asm_obj.get());
    if (asm_obj->vtable_va != kHkBaseObjectVtableVa) {
        g_mopp_mock = nullptr;
        return false;
    }

    g_mopp_mock = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Shared >4 GB guest memory arena for Frostbite profiles
// ---------------------------------------------------------------------------

#if defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO) || defined(W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS)
constexpr std::uint32_t kGuestBaseVa = 0x20000000u;
constexpr std::size_t kGuestMemSize = 8192u;

struct HighGuestArena {
    std::uint8_t* mem = nullptr;
    std::size_t size = 0u;
    int fallback_free_calls = 0;
    std::uint32_t last_fallback_free_va = 0u;
};

HighGuestArena* g_guest = nullptr;

std::uint8_t guest_read_u8(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) >= g_guest->size) {
        return 0u;
    }
    return g_guest->mem[va - kGuestBaseVa];
}

void guest_write_u8(std::uint32_t va, std::uint8_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) >= g_guest->size) {
        return;
    }
    g_guest->mem[va - kGuestBaseVa] = value;
}

std::uint32_t guest_read_u32(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > g_guest->size) {
        return 0u;
    }
    std::uint32_t out = 0u;
    std::memcpy(&out, &g_guest->mem[va - kGuestBaseVa], 4u);
    return out;
}

void guest_write_u32(std::uint32_t va, std::uint32_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > g_guest->size) {
        return;
    }
    std::memcpy(&g_guest->mem[va - kGuestBaseVa], &value, 4u);
}

void guest_fallback_free(std::uint32_t ptr_va) {
    ++g_guest->fallback_free_calls;
    g_guest->last_fallback_free_va = ptr_va;
}
#endif

// ---------------------------------------------------------------------------
// Profile 2: frostbite_math_and_io
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO
bool check_frostbite_math_and_io() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();
    g_guest = arena_meta.get();

    HighObj<FrostbiteMathIoRuntimeOps> ops;
    ops->read_u8 = &guest_read_u8;
    ops->write_u8 = &guest_write_u8;
    ops->read_u32 = &guest_read_u32;
    ops->write_u32 = &guest_write_u32;

    if (!approx_eq(recovered_fb_math_select_f32(1.0f, 10.0f, -5.0f), 10.0f) ||
        !approx_eq(recovered_fb_math_select_f32(-0.5f, 10.0f, -5.0f), -5.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec3> va(FrostbiteMathIoVec3{1.0f, -2.0f, 3.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> vb(FrostbiteMathIoVec3{4.0f, 5.0f, -6.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> vout;
    recovered_fb_vec3_negate(va.get(), vout.get());
    if (!approx_eq(vout->x, -1.0f) || !approx_eq(vout->y, 2.0f) || !approx_eq(vout->z, -3.0f)) {
        g_guest = nullptr;
        return false;
    }
    if (recovered_fb_vec3_equals(va.get(), va.get()) != 1u ||
        recovered_fb_vec3_not_equals(va.get(), vb.get()) != 1u ||
        !approx_eq(recovered_fb_vec3_dot(va.get(), vb.get()), -24.0f)) {
        g_guest = nullptr;
        return false;
    }
    recovered_fb_vec3_cross(vout.get(), va.get(), vb.get());
    if (!approx_eq(vout->x, -3.0f) || !approx_eq(vout->y, 18.0f) || !approx_eq(vout->z, 13.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec4> r0(FrostbiteMathIoVec4{1.0f, 2.0f, 3.0f, 4.0f});
    HighObj<FrostbiteMathIoVec4> r1(FrostbiteMathIoVec4{5.0f, 6.0f, 7.0f, 8.0f});
    HighObj<FrostbiteMathIoVec4> r2(FrostbiteMathIoVec4{9.0f, 10.0f, 11.0f, 12.0f});
    HighObj<FrostbiteMathIoVec4> r3(FrostbiteMathIoVec4{13.0f, 14.0f, 15.0f, 16.0f});
    HighObj<FrostbiteMathIoMat4> mat;
    HighObj<FrostbiteMathIoMat4> mt;
    recovered_fb_mat4_init(mat.get(), r0.get(), r1.get(), r2.get(), r3.get());
    recovered_fb_mat4_transpose_sse(
        &mt->rows[0], &mt->rows[1], &mt->rows[2], &mt->rows[3],
        &mat->rows[0], &mat->rows[1], &mat->rows[2], &mat->rows[3]);
    if (!approx_eq(mt->rows[0].y, 5.0f) || !approx_eq(mt->rows[3].w, 16.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec4> v4add;
    HighObj<FrostbiteMathIoVec4> v4sub;
    HighObj<FrostbiteMathIoVec4> v4sc;
    HighObj<FrostbiteMathIoVec4> v4lerp;
    recovered_fb_vec4_add(r0.get(), v4add.get(), r1.get());
    recovered_fb_vec4_sub(r1.get(), v4sub.get(), r0.get());
    recovered_fb_vec4_scale(r0.get(), v4sc.get(), 2.0f);
    recovered_fb_vec4_scale_in_place(v4sc.get(), 0.5f);
    recovered_fb_vec4_lerp(v4lerp.get(), r0.get(), r1.get(), 0.25f);
    if (!approx_eq(v4add->x, 6.0f) || !approx_eq(v4sub->x, 4.0f) ||
        !approx_eq(v4sc->x, 1.0f) || !approx_eq(recovered_fb_vec4_dot(r0.get(), r1.get()), 70.0f) ||
        !approx_eq(v4lerp->x, 2.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoVec3> lt_left(FrostbiteMathIoVec3{2.0f, 0.0f, 0.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> lt_up(FrostbiteMathIoVec3{0.0f, 3.0f, 0.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> lt_fwd(FrostbiteMathIoVec3{0.0f, 0.0f, 4.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> lt_trans(FrostbiteMathIoVec3{10.0f, 20.0f, 30.0f, 0.0f});
    HighObj<FrostbiteMathIoLinearTransform> xf;
    recovered_fb_linear_transform_init(xf.get(), lt_left.get(), lt_up.get(), lt_fwd.get(), lt_trans.get());
    HighObj<FrostbiteMathIoVec3> pt(FrostbiteMathIoVec3{1.0f, 2.0f, 3.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> pt_out;
    HighObj<FrostbiteMathIoVec3> dir_out;
    recovered_fb_linear_transform_point(pt_out.get(), pt.get(), xf.get());
    recovered_fb_linear_transform_normal(dir_out.get(), pt.get(), xf.get());
    if (!approx_eq(pt_out->x, 12.0f) || !approx_eq(dir_out->z, 12.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteMathIoAxisAlignedBox> box;
    HighObj<FrostbiteMathIoVec3> bmin(FrostbiteMathIoVec3{0.0f, 0.0f, 0.0f, 0.0f});
    HighObj<FrostbiteMathIoVec3> bmax(FrostbiteMathIoVec3{2.0f, 4.0f, 6.0f, 0.0f});
    recovered_fb_aabb_init(box.get(), bmin.get(), bmax.get());
    HighObj<FrostbiteMathIoVec3> expand_pt(FrostbiteMathIoVec3{-1.0f, 10.0f, 3.0f, 0.0f});
    recovered_fb_aabb_add_point_sse(box.get(), expand_pt.get());
    HighObj<FrostbiteMathIoVec3> bsize;
    recovered_fb_aabb_size(box.get(), bsize.get());
    if (!approx_eq(bsize->x, 3.0f) || !approx_eq(bsize->y, 10.0f) || !approx_eq(bsize->z, 6.0f)) {
        g_guest = nullptr;
        return false;
    }

    HighCString s_upper("BFBC2");
    HighCString s_lower("bfbc2");
    const std::uint32_t h_djb = recovered_fb_hash_djb2_xor(s_upper.c_str());
    const std::uint32_t h_ci = recovered_fb_hash_djb2_xor_ci(s_upper.c_str());
    const std::uint32_t h_fnv = recovered_fb_hash_fnv1a_cstr(s_upper.c_str());
    if (h_djb == 0u || h_ci != recovered_fb_hash_djb2_xor(s_lower.c_str()) || h_fnv == 0u) {
        g_guest = nullptr;
        return false;
    }
    HighObj<FrostbiteMathIoHashResult32> hres;
    recovered_fb_hash_ci_store(hres.get(), s_upper.c_str());
    if (hres->hash_value != h_ci) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t crc_va = kGuestBaseVa + 0x100u;
    recovered_fb_crc32_init_table(0u, crc_va, ops.get());
    if (guest_read_u32(crc_va) != 0u || guest_read_u32(crc_va + 4u) != 0x77073096u) {
        g_guest = nullptr;
        return false;
    }

    HighCString path_buf("a\\b/c");
    recovered_fb_path_normalize_slashes(path_buf.data(), '/');
    if (std::strcmp(path_buf.c_str(), "a/b/c") != 0) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t bs_va = kGuestBaseVa + 0x600u;
    guest_write_u32(bs_va, 0xA55A1234u);
    guest_write_u32(bs_va + 4u, 0xDEADBEEFu);
    HighObj<FrostbiteMathIoBitStream32> bs;
    std::memset(bs.get(), 0, sizeof(FrostbiteMathIoBitStream32));
    recovered_fb_bitstream_init_read(bs.get(), bs_va, 64u, ops.get());
    const std::uint32_t bits8 = recovered_fb_bitstream_read_bits(bs.get(), 8u, ops.get());
    if (bits8 == 0xFFFFFFFFu) {
        g_guest = nullptr;
        return false;
    }
    recovered_fb_bitstream_advance_bits(bs.get(), 8u, ops.get());

    g_guest = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 3: frostbite_memory_and_streams
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS
bool check_frostbite_memory_and_streams() {
    HighObj<HighGuestArena> arena_meta;
    HighArray<std::uint8_t> arena_bytes(kGuestMemSize);
    arena_meta->mem = arena_bytes.data();
    arena_meta->size = arena_bytes.size();
    g_guest = arena_meta.get();

    HighObj<FrostbiteCoreRuntimeOps> ops;
    ops->read_u8 = &guest_read_u8;
    ops->write_u8 = &guest_write_u8;
    ops->read_u32 = &guest_read_u32;
    ops->write_u32 = &guest_write_u32;
    ops->fallback_free = &guest_fallback_free;

    HighArray<std::uint8_t> sample(4u);
    sample[0] = 0x01u;
    sample[1] = 0x02u;
    sample[2] = 0x03u;
    sample[3] = 0x04u;
    HighCString hex1("7F");
    HighCString hex2("a9");
    if (recovered_fb_compute_fletcher16(4u, sample.data()) != 0xE114u ||
        recovered_fb_compute_fletcher16(0u, sample.data()) != 0xFF00u ||
        recovered_fb_parse_hex_byte(hex1.c_str()) != 0x7Fu ||
        recovered_fb_parse_hex_byte(hex2.c_str()) != 0xA9u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t varints[5] = {0u, 127u, 128u, 300u, 0x12345678u};
    HighObj<std::uint32_t> w_cur(kGuestBaseVa + 0x000u);
    for (std::uint32_t v : varints) {
        recovered_fb_write_var_uint32(w_cur.get(), v, ops.get());
    }
    HighObj<std::uint32_t> r_cur(kGuestBaseVa + 0x000u);
    for (std::uint32_t expected : varints) {
        if (recovered_fb_read_var_uint32(r_cur.get(), ops.get()) != expected) {
            g_guest = nullptr;
            return false;
        }
    }
    if (*r_cur != *w_cur) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteCoreFixedBuffer32> fb1;
    HighObj<FrostbiteCoreFixedBuffer32> fb2;
    std::memset(fb1.get(), 0, sizeof(FrostbiteCoreFixedBuffer32));
    std::memset(fb2.get(), 0, sizeof(FrostbiteCoreFixedBuffer32));
    fb1->length = 4u;
    fb2->length = 4u;
    std::memcpy(fb1->data, "BFBC", 4u);
    std::memcpy(fb2->data, "BFBC", 4u);
    if (recovered_fb_fixed_buffer_equals(fb1.get(), fb2.get()) != 1u) {
        g_guest = nullptr;
        return false;
    }
    fb2->data[3] = '2';
    if (recovered_fb_fixed_buffer_equals(fb1.get(), fb2.get()) != 0u) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteCoreUniqueIdSet64_32> id_set;
    std::memset(id_set.get(), 0, sizeof(FrostbiteCoreUniqueIdSet64_32));
    HighObj<FrostbiteCoreIdOwner32> owner;
    owner->id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(owner.get(), id_set.get());
    owner->id_value = 0x2222u;
    recovered_fb_unique_id_set64_insert(owner.get(), id_set.get());
    owner->id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(owner.get(), id_set.get());
    if (id_set->count != 2u || id_set->entries[0] != 0x1111u || id_set->entries[1] != 0x2222u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t ba_words_va = kGuestBaseVa + 0x100u;
    const std::uint32_t mask_words_va = kGuestBaseVa + 0x110u;
    const std::uint32_t empty_words_va = kGuestBaseVa + 0x120u;
    const std::uint32_t diff_out_va = kGuestBaseVa + 0x140u;
    const std::uint32_t set_out_va = kGuestBaseVa + 0x160u;

    guest_write_u32(ba_words_va + 0u, 0x0000000Du);
    guest_write_u32(ba_words_va + 4u, 0x00000005u);
    guest_write_u32(mask_words_va + 0u, 0x00000005u);
    guest_write_u32(mask_words_va + 4u, 0x00000001u);

    HighObj<FrostbiteCoreBitArray32> ba(FrostbiteCoreBitArray32{0u, ba_words_va, 0u, 64u, 2u});
    HighObj<FrostbiteCoreBitArray32> ba_mask(FrostbiteCoreBitArray32{0u, mask_words_va, 0u, 64u, 2u});
    HighObj<FrostbiteCoreBitArray32> ba_empty(FrostbiteCoreBitArray32{0u, empty_words_va, 0u, 64u, 2u});

    if (recovered_fb_bitarray_popcount(ba.get(), ops.get()) != 5u ||
        recovered_fb_bitarray_is_empty(ba.get(), ops.get()) != 0u ||
        recovered_fb_bitarray_is_empty(ba_empty.get(), ops.get()) != 1u ||
        recovered_fb_bitarray_find_first_zero(ba.get(), ops.get()) != 1u ||
        recovered_fb_bitarray_find_first_one(ba.get(), ops.get()) != 0u) {
        g_guest = nullptr;
        return false;
    }
    if (recovered_fb_bitarray_collect_diff(ba.get(), ba_mask.get(), diff_out_va, ops.get()) != 2u ||
        recovered_fb_bitarray_collect_set(ba.get(), set_out_va, 4u, ops.get()) != 4u) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t pool_hdr_va = kGuestBaseVa + 0x200u;
    const std::uint32_t pool_start_va = kGuestBaseVa + 0x300u;
    const std::uint32_t pool_end_va = kGuestBaseVa + 0x400u;
    HighObj<FrostbiteCorePoolState32> pool_state(
        FrostbiteCorePoolState32{pool_hdr_va, pool_start_va, pool_end_va});
    recovered_fb_core_pool_free(pool_start_va + 0x20u, pool_state.get(), ops.get());
    recovered_fb_core_pool_free(kGuestBaseVa + 0x500u, pool_state.get(), ops.get());
    if (guest_read_u32(pool_hdr_va + 0x10u) != pool_start_va + 0x20u ||
        g_guest->fallback_free_calls != 1 ||
        g_guest->last_fallback_free_va != kGuestBaseVa + 0x500u) {
        g_guest = nullptr;
        return false;
    }

    HighObj<FrostbiteCoreHashTable32> ht;
    ht->buckets_begin_va = 0x1000u;
    ht->buckets_end_va = 0x1040u;
    ht->element_count = 8u;
    if (!approx_eq(recovered_fb_hashtable_load_factor(ht.get()), 0.5f)) {
        g_guest = nullptr;
        return false;
    }

    const std::uint32_t str_va = kGuestBaseVa + 0x600u;
    HighCString raw_str("AbC\\DeF/G");
    const std::size_t raw_len = std::strlen(raw_str.c_str());
    for (std::size_t i = 0; i <= raw_len; ++i) {
        guest_write_u8(
            str_va + static_cast<std::uint32_t>(i),
            static_cast<std::uint8_t>(raw_str.c_str()[i]));
    }
    HighObj<FrostbiteCoreStringRange32> range(
        FrostbiteCoreStringRange32{str_va, str_va + static_cast<std::uint32_t>(raw_len)});
    recovered_fb_eastl_str_tolower(range.get(), ops.get());
    recovered_fb_eastl_str_norm_slashes(range.get(), static_cast<std::uint8_t>('/'), ops.get());
    if (guest_read_u8(str_va) != 'a' || guest_read_u8(str_va + 3u) != '/') {
        g_guest = nullptr;
        return false;
    }

    g_guest = nullptr;
    return true;
}
#endif

// ---------------------------------------------------------------------------
// Profile 4: thread_handle_table
// ---------------------------------------------------------------------------

#ifdef W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE
constexpr std::uint32_t kStillActiveCode = 0x103u;

struct ThreadRuntimeState {
    CRITICAL_SECTION real_cs;
    bool cs_initialized = false;
    bool cs_deleted = false;
    int cs_init_calls = 0;
    int cs_delete_calls = 0;
    int cs_enter_calls = 0;
    int cs_leave_calls = 0;
    int cs_lock_depth = 0;
    int atexit_calls = 0;
    void (*last_atexit_fn)() = nullptr;
    int tls_alloc_calls = 0;
    int close_calls = 0;
    std::uint32_t closed_handles[128] = {};
};

ThreadRuntimeState* g_thread_rt = nullptr;

void th_bridge_init_cs(CriticalSection32* guest_cs) {
    ::InitializeCriticalSection(&g_thread_rt->real_cs);
    g_thread_rt->cs_initialized = true;
    g_thread_rt->cs_deleted = false;
    ++g_thread_rt->cs_init_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = -1;
        guest_cs->recursion_count = 0;
    }
}

void th_bridge_delete_cs(CriticalSection32* guest_cs) {
    ::DeleteCriticalSection(&g_thread_rt->real_cs);
    g_thread_rt->cs_deleted = true;
    ++g_thread_rt->cs_delete_calls;
    if (guest_cs != nullptr) {
        guest_cs->lock_count = 0;
    }
}

void th_bridge_enter_cs(CriticalSection32* guest_cs) {
    ::EnterCriticalSection(&g_thread_rt->real_cs);
    ++g_thread_rt->cs_enter_calls;
    ++g_thread_rt->cs_lock_depth;
    if (guest_cs != nullptr) {
        ++guest_cs->recursion_count;
    }
}

void th_bridge_leave_cs(CriticalSection32* guest_cs) {
    --g_thread_rt->cs_lock_depth;
    ++g_thread_rt->cs_leave_calls;
    if (guest_cs != nullptr) {
        --guest_cs->recursion_count;
    }
    ::LeaveCriticalSection(&g_thread_rt->real_cs);
}

int th_bridge_get_exit_code(std::uint32_t handle, std::uint32_t* out_code) {
    if (out_code == nullptr) {
        return 0;
    }
    switch (handle) {
        case 0x1001u:
        case 0x1004u:
            *out_code = kStillActiveCode;
            return 1;
        case 0x1002u:
            *out_code = 0u;
            return 1;
        case 0x1003u:
            *out_code = 7u;
            return 1;
        case 0x1005u:
            *out_code = kStillActiveCode;
            return 0;
        default:
            *out_code = 0u;
            return 0;
    }
}

int th_bridge_close_handle(std::uint32_t handle) {
    if (g_thread_rt->close_calls < 128) {
        g_thread_rt->closed_handles[g_thread_rt->close_calls] = handle;
    }
    ++g_thread_rt->close_calls;
    return 1;
}

std::uint32_t th_bridge_tls_alloc() {
    ++g_thread_rt->tls_alloc_calls;
    return static_cast<std::uint32_t>(::TlsAlloc());
}

int th_bridge_register_atexit(void (*fn)()) {
    ++g_thread_rt->atexit_calls;
    g_thread_rt->last_atexit_fn = fn;
    return 0;
}

void th_dummy_cleanup() {}

bool check_thread_handle_table() {
    HighObj<ThreadRuntimeState> rt_state;
    g_thread_rt = rt_state.get();

    HighObj<StartupRuntimeOps> ops;
    ops->initialize_cs = &th_bridge_init_cs;
    ops->delete_cs = &th_bridge_delete_cs;
    ops->enter_cs = &th_bridge_enter_cs;
    ops->leave_cs = &th_bridge_leave_cs;
    ops->get_exit_code_thread = &th_bridge_get_exit_code;
    ops->close_handle = &th_bridge_close_handle;
    ops->tls_alloc = &th_bridge_tls_alloc;
    ops->register_atexit = &th_bridge_register_atexit;

    HighObj<ThreadHandleTable32> table;
    std::memset(table.get(), 0, sizeof(ThreadHandleTable32));

    recovered_init_thread_table(table.get(), ops.get(), &th_dummy_cleanup);
    if (!g_thread_rt->cs_initialized || g_thread_rt->cs_init_calls != 1 ||
        g_thread_rt->atexit_calls != 1 || g_thread_rt->last_atexit_fn != &th_dummy_cleanup) {
        g_thread_rt = nullptr;
        return false;
    }

    table->handles[0] = 0x1001u;
    table->handles[1] = 0x1002u;
    table->handles[5] = 0x1003u;
    table->handles[12] = 0x1004u;
    table->handles[127] = 0x1005u;

    recovered_thread_table_close_all(table.get(), 0u, ops.get());
    if (g_thread_rt->close_calls != 3 ||
        g_thread_rt->closed_handles[0] != 0x1002u ||
        g_thread_rt->closed_handles[1] != 0x1003u ||
        g_thread_rt->closed_handles[2] != 0x1005u ||
        table->handles[0] != 0x1001u ||
        table->handles[1] != 0u ||
        table->handles[5] != 0u ||
        table->handles[12] != 0x1004u ||
        table->handles[127] != 0u ||
        g_thread_rt->cs_enter_calls != 1 ||
        g_thread_rt->cs_leave_calls != 1 ||
        g_thread_rt->cs_lock_depth != 0) {
        g_thread_rt = nullptr;
        return false;
    }

    recovered_thread_table_close_all(table.get(), 1u, ops.get());
    if (g_thread_rt->close_calls != 5 ||
        g_thread_rt->closed_handles[3] != 0x1001u ||
        g_thread_rt->closed_handles[4] != 0x1004u) {
        g_thread_rt = nullptr;
        return false;
    }
    for (std::size_t i = 0; i < ThreadHandleTable32::kSlotCount; ++i) {
        if (table->handles[i] != 0u) {
            g_thread_rt = nullptr;
            return false;
        }
    }

    recovered_cleanup_thread_table(table.get(), ops.get());
    if (!g_thread_rt->cs_deleted || g_thread_rt->cs_delete_calls != 1) {
        g_thread_rt = nullptr;
        return false;
    }

    HighObj<std::uint32_t> tls_slot(0xFFFFFFFFu);
    recovered_init_tls_slot(tls_slot.get(), ops.get());
    const DWORD allocated_tls = static_cast<DWORD>(*tls_slot);
    if (g_thread_rt->tls_alloc_calls != 1 || allocated_tls == TLS_OUT_OF_INDEXES) {
        g_thread_rt = nullptr;
        return false;
    }
    const BOOL tls_freed = ::TlsFree(allocated_tls);
    if (tls_freed == 0) {
        g_thread_rt = nullptr;
        return false;
    }

    HighObj<long> atomic_flag(1L);
    const std::uint32_t prev = recovered_init_atomic_reset(atomic_flag.get());
    if (prev != 1u || *atomic_flag != 0L) {
        g_thread_rt = nullptr;
        return false;
    }

    g_thread_rt = nullptr;
    return true;
}
#endif

}  // namespace

int main(int argc, char** argv) {
    bool run_self_test = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            run_self_test = true;
        }
    }

    bool all_profiles_ok = true;
    std::printf("{\"is_64bit\":true,\"profiles\":{");
    bool first = true;

#ifdef W2W_HIGH_ADDR_ENABLE_HAVOK_MOPP
    {
        const bool ok = check_havok_mopp_assembler();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"havok_mopp_assembler\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MATH_IO
    {
        const bool ok = check_frostbite_math_and_io();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_math_and_io\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_FROSTBITE_MEM_STREAMS
    {
        const bool ok = check_frostbite_memory_and_streams();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"frostbite_memory_and_streams\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_HIGH_ADDR_ENABLE_THREAD_HANDLE_TABLE
    {
        const bool ok = check_thread_handle_table();
        all_profiles_ok = all_profiles_ok && ok;
        std::printf("%s\"thread_handle_table\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

    SelfTestResult st{};
    if (run_self_test) {
        st = run_negative_truncation_probe();
    }

    const bool alloc_balanced = (g_alloc_stats.alloc_count > 0u) &&
                                (g_alloc_stats.alloc_count == g_alloc_stats.free_count) &&
                                g_alloc_stats.all_above_4gb &&
                                (g_alloc_stats.min_addr >= kHighAddrThreshold);
    const bool all_ok = all_profiles_ok && alloc_balanced && (!run_self_test || st.passed);

    std::printf(
        "},\"allocations\":{"
        "\"count\":%llu,"
        "\"freed\":%llu,"
        "\"balanced\":%s,"
        "\"top_down_hits\":%llu,"
        "\"fallback_probe_hits\":%llu,"
        "\"total_bytes_requested\":%llu,"
        "\"min_addr\":\"0x%016llX\","
        "\"max_addr\":\"0x%016llX\","
        "\"all_above_4gb\":%s"
        "},\"self_test\":{"
        "\"executed\":%s,"
        "\"passed\":%s,"
        "\"caught_access_violation\":%s,"
        "\"exception_code\":\"0x%08X\","
        "\"original_ptr\":\"0x%016llX\","
        "\"truncated_ptr\":\"0x%016llX\","
        "\"high_bits_lost\":\"0x%08X\""
        "},\"all_passed\":%s}\n",
        static_cast<unsigned long long>(g_alloc_stats.alloc_count),
        static_cast<unsigned long long>(g_alloc_stats.free_count),
        alloc_balanced ? "true" : "false",
        static_cast<unsigned long long>(g_alloc_stats.top_down_hits),
        static_cast<unsigned long long>(g_alloc_stats.fallback_probe_hits),
        static_cast<unsigned long long>(g_alloc_stats.total_bytes_requested),
        static_cast<unsigned long long>(g_alloc_stats.min_addr),
        static_cast<unsigned long long>(g_alloc_stats.max_addr),
        g_alloc_stats.all_above_4gb ? "true" : "false",
        st.executed ? "true" : "false",
        st.passed ? "true" : "false",
        st.caught_access_violation ? "true" : "false",
        st.exception_code,
        static_cast<unsigned long long>(st.original_ptr),
        static_cast<unsigned long long>(st.truncated_ptr),
        st.high_bits_lost,
        all_ok ? "true" : "false");

    return all_ok ? 0 : 1;
}
"""


# ---------------------------------------------------------------------------
# Toolchain discovery (MSVC x64 via vcvars64.bat)
# ---------------------------------------------------------------------------


def _is_x64_cl(cl_path: Path) -> bool:
    norm = str(cl_path).replace("/", "\\").lower()
    if "\\x64\\cl.exe" in norm:
        return True
    try:
        proc = subprocess.run(
            [str(cl_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        banner = (proc.stdout + "\n" + proc.stderr).lower()
        return "for x64" in banner or "for amd64" in banner
    except Exception:
        return False


def find_vcvars64() -> Path | None:
    """Locate MSVC vcvars64.bat across Visual Studio 18 / 2022 / 2019 installs."""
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


def capture_vcvars64_env(vcvars64: Path) -> dict[str, str]:
    """Capture the environment exported by vcvars64.bat."""
    cmd = f'call "{vcvars64}" >nul && set'
    proc = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    env: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env


def detect_msvc_x64() -> tuple[Path, dict[str, str], Path | None]:
    """Return (cl_exe_path, build_env, vcvars64_path) for MSVC x64."""
    vcvars = find_vcvars64()
    if vcvars is not None:
        vc_env = capture_vcvars64_env(vcvars)
        cl_vc = shutil.which("cl", path=vc_env.get("PATH"))
        if cl_vc and _is_x64_cl(Path(cl_vc)):
            return Path(cl_vc).resolve(), vc_env, vcvars

    env = os.environ.copy()
    cl_which = shutil.which("cl", path=env.get("PATH"))
    if cl_which and _is_x64_cl(Path(cl_which)):
        return Path(cl_which).resolve(), env, None

    raise RuntimeError(
        "MSVC x64 cl.exe not found via vcvars64.bat or PATH"
    )


def inspect_pe_x64(exe_path: Path) -> dict[str, Any]:
    """Verify via pefile that the compiled binary is AMD64 PE32+."""
    pe = pefile.PE(str(exe_path), fast_load=True)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
    finally:
        pe.close()

    is_amd64 = machine == IMAGE_FILE_MACHINE_AMD64
    is_pe32_plus = magic == PE32_PLUS_MAGIC
    return {
        "path": exe_path.as_posix(),
        "machine_raw": machine,
        "machine_hex": f"0x{machine:04X}",
        "machine": "AMD64" if is_amd64 else f"UNKNOWN(0x{machine:04X})",
        "magic_raw": magic,
        "magic_hex": f"0x{magic:03X}",
        "is_amd64": is_amd64,
        "is_pe32_plus": is_pe32_plus,
        "verified": is_amd64 and is_pe32_plus,
    }


def parse_profile_selection(raw_profiles: list[str] | None) -> list[str]:
    """Normalize --profiles arguments (supports comma-separated and space-separated)."""
    if not raw_profiles:
        return list(DEFAULT_PROFILES)

    selected: list[str] = []
    seen: set[str] = set()
    for token in raw_profiles:
        for part in token.split(","):
            name = part.strip()
            if not name:
                continue
            if name not in PROFILE_REGISTRY:
                valid = ", ".join(PROFILE_REGISTRY.keys())
                raise ValueError(f"Unknown profile '{name}'. Valid profiles: {valid}")
            if name not in seen:
                seen.add(name)
                selected.append(name)
    if not selected:
        raise ValueError("No profiles selected.")
    return selected


def compile_msvc_x64_harness(
    *,
    cl_path: Path,
    build_env: dict[str, str],
    sources: list[Path],
    include_dirs: list[Path],
    defines: list[str],
    out_exe: Path,
    obj_dir: Path,
) -> list[str]:
    """Compile widened profiles + high-address torture driver with MSVC x64 /O2 /W4 /WX."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    out_exe.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(cl_path),
        "/nologo",
        "/MP",
        "/std:c++17",
        "/EHsc",
        "/O2",
        "/W4",
        "/WX",
        "/D_CRT_SECURE_NO_WARNINGS",
    ]
    for define in defines:
        cmd.append(f"/D{define}")
    for inc in include_dirs:
        cmd.extend(["/I", str(inc)])
    cmd.extend(str(s) for s in sources)
    cmd.append(f"/Fo{obj_dir}\\")
    cmd.append(f"/Fe{out_exe}")
    cmd.extend(["/link", "kernel32.lib"])

    proc = subprocess.run(
        cmd,
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if proc.returncode != 0 or not out_exe.is_file():
        raise RuntimeError(
            f"MSVC x64 compilation failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return cmd


def run_high_addr_verification(
    *,
    profiles: list[str] | None = None,
    out_dir: Path | None = None,
    self_test: bool = False,
    json_out: Path | None = None,
) -> dict[str, Any]:
    """Widen profiles, build AMD64 PE32+ MEM_TOP_DOWN harness, execute, and report."""
    selected_profiles = parse_profile_selection(profiles)

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="w2w_high_addr_x64_")
        work_dir = Path(temp_ctx.name).resolve()
    else:
        work_dir = out_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        widened_root = work_dir / "widened"
        manifests_dir = work_dir / "manifests"
        widened_root.mkdir(parents=True, exist_ok=True)
        manifests_dir.mkdir(parents=True, exist_ok=True)

        clang_for_widening = widen_x64.find_clang()
        t_widen_start = time.perf_counter()

        def _widen_one(prof_name: str) -> tuple[str, dict[str, Any]]:
            spec = PROFILE_REGISTRY[prof_name]
            manifest_path = manifests_dir / f"{prof_name}.manifest.json"
            manifest_payload = {
                "schema": widen_x64.MANIFEST_SCHEMA,
                "module": spec["module"],
                "sources": [str(p.resolve()) for p in spec["sources"]],
                "fixed_wire_structs": spec["fixed_wire_structs"],
                "rewrite_win32_apis": True,
                "strip_x86_calling_conventions": True,
            }
            manifest_path.write_text(
                json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8"
            )
            mod_out = widened_root / prof_name
            w_report = widen_x64.run_widening(
                manifest_path, mod_out, clang_path=clang_for_widening
            )
            return prof_name, w_report

        max_workers = max(1, min(4, os.cpu_count() or 2, len(selected_profiles)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(_widen_one, p) for p in selected_profiles]
            widen_results = [f.result() for f in futures]

        widening_elapsed_s = round(time.perf_counter() - t_widen_start, 3)

        widening_reports: dict[str, Any] = {}
        widened_cpp_files: list[Path] = []
        widened_inc_dirs: list[Path] = []
        defines: list[str] = []
        widening_all_passed = True

        for prof_name, w_report in widen_results:
            widening_reports[prof_name] = w_report
            if w_report.get("status") != "passed":
                widening_all_passed = False
                continue
            defines.append(PROFILE_REGISTRY[prof_name]["define"])
            for file_rep in w_report.get("files", []):
                out_file_str = file_rep.get("output")
                if not out_file_str:
                    continue
                out_file = Path(out_file_str)
                if out_file.suffix.lower() in (".h", ".hpp"):
                    if out_file.parent not in widened_inc_dirs:
                        widened_inc_dirs.append(out_file.parent)
                elif out_file.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                    widened_cpp_files.append(out_file)

        if not widening_all_passed:
            failed = [p for p, r in widening_reports.items() if r.get("status") != "passed"]
            raise RuntimeError(f"widen_x64 verification failed for profiles: {failed}")

        driver_cpp = work_dir / "high_addr_x64_driver.cpp"
        driver_cpp.write_text(HIGH_ADDR_DRIVER_SOURCE, encoding="utf-8")

        cl_path, build_env, vcvars64 = detect_msvc_x64()
        exe_path = work_dir / "high_addr_x64_torture.exe"
        obj_dir = work_dir / "obj"

        t_build_start = time.perf_counter()
        compile_cmd = compile_msvc_x64_harness(
            cl_path=cl_path,
            build_env=build_env,
            sources=[*widened_cpp_files, driver_cpp],
            include_dirs=widened_inc_dirs,
            defines=defines,
            out_exe=exe_path,
            obj_dir=obj_dir,
        )
        build_elapsed_s = round(time.perf_counter() - t_build_start, 3)

        pe_info = inspect_pe_x64(exe_path)
        if not pe_info["verified"]:
            raise RuntimeError(
                f"Compiled executable is not AMD64 PE32+: "
                f"Machine={pe_info['machine_hex']}, Magic={pe_info['magic_hex']}"
            )

        run_cmd = [str(exe_path)]
        if self_test:
            run_cmd.append("--self-test")

        t_run_start = time.perf_counter()
        proc = subprocess.run(
            run_cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        run_elapsed_ms = round((time.perf_counter() - t_run_start) * 1000.0, 3)

        harness_output: dict[str, Any] | None = None
        parse_error: str | None = None
        stdout_clean = proc.stdout.strip()
        if stdout_clean:
            try:
                harness_output = json.loads(stdout_clean.splitlines()[-1])
            except json.JSONDecodeError as exc:
                parse_error = str(exc)

        profiles_passed = (
            harness_output is not None
            and isinstance(harness_output.get("profiles"), dict)
            and all(harness_output["profiles"].get(p) is True for p in selected_profiles)
        )
        allocs = (harness_output or {}).get("allocations") or {}
        allocations_valid = (
            bool(allocs.get("all_above_4gb"))
            and bool(allocs.get("balanced"))
            and int(allocs.get("count", 0)) > 0
            and int(str(allocs.get("min_addr", "0x0")), 16) >= HIGH_ADDR_THRESHOLD
        )
        st_info = (harness_output or {}).get("self_test") or {}
        self_test_valid = (
            True
            if not self_test
            else (
                bool(st_info.get("executed"))
                and bool(st_info.get("passed"))
                and bool(st_info.get("caught_access_violation"))
                and str(st_info.get("exception_code", "")).upper() == "0XC0000005"
            )
        )

        all_passed = (
            widening_all_passed
            and pe_info["verified"]
            and proc.returncode == 0
            and harness_output is not None
            and harness_output.get("is_64bit") is True
            and harness_output.get("all_passed") is True
            and profiles_passed
            and allocations_valid
            and self_test_valid
        )

        report: dict[str, Any] = {
            "schema": REPORT_SCHEMA,
            "all_passed": all_passed,
            "high_addr_threshold": f"0x{HIGH_ADDR_THRESHOLD:016X}",
            "machine": pe_info["machine"],
            "pe": pe_info,
            "compiler": {
                "kind": "cl",
                "path": cl_path.as_posix(),
                "vcvars64": vcvars64.as_posix() if vcvars64 else None,
                "flags": ["/O2", "/W4", "/WX", "/std:c++17", "/EHsc"],
                "command": compile_cmd,
                "build_elapsed_s": build_elapsed_s,
            },
            "profiles": selected_profiles,
            "widening_elapsed_s": widening_elapsed_s,
            "widening_reports": {
                p: {
                    "status": r.get("status"),
                    "files": len(r.get("files", [])),
                }
                for p, r in widening_reports.items()
            },
            "execution": {
                "returncode": proc.returncode,
                "elapsed_ms": run_elapsed_ms,
                "parse_error": parse_error,
                "stderr": proc.stderr.strip(),
                "profile_results": (harness_output or {}).get("profiles", {}),
                "allocations": allocs,
            },
            "self_test": {
                "requested": self_test,
                "passed": self_test_valid,
                "details": st_info,
            },
        }

        if json_out is not None:
            json_out = json_out.resolve()
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(
                json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )
        elif out_dir is not None:
            default_report = work_dir / "high-addr-x64-report.json"
            default_report.write_text(
                json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
            )

        return report
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "High-address (>4 GB / MEM_TOP_DOWN) native x64 torture verifier "
            "for widened Win2Win C++ profiles."
        )
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=None,
        help=(
            "Profiles to widen and test (comma- or space-separated). "
            f"Default: {', '.join(DEFAULT_PROFILES)}"
        ),
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional working/output directory for widened sources and torture exe.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the win2win.high-addr-x64.v1 JSON report.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Also run the built-in negative truncation probe proving that "
            "(uint32_t)(uintptr_t)ptr on a >4 GB buffer triggers 0xC0000005."
        ),
    )
    args = parser.parse_args(argv)

    try:
        report = run_high_addr_verification(
            profiles=args.profiles,
            out_dir=args.out,
            self_test=args.self_test,
            json_out=args.json_out,
        )
    except Exception as exc:
        print(f"verify_high_addr_x64 error: {exc}", file=sys.stderr)
        return 2

    allocs = report["execution"]["allocations"]
    print(
        f"verify_high_addr_x64: profiles={len(report['profiles'])} "
        f"machine={report['machine']} "
        f"allocs={allocs.get('count', 0)} "
        f"min_addr={allocs.get('min_addr', 'N/A')} "
        f"self_test={report['self_test']['passed'] if args.self_test else 'skipped'} "
        f"all_passed={report['all_passed']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
