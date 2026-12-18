"""Sanitizer verification lane (ASan / UBSan / TSan) for reconstructed Win2Win C++ profiles.

Discovers available sanitizer toolchains on the host:
  - MSVC ASan (x64 & x86): ``cl.exe /fsanitize=address /Zi /Od /EHsc /W4``
    with automatic MSVC ASan runtime DLL directory injection onto ``PATH``.
  - Clang UBSan (x64 on Windows; native on POSIX):
    ``clang++ -fsanitize=undefined -fno-sanitize-recover=all``
  - Clang ASan + UBSan (when compiler-rt ASan runtime is available):
    ``clang++ -fsanitize=address,undefined -fno-sanitize-recover=all``
  - Clang TSan: active on POSIX/Linux hosts; cleanly recorded as
    ``unsupported_on_host`` with exact POSIX CLI recipe on Windows.

Compiles and executes selected reconstructed Win2Win profiles with a portable
heap-backed C++17 test driver asserting 0 sanitizer findings and exit code 0,
and provides a built-in negative self-test probe (``--self-test``) proving that
each active sanitizer lane genuinely detects and reports deliberate bugs
(heap-buffer-overflow for ASan, signed-integer-overflow for UBSan).

Emits a ``win2win.sanitizer-lane.v1`` JSON report.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

REPORT_SCHEMA = "win2win.sanitizer-lane.v1"

DEFAULT_PROFILES: tuple[str, ...] = (
    "havok_mopp_assembler",
    "frostbite_math_and_io",
    "frostbite_memory_and_streams",
)

PROFILE_REGISTRY: dict[str, dict[str, Any]] = {
    "havok_mopp_assembler": {
        "header": PROFILES_DIR / "havok_mopp_assembler" / "havok_mopp_assembler.hpp",
        "source": PROFILES_DIR / "havok_mopp_assembler" / "havok_mopp_assembler.cpp",
        "include_dir": PROFILES_DIR / "havok_mopp_assembler",
        "define": "W2W_SAN_ENABLE_HAVOK_MOPP",
    },
    "frostbite_math_and_io": {
        "header": PROFILES_DIR / "frostbite_math_and_io" / "frostbite_math_and_io.hpp",
        "source": PROFILES_DIR / "frostbite_math_and_io" / "frostbite_math_and_io.cpp",
        "include_dir": PROFILES_DIR / "frostbite_math_and_io",
        "define": "W2W_SAN_ENABLE_FROSTBITE_MATH_IO",
    },
    "frostbite_memory_and_streams": {
        "header": PROFILES_DIR / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.hpp",
        "source": PROFILES_DIR / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.cpp",
        "include_dir": PROFILES_DIR / "frostbite_memory_and_streams",
        "define": "W2W_SAN_ENABLE_FROSTBITE_MEM_STREAMS",
    },
}

SANITIZER_FINDING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("asan", re.compile(r"ERROR:\s*AddressSanitizer", re.IGNORECASE)),
    ("asan", re.compile(r"SUMMARY:\s*AddressSanitizer", re.IGNORECASE)),
    ("asan", re.compile(r"heap-buffer-overflow|stack-buffer-overflow|heap-use-after-free|global-buffer-overflow", re.IGNORECASE)),
    ("ubsan", re.compile(r"runtime error:", re.IGNORECASE)),
    ("ubsan", re.compile(r"SUMMARY:\s*UndefinedBehaviorSanitizer", re.IGNORECASE)),
    ("tsan", re.compile(r"WARNING:\s*ThreadSanitizer", re.IGNORECASE)),
    ("tsan", re.compile(r"SUMMARY:\s*ThreadSanitizer", re.IGNORECASE)),
)

ASAN_NEGATIVE_PROBE_SOURCE = r"""#include <cstdint>
#include <cstdio>

int main() {
    volatile std::uint8_t* buf = new volatile std::uint8_t[16];
    for (int i = 0; i < 16; ++i) {
        buf[i] = static_cast<std::uint8_t>(i);
    }
    // Deliberate heap-buffer-overflow (8 bytes past allocation end) for ASan self-test.
    volatile int oob_index = 24;
    buf[oob_index] = 0x42u;
    std::uint8_t observed = buf[oob_index];
    delete[] buf;
    std::printf("unexpected_no_asan:%u\n", static_cast<unsigned>(observed));
    return 0;
}
"""

UBSAN_NEGATIVE_PROBE_SOURCE = r"""#include <climits>
#include <cstdio>

int main() {
    // Deliberate signed integer overflow for UBSan self-test.
    volatile int lhs = INT_MAX;
    volatile int rhs = 1;
    int overflowed = lhs + rhs;
    std::printf("unexpected_no_ubsan:%d\n", overflowed);
    return 0;
}
"""

TSAN_NEGATIVE_PROBE_SOURCE = r"""#include <cstdio>
#include <thread>

static int g_racy_counter = 0;

int main() {
    std::thread t1([]() {
        for (int i = 0; i < 10000; ++i) {
            g_racy_counter += 1;
        }
    });
    std::thread t2([]() {
        for (int i = 0; i < 10000; ++i) {
            g_racy_counter += 1;
        }
    });
    t1.join();
    t2.join();
    std::printf("racy_counter:%d\n", g_racy_counter);
    return 0;
}
"""

PROFILE_DRIVER_SOURCE = r"""#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#ifdef W2W_SAN_ENABLE_HAVOK_MOPP
#include "havok_mopp_assembler.hpp"
#endif

#ifdef W2W_SAN_ENABLE_FROSTBITE_MATH_IO
#include "frostbite_math_and_io.hpp"
#endif

#ifdef W2W_SAN_ENABLE_FROSTBITE_MEM_STREAMS
#include "frostbite_memory_and_streams.hpp"
#endif

using namespace win2win::recovered;

namespace {

bool approx_eq(float a, float b, float tol = 1e-4f) {
    return std::fabs(a - b) <= tol;
}

#ifdef W2W_SAN_ENABLE_HAVOK_MOPP
struct MoppMockState {
    std::uint32_t tls_slots[16] = {};
    int tls_get_calls = 0;
    int dealloc_calls = 0;
    std::uint32_t last_mgr_va = 0u;
    HkpMoppDefaultAssembler32* last_obj = nullptr;
    std::uint32_t last_num_bytes = 0u;
    std::uint32_t last_mem_class = 0u;
};

MoppMockState g_mopp_mock;

std::uint32_t __stdcall mopp_mock_tls_get(std::uint32_t slot) {
    ++g_mopp_mock.tls_get_calls;
    if (slot < 16u) {
        return g_mopp_mock.tls_slots[slot];
    }
    return 0u;
}

void __cdecl mopp_mock_dealloc(
    std::uint32_t memory_mgr_va,
    HkpMoppDefaultAssembler32* obj,
    std::uint32_t num_bytes,
    std::uint32_t mem_class) {
    ++g_mopp_mock.dealloc_calls;
    g_mopp_mock.last_mgr_va = memory_mgr_va;
    g_mopp_mock.last_obj = obj;
    g_mopp_mock.last_num_bytes = num_bytes;
    g_mopp_mock.last_mem_class = mem_class;
}

bool check_havok_mopp_assembler() {
    g_mopp_mock = MoppMockState{};

    // Heap-allocate objects so ASan guards every field read/write with redzones.
    auto asm_obj = std::make_unique<HkpMoppDefaultAssembler32>();
    std::memset(asm_obj.get(), 0, sizeof(HkpMoppDefaultAssembler32));
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj->mem_size_and_flags = 0x0064u;
    asm_obj->reference_count = 1u;

    if (recovered_mopp_default_assembler_get_num_splits(asm_obj.get()) != 13u ||
        recovered_mopp_default_assembler_get_split_dirs_va(asm_obj.get()) != 0x0187E3B0u) {
        return false;
    }

    constexpr double kQuantRange = 254.0;
    constexpr double kScaleMult = 65536.0;

    auto bounds = std::make_unique<MoppNodeBounds32>();
    auto out_info = std::make_unique<MoppCodeInfo32>();

    // X-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, -10.0f, 90.0f, 2.0f, 12.0f, -5.0f, 15.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_x = static_cast<float>((kQuantRange / 100.0) * kScaleMult);
    if (!approx_eq(out_info->offset[0], -10.0f) ||
        !approx_eq(out_info->offset[1], 2.0f) ||
        !approx_eq(out_info->offset[2], -5.0f) ||
        !approx_eq(out_info->offset[3], exp_x, 1e-1f)) {
        return false;
    }

    // Y-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, 1.0f, 6.0f, -20.0f, 60.0f, 3.0f, 13.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_y = static_cast<float>((kQuantRange / 80.0) * kScaleMult);
    if (!approx_eq(out_info->offset[1], -20.0f) || !approx_eq(out_info->offset[3], exp_y, 1e-1f)) {
        return false;
    }

    // Z-dominant
    *bounds = MoppNodeBounds32{0u, 0u, 0u, 0.5f, 2.5f, 1.5f, 4.5f, -50.0f, 200.0f};
    recovered_mopp_default_assembler_calc_code_info(asm_obj.get(), bounds.get(), out_info.get());
    const float exp_z = static_cast<float>((kQuantRange / 250.0) * kScaleMult);
    if (!approx_eq(out_info->offset[2], -50.0f) || !approx_eq(out_info->offset[3], exp_z, 1e-1f)) {
        return false;
    }

    HavokMoppRuntimeOps ops{};
    ops.tls_get_value = &mopp_mock_tls_get;
    ops.deallocate_chunk = &mopp_mock_dealloc;

    // Non-deleting dtor
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    HkpMoppDefaultAssembler32* r0 =
        recovered_mopp_default_assembler_scalar_dtor(asm_obj.get(), 0u, 3u, &ops);
    if (r0 != asm_obj.get() || asm_obj->vtable_va != kHkBaseObjectVtableVa ||
        g_mopp_mock.tls_get_calls != 0 || g_mopp_mock.dealloc_calls != 0) {
        return false;
    }

    // Deleting dtor
    g_mopp_mock.tls_slots[3] = 0x01A2B3C4u;
    asm_obj->vtable_va = kHkpMoppDefaultAssemblerVtableVa;
    asm_obj->mem_size_and_flags = 0x0064u;
    HkpMoppDefaultAssembler32* r1 =
        recovered_mopp_default_assembler_scalar_dtor(asm_obj.get(), 1u, 3u, &ops);
    if (r1 != asm_obj.get() || asm_obj->vtable_va != kHkBaseObjectVtableVa ||
        g_mopp_mock.tls_get_calls != 1 || g_mopp_mock.dealloc_calls != 1 ||
        g_mopp_mock.last_mgr_va != 0x01A2B3C4u || g_mopp_mock.last_obj != asm_obj.get() ||
        g_mopp_mock.last_num_bytes != 0x0064u || g_mopp_mock.last_mem_class != kHkMemoryClassCdinfo) {
        return false;
    }

    return true;
}
#endif

#if defined(W2W_SAN_ENABLE_FROSTBITE_MATH_IO) || defined(W2W_SAN_ENABLE_FROSTBITE_MEM_STREAMS)
constexpr std::uint32_t kGuestBaseVa = 0x20000000u;
constexpr std::size_t kGuestMemSize = 8192u;

struct GuestMemory {
    std::vector<std::uint8_t> mem;
    int fallback_free_calls = 0;
    std::uint32_t last_fallback_free_va = 0u;

    void reset() {
        mem.assign(kGuestMemSize, 0u);
        fallback_free_calls = 0;
        last_fallback_free_va = 0u;
    }
};

GuestMemory g_guest;

std::uint8_t __cdecl guest_read_u8(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) >= g_guest.mem.size()) {
        return 0u;
    }
    return g_guest.mem[va - kGuestBaseVa];
}

void __cdecl guest_write_u8(std::uint32_t va, std::uint8_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) >= g_guest.mem.size()) {
        return;
    }
    g_guest.mem[va - kGuestBaseVa] = value;
}

std::uint32_t __cdecl guest_read_u32(std::uint32_t va) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > g_guest.mem.size()) {
        return 0u;
    }
    std::uint32_t out = 0u;
    std::memcpy(&out, &g_guest.mem[va - kGuestBaseVa], 4u);
    return out;
}

void __cdecl guest_write_u32(std::uint32_t va, std::uint32_t value) {
    if (va < kGuestBaseVa || (va - kGuestBaseVa) + 4u > g_guest.mem.size()) {
        return;
    }
    std::memcpy(&g_guest.mem[va - kGuestBaseVa], &value, 4u);
}

void __cdecl guest_fallback_free(std::uint32_t ptr_va) {
    ++g_guest.fallback_free_calls;
    g_guest.last_fallback_free_va = ptr_va;
}
#endif

#ifdef W2W_SAN_ENABLE_FROSTBITE_MATH_IO
bool check_frostbite_math_and_io() {
    g_guest.reset();
    FrostbiteMathIoRuntimeOps ops{};
    ops.read_u8 = &guest_read_u8;
    ops.write_u8 = &guest_write_u8;
    ops.read_u32 = &guest_read_u32;
    ops.write_u32 = &guest_write_u32;

    // Vec3 & float select
    if (!approx_eq(recovered_fb_math_select_f32(1.0f, 10.0f, -5.0f), 10.0f) ||
        !approx_eq(recovered_fb_math_select_f32(-0.5f, 10.0f, -5.0f), -5.0f)) {
        return false;
    }
    auto va = std::make_unique<FrostbiteMathIoVec3>(FrostbiteMathIoVec3{1.0f, -2.0f, 3.0f, 0.0f});
    auto vb = std::make_unique<FrostbiteMathIoVec3>(FrostbiteMathIoVec3{4.0f, 5.0f, -6.0f, 0.0f});
    auto vout = std::make_unique<FrostbiteMathIoVec3>();
    recovered_fb_vec3_negate(va.get(), vout.get());
    if (!approx_eq(vout->x, -1.0f) || !approx_eq(vout->y, 2.0f) || !approx_eq(vout->z, -3.0f)) {
        return false;
    }
    if (recovered_fb_vec3_equals(va.get(), va.get()) != 1u ||
        recovered_fb_vec3_not_equals(va.get(), vb.get()) != 1u ||
        !approx_eq(recovered_fb_vec3_dot(va.get(), vb.get()), -24.0f)) {
        return false;
    }
    recovered_fb_vec3_cross(vout.get(), va.get(), vb.get());
    if (!approx_eq(vout->x, -3.0f) || !approx_eq(vout->y, 18.0f) || !approx_eq(vout->z, 13.0f)) {
        return false;
    }

    // Mat4 & Vec4
    const FrostbiteMathIoVec4 r0{1.0f, 2.0f, 3.0f, 4.0f};
    const FrostbiteMathIoVec4 r1{5.0f, 6.0f, 7.0f, 8.0f};
    const FrostbiteMathIoVec4 r2{9.0f, 10.0f, 11.0f, 12.0f};
    const FrostbiteMathIoVec4 r3{13.0f, 14.0f, 15.0f, 16.0f};
    auto mat = std::make_unique<FrostbiteMathIoMat4>();
    auto mt = std::make_unique<FrostbiteMathIoMat4>();
    recovered_fb_mat4_init(mat.get(), &r0, &r1, &r2, &r3);
    recovered_fb_mat4_transpose_sse(
        &mt->rows[0], &mt->rows[1], &mt->rows[2], &mt->rows[3],
        &mat->rows[0], &mat->rows[1], &mat->rows[2], &mat->rows[3]);
    if (!approx_eq(mt->rows[0].y, 5.0f) || !approx_eq(mt->rows[3].w, 16.0f)) {
        return false;
    }

    FrostbiteMathIoVec4 v4add{}, v4sub{}, v4sc{}, v4lerp{};
    recovered_fb_vec4_add(&r0, &v4add, &r1);
    recovered_fb_vec4_sub(&r1, &v4sub, &r0);
    recovered_fb_vec4_scale(&r0, &v4sc, 2.0f);
    recovered_fb_vec4_scale_in_place(&v4sc, 0.5f);
    recovered_fb_vec4_lerp(&v4lerp, &r0, &r1, 0.25f);
    if (!approx_eq(v4add.x, 6.0f) || !approx_eq(v4sub.x, 4.0f) ||
        !approx_eq(v4sc.x, 1.0f) || !approx_eq(recovered_fb_vec4_dot(&r0, &r1), 70.0f) ||
        !approx_eq(v4lerp.x, 2.0f)) {
        return false;
    }

    // LinearTransform & AABB
    const FrostbiteMathIoVec3 lt_left{2.0f, 0.0f, 0.0f, 0.0f};
    const FrostbiteMathIoVec3 lt_up{0.0f, 3.0f, 0.0f, 0.0f};
    const FrostbiteMathIoVec3 lt_fwd{0.0f, 0.0f, 4.0f, 0.0f};
    const FrostbiteMathIoVec3 lt_trans{10.0f, 20.0f, 30.0f, 0.0f};
    auto xf = std::make_unique<FrostbiteMathIoLinearTransform>();
    recovered_fb_linear_transform_init(xf.get(), &lt_left, &lt_up, &lt_fwd, &lt_trans);
    const FrostbiteMathIoVec3 pt{1.0f, 2.0f, 3.0f, 0.0f};
    FrostbiteMathIoVec3 pt_out{}, dir_out{};
    recovered_fb_linear_transform_point(&pt_out, &pt, xf.get());
    recovered_fb_linear_transform_normal(&dir_out, &pt, xf.get());
    if (!approx_eq(pt_out.x, 12.0f) || !approx_eq(dir_out.z, 12.0f)) {
        return false;
    }
    auto box = std::make_unique<FrostbiteMathIoAxisAlignedBox>();
    const FrostbiteMathIoVec3 bmin{0.0f, 0.0f, 0.0f, 0.0f};
    const FrostbiteMathIoVec3 bmax{2.0f, 4.0f, 6.0f, 0.0f};
    recovered_fb_aabb_init(box.get(), &bmin, &bmax);
    const FrostbiteMathIoVec3 expand_pt{-1.0f, 10.0f, 3.0f, 0.0f};
    recovered_fb_aabb_add_point_sse(box.get(), &expand_pt);
    FrostbiteMathIoVec3 bsize{};
    recovered_fb_aabb_size(box.get(), &bsize);
    if (!approx_eq(bsize.x, 3.0f) || !approx_eq(bsize.y, 10.0f) || !approx_eq(bsize.z, 6.0f)) {
        return false;
    }

    // Hashing & CRC32 table
    const std::uint32_t h_djb = recovered_fb_hash_djb2_xor("BFBC2");
    const std::uint32_t h_ci = recovered_fb_hash_djb2_xor_ci("BFBC2");
    const std::uint32_t h_fnv = recovered_fb_hash_fnv1a_cstr("BFBC2");
    if (h_djb == 0u || h_ci != recovered_fb_hash_djb2_xor("bfbc2") || h_fnv == 0u) {
        return false;
    }
    FrostbiteMathIoHashResult32 hres{};
    recovered_fb_hash_ci_store(&hres, "BFBC2");
    if (hres.hash_value != h_ci) {
        return false;
    }
    const std::uint32_t crc_va = kGuestBaseVa + 0x100u;
    recovered_fb_crc32_init_table(0u, crc_va, &ops);
    if (guest_read_u32(crc_va) != 0u || guest_read_u32(crc_va + 4u) != 0x77073096u) {
        return false;
    }

    // Path normalization (heap-allocated string)
    std::vector<char> path_buf({'a', '\\', 'b', '/', 'c', '\0'});
    recovered_fb_path_normalize_slashes(path_buf.data(), '/');
    if (std::strcmp(path_buf.data(), "a/b/c") != 0) {
        return false;
    }

    // Endian swap & BitStream read
    const std::uint32_t bs_va = kGuestBaseVa + 0x600u;
    guest_write_u32(bs_va, 0xA55A1234u);
    guest_write_u32(bs_va + 4u, 0xDEADBEEFu);
    auto bs = std::make_unique<FrostbiteMathIoBitStream32>();
    std::memset(bs.get(), 0, sizeof(FrostbiteMathIoBitStream32));
    recovered_fb_bitstream_init_read(bs.get(), bs_va, 64u, &ops);
    const std::uint32_t bits8 = recovered_fb_bitstream_read_bits(bs.get(), 8u, &ops);
    if (bits8 == 0xFFFFFFFFu) {
        return false;
    }
    recovered_fb_bitstream_advance_bits(bs.get(), 8u, &ops);

    return true;
}
#endif

#ifdef W2W_SAN_ENABLE_FROSTBITE_MEM_STREAMS
bool check_frostbite_memory_and_streams() {
    g_guest.reset();
    FrostbiteCoreRuntimeOps ops{};
    ops.read_u8 = &guest_read_u8;
    ops.write_u8 = &guest_write_u8;
    ops.read_u32 = &guest_read_u32;
    ops.write_u32 = &guest_write_u32;
    ops.fallback_free = &guest_fallback_free;

    // Fletcher-16 & hex byte
    std::vector<std::uint8_t> sample = {0x01u, 0x02u, 0x03u, 0x04u};
    if (recovered_fb_compute_fletcher16(4u, sample.data()) != 0xE114u ||
        recovered_fb_compute_fletcher16(0u, sample.data()) != 0xFF00u ||
        recovered_fb_parse_hex_byte("7F") != 0x7Fu ||
        recovered_fb_parse_hex_byte("a9") != 0xA9u) {
        return false;
    }

    // LEB128 VarInt round-trip
    const std::uint32_t varints[5] = {0u, 127u, 128u, 300u, 0x12345678u};
    std::uint32_t w_cur = kGuestBaseVa + 0x000u;
    for (std::uint32_t v : varints) {
        recovered_fb_write_var_uint32(&w_cur, v, &ops);
    }
    std::uint32_t r_cur = kGuestBaseVa + 0x000u;
    for (std::uint32_t expected : varints) {
        if (recovered_fb_read_var_uint32(&r_cur, &ops) != expected) {
            return false;
        }
    }
    if (r_cur != w_cur) {
        return false;
    }

    // FixedBuffer & UniqueIdSet64
    auto fb1 = std::make_unique<FrostbiteCoreFixedBuffer32>();
    auto fb2 = std::make_unique<FrostbiteCoreFixedBuffer32>();
    std::memset(fb1.get(), 0, sizeof(FrostbiteCoreFixedBuffer32));
    std::memset(fb2.get(), 0, sizeof(FrostbiteCoreFixedBuffer32));
    fb1->length = 4u;
    fb2->length = 4u;
    std::memcpy(fb1->data, "BFBC", 4u);
    std::memcpy(fb2->data, "BFBC", 4u);
    if (recovered_fb_fixed_buffer_equals(fb1.get(), fb2.get()) != 1u) {
        return false;
    }
    fb2->data[3] = '2';
    if (recovered_fb_fixed_buffer_equals(fb1.get(), fb2.get()) != 0u) {
        return false;
    }

    auto id_set = std::make_unique<FrostbiteCoreUniqueIdSet64_32>();
    std::memset(id_set.get(), 0, sizeof(FrostbiteCoreUniqueIdSet64_32));
    FrostbiteCoreIdOwner32 owner{};
    owner.id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(&owner, id_set.get());
    owner.id_value = 0x2222u;
    recovered_fb_unique_id_set64_insert(&owner, id_set.get());
    owner.id_value = 0x1111u;
    recovered_fb_unique_id_set64_insert(&owner, id_set.get());
    if (id_set->count != 2u || id_set->entries[0] != 0x1111u || id_set->entries[1] != 0x2222u) {
        return false;
    }

    // BitArray operations
    const std::uint32_t ba_words_va = kGuestBaseVa + 0x100u;
    const std::uint32_t mask_words_va = kGuestBaseVa + 0x110u;
    const std::uint32_t empty_words_va = kGuestBaseVa + 0x120u;
    const std::uint32_t diff_out_va = kGuestBaseVa + 0x140u;
    const std::uint32_t set_out_va = kGuestBaseVa + 0x160u;

    guest_write_u32(ba_words_va + 0u, 0x0000000Du);
    guest_write_u32(ba_words_va + 4u, 0x00000005u);
    guest_write_u32(mask_words_va + 0u, 0x00000005u);
    guest_write_u32(mask_words_va + 4u, 0x00000001u);

    FrostbiteCoreBitArray32 ba{0u, ba_words_va, 0u, 64u, 2u};
    FrostbiteCoreBitArray32 ba_mask{0u, mask_words_va, 0u, 64u, 2u};
    FrostbiteCoreBitArray32 ba_empty{0u, empty_words_va, 0u, 64u, 2u};

    if (recovered_fb_bitarray_popcount(&ba, &ops) != 5u ||
        recovered_fb_bitarray_is_empty(&ba, &ops) != 0u ||
        recovered_fb_bitarray_is_empty(&ba_empty, &ops) != 1u ||
        recovered_fb_bitarray_find_first_zero(&ba, &ops) != 1u ||
        recovered_fb_bitarray_find_first_one(&ba, &ops) != 0u) {
        return false;
    }
    if (recovered_fb_bitarray_collect_diff(&ba, &ba_mask, diff_out_va, &ops) != 2u ||
        recovered_fb_bitarray_collect_set(&ba, set_out_va, 4u, &ops) != 4u) {
        return false;
    }

    // Pool free (in-pool & fallback)
    const std::uint32_t pool_hdr_va = kGuestBaseVa + 0x200u;
    const std::uint32_t pool_start_va = kGuestBaseVa + 0x300u;
    const std::uint32_t pool_end_va = kGuestBaseVa + 0x400u;
    FrostbiteCorePoolState32 pool_state{pool_hdr_va, pool_start_va, pool_end_va};
    recovered_fb_core_pool_free(pool_start_va + 0x20u, &pool_state, &ops);
    recovered_fb_core_pool_free(kGuestBaseVa + 0x500u, &pool_state, &ops);
    if (guest_read_u32(pool_hdr_va + 0x10u) != pool_start_va + 0x20u ||
        g_guest.fallback_free_calls != 1 ||
        g_guest.last_fallback_free_va != kGuestBaseVa + 0x500u) {
        return false;
    }

    // Hash table load factor & EASTL string transforms
    FrostbiteCoreHashTable32 ht{};
    ht.buckets_begin_va = 0x1000u;
    ht.buckets_end_va = 0x1040u; // 16 buckets (4 bytes each)
    ht.element_count = 8u;
    if (!approx_eq(recovered_fb_hashtable_load_factor(&ht), 0.5f)) {
        return false;
    }

    const std::uint32_t str_va = kGuestBaseVa + 0x600u;
    const char* raw_str = "AbC\\DeF/G";
    const std::size_t raw_len = std::strlen(raw_str);
    for (std::size_t i = 0; i <= raw_len; ++i) {
        guest_write_u8(str_va + static_cast<std::uint32_t>(i), static_cast<std::uint8_t>(raw_str[i]));
    }
    FrostbiteCoreStringRange32 range{str_va, str_va + static_cast<std::uint32_t>(raw_len)};
    recovered_fb_eastl_str_tolower(&range, &ops);
    recovered_fb_eastl_str_norm_slashes(&range, static_cast<std::uint8_t>('/'), &ops);
    if (guest_read_u8(str_va) != 'a' || guest_read_u8(str_va + 3u) != '/') {
        return false;
    }

    return true;
}
#endif

}  // namespace

int main() {
    bool all_ok = true;
    std::printf("{\"profiles\":{");
    bool first = true;

#ifdef W2W_SAN_ENABLE_HAVOK_MOPP
    {
        const bool ok = check_havok_mopp_assembler();
        all_ok = all_ok && ok;
        std::printf("%s\"havok_mopp_assembler\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_SAN_ENABLE_FROSTBITE_MATH_IO
    {
        const bool ok = check_frostbite_math_and_io();
        all_ok = all_ok && ok;
        std::printf("%s\"frostbite_math_and_io\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

#ifdef W2W_SAN_ENABLE_FROSTBITE_MEM_STREAMS
    {
        const bool ok = check_frostbite_memory_and_streams();
        all_ok = all_ok && ok;
        std::printf("%s\"frostbite_memory_and_streams\":%s", first ? "" : ",", ok ? "true" : "false");
        first = false;
    }
#endif

    std::printf("},\"all_passed\":%s}\n", all_ok ? "true" : "false");
    return all_ok ? 0 : 1;
}
"""


def _find_vcvars_bat(arch: str) -> Path | None:
    """Locate Visual Studio vcvars64.bat (x64) or vcvars32.bat (x86)."""
    bat_name = "vcvars64.bat" if arch == "x64" else "vcvars32.bat"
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
                cand = year_dir / edition / "VC" / "Auxiliary" / "Build" / bat_name
                if cand.is_file():
                    return cand
    return None


def _capture_vcvars_env(vcvars_bat: Path) -> dict[str, str]:
    """Run vcvars*.bat in cmd.exe and capture the resulting environment variables."""
    cmd = f'call "{vcvars_bat}" >nul && set'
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


def _cl_arch(cl_path: Path) -> str | None:
    """Return 'x64', 'x86', or None based on cl.exe banner."""
    try:
        proc = subprocess.run(
            [str(cl_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        banner = (proc.stdout + "\n" + proc.stderr).lower()
        if "for x64" in banner or "for amd64" in banner:
            return "x64"
        if "for x86" in banner:
            return "x86"
    except Exception:
        return None
    return None


def _find_msvc_asan_dll_dir(cl_path: Path, arch: str, vc_env: dict[str, str]) -> Path | None:
    """Find the directory containing the MSVC ASan dynamic runtime DLL."""
    dll_name = (
        "clang_rt.asan_dynamic-x86_64.dll"
        if arch == "x64"
        else "clang_rt.asan_dynamic-i386.dll"
    )
    direct = cl_path.parent / dll_name
    if direct.is_file():
        return cl_path.parent

    vc_tools = vc_env.get("VCToolsInstallDir") or vc_env.get("VCTOOLSINSTALLDIR")
    if vc_tools:
        bin_root = Path(vc_tools) / "bin"
        if bin_root.is_dir():
            for hit in bin_root.rglob(dll_name):
                return hit.parent
    return None


def _find_clangxx() -> Path | None:
    """Find clang++ executable on PATH or in standard LLVM / VS locations."""
    found = shutil.which("clang++")
    if found:
        return Path(found).resolve()

    if sys.platform == "win32":
        candidates = [
            Path(r"C:\Program Files\LLVM\bin\clang++.exe"),
            Path(r"C:\Program Files (x86)\LLVM\bin\clang++.exe"),
        ]
        for base in (
            Path(r"C:\Program Files\Microsoft Visual Studio"),
            Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
        ):
            if not base.is_dir():
                continue
            for year in ("18", "2022", "2019"):
                for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                    candidates.append(
                        base / year / edition / "VC" / "Tools" / "Llvm" / "x64" / "bin" / "clang++.exe"
                    )
                    candidates.append(
                        base / year / edition / "VC" / "Tools" / "Llvm" / "bin" / "clang++.exe"
                    )
        for cand in candidates:
            if cand.is_file():
                return cand.resolve()
    return None


def _clang_resource_dir(clangxx: Path) -> Path | None:
    try:
        proc = subprocess.run(
            [str(clangxx), "-print-resource-dir"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode == 0:
            raw = proc.stdout.strip()
            if raw:
                return Path(raw)
    except Exception:
        return None
    return None


def _prepend_path(env: dict[str, str], extra_dir: Path | None) -> dict[str, str]:
    """Return a copy of env with extra_dir prepended to PATH (case-safe on Windows)."""
    out = env.copy()
    if extra_dir is None:
        return out
    extra_str = str(extra_dir)
    path_key = "PATH"
    for k in out:
        if k.upper() == "PATH":
            path_key = k
            break
    existing = out.get(path_key, "")
    parts = [p for p in existing.split(os.pathsep) if p]
    if not any(os.path.normcase(p) == os.path.normcase(extra_str) for p in parts):
        out[path_key] = extra_str + (os.pathsep + existing if existing else "")
    return out


def _detect_sanitizer_findings(text: str) -> list[dict[str, str]]:
    """Scan output text for ASan/UBSan/TSan diagnostics."""
    findings: list[dict[str, str]] = []
    for line in text.splitlines():
        for kind, pat in SANITIZER_FINDING_PATTERNS:
            if pat.search(line):
                findings.append({"sanitizer": kind, "line": line.strip()})
                break
    return findings


def discover_sanitizer_toolchains() -> dict[str, dict[str, Any]]:
    """Discover all sanitizer toolchains and lanes available on this host.

    Returns a dict keyed by lane_id with runtime metadata (and internal
    ``_env`` dict stripped before JSON serialization).
    """
    lanes: dict[str, dict[str, Any]] = {}
    is_windows = sys.platform == "win32"

    vcvars_cache: dict[str, dict[str, str]] = {}

    def _get_vc_env(arch: str) -> tuple[Path | None, dict[str, str] | None]:
        bat = _find_vcvars_bat(arch)
        if bat is None:
            return None, None
        if arch not in vcvars_cache:
            vcvars_cache[arch] = _capture_vcvars_env(bat)
        return bat, vcvars_cache[arch]

    if is_windows:
        # 1. MSVC ASan x64 & x86
        for arch in ("x64", "x86"):
            lane_id = f"msvc_asan_{arch}"
            bat, vc_env = _get_vc_env(arch)
            cl_path: Path | None = None
            dll_dir: Path | None = None
            if vc_env is not None:
                cl_str = shutil.which("cl", path=vc_env.get("PATH") or vc_env.get("Path"))
                if cl_str:
                    cand = Path(cl_str).resolve()
                    if _cl_arch(cand) == arch:
                        cl_path = cand
                        dll_dir = _find_msvc_asan_dll_dir(cand, arch, vc_env)

            if cl_path is not None and dll_dir is not None and vc_env is not None:
                lanes[lane_id] = {
                    "lane_id": lane_id,
                    "compiler_kind": "msvc",
                    "arch": arch,
                    "sanitizers": ["asan"],
                    "status": "available",
                    "compiler_path": cl_path.as_posix(),
                    "vcvars_path": bat.as_posix() if bat else None,
                    "runtime_dll_dir": dll_dir.as_posix(),
                    "flags": ["/nologo", "/std:c++17", "/fsanitize=address", "/Zi", "/Od", "/EHsc", "/W4"],
                    "_env": vc_env,
                }
            else:
                lanes[lane_id] = {
                    "lane_id": lane_id,
                    "compiler_kind": "msvc",
                    "arch": arch,
                    "sanitizers": ["asan"],
                    "status": "unavailable",
                    "reason": (
                        f"MSVC {arch} cl.exe or ASan runtime DLL not found "
                        f"(vcvars={bat.as_posix() if bat else None})."
                    ),
                }

        # 2. Clang UBSan (and ASan+UBSan when clang_rt.asan_dynamic-x86_64.dll exists)
        clangxx = _find_clangxx()
        res_dir = _clang_resource_dir(clangxx) if clangxx else None
        win_rt_dir = (res_dir / "lib" / "windows") if res_dir else None
        _, vc_env_x64 = _get_vc_env("x64")

        ubsan_lib = (
            win_rt_dir / "clang_rt.ubsan_standalone-x86_64.lib"
            if win_rt_dir is not None
            else None
        )
        asan_dll = (
            win_rt_dir / "clang_rt.asan_dynamic-x86_64.dll"
            if win_rt_dir is not None
            else None
        )

        if clangxx and ubsan_lib and ubsan_lib.is_file() and vc_env_x64 is not None:
            lanes["clang_ubsan_x64"] = {
                "lane_id": "clang_ubsan_x64",
                "compiler_kind": "clang++",
                "arch": "x64",
                "sanitizers": ["ubsan"],
                "status": "available",
                "compiler_path": clangxx.as_posix(),
                "resource_dir": res_dir.as_posix() if res_dir else None,
                "runtime_dll_dir": win_rt_dir.as_posix() if win_rt_dir else None,
                "flags": [
                    "--target=x86_64-pc-windows-msvc",
                    "-std=c++17",
                    "-O1",
                    "-g",
                    "-fsanitize=undefined",
                    "-fno-sanitize-recover=all",
                ],
                "_env": vc_env_x64,
            }
        else:
            lanes["clang_ubsan_x64"] = {
                "lane_id": "clang_ubsan_x64",
                "compiler_kind": "clang++",
                "arch": "x64",
                "sanitizers": ["ubsan"],
                "status": "unavailable",
                "reason": "clang++ with Windows UBSan compiler-rt runtime not found.",
            }

        if (
            clangxx
            and ubsan_lib
            and ubsan_lib.is_file()
            and asan_dll
            and asan_dll.is_file()
            and vc_env_x64 is not None
        ):
            lanes["clang_asan_ubsan_x64"] = {
                "lane_id": "clang_asan_ubsan_x64",
                "compiler_kind": "clang++",
                "arch": "x64",
                "sanitizers": ["asan", "ubsan"],
                "status": "available",
                "compiler_path": clangxx.as_posix(),
                "resource_dir": res_dir.as_posix() if res_dir else None,
                "runtime_dll_dir": win_rt_dir.as_posix() if win_rt_dir else None,
                "flags": [
                    "--target=x86_64-pc-windows-msvc",
                    "-std=c++17",
                    "-O1",
                    "-g",
                    "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all",
                ],
                "_env": vc_env_x64,
            }
        else:
            lanes["clang_asan_ubsan_x64"] = {
                "lane_id": "clang_asan_ubsan_x64",
                "compiler_kind": "clang++",
                "arch": "x64",
                "sanitizers": ["asan", "ubsan"],
                "status": "unavailable",
                "reason": "clang++ with Windows ASan+UBSan compiler-rt runtime not found.",
            }

        # 3. TSan: unsupported on Windows hosts; record exact POSIX CLI recipe
        lanes["clang_tsan"] = {
            "lane_id": "clang_tsan",
            "compiler_kind": "clang++",
            "arch": "x64",
            "sanitizers": ["tsan"],
            "status": "unsupported_on_host",
            "reason": (
                "ThreadSanitizer (TSan) is not supported on Windows hosts by LLVM/MSVC; "
                "run on a Linux/macOS POSIX host using the recorded cli_recipe."
            ),
            "cli_recipe": (
                "clang++ -std=c++17 -O1 -g -fsanitize=thread -fno-omit-frame-pointer "
                "-D__cdecl= -D__stdcall= -DW2W_SAN_ENABLE_HAVOK_MOPP "
                "-DW2W_SAN_ENABLE_FROSTBITE_MATH_IO -DW2W_SAN_ENABLE_FROSTBITE_MEM_STREAMS "
                "-Itools/source-reconstruction/profiles/havok_mopp_assembler "
                "-Itools/source-reconstruction/profiles/frostbite_math_and_io "
                "-Itools/source-reconstruction/profiles/frostbite_memory_and_streams "
                "tools/source-reconstruction/profiles/havok_mopp_assembler/havok_mopp_assembler.cpp "
                "tools/source-reconstruction/profiles/frostbite_math_and_io/frostbite_math_and_io.cpp "
                "tools/source-reconstruction/profiles/frostbite_memory_and_streams/frostbite_memory_and_streams.cpp "
                "sanitizer_profile_driver.cpp -pthread -o sanitizer_tsan_driver && ./sanitizer_tsan_driver"
            ),
        }
    else:
        # POSIX / Linux / macOS host
        clangxx = _find_clangxx()
        base_env = os.environ.copy()
        arch = platform.machine() or "x86_64"
        for lane_id, sans, extra_flags in (
            ("clang_ubsan", ["ubsan"], ["-fsanitize=undefined", "-fno-sanitize-recover=all"]),
            (
                "clang_asan_ubsan",
                ["asan", "ubsan"],
                ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"],
            ),
            ("clang_tsan", ["tsan"], ["-fsanitize=thread", "-fno-omit-frame-pointer", "-pthread"]),
        ):
            if clangxx is not None:
                lanes[lane_id] = {
                    "lane_id": lane_id,
                    "compiler_kind": "clang++",
                    "arch": arch,
                    "sanitizers": sans,
                    "status": "available",
                    "compiler_path": clangxx.as_posix(),
                    "runtime_dll_dir": None,
                    "flags": [
                        "-std=c++17",
                        "-O1",
                        "-g",
                        "-D__cdecl=",
                        "-D__stdcall=",
                        *extra_flags,
                    ],
                    "_env": base_env,
                }
            else:
                lanes[lane_id] = {
                    "lane_id": lane_id,
                    "compiler_kind": "clang++",
                    "arch": arch,
                    "sanitizers": sans,
                    "status": "unavailable",
                    "reason": "clang++ not found on PATH.",
                }

    return lanes


def _compile_binary(
    lane: dict[str, Any],
    sources: list[Path],
    include_dirs: list[Path],
    defines: list[str],
    out_exe: Path,
    work_dir: Path,
) -> tuple[list[str], subprocess.CompletedProcess[str]]:
    """Compile C++ sources with the given sanitizer lane."""
    work_dir.mkdir(parents=True, exist_ok=True)
    out_exe.parent.mkdir(parents=True, exist_ok=True)

    kind = lane["compiler_kind"]
    compiler_path = lane["compiler_path"]
    build_env = lane["_env"]

    if kind == "msvc":
        obj_dir = work_dir / "obj"
        obj_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            compiler_path,
            *lane["flags"],
            "/D_CRT_SECURE_NO_WARNINGS",
        ]
        for d in defines:
            cmd.append(f"/D{d}")
        for inc in include_dirs:
            cmd.extend(["/I", str(inc)])
        cmd.extend(str(s) for s in sources)
        cmd.append(f"/Fo{obj_dir}\\")
        cmd.append(f"/Fd{work_dir / 'vc_asan.pdb'}")
        cmd.append(f"/Fe{out_exe}")
    elif kind == "clang++":
        cmd = [
            compiler_path,
            *lane["flags"],
            "-D_CRT_SECURE_NO_WARNINGS",
            "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
        ]
        for d in defines:
            cmd.append(f"-D{d}")
        for inc in include_dirs:
            cmd.extend(["-I", str(inc)])
        cmd.extend(str(s) for s in sources)
        cmd.extend(["-o", str(out_exe)])
    else:
        raise ValueError(f"Unsupported compiler_kind: {kind}")

    proc = subprocess.run(
        cmd,
        cwd=str(work_dir),
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return cmd, proc


def _run_sanitized_binary(
    lane: dict[str, Any],
    exe_path: Path,
    *,
    timeout: int = 30,
) -> tuple[subprocess.CompletedProcess[str], float]:
    """Execute a sanitizer-instrumented binary with runtime DLL dir on PATH."""
    dll_dir_str = lane.get("runtime_dll_dir")
    dll_dir = Path(dll_dir_str) if dll_dir_str else None
    run_env = _prepend_path(lane["_env"], dll_dir)
    run_env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=0:exitcode=77"
    run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1:exitcode=78"
    run_env["TSAN_OPTIONS"] = "halt_on_error=1:exitcode=79"

    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(exe_path)],
        env=run_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return proc, elapsed_ms


def _run_negative_probe(
    lane: dict[str, Any],
    probe_kind: str,
    work_dir: Path,
) -> dict[str, Any]:
    """Compile and execute a deliberate-bug probe and assert the sanitizer catches it."""
    if probe_kind == "asan":
        source_text = ASAN_NEGATIVE_PROBE_SOURCE
        source_name = "probe_asan_heap_overflow.cpp"
        expected_san = "asan"
    elif probe_kind == "ubsan":
        source_text = UBSAN_NEGATIVE_PROBE_SOURCE
        source_name = "probe_ubsan_signed_overflow.cpp"
        expected_san = "ubsan"
    elif probe_kind == "tsan":
        source_text = TSAN_NEGATIVE_PROBE_SOURCE
        source_name = "probe_tsan_data_race.cpp"
        expected_san = "tsan"
    else:
        raise ValueError(f"Unknown probe kind: {probe_kind}")

    probe_dir = work_dir / f"selftest_{lane['lane_id']}_{probe_kind}"
    probe_dir.mkdir(parents=True, exist_ok=True)
    src_path = probe_dir / source_name
    src_path.write_text(source_text, encoding="utf-8")

    ext = ".exe" if sys.platform == "win32" else ""
    exe_path = probe_dir / f"probe_{probe_kind}{ext}"

    compile_cmd, c_proc = _compile_binary(
        lane=lane,
        sources=[src_path],
        include_dirs=[],
        defines=[],
        out_exe=exe_path,
        work_dir=probe_dir,
    )
    if c_proc.returncode != 0 or not exe_path.is_file():
        return {
            "lane_id": lane["lane_id"],
            "probe": probe_kind,
            "compiled": False,
            "bug_detected": False,
            "passed": False,
            "compile_returncode": c_proc.returncode,
            "compile_cmd": compile_cmd,
            "compile_stderr": (c_proc.stdout + "\n" + c_proc.stderr).strip()[:1000],
        }

    r_proc, elapsed_ms = _run_sanitized_binary(lane, exe_path)
    combined = (r_proc.stdout or "") + "\n" + (r_proc.stderr or "")
    findings = _detect_sanitizer_findings(combined)
    matched = [f for f in findings if f["sanitizer"] == expected_san]
    bug_detected = (r_proc.returncode != 0) and (len(matched) > 0)

    return {
        "lane_id": lane["lane_id"],
        "probe": probe_kind,
        "compiled": True,
        "exit_code": r_proc.returncode,
        "duration_ms": round(elapsed_ms, 3),
        "bug_detected": bug_detected,
        "matched_diagnostics": [m["line"] for m in matched[:5]],
        "passed": bug_detected,
        "compile_cmd": compile_cmd,
    }


def _run_profile_lane(
    lane: dict[str, Any],
    profiles: list[str],
    driver_cpp: Path,
    work_dir: Path,
) -> dict[str, Any]:
    """Compile and run the selected profiles under a single active sanitizer lane."""
    lane_dir = work_dir / f"lane_{lane['lane_id']}"
    lane_dir.mkdir(parents=True, exist_ok=True)

    sources: list[Path] = []
    include_dirs: list[Path] = []
    defines: list[str] = []
    for prof_name in profiles:
        meta = PROFILE_REGISTRY[prof_name]
        sources.append(meta["source"])
        include_dirs.append(meta["include_dir"])
        defines.append(meta["define"])
    sources.append(driver_cpp)

    ext = ".exe" if sys.platform == "win32" else ""
    exe_path = lane_dir / f"sanitizer_profile_driver{ext}"

    compile_cmd, c_proc = _compile_binary(
        lane=lane,
        sources=sources,
        include_dirs=include_dirs,
        defines=defines,
        out_exe=exe_path,
        work_dir=lane_dir,
    )
    if c_proc.returncode != 0 or not exe_path.is_file():
        return {
            "lane_id": lane["lane_id"],
            "status": "compile_failed",
            "sanitizers": lane["sanitizers"],
            "arch": lane["arch"],
            "compiled": False,
            "passed": False,
            "compile_returncode": c_proc.returncode,
            "compile_cmd": compile_cmd,
            "compile_stderr": (c_proc.stdout + "\n" + c_proc.stderr).strip()[:2000],
            "sanitizer_findings": [],
        }

    r_proc, elapsed_ms = _run_sanitized_binary(lane, exe_path)
    combined = (r_proc.stdout or "") + "\n" + (r_proc.stderr or "")
    findings = _detect_sanitizer_findings(combined)

    parsed_checks: dict[str, Any] | None = None
    parse_error: str | None = None
    stdout_clean = (r_proc.stdout or "").strip()
    if stdout_clean:
        try:
            parsed_checks = json.loads(stdout_clean.splitlines()[-1])
        except json.JSONDecodeError as exc:
            parse_error = str(exc)

    driver_passed = (
        parsed_checks is not None
        and parsed_checks.get("all_passed") is True
        and all(
            parsed_checks.get("profiles", {}).get(p) is True
            for p in profiles
        )
    )
    passed = (r_proc.returncode == 0) and (len(findings) == 0) and driver_passed

    return {
        "lane_id": lane["lane_id"],
        "status": "passed" if passed else "failed",
        "sanitizers": lane["sanitizers"],
        "arch": lane["arch"],
        "compiled": True,
        "exit_code": r_proc.returncode,
        "duration_ms": round(elapsed_ms, 3),
        "sanitizer_findings_count": len(findings),
        "sanitizer_findings": findings,
        "checks": parsed_checks,
        "parse_error": parse_error,
        "passed": passed,
        "compile_cmd": compile_cmd,
        "stderr_excerpt": (r_proc.stderr or "").strip()[:1000],
    }


def _strip_internal_fields(toolchains: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    clean: dict[str, dict[str, Any]] = {}
    for k, v in toolchains.items():
        clean[k] = {fk: fv for fk, fv in v.items() if not fk.startswith("_")}
    return clean


def run_sanitizer_verification(
    *,
    profiles: list[str] | None = None,
    lane_filter: list[str] | None = None,
    self_test: bool = False,
    self_test_only: bool = False,
    out_dir: Path | None = None,
    json_out: Path | None = None,
) -> dict[str, Any]:
    """Run the sanitizer verification lane and return a win2win.sanitizer-lane.v1 report."""
    selected_profiles = list(profiles) if profiles else list(DEFAULT_PROFILES)
    unknown = [p for p in selected_profiles if p not in PROFILE_REGISTRY]
    if unknown:
        raise ValueError(
            f"Unknown profile(s): {unknown}. Supported: {sorted(PROFILE_REGISTRY)}"
        )

    toolchains = discover_sanitizer_toolchains()

    if lane_filter:
        selected_lane_ids = [lid for lid in lane_filter if lid in toolchains]
        missing_lanes = [lid for lid in lane_filter if lid not in toolchains]
        if missing_lanes:
            raise ValueError(
                f"Unknown lane(s): {missing_lanes}. Available keys: {sorted(toolchains)}"
            )
    else:
        selected_lane_ids = list(toolchains.keys())

    active_lanes = [
        toolchains[lid]
        for lid in selected_lane_ids
        if toolchains[lid].get("status") == "available"
    ]

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if out_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="w2w_sanitizer_lane_")
        work_dir = Path(temp_ctx.name)
    else:
        work_dir = out_dir.resolve()
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        self_test_results: list[dict[str, Any]] = []
        if self_test or self_test_only:
            for lane in active_lanes:
                for san in lane["sanitizers"]:
                    if san in ("asan", "ubsan", "tsan"):
                        self_test_results.append(
                            _run_negative_probe(lane, san, work_dir)
                        )

        lane_results: list[dict[str, Any]] = []
        if not self_test_only:
            driver_cpp = work_dir / "sanitizer_profile_driver.cpp"
            driver_cpp.write_text(PROFILE_DRIVER_SOURCE, encoding="utf-8")

            for lid in selected_lane_ids:
                lane = toolchains[lid]
                status = lane.get("status")
                if status == "available":
                    lane_results.append(
                        _run_profile_lane(lane, selected_profiles, driver_cpp, work_dir)
                    )
                else:
                    entry: dict[str, Any] = {
                        "lane_id": lid,
                        "status": status,
                        "sanitizers": lane.get("sanitizers", []),
                        "arch": lane.get("arch"),
                        "reason": lane.get("reason"),
                        "passed": None,
                    }
                    if "cli_recipe" in lane:
                        entry["cli_recipe"] = lane["cli_recipe"]
                    lane_results.append(entry)

        has_active_lane = len(active_lanes) > 0
        self_test_passed = (
            all(r["passed"] for r in self_test_results)
            if (self_test or self_test_only)
            else True
        )
        profile_lanes_executed = [
            r for r in lane_results if r.get("status") in ("passed", "failed", "compile_failed")
        ]
        profiles_passed = (
            all(r["passed"] is True for r in profile_lanes_executed)
            if not self_test_only
            else True
        )
        all_passed = has_active_lane and self_test_passed and profiles_passed

        report: dict[str, Any] = {
            "schema": REPORT_SCHEMA,
            "host": {
                "platform": sys.platform,
                "system": platform.system(),
                "machine": platform.machine(),
            },
            "profiles": selected_profiles if not self_test_only else [],
            "toolchains": _strip_internal_fields(toolchains),
            "active_lane_count": len(active_lanes),
            "lanes": lane_results,
            "self_test": {
                "enabled": bool(self_test or self_test_only),
                "probes": self_test_results,
                "all_passed": self_test_passed,
            },
            "all_passed": all_passed,
        }

        if json_out is not None:
            json_out = json_out.resolve()
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        if out_dir is not None:
            default_report = work_dir / "sanitizer-lane-report.json"
            if json_out is None or default_report != json_out:
                default_report.write_text(
                    json.dumps(report, indent=2) + "\n", encoding="utf-8"
                )

        return report
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "ASan / UBSan / TSan sanitizer verification lane for reconstructed "
            "Win2Win C++ profiles (schema win2win.sanitizer-lane.v1)."
        )
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=list(DEFAULT_PROFILES),
        help=(
            "Reconstructed Win2Win profiles to compile and run under sanitizers "
            f"(default: {' '.join(DEFAULT_PROFILES)})."
        ),
    )
    parser.add_argument(
        "--lanes",
        nargs="+",
        default=None,
        help="Optional subset of sanitizer lane IDs to execute (default: all discovered).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Also run negative probes (heap-buffer-overflow / signed-overflow) to prove sanitizers trigger.",
    )
    parser.add_argument(
        "--self-test-only",
        action="store_true",
        help="Run only the negative self-test probes without running profile lanes.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional directory to retain compiled sanitizer binaries and report.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Path to write win2win.sanitizer-lane.v1 JSON report.",
    )
    args = parser.parse_args(argv)

    try:
        report = run_sanitizer_verification(
            profiles=args.profiles,
            lane_filter=args.lanes,
            self_test=args.self_test,
            self_test_only=args.self_test_only,
            out_dir=args.out_dir,
            json_out=args.json_out,
        )
    except Exception as exc:
        print(f"verify_sanitizer_lane error: {exc}", file=sys.stderr)
        return 2

    passed_lanes = [r["lane_id"] for r in report["lanes"] if r.get("passed") is True]
    unsupported_lanes = [
        r["lane_id"] for r in report["lanes"] if r.get("status") == "unsupported_on_host"
    ]
    probe_count = len(report["self_test"]["probes"])
    print(
        f"verify_sanitizer_lane: active_lanes={report['active_lane_count']} "
        f"passed_lanes={passed_lanes} unsupported={unsupported_lanes} "
        f"self_test_probes={probe_count} all_passed={report['all_passed']}"
    )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
