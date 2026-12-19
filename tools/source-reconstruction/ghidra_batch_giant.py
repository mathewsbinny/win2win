"""Headless Ghidra 12.1.4 Batch Bridge for giant (>=500B, up to 1 MiB) Win32 functions.

Implements a 3-stage pipeline to bridge the remaining unrecovered tail of large
Win32 PE32 functions cleanly into Win2Win `win2win.reconstruction-profile.v1`
profiles:

  1. `--select-giants`: Scans a PE32 binary (excluding all existing
     `tools/source-reconstruction/profiles/*/profile.json` region VAs and
     optional `--exclude-vas-json`), ranks the largest unrecovered functions
     (`500 <= size <= 1048576` by default) by call in-degree, size, and
     leaf/bounded-call friendliness, and writes a `win2win.ghidra-batch-manifest.v1`
     manifest JSON.

  2. `--run-ghidra`: Invokes Ghidra `analyzeHeadless` ONCE per batch via
     `ghidra_scripts/ExportGiantDecomp.java`, reusing a persistent
     `--project-dir` (`-process <program> -noanalysis` on subsequent batches)
     to export structured `win2win.ghidra-batch-decomp.v1` JSON. Supports
     `--decomp-cache <path>` to persist/merge VA-keyed decompilations on disk
     and skip already-cached VAs.

  3. `--emit-from-decomp`: Normalizes Ghidra C (`undefined4`, `undefined2`,
     `undefined1`, `byte`, `uint`, `int4`, `CONCAT44`, `SUB41`, `ZEXT*`,
     `SEXT*`, `CARRY4`, `SCARRY4`, `SBORROW4`, etc.) into MSVC `/W4 /WX` clean
     C++20 and emits a valid `win2win.reconstruction-profile.v1` profile
     (`profile.json`, `<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`) ready
     for `run_profile.py` and `classify_widths.py`. Supports `--from-cache <path>`
     to emit directly from a persistent disk cache without launching Java/Ghidra.
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import Any

import pefile

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
except ImportError:  # pragma: no cover - capstone is installed in Win2Win env
    Cs = None  # type: ignore[assignment]
    CS_ARCH_X86 = 0
    CS_MODE_32 = 0
    X86_OP_IMM = 0
    X86_OP_MEM = 0
    X86_OP_REG = 0

HERE = Path(__file__).resolve().parent
GHIDRA_SCRIPTS_DIR = HERE / "ghidra_scripts"
DEFAULT_PROFILES_DIR = HERE / "profiles"
DEFAULT_GHIDRA_HOME = Path(r"C:\Tools\ghidra_12.1.4_PUBLIC")

MANIFEST_SCHEMA = "win2win.ghidra-batch-manifest.v1"
DECOMP_SCHEMA = "win2win.ghidra-batch-decomp.v1"
CACHE_SCHEMA = "win2win.ghidra-decomp-cache.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

DEFAULT_MAX_SIZE = 1048576
DEFAULT_PER_FUNC_TIMEOUT = 120
DEFAULT_SCRATCH_WORDS = 4096

# Portable MSVC /W4 /WX clean C++20 implementations of Ghidra decompiler
# intrinsics (`CONCAT*`, `SUB*`, `ZEXT*`, `SEXT*`, `CARRY*`, `SCARRY*`,
# `SBORROW*`, `ROL4`, `ROR4`, `ABS`, `POPCOUNT`, `LZCOUNT`, etc.).
GHIDRA_INTRINSICS_CPP = r"""namespace win2win::ghidra_intrinsics {

template <typename T>
inline std::uint32_t to_u32(T v) noexcept {
    if constexpr (std::is_pointer_v<T>) {
        return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(v));
    } else {
        return static_cast<std::uint32_t>(v);
    }
}

template <typename T>
inline std::int32_t to_i32(T v) noexcept {
    if constexpr (std::is_pointer_v<T>) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(v)));
    } else {
        return static_cast<std::int32_t>(v);
    }
}

inline std::uint16_t CONCAT11(std::uint8_t hi, std::uint8_t lo) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(hi) << 8u) | static_cast<std::uint16_t>(lo));
}

inline std::uint32_t CONCAT22(std::uint16_t hi, std::uint16_t lo) noexcept {
    return (static_cast<std::uint32_t>(hi) << 16u) | static_cast<std::uint32_t>(lo);
}

template <typename H, typename L>
inline std::uint32_t CONCAT31(H hi, L lo) noexcept {
    return ((to_u32(hi) & 0x00FFFFFFu) << 8u) | static_cast<std::uint32_t>(static_cast<std::uint8_t>(lo));
}

template <typename H, typename L>
inline std::uint32_t CONCAT13(H hi, L lo) noexcept {
    return (static_cast<std::uint32_t>(static_cast<std::uint8_t>(hi)) << 24u) | (to_u32(lo) & 0x00FFFFFFu);
}

inline std::uint32_t CONCAT21(std::uint16_t hi, std::uint8_t lo) noexcept {
    return (static_cast<std::uint32_t>(hi) << 8u) | static_cast<std::uint32_t>(lo);
}

inline std::uint32_t CONCAT12(std::uint8_t hi, std::uint16_t lo) noexcept {
    return (static_cast<std::uint32_t>(hi) << 16u) | static_cast<std::uint32_t>(lo);
}

template <typename H, typename L>
inline std::uint64_t CONCAT44(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi)) << 32u) | static_cast<std::uint64_t>(to_u32(lo));
}

template <typename H, typename L>
inline std::uint64_t CONCAT42(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi)) << 16u) | static_cast<std::uint64_t>(static_cast<std::uint16_t>(lo));
}

template <typename H, typename L>
inline std::uint64_t CONCAT24(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(static_cast<std::uint16_t>(hi)) << 32u) | static_cast<std::uint64_t>(to_u32(lo));
}

template <typename H, typename L>
inline std::uint64_t CONCAT41(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi)) << 8u) | static_cast<std::uint64_t>(static_cast<std::uint8_t>(lo));
}

template <typename H, typename L>
inline std::uint64_t CONCAT14(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(static_cast<std::uint8_t>(hi)) << 32u) | static_cast<std::uint64_t>(to_u32(lo));
}

inline std::uint64_t CONCAT15(std::uint8_t hi, std::uint64_t lo) noexcept {
    return (static_cast<std::uint64_t>(hi) << 40u) | (lo & 0x000000FFFFFFFFFFULL);
}

inline std::uint64_t CONCAT16(std::uint8_t hi, std::uint64_t lo) noexcept {
    return (static_cast<std::uint64_t>(hi) << 48u) | (lo & 0x0000FFFFFFFFFFFFULL);
}

inline std::uint64_t CONCAT17(std::uint8_t hi, std::uint64_t lo) noexcept {
    return (static_cast<std::uint64_t>(hi) << 56u) | (lo & 0x00FFFFFFFFFFFFFFULL);
}

template <typename H, typename L>
inline std::uint64_t CONCAT23(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(static_cast<std::uint16_t>(hi)) << 24u) | static_cast<std::uint64_t>(to_u32(lo) & 0x00FFFFFFu);
}

inline std::uint64_t CONCAT25(std::uint16_t hi, std::uint64_t lo) noexcept {
    return (static_cast<std::uint64_t>(hi) << 40u) | (lo & 0x000000FFFFFFFFFFULL);
}

inline std::uint64_t CONCAT26(std::uint16_t hi, std::uint64_t lo) noexcept {
    return (static_cast<std::uint64_t>(hi) << 48u) | (lo & 0x0000FFFFFFFFFFFFULL);
}

template <typename H, typename L>
inline std::uint64_t CONCAT32(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi) & 0x00FFFFFFu) << 16u) | static_cast<std::uint64_t>(static_cast<std::uint16_t>(lo));
}

template <typename H, typename L>
inline std::uint64_t CONCAT33(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi) & 0x00FFFFFFu) << 24u) | static_cast<std::uint64_t>(to_u32(lo) & 0x00FFFFFFu);
}

template <typename H, typename L>
inline std::uint64_t CONCAT34(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi) & 0x00FFFFFFu) << 32u) | static_cast<std::uint64_t>(to_u32(lo));
}

template <typename H, typename L>
inline std::uint64_t CONCAT35(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi) & 0x00FFFFFFu) << 40u) | (static_cast<std::uint64_t>(lo) & 0x000000FFFFFFFFFFULL);
}

template <typename H, typename L>
inline std::uint64_t CONCAT43(H hi, L lo) noexcept {
    return (static_cast<std::uint64_t>(to_u32(hi)) << 24u) | static_cast<std::uint64_t>(to_u32(lo) & 0x00FFFFFFu);
}

inline std::uint64_t CONCAT51(std::uint64_t hi, std::uint8_t lo) noexcept {
    return ((hi & 0x000000FFFFFFFFFFULL) << 8u) | static_cast<std::uint64_t>(lo);
}

inline std::uint64_t CONCAT52(std::uint64_t hi, std::uint16_t lo) noexcept {
    return ((hi & 0x000000FFFFFFFFFFULL) << 16u) | static_cast<std::uint64_t>(lo);
}

inline std::uint64_t CONCAT53(std::uint64_t hi, std::uint32_t lo) noexcept {
    return ((hi & 0x000000FFFFFFFFFFULL) << 24u) | static_cast<std::uint64_t>(lo & 0x00FFFFFFu);
}

inline std::uint64_t CONCAT61(std::uint64_t hi, std::uint8_t lo) noexcept {
    return ((hi & 0x0000FFFFFFFFFFFFULL) << 8u) | static_cast<std::uint64_t>(lo);
}

inline std::uint64_t CONCAT62(std::uint64_t hi, std::uint16_t lo) noexcept {
    return ((hi & 0x0000FFFFFFFFFFFFULL) << 16u) | static_cast<std::uint64_t>(lo);
}

inline std::uint64_t CONCAT71(std::uint64_t hi, std::uint8_t lo) noexcept {
    return ((hi & 0x00FFFFFFFFFFFFFFULL) << 8u) | static_cast<std::uint64_t>(lo);
}

struct Vec16 {
    alignas(16) std::uint8_t bytes[16];
    Vec16& operator=(const std::uint8_t (&src)[16]) noexcept {
        std::memcpy(bytes, src, 16u);
        return *this;
    }
    operator std::uint8_t*() noexcept { return bytes; }
    operator const std::uint8_t*() const noexcept { return bytes; }
    std::uint8_t& operator[](std::size_t i) noexcept { return bytes[i]; }
    const std::uint8_t& operator[](std::size_t i) const noexcept { return bytes[i]; }
};

template <typename Ret, typename T>
inline Ret sub_bytes(const T& x, unsigned int byte_offset) noexcept {
    if constexpr (std::is_same_v<std::decay_t<T>, Vec16>) {
        Ret out = 0;
        if (byte_offset + sizeof(Ret) <= 16u) {
            std::memcpy(&out, x.bytes + byte_offset, sizeof(Ret));
        }
        return out;
    } else if constexpr (std::is_array_v<T>) {
        Ret out = 0;
        if (byte_offset + sizeof(Ret) <= sizeof(T)) {
            std::memcpy(&out, reinterpret_cast<const std::uint8_t*>(x) + byte_offset, sizeof(Ret));
        }
        return out;
    } else if constexpr (std::is_pointer_v<T>) {
        const std::uint64_t u = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(x));
        return static_cast<Ret>(byte_offset < 8u ? (u >> (byte_offset * 8u)) : 0ULL);
    } else if constexpr (std::is_floating_point_v<T>) {
        std::uint64_t u = 0ULL;
        const std::size_t n = sizeof(T) < sizeof(u) ? sizeof(T) : sizeof(u);
        std::memcpy(&u, &x, n);
        return static_cast<Ret>(byte_offset < 8u ? (u >> (byte_offset * 8u)) : 0ULL);
    } else {
        const std::uint64_t u = static_cast<std::uint64_t>(x);
        return static_cast<Ret>(byte_offset < 8u ? (u >> (byte_offset * 8u)) : 0ULL);
    }
}

template <typename T>
inline std::uint8_t SUB21(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint8_t>(x, byte_offset);
}

template <typename T>
inline std::uint8_t SUB41(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint8_t>(x, byte_offset);
}

template <typename T>
inline std::uint16_t SUB42(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint16_t>(x, byte_offset);
}

template <typename T>
inline std::uint32_t SUB43(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint32_t>(x, byte_offset) & 0x00FFFFFFu;
}

template <typename T>
inline std::uint8_t SUB81(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint8_t>(x, byte_offset);
}

template <typename T>
inline std::uint16_t SUB82(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint16_t>(x, byte_offset);
}

template <typename T>
inline std::uint32_t SUB84(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint32_t>(x, byte_offset);
}

template <typename T>
inline std::uint8_t SUB16_1(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint8_t>(x, byte_offset);
}

template <typename T>
inline std::uint16_t SUB16_2(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint16_t>(x, byte_offset);
}

template <typename T>
inline std::uint32_t SUB16_4(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint32_t>(x, byte_offset);
}

template <typename T>
inline std::uint64_t SUB16_8(const T& x, unsigned int byte_offset) noexcept {
    return sub_bytes<std::uint64_t>(x, byte_offset);
}

template <typename T>
inline Vec16 SUB16_N(const T& x, unsigned int byte_offset, unsigned int width_bytes) noexcept {
    Vec16 out = {};
    const unsigned int w = width_bytes <= 16u ? width_bytes : 16u;
    if constexpr (std::is_same_v<std::decay_t<T>, Vec16>) {
        if (byte_offset + w <= 16u) {
            std::memcpy(out.bytes, x.bytes + byte_offset, w);
        }
    } else if constexpr (std::is_array_v<T>) {
        if (byte_offset + w <= sizeof(T)) {
            std::memcpy(out.bytes, reinterpret_cast<const std::uint8_t*>(x) + byte_offset, w);
        }
    } else {
        const std::size_t n = sizeof(T) < w ? sizeof(T) : w;
        std::memcpy(out.bytes, &x, n);
    }
    return out;
}

template <typename T>
inline Vec16 SUB16_12(const T& x, unsigned int byte_offset) noexcept {
    return SUB16_N(x, byte_offset, 12u);
}

inline std::uint16_t ZEXT12(std::uint8_t x) noexcept { return static_cast<std::uint16_t>(x); }
inline std::uint32_t ZEXT14(std::uint8_t x) noexcept { return static_cast<std::uint32_t>(x); }
inline std::uint64_t ZEXT18(std::uint8_t x) noexcept { return static_cast<std::uint64_t>(x); }
inline std::uint32_t ZEXT24(std::uint16_t x) noexcept { return static_cast<std::uint32_t>(x); }
inline std::uint64_t ZEXT28(std::uint16_t x) noexcept { return static_cast<std::uint64_t>(x); }
inline std::uint32_t ZEXT34(std::uint32_t x) noexcept { return x & 0x00FFFFFFu; }
inline std::uint64_t ZEXT38(std::uint32_t x) noexcept { return static_cast<std::uint64_t>(x & 0x00FFFFFFu); }
template <typename T>
inline std::uint64_t ZEXT48(T x) noexcept { return static_cast<std::uint64_t>(to_u32(x)); }
inline std::uint64_t ZEXT58(std::uint64_t x) noexcept { return x & 0x000000FFFFFFFFFFULL; }
inline std::uint64_t ZEXT68(std::uint64_t x) noexcept { return x & 0x0000FFFFFFFFFFFFULL; }
inline std::uint64_t ZEXT78(std::uint64_t x) noexcept { return x & 0x00FFFFFFFFFFFFFFULL; }

inline std::int16_t SEXT12(std::int8_t x) noexcept { return static_cast<std::int16_t>(x); }
inline std::int32_t SEXT14(std::int8_t x) noexcept { return static_cast<std::int32_t>(x); }
inline std::int64_t SEXT18(std::int8_t x) noexcept { return static_cast<std::int64_t>(x); }
inline std::int32_t SEXT24(std::int16_t x) noexcept { return static_cast<std::int32_t>(x); }
inline std::int64_t SEXT28(std::int16_t x) noexcept { return static_cast<std::int64_t>(x); }
inline std::int32_t SEXT34(std::int32_t x) noexcept { return (x << 8) >> 8; }
inline std::int64_t SEXT38(std::int32_t x) noexcept { return static_cast<std::int64_t>((x << 8) >> 8); }
template <typename T>
inline std::int64_t SEXT48(T x) noexcept { return static_cast<std::int64_t>(to_i32(x)); }

inline bool CARRY1(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(a + b) < a;
}

inline bool CARRY2(std::uint16_t a, std::uint16_t b) noexcept {
    return static_cast<std::uint16_t>(a + b) < a;
}

inline bool CARRY4(std::uint32_t a, std::uint32_t b) noexcept {
    return static_cast<std::uint32_t>(a + b) < a;
}

inline bool CARRY8(std::uint64_t a, std::uint64_t b) noexcept {
    return static_cast<std::uint64_t>(a + b) < a;
}

inline bool SCARRY1(std::int8_t a, std::int8_t b) noexcept {
    const std::int16_t s = static_cast<std::int16_t>(a) + static_cast<std::int16_t>(b);
    return (s < -128) || (s > 127);
}

inline bool SCARRY2(std::int16_t a, std::int16_t b) noexcept {
    const std::int32_t s = static_cast<std::int32_t>(a) + static_cast<std::int32_t>(b);
    return (s < -32768) || (s > 32767);
}

inline bool SCARRY4(std::int32_t a, std::int32_t b) noexcept {
    const std::int64_t s = static_cast<std::int64_t>(a) + static_cast<std::int64_t>(b);
    return (s < -2147483648LL) || (s > 2147483647LL);
}

inline bool SBORROW1(std::int8_t a, std::int8_t b) noexcept {
    const std::int16_t d = static_cast<std::int16_t>(a) - static_cast<std::int16_t>(b);
    return (d < -128) || (d > 127);
}

inline bool SBORROW2(std::int16_t a, std::int16_t b) noexcept {
    const std::int32_t d = static_cast<std::int32_t>(a) - static_cast<std::int32_t>(b);
    return (d < -32768) || (d > 32767);
}

inline bool SBORROW4(std::int32_t a, std::int32_t b) noexcept {
    const std::int64_t d = static_cast<std::int64_t>(a) - static_cast<std::int64_t>(b);
    return (d < -2147483648LL) || (d > 2147483647LL);
}

inline bool INT_CARRY(std::uint32_t a, std::uint32_t b) noexcept { return CARRY4(a, b); }
inline bool INT_SCARRY(std::int32_t a, std::int32_t b) noexcept { return SCARRY4(a, b); }
inline bool INT_SBORROW(std::int32_t a, std::int32_t b) noexcept { return SBORROW4(a, b); }

inline std::uint32_t ROL4(std::uint32_t x, unsigned int shift) noexcept {
    const unsigned int s = shift & 31u;
    return s == 0u ? x : ((x << s) | (x >> (32u - s)));
}

inline std::uint32_t ROR4(std::uint32_t x, unsigned int shift) noexcept {
    const unsigned int s = shift & 31u;
    return s == 0u ? x : ((x >> s) | (x << (32u - s)));
}

inline std::int32_t ABS(std::int32_t x) noexcept {
    return x < 0 ? static_cast<std::int32_t>(0u - static_cast<std::uint32_t>(x)) : x;
}

inline std::uint32_t ABS(std::uint32_t x) noexcept {
    return x;
}

inline std::int64_t ABS(std::int64_t x) noexcept {
    return x < 0 ? static_cast<std::int64_t>(0ULL - static_cast<std::uint64_t>(x)) : x;
}

inline std::uint64_t ABS(std::uint64_t x) noexcept {
    return x;
}

inline float ABS(float x) noexcept {
    return x < 0.0f ? -x : x;
}

inline double ABS(double x) noexcept {
    return x < 0.0 ? -x : x;
}

inline float ROUND(float x) noexcept {
    return (x >= 0.0f)
        ? static_cast<float>(static_cast<std::int64_t>(x + 0.5f))
        : static_cast<float>(static_cast<std::int64_t>(x - 0.5f));
}

inline double ROUND(double x) noexcept {
    return (x >= 0.0)
        ? static_cast<double>(static_cast<std::int64_t>(x + 0.5))
        : static_cast<double>(static_cast<std::int64_t>(x - 0.5));
}

inline float SQRT(float x) noexcept {
#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE2__)
    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x)));
#else
    return std::sqrt(x);
#endif
}

inline double SQRT(double x) noexcept {
#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE2__)
    return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(x)));
#else
    return std::sqrt(x);
#endif
}

inline float sqrtss(float x) noexcept {
    return SQRT(x);
}

inline Vec16 sqrtss(const Vec16& dst, const Vec16& src) noexcept {
    Vec16 out = dst;
    float s = 0.0f;
    std::memcpy(&s, src.bytes, sizeof(s));
    const float r = SQRT(s);
    std::memcpy(out.bytes, &r, sizeof(r));
    return out;
}

inline float rsqrtss(float x) noexcept {
#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE2__)
    return _mm_cvtss_f32(_mm_rsqrt_ss(_mm_set_ss(x)));
#else
    return x > 0.0f ? (1.0f / SQRT(x)) : 0.0f;
#endif
}

inline Vec16 rsqrtss(const Vec16& dst, const Vec16& src) noexcept {
    Vec16 out = dst;
    float s = 0.0f;
    std::memcpy(&s, src.bytes, sizeof(s));
    const float r = rsqrtss(s);
    std::memcpy(out.bytes, &r, sizeof(r));
    return out;
}

inline Vec16 rcpss(const Vec16& dst, const Vec16& src) noexcept {
    Vec16 out = dst;
    float s = 0.0f;
    std::memcpy(&s, src.bytes, sizeof(s));
#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE2__)
    const float r = _mm_cvtss_f32(_mm_rcp_ss(_mm_set_ss(s)));
#else
    const float r = (s != 0.0f) ? (1.0f / s) : 0.0f;
#endif
    std::memcpy(out.bytes, &r, sizeof(r));
    return out;
}

template <typename UnusedDst>
inline std::int32_t movmskps(UnusedDst, const Vec16& src) noexcept {
    std::int32_t mask = 0;
    for (unsigned int i = 0u; i < 4u; ++i) {
        std::uint32_t bits = 0u;
        std::memcpy(&bits, src.bytes + i * 4u, 4u);
        if ((bits & 0x80000000u) != 0u) {
            mask |= (1 << i);
        }
    }
    return mask;
}

inline std::int32_t movmskps(const Vec16& src) noexcept {
    return movmskps(0, src);
}

inline Vec16 maxps(const Vec16& a, const Vec16& b) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        std::memcpy(&fb, b.bytes + i * 4u, 4u);
        const float r = (fa > fb) ? fa : fb;
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 minps(const Vec16& a, const Vec16& b) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        std::memcpy(&fb, b.bytes + i * 4u, 4u);
        const float r = (fa < fb) ? fa : fb;
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 divps(const Vec16& a, const Vec16& b) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        std::memcpy(&fb, b.bytes + i * 4u, 4u);
        const float r = fa / fb;
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 addps(const Vec16& a, const Vec16& b) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        std::memcpy(&fb, b.bytes + i * 4u, 4u);
        const float r = fa + fb;
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 subps(const Vec16& a, const Vec16& b) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        std::memcpy(&fb, b.bytes + i * 4u, 4u);
        const float r = fa - fb;
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 mulps(const Vec16& a, const Vec16& b) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f, fb = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        std::memcpy(&fb, b.bytes + i * 4u, 4u);
        const float r = fa * fb;
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 sqrtps(const Vec16& a) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        const float r = SQRT(fa);
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline Vec16 rsqrtps(const Vec16& a) noexcept {
    Vec16 out = {};
    for (unsigned int i = 0u; i < 4u; ++i) {
        float fa = 0.0f;
        std::memcpy(&fa, a.bytes + i * 4u, 4u);
        const float r = rsqrtss(fa);
        std::memcpy(out.bytes + i * 4u, &r, 4u);
    }
    return out;
}

inline double ghidra_ceil(double x) noexcept {
    const std::int64_t i = static_cast<std::int64_t>(x);
    return (x > static_cast<double>(i)) ? static_cast<double>(i + 1) : static_cast<double>(i);
}

inline double ghidra_floor(double x) noexcept {
    const std::int64_t i = static_cast<std::int64_t>(x);
    return (x < static_cast<double>(i)) ? static_cast<double>(i - 1) : static_cast<double>(i);
}

inline double ghidra_fabs(double x) noexcept {
    return x < 0.0 ? -x : x;
}

template <typename T, typename V>
inline void SET_SUB(T& dst, unsigned int byte_offset, unsigned int width_bytes, V val) noexcept {
    if constexpr (std::is_same_v<std::decay_t<T>, Vec16> && std::is_same_v<std::decay_t<V>, Vec16>) {
        if (byte_offset + width_bytes <= 16u) {
            std::memcpy(dst.bytes + byte_offset, val.bytes, width_bytes);
        }
        return;
    } else {
    std::uint64_t raw = 0ULL;
    if constexpr (std::is_same_v<std::decay_t<V>, Vec16>) {
        std::memcpy(&raw, val.bytes, sizeof(raw));
    } else if constexpr (std::is_pointer_v<V>) {
        raw = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(val));
    } else if constexpr (std::is_floating_point_v<V>) {
        const std::size_t n = sizeof(V) < sizeof(raw) ? sizeof(V) : sizeof(raw);
        std::memcpy(&raw, &val, n);
    } else {
        raw = static_cast<std::uint64_t>(val);
    }
    if constexpr (std::is_same_v<std::decay_t<T>, Vec16>) {
        if (byte_offset + width_bytes <= 16u) {
            const unsigned int copy_n = width_bytes < sizeof(raw) ? width_bytes : static_cast<unsigned int>(sizeof(raw));
            std::memcpy(dst.bytes + byte_offset, &raw, copy_n);
            if (width_bytes > copy_n) {
                std::memset(dst.bytes + byte_offset + copy_n, 0, width_bytes - copy_n);
            }
        }
    } else if constexpr (std::is_array_v<T>) {
        if (byte_offset + width_bytes <= sizeof(T) && width_bytes <= sizeof(raw)) {
            std::memcpy(reinterpret_cast<std::uint8_t*>(dst) + byte_offset, &raw, width_bytes);
        }
    } else if constexpr (std::is_floating_point_v<T>) {
        std::uint64_t cur = 0ULL;
        const std::size_t n = sizeof(T) < sizeof(cur) ? sizeof(T) : sizeof(cur);
        std::memcpy(&cur, &dst, n);
        const std::uint64_t mask = (width_bytes >= 8u) ? ~0ULL : ((1ULL << (width_bytes * 8u)) - 1ULL);
        const unsigned int shift = byte_offset * 8u;
        cur = (cur & ~(mask << shift)) | ((raw & mask) << shift);
        std::memcpy(&dst, &cur, n);
    } else if constexpr (std::is_pointer_v<T>) {
        const std::uint64_t mask = (width_bytes >= 8u) ? ~0ULL : ((1ULL << (width_bytes * 8u)) - 1ULL);
        const unsigned int shift = byte_offset * 8u;
        std::uint64_t cur = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(dst));
        cur = (cur & ~(mask << shift)) | ((raw & mask) << shift);
        dst = reinterpret_cast<T>(static_cast<std::uintptr_t>(cur));
    } else {
        const std::uint64_t mask = (width_bytes >= 8u) ? ~0ULL : ((1ULL << (width_bytes * 8u)) - 1ULL);
        const unsigned int shift = byte_offset * 8u;
        std::uint64_t cur = static_cast<std::uint64_t>(dst);
        cur = (cur & ~(mask << shift)) | ((raw & mask) << shift);
        dst = static_cast<T>(cur);
    }
    }
}

inline std::uint8_t ROL1(std::uint8_t x, unsigned int shift) noexcept {
    const unsigned int s = shift & 7u;
    return s == 0u ? x : static_cast<std::uint8_t>((x << s) | (x >> (8u - s)));
}

inline std::uint8_t ROR1(std::uint8_t x, unsigned int shift) noexcept {
    const unsigned int s = shift & 7u;
    return s == 0u ? x : static_cast<std::uint8_t>((x >> s) | (x << (8u - s)));
}

inline std::uint16_t ROL2(std::uint16_t x, unsigned int shift) noexcept {
    const unsigned int s = shift & 15u;
    return s == 0u ? x : static_cast<std::uint16_t>((x << s) | (x >> (16u - s)));
}

inline std::uint16_t ROR2(std::uint16_t x, unsigned int shift) noexcept {
    const unsigned int s = shift & 15u;
    return s == 0u ? x : static_cast<std::uint16_t>((x >> s) | (x << (16u - s)));
}

inline std::uint32_t POPCOUNT(std::uint32_t x) noexcept {
    std::uint32_t c = 0u;
    while (x != 0u) {
        x &= (x - 1u);
        ++c;
    }
    return c;
}

inline std::uint32_t LZCOUNT(std::uint32_t x) noexcept {
    if (x == 0u) {
        return 32u;
    }
    std::uint32_t n = 0u;
    while ((x & 0x80000000u) == 0u) {
        x <<= 1u;
        ++n;
    }
    return n;
}

using code_fn_t = std::uint32_t (*)(...);
inline std::uint32_t __cdecl code_fn_noop(...) noexcept { return 0u; }

template <typename To, typename From>
inline To ptr_cast(From v) noexcept {
    if constexpr (std::is_pointer_v<From>) {
        if constexpr (std::is_const_v<std::remove_pointer_t<From>> && !std::is_const_v<std::remove_pointer_t<To>>) {
            return reinterpret_cast<To>(const_cast<std::remove_const_t<std::remove_pointer_t<From>>*>(v));
        } else {
            return reinterpret_cast<To>(v);
        }
    } else if constexpr (std::is_null_pointer_v<From>) {
        return nullptr;
    } else if constexpr (std::is_same_v<std::decay_t<From>, Vec16>) {
        std::uintptr_t u = 0u;
        std::memcpy(&u, v.bytes, sizeof(u) < 16u ? sizeof(u) : 16u);
        return reinterpret_cast<To>(u);
    } else if constexpr (std::is_floating_point_v<From>) {
        std::uintptr_t u = 0u;
        std::memcpy(&u, &v, sizeof(From) < sizeof(u) ? sizeof(From) : sizeof(u));
        return reinterpret_cast<To>(u);
    } else if constexpr (sizeof(From) < sizeof(std::uintptr_t)) {
        return reinterpret_cast<To>(static_cast<std::uintptr_t>(static_cast<std::uint32_t>(v)));
    } else {
        return reinterpret_cast<To>(static_cast<std::uintptr_t>(v));
    }
}

template <typename T>
inline std::intptr_t to_intptr(T v) noexcept {
    if constexpr (std::is_pointer_v<T>) {
        return reinterpret_cast<std::intptr_t>(v);
    } else {
        return static_cast<std::intptr_t>(v);
    }
}

template <typename T>
inline std::uintptr_t to_uintptr(T v) noexcept {
    if constexpr (std::is_pointer_v<T>) {
        return reinterpret_cast<std::uintptr_t>(v);
    } else {
        return static_cast<std::uintptr_t>(v);
    }
}

inline void LOCK() noexcept {}
inline void UNLOCK() noexcept {}
inline std::uint32_t swi(...) noexcept { return 0u; }

inline std::uint32_t f32_bits(float f) noexcept {
    std::uint32_t u = 0u;
    std::memcpy(&u, &f, sizeof(u));
    return u;
}

inline std::uint64_t f64_bits(double d) noexcept {
    std::uint64_t u = 0ULL;
    std::memcpy(&u, &d, sizeof(u));
    return u;
}

inline float u32_to_f32(std::uint32_t u) noexcept {
    float f = 0.0f;
    std::memcpy(&f, &u, sizeof(f));
    return f;
}

inline double u64_to_f64(std::uint64_t u) noexcept {
    double d = 0.0;
    std::memcpy(&d, &u, sizeof(d));
    return d;
}

template <typename D, typename S, typename N>
inline void* ghidra_memmove(D dst, S src, N n) noexcept {
    auto* d = ptr_cast<volatile std::uint8_t*>(dst);
    const auto* s = ptr_cast<const volatile std::uint8_t*>(src);
    const auto count = static_cast<std::size_t>(to_uintptr(n));
    if (d == s || count == 0u) {
        return ptr_cast<void*>(dst);
    }
    if (d < s) {
        for (std::size_t i = 0u; i < count; ++i) {
            d[i] = s[i];
        }
    } else {
        for (std::size_t i = count; i > 0u; --i) {
            d[i - 1u] = s[i - 1u];
        }
    }
    return ptr_cast<void*>(dst);
}

inline void* ghidra_memmove(...) noexcept { return nullptr; }

template <typename D, typename S, typename N>
inline void* ghidra_memcpy(D dst, S src, N n) noexcept {
    auto* d = ptr_cast<volatile std::uint8_t*>(dst);
    const auto* s = ptr_cast<const volatile std::uint8_t*>(src);
    const auto count = static_cast<std::size_t>(to_uintptr(n));
    for (std::size_t i = 0u; i < count; ++i) {
        d[i] = s[i];
    }
    return ptr_cast<void*>(dst);
}

inline void* ghidra_memcpy(...) noexcept { return nullptr; }

template <typename D, typename V, typename N>
inline void* ghidra_memset(D dst, V val, N n) noexcept {
    auto* d = ptr_cast<volatile std::uint8_t*>(dst);
    const auto byte_val = static_cast<std::uint8_t>(to_u32(val) & 0xFFu);
    const auto count = static_cast<std::size_t>(to_uintptr(n));
    for (std::size_t i = 0u; i < count; ++i) {
        d[i] = byte_val;
    }
    return ptr_cast<void*>(dst);
}

inline void* ghidra_memset(...) noexcept { return nullptr; }

} // namespace win2win::ghidra_intrinsics
"""


def sha256_hex(data: bytes) -> str:
    return sha256(data).hexdigest()


def parse_va(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Expected int or hex string, got bool {value!r}")
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def resolve_analyze_headless(
    ghidra_home: Path | None = None,
    headless: Path | None = None,
) -> Path:
    """Auto-detect Ghidra `analyzeHeadless(.bat)` path."""
    if headless is not None:
        resolved = headless.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Ghidra analyzeHeadless not found at {resolved}")
        return resolved

    exe_names = ("analyzeHeadless.bat", "analyzeHeadless") if os.name == "nt" else ("analyzeHeadless", "analyzeHeadless.bat")
    candidate_homes: list[Path] = []
    if ghidra_home is not None:
        candidate_homes.append(ghidra_home)
    for env_key in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR"):
        env_val = os.environ.get(env_key)
        if env_val:
            candidate_homes.append(Path(env_val))
    candidate_homes.append(DEFAULT_GHIDRA_HOME)

    for home in candidate_homes:
        for exe_name in exe_names:
            cand = home / "support" / exe_name
            if cand.is_file():
                return cand.resolve()

    for exe_name in exe_names:
        found = shutil.which(exe_name)
        if found:
            return Path(found).resolve()

    raise FileNotFoundError(
        "Could not locate Ghidra analyzeHeadless; pass --ghidra-home / --headless "
        f"or set GHIDRA_HOME (default checked: {DEFAULT_GHIDRA_HOME})"
    )


def load_existing_profile_ranges(
    profiles_dir: Path | None = DEFAULT_PROFILES_DIR,
) -> tuple[set[int], list[tuple[int, int]]]:
    """Load all recovered region VAs and [start, end) ranges from existing profiles."""
    vas: set[int] = set()
    ranges: list[tuple[int, int]] = []
    if profiles_dir is None or not profiles_dir.is_dir():
        return vas, ranges

    for profile_json in sorted(profiles_dir.glob("*/profile.json")):
        try:
            data = json.loads(profile_json.read_bytes())
        except (OSError, json.JSONDecodeError):
            continue
        regions = data.get("regions")
        if not isinstance(regions, dict):
            continue
        for spec in regions.values():
            if not isinstance(spec, dict) or "start" not in spec:
                continue
            start = parse_va(spec["start"])
            end = parse_va(spec.get("end", start + 1))
            vas.add(start)
            if end > start:
                ranges.append((start, end))

    ranges.sort()
    return vas, ranges


def load_excluded_vas_from_json(path: Path) -> set[int]:
    """Load excluded VAs from a JSON file (supports small JSONs and huge census files)."""
    excluded: set[int] = set()
    file_size = path.stat().st_size

    # Fast streaming path for large (>32 MB) `win2win.callgraph-census.v1` files.
    if file_size >= 32 * 1024 * 1024:
        va_re = re.compile(r'^\s{4,8}"(?:va|entry)"\s*:\s*"(0x[0-9a-fA-F]+)"')
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = va_re.match(line)
                if m:
                    excluded.add(int(m.group(1), 16))
        return excluded

    data = json.loads(path.read_bytes())
    if isinstance(data, list):
        for item in data:
            if isinstance(item, (int, str)):
                excluded.add(parse_va(item))
            elif isinstance(item, dict):
                if "va" in item:
                    excluded.add(parse_va(item["va"]))
                elif "entry" in item:
                    excluded.add(parse_va(item["entry"]))
    elif isinstance(data, dict):
        for key in ("vas", "excluded_vas"):
            if isinstance(data.get(key), list):
                for item in data[key]:
                    excluded.add(parse_va(item))
        if isinstance(data.get("functions"), list):
            for fn in data["functions"]:
                if isinstance(fn, (int, str)):
                    excluded.add(parse_va(fn))
                elif isinstance(fn, dict):
                    if "va" in fn:
                        excluded.add(parse_va(fn["va"]))
                    elif "entry" in fn:
                        excluded.add(parse_va(fn["entry"]))
        if isinstance(data.get("regions"), dict):
            for spec in data["regions"].values():
                if isinstance(spec, dict) and "start" in spec:
                    excluded.add(parse_va(spec["start"]))
    return excluded


def _in_sorted_ranges(va: int, starts: list[int], ranges: list[tuple[int, int]]) -> bool:
    idx = bisect_right(starts, va) - 1
    while idx >= 0:
        lo, hi = ranges[idx]
        if lo <= va < hi:
            return True
        if hi < va - 0x10000:
            break
        idx -= 1
    return False


def _get_text_section(pe: pefile.PE) -> tuple[bytes, int, int]:
    image_base = pe.OPTIONAL_HEADER.ImageBase
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore")
        if name == ".text" or (sec.Characteristics & 0x20000000):
            raw = sec.get_data()
            vsize = sec.Misc_VirtualSize or len(raw)
            valid_len = min(len(raw), vsize) if vsize > 0 else len(raw)
            return raw[:valid_len], image_base + sec.VirtualAddress, valid_len
    raise ValueError("PE image has no executable .text section")


def _extract_call_targets_and_prologues(
    text_bytes: bytes,
    text_va_base: int,
) -> tuple[Counter[int], set[int]]:
    """Fast scan of `.text` for `call rel32` targets and aligned x86 prologues."""
    valid_len = len(text_bytes)
    text_va_end = text_va_base + valid_len
    call_counts: Counter[int] = Counter()

    # 1. Scan for `0xE8 rel32` direct calls pointing inside `.text`.
    pos = 0
    while True:
        idx = text_bytes.find(b"\xe8", pos)
        if idx == -1 or idx + 5 > valid_len:
            break
        rel = struct.unpack_from("<i", text_bytes, idx + 1)[0]
        target = text_va_base + idx + 5 + rel
        if text_va_base <= target < text_va_end:
            call_counts[target] += 1
        pos = idx + 1

    # 2. Scan 16-byte aligned boundaries after padding/ret for standard x86 prologues.
    aligned_prologues: set[int] = set()
    for off in range(0, valid_len - 4, 16):
        if off > 0 and text_bytes[off - 1] not in (0xCC, 0x90, 0xC3):
            continue
        b0 = text_bytes[off]
        b1 = text_bytes[off + 1]
        b2 = text_bytes[off + 2]
        if (
            (b0 == 0x55 and b1 == 0x8B and b2 == 0xEC)  # push ebp; mov ebp, esp
            or (b0 == 0x83 and b1 == 0xEC)              # sub esp, imm8
            or (b0 == 0x81 and b1 == 0xEC)              # sub esp, imm32
            or (b0 == 0x6A and b1 == 0xFF and b2 == 0x68)  # SEH prologue
            or (b0 == 0x53 and b1 in (0x55, 0x56, 0x57, 0x8B))
            or (b0 == 0x56 and b1 in (0x57, 0x8B))
            or (b0 == 0x8B and b1 in (0x44, 0x4C, 0x54, 0xFF))
        ):
            aligned_prologues.add(text_va_base + off)

    return call_counts, aligned_prologues


def _inspect_candidate_bytes(
    md: Any,
    code: bytes,
    va: int,
    text_va_base: int,
    text_va_end: int,
) -> dict[str, Any]:
    """Disassemble a giant candidate to measure callees, indirect calls, and cleanup."""
    direct_callees: set[int] = set()
    indirect_calls = 0
    has_sse_or_x87 = False
    has_global_mem = False
    ret_cleanups: set[int] = set()
    insn_count = 0
    last_insn_end = va

    if md is not None:
        for insn in md.disasm(code, va):
            insn_count += 1
            last_insn_end = insn.address + insn.size
            mnem = insn.mnemonic
            if mnem == "call":
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    target = insn.operands[0].imm & 0xFFFFFFFF
                    if text_va_base <= target < text_va_end:
                        direct_callees.add(target)
                    else:
                        indirect_calls += 1
                else:
                    indirect_calls += 1
            elif mnem == "ret":
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    ret_cleanups.add(int(insn.operands[0].imm))
                else:
                    ret_cleanups.add(0)
            elif (
                mnem.startswith("fld")
                or mnem.startswith("fst")
                or mnem.startswith("fadd")
                or mnem.startswith("fmul")
                or mnem.startswith("fsub")
                or mnem.startswith("fdiv")
                or mnem.startswith("movss")
                or mnem.startswith("movsd")
                or mnem.startswith("movaps")
                or mnem.startswith("movups")
                or mnem.startswith("addss")
                or mnem.startswith("mulss")
                or mnem.startswith("subss")
                or mnem.startswith("divss")
                or mnem.startswith("cvt")
                or mnem.startswith("ucomiss")
                or mnem.startswith("comiss")
            ):
                has_sse_or_x87 = True

            if insn.operands:
                for op in insn.operands:
                    if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp != 0:
                        has_global_mem = True

    if len(ret_cleanups) == 1:
        ret_cleanup = next(iter(ret_cleanups))
    elif len(ret_cleanups) == 0:
        ret_cleanup = 0
    else:
        ret_cleanup = -1

    return {
        "insn_count": insn_count,
        "last_insn_end": last_insn_end,
        "direct_callees": sorted(direct_callees),
        "indirect_calls": indirect_calls,
        "is_leaf": (len(direct_callees) == 0 and indirect_calls == 0),
        "has_sse_or_x87": has_sse_or_x87,
        "has_global_mem": has_global_mem,
        "ret_cleanup": ret_cleanup,
    }


def select_giant_functions(
    image_path: Path,
    *,
    profiles_dir: Path | None = DEFAULT_PROFILES_DIR,
    exclude_vas_paths: list[Path] | tuple[Path, ...] = (),
    min_size: int = 500,
    max_size: int = DEFAULT_MAX_SIZE,
    limit: int | None = None,
    leaf_only: bool = False,
    max_callees: int | None = None,
) -> dict[str, Any]:
    """Scan a PE32 image for the largest unrecovered functions and rank them."""
    pe_bytes = image_path.read_bytes()
    image_sha = sha256_hex(pe_bytes)
    pe = pefile.PE(data=pe_bytes, fast_load=True)

    try:
        text_bytes, text_va_base, valid_len = _get_text_section(pe)
    finally:
        pe.close()

    text_va_end = text_va_base + valid_len
    call_counts, aligned_prologues = _extract_call_targets_and_prologues(text_bytes, text_va_base)

    # All known function starts form the boundary table for tight size estimation.
    all_starts_set = set(call_counts.keys()) | aligned_prologues
    profile_vas, profile_ranges = load_existing_profile_ranges(profiles_dir)
    all_starts_set |= {va for va in profile_vas if text_va_base <= va < text_va_end}

    extra_excluded_vas: set[int] = set()
    for p in exclude_vas_paths:
        extra_excluded_vas |= load_excluded_vas_from_json(p)
    all_starts_set |= {va for va in extra_excluded_vas if text_va_base <= va < text_va_end}

    all_starts = sorted(all_starts_set)
    range_starts = [r[0] for r in profile_ranges]

    md = Cs(CS_ARCH_X86, CS_MODE_32) if Cs is not None else None
    if md is not None:
        md.detail = True

    giants: list[dict[str, Any]] = []
    size_buckets = Counter()
    excluded_profile_count = 0
    excluded_extra_count = 0
    leaf_giant_count = 0
    bounded_call_giant_count = 0

    for idx, va in enumerate(all_starts):
        # Require either an incoming direct call or an aligned prologue.
        if va not in call_counts and va not in aligned_prologues:
            continue
        if va in profile_vas or _in_sorted_ranges(va, range_starts, profile_ranges):
            excluded_profile_count += 1
            continue
        if va in extra_excluded_vas:
            excluded_extra_count += 1
            continue

        next_va = all_starts[idx + 1] if (idx + 1) < len(all_starts) else text_va_end
        raw_end = min(next_va, va + max_size + 256, text_va_end)
        off_start = va - text_va_base
        off_end = raw_end - text_va_base
        chunk = text_bytes[off_start:off_end]

        # Strip trailing INT3 / NOP alignment padding.
        trimmed_len = len(chunk)
        while trimmed_len > 0 and chunk[trimmed_len - 1] in (0xCC, 0x90):
            trimmed_len -= 1
        if trimmed_len < min_size or trimmed_len > max_size:
            continue

        fn_bytes = chunk[:trimmed_len]
        # Skip regions that are mostly zero/padding data inside .text.
        zero_or_cc = fn_bytes.count(0x00) + fn_bytes.count(0xCC)
        if zero_or_cc > int(trimmed_len * 0.6):
            continue

        end_va = va + trimmed_len
        # Ensure function body doesn't overlap any existing profile region.
        if _in_sorted_ranges(end_va - 1, range_starts, profile_ranges):
            continue

        info = _inspect_candidate_bytes(md, fn_bytes, va, text_va_base, text_va_end)
        # Filter out non-code data/encrypted blobs where Capstone stops decoding early.
        if md is not None:
            decoded_span = int(info["last_insn_end"]) - va
            if info["insn_count"] < max(8, trimmed_len // 16) or decoded_span < int(trimmed_len * 0.5):
                continue
        callee_count = len(info["direct_callees"])
        is_leaf = bool(info["is_leaf"])
        is_bounded = (callee_count <= 8 and info["indirect_calls"] == 0)

        if is_leaf:
            leaf_giant_count += 1
        if is_bounded:
            bounded_call_giant_count += 1

        if trimmed_len < 1000:
            size_buckets["500_999B"] += 1
        elif trimmed_len < 2000:
            size_buckets["1000_1999B"] += 1
        elif trimmed_len < 5000:
            size_buckets["2000_4999B"] += 1
        elif trimmed_len < 10240:
            size_buckets["5000_10239B"] += 1
        else:
            size_buckets["10240B_plus"] += 1

        if leaf_only and not is_leaf:
            continue
        if max_callees is not None and (callee_count > max_callees or info["indirect_calls"] > 0):
            continue

        in_deg = int(call_counts.get(va, 0))
        # Ranking score: reward high in-degree, leaf/bounded-call recoverability, and size.
        score = (
            (500 if is_leaf else (200 if is_bounded else 0))
            + min(in_deg, 200) * 10
            + (trimmed_len // 16)
            - callee_count * 15
            - info["indirect_calls"] * 40
            - (50 if info["has_global_mem"] else 0)
        )

        giants.append({
            "va": f"0x{va:08x}",
            "end": f"0x{end_va:08x}",
            "size": trimmed_len,
            "sha256": sha256_hex(fn_bytes),
            "in_degree": in_deg,
            "direct_callee_count": callee_count,
            "direct_callees": [f"0x{c:08x}" for c in info["direct_callees"]],
            "indirect_calls": info["indirect_calls"],
            "is_leaf": is_leaf,
            "has_sse_or_x87": info["has_sse_or_x87"],
            "has_global_mem": info["has_global_mem"],
            "ret_cleanup": info["ret_cleanup"],
            "insn_count": info["insn_count"],
            "score": score,
        })

    giants.sort(key=lambda item: (-item["score"], -item["in_degree"], -item["size"], item["va"]))
    total_giants = len(giants)
    selected = giants[:limit] if (limit is not None and limit > 0) else giants

    return {
        "schema": MANIFEST_SCHEMA,
        "image": image_path.name,
        "image_sha256": image_sha,
        "min_size": min_size,
        "max_size": max_size,
        "total_candidates": len(all_starts),
        "excluded_profile_vas": excluded_profile_count,
        "excluded_extra_vas": excluded_extra_count,
        "giant_count": total_giants,
        "selected_count": len(selected),
        "leaf_giant_count": leaf_giant_count,
        "bounded_call_giant_count": bounded_call_giant_count,
        "size_buckets": dict(sorted(size_buckets.items())),
        "functions": selected,
    }


def default_project_name(image_path: Path, image_sha256: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", image_path.stem) or "target"
    return f"{stem}-giant-{image_sha256[:12].lower()}"


def _canonical_va_key(va: int | str) -> str:
    return f"0x{parse_va(va):08x}"


def load_decomp_cache(cache_path: Path) -> dict[str, Any]:
    """Load a persistent VA-keyed Ghidra decompilation cache JSON from disk.

    Accepts both `win2win.ghidra-decomp-cache.v1` (dict keyed by VA) and
    `win2win.ghidra-batch-decomp.v1` (list of function records).
    """
    raw = json.loads(cache_path.read_bytes())
    by_va: dict[str, dict[str, Any]] = {}

    funcs = raw.get("functions")
    if isinstance(funcs, dict):
        for k, v in funcs.items():
            if isinstance(v, dict):
                va_key = _canonical_va_key(v.get("va", k))
                entry = dict(v)
                entry["va"] = va_key
                by_va[va_key] = entry
    elif isinstance(funcs, list):
        for item in funcs:
            if isinstance(item, dict) and "va" in item:
                va_key = _canonical_va_key(item["va"])
                entry = dict(item)
                entry["va"] = va_key
                by_va[va_key] = entry

    by_va_alt = raw.get("by_va")
    if isinstance(by_va_alt, dict):
        for k, v in by_va_alt.items():
            if isinstance(v, dict):
                va_key = _canonical_va_key(v.get("va", k))
                entry = dict(v)
                entry["va"] = va_key
                by_va[va_key] = entry

    decompiled = sum(1 for v in by_va.values() if v.get("status") == "ok" and v.get("decompiled_c"))
    failed = len(by_va) - decompiled
    return {
        "schema": CACHE_SCHEMA,
        "tool_version": raw.get("tool_version", "unknown"),
        "program_name": raw.get("program_name", ""),
        "image_sha256": raw.get("image_sha256", ""),
        "count": len(by_va),
        "decompiled_count": decompiled,
        "failed_count": failed,
        "functions": dict(sorted(by_va.items(), key=lambda kv: parse_va(kv[0]))),
    }


def merge_decomp_cache(
    cache_path: Path,
    decomp_data: dict[str, Any],
) -> dict[str, Any]:
    """Merge a Ghidra batch decomp report or cache dict into a persistent VA-keyed disk cache."""
    if cache_path.is_file():
        cache = load_decomp_cache(cache_path)
    else:
        cache = {
            "schema": CACHE_SCHEMA,
            "tool_version": decomp_data.get("tool_version", "unknown"),
            "program_name": decomp_data.get("program_name", ""),
            "image_sha256": decomp_data.get("image_sha256", ""),
            "count": 0,
            "decompiled_count": 0,
            "failed_count": 0,
            "functions": {},
        }

    by_va: dict[str, dict[str, Any]] = dict(cache["functions"])
    raw_funcs = decomp_data.get("functions", ())
    items = raw_funcs.values() if isinstance(raw_funcs, dict) else raw_funcs
    for item in items:
        if not isinstance(item, dict) or "va" not in item:
            continue
        va_key = _canonical_va_key(item["va"])
        entry = dict(item)
        entry["va"] = va_key
        prev = by_va.get(va_key)
        # Never overwrite an existing successful decompilation with a failed one.
        if prev is not None and prev.get("status") == "ok" and prev.get("decompiled_c"):
            if entry.get("status") != "ok" or not entry.get("decompiled_c"):
                continue
        by_va[va_key] = entry

    for meta_key in ("tool_version", "program_name", "image_sha256"):
        val = decomp_data.get(meta_key)
        if val and val != "unknown":
            cache[meta_key] = val

    sorted_by_va = dict(sorted(by_va.items(), key=lambda kv: parse_va(kv[0])))
    decompiled = sum(1 for v in sorted_by_va.values() if v.get("status") == "ok" and v.get("decompiled_c"))
    cache["schema"] = CACHE_SCHEMA
    cache["count"] = len(sorted_by_va)
    cache["decompiled_count"] = decompiled
    cache["failed_count"] = len(sorted_by_va) - decompiled
    cache["functions"] = sorted_by_va

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(cache, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(cache_path)
    return cache


def cache_to_decomp_data(
    cache_data: dict[str, Any],
    *,
    only_vas: set[int] | None = None,
) -> dict[str, Any]:
    """Convert a VA-keyed cache dict into a `win2win.ghidra-batch-decomp.v1` list report."""
    raw_funcs = cache_data.get("functions", {})
    items = raw_funcs.values() if isinstance(raw_funcs, dict) else raw_funcs
    selected: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or "va" not in item:
            continue
        va_int = parse_va(item["va"])
        if only_vas is not None and va_int not in only_vas:
            continue
        selected.append(item)
    selected.sort(key=lambda fn: parse_va(fn["va"]))
    decompiled = sum(1 for fn in selected if fn.get("status") == "ok" and fn.get("decompiled_c"))
    return {
        "schema": DECOMP_SCHEMA,
        "tool_version": cache_data.get("tool_version", "unknown"),
        "program_name": cache_data.get("program_name", ""),
        "image_sha256": cache_data.get("image_sha256", ""),
        "count": len(selected),
        "decompiled_count": decompiled,
        "failed_count": len(selected) - decompiled,
        "functions": selected,
    }


def _extract_vas_from_va_list(va_list_path: Path) -> list[int]:
    """Parse requested VAs from a manifest JSON, JSON list, or plain-text VA list."""
    text = va_list_path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text[0] in "[{":
        data = json.loads(text)
        vas: list[int] = []
        if isinstance(data, list):
            for item in data:
                if isinstance(item, (int, str)):
                    vas.append(parse_va(item))
                elif isinstance(item, dict) and "va" in item:
                    vas.append(parse_va(item["va"]))
        elif isinstance(data, dict):
            funcs = data.get("functions", [])
            if isinstance(funcs, list):
                for fn in funcs:
                    if isinstance(fn, (int, str)):
                        vas.append(parse_va(fn))
                    elif isinstance(fn, dict) and "va" in fn:
                        vas.append(parse_va(fn["va"]))
            elif isinstance(funcs, dict):
                for k in funcs:
                    vas.append(parse_va(k))
        return vas
    return [parse_va(line) for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def build_ghidra_command(
    headless: Path,
    project_dir: Path,
    project_name: str,
    image_path: Path,
    va_list_path: Path,
    output_json_path: Path,
    *,
    per_func_timeout: int = DEFAULT_PER_FUNC_TIMEOUT,
    threads: int = 8,
    scripts_dir: Path = GHIDRA_SCRIPTS_DIR,
) -> tuple[list[str], str]:
    """Build single-JVM `analyzeHeadless` command reusing persistent project."""
    gpr_path = project_dir / f"{project_name}.gpr"
    if gpr_path.is_file():
        mode = "process"
        target_args = ["-process", image_path.name, "-noanalysis"]
    else:
        mode = "import"
        target_args = ["-import", str(image_path), "-noanalysis"]

    cmd = [
        str(headless),
        str(project_dir),
        project_name,
        *target_args,
        "-scriptPath",
        str(scripts_dir),
        "-postScript",
        "ExportGiantDecomp.java",
        str(va_list_path),
        str(output_json_path),
        str(int(per_func_timeout)),
        str(max(1, int(threads))),
    ]
    return cmd, mode


def run_ghidra_batch(
    image_path: Path,
    va_list_path: Path,
    output_json_path: Path,
    *,
    project_dir: Path,
    ghidra_home: Path | None = None,
    headless: Path | None = None,
    per_func_timeout: int = DEFAULT_PER_FUNC_TIMEOUT,
    batch_timeout: int = 600,
    threads: int = 8,
    scripts_dir: Path = GHIDRA_SCRIPTS_DIR,
    decomp_cache_path: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Run `ExportGiantDecomp.java` in a single headless Ghidra JVM invocation.

    When `decomp_cache_path` is provided, already-cached `ok` VAs are reused
    directly from disk and only missing VAs are sent to Ghidra (skipping JVM
    startup completely if all requested VAs are cached), then merged back into
    `decomp_cache_path`.
    """
    resolved_image = image_path.resolve()
    resolved_va_list = va_list_path.resolve()
    resolved_out = output_json_path.resolve()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)
    resolved_cache = decomp_cache_path.resolve() if decomp_cache_path is not None else None

    requested_vas: list[int] = []
    missing_vas: list[int] | None = None
    if resolved_cache is not None and resolved_cache.is_file():
        existing_cache = load_decomp_cache(resolved_cache)
        requested_vas = _extract_vas_from_va_list(resolved_va_list)
        if requested_vas:
            cached_ok = {
                parse_va(k)
                for k, v in existing_cache["functions"].items()
                if v.get("status") == "ok" and v.get("decompiled_c")
            }
            missing_vas = [va for va in requested_vas if va not in cached_ok]
            if not missing_vas:
                report = cache_to_decomp_data(existing_cache, only_vas=set(requested_vas))
                resolved_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                return report, "cache"

    resolved_proj = project_dir.resolve()
    for part in resolved_proj.parts:
        if part.startswith(".") and part not in (".", ".."):
            raise ValueError(
                f"Ghidra forbids project directory paths containing dot-prefixed segments ({part!r}): {resolved_proj}"
            )
    resolved_proj.mkdir(parents=True, exist_ok=True)

    image_sha = sha256_hex(resolved_image.read_bytes())
    proj_name = default_project_name(resolved_image, image_sha)
    headless_bin = resolve_analyze_headless(ghidra_home=ghidra_home, headless=headless)

    effective_va_list = resolved_va_list
    temp_va_list: Path | None = None
    if missing_vas is not None and len(missing_vas) < len(requested_vas):
        temp_va_list = resolved_out.with_suffix(".uncached_vas.json")
        temp_va_list.write_text(
            json.dumps([f"0x{va:08x}" for va in missing_vas], indent=2) + "\n",
            encoding="utf-8",
        )
        effective_va_list = temp_va_list

    cmd, mode = build_ghidra_command(
        headless=headless_bin,
        project_dir=resolved_proj,
        project_name=proj_name,
        image_path=resolved_image,
        va_list_path=effective_va_list,
        output_json_path=resolved_out,
        per_func_timeout=per_func_timeout,
        threads=threads,
        scripts_dir=scripts_dir,
    )

    log_path = resolved_out.with_suffix(".ghidra.log")
    try:
        with log_path.open("wb") as log_fh:
            proc = subprocess.run(
                cmd,
                cwd=resolved_out.parent,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                timeout=batch_timeout,
                check=False,
            )
    finally:
        if temp_va_list is not None and temp_va_list.is_file():
            try:
                temp_va_list.unlink()
            except OSError:
                pass

    if proc.returncode != 0 or not resolved_out.is_file():
        tail = ""
        if log_path.is_file():
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
        raise RuntimeError(
            f"Ghidra headless batch failed (rc={proc.returncode}, mode={mode}). "
            f"See {log_path}.\nLog tail:\n{tail}"
        )

    report = json.loads(resolved_out.read_bytes())
    if resolved_cache is not None:
        merged_cache = merge_decomp_cache(resolved_cache, report)
        if requested_vas:
            report = cache_to_decomp_data(merged_cache, only_vas=set(requested_vas))
            resolved_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report, mode


# ---------------------------------------------------------------------------
# Step 3: Ghidra C -> MSVC /W4 /WX C++20 Normalizer & Profile Emitter
# ---------------------------------------------------------------------------

_TYPE_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Multi-word C types first
    (re.compile(r"\bunsigned\s+long\s+long\b"), "std::uint64_t"),
    (re.compile(r"\blong\s+long\b"), "std::int64_t"),
    (re.compile(r"\bunsigned\s+int\b"), "std::uint32_t"),
    (re.compile(r"\bunsigned\s+long\b"), "std::uint32_t"),
    (re.compile(r"\bunsigned\s+short\b"), "std::uint16_t"),
    (re.compile(r"\bunsigned\s+char\b"), "std::uint8_t"),
    (re.compile(r"\bsigned\s+char\b"), "std::int8_t"),
    # Ghidra-specific scalar types
    (re.compile(r"\bundefined8\b"), "std::uint64_t"),
    (re.compile(r"\bundefined[567]\b"), "std::uint64_t"),
    (re.compile(r"\bulonglong\b"), "std::uint64_t"),
    (re.compile(r"\blonglong\b"), "std::int64_t"),
    (re.compile(r"\bqword\b"), "std::uint64_t"),
    (re.compile(r"\buint[5678]\b"), "std::uint64_t"),
    (re.compile(r"\bint[5678]\b"), "std::int64_t"),
    (re.compile(r"\bundefined4\b"), "std::uint32_t"),
    (re.compile(r"\bundefined3\b"), "std::uint32_t"),
    (re.compile(r"\buint4\b"), "std::uint32_t"),
    (re.compile(r"\buint3\b"), "std::uint32_t"),
    (re.compile(r"\buint32\b"), "std::uint32_t"),
    (re.compile(r"\buint\b"), "std::uint32_t"),
    (re.compile(r"\bulong\b"), "std::uint32_t"),
    (re.compile(r"\bdword\b"), "std::uint32_t"),
    (re.compile(r"\bDWORD\b"), "std::uint32_t"),
    (re.compile(r"\bint4\b"), "std::int32_t"),
    (re.compile(r"\bint3\b"), "std::int32_t"),
    (re.compile(r"\bint32\b"), "std::int32_t"),
    (re.compile(r"\bundefined2\b"), "std::uint16_t"),
    (re.compile(r"\bushort\b"), "std::uint16_t"),
    (re.compile(r"\bword\b"), "std::uint16_t"),
    (re.compile(r"\bWORD\b"), "std::uint16_t"),
    (re.compile(r"\bint2\b"), "std::int16_t"),
    (re.compile(r"\bundefined1\b"), "std::uint8_t"),
    (re.compile(r"\bundefined\b"), "std::uint8_t"),
    (re.compile(r"\buchar\b"), "std::uint8_t"),
    (re.compile(r"\bbyte\b"), "std::uint8_t"),
    (re.compile(r"\bBYTE\b"), "std::uint8_t"),
    (re.compile(r"\bsbyte\b"), "std::int8_t"),
    (re.compile(r"\bschar\b"), "std::int8_t"),
    (re.compile(r"\bint1\b"), "std::int8_t"),
    (re.compile(r"\bfloat4\b"), "float"),
    (re.compile(r"\bfloat8\b"), "double"),
    (re.compile(r"\bfloat10\b"), "double"),
    (re.compile(r"\bfloat16\b"), "double"),
    (re.compile(r"\bcode\s*\(\s*\*\s*\)"), "void*"),
    (re.compile(r"\bcode\s*\*"), "void*"),
)

_C_BODY_CODE_PTR_RE = re.compile(r"\bcode\s*(?:\(\s*\*\s*\)|\*)")

_CALLING_CONV_TOKENS = re.compile(r"\b(?:__thiscall|__fastcall|__stdcall|__cdecl|__regparm\d*)\b\s*")
_GHIDRA_WARNING_COMMENT = re.compile(r"/\*\s*WARNING:.*?\*/\s*", re.DOTALL)


def normalize_ghidra_type(raw_type: str) -> str:
    """Normalize a single Ghidra type string into a Phase-2 fixed-width C++20 type."""
    t = raw_type.strip()
    if not t:
        return "std::uint32_t"
    t = re.sub(r"\s+", " ", t)
    # Strip pointer stars temporarily to normalize base type cleanly.
    stars = ""
    while t.endswith("*"):
        stars += "*"
        t = t[:-1].strip()
    if t == "void" and not stars:
        return "void"
    if t == "void" and stars:
        return f"void{stars}"
    if t == "bool":
        return f"bool{stars}"
    if t in ("int", "long"):
        return f"std::int32_t{stars}"
    if t == "short":
        return f"std::int16_t{stars}"
    if t == "char":
        return f"char{stars}"
    if t in ("float", "double"):
        return f"{t}{stars}"
    for pattern, repl in _TYPE_REPLACEMENTS:
        t = pattern.sub(repl, t)
    # Fall back to std::uint32_t for unknown/untyped structs if bare.
    if not (
        t.startswith("std::")
        or t in ("void", "bool", "char", "float", "double")
    ):
        t = "std::uint32_t"
    return f"{t}{stars}"


def normalize_ghidra_c(raw_c: str) -> str:
    """Normalize a Ghidra decompiled C snippet into clean C++20 body/declarations."""
    text = raw_c.replace("\r\n", "\n")
    text = _GHIDRA_WARNING_COMMENT.sub("", text)
    text = _CALLING_CONV_TOKENS.sub("", text)

    # Replace Ghidra `code *` / `code (*)` with callable `win2win::ghidra_intrinsics::code_fn_t`
    # before generic `_TYPE_REPLACEMENTS` so indirect calls `(**(code **)(...))(...)` compile cleanly.
    text = _C_BODY_CODE_PTR_RE.sub("win2win::ghidra_intrinsics::code_fn_t ", text)

    # Replace Ghidra primitive types carefully.
    for pattern, repl in _TYPE_REPLACEMENTS:
        text = pattern.sub(repl, text)

    # Normalize bare `int` declarations/casts to `std::int32_t` without touching `std::int32_t` or `uint`.
    text = re.sub(r"(?<![A-Za-z0-9_:])int(?![A-Za-z0-9_])", "std::int32_t", text)
    text = re.sub(r"(?<![A-Za-z0-9_:])short(?![A-Za-z0-9_])", "std::int16_t", text)

    # Promote `std::uint8_t (*)[16]` pointer-to-16-byte-array casts/decls to `Vec16*`.
    text = re.sub(
        r"std::uint8_t\s*\(\s*\*\s*\)\s*\[\s*16\s*\]",
        "win2win::ghidra_intrinsics::Vec16*",
        text,
    )
    text = re.sub(
        r"std::uint8_t\s*\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\[\s*16\s*\]",
        r"win2win::ghidra_intrinsics::Vec16* \1",
        text,
    )

    # Promote 16-byte Ghidra byte-array locals (`std::uint8_t auVarN [16];`) that are
    # accessed via sub-piece fields (`._<off>_<len>_`) or whole-assigned (`auVarN = ...;`)
    # to copy-assignable `win2win::ghidra_intrinsics::Vec16` (eliminating MSVC C2228 & C3863).
    vec16_decl_re = re.compile(
        r"^([ \t]*)std::uint8_t\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*16\s*\]\s*;\s*$",
        re.MULTILINE,
    )

    def _promote_vec16(m_v: re.Match[str]) -> str:
        indent, vname = m_v.group(1), m_v.group(2)
        if re.search(rf"\b{re.escape(vname)}\._\d+_\d+_\b", text) or re.search(
            rf"(?:^|[;{{}}\n])[ \t]*{re.escape(vname)}\s*=[^=]", text
        ):
            return f"{indent}win2win::ghidra_intrinsics::Vec16 {vname} = {{}};"
        return m_v.group(0)

    text = vec16_decl_re.sub(_promote_vec16, text)

    # Normalize Ghidra sub-piece field lvalue assignments on standalone statements:
    # `uVar1._0_4_ = expr;` / `auVar9._8_4_ = expr;` / `auVar9._0_10_ = expr;` -> `SET_SUB(uVar1, 0u, 4u, expr);`
    text = re.sub(
        r"^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)\._(1[0-5]|[0-9])_(1[0-5]|[1-9])_\s*=\s*([^;]+);",
        r"\1win2win::ghidra_intrinsics::SET_SUB(\2, \3u, \4u, \5);",
        text,
        flags=re.MULTILINE,
    )

    # Normalize Ghidra sub-piece field accesses on rvalues:
    # `uVar1._0_1_` -> `SUB41(uVar1, 0u)`, `uVar1._4_1_` -> `SUB81(uVar1, 4u)`,
    # `auVar._8_1_` -> `SUB16_1(auVar, 8u)`, `uVar1._2_2_` -> `SUB42(uVar1, 2u)`,
    # `uVar1._4_2_` -> `SUB82(uVar1, 4u)`, `auVar._8_2_` -> `SUB16_2(auVar, 8u)`,
    # `uVar1._0_4_` / `uVar1._4_4_` -> `SUB84(uVar1, 0u/4u)`,
    # `auVar._8_4_` / `auVar._12_4_` -> `SUB16_4(auVar, 8u/12u)`,
    # `auVar._0_8_` / `auVar._8_8_` -> `SUB16_8(auVar, 0u/8u)`.
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([0-3])_1_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB41(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([4-7])_1_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB81(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._(1[0-5]|[89])_1_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB16_1(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([0-2])_2_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB42(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([3-6])_2_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB82(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._(1[0-4]|[789])_2_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB16_2(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([0-1])_3_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB43(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([0-4])_4_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB84(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._(1[0-2]|[5-9])_4_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB16_4(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._([0-8])_8_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB16_8(\1, \2u)",
        text,
    )
    text = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\._(1[0-5]|[0-9])_(1[0-5]|[5679])_\b(?!\s*=[^=])",
        r"win2win::ghidra_intrinsics::SUB16_N(\1, \2u, \3u)",
        text,
    )

    # Zero-initialize Ghidra `extraout_*` local declarations so MSVC /W4 /WX doesn't warn C4700.
    text = re.sub(
        r"^(\s*(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)(?:\s*\*)*\s+extraout_[A-Za-z0-9_]+)\s*;",
        r"\1 = {};",
        text,
        flags=re.MULTILINE,
    )

    # Normalize Ghidra `CONCAT/SUB/ZEXT/SEXT/CARRY/SCARRY/SBORROW/ROUND/SQRT/SSE/LOCK/UNLOCK/swi` calls into
    # explicit `win2win::ghidra_intrinsics::` calls (idempotent if already qualified).
    text = re.sub(
        r"(?<!::)\b((?:CONCAT|SUB|ZEXT|SEXT)\d{2}|(?:S?CARRY|SBORROW)\d|INT_(?:S?CARRY|SBORROW)|ROL[124]|ROR[124]|ABS|ROUND|SQRT|sqrtss|rsqrtss|rcpss|movmskps|maxps|minps|divps|addps|subps|mulps|sqrtps|rsqrtps|POPCOUNT|LZCOUNT|LOCK|UNLOCK|swi)\s*\(",
        r"win2win::ghidra_intrinsics::\1(",
        text,
    )
    # Route Ghidra `NAN(x)` predicate to `std::isnan(x)` (avoiding `<cmath>`'s float `NAN` macro).
    text = re.sub(r"(?<!::)\bNAN\s*\(", "std::isnan(", text)
    # Route bare `memmove`/`memcpy`/`memset`/`ceil`/`floor`/`fabs` through CRT-free wrappers.
    text = re.sub(
        r"(?<!::)\b(memmove|memcpy|memset|ceil|floor|fabs)\s*\(",
        r"win2win::ghidra_intrinsics::ghidra_\1(",
        text,
    )
    # In C++20 (/std:c++20), string literals are `const char[N]` and do not implicitly convert
    # to `char*`. Wrap string literal expressions (including adjacent concatenated literals)
    # in `const_cast<char*>(...)` so Ghidra's C-style `char *p = "...";` compiles cleanly.
    text = _wrap_c_string_literals(text)
    # C++20 forbids a label immediately before `}` (MSVC C5299); insert an empty statement `;`.
    text = re.sub(
        r"(^[ \t]*[A-Za-z_][A-Za-z0-9_]*\s*:\s*\n)([ \t]*\})",
        r"\1    ;\n\2",
        text,
        flags=re.MULTILINE,
    )
    text = widen_pointer_casts(text)
    return text.strip()


_PTR_CAST_TYPE_RE = re.compile(
    r"\(\s*((?:const\s+)?(?:(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)\s*(?:\*\s*)+|win2win::ghidra_intrinsics::(?:code_fn_t|Vec16)\s*(?:\*\s*)*))\)"
)
_SCALAR_CAST_TYPE_RE = re.compile(
    r"\(\s*(?:const\s+)?(?:std::[A-Za-z0-9_]+|char|bool|float|double)\s*\)"
)
_STRING_LITERAL_SEQ_RE = re.compile(
    r'(?<!const_cast<char\*\>\()(?:"(?:[^"\\]|\\.)*"(?:\s*"(?:[^"\\]|\\.)*")*)'
)


def _wrap_c_string_literals(code: str) -> str:
    """Wrap C string literal expressions in `const_cast<char*>(...)` for C++20 compatibility."""
    def _repl(m: re.Match[str]) -> str:
        start = m.start()
        # Avoid double-wrapping if already inside `const_cast<char*>("...")`.
        prefix = code[max(0, start - 24) : start]
        if prefix.rstrip().endswith("const_cast<char*>("):
            return m.group(0)
        return f"const_cast<char*>({m.group(0)})"

    return _STRING_LITERAL_SEQ_RE.sub(_repl, code)
_LOCAL_PTR_DECL_RE = re.compile(
    r"^\s*(?:const\s+)?(?:(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)\s*(?:\*\s*)+|win2win::ghidra_intrinsics::code_fn_t\s*(?:\*\s*)*)([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)",
    re.MULTILINE,
)
_LOCAL_ARRAY_DECL_RE = re.compile(
    r"^\s*(?:const\s+)?(?:std::[A-Za-z0-9_]+|char|bool|float|double)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[",
    re.MULTILINE,
)
_PARAM_PTR_DECL_RE = re.compile(
    r"(?:^|[(,])\s*(?:const\s+)?(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)\s*(?:\*\s*)+([A-Za-z_][A-Za-z0-9_]*)\s*(?=[,)])"
)


def _find_matching_delim(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching `close_ch` for `open_ch` at `start`, or -1."""
    depth = 0
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _parse_cast_operand_end(text: str, pos: int) -> int | None:
    """Return end index of the C/C++ cast-expression starting at `pos`, or None."""
    n = len(text)
    i = pos
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n or text[i] in ";,){}]":
        return None

    # Consume unary prefix operators (`*`, `&`, `+`, `-`, `~`, `!`) and nested C-style casts.
    while i < n:
        if text[i] in "*&+-~!":
            i += 1
            while i < n and text[i] in " \t\r\n":
                i += 1
            continue
        if text[i] == "(":
            nested_cast = _PTR_CAST_TYPE_RE.match(text, i) or _SCALAR_CAST_TYPE_RE.match(text, i)
            if nested_cast is not None:
                i = nested_cast.end()
                while i < n and text[i] in " \t\r\n":
                    i += 1
                continue
        break

    if i >= n:
        return None

    # Primary expression: parenthesized subexpression, identifier (possibly qualified), or numeric literal.
    if text[i] == "(":
        close = _find_matching_delim(text, i, "(", ")")
        if close == -1:
            return None
        i = close + 1
    else:
        m_ident = re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*", text[i:])
        m_num = None if m_ident else re.match(r"0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*", text[i:])
        if m_ident:
            ident_str = m_ident.group(0)
            i += m_ident.end()
            # Consume C++ template argument list `<...>` on casts/intrinsic helpers (e.g. `reinterpret_cast<std::uintptr_t>(x)`).
            if i < n and text[i] == "<" and ident_str.rsplit("::", 1)[-1] in (
                "reinterpret_cast",
                "static_cast",
                "const_cast",
                "ptr_cast",
                "to_intptr",
                "to_uintptr",
                "to_u32",
                "to_i32",
            ):
                close_ang = _find_matching_delim(text, i, "<", ">")
                if close_ang != -1:
                    i = close_ang + 1
        elif m_num:
            i += m_num.end()
        else:
            return None

    # Postfix chain: `[...]`, `(...)`, `->field`, `.field`.
    while i < n:
        if text[i] == "[":
            close = _find_matching_delim(text, i, "[", "]")
            if close == -1:
                break
            i = close + 1
        elif text[i] == "(":
            close = _find_matching_delim(text, i, "(", ")")
            if close == -1:
                break
            i = close + 1
        elif text.startswith("->", i):
            m_fld = re.match(r"->\s*[A-Za-z_][A-Za-z0-9_]*", text[i:])
            if not m_fld:
                break
            i += m_fld.end()
        elif text[i] == ".":
            m_fld = re.match(r"\.\s*[A-Za-z_][A-Za-z0-9_]*", text[i:])
            if not m_fld:
                break
            i += m_fld.end()
        else:
            break

    return i


def _rewrite_c_pointer_casts(code: str) -> str:
    """Rewrite C-style `(T *)expr` casts to portable `win2win::ghidra_intrinsics::ptr_cast<T*>(expr)`."""
    out: list[str] = []
    idx = 0
    n = len(code)
    while idx < n:
        m = _PTR_CAST_TYPE_RE.search(code, idx)
        if m is None:
            out.append(code[idx:])
            break
        start, end = m.span()
        # Skip `sizeof(T *)` / `alignof(T *)` / `decltype(T *)` / `typeid(T *)`.
        prefix = code[:start].rstrip()
        if re.search(r"\b(?:sizeof|alignof|decltype|typeid)$", prefix):
            out.append(code[idx:end])
            idx = end
            continue
        # Skip already-wrapped template args or declarations (no expression follows).
        op_end = _parse_cast_operand_end(code, end)
        if op_end is None:
            out.append(code[idx:end])
            idx = end
            continue

        raw_ptr_type = re.sub(r"\s+", " ", m.group(1)).strip()
        raw_ptr_type = re.sub(r"\s*\*", "*", raw_ptr_type)
        raw_operand = code[end:op_end].strip()
        # Strip one redundant outer pair of parens when wrapping in a function call.
        if (
            len(raw_operand) >= 2
            and raw_operand[0] == "("
            and _find_matching_delim(raw_operand, 0, "(", ")") == len(raw_operand) - 1
        ):
            raw_operand = raw_operand[1:-1].strip()
        # Recursively normalize nested pointer casts inside the operand.
        norm_operand = _rewrite_c_pointer_casts(raw_operand)

        out.append(code[idx:start])
        out.append(f"win2win::ghidra_intrinsics::ptr_cast<{raw_ptr_type}>({norm_operand})")
        idx = op_end

    return "".join(out)


def widen_pointer_casts(
    code: str,
    extra_ptr_vars: set[str] | None = None,
) -> str:
    """Make Ghidra pointer-integer and integer-pointer casts portable across Win32 x86 & AMD64 x64.

    1. Rewrites `(std::int32_t)ptr_var` -> `reinterpret_cast<std::intptr_t>(ptr_var)`
       and `(std::uint32_t)ptr_var` -> `reinterpret_cast<std::uintptr_t>(ptr_var)`
       for all declared pointer parameters/locals and `&var` expressions so x64 widening
       never truncates pointers (`-Werror=pointer-to-int-cast`, MSVC C4311/C4302).
    2. Rewrites C-style `(T *)expr` casts to `win2win::ghidra_intrinsics::ptr_cast<T*>(expr)`
       so 32-bit integer-to-pointer casts widen cleanly without Clang `-Wint-to-pointer-cast`
       or MSVC x64 C4312.
    """
    ptr_vars: set[str] = set(extra_ptr_vars or ())
    for m in _LOCAL_PTR_DECL_RE.finditer(code):
        ptr_vars.add(m.group(1))
    for m in _LOCAL_ARRAY_DECL_RE.finditer(code):
        ptr_vars.add(m.group(1))
    # Also detect pointer parameters if a function header is present in `code`.
    brace_idx = code.find("{")
    if brace_idx != -1:
        header = code[:brace_idx]
        for m in _PARAM_PTR_DECL_RE.finditer(header):
            ptr_vars.add(m.group(1))

    result = code
    # 1a. Address-of casts: `(std::int32_t)&var` / `(std::uint32_t)&var` / narrow `(char)&var`
    result = re.sub(
        r"\(\s*std::int32_t\s*\)\s*(&\s*[A-Za-z_][A-Za-z0-9_]*)",
        r"reinterpret_cast<std::intptr_t>(\1)",
        result,
    )
    result = re.sub(
        r"\(\s*std::uint32_t\s*\)\s*(&\s*[A-Za-z_][A-Za-z0-9_]*)",
        r"reinterpret_cast<std::uintptr_t>(\1)",
        result,
    )
    result = re.sub(
        r"\(\s*(char|std::u?int(?:8|16)_t)\s*\)\s*(&\s*[A-Za-z_][A-Za-z0-9_]*)",
        r"static_cast<\1>(reinterpret_cast<std::uintptr_t>(\2))",
        result,
    )

    # 1b. Declared pointer-variable casts: `(std::int32_t)ptr` / `(std::uint32_t)ptr`
    if ptr_vars:
        alt = "|".join(re.escape(v) for v in sorted(ptr_vars, key=len, reverse=True))
        result = re.sub(
            rf"\(\s*std::int32_t\s*\)\s*\(\s*({alt})\s*\)",
            r"reinterpret_cast<std::intptr_t>(\1)",
            result,
        )
        result = re.sub(
            rf"\(\s*std::int32_t\s*\)\s*\(\s*((?:{alt})\s*[+-][^()]+)\)",
            r"win2win::ghidra_intrinsics::to_intptr(\1)",
            result,
        )
        result = re.sub(
            rf"\(\s*std::int32_t\s*\)\s*({alt})\b(?!\s*(?:\[|->|\.|\())",
            r"reinterpret_cast<std::intptr_t>(\1)",
            result,
        )
        result = re.sub(
            rf"\(\s*std::uint32_t\s*\)\s*\(\s*({alt})\s*\)",
            r"reinterpret_cast<std::uintptr_t>(\1)",
            result,
        )
        result = re.sub(
            rf"\(\s*std::uint32_t\s*\)\s*\(\s*((?:{alt})\s*[+-][^()]+)\)",
            r"win2win::ghidra_intrinsics::to_uintptr(\1)",
            result,
        )
        result = re.sub(
            rf"\(\s*std::uint32_t\s*\)\s*({alt})\b(?!\s*(?:\[|->|\.|\())",
            r"reinterpret_cast<std::uintptr_t>(\1)",
            result,
        )
        # Narrow integer casts of pointer variables: `(char)ptr`, `(std::uint8_t)ptr`, etc.
        result = re.sub(
            rf"\(\s*(char|std::u?int(?:8|16)_t)\s*\)\s*({alt})\b(?!\s*(?:\[|->|\.|\())",
            r"static_cast<\1>(win2win::ghidra_intrinsics::to_uintptr(\2))",
            result,
        )
        # Multi-star pointer deref/index casts and array-of-pointers casts:
        # `(std::int32_t)pp[i]` / `(std::uint32_t)*pp` / `(std::int32_t)arr_of_ptrs[0]`.
        multi_ptr_vars: set[str] = set()
        for mp_m in re.finditer(
            r"(?:^|[(,\n])\s*(?:const\s+)?(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)\s*\*(?:\s*\*+)+\s*([A-Za-z_][A-Za-z0-9_]*)\b",
            code,
        ):
            multi_ptr_vars.add(mp_m.group(1))
        for ap_m in re.finditer(
            r"(?:^|[(,\n])\s*(?:const\s+)?(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\[",
            code,
        ):
            multi_ptr_vars.add(ap_m.group(1))
        if multi_ptr_vars:
            mp_alt = "|".join(re.escape(v) for v in sorted(multi_ptr_vars, key=len, reverse=True))
            result = re.sub(
                rf"\(\s*std::int32_t\s*\)\s*((?:\*\s*(?:{mp_alt})\b|(?:{mp_alt})\s*\[[^\[\];()]+\]))",
                r"win2win::ghidra_intrinsics::to_intptr(\1)",
                result,
            )
            result = re.sub(
                rf"\(\s*std::uint32_t\s*\)\s*((?:\*\s*(?:{mp_alt})\b|(?:{mp_alt})\s*\[[^\[\];()]+\]))",
                r"win2win::ghidra_intrinsics::to_uintptr(\1)",
                result,
            )
        # Ghidra occasionally reinterprets a 32-bit pointer register/slot as a float: `(float)ptr_var`.
        result = re.sub(
            rf"\(\s*float\s*\)\s*\(\s*({alt})\s*\)",
            r"win2win::ghidra_intrinsics::u32_to_f32(win2win::ghidra_intrinsics::to_u32(\1))",
            result,
        )
        result = re.sub(
            rf"\(\s*float\s*\)\s*({alt})\b(?!\s*(?:\[|->|\.|\())",
            r"win2win::ghidra_intrinsics::u32_to_f32(win2win::ghidra_intrinsics::to_u32(\1))",
            result,
        )

    # 1c. Balanced-paren pointer-arithmetic casts `(std::int32_t)(&var + ...)` / `(std::int32_t)(ptr + (expr))`
    #     that nested-paren regexes in 1b cannot match.
    ptr_start_re = (
        re.compile(rf"^(?:&\s*[A-Za-z_][A-Za-z0-9_]*|(?:{alt})\b)\s*[+-]")
        if ptr_vars
        else re.compile(r"^&\s*[A-Za-z_][A-Za-z0-9_]*\s*[+-]")
    )
    cast32_paren_re = re.compile(r"\(\s*(std::u?int32_t)\s*\)\s*\(")
    out_chunks: list[str] = []
    pos = 0
    while True:
        m_c = cast32_paren_re.search(result, pos)
        if m_c is None:
            out_chunks.append(result[pos:])
            break
        open_p = m_c.end() - 1
        close_p = _find_matching_delim(result, open_p, "(", ")")
        if close_p == -1:
            out_chunks.append(result[pos : m_c.end()])
            pos = m_c.end()
            continue
        inner = result[open_p + 1 : close_p].strip()
        if ptr_start_re.match(inner):
            helper = "to_i32" if m_c.group(1) == "std::int32_t" else "to_u32"
            out_chunks.append(result[pos : m_c.start()])
            out_chunks.append(f"win2win::ghidra_intrinsics::{helper}({inner})")
            pos = close_p + 1
        else:
            out_chunks.append(result[pos : m_c.end()])
            pos = m_c.end()
    result = "".join(out_chunks)

    # 2. C-style pointer casts `(T *)expr` -> `win2win::ghidra_intrinsics::ptr_cast<T*>(expr)`
    result = _rewrite_c_pointer_casts(result)

    # 3. Dereferenced pointer-to-pointer casts: `(std::int32_t)*ptr_cast<T**>(expr)` / `(std::uint32_t)*ptr_cast<T**>(expr)`
    deref_pp_re = re.compile(r"\(\s*(std::u?int32_t)\s*\)\s*\*\s*win2win::ghidra_intrinsics::ptr_cast<[^<>]+?\*\s*\*>\s*\(")
    out_pp: list[str] = []
    pos_pp = 0
    while True:
        m_pp = deref_pp_re.search(result, pos_pp)
        if m_pp is None:
            out_pp.append(result[pos_pp:])
            break
        open_p = m_pp.end() - 1
        close_p = _find_matching_delim(result, open_p, "(", ")")
        if close_p == -1:
            out_pp.append(result[pos_pp : m_pp.end()])
            pos_pp = m_pp.end()
            continue
        helper = "to_intptr" if m_pp.group(1) == "std::int32_t" else "to_uintptr"
        star_pos = result.find("*", m_pp.start())
        out_pp.append(result[pos_pp : m_pp.start()])
        out_pp.append(f"win2win::ghidra_intrinsics::{helper}({result[star_pos : close_p + 1]})")
        pos_pp = close_p + 1
    result = "".join(out_pp)
    return result


def promote_implicit_reg_params(
    body: str,
    existing_param_names: set[str],
) -> tuple[str, list[tuple[str, str, bool]]]:
    """Promote Ghidra implicit register locals (`in_ECX`, `in_EDX`, `in_EAX`) to explicit params.

    Ghidra often declares `int in_ECX;` or `std::uint32_t in_ECX;` as an uninitialized
    local variable when a function is `__thiscall`/`__fastcall` but wasn't typed as such.
    Stripping the local declaration and promoting `in_ECX` to a parameter eliminates C4700
    and lets the harness pass the register value cleanly.
    """
    promoted: list[tuple[str, str, bool]] = []
    reg_decl_re = re.compile(
        r"^\s*(?P<type>(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)(?:\s*\*)*)\s*"
        r"(?P<name>\bin_ECX|\bin_EDX|\bin_EAX)\s*;\s*$",
        re.MULTILINE,
    )
    seen: set[str] = set(existing_param_names)

    def _repl(match: re.Match[str]) -> str:
        raw_t = re.sub(r"\s+", "", match.group("type"))
        name = match.group("name")
        if name not in seen:
            seen.add(name)
            # Treat `in_ECX` as pointer-like (`is_ptr=True` for scratch buffer binding)
            # and widen 32-bit integer `in_ECX` (`std::int32_t`/`std::uint32_t`) to
            # pointer-sized `std::intptr_t`/`std::uintptr_t` so x86 ABI is unchanged
            # while x64 never truncates `this` pointers or warns C4312.
            is_ptr_like = (name == "in_ECX") or raw_t.endswith("*")
            if name == "in_ECX" and not raw_t.endswith("*"):
                if raw_t == "std::int32_t":
                    raw_t = "std::intptr_t"
                elif raw_t == "std::uint32_t":
                    raw_t = "std::uintptr_t"
            promoted.append((raw_t, name, is_ptr_like))
        return ""

    new_body = reg_decl_re.sub(_repl, body)
    return new_body, promoted


def promote_ptr_like_int_params(
    body: str,
    params_norm: list[tuple[str, str, bool, bool]],
) -> list[tuple[str, str, bool, bool]]:
    """Promote 32-bit integer params used as base addresses in `ptr_cast<T*>(...)`.

    Ghidra often types pointer parameters as `int` or `uint` when struct fields
    are accessed via `*(T *)(param_1 + 0x10)` or via 1-2 hop local aliases
    `iVar4 = param_1; iVar5 = iVar4; *(T *)(iVar5 + 0x10)`. Widening those
    parameters to `std::intptr_t`/`std::uintptr_t` and marking them pointer-like
    keeps the Win32 x86 ABI identical while ensuring x64 widening never truncates
    pointers and the verification harness binds `scratch_buf` instead of a small
    integer.
    """
    out: list[tuple[str, str, bool, bool]] = []
    for pt, pn, is_ptr, is_reg in params_norm:
        if not is_ptr and pt in ("std::int32_t", "std::uint32_t"):
            candidates = {pn}
            # Track up to 2-hop simple aliases: `iVar4 = param_1; iVar5 = iVar4;`
            for _hop in range(2):
                new_cands: set[str] = set()
                for c in candidates:
                    for am in re.finditer(rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*{re.escape(c)}\s*;", body):
                        new_cands.add(am.group(1))
                candidates |= new_cands
            alt = "|".join(re.escape(c) for c in sorted(candidates, key=len, reverse=True))
            ptr_use_re = re.compile(
                rf"ptr_cast<[^>]+>\(\s*(?:(?:{alt})\b|\([^)]*\b(?:{alt})\b)"
            )
            if ptr_use_re.search(body):
                pt = "std::intptr_t" if pt == "std::int32_t" else "std::uintptr_t"
                is_ptr = True
        out.append((pt, pn, is_ptr, is_reg))
    return out


def rewrite_float_bit_casts(body: str, float_param_names: set[str] | None = None) -> str:
    """Rewrite Ghidra `(std::uint32_t)(<float_expr>)` bit-reinterpretation casts to `f32_bits(<float_expr>)`.

    In Ghidra P-code, `(uint)(fVar1 + param_3)` bit-casts an IEEE-754 float register
    to `uint32_t` (e.g. for sign-bit extraction `>> 0x1f`). Leaving it as a C++
    numeric `(std::uint32_t)` cast both changes semantics and pulls MSVC x86's
    `ftol3.obj` (`__except1`) into custom-entry fixtures.
    """
    float_vars: set[str] = set(float_param_names or ())
    for m in re.finditer(r"^\s*float\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)", body, re.MULTILINE):
        float_vars.add(m.group(1))
    if not float_vars:
        return body

    # Match `(std::uint32_t)(expr)` where `expr` has no nested parens, references at
    # least one declared scalar `float` variable, and consists solely of float vars,
    # numeric literals, and arithmetic operators (`+`, `-`, `*`, `/`).
    ident_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
    token_ok_re = re.compile(r"^[\sA-Za-z0-9_+\-*/.]+$")

    def _repl(m: re.Match[str]) -> str:
        inner = m.group(1).strip()
        if not inner or not token_ok_re.match(inner):
            return m.group(0)
        idents = ident_re.findall(inner)
        if idents and all(ident in float_vars for ident in idents):
            return f"win2win::ghidra_intrinsics::f32_bits({inner})"
        return m.group(0)

    return re.sub(r"\(\s*std::uint32_t\s*\)\s*\(([^()]+)\)", _repl, body)


def wrap_pointer_returns_to_u32(body: str, *, safe_any_type: bool = False) -> str:
    """Rewrite `return <ptr_expr>;` to `uint32_t` return (`to_u32` when `safe_any_type=True`)."""
    if safe_any_type:
        return re.sub(
            r"\breturn\s+([^;]+?)\s*;",
            r"return win2win::ghidra_intrinsics::to_u32(\1);",
            body,
        )
    return re.sub(
        r"\breturn\s+([^;]+?)\s*;",
        r"return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(\1));",
        body,
    )


def _extract_body_from_decompiled_c(normalized_c: str) -> str:
    """Extract the inner `{ ... }` body from a normalized Ghidra function."""
    open_idx = normalized_c.find("{")
    close_idx = normalized_c.rfind("}")
    if open_idx == -1 or close_idx == -1 or close_idx <= open_idx:
        return "    return 0u;\n"
    return normalized_c[open_idx + 1 : close_idx].strip("\n")


def _sanitize_ident(name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name or "")
    if not cleaned or cleaned[0].isdigit():
        return fallback
    return cleaned


def _pascal_case(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    return "".join(p[:1].upper() + p[1:] for p in parts) or "GhidraGiant"


_EXT_FUNC_CALL_RE = re.compile(r"\b(func_0x([0-9a-fA-F]{6,8})|FUN_([0-9a-fA-F]{8}))\s*\(")
_PE_GLOBAL_SYM_RE = re.compile(r"\b((_?DAT_|UNK_|[ufid]Ram)([0-9a-fA-F]{8}))\b")


def zero_init_uninitialized_locals(body: str) -> str:
    """Zero-initialize uninitialized scalar/pointer local declarations to eliminate MSVC C4700."""
    return re.sub(
        r"^(\s*(?:const\s+)?(?:std::[A-Za-z0-9_]+|win2win::ghidra_intrinsics::code_fn_t|void|char|bool|float|double)(?:\s*\*+\s*|\s+)(?!return\b|goto\b|else\b)[A-Za-z_][A-Za-z0-9_]*)\s*;\s*$",
        r"\1 = {};",
        body,
        flags=re.MULTILINE,
    )


_STACK_SLOT_RE = re.compile(r"\b(stack0x[0-9a-fA-F]+)\b")


def materialize_ghidra_stack_slots(body: str) -> str:
    """Declare local 64-byte backing buffers for Ghidra synthetic `stack0xNNNNNNNN` references."""
    slots = sorted(set(_STACK_SLOT_RE.findall(body)))
    if not slots:
        return body
    decls: list[str] = []
    for slot in slots:
        if re.search(rf"\b{re.escape(slot)}\s*(?:=|;|\[)", body):
            # Check if already declared at line start (not just assigned).
            if re.search(rf"^\s*(?:std::[A-Za-z0-9_]+|char|bool|float|double)\s*&?\s*{re.escape(slot)}\b", body, re.MULTILINE):
                continue
        decls.append(f"    std::uint8_t {slot}_buf[64] = {{}};")
        decls.append(f"    std::uint8_t& {slot} = {slot}_buf[0];")
    if not decls:
        return body
    return "\n".join(decls) + "\n" + body


def normalize_pointer_to_int_stores(
    body: str,
    params_norm: list[tuple[str, str, bool, bool]],
    extra_ptr_var_types: dict[str, str] | None = None,
) -> str:
    """Convert Ghidra implicit pointer-to-int and mismatched pointer-to-pointer assignments.

    - Pointer-into-32-bit-integer-slot stores (`*puVar = p;`, `puVar[i] = &UNK_...;`,
      `uVar = ptr_cast<...>(...);`, `uVar = *ptr_cast<...**>(...);`) -> `to_u32(...)` / `to_i32(...)`.
    - Mismatched pointer-variable / pointer-array-element assignments (`char *pc = &stack0x...;`,
      `int32_t *pi = puVar;`, `uint32_t *p = uVar;`, `apcStack[0] = puVar + off;`) -> `ptr_cast<TargetPtrType>(rhs)`.
    """
    # Collect declared scalar int32/uint32 vars, single-star int32*/uint32* vars, and exact pointer var types.
    u32_ptrs: set[str] = set()
    i32_ptrs: set[str] = set()
    u32_scalars: set[str] = set()
    i32_scalars: set[str] = set()
    all_ptr_vars: set[str] = set()
    ptr_var_types: dict[str, str] = {}
    ptr_array_elem_types: dict[str, str] = {}

    if extra_ptr_var_types:
        for sym, pt_raw in extra_ptr_var_types.items():
            pt_clean = re.sub(r"\s+", "", pt_raw)
            if pt_clean.endswith("*"):
                all_ptr_vars.add(sym)
                ptr_var_types[sym] = pt_clean
                if pt_clean == "std::uint32_t*":
                    u32_ptrs.add(sym)
                elif pt_clean == "std::int32_t*":
                    i32_ptrs.add(sym)

    for pt, pn, _is_ptr, _is_reg in params_norm:
        pt_clean = re.sub(r"\s+", "", pt)
        if pt_clean == "std::uint32_t*":
            u32_ptrs.add(pn)
            all_ptr_vars.add(pn)
            ptr_var_types[pn] = pt_clean
        elif pt_clean == "std::int32_t*":
            i32_ptrs.add(pn)
            all_ptr_vars.add(pn)
            ptr_var_types[pn] = pt_clean
        elif pt_clean == "std::uint32_t":
            u32_scalars.add(pn)
        elif pt_clean == "std::int32_t":
            i32_scalars.add(pn)
        elif pt_clean.endswith("*"):
            all_ptr_vars.add(pn)
            ptr_var_types[pn] = pt_clean

    decl_re = re.compile(
        r"^\s*(?:const\s+)?(?P<base>std::[A-Za-z0-9_]+|win2win::ghidra_intrinsics::code_fn_t|void|char|bool|float|double)"
        r"(?P<stars>(?:\s*\*)*)\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;|\[)",
        re.MULTILINE,
    )
    for m in decl_re.finditer(body):
        base = m.group("base")
        stars = m.group("stars").replace(" ", "")
        name = m.group("name")
        is_array = body[m.end() - 1] == "["
        if is_array:
            all_ptr_vars.add(name)
            if stars:
                ptr_array_elem_types[name] = f"{base}{stars}"
            continue
        if stars == "*":
            all_ptr_vars.add(name)
            ptr_var_types[name] = f"{base}*"
            if base == "std::uint32_t":
                u32_ptrs.add(name)
            elif base == "std::int32_t":
                i32_ptrs.add(name)
        elif stars:
            all_ptr_vars.add(name)
            ptr_var_types[name] = f"{base}{stars}"
        else:
            if base == "std::uint32_t":
                u32_scalars.add(name)
            elif base == "std::int32_t":
                i32_scalars.add(name)

    if not (u32_ptrs or i32_ptrs or u32_scalars or i32_scalars or ptr_var_types or ptr_array_elem_types):
        return body

    ptr_var_alt = "|".join(re.escape(v) for v in sorted(all_ptr_vars, key=len, reverse=True)) if all_ptr_vars else ""

    def _is_ptr_rhs(rhs: str) -> bool:
        r = rhs.strip()
        if not r:
            return False
        if r.startswith("&"):
            return True
        if r.startswith("win2win::ghidra_intrinsics::ptr_cast<"):
            return True
        if r.startswith("*win2win::ghidra_intrinsics::ptr_cast<"):
            # Dereference of a double/multi-star pointer cast yields a pointer value!
            hdr = r.split("(", 1)[0]
            if "**>" in hdr:
                return True
        if r.startswith("const_cast<char*>("):
            return True
        if ptr_var_alt and re.fullmatch(
            rf"(?:{ptr_var_alt})(?:\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+|[A-Za-z_][A-Za-z0-9_]*))?",
            r,
        ):
            return True
        return False

    assign_re = re.compile(
        r"^(?P<indent>[ \t]*)(?P<lhs>\*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*(?:\[[^\[\];]+\])?)\s*=\s*(?P<rhs>[^;=][^;]*?)\s*;\s*$",
        re.MULTILINE,
    )

    def _wrap_for_ptr_dst(indent: str, lhs: str, dst_type: str, rhs: str, orig: str) -> str:
        if rhs in ("0", "0x0", "nullptr", "NULL"):
            return orig
        if rhs.startswith(f"win2win::ghidra_intrinsics::ptr_cast<{dst_type}>("):
            return orig
        if rhs.startswith("const_cast<char*>(") and dst_type == "char*":
            return orig
        # Exact same-type pointer variable (optionally with pointer arithmetic +/- offset) needs no cast.
        m_same = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s*[+-]\s*.+)?$", rhs)
        if m_same:
            base_rhs = m_same.group(1)
            if base_rhs in ptr_var_types and ptr_var_types[base_rhs] == dst_type:
                return orig
        # Wrap address-of, scalar variables, mismatched pointer vars/expressions, and differently-typed ptr_cast.
        if (
            rhs.startswith("&")
            or rhs.startswith("win2win::ghidra_intrinsics::ptr_cast<")
            or rhs.startswith("const_cast<char*>(")
            or (m_same is not None and (
                m_same.group(1) in ptr_var_types
                or m_same.group(1) in u32_scalars
                or m_same.group(1) in i32_scalars
                or m_same.group(1) in all_ptr_vars
            ))
            or re.match(r"^(?:func_0x[0-9a-fA-F]{6,8}|FUN_[0-9a-fA-F]{8}|win2win_iat_[A-Za-z0-9_]+)\s*\(", rhs)
        ):
            return f"{indent}{lhs} = win2win::ghidra_intrinsics::ptr_cast<{dst_type}>({rhs});"
        return orig

    def _repl(m: re.Match[str]) -> str:
        lhs = m.group("lhs")
        rhs = m.group("rhs").strip()

        # Case 1a: LHS is a declared pointer variable.
        if lhs in ptr_var_types:
            return _wrap_for_ptr_dst(m.group("indent"), lhs, ptr_var_types[lhs], rhs, m.group(0))

        # Case 1b: LHS is an element of a pointer array (`char *apcStack[...]; apcStack[0] = ...;`).
        if "[" in lhs and not lhs.startswith("*"):
            arr_name = lhs.split("[", 1)[0]
            if arr_name in ptr_array_elem_types:
                return _wrap_for_ptr_dst(m.group("indent"), lhs, ptr_array_elem_types[arr_name], rhs, m.group(0))

        # Case 2: LHS is a 32-bit integer slot receiving a pointer expression.
        if not _is_ptr_rhs(rhs):
            return m.group(0)
        helper: str | None = None
        if lhs.startswith("*"):
            base_var = lhs[1:]
            if base_var in u32_ptrs:
                helper = "to_u32"
            elif base_var in i32_ptrs:
                helper = "to_i32"
        elif "[" in lhs:
            base_var = lhs.split("[", 1)[0]
            if base_var in u32_ptrs:
                helper = "to_u32"
            elif base_var in i32_ptrs:
                helper = "to_i32"
        else:
            if lhs in u32_scalars or re.fullmatch(r"_?DAT_[0-9a-fA-F]{8}|uRam[0-9a-fA-F]{8}", lhs):
                helper = "to_u32"
            elif lhs in i32_scalars or re.fullmatch(r"iRam[0-9a-fA-F]{8}", lhs):
                helper = "to_i32"
        if helper is None:
            return m.group(0)
        return f"{m.group('indent')}{lhs} = win2win::ghidra_intrinsics::{helper}({rhs});"

    return assign_re.sub(_repl, body)


def normalize_pointer_comparisons(body: str) -> str:
    """Normalize comparisons involving `ptr_cast<T>(...)` via `to_uintptr(...)` to avoid C2446.

    Ghidra frequently emits `puVar1 + 1 != ptr_cast<std::int32_t*>(...)` or
    `uStack_36c != ptr_cast<std::int32_t*>(...)` where the two sides have incompatible
    pointer or integer types in C++20. Wrapping both operands in `to_uintptr(...)`
    preserves pointer arithmetic and widens cleanly on x64.
    """
    marker = "win2win::ghidra_intrinsics::ptr_cast<"
    if marker not in body:
        return body

    lhs_expr_re = re.compile(
        r"(?P<lhs>(?:\*\s*)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\[\];()]+\])?(?:\s*[+-]\s*(?:0x[0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|[A-Za-z_][A-Za-z0-9_]*))?)\s*(?P<op>==|!=|<=|>=|<|>)\s*$"
    )
    out: list[str] = []
    idx = 0
    n = len(body)
    while idx < n:
        pos = body.find(marker, idx)
        if pos == -1:
            out.append(body[idx:])
            break
        # Do not rewrite if already wrapped in `to_uintptr(` or dereferenced `*ptr_cast<...>`
        prefix_chunk = body[idx:pos]
        if prefix_chunk.rstrip().endswith(("to_uintptr(", "to_intptr(", "to_u32(", "to_i32(", "*")):
            out.append(body[idx : pos + len(marker)])
            idx = pos + len(marker)
            continue

        # Locate end of `ptr_cast<T>(arg)`
        ang_close = _find_matching_delim(body, pos + len(marker) - 1, "<", ">")
        if ang_close == -1 or (ang_close + 1) >= n or body[ang_close + 1] != "(":
            out.append(body[idx : pos + len(marker)])
            idx = pos + len(marker)
            continue
        paren_close = _find_matching_delim(body, ang_close + 1, "(", ")")
        if paren_close == -1:
            out.append(body[idx : pos + len(marker)])
            idx = pos + len(marker)
            continue
        cast_end = paren_close + 1
        cast_expr = body[pos:cast_end]

        # Check `LHS <op> ptr_cast<T>(arg)`
        m_lhs = lhs_expr_re.search(prefix_chunk)
        if m_lhs is not None:
            lhs_start = m_lhs.start("lhs")
            # Ensure we didn't split in the middle of a `::` or `->` or `.` or `&` or `)` token
            before_lhs = prefix_chunk[:lhs_start].rstrip()
            if not before_lhs or before_lhs[-1] in "(,&|!?:;{}\n":
                lhs_str = m_lhs.group("lhs").strip()
                op_str = m_lhs.group("op")
                out.append(prefix_chunk[:lhs_start])
                out.append(
                    f"win2win::ghidra_intrinsics::to_uintptr({lhs_str}) {op_str} "
                    f"win2win::ghidra_intrinsics::to_uintptr({cast_expr})"
                )
                idx = cast_end
                continue

        out.append(body[idx:cast_end])
        idx = cast_end

    return "".join(out)


def _read_pe_bytes_or_bss(pe: pefile.PE, rva: int, width: int) -> bytes | None:
    """Read `width` bytes from PE at `rva`, zero-filling valid BSS tail if needed."""
    if rva < 0:
        return None
    raw = b""
    try:
        raw = pe.get_data(rva, width)
    except Exception:
        raw = b""
    if len(raw) == width:
        return raw
    for sec in pe.sections:
        sec_start = sec.VirtualAddress
        sec_end = sec_start + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if sec_start <= rva < sec_end:
            avail = min(width, sec_end - rva)
            if len(raw) >= avail:
                return raw[:avail] + b"\x00" * (width - avail)
            return raw + b"\x00" * (width - len(raw))
    return None


def resolve_pe_data_globals(
    body: str,
    pe: pefile.PE,
    image_base: int,
    existing_globals: dict[str, str],
    mutable_globals: dict[str, tuple[str, str]] | None = None,
    ptr_globals: dict[str, str] | None = None,
) -> None:
    """Resolve Ghidra global data references (`_DAT_`, `DAT_`, `UNK_`, `uRam`, `fRam`, `iRam`, `dRam`)
    from PE sections into C++20 declarations initialized with real PE image bytes.

    Written globals are emitted as mutable `static` variables and recorded in `mutable_globals`
    so `win2win_reset_pe_globals()` resets them to their initial PE image bytes before every scenario.
    Dereferenced `DAT_`/`_DAT_` globals (`*sym` or `sym[...]`) are emitted as pointer types and
    recorded in `ptr_globals`.
    """
    for m in _PE_GLOBAL_SYM_RE.finditer(body):
        sym = m.group(1)
        prefix = m.group(2)
        va = int(m.group(3), 16)
        is_written = bool(re.search(rf"\b{re.escape(sym)}\s*(?:[+\-*/%&|^]?=[^=]|\+\+|--)", body))
        is_addr_taken = bool(re.search(rf"&\s*{re.escape(sym)}\b", body))
        is_derefed = bool(
            prefix in ("DAT_", "_DAT_")
            and (
                re.search(rf"(?:^|[(\[,=!?:&|+\-*;{{\s])\*\s*{re.escape(sym)}\b", body, re.MULTILINE)
                or re.search(rf"\b{re.escape(sym)}\s*\[", body)
            )
        )
        rva = va - image_base
        if rva < 0:
            continue

        if sym in existing_globals:
            # If a later function in the same profile writes to a previously const global,
            # upgrade it to mutable and record its initial PE reset expression.
            if (is_written or is_addr_taken) and "static const " in existing_globals[sym]:
                existing_globals[sym] = existing_globals[sym].replace("static const ", "static ", 1)
                if mutable_globals is not None and sym not in mutable_globals:
                    m_init = re.search(rf"\b{re.escape(sym)}\s*=\s*([^;]+);", existing_globals[sym])
                    if m_init:
                        mutable_globals[sym] = ("scalar", m_init.group(1).strip())
            continue

        # `UNK_xxxxxxxx` is always an address-taken PE data/string/table reference;
        # emit a 64-byte backing buffer + byte reference so `&UNK_xxxxxxxx` decays
        # cleanly to `std::uint8_t*` while pointing at real PE image bytes.
        if prefix == "UNK_":
            raw64 = _read_pe_bytes_or_bss(pe, rva, 64)
            if raw64 is None:
                continue
            byte_list = ", ".join(f"0x{b:02x}u" for b in raw64)
            existing_globals[sym] = (
                f"[[maybe_unused]] static std::uint8_t {sym}_buf[64] = {{{byte_list}}};\n"
                f"[[maybe_unused]] static std::uint8_t& {sym} = {sym}_buf[0];"
            )
            if mutable_globals is not None and (is_written or is_addr_taken):
                mutable_globals[sym] = ("buf64", byte_list)
            continue

        # Pure address-taken `DAT_`/`_DAT_` (no bare non-& uses) materializes as a 64-byte PE buffer.
        if is_addr_taken and prefix in ("DAT_", "_DAT_") and not is_written and not is_derefed:
            bare_uses = re.findall(rf"(?<!&)\b{re.escape(sym)}\b", body)
            if not bare_uses:
                raw64 = _read_pe_bytes_or_bss(pe, rva, 64)
                if raw64 is not None:
                    byte_list = ", ".join(f"0x{b:02x}u" for b in raw64)
                    existing_globals[sym] = (
                        f"[[maybe_unused]] static std::uint8_t {sym}_buf[64] = {{{byte_list}}};\n"
                        f"[[maybe_unused]] static std::uint8_t& {sym} = {sym}_buf[0];"
                    )
                    if mutable_globals is not None:
                        mutable_globals[sym] = ("buf64", byte_list)
                continue

        width = 8 if prefix == "dRam" else 4
        raw = _read_pe_bytes_or_bss(pe, rva, width)
        if raw is None or len(raw) != width:
            continue
        is_mutable = is_written or is_addr_taken
        const_kw = "" if is_mutable else "const "

        if prefix == "fRam":
            bits = struct.unpack("<I", raw)[0]
            init_expr = f"win2win::ghidra_intrinsics::u32_to_f32(0x{bits:08x}u)"
            cpp_type = "float"
        elif prefix == "dRam":
            bits = struct.unpack("<Q", raw)[0]
            init_expr = f"win2win::ghidra_intrinsics::u64_to_f64(0x{bits:016x}ULL)"
            cpp_type = "double"
        elif prefix == "iRam":
            bits = struct.unpack("<I", raw)[0]
            init_expr = f"static_cast<std::int32_t>(0x{bits:08x}u)"
            cpp_type = "std::int32_t"
        elif prefix == "uRam":
            bits = struct.unpack("<I", raw)[0]
            init_expr = f"0x{bits:08x}u"
            cpp_type = "std::uint32_t"
        elif is_derefed:
            bits = struct.unpack("<I", raw)[0]
            is_fn_ptr_call = bool(re.search(rf"\(\s*\*\s*{re.escape(sym)}\s*\)\s*\(", body))
            is_char_ptr = bool(
                re.search(rf"\*\s*{re.escape(sym)}\s*(?:==|!=)\s*'[^']*'", body)
                or re.search(rf"\b{re.escape(sym)}\s*=\s*win2win::ghidra_intrinsics::ptr_cast<char\*>", body)
            )
            if is_fn_ptr_call:
                cpp_type = "win2win::ghidra_intrinsics::code_fn_t"
            elif is_char_ptr:
                cpp_type = "char*"
            else:
                cpp_type = "std::uint32_t*"
            const_kw = ""
            is_mutable = is_written
            if is_fn_ptr_call and bits >= 0x10000:
                init_expr = "&win2win::ghidra_intrinsics::code_fn_noop"
            else:
                data_secs = _get_pe_data_sections(pe, image_base)
                lit_sym = _materialize_pe_lit_buffer(
                    bits, pe, image_base, data_secs, existing_globals, mutable_globals
                )
                if lit_sym is not None:
                    init_expr = f"win2win::ghidra_intrinsics::ptr_cast<{cpp_type}>({lit_sym})"
                else:
                    init_expr = f"win2win::ghidra_intrinsics::ptr_cast<{cpp_type}>(0x{bits:08x}u)"
            if ptr_globals is not None and cpp_type.endswith("*"):
                ptr_globals[sym] = cpp_type
        else:
            # `_DAT_xxxxxxxx` or `DAT_xxxxxxxx`: infer float vs uint32_t from surrounding line usage.
            bits = struct.unpack("<I", raw)[0]
            is_float_use = False
            for line in body.splitlines():
                if sym in line:
                    if re.search(r"\b(?:fVar|fStack|float|double|ABS|ROUND|SQRT)\b", line):
                        is_float_use = True
                        break
            if is_float_use:
                init_expr = f"win2win::ghidra_intrinsics::u32_to_f32(0x{bits:08x}u)"
                cpp_type = "float"
            else:
                init_expr = f"0x{bits:08x}u"
                cpp_type = "std::uint32_t"

        existing_globals[sym] = f"[[maybe_unused]] static {const_kw}{cpp_type} {sym} = {init_expr};"
        if is_mutable and mutable_globals is not None:
            mutable_globals[sym] = ("scalar", init_expr)


_PE_LIT_SYM_RE = re.compile(r"^pe_lit_([0-9a-fA-F]{8})$")
_RAW_PTR_CAST_LIT_RE = re.compile(
    r"(?P<prefix>(?:win2win::ghidra_intrinsics::)?ptr_cast<(?P<type>[^<>]+?\*)>\s*\(\s*)"
    r"0x(?P<hex>[0-9a-fA-F]{5,8})[uUlL]*"
    r"(?P<suffix>\s*\))"
)
_RAW_C_CAST_LIT_RE = re.compile(
    r"\(\s*(?P<type>(?:const\s+)?(?:std::[A-Za-z0-9_]+|unsigned\s+[A-Za-z0-9_]+|signed\s+[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\*)+)\s*\)\s*"
    r"0x(?P<hex>[0-9a-fA-F]{5,8})[uUlL]*\b"
)


def _get_pe_data_sections(pe: pefile.PE, image_base: int) -> list[tuple[int, int, int, bool]]:
    """Return `(lo, raw_hi, virt_hi, is_writable)` for PE data sections (`.rdata`/`.data`/`.bss`/etc.)."""
    secs: list[tuple[int, int, int, bool]] = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore")
        chars = sec.Characteristics
        if name in (".rdata", ".data", ".bss") or (
            (chars & 0x40000000) and not (chars & 0x20000000)
        ):
            s_lo = image_base + sec.VirtualAddress
            s_raw_hi = s_lo + min(sec.SizeOfRawData, sec.Misc_VirtualSize or sec.SizeOfRawData)
            s_virt_hi = s_lo + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            is_writable = bool(chars & 0x80000000) or name in (".data", ".bss")
            if s_virt_hi > s_lo:
                secs.append((s_lo, s_raw_hi, s_virt_hi, is_writable))
    return secs


def _materialize_pe_lit_buffer(
    va: int,
    pe: pefile.PE,
    image_base: int,
    data_secs: list[tuple[int, int, int, bool]],
    existing_globals: dict[str, str],
    mutable_globals: dict[str, tuple[str, str]] | None = None,
    buf_size: int = 256,
) -> str | None:
    """If `va` lies inside a PE data section, materialize `pe_lit_<va:08x>` and return its symbol name."""
    is_writable: bool | None = None
    for s_lo, _s_raw_hi, s_virt_hi, writable in data_secs:
        if s_lo <= va < s_virt_hi:
            is_writable = writable
            break
    if is_writable is None:
        return None
    rva = va - image_base
    if rva < 0:
        return None
    sym = f"pe_lit_{va:08x}"
    if sym not in existing_globals:
        raw = _read_pe_bytes_or_bss(pe, rva, buf_size)
        if raw is None or len(raw) != buf_size:
            return None
        all_zero = not any(raw)
        if not is_writable:
            if all_zero:
                existing_globals[sym] = (
                    f"[[maybe_unused]] alignas(16) static const std::uint8_t {sym}[{buf_size}] = {{}};"
                )
            else:
                byte_list = ", ".join(f"0x{b:02x}u" for b in raw)
                existing_globals[sym] = (
                    f"[[maybe_unused]] alignas(16) static const std::uint8_t {sym}[{buf_size}] = {{{byte_list}}};"
                )
        else:
            if all_zero:
                existing_globals[sym] = (
                    f"[[maybe_unused]] alignas(16) static std::uint8_t {sym}[{buf_size}] = {{}};"
                )
                if mutable_globals is not None:
                    mutable_globals[sym] = (f"lit_zero_{buf_size}", "")
            else:
                byte_list = ", ".join(f"0x{b:02x}u" for b in raw)
                existing_globals[sym] = (
                    f"[[maybe_unused]] alignas(16) static std::uint8_t {sym}[{buf_size}] = {{{byte_list}}};"
                )
                if mutable_globals is not None:
                    mutable_globals[sym] = (f"lit_buf_{buf_size}", byte_list)
    return sym


def materialize_raw_pe_va_literals(
    body: str,
    pe: pefile.PE,
    image_base: int,
    existing_globals: dict[str, str],
    mutable_globals: dict[str, tuple[str, str]] | None = None,
    materialized_vas: set[int] | None = None,
    buf_size: int = 256,
) -> str:
    """Materialize raw guest PE data-section address literals in pointer casts.

    Rewrites `ptr_cast<T*>(0x01xxxxxx)` and `(T*)0x01xxxxxx` whose address lies
    in a PE `.rdata`/`.data`/`.bss` (or other non-executable data) section into
    `ptr_cast<T*>(pe_lit_01xxxxxx)` backed by a real C++ static buffer initialized
    with the exact PE section bytes (read-only `static const` for `.rdata`, or
    mutable + per-call reset via `win2win_reset_pe_globals()` for `.data`/`.bss`).
    """
    data_secs = _get_pe_data_sections(pe, image_base)
    if not data_secs:
        return body

    def _repl_ptr_cast(m: re.Match[str]) -> str:
        va = int(m.group("hex"), 16)
        sym = _materialize_pe_lit_buffer(
            va, pe, image_base, data_secs, existing_globals, mutable_globals, buf_size=buf_size
        )
        if sym is None:
            return m.group(0)
        if materialized_vas is not None:
            materialized_vas.add(va)
        return f"{m.group('prefix')}{sym}{m.group('suffix')}"

    body = _RAW_PTR_CAST_LIT_RE.sub(_repl_ptr_cast, body)

    def _repl_c_cast(m: re.Match[str]) -> str:
        va = int(m.group("hex"), 16)
        sym = _materialize_pe_lit_buffer(
            va, pe, image_base, data_secs, existing_globals, mutable_globals, buf_size=buf_size
        )
        if sym is None:
            return m.group(0)
        if materialized_vas is not None:
            materialized_vas.add(va)
        norm_type = normalize_ghidra_type(m.group("type"))
        return f"win2win::ghidra_intrinsics::ptr_cast<{norm_type}>({sym})"

    body = _RAW_C_CAST_LIT_RE.sub(_repl_c_cast, body)
    return body


def _collect_pe_data_regions(
    pe: pefile.PE,
    image_base: int,
    raw_code: bytes,
    va: int,
    extra_vas: set[int],
    out_pages: set[tuple[int, int]],
    out_bss_pages: set[tuple[int, int]] | None = None,
) -> None:
    """Collect 4KB-aligned PE `.rdata`/`.data` slices (and optional `.bss` tail pages) referenced by `raw_code` or `extra_vas`."""
    data_secs: list[tuple[int, int, int]] = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore")
        if name in (".rdata", ".data", ".bss") or (
            (sec.Characteristics & 0x40000000) and not (sec.Characteristics & 0x20000000)
        ):
            s_lo = image_base + sec.VirtualAddress
            s_raw_hi = s_lo + min(sec.SizeOfRawData, sec.Misc_VirtualSize or sec.SizeOfRawData)
            s_virt_hi = s_lo + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if s_virt_hi > s_lo:
                data_secs.append((s_lo, s_raw_hi, s_virt_hi))
    if not data_secs:
        return

    cand_vas: set[int] = set(extra_vas)
    if Cs is not None and raw_code:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        for insn in md.disasm(raw_code, va):
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.disp != 0:
                    disp = op.mem.disp & 0xFFFFFFFF
                    cand_vas.add(disp)
                elif op.type == X86_OP_IMM:
                    imm = op.imm & 0xFFFFFFFF
                    cand_vas.add(imm)

    def _map_va(cva: int) -> None:
        for s_lo, s_raw_hi, s_virt_hi in data_secs:
            if s_lo <= cva < s_raw_hi:
                p_lo = max(s_lo, cva & ~0xFFF)
                p_hi = min(s_raw_hi, p_lo + 0x1000)
                if p_hi > p_lo:
                    out_pages.add((p_lo, p_hi))
                break
            if out_bss_pages is not None and s_raw_hi <= cva < s_virt_hi:
                p_lo = cva & ~0xFFF
                p_hi = p_lo + 0x1000
                # Avoid overlapping raw-backed bytes on a straddling page
                if p_lo < s_raw_hi:
                    if s_raw_hi > max(s_lo, p_lo):
                        out_pages.add((max(s_lo, p_lo), s_raw_hi))
                    p_lo = (s_raw_hi + 0xFFF) & ~0xFFF
                    p_hi = max(p_lo + 0x1000, ((cva & ~0xFFF) + 0x1000))
                if p_hi > p_lo:
                    out_bss_pages.add((p_lo, p_hi))
                break

    # 1-hop pointer-target auto-mapping: if a referenced .rdata/.data global holds a valid PE data VA, map it too.
    ptr_target_vas: set[int] = set()
    for cva in cand_vas:
        _map_va(cva)
        for s_lo, s_raw_hi, _s_virt_hi in data_secs:
            if s_lo <= cva <= (s_raw_hi - 4):
                try:
                    raw4 = pe.get_data(cva - image_base, 4)
                    if len(raw4) == 4:
                        target_va = struct.unpack("<I", raw4)[0]
                        if any(lo <= target_va < vhi for lo, _rhi, vhi in data_secs):
                            ptr_target_vas.add(target_va)
                except Exception:
                    pass
                break
    for tva in ptr_target_vas:
        _map_va(tva)


def _is_chkstk_callee(pe: pefile.PE, image_base: int, callee_va: int) -> bool:
    """Return True if `callee_va` matches MSVC `__chkstk` / `_alloca_probe` prologue."""
    if Cs is None:
        return False
    rva = callee_va - image_base
    if rva < 0:
        return False
    try:
        code = pe.get_data(rva, 32)
    except Exception:
        return False
    if not code:
        return False
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    insns = list(md.disasm(code, callee_va))[:8]
    # Classic MSVC 2010+ x86 __chkstk: `push ecx; lea ecx, [esp + 4]; cmp eax, 0x1000`
    # or `push ecx; cmp eax, 0x1000`
    has_push_ecx = any(i.mnemonic == "push" and i.op_str == "ecx" for i in insns[:2])
    has_cmp_4k = any(
        i.mnemonic == "cmp"
        and len(i.operands) == 2
        and i.operands[0].type == X86_OP_REG
        and i.reg_name(i.operands[0].reg) == "eax"
        and i.operands[1].type == X86_OP_IMM
        and int(i.operands[1].imm) == 0x1000
        for i in insns[:5]
    )
    if has_push_ecx and has_cmp_4k:
        return True
    # MSVC 2005/2008 x86 __chkstk: `push ecx; lea ecx, [esp + 4]; sub ecx, eax; sbb eax, eax; ...`
    has_lea_ecx_esp = any(
        i.mnemonic == "lea"
        and len(i.operands) == 2
        and i.operands[0].type == X86_OP_REG
        and i.reg_name(i.operands[0].reg) == "ecx"
        and i.operands[1].type == X86_OP_MEM
        and i.operands[1].mem.base != 0
        and i.reg_name(i.operands[1].mem.base) == "esp"
        for i in insns[:3]
    )
    has_sub_ecx_eax = any(
        i.mnemonic == "sub"
        and len(i.operands) == 2
        and i.operands[0].type == X86_OP_REG
        and i.reg_name(i.operands[0].reg) == "ecx"
        and i.operands[1].type == X86_OP_REG
        and i.reg_name(i.operands[1].reg) == "eax"
        for i in insns[:4]
    )
    return has_push_ecx and has_lea_ecx_esp and has_sub_ecx_eax


def _repair_truncated_function_size(
    pe: pefile.PE,
    image_base: int,
    text_va_end: int,
    va: int,
    size: int,
    max_extend: int = 512,
) -> int:
    """Repair a Ghidra `getNumAddresses()` span truncated before its real epilogue `ret`.

    Ghidra's `func.getBody().getNumAddresses()` excludes internal alignment/jump-table gaps,
    so `va + size` can fall short of the final `ret`/`ret imm16` instruction. When `va + size`
    does not already end at `int3` padding or a clean terminator without forward branches past
    `va + size`, extend up to the last valid instruction before `int3`/zero padding.
    """
    if Cs is None or size <= 0:
        return size
    rva = va - image_base
    if rva < 0:
        return size
    end_va = va + size
    if end_va >= text_va_end:
        return size
    try:
        b_after = pe.get_data(end_va - image_base, 1)
    except Exception:
        return size
    if not b_after or b_after[0] == 0xCC:
        return size

    ext_cap = min(max_extend, text_va_end - end_va)
    if ext_cap <= 0:
        return size
    try:
        full_code = pe.get_data(rva, size + ext_cap)
    except Exception:
        return size
    if len(full_code) <= size:
        return size

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    insns = list(md.disasm(full_code, va))
    if not insns:
        return size

    last_in_orig = None
    has_fwd_branch_past_end = False
    for insn in insns:
        if insn.address < end_va:
            last_in_orig = insn
            if insn.mnemonic.startswith("j") and insn.operands and insn.operands[0].type == X86_OP_IMM:
                tgt = insn.operands[0].imm & 0xFFFFFFFF
                if end_va <= tgt < end_va + ext_cap:
                    has_fwd_branch_past_end = True
        else:
            break

    if (
        last_in_orig is not None
        and (last_in_orig.address + last_in_orig.size) == end_va
        and last_in_orig.mnemonic in ("ret", "retn", "jmp", "int3", "ud2")
        and not has_fwd_branch_past_end
    ):
        return size

    # Walk forward past `end_va` until `int3` padding, zero-padding (`00 00`), or a `ret` followed by `nop`.
    new_end = end_va
    saw_terminator = False
    for insn in insns:
        if insn.address + insn.size <= end_va:
            continue
        if insn.mnemonic == "int3":
            break
        if insn.mnemonic == "add" and bytes(insn.bytes) == b"\x00\x00":
            break
        if saw_terminator and insn.mnemonic == "nop":
            break
        new_end = insn.address + insn.size
        if insn.mnemonic in ("ret", "retn", "jmp", "ud2"):
            saw_terminator = True

    if new_end > end_va and (saw_terminator or has_fwd_branch_past_end):
        return new_end - va
    return size


def _detect_live_in_ecx(raw_code: bytes, va: int) -> bool:
    """Return True if x86 entry basic block reads ECX/CX/CL/CH before unconditionally writing it."""
    if Cs is None or not raw_code:
        return False
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    ecx_names = {"ecx", "cx", "cl", "ch"}
    insns = list(md.disasm(raw_code[:128], va))[:28]
    for idx, insn in enumerate(insns):
        mnem = insn.mnemonic
        if mnem in ("ret", "retn", "jmp", "int3"):
            break
        if mnem == "call":
            # Allow skipping prologue `mov eax, imm>=0x1000; call __chkstk` which preserves ECX
            if idx > 0 and insns[idx - 1].mnemonic == "mov" and len(insns[idx - 1].operands) == 2:
                prev = insns[idx - 1]
                if (
                    prev.operands[0].type == X86_OP_REG
                    and prev.reg_name(prev.operands[0].reg) == "eax"
                    and prev.operands[1].type == X86_OP_IMM
                    and int(prev.operands[1].imm) >= 0x1000
                ):
                    continue
            break
        if mnem.startswith("j") or mnem.startswith("loop"):
            break
        # Check if ECX is read as a memory base/index or source operand
        regs_read, regs_write = insn.regs_access()
        read_names = {insn.reg_name(r) for r in regs_read}
        write_names = {insn.reg_name(r) for r in regs_write}
        # `xor ecx, ecx` or `sub ecx, ecx` zeros ECX without depending on its live-in value
        if mnem in ("xor", "sub") and len(insn.operands) == 2:
            if (
                insn.operands[0].type == X86_OP_REG
                and insn.operands[1].type == X86_OP_REG
                and insn.operands[0].reg == insn.operands[1].reg
                and insn.reg_name(insn.operands[0].reg) in ecx_names
            ):
                return False
        if read_names & ecx_names:
            return True
        if write_names & ecx_names:
            return False
    return False


def _needs_extended_stack(raw_code: bytes, va: int) -> bool:
    """Return True if function allocates >=2.5 KiB on the stack, calls __chkstk, or indexes high stack offsets."""
    if Cs is None or not raw_code:
        return False
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    insns = list(md.disasm(raw_code[:128], va))
    for idx, insn in enumerate(insns):
        if insn.mnemonic == "sub" and len(insn.operands) == 2:
            if (
                insn.operands[0].type == X86_OP_REG
                and insn.reg_name(insn.operands[0].reg) == "esp"
                and insn.operands[1].type == X86_OP_IMM
                and int(insn.operands[1].imm) >= 0xA00
            ):
                return True
        if insn.mnemonic == "mov" and len(insn.operands) == 2 and (idx + 1) < len(insns):
            if (
                insn.operands[0].type == X86_OP_REG
                and insn.reg_name(insn.operands[0].reg) == "eax"
                and insn.operands[1].type == X86_OP_IMM
                and int(insn.operands[1].imm) >= 0x1000
                and insns[idx + 1].mnemonic == "call"
            ):
                return True
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base != 0 and insn.reg_name(op.mem.base) == "esp":
                if op.mem.disp >= 0x100:
                    return True
    return False


def _eax_dereferenced_soon_insns(insns: list[Any], call_idx: int) -> bool:
    """Return True if `eax` (or a register copied directly from `eax`) is dereferenced soon after `call`."""
    tracked = {"eax"}
    for j in range(call_idx + 1, min(len(insns), call_idx + 10)):
        ni = insns[j]
        nm = ni.mnemonic
        nops = ni.operands
        if nm in ("call", "ret", "retn"):
            break
        if nm != "lea":
            for op in nops:
                if op.type == X86_OP_MEM and op.mem.base != 0:
                    if ni.reg_name(op.mem.base) in tracked:
                        return True
        if nm == "mov" and len(nops) == 2 and nops[0].type == X86_OP_REG:
            dn = ni.reg_name(nops[0].reg)
            if nops[1].type == X86_OP_REG and ni.reg_name(nops[1].reg) in tracked:
                tracked.add(dn)
            else:
                tracked.discard(dn)
        elif nm in ("xor", "sub", "pop", "movzx", "movsx") and nops and nops[0].type == X86_OP_REG:
            tracked.discard(ni.reg_name(nops[0].reg))
        if not tracked:
            break
    return False


def _x86_discover_ptr_fields(
    raw_code: bytes,
    va: int,
    *,
    has_ecx_ptr: bool,
    ptr_stack_arg_indices: set[int],
    max_hop1_offset: int = 0x1000,
    max_hop2_offset: int = 0x200,
    max_hop1_slots: int = 20,
    max_hop2_slots: int = 8,
    ptr_ret_callee_vas: set[int] | None = None,
    iat_map: dict[int, str] | None = None,
    out_ext: dict[str, Any] | None = None,
) -> tuple[list[int], list[int], set[int], list[tuple[int, int, int]]]:
    """Static x86 register-provenance dataflow over `raw_code` to discover:
      - 1st-hop pointer field offsets in `scratch_buf` (`[base + off1]` loaded then dereferenced)
      - 2nd-hop pointer field offsets in sub-structs (`[[base + off1] + off2]` loaded then dereferenced)
      - 0-based stack argument indices dereferenced as pointers even if Ghidra typed them as int/uint
      - Virtual method calls `call dword ptr [vptr + voff]` as `(ptr_off, vtable_off, stdcall_bytes)`.
      - When `out_ext` dict is supplied, also populates:
        * `hop3_offsets`: 3rd-hop pointer offsets inside the hop2 buffer
        * `hop2_vtable_calls`: 2nd-hop virtual calls `[(vtable_off, stdcall_bytes), ...]`
        * `stub_ret_hop1`: 1st-hop pointer offsets inside `stub_ret_buf` (`0x2fffe000`)
        * `stub_ret_hop2`: 2nd-hop pointer offsets inside `stub_ret_buf` sub-half (`0x2fffe800`)
        * `stub_ret_vtable_calls`: `[(vtable_off, stdcall_bytes), ...]` on `stub_ret_buf`
        * `discovered_ptr_ret_vas`: direct callee VAs whose `eax` return value is dereferenced
        * `vtable_ptr_ret_keys`: `(ptr_off, voff)` or `("HOP2", voff)` whose return `eax` is dereferenced.
    """
    if Cs is None or not raw_code:
        if out_ext is not None:
            out_ext.update({
                "hop3_offsets": [],
                "hop2_vtable_calls": [],
                "stub_ret_hop1": [],
                "stub_ret_hop2": [],
                "stub_ret_vtable_calls": [],
                "discovered_ptr_ret_vas": set(),
                "vtable_ptr_ret_keys": set(),
            })
        return [], [], set(), []

    gpr32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"}
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    insns = list(md.disasm(raw_code, va))

    reg_state: dict[str, tuple[Any, ...]] = {}
    if has_ecx_ptr:
        reg_state["ecx"] = ("BASE", 0)
    stack_slots: dict[int, tuple[Any, ...]] = {}
    esp_delta = 0
    ebp_delta: int | None = None
    target_states: dict[int, tuple[int, dict[str, tuple[Any, ...]], dict[int, tuple[Any, ...]]]] = {}
    after_uncond = False

    hop1_offsets: set[int] = set()
    hop2_offsets: set[int] = set()
    hop3_offsets: set[int] = set()
    discovered_ptr_args: set[int] = set()
    vtable_calls: dict[tuple[int, int], int] = {}
    hop2_vtable_calls: dict[int, int] = {}
    stub_ret_hop1: set[int] = set()
    stub_ret_hop2: set[int] = set()
    stub_ret_hop3: set[int] = set()
    stub_ret_vtable_calls: dict[int, int] = {}
    stub_ret_h2_vtable_calls: dict[int, int] = {}
    discovered_ptr_ret_vas: set[int] = set()
    vtable_ptr_ret_keys: set[tuple[Any, ...]] = set()
    known_ptr_ret_vas = ptr_ret_callee_vas or set()
    iat_table = iat_map or {}
    iat_reg_map: dict[str, int] = {}

    def _add_h1(off: int) -> None:
        if 0 <= off < max_hop1_offset and (off % 4) == 0:
            hop1_offsets.add(off)

    def _add_h2(off: int) -> None:
        if 0 <= off < max_hop2_offset and (off % 4) == 0:
            hop2_offsets.add(off)

    def _add_h3(off: int) -> None:
        if 0 <= off < 0x800 and (off % 4) == 0:
            hop3_offsets.add(off)

    def _add_s1(off: int) -> None:
        if 0 <= off < 0x800 and (off % 4) == 0:
            stub_ret_hop1.add(off)

    def _add_s2(off: int) -> None:
        if 0 <= off < 0x400 and (off % 4) == 0:
            stub_ret_hop2.add(off)

    def _add_s3(off: int) -> None:
        if 0 <= off < 0x200 and (off % 4) == 0:
            stub_ret_hop3.add(off)

    prologue_saves: set[int] = set()
    written_regs: set[str] = set()
    callee_saved = {"ebx", "ebp", "esi", "edi"}
    for p_idx, p_insn in enumerate(insns[:16]):
        pm = p_insn.mnemonic
        if pm in ("call", "ret", "retn", "jmp") or pm.startswith("j"):
            break
        if (
            pm == "push"
            and p_insn.operands
            and p_insn.operands[0].type == X86_OP_REG
        ):
            rn = p_insn.reg_name(p_insn.operands[0].reg)
            if rn in callee_saved and rn not in written_regs:
                prologue_saves.add(p_idx)
                continue
        if p_insn.operands and p_insn.operands[0].type == X86_OP_REG:
            written_regs.add(p_insn.reg_name(p_insn.operands[0].reg))

    def _estimate_call_stdcall(call_idx: int) -> int:
        if (call_idx + 1) < len(insns):
            nxt = insns[call_idx + 1]
            if (
                nxt.mnemonic == "add"
                and len(nxt.operands) == 2
                and nxt.operands[0].type == X86_OP_REG
                and nxt.reg_name(nxt.operands[0].reg) == "esp"
            ):
                return 0
        pushes = 0
        for j in range(call_idx - 1, max(-1, call_idx - 12), -1):
            if j in prologue_saves:
                continue
            pm = insns[j].mnemonic
            if pm == "push":
                pushes += 1
            elif pm in ("call", "ret", "retn", "jmp") or pm.startswith("j"):
                break
        return pushes * 4

    def _eax_dereferenced_soon(call_idx: int) -> bool:
        return _eax_dereferenced_soon_insns(insns, call_idx)

    for idx, insn in enumerate(insns[:2500]):
        if insn.address in target_states:
            t_esp, t_reg, t_stk = target_states[insn.address]
            if after_uncond:
                esp_delta = t_esp
                reg_state = dict(t_reg)
                stack_slots = dict(t_stk)
            else:
                # Merge missing register provenances from branch predecessor
                for k, v in t_reg.items():
                    if k not in reg_state:
                        reg_state[k] = v
            after_uncond = False

        mnem = insn.mnemonic
        ops = insn.operands

        # Record forward branch target state for CFG continuity past early-exit `ret`s
        if (mnem.startswith("j") or mnem == "jmp") and ops and ops[0].type == X86_OP_IMM:
            tgt = ops[0].imm & 0xFFFFFFFF
            if tgt > insn.address and tgt not in target_states:
                target_states[tgt] = (esp_delta, dict(reg_state), dict(stack_slots))
            if mnem == "jmp":
                after_uncond = True
            continue

        # Track stack pointer delta in linear prologue/body
        if mnem == "push":
            esp_delta -= 4
            continue
        if mnem == "pop":
            esp_delta += 4
            if ops and ops[0].type == X86_OP_REG:
                reg_state.pop(insn.reg_name(ops[0].reg), None)
            continue
        if mnem == "sub" and len(ops) == 2 and ops[0].type == X86_OP_REG and insn.reg_name(ops[0].reg) == "esp":
            if ops[1].type == X86_OP_IMM:
                esp_delta -= int(ops[1].imm)
            continue
        if mnem == "add" and len(ops) == 2 and ops[0].type == X86_OP_REG and insn.reg_name(ops[0].reg) == "esp":
            if ops[1].type == X86_OP_IMM:
                esp_delta += int(ops[1].imm)
            continue
        if mnem == "call":
            is_ptr_ret_call = False
            vt_key_hit: tuple[Any, ...] | None = None
            call_stdcall = _estimate_call_stdcall(idx)

            # Detect virtual method call `call dword ptr [vptr + voff]` or `call reg` loaded from vtable
            if ops and ops[0].type == X86_OP_MEM and ops[0].mem.base != 0:
                bname = insn.reg_name(ops[0].mem.base)
                st = reg_state.get(bname)
                voff = int(ops[0].mem.disp)
                if st is not None and st[0] == "HOP1" and 0 <= voff < max_hop2_offset and (voff % 4) == 0:
                    _add_h1(st[1])
                    key = (st[1], voff)
                    if key not in vtable_calls:
                        vtable_calls[key] = call_stdcall
                    vt_key_hit = key
                elif st is not None and st[0] == "HOP2" and 0 <= voff < 0x800 and (voff % 4) == 0:
                    _add_h1(st[1])
                    _add_h2(st[2])
                    if voff not in hop2_vtable_calls:
                        hop2_vtable_calls[voff] = call_stdcall
                    vt_key_hit = ("HOP2", voff)
                elif st is not None and st[0] == "STUB_H1" and 0 <= voff < 0x400 and (voff % 4) == 0:
                    _add_s1(st[1])
                    if voff not in stub_ret_vtable_calls:
                        stub_ret_vtable_calls[voff] = call_stdcall
                    vt_key_hit = ("STUB", voff)
                elif st is not None and st[0] == "STUB_H2" and 0 <= voff < 0x400 and (voff % 4) == 0:
                    _add_s1(st[1])
                    _add_s2(st[2])
                    if voff not in stub_ret_h2_vtable_calls:
                        stub_ret_h2_vtable_calls[voff] = call_stdcall
                    vt_key_hit = ("STUB_H2", voff)
            elif ops and ops[0].type == X86_OP_REG:
                rname = insn.reg_name(ops[0].reg)
                st = reg_state.get(rname)
                if st is not None and st[0] == "HOP2" and 0 <= st[2] < max_hop2_offset and (st[2] % 4) == 0:
                    _add_h1(st[1])
                    key = (st[1], st[2])
                    if key not in vtable_calls:
                        vtable_calls[key] = call_stdcall
                    vt_key_hit = key
                elif st is not None and st[0] == "HOP3" and 0 <= st[3] < 0x800 and (st[3] % 4) == 0:
                    _add_h1(st[1])
                    _add_h2(st[2])
                    if st[3] not in hop2_vtable_calls:
                        hop2_vtable_calls[st[3]] = call_stdcall
                    vt_key_hit = ("HOP2", st[3])
                elif st is not None and st[0] == "STUB_H2" and 0 <= st[2] < 0x400 and (st[2] % 4) == 0:
                    _add_s1(st[1])
                    if st[2] not in stub_ret_vtable_calls:
                        stub_ret_vtable_calls[st[2]] = call_stdcall
                    vt_key_hit = ("STUB", st[2])
                elif st is not None and st[0] == "STUB_H3" and 0 <= st[3] < 0x400 and (st[3] % 4) == 0:
                    _add_s1(st[1])
                    _add_s2(st[2])
                    if st[3] not in stub_ret_h2_vtable_calls:
                        stub_ret_h2_vtable_calls[st[3]] = call_stdcall
                    vt_key_hit = ("STUB_H2", st[3])

            # Check for `mov eax, imm>=0x1000; call __chkstk` which adjusts esp and preserves regs
            if idx > 0 and insns[idx - 1].mnemonic == "mov" and len(insns[idx - 1].operands) == 2:
                prev = insns[idx - 1]
                if (
                    prev.operands[0].type == X86_OP_REG
                    and prev.reg_name(prev.operands[0].reg) == "eax"
                    and prev.operands[1].type == X86_OP_IMM
                    and int(prev.operands[1].imm) >= 0x1000
                ):
                    esp_delta -= int(prev.operands[1].imm)
                    reg_state.pop("eax", None)
                    continue

            # Detect pointer-returning direct, IAT, or vtable calls
            if ops and ops[0].type == X86_OP_IMM:
                tgt = ops[0].imm & 0xFFFFFFFF
                if tgt in known_ptr_ret_vas or _eax_dereferenced_soon(idx):
                    is_ptr_ret_call = True
                    discovered_ptr_ret_vas.add(tgt)
            elif (
                ops
                and ops[0].type == X86_OP_MEM
                and ops[0].mem.base == 0
                and ops[0].mem.index == 0
                and (ops[0].mem.disp & 0xFFFFFFFF) in iat_table
            ):
                if _eax_dereferenced_soon(idx):
                    is_ptr_ret_call = True
            elif ops and ops[0].type == X86_OP_REG and insn.reg_name(ops[0].reg) in iat_reg_map:
                if _eax_dereferenced_soon(idx):
                    is_ptr_ret_call = True
            elif vt_key_hit is not None and _eax_dereferenced_soon(idx):
                is_ptr_ret_call = True
                vtable_ptr_ret_keys.add(vt_key_hit)

            # Account for stdcall stack cleanup so post-call stack argument offsets remain accurate
            if call_stdcall > 0:
                esp_delta += call_stdcall

            for vr in ("eax", "ecx", "edx"):
                reg_state.pop(vr, None)
                iat_reg_map.pop(vr, None)
            if is_ptr_ret_call:
                reg_state["eax"] = ("STUB_RET", 0)
            continue
        if mnem in ("ret", "retn"):
            # Do NOT break on early-exit `ret` — continue scanning subsequent basic blocks!
            after_uncond = True
            continue

        # Track frame pointer setup `mov ebp, esp`
        if (
            mnem == "mov"
            and len(ops) == 2
            and ops[0].type == X86_OP_REG
            and ops[1].type == X86_OP_REG
            and insn.reg_name(ops[0].reg) == "ebp"
            and insn.reg_name(ops[1].reg) == "esp"
        ):
            ebp_delta = esp_delta
            reg_state.pop("ebp", None)
            continue

        # Check all memory operands for dereferences of tracked pointers
        is_lea = (mnem == "lea")
        if not is_lea:
            for op in ops:
                if op.type == X86_OP_MEM and op.mem.base != 0:
                    bname = insn.reg_name(op.mem.base)
                    st = reg_state.get(bname)
                    if st is None:
                        continue
                    if st[0] == "HOP1":
                        _add_h1(st[1])
                    elif st[0] == "HOP2":
                        _add_h1(st[1])
                        _add_h2(st[2])
                    elif st[0] == "HOP3":
                        _add_h1(st[1])
                        _add_h2(st[2])
                        _add_h3(st[3])
                    elif st[0] == "STUB_H1":
                        _add_s1(st[1])
                    elif st[0] == "STUB_H2":
                        _add_s1(st[1])
                        _add_s2(st[2])
                    elif st[0] == "STUB_H3":
                        _add_s1(st[1])
                        _add_s2(st[2])
                        _add_s3(st[3])
                    elif st[0] == "ARG":
                        discovered_ptr_args.add(st[1])
                        reg_state[bname] = ("BASE", 0)

        # Propagate register state on `mov` and `lea`
        if mnem == "mov" and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.type == X86_OP_REG:
                dname = insn.reg_name(dst.reg)
                if dname not in gpr32:
                    continue
                if src.type == X86_OP_REG:
                    sname = insn.reg_name(src.reg)
                    if sname in reg_state:
                        reg_state[dname] = reg_state[sname]
                    else:
                        reg_state.pop(dname, None)
                    if sname in iat_reg_map:
                        iat_reg_map[dname] = iat_reg_map[sname]
                    else:
                        iat_reg_map.pop(dname, None)
                elif (
                    src.type == X86_OP_MEM
                    and src.mem.base == 0
                    and src.mem.index == 0
                    and (src.mem.disp & 0xFFFFFFFF) in iat_table
                ):
                    iat_reg_map[dname] = src.mem.disp & 0xFFFFFFFF
                    reg_state.pop(dname, None)
                elif src.type == X86_OP_MEM and src.mem.base != 0 and src.mem.index == 0:
                    iat_reg_map.pop(dname, None)
                    bname = insn.reg_name(src.mem.base)
                    disp = int(src.mem.disp)
                    if bname == "esp":
                        slot = esp_delta + disp
                        if slot >= 4 and (slot % 4) == 0:
                            arg_idx = (slot // 4) - 1
                            if arg_idx in ptr_stack_arg_indices or arg_idx in discovered_ptr_args:
                                reg_state[dname] = ("BASE", 0)
                            else:
                                reg_state[dname] = ("ARG", arg_idx)
                        elif slot in stack_slots:
                            reg_state[dname] = stack_slots[slot]
                        else:
                            reg_state.pop(dname, None)
                    elif bname == "ebp" and ebp_delta is not None and "ebp" not in reg_state:
                        slot = ebp_delta + disp
                        if slot >= 4 and (slot % 4) == 0:
                            arg_idx = (slot // 4) - 1
                            if arg_idx in ptr_stack_arg_indices or arg_idx in discovered_ptr_args:
                                reg_state[dname] = ("BASE", 0)
                            else:
                                reg_state[dname] = ("ARG", arg_idx)
                        elif slot in stack_slots:
                            reg_state[dname] = stack_slots[slot]
                        else:
                            reg_state.pop(dname, None)
                    else:
                        st = reg_state.get(bname)
                        if st is None:
                            reg_state.pop(dname, None)
                        elif st[0] == "BASE":
                            reg_state[dname] = ("HOP1", st[1] + disp)
                        elif st[0] == "HOP1":
                            _add_h1(st[1])
                            reg_state[dname] = ("HOP2", st[1], disp)
                        elif st[0] == "HOP2":
                            _add_h1(st[1])
                            _add_h2(st[2])
                            reg_state[dname] = ("HOP3", st[1], st[2], disp)
                        elif st[0] == "HOP3":
                            _add_h1(st[1])
                            _add_h2(st[2])
                            _add_h3(st[3])
                            reg_state.pop(dname, None)
                        elif st[0] == "STUB_RET":
                            reg_state[dname] = ("STUB_H1", st[1] + disp)
                        elif st[0] == "STUB_H1":
                            _add_s1(st[1])
                            reg_state[dname] = ("STUB_H2", st[1], disp)
                        elif st[0] == "STUB_H2":
                            _add_s1(st[1])
                            _add_s2(st[2])
                            reg_state[dname] = ("STUB_H3", st[1], st[2], disp)
                        else:
                            reg_state.pop(dname, None)
                else:
                    reg_state.pop(dname, None)
            elif dst.type == X86_OP_MEM and dst.mem.base != 0 and dst.mem.index == 0 and src.type == X86_OP_REG:
                bname = insn.reg_name(dst.mem.base)
                sname = insn.reg_name(src.reg)
                if bname == "esp":
                    slot = esp_delta + int(dst.mem.disp)
                    if sname in reg_state:
                        stack_slots[slot] = reg_state[sname]
                    else:
                        stack_slots.pop(slot, None)
                elif bname == "ebp" and ebp_delta is not None and "ebp" not in reg_state:
                    slot = ebp_delta + int(dst.mem.disp)
                    if sname in reg_state:
                        stack_slots[slot] = reg_state[sname]
                    else:
                        stack_slots.pop(slot, None)
        elif is_lea and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
            dname = insn.reg_name(ops[0].reg)
            if dname in gpr32:
                bname = insn.reg_name(ops[1].mem.base) if ops[1].mem.base != 0 else ""
                st = reg_state.get(bname)
                if st is not None and st[0] in ("BASE", "STUB_RET") and ops[1].mem.index == 0:
                    reg_state[dname] = (st[0], st[1] + int(ops[1].mem.disp))
                else:
                    reg_state.pop(dname, None)
        elif mnem in ("xor", "sub", "movzx", "movsx") and ops and ops[0].type == X86_OP_REG:
            reg_state.pop(insn.reg_name(ops[0].reg), None)

    vtable_list = [(p_off, v_off, sb) for (p_off, v_off), sb in sorted(vtable_calls.items())]
    if out_ext is not None:
        out_ext.update({
            "hop3_offsets": sorted(hop3_offsets)[:8],
            "hop2_vtable_calls": sorted(hop2_vtable_calls.items()),
            "stub_ret_hop1": sorted(stub_ret_hop1)[:16],
            "stub_ret_hop2": sorted(stub_ret_hop2)[:8],
            "stub_ret_hop3": sorted(stub_ret_hop3)[:8],
            "stub_ret_vtable_calls": sorted(stub_ret_vtable_calls.items()),
            "stub_ret_h2_vtable_calls": sorted(stub_ret_h2_vtable_calls.items()),
            "discovered_ptr_ret_vas": discovered_ptr_ret_vas,
            "vtable_ptr_ret_keys": vtable_ptr_ret_keys,
        })
    return (
        sorted(hop1_offsets)[:max_hop1_slots],
        sorted(hop2_offsets)[:max_hop2_slots],
        discovered_ptr_args,
        vtable_list,
    )


def _extract_ptr_field_offsets(
    body: str,
    ptr_param_names: set[str],
    *,
    max_offset: int = 0x1000,
    max_slots: int = 20,
) -> list[int]:
    """Extract 4-byte-aligned byte offsets in `scratch_buf` loaded as pointers from pointer params.

    Detects:
      1. Double-pointer loads: `ptr_cast<T**>(base + off)` / `ptr_cast<T**>(base)`
      2. Integer-loaded pointers: `v = *ptr_cast<int32_t*>(base + off)` where `v` is later
         used inside `ptr_cast<...>(v ...)`.
      3. Pointer-local loads from `base[idx]` or `*base`.
    """
    if not ptr_param_names:
        return []
    bases: set[str] = set(ptr_param_names)
    # Include 1-hop simple aliases: `iVar1 = in_ECX;` or `piVar1 = param_1;`
    for b in list(bases):
        for am in re.finditer(rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*{re.escape(b)}\s*;", body):
            bases.add(am.group(1))
    alt = "|".join(re.escape(b) for b in sorted(bases, key=len, reverse=True))
    offsets: set[int] = set()

    def _add_off(val: int) -> None:
        if 0 <= val < max_offset and (val % 4) == 0:
            offsets.add(val)

    base_expr = rf"(?:reinterpret_cast<std::u?intptr_t>\(\s*(?:{alt})\s*\)|(?:{alt}))"

    # 1. Explicit pointer-to-pointer cast: `ptr_cast<...**>(base + off)` or `ptr_cast<...**>(base)`
    for m in re.finditer(
        rf"ptr_cast<[^>]+\*\*\s*>\(\s*{base_expr}(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\s*\)",
        body,
    ):
        off = int(m.group(1), 0) if m.group(1) else 0
        _add_off(off)

    # 2. Integer-typed pointer field: `iVar = *ptr_cast<std::u?int32_t*>(base + off);`
    #    or `iVar = *base;` or `iVar = base[idx];` where `iVar` is subsequently used as a pointer
    for m in re.finditer(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\*win2win::ghidra_intrinsics::ptr_cast<std::u?int32_t\*>\(\s*{base_expr}(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\s*\)\s*;",
        body,
    ):
        var_name = m.group(1)
        off = int(m.group(2), 0) if m.group(2) else 0
        if re.search(rf"ptr_cast<[^>]+>\(\s*(?:\(\s*[^)]*\b{re.escape(var_name)}\b|\b{re.escape(var_name)}\b)", body):
            _add_off(off)

    # 2b. Plain `*base` or `base[idx]` loaded into an integer var later used in `ptr_cast`
    for m in re.finditer(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\*\s*(?:{alt})|(?:{alt})\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])\s*;",
        body,
    ):
        var_name = m.group(1)
        idx = int(m.group(2), 0) if m.group(2) else 0
        if re.search(rf"ptr_cast<[^>]+>\(\s*(?:\(\s*[^)]*\b{re.escape(var_name)}\b|\b{re.escape(var_name)}\b)", body):
            _add_off(idx * 4)

    # 3. Direct pointer-var load from `base[idx]` or `*base` (with or without `ptr_cast`)
    ptr_locals: set[str] = set()
    for m in _LOCAL_PTR_DECL_RE.finditer(body):
        ptr_locals.add(m.group(1))
    if ptr_locals:
        pl_alt = "|".join(re.escape(v) for v in sorted(ptr_locals, key=len, reverse=True))
        for m in re.finditer(
            rf"\b(?:{pl_alt})\s*=\s*(?:win2win::ghidra_intrinsics::ptr_cast<[^>]+>\(\s*)?(?:\*\s*(?:{alt})|(?:{alt})\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])",
            body,
        ):
            idx = int(m.group(1), 0) if m.group(1) else 0
            _add_off(idx * 4)

    return sorted(offsets)[:max_slots]


def _extract_hop2_ptr_field_offsets(
    body: str,
    ptr_param_names: set[str],
    *,
    max_offset: int = 0x200,
    max_slots: int = 8,
) -> list[int]:
    """Extract 4-byte-aligned 2nd-hop pointer offsets loaded from local pointer variables."""
    offsets: set[int] = set()

    def _add(val: int) -> None:
        if 0 <= val < max_offset and (val % 4) == 0:
            offsets.add(val)

    # `ptr_cast<T**>(local_var + off)` where local_var is not a top-level param
    for m in re.finditer(
        r"ptr_cast<[^>]+\*\*\s*>\(\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\s*\)",
        body,
    ):
        var_name = m.group(1)
        if var_name in ptr_param_names:
            continue
        off = int(m.group(2), 0) if m.group(2) else 0
        _add(off)

    # `p2 = *p1` / `p2 = p1[idx]` where both are local pointers
    ptr_locals: set[str] = set()
    for m in _LOCAL_PTR_DECL_RE.finditer(body):
        ptr_locals.add(m.group(1))
    ptr_locals -= ptr_param_names
    if ptr_locals:
        pl_alt = "|".join(re.escape(v) for v in sorted(ptr_locals, key=len, reverse=True))
        for m in re.finditer(
            rf"\b(?:{pl_alt})\s*=\s*(?:win2win::ghidra_intrinsics::ptr_cast<[^>]+>\(\s*)?(?:\*\s*(?:{pl_alt})|(?:{pl_alt})\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])",
            body,
        ):
            idx = int(m.group(1), 0) if m.group(1) else 0
            _add(idx * 4)

    return sorted(offsets)[:max_slots]


def _detect_ptr_returning_callees(body: str) -> set[str]:
    """Return callee stub names (`FUN_xxxxxxxx`/`func_0x...`) whose return value is dereferenced as a pointer."""
    ptr_locals: set[str] = set()
    for m in _LOCAL_PTR_DECL_RE.finditer(body):
        ptr_locals.add(m.group(1))
    ptr_callees: set[str] = set()
    # Case 1: `ptr_cast<T*>(FUN_xxx(...))`
    for m in re.finditer(
        r"ptr_cast<[^>]+>\(\s*(func_0x[0-9a-fA-F]{6,8}|FUN_[0-9a-fA-F]{8})\s*\(",
        body,
    ):
        ptr_callees.add(m.group(1))
    # Case 2: `pVar = FUN_xxx(...)` where `pVar` is a declared pointer local
    if ptr_locals:
        pl_alt = "|".join(re.escape(v) for v in sorted(ptr_locals, key=len, reverse=True))
        for m in re.finditer(
            rf"\b(?:{pl_alt})\s*=\s*(?:win2win::ghidra_intrinsics::ptr_cast<[^>]+>\(\s*)?(func_0x[0-9a-fA-F]{{6,8}}|FUN_[0-9a-fA-F]{{8}})\s*\(",
            body,
        ):
            ptr_callees.add(m.group(1))
    # Case 3: `iVar = FUN_xxx(...); ... ptr_cast<...>(iVar ...)`
    for m in re.finditer(
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(func_0x[0-9a-fA-F]{6,8}|FUN_[0-9a-fA-F]{8})\s*\(",
        body,
    ):
        var_name, callee_name = m.group(1), m.group(2)
        if re.search(rf"ptr_cast<[^>]+>\(\s*(?:\(\s*[^)]*\b{re.escape(var_name)}\b|\b{re.escape(var_name)}\b)", body):
            ptr_callees.add(callee_name)
    return ptr_callees


def _resolve_pe_iat_map(pe: pefile.PE) -> dict[int, str]:
    """Return `{iat_va: 'DLL!Symbol'}` for the PE import directory."""
    try:
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
    except Exception:
        return {}
    table: dict[int, str] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
        dll = entry.dll.decode("ascii", errors="replace")
        for imp in entry.imports:
            name = imp.name.decode("ascii", errors="replace") if imp.name else f"#{imp.ordinal}"
            table[imp.address] = f"{dll}!{name}"
    return table


def _collect_x86_direct_callees_and_iat(
    pe: pefile.PE,
    image_base: int,
    text_va_base: int,
    text_va_end: int,
    raw_code: bytes,
    va: int,
    size: int,
    iat_map: dict[int, str],
    ext_callee_stubs: dict[str, dict[str, Any]],
    x86_only_stubs: dict[str, dict[str, Any]],
    profile_imports: dict[str, dict[str, Any]],
    iat_stubs: dict[str, dict[str, Any]],
    *,
    zero_seed_scratch: bool = False,
    iat_ptr_ret_syms: set[str] | None = None,
    iat_ptr_ret_vas: set[int] | None = None,
    callee_sigs: dict[int, int] | None = None,
) -> None:
    """Discover direct `.text` callees and direct/register-indirect IAT calls from x86 machine code."""
    if Cs is None or not raw_code:
        return
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    insns = list(md.disasm(raw_code, va))
    existing_stub_vas = {parse_va(s["address"]) for s in ext_callee_stubs.values() if "address" in s}
    existing_stub_vas |= {parse_va(s["address"]) for s in x86_only_stubs.values() if "address" in s}
    fn_end = va + size
    iat_reg_map: dict[str, int] = {}
    iat_callsite_known: set[str] = set()

    def _estimate_iat_stdcall(call_idx: int, sym: str) -> int:
        dll_lower = sym.split("!", 1)[0].lower()
        is_cdecl = dll_lower.startswith(("msvcr", "msvcp", "ucrt", "vcruntime"))
        if not is_cdecl and (call_idx + 1) < len(insns):
            nxt = insns[call_idx + 1]
            if (
                nxt.mnemonic == "add"
                and len(nxt.operands) == 2
                and nxt.operands[0].type == X86_OP_REG
                and nxt.reg_name(nxt.operands[0].reg) == "esp"
            ):
                is_cdecl = True
        if is_cdecl:
            return 0
        pushes = 0
        for j in range(call_idx - 1, max(-1, call_idx - 10), -1):
            prev_m = insns[j].mnemonic
            if prev_m == "push":
                pushes += 1
            elif prev_m in ("call", "ret", "retn", "jmp") or prev_m.startswith("j"):
                break
        return pushes * 4

    def _register_iat_stub(iat_va: int, sym: str, call_idx: int | None) -> None:
        imp_key = f"iat_{iat_va:08x}"
        stub_key = f"stub_{imp_key}"
        is_ptr_ret = bool(
            zero_seed_scratch
            and call_idx is not None
            and _eax_dereferenced_soon_insns(insns, call_idx)
        )
        if imp_key not in profile_imports:
            stdcall_bytes = _estimate_iat_stdcall(call_idx, sym) if call_idx is not None else 0
            profile_imports[imp_key] = {
                "iat_va": f"0x{iat_va:08x}",
                "symbol": sym,
            }
            iat_stubs[stub_key] = {
                "import": imp_key,
                "return": "0x2fffe000" if is_ptr_ret else "0x0",
                "stdcall_bytes": stdcall_bytes,
            }
            if call_idx is not None:
                iat_callsite_known.add(imp_key)
        else:
            if call_idx is not None and imp_key not in iat_callsite_known:
                iat_stubs[stub_key]["stdcall_bytes"] = _estimate_iat_stdcall(call_idx, sym)
                iat_callsite_known.add(imp_key)
            if is_ptr_ret:
                iat_stubs[stub_key]["return"] = "0x2fffe000"
        if is_ptr_ret:
            if iat_ptr_ret_vas is not None:
                iat_ptr_ret_vas.add(iat_va)
            if iat_ptr_ret_syms is not None and "!" in sym:
                iat_ptr_ret_syms.add(sym.split("!", 1)[1])

    for i, insn in enumerate(insns):
        if insn.mnemonic == "mov" and len(insn.operands) == 2 and insn.operands[0].type == X86_OP_REG:
            dname = insn.reg_name(insn.operands[0].reg)
            src = insn.operands[1]
            if src.type == X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0:
                iat_va = src.mem.disp & 0xFFFFFFFF
                sym = iat_map.get(iat_va)
                if sym is not None:
                    iat_reg_map[dname] = iat_va
                    _register_iat_stub(iat_va, sym, None)
                    continue
            elif src.type == X86_OP_REG:
                sname = insn.reg_name(src.reg)
                if sname in iat_reg_map:
                    iat_reg_map[dname] = iat_reg_map[sname]
                    continue
            iat_reg_map.pop(dname, None)
            continue
        if insn.mnemonic == "jmp" and insn.operands and insn.operands[0].type == X86_OP_IMM:
            target = insn.operands[0].imm & 0xFFFFFFFF
            if text_va_base <= target < text_va_end and not (va <= target < fn_end):
                if target not in existing_stub_vas:
                    x86_only_stubs[f"x86_tail_{target:08x}"] = {
                        "address": f"0x{target:08x}",
                        "return": "0x0",
                        "stdcall_bytes": _detect_callee_stdcall_bytes(
                            pe, image_base, target, callee_sigs=callee_sigs
                        ),
                    }
                    existing_stub_vas.add(target)
            continue
        if insn.mnemonic != "call" or not insn.operands:
            if insn.mnemonic in ("pop", "xor", "sub", "add", "lea", "movzx", "movsx") and insn.operands:
                if insn.operands[0].type == X86_OP_REG:
                    iat_reg_map.pop(insn.reg_name(insn.operands[0].reg), None)
            continue
        op0 = insn.operands[0]
        if op0.type == X86_OP_IMM:
            target = op0.imm & 0xFFFFFFFF
            if text_va_base <= target < text_va_end and not (va <= target < fn_end):
                if target not in existing_stub_vas:
                    is_chkstk = _is_chkstk_callee(pe, image_base, target)
                    if not is_chkstk and i > 0 and insns[i - 1].mnemonic == "mov" and len(insns[i - 1].operands) == 2:
                        prev = insns[i - 1]
                        if (
                            prev.operands[0].type == X86_OP_REG
                            and prev.reg_name(prev.operands[0].reg) == "eax"
                            and prev.operands[1].type == X86_OP_IMM
                            and int(prev.operands[1].imm) >= 0x1000
                        ):
                            is_chkstk = True
                    stub_name = f"x86_callee_{target:08x}"
                    if is_chkstk:
                        # 9-byte register-preserving __chkstk:
                        # neg eax; add eax, esp; add eax, 4; xchg esp, eax; jmp dword ptr [eax]
                        x86_only_stubs[stub_name] = {
                            "address": f"0x{target:08x}",
                            "code_hex": "f7d801e083c00494ff20",
                            "preserve_eax": True,
                        }
                    else:
                        is_callsite_cdecl = False
                        if (i + 1) < len(insns):
                            nxt = insns[i + 1]
                            if (
                                nxt.mnemonic == "add"
                                and len(nxt.operands) == 2
                                and nxt.operands[0].type == X86_OP_REG
                                and nxt.reg_name(nxt.operands[0].reg) == "esp"
                            ):
                                is_callsite_cdecl = True
                        x86_only_stubs[stub_name] = {
                            "address": f"0x{target:08x}",
                            "return": "0x0",
                            "stdcall_bytes": (
                                0
                                if is_callsite_cdecl
                                else _detect_callee_stdcall_bytes(
                                    pe, image_base, target, callee_sigs=callee_sigs
                                )
                            ),
                        }
                    existing_stub_vas.add(target)
        elif op0.type == X86_OP_MEM and op0.mem.base == 0 and op0.mem.index == 0:
            iat_va = op0.mem.disp & 0xFFFFFFFF
            sym = iat_map.get(iat_va)
            if sym is not None:
                _register_iat_stub(iat_va, sym, i)
        elif op0.type == X86_OP_REG:
            rname = insn.reg_name(op0.reg)
            iat_va = iat_reg_map.get(rname)
            if iat_va is not None:
                sym = iat_map.get(iat_va)
                if sym is not None:
                    _register_iat_stub(iat_va, sym, i)
        for vr in ("eax", "ecx", "edx"):
            iat_reg_map.pop(vr, None)


_CALLEE_SIGS_CACHE: dict[tuple[str, int, int], dict[int, int]] = {}


def load_callee_sigs(path: Path | str | None) -> dict[int, int]:
    """Load a verified VA -> `ret N` stack-cleanup byte map from JSON.

    Accepts:
      - `win2win.callee-signatures.v1` (`{"signatures": {"0x...": {"stack_cleanup_bytes": N}}}`)
      - Plain VA -> int map (`{"0x00401000": 4}`)
      - Plain VA -> dict map (`{"0x00401000": {"ret_cleanup": 4}}` / `stack_cleanup_bytes` / `stdcall_bytes`)
      - List format (`{"functions": [{"va": "0x...", "ret_cleanup": 4}]}`)
    """
    if path is None:
        return {}
    resolved = Path(path).resolve()
    st = resolved.stat()
    key = (str(resolved), st.st_size, st.st_mtime_ns)
    cached = _CALLEE_SIGS_CACHE.get(key)
    if cached is not None:
        return cached

    data = json.loads(resolved.read_bytes())
    result: dict[int, int] = {}

    def _extract_cleanup(entry: Any) -> int | None:
        if isinstance(entry, int):
            return entry
        if isinstance(entry, dict):
            for field in ("stack_cleanup_bytes", "ret_cleanup", "stdcall_bytes"):
                if field in entry and entry[field] is not None:
                    return int(entry[field])
        return None

    if isinstance(data, dict):
        if isinstance(data.get("signatures"), dict):
            for va_str, entry in data["signatures"].items():
                val = _extract_cleanup(entry)
                if val is not None and 0 <= val <= 128 and (val % 4) == 0:
                    result[parse_va(va_str)] = val
        elif isinstance(data.get("functions"), list):
            for entry in data["functions"]:
                if isinstance(entry, dict) and "va" in entry:
                    val = _extract_cleanup(entry)
                    if val is not None and 0 <= val <= 128 and (val % 4) == 0:
                        result[parse_va(entry["va"])] = val
        else:
            for k, entry in data.items():
                if not isinstance(k, str):
                    continue
                if not (k.lower().startswith("0x") or re.fullmatch(r"[0-9a-fA-F]{6,8}", k)):
                    continue
                val = _extract_cleanup(entry)
                if val is not None and 0 <= val <= 128 and (val % 4) == 0:
                    result[parse_va(k)] = val

    _CALLEE_SIGS_CACHE.clear()
    _CALLEE_SIGS_CACHE[key] = result
    return result


def _detect_callee_stdcall_bytes(
    pe: pefile.PE,
    image_base: int,
    callee_va: int,
    *,
    callee_sigs: dict[int, int] | None = None,
) -> int:
    """Return `ret imm16` stack cleanup bytes for a Win32 callee VA, or 0 for cdecl.

    Consults verified `callee_sigs` oracle FIRST before falling back to Capstone scanning.
    """
    if callee_sigs is not None and callee_va in callee_sigs:
        oracle_val = int(callee_sigs[callee_va])
        if 0 <= oracle_val <= 128 and (oracle_val % 4) == 0:
            return oracle_val
    if Cs is None:
        return 0
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    cur_va = callee_va
    visited: set[int] = set()
    for _hop in range(3):
        if cur_va in visited:
            return 0
        visited.add(cur_va)
        rva = cur_va - image_base
        if rva < 0:
            return 0
        try:
            code = pe.get_data(rva, 2048)
        except Exception:
            return 0
        if not code:
            return 0
        insns = list(md.disasm(code, cur_va))
        if not insns:
            return 0
        # Follow direct `jmp rel32` thunk at entry
        first = insns[0]
        if first.mnemonic == "jmp" and first.operands and first.operands[0].type == X86_OP_IMM:
            cur_va = first.operands[0].imm & 0xFFFFFFFF
            continue
        tail_jmp_candidates: list[int] = []
        block_end_va = cur_va
        for insn in insns:
            if insn.mnemonic == "ret":
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    val = int(insn.operands[0].imm)
                    if 0 <= val <= 64 and (val % 4) == 0:
                        return val
                return 0
            if insn.mnemonic == "int3":
                block_end_va = insn.address
                break
            block_end_va = insn.address + insn.size
            if (
                insn.mnemonic == "jmp"
                and insn.operands
                and insn.operands[0].type == X86_OP_IMM
            ):
                tail_jmp_candidates.append(insn.operands[0].imm & 0xFFFFFFFF)
        tail_jmp_target = next(
            (t for t in tail_jmp_candidates if not (cur_va <= t < block_end_va)),
            None,
        )
        if tail_jmp_target is not None:
            cur_va = tail_jmp_target
            continue
        return 0
    return 0


_PE_CACHE: dict[tuple[str, int, int], tuple[bytes, str, int, int, int, dict[int, str]]] = {}


def _load_pe_cached(image_path: Path) -> tuple[pefile.PE, str, int, int, int, dict[int, str]]:
    """Load PE with 1-entry metadata cache (bytes, sha256, image_base, text range, IAT map)."""
    resolved = image_path.resolve()
    st = resolved.stat()
    key = (str(resolved), st.st_size, st.st_mtime_ns)
    cached = _PE_CACHE.get(key)
    if cached is not None:
        pe_bytes, image_sha, image_base, text_va_base, text_va_end, iat_map = cached
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        return pe, image_sha, image_base, text_va_base, text_va_end, iat_map
    pe_bytes = resolved.read_bytes()
    image_sha = sha256_hex(pe_bytes)
    pe = pefile.PE(data=pe_bytes, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    try:
        _tb, text_va_base, text_valid_len = _get_text_section(pe)
        text_va_end = text_va_base + text_valid_len
    except Exception:
        text_va_base = image_base + 0x1000
        text_va_end = text_va_base
    iat_map = _resolve_pe_iat_map(pe)
    _PE_CACHE.clear()
    _PE_CACHE[key] = (pe_bytes, image_sha, image_base, text_va_base, text_va_end, iat_map)
    return pe, image_sha, image_base, text_va_base, text_va_end, iat_map


# Wave 57A: Symmetrical deterministic guarded-heap pool VA range
# Paired between Unicorn's UC_HOOK_MEM_UNMAPPED and Windows AddVectoredExceptionHandler (VEH)
# in fixture_entry.cpp for 4-6 hop OOP pointer chains without colliding with PE (0x00400000..),
# scratch (0x30000000), Unicorn stack (0x31000000), or stub_ret (0x2fffe000).
GUARDED_HEAP_BASE = 0x38000000
GUARDED_HEAP_SIZE = 0x04000000  # 64 MB: 0x38000000..0x3BFFFFFF
GUARDED_HEAP_PAGE_SIZE = 0x1000
GUARDED_HEAP_MAX_PAGES = 64


def _build_pe_image_bridge_cpp(
    pe: pefile.PE,
    image_base: int,
    profile_obj: dict[str, Any],
    *,
    max_total_init_bytes: int = 512 * 1024,
) -> tuple[str, int]:
    """Build in-process PeImageBridge C++ helper for `fixture_entry.cpp`.

    Maps real PE `.rdata`/`.data`/`.bss` sections at their exact guest VAs via
    `VirtualAlloc((LPVOID)guest_va, ...)` (grouped into 64KB-aligned allocation spans
    to satisfy Windows `MEM_RESERVE` granularity), with graceful fallback to a
    relocated `pe_image_bridge` heap buffer if a guest VA collides with a host OS
    or fixture image range. Provides `pe_image_bridge_reset()` to restore mutable
    `.data`/`.bss` bytes cleanly between calls.

    Returns `(cpp_snippet, slice_count)`.
    """
    data_secs = _get_pe_data_sections(pe, image_base)

    def _is_va_writable(va: int) -> bool:
        for s_lo, _rhi, s_virt_hi, writable in data_secs:
            if s_lo <= va < s_virt_hi:
                return writable
        return True

    raw_slices: list[tuple[int, int, bool, bytes]] = []
    seen_ranges: set[tuple[int, int]] = set()
    budget = max_total_init_bytes

    for spec in profile_obj.get("data_regions", {}).values():
        lo = parse_va(spec["start"])
        hi = parse_va(spec["end"])
        size = hi - lo
        if size <= 0 or (lo, hi) in seen_ranges:
            continue
        seen_ranges.add((lo, hi))
        raw = b""
        try:
            got = pe.get_data(lo - image_base, size)
            if got:
                raw = bytes(got[:size])
        except Exception:
            raw = b""
        # Trim trailing zero bytes to keep generated C++ compact
        trimmed = raw.rstrip(b"\x00")
        if len(trimmed) > budget:
            trimmed = trimmed[:budget]
        budget = max(0, budget - len(trimmed))
        raw_slices.append((lo, size, _is_va_writable(lo), trimmed))

    for buf_name, spec in profile_obj.get("buffers", {}).items():
        if not (buf_name.startswith("pe_bss_") or buf_name.startswith("lazy_bss_")):
            continue
        lo = parse_va(spec["va"])
        size = parse_va(spec["size"])
        hi = lo + size
        if size <= 0 or (lo, hi) in seen_ranges:
            continue
        seen_ranges.add((lo, hi))
        raw_slices.append((lo, size, True, b""))

    if not raw_slices:
        return "", 0

    raw_slices.sort(key=lambda item: item[0])

    # Coalesce 64KB-aligned VirtualAlloc spans (Windows MEM_RESERVE granularity is 0x10000).
    alloc_spans_raw = [
        (lo & ~0xFFFF, ((lo + size + 0xFFFF) & ~0xFFFF))
        for lo, size, _w, _init in raw_slices
    ]
    alloc_spans = _coalesce_ranges(alloc_spans_raw)

    lines: list[str] = [
        "// Wave 57A #1: Full In-Process PeImageBridge Native Fixture Mirror",
        "struct PeBridgeSpan {",
        "    std::uintptr_t guest_lo;",
        "    std::size_t size;",
        "    void* mapped_ptr;",
        "    bool exact_va;",
        "};",
        "struct PeBridgeSlice {",
        "    std::size_t span_idx;",
        "    std::size_t offset;",
        "    std::size_t size;",
        "    const std::uint8_t* init_data;",
        "    std::size_t init_len;",
        "    bool is_writable;",
        "};",
    ]

    slice_inits: list[str] = []
    for idx, (lo, size, is_writable, trimmed) in enumerate(raw_slices):
        span_idx = 0
        for s_i, (s_lo, s_hi) in enumerate(alloc_spans):
            if s_lo <= lo < s_hi:
                span_idx = s_i
                break
        offset = lo - alloc_spans[span_idx][0]
        if trimmed:
            arr_name = f"kPeBridgeInit_{idx}"
            hex_bytes = ", ".join(f"0x{b:02x}u" for b in trimmed)
            lines.append(f"static const std::uint8_t {arr_name}[{len(trimmed)}] = {{ {hex_bytes} }};")
            init_ptr = arr_name
            init_len = len(trimmed)
        else:
            init_ptr = "nullptr"
            init_len = 0
        w_lit = "true" if is_writable else "false"
        slice_inits.append(
            f"    {{ {span_idx}u, 0x{offset:x}u, 0x{size:x}u, {init_ptr}, {init_len}u, {w_lit} }}"
        )

    span_inits = [
        f"    {{ static_cast<std::uintptr_t>(0x{s_lo:08x}u), 0x{s_hi - s_lo:x}u, nullptr, false }}"
        for s_lo, s_hi in alloc_spans
    ]
    lines.append(f"PeBridgeSpan g_pe_bridge_spans[{len(alloc_spans)}] = {{")
    lines.append(",\n".join(span_inits))
    lines.append("};")
    lines.append(f"const PeBridgeSlice g_pe_bridge_slices[{len(raw_slices)}] = {{")
    lines.append(",\n".join(slice_inits))
    lines.append("};")
    lines.extend([
        "void pe_image_bridge_write_slice(const PeBridgeSlice& sl) noexcept {",
        "    const PeBridgeSpan& sp = g_pe_bridge_spans[sl.span_idx];",
        "    if (sp.mapped_ptr == nullptr) {",
        "        return;",
        "    }",
        "    std::uint8_t* dst = static_cast<std::uint8_t*>(sp.mapped_ptr) + sl.offset;",
        "    if (sl.init_data != nullptr && sl.init_len > 0u) {",
        "        for (std::size_t i = 0u; i < sl.init_len; ++i) {",
        "            dst[i] = sl.init_data[i];",
        "        }",
        "    }",
        "    for (std::size_t i = sl.init_len; i < sl.size; ++i) {",
        "        dst[i] = 0u;",
        "    }",
        "}",
        "void pe_image_bridge_init() noexcept {",
        f"    for (std::size_t i = 0u; i < {len(alloc_spans)}u; ++i) {{",
        "        PeBridgeSpan& sp = g_pe_bridge_spans[i];",
        "        void* p = VirtualAlloc(",
        "            reinterpret_cast<LPVOID>(sp.guest_lo),",
        "            sp.size,",
        "            MEM_RESERVE | MEM_COMMIT,",
        "            PAGE_READWRITE",
        "        );",
        "        if (p != nullptr) {",
        "            sp.mapped_ptr = p;",
        "            sp.exact_va = true;",
        "        } else {",
        "            // Graceful fallback to relocated pe_image_bridge buffer on VA collision",
        "            sp.mapped_ptr = VirtualAlloc(",
        "                nullptr,",
        "                sp.size,",
        "                MEM_RESERVE | MEM_COMMIT,",
        "                PAGE_READWRITE",
        "            );",
        "            sp.exact_va = false;",
        "        }",
        "    }",
        f"    for (std::size_t i = 0u; i < {len(raw_slices)}u; ++i) {{",
        "        pe_image_bridge_write_slice(g_pe_bridge_slices[i]);",
        "    }",
        "}",
        "void pe_image_bridge_reset() noexcept {",
        f"    for (std::size_t i = 0u; i < {len(raw_slices)}u; ++i) {{",
        "        if (g_pe_bridge_slices[i].is_writable) {",
        "            pe_image_bridge_write_slice(g_pe_bridge_slices[i]);",
        "        }",
        "    }",
        "}",
        "[[maybe_unused]] void* pe_image_bridge_translate(std::uintptr_t guest_va) noexcept {",
        f"    for (std::size_t i = 0u; i < {len(alloc_spans)}u; ++i) {{",
        "        const PeBridgeSpan& sp = g_pe_bridge_spans[i];",
        "        if (sp.mapped_ptr != nullptr && guest_va >= sp.guest_lo && guest_va < (sp.guest_lo + sp.size)) {",
        "            return static_cast<std::uint8_t*>(sp.mapped_ptr) + (guest_va - sp.guest_lo);",
        "        }",
        "    }",
        "    return reinterpret_cast<void*>(guest_va);",
        "}",
        "void pe_image_bridge_teardown() noexcept {",
        f"    for (std::size_t i = 0u; i < {len(alloc_spans)}u; ++i) {{",
        "        if (g_pe_bridge_spans[i].mapped_ptr != nullptr) {",
        "            VirtualFree(g_pe_bridge_spans[i].mapped_ptr, 0u, MEM_RELEASE);",
        "            g_pe_bridge_spans[i].mapped_ptr = nullptr;",
        "            g_pe_bridge_spans[i].exact_va = false;",
        "        }",
        "    }",
        "}",
    ])
    return "\n".join(lines) + "\n", len(raw_slices)


def _build_guarded_heap_veh_cpp(*, fill_byte: int = 0) -> str:
    """Build symmetrical Windows VEH guarded-heap pool helper for `fixture_entry.cpp`.

    Pairs with Unicorn's `UC_HOOK_MEM_UNMAPPED` over `[GUARDED_HEAP_BASE, GUARDED_HEAP_BASE + GUARDED_HEAP_SIZE)`:
    reserves the range with `PAGE_NOACCESS`, installs a first-chance VEH via
    `AddVectoredExceptionHandler(1u, ...)`, lazily commits & deterministically fills
    4KB pages on access violations, decommits between calls (`guarded_heap_reset()`),
    and removes the VEH + releases the reservation cleanly before exit.
    """
    fb = int(fill_byte) & 0xFF
    return f"""// Wave 57A #4: Symmetrical VEH + UC_HOOK_MEM_UNMAPPED Deterministic Guarded-Heap Pool
constexpr std::uintptr_t kGuardedHeapBase = static_cast<std::uintptr_t>(0x{GUARDED_HEAP_BASE:08x}u);
constexpr std::size_t kGuardedHeapSize = 0x{GUARDED_HEAP_SIZE:08x}u;
constexpr std::size_t kGuardedHeapPageSize = 0x{GUARDED_HEAP_PAGE_SIZE:x}u;
constexpr std::size_t kGuardedHeapMaxPages = {GUARDED_HEAP_MAX_PAGES}u;
constexpr std::uint8_t kGuardedHeapFill = static_cast<std::uint8_t>(0x{fb:02x}u);

void* g_guarded_heap_reserved = nullptr;
PVOID g_guarded_heap_veh = nullptr;
std::uintptr_t g_guarded_heap_pages[kGuardedHeapMaxPages];
std::size_t g_guarded_heap_page_count = 0u;

LONG CALLBACK win2win_guarded_heap_veh(PEXCEPTION_POINTERS ep) noexcept {{
    if (ep == nullptr || ep->ExceptionRecord == nullptr) {{
        return EXCEPTION_CONTINUE_SEARCH;
    }}
    const EXCEPTION_RECORD* rec = ep->ExceptionRecord;
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || rec->NumberParameters < 2u) {{
        return EXCEPTION_CONTINUE_SEARCH;
    }}
    const std::uintptr_t fault_va = static_cast<std::uintptr_t>(rec->ExceptionInformation[1]);
    if (fault_va < kGuardedHeapBase || fault_va >= (kGuardedHeapBase + kGuardedHeapSize)) {{
        return EXCEPTION_CONTINUE_SEARCH;
    }}
    if (g_guarded_heap_page_count >= kGuardedHeapMaxPages) {{
        return EXCEPTION_CONTINUE_SEARCH;
    }}
    const std::uintptr_t page_va =
        fault_va & ~static_cast<std::uintptr_t>(kGuardedHeapPageSize - 1u);
    void* committed = VirtualAlloc(
        reinterpret_cast<LPVOID>(page_va),
        kGuardedHeapPageSize,
        MEM_COMMIT,
        PAGE_READWRITE
    );
    if (committed == nullptr) {{
        return EXCEPTION_CONTINUE_SEARCH;
    }}
    volatile std::uint8_t* dst = static_cast<volatile std::uint8_t*>(committed);
    for (std::size_t i = 0u; i < kGuardedHeapPageSize; ++i) {{
        dst[i] = kGuardedHeapFill;
    }}
    g_guarded_heap_pages[g_guarded_heap_page_count++] = page_va;
    return EXCEPTION_CONTINUE_EXECUTION;
}}

void guarded_heap_init() noexcept {{
    g_guarded_heap_page_count = 0u;
    g_guarded_heap_reserved = VirtualAlloc(
        reinterpret_cast<LPVOID>(kGuardedHeapBase),
        kGuardedHeapSize,
        MEM_RESERVE,
        PAGE_NOACCESS
    );
    if (g_guarded_heap_reserved != nullptr) {{
        g_guarded_heap_veh = AddVectoredExceptionHandler(1u, &win2win_guarded_heap_veh);
    }}
}}

void guarded_heap_reset() noexcept {{
    for (std::size_t i = 0u; i < g_guarded_heap_page_count; ++i) {{
        VirtualFree(
            reinterpret_cast<LPVOID>(g_guarded_heap_pages[i]),
            kGuardedHeapPageSize,
            MEM_DECOMMIT
        );
    }}
    g_guarded_heap_page_count = 0u;
}}

void guarded_heap_teardown() noexcept {{
    if (g_guarded_heap_veh != nullptr) {{
        RemoveVectoredExceptionHandler(g_guarded_heap_veh);
        g_guarded_heap_veh = nullptr;
    }}
    if (g_guarded_heap_reserved != nullptr) {{
        VirtualFree(g_guarded_heap_reserved, 0u, MEM_RELEASE);
        g_guarded_heap_reserved = nullptr;
    }}
    g_guarded_heap_page_count = 0u;
}}
"""


def _coalesce_ranges(
    ranges: list[tuple[int, int]],
    section_boundaries: set[int] | None = None,
) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent `[lo, hi)` byte ranges without crossing `section_boundaries`.

    Note: `pefile.PE.get_data(rva, length)` clamps reads at the end of the PE section
    containing `rva`. Keeping `data_regions` split at PE section start/end VAs guarantees
    `run_profile.py` stages every byte of every adjacent section (e.g. `.rdata` + `.data`).
    """
    if not ranges:
        return []
    bounds = sorted(section_boundaries) if section_boundaries else []
    split_ranges: list[tuple[int, int]] = []
    for lo, hi in ranges:
        if hi <= lo:
            continue
        if not bounds:
            split_ranges.append((lo, hi))
            continue
        cur = lo
        for b in bounds:
            if cur < b < hi:
                split_ranges.append((cur, b))
                cur = b
        if cur < hi:
            split_ranges.append((cur, hi))
    ordered = sorted(split_ranges)
    if not ordered:
        return []
    bound_set = set(bounds)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo < prev_hi or (lo == prev_hi and lo not in bound_set):
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _pe_section_boundaries(pe: pefile.PE, image_base: int) -> set[int]:
    """Return all PE section start and raw/virtual end VAs."""
    bounds: set[int] = set()
    for sec in pe.sections:
        s_lo = image_base + int(sec.VirtualAddress)
        raw_sz = int(sec.SizeOfRawData)
        virt_sz = int(sec.Misc_VirtualSize)
        s_raw_hi = s_lo + min(raw_sz, virt_sz or raw_sz)
        s_virt_hi = s_lo + max(virt_sz, raw_sz)
        bounds.add(s_lo)
        if s_raw_hi > s_lo:
            bounds.add(s_raw_hi)
        if s_virt_hi > s_lo:
            bounds.add(s_virt_hi)
    return bounds


def apply_lazy_pages_to_profile(
    profile: dict[str, Any],
    probe_result: dict[str, Any],
    *,
    section_boundaries: set[int] | None = None,
) -> bool:
    """Merge fault-discovered PE data/BSS, extra buffer pages, and fetch stubs into `profile` in-place.

    Returns True if `profile` was modified.
    """
    pe_data_new: list[tuple[int, int]] = list(probe_result.get("pe_data_pages") or ())
    pe_bss_new: list[tuple[int, int]] = list(probe_result.get("pe_bss_pages") or ())
    extra_buf_new: list[tuple[int, int]] = list(probe_result.get("extra_buf_pages") or ())
    guarded_heap_new: list[tuple[int, int]] = list(probe_result.get("guarded_heap_pages") or ())
    guarded_heap_fill = int(probe_result.get("guarded_heap_fill", 0)) & 0xFF
    fetch_stubs_raw = probe_result.get("fetch_stubs") or {}
    if isinstance(fetch_stubs_raw, dict):
        fetch_stubs_list: list[dict[str, Any]] = list(fetch_stubs_raw.values())
    else:
        fetch_stubs_list = list(fetch_stubs_raw)
    if not (pe_data_new or pe_bss_new or extra_buf_new or guarded_heap_new or fetch_stubs_list):
        return False

    eff_boundaries: set[int] = set(section_boundaries or ())
    for b in probe_result.get("section_boundaries") or ():
        eff_boundaries.add(int(b))

    modified = False

    if pe_data_new:
        existing_data: list[tuple[int, int]] = []
        for spec in profile.get("data_regions", {}).values():
            existing_data.append((parse_va(spec["start"]), parse_va(spec["end"])))
        merged_data = _coalesce_ranges(
            existing_data + pe_data_new,
            section_boundaries=eff_boundaries or None,
        )
        profile["data_regions"] = {
            f"pe_data_{idx}": {"start": f"0x{lo:08x}", "end": f"0x{hi:08x}"}
            for idx, (lo, hi) in enumerate(merged_data)
        }
        modified = True

    # Track already-covered 4KB pages across existing buffers & data_regions so we never collide.
    covered_pages: set[int] = set()
    for spec in profile.get("buffers", {}).values():
        b_va = parse_va(spec["va"])
        b_sz = parse_va(spec["size"])
        for p in range(b_va & ~0xFFF, ((b_va + max(1, b_sz) - 1) & ~0xFFF) + 0x1000, 0x1000):
            covered_pages.add(p)
    for spec in profile.get("data_regions", {}).values():
        d_lo = parse_va(spec["start"])
        d_hi = parse_va(spec["end"])
        for p in range(d_lo & ~0xFFF, ((max(d_lo + 1, d_hi) - 1) & ~0xFFF) + 0x1000, 0x1000):
            covered_pages.add(p)

    buffers = profile.setdefault("buffers", {})
    for prefix, raw_pages, fill_val in (
        ("lazy_bss", pe_bss_new, 0),
        ("guarded_heap", guarded_heap_new, guarded_heap_fill),
        ("lazy_buf", extra_buf_new, 0),
    ):
        filtered: list[tuple[int, int]] = []
        for lo, hi in raw_pages:
            p_lo = lo & ~0xFFF
            p_hi = ((max(lo + 1, hi) - 1) & ~0xFFF) + 0x1000
            for p in range(p_lo, p_hi, 0x1000):
                if p not in covered_pages:
                    filtered.append((p, p + 0x1000))
                    covered_pages.add(p)
        if not filtered:
            continue
        merged_bufs = _coalesce_ranges(filtered)
        existing_idx = sum(1 for k in buffers if k.startswith(f"{prefix}_"))
        for idx, (lo, hi) in enumerate(merged_bufs, start=existing_idx):
            buffers[f"{prefix}_{idx}"] = {
                "va": f"0x{lo:08x}",
                "size": f"0x{hi - lo:x}",
                "fill": fill_val,
            }
            modified = True

    if fetch_stubs_list:
        stubs = profile.setdefault("stubs", {})
        existing_stub_vas = {
            parse_va(s["address"])
            for s in stubs.values()
            if isinstance(s, dict) and "address" in s
        }
        for spec in fetch_stubs_list:
            if not isinstance(spec, dict) or "address" not in spec:
                continue
            sva = parse_va(spec["address"])
            if sva in existing_stub_vas:
                continue
            stubs[f"lazy_fetch_{sva:08x}"] = {
                "address": f"0x{sva:08x}",
                "return": str(spec.get("return", "0x0")),
                "stdcall_bytes": int(spec.get("stdcall_bytes", 0)),
            }
            existing_stub_vas.add(sva)
            modified = True

    return modified


def discover_lazy_unmapped_pages(
    pe: pefile.PE,
    profile: dict[str, Any],
    *,
    max_pages_per_func: int = 16,
    max_pe_pages_per_func: int = 256,
    full_pe_image: bool = False,
    enable_fetch_stubber: bool = True,
    max_fetch_stubs_per_func: int = 16,
    callee_sigs: dict[int, int] | None = None,
    min_addr: int = 0x10000,
    guarded_heap_fill: int = 0,
) -> dict[str, Any]:
    """Run a bounded Unicorn unmapped-memory & fetch probe to discover missing PE/data pages and stubs.

    - **Accelerator #1 (Full-Image PE Section Discovery):**
      PE-image sections (`.rdata`, `.data`, `.bss`, `.text`, `typeinfo`, `fieldinf`, etc.)
      get a dedicated high/unlimited budget (`max_pe_pages_per_func=256` by default, or
      unlimited when `full_pe_image=True` / `max_pe_pages_per_func <= 0`), mapping ONLY
      faulted PE pages into `profile["data_regions"]` (or zero-filled `.bss` `buffers`).
      Non-PE faulted data pages remain bounded by `max_pages_per_func` (default 16/func).

    - **Accelerator #2 (Dynamic `UC_HOOK_MEM_FETCH_UNMAPPED` Indirect-Call / Vtable Auto-Stubber):**
      When `enable_fetch_stubber=True`, hooks `UC_HOOK_MEM_FETCH_UNMAPPED` for non-NULL
      targets (`min_addr <= addr < 0xFFFF0000`, up to `max_fetch_stubs_per_func` per func),
      inspects the caller site (`direct_call`, `indirect_call`, or `tail_jmp`), determines
      exact `ret N` stack cleanup via `callee_sigs` / `_detect_callee_stdcall_bytes` /
      caller `add esp`, maps a deterministic `xor eax, eax; ret [N]` stub in Unicorn, and
      returns `fetch_stubs` for `profile["stubs"]`.
    """
    from unicorn import (
        UC_HOOK_MEM_FETCH_UNMAPPED,
        UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE_UNMAPPED,
    )
    from unicorn.x86_const import UC_X86_REG_ESP
    import run_profile as rp

    image_base = pe.OPTIONAL_HEADER.ImageBase
    pe_secs: list[tuple[int, int, int, bool]] = []
    for sec in pe.sections:
        s_lo = image_base + sec.VirtualAddress
        s_raw_hi = s_lo + min(sec.SizeOfRawData, sec.Misc_VirtualSize or sec.SizeOfRawData)
        s_virt_hi = s_lo + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        is_exec = bool(sec.Characteristics & 0x20000000)
        if s_virt_hi > s_lo:
            pe_secs.append((s_lo, s_raw_hi, s_virt_hi, is_exec))
    sec_boundaries = sorted(_pe_section_boundaries(pe, image_base))

    num_funcs = max(1, len(profile.get("regions", {})))
    max_non_pe_pages = max(1, int(max_pages_per_func)) * num_funcs
    max_pe_pages: int | None = (
        None
        if (full_pe_image or int(max_pe_pages_per_func) <= 0)
        else int(max_pe_pages_per_func) * num_funcs
    )
    max_total_fetch_stubs = max(1, int(max_fetch_stubs_per_func)) * num_funcs

    discovered_pe_data: set[tuple[int, int]] = set()
    discovered_pe_bss: set[tuple[int, int]] = set()
    discovered_guarded_heap: set[tuple[int, int]] = set()
    discovered_extra_bufs: set[tuple[int, int]] = set()
    discovered_fetch_stubs: dict[int, dict[str, Any]] = {}
    pe_faulted_pages: set[int] = set()
    guarded_heap_faulted_pages: set[int] = set()
    non_pe_faulted_pages: set[int] = set()
    all_faulted_pages: set[int] = set()
    gh_fill_byte = int(guarded_heap_fill) & 0xFF

    working_profile: dict[str, Any] = dict(profile)
    working_profile["data_regions"] = dict(profile.get("data_regions", {}))
    working_profile["buffers"] = dict(profile.get("buffers", {}))
    working_profile["stubs"] = dict(profile.get("stubs", {}))

    md_caller = Cs(CS_ARCH_X86, CS_MODE_32) if Cs is not None else None
    if md_caller is not None:
        md_caller.detail = True

    def _inspect_caller_site(uc, ret_addr: int) -> tuple[str, bool]:
        """Inspect bytes around `ret_addr` to classify caller (`direct_call`, `indirect_call`, `tail_jmp`)
        and whether the caller cleans the stack with `add esp, imm`."""
        call_kind = "tail_jmp"
        caller_cleans = False
        if md_caller is None or ret_addr < min_addr or ret_addr >= 0xFFFF0000:
            return call_kind, caller_cleans
        # Read up to 8 bytes immediately preceding `ret_addr`
        pre_bytes: bytes | None = None
        try:
            pre_bytes = bytes(uc.mem_read(ret_addr - 8, 8))
        except Exception:
            rva_pre = (ret_addr - 8) - image_base
            if rva_pre >= 0:
                try:
                    pre_bytes = pe.get_data(rva_pre, 8)
                except Exception:
                    pre_bytes = None
        if pre_bytes and len(pre_bytes) == 8:
            for length in (2, 3, 4, 5, 6, 7):
                chunk = pre_bytes[8 - length :]
                insns = list(md_caller.disasm(chunk, ret_addr - length, count=1))
                if insns and insns[0].size == length and insns[0].mnemonic == "call":
                    op0 = insns[0].operands[0] if insns[0].operands else None
                    if op0 is not None and op0.type == X86_OP_IMM:
                        call_kind = "direct_call"
                    else:
                        call_kind = "indirect_call"
                    break
        # Check if instruction at `ret_addr` is `add esp, imm` (cdecl caller cleanup)
        if call_kind in ("direct_call", "indirect_call"):
            post_bytes: bytes | None = None
            try:
                post_bytes = bytes(uc.mem_read(ret_addr, 8))
            except Exception:
                rva_post = ret_addr - image_base
                if rva_post >= 0:
                    try:
                        post_bytes = pe.get_data(rva_post, 8)
                    except Exception:
                        post_bytes = None
            if post_bytes:
                post_insns = list(md_caller.disasm(post_bytes, ret_addr, count=1))
                if post_insns:
                    nxt = post_insns[0]
                    if (
                        nxt.mnemonic == "add"
                        and len(nxt.operands) == 2
                        and nxt.operands[0].type == X86_OP_REG
                        and nxt.reg_name(nxt.operands[0].reg) == "esp"
                    ):
                        caller_cleans = True
        return call_kind, caller_cleans

    try:
        for sc in working_profile.get("scenarios", ()):
            pool = rp.UnicornSnapshotPool(pe, working_profile)
            sc_pe_data: list[tuple[int, int]] = []
            sc_pe_bss: list[tuple[int, int]] = []
            sc_guarded_heap: list[tuple[int, int]] = []
            sc_extra: list[tuple[int, int]] = []
            sc_fetch_stubs: dict[int, dict[str, Any]] = {}
            sc_faulted: set[int] = set()

            def _unmapped_hook(uc, _access, address, _size, _value, _user_data):
                addr = int(address) & 0xFFFFFFFF
                if addr < min_addr or addr >= 0xFFFF0000:
                    return False
                page = addr & ~0xFFF
                if page in sc_faulted or page in pool.emu._mapped:
                    return False

                for s_lo, s_raw_hi, s_virt_hi, _is_exec in pe_secs:
                    if s_lo <= addr < s_virt_hi:
                        if max_pe_pages is not None and len(pe_faulted_pages) >= max_pe_pages:
                            return False
                        uc.mem_map(page, 0x1000)
                        pool.emu._mapped.add(page)
                        raw_lo = max(s_lo, page)
                        raw_hi = min(s_raw_hi, page + 0x1000)
                        if raw_hi > raw_lo:
                            raw_bytes = pe.get_data(raw_lo - image_base, raw_hi - raw_lo)
                            if raw_bytes:
                                uc.mem_write(raw_lo, raw_bytes)
                            pair = (raw_lo, raw_hi)
                            discovered_pe_data.add(pair)
                            sc_pe_data.append(pair)
                        else:
                            pair = (page, page + 0x1000)
                            discovered_pe_bss.add(pair)
                            sc_pe_bss.append(pair)
                        sc_faulted.add(page)
                        pe_faulted_pages.add(page)
                        all_faulted_pages.add(page)
                        return True

                # Wave 57A #4: Symmetrical deterministic guarded-heap pool [GUARDED_HEAP_BASE, +GUARDED_HEAP_SIZE)
                if GUARDED_HEAP_BASE <= addr < (GUARDED_HEAP_BASE + GUARDED_HEAP_SIZE):
                    if len(guarded_heap_faulted_pages) >= GUARDED_HEAP_MAX_PAGES:
                        return False
                    uc.mem_map(page, GUARDED_HEAP_PAGE_SIZE)
                    pool.emu._mapped.add(page)
                    if gh_fill_byte != 0:
                        uc.mem_write(page, bytes([gh_fill_byte]) * GUARDED_HEAP_PAGE_SIZE)
                    pair = (page, page + GUARDED_HEAP_PAGE_SIZE)
                    discovered_guarded_heap.add(pair)
                    sc_guarded_heap.append(pair)
                    sc_faulted.add(page)
                    guarded_heap_faulted_pages.add(page)
                    all_faulted_pages.add(page)
                    return True

                # Non-PE unmapped data address >= min_addr (still capped at max_non_pe_pages)
                if len(non_pe_faulted_pages) >= max_non_pe_pages:
                    return False
                uc.mem_map(page, 0x1000)
                pool.emu._mapped.add(page)
                pair = (page, page + 0x1000)
                discovered_extra_bufs.add(pair)
                sc_extra.append(pair)
                sc_faulted.add(page)
                non_pe_faulted_pages.add(page)
                all_faulted_pages.add(page)
                return True

            def _fetch_unmapped_hook(uc, _access, address, _size, _value, _user_data):
                target_va = int(address) & 0xFFFFFFFF
                if target_va < min_addr or target_va >= 0xFFFF0000:
                    return False
                if target_va in sc_fetch_stubs:
                    return False
                if len(discovered_fetch_stubs) >= max_total_fetch_stubs:
                    return False

                ret_addr = 0
                try:
                    esp = int(uc.reg_read(UC_X86_REG_ESP)) & 0xFFFFFFFF
                    ret_addr = struct.unpack("<I", bytes(uc.mem_read(esp, 4)))[0]
                except Exception:
                    ret_addr = 0

                call_kind, caller_cleans = _inspect_caller_site(uc, ret_addr)
                if caller_cleans:
                    stdcall_bytes = 0
                elif callee_sigs is not None and target_va in callee_sigs:
                    stdcall_bytes = int(callee_sigs[target_va])
                elif any(s_lo <= target_va < s_virt_hi for s_lo, _rhi, s_virt_hi, _ex in pe_secs):
                    stdcall_bytes = _detect_callee_stdcall_bytes(
                        pe, image_base, target_va, callee_sigs=callee_sigs
                    )
                else:
                    stdcall_bytes = 0

                stub_code = (
                    b"\x31\xc0\xc3"
                    if stdcall_bytes == 0
                    else b"\x31\xc0" + struct.pack("<BH", 0xC2, stdcall_bytes)
                )
                first_page = target_va & ~0xFFF
                last_page = (target_va + len(stub_code) - 1) & ~0xFFF
                for p in (first_page, last_page):
                    if p not in pool.emu._mapped:
                        uc.mem_map(p, 0x1000)
                        pool.emu._mapped.add(p)
                uc.mem_write(target_va, stub_code)

                stub_spec = {
                    "address": f"0x{target_va:08x}",
                    "return": "0x0",
                    "stdcall_bytes": stdcall_bytes,
                    "call_kind": call_kind,
                }
                sc_fetch_stubs[target_va] = stub_spec
                discovered_fetch_stubs[target_va] = stub_spec
                return True

            hook_handle = pool.emu.uc.hook_add(
                UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED,
                _unmapped_hook,
            )
            fetch_hook_handle = (
                pool.emu.uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, _fetch_unmapped_hook)
                if enable_fetch_stubber
                else None
            )
            try:
                pool.emulate_scenario(sc)
            finally:
                pool.emu.uc.hook_del(hook_handle)
                if fetch_hook_handle is not None:
                    pool.emu.uc.hook_del(fetch_hook_handle)

            if sc_pe_data or sc_pe_bss or sc_guarded_heap or sc_extra or sc_fetch_stubs:
                apply_lazy_pages_to_profile(
                    working_profile,
                    {
                        "pe_data_pages": sc_pe_data,
                        "pe_bss_pages": sc_pe_bss,
                        "guarded_heap_pages": sc_guarded_heap,
                        "guarded_heap_fill": gh_fill_byte,
                        "extra_buf_pages": sc_extra,
                        "fetch_stubs": sc_fetch_stubs,
                        "section_boundaries": sec_boundaries,
                    },
                )
    except Exception as exc:
        return {
            "ok": False,
            "pe_data_pages": sorted(discovered_pe_data),
            "pe_bss_pages": sorted(discovered_pe_bss),
            "guarded_heap_pages": sorted(discovered_guarded_heap),
            "guarded_heap_fill": gh_fill_byte,
            "extra_buf_pages": sorted(discovered_extra_bufs),
            "fetch_stubs": dict(sorted(discovered_fetch_stubs.items())),
            "section_boundaries": sec_boundaries,
            "total_discovered_pages": len(all_faulted_pages),
            "total_pe_pages": len(pe_faulted_pages),
            "total_guarded_heap_pages": len(guarded_heap_faulted_pages),
            "total_fetch_stubs": len(discovered_fetch_stubs),
            "error": str(exc),
        }

    return {
        "ok": True,
        "pe_data_pages": sorted(discovered_pe_data),
        "pe_bss_pages": sorted(discovered_pe_bss),
        "guarded_heap_pages": sorted(discovered_guarded_heap),
        "guarded_heap_fill": gh_fill_byte,
        "extra_buf_pages": sorted(discovered_extra_bufs),
        "fetch_stubs": dict(sorted(discovered_fetch_stubs.items())),
        "section_boundaries": sec_boundaries,
        "total_discovered_pages": len(all_faulted_pages),
        "total_pe_pages": len(pe_faulted_pages),
        "total_guarded_heap_pages": len(guarded_heap_faulted_pages),
        "total_fetch_stubs": len(discovered_fetch_stubs),
        "error": None,
    }


def _build_per_call_reset_x86_stub(
    *,
    has_ptr_ret_stubs: bool,
    stub_ret_va: int,
    stub_ret_ptr_seeds: list[tuple[int, int]],
    stub_ret_vt_seeds: list[tuple[int, int]],
    mutable_pe_global_raw: dict[int, bytes],
) -> bytes:
    """Assemble a tiny x86-32 stub that resets `stub_ret_buf` (with its seeds) and mutable PE globals.

    Executed between individual function calls in multi-function shards so Unicorn matches
    `fixture_entry.cpp`'s per-call `win2win_reset_pe_globals(); win2win_reset_stub_ret_buf();`.
    """
    code = bytearray()
    code.append(0x57)  # push edi
    if has_ptr_ret_stubs:
        # Zero stub_ret_headroom (0x2fffd000, 0x1000B) + stub_ret_buf (0x2fffe000, 0x1000B)
        code += b"\xbf" + struct.pack("<I", stub_ret_va - 0x1000)  # mov edi, 0x2fffd000
        code += b"\xb9" + struct.pack("<I", 0x800)  # mov ecx, 0x800 (8192 bytes)
        code += b"\x31\xc0\xfc\xf3\xab"  # xor eax, eax; cld; rep stosd
        for dst_off, tgt_off in stub_ret_ptr_seeds:
            code += b"\xc7\x05" + struct.pack("<II", stub_ret_va + dst_off, stub_ret_va + tgt_off)
        for dst_off, s_va in stub_ret_vt_seeds:
            code += b"\xc7\x05" + struct.pack("<II", stub_ret_va + dst_off, s_va)
    for g_va, raw_bytes in sorted(mutable_pe_global_raw.items()):
        n = len(raw_bytes)
        if n >= 16 and (n % 4) == 0 and not any(raw_bytes):
            # Compact `rep stosd` zero-fill (15 bytes instead of 10*(n/4) bytes)
            code += b"\xbf" + struct.pack("<I", g_va & 0xFFFFFFFF)
            code += b"\xb9" + struct.pack("<I", n // 4)
            code += b"\x31\xc0\xfc\xf3\xab"
            continue
        off = 0
        while off + 4 <= n:
            val = struct.unpack_from("<I", raw_bytes, off)[0]
            code += b"\xc7\x05" + struct.pack("<II", (g_va + off) & 0xFFFFFFFF, val)
            off += 4
        while off < n:
            code += b"\xc6\x05" + struct.pack("<IB", (g_va + off) & 0xFFFFFFFF, raw_bytes[off])
            off += 1
    code += b"\x5f\xc3"  # pop edi; ret
    return bytes(code)


def emit_profile_from_decomp(
    decomp_data: dict[str, Any],
    *,
    image_path: Path,
    out_dir: Path,
    profile_name: str,
    manifest_data: dict[str, Any] | None = None,
    only_vas: set[int] | None = None,
    scratch_words: int = DEFAULT_SCRATCH_WORDS,
    zero_seed_scratch: bool = False,
    acyclic_ptr_seed: bool = False,
    lazy_page_probe: bool = False,
    full_pe_image: bool = False,
    enable_fetch_stubber: bool = True,
    callee_sigs: dict[int, int] | Path | str | None = None,
    guarded_heap_veh: bool | None = None,
    guarded_heap_fill: int = 0,
) -> dict[str, Any]:
    """Emit a `win2win.reconstruction-profile.v1` profile from Ghidra batch JSON."""
    pe, image_sha, image_base, text_va_base, text_va_end, iat_map = _load_pe_cached(image_path)
    resolved_callee_sigs: dict[int, int] | None = (
        load_callee_sigs(callee_sigs)
        if isinstance(callee_sigs, (Path, str))
        else callee_sigs
    )

    manifest_by_va: dict[int, dict[str, Any]] = {}
    if manifest_data and isinstance(manifest_data.get("functions"), list):
        for item in manifest_data["functions"]:
            manifest_by_va[parse_va(item["va"])] = item

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    emitted_funcs: list[dict[str, Any]] = []
    regions: dict[str, dict[str, Any]] = {}
    hpp_decls: list[str] = []
    cpp_defs: list[str] = []
    ext_callee_stubs: dict[str, dict[str, Any]] = {}
    ptr_returning_callees: set[str] = set()
    x86_ptr_ret_vas: set[int] = set()
    stub_ret_hop1_all: set[int] = set()
    stub_ret_hop2_all: set[int] = set()
    stub_ret_hop3_all: set[int] = set()
    stub_ret_vt_all: dict[int, int] = {}
    stub_ret_h2_vt_all: dict[int, int] = {}
    x86_only_stubs: dict[str, dict[str, Any]] = {}
    vtable_stubs: dict[str, dict[str, Any]] = {}
    profile_imports: dict[str, dict[str, Any]] = {}
    iat_stubs: dict[str, dict[str, Any]] = {}
    iat_ptr_ret_syms: set[str] = set()
    iat_ptr_ret_vas: set[int] = set()
    pe_data_globals: dict[str, str] = {}
    mutable_pe_globals: dict[str, tuple[str, str]] = {}
    ptr_pe_globals: dict[str, str] = {}
    iat_cpp_stubs: set[str] = set()
    _iat_skip_syms = frozenset({
        "memmove", "memcpy", "memset", "sqrt", "sin", "cos", "tan",
        "floor", "ceil", "fabs", "pow", "log", "exp", "abs",
    })
    pe_iat_sym_names: set[str] = set()
    for sym in iat_map.values():
        if "!" not in sym:
            continue
        raw_sym = sym.split("!", 1)[1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw_sym):
            pe_iat_sym_names.add(raw_sym)
        else:
            sanitized = re.sub(r"[^A-Za-z0-9_]", "_", raw_sym)
            if sanitized and sanitized[0].isdigit():
                sanitized = "_" + sanitized
            if sanitized and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", sanitized):
                pe_iat_sym_names.add(sanitized)
    pe_iat_sym_names -= _iat_skip_syms
    pe_data_pages: set[tuple[int, int]] = set()
    pe_bss_pages: set[tuple[int, int]] = set()
    needs_ext_stack = False

    raw_funcs = decomp_data.get("functions", ())
    funcs_iter = raw_funcs.values() if isinstance(raw_funcs, dict) else raw_funcs

    try:
        for fn in funcs_iter:
            if fn.get("status") != "ok" or not fn.get("decompiled_c"):
                continue
            va = parse_va(fn["va"])
            if only_vas is not None and va not in only_vas:
                continue

            m_entry = manifest_by_va.get(va, {})
            size = int(m_entry.get("size") or fn.get("size") or 0)
            if size <= 0:
                continue
            size = _repair_truncated_function_size(pe, image_base, text_va_end, va, size)

            rva = va - image_base
            raw_code = pe.get_data(rva, size)
            if len(raw_code) != size:
                continue

            c_name = f"ghidra_giant_{va:08x}"
            raw_ret_type = normalize_ghidra_type(str(fn.get("return_type") or "std::uint32_t"))
            ret_type = raw_ret_type
            # Avoid pointer returns in generic scalar harness; cast to uint32_t if needed.
            is_void = (ret_type == "void")
            was_ptr_ret = ret_type.endswith("*")
            if was_ptr_ret:
                ret_type = "std::uint32_t"

            raw_params = fn.get("params") or []
            calling_conv = str(fn.get("calling_convention") or "__cdecl")
            params_norm: list[tuple[str, str, bool, bool]] = []
            # Tuple: (cpp_type, name, is_ptr_like, is_reg_param)
            for p_idx, p in enumerate(raw_params):
                p_name = _sanitize_ident(str(p.get("name") or f"param_{p_idx + 1}"), f"param_{p_idx + 1}")
                p_type = normalize_ghidra_type(str(p.get("type") or "std::uint32_t"))
                storage = str(p.get("storage") or "").upper()
                is_reg = storage.startswith("ECX")
                is_ptr = p_type.endswith("*") or is_reg
                if is_ptr:
                    # Keep pointer params as typed `std::uint32_t*` or `std::uint8_t*`
                    if p_type == "void*":
                        p_type = "std::uint32_t*"
                    elif is_reg and p_type == "std::int32_t":
                        p_type = "std::intptr_t"
                    elif is_reg and p_type == "std::uint32_t":
                        p_type = "std::uintptr_t"
                if is_reg:
                    calling_conv = "__thiscall"
                params_norm.append((p_type, p_name, is_ptr, is_reg))

            norm_c = normalize_ghidra_c(str(fn["decompiled_c"]))
            body = _extract_body_from_decompiled_c(norm_c)
            body, promoted_regs = promote_implicit_reg_params(body, {pn for _, pn, _, _ in params_norm})
            for rt, rn, is_ptr_like in promoted_regs:
                params_norm.append((rt, rn, is_ptr_like, True))
                if rn == "in_ECX":
                    calling_conv = "__thiscall"
            body = zero_init_uninitialized_locals(body)
            body = materialize_ghidra_stack_slots(body)
            if pe_iat_sym_names:
                def _rewrite_iat_call(m_call: re.Match[str]) -> str:
                    sym_name = m_call.group(1)
                    if sym_name in pe_iat_sym_names:
                        iat_cpp_stubs.add(sym_name)
                        return f"win2win_iat_{sym_name}("
                    return m_call.group(0)

                body = re.sub(
                    r"(?<![A-Za-z0-9_:.])\b([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                    _rewrite_iat_call,
                    body,
                )
            ptr_param_names = {pn for pt, pn, _, _ in params_norm if pt.endswith("*")}
            body = widen_pointer_casts(body, ptr_param_names)
            body_lit_vas: set[int] = set()
            body = materialize_raw_pe_va_literals(
                body, pe, image_base, pe_data_globals, mutable_pe_globals, body_lit_vas
            )
            resolve_pe_data_globals(body, pe, image_base, pe_data_globals, mutable_pe_globals, ptr_pe_globals)
            if ptr_pe_globals:
                pg_alt = "|".join(re.escape(s) for s in sorted(ptr_pe_globals, key=len, reverse=True))
                body = re.sub(
                    rf"\(\s*std::int32_t\s*\)\s*({pg_alt})\b(?!\s*\[)",
                    r"win2win::ghidra_intrinsics::to_intptr(\1)",
                    body,
                )
                body = re.sub(
                    rf"\(\s*std::uint32_t\s*\)\s*({pg_alt})\b(?!\s*\[)",
                    r"win2win::ghidra_intrinsics::to_uintptr(\1)",
                    body,
                )
            body = normalize_pointer_to_int_stores(body, params_norm, ptr_pe_globals)
            body = normalize_pointer_comparisons(body)
            float_param_names = {pn for pt, pn, _, _ in params_norm if pt == "float"}
            body = rewrite_float_bit_casts(body, float_param_names)
            params_norm = promote_ptr_like_int_params(body, params_norm)
            if was_ptr_ret:
                body = wrap_pointer_returns_to_u32(body, safe_any_type=True)
            body_global_vas = {int(m.group(3), 16) for m in _PE_GLOBAL_SYM_RE.finditer(body)} | body_lit_vas
            _collect_pe_data_regions(
                pe, image_base, raw_code, va, body_global_vas, pe_data_pages, pe_bss_pages
            )
            if _needs_extended_stack(raw_code, va):
                needs_ext_stack = True
            live_in_ecx = _detect_live_in_ecx(raw_code, va)
            if (
                live_in_ecx
                and not any(pn == "in_ECX" or is_reg for _pt, pn, _ip, is_reg in params_norm)
                and re.search(r"\bextraout_ECX\b", body)
            ):
                # When `__chkstk` runs in the prologue, Ghidra often emits `extraout_ECX` instead
                # of `in_ECX`; bind `extraout_ECX` to an explicit `in_ECX` parameter so C++ matches x86.
                m_ex = re.search(
                    r"^([ \t]*)(?P<type>(?:std::[A-Za-z0-9_]+|void|char|bool|float|double)(?:\s*\*)*)\s*extraout_ECX\s*=\s*\{\}\s*;\s*$",
                    body,
                    re.MULTILINE,
                )
                if m_ex is not None:
                    ex_t = re.sub(r"\s+", "", m_ex.group("type"))
                    params_norm.append(("std::uintptr_t", "in_ECX", True, True))
                    calling_conv = "__thiscall"
                    if ex_t.endswith("*"):
                        init_expr = f"win2win::ghidra_intrinsics::ptr_cast<{ex_t}>(in_ECX)"
                    elif ex_t in ("std::int32_t", "std::intptr_t"):
                        init_expr = "win2win::ghidra_intrinsics::to_intptr(in_ECX)" if ex_t == "std::intptr_t" else "win2win::ghidra_intrinsics::to_i32(in_ECX)"
                    else:
                        init_expr = f"static_cast<{ex_t}>(in_ECX)"
                    body = (
                        body[: m_ex.start()]
                        + f"{m_ex.group(1)}{ex_t} extraout_ECX = {init_expr};"
                        + body[m_ex.end() :]
                    )
                    ptr_param_names.add("in_ECX")
            stack_ptr_indices: set[int] = set()
            s_idx = 0
            for _pt, _pn, is_ptr, is_reg in params_norm:
                if is_reg:
                    continue
                if is_ptr:
                    stack_ptr_indices.add(s_idx)
                s_idx += 2 if _pt in ("double", "std::uint64_t", "std::int64_t") else 1

            # Rewrite self-recursive Ghidra names (`FUN_<va>` / `func_0x<va>`) to `c_name`.
            body = re.sub(
                rf"\b(?:FUN_{va:08x}|func_0x{va:08x})\s*\(",
                f"{c_name}(",
                body,
                flags=re.IGNORECASE,
            )

            fn_ptr_ret_callees: set[str] = set()
            fn_ptr_ret_vas: set[int] = set()
            if zero_seed_scratch:
                fn_ptr_ret_callees = _detect_ptr_returning_callees(body)
                ptr_returning_callees |= fn_ptr_ret_callees
                for cn in fn_ptr_ret_callees:
                    m_va = re.search(r"([0-9a-fA-F]{6,8})$", cn)
                    if m_va:
                        fn_ptr_ret_vas.add(int(m_va.group(1), 16))

            x86_h1: list[int] = []
            x86_h2: list[int] = []
            x86_ptr_args: set[int] = set()
            x86_vtable_calls: list[tuple[int, int, int]] = []
            x86_ext: dict[str, Any] = {}
            if zero_seed_scratch:
                x86_h1, x86_h2, x86_ptr_args, x86_vtable_calls = _x86_discover_ptr_fields(
                    raw_code,
                    va,
                    has_ecx_ptr=(calling_conv == "__thiscall" or live_in_ecx),
                    ptr_stack_arg_indices=stack_ptr_indices,
                    ptr_ret_callee_vas=fn_ptr_ret_vas,
                    iat_map=iat_map,
                    out_ext=x86_ext,
                )
                x86_ptr_ret_vas |= set(x86_ext.get("discovered_ptr_ret_vas") or ())
                stub_ret_hop1_all |= set(x86_ext.get("stub_ret_hop1") or ())
                stub_ret_hop2_all |= set(x86_ext.get("stub_ret_hop2") or ())
                stub_ret_hop3_all |= set(x86_ext.get("stub_ret_hop3") or ())
                for voff, sb in (x86_ext.get("stub_ret_vtable_calls") or ()):
                    if voff not in stub_ret_vt_all:
                        stub_ret_vt_all[voff] = sb
                for voff, sb in (x86_ext.get("stub_ret_h2_vtable_calls") or ()):
                    if voff not in stub_ret_h2_vt_all:
                        stub_ret_h2_vt_all[voff] = sb
                if x86_ptr_args:
                    # Promote any 32-bit int/uint stack parameter that x86 dataflow proved is dereferenced
                    new_params: list[tuple[str, str, bool, bool]] = []
                    cur_s = 0
                    for pt, pn, is_ptr, is_reg in params_norm:
                        if not is_reg:
                            if not is_ptr and cur_s in x86_ptr_args and pt in ("std::int32_t", "std::uint32_t"):
                                pt = "std::intptr_t" if pt == "std::int32_t" else "std::uintptr_t"
                                is_ptr = True
                            cur_s += 2 if pt in ("double", "std::uint64_t", "std::int64_t") else 1
                        new_params.append((pt, pn, is_ptr, is_reg))
                    params_norm = new_params

            all_ptr_param_names = {pn for _pt, pn, is_ptr, _is_reg in params_norm if is_ptr}
            c_h1 = _extract_ptr_field_offsets(body, all_ptr_param_names) if zero_seed_scratch else []
            ptr_field_offsets = sorted(set(c_h1) | set(x86_h1))[:20]
            c_h2 = (
                _extract_hop2_ptr_field_offsets(body, all_ptr_param_names)
                if (zero_seed_scratch and ptr_field_offsets)
                else []
            )
            hop2_ptr_offsets = sorted(set(c_h2) | set(x86_h2))[:8] if ptr_field_offsets else []
            hop3_ptr_offsets = list(x86_ext.get("hop3_offsets") or ()) if hop2_ptr_offsets else []
            hop2_vtable_calls = list(x86_ext.get("hop2_vtable_calls") or ()) if hop2_ptr_offsets else []
            vtable_ptr_ret_keys = set(x86_ext.get("vtable_ptr_ret_keys") or ())

            for m_ext in _EXT_FUNC_CALL_RE.finditer(body):
                ext_name = m_ext.group(1)
                ext_hex = m_ext.group(2) or m_ext.group(3)
                ext_va = int(ext_hex, 16)
                if ext_va == va:
                    continue
                is_ptr_ret = bool(zero_seed_scratch and (ext_name in ptr_returning_callees or ext_va in x86_ptr_ret_vas))
                if is_ptr_ret:
                    ptr_returning_callees.add(ext_name)
                if ext_name not in ext_callee_stubs:
                    if _is_chkstk_callee(pe, image_base, ext_va):
                        ext_callee_stubs[ext_name] = {
                            "address": f"0x{ext_va:08x}",
                            "code_hex": "f7d801e083c00494ff20",
                            "preserve_eax": True,
                        }
                    else:
                        ext_callee_stubs[ext_name] = {
                            "address": f"0x{ext_va:08x}",
                            "return": "0x2fffe000" if is_ptr_ret else "0x0",
                            "stdcall_bytes": _detect_callee_stdcall_bytes(
                                pe, image_base, ext_va, callee_sigs=resolved_callee_sigs
                            ),
                        }
                elif is_ptr_ret and "code_hex" not in ext_callee_stubs[ext_name]:
                    ext_callee_stubs[ext_name]["return"] = "0x2fffe000"

            _collect_x86_direct_callees_and_iat(
                pe,
                image_base,
                text_va_base,
                text_va_end,
                raw_code,
                va,
                size,
                iat_map,
                ext_callee_stubs,
                x86_only_stubs,
                profile_imports,
                iat_stubs,
                zero_seed_scratch=zero_seed_scratch,
                iat_ptr_ret_syms=iat_ptr_ret_syms,
                iat_ptr_ret_vas=iat_ptr_ret_vas,
                callee_sigs=resolved_callee_sigs,
            )
            if zero_seed_scratch and x86_ptr_ret_vas:
                for stub_spec in x86_only_stubs.values():
                    if "address" in stub_spec and "code_hex" not in stub_spec:
                        if parse_va(stub_spec["address"]) in x86_ptr_ret_vas:
                            stub_spec["return"] = "0x2fffe000"

            param_sig = ", ".join(f"{pt} {pn}" for pt, pn, _, _ in params_norm)
            hpp_decls.append(f"{ret_type} __cdecl {c_name}({param_sig});")

            unused_guards = "\n".join(f"    (void){pn};" for _, pn, _, _ in params_norm)
            cpp_defs.append(
                f"// Guest VA: 0x{va:08x} | size: {size} bytes | Ghidra cc: {calling_conv}\n"
                f"{ret_type} __cdecl {c_name}({param_sig}) {{\n"
                + (f"{unused_guards}\n" if unused_guards else "")
                + f"{body}\n"
                f"}}\n"
            )

            if "ret_cleanup" in m_entry:
                cleanup = int(m_entry["ret_cleanup"])
            else:
                cleanup = _detect_callee_stdcall_bytes(
                    pe, image_base, va, callee_sigs=resolved_callee_sigs
                )
                if cleanup == 0 and Cs is not None:
                    # Scan full function body for `ret imm16` if function > 512 bytes.
                    md_ret = Cs(CS_ARCH_X86, CS_MODE_32)
                    md_ret.detail = True
                    ret_vals: set[int] = set()
                    for insn in md_ret.disasm(raw_code, va):
                        if insn.mnemonic == "ret":
                            if insn.operands and insn.operands[0].type == X86_OP_IMM:
                                val = int(insn.operands[0].imm)
                                if 0 <= val <= 128 and (val % 4) == 0:
                                    ret_vals.add(val)
                            else:
                                ret_vals.add(0)
                    if len(ret_vals) == 1:
                        cleanup = next(iter(ret_vals))
            if cleanup < 0:
                cleanup = 0
            expected_cleanup = 4 + cleanup

            is_narrow_ret = ret_type in (
                "std::uint8_t",
                "std::int8_t",
                "char",
                "bool",
                "std::uint16_t",
                "std::int16_t",
            )
            ptr_pnames_ret = {pn for _pt, pn, is_ptr, _ir in params_norm if is_ptr}
            returns_ptr_param = bool(
                ptr_pnames_ret
                and re.search(
                    rf"\breturn\s+(?:{'|'.join(re.escape(p) for p in sorted(ptr_pnames_ret, key=len, reverse=True))})\s*;",
                    body,
                )
            )
            skip_eax_extract = bool(is_void or was_ptr_ret or is_narrow_ret or returns_ptr_param)

            regions[c_name] = {
                "start": f"0x{va:08x}",
                "end": f"0x{va + size:08x}",
                "sha256": sha256_hex(raw_code),
            }
            emitted_funcs.append({
                "va": va,
                "name": c_name,
                "size": size,
                "ret_type": ret_type,
                "is_void": is_void,
                "was_ptr_ret": was_ptr_ret,
                "skip_eax_extract": skip_eax_extract,
                "params": params_norm,
                "calling_convention": calling_conv,
                "live_in_ecx": live_in_ecx,
                "ptr_field_offsets": ptr_field_offsets,
                "hop2_ptr_offsets": hop2_ptr_offsets,
                "hop3_ptr_offsets": hop3_ptr_offsets,
                "vtable_calls": x86_vtable_calls,
                "hop2_vtable_calls": hop2_vtable_calls,
                "vtable_ptr_ret_keys": vtable_ptr_ret_keys,
                "expected_cleanup": expected_cleanup,
            })
        # Snapshot initial PE bytes for mutable PE globals before closing PE (for Accelerator #3).
        mutable_pe_global_raw: dict[int, bytes] = {}
        if mutable_pe_globals:
            mapped_pe_pages: set[int] = set()
            for lo, hi in pe_data_pages:
                for p in range(lo & ~0xFFF, ((max(lo + 1, hi) - 1) & ~0xFFF) + 0x1000, 0x1000):
                    mapped_pe_pages.add(p)
            for lo, hi in pe_bss_pages:
                for p in range(lo & ~0xFFF, ((max(lo + 1, hi) - 1) & ~0xFFF) + 0x1000, 0x1000):
                    mapped_pe_pages.add(p)
            writable_secs = [
                (s_lo, s_virt_hi)
                for s_lo, _s_raw_hi, s_virt_hi, is_w in _get_pe_data_sections(pe, image_base)
                if is_w
            ]
            for sym, (kind, _init_val) in mutable_pe_globals.items():
                m_g = _PE_GLOBAL_SYM_RE.fullmatch(sym)
                m_lit = _PE_LIT_SYM_RE.fullmatch(sym) if m_g is None else None
                if m_g is not None:
                    g_prefix = m_g.group(2)
                    g_va = int(m_g.group(3), 16)
                    g_len = 64 if kind == "buf64" else (8 if g_prefix == "dRam" else 4)
                elif m_lit is not None:
                    g_va = int(m_lit.group(1), 16)
                    if kind.startswith("lit_zero_"):
                        g_len = int(kind[len("lit_zero_"):])
                    elif kind.startswith("lit_buf_"):
                        g_len = int(kind[len("lit_buf_"):])
                    else:
                        g_len = 256
                else:
                    continue
                if not any(s_lo <= g_va and (g_va + g_len) <= s_vhi for s_lo, s_vhi in writable_secs):
                    continue
                g_rva = g_va - image_base
                if g_rva < 0:
                    continue
                first_p = g_va & ~0xFFF
                last_p = (g_va + g_len - 1) & ~0xFFF
                if first_p not in mapped_pe_pages or last_p not in mapped_pe_pages:
                    continue
                raw_g = _read_pe_bytes_or_bss(pe, g_rva, g_len)
                if raw_g is not None and len(raw_g) == g_len:
                    mutable_pe_global_raw[g_va] = raw_g
    finally:
        pe.close()

    # Emit <profile_name>.hpp (Phase-2 width-clean!)
    hpp_path = out_dir / f"{profile_name}.hpp"
    hpp_lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace win2win::recovered {",
        "",
        'extern "C" {',
        "",
        *hpp_decls,
        "",
        '} // extern "C"',
        "",
        "} // namespace win2win::recovered",
        "",
    ]
    hpp_path.write_text("\n".join(hpp_lines), encoding="utf-8")

    # Precompute pointer-field sub-struct seeds (up to 3 hops), vtable stub slots (1st & 2nd hop),
    # and `stub_ret_buf` (0x2fffe000) acyclic 2-level + vtable seeds when `zero_seed_scratch` is active.
    buf_va = 0x30000000
    per_fn_words = int(scratch_words)
    per_fn_bytes = per_fn_words * 4
    num_funcs = max(1, len(emitted_funcs))
    buf_words = per_fn_words * num_funcs
    buf_size = buf_words * 4

    per_fn_ptr_seeds: list[list[tuple[int, int]]] = []
    # Each entry: (slot_byte_off_in_fn_buf, stub_va, returns_ptr)
    per_fn_vtable_seeds: list[list[tuple[int, int, bool]]] = []
    vtable_stub_by_key: dict[tuple[int, bool], int] = {}
    vtable_stub_base = 0x2FFFC000

    def _get_vtable_stub_va(stdcall_b: int, returns_ptr: bool) -> int:
        key = (stdcall_b, returns_ptr)
        if key not in vtable_stub_by_key:
            stub_va = vtable_stub_base + len(vtable_stub_by_key) * 16
            vtable_stub_by_key[key] = stub_va
            name_prefix = "vtable_ptr_noop" if returns_ptr else "vtable_noop"
            vtable_stubs[f"{name_prefix}_s{stdcall_b}"] = {
                "address": f"0x{stub_va:08x}",
                "return": "0x2fffe000" if returns_ptr else "0x0",
                "stdcall_bytes": stdcall_b,
            }
        return vtable_stub_by_key[key]

    any_vtable_ptr_ret = False
    for fn in emitted_funcs:
        seeds: list[tuple[int, int]] = []
        vt_seeds: list[tuple[int, int, bool]] = []
        if zero_seed_scratch and per_fn_bytes >= 0x4000:
            hop2_buf_off = per_fn_bytes - 0x1000
            leaf_off = per_fn_bytes - 0x800
            max_sub_slots = max(0, (hop2_buf_off - 0x1000) // 0x200)
            hop2_offs = fn.get("hop2_ptr_offsets") or []
            hop3_offs = fn.get("hop3_ptr_offsets") or []
            vt_ptr_ret_keys = fn.get("vtable_ptr_ret_keys") or set()
            ptr_off_to_sub: dict[int, int] = {}
            for slot_idx, field_off in enumerate(fn["ptr_field_offsets"][:max_sub_slots]):
                sub_off = 0x1000 + slot_idx * 0x200
                ptr_off_to_sub[field_off] = sub_off
                seeds.append((field_off, sub_off))
                for h2_off in hop2_offs:
                    seeds.append((sub_off + h2_off, hop2_buf_off))
            for h3_off in hop3_offs:
                seeds.append((hop2_buf_off + h3_off, leaf_off))
            for ptr_off, v_off, stdcall_b in (fn.get("vtable_calls") or ()):
                sub_off = ptr_off_to_sub.get(ptr_off)
                if sub_off is None:
                    continue
                ret_ptr = (ptr_off, v_off) in vt_ptr_ret_keys
                if ret_ptr:
                    any_vtable_ptr_ret = True
                vt_seeds.append((sub_off + v_off, _get_vtable_stub_va(stdcall_b, ret_ptr), ret_ptr))
            for v_off, stdcall_b in (fn.get("hop2_vtable_calls") or ()):
                ret_ptr = ("HOP2", v_off) in vt_ptr_ret_keys
                if ret_ptr:
                    any_vtable_ptr_ret = True
                vt_seeds.append((hop2_buf_off + v_off, _get_vtable_stub_va(stdcall_b, ret_ptr), ret_ptr))
        per_fn_ptr_seeds.append(seeds)
        per_fn_vtable_seeds.append(vt_seeds)

    has_ptr_ret_stubs = bool(
        zero_seed_scratch
        and (
            any(name in ptr_returning_callees for name in ext_callee_stubs)
            or bool(x86_ptr_ret_vas)
            or bool(iat_ptr_ret_syms)
            or bool(iat_ptr_ret_vas)
            or any_vtable_ptr_ret
        )
    )
    stub_ret_va = 0x2FFFE000
    stub_ret_sub_off = 0x800
    stub_ret_leaf_off = 0xC00
    stub_ret_h3_off = 0xE00
    stub_ret_ptr_seeds: list[tuple[int, int]] = []
    stub_ret_vt_seeds: list[tuple[int, int]] = []
    if has_ptr_ret_stubs:
        for s1_off in sorted(stub_ret_hop1_all):
            stub_ret_ptr_seeds.append((s1_off, stub_ret_sub_off))
        for s2_off in sorted(stub_ret_hop2_all):
            stub_ret_ptr_seeds.append((stub_ret_sub_off + s2_off, stub_ret_leaf_off))
        for s3_off in sorted(stub_ret_hop3_all):
            stub_ret_ptr_seeds.append((stub_ret_leaf_off + s3_off, stub_ret_h3_off))
        for v_off, stdcall_b in sorted(stub_ret_vt_all.items()):
            stub_ret_vt_seeds.append((stub_ret_sub_off + v_off, _get_vtable_stub_va(stdcall_b, False)))
        for v_off, stdcall_b in sorted(stub_ret_h2_vt_all.items()):
            stub_ret_vt_seeds.append((stub_ret_leaf_off + v_off, _get_vtable_stub_va(stdcall_b, False)))

    # Emit <profile_name>.cpp (MSVC /W4 /WX clean!)
    cpp_path = out_dir / f"{profile_name}.cpp"
    stub_helper_lines: list[str] = []
    if ext_callee_stubs or pe_data_globals or has_ptr_ret_stubs or iat_cpp_stubs:
        stub_helper_lines.append("namespace {")
        if has_ptr_ret_stubs:
            stub_helper_lines.extend([
                "struct StubRetStorage {",
                "    std::uint32_t headroom[128];",
                "    std::uint8_t data[4096];",
                "};",
                "[[maybe_unused]] static StubRetStorage g_stub_ret_blk = {};",
                "[[maybe_unused]] static std::uint8_t* const g_stub_ret_buf = g_stub_ret_blk.data;",
            ])
            if stub_ret_vt_seeds:
                stub_helper_lines.append("[[maybe_unused]] static std::uint32_t __cdecl stub_ret_vtable_noop(...) noexcept { return 0u; }")
        ordered_pe_globals = sorted(
            pe_data_globals,
            key=lambda s: (0 if s.startswith("pe_lit_") else 1, s),
        )
        for sym in ordered_pe_globals:
            stub_helper_lines.append(pe_data_globals[sym])
            if sym in mutable_pe_globals:
                m_kind, m_init = mutable_pe_globals[sym]
                if m_kind == "buf64":
                    stub_helper_lines.append(
                        f"[[maybe_unused]] static const std::uint8_t {sym}_init[64] = {{{m_init}}};"
                    )
                elif m_kind.startswith("lit_buf_"):
                    lit_n = int(m_kind[len("lit_buf_"):])
                    stub_helper_lines.append(
                        f"[[maybe_unused]] static const std::uint8_t {sym}_init[{lit_n}] = {{{m_init}}};"
                    )
        for ext_name in sorted(ext_callee_stubs):
            if zero_seed_scratch and ext_name in ptr_returning_callees:
                stub_helper_lines.append(
                    f"[[maybe_unused]] inline std::uintptr_t {ext_name}(...) noexcept "
                    "{ return reinterpret_cast<std::uintptr_t>(g_stub_ret_buf); }"
                )
            else:
                stub_helper_lines.append(
                    f"[[maybe_unused]] inline std::uint32_t {ext_name}(...) noexcept {{ return 0u; }}"
                )
        for iat_sym in sorted(iat_cpp_stubs):
            if zero_seed_scratch and iat_sym in iat_ptr_ret_syms:
                stub_helper_lines.append(
                    f"[[maybe_unused]] inline std::uintptr_t win2win_iat_{iat_sym}(...) noexcept "
                    "{ return reinterpret_cast<std::uintptr_t>(g_stub_ret_buf); }"
                )
            else:
                stub_helper_lines.append(
                    f"[[maybe_unused]] inline std::uint32_t win2win_iat_{iat_sym}(...) noexcept {{ return 0u; }}"
                )
        stub_helper_lines.append("} // namespace")
        profile_ns = "profile_" + re.sub(r"[^A-Za-z0-9_]", "_", profile_name)
        ns_helper_lines: list[str] = []
        if mutable_pe_globals:
            ns_helper_lines.append("void __cdecl win2win_reset_pe_globals() noexcept {")
            for sym in sorted(mutable_pe_globals):
                kind, init_val = mutable_pe_globals[sym]
                if kind == "buf64":
                    ns_helper_lines.append(f"    std::memcpy({sym}_buf, {sym}_init, 64u);")
                elif kind.startswith("lit_buf_"):
                    lit_n = int(kind[len("lit_buf_"):])
                    ns_helper_lines.append(f"    std::memcpy({sym}, {sym}_init, {lit_n}u);")
                elif kind.startswith("lit_zero_"):
                    lit_n = int(kind[len("lit_zero_"):])
                    ns_helper_lines.append(f"    std::memset({sym}, 0, {lit_n}u);")
                else:
                    ns_helper_lines.append(f"    {sym} = {init_val};")
            ns_helper_lines.append("}")
        if has_ptr_ret_stubs:
            reset_body: list[str] = [
                "    volatile std::uint32_t* hr = g_stub_ret_blk.headroom;",
                "    for (std::size_t i = 0u; i < 128u; ++i) { hr[i] = 0u; }",
                "    volatile std::uint8_t* p = g_stub_ret_blk.data;",
                "    for (std::size_t i = 0u; i < sizeof(g_stub_ret_blk.data); ++i) { p[i] = 0u; }",
            ]
            if stub_ret_ptr_seeds or stub_ret_vt_seeds:
                for dst_off, tgt_off in stub_ret_ptr_seeds:
                    reset_body.append(
                        f"    {{ const std::uint32_t v = win2win::ghidra_intrinsics::to_u32(g_stub_ret_buf + {tgt_off}u); "
                        f"std::memcpy(g_stub_ret_buf + {dst_off}u, &v, sizeof(v)); }}"
                    )
                for dst_off, _stub_va in stub_ret_vt_seeds:
                    reset_body.append(
                        f"    {{ const std::uint32_t v = win2win::ghidra_intrinsics::to_u32(&stub_ret_vtable_noop); "
                        f"std::memcpy(g_stub_ret_buf + {dst_off}u, &v, sizeof(v)); }}"
                    )
            ns_helper_lines.append("void __cdecl win2win_reset_stub_ret_buf() noexcept {")
            ns_helper_lines.extend(reset_body)
            ns_helper_lines.append("}")
            if any_vtable_ptr_ret:
                ns_helper_lines.append(
                    "std::uintptr_t __cdecl win2win_vtable_ptr_stub(...) noexcept "
                    "{ return reinterpret_cast<std::uintptr_t>(g_stub_ret_buf); }"
                )
        if ns_helper_lines:
            stub_helper_lines.append(f"namespace win2win::recovered::{profile_ns} {{")
            stub_helper_lines.extend(ns_helper_lines)
            stub_helper_lines.append(f"}} // namespace win2win::recovered::{profile_ns}")
        stub_helper_lines.append("")
    cpp_lines = [
        f'#include "{profile_name}.hpp"',
        "",
        "#include <cmath>",
        "#include <cstdint>",
        "#include <cstring>",
        "#include <type_traits>",
        "#if defined(_M_IX86) || defined(_M_X64) || defined(__SSE2__)",
        "#include <emmintrin.h>",
        "#endif",
        "",
        GHIDRA_INTRINSICS_CPP.strip(),
        "",
        *stub_helper_lines,
        "namespace win2win::recovered {",
        "",
        'extern "C" {',
        "",
        "#ifdef _MSC_VER",
        "#pragma warning(push)",
        "#pragma warning(disable: 4018 4101 4102 4146 4189 4244 4245 4305 4308 4309 4319 4389 4554 4702 4723 4805)",
        "#endif",
        "",
        *cpp_defs,
        "#ifdef _MSC_VER",
        "#pragma warning(pop)",
        "#endif",
        "",
        '} // extern "C"',
        "",
        "} // namespace win2win::recovered",
        "",
    ]
    cpp_path.write_text("\n".join(cpp_lines), encoding="utf-8")

    # Accelerator #3: Per-function state reset between calls in multi-function shards.
    per_call_reset_va = 0x2FFF0000
    has_per_call_reset = bool(
        len(emitted_funcs) > 1 and (bool(mutable_pe_global_raw) or has_ptr_ret_stubs)
    )
    per_call_reset_stub: dict[str, Any] | None = None
    if has_per_call_reset:
        reset_code = _build_per_call_reset_x86_stub(
            has_ptr_ret_stubs=has_ptr_ret_stubs,
            stub_ret_va=stub_ret_va,
            stub_ret_ptr_seeds=stub_ret_ptr_seeds,
            stub_ret_vt_seeds=stub_ret_vt_seeds,
            mutable_pe_global_raw=mutable_pe_global_raw,
        )
        per_call_reset_stub = {
            "address": f"0x{per_call_reset_va:08x}",
            "code_hex": reset_code.hex(),
            "preserve_eax": True,
        }

    # Emit deterministic 3-scenario profile.json + matching fixture_entry.cpp
    scenarios: list[dict[str, Any]] = []
    extract: list[dict[str, Any]] = []
    void_extract_word_off = 256 if (zero_seed_scratch and acyclic_ptr_seed and per_fn_bytes >= 0x4000) else 0
    for idx, fn in enumerate(emitted_funcs):
        if not fn["skip_eax_extract"]:
            # When per-call reset stubs are interleaved before each call `idx > 0`,
            # real function `idx` sits at call_returns index `2 * idx`.
            call_ret_idx = (idx * 2) if has_per_call_reset else idx
            extract.append({"kind": "call_return", "index": call_ret_idx})
    if not extract:
        seeded_words_fn0 = {off // 4 for off in (emitted_funcs[0]["ptr_field_offsets"] if emitted_funcs else ())}
        while any((void_extract_word_off + k) in seeded_words_fn0 for k in range(4)):
            void_extract_word_off += 4
        extract.append({
            "kind": "buffer_u32",
            "name": "scratch_buf",
            "offset": void_extract_word_off * 4,
            "count": 4,
        })

    for sc_idx in range(3):
        calls_spec: list[dict[str, Any]] = []
        mem_writes: list[dict[str, Any]] = []
        base_seed = [0x11223344, 0x55667788, 0x99AABBCC][sc_idx]
        step_seed = [0x01020305, 0x070B0D11, 0x13171D1F][sc_idx]
        if not zero_seed_scratch:
            for f_idx in range(num_funcs):
                fn_buf_va = buf_va + f_idx * per_fn_bytes
                for w in range(16):
                    val = (base_seed + w * step_seed) & 0xFFFFFFFF
                    mem_writes.append({"va": f"0x{fn_buf_va + w * 4:08x}", "width": 4, "value": f"0x{val:08x}"})
        else:
            if acyclic_ptr_seed and per_fn_bytes >= 0x4000:
                for f_idx in range(num_funcs):
                    fn_buf_va = buf_va + f_idx * per_fn_bytes
                    for w in range(256):
                        mem_writes.append({
                            "va": f"0x{fn_buf_va + w * 4:08x}",
                            "width": 4,
                            "value": f"0x{fn_buf_va + 0x1000:08x}",
                        })
                    for w in range(256):
                        mem_writes.append({
                            "va": f"0x{fn_buf_va + 0x1000 + w * 4:08x}",
                            "width": 4,
                            "value": f"0x{fn_buf_va + 0x2000:08x}",
                        })
            for f_idx, seeds in enumerate(per_fn_ptr_seeds):
                fn_buf_va = buf_va + f_idx * per_fn_bytes
                for field_off, sub_off in seeds:
                    mem_writes.append({
                        "va": f"0x{fn_buf_va + field_off:08x}",
                        "width": 4,
                        "value": f"0x{fn_buf_va + sub_off:08x}",
                    })
            for f_idx, vt_seeds in enumerate(per_fn_vtable_seeds):
                fn_buf_va = buf_va + f_idx * per_fn_bytes
                for slot_off, stub_va, _ret_ptr in vt_seeds:
                    mem_writes.append({
                        "va": f"0x{fn_buf_va + slot_off:08x}",
                        "width": 4,
                        "value": f"0x{stub_va:08x}",
                    })
            for dst_off, tgt_off in stub_ret_ptr_seeds:
                mem_writes.append({
                    "va": f"0x{stub_ret_va + dst_off:08x}",
                    "width": 4,
                    "value": f"0x{stub_ret_va + tgt_off:08x}",
                })
            for dst_off, stub_va in stub_ret_vt_seeds:
                mem_writes.append({
                    "va": f"0x{stub_ret_va + dst_off:08x}",
                    "width": 4,
                    "value": f"0x{stub_va:08x}",
                })

        for f_idx, fn in enumerate(emitted_funcs):
            if has_per_call_reset and f_idx > 0:
                calls_spec.append({
                    "entry": f"0x{per_call_reset_va:08x}",
                    "args": [],
                    "expected_cleanup": 4,
                    "count": 65536,
                })
            fn_buf_va = buf_va + f_idx * per_fn_bytes
            call_args: list[str] = []
            for p_idx, (pt, _pn, is_ptr, is_reg) in enumerate(fn["params"]):
                if is_reg:
                    continue
                if is_ptr:
                    call_args.append(f"0x{fn_buf_va:08x}")
                else:
                    arg_val = ((sc_idx * 3 + p_idx + 1) & 0x0F)
                    if pt == "float":
                        f_bits = struct.unpack("<I", struct.pack("<f", float(arg_val)))[0]
                        call_args.append(f"0x{f_bits:08x}")
                    elif pt == "double":
                        d_lo, d_hi = struct.unpack("<II", struct.pack("<d", float(arg_val)))
                        call_args.append(f"0x{d_lo:08x}")
                        call_args.append(f"0x{d_hi:08x}")
                    elif pt in ("std::uint64_t", "std::int64_t"):
                        call_args.append(f"0x{arg_val:08x}")
                        call_args.append("0x00000000")
                    else:
                        if pt in ("std::uint8_t", "std::int8_t", "char", "bool"):
                            arg_val &= 0xFF
                        elif pt in ("std::uint16_t", "std::int16_t"):
                            arg_val &= 0xFFFF
                        call_args.append(f"0x{arg_val:08x}")
            call_obj: dict[str, Any] = {
                "entry": f"0x{fn['va']:08x}",
                "args": call_args,
                "expected_cleanup": fn["expected_cleanup"],
                "count": 65536,
            }
            if fn["calling_convention"] == "__thiscall" or fn.get("live_in_ecx"):
                call_obj["ecx"] = f"0x{fn_buf_va:08x}"
            calls_spec.append(call_obj)

        scenarios.append({
            "name": f"scenario_{sc_idx}",
            "memory_writes": mem_writes,
            "calls": calls_spec,
        })

    # Emit fixture_entry.cpp (finalized after lazy_page_probe so PeImageBridge & VEH mirror all discovered pages)
    use_guarded_heap_veh = (
        bool(guarded_heap_veh)
        if guarded_heap_veh is not None
        else bool(lazy_page_probe or full_pe_image)
    )
    gh_fill_byte = int(guarded_heap_fill) & 0xFF
    no_scalar_returns = all(fn["skip_eax_extract"] for fn in emitted_funcs)
    record_len = 4 if no_scalar_returns else max(1, sum(1 for fn in emitted_funcs if not fn["skip_eax_extract"]))

    def _build_fixture_calls(*, use_pe_bridge: bool, use_gh_veh: bool) -> list[str]:
        calls: list[str] = []
        for f_idx, fn in enumerate(emitted_funcs):
            if mutable_pe_globals:
                calls.append("    win2win_reset_pe_globals();")
            if use_pe_bridge:
                calls.append("    pe_image_bridge_reset();")
            if use_gh_veh:
                calls.append("    guarded_heap_reset();")
            if has_ptr_ret_stubs:
                calls.append("    win2win_reset_stub_ret_buf();")
            fn_scratch_expr = "g_scratch" if f_idx == 0 else f"(g_scratch + {f_idx * per_fn_words}u)"
            arg_exprs: list[str] = []
            for p_idx, (pt, _pn, is_ptr, _is_reg) in enumerate(fn["params"]):
                if is_ptr:
                    if pt.endswith("*"):
                        arg_exprs.append(f"reinterpret_cast<{pt}>({fn_scratch_expr})")
                    else:
                        arg_exprs.append(f"static_cast<{pt}>(reinterpret_cast<std::uintptr_t>({fn_scratch_expr}))")
                else:
                    base_expr = f"scenario_arg(scenario, {f_idx}u, {p_idx}u)"
                    if pt in ("std::uint8_t", "std::int8_t", "char"):
                        arg_exprs.append(f"static_cast<{pt}>({base_expr} & 0xFFu)")
                    elif pt == "bool":
                        arg_exprs.append(f"(({base_expr} & 0xFFu) != 0u)")
                    elif pt in ("std::uint16_t", "std::int16_t"):
                        arg_exprs.append(f"static_cast<{pt}>({base_expr} & 0xFFFFu)")
                    else:
                        arg_exprs.append(f"static_cast<{pt}>({base_expr})")
            call_str = f"{fn['name']}({', '.join(arg_exprs)})"
            if fn["skip_eax_extract"]:
                calls.append(f"    {call_str};" if fn["is_void"] else f"    (void){call_str};")
            else:
                calls.append(f"    g_record[out_idx++] = static_cast<std::uint32_t>({call_str});")

        if no_scalar_returns:
            calls.extend([
                "    for (std::size_t i = 0u; i < 4u; ++i) {",
                f"        g_record[out_idx++] = g_scratch[{void_extract_word_off}u + i];",
                "    }",
            ])
        return calls

    ptr_seed_lines: list[str] = []
    has_vtable_seeds = False
    if zero_seed_scratch:
        if has_ptr_ret_stubs:
            ptr_seed_lines.append("    win2win_reset_stub_ret_buf();")
        if acyclic_ptr_seed and per_fn_bytes >= 0x4000:
            ptr_seed_lines.extend([
                f"    for (std::size_t f = 0u; f < {num_funcs}u; ++f) {{",
                f"        const std::size_t base_w = f * {per_fn_words}u;",
                "        const std::uint32_t l1 = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_scratch + base_w + 1024u));",
                "        const std::uint32_t l2 = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(g_scratch + base_w + 2048u));",
                "        for (std::size_t w = 0u; w < 256u; ++w) {",
                "            g_scratch[base_w + w] = l1;",
                "            g_scratch[base_w + 1024u + w] = l2;",
                "        }",
                "    }",
            ])
        for f_idx, seeds in enumerate(per_fn_ptr_seeds):
            base_w = f_idx * per_fn_words
            for field_off, sub_off in seeds:
                field_w = base_w + (field_off // 4)
                sub_w = base_w + (sub_off // 4)
                ptr_seed_lines.append(
                    f"    g_scratch[{field_w}u] = static_cast<std::uint32_t>("
                    f"reinterpret_cast<std::uintptr_t>(g_scratch + {sub_w}u));"
                )
        for f_idx, vt_seeds in enumerate(per_fn_vtable_seeds):
            base_w = f_idx * per_fn_words
            for slot_off, _stub_va, ret_ptr in vt_seeds:
                slot_w = base_w + (slot_off // 4)
                if ret_ptr:
                    ptr_seed_lines.append(
                        f"    g_scratch[{slot_w}u] = static_cast<std::uint32_t>("
                        "reinterpret_cast<std::uintptr_t>(&win2win_vtable_ptr_stub));"
                    )
                else:
                    has_vtable_seeds = True
                    ptr_seed_lines.append(
                        f"    g_scratch[{slot_w}u] = static_cast<std::uint32_t>("
                        "reinterpret_cast<std::uintptr_t>(&vtable_noop_stub));"
                    )

    seed_block = (
        ("\n".join(["    (void)scenario;", *ptr_seed_lines]) if ptr_seed_lines else "    (void)scenario;")
        if zero_seed_scratch
        else f"""    std::uint32_t base_seed = 0x11223344u;
    std::uint32_t step_seed = 0x01020305u;
    if (scenario == 1) {{
        base_seed = 0x55667788u;
        step_seed = 0x070B0D11u;
    }} else if (scenario == 2) {{
        base_seed = 0x99AABBCCu;
        step_seed = 0x13171D1Fu;
    }}
    for (std::size_t f = 0u; f < {num_funcs}u; ++f) {{
        for (std::size_t w = 0u; w < 16u; ++w) {{
            g_scratch[f * {per_fn_words}u + w] = base_seed + static_cast<std::uint32_t>(w) * step_seed;
        }}
    }}"""
    )

    profile_ns = "profile_" + re.sub(r"[^A-Za-z0-9_]", "_", profile_name)
    ext_decls: list[str] = []
    if mutable_pe_globals:
        ext_decls.append("void __cdecl win2win_reset_pe_globals() noexcept;")
    if has_ptr_ret_stubs:
        ext_decls.append("void __cdecl win2win_reset_stub_ret_buf() noexcept;")
    if any_vtable_ptr_ret:
        ext_decls.append("std::uintptr_t __cdecl win2win_vtable_ptr_stub(...) noexcept;")
    ext_decls_block = (
        f"namespace win2win::recovered::{profile_ns} {{\n"
        + "\n".join(ext_decls)
        + f"\n}} // namespace win2win::recovered::{profile_ns}\n"
        + f"using namespace win2win::recovered::{profile_ns};\n\n"
    ) if ext_decls else ""
    pe_globals_reset_call = (
        "    win2win_reset_pe_globals();\n"
        if (mutable_pe_globals and not emitted_funcs)
        else ""
    )

    def _render_fixture_cpp(
        *,
        pe_bridge_block: str = "",
        use_pe_bridge: bool = False,
        gh_veh_block: str = "",
        use_gh_veh: bool = False,
        lazy_fetch_lines: list[str] | None = None,
    ) -> str:
        f_calls = _build_fixture_calls(use_pe_bridge=use_pe_bridge, use_gh_veh=use_gh_veh)
        fetch_prefix = ("\n".join(lazy_fetch_lines) + "\n") if lazy_fetch_lines else ""
        bridge_init_call = "    pe_image_bridge_init();\n" if use_pe_bridge else ""
        bridge_teardown_call = "    pe_image_bridge_teardown();\n" if use_pe_bridge else ""
        gh_init_call = "    guarded_heap_init();\n" if use_gh_veh else ""
        gh_teardown_call = "    guarded_heap_teardown();\n" if use_gh_veh else ""
        pe_bridge_empty_reset = (
            "    pe_image_bridge_reset();\n"
            if (use_pe_bridge and not emitted_funcs)
            else ""
        )
        gh_empty_reset = (
            "    guarded_heap_reset();\n"
            if (use_gh_veh and not emitted_funcs)
            else ""
        )
        return f"""#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "{profile_name}.hpp"

using namespace win2win::recovered;

{ext_decls_block}namespace {{

struct ScratchStorage {{
    std::uint32_t headroom[128];
    std::uint32_t data[{buf_words}];
}};
ScratchStorage g_scratch_blk;
std::uint32_t* const g_scratch = g_scratch_blk.data;
{fetch_prefix}std::uint32_t g_record[{record_len}];
{"std::uint32_t __cdecl vtable_noop_stub(...) { return 0u; }" if has_vtable_seeds else ""}

{pe_bridge_block}{gh_veh_block}void emit_u32_buffer(HANDLE out, const std::uint32_t* data, std::size_t count) {{
    DWORD written = 0;
    const DWORD bytes = static_cast<DWORD>(count * sizeof(std::uint32_t));
    if (!WriteFile(out, data, bytes, &written, nullptr) || written != bytes) {{
        ExitProcess(2u);
    }}
}}

std::uint32_t scenario_arg(int scenario, std::uint32_t func_idx, std::uint32_t arg_idx) {{
    (void)func_idx;
    return (static_cast<std::uint32_t>(scenario) * 3u + arg_idx + 1u) & 0x0Fu;
}}

void run_scenario(HANDLE out, int scenario) {{
{pe_globals_reset_call}{pe_bridge_empty_reset}{gh_empty_reset}    volatile std::uint32_t* headroom_init = g_scratch_blk.headroom;
    for (std::size_t i = 0u; i < 128u; ++i) {{
        headroom_init[i] = 0u;
    }}
    volatile std::uint32_t* scratch_init = g_scratch;
    for (std::size_t i = 0u; i < {buf_words}u; ++i) {{
        scratch_init[i] = 0u;
    }}
{seed_block}

    std::size_t out_idx = 0u;
{chr(10).join(f_calls)}
    emit_u32_buffer(out, g_record, out_idx);
}}

}} // namespace

#if defined(_MSC_VER) && defined(_M_IX86)
extern "C" double __cdecl _except1(
    unsigned long, int, double, double, unsigned long) {{
    return 0.0;
}}
#pragma function(memset, memcpy)
extern "C" void* __cdecl memset(void* dst, int val, std::size_t n) {{
    volatile unsigned char* p = static_cast<volatile unsigned char*>(dst);
    const unsigned char b = static_cast<unsigned char>(val & 0xFF);
    for (std::size_t i = 0u; i < n; ++i) {{
        p[i] = b;
    }}
    return dst;
}}
extern "C" void* __cdecl memcpy(void* dst, const void* src, std::size_t n) {{
    volatile unsigned char* d = static_cast<volatile unsigned char*>(dst);
    const volatile unsigned char* s = static_cast<const volatile unsigned char*>(src);
    for (std::size_t i = 0u; i < n; ++i) {{
        d[i] = s[i];
    }}
    return dst;
}}
#endif

extern "C" void __stdcall fixture_start() {{
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out == nullptr || out == INVALID_HANDLE_VALUE) {{
        ExitProcess(1u);
    }}
{bridge_init_call}{gh_init_call}    run_scenario(out, 0);
    run_scenario(out, 1);
    run_scenario(out, 2);
{gh_teardown_call}{bridge_teardown_call}    ExitProcess(0u);
}}
"""

    profile_buffers: dict[str, dict[str, Any]] = {
        "scratch_headroom": {
            "va": f"0x{buf_va - 0x1000:08x}",
            "size": "0x1000",
            "fill": 0,
        },
        "scratch_buf": {
            "va": f"0x{buf_va:08x}",
            "size": f"0x{buf_size:x}",
            "fill": 0,
        },
    }
    if has_ptr_ret_stubs:
        profile_buffers["stub_ret_headroom"] = {
            "va": "0x2fffd000",
            "size": "0x1000",
            "fill": 0,
        }
        profile_buffers["stub_ret_buf"] = {
            "va": "0x2fffe000",
            "size": "0x1000",
            "fill": 0,
        }
    if needs_ext_stack:
        profile_buffers["stack_pad_lo"] = {
            "va": "0x30fe3000",
            "size": "0x20000",
            "fill": 0,
        }
        profile_buffers["stack_pad_hi"] = {
            "va": "0x31004000",
            "size": "0x4000",
            "fill": 0,
        }
    if pe_bss_pages:
        sorted_bss = sorted(pe_bss_pages)
        merged_bss: list[tuple[int, int]] = []
        for lo, hi in sorted_bss:
            if merged_bss and lo <= merged_bss[-1][1]:
                merged_bss[-1] = (merged_bss[-1][0], max(merged_bss[-1][1], hi))
            else:
                merged_bss.append((lo, hi))
        for b_idx, (lo, hi) in enumerate(merged_bss):
            profile_buffers[f"pe_bss_{b_idx}"] = {
                "va": f"0x{lo:08x}",
                "size": f"0x{hi - lo:x}",
                "fill": 0,
            }

    profile_obj: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "name": profile_name,
        "image_sha256": image_sha,
        "ordered_slots": [],
        "regions": regions,
        "buffers": profile_buffers,
        "build": {
            "sources": [f"{profile_name}.cpp", "fixture_entry.cpp"],
            "entry_symbol": "fixture_start",
        },
        "extract": extract,
        "scenarios": scenarios,
        "metadata": {
            "generator": "ghidra_batch_giant.py",
            "tool_version": decomp_data.get("tool_version", "unknown"),
            "function_count": len(emitted_funcs),
        },
    }
    if profile_imports:
        profile_obj["imports"] = profile_imports
    pe_section_bounds = _pe_section_boundaries(pe, image_base)
    if pe_data_pages:
        # Merge adjacent/overlapping 4KB data pages within the same PE section
        # (never merging across PE section boundaries because pefile.PE.get_data()
        # clamps reads to the first section's raw size).
        merged = _coalesce_ranges(list(pe_data_pages), section_boundaries=pe_section_bounds)
        profile_obj["data_regions"] = {
            f"pe_data_{idx}": {"start": f"0x{lo:08x}", "end": f"0x{hi:08x}"}
            for idx, (lo, hi) in enumerate(merged)
        }
    all_stubs: dict[str, dict[str, Any]] = {}
    all_stubs.update(ext_callee_stubs)
    all_stubs.update(x86_only_stubs)
    all_stubs.update(vtable_stubs)
    all_stubs.update(iat_stubs)
    if per_call_reset_stub is not None:
        all_stubs["win2win_per_call_reset"] = per_call_reset_stub
    if all_stubs:
        profile_obj["stubs"] = all_stubs
    if has_per_call_reset:
        reset_bufs: list[str] = []
        if has_ptr_ret_stubs:
            reset_bufs.extend(["stub_ret_headroom", "stub_ret_buf"])
        if mutable_pe_global_raw:
            reset_bufs.append("pe_globals")
        profile_obj["reset_buffers"] = reset_bufs

    lazy_pages_discovered = 0
    lazy_fetch_stubs_discovered = 0
    guarded_heap_pages_discovered = 0
    lazy_fetch_mirror_lines: list[str] = []
    if (lazy_page_probe or full_pe_image) and emitted_funcs:
        pe_probe, _s, _ib, _tb, _te, _iat = _load_pe_cached(image_path)
        try:
            probe_res = discover_lazy_unmapped_pages(
                pe_probe,
                profile_obj,
                full_pe_image=full_pe_image,
                enable_fetch_stubber=enable_fetch_stubber,
                callee_sigs=resolved_callee_sigs,
                guarded_heap_fill=gh_fill_byte,
            )
            if probe_res.get("ok") and (
                probe_res.get("total_discovered_pages", 0) > 0
                or probe_res.get("total_fetch_stubs", 0) > 0
            ):
                apply_lazy_pages_to_profile(profile_obj, probe_res)
                lazy_pages_discovered = int(probe_res.get("total_discovered_pages", 0))
                lazy_fetch_stubs_discovered = int(probe_res.get("total_fetch_stubs", 0))
                guarded_heap_pages_discovered = int(probe_res.get("total_guarded_heap_pages", 0))
                if lazy_fetch_stubs_discovered > 0:
                    # Mirror dynamically auto-stubbed fetch targets cleanly in fixture_entry.cpp.
                    fetch_specs = probe_res.get("fetch_stubs") or {}
                    lazy_fetch_mirror_lines = [
                        "[[maybe_unused]] std::uint32_t __cdecl win2win_lazy_fetch_noop(...) noexcept { return 0u; }",
                        "// Auto-stubbed UC_HOOK_MEM_FETCH_UNMAPPED targets: "
                        + ", ".join(
                            f"0x{va_k:08x}(ret {int(sp.get('stdcall_bytes', 0))}, {sp.get('call_kind', '?')})"
                            for va_k, sp in sorted(fetch_specs.items())
                        ),
                    ]
        finally:
            pe_probe.close()

    # Wave 57A #1: Emit in-process PeImageBridge native fixture mirror when full_pe_image=True
    pe_bridge_block = ""
    pe_bridge_slices = 0
    if full_pe_image:
        pe_bridge_block, pe_bridge_slices = _build_pe_image_bridge_cpp(pe, image_base, profile_obj)
    use_pe_bridge = pe_bridge_slices > 0

    # Wave 57A #4: Emit symmetrical VEH guarded-heap pool in fixture_entry.cpp
    gh_veh_block = _build_guarded_heap_veh_cpp(fill_byte=gh_fill_byte) if use_guarded_heap_veh else ""

    fixture_cpp = _render_fixture_cpp(
        pe_bridge_block=pe_bridge_block,
        use_pe_bridge=use_pe_bridge,
        gh_veh_block=gh_veh_block,
        use_gh_veh=use_guarded_heap_veh,
        lazy_fetch_lines=lazy_fetch_mirror_lines,
    )
    (out_dir / "fixture_entry.cpp").write_text(fixture_cpp, encoding="utf-8")

    (out_dir / "profile.json").write_text(
        json.dumps(profile_obj, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "profile_name": profile_name,
        "out_dir": str(out_dir),
        "function_count": len(emitted_funcs),
        "functions": [f["name"] for f in emitted_funcs],
        "lazy_pages_discovered": lazy_pages_discovered,
        "lazy_fetch_stubs_discovered": lazy_fetch_stubs_discovered,
        "guarded_heap_pages_discovered": guarded_heap_pages_discovered,
        "pe_image_bridge_slices": pe_bridge_slices,
        "guarded_heap_veh_enabled": use_guarded_heap_veh,
        "mutable_pe_global_count": len(mutable_pe_globals),
        "per_call_reset_enabled": has_per_call_reset,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--select-giants", action="store_true", help="Scan PE32 and write giant-function batch manifest")
    mode.add_argument("--run-ghidra", action="store_true", help="Run single-JVM headless Ghidra batch decompilation")
    mode.add_argument("--emit-from-decomp", action="store_true", help="Normalize Ghidra JSON and emit reconstruction profile")

    parser.add_argument("--image", type=Path, required=True, help="Target Win32 PE32 binary")
    parser.add_argument("--out", type=Path, help="Output JSON path (for --select-giants / --run-ghidra)")
    parser.add_argument("--out-dir", type=Path, help="Output profile directory (for --emit-from-decomp)")
    parser.add_argument("--profiles-dir", type=Path, default=DEFAULT_PROFILES_DIR, help="Existing profiles dir to exclude")
    parser.add_argument("--no-exclude-profiles", action="store_true", help="Do not exclude existing profiles")
    parser.add_argument("--exclude-vas-json", type=Path, action="append", default=[], help="Extra VA/census JSON to exclude")
    parser.add_argument("--min-size", type=int, default=500, help="Minimum giant function size in bytes (default: 500)")
    parser.add_argument("--max-size", type=int, default=DEFAULT_MAX_SIZE, help="Maximum giant function size in bytes (default: 1048576)")
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of functions to select")
    parser.add_argument("--leaf-only", action="store_true", help="Select only pure leaf giant functions")
    parser.add_argument("--max-callees", type=int, default=None, help="Maximum direct callees (and 0 indirect calls)")

    parser.add_argument("--manifest", type=Path, help="Batch manifest JSON path")
    parser.add_argument("--va-list", type=Path, help="Plain VA list or manifest JSON path for --run-ghidra")
    parser.add_argument("--project-dir", type=Path, help="Persistent Ghidra project directory")
    parser.add_argument("--ghidra-home", type=Path, default=None, help="Ghidra installation directory")
    parser.add_argument("--headless", type=Path, default=None, help="Explicit analyzeHeadless(.bat) path")
    parser.add_argument("--per-func-timeout", type=int, default=DEFAULT_PER_FUNC_TIMEOUT, help="Per-function decompiler timeout in seconds (default: 120)")
    parser.add_argument("--batch-timeout", type=int, default=600, help="Overall headless Ghidra timeout in seconds")
    parser.add_argument("--threads", type=int, default=8, help="Parallel DecompInterface worker threads inside Ghidra JVM (default: 8)")
    parser.add_argument("--decomp-cache", type=Path, default=None, help="Persistent VA-keyed decompilation cache JSON to read/merge on disk")
    parser.add_argument("--from-cache", type=Path, default=None, help="Load cached decompilations directly from disk without launching Java/Ghidra")

    parser.add_argument("--decomp", type=Path, help="Ghidra batch decomp JSON path for --emit-from-decomp")
    parser.add_argument("--profile-name", type=str, default="engine_ghidra_giant_0", help="Profile name to emit")
    parser.add_argument("--scratch-words", type=int, default=DEFAULT_SCRATCH_WORDS, help="Per-function scratch buffer size in 32-bit words (default: 4096 = 16 KiB)")
    parser.add_argument("--zero-seed-scratch", action="store_true", help="Leave scratch buffer zero-initialized instead of pattern-seeding")
    parser.add_argument("--acyclic-ptr-seed", action="store_true", help="Fallback acyclic 2-level pointer seeding (L0->L1->L2->NULL) over scratch_buf")
    parser.add_argument("--lazy-page-probe", action="store_true", help="Run UC_HOOK_MEM_UNMAPPED probe to auto-discover missing PE data/BSS pages")
    parser.add_argument("--full-pe-image", action="store_true", help="Unlimited PE-section page auto-mapping in lazy probe (eliminates PE unmapped faults)")
    parser.add_argument("--callee-sigs", type=Path, default=None, help="Verified VA->ret_cleanup oracle JSON (e.g. callee_sigs_249.json)")
    args = parser.parse_args(argv)

    if args.select_giants:
        if args.out is None:
            parser.error("--select-giants requires --out <manifest.json>")
        manifest = select_giant_functions(
            args.image,
            profiles_dir=None if args.no_exclude_profiles else args.profiles_dir,
            exclude_vas_paths=args.exclude_vas_json,
            min_size=args.min_size,
            max_size=args.max_size,
            limit=args.limit,
            leaf_only=args.leaf_only,
            max_callees=args.max_callees,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(
            f"Giant census ({manifest['image']}): {manifest['giant_count']} unrecovered giants "
            f"[{manifest['min_size']}..{manifest['max_size']}B] "
            f"(leaf={manifest['leaf_giant_count']}, bounded_call={manifest['bounded_call_giant_count']}, "
            f"selected={manifest['selected_count']}, buckets={manifest['size_buckets']})"
        )
        return 0

    if args.run_ghidra:
        va_input = args.manifest or args.va_list
        if args.from_cache is not None:
            if args.out is None:
                parser.error("--run-ghidra --from-cache requires --out <decomp.json>")
            cache_data = load_decomp_cache(args.from_cache)
            only_vas = set(_extract_vas_from_va_list(va_input)) if va_input is not None else None
            report = cache_to_decomp_data(cache_data, only_vas=only_vas)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(
                f"Ghidra {report.get('tool_version', '?')} batch (from-cache): "
                f"loaded {report.get('decompiled_count', 0)}/{report.get('count', 0)} "
                f"from {args.from_cache} -> {args.out}"
            )
            return 0
        if va_input is None or args.out is None or args.project_dir is None:
            parser.error("--run-ghidra requires --manifest/--va-list, --out, and --project-dir")
        report, proj_mode = run_ghidra_batch(
            args.image,
            va_input,
            args.out,
            project_dir=args.project_dir,
            ghidra_home=args.ghidra_home,
            headless=args.headless,
            per_func_timeout=args.per_func_timeout,
            batch_timeout=args.batch_timeout,
            threads=args.threads,
            decomp_cache_path=args.decomp_cache,
        )
        print(
            f"Ghidra {report.get('tool_version', '?')} batch ({proj_mode}, threads={report.get('threads', args.threads)}): "
            f"decompiled {report.get('decompiled_count', 0)}/{report.get('count', 0)} "
            f"(failed={report.get('failed_count', 0)}, elapsed_ms={report.get('elapsed_ms', '?')}) -> {args.out}"
        )
        return 0

    if args.emit_from_decomp:
        if (args.decomp is None and args.from_cache is None) or args.out_dir is None:
            parser.error("--emit-from-decomp requires (--decomp or --from-cache) and --out-dir")
        manifest_data = json.loads(args.manifest.read_bytes()) if args.manifest else None
        if args.from_cache is not None:
            cache_data = load_decomp_cache(args.from_cache)
            only_vas = (
                {parse_va(fn["va"]) for fn in manifest_data.get("functions", ())}
                if (manifest_data and isinstance(manifest_data.get("functions"), list))
                else None
            )
            decomp_data = cache_to_decomp_data(cache_data, only_vas=only_vas)
        else:
            decomp_data = json.loads(args.decomp.read_bytes())
        summary = emit_profile_from_decomp(
            decomp_data,
            image_path=args.image,
            out_dir=args.out_dir,
            profile_name=args.profile_name,
            manifest_data=manifest_data,
            scratch_words=args.scratch_words,
            zero_seed_scratch=args.zero_seed_scratch,
            acyclic_ptr_seed=args.acyclic_ptr_seed,
            lazy_page_probe=args.lazy_page_probe,
            full_pe_image=args.full_pe_image,
            callee_sigs=args.callee_sigs,
        )
        print(
            f"Emitted profile '{summary['profile_name']}' with {summary['function_count']} "
            f"functions -> {summary['out_dir']}"
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
