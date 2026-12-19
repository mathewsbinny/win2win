#!/usr/bin/env python3
"""Clean-room cross-platform CMake, toolchain, SIMD, and SDL3 bridge emitter.

Emits portable CMake toolchains, `CMakePresets.json`, a header-only 128-bit
SIMD abstraction (`win2win_simd_portable.hpp`), an optional SDL3/Vulkan/Metal
window + swapchain + audio ring-buffer bridge (`sdl3_backend_stub.hpp`), and a
SHA-256 verified manifest (`win2win.cross-platform-export.v1`).

Supported target profiles:
  - windows-x64   : MSVC/Clang-cl, x86_64-pc-windows-msvc, D3D11, /HIGHENTROPYVA
  - windows-arm64 : MSVC/Clang-cl, aarch64-pc-windows-msvc, /MACHINE:ARM64, D3D11 + NEON
  - linux-x64     : Clang/GCC, x86_64-unknown-linux-gnu, POSIX + SDL3 + Vulkan (SteamOS/Deck)
  - macos-arm64   : Apple Clang, arm64-apple-darwin, POSIX + SDL3 + Metal/MoltenVK
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Sequence

SCHEMA_VERSION = "win2win.cross-platform-export.v1"

SUPPORTED_TARGETS: dict[str, dict[str, Any]] = {
    "windows-x64": {
        "name": "windows-x64",
        "triple": "x86_64-pc-windows-msvc",
        "system_name": "Windows",
        "system_processor": "AMD64",
        "compiler_family": "msvc/clang-cl",
        "graphics_backend": "d3d11",
        "window_backend": "win32",
        "audio_backend": "wasapi",
        "simd_backend": "sse2",
        "pointer_width": 64,
        "compile_definitions": [
            "WIN2WIN_TARGET_WINDOWS_X64=1",
            "WIN2WIN_BACKEND_D3D11=1",
            "WIN32_LEAN_AND_MEAN",
            "NOMINMAX",
        ],
        "compile_options": [
            "/std:c++20",
            "/W4",
            "/permissive-",
            "/Zc:__cplusplus",
        ],
        "link_options": [
            "/MACHINE:X64",
            "/HIGHENTROPYVA",
            "/DYNAMICBASE",
            "/NXCOMPAT",
        ],
        "description": "Windows x64 (MSVC/Clang-cl, D3D11 backend, /HIGHENTROPYVA, SSE2)",
    },
    "windows-arm64": {
        "name": "windows-arm64",
        "triple": "aarch64-pc-windows-msvc",
        "system_name": "Windows",
        "system_processor": "ARM64",
        "compiler_family": "msvc/clang-cl",
        "graphics_backend": "d3d11",
        "window_backend": "win32",
        "audio_backend": "wasapi",
        "simd_backend": "neon",
        "pointer_width": 64,
        "compile_definitions": [
            "WIN2WIN_TARGET_WINDOWS_ARM64=1",
            "WIN2WIN_BACKEND_D3D11=1",
            "WIN32_LEAN_AND_MEAN",
            "NOMINMAX",
        ],
        "compile_options": [
            "/std:c++20",
            "/W4",
            "/permissive-",
            "/Zc:__cplusplus",
        ],
        "link_options": [
            "/MACHINE:ARM64",
            "/HIGHENTROPYVA",
            "/DYNAMICBASE",
            "/NXCOMPAT",
        ],
        "description": "Windows ARM64 (MSVC/Clang-cl, /MACHINE:ARM64, D3D11 + ARM64 NEON/portable SIMD)",
    },
    "linux-x64": {
        "name": "linux-x64",
        "triple": "x86_64-unknown-linux-gnu",
        "system_name": "Linux",
        "system_processor": "x86_64",
        "compiler_family": "clang/gcc",
        "graphics_backend": "vulkan",
        "window_backend": "sdl3-posix",
        "audio_backend": "sdl3-posix",
        "simd_backend": "sse2",
        "pointer_width": 64,
        "compile_definitions": [
            "WIN2WIN_TARGET_LINUX_X64=1",
            "WIN2WIN_BACKEND_VULKAN=1",
            "WIN2WIN_PLATFORM_POSIX=1",
        ],
        "compile_options": [
            "-std=c++20",
            "-Wall",
            "-Wextra",
            "-msse2",
            "-fPIE",
        ],
        "link_options": [
            "-pie",
            "-pthread",
            "-ldl",
        ],
        "description": "Linux x64 (Clang/GCC, POSIX + SDL3 + Vulkan backend, SteamOS / Steam Deck ready)",
    },
    "macos-arm64": {
        "name": "macos-arm64",
        "triple": "arm64-apple-darwin",
        "system_name": "Darwin",
        "system_processor": "arm64",
        "compiler_family": "apple-clang",
        "graphics_backend": "metal-moltenvk",
        "window_backend": "sdl3-posix",
        "audio_backend": "sdl3-coreaudio",
        "simd_backend": "neon",
        "pointer_width": 64,
        "compile_definitions": [
            "WIN2WIN_TARGET_MACOS_ARM64=1",
            "WIN2WIN_BACKEND_METAL=1",
            "WIN2WIN_PLATFORM_POSIX=1",
        ],
        "compile_options": [
            "-std=c++20",
            "-Wall",
            "-Wextra",
            "-arch",
            "arm64",
        ],
        "link_options": [
            "-arch",
            "arm64",
            "-framework",
            "Metal",
            "-framework",
            "CoreAudio",
            "-framework",
            "Cocoa",
        ],
        "description": "macOS ARM64 (Apple Clang, POSIX + SDL3 + Metal/MoltenVK backend, Apple Silicon)",
    },
}


def _normalize_targets(targets: Sequence[str] | None) -> list[str]:
    """Validate and deduplicate target names while preserving order."""
    if targets is None:
        return list(SUPPORTED_TARGETS.keys())
    resolved: list[str] = []
    for raw in targets:
        for item in raw.split(","):
            name = item.strip()
            if not name:
                continue
            if name not in SUPPORTED_TARGETS:
                valid = ", ".join(SUPPORTED_TARGETS.keys())
                raise ValueError(f"Unsupported target '{name}'. Supported targets: {valid}")
            if name not in resolved:
                resolved.append(name)
    if not resolved:
        raise ValueError("At least one target profile must be specified.")
    return resolved


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render_toolchain_cmake(target: str, project_name: str = "win2win_reconstructed") -> str:
    """Render a CMake toolchain file for a single supported target profile."""
    if target not in SUPPORTED_TARGETS:
        valid = ", ".join(SUPPORTED_TARGETS.keys())
        raise ValueError(f"Unsupported target '{target}'. Supported targets: {valid}")
    profile = SUPPORTED_TARGETS[target]

    lines: list[str] = [
        f"# Auto-generated by win2win cross_platform_emitter ({SCHEMA_VERSION})",
        f"# Project : {project_name}",
        f"# Target  : {profile['name']} ({profile['triple']})",
        f"# Profile : {profile['description']}",
        "",
        f'set(CMAKE_SYSTEM_NAME "{profile["system_name"]}")',
        f'set(CMAKE_SYSTEM_PROCESSOR "{profile["system_processor"]}")',
        "",
        f'set(WIN2WIN_TARGET_PROFILE "{profile["name"]}" CACHE STRING "Win2Win target profile")',
        f'set(WIN2WIN_TARGET_TRIPLE "{profile["triple"]}" CACHE STRING "Win2Win target triple")',
        f'set(WIN2WIN_GRAPHICS_BACKEND "{profile["graphics_backend"]}" CACHE STRING "Win2Win graphics backend")',
        f'set(WIN2WIN_WINDOW_BACKEND "{profile["window_backend"]}" CACHE STRING "Win2Win window backend")',
        f'set(WIN2WIN_AUDIO_BACKEND "{profile["audio_backend"]}" CACHE STRING "Win2Win audio backend")',
        f'set(WIN2WIN_SIMD_BACKEND "{profile["simd_backend"]}" CACHE STRING "Win2Win SIMD backend")',
        "",
        "set(CMAKE_CXX_STANDARD 20 CACHE STRING \"C++ standard\")",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON CACHE BOOL \"Require C++20\")",
        "set(CMAKE_CXX_EXTENSIONS OFF CACHE BOOL \"Disable compiler-specific C++ extensions\")",
        "",
    ]

    if target == "windows-x64":
        lines.extend(
            [
                "if(NOT DEFINED CMAKE_C_COMPILER)",
                "  set(CMAKE_C_COMPILER \"cl\" CACHE STRING \"C compiler (MSVC or clang-cl)\")",
                "endif()",
                "if(NOT DEFINED CMAKE_CXX_COMPILER)",
                "  set(CMAKE_CXX_COMPILER \"cl\" CACHE STRING \"C++ compiler (MSVC or clang-cl)\")",
                "endif()",
                "add_compile_definitions(WIN2WIN_TARGET_WINDOWS_X64=1 WIN2WIN_BACKEND_D3D11=1 WIN32_LEAN_AND_MEAN NOMINMAX)",
                "add_compile_options(/std:c++20 /W4 /permissive- /Zc:__cplusplus)",
                "add_link_options(/MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE /NXCOMPAT)",
            ]
        )
    elif target == "windows-arm64":
        lines.extend(
            [
                "if(NOT DEFINED CMAKE_C_COMPILER)",
                "  set(CMAKE_C_COMPILER \"cl\" CACHE STRING \"C compiler (MSVC or clang-cl)\")",
                "endif()",
                "if(NOT DEFINED CMAKE_CXX_COMPILER)",
                "  set(CMAKE_CXX_COMPILER \"cl\" CACHE STRING \"C++ compiler (MSVC or clang-cl)\")",
                "endif()",
                "set(CMAKE_GENERATOR_PLATFORM \"ARM64\" CACHE STRING \"Target platform\")",
                "add_compile_definitions(WIN2WIN_TARGET_WINDOWS_ARM64=1 WIN2WIN_BACKEND_D3D11=1 WIN32_LEAN_AND_MEAN NOMINMAX)",
                "add_compile_options(/std:c++20 /W4 /permissive- /Zc:__cplusplus)",
                "add_link_options(/MACHINE:ARM64 /HIGHENTROPYVA /DYNAMICBASE /NXCOMPAT)",
            ]
        )
    elif target == "linux-x64":
        lines.extend(
            [
                "if(NOT DEFINED CMAKE_C_COMPILER)",
                "  set(CMAKE_C_COMPILER \"clang\" CACHE STRING \"C compiler (Clang or GCC)\")",
                "endif()",
                "if(NOT DEFINED CMAKE_CXX_COMPILER)",
                "  set(CMAKE_CXX_COMPILER \"clang++\" CACHE STRING \"C++ compiler (Clang or GCC)\")",
                "endif()",
                "option(WIN2WIN_USE_SDL3 \"Enable SDL3 + Vulkan window/audio backend\" ON)",
                "add_compile_definitions(WIN2WIN_TARGET_LINUX_X64=1 WIN2WIN_BACKEND_VULKAN=1 WIN2WIN_PLATFORM_POSIX=1)",
                "add_compile_options(-std=c++20 -Wall -Wextra -msse2 -fPIE)",
                "add_link_options(-pie -pthread -ldl)",
                "set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)",
                "set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)",
                "set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)",
            ]
        )
    elif target == "macos-arm64":
        lines.extend(
            [
                "set(CMAKE_OSX_ARCHITECTURES \"arm64\" CACHE STRING \"Apple Silicon architecture\")",
                "set(CMAKE_OSX_DEPLOYMENT_TARGET \"13.0\" CACHE STRING \"Minimum macOS deployment target\")",
                "if(NOT DEFINED CMAKE_C_COMPILER)",
                "  set(CMAKE_C_COMPILER \"clang\" CACHE STRING \"Apple Clang C compiler\")",
                "endif()",
                "if(NOT DEFINED CMAKE_CXX_COMPILER)",
                "  set(CMAKE_CXX_COMPILER \"clang++\" CACHE STRING \"Apple Clang C++ compiler\")",
                "endif()",
                "option(WIN2WIN_USE_SDL3 \"Enable SDL3 + Metal/MoltenVK backend\" ON)",
                "add_compile_definitions(WIN2WIN_TARGET_MACOS_ARM64=1 WIN2WIN_BACKEND_METAL=1 WIN2WIN_PLATFORM_POSIX=1)",
                "add_compile_options(-std=c++20 -Wall -Wextra -arch arm64)",
                "add_link_options(-arch arm64 -framework Metal -framework CoreAudio -framework Cocoa)",
            ]
        )

    lines.append("")
    return "\n".join(lines)


def render_cmake_presets(
    project_name: str = "win2win_reconstructed",
    targets: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Render a CMakePresets.json structure with configure + build presets."""
    selected = _normalize_targets(targets)
    configure_presets: list[dict[str, Any]] = []
    build_presets: list[dict[str, Any]] = []

    for target in selected:
        profile = SUPPORTED_TARGETS[target]
        cfg_name = f"{target}-release"
        configure_presets.append(
            {
                "name": cfg_name,
                "displayName": f"{project_name} ({target} Release)",
                "description": profile["description"],
                "generator": "Ninja",
                "binaryDir": f"${{sourceDir}}/build/{cfg_name}",
                "toolchainFile": f"${{sourceDir}}/cmake/toolchains/{target}.cmake",
                "cacheVariables": {
                    "CMAKE_BUILD_TYPE": "Release",
                    "CMAKE_CXX_STANDARD": "20",
                    "WIN2WIN_PROJECT_NAME": project_name,
                    "WIN2WIN_TARGET_PROFILE": target,
                    "WIN2WIN_TARGET_TRIPLE": profile["triple"],
                    "WIN2WIN_GRAPHICS_BACKEND": profile["graphics_backend"],
                },
            }
        )
        build_presets.append(
            {
                "name": f"build-{cfg_name}",
                "displayName": f"Build {project_name} ({target} Release)",
                "configurePreset": cfg_name,
                "configuration": "Release",
            }
        )

    return {
        "version": 6,
        "cmakeMinimumRequired": {
            "major": 3,
            "minor": 24,
            "patch": 0,
        },
        "configurePresets": configure_presets,
        "buildPresets": build_presets,
    }


def render_portable_simd_header() -> str:
    """Render `include/runtime/win2win_simd_portable.hpp` (SSE2 / NEON / C++20 scalar)."""
    return r"""#pragma once

// Portable 128-bit float4 / int4 SIMD abstraction emitted by win2win.
// Backends:
//   - x86 / x64      : SSE2 (<xmmintrin.h> / <emmintrin.h>)
//   - ARM64 / AArch64: NEON (<arm_neon.h>)
//   - Fallback       : Portable C++20 scalar (or -DWIN2WIN_SIMD_FORCE_SCALAR=1)

#include <cstdint>
#include <cstring>

#if defined(WIN2WIN_SIMD_FORCE_SCALAR) && WIN2WIN_SIMD_FORCE_SCALAR
  #define WIN2WIN_SIMD_BACKEND_SCALAR 1
  #define WIN2WIN_SIMD_BACKEND_SSE2 0
  #define WIN2WIN_SIMD_BACKEND_NEON 0
#elif defined(__aarch64__) || defined(_M_ARM64)
  #include <arm_neon.h>
  #define WIN2WIN_SIMD_BACKEND_SCALAR 0
  #define WIN2WIN_SIMD_BACKEND_SSE2 0
  #define WIN2WIN_SIMD_BACKEND_NEON 1
#elif defined(__x86_64__) || defined(_M_X64) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
  #include <xmmintrin.h>
  #include <emmintrin.h>
  #define WIN2WIN_SIMD_BACKEND_SCALAR 0
  #define WIN2WIN_SIMD_BACKEND_SSE2 1
  #define WIN2WIN_SIMD_BACKEND_NEON 0
#else
  #define WIN2WIN_SIMD_BACKEND_SCALAR 1
  #define WIN2WIN_SIMD_BACKEND_SSE2 0
  #define WIN2WIN_SIMD_BACKEND_NEON 0
#endif

namespace win2win::simd {

inline constexpr const char* backend_name() noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return "sse2";
#elif WIN2WIN_SIMD_BACKEND_NEON
    return "neon";
#else
    return "scalar";
#endif
}

struct alignas(16) f32x4 {
#if WIN2WIN_SIMD_BACKEND_SSE2
    __m128 v;
#elif WIN2WIN_SIMD_BACKEND_NEON
    float32x4_t v;
#else
    float lane[4];
#endif
};

struct alignas(16) i32x4 {
#if WIN2WIN_SIMD_BACKEND_SSE2
    __m128i v;
#elif WIN2WIN_SIMD_BACKEND_NEON
    int32x4_t v;
#else
    std::int32_t lane[4];
#endif
};

// ---------------------------------------------------------------------------
// f32x4 operations
// ---------------------------------------------------------------------------

inline f32x4 load(const float* ptr) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_loadu_ps(ptr)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vld1q_f32(ptr)};
#else
    f32x4 out{};
    std::memcpy(out.lane, ptr, sizeof(out.lane));
    return out;
#endif
}

inline void store(float* ptr, f32x4 a) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    _mm_storeu_ps(ptr, a.v);
#elif WIN2WIN_SIMD_BACKEND_NEON
    vst1q_f32(ptr, a.v);
#else
    std::memcpy(ptr, a.lane, sizeof(a.lane));
#endif
}

inline f32x4 make_f32x4(float x, float y, float z, float w) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_set_ps(w, z, y, x)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    const float tmp[4] = {x, y, z, w};
    return f32x4{vld1q_f32(tmp)};
#else
    return f32x4{{x, y, z, w}};
#endif
}

inline f32x4 splat_f32(float s) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_set1_ps(s)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vdupq_n_f32(s)};
#else
    return f32x4{{s, s, s, s}};
#endif
}

inline f32x4 add(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_add_ps(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vaddq_f32(a.v, b.v)};
#else
    return f32x4{{
        a.lane[0] + b.lane[0],
        a.lane[1] + b.lane[1],
        a.lane[2] + b.lane[2],
        a.lane[3] + b.lane[3],
    }};
#endif
}

inline f32x4 sub(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_sub_ps(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vsubq_f32(a.v, b.v)};
#else
    return f32x4{{
        a.lane[0] - b.lane[0],
        a.lane[1] - b.lane[1],
        a.lane[2] - b.lane[2],
        a.lane[3] - b.lane[3],
    }};
#endif
}

inline f32x4 mul(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_mul_ps(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vmulq_f32(a.v, b.v)};
#else
    return f32x4{{
        a.lane[0] * b.lane[0],
        a.lane[1] * b.lane[1],
        a.lane[2] * b.lane[2],
        a.lane[3] * b.lane[3],
    }};
#endif
}

inline f32x4 div(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_div_ps(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vdivq_f32(a.v, b.v)};
#else
    return f32x4{{
        a.lane[0] / b.lane[0],
        a.lane[1] / b.lane[1],
        a.lane[2] / b.lane[2],
        a.lane[3] / b.lane[3],
    }};
#endif
}

inline f32x4 min(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_min_ps(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vminq_f32(a.v, b.v)};
#else
    return f32x4{{
        a.lane[0] < b.lane[0] ? a.lane[0] : b.lane[0],
        a.lane[1] < b.lane[1] ? a.lane[1] : b.lane[1],
        a.lane[2] < b.lane[2] ? a.lane[2] : b.lane[2],
        a.lane[3] < b.lane[3] ? a.lane[3] : b.lane[3],
    }};
#endif
}

inline f32x4 max(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return f32x4{_mm_max_ps(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return f32x4{vmaxq_f32(a.v, b.v)};
#else
    return f32x4{{
        a.lane[0] > b.lane[0] ? a.lane[0] : b.lane[0],
        a.lane[1] > b.lane[1] ? a.lane[1] : b.lane[1],
        a.lane[2] > b.lane[2] ? a.lane[2] : b.lane[2],
        a.lane[3] > b.lane[3] ? a.lane[3] : b.lane[3],
    }};
#endif
}

// Pairwise dot4: computes (a0*b0 + a1*b1) + (a2*b2 + a3*b3) identically
// across SSE2, NEON, and C++20 scalar backends for bit-exact parity.
inline float dot4(f32x4 a, f32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    const __m128 prod = _mm_mul_ps(a.v, b.v);
    const __m128 shuf = _mm_shuffle_ps(prod, prod, _MM_SHUFFLE(2, 3, 0, 1));
    const __m128 sums = _mm_add_ps(prod, shuf);
    const __m128 hi = _mm_movehl_ps(sums, sums);
    const __m128 total = _mm_add_ss(sums, hi);
    return _mm_cvtss_f32(total);
#elif WIN2WIN_SIMD_BACKEND_NEON
    const float32x4_t prod = vmulq_f32(a.v, b.v);
    const float32x2_t pair = vpadd_f32(vget_low_f32(prod), vget_high_f32(prod));
    return vget_lane_f32(pair, 0) + vget_lane_f32(pair, 1);
#else
    const float p0 = a.lane[0] * b.lane[0];
    const float p1 = a.lane[1] * b.lane[1];
    const float p2 = a.lane[2] * b.lane[2];
    const float p3 = a.lane[3] * b.lane[3];
    return (p0 + p1) + (p2 + p3);
#endif
}

// ---------------------------------------------------------------------------
// i32x4 operations
// ---------------------------------------------------------------------------

inline i32x4 load(const std::int32_t* ptr) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr))};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vld1q_s32(ptr)};
#else
    i32x4 out{};
    std::memcpy(out.lane, ptr, sizeof(out.lane));
    return out;
#endif
}

inline void store(std::int32_t* ptr, i32x4 a) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    _mm_storeu_si128(reinterpret_cast<__m128i*>(ptr), a.v);
#elif WIN2WIN_SIMD_BACKEND_NEON
    vst1q_s32(ptr, a.v);
#else
    std::memcpy(ptr, a.lane, sizeof(a.lane));
#endif
}

inline i32x4 make_i32x4(std::int32_t x, std::int32_t y, std::int32_t z, std::int32_t w) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_set_epi32(w, z, y, x)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    const std::int32_t tmp[4] = {x, y, z, w};
    return i32x4{vld1q_s32(tmp)};
#else
    return i32x4{{x, y, z, w}};
#endif
}

inline i32x4 splat_i32(std::int32_t s) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_set1_epi32(s)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vdupq_n_s32(s)};
#else
    return i32x4{{s, s, s, s}};
#endif
}

inline i32x4 add(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_add_epi32(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vaddq_s32(a.v, b.v)};
#else
    return i32x4{{
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[0]) + static_cast<std::uint32_t>(b.lane[0])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[1]) + static_cast<std::uint32_t>(b.lane[1])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[2]) + static_cast<std::uint32_t>(b.lane[2])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[3]) + static_cast<std::uint32_t>(b.lane[3])),
    }};
#endif
}

inline i32x4 sub(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_sub_epi32(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vsubq_s32(a.v, b.v)};
#else
    return i32x4{{
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[0]) - static_cast<std::uint32_t>(b.lane[0])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[1]) - static_cast<std::uint32_t>(b.lane[1])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[2]) - static_cast<std::uint32_t>(b.lane[2])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[3]) - static_cast<std::uint32_t>(b.lane[3])),
    }};
#endif
}

inline i32x4 mul(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    // Baseline SSE2 32-bit lane multiply (does not require SSE4.1).
    const __m128i lo_prod = _mm_mul_epu32(a.v, b.v);
    const __m128i a_hi = _mm_srli_si128(a.v, 4);
    const __m128i b_hi = _mm_srli_si128(b.v, 4);
    const __m128i hi_prod = _mm_mul_epu32(a_hi, b_hi);
    const __m128i lo_packed = _mm_shuffle_epi32(lo_prod, _MM_SHUFFLE(0, 0, 2, 0));
    const __m128i hi_packed = _mm_shuffle_epi32(hi_prod, _MM_SHUFFLE(0, 0, 2, 0));
    return i32x4{_mm_unpacklo_epi32(lo_packed, hi_packed)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vmulq_s32(a.v, b.v)};
#else
    return i32x4{{
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[0]) * static_cast<std::uint32_t>(b.lane[0])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[1]) * static_cast<std::uint32_t>(b.lane[1])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[2]) * static_cast<std::uint32_t>(b.lane[2])),
        static_cast<std::int32_t>(static_cast<std::uint32_t>(a.lane[3]) * static_cast<std::uint32_t>(b.lane[3])),
    }};
#endif
}

inline i32x4 min(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    const __m128i mask = _mm_cmplt_epi32(a.v, b.v);
    return i32x4{_mm_or_si128(_mm_and_si128(mask, a.v), _mm_andnot_si128(mask, b.v))};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vminq_s32(a.v, b.v)};
#else
    return i32x4{{
        a.lane[0] < b.lane[0] ? a.lane[0] : b.lane[0],
        a.lane[1] < b.lane[1] ? a.lane[1] : b.lane[1],
        a.lane[2] < b.lane[2] ? a.lane[2] : b.lane[2],
        a.lane[3] < b.lane[3] ? a.lane[3] : b.lane[3],
    }};
#endif
}

inline i32x4 max(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    const __m128i mask = _mm_cmpgt_epi32(a.v, b.v);
    return i32x4{_mm_or_si128(_mm_and_si128(mask, a.v), _mm_andnot_si128(mask, b.v))};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vmaxq_s32(a.v, b.v)};
#else
    return i32x4{{
        a.lane[0] > b.lane[0] ? a.lane[0] : b.lane[0],
        a.lane[1] > b.lane[1] ? a.lane[1] : b.lane[1],
        a.lane[2] > b.lane[2] ? a.lane[2] : b.lane[2],
        a.lane[3] > b.lane[3] ? a.lane[3] : b.lane[3],
    }};
#endif
}

inline i32x4 bit_and(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_and_si128(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vandq_s32(a.v, b.v)};
#else
    return i32x4{{
        a.lane[0] & b.lane[0],
        a.lane[1] & b.lane[1],
        a.lane[2] & b.lane[2],
        a.lane[3] & b.lane[3],
    }};
#endif
}

inline i32x4 bit_or(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_or_si128(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{vorrq_s32(a.v, b.v)};
#else
    return i32x4{{
        a.lane[0] | b.lane[0],
        a.lane[1] | b.lane[1],
        a.lane[2] | b.lane[2],
        a.lane[3] | b.lane[3],
    }};
#endif
}

inline i32x4 bit_xor(i32x4 a, i32x4 b) noexcept {
#if WIN2WIN_SIMD_BACKEND_SSE2
    return i32x4{_mm_xor_si128(a.v, b.v)};
#elif WIN2WIN_SIMD_BACKEND_NEON
    return i32x4{veorq_s32(a.v, b.v)};
#else
    return i32x4{{
        a.lane[0] ^ b.lane[0],
        a.lane[1] ^ b.lane[1],
        a.lane[2] ^ b.lane[2],
        a.lane[3] ^ b.lane[3],
    }};
#endif
}

}  // namespace win2win::simd
"""


def render_sdl3_backend_header() -> str:
    """Render `src/runtime/sdl3_backend_stub.hpp` (optional SDL3/Vulkan/Metal bridge)."""
    return r"""#pragma once

// Optional SDL3 / Vulkan / Metal window + swapchain + audio ring-buffer bridge.
// When compiled with `-DWIN2WIN_USE_SDL3=1`, binds to the SDL3 SDK.
// When SDL3 is absent, provides a zero-dependency headless fallback so CI and
// non-GUI builds compile cleanly across Windows, Linux, and macOS.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#ifdef WIN2WIN_USE_SDL3
  #include <SDL3/SDL.h>
  #if defined(WIN2WIN_BACKEND_VULKAN)
    #include <SDL3/SDL_vulkan.h>
  #elif defined(WIN2WIN_BACKEND_METAL)
    #include <SDL3/SDL_metal.h>
  #endif
#endif

namespace win2win::platform {

enum class GraphicsBackend : std::uint32_t {
    Headless = 0,
    D3D11 = 1,
    Vulkan = 2,
    Metal = 3,
};

struct WindowConfig {
    std::string_view title{"Win2Win Reconstructed"};
    std::uint32_t width{1280};
    std::uint32_t height{720};
    bool vsync{true};
    GraphicsBackend backend{
#if defined(WIN2WIN_BACKEND_VULKAN)
        GraphicsBackend::Vulkan
#elif defined(WIN2WIN_BACKEND_METAL)
        GraphicsBackend::Metal
#elif defined(WIN2WIN_BACKEND_D3D11)
        GraphicsBackend::D3D11
#else
        GraphicsBackend::Headless
#endif
    };
};

struct SwapchainFrame {
    std::uint64_t frame_index{0};
    std::uint32_t width{0};
    std::uint32_t height{0};
    bool presented{false};
};

// Lock-free single-producer / single-consumer float32 PCM audio ring buffer.
template <std::size_t CapacitySamples = 16384>
class AudioRingBuffer {
    static_assert((CapacitySamples & (CapacitySamples - 1)) == 0,
                  "AudioRingBuffer capacity must be a power of two");

public:
    static constexpr std::size_t capacity() noexcept { return CapacitySamples - 1; }

    void reset() noexcept {
        read_idx_.store(0, std::memory_order_relaxed);
        write_idx_.store(0, std::memory_order_relaxed);
    }

    std::size_t available_read() const noexcept {
        const std::size_t w = write_idx_.load(std::memory_order_acquire);
        const std::size_t r = read_idx_.load(std::memory_order_relaxed);
        return (w - r) & kMask;
    }

    std::size_t available_write() const noexcept {
        return capacity() - available_read();
    }

    std::size_t write_samples(const float* src, std::size_t count) noexcept {
        if (src == nullptr || count == 0) {
            return 0;
        }
        const std::size_t writable = available_write();
        const std::size_t to_write = count < writable ? count : writable;
        std::size_t w = write_idx_.load(std::memory_order_relaxed);
        for (std::size_t i = 0; i < to_write; ++i) {
            buffer_[w] = src[i];
            w = (w + 1) & kMask;
        }
        write_idx_.store(w, std::memory_order_release);
        return to_write;
    }

    std::size_t read_samples(float* dst, std::size_t count) noexcept {
        if (dst == nullptr || count == 0) {
            return 0;
        }
        const std::size_t readable = available_read();
        const std::size_t to_read = count < readable ? count : readable;
        std::size_t r = read_idx_.load(std::memory_order_relaxed);
        for (std::size_t i = 0; i < to_read; ++i) {
            dst[i] = buffer_[r];
            r = (r + 1) & kMask;
        }
        read_idx_.store(r, std::memory_order_release);
        return to_read;
    }

private:
    static constexpr std::size_t kMask = CapacitySamples - 1;
    std::array<float, CapacitySamples> buffer_{};
    std::atomic<std::size_t> read_idx_{0};
    std::atomic<std::size_t> write_idx_{0};
};

class Sdl3PlatformBridge {
public:
    Sdl3PlatformBridge() = default;
    ~Sdl3PlatformBridge() { shutdown(); }

    Sdl3PlatformBridge(const Sdl3PlatformBridge&) = delete;
    Sdl3PlatformBridge& operator=(const Sdl3PlatformBridge&) = delete;

    bool initialize(const WindowConfig& config) noexcept {
        config_ = config;
        audio_ring_.reset();
        frame_count_ = 0;
        quit_requested_ = false;
#ifdef WIN2WIN_USE_SDL3
        if (!SDL_Init(SDL_INIT_VIDEO | SDL_INIT_AUDIO)) {
            return false;
        }
        SDL_WindowFlags flags = 0;
        if (config_.backend == GraphicsBackend::Vulkan) {
            flags |= SDL_WINDOW_VULKAN;
        } else if (config_.backend == GraphicsBackend::Metal) {
            flags |= SDL_WINDOW_METAL;
        }
        window_ = SDL_CreateWindow(
            config_.title.data(),
            static_cast<int>(config_.width),
            static_cast<int>(config_.height),
            flags);
        if (window_ == nullptr) {
            SDL_Quit();
            return false;
        }
        initialized_ = true;
        return true;
#else
        initialized_ = true;
        return true;
#endif
    }

    void shutdown() noexcept {
        if (!initialized_) {
            return;
        }
#ifdef WIN2WIN_USE_SDL3
        if (window_ != nullptr) {
            SDL_DestroyWindow(window_);
            window_ = nullptr;
        }
        SDL_Quit();
#endif
        initialized_ = false;
    }

    bool poll_events() noexcept {
        if (!initialized_) {
            return false;
        }
#ifdef WIN2WIN_USE_SDL3
        SDL_Event ev{};
        while (SDL_PollEvent(&ev)) {
            if (ev.type == SDL_EVENT_QUIT) {
                quit_requested_ = true;
            }
        }
#endif
        return !quit_requested_;
    }

    SwapchainFrame begin_frame() noexcept {
        SwapchainFrame frame{};
        frame.frame_index = frame_count_;
        frame.width = config_.width;
        frame.height = config_.height;
        frame.presented = false;
        return frame;
    }

    bool present_frame(SwapchainFrame& frame) noexcept {
        if (!initialized_) {
            return false;
        }
        frame.presented = true;
        ++frame_count_;
        return true;
    }

    AudioRingBuffer<16384>& audio_ring() noexcept { return audio_ring_; }
    const AudioRingBuffer<16384>& audio_ring() const noexcept { return audio_ring_; }

    static constexpr bool is_headless() noexcept {
#ifdef WIN2WIN_USE_SDL3
        return false;
#else
        return true;
#endif
    }

    GraphicsBackend backend() const noexcept { return config_.backend; }
    std::uint64_t frame_count() const noexcept { return frame_count_; }
    bool is_initialized() const noexcept { return initialized_; }

private:
    WindowConfig config_{};
    AudioRingBuffer<16384> audio_ring_{};
    std::uint64_t frame_count_{0};
    bool initialized_{false};
    bool quit_requested_{false};
#ifdef WIN2WIN_USE_SDL3
    SDL_Window* window_{nullptr};
#endif
};

}  // namespace win2win::platform
"""


def _write_text_and_record(
    out_dir: Path,
    rel_posix_path: str,
    content: str,
    role: str,
) -> dict[str, Any]:
    target_path = out_dir / Path(rel_posix_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = content.replace("\r\n", "\n").encode("utf-8")
    target_path.write_bytes(raw_bytes)
    return {
        "path": rel_posix_path,
        "role": role,
        "size_bytes": len(raw_bytes),
        "sha256": _sha256_bytes(raw_bytes),
    }


def emit_cross_platform_bundle(
    out_dir: str | Path,
    project_name: str = "win2win_reconstructed",
    targets: Sequence[str] | None = None,
    report_out: str | Path | None = None,
) -> dict[str, Any]:
    """Emit all cross-platform toolchains, CMakePresets, SIMD/SDL3 headers, and manifest."""
    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    selected_targets = _normalize_targets(targets)

    file_records: list[dict[str, Any]] = []

    for target in selected_targets:
        toolchain_text = render_toolchain_cmake(target=target, project_name=project_name)
        file_records.append(
            _write_text_and_record(
                out_path,
                f"cmake/toolchains/{target}.cmake",
                toolchain_text,
                role="cmake-toolchain",
            )
        )

    presets_obj = render_cmake_presets(project_name=project_name, targets=selected_targets)
    presets_text = json.dumps(presets_obj, indent=2) + "\n"
    file_records.append(
        _write_text_and_record(
            out_path,
            "CMakePresets.json",
            presets_text,
            role="cmake-presets",
        )
    )

    simd_header_text = render_portable_simd_header()
    file_records.append(
        _write_text_and_record(
            out_path,
            "include/runtime/win2win_simd_portable.hpp",
            simd_header_text,
            role="portable-simd-header",
        )
    )

    sdl3_header_text = render_sdl3_backend_header()
    file_records.append(
        _write_text_and_record(
            out_path,
            "src/runtime/sdl3_backend_stub.hpp",
            sdl3_header_text,
            role="sdl3-backend-bridge",
        )
    )

    file_records.sort(key=lambda item: item["path"])

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_name": project_name,
        "out_dir": str(out_path),
        "targets": selected_targets,
        "target_profiles": {t: SUPPORTED_TARGETS[t] for t in selected_targets},
        "files": file_records,
    }

    manifest_text = json.dumps(manifest, indent=2) + "\n"
    (out_path / "cross_platform_manifest.json").write_bytes(manifest_text.encode("utf-8"))

    if report_out is not None:
        report_path = Path(report_out).resolve()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_bytes(manifest_text.encode("utf-8"))

    return manifest


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Emit cross-platform CMake toolchains, CMakePresets.json, portable "
            "128-bit SIMD header, SDL3/Vulkan/Metal bridge header, and SHA-256 manifest."
        )
    )
    parser.add_argument(
        "--project-name",
        default="win2win_reconstructed",
        help="Reconstructed project name (default: win2win_reconstructed).",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Destination directory for emitted cross-platform artifacts.",
    )
    parser.add_argument(
        "--targets",
        nargs="+",
        default=None,
        help=(
            "Target profiles to emit (space- or comma-separated). "
            f"Supported: {', '.join(SUPPORTED_TARGETS.keys())}. Defaults to all."
        ),
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path to write a copy of the win2win.cross-platform-export.v1 JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    try:
        manifest = emit_cross_platform_bundle(
            out_dir=args.out_dir,
            project_name=args.project_name,
            targets=args.targets,
            report_out=args.report_out,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"Emitted {len(manifest['files'])} files for targets "
        f"{', '.join(manifest['targets'])} -> {manifest['out_dir']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
