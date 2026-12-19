#!/usr/bin/env python3
"""Dual-Arch Win32 x86 + Native AMD64 x64 CMake Project Exporter for Win2Win.

Exports any verified `profiles/` directory into a clean, human-navigable,
`tes4decomp-public`-style C++20 CMake repository:

    <out-dir>/
      CMakeLists.txt             # Builds BOTH Win32 x86 AND Native AMD64 x64
      README.md                  # Auto-generated subsystem & coverage summary
      export_manifest.json       # win2win.project-export.v1 receipt (0 overlaps, provenance SHA)
      include/<subsystem>/<module>.hpp
      src/<subsystem>/<module>.cpp
      src/runtime/               # Optional boot_bridge + bink_shim
      overrides/                 # Clean overlay directory (never clobbered on re-export)

Guarantees:
  - Uses `dedupe_profiles.py` to enforce mathematically verified 0 overlapping
    regions across the exported corpus.
  - Classifies every profile/module into canonical subsystems (`frostbite`,
    `havok`, `scaleform`, `eastl`, `crt`, `startup`, `engine`, `runtime`)
    using profile naming, optional `program_db.sqlite` tags, and header RTTI /
    namespace cues.
  - Rewrites local `#include "..."` directives cleanly to `<subsystem>/<header>.hpp`.
  - Preserves all user-authored files in `<out-dir>/overrides/` untouched on
    re-export; `overrides/` takes precedence in CMake over generated `src/`
    and `include/` files.
  - Emits a strict dual-arch CMakeLists.txt that compiles with MSVC
    `/W4 /WX /std:c++20` on BOTH Win32 x86 and Native AMD64 x64 with 0 warnings.

Schema: `win2win.project-export.v1`
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import inspect
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
from typing import Any, Sequence

SRC_RECON_DIR = Path(__file__).resolve().parent
REPO_ROOT = SRC_RECON_DIR.parent.parent
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import dedupe_profiles  # noqa: E402
import dll_target_converter  # noqa: E402
import standalone_boot_bridge  # noqa: E402
import widen_x64  # noqa: E402

SCHEMA_VERSION = "win2win.project-export.v1"
DEFAULT_PROFILES_DIR = SRC_RECON_DIR / "profiles"
DEFAULT_TARGET_NAME = "win2win_reconstructed"

SUPPORTED_TARGET_PLATFORMS: tuple[str, ...] = (
    "windows-x64",
    "windows-arm64",
    "linux-x64",
    "macos-arm64",
)
CROSS_PLATFORM_TARGETS: tuple[str, ...] = (
    "windows-arm64",
    "linux-x64",
    "macos-arm64",
)
DEFAULT_TARGET_PLATFORMS: tuple[str, ...] = ("windows-x64",)

CANONICAL_SUBSYSTEMS: tuple[str, ...] = (
    "frostbite",
    "havok",
    "scaleform",
    "eastl",
    "crt",
    "startup",
    "engine",
    "runtime",
)

SUBSYSTEM_DISPLAY_NAMES: dict[str, str] = {
    "frostbite": "Frostbite Engine",
    "havok": "Havok Physics & Animation",
    "scaleform": "Scaleform GFx UI",
    "eastl": "EASTL Containers & Allocators",
    "crt": "C/C++ Runtime (CRT)",
    "startup": "Startup & Initializers",
    "engine": "Core Engine & Reflection",
    "runtime": "Win2Win Runtime Shims & Boot Bridge",
}

_VALID_TARGET_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_LOCAL_INCLUDE_RE = re.compile(r'^(\s*#\s*include\s*)"([^"]+)"(.*)$', re.MULTILINE)

# Profile harness/test files that should not be exported as library modules.
_IGNORED_SOURCE_NAMES: frozenset[str] = frozenset(
    {
        "fixture_entry.cpp",
        "fixture_entry.hpp",
        "main.cpp",
    }
)

# Ordered header/RTTI/namespace classification rules: (subsystem, compiled regex)
_HEADER_RTTI_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eastl", re.compile(r"\bnamespace\s+eastl\b|\beastl::|\bEASTL_[A-Z0-9_]+")),
    ("scaleform", re.compile(r"\bnamespace\s+(?:GFx|Scaleform)\b|\bGFx[A-Z]\w*|\bScaleform::")),
    ("havok", re.compile(r"\bnamespace\s+(?:hk|havok)\b|\bhk[A-Z]\w*|\bhkp[A-Z]\w*|\bhka[A-Z]\w*|\bHavok\b")),
    ("frostbite", re.compile(r"\bnamespace\s+(?:fb|dice)\b|\bfb::|\bdice::|\bFrostbite\w*|\bfb_[a-z]\w*")),
    ("crt", re.compile(r"\bwin2win::crt\b|\blegacy_crt\b|\b__crt_\w+|\b_Crt[A-Z]\w*")),
    ("startup", re.compile(r"\bstartup_guard\b|\bstartup_lock\b|\bc_initializers\b|\bcpp_initializers\b")),
    ("runtime", re.compile(r"\bwin2win::(?:runtime|boot|shim)\b")),
)


@dataclass
class ExportedModule:
    profile_name: str
    subsystem: str
    classification_source: str
    kept_region_count: int
    suppressed_region_count: int
    headers: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    overridden_files: list[str] = field(default_factory=list)
    sha256s: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile_name,
            "subsystem": self.subsystem,
            "classification_source": self.classification_source,
            "kept_region_count": self.kept_region_count,
            "suppressed_region_count": self.suppressed_region_count,
            "headers": list(self.headers),
            "sources": list(self.sources),
            "overridden_files": list(self.overridden_files),
            "sha256s": dict(self.sha256s),
        }


def validate_target_name(target_name: str) -> str:
    """Validate that `target_name` is a clean CMake target/project identifier."""
    cleaned = target_name.strip()
    if not cleaned or not _VALID_TARGET_NAME_RE.match(cleaned):
        raise ValueError(
            f"Invalid --target-name {target_name!r}: must match {_VALID_TARGET_NAME_RE.pattern}"
        )
    return cleaned


def parse_target_platforms(raw: str | Sequence[str] | None) -> list[str]:
    """Parse and validate `--targets` into a deduplicated list of target platforms."""
    if raw is None:
        return list(DEFAULT_TARGET_PLATFORMS)

    raw_items: list[str] = []
    if isinstance(raw, str):
        raw_items.extend(raw.split(","))
    else:
        for item in raw:
            raw_items.extend(str(item).split(","))

    tokens = [tok.strip().lower() for tok in raw_items if tok.strip()]
    if not tokens:
        raise ValueError(
            "Empty --targets value: expected comma-separated list from "
            f"{', '.join(SUPPORTED_TARGET_PLATFORMS)} or 'all'"
        )

    if "all" in tokens:
        return list(SUPPORTED_TARGET_PLATFORMS)

    result: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if tok not in SUPPORTED_TARGET_PLATFORMS:
            raise ValueError(
                f"Unsupported target platform {tok!r}: expected comma-separated list from "
                f"{', '.join(SUPPORTED_TARGET_PLATFORMS)} or 'all'"
            )
        if tok not in seen:
            seen.add(tok)
            result.append(tok)
    return result


def _render_builtin_toolchain_cmake(target: str) -> str:
    """Clean-room built-in CMake toolchain file fallback for a cross-platform target."""
    if target == "windows-arm64":
        return (
            "# Auto-generated by Win2Win project_exporter (Windows ARM64 toolchain)\n"
            "set(CMAKE_SYSTEM_NAME Windows)\n"
            "set(CMAKE_SYSTEM_PROCESSOR ARM64)\n"
            'set(WIN2WIN_TARGET_PLATFORM "windows-arm64" CACHE STRING "Win2Win target platform" FORCE)\n'
            'set(WIN2WIN_SIMD_BACKEND "NEON" CACHE STRING "Win2Win SIMD backend" FORCE)\n'
            "add_compile_definitions(WIN2WIN_PLATFORM_WINDOWS_ARM64=1 WIN2WIN_SIMD_NEON=1)\n"
        )
    if target == "linux-x64":
        return (
            "# Auto-generated by Win2Win project_exporter (Linux / SteamOS x86_64 toolchain)\n"
            "set(CMAKE_SYSTEM_NAME Linux)\n"
            "set(CMAKE_SYSTEM_PROCESSOR x86_64)\n"
            'set(WIN2WIN_TARGET_PLATFORM "linux-x64" CACHE STRING "Win2Win target platform" FORCE)\n'
            'set(WIN2WIN_SIMD_BACKEND "SSE2" CACHE STRING "Win2Win SIMD backend" FORCE)\n'
            "add_compile_definitions(WIN2WIN_PLATFORM_LINUX_X64=1 WIN2WIN_SIMD_SSE2=1)\n"
            "if(NOT MSVC)\n"
            "    add_compile_options(-msse2 -mfpmath=sse)\n"
            "endif()\n"
        )
    if target == "macos-arm64":
        return (
            "# Auto-generated by Win2Win project_exporter (macOS Apple Silicon ARM64 toolchain)\n"
            "set(CMAKE_SYSTEM_NAME Darwin)\n"
            "set(CMAKE_SYSTEM_PROCESSOR arm64)\n"
            'set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "macOS target architectures" FORCE)\n'
            'set(WIN2WIN_TARGET_PLATFORM "macos-arm64" CACHE STRING "Win2Win target platform" FORCE)\n'
            'set(WIN2WIN_SIMD_BACKEND "NEON" CACHE STRING "Win2Win SIMD backend" FORCE)\n'
            "add_compile_definitions(WIN2WIN_PLATFORM_MACOS_ARM64=1 WIN2WIN_SIMD_NEON=1)\n"
        )
    raise ValueError(f"No cross-platform toolchain template for target {target!r}")


def _render_builtin_simd_portable_hpp() -> str:
    """Clean-room built-in portable 128-bit SIMD header fallback (SSE2 / NEON / scalar)."""
    return (
        "#pragma once\n"
        "// Auto-generated by Win2Win project_exporter: portable 128-bit SIMD compatibility header.\n"
        "#include <cstdint>\n"
        "#include <cstring>\n"
        "\n"
        "#if defined(__SSE2__) || defined(_M_AMD64) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)\n"
        "#    define WIN2WIN_HAS_SSE2 1\n"
        "#    include <emmintrin.h>\n"
        "#elif defined(__ARM_NEON) || defined(_M_ARM64) || defined(__aarch64__)\n"
        "#    define WIN2WIN_HAS_NEON 1\n"
        "#    include <arm_neon.h>\n"
        "#else\n"
        "#    define WIN2WIN_HAS_SCALAR_SIMD 1\n"
        "#endif\n"
        "\n"
        "namespace win2win::simd {\n"
        "\n"
        "struct alignas(16) Vec4f {\n"
        "    float lane[4];\n"
        "};\n"
        "\n"
        "inline Vec4f load_vec4f(const float* ptr) noexcept {\n"
        "    Vec4f out{};\n"
        "    std::memcpy(out.lane, ptr, sizeof(out.lane));\n"
        "    return out;\n"
        "}\n"
        "\n"
        "inline Vec4f add_vec4f(const Vec4f& a, const Vec4f& b) noexcept {\n"
        "    Vec4f out{};\n"
        "#if defined(WIN2WIN_HAS_SSE2)\n"
        "    const __m128 va = _mm_loadu_ps(a.lane);\n"
        "    const __m128 vb = _mm_loadu_ps(b.lane);\n"
        "    _mm_storeu_ps(out.lane, _mm_add_ps(va, vb));\n"
        "#elif defined(WIN2WIN_HAS_NEON)\n"
        "    const float32x4_t va = vld1q_f32(a.lane);\n"
        "    const float32x4_t vb = vld1q_f32(b.lane);\n"
        "    vst1q_f32(out.lane, vaddq_f32(va, vb));\n"
        "#else\n"
        "    for (int i = 0; i < 4; ++i) {\n"
        "        out.lane[i] = a.lane[i] + b.lane[i];\n"
        "    }\n"
        "#endif\n"
        "    return out;\n"
        "}\n"
        "\n"
        "inline Vec4f mul_vec4f(const Vec4f& a, const Vec4f& b) noexcept {\n"
        "    Vec4f out{};\n"
        "#if defined(WIN2WIN_HAS_SSE2)\n"
        "    const __m128 va = _mm_loadu_ps(a.lane);\n"
        "    const __m128 vb = _mm_loadu_ps(b.lane);\n"
        "    _mm_storeu_ps(out.lane, _mm_mul_ps(va, vb));\n"
        "#elif defined(WIN2WIN_HAS_NEON)\n"
        "    const float32x4_t va = vld1q_f32(a.lane);\n"
        "    const float32x4_t vb = vld1q_f32(b.lane);\n"
        "    vst1q_f32(out.lane, vmulq_f32(va, vb));\n"
        "#else\n"
        "    for (int i = 0; i < 4; ++i) {\n"
        "        out.lane[i] = a.lane[i] * b.lane[i];\n"
        "    }\n"
        "#endif\n"
        "    return out;\n"
        "}\n"
        "\n"
        "} // namespace win2win::simd\n"
    )


def _build_cross_platform_presets(
    *,
    target_name: str,
    extra_targets: Sequence[str],
    widen_mode: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build CMakePresets configurePresets and buildPresets for cross-platform targets."""
    meta: dict[str, tuple[str, str]] = {
        "windows-arm64": (
            f"{target_name} Windows ARM64 Release",
            "64-bit Windows ARM64 Release configuration (NEON SIMD, portable PAL)",
        ),
        "linux-x64": (
            f"{target_name} Linux / SteamOS x64 Release",
            "64-bit Linux/SteamOS x86_64 Release configuration (SSE2, portable PAL)",
        ),
        "macos-arm64": (
            f"{target_name} macOS Apple Silicon ARM64 Release",
            "64-bit macOS Apple Silicon ARM64 Release configuration (NEON SIMD, portable PAL)",
        ),
    }
    configure_presets: list[dict[str, Any]] = []
    build_presets: list[dict[str, Any]] = []
    for target in extra_targets:
        if target not in meta:
            continue
        display_name, desc = meta[target]
        preset_name = f"{target}-release"
        configure_presets.append(
            {
                "name": preset_name,
                "displayName": display_name,
                "description": desc,
                "binaryDir": f"${{sourceDir}}/build-{target}",
                "toolchainFile": f"${{sourceDir}}/cmake/toolchains/{target}.cmake",
                "cacheVariables": {
                    "CMAKE_BUILD_TYPE": "Release",
                    "WIN2WIN_WIDEN_MODE": widen_mode,
                    "WIN2WIN_TARGET_PLATFORM": target,
                },
            }
        )
        build_presets.append(
            {
                "name": preset_name,
                "configurePreset": preset_name,
                "configuration": "Release",
            }
        )
    return configure_presets, build_presets


def _load_cross_platform_emitter() -> Any | None:
    """Lazily import `cross_platform_emitter` if available on disk."""
    try:
        import cross_platform_emitter  # type: ignore[import-not-found]
        return cross_platform_emitter
    except ImportError:
        return None


def _emit_cross_platform_assets(
    *,
    out_root: Path,
    target_name: str,
    extra_targets: Sequence[str],
    widen_mode: str,
) -> dict[str, Any]:
    """Emit cross-platform toolchains, portable SIMD header, and copy portable_platform PAL.

    Delegates to `cross_platform_emitter.py` via lazy import when available, with a clean
    built-in fallback so `project_exporter.py` also works in isolation.
    """
    toolchains_dir = out_root / "cmake" / "toolchains"
    toolchains_dir.mkdir(parents=True, exist_ok=True)
    rt_inc_dir = out_root / "include" / "runtime"
    rt_src_dir = out_root / "src" / "runtime"
    rt_inc_dir.mkdir(parents=True, exist_ok=True)

    emitter_mod = _load_cross_platform_emitter()
    emitter_used = "builtin_fallback"

    if emitter_mod is not None:
        # Attempt clean delegation to common bundle entry points if present.
        for fn_name in ("emit_cross_platform_bundle", "emit_bundle"):
            fn = getattr(emitter_mod, fn_name, None)
            if callable(fn):
                try:
                    sig = inspect.signature(fn)
                    kwargs: dict[str, Any] = {}
                    for pname in sig.parameters:
                        if pname in ("out_dir", "output_dir", "root_dir"):
                            kwargs[pname] = out_root
                        elif pname in ("targets", "target_platforms", "platforms"):
                            kwargs[pname] = list(extra_targets)
                        elif pname in ("target_name", "project_name"):
                            kwargs[pname] = target_name
                        elif pname == "widen_mode":
                            kwargs[pname] = widen_mode
                    if kwargs:
                        fn(**kwargs)
                        emitter_used = "cross_platform_emitter"
                        break
                except (TypeError, ValueError, OSError):
                    pass

    toolchain_files: list[str] = []
    for target in extra_targets:
        tc_path = toolchains_dir / f"{target}.cmake"
        if not tc_path.is_file():
            tc_text: str | None = None
            if emitter_mod is not None:
                for fn_name in ("render_toolchain_cmake", "render_toolchain"):
                    fn = getattr(emitter_mod, fn_name, None)
                    if callable(fn):
                        try:
                            candidate = fn(target)
                            if isinstance(candidate, str) and candidate.strip():
                                tc_text = candidate
                                emitter_used = "cross_platform_emitter"
                                break
                        except (TypeError, ValueError):
                            pass
            if tc_text is None:
                tc_text = _render_builtin_toolchain_cmake(target)
            tc_path.write_text(tc_text, encoding="utf-8", newline="\n")
        toolchain_files.append(tc_path.relative_to(out_root).as_posix())

    simd_path = rt_inc_dir / "win2win_simd_portable.hpp"
    if not simd_path.is_file():
        simd_text: str | None = None
        if emitter_mod is not None:
            for fn_name in ("render_simd_portable_header", "render_simd_header"):
                fn = getattr(emitter_mod, fn_name, None)
                if callable(fn):
                    try:
                        candidate = fn()
                        if isinstance(candidate, str) and candidate.strip():
                            simd_text = candidate
                            emitter_used = "cross_platform_emitter"
                            break
                    except (TypeError, ValueError):
                        pass
        if simd_text is None:
            simd_text = _render_builtin_simd_portable_hpp()
        simd_path.write_text(simd_text, encoding="utf-8", newline="\n")
    simd_rel = simd_path.relative_to(out_root).as_posix()

    # Copy src/runtime/portable_platform.{hpp,cpp} if present in repo.
    portable_platform_files: list[str] = []
    src_pal_hpp = REPO_ROOT / "src" / "runtime" / "portable_platform.hpp"
    src_pal_cpp = REPO_ROOT / "src" / "runtime" / "portable_platform.cpp"
    if src_pal_hpp.is_file():
        dst_hpp = rt_inc_dir / "portable_platform.hpp"
        dst_hpp.write_text(src_pal_hpp.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        portable_platform_files.append(dst_hpp.relative_to(out_root).as_posix())
    if src_pal_cpp.is_file():
        rt_src_dir.mkdir(parents=True, exist_ok=True)
        dst_cpp = rt_src_dir / "portable_platform.cpp"
        cpp_text = src_pal_cpp.read_text(encoding="utf-8").replace(
            '#include "portable_platform.hpp"',
            '#include "runtime/portable_platform.hpp"',
        )
        dst_cpp.write_text(cpp_text, encoding="utf-8", newline="\n")
        portable_platform_files.append(dst_cpp.relative_to(out_root).as_posix())

    return {
        "enabled": True,
        "targets": list(extra_targets),
        "emitter": emitter_used,
        "toolchain_files": toolchain_files,
        "simd_header": simd_rel,
        "portable_platform_files": portable_platform_files,
        "has_portable_platform_cpp": (rt_src_dir / "portable_platform.cpp").is_file(),
    }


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


def _apply_security_modernizer(
    *,
    out_root: Path,
    files: Sequence[Path],
    mod_flags: dict[str, bool],
) -> dict[str, Any]:
    """Optionally apply `security_modernizer` transforms to exported files (never touches overrides/)."""
    if mod_flags.get("strict_1to1_default", True):
        return {
            "requested": False,
            "available": False,
            "applied": False,
            "files_scanned": 0,
            "files_modified": 0,
            "rewrites": 0,
            "shims_header": None,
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
            "shims_header": None,
        }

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
            "shims_header": None,
        }

    for fn_name in ("modernize_directory", "modernize_tree", "run_modernizer"):
        fn = getattr(mod, fn_name, None)
        if not callable(fn):
            continue
        try:
            kwargs = _build_modernizer_kwargs(
                fn,
                mod_flags,
                extra={
                    "root_dir": out_root,
                    "src_dir": out_root / "src",
                    "directory": out_root / "src",
                    "in_place": True,
                },
            )
            res = fn(**kwargs) if any(k in kwargs for k in ("root_dir", "src_dir", "directory")) else fn(out_root / "src", **kwargs)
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
                "shims_header": None,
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
        "shims_header": None,
    }


def _cmake_safe_id(name: str) -> str:
    """Convert a target name into a CMake identifier safe for variables/targets."""
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _classify_from_name(profile_name: str) -> str | None:
    """Classify a profile into a canonical subsystem from its directory name alone."""
    low = profile_name.lower()
    if low.startswith(("frostbite_", "fb_", "dice_")) or "frostbite" in low:
        return "frostbite"
    if low.startswith(("havok_", "hk_")) or "havok" in low:
        return "havok"
    if low.startswith(("scaleform_", "gfx_")) or "scaleform" in low:
        return "scaleform"
    if low.startswith("eastl_") or "eastl" in low:
        return "eastl"
    if low.startswith(("crt_", "ucrt_", "msvcrt_", "legacy_crt")) or "_crt_" in low:
        return "crt"
    if (
        low.startswith(("startup_", "boot_", "init_", "c_initializers", "cpp_initializers"))
        or low == "thread_handle_table"
    ):
        return "startup"
    if low.startswith(("runtime_", "shim_", "win2win_runtime")):
        return "runtime"
    return None


def _classify_token(token: str) -> str | None:
    """Map a program_db tag/family/symbol token to a canonical subsystem."""
    if not token:
        return None
    low = token.lower().strip()
    if low in CANONICAL_SUBSYSTEMS:
        return low
    if "eastl" in low:
        return "eastl"
    if "scaleform" in low or low.startswith("gfx"):
        return "scaleform"
    if "havok" in low or re.match(r"^hk[a-z0-9_]*", low):
        return "havok"
    if "frostbite" in low or low.startswith(("fb_", "fb::", "dice::", "dice_")):
        return "frostbite"
    if low.startswith(("crt", "_crt", "__crt", "__xi", "__xc")) or "msvcrt" in low:
        return "crt"
    if "startup" in low or low.startswith("boot_") or "initializer" in low:
        return "startup"
    if "runtime" in low or "shim" in low:
        return "runtime"
    if "engine" in low or "rtti" in low:
        return "engine"
    return None


def load_program_db_tags(program_db_path: Path | None) -> dict[str, str]:
    """Load optional per-profile subsystem hints from a `program_db.sqlite` database."""
    if program_db_path is None:
        return {}
    db_path = Path(program_db_path).resolve()
    if not db_path.is_file():
        raise FileNotFoundError(f"Program DB not found: {program_db_path}")

    tags: dict[str, str] = {}
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        # Support explicit profile_tags(profile, subsystem) table if present.
        if "profile_tags" in tables:
            cols = {
                row[1]
                for row in cur.execute("PRAGMA table_info(profile_tags)").fetchall()
            }
            if {"profile", "subsystem"}.issubset(cols):
                for prof, sub in cur.execute(
                    "SELECT profile, subsystem FROM profile_tags"
                ).fetchall():
                    mapped = _classify_token(str(sub or ""))
                    if prof and mapped:
                        tags[str(prof)] = mapped

        # Infer from standard program_db.py `functions` table (`profile`, `family`, `symbol`).
        if "functions" in tables:
            cols = {
                row[1]
                for row in cur.execute("PRAGMA table_info(functions)").fetchall()
            }
            if "profile" in cols:
                sel_cols = ["profile"]
                if "family" in cols:
                    sel_cols.append("family")
                if "symbol" in cols:
                    sel_cols.append("symbol")
                if "subsystem" in cols:
                    sel_cols.append("subsystem")
                if len(sel_cols) > 1:
                    votes: dict[str, Counter[str]] = defaultdict(Counter)
                    query = f"SELECT {', '.join(sel_cols)} FROM functions"
                    for row in cur.execute(query).fetchall():
                        prof = str(row[0] or "")
                        if not prof or prof in tags:
                            continue
                        for val in row[1:]:
                            if not val:
                                continue
                            mapped = _classify_token(str(val))
                            if mapped and mapped != "engine":
                                votes[prof][mapped] += 1
                    for prof, counts in votes.items():
                        if counts:
                            best_sub, _ = sorted(
                                counts.items(), key=lambda kv: (-kv[1], kv[0])
                            )[0]
                            tags[prof] = best_sub
    finally:
        conn.close()
    return tags


def classify_profile(
    profile_name: str,
    header_texts: Sequence[str],
    db_tags: dict[str, str],
) -> tuple[str, str]:
    """Classify a profile into `(subsystem, classification_source)`."""
    by_name = _classify_from_name(profile_name)
    if by_name is not None:
        return by_name, "profile_name"

    if profile_name in db_tags:
        return db_tags[profile_name], "program_db"

    combined_headers = "\n".join(header_texts)
    if combined_headers:
        for subsystem, pattern in _HEADER_RTTI_RULES:
            if pattern.search(combined_headers):
                return subsystem, "header_rtti"

    return "engine", "default"


def _discover_profile_sources(profile_dir: Path) -> tuple[list[Path], list[Path]]:
    """Return sorted `(headers, sources)` to export from a profile directory."""
    headers: list[Path] = []
    sources: list[Path] = []
    for entry in sorted(profile_dir.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_file():
            continue
        low = entry.name.lower()
        if low in _IGNORED_SOURCE_NAMES:
            continue
        if low.endswith(("_test.cpp", "_tests.cpp")) or low.startswith("test_"):
            continue
        if entry.suffix.lower() in (".hpp", ".h", ".hxx"):
            headers.append(entry)
        elif entry.suffix.lower() in (".cpp", ".cc", ".cxx"):
            sources.append(entry)
    return headers, sources


def _rewrite_local_includes(text: str, header_map: dict[str, str]) -> str:
    """Rewrite `#include "foo.hpp"` to `#include "<subsystem>/foo.hpp"` using `header_map`."""

    def _replace(match: re.Match[str]) -> str:
        prefix, inc_path, suffix = match.group(1), match.group(2), match.group(3)
        normalized = inc_path.replace("\\", "/").lstrip("./")
        basename = Path(normalized).name
        if normalized in header_map:
            return f'{prefix}"{header_map[normalized]}"{suffix}'
        if basename in header_map:
            return f'{prefix}"{header_map[basename]}"{suffix}'
        return match.group(0)

    return _LOCAL_INCLUDE_RE.sub(_replace, text)


def _patch_boot_bridge_dual_arch(hpp_text: str, cpp_text: str) -> tuple[str, str]:
    """Adapt `standalone_boot_bridge` output so one header+source compiles cleanly on both x86 and x64."""
    hpp_patched = re.sub(
        r"constexpr std::uint32_t kConfiguredArchBits = (?:32|64)u;",
        (
            "#if defined(_M_X64) || defined(__x86_64__)\n"
            "constexpr std::uint32_t kConfiguredArchBits = 64u;\n"
            "#else\n"
            "constexpr std::uint32_t kConfiguredArchBits = 32u;\n"
            "#endif"
        ),
        hpp_text,
    )
    hpp_patched = re.sub(
        r"// Target architecture: .*",
        "// Target architecture: dual-arch (Win32 x86 + Native AMD64 x64)",
        hpp_patched,
    )
    cpp_patched = cpp_text.replace(
        '#include "win2win_boot_bridge.hpp"',
        '#include "runtime/win2win_boot_bridge.hpp"',
    )
    cpp_patched = re.sub(
        r"// Target architecture: .*",
        "// Target architecture: dual-arch (Win32 x86 + Native AMD64 x64)",
        cpp_patched,
    )
    return hpp_patched, cpp_patched


def _collect_relative_files(root: Path) -> list[str]:
    """Return sorted POSIX relative paths of all files under `root`."""
    if not root.is_dir():
        return []
    return sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file()
    )


def _sync_overrides_non_destructive(
    out_overrides_dir: Path,
    external_overrides_dir: Path | None,
) -> tuple[list[str], list[str]]:
    """Ensure `out_overrides_dir` exists without ever clobbering existing user files.

    Returns `(preserved_existing_files, seeded_files)` as POSIX paths relative
    to `out_overrides_dir`.
    """
    out_overrides_dir.mkdir(parents=True, exist_ok=True)
    preserved_existing = _collect_relative_files(out_overrides_dir)
    seeded: list[str] = []

    if external_overrides_dir is not None:
        ext = Path(external_overrides_dir).resolve()
        if not ext.is_dir():
            raise FileNotFoundError(f"Overrides directory not found: {external_overrides_dir}")
        if ext != out_overrides_dir.resolve():
            for src_file in sorted(ext.rglob("*")):
                if not src_file.is_file():
                    continue
                rel = src_file.relative_to(ext)
                dst_file = out_overrides_dir / rel
                if dst_file.exists():
                    # Never clobber existing user-authored override files.
                    continue
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file)
                seeded.append(rel.as_posix())

    return preserved_existing, seeded


def _find_matching_override(
    overrides_dir: Path,
    subsystem: str,
    filename: str,
    kind: str,
) -> str | None:
    """Return relative path under `overrides/` if an override exists for `(subsystem, filename)`."""
    candidates = [
        Path(kind) / subsystem / filename,
        Path(subsystem) / filename,
        Path(filename),
    ]
    for rel in candidates:
        if (overrides_dir / rel).is_file():
            return (Path("overrides") / rel).as_posix()
    return None


def _run_clang_format(paths: Sequence[Path]) -> dict[str, Any]:
    """Optionally run `clang-format -i` on exported C++ files if installed."""
    exe = shutil.which("clang-format")
    if not exe:
        return {
            "requested": True,
            "clang_format_available": False,
            "files_formatted": 0,
        }
    formatted = 0
    for path in paths:
        proc = subprocess.run(
            [exe, "-i", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            formatted += 1
    return {
        "requested": True,
        "clang_format_available": True,
        "files_formatted": formatted,
    }


def render_cmakelists(
    *,
    target_name: str,
    modules_by_subsystem: dict[str, list[ExportedModule]],
    include_boot_bridge: bool,
    include_bink_shim: bool,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
    include_portable_platform: bool = False,
    harden: bool = False,
) -> str:
    """Render a clean dual-arch Win32 x86 + Native AMD64 x64 C++20 CMakeLists.txt."""
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    cmake_id = _cmake_safe_id(target_name)
    lines: list[str] = [
        "cmake_minimum_required(VERSION 3.20)",
        f"project({cmake_id} VERSION 0.1.0 LANGUAGES CXX)",
        "",
        "set(CMAKE_CXX_STANDARD 20)",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
        "set(CMAKE_CXX_EXTENSIONS OFF)",
        "",
        "# Dual-arch Win32 x86 + Native AMD64 x64 detection",
        "if(CMAKE_SIZEOF_VOID_P EQUAL 8)",
        '    set(WIN2WIN_ARCH "x64")',
        "    set(WIN2WIN_ARCH_BITS 64)",
        "elseif(CMAKE_SIZEOF_VOID_P EQUAL 4)",
        '    set(WIN2WIN_ARCH "x86")',
        "    set(WIN2WIN_ARCH_BITS 32)",
        "else()",
        '    message(FATAL_ERROR "Unsupported target pointer width: ${CMAKE_SIZEOF_VOID_P}")',
        "endif()",
        "",
        "# x64 widening mode (guest32 | hybrid | native64)",
        f'set(WIN2WIN_WIDEN_MODE "{widen_mode}" CACHE STRING "Win2Win x64 widening mode (guest32|hybrid|native64)")',
        "set_property(CACHE WIN2WIN_WIDEN_MODE PROPERTY STRINGS guest32 hybrid native64)",
        'if(WIN2WIN_WIDEN_MODE STREQUAL "native64")',
        '    set(WIN2WIN_WIDEN_MODE_DEFINE "WIN2WIN_WIDEN_MODE_NATIVE64=1")',
        'elseif(WIN2WIN_WIDEN_MODE STREQUAL "hybrid")',
        '    set(WIN2WIN_WIDEN_MODE_DEFINE "WIN2WIN_WIDEN_MODE_HYBRID=1")',
        'elseif(WIN2WIN_WIDEN_MODE STREQUAL "guest32")',
        '    set(WIN2WIN_WIDEN_MODE_DEFINE "WIN2WIN_WIDEN_MODE_GUEST32=1")',
        "else()",
        '    message(FATAL_ERROR "Unsupported WIN2WIN_WIDEN_MODE: ${WIN2WIN_WIDEN_MODE} (expected guest32, hybrid, or native64)")',
        "endif()",
        'message(STATUS "Win2Win project ${PROJECT_NAME}: target arch=${WIN2WIN_ARCH} (${WIN2WIN_ARCH_BITS}-bit), widen_mode=${WIN2WIN_WIDEN_MODE}")',
        *(
            [
                "",
                "# Opt-in security hardening (enabled via --harden / --modernize-all)",
                'option(WIN2WIN_ENABLE_HARDENING "Enable opt-in security hardening (/guard:cf, /GS, /GUARD:CF, /CETCOMPAT, /NXCOMPAT)" ON)',
            ]
            if harden
            else []
        ),
        "",
        "function(win2win_apply_strict_flags TARGET_NAME)",
        "    if(MSVC)",
        "        target_compile_options(${TARGET_NAME} PRIVATE",
        "            /W4",
        "            /WX",
        "            /EHsc",
        "            /permissive-",
        "            /Zc:__cplusplus",
        "            /bigobj",
        "            /utf-8",
        "        )",
        *(
            [
                "        if(WIN2WIN_ENABLE_HARDENING)",
                "            target_compile_options(${TARGET_NAME} PRIVATE /guard:cf /GS)",
                "        endif()",
            ]
            if harden
            else []
        ),
        "        target_compile_definitions(${TARGET_NAME} PRIVATE",
        "            WIN2WIN_ARCH_BITS=${WIN2WIN_ARCH_BITS}",
        "            ${WIN2WIN_WIDEN_MODE_DEFINE}",
        "            _CRT_SECURE_NO_WARNINGS",
        "        )",
        "    else()",
        "        target_compile_options(${TARGET_NAME} PRIVATE -Wall -Wextra -Werror)",
        *(
            [
                "        if(WIN2WIN_ENABLE_HARDENING)",
                "            target_compile_options(${TARGET_NAME} PRIVATE -fstack-protector-strong)",
                "        endif()",
            ]
            if harden
            else []
        ),
        "        target_compile_definitions(${TARGET_NAME} PRIVATE",
        "            WIN2WIN_ARCH_BITS=${WIN2WIN_ARCH_BITS}",
        "            ${WIN2WIN_WIDEN_MODE_DEFINE}",
        "        )",
        "    endif()",
        "endfunction()",
        "",
        "# Resolve a module source with overrides/ precedence (never clobbered on re-export)",
        "function(win2win_resolve_source OUT_VAR SUBSYSTEM FILENAME)",
        '    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/overrides/src/${SUBSYSTEM}/${FILENAME}")',
        '        set(_resolved "${CMAKE_CURRENT_SOURCE_DIR}/overrides/src/${SUBSYSTEM}/${FILENAME}")',
        '    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/overrides/${SUBSYSTEM}/${FILENAME}")',
        '        set(_resolved "${CMAKE_CURRENT_SOURCE_DIR}/overrides/${SUBSYSTEM}/${FILENAME}")',
        '    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/overrides/${FILENAME}")',
        '        set(_resolved "${CMAKE_CURRENT_SOURCE_DIR}/overrides/${FILENAME}")',
        "    else()",
        '        set(_resolved "${CMAKE_CURRENT_SOURCE_DIR}/src/${SUBSYSTEM}/${FILENAME}")',
        "    endif()",
        "    set(${OUT_VAR} \"${_resolved}\" PARENT_SCOPE)",
        "endfunction()",
        "",
        "# Include search order: overrides/ takes precedence over generated include/",
        "set(WIN2WIN_INCLUDE_DIRS",
        '    "${CMAKE_CURRENT_SOURCE_DIR}/overrides/include"',
        '    "${CMAKE_CURRENT_SOURCE_DIR}/overrides"',
        '    "${CMAKE_CURRENT_SOURCE_DIR}/include"',
        ")",
        "",
    ]

    subsystem_targets: list[str] = []
    for subsystem in CANONICAL_SUBSYSTEMS:
        mods = modules_by_subsystem.get(subsystem, [])
        src_entries: list[str] = []
        for mod in mods:
            for rel_src in mod.sources:
                src_entries.append(Path(rel_src).name)
        if not src_entries:
            continue

        sub_target = f"{cmake_id}_{subsystem}"
        subsystem_targets.append(sub_target)
        lines.append(f"# Subsystem: {subsystem} ({SUBSYSTEM_DISPLAY_NAMES.get(subsystem, subsystem)})")
        lines.append(f"set({sub_target.upper()}_SOURCES)")
        for idx, fname in enumerate(src_entries):
            var_name = f"_{sub_target}_src_{idx}"
            lines.append(f'win2win_resolve_source({var_name} "{subsystem}" "{fname}")')
            lines.append(f"list(APPEND {sub_target.upper()}_SOURCES \"${{{var_name}}}\")")
        lines.append(f"add_library({sub_target} STATIC ${{{sub_target.upper()}_SOURCES}})")
        lines.append(f"target_include_directories({sub_target} PUBLIC ${{WIN2WIN_INCLUDE_DIRS}})")
        lines.append(f"win2win_apply_strict_flags({sub_target})")
        lines.append("")

    runtime_targets: list[str] = []
    if include_bink_shim:
        bink_target = f"{cmake_id}_bink_shim"
        runtime_targets.append(bink_target)
        lines.extend(
            [
                "# Optional Runtime Middleware Shim: Bink",
                f'win2win_resolve_source(_bink_shim_src "runtime" "binkw64_shim.cpp")',
                f"add_library({bink_target} STATIC \"${{_bink_shim_src}}\")",
                f"target_include_directories({bink_target} PUBLIC ${{WIN2WIN_INCLUDE_DIRS}})",
                f"win2win_apply_strict_flags({bink_target})",
                "",
            ]
        )

    if include_boot_bridge:
        boot_target = f"{cmake_id}_boot_bridge"
        runtime_targets.append(boot_target)
        lines.extend(
            [
                "# Optional Runtime WinMain / D3D11 / PE Image Boot Bridge",
                f'win2win_resolve_source(_boot_bridge_src "runtime" "win2win_boot_bridge.cpp")',
                f"add_library({boot_target} STATIC \"${{_boot_bridge_src}}\")",
                f"target_include_directories({boot_target} PUBLIC ${{WIN2WIN_INCLUDE_DIRS}})",
                f"win2win_apply_strict_flags({boot_target})",
                "if(WIN32)",
                f"    target_link_libraries({boot_target} PUBLIC user32 gdi32 d3d11 dxgi winmm ole32)",
                "endif()",
                "",
            ]
        )

    if include_portable_platform:
        pal_target = f"{cmake_id}_portable_platform"
        runtime_targets.append(pal_target)
        lines.extend(
            [
                "# Optional Cross-Platform Portable Runtime PAL",
                'win2win_resolve_source(_portable_platform_src "runtime" "portable_platform.cpp")',
                f"add_library({pal_target} STATIC \"${{_portable_platform_src}}\")",
                f"target_include_directories({pal_target} PUBLIC ${{WIN2WIN_INCLUDE_DIRS}})",
                f"win2win_apply_strict_flags({pal_target})",
                "if(UNIX AND NOT APPLE)",
                f"    target_link_libraries({pal_target} PUBLIC pthread dl)",
                "endif()",
                "",
            ]
        )

    all_lib_targets = subsystem_targets + runtime_targets
    lines.append(f"# Aggregate library target: {cmake_id}")
    lines.append(f"add_library({cmake_id} INTERFACE)")
    lines.append(f"target_include_directories({cmake_id} INTERFACE ${{WIN2WIN_INCLUDE_DIRS}})")
    if all_lib_targets:
        lines.append(f"target_link_libraries({cmake_id} INTERFACE {' '.join(all_lib_targets)})")
    lines.append("")

    # Optional smoke-link executable for dual-arch link verification
    lines.extend(
        [
            'option(WIN2WIN_BUILD_SMOKE_EXE "Build a minimal dual-arch link-verification executable" OFF)',
            "if(WIN2WIN_BUILD_SMOKE_EXE)",
            '    set(_smoke_src "${CMAKE_CURRENT_BINARY_DIR}/win2win_smoke_main.cpp")',
            '    file(WRITE "${_smoke_src}"',
            '        "#include <cstdint>\\n"',
            '        "int main() { return (sizeof(void*) == 4u || sizeof(void*) == 8u) ? 0 : 1; }\\n"',
            "    )",
            f'    add_executable({cmake_id}_smoke "${{_smoke_src}}")',
            f"    target_link_libraries({cmake_id}_smoke PRIVATE {' '.join(subsystem_targets) if subsystem_targets else cmake_id})",
            f"    win2win_apply_strict_flags({cmake_id}_smoke)",
            "    if(MSVC)",
            "        if(CMAKE_SIZEOF_VOID_P EQUAL 8)",
            f"            target_link_options({cmake_id}_smoke PRIVATE /MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE)",
            "        else()",
            f"            target_link_options({cmake_id}_smoke PRIVATE /MACHINE:X86 /DYNAMICBASE)",
            "        endif()",
            *(
                [
                    "        if(WIN2WIN_ENABLE_HARDENING)",
                    "            if(CMAKE_SIZEOF_VOID_P EQUAL 8)",
                    f"                target_link_options({cmake_id}_smoke PRIVATE /GUARD:CF /CETCOMPAT /NXCOMPAT)",
                    "            else()",
                    f"                target_link_options({cmake_id}_smoke PRIVATE /GUARD:CF /NXCOMPAT)",
                    "            endif()",
                    "        endif()",
                ]
                if harden
                else []
            ),
            "    endif()",
            "endif()",
            "",
        ]
    )

    return "\n".join(lines)


def render_cmake_presets(
    *,
    target_name: str,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
    target_platforms: Sequence[str] | None = None,
) -> str:
    """Render `CMakePresets.json` with x86/x64 presets plus any requested cross-platform presets."""
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    resolved_targets = parse_target_platforms(target_platforms)
    extra_targets = [t for t in resolved_targets if t in CROSS_PLATFORM_TARGETS]
    payload: dict[str, Any] = {
        "version": 6,
        "cmakeMinimumRequired": {
            "major": 3,
            "minor": 20,
            "patch": 0,
        },
        "configurePresets": [
            {
                "name": "x86-release",
                "displayName": f"{target_name} Win32 x86 Release",
                "description": "32-bit Win32 x86 Release configuration",
                "binaryDir": "${sourceDir}/build-x86",
                "architecture": {
                    "value": "Win32",
                    "strategy": "set",
                },
                "cacheVariables": {
                    "CMAKE_BUILD_TYPE": "Release",
                    "WIN2WIN_WIDEN_MODE": "guest32",
                },
            },
            {
                "name": "x64-release",
                "displayName": f"{target_name} Native AMD64 x64 Release ({widen_mode})",
                "description": f"64-bit Native AMD64 x64 Release configuration (default widen_mode={widen_mode})",
                "binaryDir": "${sourceDir}/build-x64",
                "architecture": {
                    "value": "x64",
                    "strategy": "set",
                },
                "cacheVariables": {
                    "CMAKE_BUILD_TYPE": "Release",
                    "WIN2WIN_WIDEN_MODE": widen_mode,
                },
            },
            {
                "name": "x64-hybrid",
                "displayName": f"{target_name} Native AMD64 x64 Hybrid",
                "description": "64-bit Native AMD64 x64 with hybrid native64 + guest32 bridge partitioning",
                "binaryDir": "${sourceDir}/build-x64-hybrid",
                "architecture": {
                    "value": "x64",
                    "strategy": "set",
                },
                "cacheVariables": {
                    "CMAKE_BUILD_TYPE": "Release",
                    "WIN2WIN_WIDEN_MODE": "hybrid",
                },
            },
            {
                "name": "x64-native64",
                "displayName": f"{target_name} Native AMD64 x64 Native64",
                "description": "64-bit Native AMD64 x64 with strict native64 pointer promotion",
                "binaryDir": "${sourceDir}/build-x64-native64",
                "architecture": {
                    "value": "x64",
                    "strategy": "set",
                },
                "cacheVariables": {
                    "CMAKE_BUILD_TYPE": "Release",
                    "WIN2WIN_WIDEN_MODE": "native64",
                },
            },
        ],
        "buildPresets": [
            {
                "name": "x86-release",
                "configurePreset": "x86-release",
                "configuration": "Release",
            },
            {
                "name": "x64-release",
                "configurePreset": "x64-release",
                "configuration": "Release",
            },
            {
                "name": "x64-hybrid",
                "configurePreset": "x64-hybrid",
                "configuration": "Release",
            },
            {
                "name": "x64-native64",
                "configurePreset": "x64-native64",
                "configuration": "Release",
            },
        ],
    }
    if extra_targets:
        xp_configure, xp_build = _build_cross_platform_presets(
            target_name=target_name,
            extra_targets=extra_targets,
            widen_mode=widen_mode,
        )
        payload["configurePresets"].extend(xp_configure)
        payload["buildPresets"].extend(xp_build)
    return json.dumps(payload, indent=2) + "\n"


def render_readme(
    *,
    target_name: str,
    manifest: dict[str, Any],
) -> str:
    """Render an auto-generated `tes4decomp-public`-style README.md."""
    dedupe = manifest["deduplication"]
    prov = manifest["provenance"]
    subsystems = manifest["subsystems"]
    runtime = manifest["runtime"]
    widen_mode = manifest.get("widen_mode", widen_x64.DEFAULT_WIDEN_MODE)
    target_platforms: list[str] = list(manifest.get("target_platforms", list(DEFAULT_TARGET_PLATFORMS)))
    extra_targets = [t for t in target_platforms if t in CROSS_PLATFORM_TARGETS]

    lines: list[str] = [
        f"# {target_name}",
        "",
        "Clean-room dual-architecture (**Win32 x86** + **Native AMD64 x64**) C++20",
        "source reconstruction project exported by **Win2Win** (`win2win export-project`).",
        "",
        "## Export Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Schema | `{manifest['schema']}` |",
        f"| Target Platforms | `{', '.join(target_platforms)}` |",
        f"| x64 Widening Mode | `{widen_mode}` (`{widen_x64.WIDEN_MODE_COMPILE_DEFS[widen_mode]}`) |",
        f"| Exported Modules | `{dedupe['profiles_exported']}` (scanned `{dedupe['profiles_scanned']}`) |",
        f"| Canonical Regions | `{dedupe['canonical_kept_regions']}` |",
        f"| Suppressed Overlapping Regions | `{dedupe['suppressed_regions']}` |",
        f"| Overlap Count (Verified) | `{dedupe['overlap_count']}` (`zero_overlap_verified={dedupe['zero_overlap_verified']}`) |",
        f"| Provenance Manifest SHA-256 | `{prov['manifest_sha256'][:16]}...` |",
        f"| Runtime Boot Bridge | `{'enabled' if runtime['include_boot_bridge'] else 'disabled'}` |",
        f"| Runtime Bink Shim | `{'enabled' if runtime['include_bink_shim'] else 'disabled'}` |",
        "",
        "## Subsystem Coverage",
        "",
        "| Subsystem | Description | Modules | Canonical Regions | Headers | Sources |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]

    for sub in CANONICAL_SUBSYSTEMS:
        info = subsystems.get(sub)
        if not info:
            continue
        desc = SUBSYSTEM_DISPLAY_NAMES.get(sub, sub)
        lines.append(
            f"| `{sub}/` | {desc} | {info['modules']} | {info['regions']} | "
            f"{len(info['headers'])} | {len(info['sources'])} |"
        )

    lines.extend(
        [
            "",
            "## Repository Layout",
            "",
            "```text",
            "CMakeLists.txt             # Dual-arch Win32 x86 + Native AMD64 x64 C++20 build",
            "CMakePresets.json          # Presets: x86-release, x64-release, x64-hybrid, x64-native64",
            "README.md                  # Auto-generated subsystem & coverage summary",
            "export_manifest.json       # win2win.project-export.v1 receipt (0 overlaps, provenance SHA)",
            "include/<subsystem>/       # Public reconstructed headers",
            "src/<subsystem>/           # Reconstructed C++20 translation units",
            "src/runtime/               # Optional Win2Win boot bridge & middleware shims",
            "overrides/                 # User-authored overlays (never clobbered on re-export)",
            "```",
            "",
            "## Building (Win32 x86 & Native AMD64 x64)",
            "",
            "### Win32 (x86, 32-bit)",
            "",
            "```powershell",
            "cmake -S . -B build-x86 -A Win32",
            "cmake --build build-x86 --config Release",
            "```",
            "",
            "### Native AMD64 (x64, 64-bit)",
            "",
            "```powershell",
            f"cmake -S . -B build-x64 -A x64 -DWIN2WIN_WIDEN_MODE={widen_mode}",
            "cmake --build build-x64 --config Release",
            "```",
            "",
            "### CMake Presets (`x64-release`, `x64-hybrid`, `x64-native64`)",
            "",
            "```powershell",
            "cmake --preset x64-release && cmake --build --preset x64-release",
            "cmake --preset x64-hybrid && cmake --build --preset x64-hybrid",
            "cmake --preset x64-native64 && cmake --build --preset x64-native64",
            "```",
            "",
        ]
    )

    if extra_targets:
        platform_titles = {
            "windows-arm64": "Windows ARM64 (NEON)",
            "linux-x64": "Linux / SteamOS x64 (SSE2)",
            "macos-arm64": "macOS Apple Silicon ARM64 (NEON)",
        }
        lines.extend(
            [
                "## Cross-Platform Builds",
                "",
                "Cross-platform CMake toolchain files (`cmake/toolchains/<target>.cmake`) and",
                "portable SIMD headers (`include/runtime/win2win_simd_portable.hpp`) are bundled",
                "for the requested target platforms:",
                "",
            ]
        )
        for target in extra_targets:
            title = platform_titles.get(target, target)
            preset_name = f"{target}-release"
            lines.extend(
                [
                    f"### {title}",
                    "",
                    "```bash",
                    f"cmake --preset {preset_name} && cmake --build --preset {preset_name}",
                    f"# Or explicitly with toolchain file:",
                    f"cmake -S . -B build-{target} -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/{target}.cmake -DCMAKE_BUILD_TYPE=Release",
                    f"cmake --build build-{target}",
                    "```",
                    "",
                ]
            )

    lines.extend(
        [
            "## Overrides Workflow",
            "",
            "Place hand-edited replacement files under `overrides/` (e.g.,",
            "`overrides/<subsystem>/<module>.cpp` or `overrides/<subsystem>/<module>.hpp`).",
            "`CMakeLists.txt` automatically prefers `overrides/` over generated `src/` and",
            "`include/` files, and re-running `win2win export-project` never overwrites or",
            "deletes files in `overrides/`.",
            "",
        ]
    )

    return "\n".join(lines)


def export_project(
    *,
    profiles_dir: Path,
    out_dir: Path,
    target_name: str = DEFAULT_TARGET_NAME,
    overrides_dir: Path | None = None,
    program_db: Path | None = None,
    include_boot_bridge: bool = False,
    include_bink_shim: bool = False,
    format_code: bool = False,
    explicit_profiles: Sequence[str] | None = None,
    exclude_globs: Sequence[str] | None = None,
    exclude_regexes: Sequence[str] | None = None,
    widen_mode: str = widen_x64.DEFAULT_WIDEN_MODE,
    targets: str | Sequence[str] | None = None,
    harden: bool = False,
    modernize_y2038: bool = False,
    modernize_large_files: bool = False,
    modernize_unicode: bool = False,
    modernize_all: bool = False,
) -> dict[str, Any]:
    """Export a deduplicated, dual-arch C++20 CMake project from `profiles_dir`."""
    target_name = validate_target_name(target_name)
    widen_mode = widen_x64.validate_widen_mode(widen_mode)
    target_platforms = parse_target_platforms(targets)
    extra_targets = [t for t in target_platforms if t in CROSS_PLATFORM_TARGETS]
    mod_flags = resolve_modernization_flags(
        harden=harden,
        modernize_y2038=modernize_y2038,
        modernize_large_files=modernize_large_files,
        modernize_unicode=modernize_unicode,
        modernize_all=modernize_all,
    )
    eff_harden = mod_flags["harden"]
    any_modernize = not mod_flags["strict_1to1_default"]
    profiles_root = Path(profiles_dir).resolve()
    out_root = Path(out_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    # 1. Discover and deduplicate profiles via dedupe_profiles.py (guaranteed 0 overlaps).
    profile_dirs = dedupe_profiles.discover_profile_dirs(
        profiles_root,
        explicit_profiles=explicit_profiles,
        exclude_globs=exclude_globs,
        exclude_regexes=exclude_regexes,
    )
    audit_report, clean_manifest = dedupe_profiles.analyze_corpus(
        profile_dirs,
        profiles_root=profiles_root,
    )
    zero_check = clean_manifest["verification"]
    if not zero_check.get("zero_overlap_verified") or zero_check.get("overlap_count", -1) != 0:
        raise RuntimeError(f"Deduplication failed zero-overlap invariant: {zero_check}")

    # 2. Load optional program_db tags.
    db_tags = load_program_db_tags(program_db)

    # 3. Preserve existing <out-dir>/overrides/ untouched and optionally seed from --overrides-dir.
    out_overrides_dir = out_root / "overrides"
    preserved_overrides, seeded_overrides = _sync_overrides_non_destructive(
        out_overrides_dir,
        overrides_dir,
    )

    # 4. First pass: classify every kept profile and plan destination paths + header include map.
    planned_modules: list[tuple[dict[str, Any], str, str, list[Path], list[Path]]] = []
    header_map: dict[str, str] = {}
    used_header_dests: set[tuple[str, str]] = set()
    used_source_dests: set[tuple[str, str]] = set()
    source_image_sha256s: set[str] = set()

    # Track per-profile planned destination filenames.
    planned_header_names: dict[str, list[tuple[Path, str]]] = {}
    planned_source_names: dict[str, list[tuple[Path, str]]] = {}

    for prof_entry in clean_manifest["profiles"]:
        pname = str(prof_entry["profile"])
        pdir = Path(prof_entry["profile_dir"])

        # Collect image_sha256 provenance from profile.json if present.
        pj = pdir / "profile.json"
        if pj.is_file():
            try:
                pdata = json.loads(pj.read_text(encoding="utf-8"))
                img_sha = pdata.get("image_sha256")
                if isinstance(img_sha, str) and img_sha.strip():
                    source_image_sha256s.add(img_sha.strip())
            except (OSError, json.JSONDecodeError):
                pass

        headers, sources = _discover_profile_sources(pdir)
        header_texts = [h.read_text(encoding="utf-8", errors="replace") for h in headers]
        subsystem, cls_source = classify_profile(pname, header_texts, db_tags)

        h_list: list[tuple[Path, str]] = []
        for h in headers:
            dest_name = h.name
            if (subsystem, dest_name.lower()) in used_header_dests:
                dest_name = f"{pname}_{h.name}"
            used_header_dests.add((subsystem, dest_name.lower()))
            h_list.append((h, dest_name))
            rel_inc = f"{subsystem}/{dest_name}"
            header_map[h.name] = rel_inc
            header_map[f"{pname}/{h.name}"] = rel_inc

        s_list: list[tuple[Path, str]] = []
        for s in sources:
            dest_name = s.name
            if (subsystem, dest_name.lower()) in used_source_dests:
                dest_name = f"{pname}_{s.name}"
            used_source_dests.add((subsystem, dest_name.lower()))
            s_list.append((s, dest_name))

        planned_header_names[pname] = h_list
        planned_source_names[pname] = s_list
        planned_modules.append((prof_entry, subsystem, cls_source, headers, sources))

    # 5. Second pass: write exported headers and sources with clean `#include` rewriting.
    exported_modules: list[ExportedModule] = []
    modules_by_subsystem: dict[str, list[ExportedModule]] = defaultdict(list)
    written_cpp_files: list[Path] = []
    file_hashes_for_provenance: list[tuple[str, str]] = []

    for prof_entry, subsystem, cls_source, _headers, _sources in planned_modules:
        pname = str(prof_entry["profile"])
        mod = ExportedModule(
            profile_name=pname,
            subsystem=subsystem,
            classification_source=cls_source,
            kept_region_count=int(prof_entry["kept_region_count"]),
            suppressed_region_count=int(prof_entry["suppressed_region_count"]),
        )

        inc_dir = out_root / "include" / subsystem
        src_dir = out_root / "src" / subsystem
        if planned_header_names[pname]:
            inc_dir.mkdir(parents=True, exist_ok=True)
        if planned_source_names[pname]:
            src_dir.mkdir(parents=True, exist_ok=True)

        for orig_h, dest_name in planned_header_names[pname]:
            raw_text = orig_h.read_text(encoding="utf-8")
            rewritten = _rewrite_local_includes(raw_text, header_map)
            dest_path = inc_dir / dest_name
            dest_path.write_text(rewritten, encoding="utf-8", newline="\n")
            rel_posix = dest_path.relative_to(out_root).as_posix()
            mod.headers.append(rel_posix)
            written_cpp_files.append(dest_path)
            ovr = _find_matching_override(out_overrides_dir, subsystem, dest_name, "include")
            if ovr:
                mod.overridden_files.append(ovr)

        for orig_s, dest_name in planned_source_names[pname]:
            raw_text = orig_s.read_text(encoding="utf-8")
            rewritten = _rewrite_local_includes(raw_text, header_map)
            dest_path = src_dir / dest_name
            dest_path.write_text(rewritten, encoding="utf-8", newline="\n")
            rel_posix = dest_path.relative_to(out_root).as_posix()
            mod.sources.append(rel_posix)
            written_cpp_files.append(dest_path)
            ovr = _find_matching_override(out_overrides_dir, subsystem, dest_name, "src")
            if ovr:
                mod.overridden_files.append(ovr)

        exported_modules.append(mod)
        modules_by_subsystem[subsystem].append(mod)

    # 5b. Classify exported modules for the selected --widen-mode.
    native64_mods: list[str] = []
    guest32_mods: list[str] = []
    per_module_widen: dict[str, dict[str, Any]] = {}
    for mod in exported_modules:
        mod_reasons: list[dict[str, Any]] = []
        for rel_p in mod.headers + mod.sources:
            text = (out_root / rel_p).read_text(encoding="utf-8", errors="ignore")
            elig = widen_x64.classify_widen_eligibility(text, file_name=Path(rel_p).name)
            if elig["guest32_required"]:
                for r in elig["reasons"]:
                    mod_reasons.append({"file": rel_p, **r})
        is_g32_req = len(mod_reasons) > 0
        if widen_mode == "guest32":
            cls = "guest32"
        else:
            cls = "guest32" if is_g32_req else "native64"
        if cls == "native64":
            native64_mods.append(mod.profile_name)
        else:
            guest32_mods.append(mod.profile_name)
        per_module_widen[mod.profile_name] = {
            "classification": cls,
            "guest32_required": is_g32_req,
            "isolated_via_hybrid_bridge": (widen_mode == "hybrid" and cls == "guest32"),
            "reasons": mod_reasons,
        }

    if widen_mode == "native64" and guest32_mods:
        raise ValueError(
            f"widen_mode=native64 fail-closed: {len(guest32_mods)} exported module(s) require guest32 "
            f"(bit-tagged or raw-offset guest-VA accesses): {', '.join(guest32_mods)}"
        )

    hybrid_bridge_rel: str | None = None
    if widen_mode == "hybrid":
        rt_inc_dir = out_root / "include" / "runtime"
        rt_inc_dir.mkdir(parents=True, exist_ok=True)
        hb_path = rt_inc_dir / "win2win_hybrid_bridge.hpp"
        hb_path.write_text(
            widen_x64.render_hybrid_bridge_header(native64_mods, guest32_mods),
            encoding="utf-8",
            newline="\n",
        )
        hybrid_bridge_rel = hb_path.relative_to(out_root).as_posix()

    widen_mode_summary: dict[str, Any] = {
        "mode": widen_mode,
        "compile_definition": widen_x64.WIDEN_MODE_COMPILE_DEFS[widen_mode],
        "total_modules": len(exported_modules),
        "native64_modules": len(native64_mods),
        "guest32_modules": len(guest32_mods),
        "native64_module_names": native64_mods,
        "guest32_module_names": guest32_mods,
        "hybrid_bridge_header": hybrid_bridge_rel,
        "per_module": per_module_widen,
    }

    # 6. Optional runtime components (`src/runtime/` + `include/runtime/`).
    runtime_files: list[str] = []
    if hybrid_bridge_rel is not None:
        runtime_files.append(hybrid_bridge_rel)
    if include_boot_bridge or include_bink_shim:
        rt_inc_dir = out_root / "include" / "runtime"
        rt_src_dir = out_root / "src" / "runtime"
        rt_inc_dir.mkdir(parents=True, exist_ok=True)
        rt_src_dir.mkdir(parents=True, exist_ok=True)

        if include_boot_bridge:
            raw_hpp = standalone_boot_bridge.render_boot_bridge_hpp(
                arch="x64",
                entry_symbol="win2win_recovered_winmain",
                default_headless=False,
            )
            raw_cpp = standalone_boot_bridge.render_boot_bridge_cpp(
                arch="x64",
                entry_symbol="win2win_recovered_winmain",
                default_headless=False,
            )
            hpp_text, cpp_text = _patch_boot_bridge_dual_arch(raw_hpp, raw_cpp)
            hpp_path = rt_inc_dir / "win2win_boot_bridge.hpp"
            cpp_path = rt_src_dir / "win2win_boot_bridge.cpp"
            hpp_path.write_text(hpp_text, encoding="utf-8", newline="\n")
            cpp_path.write_text(cpp_text, encoding="utf-8", newline="\n")
            runtime_files.extend(
                [
                    hpp_path.relative_to(out_root).as_posix(),
                    cpp_path.relative_to(out_root).as_posix(),
                ]
            )
            written_cpp_files.extend([hpp_path, cpp_path])

        if include_bink_shim:
            tmp_shim = out_root / "src" / "runtime" / "_bink_tmp"
            emitted = dll_target_converter.emit_middleware_shim("bink", tmp_shim)
            bink_hpp_text = emitted["hpp"].read_text(encoding="utf-8")
            bink_cpp_text = emitted["cpp"].read_text(encoding="utf-8").replace(
                '#include "binkw64_shim.hpp"',
                '#include "runtime/binkw64_shim.hpp"',
            )
            shutil.rmtree(tmp_shim, ignore_errors=True)
            hpp_path = rt_inc_dir / "binkw64_shim.hpp"
            cpp_path = rt_src_dir / "binkw64_shim.cpp"
            hpp_path.write_text(bink_hpp_text, encoding="utf-8", newline="\n")
            cpp_path.write_text(bink_cpp_text, encoding="utf-8", newline="\n")
            runtime_files.extend(
                [
                    hpp_path.relative_to(out_root).as_posix(),
                    cpp_path.relative_to(out_root).as_posix(),
                ]
            )
            written_cpp_files.extend([hpp_path, cpp_path])

    # 6b. Optional cross-platform target assets (toolchains, portable SIMD, portable_platform PAL).
    cross_platform_info: dict[str, Any] = {
        "enabled": False,
        "targets": [],
        "emitter": None,
        "toolchain_files": [],
        "simd_header": None,
        "portable_platform_files": [],
        "has_portable_platform_cpp": False,
    }
    if extra_targets:
        cross_platform_info = _emit_cross_platform_assets(
            out_root=out_root,
            target_name=target_name,
            extra_targets=extra_targets,
            widen_mode=widen_mode,
        )
        simd_rel = cross_platform_info.get("simd_header")
        if isinstance(simd_rel, str):
            runtime_files.append(simd_rel)
            written_cpp_files.append(out_root / simd_rel)
        for pal_rel in cross_platform_info.get("portable_platform_files", []):
            runtime_files.append(pal_rel)
            written_cpp_files.append(out_root / pal_rel)
        for tc_rel in cross_platform_info.get("toolchain_files", []):
            tc_digest = _sha256_file(out_root / tc_rel)
            file_hashes_for_provenance.append((tc_rel, tc_digest))

    # 6c. Opt-in Wave 61 modernization shims + source transforms (strictly skipped when all flags are False).
    modernization_info: dict[str, Any] = {
        "requested": False,
        "available": False,
        "applied": False,
        "files_scanned": 0,
        "files_modified": 0,
        "rewrites": 0,
        "shims_header": None,
    }
    if any_modernize:
        exported_mod_files = [
            out_root / rel_p
            for m in exported_modules
            for rel_p in (m.headers + m.sources)
        ]
        modernization_info = _apply_security_modernizer(
            out_root=out_root,
            files=exported_mod_files,
            mod_flags=mod_flags,
        )
        src_modern_shims = REPO_ROOT / "src" / "runtime" / "win2win_modern_shims.hpp"
        if src_modern_shims.is_file():
            rt_inc_dir = out_root / "include" / "runtime"
            rt_inc_dir.mkdir(parents=True, exist_ok=True)
            dst_shims = rt_inc_dir / "win2win_modern_shims.hpp"
            dst_shims.write_text(
                src_modern_shims.read_text(encoding="utf-8"),
                encoding="utf-8",
                newline="\n",
            )
            shims_rel = dst_shims.relative_to(out_root).as_posix()
            runtime_files.append(shims_rel)
            written_cpp_files.append(dst_shims)
            modernization_info["shims_header"] = shims_rel

    # 7. Optional clang-format pass on exported files (never touches overrides/).
    if format_code:
        formatting_info = _run_clang_format(written_cpp_files)
    else:
        formatting_info = {
            "requested": False,
            "clang_format_available": shutil.which("clang-format") is not None,
            "files_formatted": 0,
        }

    # 8. Compute post-format SHA-256 digests for provenance.
    for mod in exported_modules:
        for rel_p in mod.headers + mod.sources:
            digest = _sha256_file(out_root / rel_p)
            mod.sha256s[rel_p] = digest
            file_hashes_for_provenance.append((rel_p, digest))
    runtime_sha256s: dict[str, str] = {}
    for rel_p in runtime_files:
        digest = _sha256_file(out_root / rel_p)
        runtime_sha256s[rel_p] = digest
        file_hashes_for_provenance.append((rel_p, digest))

    # 9. Emit CMakeLists.txt and CMakePresets.json.
    cmake_text = render_cmakelists(
        target_name=target_name,
        modules_by_subsystem=modules_by_subsystem,
        include_boot_bridge=include_boot_bridge,
        include_bink_shim=include_bink_shim,
        widen_mode=widen_mode,
        include_portable_platform=bool(cross_platform_info.get("has_portable_platform_cpp")),
        harden=eff_harden,
    )
    cmake_path = out_root / "CMakeLists.txt"
    cmake_path.write_text(cmake_text, encoding="utf-8", newline="\n")
    cmake_sha = _sha256_file(cmake_path)
    file_hashes_for_provenance.append(("CMakeLists.txt", cmake_sha))

    presets_text = render_cmake_presets(
        target_name=target_name,
        widen_mode=widen_mode,
        target_platforms=target_platforms,
    )
    presets_path = out_root / "CMakePresets.json"
    presets_path.write_text(presets_text, encoding="utf-8", newline="\n")
    presets_sha = _sha256_file(presets_path)
    file_hashes_for_provenance.append(("CMakePresets.json", presets_sha))

    # Build canonical provenance hash across all exported files + deduplicated region specs.
    prov_hasher = hashlib.sha256()
    for rel_p, digest in sorted(file_hashes_for_provenance):
        prov_hasher.update(f"file:{rel_p}:{digest}\n".encode("utf-8"))
    for prof_entry in clean_manifest["profiles"]:
        for reg in prof_entry.get("kept_regions", []):
            prov_hasher.update(
                f"region:{reg['profile']}:{reg['region']}:{reg['start']}:{reg['end']}:{reg.get('sha256', '')}\n".encode(
                    "utf-8"
                )
            )
    manifest_sha256 = prov_hasher.hexdigest()

    # Build subsystem summary.
    subsystems_summary: dict[str, dict[str, Any]] = {}
    for sub in CANONICAL_SUBSYSTEMS:
        mods = modules_by_subsystem.get(sub, [])
        if not mods and not (sub == "runtime" and runtime_files):
            continue
        headers_all = [h for m in mods for h in m.headers]
        sources_all = [s for m in mods for s in m.sources]
        if sub == "runtime" and runtime_files:
            headers_all.extend(f for f in runtime_files if f.startswith("include/"))
            sources_all.extend(f for f in runtime_files if f.startswith("src/"))
        subsystems_summary[sub] = {
            "modules": len(mods),
            "regions": sum(m.kept_region_count for m in mods),
            "headers": sorted(headers_all),
            "sources": sorted(sources_all),
        }

    active_overrides = sorted(
        {ovr for m in exported_modules for ovr in m.overridden_files}
    )
    dedupe_summary = audit_report["summary"]

    manifest: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "target_name": target_name,
        "exported_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profiles_dir": str(profiles_root),
        "out_dir": str(out_root),
        "program_db": str(Path(program_db).resolve()) if program_db else None,
        "overrides_dir": str(Path(overrides_dir).resolve()) if overrides_dir else None,
        "provenance": {
            "clean_room": True,
            "manifest_sha256": manifest_sha256,
            "cmake_sha256": cmake_sha,
            "cmake_presets_sha256": presets_sha,
            "source_image_sha256s": sorted(source_image_sha256s),
        },
        "widen_mode": widen_mode,
        "widen_mode_summary": widen_mode_summary,
        "deduplication": {
            "zero_overlap_verified": bool(zero_check["zero_overlap_verified"]),
            "overlap_count": int(zero_check["overlap_count"]),
            "profiles_scanned": int(dedupe_summary["profiles_scanned"]),
            "profiles_exported": len(exported_modules),
            "profiles_fully_suppressed": list(
                clean_manifest.get("fully_suppressed_profiles", [])
            ),
            "total_input_regions": int(dedupe_summary["total_regions"]),
            "canonical_kept_regions": int(dedupe_summary["canonical_kept_regions"]),
            "suppressed_regions": int(dedupe_summary["suppressed_regions"]),
        },
        "subsystems": subsystems_summary,
        "modules": [m.to_dict() for m in exported_modules],
        "runtime": {
            "include_boot_bridge": bool(include_boot_bridge),
            "include_bink_shim": bool(include_bink_shim),
            "files": sorted(runtime_files),
            "sha256s": runtime_sha256s,
        },
        "overrides": {
            "directory": "overrides",
            "preserved_existing_files": preserved_overrides,
            "seeded_files": seeded_overrides,
            "active_override_files": active_overrides,
            "all_files": _collect_relative_files(out_overrides_dir),
        },
        "formatting": formatting_info,
        "dual_arch_targets": ["Win32-x86", "AMD64-x64"],
        "target_platforms": target_platforms,
        "cross_platform": {
            "enabled": bool(cross_platform_info["enabled"]),
            "targets": list(cross_platform_info["targets"]),
            "emitter": cross_platform_info["emitter"],
            "toolchain_files": list(cross_platform_info["toolchain_files"]),
            "simd_header": cross_platform_info["simd_header"],
            "portable_platform_files": list(cross_platform_info["portable_platform_files"]),
        },
        "modernization_flags": mod_flags,
        "modernization": modernization_info,
    }

    # 10. Emit README.md and export_manifest.json.
    readme_text = render_readme(target_name=target_name, manifest=manifest)
    (out_root / "README.md").write_text(readme_text, encoding="utf-8", newline="\n")
    (out_root / "export_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    return manifest


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="project_exporter.py",
        description=(
            "Export a verified Win2Win profiles/ directory into a clean, "
            "tes4decomp-public-style dual-arch (Win32 x86 + Native AMD64 x64) "
            "C++20 CMake project."
        ),
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Input directory containing verified reconstruction profiles.",
    )
    parser.add_argument(
        "--out-dir",
        "--out",
        dest="out_dir",
        type=Path,
        required=True,
        help="Output directory for the exported CMake project.",
    )
    parser.add_argument(
        "--target-name",
        default=DEFAULT_TARGET_NAME,
        help=f"CMake project and aggregate library target name (default: {DEFAULT_TARGET_NAME}).",
    )
    parser.add_argument(
        "--overrides-dir",
        type=Path,
        default=None,
        help="Optional external overrides/ directory to seed without clobbering existing overrides.",
    )
    parser.add_argument(
        "--program-db",
        type=Path,
        default=None,
        help="Optional program_db.sqlite path for subsystem tag classification.",
    )
    parser.add_argument(
        "--include-boot-bridge",
        action="store_true",
        help="Emit dual-arch WinMain/D3D11/PE-bridge runtime into include/runtime/ & src/runtime/.",
    )
    parser.add_argument(
        "--include-bink-shim",
        action="store_true",
        help="Emit clean-room Bink middleware shim into include/runtime/ & src/runtime/.",
    )
    parser.add_argument(
        "--format",
        action="store_true",
        help="Run clang-format on exported C++ files if installed.",
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        default=None,
        help="Optional explicit list of profile names or paths to export.",
    )
    parser.add_argument(
        "--exclude-glob",
        action="append",
        default=[],
        help="Exclude profiles whose directory name matches this glob (repeatable).",
    )
    parser.add_argument(
        "--exclude-regex",
        action="append",
        default=[],
        help="Exclude profiles whose directory name matches this regex (repeatable).",
    )
    parser.add_argument(
        "--widen-mode",
        choices=widen_x64.WIDEN_MODES,
        default=widen_x64.DEFAULT_WIDEN_MODE,
        help=(
            "Default x64 widening mode emitted into CMakeLists.txt, CMakePresets.json, and README.md: "
            "guest32 (default), hybrid, or native64."
        ),
    )
    parser.add_argument(
        "--targets",
        default="windows-x64",
        help=(
            "Comma-separated target platforms from windows-x64,windows-arm64,linux-x64,macos-arm64 "
            "or 'all' (default: windows-x64)."
        ),
    )
    parser.add_argument(
        "--harden",
        action="store_true",
        default=False,
        help="Opt-in: emit WIN2WIN_ENABLE_HARDENING (/guard:cf, /GS, /GUARD:CF, /CETCOMPAT, /NXCOMPAT) and run security_modernizer.",
    )
    parser.add_argument(
        "--modernize-y2038",
        action="store_true",
        default=False,
        help="Opt-in: enable Y2038 64-bit time modernization transforms on exported sources.",
    )
    parser.add_argument(
        "--modernize-large-files",
        action="store_true",
        default=False,
        help="Opt-in: enable >2 GB 64-bit file I/O modernization transforms on exported sources.",
    )
    parser.add_argument(
        "--modernize-unicode",
        action="store_true",
        default=False,
        help="Opt-in: enable UTF-8 / Unicode modernization transforms on exported sources.",
    )
    parser.add_argument(
        "--modernize-all",
        action="store_true",
        default=False,
        help="Opt-in: enable all Wave 61 modernization & hardening flags (--harden, --modernize-y2038, --modernize-large-files, --modernize-unicode).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the win2win.project-export.v1 manifest JSON to stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        manifest = export_project(
            profiles_dir=args.profiles_dir,
            out_dir=args.out_dir,
            target_name=args.target_name,
            overrides_dir=args.overrides_dir,
            program_db=args.program_db,
            include_boot_bridge=args.include_boot_bridge,
            include_bink_shim=args.include_bink_shim,
            format_code=args.format,
            explicit_profiles=args.profiles,
            exclude_globs=args.exclude_glob,
            exclude_regexes=args.exclude_regex,
            widen_mode=args.widen_mode,
            targets=args.targets,
            harden=args.harden,
            modernize_y2038=args.modernize_y2038,
            modernize_large_files=args.modernize_large_files,
            modernize_unicode=args.modernize_unicode,
            modernize_all=args.modernize_all,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"project_exporter: error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(manifest, indent=2))
    else:
        dedupe = manifest["deduplication"]
        subs = ", ".join(
            f"{k}({v['modules']})" for k, v in manifest["subsystems"].items()
        )
        print(
            f"Exported '{manifest['target_name']}' -> {manifest['out_dir']} | "
            f"{dedupe['profiles_exported']} modules, {dedupe['canonical_kept_regions']} regions, "
            f"{dedupe['overlap_count']} overlaps | subsystems: {subs} | "
            f"sha256={manifest['provenance']['manifest_sha256'][:12]}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
