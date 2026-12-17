"""Autonomous end-to-end Win32-to-x64 reconstruction pipeline and performance benchmark.

Runs in a single unattended invocation from checked-in declarative profiles:
  Stage 1:   Generates a manifest-driven Win32 x86 CMake project from all
             declarative profiles (`generate_checkpoint_cmake.py`) and builds
             `win2win_recovered_modules.lib` with MSVC x86 (`/W4`).
  Stage 1.5: Runs `classify_widths.py --emit-layout-asserts` across all
             recovered BFBC2 profile headers, fails if any `unknown` field is
             detected, and compile-checks `dual_arch_layout_asserts.hpp` under
             both MSVC x86 (`vcvars32.bat`) and MSVC x64 (`vcvars64.bat`).
  Stage 2:   Runs automated Clang AST x64 widening (`widen_x64.py`) and native
             AMD64 PE32+ parity verification (`verify_native_x64_profile.py`)
             across all 29 recovered BFBC2 modules.
  Stage 3:   Compiles and runs a matched Win32 x86 (`/O2`) vs widened native
             Win64 x64 (`/O2`) performance benchmark on real recovered BFBC2
             functions (trig/handle-table + Frostbite 3D math & hashing from
             `frostbite_math_and_io`), verifying bit-exact checksum parity and
             measuring native x64 throughput vs x86.

Emits a structured `win2win.autonomous-pipeline-report.v1` JSON report and
exits non-zero if any required gate fails.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import statistics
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

import generate_checkpoint_cmake  # noqa: E402
import verify_native_x64_profile  # noqa: E402

REPORT_SCHEMA = "win2win.autonomous-pipeline-report.v1"
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

BENCH_DRIVER_SOURCE = r"""#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "startup_slots_01405b80.hpp"
#include "thread_handle_table.hpp"
#include "frostbite_math_and_io.hpp"

using namespace win2win::recovered;

namespace {

std::uint64_t g_closed_checksum = 0;

#if defined(_M_IX86) || defined(__i386__)
#define W2W_BENCH_STDCALL __stdcall
#define W2W_BENCH_CDECL __cdecl
#else
#define W2W_BENCH_STDCALL
#define W2W_BENCH_CDECL
#endif

constexpr std::uint32_t kBenchCrcBaseVa = 0x00100000u;
std::uint32_t g_bench_crc_table[256] = {};

std::uint8_t W2W_BENCH_CDECL bench_read_u8(std::uint32_t va) {
    const std::uint32_t off = va - kBenchCrcBaseVa;
    if (off >= sizeof(g_bench_crc_table)) {
        return 0u;
    }
    return reinterpret_cast<const std::uint8_t*>(g_bench_crc_table)[off];
}

void W2W_BENCH_CDECL bench_write_u8(std::uint32_t va, std::uint8_t value) {
    const std::uint32_t off = va - kBenchCrcBaseVa;
    if (off < sizeof(g_bench_crc_table)) {
        reinterpret_cast<std::uint8_t*>(g_bench_crc_table)[off] = value;
    }
}

std::uint32_t W2W_BENCH_CDECL bench_read_u32(std::uint32_t va) {
    const std::uint32_t idx = (va - kBenchCrcBaseVa) >> 2u;
    return (idx < 256u) ? g_bench_crc_table[idx] : 0u;
}

void W2W_BENCH_CDECL bench_write_u32(std::uint32_t va, std::uint32_t value) {
    const std::uint32_t idx = (va - kBenchCrcBaseVa) >> 2u;
    if (idx < 256u) {
        g_bench_crc_table[idx] = value;
    }
}

void W2W_BENCH_STDCALL noop_cs(CriticalSection32*) {}

int W2W_BENCH_STDCALL fast_get_exit_code(std::uint32_t handle, std::uint32_t* out_code) {
    *out_code = (handle & 1u) ? 0x103u : 0u;
    return 1;
}

int W2W_BENCH_STDCALL fast_close_handle(std::uint32_t handle) {
    g_closed_checksum = (g_closed_checksum * 1315423911ull) ^ static_cast<std::uint64_t>(handle);
    return 1;
}

std::uint64_t fnv1a_bytes(const void* data, std::size_t size, std::uint64_t seed) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::uint64_t h = seed;
    for (std::size_t i = 0; i < size; ++i) {
        h ^= static_cast<std::uint64_t>(p[i]);
        h *= 1099511628211ull;
    }
    return h;
}

}  // namespace

int main(int argc, char** argv) {
    int iterations = 10000;
    if (argc > 1) {
        int parsed = std::atoi(argv[1]);
        if (parsed > 0) {
            iterations = parsed;
        }
    }

    StartupRuntimeOps ops{};
    ops.initialize_cs = &noop_cs;
    ops.delete_cs = &noop_cs;
    ops.enter_cs = &noop_cs;
    ops.leave_cs = &noop_cs;
    ops.get_exit_code_thread = &fast_get_exit_code;
    ops.close_handle = &fast_close_handle;

    SinCosTable91 table{};
    ThreadHandleTable32 handles{};
    std::memset(&handles, 0, sizeof(handles));

    FrostbiteMathIoRuntimeOps mio_ops{};
    mio_ops.read_u8 = &bench_read_u8;
    mio_ops.write_u8 = &bench_write_u8;
    mio_ops.read_u32 = &bench_read_u32;
    mio_ops.write_u32 = &bench_write_u32;

    FrostbiteMathIoMat4 mat_a{};
    mat_a.rows[0] = {1.0f, 2.0f, 3.0f, 4.0f};
    mat_a.rows[1] = {5.0f, 6.0f, 7.0f, 8.0f};
    mat_a.rows[2] = {9.0f, 10.0f, 11.0f, 12.0f};
    mat_a.rows[3] = {13.0f, 14.0f, 15.0f, 16.0f};
    FrostbiteMathIoMat4 mat_t{};

    FrostbiteMathIoLinearTransform xform{};
    xform.left = {1.5f, 0.25f, -0.5f, 0.0f};
    xform.up = {-0.25f, 1.25f, 0.5f, 0.0f};
    xform.forward = {0.5f, -0.5f, 1.5f, 0.0f};
    xform.trans = {10.0f, -20.0f, 30.0f, 0.0f};

    static const char* kHashInputs[4] = {
        "levels/mp_001/terrain/heightfield.fbrb",
        "gameplay/vehicles/m1a2_abrams/chassis",
        "sound/weapons/an94/fire_loop_stereo",
        "shaders/frostbite/deferred_lighting_ps30",
    };

    LARGE_INTEGER freq{}, t0{}, t1{}, tm0{}, tm1{};
    ::QueryPerformanceFrequency(&freq);

    // Warmup
    recovered_init_sincos_table(&table);
    recovered_fb_crc32_init_table(0x1u, kBenchCrcBaseVa, &mio_ops);

    std::uint64_t checksum = 14695981039346656037ull;
    g_closed_checksum = 0;

    ::QueryPerformanceCounter(&t0);
    for (int iter = 0; iter < iterations; ++iter) {
        recovered_init_sincos_table(&table);
        // Hash 3 representative lanes + quantized trig values so x87/SSE2 rounding
        // differences <= 1 ULP don't diverge while proving full computation ran.
        const std::int32_t q0 = static_cast<std::int32_t>(std::llround(table.entries[0].cos_val * 10000.0f));
        const std::int32_t q45 = static_cast<std::int32_t>(std::llround(table.entries[45].sin_val * 10000.0f));
        const std::int32_t q90 = static_cast<std::int32_t>(std::llround(table.entries[90].sin_val * 10000.0f));
        const std::int32_t sample[3] = {q0, q45, q90};
        checksum = fnv1a_bytes(sample, sizeof(sample), checksum);

        handles.handles[0] = 0x1000u + static_cast<std::uint32_t>(iter & 0xFF);
        handles.handles[1] = 0x2001u;
        handles.handles[63] = 0x3002u;
        handles.handles[127] = 0x4004u;
        recovered_thread_table_close_all(&handles, 0u, &ops);
    }

    // Real Frostbite 3D math & hashing workload (frostbite_math_and_io)
    std::uint64_t fb_math_checksum = 14695981039346656037ull;
    ::QueryPerformanceCounter(&tm0);
    for (int iter = 0; iter < iterations; ++iter) {
        FrostbiteMathIoAxisAlignedBox box{};
        box.min_pt = {0.0f, 0.0f, 0.0f, 0.0f};
        box.max_pt = {0.0f, 0.0f, 0.0f, 0.0f};

        for (int k = 0; k < 4; ++k) {
            recovered_fb_mat4_transpose_sse(
                &mat_t.rows[0], &mat_t.rows[1], &mat_t.rows[2], &mat_t.rows[3],
                &mat_a.rows[0], &mat_a.rows[1], &mat_a.rows[2], &mat_a.rows[3]);

            const float fidx = static_cast<float>((iter + k) & 15) * 0.25f;
            const FrostbiteMathIoVec3 pt{fidx, fidx - 1.5f, 2.0f - fidx, 0.0f};
            FrostbiteMathIoVec3 pt_xf{};
            recovered_fb_linear_transform_point(&pt_xf, &pt, &xform);
            recovered_fb_aabb_add_point_sse(&box, &pt_xf);

            FrostbiteMathIoVec4 lerped{};
            recovered_fb_vec4_lerp(&lerped, &mat_t.rows[k], &mat_a.rows[k], 0.25f);

            const std::uint32_t h = recovered_fb_hash_fnv1a_cstr(kHashInputs[k]);
            const std::int32_t lanes[4] = {
                static_cast<std::int32_t>(std::llround(pt_xf.x * 16.0f)),
                static_cast<std::int32_t>(std::llround(lerped.w * 16.0f)),
                static_cast<std::int32_t>(std::llround((box.max_pt.x - box.min_pt.x) * 16.0f)),
                static_cast<std::int32_t>(h),
            };
            fb_math_checksum = fnv1a_bytes(lanes, sizeof(lanes), fb_math_checksum);
        }

        if ((iter & 63) == 0) {
            recovered_fb_crc32_init_table(static_cast<std::uint32_t>(iter), kBenchCrcBaseVa, &mio_ops);
            const std::uint32_t crc_sample = g_bench_crc_table[iter & 255];
            fb_math_checksum = fnv1a_bytes(&crc_sample, sizeof(crc_sample), fb_math_checksum);
        }
    }
    ::QueryPerformanceCounter(&tm1);
    ::QueryPerformanceCounter(&t1);

    checksum ^= g_closed_checksum ^ fb_math_checksum;
    const double elapsed_ms =
        (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);
    const double fb_math_elapsed_ms =
        (static_cast<double>(tm1.QuadPart - tm0.QuadPart) * 1000.0) / static_cast<double>(freq.QuadPart);

    std::printf(
        "{\"arch\":\"%s\",\"ptr_bytes\":%u,\"iterations\":%d,\"elapsed_ms\":%.3f,"
        "\"checksum\":\"%016llx\",\"frostbite_math_elapsed_ms\":%.3f,"
        "\"frostbite_math_checksum\":\"%016llx\"}\n",
#if defined(_M_X64) || defined(__x86_64__)
        "x64",
#else
        "x86",
#endif
        static_cast<unsigned>(sizeof(void*)),
        iterations,
        elapsed_ms,
        static_cast<unsigned long long>(checksum),
        fb_math_elapsed_ms,
        static_cast<unsigned long long>(fb_math_checksum));
    return 0;
}
"""


def find_vcvars(arch: str) -> Path:
    bat_name = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    candidates = [
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\{bat_name}"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    if vswhere.is_file():
        res = subprocess.run(
            [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            bat = Path(res.stdout.strip()) / "VC" / "Auxiliary" / "Build" / bat_name
            if bat.is_file():
                return bat
    raise FileNotFoundError(f"Could not locate {bat_name}")


def run_in_vs_env(arch: str, cmd_str: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    vcvars = find_vcvars(arch)
    cwd.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".cmd",
        prefix=f"w2w_{arch}_",
        dir=str(cwd),
        delete=False,
        encoding="utf-8",
    ) as tf:
        tf.write("@echo off\r\n")
        tf.write(f'call "{vcvars}" >nul\r\n')
        tf.write("if errorlevel 1 exit /b %errorlevel%\r\n")
        tf.write(f"{cmd_str}\r\n")
        bat_path = Path(tf.name)
    try:
        return subprocess.run(
            ["cmd", "/d", "/c", str(bat_path)],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        bat_path.unlink(missing_ok=True)


def verify_pe_arch(exe_path: Path, expected_machine: int, expected_magic: int) -> dict[str, Any]:
    pe = pefile.PE(str(exe_path), fast_load=True)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        magic = int(pe.OPTIONAL_HEADER.Magic)
    finally:
        pe.close()
    if machine != expected_machine or magic != expected_magic:
        raise RuntimeError(
            f"{exe_path.name}: PE header mismatch (machine=0x{machine:04x}, magic=0x{magic:03x}, "
            f"expected 0x{expected_machine:04x}/0x{expected_magic:03x})"
        )
    return {
        "path": str(exe_path),
        "machine": f"0x{machine:04x}",
        "magic": f"0x{magic:03x}",
        "size_bytes": exe_path.stat().st_size,
        "sha256": hashlib.sha256(exe_path.read_bytes()).hexdigest(),
    }


def stage1_win32_checkpoint_build(profiles: list[Path], work_dir: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    cmake_src = work_dir / "win32_checkpoint_src"
    cmake_build = work_dir / "win32_checkpoint_build"
    manifest = generate_checkpoint_cmake.generate_project(
        profiles, cmake_src, "Win2WinAutonomousCheckpoint"
    )

    ninja = shutil.which("ninja")
    generator = '-G "Ninja"' if ninja else ""
    cfg_cmd = f'cmake -S "{cmake_src}" -B "{cmake_build}" {generator} -DCMAKE_BUILD_TYPE=Release'
    cfg = run_in_vs_env("x86", cfg_cmd, work_dir)
    if cfg.returncode != 0:
        raise RuntimeError(f"Stage 1 CMake configure failed:\n{cfg.stdout}\n{cfg.stderr}")

    bld_cmd = f'cmake --build "{cmake_build}" --config Release'
    bld = run_in_vs_env("x86", bld_cmd, work_dir)
    if bld.returncode != 0:
        raise RuntimeError(f"Stage 1 Win32 x86 build failed:\n{bld.stdout}\n{bld.stderr}")

    libs = list(cmake_build.rglob("win2win_recovered_modules.lib"))
    if not libs:
        raise RuntimeError("Stage 1 failed to produce win2win_recovered_modules.lib")
    lib_path = libs[0]

    return {
        "status": "passed",
        "module_count": manifest["module_count"],
        "ordered_slot_count": manifest["ordered_slot_count"],
        "image_sha256": manifest["image_sha256"],
        "library_path": str(lib_path),
        "library_size_bytes": lib_path.stat().st_size,
        "library_sha256": hashlib.sha256(lib_path.read_bytes()).hexdigest(),
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def stage1_5_width_classification_gate(profiles: list[Path], work_dir: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    stage_dir = work_dir / "width_classification"
    staged_headers_dir = stage_dir / "staged_headers"
    stage_dir.mkdir(parents=True, exist_ok=True)
    staged_headers_dir.mkdir(parents=True, exist_ok=True)

    headers: list[Path] = []
    seen_headers: set[Path] = set()
    for prof in profiles:
        for hpp in sorted(prof.parent.glob("*.hpp")):
            resolved = hpp.resolve()
            if resolved not in seen_headers:
                seen_headers.add(resolved)
                headers.append(resolved)

    if not headers:
        raise FileNotFoundError("Stage 1.5 found no recovered profile headers (.hpp) to classify")

    report_json = stage_dir / "width-classification-report.json"
    asserts_hpp = stage_dir / "dual_arch_layout_asserts.hpp"
    classifier_script = SCRIPT_DIR / "classify_widths.py"

    cls_cmd = [
        sys.executable,
        "-B",
        str(classifier_script),
        *(str(h) for h in headers),
        "--out",
        str(report_json),
        "--emit-layout-asserts",
        str(asserts_hpp),
    ]
    cls_proc = subprocess.run(
        cls_cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )
    if cls_proc.returncode != 0 or not report_json.is_file() or not asserts_hpp.is_file():
        raise RuntimeError(
            f"Stage 1.5 classify_widths.py failed (rc={cls_proc.returncode}):\n"
            f"STDOUT:\n{cls_proc.stdout}\nSTDERR:\n{cls_proc.stderr}"
        )

    cls_report = json.loads(report_json.read_text(encoding="utf-8"))
    summary = cls_report.get("summary", {})
    field_categories = dict(summary.get("field_counts", {}))
    unknown_fields = int(field_categories.get("unknown", 0))
    if unknown_fields > 0:
        raise RuntimeError(
            f"Stage 1.5 width classification gate failed: {unknown_fields} unknown field(s) detected "
            f"(field_categories={field_categories})"
        )

    asserts_text = asserts_hpp.read_text(encoding="utf-8")
    if "#if defined(_M_X64)" not in asserts_text or "static_assert(" not in asserts_text:
        raise RuntimeError(
            f"Stage 1.5 emitted layout assertion header {asserts_hpp} is missing dual-arch static_assert guards"
        )

    # Stage header copies so any identically named structs defined across
    # multiple profiles (e.g., CriticalSection32 or future sharded structs like
    # TypeInfo4Node32) are deduplicated with include guards, and x86-only
    # static_asserts on widening structs are guarded for x64 compilation while
    # remaining active on x86.
    struct_file_counts: dict[str, int] = {}
    struct_layout_sigs: dict[str, set[tuple[Any, Any, Any, Any]]] = {}
    widening_structs_set: set[str] = set()
    for frep in cls_report.get("files", []):
        seen_in_file: set[str] = set()
        for s in frep.get("structs", []):
            sname = s["name"]
            if s.get("widens_on_x64"):
                widening_structs_set.add(sname)
            if sname not in seen_in_file:
                seen_in_file.add(sname)
                struct_file_counts[sname] = struct_file_counts.get(sname, 0) + 1
            sig = (
                s.get("i386_size"),
                s.get("i386_align"),
                s.get("amd64_size"),
                s.get("amd64_align"),
            )
            struct_layout_sigs.setdefault(sname, set()).add(sig)

    widening_structs = sorted(widening_structs_set)
    duplicated_structs = sorted(
        {name for name, cnt in struct_file_counts.items() if cnt > 1}
        | {"CriticalSection32"}
    )
    conflicting_structs = sorted(
        name for name, sigs in struct_layout_sigs.items() if len(sigs) > 1
    )

    include_dirs: list[Path] = [stage_dir]
    include_names: list[str] = []
    staged_header_paths: list[Path] = []
    for hpp in headers:
        mod_dir = staged_headers_dir / hpp.parent.name
        mod_dir.mkdir(parents=True, exist_ok=True)
        dst = mod_dir / hpp.name
        shutil.copy2(hpp, dst)
        verify_native_x64_profile.deduplicate_shared_structs_in_header(
            dst, duplicated_structs
        )
        verify_native_x64_profile.guard_x86_static_asserts_for_staging(
            dst, widening_structs
        )
        if mod_dir not in include_dirs:
            include_dirs.append(mod_dir)
        include_names.append(hpp.name)
        staged_header_paths.append(dst)

    if not conflicting_structs:
        check_cpp = stage_dir / "check_dual_arch_layout.cpp"
        check_lines = [
            "// Auto-generated Stage 1.5 dual-arch layout assertion compile-check",
            *(f'#include "{name}"' for name in include_names),
            f'#include "{asserts_hpp.name}"',
            "",
            "int w2w_stage1_5_layout_anchor() {",
            "    return static_cast<int>(sizeof(void*));",
            "}",
            "",
        ]
        check_cpp.write_text("\n".join(check_lines), encoding="utf-8")

        inc_flags = " ".join(f'/I"{d}"' for d in include_dirs)
        x86_obj = stage_dir / "check_dual_arch_x86.obj"
        x64_obj = stage_dir / "check_dual_arch_x64.obj"

        x86_cmd = f'cl /nologo /std:c++20 /W4 /c {inc_flags} "{check_cpp}" /Fo:"{x86_obj}"'
        x64_cmd = f'cl /nologo /std:c++20 /W4 /c {inc_flags} "{check_cpp}" /Fo:"{x64_obj}"'

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_x86 = pool.submit(run_in_vs_env, "x86", x86_cmd, stage_dir)
            fut_x64 = pool.submit(run_in_vs_env, "x64", x64_cmd, stage_dir)
            res_x86 = fut_x86.result()
            res_x64 = fut_x64.result()

        if res_x86.returncode != 0 or not x86_obj.is_file():
            raise RuntimeError(
                f"Stage 1.5 MSVC x86 dual-arch layout compile-check failed:\n"
                f"{res_x86.stdout}\n{res_x86.stderr}"
            )
        if res_x64.returncode != 0 or not x64_obj.is_file():
            raise RuntimeError(
                f"Stage 1.5 MSVC x64 dual-arch layout compile-check failed:\n"
                f"{res_x64.stdout}\n{res_x64.stderr}"
            )
    else:
        # Fallback: compile-check each header in its own TU with per-file layout
        # assertions when identically named structs have conflicting layouts.
        import classify_widths  # noqa: E402

        per_header_dir = stage_dir / "per_header_checks"
        per_header_dir.mkdir(parents=True, exist_ok=True)
        for idx, (frep, dst) in enumerate(
            zip(cls_report.get("files", []), staged_header_paths)
        ):
            per_asserts = per_header_dir / f"asserts_{idx}_{dst.stem}.hpp"
            per_asserts.write_text(
                classify_widths.render_layout_asserts_header(
                    {"schema": cls_report.get("schema"), "files": [frep]}
                ),
                encoding="utf-8",
            )
            per_cpp = per_header_dir / f"check_{idx}_{dst.stem}.cpp"
            per_cpp.write_text(
                "\n".join(
                    [
                        f'#include "{dst.name}"',
                        f'#include "{per_asserts.name}"',
                        "int w2w_stage1_5_layout_anchor() { return static_cast<int>(sizeof(void*)); }",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            per_inc = f'/I"{dst.parent}" /I"{per_header_dir}"'
            for arch in ("x86", "x64"):
                obj_path = per_header_dir / f"check_{idx}_{dst.stem}_{arch}.obj"
                cmd = f'cl /nologo /std:c++20 /W4 /c {per_inc} "{per_cpp}" /Fo:"{obj_path}"'
                res = run_in_vs_env(arch, cmd, per_header_dir)
                if res.returncode != 0 or not obj_path.is_file():
                    raise RuntimeError(
                        f"Stage 1.5 MSVC {arch} per-header compile-check failed for {dst.name}:\n"
                        f"{res.stdout}\n{res.stderr}"
                    )

    return {
        "status": "passed",
        "files_classified": summary.get("file_count", len(headers)),
        "struct_count": summary.get("struct_count", 0),
        "fixed_wire_struct_count": summary.get("fixed_wire_struct_count", 0),
        "invariant_fixed_wire_count": summary.get("invariant_fixed_wire_count", 0),
        "widening_fixed_wire_count": summary.get("widening_fixed_wire_count", 0),
        "host_struct_count": summary.get("host_struct_count", 0),
        "function_count": summary.get("function_count", 0),
        "field_categories": field_categories,
        "unknown_fields": unknown_fields,
        "duplicated_structs_guarded": duplicated_structs,
        "backends_used": cls_report.get("backends_used", []),
        "layout_asserts_header": str(asserts_hpp),
        "report_path": str(report_json),
        "msvc_x86_compile_check": "passed",
        "msvc_x64_compile_check": "passed",
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def stage2_native_x64_parity(work_dir: Path, runs: int) -> dict[str, Any]:
    t0 = time.perf_counter()
    x64_dir = work_dir / "native_x64_parity"
    report = verify_native_x64_profile.run_verification(
        out_dir=x64_dir,
        launches=runs,
        compiler="auto",
    )
    if not report.get("all_passed"):
        raise RuntimeError(f"Stage 2 native x64 parity failed: {json.dumps(report, indent=2)}")
    report["elapsed_s"] = round(time.perf_counter() - t0, 3)
    return report


def stage3_x86_vs_x64_benchmark(
    work_dir: Path,
    widening_reports: dict[str, Any],
    iterations: int,
    trials: int,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    bench_dir = work_dir / "perf_benchmark"
    bench_dir.mkdir(parents=True, exist_ok=True)
    driver_cpp = bench_dir / "bench_driver.cpp"
    driver_cpp.write_text(BENCH_DRIVER_SOURCE, encoding="utf-8")

    # --- Build Win32 x86 (/O2) directly from original Phase 1 recovered sources ---
    x86_exe = bench_dir / "bench_x86.exe"
    x86_tht_dir = PROFILES_DIR / "thread_handle_table"
    x86_s80_dir = PROFILES_DIR / "startup_slots_01405b80"
    x86_fbm_dir = PROFILES_DIR / "frostbite_math_and_io"
    x86_cmd = (
        f'cl /nologo /std:c++20 /EHsc /O2 /MT '
        f'/I"{x86_tht_dir}" /I"{x86_s80_dir}" /I"{x86_fbm_dir}" '
        f'"{driver_cpp}" '
        f'"{x86_tht_dir / "thread_handle_table.cpp"}" '
        f'"{x86_s80_dir / "startup_slots_01405b80.cpp"}" '
        f'"{x86_fbm_dir / "frostbite_math_and_io.cpp"}" '
        f'/Fe:"{x86_exe}"'
    )
    res_x86 = run_in_vs_env("x86", x86_cmd, bench_dir)
    if res_x86.returncode != 0 or not x86_exe.is_file():
        raise RuntimeError(f"Stage 3 x86 benchmark compile failed:\n{res_x86.stdout}\n{res_x86.stderr}")
    x86_pe = verify_pe_arch(x86_exe, IMAGE_FILE_MACHINE_I386, PE32_MAGIC)

    # --- Build Native Win64 x64 (/O2) from Clang-widened Phase 2 sources ---
    x64_exe = bench_dir / "bench_x64.exe"
    x64_cpp_files: list[Path] = []
    x64_inc_dirs: list[Path] = []
    bench_modules = ("thread_handle_table", "startup_slots_01405b80", "frostbite_math_and_io")
    for mod_name in bench_modules:
        mod_report = widening_reports.get(mod_name, {})
        for file_rep in mod_report.get("files", []):
            out_str = file_rep.get("output")
            if not out_str:
                continue
            out_file = Path(out_str)
            if out_file.suffix.lower() in (".h", ".hpp"):
                if out_file.parent not in x64_inc_dirs:
                    x64_inc_dirs.append(out_file.parent)
            elif out_file.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                x64_cpp_files.append(out_file)
    inc_flags = " ".join(f'/I"{d}"' for d in x64_inc_dirs)
    src_args = " ".join(f'"{p}"' for p in x64_cpp_files)
    x64_cmd = (
        f'cl /nologo /std:c++20 /EHsc /O2 /MT '
        f'{inc_flags} "{driver_cpp}" {src_args} /Fe:"{x64_exe}"'
    )
    res_x64 = run_in_vs_env("x64", x64_cmd, bench_dir)
    if res_x64.returncode != 0 or not x64_exe.is_file():
        raise RuntimeError(f"Stage 3 x64 benchmark compile failed:\n{res_x64.stdout}\n{res_x64.stderr}")
    x64_pe = verify_pe_arch(x64_exe, IMAGE_FILE_MACHINE_AMD64, PE32_PLUS_MAGIC)

    # --- Run interleaved trials for fair timing comparison ---
    x86_samples: list[float] = []
    x64_samples: list[float] = []
    x86_checksums: set[str] = set()
    x64_checksums: set[str] = set()
    x86_fb_math_samples: list[float] = []
    x64_fb_math_samples: list[float] = []
    x86_fb_math_checksums: set[str] = set()
    x64_fb_math_checksums: set[str] = set()

    for _ in range(trials):
        r86 = subprocess.run([str(x86_exe), str(iterations)], capture_output=True, text=True, check=True)
        d86 = json.loads(r86.stdout.strip())
        x86_samples.append(float(d86["elapsed_ms"]))
        x86_checksums.add(str(d86["checksum"]))
        x86_fb_math_samples.append(float(d86["frostbite_math_elapsed_ms"]))
        x86_fb_math_checksums.add(str(d86["frostbite_math_checksum"]))

        r64 = subprocess.run([str(x64_exe), str(iterations)], capture_output=True, text=True, check=True)
        d64 = json.loads(r64.stdout.strip())
        x64_samples.append(float(d64["elapsed_ms"]))
        x64_checksums.add(str(d64["checksum"]))
        x64_fb_math_samples.append(float(d64["frostbite_math_elapsed_ms"]))
        x64_fb_math_checksums.add(str(d64["frostbite_math_checksum"]))

    if len(x86_checksums) != 1 or len(x64_checksums) != 1 or x86_checksums != x64_checksums:
        raise RuntimeError(
            f"Stage 3 benchmark checksum mismatch: x86={sorted(x86_checksums)} vs x64={sorted(x64_checksums)}"
        )
    if (
        len(x86_fb_math_checksums) != 1
        or len(x64_fb_math_checksums) != 1
        or x86_fb_math_checksums != x64_fb_math_checksums
    ):
        raise RuntimeError(
            f"Stage 3 Frostbite math checksum mismatch: "
            f"x86={sorted(x86_fb_math_checksums)} vs x64={sorted(x64_fb_math_checksums)}"
        )

    x86_median_ms = statistics.median(x86_samples)
    x64_median_ms = statistics.median(x64_samples)
    speedup = round(x86_median_ms / x64_median_ms, 3) if x64_median_ms > 0 else 0.0

    x86_fb_math_median_ms = statistics.median(x86_fb_math_samples)
    x64_fb_math_median_ms = statistics.median(x64_fb_math_samples)
    fb_math_speedup = (
        round(x86_fb_math_median_ms / x64_fb_math_median_ms, 3)
        if x64_fb_math_median_ms > 0
        else 0.0
    )

    return {
        "status": "passed",
        "bench_modules": list(bench_modules),
        "iterations": iterations,
        "trials": trials,
        "checksum": next(iter(x64_checksums)),
        "checksum_match": True,
        "x86_pe": x86_pe,
        "x64_pe": x64_pe,
        "x86_median_ms": round(x86_median_ms, 3),
        "x64_median_ms": round(x64_median_ms, 3),
        "x64_speedup_vs_x86": speedup,
        "frostbite_math_benchmark": {
            "functions": [
                "fb_mat4_transpose_sse",
                "fb_linear_transform_point",
                "fb_vec4_lerp",
                "fb_aabb_add_point_sse",
                "fb_hash_fnv1a_cstr",
                "fb_crc32_init_table",
            ],
            "checksum": next(iter(x64_fb_math_checksums)),
            "checksum_match": True,
            "x86_median_ms": round(x86_fb_math_median_ms, 3),
            "x64_median_ms": round(x64_fb_math_median_ms, 3),
            "x64_speedup_vs_x86": fb_math_speedup,
        },
        "elapsed_s": round(time.perf_counter() - t0, 3),
    }


def run_pipeline(
    profiles_dir: Path,
    out_dir: Path,
    parity_runs: int = 10,
    bench_iterations: int = 10000,
    bench_trials: int = 5,
) -> dict[str, Any]:
    t_total = time.perf_counter()
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    profiles = sorted(profiles_dir.resolve().glob("*/profile.json"))
    if not profiles:
        raise FileNotFoundError(f"No declarative profiles found under {profiles_dir}")

    s1 = stage1_win32_checkpoint_build(profiles, out_dir)
    s1_5 = stage1_5_width_classification_gate(profiles, out_dir)
    s2 = stage2_native_x64_parity(out_dir, runs=parity_runs)
    s3 = stage3_x86_vs_x64_benchmark(
        out_dir,
        widening_reports=s2["widening_reports"],
        iterations=bench_iterations,
        trials=bench_trials,
    )

    report = {
        "schema": REPORT_SCHEMA,
        "status": "passed",
        "profiles_discovered": len(profiles),
        "stage1_win32_build": s1,
        "stage1_5_width_classification_gate": s1_5,
        "stage2_native_x64_parity": {
            "status": "passed" if s2["all_passed"] else "failed",
            "compiler": s2["compiler"]["kind"],
            "modules_verified": len(s2["modules"]),
            "modules": s2["modules"],
            "launches": s2["launches"],
            "median_ms": s2["median_ms"],
            "pe_machine": s2["pe"]["machine_hex"],
            "pe_magic": s2["pe"]["magic_hex"],
            "elapsed_s": s2["elapsed_s"],
        },
        "stage3_x86_vs_x64_benchmark": s3,
        "total_elapsed_s": round(time.perf_counter() - t_total, 3),
    }
    report_path = out_dir / "autonomous-pipeline-report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles-dir", type=Path, default=PROFILES_DIR)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--parity-runs", type=int, default=10)
    parser.add_argument("--bench-iterations", type=int, default=10000)
    parser.add_argument("--bench-trials", type=int, default=5)
    args = parser.parse_args()

    if args.out is not None:
        report = run_pipeline(
            profiles_dir=args.profiles_dir,
            out_dir=args.out,
            parity_runs=args.parity_runs,
            bench_iterations=args.bench_iterations,
            bench_trials=args.bench_trials,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="win2win_autonomous_") as tmp:
            report = run_pipeline(
                profiles_dir=args.profiles_dir,
                out_dir=Path(tmp),
                parity_runs=args.parity_runs,
                bench_iterations=args.bench_iterations,
                bench_trials=args.bench_trials,
            )

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
