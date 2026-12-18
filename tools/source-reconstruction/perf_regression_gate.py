"""Per-subsystem x86 vs native x64 hot-path profiler and performance regression gate.

Extends Stage 3 of `run_autonomous_pipeline.py` into a standalone per-subsystem
microbenchmark profiler and regression gate (schema `win2win.perf-regression-gate.v1`).

Capabilities:
  1. Live native benchmarking (`--subsystems ...` or `--custom-bench-cpp` /
     `--custom-x86-exe` + `--custom-x64-exe`):
     - Widens selected verified Win32 profiles (`frostbite_math_and_io`,
       `havok_mopp_assembler`, `startup_slots_01405b80`, `thread_handle_table`)
       via `widen_x64.py`, compiles matched Win32 x86 (`/O2`) and native Win64
       x64 (`/O2`) benchmark executables with MSVC, verifies PE headers
       (`0x014C`/`0x10B` vs `0x8664`/`0x20B`), and runs interleaved trials using
       high-resolution `QueryPerformanceCounter` timing.
     - Measures per-subsystem `ns/op`, `ops/sec`, bit-exact 64-bit checksum
       parity, and `speedup = x86_ns_per_op / x64_ns_per_op`.
  2. Deterministic offline gate evaluation (`--evaluate-json <measurements.json>`):
     - Evaluates pre-recorded or synthetic measurement sets against configurable
       per-subsystem (`--min-ratio`, `--subsystem-min-ratio NAME=RATIO`) and
       overall (`--min-overall-ratio`) speedup thresholds plus checksum parity.
     - Flags any subsystem slower than its threshold as `REGRESSION` and any
       checksum divergence as `CHECKSUM_MISMATCH`, exiting non-zero on failure.
  3. Structured reporting:
     - Emits `win2win.perf-regression-gate.v1` JSON (`--json-out`) and a clean
       Markdown summary table (`--md-out`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_autonomous_pipeline  # noqa: E402
import verify_native_x64_profile  # noqa: E402
import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.perf-regression-gate.v1"
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

BUILTIN_SUBSYSTEMS: dict[str, dict[str, Any]] = {
    "frostbite_math_and_io": {
        "module": "frostbite_math_and_io",
        "description": "Frostbite 3D SSE math, transforms, AABB, FNV-1a & CRC32 hashing",
        "functions": [
            "recovered_fb_mat4_transpose_sse",
            "recovered_fb_linear_transform_point",
            "recovered_fb_vec4_lerp",
            "recovered_fb_aabb_add_point_sse",
            "recovered_fb_hash_fnv1a_cstr",
            "recovered_fb_crc32_init_table",
        ],
        "ops_per_iter": 4,
    },
    "havok_mopp_assembler": {
        "module": "havok_mopp_assembler",
        "description": "Havok MOPP bounding-volume quantization and split metadata",
        "functions": [
            "recovered_mopp_default_assembler_calc_code_info",
            "recovered_mopp_default_assembler_get_num_splits",
            "recovered_mopp_default_assembler_get_split_dirs_va",
            "recovered_mopp_assembler_dtor",
        ],
        "ops_per_iter": 8,
    },
    "startup_slots_01405b80": {
        "module": "startup_slots_01405b80",
        "description": "Startup 91-entry sin/cos lookup table generation",
        "functions": [
            "recovered_init_sincos_table",
        ],
        "ops_per_iter": 1,
    },
    "thread_handle_table": {
        "module": "thread_handle_table",
        "description": "Win32 thread handle table close-all sweep",
        "functions": [
            "recovered_thread_table_close_all",
        ],
        "ops_per_iter": 1,
    },
    "frostbite_memory_and_streams": {
        "module": "frostbite_memory_and_streams",
        "description": "Frostbite Fletcher-16, varint codec, bitarray popcount & hash load factor",
        "functions": [
            "recovered_fb_compute_fletcher16",
            "recovered_fb_write_var_uint32",
            "recovered_fb_read_var_uint32",
            "recovered_fb_bitarray_popcount",
            "recovered_fb_hashtable_load_factor",
        ],
        "ops_per_iter": 4,
    },
    "frostbite_hot_path_callees": {
        "module": "frostbite_hot_path_callees",
        "description": "Frostbite hot-path Adler-32 checksum, byte-range search & uniform scan",
        "functions": [
            "fb_hp_adler32_checksum",
            "fb_hp_byte_range_search",
            "fb_hp_mem_all_bytes_equal",
        ],
        "ops_per_iter": 4,
    },
    "engine_bulk_cfg_0": {
        "module": "engine_bulk_cfg_0",
        "description": "SSA-raised CFG linear/branch/FP engine functions",
        "functions": [
            "recovered_engine_bulk_cfg_0_cfg_linear_00401140",
            "recovered_engine_bulk_cfg_0_cfg_linear_004011d0",
            "recovered_engine_bulk_cfg_0_cfg_linear_00401240",
            "recovered_engine_bulk_cfg_0_cfg_linear_004022b0",
            "recovered_engine_bulk_cfg_0_cfg_fp_00402330",
        ],
        "ops_per_iter": 8,
    },
    "engine_ghidra_giant_0": {
        "module": "engine_ghidra_giant_0",
        "description": "Ghidra-decompiled zlib adler32 (0x00bd8550) over 1 KiB payload",
        "functions": [
            "ghidra_giant_00bd8550",
        ],
        "ops_per_iter": 1,
    },
    "frostbite_hot_path_callees_2": {
        "module": "frostbite_hot_path_callees_2",
        "description": "Frostbite hot-path 64-bit div/rem CRT helpers & RC4 KSA/PRGA stream cipher",
        "functions": [
            "fb_hp2_crt_alldiv_i64",
            "fb_hp2_crt_allrem_i64",
            "fb_hp2_crt_aulldiv_u64",
            "fb_hp2_crt_aulldvrm_u64",
            "fb_hp2_rc4_ksa_init",
            "fb_hp2_rc4_prga_xor",
        ],
        "ops_per_iter": 4,
    },
    "engine_bulk_cfg_1": {
        "module": "engine_bulk_cfg_1",
        "description": "SSA-raised CFG shard 1 linear engine functions",
        "functions": [
            "recovered_engine_bulk_cfg_1_cfg_linear_0042d040",
            "recovered_engine_bulk_cfg_1_cfg_linear_0042d050",
            "recovered_engine_bulk_cfg_1_cfg_linear_0042d290",
            "recovered_engine_bulk_cfg_1_cfg_linear_0042d2c0",
            "recovered_engine_bulk_cfg_1_cfg_linear_0042d330",
        ],
        "ops_per_iter": 8,
    },
    "engine_bulk_callgraph_0": {
        "module": "engine_bulk_callgraph_0",
        "description": "Callgraph shard 0 direct tail-jump dispatch",
        "functions": [
            "recovered_engine_bulk_callgraph_0_tail_jmp_direct_00412510",
        ],
        "ops_per_iter": 8,
    },
    "frostbite_core_rtti": {
        "module": "frostbite_core_rtti",
        "description": "Frostbite Kaim 3D Euclidean heuristic, Vec3 distance & AABox reset",
        "functions": [
            "recovered_kaim_vec3_distance",
            "recovered_kaim_aabox_reset",
            "recovered_kaim_heuristic_euclidian_cost_forward",
            "recovered_kaim_base_service_get_name",
        ],
        "ops_per_iter": 8,
    },
    "havok_core_classes": {
        "module": "havok_core_classes",
        "description": "Havok TOI resource manager stats/alloc & base object scalar dtor",
        "functions": [
            "recovered_hkp_default_toi_resource_mgr_can_alloc",
            "recovered_hkp_default_toi_resource_mgr_calc_stats",
            "recovered_hkp_default_toi_resource_mgr_dtor",
            "recovered_hk_base_object_scalar_dtor",
        ],
        "ops_per_iter": 8,
    },
}

DEFAULT_SUBSYSTEM_ORDER: tuple[str, ...] = (
    "frostbite_math_and_io",
    "havok_mopp_assembler",
    "startup_slots_01405b80",
    "thread_handle_table",
    "frostbite_memory_and_streams",
    "frostbite_hot_path_callees",
    "frostbite_hot_path_callees_2",
    "engine_bulk_cfg_0",
    "engine_bulk_cfg_1",
    "engine_bulk_callgraph_0",
    "frostbite_core_rtti",
    "havok_core_classes",
    "engine_ghidra_giant_0",
)

EXTRA_MODULE_SPECS: dict[str, dict[str, Any]] = {
    "engine_bulk_cfg_0": {
        "module": "engine_bulk_cfg_0",
        "sources": [
            PROFILES_DIR / "engine_bulk_cfg_0" / "engine_bulk_cfg_0.hpp",
            PROFILES_DIR / "engine_bulk_cfg_0" / "engine_bulk_cfg_0.cpp",
        ],
        "fixed_wire_structs": [],
    },
    "engine_ghidra_giant_0": {
        "module": "engine_ghidra_giant_0",
        "sources": [
            PROFILES_DIR / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.hpp",
            PROFILES_DIR / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.cpp",
        ],
        "fixed_wire_structs": [],
    },
}


def _target_module_spec(module_name: str) -> dict[str, Any]:
    for mod in verify_native_x64_profile.TARGET_MODULES:
        if mod["module"] == module_name:
            return mod
    if module_name in EXTRA_MODULE_SPECS:
        return EXTRA_MODULE_SPECS[module_name]
    raise KeyError(f"Unknown recovered profile module: {module_name}")


def generate_builtin_driver_source(selected_subsystems: list[str]) -> str:
    """Generate a C++ microbenchmark driver for the requested built-in subsystems."""
    want_fbm = "frostbite_math_and_io" in selected_subsystems
    want_havok = "havok_mopp_assembler" in selected_subsystems
    want_s80 = "startup_slots_01405b80" in selected_subsystems
    want_tht = "thread_handle_table" in selected_subsystems
    want_mem = "frostbite_memory_and_streams" in selected_subsystems
    want_hp = "frostbite_hot_path_callees" in selected_subsystems
    want_hp2 = "frostbite_hot_path_callees_2" in selected_subsystems
    want_cfg0 = "engine_bulk_cfg_0" in selected_subsystems
    want_cfg1 = "engine_bulk_cfg_1" in selected_subsystems
    want_cg0 = "engine_bulk_callgraph_0" in selected_subsystems
    want_rtti = "frostbite_core_rtti" in selected_subsystems
    want_hkcore = "havok_core_classes" in selected_subsystems
    want_giant0 = "engine_ghidra_giant_0" in selected_subsystems

    includes = [
        "#include <cmath>",
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <cstdlib>",
        "#include <cstring>",
        "",
        "#ifndef WIN32_LEAN_AND_MEAN",
        "#define WIN32_LEAN_AND_MEAN",
        "#endif",
        "#include <windows.h>",
        "",
    ]
    if want_fbm:
        includes.append('#include "frostbite_math_and_io.hpp"')
    if want_havok:
        includes.append('#include "havok_mopp_assembler.hpp"')
    if want_s80:
        includes.append('#include "startup_slots_01405b80.hpp"')
    if want_tht:
        includes.append('#include "thread_handle_table.hpp"')
    if want_mem:
        includes.append('#include "frostbite_memory_and_streams.hpp"')
    if want_hp:
        includes.append('#include "frostbite_hot_path_callees.hpp"')
    if want_hp2:
        includes.append('#include "frostbite_hot_path_callees_2.hpp"')
    if want_cfg0:
        includes.append('#include "engine_bulk_cfg_0.hpp"')
    if want_cfg1:
        includes.append('#include "engine_bulk_cfg_1.hpp"')
    if want_cg0:
        includes.append('#include "engine_bulk_callgraph_0.hpp"')
    if want_rtti:
        includes.append('#include "frostbite_core_rtti.hpp"')
    if want_hkcore:
        includes.append('#include "havok_core_classes.hpp"')
    if want_giant0:
        includes.append('#include "engine_ghidra_giant_0.hpp"')

    helpers = [
        "",
        "using namespace win2win::recovered;",
        "",
        "namespace {",
        "",
        "#if defined(_M_IX86) || defined(__i386__)",
        "#define W2W_GATE_STDCALL __stdcall",
        "#define W2W_GATE_CDECL __cdecl",
        "#else",
        "#define W2W_GATE_STDCALL",
        "#define W2W_GATE_CDECL",
        "#endif",
        "",
        "volatile std::uint64_t g_sink = 0;",
        "",
        "std::uint64_t fnv1a_bytes(const void* data, std::size_t size, std::uint64_t seed) {",
        "    const auto* p = static_cast<const std::uint8_t*>(data);",
        "    std::uint64_t h = seed;",
        "    for (std::size_t i = 0; i < size; ++i) {",
        "        h ^= static_cast<std::uint64_t>(p[i]);",
        "        h *= 1099511628211ull;",
        "    }",
        "    return h;",
        "}",
        "",
        "struct SubBenchResult {",
        "    const char* name;",
        "    std::uint64_t ops;",
        "    double elapsed_ns;",
        "    std::uint64_t checksum;",
        "};",
        "",
    ]

    if want_fbm:
        helpers.extend(
            [
                "constexpr std::uint32_t kBenchCrcBaseVa = 0x00100000u;",
                "std::uint32_t g_bench_crc_table[256] = {};",
                "",
                "std::uint8_t W2W_GATE_CDECL bench_read_u8(std::uint32_t va) {",
                "    const std::uint32_t off = va - kBenchCrcBaseVa;",
                "    return (off < sizeof(g_bench_crc_table))",
                "               ? reinterpret_cast<const std::uint8_t*>(g_bench_crc_table)[off]",
                "               : 0u;",
                "}",
                "void W2W_GATE_CDECL bench_write_u8(std::uint32_t va, std::uint8_t value) {",
                "    const std::uint32_t off = va - kBenchCrcBaseVa;",
                "    if (off < sizeof(g_bench_crc_table)) {",
                "        reinterpret_cast<std::uint8_t*>(g_bench_crc_table)[off] = value;",
                "    }",
                "}",
                "std::uint32_t W2W_GATE_CDECL bench_read_u32(std::uint32_t va) {",
                "    const std::uint32_t idx = (va - kBenchCrcBaseVa) >> 2u;",
                "    return (idx < 256u) ? g_bench_crc_table[idx] : 0u;",
                "}",
                "void W2W_GATE_CDECL bench_write_u32(std::uint32_t va, std::uint32_t value) {",
                "    const std::uint32_t idx = (va - kBenchCrcBaseVa) >> 2u;",
                "    if (idx < 256u) {",
                "        g_bench_crc_table[idx] = value;",
                "    }",
                "}",
                "",
                "SubBenchResult bench_frostbite_math_and_io(int iterations, double ticks_to_ns) {",
                "    FrostbiteMathIoRuntimeOps mio_ops{};",
                "    mio_ops.read_u8 = &bench_read_u8;",
                "    mio_ops.write_u8 = &bench_write_u8;",
                "    mio_ops.read_u32 = &bench_read_u32;",
                "    mio_ops.write_u32 = &bench_write_u32;",
                "",
                "    FrostbiteMathIoMat4 mat_a{};",
                "    mat_a.rows[0] = {1.0f, 2.0f, 3.0f, 4.0f};",
                "    mat_a.rows[1] = {5.0f, 6.0f, 7.0f, 8.0f};",
                "    mat_a.rows[2] = {9.0f, 10.0f, 11.0f, 12.0f};",
                "    mat_a.rows[3] = {13.0f, 14.0f, 15.0f, 16.0f};",
                "    FrostbiteMathIoMat4 mat_t{};",
                "",
                "    FrostbiteMathIoLinearTransform xform{};",
                "    xform.left = {1.5f, 0.25f, -0.5f, 0.0f};",
                "    xform.up = {-0.25f, 1.25f, 0.5f, 0.0f};",
                "    xform.forward = {0.5f, -0.5f, 1.5f, 0.0f};",
                "    xform.trans = {10.0f, -20.0f, 30.0f, 0.0f};",
                "",
                "    static const char* kHashInputs[4] = {",
                '        "levels/mp_001/terrain/heightfield.fbrb",',
                '        "gameplay/vehicles/m1a2_abrams/chassis",',
                '        "sound/weapons/an94/fire_loop_stereo",',
                '        "shaders/frostbite/deferred_lighting_ps30",',
                "    };",
                "",
                "    recovered_fb_crc32_init_table(0x1u, kBenchCrcBaseVa, &mio_ops);",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        FrostbiteMathIoAxisAlignedBox box{};",
                "        box.min_pt = {0.0f, 0.0f, 0.0f, 0.0f};",
                "        box.max_pt = {0.0f, 0.0f, 0.0f, 0.0f};",
                "        for (int k = 0; k < 4; ++k) {",
                "            recovered_fb_mat4_transpose_sse(",
                "                &mat_t.rows[0], &mat_t.rows[1], &mat_t.rows[2], &mat_t.rows[3],",
                "                &mat_a.rows[0], &mat_a.rows[1], &mat_a.rows[2], &mat_a.rows[3]);",
                "            const float fidx = static_cast<float>((iter + k) & 15) * 0.25f;",
                "            const FrostbiteMathIoVec3 pt{fidx, fidx - 1.5f, 2.0f - fidx, 0.0f};",
                "            FrostbiteMathIoVec3 pt_xf{};",
                "            recovered_fb_linear_transform_point(&pt_xf, &pt, &xform);",
                "            recovered_fb_aabb_add_point_sse(&box, &pt_xf);",
                "            FrostbiteMathIoVec4 lerped{};",
                "            recovered_fb_vec4_lerp(&lerped, &mat_t.rows[k], &mat_a.rows[k], 0.25f);",
                "            const std::uint32_t h = recovered_fb_hash_fnv1a_cstr(kHashInputs[k]);",
                "            const std::int32_t lanes[4] = {",
                "                static_cast<std::int32_t>(std::llround(pt_xf.x * 16.0f)),",
                "                static_cast<std::int32_t>(std::llround(lerped.w * 16.0f)),",
                "                static_cast<std::int32_t>(std::llround((box.max_pt.x - box.min_pt.x) * 16.0f)),",
                "                static_cast<std::int32_t>(h),",
                "            };",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "        if ((iter & 63) == 0) {",
                "            recovered_fb_crc32_init_table(static_cast<std::uint32_t>(iter), kBenchCrcBaseVa, &mio_ops);",
                "            const std::uint32_t crc_sample = g_bench_crc_table[iter & 255];",
                "            checksum = fnv1a_bytes(&crc_sample, sizeof(crc_sample), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"frostbite_math_and_io", static_cast<std::uint64_t>(iterations) * 4ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_havok:
        helpers.extend(
            [
                "SubBenchResult bench_havok_mopp_assembler(int iterations, double ticks_to_ns) {",
                "    HkpMoppDefaultAssembler32 asm_obj{};",
                "    asm_obj.vtable_va = kHkpMoppDefaultAssemblerVtableVa;",
                "    MoppNodeBounds32 bounds{};",
                "    MoppCodeInfo32 info{};",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    // Warmup",
                "    bounds.min_x = -10.0f; bounds.max_x = 14.0f;",
                "    bounds.min_y = -4.0f;  bounds.max_y = 8.0f;",
                "    bounds.min_z = -2.0f;  bounds.max_z = 6.0f;",
                "    recovered_mopp_default_assembler_calc_code_info(&asm_obj, &bounds, &info);",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 8; ++k) {",
                "            const float base = static_cast<float>((iter + k) & 31) * 0.5f;",
                "            bounds.min_x = -base - 1.0f;",
                "            bounds.max_x = base + 12.5f;",
                "            bounds.min_y = -base * 0.5f - 2.0f;",
                "            bounds.max_y = base * 1.25f + 7.0f;",
                "            bounds.min_z = -3.0f;",
                "            bounds.max_z = base + 5.0f;",
                "            recovered_mopp_default_assembler_calc_code_info(&asm_obj, &bounds, &info);",
                "            const std::uint32_t splits = recovered_mopp_default_assembler_get_num_splits(&asm_obj);",
                "            const std::uint32_t dirs = recovered_mopp_default_assembler_get_split_dirs_va(&asm_obj);",
                "            recovered_mopp_assembler_dtor(&asm_obj);",
                "            const std::int32_t lanes[4] = {",
                "                static_cast<std::int32_t>(std::llround(info.offset[0] * 16.0f)),",
                "                static_cast<std::int32_t>(std::llround(info.offset[3] * 16.0f)),",
                "                static_cast<std::int32_t>(splits ^ asm_obj.vtable_va),",
                "                static_cast<std::int32_t>(dirs),",
                "            };",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"havok_mopp_assembler", static_cast<std::uint64_t>(iterations) * 8ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_s80:
        helpers.extend(
            [
                "SubBenchResult bench_startup_slots_01405b80(int iterations, double ticks_to_ns) {",
                "    SinCosTable91 table{};",
                "    recovered_init_sincos_table(&table);",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        recovered_init_sincos_table(&table);",
                "        const std::int32_t sample[3] = {",
                "            static_cast<std::int32_t>(std::llround(table.entries[0].cos_val * 10000.0f)),",
                "            static_cast<std::int32_t>(std::llround(table.entries[45].sin_val * 10000.0f)),",
                "            static_cast<std::int32_t>(std::llround(table.entries[90].sin_val * 10000.0f)),",
                "        };",
                "        checksum = fnv1a_bytes(sample, sizeof(sample), checksum);",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"startup_slots_01405b80", static_cast<std::uint64_t>(iterations),',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_tht:
        helpers.extend(
            [
                "std::uint64_t g_closed_checksum = 0;",
                "void W2W_GATE_STDCALL noop_cs(CriticalSection32*) {}",
                "int W2W_GATE_STDCALL fast_get_exit_code(std::uint32_t handle, std::uint32_t* out_code) {",
                "    *out_code = (handle & 1u) ? 0x103u : 0u;",
                "    return 1;",
                "}",
                "int W2W_GATE_STDCALL fast_close_handle(std::uint32_t handle) {",
                "    g_closed_checksum = (g_closed_checksum * 1315423911ull) ^ static_cast<std::uint64_t>(handle);",
                "    return 1;",
                "}",
                "",
                "SubBenchResult bench_thread_handle_table(int iterations, double ticks_to_ns) {",
                "    StartupRuntimeOps ops{};",
                "    ops.initialize_cs = &noop_cs;",
                "    ops.delete_cs = &noop_cs;",
                "    ops.enter_cs = &noop_cs;",
                "    ops.leave_cs = &noop_cs;",
                "    ops.get_exit_code_thread = &fast_get_exit_code;",
                "    ops.close_handle = &fast_close_handle;",
                "    ThreadHandleTable32 handles{};",
                "    std::memset(&handles, 0, sizeof(handles));",
                "    // Warmup",
                "    handles.handles[0] = 0x1000u;",
                "    recovered_thread_table_close_all(&handles, 0u, &ops);",
                "    g_closed_checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        handles.handles[0] = 0x1000u + static_cast<std::uint32_t>(iter & 0xFF);",
                "        handles.handles[1] = 0x2001u;",
                "        handles.handles[63] = 0x3002u;",
                "        handles.handles[127] = 0x4004u;",
                "        recovered_thread_table_close_all(&handles, 0u, &ops);",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    const std::uint64_t checksum = g_closed_checksum;",
                "    g_sink ^= checksum;",
                '    return {"thread_handle_table", static_cast<std::uint64_t>(iterations),',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_mem or want_hp or want_hp2 or want_cfg0 or want_cfg1:
        helpers.extend(
            [
                "constexpr std::uint32_t kBenchArenaBaseVa = 0x20000000u;",
                "constexpr std::size_t kBenchArenaSize = 4096u;",
                "std::uint8_t g_bench_arena[kBenchArenaSize] = {};",
                "",
                "std::uint8_t W2W_GATE_CDECL arena_r8(std::uint32_t va) {",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    return (off < kBenchArenaSize) ? g_bench_arena[off] : 0u;",
                "}",
                "std::uint16_t W2W_GATE_CDECL arena_r16(std::uint32_t va) {",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 2u > kBenchArenaSize) return 0u;",
                "    std::uint16_t v = 0u;",
                "    std::memcpy(&v, &g_bench_arena[off], 2u);",
                "    return v;",
                "}",
                "std::uint32_t W2W_GATE_CDECL arena_r32(std::uint32_t va) {",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 4u > kBenchArenaSize) return 0u;",
                "    std::uint32_t v = 0u;",
                "    std::memcpy(&v, &g_bench_arena[off], 4u);",
                "    return v;",
                "}",
                "void W2W_GATE_CDECL arena_w8(std::uint32_t va, std::uint8_t val) {",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off < kBenchArenaSize) g_bench_arena[off] = val;",
                "}",
                "void W2W_GATE_CDECL arena_w16(std::uint32_t va, std::uint16_t val) {",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 2u <= kBenchArenaSize) std::memcpy(&g_bench_arena[off], &val, 2u);",
                "}",
                "void W2W_GATE_CDECL arena_w32(std::uint32_t va, std::uint32_t val) {",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 4u <= kBenchArenaSize) std::memcpy(&g_bench_arena[off], &val, 4u);",
                "}",
                "void W2W_GATE_CDECL arena_noop_free(std::uint32_t) {}",
                "",
                "std::uint8_t W2W_GATE_CDECL ctx_arena_r8(void* ctx, std::uint32_t va) {",
                "    auto* base = static_cast<const std::uint8_t*>(ctx);",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    return (off < kBenchArenaSize) ? base[off] : 0u;",
                "}",
                "std::uint16_t W2W_GATE_CDECL ctx_arena_r16(void* ctx, std::uint32_t va) {",
                "    auto* base = static_cast<const std::uint8_t*>(ctx);",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 2u > kBenchArenaSize) return 0u;",
                "    std::uint16_t v = 0u;",
                "    std::memcpy(&v, &base[off], 2u);",
                "    return v;",
                "}",
                "std::uint32_t W2W_GATE_CDECL ctx_arena_r32(void* ctx, std::uint32_t va) {",
                "    auto* base = static_cast<const std::uint8_t*>(ctx);",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 4u > kBenchArenaSize) return 0u;",
                "    std::uint32_t v = 0u;",
                "    std::memcpy(&v, &base[off], 4u);",
                "    return v;",
                "}",
                "void W2W_GATE_CDECL ctx_arena_w8(void* ctx, std::uint32_t va, std::uint8_t val) {",
                "    auto* base = static_cast<std::uint8_t*>(ctx);",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off < kBenchArenaSize) base[off] = val;",
                "}",
                "void W2W_GATE_CDECL ctx_arena_w16(void* ctx, std::uint32_t va, std::uint16_t val) {",
                "    auto* base = static_cast<std::uint8_t*>(ctx);",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 2u <= kBenchArenaSize) std::memcpy(&base[off], &val, 2u);",
                "}",
                "void W2W_GATE_CDECL ctx_arena_w32(void* ctx, std::uint32_t va, std::uint32_t val) {",
                "    auto* base = static_cast<std::uint8_t*>(ctx);",
                "    const std::uint32_t off = va - kBenchArenaBaseVa;",
                "    if (off + 4u <= kBenchArenaSize) std::memcpy(&base[off], &val, 4u);",
                "}",
                "",
            ]
        )

    if want_mem:
        helpers.extend(
            [
                "SubBenchResult bench_frostbite_memory_and_streams(int iterations, double ticks_to_ns) {",
                "    FrostbiteCoreRuntimeOps ops{};",
                "    ops.read_u8 = &arena_r8;",
                "    ops.write_u8 = &arena_w8;",
                "    ops.read_u32 = &arena_r32;",
                "    ops.write_u32 = &arena_w32;",
                "    ops.fallback_free = &arena_noop_free;",
                "    std::uint8_t payload[64] = {};",
                "    for (std::size_t i = 0; i < sizeof(payload); ++i) {",
                "        payload[i] = static_cast<std::uint8_t>((i * 29u + 7u) & 0xFFu);",
                "    }",
                "    const std::uint32_t ba_va = kBenchArenaBaseVa + 0x100u;",
                "    arena_w32(ba_va + 0u, 0xA55A0F0Fu);",
                "    arena_w32(ba_va + 4u, 0x3C3C55AAu);",
                "    FrostbiteCoreBitArray32 ba{0u, ba_va, 0u, 64u, 2u};",
                "    FrostbiteCoreHashTable32 ht{};",
                "    ht.buckets_begin_va = 0x1000u;",
                "    ht.buckets_end_va = 0x1100u;",
                "    ht.element_count = 32u;",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 4; ++k) {",
                "            payload[k] = static_cast<std::uint8_t>((iter + k) & 0xFF);",
                "            const std::uint16_t fl = recovered_fb_compute_fletcher16(64u, payload);",
                "            std::uint32_t wcur = kBenchArenaBaseVa;",
                "            recovered_fb_write_var_uint32(&wcur, 0x123400u + static_cast<std::uint32_t>(iter + k), &ops);",
                "            std::uint32_t rcur = kBenchArenaBaseVa;",
                "            const std::uint32_t rv = recovered_fb_read_var_uint32(&rcur, &ops);",
                "            const std::uint32_t pc = recovered_fb_bitarray_popcount(&ba, &ops);",
                "            const float lf = recovered_fb_hashtable_load_factor(&ht);",
                "            const std::uint32_t lanes[4] = {",
                "                static_cast<std::uint32_t>(fl), rv, pc,",
                "                static_cast<std::uint32_t>(std::llround(lf * 1000.0f)),",
                "            };",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"frostbite_memory_and_streams", static_cast<std::uint64_t>(iterations) * 4ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_hp:
        helpers.extend(
            [
                "SubBenchResult bench_frostbite_hot_path_callees(int iterations, double ticks_to_ns) {",
                "    FrostbiteHotPathRuntimeOps ops{};",
                "    ops.context = g_bench_arena;",
                "    ops.read_u8 = &ctx_arena_r8;",
                "    ops.read_u16 = &ctx_arena_r16;",
                "    ops.read_u32 = &ctx_arena_r32;",
                "    ops.write_u8 = &ctx_arena_w8;",
                "    ops.write_u16 = &ctx_arena_w16;",
                "    ops.write_u32 = &ctx_arena_w32;",
                "    const std::uint32_t data_va = kBenchArenaBaseVa + 0x200u;",
                "    const std::uint32_t needle_va = kBenchArenaBaseVa + 0x380u;",
                "    for (std::uint32_t i = 0; i < 128u; ++i) {",
                "        g_bench_arena[0x200u + i] = static_cast<std::uint8_t>('A' + (i % 26u));",
                "    }",
                "    std::memcpy(&g_bench_arena[0x260u], \"BFBC2\", 5u);",
                "    std::memcpy(&g_bench_arena[0x380u], \"BFBC2\", 5u);",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 4; ++k) {",
                "            g_bench_arena[0x200u + (k & 15)] = static_cast<std::uint8_t>((iter + k) & 0x7F);",
                "            const std::uint32_t adler = fb_hp_adler32_checksum(128u, data_va, ops);",
                "            const std::uint32_t found = fb_hp_byte_range_search(data_va, data_va + 128u, needle_va, needle_va + 5u, ops);",
                "            const std::uint8_t eq = fb_hp_mem_all_bytes_equal(needle_va, 5u, static_cast<std::uint8_t>('B'), ops);",
                "            const std::uint32_t lanes[3] = {adler, found, static_cast<std::uint32_t>(eq)};",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"frostbite_hot_path_callees", static_cast<std::uint64_t>(iterations) * 4ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_cfg0:
        helpers.extend(
            [
                "std::uint32_t W2W_GATE_CDECL bench_cfg0_call(",
                "    std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) {",
                "    return 0u;",
                "}",
                "",
                "SubBenchResult bench_engine_bulk_cfg_0(int iterations, double ticks_to_ns) {",
                "    EngineBulkCfg0Ops ops{};",
                "    ops.call_fn = &bench_cfg0_call;",
                "    ops.read_u8 = &arena_r8;",
                "    ops.read_u16 = &arena_r16;",
                "    ops.read_u32 = &arena_r32;",
                "    ops.write_u8 = &arena_w8;",
                "    ops.write_u16 = &arena_w16;",
                "    ops.write_u32 = &arena_w32;",
                "    const std::uint32_t obj_va = kBenchArenaBaseVa + 0x400u;",
                "    const std::uint32_t fp_va = kBenchArenaBaseVa + 0x440u;",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 8; ++k) {",
                "            const std::uint32_t r0 = recovered_engine_bulk_cfg_0_cfg_linear_00401140(obj_va, &ops);",
                "            const std::uint32_t r1 = recovered_engine_bulk_cfg_0_cfg_linear_004011d0(obj_va, static_cast<std::uint32_t>((iter + k) & 31), &ops);",
                "            const std::uint32_t r2 = recovered_engine_bulk_cfg_0_cfg_linear_00401240(obj_va, &ops);",
                "            const std::uint32_t r3 = recovered_engine_bulk_cfg_0_cfg_linear_004022b0(obj_va, static_cast<std::uint32_t>(-((iter + k) & 255)), &ops);",
                "            (void)recovered_engine_bulk_cfg_0_cfg_fp_00402330(fp_va, 0x3F800000u + static_cast<std::uint32_t>(k), &ops);",
                "            const std::uint32_t lanes[4] = {r0 ^ arena_r32(fp_va), r1, r2, r3};",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"engine_bulk_cfg_0", static_cast<std::uint64_t>(iterations) * 8ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_giant0:
        helpers.extend(
            [
                "SubBenchResult bench_engine_ghidra_giant_0(int iterations, double ticks_to_ns) {",
                "    std::uint8_t buf[1024] = {};",
                "    for (std::size_t i = 0; i < sizeof(buf); ++i) {",
                "        buf[i] = static_cast<std::uint8_t>((i * 73u + 19u) & 0xFFu);",
                "    }",
                "    // Warmup",
                "    std::uint32_t adler = ghidra_giant_00bd8550(1u, buf, static_cast<std::uint32_t>(sizeof(buf)));",
                "    std::uint64_t checksum = 14695981039346656037ull ^ adler;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        buf[iter & 1023] = static_cast<std::uint8_t>(iter & 0xFF);",
                "        adler = ghidra_giant_00bd8550(adler, buf, static_cast<std::uint32_t>(sizeof(buf)));",
                "        checksum = fnv1a_bytes(&adler, sizeof(adler), checksum);",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"engine_ghidra_giant_0", static_cast<std::uint64_t>(iterations),',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_hp2:
        helpers.extend(
            [
                "SubBenchResult bench_frostbite_hot_path_callees_2(int iterations, double ticks_to_ns) {",
                "    FrostbiteHotPath2RuntimeOps ops{};",
                "    ops.context = g_bench_arena;",
                "    ops.read_u8 = &ctx_arena_r8;",
                "    ops.read_u16 = &ctx_arena_r16;",
                "    ops.read_u32 = &ctx_arena_r32;",
                "    ops.write_u8 = &ctx_arena_w8;",
                "    ops.write_u16 = &ctx_arena_w16;",
                "    ops.write_u32 = &ctx_arena_w32;",
                "    const std::uint32_t rc4_state_va = kBenchArenaBaseVa + 0x500u;",
                "    const std::uint32_t rc4_key_va = kBenchArenaBaseVa + 0x700u;",
                "    const std::uint32_t rc4_data_va = kBenchArenaBaseVa + 0x740u;",
                "    std::memcpy(&g_bench_arena[0x700u], \"BFBC2Key\", 8u);",
                "    for (std::size_t i = 0; i < 32u; ++i) {",
                "        g_bench_arena[0x740u + i] = static_cast<std::uint8_t>((i * 19u + 5u) & 0xFFu);",
                "    }",
                "    fb_hp2_rc4_ksa_init(&ops, rc4_state_va, rc4_key_va, 8, 1);",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 4; ++k) {",
                "            const std::int64_t num = -1000000000000ll - static_cast<std::int64_t>((iter + k) * 131);",
                "            const std::int64_t den = 7ll + static_cast<std::int64_t>((iter + k) & 15);",
                "            const std::int64_t q = fb_hp2_crt_alldiv_i64(num, den);",
                "            const std::int64_t r = fb_hp2_crt_allrem_i64(num, den);",
                "            const std::uint64_t uq = fb_hp2_crt_aulldiv_u64(0x123456789ABCDEF0ull + static_cast<std::uint64_t>(iter + k), static_cast<std::uint64_t>(den));",
                "            const FrostbiteU64DivRemResult dr = fb_hp2_crt_aulldvrm_u64(1000000000003ull + static_cast<std::uint64_t>(iter + k), 1000000ull + static_cast<std::uint64_t>(k));",
                "            fb_hp2_rc4_prga_xor(&ops, rc4_state_va, rc4_data_va, 16);",
                "            const std::uint64_t lanes[4] = {",
                "                static_cast<std::uint64_t>(q ^ r), uq, dr.quotient ^ dr.remainder,",
                "                static_cast<std::uint64_t>(g_bench_arena[0x740u]),",
                "            };",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"frostbite_hot_path_callees_2", static_cast<std::uint64_t>(iterations) * 4ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_cfg1:
        helpers.extend(
            [
                "std::uint32_t W2W_GATE_CDECL bench_cfg1_call(",
                "    std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) {",
                "    return 0u;",
                "}",
                "",
                "SubBenchResult bench_engine_bulk_cfg_1(int iterations, double ticks_to_ns) {",
                "    EngineBulkCfg1Ops ops{};",
                "    ops.call_fn = &bench_cfg1_call;",
                "    ops.read_u8 = &arena_r8;",
                "    ops.read_u16 = &arena_r16;",
                "    ops.read_u32 = &arena_r32;",
                "    ops.write_u8 = &arena_w8;",
                "    ops.write_u16 = &arena_w16;",
                "    ops.write_u32 = &arena_w32;",
                "    const std::uint32_t obj_va = kBenchArenaBaseVa + 0x800u;",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 8; ++k) {",
                "            arena_w32(obj_va, static_cast<std::uint32_t>(iter + k));",
                "            const std::uint32_t r0 = recovered_engine_bulk_cfg_1_cfg_linear_0042d040(obj_va, &ops);",
                "            const std::uint32_t r1 = recovered_engine_bulk_cfg_1_cfg_linear_0042d050(obj_va, &ops);",
                "            const std::uint32_t r2 = recovered_engine_bulk_cfg_1_cfg_linear_0042d290(obj_va, &ops);",
                "            const std::uint32_t r3 = recovered_engine_bulk_cfg_1_cfg_linear_0042d2c0(obj_va, &ops);",
                "            const std::uint32_t r4 = recovered_engine_bulk_cfg_1_cfg_linear_0042d330(obj_va, &ops);",
                "            const std::uint32_t lanes[4] = {r0 ^ r4, r1, r2, r3};",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"engine_bulk_cfg_1", static_cast<std::uint64_t>(iterations) * 8ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_cg0:
        helpers.extend(
            [
                "std::uint32_t W2W_GATE_CDECL bench_cg0_invoke(",
                "    std::uint32_t callee_va, std::uint32_t this_va, std::uint32_t arg_count,",
                "    std::uint32_t arg0, std::uint32_t arg1, std::uint32_t arg2, std::uint32_t arg3) {",
                "    return callee_va ^ this_va ^ arg_count ^ arg0 ^ arg1 ^ arg2 ^ arg3;",
                "}",
                "",
                "SubBenchResult bench_engine_bulk_callgraph_0(int iterations, double ticks_to_ns) {",
                "    EngineBulkCallgraph0Ops ops{};",
                "    ops.invoke_callee = &bench_cg0_invoke;",
                "    EngineBulkCallgraph0Object obj{};",
                "    std::memset(&obj, 0, sizeof(obj));",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 8; ++k) {",
                "            const std::uint32_t va = 0x00400000u + static_cast<std::uint32_t>((iter + k) & 0xFF);",
                "            const std::uint32_t r = recovered_engine_bulk_callgraph_0_tail_jmp_direct_00412510(&obj, va, &ops);",
                "            checksum = fnv1a_bytes(&r, sizeof(r), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"engine_bulk_callgraph_0", static_cast<std::uint64_t>(iterations) * 8ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_rtti:
        helpers.extend(
            [
                "SubBenchResult bench_frostbite_core_rtti(int iterations, double ticks_to_ns) {",
                "    FrostbiteRttiBaseService32 svc{};",
                "    svc.name_va = 0x014A1234u;",
                "    FrostbiteRttiObject32 heur{};",
                "    FrostbiteRttiAABox32 box{};",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 8; ++k) {",
                "            const float base = static_cast<float>((iter + k) & 31) * 0.25f;",
                "            FrostbiteRttiVec3 va{base + 1.0f, base - 2.0f, 3.0f};",
                "            FrostbiteRttiVec3 vb{base + 4.0f, base + 2.0f, 3.0f};",
                "            const float dist = recovered_kaim_vec3_distance(&va, &vb);",
                "            recovered_kaim_aabox_reset(&box, &va);",
                "            FrostbiteRttiPosRecord32 fp{}; fp.pos = va;",
                "            FrostbiteRttiPosRecord32 tp{}; tp.pos = vb;",
                "            float cost = 0.0f;",
                "            const std::uint8_t ok = recovered_kaim_heuristic_euclidian_cost_forward(&heur, 0u, &fp, &tp, &cost);",
                "            const std::uint32_t name_va = recovered_kaim_base_service_get_name(&svc);",
                "            const std::int32_t lanes[4] = {",
                "                static_cast<std::int32_t>(std::llround(dist * 100.0f)),",
                "                static_cast<std::int32_t>(std::llround(cost * 100.0f)),",
                "                static_cast<std::int32_t>(std::llround(box.max_pt.x * 100.0f)),",
                "                static_cast<std::int32_t>(name_va ^ static_cast<std::uint32_t>(ok)),",
                "            };",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"frostbite_core_rtti", static_cast<std::uint64_t>(iterations) * 8ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    if want_hkcore:
        helpers.extend(
            [
                "std::uint32_t g_hkcore_bench_acc = 0u;",
                "void W2W_GATE_CDECL bench_hkcore_free(void*) { g_hkcore_bench_acc += 1u; }",
                "void W2W_GATE_CDECL bench_hkcore_collect_obj(std::uint32_t, std::uint32_t sz, std::uint32_t, const void*) { g_hkcore_bench_acc ^= sz; }",
                "void W2W_GATE_CDECL bench_hkcore_collect_end(std::uint32_t c) { g_hkcore_bench_acc ^= c; }",
                "",
                "SubBenchResult bench_havok_core_classes(int iterations, double ticks_to_ns) {",
                "    HavokCoreRuntimeOps ops{};",
                "    ops.base_object_free = &bench_hkcore_free;",
                "    ops.collector_add_object = &bench_hkcore_collect_obj;",
                "    ops.collector_end_object = &bench_hkcore_collect_end;",
                "    HavokCoreBaseObject32 base_obj{};",
                "    HavokCoreDefaultToiResourceMgr32 toi_mgr{};",
                "    std::uint8_t avail_flag = 0u;",
                "    g_hkcore_bench_acc = 0u;",
                "    std::uint64_t checksum = 14695981039346656037ull;",
                "    LARGE_INTEGER t0{}, t1{};",
                "    ::QueryPerformanceCounter(&t0);",
                "    for (int iter = 0; iter < iterations; ++iter) {",
                "        for (int k = 0; k < 8; ++k) {",
                "            base_obj.vtable_va = 0x12345678u + static_cast<std::uint32_t>(k);",
                "            toi_mgr.buffer_size = 4096u + static_cast<std::uint32_t>((iter + k) & 255);",
                "            (void)recovered_hkp_default_toi_resource_mgr_can_alloc(&avail_flag, 0u);",
                "            recovered_hkp_default_toi_resource_mgr_calc_stats(&toi_mgr, 0x20001000u, &ops);",
                "            recovered_hkp_default_toi_resource_mgr_dtor(&toi_mgr);",
                "            (void)recovered_hk_base_object_scalar_dtor(&base_obj, 1u, &ops);",
                "            const std::uint32_t lanes[3] = {g_hkcore_bench_acc, static_cast<std::uint32_t>(avail_flag), base_obj.vtable_va};",
                "            checksum = fnv1a_bytes(lanes, sizeof(lanes), checksum);",
                "        }",
                "    }",
                "    ::QueryPerformanceCounter(&t1);",
                "    g_sink ^= checksum;",
                '    return {"havok_core_classes", static_cast<std::uint64_t>(iterations) * 8ull,',
                "            static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns, checksum};",
                "}",
                "",
            ]
        )

    helpers.append("}  // namespace")
    helpers.append("")

    main_lines = [
        "int main(int argc, char** argv) {",
        "    int iterations = 10000;",
        "    if (argc > 1) {",
        "        const int parsed = std::atoi(argv[1]);",
        "        if (parsed > 0) {",
        "            iterations = parsed;",
        "        }",
        "    }",
        "    LARGE_INTEGER freq{};",
        "    ::QueryPerformanceFrequency(&freq);",
        "    const double ticks_to_ns = 1e9 / static_cast<double>(freq.QuadPart);",
        "",
        "    SubBenchResult results[32]{};",
        "    int count = 0;",
    ]
    for name in selected_subsystems:
        main_lines.append(f"    results[count++] = bench_{name}(iterations, ticks_to_ns);")

    main_lines.extend(
        [
            "",
            '    std::printf("{\\"arch\\":\\"%s\\",\\"ptr_bytes\\":%u,\\"iterations\\":%d,\\"subsystems\\":[",',
            "#if defined(_M_X64) || defined(__x86_64__)",
            '                "x64",',
            "#else",
            '                "x86",',
            "#endif",
            "                static_cast<unsigned>(sizeof(void*)), iterations);",
            "    for (int i = 0; i < count; ++i) {",
            "        const auto& r = results[i];",
            "        const double ns_per_op = (r.ops > 0) ? (r.elapsed_ns / static_cast<double>(r.ops)) : 0.0;",
            "        const double ops_per_sec = (r.elapsed_ns > 0.0) ? (static_cast<double>(r.ops) * 1e9 / r.elapsed_ns) : 0.0;",
            '        std::printf("%s{\\"name\\":\\"%s\\",\\"ops\\":%llu,\\"elapsed_ns\\":%.3f,\\"ns_per_op\\":%.6f,\\"ops_per_sec\\":%.3f,\\"checksum\\":\\"%016llx\\"}",',
            '                    (i > 0 ? "," : ""), r.name,',
            "                    static_cast<unsigned long long>(r.ops),",
            "                    r.elapsed_ns, ns_per_op, ops_per_sec,",
            "                    static_cast<unsigned long long>(r.checksum));",
            "    }",
            '    std::printf("]}\\n");',
            "    return 0;",
            "}",
            "",
        ]
    )

    return "\n".join(includes + helpers + main_lines)


def msvc_dual_arch_available() -> bool:
    """Return True if both MSVC x86 (vcvars32.bat) and x64 (vcvars64.bat) are available."""
    try:
        run_autonomous_pipeline.find_vcvars("x86")
        run_autonomous_pipeline.find_vcvars("x64")
        return True
    except FileNotFoundError:
        return False


def _widen_selected_modules(
    module_names: list[str],
    work_dir: Path,
) -> tuple[list[Path], list[Path], dict[str, Any]]:
    staged_root = work_dir / "staged"
    widened_root = work_dir / "widened"
    manifests_dir = work_dir / "manifests"
    staged_root.mkdir(parents=True, exist_ok=True)
    widened_root.mkdir(parents=True, exist_ok=True)
    manifests_dir.mkdir(parents=True, exist_ok=True)

    clang_path = widen_x64.find_clang()
    widened_cpp_files: list[Path] = []
    widened_inc_dirs: list[Path] = []
    widening_reports: dict[str, Any] = {}

    def _widen_one(mod_name: str) -> tuple[str, dict[str, Any]]:
        mod = _target_module_spec(mod_name)
        guard_structs: list[str] = list(mod.get("guard_x86_static_assert_structs", []))
        input_sources: list[Path] = []
        if guard_structs:
            mod_staged = staged_root / mod_name
            mod_staged.mkdir(parents=True, exist_ok=True)
            for src in mod["sources"]:
                dst = mod_staged / src.name
                shutil.copy2(src, dst)
                if dst.suffix.lower() in (".h", ".hpp"):
                    verify_native_x64_profile.guard_x86_static_asserts_for_staging(
                        dst, guard_structs
                    )
                input_sources.append(dst.resolve())
        else:
            input_sources = [p.resolve() for p in mod["sources"]]

        manifest_path = manifests_dir / f"{mod_name}.manifest.json"
        manifest_payload = {
            "schema": widen_x64.MANIFEST_SCHEMA,
            "module": mod_name,
            "sources": [str(p) for p in input_sources],
            "fixed_wire_structs": mod["fixed_wire_structs"],
            "rewrite_win32_apis": True,
            "strip_x86_calling_conventions": True,
        }
        manifest_path.write_text(json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8")
        mod_out = widened_root / mod_name
        w_report = widen_x64.run_widening(manifest_path, mod_out, clang_path=clang_path)
        return mod_name, w_report

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(4, len(module_names)))) as pool:
        results = [fut.result() for fut in [pool.submit(_widen_one, m) for m in module_names]]

    for mod_name, w_report in results:
        widening_reports[mod_name] = w_report
        if w_report.get("status") != "passed":
            raise RuntimeError(f"widen_x64 failed for module {mod_name}: {json.dumps(w_report, indent=2)}")
        for file_rep in w_report.get("files", []):
            out_str = file_rep.get("output")
            if not out_str:
                continue
            out_file = Path(out_str)
            if out_file.suffix.lower() in (".h", ".hpp"):
                verify_native_x64_profile.deduplicate_shared_structs_in_header(out_file)
                if out_file.parent not in widened_inc_dirs:
                    widened_inc_dirs.append(out_file.parent)
            elif out_file.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                verify_native_x64_profile.lower_x86_inline_asm_for_x64(out_file)
                widened_cpp_files.append(out_file)

    return widened_cpp_files, widened_inc_dirs, widening_reports


def build_builtin_benchmark_pair(
    selected_subsystems: list[str],
    work_dir: Path,
) -> tuple[Path, Path, dict[str, Any]]:
    """Build matched Win32 x86 (/O2) and widened Win64 x64 (/O2) benchmark binaries."""
    t0 = time.perf_counter()
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    driver_cpp = work_dir / "perf_gate_driver.cpp"
    driver_cpp.write_text(generate_builtin_driver_source(selected_subsystems), encoding="utf-8")

    module_names = [BUILTIN_SUBSYSTEMS[s]["module"] for s in selected_subsystems]
    x64_cpp_files, x64_inc_dirs, widening_reports = _widen_selected_modules(module_names, work_dir)

    x86_inc_dirs: list[Path] = []
    x86_cpp_files: list[Path] = []
    for mod_name in module_names:
        mod = _target_module_spec(mod_name)
        for src in mod["sources"]:
            src_resolved = src.resolve()
            if src_resolved.suffix.lower() in (".h", ".hpp"):
                if src_resolved.parent not in x86_inc_dirs:
                    x86_inc_dirs.append(src_resolved.parent)
            elif src_resolved.suffix.lower() in (".c", ".cpp", ".cc", ".cxx"):
                x86_cpp_files.append(src_resolved)

    x86_build_dir = work_dir / "build_x86"
    x64_build_dir = work_dir / "build_x64"
    x86_exe = work_dir / "perf_gate_x86.exe"
    x64_exe = work_dir / "perf_gate_x64.exe"

    x86_inc_flags = " ".join(f'/I"{d}"' for d in x86_inc_dirs)
    x86_src_args = " ".join(f'"{p}"' for p in x86_cpp_files)
    x86_cmd = (
        f'cl /nologo /bigobj /std:c++20 /EHsc /O2 /MT /MP {x86_inc_flags} '
        f'"{driver_cpp}" {x86_src_args} /Fe:"{x86_exe}"'
    )

    x64_inc_flags = " ".join(f'/I"{d}"' for d in x64_inc_dirs)
    x64_src_args = " ".join(f'"{p}"' for p in x64_cpp_files)
    x64_cmd = (
        f'cl /nologo /bigobj /std:c++20 /EHsc /O2 /MT /MP {x64_inc_flags} '
        f'"{driver_cpp}" {x64_src_args} /Fe:"{x64_exe}"'
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_x86 = pool.submit(run_autonomous_pipeline.run_in_vs_env, "x86", x86_cmd, x86_build_dir)
        fut_x64 = pool.submit(run_autonomous_pipeline.run_in_vs_env, "x64", x64_cmd, x64_build_dir)
        res_x86 = fut_x86.result()
        res_x64 = fut_x64.result()

    if res_x86.returncode != 0 or not x86_exe.is_file():
        raise RuntimeError(f"x86 benchmark compile failed:\n{res_x86.stdout}\n{res_x86.stderr}")
    if res_x64.returncode != 0 or not x64_exe.is_file():
        raise RuntimeError(f"x64 benchmark compile failed:\n{res_x64.stdout}\n{res_x64.stderr}")

    x86_pe = run_autonomous_pipeline.verify_pe_arch(x86_exe, IMAGE_FILE_MACHINE_I386, PE32_MAGIC)
    x64_pe = run_autonomous_pipeline.verify_pe_arch(x64_exe, IMAGE_FILE_MACHINE_AMD64, PE32_PLUS_MAGIC)

    build_info = {
        "kind": "builtin-profiles",
        "subsystems": list(selected_subsystems),
        "widened_modules": sorted(widening_reports.keys()),
        "x86_pe": x86_pe,
        "x64_pe": x64_pe,
        "build_elapsed_s": round(time.perf_counter() - t0, 3),
    }
    return x86_exe, x64_exe, build_info


def build_custom_cpp_benchmark_pair(
    cpp_path: Path,
    work_dir: Path,
    *,
    include_dirs: list[Path] | None = None,
) -> tuple[Path, Path, dict[str, Any]]:
    """Compile a single custom C++ benchmark driver as both Win32 x86 and Win64 x64."""
    t0 = time.perf_counter()
    cpp_path = cpp_path.resolve()
    if not cpp_path.is_file():
        raise FileNotFoundError(f"Custom benchmark C++ source not found: {cpp_path}")

    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    x86_build_dir = work_dir / "custom_x86"
    x64_build_dir = work_dir / "custom_x64"
    x86_exe = work_dir / "custom_bench_x86.exe"
    x64_exe = work_dir / "custom_bench_x64.exe"

    inc_flags = " ".join(f'/I"{d.resolve()}"' for d in (include_dirs or []))
    x86_cmd = f'cl /nologo /std:c++20 /EHsc /O2 /MT {inc_flags} "{cpp_path}" /Fe:"{x86_exe}"'
    x64_cmd = f'cl /nologo /std:c++20 /EHsc /O2 /MT {inc_flags} "{cpp_path}" /Fe:"{x64_exe}"'

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_x86 = pool.submit(run_autonomous_pipeline.run_in_vs_env, "x86", x86_cmd, x86_build_dir)
        fut_x64 = pool.submit(run_autonomous_pipeline.run_in_vs_env, "x64", x64_cmd, x64_build_dir)
        res_x86 = fut_x86.result()
        res_x64 = fut_x64.result()

    if res_x86.returncode != 0 or not x86_exe.is_file():
        raise RuntimeError(f"Custom x86 compile failed:\n{res_x86.stdout}\n{res_x86.stderr}")
    if res_x64.returncode != 0 or not x64_exe.is_file():
        raise RuntimeError(f"Custom x64 compile failed:\n{res_x64.stdout}\n{res_x64.stderr}")

    x86_pe = run_autonomous_pipeline.verify_pe_arch(x86_exe, IMAGE_FILE_MACHINE_I386, PE32_MAGIC)
    x64_pe = run_autonomous_pipeline.verify_pe_arch(x64_exe, IMAGE_FILE_MACHINE_AMD64, PE32_PLUS_MAGIC)

    build_info = {
        "kind": "custom-cpp",
        "source": str(cpp_path),
        "x86_pe": x86_pe,
        "x64_pe": x64_pe,
        "build_elapsed_s": round(time.perf_counter() - t0, 3),
    }
    return x86_exe, x64_exe, build_info


def run_interleaved_benchmark_pair(
    x86_exe: Path,
    x64_exe: Path,
    *,
    iterations: int = 10000,
    trials: int = 5,
) -> list[dict[str, Any]]:
    """Run interleaved x86/x64 trials (ABBA order) and aggregate per-subsystem medians."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    if trials < 1:
        raise ValueError("trials must be >= 1")

    per_sub_x86_ns: dict[str, list[float]] = {}
    per_sub_x64_ns: dict[str, list[float]] = {}
    per_sub_x86_ck: dict[str, set[str]] = {}
    per_sub_x64_ck: dict[str, set[str]] = {}
    per_sub_ops: dict[str, int] = {}
    order: list[str] = []

    def _exec_one(exe: Path) -> dict[str, Any]:
        proc = subprocess.run(
            [str(exe), str(iterations)],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Benchmark {exe.name} exited with rc={proc.returncode}:\n{proc.stdout}\n{proc.stderr}"
            )
        stdout = proc.stdout.strip()
        if not stdout:
            raise RuntimeError(f"Benchmark {exe.name} produced empty stdout")
        return json.loads(stdout.splitlines()[-1])

    for trial_idx in range(trials):
        # Alternate execution order (AB / BA) to minimize thermal/boost bias.
        if trial_idx % 2 == 0:
            d86 = _exec_one(x86_exe)
            d64 = _exec_one(x64_exe)
        else:
            d64 = _exec_one(x64_exe)
            d86 = _exec_one(x86_exe)

        for entry in d86.get("subsystems", []):
            name = str(entry["name"])
            if name not in order:
                order.append(name)
            per_sub_x86_ns.setdefault(name, []).append(float(entry["ns_per_op"]))
            per_sub_x86_ck.setdefault(name, set()).add(str(entry["checksum"]))
            if "ops" in entry:
                per_sub_ops[name] = int(entry["ops"])

        for entry in d64.get("subsystems", []):
            name = str(entry["name"])
            if name not in order:
                order.append(name)
            per_sub_x64_ns.setdefault(name, []).append(float(entry["ns_per_op"]))
            per_sub_x64_ck.setdefault(name, set()).add(str(entry["checksum"]))

    measurements: list[dict[str, Any]] = []
    for name in order:
        x86_samples = per_sub_x86_ns.get(name, [])
        x64_samples = per_sub_x64_ns.get(name, [])
        if not x86_samples or not x64_samples:
            raise RuntimeError(f"Subsystem {name!r} missing from x86 or x64 benchmark output")

        x86_cks = sorted(per_sub_x86_ck.get(name, set()))
        x64_cks = sorted(per_sub_x64_ck.get(name, set()))
        x86_ck = x86_cks[0] if len(x86_cks) == 1 else f"NON_DETERMINISTIC:{','.join(x86_cks)}"
        x64_ck = x64_cks[0] if len(x64_cks) == 1 else f"NON_DETERMINISTIC:{','.join(x64_cks)}"

        x86_med = statistics.median(x86_samples)
        x64_med = statistics.median(x64_samples)
        builtin_meta = BUILTIN_SUBSYSTEMS.get(name, {})

        measurements.append(
            {
                "name": name,
                "functions": list(builtin_meta.get("functions", [])),
                "iterations": iterations,
                "ops": per_sub_ops.get(name, iterations),
                "trials": trials,
                "x86_ns_per_op": round(x86_med, 6),
                "x64_ns_per_op": round(x64_med, 6),
                "x86_samples_ns_per_op": [round(v, 6) for v in x86_samples],
                "x64_samples_ns_per_op": [round(v, 6) for v in x64_samples],
                "x86_checksum": x86_ck,
                "x64_checksum": x64_ck,
            }
        )
    return measurements


def evaluate_measurements(
    measurements: list[dict[str, Any]],
    *,
    min_ratio: float = 1.0,
    min_overall_ratio: float = 1.0,
    subsystem_min_ratios: dict[str, float] | None = None,
    mode: str = "evaluate-json",
    build_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate x86 vs x64 measurements against regression gates."""
    overrides = dict(subsystem_min_ratios or {})
    evaluated: list[dict[str, Any]] = []
    regressed_subsystems: list[str] = []
    checksum_mismatches: list[str] = []
    speedups_for_geomean: list[float] = []
    total_x86_ns = 0.0
    total_x64_ns = 0.0

    for item in measurements:
        name = str(item.get("name") or item.get("subsystem") or "").strip()
        if not name:
            raise ValueError(f"Measurement entry missing 'name': {item!r}")

        x86_ns = float(item["x86_ns_per_op"] if "x86_ns_per_op" in item else item["x86_ns"])
        x64_ns = float(item["x64_ns_per_op"] if "x64_ns_per_op" in item else item["x64_ns"])
        if x86_ns <= 0.0 or x64_ns <= 0.0:
            raise ValueError(
                f"Subsystem {name!r} has non-positive timing (x86_ns={x86_ns}, x64_ns={x64_ns})"
            )

        x86_ops_sec = float(item.get("x86_ops_per_sec") or (1e9 / x86_ns))
        x64_ops_sec = float(item.get("x64_ops_per_sec") or (1e9 / x64_ns))
        speedup = x86_ns / x64_ns
        threshold = float(overrides.get(name, min_ratio))

        x86_ck = str(item.get("x86_checksum", "")).strip()
        x64_ck = str(item.get("x64_checksum", "")).strip()
        checksum_match = bool(x86_ck) and (x86_ck == x64_ck) and not x86_ck.startswith("NON_DETERMINISTIC:")

        if not checksum_match:
            status = "CHECKSUM_MISMATCH"
            passed = False
            reason = f"checksum mismatch: x86={x86_ck!r} != x64={x64_ck!r}"
            checksum_mismatches.append(name)
        elif speedup < threshold:
            status = "REGRESSION"
            passed = False
            reason = f"speedup {speedup:.3f}x < min_ratio {threshold:.3f}x"
            regressed_subsystems.append(name)
        else:
            status = "PASS"
            passed = True
            reason = "ok"

        speedups_for_geomean.append(speedup)
        total_x86_ns += x86_ns
        total_x64_ns += x64_ns

        rec: dict[str, Any] = {
            "name": name,
            "functions": list(item.get("functions", [])),
            "iterations": int(item.get("iterations", 0)),
            "ops": int(item.get("ops", item.get("iterations", 0))),
            "x86_ns_per_op": round(x86_ns, 6),
            "x64_ns_per_op": round(x64_ns, 6),
            "x86_ops_per_sec": round(x86_ops_sec, 2),
            "x64_ops_per_sec": round(x64_ops_sec, 2),
            "speedup": round(speedup, 4),
            "min_ratio": round(threshold, 4),
            "x86_checksum": x86_ck,
            "x64_checksum": x64_ck,
            "checksum_match": checksum_match,
            "status": status,
            "passed": passed,
            "reason": reason,
        }
        if "x86_samples_ns_per_op" in item:
            rec["x86_samples_ns_per_op"] = list(item["x86_samples_ns_per_op"])
        if "x64_samples_ns_per_op" in item:
            rec["x64_samples_ns_per_op"] = list(item["x64_samples_ns_per_op"])
        evaluated.append(rec)

    if speedups_for_geomean:
        geomean_speedup = math.exp(
            sum(math.log(s) for s in speedups_for_geomean) / len(speedups_for_geomean)
        )
        weighted_speedup = total_x86_ns / total_x64_ns if total_x64_ns > 0.0 else 0.0
    else:
        geomean_speedup = 0.0
        weighted_speedup = 0.0

    overall_ratio_passed = bool(evaluated) and (geomean_speedup >= min_overall_ratio)
    failed_subsystems = [s["name"] for s in evaluated if not s["passed"]]
    overall_passed = bool(evaluated) and (len(failed_subsystems) == 0) and overall_ratio_passed

    if overall_passed:
        overall_status = "PASS"
    elif checksum_mismatches and not regressed_subsystems and overall_ratio_passed:
        overall_status = "CHECKSUM_MISMATCH"
    else:
        overall_status = "REGRESSION"

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "mode": mode,
        "status": overall_status,
        "passed": overall_passed,
        "thresholds": {
            "min_ratio": round(min_ratio, 4),
            "min_overall_ratio": round(min_overall_ratio, 4),
            "subsystem_overrides": {k: round(v, 4) for k, v in sorted(overrides.items())},
        },
        "summary": {
            "subsystem_count": len(evaluated),
            "passed_count": sum(1 for s in evaluated if s["passed"]),
            "failed_count": len(failed_subsystems),
            "regressed_subsystems": regressed_subsystems,
            "checksum_mismatches": checksum_mismatches,
            "failed_subsystems": failed_subsystems,
            "overall_geomean_speedup": round(geomean_speedup, 4),
            "overall_weighted_speedup": round(weighted_speedup, 4),
            "overall_ratio_passed": overall_ratio_passed,
        },
        "subsystems": evaluated,
    }
    if build_info is not None:
        report["build"] = build_info
    return report


def render_markdown_table(report: dict[str, Any]) -> str:
    """Render a clean Markdown report and per-subsystem benchmark table."""
    summary = report["summary"]
    thresholds = report["thresholds"]
    lines = [
        "# Win2Win Hot-Path Performance Regression Gate (x86 vs x64)",
        "",
        f"- **Schema:** `{report['schema']}`",
        f"- **Mode:** `{report['mode']}`",
        f"- **Gate Status:** `{report['status']}` ({summary['passed_count']}/{summary['subsystem_count']} subsystems passed)",
        f"- **Overall Speedup (geomean):** `{summary['overall_geomean_speedup']:.3f}x` "
        f"(gate: >= `{thresholds['min_overall_ratio']:.3f}x`, weighted: `{summary['overall_weighted_speedup']:.3f}x`)",
        f"- **Per-Subsystem Default Gate:** >= `{thresholds['min_ratio']:.3f}x`",
        "",
        "| Subsystem | x86 ns/op | x64 ns/op | x86 ops/s | x64 ops/s | Speedup | Gate | Checksum | Status |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |",
    ]
    for sub in report["subsystems"]:
        ck_label = "MATCH" if sub["checksum_match"] else "MISMATCH"
        lines.append(
            f"| `{sub['name']}` "
            f"| {sub['x86_ns_per_op']:.2f} "
            f"| {sub['x64_ns_per_op']:.2f} "
            f"| {sub['x86_ops_per_sec']:,.0f} "
            f"| {sub['x64_ops_per_sec']:,.0f} "
            f"| {sub['speedup']:.3f}x "
            f"| >= {sub['min_ratio']:.3f}x "
            f"| {ck_label} "
            f"| **{sub['status']}** |"
        )

    failures = [s for s in report["subsystems"] if not s["passed"]]
    if failures or not summary["overall_ratio_passed"]:
        lines.extend(["", "## Regressions & Failures", ""])
        for sub in failures:
            lines.append(f"- `{sub['name']}` ({sub['status']}): {sub['reason']}")
        if not summary["overall_ratio_passed"]:
            lines.append(
                f"- Overall geometric mean speedup `{summary['overall_geomean_speedup']:.3f}x` "
                f"< required `{thresholds['min_overall_ratio']:.3f}x`"
            )

    lines.append("")
    return "\n".join(lines)


def parse_subsystem_min_ratios(entries: list[str] | None) -> dict[str, float]:
    overrides: dict[str, float] = {}
    for raw in entries or []:
        if "=" not in raw:
            raise ValueError(f"Invalid --subsystem-min-ratio {raw!r}; expected NAME=RATIO")
        name, val_str = raw.split("=", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"Empty subsystem name in --subsystem-min-ratio {raw!r}")
        overrides[name] = float(val_str.strip())
    return overrides


def load_measurements_json(path: Path) -> list[dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("subsystems"), list):
        return payload["subsystems"]
    raise ValueError(
        f"Expected JSON list or object with 'subsystems' array in {path}"
    )


def run_live_gate(
    *,
    subsystems: list[str] | None = None,
    custom_bench_cpp: Path | None = None,
    custom_include_dirs: list[Path] | None = None,
    custom_x86_exe: Path | None = None,
    custom_x64_exe: Path | None = None,
    iterations: int = 10000,
    trials: int = 5,
    min_ratio: float = 1.0,
    min_overall_ratio: float = 1.0,
    subsystem_min_ratios: dict[str, float] | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Build (if needed) and execute x86 vs x64 benchmarks and evaluate the gate."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="win2win_perf_gate_") if work_dir is None else None
    try:
        effective_work_dir = Path(tmp_ctx.name) if tmp_ctx is not None else work_dir
        assert effective_work_dir is not None

        if custom_x86_exe is not None or custom_x64_exe is not None:
            if custom_x86_exe is None or custom_x64_exe is None:
                raise ValueError("Both --custom-x86-exe and --custom-x64-exe must be provided together")
            x86_exe = custom_x86_exe.resolve()
            x64_exe = custom_x64_exe.resolve()
            build_info: dict[str, Any] = {
                "kind": "custom-exe-pair",
                "x86_pe": run_autonomous_pipeline.verify_pe_arch(x86_exe, IMAGE_FILE_MACHINE_I386, PE32_MAGIC),
                "x64_pe": run_autonomous_pipeline.verify_pe_arch(x64_exe, IMAGE_FILE_MACHINE_AMD64, PE32_PLUS_MAGIC),
            }
        elif custom_bench_cpp is not None:
            x86_exe, x64_exe, build_info = build_custom_cpp_benchmark_pair(
                custom_bench_cpp,
                effective_work_dir,
                include_dirs=custom_include_dirs,
            )
        else:
            selected = list(subsystems) if subsystems else list(DEFAULT_SUBSYSTEM_ORDER)
            unknown = [s for s in selected if s not in BUILTIN_SUBSYSTEMS]
            if unknown:
                raise ValueError(
                    f"Unknown built-in subsystem(s): {unknown}. "
                    f"Available: {sorted(BUILTIN_SUBSYSTEMS.keys())}"
                )
            x86_exe, x64_exe, build_info = build_builtin_benchmark_pair(selected, effective_work_dir)

        measurements = run_interleaved_benchmark_pair(
            x86_exe,
            x64_exe,
            iterations=iterations,
            trials=trials,
        )
        build_info["iterations"] = iterations
        build_info["trials"] = trials
        return evaluate_measurements(
            measurements,
            min_ratio=min_ratio,
            min_overall_ratio=min_overall_ratio,
            subsystem_min_ratios=subsystem_min_ratios,
            mode="live",
            build_info=build_info,
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evaluate-json",
        type=Path,
        default=None,
        help="Evaluate pre-recorded x86 vs x64 measurements JSON without running live binaries.",
    )
    parser.add_argument(
        "--subsystems",
        type=str,
        default="all",
        help=(
            "Comma-separated built-in subsystems to benchmark "
            f"(default: all = {','.join(DEFAULT_SUBSYSTEM_ORDER)})."
        ),
    )
    parser.add_argument(
        "--custom-bench-cpp",
        type=Path,
        default=None,
        help="Optional custom C++ microbenchmark source compiled as both x86 and x64 (/O2).",
    )
    parser.add_argument(
        "--include-dir",
        type=Path,
        action="append",
        default=[],
        help="Extra include directory for --custom-bench-cpp (repeatable).",
    )
    parser.add_argument("--custom-x86-exe", type=Path, default=None)
    parser.add_argument("--custom-x64-exe", type=Path, default=None)
    parser.add_argument("--iterations", type=int, default=10000)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument(
        "--min-ratio",
        type=float,
        default=1.0,
        help="Minimum required x86_ns / x64_ns speedup ratio per subsystem (default: 1.0).",
    )
    parser.add_argument(
        "--min-overall-ratio",
        type=float,
        default=1.0,
        help="Minimum required overall geometric-mean speedup ratio (default: 1.0).",
    )
    parser.add_argument(
        "--subsystem-min-ratio",
        action="append",
        default=[],
        metavar="NAME=RATIO",
        help="Per-subsystem speedup threshold override (repeatable, e.g. havok_mopp_assembler=1.05).",
    )
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--md-out", type=Path, default=None)
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress printing the Markdown summary to stdout.",
    )
    args = parser.parse_args(argv)

    overrides = parse_subsystem_min_ratios(args.subsystem_min_ratio)

    if args.evaluate_json is not None:
        measurements = load_measurements_json(args.evaluate_json)
        report = evaluate_measurements(
            measurements,
            min_ratio=args.min_ratio,
            min_overall_ratio=args.min_overall_ratio,
            subsystem_min_ratios=overrides,
            mode="evaluate-json",
        )
    else:
        if args.subsystems.strip().lower() == "all":
            selected = list(DEFAULT_SUBSYSTEM_ORDER)
        else:
            selected = [s.strip() for s in args.subsystems.split(",") if s.strip()]
        report = run_live_gate(
            subsystems=selected,
            custom_bench_cpp=args.custom_bench_cpp,
            custom_include_dirs=args.include_dir,
            custom_x86_exe=args.custom_x86_exe,
            custom_x64_exe=args.custom_x64_exe,
            iterations=args.iterations,
            trials=args.trials,
            min_ratio=args.min_ratio,
            min_overall_ratio=args.min_overall_ratio,
            subsystem_min_ratios=overrides,
            work_dir=args.work_dir,
        )

    md_text = render_markdown_table(report)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md_text, encoding="utf-8")

    if not args.quiet:
        print(md_text)

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
