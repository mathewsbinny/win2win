"""Win2Win 2-Minute "Zero-Game-Required" Quickstart Demo.

Completely self-contained end-to-end demonstration of Win2Win's Phase 1 -> Phase 2
pipeline with zero copyrighted game files required:

  1. Compiles a tiny open-source 32-bit Win32 PE32 sample app (3D physics/vector
     + CRC32 workload) and verifies `Machine == 0x014C` (i386 PE32).
  2. Runs `classify_widths.py` (verifying `0` unknown fields) and `widen_x64.py`
     to emit clean native x64 C++ source with dual-arch Clang AST verification.
  3. Compiles the widened native AMD64 PE32+ executable and verifies
     `Machine == 0x8664` (AMD64 PE32+).
  4. Runs both executables, verifies 1:1 bit-exact output parity (CRC32 + state
     digests), and measures the live x86 vs x64 speedup.
  5. Prints a crisp summary in <30 seconds and optionally writes a
     `win2win.quickstart-demo.v1` JSON report (`--json-out`).
"""

from __future__ import annotations

import argparse
import json
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import classify_widths  # noqa: E402
import widen_x64  # noqa: E402
import win2win_doctor  # noqa: E402

REPORT_SCHEMA = "win2win.quickstart-demo.v1"

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_MAGIC = 0x010B
PE32PLUS_MAGIC = 0x020B


# ---------------------------------------------------------------------------
# Self-contained open-source 32-bit Win32 C++ sample app (3D physics + CRC32)
# ---------------------------------------------------------------------------

SAMPLE_HEADER_CPP = r"""#pragma once

#include <cstdint>

namespace win2win::demo {

// Invariant fixed-wire 3D vector (12 bytes on both x86 and x64).
struct Vec3f32 {
    float x;
    float y;
    float z;
};
static_assert(sizeof(Vec3f32) == 12, "Vec3f32 must remain 12 bytes");

// Invariant fixed-wire rigid body state (48 bytes on both x86 and x64).
struct PhysicsBody32 {
    Vec3f32 pos;
    Vec3f32 vel;
    float inv_mass;
    float restitution;
    std::uint32_t body_id;
    std::uint32_t flags;
    std::uint32_t state_crc;
    std::uint32_t world_handle;
};
static_assert(sizeof(PhysicsBody32) == 48, "PhysicsBody32 must remain 48 bytes");

// Host-side runtime context: pointers widen cleanly from 4 -> 8 bytes on x64.
struct SimRuntimeContext {
    PhysicsBody32* bodies;
    std::uint32_t body_count;
    std::uint32_t world_handle;
    std::uint32_t (__cdecl* crc32_fn)(const std::uint8_t* data, std::uint32_t len);
};

std::uint32_t __cdecl demo_crc32(const std::uint8_t* data, std::uint32_t len);
void __stdcall demo_init_world(SimRuntimeContext* ctx, std::uint32_t seed);
void __stdcall demo_step_world(SimRuntimeContext* ctx, std::uint32_t steps, float dt);
std::uint32_t __cdecl demo_world_digest(const SimRuntimeContext* ctx, std::uint64_t* out_energy_bits);

}  // namespace win2win::demo
"""

SAMPLE_SOURCE_CPP = r"""#include "physics_sim.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
__declspec(dllimport) int __stdcall QueryPerformanceCounter(long long* lpPerformanceCount);
__declspec(dllimport) int __stdcall QueryPerformanceFrequency(long long* lpFrequency);
}

namespace win2win::demo {

namespace {

inline std::uint32_t float_to_bits(float v) {
    std::uint32_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    // Canonicalize -0.0f to +0.0f for deterministic bit-exact hashing.
    if (bits == 0x80000000u) {
        bits = 0u;
    }
    return bits;
}

inline std::uint32_t xorshift32(std::uint32_t& state) {
    std::uint32_t x = state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    state = x;
    return x;
}

}  // namespace

std::uint32_t __cdecl demo_crc32(const std::uint8_t* data, std::uint32_t len) {
    std::uint32_t crc = 0xFFFFFFFFu;
    for (std::uint32_t i = 0; i < len; ++i) {
        crc ^= static_cast<std::uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            const std::uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void __stdcall demo_init_world(SimRuntimeContext* ctx, std::uint32_t seed) {
    std::uint32_t rng = seed ? seed : 0x13579BDFu;
    for (std::uint32_t i = 0; i < ctx->body_count; ++i) {
        PhysicsBody32& b = ctx->bodies[i];
        const float fx = static_cast<float>(static_cast<int>(xorshift32(rng) & 0xFFFFu) - 32768) * 0.0005f;
        const float fy = static_cast<float>(xorshift32(rng) & 0xFFFFu) * 0.0005f + 1.0f;
        const float fz = static_cast<float>(static_cast<int>(xorshift32(rng) & 0xFFFFu) - 32768) * 0.0005f;
        const float vx = static_cast<float>(static_cast<int>(xorshift32(rng) & 0x3FFFu) - 8192) * 0.00025f;
        const float vy = static_cast<float>(static_cast<int>(xorshift32(rng) & 0x3FFFu) - 8192) * 0.00025f;
        const float vz = static_cast<float>(static_cast<int>(xorshift32(rng) & 0x3FFFu) - 8192) * 0.00025f;

        b.pos = Vec3f32{fx, fy, fz};
        b.vel = Vec3f32{vx, vy, vz};
        b.inv_mass = 0.5f + static_cast<float>(i & 7u) * 0.125f;
        b.restitution = 0.75f;
        b.body_id = i + 1u;
        b.flags = 0x1u;
        b.state_crc = 0u;
        b.world_handle = ctx->world_handle;
    }
}

void __stdcall demo_step_world(SimRuntimeContext* ctx, std::uint32_t steps, float dt) {
    const float gravity = -9.81f;
    const float damping = 0.9995f;
    const float bound = 16.0f;
    const std::uint32_t n = ctx->body_count;
    PhysicsBody32* bodies = ctx->bodies;

    for (std::uint32_t s = 0; s < steps; ++s) {
        // Pairwise spring-like coupling against neighbors (deterministic O(N) stencil).
        for (std::uint32_t i = 0; i < n; ++i) {
            PhysicsBody32& a = bodies[i];
            const PhysicsBody32& b = bodies[(i + 1u) % n];
            const float dx = b.pos.x - a.pos.x;
            const float dy = b.pos.y - a.pos.y;
            const float dz = b.pos.z - a.pos.z;
            const float k = 0.015f * a.inv_mass * dt;

            a.vel.x = (a.vel.x + dx * k) * damping;
            a.vel.y = (a.vel.y + (gravity + dy * 0.015f) * a.inv_mass * dt) * damping;
            a.vel.z = (a.vel.z + dz * k) * damping;

            a.pos.x += a.vel.x * dt;
            a.pos.y += a.vel.y * dt;
            a.pos.z += a.vel.z * dt;

            if (a.pos.y < 0.0f) {
                a.pos.y = -a.pos.y;
                a.vel.y = -a.vel.y * a.restitution;
            }
            if (a.pos.x > bound) {
                a.pos.x = bound;
                a.vel.x = -a.vel.x * a.restitution;
            } else if (a.pos.x < -bound) {
                a.pos.x = -bound;
                a.vel.x = -a.vel.x * a.restitution;
            }
            if (a.pos.z > bound) {
                a.pos.z = bound;
                a.vel.z = -a.vel.z * a.restitution;
            } else if (a.pos.z < -bound) {
                a.pos.z = -bound;
                a.vel.z = -a.vel.z * a.restitution;
            }
        }
    }

    // Compute per-body deterministic CRC32 over canonicalized IEEE-754 words.
    for (std::uint32_t i = 0; i < n; ++i) {
        PhysicsBody32& b = bodies[i];
        std::uint32_t words[8] = {
            float_to_bits(b.pos.x),
            float_to_bits(b.pos.y),
            float_to_bits(b.pos.z),
            float_to_bits(b.vel.x),
            float_to_bits(b.vel.y),
            float_to_bits(b.vel.z),
            b.body_id,
            b.world_handle,
        };
        b.state_crc = ctx->crc32_fn(
            reinterpret_cast<const std::uint8_t*>(words),
            static_cast<std::uint32_t>(sizeof(words))
        );
    }
}

std::uint32_t __cdecl demo_world_digest(
    const SimRuntimeContext* ctx,
    std::uint64_t* out_energy_bits
) {
    std::uint64_t acc = 0xCBF29CE484222325ull;
    std::uint32_t rolling_crc = 0x12345678u;

    for (std::uint32_t i = 0; i < ctx->body_count; ++i) {
        const PhysicsBody32& b = ctx->bodies[i];
        const std::uint32_t vx = float_to_bits(b.vel.x);
        const std::uint32_t vy = float_to_bits(b.vel.y);
        const std::uint32_t vz = float_to_bits(b.vel.z);

        // 64-bit FNV-1a mix over velocity bit patterns & per-body CRC.
        acc ^= static_cast<std::uint64_t>(b.state_crc);
        acc *= 0x100000001B3ull;
        acc ^= (static_cast<std::uint64_t>(vx) << 32) | static_cast<std::uint64_t>(vy);
        acc *= 0x100000001B3ull;
        acc ^= static_cast<std::uint64_t>(vz);
        acc *= 0x100000001B3ull;

        std::uint32_t pair[2] = {rolling_crc, b.state_crc};
        rolling_crc = ctx->crc32_fn(
            reinterpret_cast<const std::uint8_t*>(pair),
            static_cast<std::uint32_t>(sizeof(pair))
        );
    }
    if (out_energy_bits != nullptr) {
        *out_energy_bits = acc;
    }
    return rolling_crc;
}

}  // namespace win2win::demo

int main(int argc, char** argv) {
    using namespace win2win::demo;

    std::uint32_t steps = 4000u;
    if (argc >= 2) {
        const unsigned long parsed = std::strtoul(argv[1], nullptr, 10);
        if (parsed > 0ul && parsed <= 1000000ul) {
            steps = static_cast<std::uint32_t>(parsed);
        }
    }

    constexpr std::uint32_t kBodyCount = 256u;
    PhysicsBody32 bodies[kBodyCount]{};
    SimRuntimeContext ctx{};
    ctx.bodies = bodies;
    ctx.body_count = kBodyCount;
    ctx.world_handle = 0x00401000u;
    ctx.crc32_fn = &demo_crc32;

    demo_init_world(&ctx, 0x20260418u);

    long long freq = 1;
    long long t0 = 0;
    long long t1 = 0;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    demo_step_world(&ctx, steps, 0.016666667f);
    std::uint64_t energy_hash = 0ull;
    const std::uint32_t world_crc = demo_world_digest(&ctx, &energy_hash);
    QueryPerformanceCounter(&t1);

    const double elapsed_ms =
        (static_cast<double>(t1 - t0) * 1000.0) / static_cast<double>(freq);

    std::printf(
        "PTR_BITS=%u\n"
        "BODIES=%u\n"
        "STEPS=%u\n"
        "SIZEOF_VEC3=%u\n"
        "SIZEOF_BODY=%u\n"
        "SIZEOF_CTX=%u\n"
        "WORLD_CRC=0x%08X\n"
        "ENERGY_HASH=0x%016llX\n"
        "BODY0_CRC=0x%08X\n"
        "ELAPSED_MS=%.4f\n",
        static_cast<unsigned>(sizeof(void*) * 8u),
        static_cast<unsigned>(kBodyCount),
        static_cast<unsigned>(steps),
        static_cast<unsigned>(sizeof(Vec3f32)),
        static_cast<unsigned>(sizeof(PhysicsBody32)),
        static_cast<unsigned>(sizeof(SimRuntimeContext)),
        static_cast<unsigned>(world_crc),
        static_cast<unsigned long long>(energy_hash),
        static_cast<unsigned>(bodies[0].state_crc),
        elapsed_ms
    );
    return 0;
}
"""


# ---------------------------------------------------------------------------
# PE inspection & MSVC build helpers
# ---------------------------------------------------------------------------


def inspect_pe_header(exe_path: Path) -> dict[str, Any]:
    """Read COFF Machine and OptionalHeader Magic directly from a PE executable."""
    data = exe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{exe_path} is not a valid MZ executable")
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 26 > len(data) or data[pe_off : pe_off + 4] != b"PE\0\0":
        raise ValueError(f"{exe_path} does not have a valid PE header")
    (machine,) = struct.unpack_from("<H", data, pe_off + 4)
    (opt_magic,) = struct.unpack_from("<H", data, pe_off + 24)
    arch_name = (
        "i386 (PE32)"
        if (machine == IMAGE_FILE_MACHINE_I386 and opt_magic == PE32_MAGIC)
        else "AMD64 (PE32+)"
        if (machine == IMAGE_FILE_MACHINE_AMD64 and opt_magic == PE32PLUS_MAGIC)
        else f"unknown (machine=0x{machine:04X}, magic=0x{opt_magic:04X})"
    )
    return {
        "path": exe_path.as_posix(),
        "size_bytes": len(data),
        "machine": machine,
        "machine_hex": f"0x{machine:04X}",
        "optional_magic": opt_magic,
        "optional_magic_hex": f"0x{opt_magic:04X}",
        "arch": arch_name,
    }


def compile_with_msvc(
    *,
    arch: str,
    sources: list[Path],
    include_dir: Path,
    output_exe: Path,
    vcvars_path: Path,
) -> float:
    """Compile C++ sources with MSVC x86 or x64 and return compile duration in seconds."""
    output_exe.parent.mkdir(parents=True, exist_ok=True)
    src_args = " ".join(f'"{s}"' for s in sources)
    machine_flag = "/MACHINE:X86" if arch == "x86" else "/MACHINE:X64"
    obj_dir = output_exe.parent.as_posix() + "/"
    cmd = (
        f'cmd /d /c "call "{vcvars_path}" >nul 2>&1 && '
        f'cl.exe /nologo /O2 /EHsc /fp:precise /std:c++20 '
        f'/I"{include_dir}" /Fo"{obj_dir}" {src_args} '
        f'/Fe:"{output_exe}" /link {machine_flag} /INCREMENTAL:NO"'
    )
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        shell=True,
        cwd=str(output_exe.parent),
        capture_output=True,
        text=True,
        timeout=60.0,
        check=False,
    )
    elapsed = time.perf_counter() - t0
    if proc.returncode != 0 or not output_exe.is_file():
        raise RuntimeError(
            f"MSVC {arch} build failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return elapsed


def _parse_demo_output(stdout: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def run_benchmark(
    exe_path: Path,
    *,
    steps: int,
    iterations: int,
) -> dict[str, Any]:
    """Run an executable (1 warmup + `iterations` timed runs) and collect output + timings."""
    # Warmup run
    warm = subprocess.run(
        [str(exe_path), str(steps)],
        capture_output=True,
        text=True,
        timeout=30.0,
        check=True,
    )
    canonical = _parse_demo_output(warm.stdout)
    internal_ms: list[float] = []
    wall_ms: list[float] = []

    for _ in range(max(1, iterations)):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(exe_path), str(steps)],
            capture_output=True,
            text=True,
            timeout=30.0,
            check=True,
        )
        wall_ms.append((time.perf_counter() - t0) * 1000.0)
        parsed = _parse_demo_output(proc.stdout)
        # Verify internal determinism across iterations
        for key in ("WORLD_CRC", "ENERGY_HASH", "BODY0_CRC", "BODIES", "STEPS"):
            if parsed.get(key) != canonical.get(key):
                raise RuntimeError(
                    f"Non-deterministic output on {exe_path} for {key}: "
                    f"{parsed.get(key)} != {canonical.get(key)}"
                )
        internal_ms.append(float(parsed["ELAPSED_MS"]))

    return {
        "ptr_bits": int(canonical["PTR_BITS"]),
        "bodies": int(canonical["BODIES"]),
        "steps": int(canonical["STEPS"]),
        "sizeof_vec3": int(canonical["SIZEOF_VEC3"]),
        "sizeof_body": int(canonical["SIZEOF_BODY"]),
        "sizeof_ctx": int(canonical["SIZEOF_CTX"]),
        "world_crc": canonical["WORLD_CRC"],
        "energy_hash": canonical["ENERGY_HASH"],
        "body0_crc": canonical["BODY0_CRC"],
        "internal_ms_samples": [round(x, 4) for x in internal_ms],
        "internal_ms_median": round(statistics.median(internal_ms), 4),
        "wall_ms_median": round(statistics.median(wall_ms), 4),
    }


# ---------------------------------------------------------------------------
# End-to-end Quickstart pipeline
# ---------------------------------------------------------------------------


def run_quickstart_demo(
    *,
    work_dir: Path | None = None,
    steps: int = 4000,
    iterations: int = 3,
    keep_artifacts: bool = False,
) -> dict[str, Any]:
    """Execute the full Zero-Game Quickstart Demo and return a structured report."""
    total_t0 = time.perf_counter()

    vcvars32 = win2win_doctor.find_vcvars("x86")
    vcvars64 = win2win_doctor.find_vcvars("x64")
    if vcvars32 is None or vcvars64 is None:
        raise RuntimeError(
            "Both MSVC x86 (vcvars32.bat) and MSVC x64 (vcvars64.bat) are required. "
            "Run `python tools/source-reconstruction/win2win_doctor.py` to diagnose."
        )

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if work_dir is not None:
        root = work_dir.resolve()
        root.mkdir(parents=True, exist_ok=True)
    elif keep_artifacts:
        root = Path(tempfile.mkdtemp(prefix="win2win_quickstart_")).resolve()
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="win2win_quickstart_")
        root = Path(temp_ctx.name).resolve()

    try:
        src_dir = root / "src_x86"
        src_dir.mkdir(parents=True, exist_ok=True)
        hdr_path = src_dir / "physics_sim.hpp"
        cpp_path = src_dir / "physics_sim.cpp"
        hdr_path.write_text(SAMPLE_HEADER_CPP, encoding="utf-8")
        cpp_path.write_text(SAMPLE_SOURCE_CPP, encoding="utf-8")

        # 1. Compile original 32-bit Win32 PE32 sample app
        x86_exe = root / "build_x86" / "physics_sim_x86.exe"
        x86_build_s = compile_with_msvc(
            arch="x86",
            sources=[cpp_path],
            include_dir=src_dir,
            output_exe=x86_exe,
            vcvars_path=vcvars32,
        )
        x86_pe = inspect_pe_header(x86_exe)
        if x86_pe["machine"] != IMAGE_FILE_MACHINE_I386 or x86_pe["optional_magic"] != PE32_MAGIC:
            raise RuntimeError(f"Expected PE32 i386 (0x014C/0x010B), got {x86_pe}")

        # 2. Run classify_widths.py (verify 0 unknown fields)
        t_cls = time.perf_counter()
        width_report = classify_widths.classify_files(
            [hdr_path, cpp_path],
            include_dirs=[src_dir],
            use_clang=True,
        )
        classify_s = time.perf_counter() - t_cls
        unknown_fields = width_report["summary"]["field_counts"].get("unknown", 0)
        if unknown_fields != 0:
            raise RuntimeError(
                f"classify_widths reported {unknown_fields} unknown field(s); expected 0"
            )

        # 3. Run widen_x64.py to emit clean native x64 C++ source
        manifest_path = root / "widening-manifest.json"
        manifest_payload = {
            "schema": widen_x64.MANIFEST_SCHEMA,
            "module": "quickstart_physics_demo",
            "sources": [str(hdr_path), str(cpp_path)],
            "include_dirs": [str(src_dir)],
            "fixed_wire_structs": ["Vec3f32", "PhysicsBody32"],
            "rewrite_win32_apis": True,
            "strip_x86_calling_conventions": True,
        }
        manifest_path.write_text(json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8")

        widened_out = root / "widened"
        t_wid = time.perf_counter()
        widening_report = widen_x64.run_widening(manifest_path, widened_out)
        widen_s = time.perf_counter() - t_wid
        if widening_report["status"] != "passed":
            raise RuntimeError(
                f"widen_x64 failed: {json.dumps(widening_report['rejected_violations'], indent=2)}"
            )

        emitted_paths = [Path(f["output"]) for f in widening_report["files"] if f.get("output")]
        widened_hdr = next((p for p in emitted_paths if p.name == "physics_sim.hpp"), None)
        widened_cpp = next((p for p in emitted_paths if p.name == "physics_sim.cpp"), None)
        if widened_hdr is None or widened_cpp is None or not widened_hdr.is_file() or not widened_cpp.is_file():
            raise RuntimeError(f"Expected widened sources in {widened_out / 'x64'}, got {emitted_paths}")
        widened_x64_dir = widened_hdr.parent

        cc_stripped = sum(
            f.get("applied_rewrites", {}).get("calling_convention", 0)
            for f in widening_report["files"]
        )

        # 4. Compile widened native AMD64 PE32+ executable
        x64_exe = root / "build_x64" / "physics_sim_x64.exe"
        x64_build_s = compile_with_msvc(
            arch="x64",
            sources=[widened_cpp],
            include_dir=widened_x64_dir,
            output_exe=x64_exe,
            vcvars_path=vcvars64,
        )
        x64_pe = inspect_pe_header(x64_exe)
        if x64_pe["machine"] != IMAGE_FILE_MACHINE_AMD64 or x64_pe["optional_magic"] != PE32PLUS_MAGIC:
            raise RuntimeError(f"Expected PE32+ AMD64 (0x8664/0x020B), got {x64_pe}")

        # 5. Execute both and verify 1:1 bit-exact parity + measure speedup
        x86_run = run_benchmark(x86_exe, steps=steps, iterations=iterations)
        x64_run = run_benchmark(x64_exe, steps=steps, iterations=iterations)

        parity_checks = {
            "world_crc": x86_run["world_crc"] == x64_run["world_crc"],
            "energy_hash": x86_run["energy_hash"] == x64_run["energy_hash"],
            "body0_crc": x86_run["body0_crc"] == x64_run["body0_crc"],
            "fixed_wire_vec3_size": x86_run["sizeof_vec3"] == x64_run["sizeof_vec3"] == 12,
            "fixed_wire_body_size": x86_run["sizeof_body"] == x64_run["sizeof_body"] == 48,
            "host_ctx_widened": x64_run["sizeof_ctx"] > x86_run["sizeof_ctx"],
            "pointer_width_widened": (x86_run["ptr_bits"] == 32) and (x64_run["ptr_bits"] == 64),
        }
        bit_exact_parity = all(parity_checks.values())
        if not bit_exact_parity:
            raise RuntimeError(f"Bit-exact parity failed: {parity_checks}")

        x86_ms = x86_run["internal_ms_median"]
        x64_ms = x64_run["internal_ms_median"]
        speedup = round(x86_ms / x64_ms, 3) if x64_ms > 0.0 else 0.0
        total_s = round(time.perf_counter() - total_t0, 3)

        return {
            "schema": REPORT_SCHEMA,
            "status": "passed",
            "total_elapsed_s": total_s,
            "workspace": root.as_posix() if (work_dir is not None or keep_artifacts) else None,
            "workload": {
                "name": "3D Rigid-Body Physics + IEEE-754 CRC32",
                "bodies": x86_run["bodies"],
                "steps": x86_run["steps"],
                "iterations": iterations,
            },
            "step1_x86_pe32": {
                **x86_pe,
                "compile_s": round(x86_build_s, 3),
            },
            "step2_classify_widths": {
                "schema": width_report["schema"],
                "backends_used": width_report["backends_used"],
                "struct_count": width_report["summary"]["struct_count"],
                "fixed_wire_struct_count": width_report["summary"]["fixed_wire_struct_count"],
                "host_struct_count": width_report["summary"]["host_struct_count"],
                "function_count": width_report["summary"]["function_count"],
                "field_counts": width_report["summary"]["field_counts"],
                "unknown_fields": unknown_fields,
                "elapsed_s": round(classify_s, 3),
            },
            "step3_widen_x64": {
                "schema": widening_report["schema"],
                "status": widening_report["status"],
                "x64_syntax_check_passed": widening_report["x64_syntax_check_passed"],
                "calling_conventions_stripped": cc_stripped,
                "fixed_wire_structs": widening_report["fixed_wire_structs"],
                "rejected_violations": widening_report["rejected_violations"],
                "elapsed_s": round(widen_s, 3),
            },
            "step4_x64_pe32plus": {
                **x64_pe,
                "compile_s": round(x64_build_s, 3),
            },
            "step5_parity_and_perf": {
                "bit_exact_parity": bit_exact_parity,
                "parity_checks": parity_checks,
                "x86": x86_run,
                "x64": x64_run,
                "x86_median_ms": x86_ms,
                "x64_median_ms": x64_ms,
                "x64_speedup_vs_x86": speedup,
            },
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def format_demo_summary(report: dict[str, Any]) -> str:
    """Format a crisp developer-friendly terminal summary."""
    s1 = report["step1_x86_pe32"]
    s2 = report["step2_classify_widths"]
    s3 = report["step3_widen_x64"]
    s4 = report["step4_x64_pe32plus"]
    s5 = report["step5_parity_and_perf"]
    wl = report["workload"]

    lines = [
        "========================================================================",
        "  Win2Win 2-Minute Quickstart Demo (Zero Game Files Required)",
        "========================================================================",
        f"  Workload: {wl['name']} ({wl['bodies']} bodies x {wl['steps']} steps)",
        "",
        f"  [1/5] Compiled 32-bit Win32 PE32 sample   ({s1['compile_s']:.2f}s)",
        f"        Machine={s1['machine_hex']} ({s1['arch']}), {s1['size_bytes']:,} bytes",
        f"  [2/5] Classified Phase 2 value widths     ({s2['elapsed_s']:.2f}s)",
        f"        structs={s2['struct_count']} (fixed_wire={s2['fixed_wire_struct_count']}, "
        f"host={s2['host_struct_count']}), unknown_fields={s2['unknown_fields']}",
        f"  [3/5] Widened C++ -> native x64 (Clang)   ({s3['elapsed_s']:.2f}s)",
        f"        status={s3['status']}, x64_ast_ok={s3['x64_syntax_check_passed']}, "
        f"x86_cc_stripped={s3['calling_conventions_stripped']}, violations=0",
        f"  [4/5] Compiled native AMD64 PE32+ binary  ({s4['compile_s']:.2f}s)",
        f"        Machine={s4['machine_hex']} ({s4['arch']}), {s4['size_bytes']:,} bytes",
        f"  [5/5] Verified 1:1 bit-exact output parity & benchmarked x86 vs x64",
        f"        WORLD_CRC   : {s5['x86']['world_crc']} (x86) == {s5['x64']['world_crc']} (x64) [EXACT]",
        f"        ENERGY_HASH : {s5['x86']['energy_hash']} (x86) == {s5['x64']['energy_hash']} (x64) [EXACT]",
        f"        Struct layout: PhysicsBody32={s5['x86']['sizeof_body']}B->{s5['x64']['sizeof_body']}B (fixed), "
        f"SimRuntimeContext={s5['x86']['sizeof_ctx']}B->{s5['x64']['sizeof_ctx']}B (widened)",
        f"        Performance : x86={s5['x86_median_ms']:.2f} ms  |  x64={s5['x64_median_ms']:.2f} ms  "
        f"|  speedup={s5['x64_speedup_vs_x86']:.2f}x",
        "------------------------------------------------------------------------",
        f"  PASS: 32-bit PE32 -> verified x64 C++ -> native AMD64 PE32+ in {report['total_elapsed_s']:.2f}s",
    ]
    if report.get("workspace"):
        lines.append(f"  Artifacts kept at: {report['workspace']}")
    lines.append("========================================================================")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Win2Win 2-Minute Zero-Game-Required Quickstart Demo."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optional working directory (artifacts are preserved when provided).",
    )
    parser.add_argument(
        "--keep-artifacts",
        action="store_true",
        help="Keep the temporary build/widening workspace after completion.",
    )
    parser.add_argument(
        "--steps",
        type=int,
        default=4000,
        help="Number of 3D physics simulation steps per run (default: 4000).",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=3,
        help="Number of timed benchmark iterations per binary (default: 3).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full win2win.quickstart-demo.v1 JSON report to stdout.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write the win2win.quickstart-demo.v1 JSON report to a file.",
    )
    args = parser.parse_args(argv)

    try:
        report = run_quickstart_demo(
            work_dir=args.out_dir,
            steps=args.steps,
            iterations=args.iterations,
            keep_artifacts=args.keep_artifacts,
        )
    except Exception as exc:
        print(f"quickstart_demo FAILED: {exc}", file=sys.stderr)
        return 1

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_demo_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
