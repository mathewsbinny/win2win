"""CI-portable unit tests for all 4 Real-Time Game-Feel Parity Safeguards.

Covers:
  1. GPU / Shader Struct Pinning (classify_widths.py):
     - Positive: WIN2WIN_GPU_CBUFFER / WIN2WIN_GPU_VERTEX / WIN2WIN_FIXED_WIRE /
       ConstantBuffer / GpuVertex / ShaderParams detection, 16-byte HLSL cbuffer
       packing, dual-arch sizeof + offsetof static_assert generation & MSVC compile check.
     - Negative controls: pointer (*), size_t/uintptr_t, missing alignas(16), and
       non-16-byte-multiple cbuffer size all fail closed.
  2. Frame-Pacing Histogram & Hitch Gate (frame_pacing_monitor.py):
     - p50/p95/p99/p99.9/jitter/avg_fps/hitch counts, pass vs regression fail,
       win2win.frame-pacing.v1 JSON, and C++20 Present histogram header compile check.
  3. High-Speed Timestep & Physics Stability Verifier (verify_timestep_stability.py):
     - Native MSVC C++20 /W4 /WX 30/60/120/240/480 FPS Havok-style rigid body test,
       fixed-timestep <1e-5 drift + negative control variable-dt divergence.
  4. Audio Ring-Buffer Underrun Guard & D3D11 Disk Shader Cache (audio_shader_guard.py):
     - 0-underrun pass vs stall-induced underrun fail-closed, SHA-256 DXBC disk cache
       atomic write, warm hits/stutter saved, and corruption detection + recovery.

Zero dependency on BFBC2Game.exe.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import audio_shader_guard  # noqa: E402
import classify_widths  # noqa: E402
import frame_pacing_monitor  # noqa: E402
import verify_timestep_stability  # noqa: E402


class TestSafeguard1GpuStructPinning(unittest.TestCase):
    def test_valid_gpu_structs_and_dual_arch_offsetof_asserts(self) -> None:
        gpu_hpp = """#pragma once
#include <cstddef>
#include <cstdint>

#define WIN2WIN_GPU_CBUFFER
#define WIN2WIN_GPU_VERTEX
#define WIN2WIN_FIXED_WIRE

namespace render {

struct WIN2WIN_GPU_CBUFFER alignas(16) PerFrameConstants {
    float view_proj[16];
    float camera_pos[4];
    std::uint32_t frame_index;
    float time_sec;
    float delta_sec;
    std::uint32_t flags;
};

// cbuffer
struct alignas(16) LightingShaderParams {
    float sun_dir[4];
    float sun_color[4];
};

struct WIN2WIN_GPU_VERTEX SkinnedVertex {
    float pos[3];
    float normal[3];
    float uv[2];
    std::uint32_t bone_indices;
    std::uint32_t bone_weights;
};

struct WIN2WIN_FIXED_WIRE DrawIndexedIndirectArgs {
    std::uint32_t index_count_per_instance;
    std::uint32_t instance_count;
    std::uint32_t start_index_location;
    std::int32_t base_vertex_location;
    std::uint32_t start_instance_location;
};

} // namespace render
"""
        with tempfile.TemporaryDirectory(prefix="w2w_gpu_pin_ok_") as tmp:
            tmp_dir = Path(tmp)
            hdr = tmp_dir / "gpu_structs.hpp"
            hdr.write_text(gpu_hpp, encoding="utf-8")

            report = classify_widths.classify_files([hdr], use_clang=False, strict_gpu=True)
            self.assertEqual(report["summary"]["gpu_pinned_struct_count"], 4)
            self.assertEqual(report["summary"]["gpu_validation_error_count"], 0)

            structs = {s["name"]: s for s in report["files"][0]["structs"]}
            self.assertEqual(structs["PerFrameConstants"]["category"], "fixed_wire_struct")
            self.assertTrue(structs["PerFrameConstants"]["gpu_pinned"])
            self.assertEqual(structs["PerFrameConstants"]["gpu_kind"], "cbuffer")
            self.assertEqual(structs["PerFrameConstants"]["i386_size"], 96)
            self.assertEqual(structs["PerFrameConstants"]["amd64_size"], 96)
            self.assertTrue(structs["PerFrameConstants"]["gpu_validation"]["valid"])

            self.assertEqual(structs["LightingShaderParams"]["gpu_kind"], "cbuffer")
            self.assertEqual(structs["SkinnedVertex"]["gpu_kind"], "vertex")
            self.assertEqual(structs["DrawIndexedIndirectArgs"]["gpu_kind"], "descriptor")

            asserts_hpp = classify_widths.render_layout_asserts_header(report)
            self.assertIn("sizeof(::render::PerFrameConstants) % 16 == 0", asserts_hpp)
            self.assertIn("alignof(::render::PerFrameConstants) >= 16", asserts_hpp)
            self.assertIn("offsetof(::render::PerFrameConstants, camera_pos) == 64", asserts_hpp)
            self.assertIn("offsetof(::render::PerFrameConstants, frame_index) == 80", asserts_hpp)
            self.assertIn("offsetof(::render::SkinnedVertex, uv) == 24", asserts_hpp)
            self.assertIn("offsetof(::render::DrawIndexedIndirectArgs, start_instance_location) == 16", asserts_hpp)

            # Dual-arch MSVC compile-check of the GPU structs + generated static_asserts
            try:
                classify_widths.find_vcvars("x86")
                classify_widths.find_vcvars("x64")
                has_msvc = True
            except FileNotFoundError:
                has_msvc = False

            if has_msvc:
                res = classify_widths.batch_compile_check_headers(
                    [(hdr, asserts_hpp)], tmp_dir / "msvc_check"
                )
                self.assertEqual(res["compiled_headers"], 1)

    def test_gpu_struct_rejects_pointer_and_size_t_fail_closed(self) -> None:
        bad_ptr_hpp = """#pragma once
#include <cstddef>
#include <cstdint>

#define WIN2WIN_GPU_CBUFFER
#define WIN2WIN_GPU_VERTEX

struct WIN2WIN_GPU_CBUFFER alignas(16) BadPointerCBuffer {
    float matrix[16];
    float* forbidden_host_ptr;
    std::uint32_t pad[2];
};

struct WIN2WIN_GPU_VERTEX BadSizeTVertex {
    float pos[3];
    std::size_t forbidden_size_t;
};
"""
        with tempfile.TemporaryDirectory(prefix="w2w_gpu_pin_bad_") as tmp:
            hdr = Path(tmp) / "bad_gpu.hpp"
            hdr.write_text(bad_ptr_hpp, encoding="utf-8")

            report = classify_widths.classify_files([hdr], use_clang=False, strict_gpu=False)
            self.assertEqual(report["summary"]["gpu_pinned_struct_count"], 2)
            self.assertGreaterEqual(report["summary"]["gpu_validation_error_count"], 2)

            structs = {s["name"]: s for s in report["files"][0]["structs"]}
            self.assertFalse(structs["BadPointerCBuffer"]["gpu_validation"]["valid"])
            self.assertFalse(structs["BadSizeTVertex"]["gpu_validation"]["valid"])

            with self.assertRaises(classify_widths.GpuStructPinError):
                classify_widths.classify_files([hdr], use_clang=False, strict_gpu=True)

            with self.assertRaises(classify_widths.GpuStructPinError):
                classify_widths.render_layout_asserts_header(report)

            # CLI must also fail closed with non-zero exit code
            proc = subprocess.run(
                [sys.executable, "-B", str(TOOL_DIR / "classify_widths.py"), str(hdr), "--no-clang"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL-CLOSED", proc.stderr)

    def test_cbuffer_enforces_16_byte_alignment_and_size_multiple(self) -> None:
        bad_cbuffer_hpp = """#pragma once
#include <cstdint>

struct UnalignedConstantBuffer {
    float color[4];
    float intensity;
};
"""
        with tempfile.TemporaryDirectory(prefix="w2w_gpu_cb_bad_") as tmp:
            hdr = Path(tmp) / "bad_cb.hpp"
            hdr.write_text(bad_cbuffer_hpp, encoding="utf-8")

            report = classify_widths.classify_files([hdr], use_clang=False)
            cb = report["files"][0]["structs"][0]
            self.assertTrue(cb["gpu_pinned"])
            self.assertEqual(cb["gpu_kind"], "cbuffer")
            self.assertFalse(cb["gpu_validation"]["valid"])
            err_blob = "\n".join(cb["gpu_validation"]["errors"])
            self.assertIn("16-byte alignment", err_blob)
            self.assertIn("multiple of 16 bytes", err_blob)


class TestSafeguard2FramePacingMonitor(unittest.TestCase):
    def test_frame_pacing_stats_and_pass_vs_hitch_regression(self) -> None:
        baseline = [8.2 + (i % 5) * 0.15 for i in range(200)]  # ~120 FPS smooth
        good_x64 = [8.0 + (i % 5) * 0.12 for i in range(200)]  # slightly faster, 0 hitches

        ok_rep = frame_pacing_monitor.evaluate_frame_pacing_gate(
            baseline, good_x64, max_p99_ratio=1.15, max_hitch_delta=2
        )
        self.assertEqual(ok_rep["schema"], "win2win.frame-pacing.v1")
        self.assertTrue(ok_rep["passed"])
        self.assertEqual(ok_rep["candidate"]["hitches_over_16_67ms"], 0)
        self.assertEqual(ok_rep["candidate"]["hitches_over_33_33ms"], 0)
        self.assertGreater(ok_rep["candidate"]["avg_fps"], 110.0)
        self.assertAlmostEqual(
            ok_rep["candidate"]["jitter_ms"],
            ok_rep["candidate"]["p99_ms"] - ok_rep["candidate"]["p50_ms"],
            places=3,
        )

        # Negative control: inject shader-compile hitches (>16.67ms and >33.33ms)
        hitchy_x64 = list(good_x64)
        for idx in (10, 45, 90, 140, 180):
            hitchy_x64[idx] = 24.5
        hitchy_x64[195] = 42.0

        bad_rep = frame_pacing_monitor.evaluate_frame_pacing_gate(
            baseline, hitchy_x64, max_p99_ratio=1.15, max_hitch_delta=2
        )
        self.assertFalse(bad_rep["passed"])
        self.assertEqual(bad_rep["candidate"]["hitches_over_16_67ms"], 6)
        self.assertEqual(bad_rep["candidate"]["hitches_over_33_33ms"], 1)
        self.assertGreaterEqual(len(bad_rep["failures"]), 2)

    def test_present_histogram_hpp_emits_and_compiles_with_msvc(self) -> None:
        hpp = frame_pacing_monitor.emit_present_histogram_hpp()
        self.assertIn("class PresentHistogramRecorder", hpp)
        self.assertIn("QueryPerformanceCounter", hpp)
        self.assertIn("hitches_over_16_67ms", hpp)

        try:
            classify_widths.find_vcvars("x64")
        except FileNotFoundError:
            self.skipTest("MSVC x64 not available")

        with tempfile.TemporaryDirectory(prefix="w2w_present_hpp_") as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "present_histogram.hpp").write_text(hpp, encoding="utf-8")
            test_cpp = tmp_dir / "compile_present_hpp.cpp"
            test_cpp.write_text(
                '#include "present_histogram.hpp"\n'
                "int main() {\n"
                "    win2win::telemetry::PresentHistogramRecorder<128> rec;\n"
                "    rec.on_present();\n"
                "    rec.on_present();\n"
                "    auto s = rec.summarize();\n"
                "    return s.frame_count <= 2 ? 0 : 1;\n"
                "}\n",
                encoding="utf-8",
            )
            exe_path = tmp_dir / "present_hpp_check.exe"
            comp = classify_widths.run_in_vs_env(
                "x64",
                f'cl /nologo /std:c++20 /W4 /WX /EHsc "{test_cpp.as_posix()}" /Fe:"{exe_path.as_posix()}"',
                tmp_dir,
            )
            self.assertEqual(
                comp.returncode, 0, msg=f"STDOUT:\n{comp.stdout}\nSTDERR:\n{comp.stderr}"
            )
            run = subprocess.run([str(exe_path)], capture_output=True, text=True, check=False, timeout=15)
            self.assertEqual(run.returncode, 0)


class TestSafeguard3TimestepStability(unittest.TestCase):
    def test_native_msvc_30_to_480_fps_stability_and_negative_control(self) -> None:
        try:
            classify_widths.find_vcvars("x64")
        except FileNotFoundError:
            self.skipTest("MSVC x64 not available")

        report = verify_timestep_stability.run_timestep_stability_verification(arch="x64")
        self.assertEqual(report["schema"], "win2win.timestep-stability.v1")
        self.assertTrue(report["passed"], msg=f"Failures: {report['failures']}")
        self.assertEqual(report["fps_rates"], [30, 60, 120, 240, 480])

        nr = report["native_results"]
        self.assertTrue(nr["qpc_monotonic"])
        self.assertTrue(nr["rdtsc_monotonic"])
        self.assertTrue(nr["stall_clamp_ok"])
        self.assertTrue(nr["fixed_bit_exact"])
        self.assertLess(nr["fixed_max_drift"], 1e-5)
        self.assertGreaterEqual(nr["negative_control_max_drift"], 1e-2)


class TestSafeguard4AudioAndShaderGuard(unittest.TestCase):
    def test_audio_ring_buffer_zero_underruns_and_stall_fail_closed(self) -> None:
        # Healthy 60Hz stream -> 0 underruns
        ok_mon = audio_shader_guard.AudioRingBufferMonitor(
            sample_rate_hz=48000, buffer_frames=4096
        )
        ok_rep = ok_mon.simulate_stream([16.6667] * 180, initial_preroll_frames=2048, target_buffer_frames=2048)
        self.assertTrue(ok_rep["passed"])
        self.assertEqual(ok_rep["underrun_count"], 0)
        self.assertGreater(ok_rep["min_headroom_frames"], 500)
        self.assertGreater(ok_rep["avg_latency_ms"], 0.0)

        # Negative control: 120ms main-thread hitch drains 42.6ms preroll -> underrun!
        bad_mon = audio_shader_guard.AudioRingBufferMonitor(
            sample_rate_hz=48000, buffer_frames=4096
        )
        bad_stream = [16.6667] * 10 + [120.0] + [16.6667] * 10
        bad_rep = bad_mon.simulate_stream(bad_stream, initial_preroll_frames=2048, target_buffer_frames=2048)
        self.assertFalse(bad_rep["passed"])
        self.assertGreaterEqual(bad_rep["underrun_count"], 1)
        self.assertGreater(bad_rep["underrun_events"][0]["deficit_frames"], 0)

        with self.assertRaises(audio_shader_guard.AudioUnderrunError):
            bad_mon.report(fail_closed=True)

    def test_shader_disk_cache_hits_misses_and_corruption_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_shdr_test_") as tmp:
            cache = audio_shader_guard.ShaderDiskCache(Path(tmp))
            specs = [
                {"source": f"float4 ps_{i}(float4 p : SV_Position) : SV_Target {{ return p * {i}.0; }}", "stage": "ps_5_0"}
                for i in range(6)
            ]
            compile_calls = 0

            def fake_compile(sp: dict) -> bytes:
                nonlocal compile_calls
                compile_calls += 1
                return audio_shader_guard.make_synthetic_dxbc_blob(sp["source"])

            # 1. Cold pass: all misses, populates disk cache atomically
            cold = cache.prewarm(specs, fake_compile)
            self.assertEqual(cold["misses"], 6)
            self.assertEqual(cold["hits"], 0)
            self.assertEqual(compile_calls, 6)

            # 2. Warm pass: 100% hits, 0 compiles, stutter saved > 0
            warm = cache.prewarm(specs, fake_compile)
            self.assertEqual(warm["hits"], 6)
            self.assertEqual(warm["misses"], 0)
            self.assertEqual(warm["hit_rate_pct"], 100.0)
            self.assertGreater(warm["estimated_stutter_saved_ms"], 0.0)
            self.assertEqual(compile_calls, 6)

            # 3. Corruption recovery: flip bytes in one entry and truncate another
            key0 = cold["cached_keys"][0]
            key1 = cold["cached_keys"][1]
            p0 = cache.entry_path(key0)
            raw0 = bytearray(p0.read_bytes())
            raw0[-1] ^= 0xFF
            p0.write_bytes(bytes(raw0))
            cache.entry_path(key1).write_bytes(b"TRUNCATED")

            healed = cache.prewarm(specs, fake_compile)
            self.assertEqual(healed["hits"], 4)
            self.assertEqual(healed["misses"], 2)
            self.assertEqual(healed["corrupted_recovered"], 2)
            self.assertEqual(compile_calls, 8)

            # 4. Subsequent pass is 100% hits again (cache self-healed!)
            re_warm = cache.prewarm(specs, fake_compile)
            self.assertEqual(re_warm["hits"], 6)
            self.assertEqual(re_warm["misses"], 0)

            # 5. Reject non-DXBC bytecode when require_dxbc_magic=True
            with self.assertRaises(ValueError):
                cache.put("badkey", b"NOT_DXBC_DATA")

            # 6. Unified v1 report schema check
            mon = audio_shader_guard.AudioRingBufferMonitor()
            audio_ok = mon.simulate_stream([16.6667] * 30)
            unified = audio_shader_guard.build_audio_shader_guard_report(audio_ok, re_warm)
            self.assertEqual(unified["schema"], "win2win.audio-shader-guard.v1")
            self.assertTrue(unified["passed"])


if __name__ == "__main__":
    unittest.main()
