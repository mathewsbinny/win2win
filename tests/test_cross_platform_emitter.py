#!/usr/bin/env python3
"""Clean-room unit tests for tools/source-reconstruction/cross_platform_emitter.py.

Covers:
  1. Full 4-target bundle emission (`windows-x64`, `windows-arm64`, `linux-x64`,
     `macos-arm64`), `CMakePresets.json` schema, toolchain files, and
     `win2win.cross-platform-export.v1` manifest SHA-256 integrity.
  2. Subset target filtering, error handling on unknown targets, and CLI
     (`--help`, `--project-name`, `--out-dir`, `--targets`, `--report-out`).
  3. Real MSVC x64 (`/W4 /WX /O2 /std:c++20`) compile + execute parity test of
     `win2win_simd_portable.hpp` (`f32x4` + `i32x4`) comparing SSE2 vs.
     `-DWIN2WIN_SIMD_FORCE_SCALAR=1` for bit-identical IEEE-754 results, plus
     headless `sdl3_backend_stub.hpp` compile & runtime verification.
  4. Real Clang `-fsyntax-only -std=c++20 --target=aarch64-pc-windows-msvc`
     verification of the ARM64 NEON code path in `win2win_simd_portable.hpp`.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
EMITTER_SCRIPT = SRC_RECON_DIR / "cross_platform_emitter.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import cross_platform_emitter as cpe  # noqa: E402


def _find_vcvars64() -> Path | None:
    """Locate MSVC `vcvars64.bat` via `vswhere.exe` or standard Visual Studio paths."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.is_file():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        inst = proc.stdout.strip()
        if inst:
            cand = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if cand.is_file():
                return cand

    for root in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio",
    ):
        if root.is_dir():
            for cand in root.rglob("vcvars64.bat"):
                return cand
    return None


def _find_clang_pp() -> Path | None:
    """Locate `clang++` on PATH or standard LLVM installation paths."""
    found = shutil.which("clang++")
    if found:
        return Path(found)
    for cand in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "LLVM" / "bin" / "clang++.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "LLVM"
        / "bin"
        / "clang++.exe",
    ):
        if cand.is_file():
            return cand
    return None


SIMD_AND_SDL3_HARNESS_CPP = r"""
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "runtime/win2win_simd_portable.hpp"
#include "runtime/sdl3_backend_stub.hpp"

static std::uint32_t f32_bits(float v) noexcept {
    std::uint32_t bits = 0;
    std::memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static void print_f32x4(const char* label, win2win::simd::f32x4 v) {
    float out[4] = {};
    win2win::simd::store(out, v);
    std::printf(
        "%s=%08X,%08X,%08X,%08X\n",
        label,
        f32_bits(out[0]),
        f32_bits(out[1]),
        f32_bits(out[2]),
        f32_bits(out[3]));
}

static void print_i32x4(const char* label, win2win::simd::i32x4 v) {
    std::int32_t out[4] = {};
    win2win::simd::store(out, v);
    std::printf(
        "%s=%08X,%08X,%08X,%08X\n",
        label,
        static_cast<std::uint32_t>(out[0]),
        static_cast<std::uint32_t>(out[1]),
        static_cast<std::uint32_t>(out[2]),
        static_cast<std::uint32_t>(out[3]));
}

int main() {
    using namespace win2win::simd;

    std::printf("BACKEND=%s\n", backend_name());

    const float raw_a[4] = {1.5f, -2.25f, 3.75f, 10.0f};
    const float raw_b[4] = {0.5f,  4.0f, -1.25f,  2.5f};

    const f32x4 a = load(raw_a);
    const f32x4 b = load(raw_b);

    const f32x4 v_add = add(a, b);
    const f32x4 v_sub = sub(a, b);
    const f32x4 v_mul = mul(a, b);
    const f32x4 v_div = div(a, b);
    const f32x4 v_min = min(a, b);
    const f32x4 v_max = max(a, b);
    const float d4 = dot4(a, b);

    // Exact algebraic sanity checks
    float tmp[4] = {};
    store(tmp, v_add);
    if (tmp[0] != 2.0f || tmp[1] != 1.75f || tmp[2] != 2.5f || tmp[3] != 12.5f) {
        return 10;
    }
    store(tmp, v_sub);
    if (tmp[0] != 1.0f || tmp[1] != -6.25f || tmp[2] != 5.0f || tmp[3] != 7.5f) {
        return 11;
    }
    store(tmp, v_mul);
    if (tmp[0] != 0.75f || tmp[1] != -9.0f || tmp[2] != -4.6875f || tmp[3] != 25.0f) {
        return 12;
    }
    store(tmp, v_div);
    if (tmp[0] != 3.0f || tmp[1] != -0.5625f || tmp[2] != -3.0f || tmp[3] != 4.0f) {
        return 13;
    }
    store(tmp, v_min);
    if (tmp[0] != 0.5f || tmp[1] != -2.25f || tmp[2] != -1.25f || tmp[3] != 2.5f) {
        return 14;
    }
    store(tmp, v_max);
    if (tmp[0] != 1.5f || tmp[1] != 4.0f || tmp[2] != 3.75f || tmp[3] != 10.0f) {
        return 15;
    }
    // (0.75 + -9.0) + (-4.6875 + 25.0) = -8.25 + 20.3125 = 12.0625
    if (d4 != 12.0625f) {
        return 16;
    }

    print_f32x4("F_ADD", v_add);
    print_f32x4("F_SUB", v_sub);
    print_f32x4("F_MUL", v_mul);
    print_f32x4("F_DIV", v_div);
    print_f32x4("F_MIN", v_min);
    print_f32x4("F_MAX", v_max);
    std::printf("F_DOT4=%08X\n", f32_bits(d4));

    // Non-power-of-two fractions to test IEEE-754 rounding bit-identity
    const f32x4 c = make_f32x4(1.0f / 3.0f, -7.0f / 11.0f, 13.0f / 17.0f, 29.0f / 31.0f);
    const f32x4 d = make_f32x4(5.0f / 7.0f, 19.0f / 23.0f, -2.0f / 9.0f, 41.0f / 43.0f);
    print_f32x4("F2_ADD", add(c, d));
    print_f32x4("F2_SUB", sub(c, d));
    print_f32x4("F2_MUL", mul(c, d));
    print_f32x4("F2_DIV", div(c, d));
    print_f32x4("F2_MIN", min(c, d));
    print_f32x4("F2_MAX", max(c, d));
    std::printf("F2_DOT4=%08X\n", f32_bits(dot4(c, d)));

    // i32x4 vector ops
    const std::int32_t raw_ia[4] = {10, -25, 1024, 0x00FF00AA};
    const std::int32_t raw_ib[4] = {3,   40,  -16, 0x0F0F0F0F};
    const i32x4 ia = load(raw_ia);
    const i32x4 ib = load(raw_ib);
    print_i32x4("I_ADD", add(ia, ib));
    print_i32x4("I_SUB", sub(ia, ib));
    print_i32x4("I_MUL", mul(ia, ib));
    print_i32x4("I_MIN", min(ia, ib));
    print_i32x4("I_MAX", max(ia, ib));
    print_i32x4("I_AND", bit_and(ia, ib));
    print_i32x4("I_OR",  bit_or(ia, ib));
    print_i32x4("I_XOR", bit_xor(ia, ib));

    // Verify headless SDL3 platform bridge & audio ring buffer
    win2win::platform::Sdl3PlatformBridge bridge;
    win2win::platform::WindowConfig cfg{};
    cfg.title = "ParityTest";
    cfg.width = 1920;
    cfg.height = 1080;
    if (!bridge.initialize(cfg) || !bridge.is_headless()) {
        return 20;
    }
    auto frame = bridge.begin_frame();
    if (!bridge.present_frame(frame) || !frame.presented || bridge.frame_count() != 1) {
        return 21;
    }
    const float pcm_in[4] = {0.25f, -0.5f, 0.75f, 1.0f};
    float pcm_out[4] = {};
    if (bridge.audio_ring().write_samples(pcm_in, 4) != 4) {
        return 22;
    }
    if (bridge.audio_ring().read_samples(pcm_out, 4) != 4) {
        return 23;
    }
    for (int i = 0; i < 4; ++i) {
        if (pcm_in[i] != pcm_out[i]) {
            return 24;
        }
    }
    bridge.shutdown();
    return 0;
}
"""


class CrossPlatformEmitterTests(unittest.TestCase):
    def test_emit_all_four_targets_and_verify_manifest_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "export_all"
            manifest = cpe.emit_cross_platform_bundle(
                out_dir=out_dir,
                project_name="bfbc2_reconstructed",
            )

            self.assertEqual(manifest["schema_version"], "win2win.cross-platform-export.v1")
            self.assertEqual(manifest["project_name"], "bfbc2_reconstructed")
            self.assertEqual(
                manifest["targets"],
                ["windows-x64", "windows-arm64", "linux-x64", "macos-arm64"],
            )

            # Manifest file exists on disk and matches returned dict
            manifest_path = out_dir / "cross_platform_manifest.json"
            self.assertTrue(manifest_path.is_file())
            disk_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(disk_manifest, manifest)

            # Verify every recorded file exists and matches its SHA-256 and byte length
            recorded_paths = {entry["path"] for entry in manifest["files"]}
            expected_paths = {
                "cmake/toolchains/windows-x64.cmake",
                "cmake/toolchains/windows-arm64.cmake",
                "cmake/toolchains/linux-x64.cmake",
                "cmake/toolchains/macos-arm64.cmake",
                "CMakePresets.json",
                "include/runtime/win2win_simd_portable.hpp",
                "src/runtime/sdl3_backend_stub.hpp",
            }
            self.assertEqual(recorded_paths, expected_paths)

            for entry in manifest["files"]:
                fpath = out_dir / Path(entry["path"])
                self.assertTrue(fpath.is_file(), f"Missing emitted file: {entry['path']}")
                raw = fpath.read_bytes()
                self.assertEqual(entry["size_bytes"], len(raw))
                self.assertEqual(entry["sha256"], hashlib.sha256(raw).hexdigest())

    def test_cmake_presets_and_toolchain_contents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "export_presets"
            cpe.emit_cross_platform_bundle(out_dir=out_dir, project_name="demo_game")

            presets = json.loads((out_dir / "CMakePresets.json").read_text(encoding="utf-8"))
            self.assertEqual(presets["version"], 6)
            self.assertEqual(len(presets["configurePresets"]), 4)
            self.assertEqual(len(presets["buildPresets"]), 4)

            cfg_by_name = {p["name"]: p for p in presets["configurePresets"]}
            bld_by_cfg = {p["configurePreset"]: p for p in presets["buildPresets"]}
            for target in ("windows-x64", "windows-arm64", "linux-x64", "macos-arm64"):
                cfg_name = f"{target}-release"
                self.assertIn(cfg_name, cfg_by_name)
                self.assertIn(cfg_name, bld_by_cfg)
                self.assertEqual(
                    cfg_by_name[cfg_name]["toolchainFile"],
                    f"${{sourceDir}}/cmake/toolchains/{target}.cmake",
                )
                self.assertEqual(
                    cfg_by_name[cfg_name]["cacheVariables"]["WIN2WIN_TARGET_PROFILE"],
                    target,
                )

            win_x64 = (out_dir / "cmake/toolchains/windows-x64.cmake").read_text(encoding="utf-8")
            self.assertIn("x86_64-pc-windows-msvc", win_x64)
            self.assertIn("/HIGHENTROPYVA", win_x64)
            self.assertIn("WIN2WIN_BACKEND_D3D11=1", win_x64)

            win_arm64 = (out_dir / "cmake/toolchains/windows-arm64.cmake").read_text(encoding="utf-8")
            self.assertIn("aarch64-pc-windows-msvc", win_arm64)
            self.assertIn("/MACHINE:ARM64", win_arm64)
            self.assertIn("neon", win_arm64)

            linux_x64 = (out_dir / "cmake/toolchains/linux-x64.cmake").read_text(encoding="utf-8")
            self.assertIn("x86_64-unknown-linux-gnu", linux_x64)
            self.assertIn("WIN2WIN_BACKEND_VULKAN=1", linux_x64)
            self.assertIn("WIN2WIN_USE_SDL3", linux_x64)

            macos_arm64 = (out_dir / "cmake/toolchains/macos-arm64.cmake").read_text(encoding="utf-8")
            self.assertIn("arm64-apple-darwin", macos_arm64)
            self.assertIn("CMAKE_OSX_ARCHITECTURES", macos_arm64)
            self.assertIn("-framework Metal", macos_arm64)

    def test_subset_targets_and_invalid_target_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "subset"
            manifest = cpe.emit_cross_platform_bundle(
                out_dir=out_dir,
                project_name="subset_proj",
                targets=["windows-x64", "linux-x64"],
            )
            self.assertEqual(manifest["targets"], ["windows-x64", "linux-x64"])
            self.assertTrue((out_dir / "cmake/toolchains/windows-x64.cmake").is_file())
            self.assertTrue((out_dir / "cmake/toolchains/linux-x64.cmake").is_file())
            self.assertFalse((out_dir / "cmake/toolchains/macos-arm64.cmake").exists())

            with self.assertRaises(ValueError):
                cpe.emit_cross_platform_bundle(
                    out_dir=out_dir,
                    targets=["solaris-sparc64"],
                )

    def test_cli_help_and_end_to_end_report_out(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, "-B", str(EMITTER_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("--project-name", help_proc.stdout)
        self.assertIn("--out-dir", help_proc.stdout)
        self.assertIn("--targets", help_proc.stdout)
        self.assertIn("--report-out", help_proc.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "cli_out"
            report_out = Path(tmp) / "reports" / "export_report.json"
            run_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(EMITTER_SCRIPT),
                    "--project-name",
                    "cli_demo",
                    "--out-dir",
                    str(out_dir),
                    "--targets",
                    "windows-x64,macos-arm64",
                    "--report-out",
                    str(report_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_proc.returncode, 0, run_proc.stderr)
            self.assertTrue(report_out.is_file())
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema_version"], "win2win.cross-platform-export.v1")
            self.assertEqual(report["targets"], ["windows-x64", "macos-arm64"])

            bad_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(EMITTER_SCRIPT),
                    "--out-dir",
                    str(out_dir),
                    "--targets",
                    "invalid-target",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)

    def test_msvc_x64_simd_sse2_vs_scalar_bit_identical_parity(self) -> None:
        vcvars64 = _find_vcvars64()
        if vcvars64 is None:
            self.skipTest("MSVC vcvars64.bat not found on this host")

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "bundle"
            cpe.emit_cross_platform_bundle(out_dir=out_dir, project_name="simd_parity")

            harness_cpp = Path(tmp) / "simd_parity_test.cpp"
            harness_cpp.write_text(SIMD_AND_SDL3_HARNESS_CPP, encoding="utf-8")

            sse2_exe = Path(tmp) / "simd_sse2.exe"
            scalar_exe = Path(tmp) / "simd_scalar.exe"
            inc_dir = out_dir / "include"
            src_dir = out_dir / "src"

            def _build_and_run(exe_path: Path, extra_flags: str) -> dict[str, str]:
                build_bat = Path(tmp) / f"build_{exe_path.stem}.cmd"
                build_bat.write_text(
                    "@echo off\r\n"
                    f'call "{vcvars64}" >nul\r\n'
                    "if errorlevel 1 exit /b %errorlevel%\r\n"
                    f'cl /nologo /W4 /WX /O2 /std:c++20 /EHsc '
                    f'/I"{inc_dir}" /I"{src_dir}" {extra_flags} '
                    f'"{harness_cpp}" /Fe:"{exe_path}"\r\n',
                    encoding="utf-8",
                )
                build = subprocess.run(
                    ["cmd", "/d", "/c", str(build_bat)],
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    build.returncode,
                    0,
                    f"MSVC build failed ({extra_flags}):\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
                )
                run = subprocess.run(
                    [str(exe_path)],
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    run.returncode,
                    0,
                    f"Harness execution failed ({extra_flags}) rc={run.returncode}:\n{run.stdout}\n{run.stderr}",
                )
                parsed: dict[str, str] = {}
                for line in run.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        parsed[k.strip()] = v.strip()
                return parsed

            sse2_results = _build_and_run(sse2_exe, "")
            scalar_results = _build_and_run(scalar_exe, "/DWIN2WIN_SIMD_FORCE_SCALAR=1")

            self.assertEqual(sse2_results.pop("BACKEND"), "sse2")
            self.assertEqual(scalar_results.pop("BACKEND"), "scalar")
            self.assertGreaterEqual(len(sse2_results), 20)
            self.assertEqual(
                sse2_results,
                scalar_results,
                "SSE2 and scalar fallback SIMD outputs must be bit-identical",
            )

    def test_clang_aarch64_neon_syntax_only(self) -> None:
        clang_pp = _find_clang_pp()
        if clang_pp is None:
            self.skipTest("clang++ not found on this host")

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "bundle_clang"
            cpe.emit_cross_platform_bundle(out_dir=out_dir, project_name="neon_check")

            check_cpp = Path(tmp) / "neon_syntax_check.cpp"
            check_cpp.write_text(
                r"""
#include "runtime/win2win_simd_portable.hpp"
#include "runtime/sdl3_backend_stub.hpp"

static_assert(WIN2WIN_SIMD_BACKEND_NEON == 1, "Expected ARM64 NEON backend");

float exercise_neon(const float* a_ptr, const float* b_ptr, float* out_ptr) noexcept {
    using namespace win2win::simd;
    f32x4 a = load(a_ptr);
    f32x4 b = load(b_ptr);
    f32x4 r = max(min(div(mul(add(a, b), sub(a, b)), splat_f32(2.0f)), a), b);
    store(out_ptr, r);
    return dot4(a, r);
}

void exercise_i32_neon(const std::int32_t* a_ptr, const std::int32_t* b_ptr, std::int32_t* out_ptr) noexcept {
    using namespace win2win::simd;
    i32x4 a = load(a_ptr);
    i32x4 b = load(b_ptr);
    i32x4 r = bit_xor(bit_or(bit_and(max(min(mul(add(a, b), sub(a, b)), a), b), a), b), splat_i32(7));
    store(out_ptr, r);
}
""",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    str(clang_pp),
                    "-fsyntax-only",
                    "-std=c++20",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "--target=aarch64-pc-windows-msvc",
                    f"-I{out_dir / 'include'}",
                    f"-I{out_dir / 'src'}",
                    str(check_cpp),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Clang ARM64 NEON syntax check failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
