"""Clean-room dual-arch (Win32 x86 + Native AMD64 x64) tests for src/runtime/bink_shim.{hpp,cpp}."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = ROOT / "tools" / "source-reconstruction"
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_win32 as bsw32  # noqa: E402
import build_standalone_x64 as bsw64  # noqa: E402
import classify_widths  # noqa: E402

BINK_SHIM_HPP = ROOT / "src" / "runtime" / "bink_shim.hpp"
BINK_SHIM_CPP = ROOT / "src" / "runtime" / "bink_shim.cpp"

EXPECTED_12_BINK_SYMBOLS = (
    "BinkOpen",
    "BinkPause",
    "BinkSetVolume",
    "BinkGoto",
    "BinkNextFrame",
    "BinkDoFrame",
    "BinkWait",
    "BinkOpenWaveOut",
    "BinkSetSoundSystem",
    "BinkGetFrameBuffersInfo",
    "BinkRegisterFrameBuffers",
    "BinkClose",
)

TELEMETRY_RE = re.compile(
    r"BINK_SHIM_OK\s+"
    r"arch=(?P<arch>x86|x64)\s+"
    r"mode=(?P<mode>\d+)\s+"
    r"active_mode=(?P<active_mode>\d+)\s+"
    r"passthrough_loaded=(?P<passthrough>\d+)\s+"
    r"frames_decoded=(?P<frames_decoded>\d+)\s+"
    r"rgba_crc=0x(?P<rgba_crc>[0-9a-fA-F]{8})\s+"
    r"yuv_crc=0x(?P<yuv_crc>[0-9a-fA-F]{8})"
)

HARNESS_CPP = r"""
#include "bink_shim.hpp"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

int fail(const char* reason) {
    std::fprintf(stderr, "BINK_SHIM_FAIL: %s\n", reason);
    return 1;
}

} // namespace

int main() {
    using namespace win2win::bink;

    // 1. Null-safety check on all entrypoints.
    if (BinkPause(nullptr, 1) != 0) return fail("BinkPause(nullptr)");
    BinkSetVolume(nullptr, 0u, 16384);
    BinkGoto(nullptr, 1u, 0);
    BinkNextFrame(nullptr);
    if (BinkDoFrame(nullptr) != 0) return fail("BinkDoFrame(nullptr)");
    if (BinkWait(nullptr) != 0) return fail("BinkWait(nullptr)");
    BinkGetFrameBuffersInfo(nullptr, nullptr);
    BinkRegisterFrameBuffers(nullptr, nullptr);
    if (BinkCopyToBuffer(nullptr, nullptr, 0, 0u, 0u, 0u, 0u) != 0) return fail("BinkCopyToBuffer(nullptr)");
    BinkClose(nullptr);

    // 2. Audio system setup: BinkOpenWaveOut + BinkSetSoundSystem.
    void* wave_token = BinkOpenWaveOut(0u);
    if (wave_token == nullptr) return fail("BinkOpenWaveOut returned null");
    if (BinkSetSoundSystem(&BinkOpenWaveOut, 0u) == 0) return fail("BinkSetSoundSystem failed");

    // 3. Open synthetic intro movie (works in skip, passthrough-fallback, and ffmpeg-fallback modes).
    const uint32_t requested_mode = bink_shim_get_mode();
    BinkHandle* bnk = BinkOpen("Movies/synthetic_intro.bik", 0x04000000u);
    if (bnk == nullptr) return fail("BinkOpen returned null");
    if (bnk->Width == 0u || bnk->Height == 0u || bnk->Frames < 2u) {
        return fail("BinkOpen returned invalid dimensions/frames");
    }
    if (bnk->FrameRate == 0u || bnk->FrameRateDiv == 0u) {
        return fail("BinkOpen returned invalid framerate");
    }

    // 4. Query & register planar YUV frame buffers (BFBC2 GPU path).
    BinkFrameBuffers fb{};
    BinkGetFrameBuffersInfo(bnk, &fb);
    if (fb.TotalFrames != 2 || fb.YABufferWidth != bnk->Width || fb.YABufferHeight != bnk->Height) {
        return fail("BinkGetFrameBuffersInfo mismatch");
    }
    const size_t y_size = static_cast<size_t>(fb.YABufferWidth) * static_cast<size_t>(fb.YABufferHeight);
    const size_t c_size = static_cast<size_t>(fb.cRcBBufferWidth) * static_cast<size_t>(fb.cRcBBufferHeight);
    std::vector<uint8_t> y0(y_size, 0xCCu), cr0(c_size, 0xCCu), cb0(c_size, 0xCCu), a0(y_size, 0xCCu);
    std::vector<uint8_t> y1(y_size, 0xCCu), cr1(c_size, 0xCCu), cb1(c_size, 0xCCu), a1(y_size, 0xCCu);
    fb.Frames[0].YPlane = {y0.data(), fb.YABufferWidth, 1u};
    fb.Frames[0].cRPlane = {cr0.data(), fb.cRcBBufferWidth, 1u};
    fb.Frames[0].cBPlane = {cb0.data(), fb.cRcBBufferWidth, 1u};
    fb.Frames[0].APlane = {a0.data(), fb.YABufferWidth, 1u};
    fb.Frames[1].YPlane = {y1.data(), fb.YABufferWidth, 1u};
    fb.Frames[1].cRPlane = {cr1.data(), fb.cRcBBufferWidth, 1u};
    fb.Frames[1].cBPlane = {cb1.data(), fb.cRcBBufferWidth, 1u};
    fb.Frames[1].APlane = {a1.data(), fb.YABufferWidth, 1u};
    BinkRegisterFrameBuffers(bnk, &fb);

    // 5. Playback loop: do_frame -> wait -> copy_to_buffer -> next_frame -> complete intro.
    const uint32_t pitch = bnk->Width * 4u;
    std::vector<uint8_t> rgba_dest(static_cast<size_t>(pitch) * static_cast<size_t>(bnk->Height), 0xAAu);

    uint32_t decoded = 0u;
    for (uint32_t step = 0u; step < bnk->Frames; ++step) {
        if (BinkDoFrame(bnk) != 0) return fail("BinkDoFrame failed");
        if (BinkWait(bnk) != 0) return fail("BinkWait stalled in shim mode");
        if (BinkCopyToBuffer(bnk, rgba_dest.data(), static_cast<int32_t>(pitch), bnk->Height, 0u, 0u, BINK_COPY_32RGBA) != 0) {
            return fail("BinkCopyToBuffer failed");
        }
        ++decoded;
        if (bnk->FrameNum < bnk->Frames) {
            BinkNextFrame(bnk);
        }
    }
    if (bnk->LastFrameNum != bnk->Frames) return fail("Intro did not reach final frame");

    // 6. Test BinkGoto, BinkPause, BinkSetVolume.
    BinkGoto(bnk, 1u, 0);
    if (bnk->FrameNum != 1u) return fail("BinkGoto(1) failed");
    if (BinkPause(bnk, 1) != 1) return fail("BinkPause(1) failed");
    BinkNextFrame(bnk);
    if (bnk->FrameNum != 1u) return fail("BinkNextFrame advanced while paused");
    if (BinkPause(bnk, 0) != 0) return fail("BinkPause(0) failed");
    BinkSetVolume(bnk, 0u, 24576);
    if (bnk->Volume != 24576) return fail("BinkSetVolume failed");

    // 7. Compute deterministic RGBA + YUV checksums.
    const uint32_t rgba_crc = bink_shim_compute_checksum(
        rgba_dest.data(),
        static_cast<uint32_t>(rgba_dest.size()));
    uint32_t yuv_crc = bink_shim_compute_checksum(y0.data(), static_cast<uint32_t>(y0.size()));
    yuv_crc ^= bink_shim_compute_checksum(cr0.data(), static_cast<uint32_t>(cr0.size()));
    yuv_crc ^= bink_shim_compute_checksum(cb0.data(), static_cast<uint32_t>(cb0.size()));
    yuv_crc ^= bink_shim_compute_checksum(y1.data(), static_cast<uint32_t>(y1.size()));

    const uint32_t active_mode = bnk->ActiveMode;
    const uint32_t passthrough_loaded = bink_shim_is_passthrough_loaded();
    BinkClose(bnk);

#if defined(_M_X64) || defined(__x86_64__)
    const char* arch = "x64";
#else
    const char* arch = "x86";
#endif
    std::printf(
        "BINK_SHIM_OK arch=%s mode=%u active_mode=%u passthrough_loaded=%u "
        "frames_decoded=%u rgba_crc=0x%08X yuv_crc=0x%08X\n",
        arch,
        requested_mode,
        active_mode,
        passthrough_loaded,
        decoded,
        rgba_crc,
        yuv_crc);
    return 0;
}
"""


def _inspect_pe_header(exe_path: Path) -> tuple[int, int]:
    """Return (machine, optional_magic) from a PE executable."""
    data = exe_path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE file: {exe_path}")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {exe_path}")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    opt_magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
    return machine, opt_magic


def _compile_with_msvc(vcvars_bat: Path, harness_cpp: Path, out_exe: Path, obj_dir: Path) -> None:
    """Compile and link bink_shim.cpp + harness_cpp using MSVC /std:c++20 /O2 /W4 /WX."""
    obj_dir.mkdir(parents=True, exist_ok=True)
    build_bat = obj_dir / "build_bink_shim.bat"
    build_bat.write_text(
        "@echo off\r\n"
        f'call "{vcvars_bat}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f'cl.exe /nologo /std:c++20 /O2 /W4 /WX /EHsc '
        f'/I"{BINK_SHIM_HPP.parent}" '
        f'/Fo"{obj_dir}\\\\" '
        f'"{BINK_SHIM_CPP}" "{harness_cpp}" '
        f'/Fe"{out_exe}"\r\n'
        "exit /b %errorlevel%\r\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_bat)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"MSVC /W4 /WX build failed ({vcvars_bat.name}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


def _run_harness(exe_path: Path, mode_env: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if mode_env is None:
        env.pop("WIN2WIN_BINK_MODE", None)
    else:
        env["WIN2WIN_BINK_MODE"] = mode_env
    proc = subprocess.run(
        [str(exe_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Harness failed ({exe_path.name}, mode={mode_env}): rc={proc.returncode}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    match = TELEMETRY_RE.search(proc.stdout)
    if match is None:
        raise AssertionError(f"Missing BINK_SHIM_OK telemetry in output:\n{proc.stdout}")
    return match.groupdict()


class BinkShimTests(unittest.TestCase):
    def test_classify_widths_zero_unknown(self) -> None:
        """classify_widths.py must report 0 unknown fields/params/returns on bink_shim.hpp."""
        for use_clang in (False, True):
            with self.subTest(use_clang=use_clang):
                report = classify_widths.classify_files([BINK_SHIM_HPP], use_clang=use_clang)
                summary = report["summary"]
                self.assertEqual(summary["field_counts"]["unknown"], 0)
                self.assertEqual(summary["param_and_return_counts"]["unknown"], 0)
                self.assertEqual(summary["struct_count"], 4)
                self.assertGreaterEqual(summary["function_count"], 13)

        header_text = BINK_SHIM_HPP.read_text(encoding="utf-8")
        for sym in EXPECTED_12_BINK_SYMBOLS:
            self.assertIn(f"{sym}(", header_text, msg=f"Missing required Bink symbol: {sym}")
        self.assertIn("BinkCopyToBuffer(", header_text)

    def test_dual_arch_msvc_build_fallback_and_10x_determinism(self) -> None:
        """Compile & run on BOTH Win32 x86 and Native AMD64 x64 with /W4 /WX and 10/10 determinism."""
        vcvars32 = bsw32.find_vcvars32()
        vcvars64 = bsw64.find_vcvars64()
        if vcvars32 is None or vcvars64 is None:
            raise unittest.SkipTest("MSVC x86/x64 toolchains (vcvars32.bat & vcvars64.bat) required")

        with tempfile.TemporaryDirectory(prefix="w2w_bink_shim_") as tmp:
            tmp_dir = Path(tmp)
            harness_cpp = tmp_dir / "bink_harness.cpp"
            harness_cpp.write_text(HARNESS_CPP, encoding="utf-8")

            exe_x86 = tmp_dir / "bink_harness_x86.exe"
            exe_x64 = tmp_dir / "bink_harness_x64.exe"

            _compile_with_msvc(vcvars32, harness_cpp, exe_x86, tmp_dir / "obj_x86")
            _compile_with_msvc(vcvars64, harness_cpp, exe_x64, tmp_dir / "obj_x64")

            # Verify true PE32 (i386) and PE32+ (AMD64) headers.
            self.assertEqual(_inspect_pe_header(exe_x86), (0x014C, 0x010B))
            self.assertEqual(_inspect_pe_header(exe_x64), (0x8664, 0x020B))

            arch_checksums: dict[str, tuple[str, str]] = {}

            for arch, exe in (("x86", exe_x86), ("x64", exe_x64)):
                # 1. Default skip mode: 10/10 launches with identical deterministic checksums.
                first_pair: tuple[str, str] | None = None
                for launch_idx in range(10):
                    tel = _run_harness(exe, mode_env="skip")
                    self.assertEqual(tel["arch"], arch)
                    self.assertEqual(tel["mode"], "0")
                    self.assertEqual(tel["active_mode"], "0")
                    self.assertEqual(tel["passthrough"], "0")
                    self.assertEqual(tel["frames_decoded"], "2")
                    pair = (tel["rgba_crc"], tel["yuv_crc"])
                    if first_pair is None:
                        first_pair = pair
                    else:
                        self.assertEqual(
                            pair,
                            first_pair,
                            msg=f"{arch} launch {launch_idx + 1}/10 checksum drift",
                        )
                assert first_pair is not None
                arch_checksums[arch] = first_pair

                # 2. Passthrough mode when binkw32.dll / binkw64.dll is absent -> graceful skip fallback.
                tel_pt = _run_harness(exe, mode_env="passthrough")
                self.assertEqual(tel_pt["arch"], arch)
                self.assertEqual(tel_pt["mode"], "1")
                self.assertEqual(tel_pt["active_mode"], "0")
                self.assertEqual(tel_pt["passthrough"], "0")
                self.assertEqual((tel_pt["rgba_crc"], tel_pt["yuv_crc"]), first_pair)

                # 3. FFmpeg mode with synthetic missing path -> graceful skip fallback.
                tel_ff = _run_harness(exe, mode_env="ffmpeg")
                self.assertEqual(tel_ff["arch"], arch)
                self.assertEqual(tel_ff["mode"], "2")
                self.assertEqual(tel_ff["active_mode"], "0")
                self.assertEqual((tel_ff["rgba_crc"], tel_ff["yuv_crc"]), first_pair)

            # 4. Win32 x86 and Native AMD64 x64 must produce bit-identical frame-buffer checksums.
            self.assertEqual(arch_checksums["x86"], arch_checksums["x64"])


if __name__ == "__main__":
    unittest.main()
