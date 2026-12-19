#!/usr/bin/env python3
"""Clean-room unit & end-to-end tests for tools/source-reconstruction/standalone_boot_bridge.py.

Verifies:
  1. Emission of `win2win_boot_bridge.hpp`, `win2win_boot_bridge.cpp`, and
     `win2win.standalone-boot-bridge.v1` manifest for both Win32 (`x86`) and
     Native AMD64 (`x64`).
  2. `classify_widths.py` reports 0 unknown fields/parameters/returns on the
     generated `win2win_boot_bridge.hpp` for both `x86` and `x64`.
  3. End-to-end MSVC `/W4 /WX /std:c++20 /SUBSYSTEM:WINDOWS` compilation & link
     of a real synthetic windowed + D3D11(WARP) + multithreaded + CRT-init
     `WinMain` application on BOTH Win32 x86 and Native AMD64 x64 (0 warnings).
  4. 10/10 headless CI launches PASS on Win32 x86 AND 10/10 headless CI launches
     PASS on Native AMD64 x64 (verifying CRT `__xi`/`__xc` deterministic order,
     PE image bridge mapping, real Win32 `HWND` + `WM_QUIT` message pump,
     worker-thread `TlsAlloc` inheritance, VEH/SEH diagnostics, audio/input/timer
     adapters, and clean D3D11 WARP device create/present/release with 0 crashes).
  5. Clean-room CLI invocation (`--emit-dir --arch --entry-symbol --headless --verify`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
BRIDGE_SCRIPT = SRC_RECON_DIR / "standalone_boot_bridge.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_win32 as bs32  # noqa: E402
import build_standalone_x64 as bs64  # noqa: E402
import classify_widths  # noqa: E402
import standalone_boot_bridge as sbb  # noqa: E402


class TestStandaloneBootBridge(unittest.TestCase):
    def test_validation_rejects_invalid_arch_and_symbol(self) -> None:
        with self.assertRaises(ValueError):
            sbb.validate_arch("arm64")
        with self.assertRaises(ValueError):
            sbb.validate_entry_symbol("123_invalid")
        with self.assertRaises(ValueError):
            sbb.validate_entry_symbol("bad;symbol")
        self.assertEqual(sbb.validate_arch("X86"), "x86")
        self.assertEqual(sbb.validate_arch("x64"), "x64")
        self.assertEqual(
            sbb.validate_entry_symbol("bfbc2_recovered_winmain"),
            "bfbc2_recovered_winmain",
        )

    def test_emit_dual_arch_and_classify_widths_zero_unknown(self) -> None:
        """Emit x86 & x64 boot bridges and verify classify_widths reports 0 unknown."""
        with tempfile.TemporaryDirectory(prefix="w2w_boot_emit_") as tmp:
            tmp_path = Path(tmp)
            for arch, expected_ptr in (("x86", 4), ("x64", 8)):
                out_dir = tmp_path / arch
                manifest = sbb.emit_boot_bridge(
                    emit_dir=out_dir,
                    arch=arch,
                    entry_symbol="synthetic_engine_winmain",
                    headless=True,
                )
                self.assertEqual(manifest["schema"], sbb.SCHEMA_VERSION)
                self.assertEqual(manifest["arch"], arch)
                self.assertEqual(manifest["pointer_size"], expected_ptr)
                self.assertEqual(manifest["entry_symbol"], "synthetic_engine_winmain")
                self.assertTrue(manifest["default_headless"])
                self.assertEqual(
                    tuple(manifest["subsystems"]),
                    sbb.BRIDGED_SUBSYSTEMS,
                )

                hpp_path = Path(manifest["files"]["header"])
                cpp_path = Path(manifest["files"]["source"])
                self.assertTrue(hpp_path.is_file())
                self.assertTrue(cpp_path.is_file())
                self.assertIn("synthetic_engine_winmain", hpp_path.read_text(encoding="utf-8"))
                self.assertIn("WinMain(", cpp_path.read_text(encoding="utf-8"))

                report = classify_widths.classify_files([hpp_path], use_clang=False)
                self.assertEqual(report["schema"], classify_widths.REPORT_SCHEMA)
                summary = report["summary"]
                self.assertEqual(summary["field_counts"]["unknown"], 0)
                self.assertGreaterEqual(summary["struct_count"], 12)
                self.assertGreaterEqual(summary["function_count"], 20)

                # Verify no function parameter or return value classified as unknown.
                for frep in report["files"]:
                    for fn in frep["functions"]:
                        self.assertNotEqual(
                            fn["return"]["category"],
                            "unknown",
                            f"Unknown return type in {fn['name']}",
                        )
                        for p in fn["parameters"]:
                            self.assertNotEqual(
                                p["category"],
                                "unknown",
                                f"Unknown parameter {p['name']} in {fn['name']}",
                            )

    @unittest.skipUnless(
        bs32.find_vcvars_x86() is not None,
        "MSVC x86 toolchain not available",
    )
    def test_win32_x86_e2e_compile_and_10_headless_launches(self) -> None:
        """Win32 x86: /W4 /WX build, PE32 verify, and 10/10 headless CI launches PASS."""
        with tempfile.TemporaryDirectory(prefix="w2w_boot_x86_e2e_") as tmp:
            emit_dir = Path(tmp) / "bridge_x86"
            sbb.emit_boot_bridge(
                emit_dir=emit_dir,
                arch="x86",
                entry_symbol="synthetic_win32_winmain",
                headless=True,
            )
            receipt = sbb.verify_boot_bridge(
                emit_dir=emit_dir,
                arch="x86",
                entry_symbol="synthetic_win32_winmain",
                launches=10,
            )
            self.assertEqual(receipt["schema"], sbb.SCHEMA_VERSION)
            self.assertEqual(receipt["arch"], "x86")
            self.assertEqual(receipt["classify_widths"]["unknown_fields"], 0)
            self.assertEqual(receipt["build"]["compiler_stderr"], "")
            self.assertTrue(receipt["build"]["pe_info"]["valid_pe32_x86"])
            self.assertEqual(receipt["build"]["pe_info"]["machine"], "0x014c")
            self.assertEqual(receipt["build"]["pe_info"]["magic"], "0x10b")
            self.assertEqual(receipt["launches_requested"], 10)
            self.assertEqual(receipt["launches_passed"], 10)

            for run in receipt["launch_results"]:
                self.assertEqual(run["returncode"], 0)
                t = run["telemetry"]
                self.assertEqual(t["arch"], "x86")
                self.assertEqual(t["ptr_size"], 4)
                self.assertEqual(t["xi_ran"], 2)
                self.assertEqual(t["xc_ran"], 2)
                self.assertTrue(t["pe_mapped"])
                self.assertTrue(t["hwnd_created"])
                self.assertTrue(t["wm_quit"])
                self.assertGreaterEqual(t["msgs_pumped"], 1)
                self.assertTrue(t["d3d11_created"])
                self.assertTrue(t["d3d11_warp"])
                self.assertGreaterEqual(t["d3d11_feature_level"], 0xA000)
                self.assertTrue(t["worker_tls"])
                self.assertTrue(t["veh_installed"])
                self.assertTrue(t["audio_init"])

    @unittest.skipUnless(
        bs64.find_vcvars64() is not None,
        "MSVC x64 toolchain not available",
    )
    def test_win64_x64_e2e_compile_and_10_headless_launches(self) -> None:
        """Win64 x64: /W4 /WX build, PE32+ HIGHENTROPYVA verify, and 10/10 headless launches PASS."""
        with tempfile.TemporaryDirectory(prefix="w2w_boot_x64_e2e_") as tmp:
            emit_dir = Path(tmp) / "bridge_x64"
            sbb.emit_boot_bridge(
                emit_dir=emit_dir,
                arch="x64",
                entry_symbol="synthetic_win64_winmain",
                headless=True,
            )
            receipt = sbb.verify_boot_bridge(
                emit_dir=emit_dir,
                arch="x64",
                entry_symbol="synthetic_win64_winmain",
                launches=10,
            )
            self.assertEqual(receipt["schema"], sbb.SCHEMA_VERSION)
            self.assertEqual(receipt["arch"], "x64")
            self.assertEqual(receipt["classify_widths"]["unknown_fields"], 0)
            self.assertEqual(receipt["build"]["compiler_stderr"], "")
            self.assertTrue(receipt["build"]["pe_info"]["valid_pe32_plus_x64"])
            self.assertEqual(receipt["build"]["pe_info"]["machine"], "0x8664")
            self.assertEqual(receipt["build"]["pe_info"]["magic"], "0x20b")
            self.assertTrue(receipt["build"]["pe_info"]["high_entropy_va"])
            self.assertEqual(receipt["launches_requested"], 10)
            self.assertEqual(receipt["launches_passed"], 10)

            for run in receipt["launch_results"]:
                self.assertEqual(run["returncode"], 0)
                t = run["telemetry"]
                self.assertEqual(t["arch"], "x64")
                self.assertEqual(t["ptr_size"], 8)
                self.assertEqual(t["xi_ran"], 2)
                self.assertEqual(t["xc_ran"], 2)
                self.assertTrue(t["pe_mapped"])
                self.assertTrue(t["hwnd_created"])
                self.assertTrue(t["wm_quit"])
                self.assertGreaterEqual(t["msgs_pumped"], 1)
                self.assertTrue(t["d3d11_created"])
                self.assertTrue(t["d3d11_warp"])
                self.assertGreaterEqual(t["d3d11_feature_level"], 0xA000)
                self.assertTrue(t["worker_tls"])
                self.assertTrue(t["veh_installed"])
                self.assertTrue(t["audio_init"])

    @unittest.skipUnless(
        bs64.find_vcvars64() is not None,
        "MSVC x64 toolchain not available",
    )
    def test_cli_emit_and_verify_subprocess(self) -> None:
        """Verify CLI `--emit-dir --arch --entry-symbol --headless --verify` end-to-end."""
        with tempfile.TemporaryDirectory(prefix="w2w_boot_cli_") as tmp:
            emit_dir = Path(tmp) / "cli_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(BRIDGE_SCRIPT),
                    "--emit-dir",
                    str(emit_dir),
                    "--arch",
                    "x64",
                    "--entry-symbol",
                    "cli_custom_winmain",
                    "--headless",
                    "--verify",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["manifest"]["schema"], sbb.SCHEMA_VERSION)
            self.assertEqual(payload["manifest"]["entry_symbol"], "cli_custom_winmain")
            self.assertEqual(payload["verification"]["classify_widths"]["unknown_fields"], 0)
            self.assertEqual(payload["verification"]["launches_passed"], 1)


if __name__ == "__main__":
    unittest.main()
