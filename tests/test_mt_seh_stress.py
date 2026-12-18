"""Tests for Tier 2 SEH4 / __CxxFrameHandler3 & MT Job-System Contention Stress Harness."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
VERIFIER_SCRIPT = TOOL_DIR / "verify_mt_seh_stress.py"


class TestMtSehStress(unittest.TestCase):
    def test_mt_contention_cxx_eh_and_seh4_stress(self) -> None:
        """Compile Win32 x86 stress harness (/W4 /WX) and verify 8 threads, 100k+ calls, C++ EH & SEH4."""
        with tempfile.TemporaryDirectory(prefix="w2w_mt_seh_test_") as tmp:
            out_dir = Path(tmp) / "out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--out",
                    str(out_dir),
                    "--threads",
                    "8",
                    "--calls-per-thread",
                    "16000",
                    "--fallback-per-thread",
                    "2000",
                    "--cpp-eh-per-thread",
                    "250",
                    "--seh-av-per-thread",
                    "250",
                    "--seh-div0-per-thread",
                    "250",
                    "--launches",
                    "3",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)

            report_path = out_dir / "mt-seh-stress-report.json"
            self.assertTrue(report_path.is_file(), msg=f"Missing report: {report_path}")
            self.assertTrue((out_dir / "mt_seh_stress.exe").is_file())

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.mt-seh-stress-report.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))
            self.assertTrue(report["pe"]["is_i386"])
            self.assertTrue(report["pe"]["is_pe32"])
            self.assertEqual(report["pe"]["machine_raw"], 0x14C)
            self.assertEqual(report["pe"]["magic_raw"], 0x10B)
            self.assertEqual(report["launches"], 3)
            self.assertEqual(len(report["launch_results"]), 3)

            # Expected per-launch totals for 8 threads:
            # - 8 * 16000 = 128000 detoured job calls (cdecl + stdcall + fastcall)
            # - 8 * 250 = 2000 chained C++ throws -> 4000 detoured hits (outer + inner)
            # - 8 * 250 = 2000 SEH4 AV + 8 * 250 = 2000 SEH4 Div0 -> 4000 detoured hits
            # => total_recovered_hits = 136000 (> 100,000!)
            # - 8 * 2000 = 16000 fallback hits
            expected_recovered = 8 * (16000 + 2 * 250 + 250 + 250)
            expected_fallback = 8 * 2000
            self.assertGreaterEqual(expected_recovered, 100000)

            for launch in report["launch_results"]:
                self.assertTrue(launch["passed"], msg=json.dumps(launch, indent=2))
                self.assertTrue(launch["telemetry_ok"])

                h = launch["harness"]
                self.assertTrue(h["is_32bit"])
                self.assertEqual(h["threads"], 8)
                self.assertTrue(h["pre_detour_ok"])
                self.assertTrue(h["fail_closed_prefix_rejected"])
                self.assertTrue(h["all_hooks_installed"])
                self.assertTrue(h["all_threads_joined"])
                self.assertTrue(h["all_thread_exit_zero"])
                self.assertTrue(h["detours_intact_post_stress"])
                self.assertTrue(h["telemetry_written"])
                self.assertTrue(h["post_uninstall_restored"])
                self.assertTrue(h["all_passed"])

                self.assertEqual(h["observed_recovered_hits"], expected_recovered)
                self.assertEqual(h["observed_fallback_hits"], expected_fallback)
                self.assertEqual(h["observed_tls_calls"], h["expected_tls_calls"])
                self.assertEqual(h["observed_cpp_catches"], 2000)
                self.assertEqual(h["observed_raii_inner_dtors"], 2000)
                self.assertEqual(h["observed_raii_outer_dtors"], 4000)
                self.assertEqual(h["observed_seh_av_catches"], 2000)
                self.assertEqual(h["observed_seh_div0_catches"], 2000)
                self.assertEqual(h["observed_seh_finally_runs"], 4000)
                self.assertEqual(h["tls_mismatch_errors"], 0)
                self.assertEqual(h["value_mismatch_errors"], 0)
                self.assertEqual(h["eh_mismatch_errors"], 0)
                self.assertEqual(h["seh_mismatch_errors"], 0)

                tel = launch["telemetry"]
                self.assertEqual(tel["schema"], "win2win.hybrid-telemetry.v1")
                self.assertEqual(tel["hooks_registered"], 7)
                self.assertEqual(tel["hooks_active"], 7)
                self.assertEqual(tel["total_recovered_hits"], expected_recovered)
                self.assertEqual(tel["total_fallback_hits"], expected_fallback)
                self.assertEqual(len(tel["hooks"]), 7)
                self.assertEqual(sum(hook["hits"] for hook in tel["hooks"]), expected_recovered)


if __name__ == "__main__":
    unittest.main()
