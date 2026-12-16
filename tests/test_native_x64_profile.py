"""End-to-end native x64 compilation and behavioral parity tests (Stage S5)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
VERIFIER_SCRIPT = TOOL_DIR / "verify_native_x64_profile.py"


class TestNativeX64Profile(unittest.TestCase):
    def test_end_to_end_native_x64_widening_build_and_parity(self) -> None:
        """Widen Phase 1 BFBC2 sources, compile native AMD64 PE32+, and verify 10 launches."""
        with tempfile.TemporaryDirectory(prefix="w2w_native_x64_test_") as tmp:
            out_dir = Path(tmp) / "out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--out",
                    str(out_dir),
                    "--launches",
                    "10",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)

            report_path = out_dir / "native-x64-parity-report.json"
            self.assertTrue(report_path.is_file(), msg=f"Missing report at {report_path}")
            self.assertTrue((out_dir / "native_x64_parity.exe").is_file())
            self.assertTrue((out_dir / "widened").is_dir())

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.native-x64-parity.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))
            self.assertEqual(report["machine"], "AMD64")
            self.assertEqual(report["pe"]["machine_raw"], 0x8664)
            self.assertEqual(report["pe"]["magic_raw"], 0x20B)
            self.assertTrue(report["pe"]["is_amd64"])
            self.assertTrue(report["pe"]["is_pe32_plus"])
            self.assertEqual(report["launches"], 10)
            self.assertEqual(len(report["launch_results"]), 10)
            self.assertGreaterEqual(report["median_ms"], 0.0)

            for mod_name in ("thread_handle_table", "startup_slots_01405b80"):
                self.assertIn(mod_name, report["widening_reports"])
                self.assertEqual(report["widening_reports"][mod_name]["status"], "passed")

            for lr in report["launch_results"]:
                self.assertTrue(lr["passed"], msg=str(lr))
                self.assertEqual(lr["returncode"], 0)
                checks = lr["checks"]
                self.assertIsNotNone(checks)
                self.assertTrue(checks["is_64bit"])
                self.assertTrue(checks["thread_handle_table"])
                self.assertTrue(checks["tls_and_atomic"])
                self.assertTrue(checks["sincos_table"])
                self.assertTrue(checks["vtable_reset"])
                self.assertTrue(checks["all_passed"])
                self.assertEqual(checks["win64_cs_init"], 1)
                self.assertEqual(checks["win64_cs_delete"], 1)
                self.assertEqual(checks["win64_tls_alloc"], 1)
                self.assertEqual(checks["win64_tls_free"], 1)


if __name__ == "__main__":
    unittest.main()
