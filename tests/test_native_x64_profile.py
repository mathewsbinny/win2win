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

EXPECTED_MODULES: tuple[str, ...] = (
    "thread_handle_table",
    "startup_slots_01405b6c",
    "startup_slot_01405b70",
    "startup_slots_01405b74",
    "startup_slots_01405b80",
    "startup_slots_01405b8c",
    "startup_slots_01405b9c",
    "startup_slots_01405bb4",
    "startup_bulk_auto",
    "startup_bulk_cs",
    "startup_bulk_typeinfo",
    "havok_mopp_assembler",
    "startup_bulk_typeinfo_4arg_0",
    "startup_bulk_typeinfo_4arg_1",
    "startup_bulk_typeinfo_4arg_2",
    "startup_bulk_typeinfo_4arg_3",
    "startup_bulk_ctors",
    "rtti_bulk_methods",
    "havok_core_classes",
    "engine_bulk_leaves_0",
    "frostbite_core_rtti",
    "engine_bulk_leaves_1",
    "engine_bulk_leaves_2",
    "frostbite_memory_and_streams",
    "engine_bulk_leaves_3",
    "engine_bulk_leaves_4",
    "frostbite_math_and_io",
    "engine_bulk_leaves_5",
    "engine_bulk_leaves_6",
)

EXPECTED_CHECKS: tuple[str, ...] = (
    "is_64bit",
    "thread_handle_table",
    "tls_and_atomic",
    "sincos_table",
    "vtable_reset",
    "single_mgr_01405b6c",
    "timer_calibration_01405b70",
    "atl_and_vec4_01405b74",
    "locks_and_hashtable_01405b8c",
    "type_reg_and_classinfo_01405b9c",
    "pod_copies_and_stream_01405bb4",
    "startup_bulk_auto",
    "startup_bulk_cs",
    "startup_bulk_typeinfo",
    "havok_mopp_assembler",
    "startup_bulk_typeinfo_4arg",
    "startup_bulk_ctors",
    "rtti_bulk_methods",
    "havok_core_classes",
    "engine_bulk_leaves_0",
    "frostbite_core_rtti",
    "engine_bulk_leaves_1_and_2",
    "frostbite_memory_and_streams",
    "engine_bulk_leaves_3_and_4",
    "frostbite_math_and_io",
    "engine_bulk_leaves_5_and_6",
    "all_passed",
)


class TestNativeX64Profile(unittest.TestCase):
    def test_end_to_end_native_x64_widening_build_and_parity(self) -> None:
        """Widen all 29 BFBC2 profiles, compile AMD64 PE32+, and verify 10 launches."""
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
                timeout=240,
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
            self.assertGreaterEqual(len(report["modules"]), 58)
            for mod in EXPECTED_MODULES:
                self.assertIn(mod, report["modules"])

            for mod_name in EXPECTED_MODULES:
                self.assertIn(mod_name, report["widening_reports"])
                self.assertEqual(
                    report["widening_reports"][mod_name]["status"],
                    "passed",
                    msg=f"Module {mod_name} failed widening",
                )

            for lr in report["launch_results"]:
                self.assertTrue(lr["passed"], msg=str(lr))
                self.assertEqual(lr["returncode"], 0)
                checks = lr["checks"]
                self.assertIsNotNone(checks)
                for key in EXPECTED_CHECKS:
                    self.assertTrue(checks.get(key), msg=f"Check '{key}' failed: {checks}")
                self.assertEqual(checks["win64_cs_init"], 1)
                self.assertEqual(checks["win64_cs_delete"], 1)
                self.assertEqual(checks["win64_tls_alloc"], 1)
                self.assertEqual(checks["win64_tls_free"], 1)


if __name__ == "__main__":
    unittest.main()
