"""CI-portable unit tests for the Win2Win ASan / UBSan / TSan sanitizer lane.

Does NOT require BFBC2Game.exe or any proprietary game binaries.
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
VERIFIER_SCRIPT = TOOL_DIR / "verify_sanitizer_lane.py"

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import verify_sanitizer_lane  # noqa: E402


class TestSanitizerLane(unittest.TestCase):
    def test_toolchain_discovery_and_tsan_host_handling(self) -> None:
        """Verify sanitizer toolchain auto-discovery and TSan unsupported_on_host reporting."""
        toolchains = verify_sanitizer_lane.discover_sanitizer_toolchains()
        self.assertIsInstance(toolchains, dict)

        active = [
            lane for lane in toolchains.values() if lane.get("status") == "available"
        ]
        self.assertGreaterEqual(
            len(active),
            1,
            msg=f"Expected at least one available sanitizer toolchain: {toolchains}",
        )

        if sys.platform == "win32":
            self.assertIn("clang_tsan", toolchains)
            tsan = toolchains["clang_tsan"]
            self.assertEqual(tsan["status"], "unsupported_on_host")
            self.assertIn("-fsanitize=thread", tsan.get("cli_recipe", ""))

        for lane in active:
            if lane["compiler_kind"] == "msvc":
                dll_dir = lane.get("runtime_dll_dir")
                self.assertIsNotNone(dll_dir)
                self.assertTrue(
                    Path(dll_dir).is_dir(),
                    msg=f"MSVC ASan runtime DLL dir missing: {dll_dir}",
                )

    def test_self_test_negative_probes_catch_real_bugs(self) -> None:
        """Run --self-test proving ASan catches heap-buffer-overflow and UBSan catches UB."""
        with tempfile.TemporaryDirectory(prefix="w2w_san_selftest_") as tmp:
            json_path = Path(tmp) / "selftest-report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--self-test-only",
                    "--json-out",
                    str(json_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)
            self.assertTrue(json_path.is_file(), msg=f"Missing JSON report at {json_path}")

            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.sanitizer-lane.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))
            self.assertTrue(report["self_test"]["enabled"])
            self.assertTrue(report["self_test"]["all_passed"])

            probes = report["self_test"]["probes"]
            self.assertGreaterEqual(len(probes), 1)

            asan_probes = [p for p in probes if p["probe"] == "asan"]
            self.assertGreaterEqual(
                len(asan_probes),
                1,
                msg="Expected at least one ASan negative probe to execute",
            )
            for p in asan_probes:
                self.assertTrue(p["compiled"], msg=str(p))
                self.assertTrue(p["bug_detected"], msg=str(p))
                self.assertTrue(p["passed"], msg=str(p))
                self.assertNotEqual(p["exit_code"], 0, msg=str(p))
                joined = "\n".join(p.get("matched_diagnostics", []))
                self.assertTrue(
                    ("AddressSanitizer" in joined) or ("heap-buffer-overflow" in joined),
                    msg=f"Expected ASan heap-buffer-overflow diagnostic, got: {p}",
                )

            # When Clang UBSan is available on this host, verify UBSan caught signed overflow.
            ubsan_available = any(
                t.get("status") == "available" and "ubsan" in t.get("sanitizers", [])
                for t in report["toolchains"].values()
            )
            if ubsan_available:
                ubsan_probes = [p for p in probes if p["probe"] == "ubsan"]
                self.assertGreaterEqual(len(ubsan_probes), 1)
                for p in ubsan_probes:
                    self.assertTrue(p["compiled"], msg=str(p))
                    self.assertTrue(p["bug_detected"], msg=str(p))
                    self.assertTrue(p["passed"], msg=str(p))
                    self.assertNotEqual(p["exit_code"], 0, msg=str(p))
                    joined = "\n".join(p.get("matched_diagnostics", []))
                    self.assertIn("runtime error:", joined, msg=str(p))

    @unittest.skipUnless(
        all(
            (TOOL_DIR / "profiles" / name).is_dir()
            for name in (
                "havok_mopp_assembler",
                "frostbite_math_and_io",
                "frostbite_memory_and_streams",
            )
        ),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_reconstructed_profiles_zero_sanitizer_findings(self) -> None:
        """Compile and run reconstructed Win2Win profiles under all active sanitizer lanes."""
        target_profiles = [
            "havok_mopp_assembler",
            "frostbite_math_and_io",
            "frostbite_memory_and_streams",
        ]
        with tempfile.TemporaryDirectory(prefix="w2w_san_profiles_") as tmp:
            json_path = Path(tmp) / "profiles-report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--profiles",
                    *target_profiles,
                    "--json-out",
                    str(json_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)
            self.assertTrue(json_path.is_file(), msg=f"Missing JSON report at {json_path}")

            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.sanitizer-lane.v1")
            self.assertEqual(report["profiles"], target_profiles)
            self.assertGreaterEqual(report["active_lane_count"], 1)
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))

            executed_lanes = [
                lr
                for lr in report["lanes"]
                if lr.get("status") in ("passed", "failed", "compile_failed")
            ]
            self.assertEqual(len(executed_lanes), report["active_lane_count"])

            for lr in executed_lanes:
                self.assertEqual(lr["status"], "passed", msg=str(lr))
                self.assertTrue(lr["passed"], msg=str(lr))
                self.assertEqual(lr["exit_code"], 0, msg=str(lr))
                self.assertEqual(lr["sanitizer_findings_count"], 0, msg=str(lr))
                self.assertEqual(lr["sanitizer_findings"], [], msg=str(lr))
                checks = lr["checks"]
                self.assertIsNotNone(checks, msg=str(lr))
                self.assertTrue(checks.get("all_passed"), msg=str(lr))
                for prof in target_profiles:
                    self.assertTrue(
                        checks.get("profiles", {}).get(prof),
                        msg=f"Profile '{prof}' failed in lane {lr['lane_id']}: {checks}",
                    )

            if sys.platform == "win32":
                tsan_entries = [
                    lr for lr in report["lanes"] if lr["lane_id"] == "clang_tsan"
                ]
                self.assertEqual(len(tsan_entries), 1)
                self.assertEqual(tsan_entries[0]["status"], "unsupported_on_host")
                self.assertIn("-fsanitize=thread", tsan_entries[0].get("cli_recipe", ""))

    def test_unknown_profile_rejected(self) -> None:
        """Verify unknown profile names exit non-zero with a clear error."""
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VERIFIER_SCRIPT),
                "--profiles",
                "nonexistent_profile_xyz",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Unknown profile", proc.stderr)


if __name__ == "__main__":
    unittest.main()
