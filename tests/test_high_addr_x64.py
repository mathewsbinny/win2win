"""CI-portable unit tests for >4 GB (MEM_TOP_DOWN) high-address x64 torture verifier."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_DIR = REPO_ROOT / "tools" / "source-reconstruction"
VERIFIER_SCRIPT = TOOL_DIR / "verify_high_addr_x64.py"

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import verify_high_addr_x64  # noqa: E402

EXPECTED_DEFAULT_PROFILES: tuple[str, ...] = (
    "havok_mopp_assembler",
    "frostbite_math_and_io",
    "frostbite_memory_and_streams",
    "thread_handle_table",
    "havok_core_classes",
    "frostbite_core_rtti",
    "frostbite_hot_path_callees",
    "frostbite_hot_path_callees_2",
    "engine_bulk_leaves_0",
    "engine_bulk_leaves_1",
    "engine_bulk_leaves_2",
    "engine_bulk_leaves_3",
    "engine_bulk_cfg_0",
    "engine_bulk_cfg_1",
    "engine_bulk_cfg_2",
    "engine_bulk_cfg_3",
    "engine_bulk_cfg_4",
    "engine_bulk_cfg_5",
    "engine_bulk_callgraph_0",
    "engine_bulk_callgraph_1",
    "engine_bulk_callgraph_2",
    "frostbite_top_blockers",
    "engine_ghidra_giant_0",
    "startup_slots_01405b6c",
    "startup_slots_01405b74",
    "startup_slots_01405b80",
    "startup_slots_01405b8c",
    "startup_slots_01405b9c",
    "startup_slots_01405bb4",
)


def _msvc_x64_available() -> bool:
    try:
        verify_high_addr_x64.detect_msvc_x64()
        return True
    except RuntimeError:
        return False


def _all_bfbc2_profiles_present() -> bool:
    return all(
        (TOOL_DIR / "profiles" / prof).is_dir() for prof in EXPECTED_DEFAULT_PROFILES
    )


class TestHighAddrX64(unittest.TestCase):
    def test_parse_profile_selection_variants(self) -> None:
        self.assertEqual(
            verify_high_addr_x64.parse_profile_selection(None),
            list(EXPECTED_DEFAULT_PROFILES),
        )
        self.assertEqual(
            verify_high_addr_x64.parse_profile_selection(
                ["havok_mopp_assembler,thread_handle_table"]
            ),
            ["havok_mopp_assembler", "thread_handle_table"],
        )
        self.assertEqual(
            verify_high_addr_x64.parse_profile_selection(
                ["frostbite_math_and_io", "havok_mopp_assembler", "frostbite_math_and_io"]
            ),
            ["frostbite_math_and_io", "havok_mopp_assembler"],
        )
        with self.assertRaises(ValueError):
            verify_high_addr_x64.parse_profile_selection(["nonexistent_profile"])

    @unittest.skipUnless(
        _msvc_x64_available(),
        "MSVC x64 cl.exe is required for native AMD64 MEM_TOP_DOWN test",
    )
    def test_synthetic_high_addr_x64_self_test_ci_portable(self) -> None:
        """Clean-room CI-portable >4 GB MEM_TOP_DOWN + 0xC0000005 truncation probe (no BFBC2 profiles)."""
        with tempfile.TemporaryDirectory(prefix="w2w_high_addr_syn_") as tmp:
            out_dir = Path(tmp) / "out"
            json_out = Path(tmp) / "synthetic-report.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--synthetic",
                    "--out",
                    str(out_dir),
                    "--json-out",
                    str(json_out),
                    "--self-test",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)
            self.assertTrue(json_out.is_file(), msg=f"Missing JSON report at {json_out}")

            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.high-addr-x64.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))
            self.assertEqual(report["machine"], "AMD64")
            self.assertTrue(report["pe"]["verified"])
            self.assertEqual(report["profiles"], [verify_high_addr_x64.SYNTHETIC_PROFILE_NAME])
            self.assertTrue(
                report["execution"]["profile_results"].get(verify_high_addr_x64.SYNTHETIC_PROFILE_NAME)
            )
            allocs = report["execution"]["allocations"]
            self.assertGreater(allocs["count"], 0)
            self.assertTrue(allocs["balanced"])
            self.assertTrue(allocs["all_above_4gb"])
            self.assertGreaterEqual(int(allocs["min_addr"], 16), 0x1_0000_0000)

            st = report["self_test"]
            self.assertTrue(st["requested"])
            self.assertTrue(st["passed"])
            self.assertTrue(st["details"]["caught_access_violation"])
            self.assertEqual(st["details"]["exception_code"].upper(), "0XC0000005")

    @unittest.skipUnless(
        _all_bfbc2_profiles_present(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_high_addr_x64_self_test_all_profiles(self) -> None:
        """Run full 29-profile --self-test proving >4 GB MEM_TOP_DOWN allocations, 0 truncations, and 0xC0000005 probe."""
        self.assertGreaterEqual(len(EXPECTED_DEFAULT_PROFILES), 25)
        with tempfile.TemporaryDirectory(prefix="w2w_high_addr_test_") as tmp:
            out_dir = Path(tmp) / "out"
            json_out = Path(tmp) / "high-addr-report.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--out",
                    str(out_dir),
                    "--json-out",
                    str(json_out),
                    "--self-test",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)
            self.assertTrue(json_out.is_file(), msg=f"Missing JSON report at {json_out}")
            self.assertTrue((out_dir / "high_addr_x64_torture.exe").is_file())

            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.high-addr-x64.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))
            self.assertEqual(report["machine"], "AMD64")
            self.assertEqual(report["pe"]["machine_raw"], 0x8664)
            self.assertEqual(report["pe"]["magic_raw"], 0x20B)
            self.assertTrue(report["pe"]["is_amd64"])
            self.assertTrue(report["pe"]["is_pe32_plus"])
            self.assertTrue(report["pe"]["verified"])

            flags = report["compiler"]["flags"]
            self.assertIn("/O2", flags)
            self.assertIn("/W4", flags)
            self.assertIn("/WX", flags)

            self.assertEqual(tuple(report["profiles"]), EXPECTED_DEFAULT_PROFILES)
            for prof in EXPECTED_DEFAULT_PROFILES:
                self.assertEqual(report["widening_reports"][prof]["status"], "passed")
                self.assertTrue(
                    report["execution"]["profile_results"].get(prof),
                    msg=f"Profile {prof} failed high-address execution",
                )

            allocs = report["execution"]["allocations"]
            self.assertGreater(allocs["count"], 0)
            self.assertEqual(allocs["count"], allocs["freed"])
            self.assertTrue(allocs["balanced"])
            self.assertTrue(allocs["all_above_4gb"])
            min_addr = int(allocs["min_addr"], 16)
            max_addr = int(allocs["max_addr"], 16)
            self.assertGreaterEqual(min_addr, 0x1_0000_0000)
            self.assertGreaterEqual(max_addr, min_addr)

            st = report["self_test"]
            self.assertTrue(st["requested"])
            self.assertTrue(st["passed"])
            details = st["details"]
            self.assertTrue(details["executed"])
            self.assertTrue(details["passed"])
            self.assertTrue(details["caught_access_violation"])
            self.assertEqual(details["exception_code"].upper(), "0XC0000005")
            orig_ptr = int(details["original_ptr"], 16)
            trunc_ptr = int(details["truncated_ptr"], 16)
            high_bits = int(details["high_bits_lost"], 16)
            self.assertGreaterEqual(orig_ptr, 0x1_0000_0000)
            self.assertLess(trunc_ptr, 0x1_0000_0000)
            self.assertEqual(trunc_ptr, orig_ptr & 0xFFFFFFFF)
            self.assertEqual(high_bits, orig_ptr >> 32)
            self.assertNotEqual(high_bits, 0)

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "havok_mopp_assembler").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_selective_profiles_subset(self) -> None:
        """Verify --profiles selects a subset and executes cleanly without --self-test."""
        with tempfile.TemporaryDirectory(prefix="w2w_high_addr_subset_") as tmp:
            json_out = Path(tmp) / "subset.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER_SCRIPT),
                    "--profiles",
                    "havok_mopp_assembler,thread_handle_table",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)
            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.high-addr-x64.v1")
            self.assertTrue(report["all_passed"])
            self.assertEqual(
                report["profiles"],
                ["havok_mopp_assembler", "thread_handle_table"],
            )
            self.assertFalse(report["self_test"]["requested"])
            self.assertTrue(report["execution"]["allocations"]["all_above_4gb"])
            self.assertGreaterEqual(
                int(report["execution"]["allocations"]["min_addr"], 16),
                0x1_0000_0000,
            )

    def test_unknown_profile_fails_closed(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VERIFIER_SCRIPT),
                "--profiles",
                "does_not_exist",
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
