"""CI-portable unit tests for real MSVC .pdb debug symbols, VA source mapping,
and Win32 crash minidump resolution.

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
TOOL_SCRIPT = TOOL_DIR / "pdb_and_minidump.py"

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import pdb_and_minidump  # noqa: E402


class TestPdbAndMinidump(unittest.TestCase):
    def _create_synthetic_profile(self, root: Path) -> Path:
        prof_dir = root / "synth_math"
        prof_dir.mkdir(parents=True, exist_ok=True)
        (prof_dir / "synth_math.cpp").write_text(
            "#include <cstdint>\n"
            "\n"
            "// 0x00401000..0x00401030\n"
            "std::uint32_t __cdecl recovered_synth_add(std::uint32_t a, std::uint32_t b) {\n"
            "    return a + b;\n"
            "}\n"
            "\n"
            "// 0x00401040..0x00401080\n"
            "std::uint32_t __cdecl recovered_synth_mul(std::uint32_t a, std::uint32_t b) {\n"
            "    return a * b;\n"
            "}\n",
            encoding="utf-8",
        )
        (prof_dir / "profile.json").write_text(
            json.dumps(
                {
                    "schema": "win2win.source-reconstruction.v1",
                    "name": "synth_math_profile",
                    "build": {"sources": ["synth_math.cpp"]},
                    "regions": {
                        "synth_add": {"start": "0x00401000", "end": "0x00401030"},
                        "synth_mul": {"start": "0x00401040", "end": "0x00401080"},
                    },
                    "linked_checks": [
                        {"region": "synth_add", "symbol": "_recovered_synth_add"},
                        {"region": "synth_mul", "symbol": "recovered_synth_mul"},
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return prof_dir

    def test_synthetic_va_source_map_and_resolution(self) -> None:
        """Build win2win.va-source-map.v1 on a clean-room synthetic profile and resolve VAs/symbols."""
        with tempfile.TemporaryDirectory(prefix="w2w_pdb_synth_") as tmp:
            prof_dir = self._create_synthetic_profile(Path(tmp))
            va_map = pdb_and_minidump.build_va_source_map(prof_dir)
            self.assertEqual(va_map["schema"], "win2win.va-source-map.v1")
            self.assertEqual(va_map["profile_name"], "synth_math_profile")
            self.assertEqual(va_map["region_count"], 2)
            self.assertEqual(va_map["mapped_count"], 2)
            self.assertEqual(va_map["unmapped_regions"], [])

            hit_start = pdb_and_minidump.resolve_crash_to_source(va_map, "0x00401000")
            self.assertTrue(hit_start["matched"])
            self.assertEqual(hit_start["match_kind"], "va")
            self.assertEqual(hit_start["symbol"], "recovered_synth_add")
            self.assertEqual(hit_start["va_start"], "0x00401000")
            self.assertEqual(hit_start["va_end"], "0x00401030")
            self.assertTrue(hit_start["file"].endswith("synth_math.cpp"))

            hit_mid = pdb_and_minidump.resolve_crash_to_source(va_map, 0x00401050)
            self.assertTrue(hit_mid["matched"])
            self.assertEqual(hit_mid["symbol"], "recovered_synth_mul")

            for query in ("recovered_synth_add", "_recovered_synth_add", "synth_add"):
                hit = pdb_and_minidump.resolve_crash_to_source(va_map, query)
                self.assertTrue(hit["matched"], msg=f"Failed to resolve {query}")
                self.assertEqual(hit["va_start"], "0x00401000")

            miss = pdb_and_minidump.resolve_crash_to_source(va_map, "0x00dead00")
            self.assertFalse(miss["matched"])

    def test_synthetic_cli_profile_and_resolve(self) -> None:
        """Verify CLI --profile and --va-map --resolve on a clean-room synthetic profile."""
        with tempfile.TemporaryDirectory(prefix="w2w_pdb_synth_cli_") as tmp:
            root = Path(tmp)
            prof_dir = self._create_synthetic_profile(root)
            va_map_path = root / "synth_map.json"
            p1 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--profile",
                    str(prof_dir),
                    "--json-out",
                    str(va_map_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            self.assertTrue(va_map_path.is_file())

            p2 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--va-map",
                    str(va_map_path),
                    "--resolve",
                    "0x00401010",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            resolved = json.loads(p2.stdout)
            self.assertTrue(resolved["matched"])
            self.assertEqual(resolved["symbol"], "recovered_synth_add")
            self.assertEqual(resolved["va_start"], "0x00401000")

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "havok_mopp_assembler").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_va_source_map_havok_mopp_assembler(self) -> None:
        """Build win2win.va-source-map.v1 for havok_mopp_assembler and verify VA/symbol resolution."""
        va_map = pdb_and_minidump.build_va_source_map("havok_mopp_assembler")
        self.assertEqual(va_map["schema"], "win2win.va-source-map.v1")
        self.assertEqual(va_map["profile_name"], "bfbc2_havok_mopp_default_assembler")
        self.assertEqual(va_map["region_count"], 5)
        self.assertEqual(va_map["mapped_count"], 5)
        self.assertEqual(va_map["unmapped_regions"], [])

        for entry in va_map["entries"]:
            self.assertLess(entry["va_start_int"], entry["va_end_int"])
            self.assertLessEqual(entry["start_line"], entry["end_line"])
            self.assertTrue(Path(entry["file_abs"]).is_file(), msg=str(entry))

        # Resolve by original x86 VA (start and interior address)
        hit_start = pdb_and_minidump.resolve_crash_to_source(va_map, "0x00d35d80")
        self.assertTrue(hit_start["matched"])
        self.assertEqual(hit_start["match_kind"], "va")
        self.assertEqual(hit_start["symbol"], "recovered_mopp_default_assembler_calc_code_info")
        self.assertEqual(hit_start["va_start"], "0x00d35d80")
        self.assertEqual(hit_start["va_end"], "0x00d35e4a")
        self.assertTrue(hit_start["file"].endswith("havok_mopp_assembler.cpp"))

        hit_mid = pdb_and_minidump.resolve_crash_to_source(va_map, 0x00D35DA0)
        self.assertTrue(hit_mid["matched"])
        self.assertEqual(hit_mid["symbol"], "recovered_mopp_default_assembler_calc_code_info")

        # Resolve by symbol (with and without leading cdecl underscore) and by region name
        for query in (
            "recovered_mopp_default_assembler_calc_code_info",
            "_recovered_mopp_default_assembler_calc_code_info",
            "mopp_default_assembler_calc_code_info",
        ):
            hit = pdb_and_minidump.resolve_crash_to_source(va_map, query)
            self.assertTrue(hit["matched"], msg=f"Failed to resolve {query}")
            self.assertEqual(hit["va_start"], "0x00d35d80")

        # Unmapped query fails cleanly
        miss = pdb_and_minidump.resolve_crash_to_source(va_map, "0x00dead00")
        self.assertFalse(miss["matched"])

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "frostbite_math_and_io").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_va_source_map_frostbite_math_and_io(self) -> None:
        """Build win2win.va-source-map.v1 for frostbite_math_and_io (all 38 regions)."""
        va_map = pdb_and_minidump.build_va_source_map("frostbite_math_and_io")
        self.assertEqual(va_map["schema"], "win2win.va-source-map.v1")
        self.assertEqual(va_map["profile_name"], "bfbc2_frostbite_math_and_io")
        self.assertEqual(va_map["region_count"], 38)
        self.assertEqual(va_map["mapped_count"], 38)
        self.assertEqual(va_map["unmapped_regions"], [])

        sample_checks = [
            ("0x00402220", "recovered_fb_math_select_f32", "fb_math_select_f32"),
            ("0x004bed00", "recovered_fb_crc32_init_table", "fb_crc32_init_table"),
            ("0x00506660", "recovered_fb_bitstream_read_bits", "fb_bitstream_read_bits"),
        ]
        for va_hex, expected_sym, expected_region in sample_checks:
            hit = pdb_and_minidump.resolve_crash_to_source(va_map, va_hex)
            self.assertTrue(hit["matched"], msg=f"Missing VA {va_hex}")
            self.assertEqual(hit["symbol"], expected_sym)
            self.assertEqual(hit["region"], expected_region)
            self.assertTrue(hit["file"].endswith("frostbite_math_and_io.cpp"))
            self.assertGreater(hit["start_line"], 0)
            self.assertGreaterEqual(hit["end_line"], hit["start_line"])

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "havok_mopp_assembler").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_real_pdb_kernel32_only_and_live_crash_minidump_resolution(self) -> None:
        """Compile with /Zi /DEBUG:FULL /MT, verify MSF 7.00 .pdb + kernel32.dll-only imports,
        trigger live child crash -> MDMP minidump + JSON receipt -> exact file:line & VA resolution.
        """
        with tempfile.TemporaryDirectory(prefix="w2w_pdb_minidump_test_") as tmp:
            out_dir = Path(tmp) / "artifacts"
            report_path = Path(tmp) / "selftest_report.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--self-test",
                    "--out",
                    str(out_dir),
                    "--json-out",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            diag = f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            self.assertEqual(proc.returncode, 0, msg=diag)
            self.assertTrue(report_path.is_file(), msg=f"Missing report: {report_path}")

            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "win2win.pdb-minidump-selftest.v1")
            self.assertTrue(report["all_passed"], msg=json.dumps(report, indent=2))

            # 1. Verify real MSVC .pdb on disk has MSF 7.00 magic header
            pdb_path = Path(report["build"]["pdb_path"])
            self.assertTrue(pdb_path.is_file())
            pdb_header = pdb_path.read_bytes()[:32]
            self.assertTrue(
                pdb_header.startswith(b"Microsoft C/C++ MSF 7.00"),
                msg=f"Unexpected PDB header: {pdb_header!r}",
            )

            # 2. Verify strict PE32/i386 + kernel32.dll-only static imports
            pe = report["build"]["pe"]
            self.assertTrue(pe["is_i386"])
            self.assertTrue(pe["is_pe32"])
            self.assertEqual(pe["imports"], ["kernel32.dll"])
            self.assertTrue(pe["kernel32_only"])
            self.assertIsNotNone(pe["rsds_pdb"])

            # 3. Verify controlled crash produced valid MDMP minidump (>1 KB)
            self.assertTrue(report["crashed_with_av"])
            self.assertEqual(report["child_exit_code"], "0xc0000005")

            dump_path = Path(report["minidump"]["path"])
            self.assertTrue(dump_path.is_file())
            dump_bytes = dump_path.read_bytes()
            self.assertEqual(dump_bytes[:4], b"MDMP")
            self.assertGreater(len(dump_bytes), 1024)

            # 4. Verify companion crash receipt JSON on disk
            receipt_path = pdb_and_minidump.crash_receipt_path_for(dump_path)
            self.assertTrue(receipt_path.is_file())
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["schema"], "win2win.crash-receipt.v1")
            self.assertEqual(receipt["exception_code"], "0xc0000005")
            self.assertTrue(receipt["minidump_written"])
            self.assertGreater(int(receipt["fault_ip"], 16), 0)
            self.assertGreater(int(receipt["module_base"], 16), 0)
            self.assertGreater(int(receipt["rva"], 16), 0)
            self.assertEqual(
                int(receipt["fault_ip"], 16) - int(receipt["module_base"], 16),
                int(receipt["rva"], 16),
            )

            # 5. Verify exact recovered C++ file:line & original x86 VA resolution via real .pdb
            res = report["resolution"]
            self.assertTrue(res["matched"])
            self.assertTrue(res["pdb_resolved"])
            self.assertEqual(res["match_kind"], "pdb_rva")
            self.assertEqual(res["symbol"], "recovered_mopp_default_assembler_calc_code_info")
            self.assertEqual(res["region"], "mopp_default_assembler_calc_code_info")
            self.assertTrue(res["file"].endswith("havok_mopp_assembler.cpp"))
            self.assertEqual(res["va_start"], "0x00d35d80")
            self.assertEqual(res["va_end"], "0x00d35e4a")
            self.assertGreaterEqual(res["line"], res["start_line"])
            self.assertLessEqual(res["line"], res["end_line"])

            # 6. Also verify linker-map RVA fallback resolution without binary_path
            va_map = json.loads((out_dir / "va_source_map.json").read_text(encoding="utf-8"))
            map_res = pdb_and_minidump.resolve_crash_to_source(va_map, receipt["rva"])
            self.assertTrue(map_res["matched"])
            self.assertEqual(map_res["match_kind"], "map_rva")
            self.assertEqual(map_res["symbol"], "recovered_mopp_default_assembler_calc_code_info")
            self.assertEqual(map_res["va_start"], "0x00d35d80")

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "havok_mopp_assembler").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_cli_profile_and_resolve(self) -> None:
        """Verify CLI --profile and --va-map --resolve subcommands."""
        with tempfile.TemporaryDirectory(prefix="w2w_pdb_cli_") as tmp:
            va_map_path = Path(tmp) / "havok_map.json"
            p1 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--profile",
                    "havok_mopp_assembler",
                    "--json-out",
                    str(va_map_path),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            self.assertTrue(va_map_path.is_file())

            p2 = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(TOOL_SCRIPT),
                    "--va-map",
                    str(va_map_path),
                    "--resolve",
                    "0x00d35d80",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            resolved = json.loads(p2.stdout)
            self.assertTrue(resolved["matched"])
            self.assertEqual(resolved["symbol"], "recovered_mopp_default_assembler_calc_code_info")
            self.assertEqual(resolved["va_start"], "0x00d35d80")


if __name__ == "__main__":
    unittest.main()
