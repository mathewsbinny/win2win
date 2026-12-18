"""End-to-end test for the autonomous Win32-to-x64 reconstruction pipeline."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import run_autonomous_pipeline  # noqa: E402


class TestAutonomousPipeline(unittest.TestCase):
    def test_end_to_end_pipeline_and_perf_benchmark(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_test_auto_") as tmp:
            out_dir = Path(tmp)
            report = run_autonomous_pipeline.run_pipeline(
                profiles_dir=TOOLS_DIR / "profiles",
                out_dir=out_dir,
                parity_runs=5,
                bench_iterations=5000,
                bench_trials=3,
            )

            self.assertEqual(report["schema"], run_autonomous_pipeline.REPORT_SCHEMA)
            self.assertEqual(report["status"], "passed")
            self.assertGreaterEqual(report["profiles_discovered"], 29)

            s1 = report["stage1_win32_build"]
            self.assertEqual(s1["status"], "passed")
            self.assertGreaterEqual(s1["module_count"], 29)
            self.assertGreater(s1["library_size_bytes"], 0)

            s1_5 = report["stage1_5_width_classification_gate"]
            self.assertEqual(s1_5["status"], "passed")
            self.assertGreaterEqual(s1_5["files_classified"], 29)
            self.assertGreaterEqual(s1_5["struct_count"], 84)
            self.assertEqual(s1_5["unknown_fields"], 0)
            self.assertEqual(s1_5["field_categories"]["unknown"], 0)
            self.assertEqual(s1_5["msvc_x86_compile_check"], "passed")
            self.assertEqual(s1_5["msvc_x64_compile_check"], "passed")
            asserts_hdr = Path(s1_5["layout_asserts_header"])
            self.assertTrue(asserts_hdr.is_file())
            self.assertIn("#if defined(_M_X64)", asserts_hdr.read_text(encoding="utf-8"))

            s2 = report["stage2_native_x64_parity"]
            self.assertEqual(s2["status"], "passed")
            self.assertGreaterEqual(s2["modules_verified"], 58)
            self.assertIn("startup_bulk_auto", s2["modules"])
            self.assertIn("startup_bulk_cs", s2["modules"])
            self.assertIn("startup_bulk_typeinfo", s2["modules"])
            self.assertIn("havok_mopp_assembler", s2["modules"])
            self.assertIn("startup_bulk_typeinfo_4arg_0", s2["modules"])
            self.assertIn("startup_bulk_typeinfo_4arg_1", s2["modules"])
            self.assertIn("startup_bulk_typeinfo_4arg_2", s2["modules"])
            self.assertIn("startup_bulk_typeinfo_4arg_3", s2["modules"])
            self.assertIn("startup_bulk_ctors", s2["modules"])
            self.assertIn("rtti_bulk_methods", s2["modules"])
            self.assertIn("havok_core_classes", s2["modules"])
            self.assertIn("engine_bulk_leaves_0", s2["modules"])
            self.assertIn("frostbite_core_rtti", s2["modules"])
            self.assertIn("engine_bulk_leaves_1", s2["modules"])
            self.assertIn("engine_bulk_leaves_2", s2["modules"])
            self.assertIn("frostbite_memory_and_streams", s2["modules"])
            self.assertIn("engine_bulk_leaves_3", s2["modules"])
            self.assertIn("engine_bulk_leaves_4", s2["modules"])
            self.assertIn("frostbite_math_and_io", s2["modules"])
            self.assertIn("engine_bulk_leaves_5", s2["modules"])
            self.assertIn("engine_bulk_leaves_6", s2["modules"])
            self.assertEqual(s2["launches"], 5)
            self.assertEqual(s2["pe_machine"].lower(), "0x8664")
            self.assertEqual(s2["pe_magic"].lower(), "0x20b")

            s3 = report["stage3_x86_vs_x64_benchmark"]
            self.assertEqual(s3["status"], "passed")
            self.assertIn("frostbite_math_and_io", s3["bench_modules"])
            self.assertTrue(s3["checksum_match"])
            self.assertEqual(s3["x86_pe"]["machine"], "0x014c")
            self.assertEqual(s3["x64_pe"]["machine"], "0x8664")
            self.assertGreater(s3["x64_speedup_vs_x86"], 0.5)
            fb_math = s3["frostbite_math_benchmark"]
            self.assertTrue(fb_math["checksum_match"])
            self.assertIn("fb_mat4_transpose_sse", fb_math["functions"])
            self.assertIn("fb_linear_transform_point", fb_math["functions"])
            self.assertIn("fb_vec4_lerp", fb_math["functions"])
            self.assertIn("fb_aabb_add_point_sse", fb_math["functions"])
            self.assertIn("fb_hash_fnv1a_cstr", fb_math["functions"])
            self.assertIn("fb_crc32_init_table", fb_math["functions"])
            self.assertGreater(fb_math["x64_speedup_vs_x86"], 0.5)

            report_file = out_dir / "autonomous-pipeline-report.json"
            self.assertTrue(report_file.is_file())
            parsed = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["status"], "passed")


if __name__ == "__main__":
    unittest.main()
