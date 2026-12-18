"""End-to-end test for the autonomous Win32-to-x64 reconstruction pipeline."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import classify_widths  # noqa: E402
import run_autonomous_pipeline  # noqa: E402
import verify_native_x64_profile  # noqa: E402
import widen_x64  # noqa: E402


class TestAutonomousPipeline(unittest.TestCase):
    def test_cleanroom_synthetic_classify_widen_and_x64_compile(self) -> None:
        """Clean-room end-to-end check: classify, widen, MSVC x64 /W4 /WX compile, and PE32+ run."""
        synthetic_hpp = """#pragma once
#include <cstdint>

namespace win2win_cleanroom {

struct WirePacket32 {
    std::uint32_t magic;
    std::uint32_t object_handle;
    std::uint32_t payload_len;
    std::uint32_t checksum;
};
static_assert(sizeof(WirePacket32) == 16, "fixed wire packet");

struct HostState {
    void* context_ptr;
    std::uint32_t count;
};

std::uint32_t __cdecl mix_packet(const WirePacket32* pkt, HostState* state);

}  // namespace win2win_cleanroom
"""
        synthetic_cpp = """#include "synthetic_mod.hpp"

namespace win2win_cleanroom {

std::uint32_t __cdecl mix_packet(const WirePacket32* pkt, HostState* state) {
    if (!pkt || !state) {
        return 0u;
    }
    state->count += pkt->payload_len;
    std::uint32_t acc = pkt->magic ^ (pkt->object_handle * 2654435761u);
    acc ^= pkt->checksum + state->count;
    return acc;
}

}  // namespace win2win_cleanroom
"""
        driver_cpp = """#include <cstdint>
#include <cstdio>
#include "synthetic_mod.hpp"

int main() {
    win2win_cleanroom::WirePacket32 pkt{0x57325731u, 0x00001024u, 64u, 0x13579BDFu};
    int tag = 7;
    win2win_cleanroom::HostState state{&tag, 3u};
    const std::uint32_t out = win2win_cleanroom::mix_packet(&pkt, &state);
    const bool is_64 = (sizeof(void*) == 8);
    const bool ok = is_64 && (sizeof(pkt) == 16) && (state.count == 67u) && (out != 0u);
    std::printf("{\\"is_64bit\\":%s,\\"wire_size\\":%zu,\\"count\\":%u,\\"mix\\":%u,\\"all_passed\\":%s}\\n",
                is_64 ? "true" : "false",
                sizeof(pkt),
                state.count,
                out,
                ok ? "true" : "false");
    return ok ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory(prefix="win2win_cleanroom_pipe_") as tmp:
            tmp_dir = Path(tmp)
            hdr = tmp_dir / "synthetic_mod.hpp"
            cpp = tmp_dir / "synthetic_mod.cpp"
            drv = tmp_dir / "driver.cpp"
            hdr.write_text(synthetic_hpp, encoding="utf-8")
            cpp.write_text(synthetic_cpp, encoding="utf-8")
            drv.write_text(driver_cpp, encoding="utf-8")

            # Stage 1.5: Width classification & layout assert generation
            cls_report = classify_widths.classify_files([hdr], use_clang=False)
            self.assertEqual(cls_report["summary"]["field_counts"]["unknown"], 0)
            self.assertEqual(cls_report["summary"]["fixed_wire_struct_count"], 1)
            self.assertEqual(cls_report["summary"]["host_struct_count"], 1)
            asserts_text = classify_widths.render_layout_asserts_header(cls_report)
            self.assertIn("#if defined(_M_X64)", asserts_text)
            self.assertIn("sizeof(::win2win_cleanroom::WirePacket32) == 16", asserts_text)

            # Stage 2: Clang AST x64 widening (when Clang is available)
            compile_cpp = cpp
            inc_dir = tmp_dir
            if widen_x64.find_clang() is not None:
                manifest = tmp_dir / "manifest.json"
                manifest.write_text(
                    json.dumps(
                        {
                            "schema": widen_x64.MANIFEST_SCHEMA,
                            "module": "synthetic_mod",
                            "sources": [str(hdr), str(cpp)],
                            "fixed_wire_structs": ["WirePacket32"],
                            "rewrite_win32_apis": True,
                            "strip_x86_calling_conventions": True,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                widen_out = tmp_dir / "widened"
                w_report = widen_x64.run_widening(manifest, widen_out)
                self.assertEqual(w_report["status"], "passed", msg=json.dumps(w_report, indent=2))
                self.assertTrue(w_report["x64_syntax_check_passed"])
                emitted_hpp = Path(w_report["files"][0]["output"])
                emitted_cpp = Path(w_report["files"][1]["output"])
                self.assertNotIn("__cdecl", emitted_hpp.read_text(encoding="utf-8"))
                compile_cpp = emitted_cpp
                inc_dir = emitted_hpp.parent

            # Native x64 MSVC /W4 /WX compile + PE32+ verification + execution
            compiler_kind, compiler_path, build_env = verify_native_x64_profile.detect_x64_compiler("auto")
            exe_path = tmp_dir / "cleanroom_x64.exe"
            obj_dir = tmp_dir / "obj"
            obj_dir.mkdir(parents=True, exist_ok=True)
            if compiler_kind == "cl":
                cmd = [
                    str(compiler_path),
                    "/nologo",
                    "/std:c++17",
                    "/O2",
                    "/W4",
                    "/WX",
                    "/EHsc",
                    f"/I{inc_dir}",
                    f"/Fo{obj_dir}\\",
                    str(compile_cpp),
                    str(drv),
                    f"/Fe{exe_path}",
                ]
                c_proc = subprocess.run(
                    cmd, env=build_env, capture_output=True, text=True, check=False, timeout=120
                )
                self.assertEqual(
                    c_proc.returncode,
                    0,
                    msg=f"MSVC x64 /W4 /WX failed:\nSTDOUT:\n{c_proc.stdout}\nSTDERR:\n{c_proc.stderr}",
                )
            else:
                verify_native_x64_profile.compile_native_x64_exe(
                    compiler_kind=compiler_kind,
                    compiler_path=compiler_path,
                    build_env=build_env,
                    sources=[compile_cpp, drv],
                    include_dirs=[inc_dir],
                    out_exe=exe_path,
                    obj_dir=obj_dir,
                )

            pe_info = verify_native_x64_profile.inspect_pe_x64(exe_path)
            self.assertTrue(pe_info["verified"])
            self.assertEqual(pe_info["machine_raw"], 0x8664)
            self.assertEqual(pe_info["magic_raw"], 0x20B)

            run_proc = subprocess.run(
                [str(exe_path)], capture_output=True, text=True, check=False, timeout=30
            )
            self.assertEqual(run_proc.returncode, 0, msg=run_proc.stdout + run_proc.stderr)
            result = json.loads(run_proc.stdout.strip().splitlines()[-1])
            self.assertTrue(result["is_64bit"])
            self.assertTrue(result["all_passed"])
            self.assertEqual(result["wire_size"], 16)
            self.assertEqual(result["count"], 67)

    @unittest.skipUnless(
        (TOOLS_DIR / "profiles" / "frostbite_math_and_io").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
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
