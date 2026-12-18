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

if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import verify_native_x64_profile as verifier  # noqa: E402
import widen_x64  # noqa: E402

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
    def test_cleanroom_synthetic_x64_widening_compile_and_pe32_plus_parity(self) -> None:
        """Widen a synthetic Win32 module, compile AMD64 PE32+ with /W4 /WX, and verify native x64 parity."""
        synth_hpp = """#pragma once
#include <cstdint>

namespace win2win_synth {

struct FixedWireRecord32 {
    std::uint32_t handle_id;
    std::uint32_t flags;
    std::uint64_t timestamp;
};
static_assert(sizeof(FixedWireRecord32) == 16, "fixed wire record");

struct RuntimeCallbacks {
    void(__stdcall* on_init)(void* ctx);
    void(__stdcall* on_done)(void* ctx);
};

std::uint64_t __stdcall process_record(
    const FixedWireRecord32* rec,
    const RuntimeCallbacks* cb,
    void* ctx);

}  // namespace win2win_synth
"""
        synth_cpp = """#include "synth_profile.hpp"

namespace win2win_synth {

std::uint64_t __stdcall process_record(
    const FixedWireRecord32* rec,
    const RuntimeCallbacks* cb,
    void* ctx) {
    if (!rec) {
        return 0ull;
    }
    if (cb && cb->on_init) {
        cb->on_init(ctx);
    }
    std::uint64_t acc = rec->timestamp ^ (static_cast<std::uint64_t>(rec->handle_id) << 32);
    acc ^= static_cast<std::uint64_t>(rec->flags) * 0x9E3779B97F4A7C15ull;
    if (cb && cb->on_done) {
        cb->on_done(ctx);
    }
    return acc;
}

}  // namespace win2win_synth
"""
        driver_cpp = """#include <cstdint>
#include <cstdio>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "synth_profile.hpp"

namespace {
struct CallbackCounters {
    int inits;
    int dones;
};

void on_init_cb(void* ctx) {
    static_cast<CallbackCounters*>(ctx)->inits += 1;
}

void on_done_cb(void* ctx) {
    static_cast<CallbackCounters*>(ctx)->dones += 1;
}
}  // namespace

int main() {
    CRITICAL_SECTION cs{};
    ::InitializeCriticalSection(&cs);
    ::EnterCriticalSection(&cs);
    ::LeaveCriticalSection(&cs);
    ::DeleteCriticalSection(&cs);

    DWORD tls_idx = ::TlsAlloc();
    const bool tls_ok = (tls_idx != TLS_OUT_OF_INDEXES);
    if (tls_ok) {
        ::TlsFree(tls_idx);
    }

    win2win_synth::FixedWireRecord32 rec{0x12345678u, 0x0000000Fu, 0x0102030405060708ull};
    win2win_synth::RuntimeCallbacks cb{&on_init_cb, &on_done_cb};
    CallbackCounters counters{0, 0};
    const std::uint64_t digest = win2win_synth::process_record(&rec, &cb, &counters);

    const bool is_64 = (sizeof(void*) == 8);
    const bool ok = is_64 && tls_ok && (sizeof(rec) == 16) &&
                    (counters.inits == 1) && (counters.dones == 1) && (digest != 0ull);
    std::printf(
        "{\\"is_64bit\\":%s,\\"tls_ok\\":%s,\\"inits\\":%d,\\"dones\\":%d,"
        "\\"digest\\":\\"%016llx\\",\\"all_passed\\":%s}\\n",
        is_64 ? "true" : "false",
        tls_ok ? "true" : "false",
        counters.inits,
        counters.dones,
        static_cast<unsigned long long>(digest),
        ok ? "true" : "false");
    return ok ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory(prefix="w2w_cleanroom_x64_") as tmp:
            tmp_dir = Path(tmp)
            hdr = tmp_dir / "synth_profile.hpp"
            cpp = tmp_dir / "synth_profile.cpp"
            drv = tmp_dir / "driver.cpp"
            hdr.write_text(synth_hpp, encoding="utf-8")
            cpp.write_text(synth_cpp, encoding="utf-8")
            drv.write_text(driver_cpp, encoding="utf-8")

            compile_cpp = cpp
            inc_dir = tmp_dir
            if widen_x64.find_clang() is not None:
                manifest = tmp_dir / "synth_profile.manifest.json"
                manifest.write_text(
                    json.dumps(
                        {
                            "schema": widen_x64.MANIFEST_SCHEMA,
                            "module": "synth_profile",
                            "sources": [str(hdr), str(cpp)],
                            "fixed_wire_structs": ["FixedWireRecord32"],
                            "rewrite_win32_apis": True,
                            "strip_x86_calling_conventions": True,
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                w_report = widen_x64.run_widening(manifest, tmp_dir / "widened")
                self.assertEqual(w_report["status"], "passed", msg=json.dumps(w_report, indent=2))
                self.assertTrue(w_report["x64_syntax_check_passed"])
                emitted_hpp = Path(w_report["files"][0]["output"])
                emitted_cpp = Path(w_report["files"][1]["output"])
                self.assertNotIn("__stdcall", emitted_hpp.read_text(encoding="utf-8"))
                self.assertNotIn("__stdcall", emitted_cpp.read_text(encoding="utf-8"))
                compile_cpp = emitted_cpp
                inc_dir = emitted_hpp.parent

            compiler_kind, compiler_path, build_env = verifier.detect_x64_compiler("auto")
            exe_path = tmp_dir / "synth_x64_parity.exe"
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
                    "kernel32.lib",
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
                verifier.compile_native_x64_exe(
                    compiler_kind=compiler_kind,
                    compiler_path=compiler_path,
                    build_env=build_env,
                    sources=[compile_cpp, drv],
                    include_dirs=[inc_dir],
                    out_exe=exe_path,
                    obj_dir=obj_dir,
                )

            pe_info = verifier.inspect_pe_x64(exe_path)
            self.assertEqual(pe_info["machine"], "AMD64")
            self.assertEqual(pe_info["machine_raw"], 0x8664)
            self.assertEqual(pe_info["magic_raw"], 0x20B)
            self.assertTrue(pe_info["is_amd64"])
            self.assertTrue(pe_info["is_pe32_plus"])
            self.assertTrue(pe_info["verified"])

            for _ in range(3):
                run_proc = subprocess.run(
                    [str(exe_path)], capture_output=True, text=True, check=False, timeout=30
                )
                self.assertEqual(run_proc.returncode, 0, msg=run_proc.stdout + run_proc.stderr)
                checks = json.loads(run_proc.stdout.strip().splitlines()[-1])
                self.assertTrue(checks["is_64bit"])
                self.assertTrue(checks["tls_ok"])
                self.assertEqual(checks["inits"], 1)
                self.assertEqual(checks["dones"], 1)
                self.assertTrue(checks["all_passed"])

    @unittest.skipUnless(
        (TOOL_DIR / "profiles" / "thread_handle_table").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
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
                timeout=900,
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
            self.assertGreaterEqual(len(report["modules"]), 100)
            self.assertGreaterEqual(report["total_widened_functions"], 30000)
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
