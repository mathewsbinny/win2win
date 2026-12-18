"""CI-portable unit and live-benchmark tests for perf_regression_gate.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
GATE_SCRIPT = TOOLS_DIR / "perf_regression_gate.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import perf_regression_gate  # noqa: E402


class TestPerfRegressionGateDeterministic(unittest.TestCase):
    """Deterministic gate evaluation tests (no BFBC2Game.exe or compiler required)."""

    def _run_cli(
        self,
        measurements: dict | list,
        extra_args: list[str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict, str]:
        with tempfile.TemporaryDirectory(prefix="win2win_perf_gate_test_") as tmp:
            tmp_dir = Path(tmp)
            meas_path = tmp_dir / "measurements.json"
            json_out = tmp_dir / "report.json"
            md_out = tmp_dir / "report.md"
            meas_path.write_text(json.dumps(measurements, indent=2), encoding="utf-8")

            cmd = [
                sys.executable,
                "-B",
                str(GATE_SCRIPT),
                "--evaluate-json",
                str(meas_path),
                "--json-out",
                str(json_out),
                "--md-out",
                str(md_out),
                "--quiet",
                *(extra_args or []),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            report = json.loads(json_out.read_text(encoding="utf-8"))
            md_text = md_out.read_text(encoding="utf-8")
            return proc, report, md_text

    def test_all_subsystems_pass_with_matching_checksums(self) -> None:
        measurements = {
            "subsystems": [
                {
                    "name": "frostbite_math_and_io",
                    "iterations": 10000,
                    "x86_ns_per_op": 64.0,
                    "x64_ns_per_op": 40.0,
                    "x86_checksum": "a1b2c3d4e5f60708",
                    "x64_checksum": "a1b2c3d4e5f60708",
                },
                {
                    "name": "havok_mopp_assembler",
                    "iterations": 10000,
                    "x86_ns_per_op": 22.0,
                    "x64_ns_per_op": 17.6,
                    "x86_checksum": "1122334455667788",
                    "x64_checksum": "1122334455667788",
                },
                {
                    "name": "startup_slots_01405b80",
                    "iterations": 10000,
                    "x86_ns_per_op": 520.0,
                    "x64_ns_per_op": 400.0,
                    "x86_checksum": "deadbeefcafebabe",
                    "x64_checksum": "deadbeefcafebabe",
                },
            ]
        }

        proc, report, md_text = self._run_cli(measurements)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        self.assertEqual(report["schema"], perf_regression_gate.REPORT_SCHEMA)
        self.assertEqual(report["mode"], "evaluate-json")
        self.assertTrue(report["passed"])
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["summary"]["subsystem_count"], 3)
        self.assertEqual(report["summary"]["passed_count"], 3)
        self.assertEqual(report["summary"]["failed_count"], 0)
        self.assertEqual(report["summary"]["regressed_subsystems"], [])
        self.assertEqual(report["summary"]["checksum_mismatches"], [])
        self.assertGreater(report["summary"]["overall_geomean_speedup"], 1.3)

        by_name = {s["name"]: s for s in report["subsystems"]}
        self.assertAlmostEqual(by_name["frostbite_math_and_io"]["speedup"], 1.6, places=4)
        self.assertAlmostEqual(by_name["havok_mopp_assembler"]["speedup"], 1.25, places=4)
        self.assertAlmostEqual(by_name["startup_slots_01405b80"]["speedup"], 1.3, places=4)
        self.assertTrue(all(s["checksum_match"] and s["passed"] for s in report["subsystems"]))

        self.assertIn("| `frostbite_math_and_io` |", md_text)
        self.assertIn("**PASS**", md_text)
        self.assertNotIn("## Regressions & Failures", md_text)

    def test_single_subsystem_regression_072x_fails_and_flags_exact_subsystem(self) -> None:
        # Simulate an accidental memory barrier in the Havok physics loop:
        # x86 = 18.0 ns/op, x64 = 25.0 ns/op -> speedup = 0.72x (< 1.0x)
        measurements = {
            "subsystems": [
                {
                    "name": "frostbite_math_and_io",
                    "iterations": 10000,
                    "x86_ns_per_op": 60.0,
                    "x64_ns_per_op": 40.0,
                    "x86_checksum": "aaaaaaaaaaaaaaaa",
                    "x64_checksum": "aaaaaaaaaaaaaaaa",
                },
                {
                    "name": "havok_mopp_assembler",
                    "iterations": 10000,
                    "x86_ns_per_op": 18.0,
                    "x64_ns_per_op": 25.0,
                    "x86_checksum": "bbbbbbbbbbbbbbbb",
                    "x64_checksum": "bbbbbbbbbbbbbbbb",
                },
                {
                    "name": "thread_handle_table",
                    "iterations": 10000,
                    "x86_ns_per_op": 90.0,
                    "x64_ns_per_op": 75.0,
                    "x86_checksum": "cccccccccccccccc",
                    "x64_checksum": "cccccccccccccccc",
                },
            ]
        }

        proc, report, md_text = self._run_cli(measurements)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(report["passed"])
        self.assertEqual(report["status"], "REGRESSION")
        self.assertEqual(report["summary"]["regressed_subsystems"], ["havok_mopp_assembler"])
        self.assertEqual(report["summary"]["checksum_mismatches"], [])
        self.assertEqual(report["summary"]["passed_count"], 2)
        self.assertEqual(report["summary"]["failed_count"], 1)

        by_name = {s["name"]: s for s in report["subsystems"]}
        self.assertEqual(by_name["frostbite_math_and_io"]["status"], "PASS")
        self.assertEqual(by_name["thread_handle_table"]["status"], "PASS")
        self.assertEqual(by_name["havok_mopp_assembler"]["status"], "REGRESSION")
        self.assertFalse(by_name["havok_mopp_assembler"]["passed"])
        self.assertAlmostEqual(by_name["havok_mopp_assembler"]["speedup"], 0.72, places=4)

        self.assertIn("## Regressions & Failures", md_text)
        self.assertIn("`havok_mopp_assembler` (REGRESSION)", md_text)
        self.assertIn("0.720x", md_text)

    def test_checksum_mismatch_between_x86_and_x64_fails(self) -> None:
        measurements = {
            "subsystems": [
                {
                    "name": "frostbite_math_and_io",
                    "iterations": 10000,
                    "x86_ns_per_op": 50.0,
                    "x64_ns_per_op": 25.0,
                    "x86_checksum": "1234567890abcdef",
                    "x64_checksum": "1234567890abcde0",
                },
            ]
        }

        proc, report, md_text = self._run_cli(measurements)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(report["passed"])
        self.assertEqual(report["status"], "CHECKSUM_MISMATCH")
        self.assertEqual(report["summary"]["checksum_mismatches"], ["frostbite_math_and_io"])
        self.assertEqual(report["summary"]["regressed_subsystems"], [])

        sub = report["subsystems"][0]
        self.assertFalse(sub["checksum_match"])
        self.assertFalse(sub["passed"])
        self.assertEqual(sub["status"], "CHECKSUM_MISMATCH")
        self.assertIn("MISMATCH", md_text)
        self.assertIn("CHECKSUM_MISMATCH", md_text)

    def test_per_subsystem_override_and_overall_ratio_gates(self) -> None:
        measurements = [
            {
                "name": "frostbite_math_and_io",
                "x86_ns_per_op": 110.0,
                "x64_ns_per_op": 100.0,
                "x86_checksum": "0000000000000001",
                "x64_checksum": "0000000000000001",
            },
            {
                "name": "havok_mopp_assembler",
                "x86_ns_per_op": 105.0,
                "x64_ns_per_op": 100.0,
                "x86_checksum": "0000000000000002",
                "x64_checksum": "0000000000000002",
            },
        ]

        # Passes default 1.0x gate, fails when frostbite_math_and_io requires 1.25x
        proc_override, rep_override, _ = self._run_cli(
            measurements,
            extra_args=["--subsystem-min-ratio", "frostbite_math_and_io=1.25"],
        )
        self.assertNotEqual(proc_override.returncode, 0)
        self.assertEqual(rep_override["summary"]["regressed_subsystems"], ["frostbite_math_and_io"])
        self.assertEqual(
            rep_override["thresholds"]["subsystem_overrides"]["frostbite_math_and_io"],
            1.25,
        )

        # Passes per-subsystem 1.0x gate, fails when overall geomean requires 1.20x
        proc_overall, rep_overall, md_overall = self._run_cli(
            measurements,
            extra_args=["--min-ratio", "1.0", "--min-overall-ratio", "1.20"],
        )
        self.assertNotEqual(proc_overall.returncode, 0)
        self.assertFalse(rep_overall["passed"])
        self.assertFalse(rep_overall["summary"]["overall_ratio_passed"])
        self.assertEqual(rep_overall["summary"]["regressed_subsystems"], [])
        self.assertIn("Overall geometric mean speedup", md_overall)


@unittest.skipUnless(
    perf_regression_gate.msvc_dual_arch_available(),
    "MSVC x86 (vcvars32.bat) and x64 (vcvars64.bat) are required for live native benchmarks",
)
class TestPerfRegressionGateLiveMSVC(unittest.TestCase):
    """Live Win32 x86 vs widened native Win64 x64 MSVC microbenchmark tests."""

    @unittest.skipUnless(
        all(
            (TOOLS_DIR / "profiles" / sub).is_dir()
            for sub in perf_regression_gate.DEFAULT_SUBSYSTEM_ORDER
        ),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_live_recovered_subsystems_bit_exact_and_fast(self) -> None:
        all_subs = list(perf_regression_gate.DEFAULT_SUBSYSTEM_ORDER)
        self.assertGreaterEqual(len(all_subs), 12)
        report = perf_regression_gate.run_live_gate(
            subsystems=all_subs,
            iterations=12000,
            trials=5,
            min_ratio=0.75,
            min_overall_ratio=1.0,
        )

        self.assertEqual(report["schema"], perf_regression_gate.REPORT_SCHEMA)
        self.assertEqual(report["mode"], "live")
        self.assertEqual(report["build"]["x86_pe"]["machine"], "0x014c")
        self.assertEqual(report["build"]["x64_pe"]["machine"], "0x8664")
        self.assertEqual(report["summary"]["subsystem_count"], len(all_subs))
        self.assertGreaterEqual(report["summary"]["overall_geomean_speedup"], 1.0)

        by_name = {s["name"]: s for s in report["subsystems"]}
        for sub_name in all_subs:
            sub = by_name[sub_name]
            self.assertTrue(sub["checksum_match"], msg=f"Checksum mismatch in {sub_name}: {sub}")
            self.assertEqual(sub["x86_checksum"], sub["x64_checksum"])
            self.assertGreater(sub["x86_ns_per_op"], 0.0)
            self.assertGreater(sub["x64_ns_per_op"], 0.0)
            self.assertGreater(sub["x86_ops_per_sec"], 0.0)
            self.assertGreater(sub["x64_ops_per_sec"], 0.0)
            self.assertGreater(sub["speedup"], 0.75, msg=f"Unexpected slowdown in {sub_name}: {sub}")

        self.assertTrue(report["passed"], msg=json.dumps(report, indent=2))
        md = perf_regression_gate.render_markdown_table(report)
        for sub_name in all_subs:
            self.assertIn(sub_name, md)

    def test_live_custom_cpp_benchmark_pair(self) -> None:
        custom_cpp_src = r"""#include <cstdint>
#include <cstdio>
#include <cstdlib>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

volatile std::uint64_t g_sink = 0;

int main(int argc, char** argv) {
    int iterations = (argc > 1) ? std::atoi(argv[1]) : 50000;
    if (iterations < 1) iterations = 50000;
    LARGE_INTEGER freq{}, t0{}, t1{};
    ::QueryPerformanceFrequency(&freq);
    const double ticks_to_ns = 1e9 / static_cast<double>(freq.QuadPart);

    std::uint64_t acc = 0x9e3779b97f4a7c15ull;
    ::QueryPerformanceCounter(&t0);
    for (int i = 0; i < iterations; ++i) {
        acc ^= static_cast<std::uint64_t>(i) * 0xbf58476d1ce4e5b9ull;
        acc = (acc << 13) | (acc >> 51);
        acc *= 0x94d049bb133111ebull;
    }
    ::QueryPerformanceCounter(&t1);
    g_sink = acc;

    const double elapsed_ns = static_cast<double>(t1.QuadPart - t0.QuadPart) * ticks_to_ns;
    const double ns_per_op = elapsed_ns / static_cast<double>(iterations);
    const double ops_per_sec = (elapsed_ns > 0.0) ? (static_cast<double>(iterations) * 1e9 / elapsed_ns) : 0.0;
    std::printf(
        "{\"arch\":\"%s\",\"subsystems\":[{\"name\":\"synthetic_u64_mix\",\"ops\":%d,"
        "\"elapsed_ns\":%.3f,\"ns_per_op\":%.6f,\"ops_per_sec\":%.3f,\"checksum\":\"%016llx\"}]}\n",
#if defined(_M_X64) || defined(__x86_64__)
        "x64",
#else
        "x86",
#endif
        iterations, elapsed_ns, ns_per_op, ops_per_sec, static_cast<unsigned long long>(acc));
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="win2win_custom_bench_") as tmp:
            cpp_path = Path(tmp) / "synthetic_u64_mix.cpp"
            cpp_path.write_text(custom_cpp_src, encoding="utf-8")

            report = perf_regression_gate.run_live_gate(
                custom_bench_cpp=cpp_path,
                iterations=200000,
                trials=3,
                min_ratio=1.0,
                min_overall_ratio=1.0,
            )
            self.assertTrue(report["passed"], msg=json.dumps(report, indent=2))
            self.assertEqual(report["build"]["kind"], "custom-cpp")
            sub = report["subsystems"][0]
            self.assertEqual(sub["name"], "synthetic_u64_mix")
            self.assertTrue(sub["checksum_match"])
            # 64-bit arithmetic in a tight loop is dramatically faster on native x64 than x86.
            self.assertGreaterEqual(sub["speedup"], 1.0)


if __name__ == "__main__":
    unittest.main()
