"""CI-portable unit and live-probe tests for fp_drift_detector.py.

Does NOT require BFBC2Game.exe. Runs deterministic ULP, static-scanner,
software differential oracle, and real profile scan tests on all platforms,
and runs the live MSVC x86 (/arch:IA32 /fp:precise) vs x64 SSE2 probe whenever
dual-arch MSVC is installed.
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
DETECTOR_SCRIPT = TOOLS_DIR / "fp_drift_detector.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import fp_drift_detector  # noqa: E402


class TestUlpDistanceMath(unittest.TestCase):
    """Exact IEEE-754 float32 and float64 ULP distance tests."""

    def test_zero_and_one_ulp_f32(self) -> None:
        self.assertEqual(fp_drift_detector.ulp_distance_f32(1.0, 1.0), 0)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(-42.5, -42.5), 0)

        one_bits = fp_drift_detector.f32_to_bits(1.0)
        next_one = fp_drift_detector.bits_to_f32(one_bits + 1)
        prev_one = fp_drift_detector.bits_to_f32(one_bits - 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(1.0, next_one), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(next_one, 1.0), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(1.0, prev_one), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(prev_one, next_one), 2)

    def test_zero_and_one_ulp_f64(self) -> None:
        self.assertEqual(fp_drift_detector.ulp_distance_f64(1.0, 1.0), 0)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(-3.141592653589793, -3.141592653589793), 0)

        nxt = math.nextafter(1.0, 2.0)
        prv = math.nextafter(1.0, 0.0)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(1.0, nxt), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(1.0, prv), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(prv, nxt), 2)

    def test_signed_zero_and_subnormal_crossing(self) -> None:
        self.assertEqual(fp_drift_detector.ulp_distance_f32(0.0, -0.0), 0)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(0.0, -0.0), 0)

        min_sub_f32 = fp_drift_detector.bits_to_f32(0x00000001)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(0.0, min_sub_f32), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(-min_sub_f32, min_sub_f32), 2)

        min_sub_f64 = fp_drift_detector.bits_to_f64(0x0000000000000001)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(0.0, min_sub_f64), 1)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(-min_sub_f64, min_sub_f64), 2)

    def test_nan_and_infinity_edge_cases(self) -> None:
        nan = float("nan")
        pos_inf = float("inf")
        neg_inf = float("-inf")

        self.assertIsNone(fp_drift_detector.ulp_distance_f32(nan, 0.0))
        self.assertIsNone(fp_drift_detector.ulp_distance_f32(nan, nan))
        self.assertIsNone(fp_drift_detector.ulp_distance_f64(nan, 1.0))
        self.assertIsNone(fp_drift_detector.ulp_distance_f64(nan, nan))

        self.assertEqual(fp_drift_detector.ulp_distance_f32(pos_inf, pos_inf), 0)
        self.assertEqual(fp_drift_detector.ulp_distance_f32(neg_inf, neg_inf), 0)
        self.assertIsNone(fp_drift_detector.ulp_distance_f32(pos_inf, neg_inf))
        self.assertIsNone(fp_drift_detector.ulp_distance_f32(1.0, pos_inf))

        self.assertEqual(fp_drift_detector.ulp_distance_f64(pos_inf, pos_inf), 0)
        self.assertEqual(fp_drift_detector.ulp_distance_f64(neg_inf, neg_inf), 0)
        self.assertIsNone(fp_drift_detector.ulp_distance_f64(pos_inf, neg_inf))
        self.assertIsNone(fp_drift_detector.ulp_distance_f64(1.0, neg_inf))


class TestStaticSensitivityScanner(unittest.TestCase):
    """Static x87 sensitivity scanner tests on synthetic C++ and x86 asm."""

    def test_synthetic_cpp_classification(self) -> None:
        cpp_src = r"""
#include <cmath>
#include <cstdint>
#include <xmmintrin.h>

namespace test_synth {

std::uint32_t int_only_hash(std::uint32_t a, std::uint32_t b) {
    return ((a ^ 0x9E3779B9u) + (b << 6u)) ^ (b >> 2u);
}

float sse2_only_add_sqrt(float a, float b) {
    __m128 va = _mm_set_ss(a);
    __m128 vb = _mm_set_ss(b);
    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_add_ss(va, vb)));
}

float chained_float_cancel(float a, float b, float c, float d) {
    float det = (a * b) - (c * d);
    return det;
}

float lifted_x87_stack_kernel(std::uint32_t a_bits, std::uint32_t b_bits) {
    double fpu_st[8] = {};
    int fpu_top = 0;
    fpu_st[fpu_top++] = static_cast<double>(u32_to_f32(a_bits));
    fpu_st[fpu_top++] = static_cast<double>(u32_to_f32(b_bits));
    fpu_st[fpu_top - 2] = fpu_st[fpu_top - 2] * fpu_st[fpu_top - 1] - fpu_st[fpu_top - 1];
    fpu_top--;
    return static_cast<float>(fpu_st[--fpu_top]);
}

double critical_x87_transcendental(double x, double y) {
    _control87(_PC_64, _MCW_PC);
    return std::sin(x) * std::cos(y) + std::log(x + 1.0);
}

}  // namespace test_synth
"""
        results = fp_drift_detector.scan_cpp_source(cpp_src, source_path="synthetic.cpp")
        by_name = {r["name"]: r for r in results}

        self.assertEqual(set(by_name.keys()), {
            "int_only_hash",
            "sse2_only_add_sqrt",
            "chained_float_cancel",
            "lifted_x87_stack_kernel",
            "critical_x87_transcendental",
        })

        self.assertEqual(by_name["int_only_hash"]["sensitivity"], "LOW")
        self.assertEqual(by_name["int_only_hash"]["recommendation"], "sse2_safe")
        self.assertEqual(by_name["int_only_hash"]["score"], 0)

        self.assertEqual(by_name["sse2_only_add_sqrt"]["sensitivity"], "LOW")
        self.assertEqual(by_name["sse2_only_add_sqrt"]["recommendation"], "sse2_safe")

        self.assertIn(by_name["chained_float_cancel"]["sensitivity"], ("MEDIUM", "HIGH"))
        self.assertEqual(by_name["chained_float_cancel"]["recommendation"], "promote_intermediate_f64")

        self.assertIn(by_name["lifted_x87_stack_kernel"]["sensitivity"], ("HIGH", "CRITICAL"))
        self.assertEqual(by_name["lifted_x87_stack_kernel"]["recommendation"], "keep_extended_precision")

        self.assertEqual(by_name["critical_x87_transcendental"]["sensitivity"], "CRITICAL")
        self.assertEqual(by_name["critical_x87_transcendental"]["recommendation"], "keep_extended_precision")

    def test_synthetic_x86_disassembly_classification(self) -> None:
        asm_src = r"""
int_only_fn:
    mov eax, [esp+4]
    add eax, [esp+8]
    xor eax, 0x1234
    ret

sse2_only_fn:
    movss xmm0, [esp+4]
    mulss xmm0, [esp+8]
    addss xmm0, [esp+12]
    sqrtss xmm0, xmm0
    ret

x87_short_chain_fn:
    fld dword ptr [esp+4]
    fmul dword ptr [esp+8]
    fadd dword ptr [esp+12]
    fstp dword ptr [esp+16]
    ret

x87_heavy_transcendental_fn:
    fld dword ptr [esp+4]
    fsin
    fld dword ptr [esp+8]
    fcos
    fmulp st(1), st(0)
    fld dword ptr [esp+12]
    fyl2x
    fprem
    fdiv dword ptr [esp+16]
    fsqrt
    fstp dword ptr [esp+20]
    ret
"""
        results = fp_drift_detector.scan_asm_text(asm_src, source_path="synthetic.asm")
        by_name = {r["name"]: r for r in results}

        self.assertEqual(by_name["int_only_fn"]["sensitivity"], "LOW")
        self.assertEqual(by_name["int_only_fn"]["recommendation"], "sse2_safe")
        self.assertEqual(by_name["int_only_fn"]["score"], 0)

        self.assertEqual(by_name["sse2_only_fn"]["sensitivity"], "LOW")
        self.assertEqual(by_name["sse2_only_fn"]["recommendation"], "sse2_safe")
        self.assertEqual(by_name["sse2_only_fn"]["metrics"]["sse2_fp_ops"], 4)

        self.assertIn(by_name["x87_short_chain_fn"]["sensitivity"], ("MEDIUM", "HIGH"))
        self.assertEqual(by_name["x87_short_chain_fn"]["recommendation"], "promote_intermediate_f64")
        self.assertEqual(by_name["x87_short_chain_fn"]["metrics"]["max_unspilled_x87_chain"], 2)

        self.assertEqual(by_name["x87_heavy_transcendental_fn"]["sensitivity"], "CRITICAL")
        self.assertEqual(by_name["x87_heavy_transcendental_fn"]["recommendation"], "keep_extended_precision")
        self.assertGreaterEqual(by_name["x87_heavy_transcendental_fn"]["metrics"]["x87_transcendental_ops"], 4)


class TestDifferentialDriftOracle(unittest.TestCase):
    """Deterministic software differential oracle and CLI report tests."""

    def test_software_oracle_flags_sensitive_and_passes_safe(self) -> None:
        res = fp_drift_detector.run_software_differential_oracle(max_ulp=0)
        self.assertTrue(res["available"])
        self.assertGreater(res["max_ulp_drift"], 0)

        by_name = {w["name"]: w for w in res["workloads"]}

        # FP-sensitive kernels MUST trigger non-zero ULP drift and FP_SENSITIVE
        for sensitive in (
            "catastrophic_cancellation_f32",
            "havok_iterative_dot_cross_f32",
            "harmonic_accumulation_f32",
        ):
            w = by_name[sensitive]
            self.assertGreater(w["ulp_drift"], 0, msg=f"{sensitive} should drift")
            self.assertEqual(w["status"], "FP_SENSITIVE")
            self.assertTrue(w["exceeded_threshold"])
            self.assertIn(sensitive, res["flagged_workloads"])

        # Exact SSE2-safe kernels MUST pass with 0 ULP drift and SSE2_SAFE
        for safe in ("sse2_exact_affine_f32", "sse2_exact_select_clamp_f32"):
            w = by_name[safe]
            self.assertEqual(w["ulp_drift"], 0, msg=f"{safe} should have 0 ULP drift")
            self.assertEqual(w["status"], "SSE2_SAFE")
            self.assertFalse(w["exceeded_threshold"])
            self.assertEqual(w["recommendation"], "sse2_safe")
            self.assertNotIn(safe, res["flagged_workloads"])

    def test_configurable_max_ulp_threshold(self) -> None:
        strict = fp_drift_detector.run_software_differential_oracle(max_ulp=0)
        relaxed = fp_drift_detector.run_software_differential_oracle(max_ulp=4)

        strict_harm = next(w for w in strict["workloads"] if w["name"] == "harmonic_accumulation_f32")
        relaxed_harm = next(w for w in relaxed["workloads"] if w["name"] == "harmonic_accumulation_f32")

        self.assertGreater(strict_harm["ulp_drift"], 0)
        self.assertLessEqual(strict_harm["ulp_drift"], 4)
        self.assertEqual(strict_harm["status"], "FP_SENSITIVE")
        self.assertEqual(relaxed_harm["status"], "SSE2_SAFE")

    def test_cli_json_report_schema_and_fail_on_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_fp_drift_cli_") as tmp:
            json_out = Path(tmp) / "fp_drift_report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DETECTOR_SCRIPT),
                    "--run-differential",
                    "--max-ulp",
                    "0",
                    "--json-out",
                    str(json_out),
                    "--fail-on-drift",
                    "--quiet",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, msg=f"Expected exit 1 on drift; stderr={proc.stderr}")
            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], fp_drift_detector.REPORT_SCHEMA)
            self.assertEqual(report["max_ulp_threshold"], 0)
            self.assertEqual(report["summary"]["overall_status"], "FP_DRIFT_DETECTED")
            self.assertGreater(report["summary"]["differential_max_ulp_drift"], 0)
            self.assertGreaterEqual(report["summary"]["differential_flagged_count"], 3)


class TestLiveProfilesAndMsvcProbe(unittest.TestCase):
    """Live scan on real Win2Win profiles and native MSVC x86 x87 vs x64 SSE2 probe."""

    @unittest.skipUnless(
        (TOOLS_DIR / "profiles" / "havok_physics_and_anim").is_dir()
        and (TOOLS_DIR / "profiles" / "frostbite_math_and_io").is_dir(),
        "BFBC2 profiles not materialized locally (clean-room repo)",
    )
    def test_live_scan_havok_and_frostbite_profiles(self) -> None:
        with tempfile.TemporaryDirectory(prefix="win2win_fp_drift_profiles_") as tmp:
            json_out = Path(tmp) / "profiles_report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(DETECTOR_SCRIPT),
                    "--profiles",
                    "havok_physics_and_anim",
                    "frostbite_math_and_io",
                    "--json-out",
                    str(json_out),
                    "--quiet",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], fp_drift_detector.REPORT_SCHEMA)
            self.assertEqual(len(report["static_scan"]["files_scanned"]), 2)
            self.assertGreaterEqual(report["static_scan"]["function_count"], 50)

            by_name = {f["name"]: f for f in report["static_scan"]["functions"]}
            # Known Havok and Frostbite cross-product / mul-sub kernels should be flagged
            self.assertIn("havok_vec4_set_cross", by_name)
            self.assertIn(by_name["havok_vec4_set_cross"]["sensitivity"], ("MEDIUM", "HIGH", "CRITICAL"))
            self.assertEqual(by_name["havok_vec4_set_cross"]["recommendation"], "promote_intermediate_f64")

            self.assertIn("recovered_fb_vec3_cross", by_name)
            self.assertIn(by_name["recovered_fb_vec3_cross"]["sensitivity"], ("MEDIUM", "HIGH", "CRITICAL"))
            self.assertEqual(by_name["recovered_fb_vec3_cross"]["recommendation"], "promote_intermediate_f64")

            # Integer helper should be LOW / sse2_safe
            self.assertIn("bswap32", by_name)
            self.assertEqual(by_name["bswap32"]["sensitivity"], "LOW")
            self.assertEqual(by_name["bswap32"]["recommendation"], "sse2_safe")

    @unittest.skipUnless(
        fp_drift_detector.msvc_dual_arch_available(),
        "MSVC dual-arch (vcvars32.bat + vcvars64.bat) not installed",
    )
    def test_live_msvc_x86_x87_vs_x64_sse2_probe(self) -> None:
        msvc_res = fp_drift_detector.run_msvc_differential_probe(max_ulp=0)
        self.assertTrue(msvc_res["available"])
        self.assertEqual(msvc_res["x86_pe_machine"], "0x014C")
        self.assertEqual(msvc_res["x64_pe_machine"], "0x8664")
        self.assertGreater(msvc_res["max_ulp_drift"], 0)

        by_name = {w["name"]: w for w in msvc_res["workloads"]}
        sw_by_name = {
            w["name"]: w
            for w in fp_drift_detector.run_software_differential_oracle(max_ulp=0)["workloads"]
        }

        # Real hardware x86 x87 vs x64 SSE2 must flag cancellation & Havok dot/cross
        for sensitive in ("catastrophic_cancellation_f32", "havok_iterative_dot_cross_f32"):
            w = by_name[sensitive]
            self.assertGreater(w["ulp_drift"], 0, msg=f"MSVC probe expected drift for {sensitive}")
            self.assertEqual(w["status"], "FP_SENSITIVE")
            # Hardware bit patterns should match the software 80-bit-equivalent simulator
            self.assertEqual(w["x87_hex"], sw_by_name[sensitive]["x87_hex"])
            self.assertEqual(w["sse2_hex"], sw_by_name[sensitive]["sse2_hex"])

        # Exact SSE2-safe kernels must have 0 ULP drift on real hardware too
        for safe in ("sse2_exact_affine_f32", "sse2_exact_select_clamp_f32"):
            w = by_name[safe]
            self.assertEqual(w["ulp_drift"], 0, msg=f"MSVC probe expected 0 ULP for {safe}")
            self.assertEqual(w["status"], "SSE2_SAFE")


if __name__ == "__main__":
    unittest.main()
