"""Clean-room unit & real MSVC x64 end-to-end tests for closed_loop_optimizer.py."""

from __future__ import annotations

import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_RECON_DIR = REPO_ROOT / "tools" / "source-reconstruction"
OPTIMIZER_SCRIPT = SRC_RECON_DIR / "closed_loop_optimizer.py"

if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import closed_loop_optimizer as clo  # noqa: E402


# ---------------------------------------------------------------------------
# C++20 Fixtures (compiled under MSVC x64 /W4 /WX /O2 /std:c++20)
# ---------------------------------------------------------------------------

ENTITY_LOOKUP_HARNESS_CPP = r"""
#include "win2win_optimize_harness.hpp"
#include <cstdint>
#include <vector>

struct EntityEntry {
    std::uint32_t id;
    std::uint32_t payload;
};

std::uint64_t fb_entity_lookup_sum(
    const EntityEntry* entities,
    std::size_t entity_count,
    const std::uint32_t* queries,
    std::size_t query_count,
    int iter_idx
);

int main(int argc, char** argv) {
    const int iterations = win2win_opt::parse_iterations(argc, argv, 60);

    constexpr std::size_t kEntities = 1024;
    constexpr std::size_t kQueries = 512;

    std::vector<EntityEntry> entities(kEntities);
    for (std::size_t i = 0; i < kEntities; ++i) {
        entities[i].id = static_cast<std::uint32_t>(i);
        entities[i].payload = static_cast<std::uint32_t>((i * 2654435761u) ^ 0xA5A55A5Au);
    }

    std::vector<std::uint32_t> queries(kQueries);
    for (std::size_t q = 0; q < kQueries; ++q) {
        queries[q] = static_cast<std::uint32_t>((q * 137u + 43u) % kEntities);
    }

    // Correctness cases across multiple deterministic query slices
    const std::uint64_t c0 = fb_entity_lookup_sum(entities.data(), kEntities, queries.data(), kQueries, 0);
    const std::uint64_t c1 = fb_entity_lookup_sum(entities.data(), kEntities, queries.data(), 128, 1);
    const std::uint64_t c2 = fb_entity_lookup_sum(entities.data(), kEntities, queries.data() + 64, 256, 2);
    win2win_opt::emit_u64("full_queries", c0);
    win2win_opt::emit_u64("prefix_128", c1);
    win2win_opt::emit_u64("slice_64_256", c2);

    volatile std::uint64_t sink = 0;
    win2win_opt::benchmark_qpc(iterations, 5, [&](int iter_idx) {
        sink = sink ^ fb_entity_lookup_sum(
            entities.data(), kEntities, queries.data(), kQueries, iter_idx);
    });
    return sink == 0xFFFFFFFFFFFFFFFFull ? 1 : 0;
}
"""

# O(N * Q) linear scan baseline (~524k comparisons per iteration)
ENTITY_LOOKUP_BASELINE_CPP = r"""
#include <cstddef>
#include <cstdint>

struct EntityEntry {
    std::uint32_t id;
    std::uint32_t payload;
};

std::uint64_t fb_entity_lookup_sum(
    const EntityEntry* entities,
    std::size_t entity_count,
    const std::uint32_t* queries,
    std::size_t query_count,
    int /*iter_idx*/
) {
    std::uint64_t total = 0;
    for (std::size_t q = 0; q < query_count; ++q) {
        const std::uint32_t target = queries[q];
        for (std::size_t i = 0; i < entity_count; ++i) {
            if (entities[i].id == target) {
                total += entities[i].payload;
                break;
            }
        }
    }
    return total;
}
"""

# O(Q) direct-indexed candidate (bit-exact parity, >10x faster)
ENTITY_LOOKUP_FAST_CPP = r"""
#include <cstddef>
#include <cstdint>

struct EntityEntry {
    std::uint32_t id;
    std::uint32_t payload;
};

std::uint64_t fb_entity_lookup_sum(
    const EntityEntry* entities,
    std::size_t entity_count,
    const std::uint32_t* queries,
    std::size_t query_count,
    int /*iter_idx*/
) {
    std::uint64_t total = 0;
    for (std::size_t q = 0; q < query_count; ++q) {
        const std::uint32_t target = queries[q];
        if (target < entity_count && entities[target].id == target) {
            total += entities[target].payload;
        } else {
            for (std::size_t i = 0; i < entity_count; ++i) {
                if (entities[i].id == target) {
                    total += entities[i].payload;
                    break;
                }
            }
        }
    }
    return total;
}
"""

# Fast candidate with a correctness bug (off-by-one xor)
ENTITY_LOOKUP_BUGGY_CPP = r"""
#include <cstddef>
#include <cstdint>

struct EntityEntry {
    std::uint32_t id;
    std::uint32_t payload;
};

std::uint64_t fb_entity_lookup_sum(
    const EntityEntry* entities,
    std::size_t entity_count,
    const std::uint32_t* queries,
    std::size_t query_count,
    int /*iter_idx*/
) {
    std::uint64_t total = 0;
    for (std::size_t q = 0; q < query_count; ++q) {
        const std::uint32_t target = queries[q];
        if (target < entity_count) {
            total += entities[target].payload;
        }
    }
    return total ^ 1ull;  // Intentional bug
}
"""

# Fast candidate on p50, but injects deterministic QPC busy-spin tail spikes
# every 20th iteration so p99 regresses dramatically while p50 improves!
ENTITY_LOOKUP_P99_SPIKE_CPP = r"""
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cstddef>
#include <cstdint>

struct EntityEntry {
    std::uint32_t id;
    std::uint32_t payload;
};

static void spin_microseconds(double target_us) {
    LARGE_INTEGER freq{};
    LARGE_INTEGER start{};
    LARGE_INTEGER now{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    const double ticks_needed = (target_us / 1000000.0) * static_cast<double>(freq.QuadPart);
    do {
        QueryPerformanceCounter(&now);
    } while (static_cast<double>(now.QuadPart - start.QuadPart) < ticks_needed);
}

std::uint64_t fb_entity_lookup_sum(
    const EntityEntry* entities,
    std::size_t entity_count,
    const std::uint32_t* queries,
    std::size_t query_count,
    int iter_idx
) {
    if ((iter_idx % 20) == 19) {
        spin_microseconds(3000.0);  // 3.0 ms tail spike on 5% of iterations
    }
    std::uint64_t total = 0;
    for (std::size_t q = 0; q < query_count; ++q) {
        const std::uint32_t target = queries[q];
        if (target < entity_count && entities[target].id == target) {
            total += entities[target].payload;
        }
    }
    return total;
}
"""

# Float32 ULP test fixtures
FP_HARNESS_CPP = r"""
#include "win2win_optimize_harness.hpp"
#include <cstddef>
#include <vector>

float fb_vec_dot_scaled(const float* a, const float* b, std::size_t n);

int main(int argc, char** argv) {
    const int iterations = win2win_opt::parse_iterations(argc, argv, 60);
    constexpr std::size_t kN = 4096;

    std::vector<float> a(kN);
    std::vector<float> b(kN);
    for (std::size_t i = 0; i < kN; ++i) {
        a[i] = static_cast<float>((i % 97) + 1) * 0.125f;
        b[i] = static_cast<float>((i % 53) + 1) * 0.0625f;
    }

    const float r0 = fb_vec_dot_scaled(a.data(), b.data(), kN);
    const float r1 = fb_vec_dot_scaled(a.data(), b.data(), 1024);
    win2win_opt::emit_f32("dot_4096", r0);
    win2win_opt::emit_f32("dot_1024", r1);

    volatile float sink = 0.0f;
    win2win_opt::benchmark_qpc(iterations, 5, [&](int) {
        sink = sink + fb_vec_dot_scaled(a.data(), b.data(), kN);
    });
    return sink == -999999.0f ? 1 : 0;
}
"""

FP_BASELINE_CPP = r"""
#include <cstddef>

float fb_vec_dot_scaled(const float* a, const float* b, std::size_t n) {
    // Deliberately repeated scalar accumulation for measurable baseline latency
    float acc = 0.0f;
    for (int rep = 0; rep < 32; ++rep) {
        float local = 0.0f;
        for (std::size_t i = 0; i < n; ++i) {
            local += a[i] * b[i];
        }
        acc = local;
    }
    return acc;
}
"""

FP_CANDIDATE_1ULP_CPP = r"""
#include <cmath>
#include <cstddef>
#include <limits>

float fb_vec_dot_scaled(const float* a, const float* b, std::size_t n) {
    // Single-pass fast accumulation with deterministic +1 ULP rounding delta
    float local = 0.0f;
    for (std::size_t i = 0; i < n; ++i) {
        local += a[i] * b[i];
    }
    return std::nextafterf(local, std::numeric_limits<float>::infinity());
}
"""


class TestClosedLoopOptimizerUnit(unittest.TestCase):
    """Pure Python unit tests for ULP math, percentiles, and CLI surface."""

    def test_compute_float_ulp_distance_f32_and_f64(self) -> None:
        self.assertEqual(clo.compute_float_ulp_distance(1.0, 1.0), 0)
        self.assertEqual(clo.compute_float_ulp_distance(0.0, -0.0), 0)
        self.assertEqual(clo.compute_float_ulp_distance(math.inf, math.inf), 0)
        self.assertIsNone(clo.compute_float_ulp_distance(math.nan, 1.0))
        self.assertIsNone(clo.compute_float_ulp_distance(math.inf, -math.inf))
        self.assertIsNone(clo.compute_float_ulp_distance(math.inf, 1.0))

        # 1 ULP in float32 at 1.0 is 2^-23
        next_f32 = 1.0 + (2.0 ** -23)
        self.assertEqual(clo.compute_float_ulp_distance(1.0, next_f32, precision="float32"), 1)
        self.assertEqual(
            clo.compute_float_ulp_distance(1.0, 1.0 + 3.0 * (2.0 ** -23), precision="f32"),
            3,
        )

        # 1 ULP in float64 at 1.0 is 2^-52
        next_f64 = 1.0 + (2.0 ** -52)
        self.assertEqual(clo.compute_float_ulp_distance(1.0, next_f64, precision="float64"), 1)

    def test_compute_percentiles(self) -> None:
        samples = [float(i) for i in range(1, 101)]
        stats = clo.compute_percentiles(samples)
        self.assertEqual(stats["count"], 100)
        self.assertAlmostEqual(stats["min_us"], 1.0, places=4)
        self.assertAlmostEqual(stats["max_us"], 100.0, places=4)
        self.assertAlmostEqual(stats["mean_us"], 50.5, places=4)
        self.assertAlmostEqual(stats["p50_us"], 50.5, places=4)
        self.assertAlmostEqual(stats["p95_us"], 95.05, places=4)
        self.assertAlmostEqual(stats["p99_us"], 99.01, places=4)

        with self.assertRaises(ValueError):
            clo.compute_percentiles([])

    def test_cli_help_flags(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(OPTIMIZER_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        for flag in (
            "--baseline-cpp",
            "--candidate-cpp",
            "--harness-cpp",
            "--overrides-dir",
            "--symbol",
            "--max-ulp",
            "--min-p50-speedup",
            "--max-p99-regression-pct",
            "--iterations",
            "--report-out",
        ):
            self.assertIn(flag, proc.stdout)


@unittest.skipUnless(clo.find_vcvars64() is not None, "MSVC x64 vcvars64.bat required")
class TestClosedLoopOptimizerMSVC(unittest.TestCase):
    """Real MSVC x64 (/W4 /WX /O2 /std:c++20) end-to-end Dual Proof Gate tests."""

    def test_1_accepted_optimization_commits_override_and_preserves_baseline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_opt_accept_") as tmp:
            root = Path(tmp)
            baseline = root / "baseline_lookup.cpp"
            candidate = root / "candidate_lookup.cpp"
            harness = root / "harness_lookup.cpp"
            overrides_dir = root / "targets" / "bfbc2" / "overrides"
            report_out = root / "optimize_proof.json"

            baseline.write_text(ENTITY_LOOKUP_BASELINE_CPP, encoding="utf-8")
            candidate.write_text(ENTITY_LOOKUP_FAST_CPP, encoding="utf-8")
            harness.write_text(ENTITY_LOOKUP_HARNESS_CPP, encoding="utf-8")
            baseline_before = baseline.read_bytes()

            report = clo.prove_and_apply_optimization(
                baseline_cpp=baseline,
                candidate_cpp=candidate,
                harness_cpp=harness,
                overrides_dir=overrides_dir,
                symbol="fb_entity_lookup_sum",
                max_ulp=0,
                min_p50_speedup=2.0,
                max_p99_regression_pct=5.0,
                iterations=60,
                report_out=report_out,
            )

            self.assertEqual(report["schema"], "win2win.optimize-proof.v1")
            self.assertEqual(report["status"], "accepted", msg=report["reason"])
            self.assertTrue(report["accepted"])
            self.assertTrue(report["compiler"]["baseline_pe"]["is_x64"])
            self.assertTrue(report["compiler"]["candidate_pe"]["is_x64"])

            # Correctness gate: bit-exact
            cg = report["correctness_gate"]
            self.assertTrue(cg["passed"])
            self.assertEqual(cg["failed_cases"], 0)
            self.assertEqual(cg["max_observed_ulp"], 0)

            # Performance gate: >2x p50 and >2x p99 speedup
            pg = report["performance_gate"]
            self.assertTrue(pg["passed"])
            self.assertGreater(pg["p50_speedup"], 2.0)
            self.assertGreater(pg["p99_speedup"], 2.0)

            # Override committed cleanly; baseline untouched
            override_file = overrides_dir / "fb_entity_lookup_sum.cpp"
            self.assertTrue(override_file.is_file())
            self.assertEqual(override_file.read_bytes(), candidate.read_bytes())
            self.assertEqual(baseline.read_bytes(), baseline_before)
            self.assertTrue(report["override"]["committed"])

            # JSON schema persisted on disk
            self.assertTrue(report_out.is_file())
            on_disk = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(on_disk["schema"], "win2win.optimize-proof.v1")
            self.assertEqual(on_disk["status"], "accepted")

    def test_2_rejected_correctness_bug_refuses_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_opt_bug_") as tmp:
            root = Path(tmp)
            baseline = root / "baseline_lookup.cpp"
            candidate = root / "candidate_buggy.cpp"
            harness = root / "harness_lookup.cpp"
            overrides_dir = root / "overrides"

            baseline.write_text(ENTITY_LOOKUP_BASELINE_CPP, encoding="utf-8")
            candidate.write_text(ENTITY_LOOKUP_BUGGY_CPP, encoding="utf-8")
            harness.write_text(ENTITY_LOOKUP_HARNESS_CPP, encoding="utf-8")

            report = clo.prove_and_apply_optimization(
                baseline_cpp=baseline,
                candidate_cpp=candidate,
                harness_cpp=harness,
                overrides_dir=overrides_dir,
                symbol="fb_entity_lookup_sum",
                max_ulp=0,
                min_p50_speedup=1.05,
                max_p99_regression_pct=5.0,
                iterations=40,
            )

            self.assertEqual(report["status"], "rejected_correctness")
            self.assertFalse(report["accepted"])
            self.assertFalse(report["correctness_gate"]["passed"])
            self.assertGreater(report["correctness_gate"]["failed_cases"], 0)
            self.assertFalse(report["override"]["committed"])
            self.assertFalse((overrides_dir / "fb_entity_lookup_sum.cpp").exists())

    def test_3_rejected_p99_tail_spike_regression_even_when_p50_improves(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_opt_p99_") as tmp:
            root = Path(tmp)
            baseline = root / "baseline_lookup.cpp"
            candidate = root / "candidate_p99_spike.cpp"
            harness = root / "harness_lookup.cpp"
            overrides_dir = root / "overrides"

            baseline.write_text(ENTITY_LOOKUP_BASELINE_CPP, encoding="utf-8")
            candidate.write_text(ENTITY_LOOKUP_P99_SPIKE_CPP, encoding="utf-8")
            harness.write_text(ENTITY_LOOKUP_HARNESS_CPP, encoding="utf-8")

            report = clo.prove_and_apply_optimization(
                baseline_cpp=baseline,
                candidate_cpp=candidate,
                harness_cpp=harness,
                overrides_dir=overrides_dir,
                symbol="fb_entity_lookup_sum",
                max_ulp=0,
                min_p50_speedup=1.5,
                max_p99_regression_pct=5.0,
                iterations=60,
            )

            self.assertEqual(report["status"], "rejected_p99_regression", msg=report["reason"])
            self.assertFalse(report["accepted"])
            self.assertTrue(report["correctness_gate"]["passed"])
            pg = report["performance_gate"]
            self.assertGreater(pg["p50_speedup"], 1.5)
            self.assertTrue(pg["p50_passed"])
            self.assertFalse(pg["p99_passed"])
            self.assertGreater(pg["p99_regression_pct"], 5.0)
            self.assertFalse(report["override"]["committed"])
            self.assertFalse((overrides_dir / "fb_entity_lookup_sum.cpp").exists())

    def test_4_bounded_ulp_fp_gate_rejects_at_0_and_accepts_at_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_opt_ulp_") as tmp:
            root = Path(tmp)
            baseline = root / "fp_baseline.cpp"
            candidate = root / "fp_candidate_1ulp.cpp"
            harness = root / "fp_harness.cpp"
            overrides_dir = root / "overrides"

            baseline.write_text(FP_BASELINE_CPP, encoding="utf-8")
            candidate.write_text(FP_CANDIDATE_1ULP_CPP, encoding="utf-8")
            harness.write_text(FP_HARNESS_CPP, encoding="utf-8")

            # Strict max_ulp=0 must reject the 1-ULP candidate
            strict_report = clo.prove_and_apply_optimization(
                baseline_cpp=baseline,
                candidate_cpp=candidate,
                harness_cpp=harness,
                overrides_dir=overrides_dir,
                symbol="fb_vec_dot_scaled",
                max_ulp=0,
                min_p50_speedup=1.2,
                max_p99_regression_pct=5.0,
                iterations=60,
            )
            self.assertEqual(strict_report["status"], "rejected_correctness")
            self.assertFalse(strict_report["accepted"])
            self.assertEqual(strict_report["correctness_gate"]["max_observed_ulp"], 1)
            self.assertFalse((overrides_dir / "fb_vec_dot_scaled.cpp").exists())

            # Bounded max_ulp=2 must accept the same 1-ULP candidate and commit override
            bounded_report = clo.prove_and_apply_optimization(
                baseline_cpp=baseline,
                candidate_cpp=candidate,
                harness_cpp=harness,
                overrides_dir=overrides_dir,
                symbol="fb_vec_dot_scaled",
                max_ulp=2,
                min_p50_speedup=1.2,
                max_p99_regression_pct=5.0,
                iterations=60,
            )
            self.assertEqual(bounded_report["status"], "accepted", msg=bounded_report["reason"])
            self.assertTrue(bounded_report["accepted"])
            self.assertEqual(bounded_report["correctness_gate"]["max_observed_ulp"], 1)
            self.assertGreater(bounded_report["performance_gate"]["p50_speedup"], 1.2)
            self.assertTrue((overrides_dir / "fb_vec_dot_scaled.cpp").is_file())

    def test_5_cli_end_to_end_json_schema(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w2w_opt_cli_") as tmp:
            root = Path(tmp)
            baseline = root / "baseline.cpp"
            candidate = root / "candidate.cpp"
            harness = root / "harness.cpp"
            overrides_dir = root / "overrides"
            report_out = root / "proof.json"

            baseline.write_text(ENTITY_LOOKUP_BASELINE_CPP, encoding="utf-8")
            candidate.write_text(ENTITY_LOOKUP_FAST_CPP, encoding="utf-8")
            harness.write_text(ENTITY_LOOKUP_HARNESS_CPP, encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(OPTIMIZER_SCRIPT),
                    "--baseline-cpp",
                    str(baseline),
                    "--candidate-cpp",
                    str(candidate),
                    "--harness-cpp",
                    str(harness),
                    "--overrides-dir",
                    str(overrides_dir),
                    "--symbol",
                    "cli_lookup_test",
                    "--max-ulp",
                    "0",
                    "--min-p50-speedup",
                    "2.0",
                    "--max-p99-regression-pct",
                    "5.0",
                    "--iterations",
                    "50",
                    "--report-out",
                    str(report_out),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + "\n" + proc.stdout)
            payload = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], "win2win.optimize-proof.v1")
            self.assertEqual(payload["status"], "accepted")
            self.assertTrue(payload["override"]["committed"])
            self.assertTrue((overrides_dir / "cli_lookup_test.cpp").is_file())


if __name__ == "__main__":
    unittest.main()
