"""High-Speed Timestep & Physics Stability Verifier (Safeguard 3).

Compiles and runs a real native C++20 MSVC (`/O2 /W4 /WX`) physics/timestep
stress harness simulating a Havok-style rigid body (gravity + spring-damper +
ground bounce + QPC/`rdtsc` tick conversion) at 30, 60, 120, 240, and 480 FPS
(3x-7x speedup over 2010-era 60Hz hardware):

  1. Fixed-timestep accumulator with QPC delta-time clamping:
     Proves bit-exact / <1e-5 position & velocity drift across 30/60/120/240/480 FPS
     over 10 simulated seconds, plus spiral-of-death clamp verification.
  2. Negative control (naive unclamped variable-dt integration):
     Proves naive variable-dt integration diverges measurably at high FPS,
     confirming the verifier actually catches timestep regressions.

Emits a structured `win2win.timestep-stability.v1` JSON report.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import classify_widths  # noqa: E402

REPORT_SCHEMA = "win2win.timestep-stability.v1"
DEFAULT_FPS_RATES: tuple[int, ...] = (30, 60, 120, 240, 480)
DEFAULT_MAX_FIXED_DRIFT = 1e-5
DEFAULT_MIN_NEGATIVE_CONTROL_DRIFT = 1e-2

TIMESTEP_HARNESS_CPP = r"""#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>

namespace {

constexpr double kSimDurationSec = 10.0;
constexpr double kFixedDt = 1.0 / 60.0;
constexpr double kMaxFrameDt = 0.25;          // QPC delta-time clamp (anti-spiral-of-death)
constexpr std::int64_t kSyntheticQpcFreq = 10'000'000LL; // 10 MHz Windows QPC standard

struct RigidBodyState {
    double x = 0.0;
    double y = 3.5;
    double vx = 4.25;
    double vy = 1.15;
    std::uint32_t bounces = 0;
    std::uint32_t steps = 0;
};

void step_havok_rigid_body(RigidBodyState& b, double dt) noexcept {
    constexpr double kGravity = -9.81;
    constexpr double kSpringAnchorY = 2.0;
    constexpr double kSpringK = 18.0;
    constexpr double kDampingC = 1.15;
    constexpr double kDragX = 0.18;
    constexpr double kRestitution = 0.72;

    const double ay = kGravity - kSpringK * (b.y - kSpringAnchorY) - kDampingC * b.vy;
    const double ax = -kDragX * b.vx;

    b.vx += ax * dt;
    b.vy += ay * dt;
    b.x += b.vx * dt;
    b.y += b.vy * dt;

    if (b.y < 0.0) {
        b.y = 0.0;
        if (b.vy < 0.0) {
            b.vy = -b.vy * kRestitution;
            ++b.bounces;
        }
    }
    ++b.steps;
}

double qpc_ticks_to_clamped_dt(std::int64_t delta_ticks, std::int64_t qpc_freq) noexcept {
    if (delta_ticks <= 0 || qpc_freq <= 0) {
        return 0.0;
    }
    const double raw_dt = static_cast<double>(delta_ticks) / static_cast<double>(qpc_freq);
    return std::clamp(raw_dt, 0.0, kMaxFrameDt);
}

RigidBodyState run_fixed_accumulator(int fps) noexcept {
    RigidBodyState body{};
    const int total_frames = static_cast<int>(kSimDurationSec * static_cast<double>(fps));
    std::int64_t prev_qpc = 0;
    double accumulator = 0.0;
    constexpr double kEps = 1e-12;

    for (int frame = 1; frame <= total_frames; ++frame) {
        // Exact integer QPC timestamp at frame boundary
        const std::int64_t cur_qpc =
            (static_cast<std::int64_t>(frame) * kSyntheticQpcFreq) / static_cast<std::int64_t>(fps);
        const double frame_dt = qpc_ticks_to_clamped_dt(cur_qpc - prev_qpc, kSyntheticQpcFreq);
        prev_qpc = cur_qpc;

        accumulator += frame_dt;
        while (accumulator + kEps >= kFixedDt) {
            step_havok_rigid_body(body, kFixedDt);
            accumulator -= kFixedDt;
            if (accumulator < 0.0) {
                accumulator = 0.0;
            }
        }
    }
    return body;
}

RigidBodyState run_naive_variable_dt(int fps) noexcept {
    RigidBodyState body{};
    const int total_frames = static_cast<int>(kSimDurationSec * static_cast<double>(fps));
    const double dt = 1.0 / static_cast<double>(fps);
    for (int frame = 0; frame < total_frames; ++frame) {
        step_havok_rigid_body(body, dt);
    }
    return body;
}

double state_l2_drift(const RigidBodyState& a, const RigidBodyState& b) noexcept {
    const double dx = a.x - b.x;
    const double dy = a.y - b.y;
    const double dvx = a.vx - b.vx;
    const double dvy = a.vy - b.vy;
    return std::sqrt(dx * dx + dy * dy + dvx * dvx + dvy * dvy);
}

} // namespace

int main() {
    // 1. Live hardware QPC + RDTSC monotonicity & conversion sanity check
    LARGE_INTEGER qpc_freq{};
    LARGE_INTEGER qpc_t0{};
    LARGE_INTEGER qpc_t1{};
    QueryPerformanceFrequency(&qpc_freq);
    QueryPerformanceCounter(&qpc_t0);
    const std::uint64_t tsc_t0 = __rdtsc();
    volatile std::uint64_t spin = 0;
    for (int i = 0; i < 4096; ++i) {
        spin += static_cast<std::uint64_t>(i);
    }
    const std::uint64_t tsc_t1 = __rdtsc();
    QueryPerformanceCounter(&qpc_t1);

    const bool qpc_monotonic = (qpc_freq.QuadPart > 0) && (qpc_t1.QuadPart >= qpc_t0.QuadPart);
    const bool rdtsc_monotonic = (tsc_t1 > tsc_t0);

    // 2. QPC delta-time clamp check (simulate a 2.5-second hitch / alt-tab stall)
    const double clamped_stall_dt =
        qpc_ticks_to_clamped_dt(kSyntheticQpcFreq * 25 / 10, kSyntheticQpcFreq);
    const bool clamp_ok = std::fabs(clamped_stall_dt - kMaxFrameDt) < 1e-12;

    // 3. Sweep 30, 60, 120, 240, 480 FPS
    constexpr int kRates[5] = {30, 60, 120, 240, 480};
    RigidBodyState fixed_states[5]{};
    RigidBodyState var_states[5]{};

    for (int i = 0; i < 5; ++i) {
        fixed_states[i] = run_fixed_accumulator(kRates[i]);
        var_states[i] = run_naive_variable_dt(kRates[i]);
    }

    // Compare every FPS rate against the 60 FPS reference
    const RigidBodyState& fixed_ref = fixed_states[1];
    const RigidBodyState& var_ref = var_states[1];

    double fixed_max_drift = 0.0;
    double var_max_drift = 0.0;
    bool all_fixed_bit_exact = true;

    std::printf("{\n");
    std::printf("  \"sim_duration_sec\": %.1f,\n", kSimDurationSec);
    std::printf("  \"fixed_dt_sec\": %.10f,\n", kFixedDt);
    std::printf("  \"max_frame_dt_clamp_sec\": %.4f,\n", kMaxFrameDt);
    std::printf("  \"qpc_monotonic\": %s,\n", qpc_monotonic ? "true" : "false");
    std::printf("  \"rdtsc_monotonic\": %s,\n", rdtsc_monotonic ? "true" : "false");
    std::printf("  \"stall_clamp_ok\": %s,\n", clamp_ok ? "true" : "false");
    std::printf("  \"fixed_timestep_runs\": [\n");
    for (int i = 0; i < 5; ++i) {
        const double drift = state_l2_drift(fixed_states[i], fixed_ref);
        if (drift > fixed_max_drift) fixed_max_drift = drift;
        if (drift != 0.0 || fixed_states[i].steps != fixed_ref.steps ||
            fixed_states[i].bounces != fixed_ref.bounces) {
            all_fixed_bit_exact = false;
        }
        std::printf(
            "    {\"fps\": %d, \"steps\": %u, \"bounces\": %u, \"x\": %.12f, \"y\": %.12f, "
            "\"vx\": %.12f, \"vy\": %.12f, \"drift_vs_60fps\": %.12e}%s\n",
            kRates[i],
            fixed_states[i].steps,
            fixed_states[i].bounces,
            fixed_states[i].x,
            fixed_states[i].y,
            fixed_states[i].vx,
            fixed_states[i].vy,
            drift,
            (i + 1 < 5) ? "," : ""
        );
    }
    std::printf("  ],\n");
    std::printf("  \"negative_control_variable_dt_runs\": [\n");
    for (int i = 0; i < 5; ++i) {
        const double drift = state_l2_drift(var_states[i], var_ref);
        if (drift > var_max_drift) var_max_drift = drift;
        std::printf(
            "    {\"fps\": %d, \"steps\": %u, \"bounces\": %u, \"x\": %.12f, \"y\": %.12f, "
            "\"vx\": %.12f, \"vy\": %.12f, \"drift_vs_60fps\": %.12e}%s\n",
            kRates[i],
            var_states[i].steps,
            var_states[i].bounces,
            var_states[i].x,
            var_states[i].y,
            var_states[i].vx,
            var_states[i].vy,
            drift,
            (i + 1 < 5) ? "," : ""
        );
    }
    std::printf("  ],\n");
    std::printf("  \"fixed_max_drift\": %.12e,\n", fixed_max_drift);
    std::printf("  \"fixed_bit_exact\": %s,\n", all_fixed_bit_exact ? "true" : "false");
    std::printf("  \"negative_control_max_drift\": %.12e\n", var_max_drift);
    std::printf("}\n");
    return 0;
}
"""


def run_timestep_stability_verification(
    *,
    arch: str = "x64",
    max_fixed_drift: float = DEFAULT_MAX_FIXED_DRIFT,
    min_negative_control_drift: float = DEFAULT_MIN_NEGATIVE_CONTROL_DRIFT,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Compile with MSVC C++20 /O2 /W4 /WX, execute the native harness, and return v1 JSON."""
    tmp_ctx = (
        tempfile.TemporaryDirectory(prefix="w2w_timestep_")
        if work_dir is None
        else None
    )
    try:
        build_dir = Path(tmp_ctx.name) if tmp_ctx is not None else work_dir.resolve()
        build_dir.mkdir(parents=True, exist_ok=True)

        src_path = build_dir / "timestep_stability_harness.cpp"
        exe_path = build_dir / f"timestep_stability_harness_{arch}.exe"
        src_path.write_text(TIMESTEP_HARNESS_CPP, encoding="utf-8")

        compile_cmd = (
            f'cl /nologo /std:c++20 /O2 /W4 /WX /EHsc '
            f'"{src_path.as_posix()}" /Fe:"{exe_path.as_posix()}"'
        )
        comp = classify_widths.run_in_vs_env(arch, compile_cmd, build_dir)
        if comp.returncode != 0 or not exe_path.is_file():
            raise RuntimeError(
                f"MSVC {arch} /W4 /WX compilation failed (rc={comp.returncode}):\n"
                f"{comp.stdout}\n{comp.stderr}"
            )

        run_proc = subprocess.run(
            [str(exe_path)],
            cwd=str(build_dir),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if run_proc.returncode != 0:
            raise RuntimeError(
                f"Native timestep harness exited with rc={run_proc.returncode}:\n"
                f"{run_proc.stdout}\n{run_proc.stderr}"
            )

        native = json.loads(run_proc.stdout)
        failures: list[str] = []
        if not native.get("qpc_monotonic"):
            failures.append("Hardware QPC monotonicity check failed")
        if not native.get("rdtsc_monotonic"):
            failures.append("Hardware RDTSC monotonicity check failed")
        if not native.get("stall_clamp_ok"):
            failures.append("QPC delta-time stall clamp check failed")
        if float(native["fixed_max_drift"]) >= max_fixed_drift:
            failures.append(
                f"Fixed-timestep max drift {native['fixed_max_drift']:.3e} >= {max_fixed_drift:.3e}"
            )
        if float(native["negative_control_max_drift"]) < min_negative_control_drift:
            failures.append(
                f"Negative control did not diverge as expected: "
                f"{native['negative_control_max_drift']:.3e} < {min_negative_control_drift:.3e}"
            )

        return {
            "schema": REPORT_SCHEMA,
            "passed": len(failures) == 0,
            "arch": arch,
            "compiler_flags": "/std:c++20 /O2 /W4 /WX",
            "fps_rates": list(DEFAULT_FPS_RATES),
            "thresholds": {
                "max_fixed_drift": max_fixed_drift,
                "min_negative_control_drift": min_negative_control_drift,
            },
            "failures": failures,
            "native_results": native,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="High-Speed Timestep & Physics Stability Verifier (30-480 FPS)."
    )
    parser.add_argument("--arch", choices=("x86", "x64"), default="x64", help="Target MSVC architecture.")
    parser.add_argument("--max-fixed-drift", type=float, default=DEFAULT_MAX_FIXED_DRIFT)
    parser.add_argument("--min-negative-control-drift", type=float, default=DEFAULT_MIN_NEGATIVE_CONTROL_DRIFT)
    parser.add_argument("-o", "--out", type=Path, default=None, help="Output path for win2win.timestep-stability.v1 JSON.")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    args = parser.parse_args(argv)

    report = run_timestep_stability_verification(
        arch=args.arch,
        max_fixed_drift=args.max_fixed_drift,
        min_negative_control_drift=args.min_negative_control_drift,
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        nr = report["native_results"]
        print(
            f"verify_timestep_stability: passed={report['passed']} arch={report['arch']} "
            f"fixed_max_drift={nr['fixed_max_drift']:.3e} (bit_exact={nr['fixed_bit_exact']}) "
            f"negative_control_max_drift={nr['negative_control_max_drift']:.4f}"
        )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
