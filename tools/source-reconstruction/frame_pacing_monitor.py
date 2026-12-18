"""Real-Time Frame-Pacing Histogram & Hitch Regression Gate (Safeguard 2).

Analyzes `IDXGISwapChain::Present` inter-frame interval streams (in milliseconds)
for baseline x86 and rebuilt/widened x64 executables:
  - Computes p50, p95, p99, p99.9, min_ms, max_ms, mean_ms, avg_fps, jitter_ms (p99 - p50)
  - Counts frame-budget hitches: >16.67ms (60Hz budget) and >33.33ms (30Hz budget)
  - Builds a fixed-bucket latency histogram
  - Evaluates a configurable regression gate (`max_p99_ratio`, `max_hitch_delta`)
  - Emits a structured `win2win.frame-pacing.v1` JSON report
  - Provides `emit_present_histogram_hpp()` for zero-allocation D3D11 `Present` hooking
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
from pathlib import Path
from typing import Any, Sequence

REPORT_SCHEMA = "win2win.frame-pacing.v1"

BUDGET_60HZ_MS = 16.67
BUDGET_30HZ_MS = 33.33

HISTOGRAM_BUCKET_EDGES_MS: tuple[float, ...] = (
    4.0,
    8.33,
    12.0,
    16.67,
    25.0,
    33.33,
    50.0,
    100.0,
)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0..100) over a non-empty sorted sequence."""
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    rank = (pct / 100.0) * (n - 1)
    lo = int(math.floor(rank))
    hi = min(n - 1, lo + 1)
    frac = rank - lo
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac)


def _build_histogram(intervals_ms: Sequence[float]) -> list[dict[str, Any]]:
    edges = HISTOGRAM_BUCKET_EDGES_MS
    counts = [0] * (len(edges) + 1)
    for dt in intervals_ms:
        placed = False
        for i, edge in enumerate(edges):
            if dt <= edge:
                counts[i] += 1
                placed = True
                break
        if not placed:
            counts[-1] += 1

    buckets: list[dict[str, Any]] = []
    prev = 0.0
    for i, edge in enumerate(edges):
        buckets.append(
            {
                "label": f"{prev:.2f}..{edge:.2f}ms",
                "lo_ms": prev,
                "hi_ms": edge,
                "count": counts[i],
            }
        )
        prev = edge
    buckets.append(
        {
            "label": f">{edges[-1]:.2f}ms",
            "lo_ms": edges[-1],
            "hi_ms": None,
            "count": counts[-1],
        }
    )
    return buckets


def compute_frame_pacing_stats(
    intervals_ms: Sequence[float],
    *,
    budget_60hz_ms: float = BUDGET_60HZ_MS,
    budget_30hz_ms: float = BUDGET_30HZ_MS,
) -> dict[str, Any]:
    """Compute frame-pacing percentiles, jitter, FPS, hitch counts, and histogram."""
    cleaned = [float(x) for x in intervals_ms if math.isfinite(float(x)) and float(x) > 0.0]
    if not cleaned:
        raise ValueError("intervals_ms must contain at least one finite positive frame interval")

    s = sorted(cleaned)
    p50 = _percentile(s, 50.0)
    p95 = _percentile(s, 95.0)
    p99 = _percentile(s, 99.0)
    p99_9 = _percentile(s, 99.9)
    min_ms = float(s[0])
    max_ms = float(s[-1])
    mean_ms = float(statistics.fmean(s))
    avg_fps = 1000.0 / mean_ms if mean_ms > 0.0 else 0.0
    jitter_ms = max(0.0, p99 - p50)

    hitches_60hz = sum(1 for x in s if x > budget_60hz_ms)
    hitches_30hz = sum(1 for x in s if x > budget_30hz_ms)

    return {
        "frame_count": len(s),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "p99_9_ms": round(p99_9, 4),
        "min_ms": round(min_ms, 4),
        "max_ms": round(max_ms, 4),
        "mean_ms": round(mean_ms, 4),
        "avg_fps": round(avg_fps, 2),
        "jitter_ms": round(jitter_ms, 4),
        "hitches_over_16_67ms": hitches_60hz,
        "hitches_over_33_33ms": hitches_30hz,
        "hitch_rate_60hz_pct": round((hitches_60hz / len(s)) * 100.0, 4),
        "hitch_rate_30hz_pct": round((hitches_30hz / len(s)) * 100.0, 4),
        "histogram": _build_histogram(s),
    }


def evaluate_frame_pacing_gate(
    baseline_intervals_ms: Sequence[float],
    candidate_intervals_ms: Sequence[float],
    *,
    max_p99_ratio: float = 1.15,
    max_hitch_delta: int = 2,
    max_hitch_30hz_delta: int = 0,
    baseline_label: str = "baseline_x86",
    candidate_label: str = "rebuilt_x64",
) -> dict[str, Any]:
    """Compare baseline x86 vs candidate x64 Present intervals and enforce the hitch gate."""
    base_stats = compute_frame_pacing_stats(baseline_intervals_ms)
    cand_stats = compute_frame_pacing_stats(candidate_intervals_ms)

    p99_ratio = (
        cand_stats["p99_ms"] / base_stats["p99_ms"]
        if base_stats["p99_ms"] > 0.0
        else float("inf")
    )
    p50_ratio = (
        cand_stats["p50_ms"] / base_stats["p50_ms"]
        if base_stats["p50_ms"] > 0.0
        else float("inf")
    )
    hitch_60hz_delta = (
        cand_stats["hitches_over_16_67ms"] - base_stats["hitches_over_16_67ms"]
    )
    hitch_30hz_delta = (
        cand_stats["hitches_over_33_33ms"] - base_stats["hitches_over_33_33ms"]
    )

    failures: list[str] = []
    if p99_ratio > max_p99_ratio:
        failures.append(
            f"p99 regression: candidate {cand_stats['p99_ms']:.3f}ms vs baseline "
            f"{base_stats['p99_ms']:.3f}ms (ratio={p99_ratio:.3f} > max_p99_ratio={max_p99_ratio:.3f})"
        )
    if hitch_60hz_delta > max_hitch_delta:
        failures.append(
            f"60Hz hitch regression (>16.67ms): candidate {cand_stats['hitches_over_16_67ms']} "
            f"vs baseline {base_stats['hitches_over_16_67ms']} "
            f"(delta={hitch_60hz_delta} > max_hitch_delta={max_hitch_delta})"
        )
    if hitch_30hz_delta > max_hitch_30hz_delta:
        failures.append(
            f"30Hz severe hitch regression (>33.33ms): candidate {cand_stats['hitches_over_33_33ms']} "
            f"vs baseline {base_stats['hitches_over_33_33ms']} "
            f"(delta={hitch_30hz_delta} > max_hitch_30hz_delta={max_hitch_30hz_delta})"
        )

    passed = len(failures) == 0
    return {
        "schema": REPORT_SCHEMA,
        "passed": passed,
        "gate": {
            "max_p99_ratio": max_p99_ratio,
            "max_hitch_delta": max_hitch_delta,
            "max_hitch_30hz_delta": max_hitch_30hz_delta,
        },
        "comparison": {
            "p50_ratio": round(p50_ratio, 4),
            "p99_ratio": round(p99_ratio, 4),
            "hitch_60hz_delta": hitch_60hz_delta,
            "hitch_30hz_delta": hitch_30hz_delta,
            "jitter_delta_ms": round(
                cand_stats["jitter_ms"] - base_stats["jitter_ms"], 4
            ),
        },
        "failures": failures,
        "baseline": {
            "label": baseline_label,
            **base_stats,
        },
        "candidate": {
            "label": candidate_label,
            **cand_stats,
        },
    }


def emit_present_histogram_hpp() -> str:
    """Return a zero-allocation C++20 header ready for D3D11 IDXGISwapChain::Present hooking."""
    return r"""#pragma once
// Auto-generated by frame_pacing_monitor.py (Win2Win Real-Time Game-Feel Safeguard 2).
// Lightweight, lock-free / zero-allocation D3D11 IDXGISwapChain::Present interval recorder.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace win2win::telemetry {

struct PresentPacingSummary {
    std::uint32_t frame_count = 0;
    double p50_ms = 0.0;
    double p95_ms = 0.0;
    double p99_ms = 0.0;
    double p99_9_ms = 0.0;
    double min_ms = 0.0;
    double max_ms = 0.0;
    double mean_ms = 0.0;
    double jitter_ms = 0.0;
    std::uint32_t hitches_over_16_67ms = 0;
    std::uint32_t hitches_over_33_33ms = 0;
};

template <std::size_t Capacity = 4096>
class PresentHistogramRecorder {
public:
    static_assert(Capacity >= 64, "PresentHistogramRecorder capacity must be >= 64");

    PresentHistogramRecorder() noexcept {
        LARGE_INTEGER freq{};
        QueryPerformanceFrequency(&freq);
        inv_freq_ms_ = (freq.QuadPart > 0) ? (1000.0 / static_cast<double>(freq.QuadPart)) : 0.0;
    }

    // Call once per IDXGISwapChain::Present() invocation (zero heap allocations).
    void on_present() noexcept {
        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        if (has_prev_) {
            const std::int64_t delta_ticks = now.QuadPart - prev_qpc_;
            const double dt_ms = static_cast<double>(delta_ticks) * inv_freq_ms_;
            if (dt_ms > 0.0) {
                samples_[write_idx_ % Capacity] = dt_ms;
                ++write_idx_;
                if (count_ < Capacity) {
                    ++count_;
                }
            }
        }
        prev_qpc_ = now.QuadPart;
        has_prev_ = true;
    }

    [[nodiscard]] PresentPacingSummary summarize() const noexcept {
        PresentPacingSummary out{};
        if (count_ == 0) {
            return out;
        }
        std::array<double, Capacity> sorted{};
        for (std::size_t i = 0; i < count_; ++i) {
            sorted[i] = samples_[i];
        }
        std::sort(sorted.begin(), sorted.begin() + static_cast<std::ptrdiff_t>(count_));

        auto pct = [&](double p) noexcept -> double {
            if (count_ == 1) return sorted[0];
            const double rank = (p / 100.0) * static_cast<double>(count_ - 1);
            const auto lo = static_cast<std::size_t>(rank);
            const std::size_t hi = (lo + 1 < count_) ? (lo + 1) : (count_ - 1);
            const double frac = rank - static_cast<double>(lo);
            return sorted[lo] + (sorted[hi] - sorted[lo]) * frac;
        };

        double sum = 0.0;
        std::uint32_t h60 = 0;
        std::uint32_t h30 = 0;
        for (std::size_t i = 0; i < count_; ++i) {
            const double v = sorted[i];
            sum += v;
            if (v > 16.67) ++h60;
            if (v > 33.33) ++h30;
        }

        out.frame_count = static_cast<std::uint32_t>(count_);
        out.p50_ms = pct(50.0);
        out.p95_ms = pct(95.0);
        out.p99_ms = pct(99.0);
        out.p99_9_ms = pct(99.9);
        out.min_ms = sorted[0];
        out.max_ms = sorted[count_ - 1];
        out.mean_ms = sum / static_cast<double>(count_);
        out.jitter_ms = (out.p99_ms > out.p50_ms) ? (out.p99_ms - out.p50_ms) : 0.0;
        out.hitches_over_16_67ms = h60;
        out.hitches_over_33_33ms = h30;
        return out;
    }

    bool dump_intervals_json(const char* path) const noexcept {
        FILE* fp = nullptr;
        if (fopen_s(&fp, path, "wb") != 0 || fp == nullptr) {
            return false;
        }
        std::fputs("{\"frame_times_ms\":[", fp);
        const std::size_t start = (write_idx_ > Capacity) ? (write_idx_ - Capacity) : 0;
        for (std::size_t i = 0; i < count_; ++i) {
            if (i > 0) std::fputc(',', fp);
            std::fprintf(fp, "%.4f", samples_[(start + i) % Capacity]);
        }
        std::fputs("]}\n", fp);
        std::fclose(fp);
        return true;
    }

private:
    std::array<double, Capacity> samples_{};
    std::size_t write_idx_ = 0;
    std::size_t count_ = 0;
    std::int64_t prev_qpc_ = 0;
    double inv_freq_ms_ = 0.0;
    bool has_prev_ = false;
};

} // namespace win2win::telemetry
"""


def load_intervals_file(path: Path) -> list[float]:
    """Load Present interval stream (ms) from JSON or newline/comma-delimited text."""
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"Empty interval file: {path}")
    if text[0] in "[{":
        data = json.loads(text)
        if isinstance(data, dict):
            for key in ("frame_times_ms", "intervals_ms", "present_ms"):
                if key in data and isinstance(data[key], list):
                    return [float(x) for x in data[key]]
            raise ValueError(f"JSON object in {path} missing 'frame_times_ms' list")
        if isinstance(data, list):
            return [float(x) for x in data]
        raise ValueError(f"Unsupported JSON payload in {path}")

    vals: list[float] = []
    for tok in text.replace(",", "\n").splitlines():
        tok = tok.strip()
        if not tok or tok.startswith("#"):
            continue
        vals.append(float(tok))
    return vals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Real-Time Frame-Pacing Histogram & Hitch Regression Gate."
    )
    parser.add_argument("--baseline", type=Path, help="Baseline x86 Present intervals file (JSON/CSV).")
    parser.add_argument("--candidate", type=Path, help="Candidate x64 Present intervals file (JSON/CSV).")
    parser.add_argument("--max-p99-ratio", type=float, default=1.15, help="Max allowed candidate/baseline p99 ratio.")
    parser.add_argument("--max-hitch-delta", type=int, default=2, help="Max allowed extra >16.67ms hitches.")
    parser.add_argument("--max-hitch-30hz-delta", type=int, default=0, help="Max allowed extra >33.33ms hitches.")
    parser.add_argument("--emit-hpp", type=Path, default=None, help="Write C++20 Present histogram header to path.")
    parser.add_argument("-o", "--out", type=Path, default=None, help="Output path for win2win.frame-pacing.v1 JSON.")
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    args = parser.parse_args(argv)

    if args.emit_hpp is not None:
        args.emit_hpp.parent.mkdir(parents=True, exist_ok=True)
        args.emit_hpp.write_text(emit_present_histogram_hpp(), encoding="utf-8")

    if args.baseline is None or args.candidate is None:
        if args.emit_hpp is not None:
            return 0
        parser.error("Provide --baseline and --candidate (or --emit-hpp).")

    base_vals = load_intervals_file(args.baseline)
    cand_vals = load_intervals_file(args.candidate)
    report = evaluate_frame_pacing_gate(
        base_vals,
        cand_vals,
        max_p99_ratio=args.max_p99_ratio,
        max_hitch_delta=args.max_hitch_delta,
        max_hitch_30hz_delta=args.max_hitch_30hz_delta,
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        b = report["baseline"]
        c = report["candidate"]
        print(
            f"frame_pacing_monitor: passed={report['passed']} "
            f"p50={b['p50_ms']}->{c['p50_ms']}ms "
            f"p99={b['p99_ms']}->{c['p99_ms']}ms (ratio={report['comparison']['p99_ratio']}) "
            f"hitches60={b['hitches_over_16_67ms']}->{c['hitches_over_16_67ms']}"
        )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
