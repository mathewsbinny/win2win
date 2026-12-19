"""Closed-Loop "Profile -> Optimize -> Prove Parity" Engine for Win2Win.

Schema: `win2win.optimize-proof.v1`

Manages clean override storage in `targets/<app>/overrides/<symbol>.cpp`
without ever mutating generated baseline files (so regenerating the codebase
preserves verified overrides).

Runs a Dual Automated Proof Gate on real compiled MSVC x64
(`/W4 /WX /O2 /std:c++20`) baseline vs. candidate implementations:

1. Correctness Gate:
   - Exact bit-for-bit integer/byte-state parity (`CASE_INT`, `CASE_BYTES`).
   - Exact or bounded-ULP IEEE-754 floating-point parity (`CASE_F32`, `CASE_F64`)
     via `--max-ulp N` (default `0` for bit-exact parity).
   - Fails closed (`status = "rejected_correctness"`) and refuses to commit
     the override if ANY test case diverges beyond tolerance, if case sets
     differ, or if zero test cases are reported.

2. Performance Gate (Average p50 + Tail p95/p99 Frame Pacing):
   - Runs deterministic timed benchmark iterations using high-resolution Win32
     `QueryPerformanceCounter` inside the native C++ harness, collecting
     per-iteration microsecond timings (`ITER_US`) for baseline and candidate.
   - Computes `p50`, `p95`, `p99`, `mean`, `min`, `max` latency and speedup
     ratios (`baseline_p50 / candidate_p50`, `baseline_p99 / candidate_p99`).
   - Explicitly REJECTS any candidate that regresses p99 tail latency beyond
     `--max-p99-regression-pct` (default `5.0%`) even if average p50 improved
     (`status = "rejected_p99_regression"`), OR fails to meet
     `--min-p50-speedup` (`status = "rejected_insufficient_speedup"`).

Only commits the candidate to `<overrides_dir>/<symbol>.cpp` when BOTH gates
pass (`status = "accepted"`), emitting `optimize_proof.json`
(`win2win.optimize-proof.v1`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

REPORT_SCHEMA = "win2win.optimize-proof.v1"

IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B

MSVC_X64_FLAGS: tuple[str, ...] = (
    "/nologo",
    "/W4",
    "/WX",
    "/O2",
    "/std:c++20",
    "/EHsc",
)

HARNESS_HEADER_NAME = "win2win_optimize_harness.hpp"
HARNESS_HEADER_SOURCE = r"""#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace win2win_opt {

inline int parse_iterations(int argc, char** argv, int default_iters = 100) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--iterations") == 0) {
            const int v = std::atoi(argv[i + 1]);
            if (v > 0) {
                return v;
            }
        }
    }
    return default_iters;
}

inline void emit_int(const char* name, std::int64_t value) {
    std::printf("CASE_INT %s %lld\n", name, static_cast<long long>(value));
}

inline void emit_u64(const char* name, std::uint64_t value) {
    std::printf("CASE_INT %s 0x%016llx\n", name, static_cast<unsigned long long>(value));
}

inline void emit_f32(const char* name, float value) {
    const std::uint32_t bits = std::bit_cast<std::uint32_t>(value);
    std::printf("CASE_F32 %s 0x%08x\n", name, bits);
}

inline void emit_f64(const char* name, double value) {
    const std::uint64_t bits = std::bit_cast<std::uint64_t>(value);
    std::printf("CASE_F64 %s 0x%016llx\n", name, static_cast<unsigned long long>(bits));
}

inline void emit_bytes(const char* name, const char* hex_str) {
    std::printf("CASE_BYTES %s %s\n", name, hex_str);
}

template <typename Fn>
inline void benchmark_qpc(int iterations, int warmup, Fn&& fn) {
    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    const double inv_freq_us = 1000000.0 / static_cast<double>(freq.QuadPart);

    for (int w = 0; w < warmup; ++w) {
        fn(w);
    }
    for (int i = 0; i < iterations; ++i) {
        LARGE_INTEGER t0{};
        LARGE_INTEGER t1{};
        QueryPerformanceCounter(&t0);
        fn(i);
        QueryPerformanceCounter(&t1);
        const double us = static_cast<double>(t1.QuadPart - t0.QuadPart) * inv_freq_us;
        std::printf("ITER_US %d %.6f\n", i, us);
    }
}

}  // namespace win2win_opt
"""

_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]*$")


# ---------------------------------------------------------------------------
# Exact IEEE-754 ULP Distance Math
# ---------------------------------------------------------------------------


def _to_f32(value: float) -> float:
    """Round a Python float to IEEE-754 binary32."""
    if math.isnan(value):
        return float("nan")
    if math.isinf(value):
        return value
    try:
        return struct.unpack("<f", struct.pack("<f", value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def compute_bits_ulp_distance_f32(bits_a: int, bits_b: int) -> int | None:
    """Compute exact IEEE-754 float32 ULP distance from two uint32 bit patterns."""
    ua = bits_a & 0xFFFFFFFF
    ub = bits_b & 0xFFFFFFFF

    exp_mask = 0x7F800000
    mant_mask = 0x007FFFFF
    abs_mask = 0x7FFFFFFF
    sign_mask = 0x80000000

    a_is_nan = (ua & exp_mask) == exp_mask and (ua & mant_mask) != 0
    b_is_nan = (ub & exp_mask) == exp_mask and (ub & mant_mask) != 0
    if a_is_nan or b_is_nan:
        return None

    a_is_inf = (ua & abs_mask) == exp_mask
    b_is_inf = (ub & abs_mask) == exp_mask
    if a_is_inf or b_is_inf:
        if a_is_inf and b_is_inf and (ua & sign_mask) == (ub & sign_mask):
            return 0
        return None

    ord_a = -(ua & abs_mask) if (ua & sign_mask) else ua
    ord_b = -(ub & abs_mask) if (ub & sign_mask) else ub
    return abs(ord_a - ord_b)


def compute_bits_ulp_distance_f64(bits_a: int, bits_b: int) -> int | None:
    """Compute exact IEEE-754 float64 ULP distance from two uint64 bit patterns."""
    ua = bits_a & 0xFFFFFFFFFFFFFFFF
    ub = bits_b & 0xFFFFFFFFFFFFFFFF

    exp_mask = 0x7FF0000000000000
    mant_mask = 0x000FFFFFFFFFFFFF
    abs_mask = 0x7FFFFFFFFFFFFFFF
    sign_mask = 0x8000000000000000

    a_is_nan = (ua & exp_mask) == exp_mask and (ua & mant_mask) != 0
    b_is_nan = (ub & exp_mask) == exp_mask and (ub & mant_mask) != 0
    if a_is_nan or b_is_nan:
        return None

    a_is_inf = (ua & abs_mask) == exp_mask
    b_is_inf = (ub & abs_mask) == exp_mask
    if a_is_inf or b_is_inf:
        if a_is_inf and b_is_inf and (ua & sign_mask) == (ub & sign_mask):
            return 0
        return None

    ord_a = -(ua & abs_mask) if (ua & sign_mask) else ua
    ord_b = -(ub & abs_mask) if (ub & sign_mask) else ub
    return abs(ord_a - ord_b)


def compute_float_ulp_distance(
    a: float,
    b: float,
    *,
    precision: str = "float32",
) -> int | None:
    """Compute exact IEEE-754 ULP distance between `a` and `b`.

    Args:
        a: First floating-point value.
        b: Second floating-point value.
        precision: `"float32"`/`"f32"`/`"float"` (default) or
            `"float64"`/`"f64"`/`"double"`.

    Returns:
        Non-negative integer ULP distance, or `None` if either value is NaN,
        one is finite and the other infinite, or infinities have opposite signs.
    """
    norm = precision.strip().lower()
    if norm in ("float32", "f32", "float"):
        fa = _to_f32(float(a))
        fb = _to_f32(float(b))
        bits_a = struct.unpack("<I", struct.pack("<f", fa))[0]
        bits_b = struct.unpack("<I", struct.pack("<f", fb))[0]
        return compute_bits_ulp_distance_f32(bits_a, bits_b)
    if norm in ("float64", "f64", "double"):
        bits_a = struct.unpack("<Q", struct.pack("<d", float(a)))[0]
        bits_b = struct.unpack("<Q", struct.pack("<d", float(b)))[0]
        return compute_bits_ulp_distance_f64(bits_a, bits_b)
    raise ValueError(f"Unsupported precision {precision!r}; expected 'float32' or 'float64'")


# ---------------------------------------------------------------------------
# Latency Percentiles
# ---------------------------------------------------------------------------


def _linear_percentile(sorted_vals: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0..100) over a sorted sequence."""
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


def compute_percentiles(samples: Sequence[float]) -> dict[str, Any]:
    """Compute p50, p95, p99, mean, min, max over microsecond timing samples."""
    cleaned = [float(x) for x in samples if math.isfinite(float(x)) and float(x) >= 0.0]
    if not cleaned:
        raise ValueError("samples must contain at least one finite non-negative timing value")
    s = sorted(cleaned)
    return {
        "count": len(s),
        "min_us": round(float(s[0]), 6),
        "max_us": round(float(s[-1]), 6),
        "mean_us": round(float(statistics.fmean(s)), 6),
        "p50_us": round(_linear_percentile(s, 50.0), 6),
        "p95_us": round(_linear_percentile(s, 95.0), 6),
        "p99_us": round(_linear_percentile(s, 99.0), 6),
    }


# ---------------------------------------------------------------------------
# MSVC x64 Discovery, Compilation, and PE Verification
# ---------------------------------------------------------------------------


def find_vcvars64() -> Path | None:
    """Locate MSVC `vcvars64.bat` on Windows."""
    candidates: list[Path] = []
    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not root.is_dir():
            continue
        for year in ("18", "2022", "2019", "2017"):
            for edition in ("Community", "Professional", "Enterprise", "BuildTools", "Preview"):
                candidates.append(
                    root / year / edition / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                )
    for cand in candidates:
        if cand.is_file():
            return cand

    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    if vswhere.is_file():
        try:
            proc = subprocess.run(
                [
                    str(vswhere),
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            install_root = proc.stdout.strip()
            if install_root:
                cand = Path(install_root) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if cand.is_file():
                    return cand
        except OSError:
            pass
    return None


def _inspect_pe_header(exe_path: Path) -> dict[str, Any]:
    """Read Machine and OptionalHeader Magic from a PE binary."""
    data = exe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE binary: {exe_path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 26 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {exe_path}")
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    return {
        "machine": machine,
        "magic": magic,
        "is_x64": machine == IMAGE_FILE_MACHINE_AMD64 and magic == PE32_PLUS_MAGIC,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sanitize_symbol_filename(symbol: str) -> str:
    """Validate and map a symbol name to a safe override filename stem."""
    sym = symbol.strip()
    if not sym or not _SYMBOL_RE.match(sym):
        raise ValueError(f"Invalid symbol name for override storage: {symbol!r}")
    if ".." in sym or "/" in sym or "\\" in sym:
        raise ValueError(f"Symbol name must not contain path separators: {symbol!r}")
    return sym.replace("::", "__").replace(":", "_")


def resolve_override_path(overrides_dir: Path, symbol: str) -> Path:
    """Return the clean override file path `<overrides_dir>/<symbol>.cpp`."""
    safe_stem = _sanitize_symbol_filename(symbol)
    return Path(overrides_dir) / f"{safe_stem}.cpp"


def _compile_msvc_x64(
    *,
    vcvars64: Path,
    impl_cpp: Path,
    harness_cpp: Path,
    exe_path: Path,
    include_dirs: Sequence[Path],
    work_dir: Path,
    label: str,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Compile `[impl_cpp, harness_cpp]` with MSVC x64 `/W4 /WX /O2 /std:c++20`."""
    inc_flags = " ".join(f'/I"{d}"' for d in include_dirs)
    flags_str = " ".join(MSVC_X64_FLAGS)
    obj_dir = work_dir / f"obj_{label}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    bat_path = work_dir / f"build_{label}.bat"
    bat_path.write_text(
        "@echo off\r\n"
        f'call "{vcvars64}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f'cl.exe {flags_str} {inc_flags} /Fo"{obj_dir}\\\\" '
        f'"{impl_cpp}" "{harness_cpp}" /Fe:"{exe_path}"\r\n'
        "exit /b %errorlevel%\r\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["cmd.exe", "/c", str(bat_path)],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0 or not exe_path.is_file():
        return False, output, None
    pe_info = _inspect_pe_header(exe_path)
    if not pe_info["is_x64"]:
        return False, f"Compiled binary is not AMD64 PE32+: {pe_info}", pe_info
    return True, output, pe_info


def _run_benchmark_exe(
    exe_path: Path,
    *,
    iterations: int,
    timeout_s: int = 120,
) -> tuple[bool, dict[str, dict[str, Any]], list[float], str]:
    """Execute a compiled harness binary and parse cases + QPC timings."""
    proc = subprocess.run(
        [str(exe_path), "--iterations", str(iterations)],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stdout + "\n" + proc.stderr).strip()
        return False, {}, [], f"Executable exited with code {proc.returncode}: {err}"

    cases: dict[str, dict[str, Any]] = {}
    timings_us: list[float] = []

    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        tag = parts[0]
        if tag == "CASE_INT" and len(parts) >= 3:
            name = parts[1]
            val_str = parts[2]
            val_int = int(val_str, 0)
            cases[name] = {"kind": "int", "value": val_int, "raw": val_str}
        elif tag == "CASE_F32" and len(parts) >= 3:
            name = parts[1]
            val_str = parts[2]
            if val_str.lower().startswith("0x"):
                bits = int(val_str, 16) & 0xFFFFFFFF
                fval = struct.unpack("<f", struct.pack("<I", bits))[0]
            else:
                fval = _to_f32(float(val_str))
                bits = struct.unpack("<I", struct.pack("<f", fval))[0]
            cases[name] = {"kind": "f32", "bits": bits, "value": fval, "raw": val_str}
        elif tag == "CASE_F64" and len(parts) >= 3:
            name = parts[1]
            val_str = parts[2]
            if val_str.lower().startswith("0x"):
                bits = int(val_str, 16) & 0xFFFFFFFFFFFFFFFF
                fval = struct.unpack("<d", struct.pack("<Q", bits))[0]
            else:
                fval = float(val_str)
                bits = struct.unpack("<Q", struct.pack("<d", fval))[0]
            cases[name] = {"kind": "f64", "bits": bits, "value": fval, "raw": val_str}
        elif tag == "CASE_BYTES" and len(parts) >= 3:
            name = parts[1]
            hex_val = parts[2].lower()
            cases[name] = {"kind": "bytes", "value": hex_val, "raw": hex_val}
        elif tag == "ITER_US" and len(parts) >= 3:
            timings_us.append(float(parts[2]))

    return True, cases, timings_us, ""


# ---------------------------------------------------------------------------
# Dual Automated Proof Gate Evaluation
# ---------------------------------------------------------------------------


def _evaluate_correctness_gate(
    baseline_cases: dict[str, dict[str, Any]],
    candidate_cases: dict[str, dict[str, Any]],
    *,
    max_ulp: int,
) -> dict[str, Any]:
    """Compare baseline vs candidate outputs under exact/ULP parity policy."""
    if not baseline_cases or not candidate_cases:
        return {
            "passed": False,
            "total_cases": 0,
            "passed_cases": 0,
            "failed_cases": 0,
            "max_observed_ulp": None,
            "error": "No correctness cases emitted by baseline and/or candidate harness",
            "cases": [],
        }

    all_names = sorted(set(baseline_cases.keys()) | set(candidate_cases.keys()))
    results: list[dict[str, Any]] = []
    passed_count = 0
    failed_count = 0
    max_observed_ulp = 0
    any_undefined_ulp = False

    for name in all_names:
        b = baseline_cases.get(name)
        c = candidate_cases.get(name)
        if b is None or c is None:
            failed_count += 1
            results.append(
                {
                    "name": name,
                    "kind": (b or c)["kind"],
                    "baseline": None if b is None else b["raw"],
                    "candidate": None if c is None else c["raw"],
                    "ulp_distance": None,
                    "passed": False,
                    "reason": "Case missing in baseline or candidate output",
                }
            )
            continue

        if b["kind"] != c["kind"]:
            failed_count += 1
            results.append(
                {
                    "name": name,
                    "kind": f"{b['kind']}!={c['kind']}",
                    "baseline": b["raw"],
                    "candidate": c["raw"],
                    "ulp_distance": None,
                    "passed": False,
                    "reason": "Case type mismatch between baseline and candidate",
                }
            )
            continue

        kind = b["kind"]
        if kind in ("int", "bytes"):
            ok = b["value"] == c["value"]
            entry: dict[str, Any] = {
                "name": name,
                "kind": kind,
                "baseline": b["raw"],
                "candidate": c["raw"],
                "ulp_distance": 0 if ok else None,
                "passed": ok,
            }
            if not ok:
                entry["reason"] = "Exact bit-for-bit mismatch"
        elif kind == "f32":
            ulp = compute_bits_ulp_distance_f32(b["bits"], c["bits"])
            if ulp is None:
                any_undefined_ulp = True
                ok = False
            else:
                max_observed_ulp = max(max_observed_ulp, ulp)
                ok = ulp <= max_ulp
            entry = {
                "name": name,
                "kind": kind,
                "baseline": f"0x{b['bits']:08x}",
                "candidate": f"0x{c['bits']:08x}",
                "baseline_float": b["value"],
                "candidate_float": c["value"],
                "ulp_distance": ulp,
                "passed": ok,
            }
            if not ok:
                entry["reason"] = f"ULP distance {ulp} exceeds max_ulp={max_ulp}"
        elif kind == "f64":
            ulp = compute_bits_ulp_distance_f64(b["bits"], c["bits"])
            if ulp is None:
                any_undefined_ulp = True
                ok = False
            else:
                max_observed_ulp = max(max_observed_ulp, ulp)
                ok = ulp <= max_ulp
            entry = {
                "name": name,
                "kind": kind,
                "baseline": f"0x{b['bits']:016x}",
                "candidate": f"0x{c['bits']:016x}",
                "baseline_float": b["value"],
                "candidate_float": c["value"],
                "ulp_distance": ulp,
                "passed": ok,
            }
            if not ok:
                entry["reason"] = f"ULP distance {ulp} exceeds max_ulp={max_ulp}"
        else:
            ok = False
            entry = {
                "name": name,
                "kind": kind,
                "baseline": b["raw"],
                "candidate": c["raw"],
                "ulp_distance": None,
                "passed": False,
                "reason": f"Unsupported case kind: {kind}",
            }

        if ok:
            passed_count += 1
        else:
            failed_count += 1
        results.append(entry)

    return {
        "passed": failed_count == 0 and passed_count > 0,
        "total_cases": len(all_names),
        "passed_cases": passed_count,
        "failed_cases": failed_count,
        "max_observed_ulp": None if any_undefined_ulp else max_observed_ulp,
        "cases": results,
    }


def _evaluate_performance_gate(
    baseline_timings_us: Sequence[float],
    candidate_timings_us: Sequence[float],
    *,
    min_p50_speedup: float,
    max_p99_regression_pct: float,
) -> dict[str, Any]:
    """Evaluate p50 speedup and p99 tail-latency regression gate."""
    base_stats = compute_percentiles(baseline_timings_us)
    cand_stats = compute_percentiles(candidate_timings_us)

    eps = 1e-9
    base_p50 = max(base_stats["p50_us"], eps)
    cand_p50 = max(cand_stats["p50_us"], eps)
    base_p95 = max(base_stats["p95_us"], eps)
    cand_p95 = max(cand_stats["p95_us"], eps)
    base_p99 = max(base_stats["p99_us"], eps)
    cand_p99 = max(cand_stats["p99_us"], eps)
    base_mean = max(base_stats["mean_us"], eps)
    cand_mean = max(cand_stats["mean_us"], eps)

    p50_speedup = base_p50 / cand_p50
    p95_speedup = base_p95 / cand_p95
    p99_speedup = base_p99 / cand_p99
    mean_speedup = base_mean / cand_mean
    p99_regression_pct = ((cand_p99 - base_p99) / base_p99) * 100.0

    p99_passed = p99_regression_pct <= max_p99_regression_pct
    p50_passed = p50_speedup >= min_p50_speedup

    return {
        "passed": p99_passed and p50_passed,
        "p50_passed": p50_passed,
        "p99_passed": p99_passed,
        "baseline_us": base_stats,
        "candidate_us": cand_stats,
        "p50_speedup": round(p50_speedup, 4),
        "p95_speedup": round(p95_speedup, 4),
        "p99_speedup": round(p99_speedup, 4),
        "mean_speedup": round(mean_speedup, 4),
        "p99_regression_pct": round(p99_regression_pct, 4),
    }


def _write_report(report: dict[str, Any], report_out: Path | None) -> None:
    if report_out is None:
        return
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Public API: Closed-Loop Prove-and-Apply Engine
# ---------------------------------------------------------------------------


def prove_and_apply_optimization(
    *,
    baseline_cpp: str | Path,
    candidate_cpp: str | Path,
    harness_cpp: str | Path,
    overrides_dir: str | Path,
    symbol: str,
    max_ulp: int = 0,
    min_p50_speedup: float = 1.05,
    max_p99_regression_pct: float = 5.0,
    iterations: int = 100,
    report_out: str | Path | None = None,
    include_dirs: Sequence[str | Path] = (),
) -> dict[str, Any]:
    """Compile baseline & candidate with MSVC x64, run Dual Proof Gate, and
    commit `overrides/<symbol>.cpp` ONLY if both gates pass.

    Returns a `win2win.optimize-proof.v1` report dictionary.
    """
    if max_ulp < 0:
        raise ValueError(f"max_ulp must be >= 0, got {max_ulp}")
    if iterations <= 0:
        raise ValueError(f"iterations must be > 0, got {iterations}")

    baseline_path = Path(baseline_cpp).resolve()
    candidate_path = Path(candidate_cpp).resolve()
    harness_path = Path(harness_cpp).resolve()
    overrides_path = Path(overrides_dir).resolve()
    override_target = resolve_override_path(overrides_path, symbol)
    report_path = Path(report_out).resolve() if report_out is not None else None

    for label, p in (
        ("baseline_cpp", baseline_path),
        ("candidate_cpp", candidate_path),
        ("harness_cpp", harness_path),
    ):
        if not p.is_file():
            raise FileNotFoundError(f"{label} not found: {p}")

    vcvars64 = find_vcvars64()
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "symbol": symbol,
        "status": "rejected_toolchain_unavailable",
        "accepted": False,
        "reason": "",
        "compiler": {
            "toolchain": "msvc_x64",
            "vcvars64": str(vcvars64) if vcvars64 else None,
            "flags": list(MSVC_X64_FLAGS),
            "baseline_pe": None,
            "candidate_pe": None,
        },
        "inputs": {
            "baseline_cpp": str(baseline_path),
            "candidate_cpp": str(candidate_path),
            "harness_cpp": str(harness_path),
            "baseline_sha256": _sha256_file(baseline_path),
            "candidate_sha256": _sha256_file(candidate_path),
        },
        "policy": {
            "max_ulp": int(max_ulp),
            "min_p50_speedup": float(min_p50_speedup),
            "max_p99_regression_pct": float(max_p99_regression_pct),
            "iterations": int(iterations),
        },
        "correctness_gate": None,
        "performance_gate": None,
        "override": {
            "committed": False,
            "overrides_dir": str(overrides_path),
            "override_path": str(override_target),
            "override_sha256": None,
        },
    }

    if vcvars64 is None:
        report["reason"] = "MSVC x64 vcvars64.bat not found; cannot prove optimization"
        _write_report(report, report_path)
        return report

    with tempfile.TemporaryDirectory(prefix="win2win_closed_loop_opt_") as tmp:
        work_dir = Path(tmp)
        (work_dir / HARNESS_HEADER_NAME).write_text(HARNESS_HEADER_SOURCE, encoding="utf-8")

        inc_list: list[Path] = [
            work_dir,
            baseline_path.parent,
            candidate_path.parent,
            harness_path.parent,
            *(Path(d).resolve() for d in include_dirs),
        ]
        # Deduplicate while preserving order
        dedup_incs: list[Path] = list(dict.fromkeys(inc_list))

        base_exe = work_dir / "baseline_x64.exe"
        cand_exe = work_dir / "candidate_x64.exe"

        ok_base, base_log, base_pe = _compile_msvc_x64(
            vcvars64=vcvars64,
            impl_cpp=baseline_path,
            harness_cpp=harness_path,
            exe_path=base_exe,
            include_dirs=dedup_incs,
            work_dir=work_dir,
            label="baseline",
        )
        report["compiler"]["baseline_pe"] = base_pe
        if not ok_base:
            report["status"] = "rejected_compile_error"
            report["reason"] = f"Baseline MSVC x64 compilation failed: {base_log}"
            _write_report(report, report_path)
            return report

        ok_cand, cand_log, cand_pe = _compile_msvc_x64(
            vcvars64=vcvars64,
            impl_cpp=candidate_path,
            harness_cpp=harness_path,
            exe_path=cand_exe,
            include_dirs=dedup_incs,
            work_dir=work_dir,
            label="candidate",
        )
        report["compiler"]["candidate_pe"] = cand_pe
        if not ok_cand:
            report["status"] = "rejected_compile_error"
            report["reason"] = f"Candidate MSVC x64 compilation failed: {cand_log}"
            _write_report(report, report_path)
            return report

        base_run_ok, base_cases, base_timings, base_err = _run_benchmark_exe(
            base_exe, iterations=iterations
        )
        if not base_run_ok:
            report["status"] = "rejected_runtime_error"
            report["reason"] = f"Baseline harness execution failed: {base_err}"
            _write_report(report, report_path)
            return report

        cand_run_ok, cand_cases, cand_timings, cand_err = _run_benchmark_exe(
            cand_exe, iterations=iterations
        )
        if not cand_run_ok:
            report["status"] = "rejected_runtime_error"
            report["reason"] = f"Candidate harness execution failed: {cand_err}"
            _write_report(report, report_path)
            return report

        # Gate 1: Correctness Gate (fail closed)
        correctness = _evaluate_correctness_gate(base_cases, cand_cases, max_ulp=max_ulp)
        report["correctness_gate"] = correctness

        # Still compute performance stats if timings are present so the report
        # is maximally informative even when correctness fails.
        if base_timings and cand_timings:
            perf = _evaluate_performance_gate(
                base_timings,
                cand_timings,
                min_p50_speedup=min_p50_speedup,
                max_p99_regression_pct=max_p99_regression_pct,
            )
            report["performance_gate"] = perf
        else:
            perf = None

        if not correctness["passed"]:
            report["status"] = "rejected_correctness"
            report["reason"] = (
                f"Correctness gate failed: {correctness['failed_cases']}/"
                f"{correctness['total_cases']} case(s) diverged beyond max_ulp={max_ulp}."
            )
            _write_report(report, report_path)
            return report

        # Gate 2: Performance Gate (p99 tail pacing + p50 speedup)
        if perf is None:
            report["status"] = "rejected_benchmark_error"
            report["reason"] = "No ITER_US timing samples emitted by baseline and/or candidate."
            _write_report(report, report_path)
            return report

        if not perf["p99_passed"]:
            report["status"] = "rejected_p99_regression"
            report["reason"] = (
                f"p99 tail latency regressed by {perf['p99_regression_pct']:.2f}% "
                f"(max allowed {max_p99_regression_pct:.2f}%); override refused."
            )
            _write_report(report, report_path)
            return report

        if not perf["p50_passed"]:
            report["status"] = "rejected_insufficient_speedup"
            report["reason"] = (
                f"p50 speedup {perf['p50_speedup']:.3f}x is below required "
                f"min_p50_speedup={min_p50_speedup:.3f}x; override refused."
            )
            _write_report(report, report_path)
            return report

        # Both gates passed -> commit clean override without touching baseline
        overrides_path.mkdir(parents=True, exist_ok=True)
        tmp_override = overrides_path / f".{override_target.name}.tmp"
        shutil.copyfile(candidate_path, tmp_override)
        os.replace(tmp_override, override_target)

        report["status"] = "accepted"
        report["accepted"] = True
        report["reason"] = (
            f"Dual proof gate passed (max_observed_ulp={correctness['max_observed_ulp']}, "
            f"p50_speedup={perf['p50_speedup']:.3f}x, p99_speedup={perf['p99_speedup']:.3f}x); "
            f"override committed to {override_target}."
        )
        report["override"]["committed"] = True
        report["override"]["override_sha256"] = _sha256_file(override_target)

        _write_report(report, report_path)
        return report


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="closed_loop_optimizer",
        description=(
            'Win2Win Closed-Loop "Profile -> Optimize -> Prove Parity" Engine '
            f"({REPORT_SCHEMA}). Compiles baseline and candidate C++20 implementations "
            "with MSVC x64 (/W4 /WX /O2 /std:c++20), enforces Correctness (bit-exact "
            "or bounded-ULP) + Performance (p50 speedup & p99 tail-latency) gates, "
            "and commits verified overrides to <overrides-dir>/<symbol>.cpp."
        ),
    )
    parser.add_argument(
        "--baseline-cpp",
        required=True,
        help="Path to the generated baseline C++ implementation file (never modified).",
    )
    parser.add_argument(
        "--candidate-cpp",
        required=True,
        help="Path to the candidate optimized C++ implementation file.",
    )
    parser.add_argument(
        "--harness-cpp",
        required=True,
        help="Path to the C++20 correctness + QPC benchmark harness.",
    )
    parser.add_argument(
        "--overrides-dir",
        required=True,
        help="Directory where verified overrides are stored (<overrides-dir>/<symbol>.cpp).",
    )
    parser.add_argument(
        "--symbol",
        required=True,
        help="Target symbol name for the override file.",
    )
    parser.add_argument(
        "--max-ulp",
        type=int,
        default=0,
        help="Maximum allowed IEEE-754 ULP distance for float/double outputs (default: 0).",
    )
    parser.add_argument(
        "--min-p50-speedup",
        type=float,
        default=1.05,
        help="Minimum required baseline_p50 / candidate_p50 speedup ratio (default: 1.05).",
    )
    parser.add_argument(
        "--max-p99-regression-pct",
        type=float,
        default=5.0,
        help="Maximum allowed p99 tail-latency regression percentage (default: 5.0).",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=100,
        help="Number of timed QPC benchmark iterations (default: 100).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path to write the win2win.optimize-proof.v1 JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    report = prove_and_apply_optimization(
        baseline_cpp=args.baseline_cpp,
        candidate_cpp=args.candidate_cpp,
        harness_cpp=args.harness_cpp,
        overrides_dir=args.overrides_dir,
        symbol=args.symbol,
        max_ulp=args.max_ulp,
        min_p50_speedup=args.min_p50_speedup,
        max_p99_regression_pct=args.max_p99_regression_pct,
        iterations=args.iterations,
        report_out=args.report_out,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
