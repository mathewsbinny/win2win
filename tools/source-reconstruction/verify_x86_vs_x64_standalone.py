#!/usr/bin/env python3
"""Full-Program x86-vs-x64 Standalone Parity & Performance Oracle for Win2Win.

Builds BOTH a standalone Win32 PE32 `.exe` (via `build_standalone_win32.py`)
AND a standalone Native AMD64 PE32+ `.exe` (via `build_standalone_x64.py`) from
the exact same multi-module C++ corpus, runs both across `--launches` fresh
native OS processes, and verifies:

1. Exact PE Architecture Proof:
   - Win32 PE32 x86: `Machine=0x014c`, `Magic=0x10b`
   - Native AMD64 PE32+: `Machine=0x8664`, `Magic=0x20b`, `HIGHENTROPYVA=true`,
     `ptr_size=8`, `above_4gb_verified=true`
2. 100% Deterministic Parity:
   - Both executables pass `N/N` fresh launches with identical per-target stdout
     SHA-256 checksums, matching `modules`, `functions`, `probe_entry_vas`,
     `probes_executed`, and `direct_calls_executed`, plus `state_checksum`
     comparison.
3. Launch Timing & `p50`/`p95`/`p99` Comparison:
   - Measures fresh-process wall-clock latency for Win32 vs Win64 and emits a
     `win2win.x86-vs-x64-standalone-parity.v1` JSON receipt.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Sequence

SRC_RECON_DIR = Path(__file__).resolve().parent
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

import build_standalone_win32 as bs32  # noqa: E402
import build_standalone_x64 as bs64  # noqa: E402
import direct_call_linker as dcl  # noqa: E402

SCHEMA_VERSION = "win2win.x86-vs-x64-standalone-parity.v1"
WIN32_BUILDER_SCRIPT = SRC_RECON_DIR / "build_standalone_win32.py"
X64_BUILDER_SCRIPT = SRC_RECON_DIR / "build_standalone_x64.py"


def _percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0..100) from a non-empty sorted sequence."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(sorted_values[lo])
    frac = rank - lo
    return float(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac)


def summarize_latencies_ms(samples_ms: Sequence[float]) -> dict[str, Any]:
    """Return min/mean/p50/p95/p99/max latency summary in milliseconds."""
    ordered = sorted(float(x) for x in samples_ms)
    if not ordered:
        return {
            "count": 0,
            "min_ms": 0.0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
            "samples_ms": [],
        }
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 3),
        "mean_ms": round(sum(ordered) / len(ordered), 3),
        "p50_ms": round(_percentile(ordered, 50.0), 3),
        "p95_ms": round(_percentile(ordered, 95.0), 3),
        "p99_ms": round(_percentile(ordered, 99.0), 3),
        "max_ms": round(ordered[-1], 3),
        "samples_ms": [round(float(x), 3) for x in samples_ms],
    }


def _parse_win32_telemetry(stdout: str) -> dict[str, Any]:
    m = bs32._TELEMETRY_LINE_RE.search(stdout)
    if not m:
        raise RuntimeError(f"Win32 executable did not emit WIN2WIN_STANDALONE_OK:\n{stdout}")
    return {
        "modules": int(m.group("modules")),
        "functions": int(m.group("functions")),
        "probes_executed": int(m.group("probes")),
        "direct_calls_executed": int(m.group("direct_calls")),
        "iat_bridged_calls_executed": int(m.group("iat_bridged") or 0),
        "external_stub_calls_executed": int(m.group("external_stubs")),
        "win32_api_calls_executed": int(m.group("win32_api_calls")),
        "state_checksum": f"0x{m.group('state_checksum').upper()}",
    }


def _parse_x64_telemetry(stdout: str) -> dict[str, Any]:
    m = bs64._TELEMETRY_LINE_RE.search(stdout)
    if not m:
        raise RuntimeError(f"Win64 executable did not emit WIN2WIN_STANDALONE_X64_OK:\n{stdout}")
    return {
        "ptr_size": int(m.group("ptr_size")),
        "above_4gb_verified": m.group("above_4gb") == "1",
        "modules": int(m.group("modules")),
        "functions": int(m.group("functions")),
        "probes_executed": int(m.group("probes")),
        "direct_calls_executed": int(m.group("direct_calls")),
        "iat_bridged_calls_executed": int(m.group("iat_bridged") or 0),
        "external_stub_calls_executed": int(m.group("external_stubs")),
        "win64_api_calls_executed": int(m.group("win64_api_calls")),
        "state_checksum": f"0x{m.group('state_checksum').upper()}",
    }


def _run_timed_launches(
    exe_path: Path,
    launches: int,
    arch: str,
) -> dict[str, Any]:
    """Run `exe_path` across `launches` fresh processes, timing each launch and checking determinism."""
    if launches < 1:
        raise ValueError(f"--launches must be >= 1, got {launches}")

    samples_ms: list[float] = []
    checksums: list[str] = []
    exit_codes: list[int] = []
    sample_stdout = ""
    parsed_telemetry: dict[str, Any] | None = None

    for idx in range(launches):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(exe_path)],
            cwd=exe_path.parent,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        samples_ms.append(elapsed_ms)
        exit_codes.append(proc.returncode)

        if proc.returncode != 0:
            raise RuntimeError(
                f"{arch} timed launch {idx + 1}/{launches} failed (rc={proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )

        digest = hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()
        checksums.append(digest)
        if idx == 0:
            sample_stdout = proc.stdout.strip()
            parsed_telemetry = (
                _parse_win32_telemetry(proc.stdout)
                if arch == "win32"
                else _parse_x64_telemetry(proc.stdout)
            )

    unique_checksums = sorted(set(checksums))
    deterministic = len(unique_checksums) == 1 and all(code == 0 for code in exit_codes)
    if not deterministic:
        raise RuntimeError(
            f"{arch} non-deterministic output across {launches} timed launches: "
            f"unique_checksums={unique_checksums}"
        )

    return {
        "launches_requested": launches,
        "launches_passed": launches,
        "deterministic": True,
        "output_sha256": unique_checksums[0],
        "sample_stdout": sample_stdout,
        "telemetry": parsed_telemetry or {},
        "latency_ms": summarize_latencies_ms(samples_ms),
    }


def _invoke_builder(
    script_path: Path,
    module_dirs: Sequence[Path],
    out_dir: Path,
    exe_name: str,
    launches: int,
    iat_pe: Path | None,
    entry_vas: Sequence[str] | None,
    max_auto_probes: int,
    compile_batch_size: int,
) -> None:
    """Invoke a standalone builder script (`build_standalone_win32.py` or `build_standalone_x64.py`)."""
    cmd: list[str] = [
        sys.executable,
        "-B",
        str(script_path),
        "--profiles",
        *[str(d) for d in module_dirs],
        "--out-dir",
        str(out_dir),
        "--exe-name",
        exe_name,
        "--launches",
        str(launches),
        "--max-auto-probes",
        str(max_auto_probes),
        "--compile-batch-size",
        str(compile_batch_size),
    ]
    if iat_pe is not None:
        cmd.extend(["--iat-pe", str(iat_pe)])
    if entry_vas:
        for va in entry_vas:
            cmd.extend(["--entry-va", va])

    proc = subprocess.run(
        cmd,
        cwd=SRC_RECON_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{script_path.name} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\n"
            f"STDERR:\n{proc.stderr}"
        )


def _safe_ratio(numerator: float, denominator: float) -> float | None:
    if denominator <= 0.0:
        return None
    return round(numerator / denominator, 4)


def verify_x86_vs_x64_standalone(
    module_dirs: Sequence[Path],
    out_dir: Path,
    launches: int = 10,
    iat_pe: Path | None = None,
    entry_vas: Sequence[str] | None = None,
    max_auto_probes: int = 32,
    compile_batch_size: int = 40,
    win32_exe_name: str = "win2win_standalone_x86.exe",
    x64_exe_name: str = "win2win_standalone_x64.exe",
    strict_state_checksum: bool = False,
) -> dict[str, Any]:
    """Build Win32 PE32 and Win64 PE32+ standalones on `module_dirs` and compare parity + latency."""
    if not module_dirs:
        raise ValueError("module_dirs must be non-empty")
    if launches < 1:
        raise ValueError(f"launches must be >= 1, got {launches}")

    resolved_dirs = [Path(d).resolve() for d in module_dirs]
    out_path = Path(out_dir).resolve()
    win32_dir = out_path / "win32"
    win64_dir = out_path / "win64"
    win32_dir.mkdir(parents=True, exist_ok=True)
    win64_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build standalone Win32 PE32 x86 executable
    _invoke_builder(
        script_path=WIN32_BUILDER_SCRIPT,
        module_dirs=resolved_dirs,
        out_dir=win32_dir,
        exe_name=win32_exe_name,
        launches=launches,
        iat_pe=iat_pe,
        entry_vas=entry_vas,
        max_auto_probes=max_auto_probes,
        compile_batch_size=compile_batch_size,
    )

    # 2. Build standalone Native AMD64 PE32+ executable on the exact same module list
    _invoke_builder(
        script_path=X64_BUILDER_SCRIPT,
        module_dirs=resolved_dirs,
        out_dir=win64_dir,
        exe_name=x64_exe_name,
        launches=launches,
        iat_pe=iat_pe,
        entry_vas=entry_vas,
        max_auto_probes=max_auto_probes,
        compile_batch_size=compile_batch_size,
    )

    win32_receipt_path = win32_dir / "standalone_win32_build.json"
    x64_receipt_path = win64_dir / "standalone_x64_build.json"
    win32_receipt = json.loads(win32_receipt_path.read_text(encoding="utf-8"))
    x64_receipt = json.loads(x64_receipt_path.read_text(encoding="utf-8"))

    win32_exe = Path(win32_receipt["exe_path"])
    x64_exe = Path(x64_receipt["exe_path"])

    # 3. Independent PE header verification
    win32_pe = bs32.verify_pe32_x86(win32_exe)
    x64_pe = bs64.verify_pe32_plus_x64(x64_exe)

    # 4. Timed deterministic launches for both architectures
    win32_timed = _run_timed_launches(win32_exe, launches=launches, arch="win32")
    x64_timed = _run_timed_launches(x64_exe, launches=launches, arch="win64")

    win32_tel = win32_timed["telemetry"]
    x64_tel = x64_timed["telemetry"]

    # 5. Parity checks
    pe_architecture_ok = (
        bool(win32_pe.get("valid_pe32_x86"))
        and win32_pe.get("machine_int") == bs32.PE_MACHINE_I386
        and win32_pe.get("magic_int") == bs32.PE32_OPT_MAGIC
        and bool(x64_pe.get("valid_pe32_plus_x64"))
        and x64_pe.get("machine_int") == bs64.PE_MACHINE_AMD64
        and x64_pe.get("magic_int") == bs64.PE32_PLUS_OPT_MAGIC
        and bool(x64_pe.get("high_entropy_va"))
    )
    x64_ptr_size = int(x64_tel.get("ptr_size", 0))
    above_4gb_verified = bool(x64_tel.get("above_4gb_verified", False))

    win32_modules = list(win32_receipt.get("modules", []))
    x64_modules = list(x64_receipt.get("modules", []))
    modules_match = win32_modules == x64_modules

    win32_functions = int(win32_receipt.get("total_linked_functions", -1))
    x64_functions = int(x64_receipt.get("total_linked_functions", -2))
    functions_match = (
        win32_functions == x64_functions
        and int(win32_tel.get("functions", -1)) == win32_functions
        and int(x64_tel.get("functions", -2)) == x64_functions
    )

    adaptable_functions_match = int(win32_receipt.get("adaptable_functions", -1)) == int(
        x64_receipt.get("adaptable_functions", -2)
    )
    probe_entry_vas_match = list(win32_receipt.get("probe_entry_vas", [])) == list(
        x64_receipt.get("probe_entry_vas", [])
    )

    win32_probes = int(win32_tel.get("probes_executed", -1))
    x64_probes = int(x64_tel.get("probes_executed", -2))
    probes_executed_match = win32_probes == x64_probes

    win32_direct = int(win32_tel.get("direct_calls_executed", -1))
    x64_direct = int(x64_tel.get("direct_calls_executed", -2))
    direct_calls_executed_match = win32_direct == x64_direct

    iat_bridged_calls_executed_match = int(
        win32_tel.get("iat_bridged_calls_executed", -1)
    ) == int(x64_tel.get("iat_bridged_calls_executed", -2))
    external_stub_calls_executed_match = int(
        win32_tel.get("external_stub_calls_executed", -1)
    ) == int(x64_tel.get("external_stub_calls_executed", -2))

    state_checksum_win32 = str(win32_tel.get("state_checksum", ""))
    state_checksum_x64 = str(x64_tel.get("state_checksum", ""))
    state_checksum_match = bool(state_checksum_win32) and (
        state_checksum_win32 == state_checksum_x64
    )

    win32_build_sha = str(win32_receipt.get("verification", {}).get("output_sha256", ""))
    x64_build_sha = str(x64_receipt.get("verification", {}).get("output_sha256", ""))
    win32_deterministic = (
        bool(win32_receipt.get("verification", {}).get("deterministic"))
        and bool(win32_timed["deterministic"])
        and win32_build_sha == win32_timed["output_sha256"]
    )
    x64_deterministic = (
        bool(x64_receipt.get("verification", {}).get("deterministic"))
        and bool(x64_timed["deterministic"])
        and x64_build_sha == x64_timed["output_sha256"]
    )
    both_deterministic = win32_deterministic and x64_deterministic

    failures: list[str] = []
    if not pe_architecture_ok:
        failures.append("PE architecture verification failed (expected PE32 0x014c/0x10b vs PE32+ 0x8664/0x20b HIGHENTROPYVA)")
    if x64_ptr_size != 8:
        failures.append(f"Expected x64 ptr_size == 8, got {x64_ptr_size}")
    if not above_4gb_verified:
        failures.append("Expected x64 above_4gb_verified == True")
    if not modules_match:
        failures.append(f"Module list mismatch: win32={len(win32_modules)} vs x64={len(x64_modules)}")
    if not functions_match:
        failures.append(f"Linked function count mismatch: win32={win32_functions} vs x64={x64_functions}")
    if not probe_entry_vas_match:
        failures.append("Probe entry VA list mismatch between Win32 and Win64")
    if not probes_executed_match:
        failures.append(f"probes_executed mismatch: win32={win32_probes} vs x64={x64_probes}")
    if not direct_calls_executed_match:
        failures.append(f"direct_calls_executed mismatch: win32={win32_direct} vs x64={x64_direct}")
    if not both_deterministic:
        failures.append(
            f"Determinism check failed: win32={win32_deterministic}, x64={x64_deterministic}"
        )
    if strict_state_checksum and not state_checksum_match:
        failures.append(
            f"state_checksum mismatch: win32={state_checksum_win32} vs x64={state_checksum_x64}"
        )

    parity_passed = len(failures) == 0

    w32_lat = win32_timed["latency_ms"]
    x64_lat = x64_timed["latency_ms"]

    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "parity_passed": parity_passed,
        "out_dir": str(out_path),
        "launches_requested": launches,
        "module_count": len(win32_modules),
        "modules": win32_modules,
        "functions": win32_functions,
        "probes_executed": win32_probes,
        "direct_calls_executed": win32_direct,
        "deterministic": both_deterministic,
        "above_4gb_verified": above_4gb_verified,
        "x64_ptr_size": x64_ptr_size,
        "win32_pe": win32_pe,
        "x64_pe": x64_pe,
        "win32": {
            "exe_path": str(win32_exe),
            "receipt_path": str(win32_receipt_path),
            "compile_seconds": win32_receipt.get("compile_seconds"),
            "compiler_warnings": win32_receipt.get("compiler_warnings"),
            "launches_passed": win32_timed["launches_passed"],
            "deterministic": win32_deterministic,
            "output_sha256": win32_timed["output_sha256"],
            "sample_stdout": win32_timed["sample_stdout"],
            "telemetry": win32_tel,
            "latency_ms": w32_lat,
        },
        "x64": {
            "exe_path": str(x64_exe),
            "receipt_path": str(x64_receipt_path),
            "widened_src_dir": x64_receipt.get("widened_src_dir"),
            "compile_seconds": x64_receipt.get("compile_seconds"),
            "compiler_warnings": x64_receipt.get("compiler_warnings"),
            "widening": x64_receipt.get("widening", {}),
            "launches_passed": x64_timed["launches_passed"],
            "deterministic": x64_deterministic,
            "output_sha256": x64_timed["output_sha256"],
            "sample_stdout": x64_timed["sample_stdout"],
            "telemetry": x64_tel,
            "latency_ms": x64_lat,
        },
        "parity": {
            "pe_architecture_ok": pe_architecture_ok,
            "modules_match": modules_match,
            "functions_match": functions_match,
            "adaptable_functions_match": adaptable_functions_match,
            "probe_entry_vas_match": probe_entry_vas_match,
            "probes_executed_match": probes_executed_match,
            "direct_calls_executed_match": direct_calls_executed_match,
            "iat_bridged_calls_executed_match": iat_bridged_calls_executed_match,
            "external_stub_calls_executed_match": external_stub_calls_executed_match,
            "state_checksum_match": state_checksum_match,
            "state_checksum_win32": state_checksum_win32,
            "state_checksum_x64": state_checksum_x64,
            "both_deterministic": both_deterministic,
            "above_4gb_verified": above_4gb_verified,
            "x64_ptr_size": x64_ptr_size,
            "failures": failures,
        },
        "latency_comparison": {
            "win32_ms": w32_lat,
            "x64_ms": x64_lat,
            "x64_vs_x86_p50_ratio": _safe_ratio(x64_lat["p50_ms"], w32_lat["p50_ms"]),
            "x64_vs_x86_p95_ratio": _safe_ratio(x64_lat["p95_ms"], w32_lat["p95_ms"]),
            "x64_vs_x86_p99_ratio": _safe_ratio(x64_lat["p99_ms"], w32_lat["p99_ms"]),
            "x64_vs_x86_mean_ratio": _safe_ratio(x64_lat["mean_ms"], w32_lat["mean_ms"]),
            "p50_delta_ms": round(x64_lat["p50_ms"] - w32_lat["p50_ms"], 3),
            "compile_seconds_win32": win32_receipt.get("compile_seconds"),
            "compile_seconds_x64": x64_receipt.get("compile_seconds"),
        },
    }

    receipt_path = out_path / "x86_vs_x64_standalone_parity.json"
    receipt_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def _discover_all_profile_dirs(profiles_dir: Path) -> list[Path]:
    root = Path(profiles_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Profiles directory not found: {profiles_dir}")
    dirs: list[Path] = []
    for cand in sorted(p for p in root.iterdir() if p.is_dir()):
        if any(cand.glob("*.hpp")) or any(cand.glob("*.cpp")):
            dirs.append(cand.resolve())
    return dirs


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build both standalone Win32 PE32 (.exe) and Native AMD64 PE32+ (.exe) "
            "from the exact same module corpus, verify parity, and compare launch latency."
        )
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        metavar="PROFILE_DIR",
        help="Profile directories (or names under --profiles-dir) to build and compare.",
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=dcl.DEFAULT_PROFILES_ROOT,
        help="Root directory containing reconstructed profile subdirectories.",
    )
    parser.add_argument(
        "--include-modules",
        nargs="+",
        metavar="MODULE_NAME",
        help="Module names under --profiles-dir to include.",
    )
    parser.add_argument(
        "--exclude-modules",
        nargs="+",
        metavar="MODULE_NAME",
        default=None,
        help="Module names to exclude from auto-discovery or explicit lists.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory; Win32 builds in <out-dir>/win32/ and Win64 in <out-dir>/win64/.",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native launches per architecture (default: 10).",
    )
    parser.add_argument(
        "--iat-pe",
        type=Path,
        default=None,
        help="Optional PE32 executable for IAT slot / FF 25 thunk resolution.",
    )
    parser.add_argument(
        "--entry-va",
        action="append",
        dest="entry_vas",
        help="Optional hex VA to invoke as an explicit entry point (may be repeated).",
    )
    parser.add_argument(
        "--max-auto-probes",
        type=int,
        default=32,
        help="Max auto-selected direct-calling entry functions when --entry-va is omitted.",
    )
    parser.add_argument(
        "--compile-batch-size",
        type=int,
        default=40,
        help="Max translation units per MSVC /MP cl.exe batch (default: 40).",
    )
    parser.add_argument(
        "--win32-exe-name",
        type=str,
        default="win2win_standalone_x86.exe",
        help="Output Win32 PE32 executable filename.",
    )
    parser.add_argument(
        "--x64-exe-name",
        type=str,
        default="win2win_standalone_x64.exe",
        help="Output Win64 AMD64 PE32+ executable filename.",
    )
    parser.add_argument(
        "--strict-state-checksum",
        action="store_true",
        help="Fail parity if Win32 and Win64 state_checksum values differ.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional additional path to write win2win.x86-vs-x64-standalone-parity.v1 JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    specs: list[str] = []
    if args.profiles:
        specs.extend(args.profiles)
    if args.include_modules:
        specs.extend(args.include_modules)

    if specs:
        module_dirs = dcl._resolve_module_dirs(specs, args.profiles_dir)
    else:
        module_dirs = _discover_all_profile_dirs(args.profiles_dir)
        if not module_dirs:
            parser.error(
                f"No profile subdirectories found under {args.profiles_dir}. "
                "Specify --profiles, --include-modules, or a populated --profiles-dir."
            )

    if args.exclude_modules:
        excluded_set = set(args.exclude_modules)
        module_dirs = [d for d in module_dirs if d.name not in excluded_set]
        if not module_dirs:
            parser.error("All discovered modules were excluded via --exclude-modules.")

    report = verify_x86_vs_x64_standalone(
        module_dirs=module_dirs,
        out_dir=args.out_dir,
        launches=args.launches,
        iat_pe=args.iat_pe,
        entry_vas=args.entry_vas,
        max_auto_probes=args.max_auto_probes,
        compile_batch_size=args.compile_batch_size,
        win32_exe_name=args.win32_exe_name,
        x64_exe_name=args.x64_exe_name,
        strict_state_checksum=args.strict_state_checksum,
    )

    payload = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if report["parity_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
