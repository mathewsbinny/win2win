#!/usr/bin/env python3
"""Win2Win Unified CLI.

Zero-dependency entry point for checking reconstruction status, running
conversions, bisecting hybrid hooks, verifying provenance, and invoking
Win2Win analysis/verification tools.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Sequence

__version__ = "0.1.0"

REPO_ROOT = Path(__file__).resolve().parent
TOOLS_DIR = REPO_ROOT / "tools" / "source-reconstruction"
DEFAULT_PROFILES_DIR = TOOLS_DIR / "profiles"
DEFAULT_HOOKS_MANIFEST = TOOLS_DIR / "hybrid_loader" / "bfbc2_hooks.json"
DEFAULT_TOTAL_TARGET = 98358
DEFAULT_TOP_BLOCKERS = 3
STATUS_SCHEMA = "win2win.status.v1"

# Ordered command metadata for --help and dispatch.
# Tuple: (command_name, relative_script_path_or_None, one_line_description)
COMMANDS: tuple[tuple[str, str | None, str], ...] = (
    (
        "status",
        None,
        "Show reconstruction coverage, profile/hook counts, and top blockers",
    ),
    (
        "convert",
        "tools/source-reconstruction/run_autonomous_pipeline.py",
        "Run autonomous reconstruction pipeline (use --demo for quickstart demo)",
    ),
    (
        "bisect",
        "tools/source-reconstruction/hybrid_loader/bisect_hooks.py",
        "Binary-search hybrid DLL hook regressions to isolate culprit VAs",
    ),
    (
        "doctor",
        "tools/source-reconstruction/win2win_doctor.py",
        "Check local toolchain, environment, and Win2Win repository health",
    ),
    (
        "dashboard",
        "tools/source-reconstruction/generate_dashboard.py",
        "Generate interactive HTML coverage and bottleneck dashboard",
    ),
    (
        "provenance",
        "tools/source-reconstruction/verify_provenance.py",
        "Audit clean-room provenance across repo, profiles, and hook manifests",
    ),
    (
        "perf",
        "tools/source-reconstruction/perf_regression_gate.py",
        "Run performance regression benchmarks and gate checks",
    ),
    (
        "fp-drift",
        "tools/source-reconstruction/fp_drift_detector.py",
        "Detect x87/SSE floating-point drift across reconstructed functions",
    ),
    (
        "sanitize",
        "tools/source-reconstruction/verify_sanitizer_lane.py",
        "Verify reconstructed C++ profiles under sanitizer lanes (ASan/UBSan)",
    ),
    (
        "high-addr",
        "tools/source-reconstruction/verify_high_addr_x64.py",
        "Verify 64-bit high-address (>4 GiB) pointer safety for widened code",
    ),
    (
        "enrich",
        "tools/source-reconstruction/symbol_enrichment.py",
        "Enrich reconstructed C++ with readable symbols, types, and hints",
    ),
    (
        "replay",
        "tools/source-reconstruction/record_replay_oracle.py",
        "Record or compare deterministic frame-by-frame replay oracle traces",
    ),
    (
        "dll-convert",
        "tools/source-reconstruction/dll_target_converter.py",
        "Convert PE32 DLL exports to x86/x64 DLLs, static libs, or middleware shims",
    ),
    (
        "crt-package",
        "tools/source-reconstruction/crt_packaging.py",
        "Package rebuilt x86/x64 binaries with static (/MT) or dynamic (/MD) MSVC CRT",
    ),
    (
        "boundaries",
        "tools/source-reconstruction/isolate_boundaries.py",
        "Isolate online, middleware, and platform boundaries into clean C++ folders",
    ),
    (
        "cleanroom",
        "tools/source-reconstruction/cleanroom_recipes.py",
        "Audit clean-room compliance, export/materialize SHA-bound recipes, or back up private packs",
    ),
    (
        "raise-cfg",
        "tools/source-reconstruction/raise_cfg_to_typed_cpp.py",
        "SSA-raise CFG-recovered C++ profiles out of CfgCpuState into typed C++20",
    ),
    (
        "link-direct",
        "tools/source-reconstruction/direct_call_linker.py",
        "Audit and direct-link inter-module C++ calls and IAT/CRT thunks",
    ),
    (
        "build-win32",
        "tools/source-reconstruction/build_standalone_win32.py",
        "Build and verify a standalone Win32 PE32 x86 executable from linked modules",
    ),
    (
        "build-x64",
        "tools/source-reconstruction/build_standalone_x64.py",
        "Build and verify a standalone native AMD64 PE32+ executable from widened modules",
    ),
    (
        "x86-vs-x64",
        "tools/source-reconstruction/verify_x86_vs_x64_standalone.py",
        "Verify bit-exact parity and launch latency between standalone Win32 and native x64 executables",
    ),
    (
        "image-bridge",
        "tools/source-reconstruction/pe_image_bridge.py",
        "Generate clean-room PE32 .rdata/.data/.bss image-section and CRT initializer boot bridge",
    ),
    (
        "inspect-exports",
        "tools/source-reconstruction/native_inspector.py",
        "Inspect PE32/PE32+ exports, imports, and x86 ret-N calling conventions",
    ),
    (
        "inspect-func",
        "tools/source-reconstruction/native_inspector.py",
        "Deep-dive disassemble a function VA with strings, recovery status, and Ghidra cache",
    ),
    (
        "trace-chain",
        "tools/source-reconstruction/native_inspector.py",
        "Walk call-graph chains from a start VA tagging RECOVERED, IAT, and UNRECOVERED_BLOCKER",
    ),
    (
        "export-project",
        "tools/source-reconstruction/project_exporter.py",
        "Export verified profiles into a dual-arch Win32 x86 + Native AMD64 x64 CMake project",
    ),
    (
        "verify-scc",
        "tools/source-reconstruction/multi_func_verifier.py",
        "Multi-function / Tarjan-SCC differential verifier with real verified callee linking",
    ),
    (
        "promote-pointers",
        "tools/source-reconstruction/pointer_promoter.py",
        "Promote 32-bit guest-VA pointer expressions to native 64-bit pointers where safe",
    ),
    (
        "reoffset-structs",
        "tools/source-reconstruction/struct_reoffset.py",
        "Re-compute x64 struct field offsets and padding for promoted 64-bit pointer layouts",
    ),
    (
        "torture-4gb",
        "tools/source-reconstruction/above4gb_torture_gate.py",
        "Run >4 GiB high-address allocation torture gate to catch 32-bit pointer truncation",
    ),
    (
        "convert-dll",
        "tools/source-reconstruction/convert_dll_x64.py",
        "Convert a 32-bit Win32 DLL/plugin into a native 64-bit PE32+ DLL",
    ),
    (
        "export-cross-platform",
        "tools/source-reconstruction/cross_platform_emitter.py",
        "Emit Windows ARM64, Linux/SteamOS, and macOS Apple Silicon CMake/SIMD bundles",
    ),
    (
        "modernize",
        "tools/source-reconstruction/security_modernizer.py",
        "Opt-in security hardening, Y2038, >4 GB file, and UTF-8/Unicode modernization passes",
    ),
    (
        "refactor-semantic",
        "tools/source-reconstruction/semantic_refactor.py",
        "Verification-gated semantic refactoring (renames, enums, docstrings) with auto-rollback",
    ),
    (
        "export-sdk",
        "tools/source-reconstruction/sdk_exporter.py",
        "Export a versioned C++20 Modding / Extension SDK (headers, RTTI/vtables, hook registry)",
    ),
    (
        "packs",
        "tools/source-reconstruction/win2win_packs.py",
        "List, validate, and scan binaries with clean-room middleware & compiler signature packs",
    ),
    (
        "golden-suite",
        "tools/source-reconstruction/golden_regression_gen.py",
        "Generate standalone CI golden regression suites from frozen I/O, framebuffer, audio & API traces",
    ),
    (
        "profile",
        "tools/source-reconstruction/hotspot_profiler.py",
        "Detect hardware/algorithmic/threading/bridge hotspots and generate interactive Flame Graphs",
    ),
    (
        "optimize",
        "tools/source-reconstruction/closed_loop_optimizer.py",
        "Closed-loop Profile -> Optimize -> Prove Parity gate (correctness/ULP + p50/p95/p99 latency)",
    ),
)

DEMO_SCRIPT_REL = "demo/quickstart_demo.py"
SUBCOMMAND_DELEGATED: frozenset[str] = frozenset(
    {"inspect-exports", "inspect-func", "trace-chain"}
)
DELEGATED_SCRIPTS: dict[str, str] = {
    name: rel for name, rel, _desc in COMMANDS if rel is not None
}


def _parse_va(raw: Any) -> int | None:
    """Parse a virtual address from hex string or integer."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError:
            return None
    return None


def _classify_subsystem(profile_name: str) -> str:
    """Group a profile directory name into a concise subsystem bucket."""
    low = profile_name.lower()
    if low.startswith("frostbite_"):
        return "Frostbite Engine"
    if low.startswith("havok_"):
        return "Havok Physics"
    if low.startswith("startup_") or low == "thread_handle_table":
        return "Startup & Runtime"
    if low.startswith("rtti_") or "typeinfo" in low:
        return "RTTI & Reflection"
    if low.startswith("engine_bulk_callgraph") or "callgraph" in low:
        return "Bulk Callgraph"
    if low.startswith("engine_bulk_leaves") or "leaves" in low:
        return "Bulk Leaves"
    return "Core & Other"


def _separator() -> str:
    """Return a clean middot separator if the output encoding supports it."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "\u00b7".encode(enc)
        return "\u00b7"
    except (UnicodeEncodeError, LookupError):
        return "|"


def collect_status(
    profiles_dir: Path = DEFAULT_PROFILES_DIR,
    hooks_manifest: Path = DEFAULT_HOOKS_MANIFEST,
    total_target: int = DEFAULT_TOTAL_TARGET,
    top_blockers: int = DEFAULT_TOP_BLOCKERS,
) -> dict[str, Any]:
    """Scan profiles and hook manifest and return structured status metrics."""
    t0 = time.perf_counter()

    verified_vas: set[int] = set()
    total_regions = 0
    profile_count = 0
    stub_profile_refs: Counter[int] = Counter()
    subsystems: dict[str, dict[str, int]] = {}

    if profiles_dir.is_dir():
        for prof_json in sorted(profiles_dir.glob("*/profile.json")):
            try:
                data = json.loads(prof_json.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict):
                continue

            profile_count += 1
            prof_name = prof_json.parent.name
            bucket = _classify_subsystem(prof_name)
            sub_entry = subsystems.setdefault(bucket, {"profiles": 0, "regions": 0})
            sub_entry["profiles"] += 1

            regions = data.get("regions")
            if isinstance(regions, dict):
                sub_entry["regions"] += len(regions)
                total_regions += len(regions)
                for rmeta in regions.values():
                    if not isinstance(rmeta, dict):
                        continue
                    va = _parse_va(rmeta.get("start"))
                    if va is not None:
                        verified_vas.add(va)

            stubs = data.get("stubs")
            if isinstance(stubs, dict):
                seen_in_profile: set[int] = set()
                for sname, smeta in stubs.items():
                    if isinstance(sname, str) and sname.startswith("tramp_"):
                        continue
                    if not isinstance(smeta, dict):
                        continue
                    va = _parse_va(
                        smeta.get("address")
                        or smeta.get("va")
                        or smeta.get("target_va")
                    )
                    if va is not None and va not in seen_in_profile:
                        seen_in_profile.add(va)
                        stub_profile_refs[va] += 1

    hooks_total = 0
    hook_vas: set[int] = set()
    hooks_manifest_found = False
    if hooks_manifest.is_file():
        hooks_manifest_found = True
        try:
            hdata = json.loads(hooks_manifest.read_text(encoding="utf-8"))
            hooks_list = hdata.get("hooks", []) if isinstance(hdata, dict) else []
            if isinstance(hooks_list, list):
                hooks_total = len(hooks_list)
                for entry in hooks_list:
                    if not isinstance(entry, dict):
                        continue
                    va = _parse_va(entry.get("target_va"))
                    if va is not None:
                        hook_vas.add(va)
        except (OSError, json.JSONDecodeError):
            pass

    unrecovered_blockers = [
        (va, refs)
        for va, refs in stub_profile_refs.items()
        if va not in verified_vas
    ]
    unrecovered_blockers.sort(key=lambda item: (-item[1], item[0]))
    top_n = max(0, top_blockers)
    blocker_list = [
        {"va": f"0x{va:08x}", "profile_refs": refs}
        for va, refs in unrecovered_blockers[:top_n]
    ]

    verified_count = len(verified_vas)
    verified_pct = (
        round((verified_count / total_target) * 100.0, 2)
        if total_target > 0
        else 0.0
    )
    remaining = max(0, total_target - verified_count)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    sep = _separator()
    blocker_str = (
        ", ".join(b["va"] for b in blocker_list) if blocker_list else "none"
    )
    hero = (
        f"Win2Win Status: {verified_pct:.1f}% verified "
        f"({verified_count:,} / {total_target:,}) {sep} "
        f"{profile_count:,} profiles {sep} "
        f"{hooks_total:,} hooks {sep} "
        f"top {len(blocker_list)} blockers: {blocker_str}"
    )

    sorted_subsystems = dict(
        sorted(subsystems.items(), key=lambda kv: (-kv[1]["regions"], kv[0]))
    )

    return {
        "schema": STATUS_SCHEMA,
        "hero": hero,
        "verified_functions": verified_count,
        "total_regions": total_regions,
        "total_target": total_target,
        "verified_percent": verified_pct,
        "remaining_functions": remaining,
        "profile_count": profile_count,
        "hooks_total": hooks_total,
        "hooks_unique_vas": len(hook_vas),
        "hooks_manifest_found": hooks_manifest_found,
        "unrecovered_blocker_count": len(unrecovered_blockers),
        "top_blockers": blocker_list,
        "subsystems": sorted_subsystems,
        "profiles_dir": str(profiles_dir),
        "hooks_manifest": str(hooks_manifest),
        "elapsed_ms": elapsed_ms,
    }


def _render_status_human(status: dict[str, Any]) -> str:
    """Format the hero line and concise breakdown for terminal display."""
    lines = [status["hero"]]
    lines.append(
        f"  Coverage : {status['verified_functions']:,} unique VAs "
        f"({status['total_regions']:,} profile regions), "
        f"{status['remaining_functions']:,} remaining to {status['total_target']:,}"
    )
    lines.append(
        f"  Hooks    : {status['hooks_total']:,} entries "
        f"({status['hooks_unique_vas']:,} unique VAs)"
    )

    subsystems: dict[str, dict[str, int]] = status.get("subsystems", {})
    if subsystems:
        top_subs = list(subsystems.items())[:5]
        sub_parts = [
            f"{name} ({info['profiles']}p / {info['regions']:,}fn)"
            for name, info in top_subs
        ]
        lines.append("  Areas    : " + ", ".join(sub_parts))

    blockers: list[dict[str, Any]] = status.get("top_blockers", [])
    if blockers:
        blk_parts = [
            f"{b['va']} ({b['profile_refs']} profiles)" for b in blockers
        ]
        lines.append("  Blockers : " + ", ".join(blk_parts))

    lines.append(f"  Scanned  : {status['elapsed_ms']:.1f} ms")
    return "\n".join(lines)


def _cmd_status(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="win2win.py status",
        description="Summarize Win2Win reconstruction progress, hooks, and top blockers.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON status report.",
    )
    parser.add_argument(
        "--total-target",
        type=int,
        default=DEFAULT_TOTAL_TARGET,
        help=f"Total target function count (default: {DEFAULT_TOTAL_TARGET}).",
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory containing reconstruction profile subdirectories.",
    )
    parser.add_argument(
        "--hooks-manifest",
        type=Path,
        default=DEFAULT_HOOKS_MANIFEST,
        help="Path to hybrid hook manifest JSON.",
    )
    parser.add_argument(
        "--top-blockers",
        type=int,
        default=DEFAULT_TOP_BLOCKERS,
        help=f"Number of top unrecovered blockers to show (default: {DEFAULT_TOP_BLOCKERS}).",
    )
    args = parser.parse_args(list(argv))

    status = collect_status(
        profiles_dir=args.profiles_dir,
        hooks_manifest=args.hooks_manifest,
        total_target=args.total_target,
        top_blockers=args.top_blockers,
    )
    if args.json:
        print(json.dumps(status, indent=2))
    else:
        print(_render_status_human(status))
    return 0


def _delegate_script(rel_path: str, extra_args: Sequence[str]) -> int:
    script_path = REPO_ROOT / rel_path
    if not script_path.is_file():
        print(
            f"win2win: delegated tool not found: {rel_path}",
            file=sys.stderr,
        )
        return 2
    proc = subprocess.run([sys.executable, "-B", str(script_path), *extra_args])
    return int(proc.returncode)


def _cmd_convert(argv: Sequence[str]) -> int:
    args = list(argv)
    if "--demo" in args:
        filtered = [a for a in args if a != "--demo"]
        return _delegate_script(DEMO_SCRIPT_REL, filtered)
    return _delegate_script(DELEGATED_SCRIPTS["convert"], args)


def format_help() -> str:
    """Build top-level CLI help text listing all subcommands."""
    lines = [
        "usage: win2win.py [-h] [-V] <command> [args ...]",
        "",
        "Win2Win Unified CLI - static binary-to-C++ reconstruction & verification.",
        "",
        "commands:",
    ]
    width = max(len(name) for name, _, _ in COMMANDS) + 2
    for name, _rel, desc in COMMANDS:
        lines.append(f"  {name:<{width}}{desc}")
    lines.extend(
        [
            "",
            "options:",
            "  -h, --help     Show this help message and exit",
            "  -V, --version  Show Win2Win CLI version and exit",
            "",
            "Run 'python win2win.py <command> --help' for subcommand-specific options.",
        ]
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(format_help())
        return 0
    if args[0] in ("-V", "--version"):
        print(f"win2win {__version__}")
        return 0

    cmd, rest = args[0], args[1:]
    if cmd == "status":
        return _cmd_status(rest)
    if cmd == "convert":
        return _cmd_convert(rest)
    if cmd in SUBCOMMAND_DELEGATED:
        return _delegate_script(DELEGATED_SCRIPTS[cmd], [cmd, *rest])
    if cmd in DELEGATED_SCRIPTS:
        return _delegate_script(DELEGATED_SCRIPTS[cmd], rest)

    print(
        f"win2win: unknown command '{cmd}'. Run 'python win2win.py --help' for available commands.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
