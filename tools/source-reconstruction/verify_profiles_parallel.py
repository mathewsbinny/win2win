"""Parallel declarative profile verifier for Win2Win source reconstruction.

Accepts multiple `profile.json` paths, directories, or glob patterns and runs
`run_profile.py --launches N` concurrently across `--workers K` with isolated
temporary `--out` directories. Prints a concise pass/fail + timing summary and
exits 0 only if ALL profiles pass.
"""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import classify_widths  # noqa: E402

RUN_PROFILE_SCRIPT = SCRIPT_DIR / "run_profile.py"
DEFAULT_BFBC2_IMAGE = Path(r"C:\Games\Battlefield Bad Company 2\BFBC2Game.exe")
QUARANTINE_SCHEMA = "win2win.quarantine-vas.v1"

# Per-process cache for persistent --in-process workers:
# resolved image path string -> (image_bytes, sha256_hex, parsed pefile.PE)
_WORKER_PE_CACHE: dict[str, tuple[bytes, str, Any]] = {}


def _close_cached_pes() -> None:
    for _key, (_raw, _sha, pe_obj) in list(_WORKER_PE_CACHE.items()):
        try:
            pe_obj.close()
        except Exception:
            pass
    _WORKER_PE_CACHE.clear()


atexit.register(_close_cached_pes)


def _get_cached_pe(image_path: Path) -> tuple[bytes, str, Any]:
    """Load and cache the PE bytes, SHA-256, and parsed pefile.PE in this worker process."""
    import pefile
    import run_profile

    key = str(image_path.resolve())
    cached = _WORKER_PE_CACHE.get(key)
    if cached is not None:
        return cached
    raw = image_path.read_bytes()
    sha = run_profile.digest(raw)
    pe = pefile.PE(data=raw, fast_load=True)
    entry = (raw, sha, pe)
    _WORKER_PE_CACHE[key] = entry
    return entry


def _init_in_process_worker(image_path_str: str, worker_env: dict[str, str] | None) -> None:
    """Persistent worker initializer: configure MSVC env, import run_profile once, cache PE."""
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    if worker_env is not None:
        os.environ.update(worker_env)
    import build_win32  # noqa: F401
    import run_profile  # noqa: F401

    _get_cached_pe(Path(image_path_str))


@dataclass(frozen=True)
class BisectUnit:
    index: int
    va: int
    name: str
    call_lines: tuple[int, ...] = ()
    record_lines: tuple[int, ...] = ()


@dataclass(frozen=True)
class BisectPlan:
    mode: str  # "function" or "scenario"
    units: tuple[BisectUnit, ...]
    fixture_rel: str
    top_level_calls: bool = False
    scenario_loop_line: int | None = None
    scenario_loop_var: str = ""


def _parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _format_va(va: int) -> str:
    return f"0x{va:08x}"


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_failure_reason(res: dict[str, Any]) -> str:
    stderr_lines = [ln.strip() for ln in str(res.get("stderr", "")).splitlines() if ln.strip()]
    if stderr_lines:
        return stderr_lines[-1]
    summary = str(res.get("summary", "")).strip()
    if summary:
        return summary
    return f"returncode={res.get('returncode', -1)}"


def _find_fixture_source(profile: dict[str, Any], profile_dir: Path) -> tuple[str, str] | None:
    """Locate the fixture entry C++ source file relative path and contents."""
    build = profile.get("build", {})
    sources = build.get("sources", [])
    if not sources:
        return None
    entry_symbol = str(build.get("entry_symbol", "fixture_start"))

    # Prefer source defining entry_symbol, then fixture_entry.cpp, then last .cpp.
    candidates: list[tuple[str, str]] = []
    for rel in sources:
        src_path = (profile_dir / rel).resolve()
        if src_path.is_file():
            text = src_path.read_text(encoding="utf-8", errors="replace")
            if entry_symbol in text:
                return str(rel), text
            candidates.append((str(rel), text))

    for rel, text in candidates:
        if Path(rel).name.lower() == "fixture_entry.cpp":
            return rel, text
    return candidates[-1] if candidates else None


def discover_bisect_plan(profile: dict[str, Any], profile_dir: Path) -> BisectPlan | None:
    """Analyze profile.json and fixture entry C++ to determine how to bisect units."""
    found = _find_fixture_source(profile, profile_dir)
    if found is None:
        return None
    fixture_rel, fixture_text = found
    lines = fixture_text.splitlines()

    va_to_region: dict[int, str] = {}
    for rname, rspec in profile.get("regions", {}).items():
        if isinstance(rspec, dict) and "start" in rspec:
            va_to_region[_parse_int(rspec["start"])] = str(rname)

    # Mode 1: Function-call-level bisection (bulk callgraph, bulk leaves, synthetic multi-function).
    scenarios = profile.get("scenarios", [])
    call_entries: list[int] | None = None
    top_level_calls = False

    if scenarios and all(isinstance(sc.get("calls"), list) for sc in scenarios):
        first_vas = [_parse_int(c["entry"]) for c in scenarios[0]["calls"]]
        if len(first_vas) >= 2 and all(
            [_parse_int(c["entry"]) for c in sc["calls"]] == first_vas
            for sc in scenarios[1:]
        ):
            call_entries = first_vas
            top_level_calls = False
    elif isinstance(profile.get("calls"), list) and len(profile["calls"]) >= 2:
        call_entries = [_parse_int(c["entry"]) for c in profile["calls"]]
        top_level_calls = True

    if call_entries is not None:
        # Single-pass O(L) index over fixture_entry.cpp lines so 500-function profiles resolve in <10ms.
        pat_any_va_call = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*_([0-9a-fA-F]{8})\s*\(")
        pat_any_ident_call = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        pat_any_ret_assign = re.compile(r"\bg_call_returns\[\s*(\d+)u?\s*\]\s*=")
        pat_any_ret_record = re.compile(
            r"\bg_record\[[^\]]+\]\s*=\s*[^;]*\bg_call_returns\[\s*(\d+)u?\s*\]"
        )

        va_to_lines: dict[str, list[int]] = {}
        ident_to_lines: dict[str, list[int]] = {}
        ret_assign_to_lines: dict[int, list[int]] = {}
        ret_record_to_lines: dict[int, list[int]] = {}

        for ln, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue
            m_rec = pat_any_ret_record.search(line)
            if m_rec:
                ret_record_to_lines.setdefault(int(m_rec.group(1)), []).append(ln)
                continue
            m_ass = pat_any_ret_assign.search(line)
            if m_ass:
                ret_assign_to_lines.setdefault(int(m_ass.group(1)), []).append(ln)
            for m_va in pat_any_va_call.finditer(line):
                va_to_lines.setdefault(m_va.group(1).lower(), []).append(ln)
            for m_id in pat_any_ident_call.finditer(line):
                ident_to_lines.setdefault(m_id.group(1), []).append(ln)

        units: list[BisectUnit] = []
        used_call_lines: set[int] = set()
        all_matched = True

        for idx, va in enumerate(call_entries):
            hex8 = f"{va:08x}"
            region_name = va_to_region.get(va, f"func_{hex8}")

            candidate_lines: list[int] = []
            for ln in (
                ret_assign_to_lines.get(idx, [])
                + va_to_lines.get(hex8, [])
                + ident_to_lines.get(region_name, [])
            ):
                if ln not in used_call_lines and ln not in candidate_lines:
                    candidate_lines.append(ln)

            if not candidate_lines:
                all_matched = False
                break

            used_call_lines.update(candidate_lines)
            units.append(
                BisectUnit(
                    index=idx,
                    va=va,
                    name=region_name,
                    call_lines=tuple(candidate_lines),
                    record_lines=tuple(ret_record_to_lines.get(idx, ())),
                )
            )

        if all_matched and len(units) >= 2:
            return BisectPlan(
                mode="function",
                units=tuple(units),
                fixture_rel=fixture_rel,
                top_level_calls=top_level_calls,
            )

    # Mode 2: Scenario-level fallback when scenarios >= 2 and fixture has a scenario for-loop.
    if len(scenarios) >= 2:
        loop_pat = re.compile(
            r"for\s*\(\s*(?:int|std::size_t|size_t|unsigned(?:\s+int)?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*0u?\s*;"
            rf"\s*\1\s*<\s*{len(scenarios)}u?\s*;"
            r"\s*(?:\+\+\1|\1\+\+)\s*\)"
        )
        for ln, line in enumerate(lines):
            m = loop_pat.search(line)
            if m:
                sc_units: list[BisectUnit] = []
                for idx, sc in enumerate(scenarios):
                    sc_calls = sc.get("calls", [])
                    va = _parse_int(sc_calls[0]["entry"]) if sc_calls else 0
                    sc_name = str(sc.get("name") or va_to_region.get(va) or f"scenario_{idx}")
                    sc_units.append(BisectUnit(index=idx, va=va, name=sc_name))
                return BisectPlan(
                    mode="scenario",
                    units=tuple(sc_units),
                    fixture_rel=fixture_rel,
                    scenario_loop_line=ln,
                    scenario_loop_var=m.group(1),
                )

    return None


def write_subset_profile(
    plan: BisectPlan,
    keep_indices: list[int],
    orig_profile: dict[str, Any],
    orig_fixture_text: str,
    temp_profile_dir: Path,
    orig_profile_dir: Path,
) -> Path:
    """Write a subsetted profile.json and fixture entry C++ into temp_profile_dir."""
    sub_profile = copy.deepcopy(orig_profile)

    # Defensively resolve any build.sources pointing outside the profile directory.
    build_sources = sub_profile.get("build", {}).get("sources", [])
    if build_sources:
        resolved_sources: list[str] = []
        for rel in build_sources:
            if ".." in Path(rel).parts:
                resolved_sources.append(str((orig_profile_dir / rel).resolve()))
            else:
                resolved_sources.append(rel)
        sub_profile["build"]["sources"] = resolved_sources

    lines = orig_fixture_text.splitlines()

    if plan.mode == "function":
        keep_set = set(keep_indices)
        old_to_new = {old_i: new_i for new_i, old_i in enumerate(keep_indices)}
        drop_vas = {unit.va for unit in plan.units if unit.index not in keep_set}

        if plan.top_level_calls:
            sub_profile["calls"] = [sub_profile["calls"][i] for i in keep_indices]
        else:
            for sc in sub_profile.get("scenarios", []):
                sc["calls"] = [sc["calls"][i] for i in keep_indices]

        new_extract: list[dict[str, Any]] = []
        for item in sub_profile.get("extract", []):
            if item.get("kind") == "call_return":
                old_i = int(item["index"])
                if old_i in old_to_new:
                    updated = dict(item)
                    updated["index"] = old_to_new[old_i]
                    new_extract.append(updated)
            else:
                new_extract.append(item)
        sub_profile["extract"] = new_extract

        if "linked_checks" in sub_profile:
            regions = sub_profile.get("regions", {})
            filtered_checks = []
            for check in sub_profile["linked_checks"]:
                rspec = regions.get(check.get("region", ""))
                if isinstance(rspec, dict) and "start" in rspec:
                    if _parse_int(rspec["start"]) in drop_vas:
                        continue
                filtered_checks.append(check)
            sub_profile["linked_checks"] = filtered_checks

        drop_lines: set[int] = set()
        for unit in plan.units:
            if unit.index not in keep_set:
                drop_lines.update(unit.call_lines)
                drop_lines.update(unit.record_lines)

        out_lines = [
            f"// [auto-bisect] {line}" if ln in drop_lines else line
            for ln, line in enumerate(lines)
        ]
    elif plan.mode == "scenario":
        sub_profile["scenarios"] = [sub_profile["scenarios"][i] for i in keep_indices]
        loop_ln = plan.scenario_loop_line
        var = plan.scenario_loop_var
        init_list = ", ".join(str(i) for i in keep_indices)
        out_lines = list(lines)
        if loop_ln is not None and 0 <= loop_ln < len(out_lines):
            old_line = out_lines[loop_ln]
            out_lines[loop_ln] = re.sub(
                r"for\s*\([^)]*\)",
                f"for (int {var} : {{{init_list}}})",
                old_line,
                count=1,
            )
    else:
        raise ValueError(f"Unsupported bisect plan mode: {plan.mode}")

    temp_profile_path = temp_profile_dir / "profile.json"
    temp_profile_path.write_text(json.dumps(sub_profile, indent=2), encoding="utf-8")

    temp_fixture_path = temp_profile_dir / plan.fixture_rel
    temp_fixture_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    return temp_profile_path


def bisect_profile(
    profile_path: Path,
    initial_result: dict[str, Any],
    *,
    image_path: Path,
    launches: int = 10,
    bisect_launches: int = 1,
    max_quarantine: int = 32,
    graph_dir: Path | None = None,
    emulate_only: bool = False,
    timeout_s: float = 300.0,
    env: dict[str, str] | None = None,
    in_process: bool = False,
) -> dict[str, Any]:
    """Isolate all failing VAs in a failed profile using O(k log N) multi-fault bisection."""
    t0 = time.perf_counter()
    profile_dir = profile_path.parent
    profile_name = str(initial_result.get("profile", profile_dir.name))

    try:
        orig_profile = json.loads(profile_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "bisected": False,
            "mode": None,
            "reason": f"Failed to parse profile.json: {exc}",
            "total_units": 0,
            "bisect_steps": 0,
            "quarantined_count": 0,
            "clean_count": 0,
            "cap_reached": False,
            "clean_verified": False,
            "quarantined": [],
            "quarantined_vas": [],
            "clean_vas": [],
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }

    plan = discover_bisect_plan(orig_profile, profile_dir)
    if plan is None:
        return {
            "bisected": False,
            "mode": None,
            "reason": "Profile structure has no bisectable function calls or scenarios",
            "total_units": 0,
            "bisect_steps": 0,
            "quarantined_count": 0,
            "clean_count": 0,
            "cap_reached": False,
            "clean_verified": False,
            "quarantined": [],
            "quarantined_vas": [],
            "clean_vas": [],
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }

    orig_fixture_text = (profile_dir / plan.fixture_rel).read_text(
        encoding="utf-8", errors="replace"
    )

    with tempfile.TemporaryDirectory(prefix=f"w2w_bisect_{profile_name}_") as tmp_root:
        temp_profile_dir = Path(tmp_root) / profile_dir.name
        shutil.copytree(profile_dir, temp_profile_dir)

        def _probe_subset(keep_indices: list[int], probe_launches: int = bisect_launches) -> dict[str, Any]:
            sub_path = write_subset_profile(
                plan,
                keep_indices,
                orig_profile,
                orig_fixture_text,
                temp_profile_dir,
                profile_dir,
            )
            if in_process:
                return verify_single_profile_in_process(
                    sub_path,
                    image_path=image_path,
                    launches=probe_launches,
                    graph_dir=graph_dir,
                    emulate_only=emulate_only,
                    timeout_s=timeout_s,
                )
            return verify_single_profile(
                sub_path,
                image_path=image_path,
                launches=probe_launches,
                graph_dir=graph_dir,
                emulate_only=emulate_only,
                timeout_s=timeout_s,
                env=env,
            )

        remaining = list(range(len(plan.units)))
        quarantined: list[dict[str, Any]] = []
        bisect_steps = 0
        cap_reached = False
        clean_verified = False
        last_fail_reason = _extract_failure_reason(initial_result)

        if max_quarantine <= 0:
            cap_reached = True
        else:
            while remaining:
                if len(quarantined) >= max_quarantine:
                    cap_reached = True
                    break

                # Binary search for one failing unit inside `remaining` (known to fail).
                lo = 0
                hi = len(remaining)
                step_fail_reason = last_fail_reason
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    probe = remaining[lo:mid]
                    res = _probe_subset(probe)
                    bisect_steps += 1
                    if not res["passed"]:
                        hi = mid
                        step_fail_reason = _extract_failure_reason(res)
                    else:
                        lo = mid

                fault_idx = remaining[lo]
                unit = plan.units[fault_idx]
                quarantined.append(
                    {
                        "index": fault_idx,
                        "va": _format_va(unit.va),
                        "name": unit.name,
                        "reason": step_fail_reason,
                    }
                )
                remaining.pop(lo)

                if not remaining:
                    clean_verified = False
                    break

                # Verify the clean remainder (1 step).
                rem_res = _probe_subset(remaining)
                bisect_steps += 1
                if rem_res["passed"]:
                    clean_verified = True
                    break

                last_fail_reason = _extract_failure_reason(rem_res)
                if len(quarantined) >= max_quarantine:
                    cap_reached = True
                    break

        # If clean remainder passed at bisect_launches and launches > bisect_launches, confirm at full launches.
        if clean_verified and remaining and launches > bisect_launches:
            full_rem_res = _probe_subset(remaining, probe_launches=launches)
            if not full_rem_res["passed"]:
                clean_verified = False

        clean_vas = [_format_va(plan.units[i].va) for i in remaining] if clean_verified else []
        quarantined_vas = [q["va"] for q in quarantined]
        return {
            "bisected": True,
            "mode": plan.mode,
            "total_units": len(plan.units),
            "bisect_steps": bisect_steps,
            "quarantined_count": len(quarantined),
            "clean_count": len(remaining) if clean_verified else 0,
            "cap_reached": cap_reached,
            "clean_verified": clean_verified,
            "quarantined": quarantined,
            "quarantined_vas": quarantined_vas,
            "clean_vas": clean_vas,
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }


def build_quarantine_report(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a win2win.quarantine-vas.v1 report from verification results."""
    ts = _utc_timestamp()
    entries: list[dict[str, Any]] = []
    profiles_summary: list[dict[str, Any]] = []
    all_q_vas: set[str] = set()
    total_clean = 0
    total_steps = 0

    for r in results:
        b = r.get("bisect")
        if not isinstance(b, dict) or not b.get("bisected"):
            continue
        prof_name = str(r.get("profile", ""))
        b_steps = int(b.get("bisect_steps", 0))
        b_clean = int(b.get("clean_count", 0))
        b_q = int(b.get("quarantined_count", 0))
        total_clean += b_clean
        total_steps += b_steps

        profiles_summary.append(
            {
                "profile": prof_name,
                "path": str(r.get("path", "")),
                "mode": b.get("mode"),
                "total_units": int(b.get("total_units", 0)),
                "clean_count": b_clean,
                "quarantined_count": b_q,
                "bisect_steps": b_steps,
                "cap_reached": bool(b.get("cap_reached", False)),
                "clean_verified": bool(b.get("clean_verified", False)),
                "clean_vas": list(b.get("clean_vas", [])),
                "quarantined_vas": list(b.get("quarantined_vas", [])),
            }
        )

        for item in b.get("quarantined", []):
            va_str = str(item["va"])
            all_q_vas.add(va_str)
            entries.append(
                {
                    "profile": prof_name,
                    "va": va_str,
                    "name": str(item.get("name", "")),
                    "reason": str(item.get("reason", "")),
                    "bisect_steps": b_steps,
                    "clean_count": b_clean,
                    "quarantined_count": b_q,
                    "timestamp": ts,
                }
            )

    return {
        "schema": QUARANTINE_SCHEMA,
        "timestamp": ts,
        "quarantined_count": len(entries),
        "clean_count": total_clean,
        "bisect_steps": total_steps,
        "quarantined_vas": sorted(all_q_vas),
        "entries": entries,
        "profiles": profiles_summary,
    }


def write_quarantine_file(path: Path, quarantine_report: dict[str, Any]) -> None:
    """Write a win2win.quarantine-vas.v1 JSON report to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(quarantine_report, indent=2) + "\n", encoding="utf-8")


def capture_vcvars32_env() -> dict[str, str]:
    """Capture the MSVC x86 environment once so workers don't need vcvars32.bat per profile."""
    if shutil.which("cl.exe") is not None:
        return dict(os.environ)
    vcvars = classify_widths.find_vcvars("x86")
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".cmd",
        prefix="w2w_vpp_env_",
        delete=False,
        encoding="utf-8",
    ) as tf:
        tf.write("@echo off\r\n")
        tf.write(f'call "{vcvars}" >nul\r\n')
        tf.write("if errorlevel 1 exit /b %errorlevel%\r\n")
        tf.write("set\r\n")
        bat_path = Path(tf.name)
    try:
        res = subprocess.run(
            ["cmd", "/d", "/c", str(bat_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to initialize vcvars32.bat:\n{res.stdout}\n{res.stderr}")
        env: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k:
                    env[k] = v
        return env
    finally:
        bat_path.unlink(missing_ok=True)


def expand_profile_args(raw_args: list[str]) -> list[Path]:
    """Expand explicit profile.json paths, directories, and glob patterns in order."""
    resolved: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        rp = p.resolve()
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            resolved.append(rp)

    for raw in raw_args:
        if any(ch in raw for ch in ("*", "?", "[")):
            matches = sorted(glob.glob(raw, recursive=True))
            for m in matches:
                mp = Path(m)
                if mp.is_dir():
                    for child in sorted(mp.glob("*/profile.json")):
                        _add(child)
                else:
                    _add(mp)
        else:
            p = Path(raw)
            if p.is_dir():
                direct = p / "profile.json"
                if direct.is_file():
                    _add(direct)
                else:
                    for child in sorted(p.glob("*/profile.json")):
                        _add(child)
            elif p.is_file():
                _add(p)
            else:
                raise FileNotFoundError(f"Profile path not found: {raw}")

    return resolved


def verify_single_profile(
    profile_path: Path,
    *,
    image_path: Path,
    launches: int = 10,
    graph_dir: Path | None = None,
    emulate_only: bool = False,
    timeout_s: float = 300.0,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run run_profile.py on a single profile in an isolated temporary output directory."""
    t0 = time.perf_counter()
    profile_name = profile_path.parent.name
    try:
        meta = json.loads(profile_path.read_text(encoding="utf-8"))
        if isinstance(meta, dict) and meta.get("name"):
            profile_name = str(meta["name"])
    except Exception:
        pass

    with tempfile.TemporaryDirectory(prefix=f"w2w_vpp_{profile_name}_") as tmp:
        cmd = [
            sys.executable,
            "-B",
            str(RUN_PROFILE_SCRIPT),
            "--profile",
            str(profile_path),
            "--image",
            str(image_path),
            "--out",
            tmp,
            "--launches",
            str(launches),
        ]
        if graph_dir is not None:
            cmd.extend(["--graph", str(graph_dir)])
        if emulate_only:
            cmd.append("--emulate-only")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_s,
                env=env,
            )
            elapsed_s = round(time.perf_counter() - t0, 3)
            passed = proc.returncode == 0
            detail = (proc.stdout.strip() or proc.stderr.strip()).splitlines()
            summary_line = detail[-1] if detail else ""
            return {
                "profile": profile_name,
                "path": str(profile_path),
                "passed": passed,
                "returncode": proc.returncode,
                "elapsed_s": elapsed_s,
                "summary": summary_line,
                "stdout": proc.stdout if not passed else "",
                "stderr": proc.stderr if not passed else "",
            }
        except subprocess.TimeoutExpired as exc:
            elapsed_s = round(time.perf_counter() - t0, 3)
            return {
                "profile": profile_name,
                "path": str(profile_path),
                "passed": False,
                "returncode": -1,
                "elapsed_s": elapsed_s,
                "summary": f"TIMEOUT after {timeout_s}s",
                "stdout": str(exc.stdout or ""),
                "stderr": str(exc.stderr or ""),
            }


def _build_win32_fixture_in_process(
    sources: list[Path],
    exe: Path,
    *,
    entry_symbol: str | None = "fixture_start",
    deterministic: bool = True,
    timeout_s: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    """Invoke cl.exe directly (matching build_win32.py) without spawning a Python wrapper."""
    import build_win32

    output = exe.resolve()
    src_args = [str(p.resolve(strict=True)) for p in sources]
    output.parent.mkdir(parents=True, exist_ok=True)
    link_flags = ["/MACHINE:X86"]
    if deterministic:
        link_flags.extend(("/Brepro", "/INCREMENTAL:NO"))
    if entry_symbol:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", entry_symbol):
            raise ValueError(f"invalid entry symbol: {entry_symbol}")
        link_flags.extend(["/ENTRY:" + entry_symbol, "/SUBSYSTEM:CONSOLE", "kernel32.lib"])
    map_file = output.with_suffix(".map")
    link_flags.extend(["/MAP:" + str(map_file), "/OPT:NOICF", "/OPT:NOREF"])
    if not deterministic:
        link_flags.append("/INCREMENTAL:NO")

    proc = subprocess.run(
        [
            "cl.exe",
            "/nologo",
            "/MD",
            "/O2",
            "/EHsc",
            "/std:c++20",
            *src_args,
            "/Fe:" + str(output),
            "/link",
            *link_flags,
        ],
        cwd=output.parent,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        return proc
    if build_win32.pe_kind(output) != (0x14C, 0x10B):
        raise ValueError("MSVC did not emit i386 PE32")
    return proc


def verify_single_profile_in_process(
    profile_path: Path,
    *,
    image_path: Path,
    launches: int = 10,
    graph_dir: Path | None = None,
    emulate_only: bool = False,
    timeout_s: float = 300.0,
) -> dict[str, Any]:
    """Verify a single profile in-process using the worker's cached PE image and run_profile."""
    import pefile
    import run_profile

    t0 = time.perf_counter()
    resolved_profile = profile_path.resolve()
    profile_dir = resolved_profile.parent
    profile_name = profile_dir.name

    try:
        profile = json.loads(resolved_profile.read_bytes())
        if isinstance(profile, dict) and profile.get("name"):
            profile_name = str(profile["name"])
        run_profile.require(
            profile.get("schema") == run_profile.SCHEMA,
            f"expected schema {run_profile.SCHEMA}",
        )

        _original_image, original_sha, pe = _get_cached_pe(image_path)
        run_profile.require(
            profile["image_sha256"] == original_sha,
            f"image SHA-256 mismatch: expected {profile['image_sha256']}, got {original_sha}",
        )

        region_bytes = run_profile.verify_pe_bindings(pe, profile, graph_dir)
        expected = run_profile.emulate_profile(pe, profile, use_snapshot_pool=True)

        if emulate_only:
            elapsed_s = round(time.perf_counter() - t0, 3)
            return {
                "profile": profile_name,
                "path": str(profile_path),
                "passed": True,
                "returncode": 0,
                "elapsed_s": elapsed_s,
                "summary": f"{profile_name}: emulated {len(expected)} scenarios cleanly.",
                "stdout": "",
                "stderr": "",
            }

        with tempfile.TemporaryDirectory(prefix=f"w2w_vpp_{profile_name}_") as tmp:
            exe = Path(tmp) / "fixture" / "fixture.exe"
            sources = [profile_dir / rel for rel in profile["build"]["sources"]]
            entry_symbol = profile["build"].get("entry_symbol", "fixture_start")
            build_proc = _build_win32_fixture_in_process(
                sources,
                exe,
                entry_symbol=entry_symbol,
                deterministic=True,
                timeout_s=timeout_s,
            )
            if build_proc.returncode != 0:
                elapsed_s = round(time.perf_counter() - t0, 3)
                detail = (build_proc.stdout.strip() or build_proc.stderr.strip()).splitlines()
                return {
                    "profile": profile_name,
                    "path": str(profile_path),
                    "passed": False,
                    "returncode": build_proc.returncode,
                    "elapsed_s": elapsed_s,
                    "summary": detail[-1] if detail else f"cl.exe failed ({build_proc.returncode})",
                    "stdout": build_proc.stdout,
                    "stderr": build_proc.stderr,
                }

            observations, wrong = run_profile.run_native_u32_launches(
                exe, expected, launches=launches
            )

            linked_checks = profile.get("linked_checks", ())
            if linked_checks:
                fixture_image = exe.read_bytes()
                with pefile.PE(data=fixture_image, fast_load=True) as rebuilt:
                    entry_sym_map = (
                        "_" + entry_symbol
                        if not entry_symbol.startswith("_")
                        else entry_symbol
                    )
                    for check in linked_checks:
                        sym_va, rebuilt_body, _ = run_profile.linked_body(
                            exe, rebuilt, check["symbol"], entry_symbol=entry_sym_map
                        )
                        orig_region = profile["regions"][check["region"]]
                        orig_start = run_profile.parse_int(orig_region["start"])
                        orig_end = run_profile.parse_int(orig_region["end"])
                        orig_body = region_bytes[check["region"]]
                        run_profile.compare(
                            orig_body, rebuilt_body, orig_start, sym_va, check["region"]
                        )
                        run_profile.relocations(pe, [(orig_start, orig_end)])
                        run_profile.relocations(
                            rebuilt, [(sym_va, sym_va + len(rebuilt_body))]
                        )

            if wrong is not None:
                raise ValueError(
                    f"{profile_name}: behavior first diverged on native launch {wrong + 1}"
                )

            elapsed_s = round(time.perf_counter() - t0, 3)
            return {
                "profile": profile_name,
                "path": str(profile_path),
                "passed": True,
                "returncode": 0,
                "elapsed_s": elapsed_s,
                "summary": (
                    f"{profile_name}: matched {len(expected)} scenarios across "
                    f"{len(observations)} fresh native Win32 launches."
                ),
                "stdout": "",
                "stderr": "",
            }
    except subprocess.TimeoutExpired as exc:
        elapsed_s = round(time.perf_counter() - t0, 3)
        return {
            "profile": profile_name,
            "path": str(profile_path),
            "passed": False,
            "returncode": -1,
            "elapsed_s": elapsed_s,
            "summary": f"TIMEOUT after {timeout_s}s",
            "stdout": str(exc.stdout or ""),
            "stderr": str(exc.stderr or ""),
        }
    except Exception as exc:
        elapsed_s = round(time.perf_counter() - t0, 3)
        err_msg = f"{type(exc).__name__}: {exc}"
        return {
            "profile": profile_name,
            "path": str(profile_path),
            "passed": False,
            "returncode": 1,
            "elapsed_s": elapsed_s,
            "summary": err_msg,
            "stdout": "",
            "stderr": err_msg + "\n",
        }


def _in_process_worker_task(task: dict[str, Any]) -> dict[str, Any]:
    """Top-level picklable worker entry point for ProcessPoolExecutor."""
    profile_path = Path(task["profile_path"])
    image_path = Path(task["image_path"])
    graph_dir = Path(task["graph_dir"]) if task["graph_dir"] is not None else None
    res = verify_single_profile_in_process(
        profile_path,
        image_path=image_path,
        launches=int(task["launches"]),
        graph_dir=graph_dir,
        emulate_only=bool(task["emulate_only"]),
        timeout_s=float(task["timeout_s"]),
    )
    if task["auto_bisect"] and not res["passed"]:
        res["bisect"] = bisect_profile(
            profile_path,
            res,
            image_path=image_path,
            launches=int(task["launches"]),
            bisect_launches=int(task["bisect_launches"]),
            max_quarantine=int(task["max_quarantine"]),
            graph_dir=graph_dir,
            emulate_only=bool(task["emulate_only"]),
            timeout_s=float(task["timeout_s"]),
            in_process=True,
        )
    return res


def verify_profiles(
    profile_paths: list[Path],
    *,
    image_path: Path,
    launches: int = 10,
    workers: int = 4,
    graph_dir: Path | None = None,
    emulate_only: bool = False,
    timeout_s: float = 300.0,
    auto_bisect: bool = False,
    bisect_launches: int = 1,
    max_quarantine: int = 32,
    allow_quarantined: bool = False,
    in_process: bool = False,
) -> dict[str, Any]:
    """Verify multiple profiles concurrently and return a structured summary."""
    t_wall = time.perf_counter()
    max_workers = max(1, min(workers, len(profile_paths)))
    worker_env = None if emulate_only else capture_vcvars32_env()

    if in_process:
        tasks = [
            {
                "profile_path": str(p),
                "image_path": str(image_path),
                "launches": launches,
                "graph_dir": str(graph_dir) if graph_dir is not None else None,
                "emulate_only": emulate_only,
                "timeout_s": timeout_s,
                "auto_bisect": auto_bisect,
                "bisect_launches": bisect_launches,
                "max_quarantine": max_quarantine,
            }
            for p in profile_paths
        ]
        if max_workers > 1 and len(profile_paths) > 1:
            results: list[dict[str, Any]] = []
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=max_workers,
                initializer=_init_in_process_worker,
                initargs=(str(image_path), worker_env),
            ) as pool:
                futures = [(p, pool.submit(_in_process_worker_task, t)) for p, t in zip(profile_paths, tasks)]
                for p, fut in futures:
                    try:
                        # Allow extra headroom when auto_bisect runs multiple probes per profile.
                        fut_timeout = None if auto_bisect else (timeout_s + 30.0)
                        results.append(fut.result(timeout=fut_timeout))
                    except concurrent.futures.TimeoutError:
                        results.append(
                            {
                                "profile": p.parent.name,
                                "path": str(p),
                                "passed": False,
                                "returncode": -1,
                                "elapsed_s": round(timeout_s, 3),
                                "summary": f"TIMEOUT after {timeout_s}s",
                                "stdout": "",
                                "stderr": f"TIMEOUT after {timeout_s}s\n",
                            }
                        )
        else:
            _init_in_process_worker(str(image_path), worker_env)
            results = [_in_process_worker_task(t) for t in tasks]
    else:
        def _run(p: Path) -> dict[str, Any]:
            res = verify_single_profile(
                p,
                image_path=image_path,
                launches=launches,
                graph_dir=graph_dir,
                emulate_only=emulate_only,
                timeout_s=timeout_s,
                env=worker_env,
            )
            if auto_bisect and not res["passed"]:
                res["bisect"] = bisect_profile(
                    p,
                    res,
                    image_path=image_path,
                    launches=launches,
                    bisect_launches=bisect_launches,
                    max_quarantine=max_quarantine,
                    graph_dir=graph_dir,
                    emulate_only=emulate_only,
                    timeout_s=timeout_s,
                    env=worker_env,
                )
            return res

        if max_workers > 1 and len(profile_paths) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                results = list(pool.map(_run, profile_paths))
        else:
            results = [_run(p) for p in profile_paths]

    wall_s = round(time.perf_counter() - t_wall, 3)
    passed_count = sum(1 for r in results if r["passed"])
    failed_count = len(results) - passed_count
    all_passed = failed_count == 0 and len(results) > 0

    report_dict: dict[str, Any] = {
        "all_passed": all_passed,
        "total": len(results),
        "passed": passed_count,
        "failed": failed_count,
        "workers": max_workers,
        "launches": launches,
        "in_process": in_process,
        "wall_elapsed_s": wall_s,
        "results": results,
    }

    if auto_bisect:
        quarantine_report = build_quarantine_report(results)
        report_dict["quarantine"] = quarantine_report
        if allow_quarantined:
            quarantined_ok = True
            for r in results:
                if r["passed"]:
                    continue
                b = r.get("bisect")
                if not (
                    isinstance(b, dict)
                    and b.get("bisected")
                    and b.get("clean_verified")
                    and not b.get("cap_reached")
                    and int(b.get("clean_count", 0)) > 0
                ):
                    quarantined_ok = False
                    break
            report_dict["exit_ok"] = len(results) > 0 and quarantined_ok
        else:
            report_dict["exit_ok"] = all_passed
    return report_dict


def main(argv: list[str] | None = None) -> int:
    default_workers = min(6, max(4, os.cpu_count() or 4))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "profiles",
        nargs="+",
        help="One or more profile.json paths, profile directories, or glob patterns.",
    )
    parser.add_argument(
        "--image",
        type=Path,
        default=None,
        help=f"Target PE image path (default: {DEFAULT_BFBC2_IMAGE} if present).",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native Win32 launches per profile (default: 10).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=default_workers,
        help=f"Concurrent worker count (default: {default_workers}).",
    )
    parser.add_argument(
        "--graph",
        type=Path,
        default=None,
        help="Optional graph directory forwarded to run_profile.py.",
    )
    parser.add_argument(
        "--emulate-only",
        action="store_true",
        help="Forward --emulate-only to run_profile.py.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Per-profile timeout in seconds (default: 300).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full JSON summary instead of human-readable table.",
    )
    parser.add_argument(
        "--auto-bisect",
        action="store_true",
        help="Automatically bisect failing profiles in a temp copy to isolate failing VAs.",
    )
    parser.add_argument(
        "--quarantine-file",
        type=Path,
        default=None,
        help=f"Write isolated failing VAs to a {QUARANTINE_SCHEMA} JSON file.",
    )
    parser.add_argument(
        "--bisect-launches",
        type=int,
        default=1,
        help="Launches per bisection probe run (default: 1).",
    )
    parser.add_argument(
        "--max-quarantine",
        type=int,
        default=32,
        help="Maximum failing VAs to isolate per profile before stopping (default: 32).",
    )
    parser.add_argument(
        "--allow-quarantined",
        action="store_true",
        help="Exit 0 when --auto-bisect isolates failing VAs and the clean remainder passes.",
    )
    parser.add_argument(
        "--in-process",
        action="store_true",
        help=(
            "Use a persistent worker pool that imports run_profile once and caches the parsed "
            "PE image across profiles, avoiding repeated Python + PE-load startup per shard."
        ),
    )
    args = parser.parse_args(argv)

    image_path = args.image
    if image_path is None:
        if DEFAULT_BFBC2_IMAGE.is_file():
            image_path = DEFAULT_BFBC2_IMAGE
        else:
            parser.error("--image is required when default BFBC2Game.exe is not present.")
    elif not image_path.is_file():
        parser.error(f"Image file not found: {image_path}")

    profile_paths = expand_profile_args(args.profiles)
    if not profile_paths:
        print("verify_profiles_parallel: no profile.json files matched.", file=sys.stderr)
        return 1

    report = verify_profiles(
        profile_paths,
        image_path=image_path,
        launches=args.launches,
        workers=args.workers,
        graph_dir=args.graph,
        emulate_only=args.emulate_only,
        timeout_s=args.timeout,
        auto_bisect=args.auto_bisect,
        bisect_launches=args.bisect_launches,
        max_quarantine=args.max_quarantine,
        allow_quarantined=args.allow_quarantined,
        in_process=args.in_process,
    )

    if args.quarantine_file is not None:
        q_report = report.get("quarantine") or build_quarantine_report(report["results"])
        write_quarantine_file(args.quarantine_file, q_report)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in report["results"]:
            status = "PASS" if r["passed"] else "FAIL"
            print(f"[{status}] {r['profile']:<36} {r['elapsed_s']:>6.2f}s  {r['summary']}")
            if not r["passed"]:
                if r["stdout"].strip():
                    print(f"  STDOUT: {r['stdout'].strip()}")
                if r["stderr"].strip():
                    print(f"  STDERR: {r['stderr'].strip()}")
                b = r.get("bisect")
                if isinstance(b, dict):
                    if b.get("bisected"):
                        cap_note = " (MAX-QUARANTINE CAP REACHED)" if b.get("cap_reached") else ""
                        print(
                            f"  BISECT ({b['mode']}): quarantined={b['quarantined_count']}/{b['total_units']}, "
                            f"clean={b['clean_count']}, steps={b['bisect_steps']}, "
                            f"clean_verified={b['clean_verified']}, elapsed={b['elapsed_s']:.2f}s{cap_note}"
                        )
                        for item in b.get("quarantined", []):
                            print(f"    QUARANTINE {item['va']} ({item['name']}): {item['reason']}")
                    else:
                        print(f"  BISECT: skipped ({b.get('reason', 'unsupported')})")
        print(
            f"\nSummary: {report['passed']}/{report['total']} passed, "
            f"{report['failed']} failed, workers={report['workers']}, "
            f"launches={report['launches']}, wall={report['wall_elapsed_s']:.2f}s"
        )
        if args.auto_bisect and "quarantine" in report:
            q = report["quarantine"]
            print(
                f"Quarantine: {q['quarantined_count']} VA(s) isolated, "
                f"{q['clean_count']} clean VA(s) verified, "
                f"{q['bisect_steps']} bisect step(s)"
            )
        if args.quarantine_file is not None:
            print(f"Quarantine JSON written to: {args.quarantine_file}")

    exit_ok = report["exit_ok"] if args.auto_bisect else report["all_passed"]
    return 0 if exit_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
