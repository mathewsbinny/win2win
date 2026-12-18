"""Dynamic Hot-Path Prioritizer & Live Fallback Burn-Down Metric for Win2Win.

Parses ``win2win.hybrid-telemetry.v1`` JSON logs, optional Frida/Stalker
branch/call trace JSON/CSV files, and ``tools/source-reconstruction/profiles/``
to compute:

1. **Live Fallback Burn-Down Report** (``win2win.burn-down-report.v1``):
   - ``executed_recovered_calls``
   - ``executed_fallback_calls``
   - ``live_recovered_ratio`` (``recovered / (recovered + fallback)``)
   - ``distinct_hooks_fired``
   - ``simultaneous_detours_installed``
   - ``top_25_hottest_live_functions``

2. **Hot-Path Priority VA List** (``win2win.hot-path-priority.v1``):
   - Ranks observed unrecovered/fallback VAs from Frida/Stalker traces and
     unrecovered callee neighbors of hot live hooks by execution frequency so
     subsequent lifting waves prioritize hot paths first.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import re
from typing import Any

REPORT_SCHEMA = "win2win.burn-down-report.v1"
PRIORITY_SCHEMA = "win2win.hot-path-priority.v1"
TELEMETRY_SCHEMA = "win2win.hybrid-telemetry.v1"

DEFAULT_PROFILES_DIR = Path(__file__).resolve().parent / "profiles"

_HEX_VA_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{6,8})$")
_INVOKE_CALLEE_RE = re.compile(r"ops->invoke_callee\(\s*0x([0-9a-fA-F]+)u?\b")
_FUNC_HEADER_RE = re.compile(
    r"^(?:[\w:\*&\s]+?)\s+((?:recovered_|bulk_leaf_|fb_|hk|granny_|kaim_|snd_)\w+)\s*\([^;]*\)\s*\{",
    re.M,
)
_FUNC_VA_SUFFIX_RE = re.compile(r"_([0-9a-fA-F]{8})$")


def parse_va(value: Any) -> int | None:
    """Parse an integer or hex-string virtual address, returning None if invalid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.lower().startswith("0x"):
            try:
                va = int(text, 16)
                return va if va > 0 else None
            except ValueError:
                return None
        if text.isdigit():
            va = int(text, 10)
            return va if va > 0 else None
        m = _HEX_VA_RE.match(text)
        if m:
            va = int(m.group(1), 16)
            return va if va > 0 else None
    return None


def format_va(va: int) -> str:
    return f"0x{va:08x}"


def index_profiles(profiles_dir: Path | None) -> dict[str, Any]:
    """Index recovered VAs, region metadata, and static callee edges from profiles/."""
    va_to_info: dict[int, dict[str, Any]] = {}
    name_to_va: dict[str, int] = {}
    va_to_callees: dict[int, set[int]] = defaultdict(set)
    profiles_indexed = 0

    if profiles_dir is None or not profiles_dir.exists():
        return {
            "va_to_info": va_to_info,
            "name_to_va": name_to_va,
            "va_to_callees": va_to_callees,
            "profiles_indexed": profiles_indexed,
        }

    for prof_json in sorted(profiles_dir.glob("*/profile.json")):
        try:
            data = json.loads(prof_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        prof_name = prof_json.parent.name
        profiles_indexed += 1
        regions = data.get("regions", {})
        if isinstance(regions, dict):
            for region_name, reg in regions.items():
                if not isinstance(reg, dict):
                    continue
                start_va = parse_va(reg.get("start"))
                end_va = parse_va(reg.get("end"))
                if start_va is None:
                    continue
                va_to_info[start_va] = {
                    "profile": prof_name,
                    "region": region_name,
                    "start_va": start_va,
                    "end_va": end_va,
                }
                name_to_va[region_name] = start_va

        # Scan C++ sources in this profile for direct callee edges (ops->invoke_callee)
        for cpp_file in sorted(prof_json.parent.glob("*.cpp")):
            if cpp_file.name == "fixture_entry.cpp":
                continue
            try:
                text = cpp_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            matches = list(_FUNC_HEADER_RE.finditer(text))
            for idx, m in enumerate(matches):
                fn_name = m.group(1)
                body_start = m.end()
                body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
                body = text[body_start:body_end]
                caller_va = name_to_va.get(fn_name)
                if caller_va is None:
                    m_va = _FUNC_VA_SUFFIX_RE.search(fn_name)
                    if m_va:
                        caller_va = int(m_va.group(1), 16)
                if caller_va is None:
                    continue
                for cm in _INVOKE_CALLEE_RE.finditer(body):
                    callee_va = int(cm.group(1), 16)
                    if callee_va > 0:
                        va_to_callees[caller_va].add(callee_va)

    return {
        "va_to_info": va_to_info,
        "name_to_va": name_to_va,
        "va_to_callees": va_to_callees,
        "profiles_indexed": profiles_indexed,
    }


def parse_telemetry_file(path: Path) -> dict[str, Any]:
    """Load and validate a win2win.hybrid-telemetry.v1 JSON file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != TELEMETRY_SCHEMA:
        raise ValueError(
            f"{path}: expected schema {TELEMETRY_SCHEMA!r}, got {data.get('schema') if isinstance(data, dict) else type(data).__name__!r}"
        )
    return data


def _extract_va_counts_from_json(obj: Any, counts: Counter[int]) -> None:
    """Extract (va -> hit_count) pairs from flexible Frida/Stalker JSON trace layouts."""
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, (str, int)):
                va = parse_va(item)
                if va is not None:
                    counts[va] += 1
            elif isinstance(item, dict):
                va = None
                for key in ("target_va", "target", "va", "address", "callee_va", "to", "pc"):
                    if key in item:
                        va = parse_va(item[key])
                        if va is not None:
                            break
                if va is None:
                    continue
                raw_cnt = None
                for ckey in ("count", "hits", "calls", "executions", "freq", "frequency"):
                    if ckey in item and isinstance(item[ckey], (int, float)) and not isinstance(item[ckey], bool):
                        raw_cnt = int(item[ckey])
                        break
                counts[va] += raw_cnt if (raw_cnt is not None and raw_cnt > 0) else 1
    elif isinstance(obj, dict):
        # Check known container keys first
        handled_container = False
        for key in ("targets", "branches", "calls", "events", "counts", "hot_vas", "fallbacks", "unrecovered"):
            if key in obj:
                _extract_va_counts_from_json(obj[key], counts)
                handled_container = True
        if not handled_container:
            # Treat dict as { "0x00401000": 42, ... }
            for k, v in obj.items():
                va = parse_va(k)
                if va is not None and isinstance(v, (int, float)) and not isinstance(v, bool):
                    if int(v) > 0:
                        counts[va] += int(v)


def parse_trace_file(path: Path) -> Counter[int]:
    """Parse a Frida/Stalker branch/call trace JSON or CSV file into {va: count}."""
    counts: Counter[int] = Counter()
    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames is None:
                return counts
            va_cols = [c for c in reader.fieldnames if c and c.strip().lower() in (
                "target_va", "target", "va", "address", "callee_va", "to", "pc"
            )]
            cnt_cols = [c for c in reader.fieldnames if c and c.strip().lower() in (
                "count", "hits", "calls", "executions", "freq", "frequency"
            )]
            va_col = va_cols[0] if va_cols else reader.fieldnames[0]
            cnt_col = cnt_cols[0] if cnt_cols else None
            for row in reader:
                va = parse_va(row.get(va_col))
                if va is None:
                    continue
                inc = 1
                if cnt_col and row.get(cnt_col):
                    try:
                        parsed = int(str(row[cnt_col]).strip())
                        if parsed > 0:
                            inc = parsed
                    except ValueError:
                        inc = 1
                counts[va] += inc
    else:
        data = json.loads(path.read_text(encoding="utf-8"))
        _extract_va_counts_from_json(data, counts)
    return counts


def compute_burn_down_and_priorities(
    telemetry_docs: list[dict[str, Any]],
    trace_counts: Counter[int] | None = None,
    profile_index: dict[str, Any] | None = None,
    *,
    top_n: int = 25,
    max_priority_vas: int = 200,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute the Live Fallback Burn-Down Report and Hot-Path Priority VA List."""
    if profile_index is None:
        profile_index = {
            "va_to_info": {},
            "name_to_va": {},
            "va_to_callees": {},
            "profiles_indexed": 0,
        }
    va_to_info: dict[int, dict[str, Any]] = profile_index["va_to_info"]
    va_to_callees: dict[int, set[int]] = profile_index["va_to_callees"]

    recovered_vas: set[int] = set(va_to_info.keys())

    # Aggregate telemetry across one or more telemetry JSON documents
    hook_hits_by_va: Counter[int] = Counter()
    hook_name_by_va: dict[int, str] = {}
    installed_vas: set[int] = set()
    registered_vas: set[int] = set()
    telemetry_fallback_hits = 0
    max_simultaneous_detours = 0

    for doc in telemetry_docs:
        fb = int(doc.get("total_fallback_hits", 0) or 0)
        telemetry_fallback_hits += max(0, fb)
        detours_here = int(doc.get("detours_installed", doc.get("hooks_active", 0)) or 0)
        if detours_here > max_simultaneous_detours:
            max_simultaneous_detours = detours_here
        for h in doc.get("hooks", []):
            if not isinstance(h, dict):
                continue
            va = parse_va(h.get("target_va"))
            if va is None:
                continue
            registered_vas.add(va)
            recovered_vas.add(va)
            if h.get("installed"):
                installed_vas.add(va)
            name = str(h.get("name", f"sub_{va:08x}"))
            hook_name_by_va[va] = name
            hits = int(h.get("hits", 0) or 0)
            if hits > 0:
                hook_hits_by_va[va] += hits

    executed_recovered_calls = sum(hook_hits_by_va.values())
    distinct_hooks_fired = sum(1 for v in hook_hits_by_va.values() if v > 0)
    simultaneous_detours_installed = max(max_simultaneous_detours, len(installed_vas))

    # Classify Frida/Stalker trace observations into recovered vs fallback/unrecovered
    trace_recovered_events = 0
    trace_fallback_events = 0
    observed_unrecovered: Counter[int] = Counter()
    if trace_counts:
        for va, cnt in trace_counts.items():
            if cnt <= 0:
                continue
            if va in recovered_vas:
                trace_recovered_events += cnt
            else:
                trace_fallback_events += cnt
                observed_unrecovered[va] += cnt

    executed_fallback_calls = telemetry_fallback_hits + trace_fallback_events
    total_executed = executed_recovered_calls + executed_fallback_calls
    live_recovered_ratio = (
        round(executed_recovered_calls / total_executed, 6) if total_executed > 0 else 0.0
    )

    # Top N hottest live functions
    top_live: list[dict[str, Any]] = []
    for va, hits in sorted(hook_hits_by_va.items(), key=lambda kv: (-kv[1], kv[0]))[:top_n]:
        info = va_to_info.get(va, {})
        share = round(hits / executed_recovered_calls, 6) if executed_recovered_calls > 0 else 0.0
        top_live.append({
            "name": hook_name_by_va.get(va, info.get("region", f"sub_{va:08x}")),
            "target_va": format_va(va),
            "hits": hits,
            "profile": info.get("profile", "unknown"),
            "share_of_recovered_calls": share,
        })

    # Build Hot-Path Priority VA List:
    # 1. Observed unrecovered VAs from Frida/Stalker traces (source="trace_fallback")
    # 2. Unrecovered callee neighbors of hot live hooks (source="hot_hook_callee")
    priority_scores: Counter[int] = Counter()
    priority_sources: dict[int, set[str]] = defaultdict(set)
    priority_callers: dict[int, list[str]] = defaultdict(list)

    for va, cnt in observed_unrecovered.items():
        priority_scores[va] += cnt
        priority_sources[va].add("trace_fallback")

    for caller_va, caller_hits in hook_hits_by_va.items():
        if caller_hits <= 0:
            continue
        caller_name = hook_name_by_va.get(caller_va, format_va(caller_va))
        for callee_va in va_to_callees.get(caller_va, ()):
            if callee_va in recovered_vas:
                continue
            priority_scores[callee_va] += caller_hits
            priority_sources[callee_va].add("hot_hook_callee")
            if len(priority_callers[callee_va]) < 5:
                priority_callers[callee_va].append(caller_name)

    priority_entries: list[dict[str, Any]] = []
    for rank, (va, score) in enumerate(
        sorted(priority_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:max_priority_vas],
        start=1,
    ):
        priority_entries.append({
            "rank": rank,
            "va": format_va(va),
            "frequency": score,
            "trace_hits": observed_unrecovered.get(va, 0),
            "sources": sorted(priority_sources[va]),
            "hot_callers": sorted(priority_callers.get(va, [])),
        })

    report = {
        "schema": REPORT_SCHEMA,
        "executed_recovered_calls": executed_recovered_calls,
        "executed_fallback_calls": executed_fallback_calls,
        "telemetry_fallback_hits": telemetry_fallback_hits,
        "trace_fallback_calls": trace_fallback_events,
        "trace_recovered_calls": trace_recovered_events,
        "live_recovered_ratio": live_recovered_ratio,
        "distinct_hooks_fired": distinct_hooks_fired,
        "simultaneous_detours_installed": simultaneous_detours_installed,
        "hooks_registered": len(registered_vas),
        "profiles_indexed": profile_index["profiles_indexed"],
        "recovered_vas_indexed": len(recovered_vas),
        "top_25_hottest_live_functions": top_live,
    }

    priority_doc = {
        "schema": PRIORITY_SCHEMA,
        "total_candidate_vas": len(priority_scores),
        "emitted_vas": len(priority_entries),
        "priority_vas": priority_entries,
    }

    return report, priority_doc


def format_summary_text(report: dict[str, Any], priority_doc: dict[str, Any]) -> str:
    lines = [
        "=== Win2Win Live Fallback Burn-Down Report ===",
        f"  simultaneous_detours_installed : {report['simultaneous_detours_installed']}",
        f"  hooks_registered               : {report['hooks_registered']}",
        f"  distinct_hooks_fired           : {report['distinct_hooks_fired']}",
        f"  executed_recovered_calls       : {report['executed_recovered_calls']}",
        f"  executed_fallback_calls        : {report['executed_fallback_calls']}",
        f"  live_recovered_ratio           : {report['live_recovered_ratio']:.4%}",
        f"  profiles_indexed               : {report['profiles_indexed']} ({report['recovered_vas_indexed']} recovered VAs)",
        f"  priority_unrecovered_vas       : {priority_doc['emitted_vas']} (of {priority_doc['total_candidate_vas']} candidates)",
    ]
    top_fns = report.get("top_25_hottest_live_functions", [])
    if top_fns:
        lines.append("  Top hottest live functions:")
        for idx, fn in enumerate(top_fns[:10], start=1):
            lines.append(
                f"    {idx:2d}. {fn['name']} ({fn['target_va']}, {fn['profile']}): "
                f"{fn['hits']} hits ({fn['share_of_recovered_calls']:.2%})"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--telemetry",
        action="append",
        required=True,
        type=Path,
        help="Path to win2win.hybrid-telemetry.v1 JSON file (repeatable).",
    )
    parser.add_argument(
        "--trace",
        action="append",
        default=[],
        type=Path,
        help="Optional Frida/Stalker branch/call trace JSON or CSV file (repeatable).",
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Path to tools/source-reconstruction/profiles/ directory.",
    )
    parser.add_argument(
        "--out-report",
        type=Path,
        default=None,
        help="Optional output path for win2win.burn-down-report.v1 JSON.",
    )
    parser.add_argument(
        "--out-priority-vas",
        type=Path,
        default=None,
        help="Optional output path for ranked hot-path priority VAs (.json or .txt).",
    )
    parser.add_argument("--top", type=int, default=25, help="Number of hottest live functions to include.")
    parser.add_argument("--max-priority-vas", type=int, default=200, help="Maximum priority VAs to emit.")
    args = parser.parse_args(argv)

    telemetry_docs = [parse_telemetry_file(p) for p in args.telemetry]
    trace_counts: Counter[int] = Counter()
    for trace_path in args.trace:
        trace_counts.update(parse_trace_file(trace_path))

    profile_index = index_profiles(args.profiles_dir)
    report, priority_doc = compute_burn_down_and_priorities(
        telemetry_docs,
        trace_counts=trace_counts,
        profile_index=profile_index,
        top_n=args.top,
        max_priority_vas=args.max_priority_vas,
    )

    if args.out_report is not None:
        args.out_report.parent.mkdir(parents=True, exist_ok=True)
        args.out_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.out_priority_vas is not None:
        args.out_priority_vas.parent.mkdir(parents=True, exist_ok=True)
        if args.out_priority_vas.suffix.lower() == ".txt":
            args.out_priority_vas.write_text(
                "\n".join(e["va"] for e in priority_doc["priority_vas"]) + ("\n" if priority_doc["priority_vas"] else ""),
                encoding="utf-8",
            )
        else:
            args.out_priority_vas.write_text(
                json.dumps(priority_doc, indent=2) + "\n",
                encoding="utf-8",
            )

    print(format_summary_text(report, priority_doc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
