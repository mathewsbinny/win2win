"""Visual Coverage & Bottleneck HTML Dashboard Generator for Win2Win.

Builds a lightweight, self-contained, zero-external-dependency interactive HTML
report (embedded schema ``win2win.dashboard.v1``) from:
  - ``program_db.py`` (existing ``--db <program_db.sqlite>`` or auto-built from
    ``--profiles-dir``),
  - ``hybrid_loader/bfbc2_hooks.json`` (live-hooked VAs),
  - ``verify_native_x64_profile.py`` (native x64 widened profiles),
  - Optional ``win2win.hybrid-telemetry.v1`` JSON logs (live hit counts).

Classifies every function and subsystem into 5 color-coded states:
  1. Native x64 Widened                        (emerald #10b981)
  2. Live-Hooked (Phase 1 + Hybrid DLL)        (cyan    #06b6d4)
  3. Phase 1 Verified (x86 C++ Reconstructed)  (blue    #3b82f6)
  4. Hot-Path Blocker (Top Unrecovered Callees)(amber/red #f59e0b / #ef4444)
  5. Unrecovered                               (slate   #475569)
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import program_db  # noqa: E402

DASHBOARD_SCHEMA = "win2win.dashboard.v1"
DEFAULT_TOTAL_TARGET_FUNCTIONS = 98358
DEFAULT_TOP_BLOCKERS = 30
DEFAULT_PROFILES_DIR = SCRIPT_DIR / "profiles"
DEFAULT_HOOKS_MANIFEST = SCRIPT_DIR / "hybrid_loader" / "bfbc2_hooks.json"
DEFAULT_X64_VERIFIER = SCRIPT_DIR / "verify_native_x64_profile.py"

STATE_ORDER: tuple[str, ...] = (
    "native_x64",
    "live_hooked",
    "phase1_verified",
    "hot_path_blocker",
    "unrecovered",
)

STATE_META: dict[str, dict[str, str]] = {
    "native_x64": {
        "id": "native_x64",
        "label": "Native x64 Widened",
        "short_label": "Native x64",
        "color": "#10b981",
        "description": "Widened to native AMD64 C++ and verified for 1:1 behavioral parity",
    },
    "live_hooked": {
        "id": "live_hooked",
        "label": "Live-Hooked (Phase 1 + Hybrid DLL)",
        "short_label": "Live-Hooked",
        "color": "#06b6d4",
        "description": "Phase 1 verified and live-hooked in the hybrid DLL manifest",
    },
    "phase1_verified": {
        "id": "phase1_verified",
        "label": "Phase 1 Verified (x86 C++ Reconstructed)",
        "short_label": "Phase 1 Verified",
        "color": "#3b82f6",
        "description": "Reconstructed x86 C++ profile verified against original binary semantics",
    },
    "hot_path_blocker": {
        "id": "hot_path_blocker",
        "label": "Hot-Path Blocker (Top Unrecovered Callees)",
        "short_label": "Hot-Path Blocker",
        "color": "#f59e0b",
        "critical_color": "#ef4444",
        "description": "Unrecovered callee VAs actively referenced by reconstructed callers",
    },
    "unrecovered": {
        "id": "unrecovered",
        "label": "Unrecovered",
        "short_label": "Unrecovered",
        "color": "#475569",
        "description": "Remaining target binary functions not yet reconstructed",
    },
}


def _eval_int_node(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
        and not isinstance(node.operand.value, bool)
    ):
        return -node.operand.value
    return None


def _eval_iterable_node(
    node: ast.AST,
    module_iterables: dict[str, list[Any]] | None = None,
) -> list[Any] | None:
    if isinstance(node, ast.Name) and module_iterables and node.id in module_iterables:
        return list(module_iterables[node.id])
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "range"
        and not node.keywords
        and 1 <= len(node.args) <= 3
    ):
        int_args: list[int] = []
        for arg in node.args:
            val = _eval_int_node(arg)
            if val is None:
                return None
            int_args.append(val)
        return list(range(*int_args))
    if isinstance(node, (ast.Tuple, ast.List)):
        items: list[Any] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, (int, str)):
                items.append(elt.value)
            elif isinstance(elt, ast.Starred):
                sub = _eval_iterable_node(elt.value, module_iterables)
                if sub is None:
                    return None
                items.extend(sub)
            else:
                return None
        return items
    return None


def _eval_str_node(node: ast.AST, env: dict[str, Any]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return str(env[node.id])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_str_node(node.left, env)
        right = _eval_str_node(node.right, env)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                inner: Any = None
                if isinstance(val.value, ast.Name) and val.value.id in env:
                    inner = env[val.value.id]
                else:
                    inner_int = _eval_int_node(val.value)
                    if inner_int is not None:
                        inner = inner_int
                    else:
                        inner = _eval_str_node(val.value, env)
                if inner is None:
                    return None
                spec = ""
                if val.format_spec is not None:
                    spec_str = _eval_str_node(val.format_spec, env)
                    if spec_str is None:
                        return None
                    spec = spec_str
                parts.append(format(inner, spec))
            else:
                return None
        return "".join(parts)
    return None


def _extract_module_from_dict(dict_node: ast.Dict, env: dict[str, Any]) -> str | None:
    for k, v in zip(dict_node.keys, dict_node.values):
        if isinstance(k, ast.Constant) and k.value == "module":
            return _eval_str_node(v, env)
    return None


def _collect_modules_from_comp(
    elt_node: ast.AST,
    generators: list[ast.comprehension],
    env: dict[str, Any],
    modules: set[str],
    module_iterables: dict[str, list[Any]] | None = None,
) -> None:
    if not generators:
        if isinstance(elt_node, ast.Dict):
            mod = _extract_module_from_dict(elt_node, env)
            if mod is not None:
                modules.add(mod)
        return
    gen = generators[0]
    if not isinstance(gen.target, ast.Name):
        return
    values = _eval_iterable_node(gen.iter, module_iterables)
    if values is None:
        return
    var_name = gen.target.id
    for val in values:
        next_env = dict(env)
        next_env[var_name] = val
        _collect_modules_from_comp(elt_node, generators[1:], next_env, modules, module_iterables)


def _collect_modules_from_sequence(
    node: ast.AST,
    modules: set[str],
    module_iterables: dict[str, list[Any]] | None = None,
) -> None:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        _collect_modules_from_sequence(node.left, modules, module_iterables)
        _collect_modules_from_sequence(node.right, modules, module_iterables)
        return
    if not isinstance(node, (ast.Tuple, ast.List)):
        return
    for elt in node.elts:
        if isinstance(elt, ast.Dict):
            mod = _extract_module_from_dict(elt, {})
            if mod is not None:
                modules.add(mod)
        elif isinstance(elt, ast.Starred) and isinstance(
            elt.value, (ast.GeneratorExp, ast.ListComp)
        ):
            _collect_modules_from_comp(
                elt.value.elt, elt.value.generators, {}, modules, module_iterables
            )


def discover_native_x64_modules(verifier_path: Path | None = None) -> set[str]:
    """Extract the native x64 widened module names from verify_native_x64_profile.py.

    Uses pure AST parsing (supporting literal dict entries, starred
    ``range(...)`` comprehensions with f-strings, and module-level tuple/list
    iterable constants) so this helper has zero external dependencies.
    """
    path = verifier_path or DEFAULT_X64_VERIFIER
    if not path.exists():
        return set()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError):
        return set()

    module_iterables: dict[str, list[Any]] = {}
    modules: set[str] = set()
    for node in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    target_name = t.id
                    value_node = node.value
                    break
        if target_name is None or value_node is None:
            continue
        if target_name == "TARGET_MODULES":
            _collect_modules_from_sequence(value_node, modules, module_iterables)
            break
        evaluated = _eval_iterable_node(value_node, module_iterables)
        if evaluated is not None:
            module_iterables[target_name] = evaluated
    return modules


def load_hook_manifest(hooks_path: Path | None) -> dict[str, Any]:
    """Load live-hooked target VAs from a win2win.hybrid-hook-manifest.v1 JSON file."""
    if hooks_path is None or not hooks_path.exists():
        return {
            "path": None,
            "schema": None,
            "target": None,
            "total_entries": 0,
            "vas": set(),
        }
    data = json.loads(hooks_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{hooks_path}: expected JSON object for hooks manifest")
    vas: set[int] = set()
    hooks = data.get("hooks", [])
    if isinstance(hooks, list):
        for entry in hooks:
            if not isinstance(entry, dict):
                continue
            va = program_db.parse_va(entry.get("target_va"))
            if va is not None:
                vas.add(va)
    return {
        "path": str(hooks_path.resolve()),
        "schema": data.get("schema"),
        "target": data.get("target"),
        "total_entries": len(hooks) if isinstance(hooks, list) else 0,
        "vas": vas,
    }


def classify_subsystem(profile_name: str) -> str:
    """Group a profile directory name into a high-level subsystem bucket."""
    low = profile_name.lower()
    if low.startswith("frostbite_"):
        return "Frostbite Engine"
    if low.startswith("havok_"):
        return "Havok Physics"
    if low.startswith("startup_") or low == "thread_handle_table":
        return "Startup & Runtime"
    if low.startswith("rtti_"):
        return "RTTI & Reflection"
    if low.startswith("engine_bulk_leaves"):
        return "Engine Bulk Leaves"
    if low.startswith("engine_bulk_callgraph"):
        return "Engine Bulk Callgraph"
    if low.startswith("engine_bulk_cfg"):
        return "Engine Bulk CFG"
    if low.startswith("engine_ghidra_giant"):
        return "Engine Ghidra Giants"
    return "Other"


def _collect_from_db(
    db_path: Path,
    *,
    hooks_info: dict[str, Any],
    x64_modules: set[str],
    telemetry_overlay: Counter[int],
    total_target_functions: int,
    top_blockers: int,
) -> dict[str, Any]:
    hooked_vas: set[int] = hooks_info["vas"]

    conn = program_db._open_readonly(db_path)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}

        profile_rows = conn.execute(
            "SELECT name, dir_name, schema, image_sha256, function_count, has_cpp, has_hpp "
            "FROM profiles ORDER BY name ASC"
        ).fetchall()

        func_rows = conn.execute(
            "SELECT va, profile, region_name, symbol, family, is_leaf, live_hits FROM functions"
        ).fetchall()

        callee_rows = conn.execute(
            "SELECT caller_va, callee_va, count FROM callees"
        ).fetchall()

        total_field_accesses = int(
            conn.execute("SELECT COUNT(*) FROM field_accesses").fetchone()[0]
        )
        overlaps = program_db.find_overlaps(conn)
    finally:
        conn.close()

    hot_result = program_db.query_hot_unrecovered(db_path, limit=top_blockers)
    total_unrecovered_callees = int(hot_result["total_unrecovered_callees"])

    # Index functions by VA and by profile
    profiles_by_va: dict[int, set[str]] = defaultdict(set)
    va_hits: dict[int, int] = {}
    va_is_leaf: dict[int, bool] = {}
    family_counts: Counter[str] = Counter()

    prof_vas: dict[str, set[int]] = defaultdict(set)
    prof_leaf_counts: Counter[str] = Counter()
    prof_non_leaf_counts: Counter[str] = Counter()
    prof_live_hits: Counter[str] = Counter()
    prof_live_hooked: Counter[str] = Counter()

    for r in func_rows:
        va = int(r["va"])
        prof = str(r["profile"])
        is_leaf = bool(r["is_leaf"])
        db_hits = int(r["live_hits"] or 0)
        hits = max(db_hits, int(telemetry_overlay.get(va, 0)))
        fam = str(r["family"] or prof)

        profiles_by_va[va].add(prof)
        va_hits[va] = max(va_hits.get(va, 0), hits)
        va_is_leaf[va] = va_is_leaf.get(va, True) and is_leaf
        family_counts[fam] += 1

        if va not in prof_vas[prof]:
            prof_vas[prof].add(va)
            if is_leaf:
                prof_leaf_counts[prof] += 1
            else:
                prof_non_leaf_counts[prof] += 1
            prof_live_hits[prof] += hits
            if va in hooked_vas:
                prof_live_hooked[prof] += 1

    recovered_vas = set(profiles_by_va.keys())

    # Count per-profile callee edges and unrecovered callee references
    prof_callee_edges: Counter[str] = Counter()
    prof_unrecovered_callees: dict[str, set[int]] = defaultdict(set)
    for cr in callee_rows:
        caller_va = int(cr["caller_va"])
        callee_va = int(cr["callee_va"])
        caller_profs = profiles_by_va.get(caller_va)
        if not caller_profs:
            continue
        is_unrec = callee_va not in recovered_vas
        for p in caller_profs:
            prof_callee_edges[p] += 1
            if is_unrec:
                prof_unrecovered_callees[p].add(callee_va)

    # Mutually-exclusive 5-state classification over unique VAs
    va_state: dict[int, str] = {}
    state_counts: Counter[str] = Counter()
    for va, profs in profiles_by_va.items():
        if profs & x64_modules:
            st = "native_x64"
        elif va in hooked_vas:
            st = "live_hooked"
        else:
            st = "phase1_verified"
        va_state[va] = st
        state_counts[st] += 1

    state_counts["hot_path_blocker"] = total_unrecovered_callees
    accounted = (
        state_counts["native_x64"]
        + state_counts["live_hooked"]
        + state_counts["phase1_verified"]
        + state_counts["hot_path_blocker"]
    )
    state_counts["unrecovered"] = max(0, int(total_target_functions) - accounted)
    effective_total = accounted + state_counts["unrecovered"]

    total_verified = (
        state_counts["native_x64"]
        + state_counts["live_hooked"]
        + state_counts["phase1_verified"]
    )
    verified_pct = (
        round((100.0 * total_verified) / effective_total, 2) if effective_total > 0 else 0.0
    )

    states_summary: list[dict[str, Any]] = []
    for st_id in STATE_ORDER:
        cnt = int(state_counts[st_id])
        pct = round((100.0 * cnt) / effective_total, 2) if effective_total > 0 else 0.0
        meta_entry = STATE_META[st_id]
        states_summary.append(
            {
                "id": st_id,
                "label": meta_entry["label"],
                "short_label": meta_entry["short_label"],
                "color": meta_entry["color"],
                "description": meta_entry["description"],
                "count": cnt,
                "pct": pct,
            }
        )

    # Per-profile records & subsystem rollups
    profiles_list: list[dict[str, Any]] = []
    subsystem_acc: dict[str, dict[str, Any]] = {}
    active_x64_profiles = 0

    for pr in profile_rows:
        pname = str(pr["name"])
        display_name = str(pr["dir_name"])
        subsystem = classify_subsystem(pname)
        vas = prof_vas.get(pname, set())
        u_count = len(vas)
        is_x64 = pname in x64_modules
        if is_x64:
            active_x64_profiles += 1

        hook_cnt = int(prof_live_hooked.get(pname, 0))
        hits_cnt = int(prof_live_hits.get(pname, 0))
        leaf_cnt = int(prof_leaf_counts.get(pname, 0))
        non_leaf_cnt = int(prof_non_leaf_counts.get(pname, 0))
        edge_cnt = int(prof_callee_edges.get(pname, 0))
        unrec_callee_cnt = len(prof_unrecovered_callees.get(pname, set()))

        if is_x64:
            p_state = "native_x64"
        elif hook_cnt > 0:
            p_state = "live_hooked"
        else:
            p_state = "phase1_verified"

        profiles_list.append(
            {
                "name": pname,
                "display_name": display_name,
                "subsystem": subsystem,
                "state": p_state,
                "state_label": STATE_META[p_state]["short_label"],
                "state_color": STATE_META[p_state]["color"],
                "function_count": int(pr["function_count"]),
                "unique_vas": u_count,
                "leaf_count": leaf_cnt,
                "non_leaf_count": non_leaf_cnt,
                "is_native_x64": is_x64,
                "live_hook_count": hook_cnt,
                "live_hits": hits_cnt,
                "callee_edges": edge_cnt,
                "unrecovered_callees": unrec_callee_cnt,
                "has_cpp": bool(pr["has_cpp"]),
                "has_hpp": bool(pr["has_hpp"]),
            }
        )

        sub = subsystem_acc.get(subsystem)
        if sub is None:
            sub = {
                "name": subsystem,
                "profile_count": 0,
                "function_count": 0,
                "native_x64": 0,
                "live_hooked": 0,
                "phase1_verified": 0,
                "live_hooks": 0,
                "live_hits": 0,
                "unrecovered_callees": set(),
            }
            subsystem_acc[subsystem] = sub
        sub["profile_count"] += 1
        sub["function_count"] += u_count
        sub["live_hooks"] += hook_cnt
        sub["live_hits"] += hits_cnt
        sub["unrecovered_callees"].update(prof_unrecovered_callees.get(pname, set()))
        for va in vas:
            st = va_state.get(va, "phase1_verified")
            if st in ("native_x64", "live_hooked", "phase1_verified"):
                sub[st] += 1

    state_rank = {s: idx for idx, s in enumerate(STATE_ORDER)}
    profiles_list.sort(
        key=lambda item: (state_rank.get(item["state"], 99), -item["function_count"], item["name"])
    )

    subsystems_list: list[dict[str, Any]] = []
    for sub in subsystem_acc.values():
        unrec_cnt = len(sub["unrecovered_callees"])
        if sub["native_x64"] >= max(sub["live_hooked"], sub["phase1_verified"]) and sub["native_x64"] > 0:
            dom = "native_x64"
        elif sub["live_hooked"] >= sub["phase1_verified"] and sub["live_hooked"] > 0:
            dom = "live_hooked"
        else:
            dom = "phase1_verified"
        subsystems_list.append(
            {
                "name": sub["name"],
                "profile_count": sub["profile_count"],
                "function_count": sub["function_count"],
                "native_x64": sub["native_x64"],
                "live_hooked": sub["live_hooked"],
                "phase1_verified": sub["phase1_verified"],
                "live_hooks": sub["live_hooks"],
                "live_hits": sub["live_hits"],
                "unrecovered_callees": unrec_cnt,
                "dominant_state": dom,
                "dominant_color": STATE_META[dom]["color"],
            }
        )
    subsystems_list.sort(key=lambda s: (-s["function_count"], s["name"]))

    # Format Top Hot-Path Blockers with severity & colors
    blockers_list: list[dict[str, Any]] = []
    for idx, item in enumerate(hot_result["hot_unrecovered"], start=1):
        callers = int(item["caller_count"])
        sites = int(item["total_call_sites"])
        is_critical = idx <= 10 or callers >= 10
        severity = "critical" if is_critical else "high"
        color = "#ef4444" if is_critical else "#f59e0b"
        blockers_list.append(
            {
                "rank": idx,
                "callee_va": item["callee_va"],
                "caller_count": callers,
                "total_call_sites": sites,
                "severity": severity,
                "color": color,
                "sample_callers": item.get("sample_callers", []),
            }
        )

    total_live_hits = sum(va_hits.values())
    leaf_total = sum(1 for v in va_is_leaf.values() if v)
    non_leaf_total = len(recovered_vas) - leaf_total
    matched_hooks = len(hooked_vas & recovered_vas)

    return {
        "schema": DASHBOARD_SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "target": hooks_info.get("target") or "BFBC2Game.exe",
        "sources": {
            "db_schema": meta.get("schema", program_db.DB_SCHEMA),
            "profiles_dir": meta.get("profiles_dir"),
            "hooks_manifest": hooks_info.get("path"),
            "telemetry_files": json.loads(meta.get("telemetry_files", "[]")),
        },
        "kpis": {
            "total_target_functions": int(total_target_functions),
            "effective_total_functions": int(effective_total),
            "total_verified_functions": int(total_verified),
            "verified_pct": verified_pct,
            "total_profiles": len(profiles_list),
            "leaf_functions": leaf_total,
            "non_leaf_functions": non_leaf_total,
            "manifest_hooks": len(hooked_vas),
            "matched_hooks": matched_hooks,
            "native_x64_modules": active_x64_profiles,
            "native_x64_configured_modules": len(x64_modules),
            "native_x64_functions": int(state_counts["native_x64"]),
            "hot_path_blockers_total": total_unrecovered_callees,
            "top_blocker_callers": blockers_list[0]["caller_count"] if blockers_list else 0,
            "total_callee_edges": len(callee_rows),
            "total_field_accesses": total_field_accesses,
            "total_live_hits": int(total_live_hits),
            "overlap_count": len(overlaps),
        },
        "states": states_summary,
        "subsystems": subsystems_list,
        "profiles": profiles_list,
        "hot_path_blockers": blockers_list,
        "top_families": [
            {"family": fam, "count": int(cnt)}
            for fam, cnt in family_counts.most_common(15)
        ],
    }


def collect_dashboard_data(
    *,
    db_path: Path | None = None,
    profiles_dir: Path | None = None,
    hooks_manifest: Path | None = DEFAULT_HOOKS_MANIFEST,
    telemetry_paths: list[Path] | None = None,
    total_target_functions: int = DEFAULT_TOTAL_TARGET_FUNCTIONS,
    x64_modules: set[str] | None = None,
    top_blockers: int = DEFAULT_TOP_BLOCKERS,
) -> dict[str, Any]:
    """Build the ``win2win.dashboard.v1`` data model from SQLite DB or profiles dir."""
    resolved_x64 = (
        set(x64_modules) if x64_modules is not None else discover_native_x64_modules()
    )
    hooks_info = load_hook_manifest(hooks_manifest)
    tel_list = list(telemetry_paths or [])
    telemetry_overlay: Counter[int] = (
        program_db.load_telemetry_hits(tel_list) if tel_list else Counter()
    )

    if db_path is not None:
        return _collect_from_db(
            db_path,
            hooks_info=hooks_info,
            x64_modules=resolved_x64,
            telemetry_overlay=telemetry_overlay,
            total_target_functions=total_target_functions,
            top_blockers=top_blockers,
        )

    pdir = profiles_dir or DEFAULT_PROFILES_DIR
    with tempfile.TemporaryDirectory(prefix="win2win_dash_db_") as tmp:
        tmp_db = Path(tmp) / "program_db.sqlite"
        program_db.build_program_db(
            profiles_dir=pdir,
            out_path=tmp_db,
            telemetry_paths=tel_list,
        )
        return _collect_from_db(
            tmp_db,
            hooks_info=hooks_info,
            x64_modules=resolved_x64,
            telemetry_overlay=telemetry_overlay,
            total_target_functions=total_target_functions,
            top_blockers=top_blockers,
        )


def _fmt_int(value: int) -> str:
    return f"{int(value):,}"


def _render_subsystem_svg(subsystems: list[dict[str, Any]]) -> str:
    if not subsystems:
        return (
            '<svg id="subsystem-svg" viewBox="0 0 680 120" width="100%" role="img" '
            'aria-label="Subsystem coverage chart">'
            '<text x="340" y="64" fill="#94a3b8" text-anchor="middle" font-size="13">'
            "No subsystem data available</text></svg>"
        )

    row_h = 34
    pad_top = 14
    pad_bottom = 16
    label_w = 175
    count_w = 88
    chart_w = 400
    svg_w = label_w + chart_w + count_w + 16
    svg_h = pad_top + len(subsystems) * row_h + pad_bottom
    max_fn = max((s["function_count"] for s in subsystems), default=1) or 1

    parts: list[str] = [
        f'<svg id="subsystem-svg" viewBox="0 0 {svg_w} {svg_h}" width="100%" '
        f'role="img" aria-label="Subsystem reconstruction coverage bar chart">'
    ]
    for i, sub in enumerate(subsystems):
        y = pad_top + i * row_h
        total = max(1, int(sub["function_count"]))
        bar_total_w = max(4.0, (sub["function_count"] / max_fn) * chart_w)
        x_cur = float(label_w)
        safe_name = html.escape(sub["name"])

        parts.append(
            f'<g class="svg-sub-row" data-subsystem="{safe_name}" style="cursor:pointer">'
        )
        parts.append(
            f'<rect x="0" y="{y - 2}" width="{svg_w}" height="{row_h - 4}" rx="6" '
            f'fill="transparent" class="svg-row-hover"/>'
        )
        parts.append(
            f'<text x="{label_w - 10}" y="{y + 17}" fill="#e2e8f0" font-size="12" '
            f'font-weight="600" text-anchor="end">{safe_name}</text>'
        )
        # Background track
        parts.append(
            f'<rect x="{label_w}" y="{y + 4}" width="{chart_w}" height="18" rx="4" '
            f'fill="#1e293b"/>'
        )
        for st_key, color in (
            ("native_x64", "#10b981"),
            ("live_hooked", "#06b6d4"),
            ("phase1_verified", "#3b82f6"),
        ):
            cnt = int(sub[st_key])
            if cnt <= 0:
                continue
            seg_w = (cnt / total) * bar_total_w
            parts.append(
                f'<rect x="{x_cur:.1f}" y="{y + 4}" width="{max(1.5, seg_w):.1f}" '
                f'height="18" rx="2" fill="{color}">'
                f"<title>{safe_name} — {STATE_META[st_key]['short_label']}: "
                f"{_fmt_int(cnt)}</title></rect>"
            )
            x_cur += seg_w

        parts.append(
            f'<text x="{label_w + chart_w + 10}" y="{y + 17}" fill="#cbd5e1" '
            f'font-size="11.5" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">'
            f"{_fmt_int(sub['function_count'])}</text>"
        )
        parts.append("</g>")

    parts.append("</svg>")
    return "".join(parts)


def _render_blockers_svg(blockers: list[dict[str, Any]]) -> str:
    top_n = blockers[:12]
    if not top_n:
        return (
            '<svg id="blockers-svg" viewBox="0 0 680 120" width="100%" role="img" '
            'aria-label="Hot-path blockers chart">'
            '<text x="340" y="64" fill="#94a3b8" text-anchor="middle" font-size="13">'
            "No unrecovered callee blockers detected</text></svg>"
        )

    row_h = 28
    pad_top = 12
    pad_bottom = 14
    label_w = 112
    count_w = 118
    chart_w = 430
    svg_w = label_w + chart_w + count_w + 16
    svg_h = pad_top + len(top_n) * row_h + pad_bottom
    max_callers = max((b["caller_count"] for b in top_n), default=1) or 1

    parts: list[str] = [
        f'<svg id="blockers-svg" viewBox="0 0 {svg_w} {svg_h}" width="100%" '
        f'role="img" aria-label="Top hot-path unrecovered callees chart">'
    ]
    for i, blk in enumerate(top_n):
        y = pad_top + i * row_h
        bar_w = max(4.0, (blk["caller_count"] / max_callers) * chart_w)
        va = html.escape(blk["callee_va"])
        color = html.escape(blk["color"])
        parts.append('<g class="svg-blk-row">')
        parts.append(
            f'<text x="{label_w - 10}" y="{y + 15}" fill="#e2e8f0" font-size="11.5" '
            f'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" '
            f'text-anchor="end">{va}</text>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 3}" width="{chart_w}" height="15" rx="3" '
            f'fill="#1e293b"/>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 3}" width="{bar_w:.1f}" height="15" rx="3" '
            f'fill="{color}">'
            f"<title>{va}: {blk['caller_count']} callers ({blk['total_call_sites']} sites)</title>"
            f"</rect>"
        )
        parts.append(
            f'<text x="{label_w + chart_w + 10}" y="{y + 15}" fill="#cbd5e1" '
            f'font-size="11" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace">'
            f"{blk['caller_count']}c / {blk['total_call_sites']}s</text>"
        )
        parts.append("</g>")
    parts.append("</svg>")
    return "".join(parts)


def render_dashboard_html(data: dict[str, Any]) -> str:
    """Render a self-contained, zero-CDN interactive dark-mode HTML dashboard."""
    kpis = data["kpis"]
    states = data["states"]
    subsystems = data["subsystems"]
    profiles = data["profiles"]
    blockers = data["hot_path_blockers"]

    # Safely embed JSON payload inside <script type="application/json">
    embedded_json = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")

    # Stacked bar segments + legend
    bar_segments_html: list[str] = []
    legend_items_html: list[str] = []
    eff_total = max(1, int(kpis["effective_total_functions"]))
    for st in states:
        cnt = int(st["count"])
        pct = float(st["pct"])
        width_pct = (100.0 * cnt) / eff_total
        color = html.escape(st["color"])
        label = html.escape(st["label"])
        short_label = html.escape(st["short_label"])
        if cnt > 0:
            bar_segments_html.append(
                f'<div class="stack-seg" data-state="{html.escape(st["id"])}" '
                f'style="width:{width_pct:.4f}%;min-width:4px;background:{color}" '
                f'title="{label}: {_fmt_int(cnt)} ({pct:.2f}%)"></div>'
            )
        legend_items_html.append(
            f'<div class="legend-item" data-state="{html.escape(st["id"])}">'
            f'<span class="swatch" style="background:{color}"></span>'
            f'<span class="legend-label">{short_label}</span>'
            f'<span class="legend-val">{_fmt_int(cnt)} '
            f'<span class="muted">({pct:.2f}%)</span></span>'
            f"</div>"
        )

    # Subsystem options for dropdown
    sub_options_html = "".join(
        f'<option value="{html.escape(s["name"])}">'
        f'{html.escape(s["name"])} ({_fmt_int(s["function_count"])})</option>'
        for s in subsystems
    )

    # Pre-render Top 30 Hot-Path Blockers rows
    blocker_rows_html: list[str] = []
    for blk in blockers:
        samples = ", ".join(
            f'{html.escape(str(sc.get("profile") or "?"))} ({html.escape(str(sc.get("caller_va") or ""))})'
            for sc in blk.get("sample_callers", [])
        )
        sev_label = "CRITICAL" if blk["severity"] == "critical" else "HIGH"
        blocker_rows_html.append(
            f'<tr data-search="{html.escape(blk["callee_va"].lower())} {samples.lower()}">'
            f'<td class="mono muted">#{blk["rank"]}</td>'
            f'<td class="mono strong">{html.escape(blk["callee_va"])}</td>'
            f'<td><span class="badge" style="background:{html.escape(blk["color"])}22;'
            f'color:{html.escape(blk["color"])};border:1px solid {html.escape(blk["color"])}66">'
            f"{sev_label}</span></td>"
            f'<td class="mono num">{_fmt_int(blk["caller_count"])}</td>'
            f'<td class="mono num">{_fmt_int(blk["total_call_sites"])}</td>'
            f'<td class="muted small">{samples or "—"}</td>'
            f"</tr>"
        )
    if not blocker_rows_html:
        blocker_rows_html.append(
            '<tr><td colspan="6" class="muted center">No unrecovered callee blockers found.</td></tr>'
        )

    # Pre-render profile table rows
    profile_rows_html: list[str] = []
    for p in profiles:
        st_color = html.escape(p["state_color"])
        st_label = html.escape(p["state_label"])
        search_key = html.escape(
            f'{p["name"]} {p["subsystem"]} {p["state"]} {p["state_label"]}'.lower()
        )
        profile_rows_html.append(
            f'<tr data-state="{html.escape(p["state"])}" '
            f'data-subsystem="{html.escape(p["subsystem"])}" '
            f'data-search="{search_key}">'
            f'<td class="mono strong">{html.escape(p["name"])}</td>'
            f'<td>{html.escape(p["subsystem"])}</td>'
            f'<td><span class="badge" style="background:{st_color}22;color:{st_color};'
            f'border:1px solid {st_color}66">{st_label}</span></td>'
            f'<td class="mono num">{_fmt_int(p["unique_vas"])}</td>'
            f'<td class="mono num muted">{_fmt_int(p["leaf_count"])} / {_fmt_int(p["non_leaf_count"])}</td>'
            f'<td class="mono num">{_fmt_int(p["live_hook_count"])}</td>'
            f'<td class="mono num">{_fmt_int(p["live_hits"])}</td>'
            f'<td class="mono num">{_fmt_int(p["unrecovered_callees"])}</td>'
            f"</tr>"
        )

    overlap_badge = (
        '<span class="pill pill-ok">0 VA Overlaps</span>'
        if kpis["overlap_count"] == 0
        else f'<span class="pill pill-warn">{_fmt_int(kpis["overlap_count"])} VA Overlaps</span>'
    )

    subsystem_svg = _render_subsystem_svg(subsystems)
    blockers_svg = _render_blockers_svg(blockers)
    target_name = html.escape(str(data.get("target") or "BFBC2Game.exe"))
    generated_at = html.escape(str(data.get("generated_at_utc") or ""))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Win2Win Coverage &amp; Bottleneck Dashboard — {target_name}</title>
<style>
:root {{
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #1e293b;
  --border: #334155;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --emerald: #10b981;
  --cyan: #06b6d4;
  --blue: #3b82f6;
  --amber: #f59e0b;
  --red: #ef4444;
  --slate: #475569;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  line-height: 1.45;
}}
.container {{
  max-width: 1400px;
  margin: 0 auto;
  padding: 24px 20px 56px;
}}
header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  margin-bottom: 24px;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--border);
}}
h1 {{
  margin: 0 0 6px;
  font-size: 1.55rem;
  font-weight: 700;
  letter-spacing: -0.02em;
}}
h2 {{
  margin: 0 0 12px;
  font-size: 1.05rem;
  font-weight: 600;
  color: var(--text);
}}
.subtitle {{
  color: var(--muted);
  font-size: 0.875rem;
}}
.header-pills {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}}
.pill {{
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 600;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text);
}}
.pill-ok {{
  background: #10b98120;
  border-color: #10b98166;
  color: var(--emerald);
}}
.pill-warn {{
  background: #ef444420;
  border-color: #ef444466;
  color: var(--red);
}}
.kpi-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 14px;
  margin-bottom: 22px;
}}
.kpi-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 18px;
}}
.kpi-label {{
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  margin-bottom: 6px;
}}
.kpi-value {{
  font-size: 1.75rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin-bottom: 4px;
}}
.kpi-sub {{
  font-size: 0.8rem;
  color: var(--muted);
}}
.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px 20px;
  margin-bottom: 20px;
}}
.stack-bar {{
  display: flex;
  width: 100%;
  height: 22px;
  border-radius: 8px;
  overflow: hidden;
  background: var(--surface-2);
  border: 1px solid var(--border);
  margin: 10px 0 14px;
}}
.stack-seg {{
  height: 100%;
  transition: opacity 0.15s ease;
}}
.stack-seg:hover {{ opacity: 0.82; }}
.legend-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px 16px;
}}
.legend-item {{
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 0.84rem;
}}
.swatch {{
  width: 11px;
  height: 11px;
  border-radius: 3px;
  flex-shrink: 0;
}}
.legend-label {{ font-weight: 600; }}
.legend-val {{ margin-left: auto; font-variant-numeric: tabular-nums; }}
.charts-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
  gap: 20px;
  margin-bottom: 20px;
}}
.charts-grid .card {{ margin-bottom: 0; }}
.svg-row-hover:hover {{ fill: #1e293b88; }}
.toolbar {{
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  margin-bottom: 14px;
}}
input[type="search"], select {{
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 11px;
  font-size: 0.86rem;
  outline: none;
}}
input[type="search"]:focus, select:focus {{
  border-color: var(--cyan);
}}
input[type="search"] {{ min-width: 240px; flex: 1 1 240px; }}
.filter-pills {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}}
.filter-btn {{
  background: var(--surface-2);
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 5px 12px;
  font-size: 0.78rem;
  font-weight: 600;
  cursor: pointer;
}}
.filter-btn.active {{
  background: #06b6d422;
  color: var(--text);
  border-color: var(--cyan);
}}
.table-wrap {{
  overflow-x: auto;
  max-height: 520px;
  overflow-y: auto;
  border: 1px solid var(--border);
  border-radius: 8px;
}}
table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}}
thead th {{
  position: sticky;
  top: 0;
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  user-select: none;
}}
thead th.sortable {{ cursor: pointer; }}
thead th.sortable:hover {{ color: var(--text); }}
tbody td {{
  padding: 9px 12px;
  border-bottom: 1px solid #1e293b;
  vertical-align: middle;
}}
tbody tr:hover {{ background: #1e293b66; }}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.73rem;
  font-weight: 600;
  white-space: nowrap;
}}
.mono {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}}
.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
.strong {{ font-weight: 600; }}
.muted {{ color: var(--muted); }}
.small {{ font-size: 0.78rem; }}
.center {{ text-align: center; }}
.count-note {{
  margin-left: auto;
  font-size: 0.8rem;
  color: var(--muted);
}}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Win2Win Source Reconstruction Dashboard</h1>
      <div class="subtitle">
        Target: <strong class="mono">{target_name}</strong> &middot;
        Generated: <span class="mono">{generated_at}</span>
      </div>
    </div>
    <div class="header-pills">
      <span class="pill mono">{DASHBOARD_SCHEMA}</span>
      {overlap_badge}
    </div>
  </header>

  <section class="kpi-grid" aria-label="Key Performance Indicators">
    <div class="kpi-card">
      <div class="kpi-label">Total Verified Coverage</div>
      <div class="kpi-value" style="color:var(--emerald)">{kpis["verified_pct"]:.2f}%</div>
      <div class="kpi-sub">{_fmt_int(kpis["total_verified_functions"])} / {_fmt_int(kpis["effective_total_functions"])} functions</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Recovered Profiles</div>
      <div class="kpi-value" style="color:var(--blue)">{_fmt_int(kpis["total_profiles"])}</div>
      <div class="kpi-sub">{_fmt_int(kpis["leaf_functions"])} leaf &middot; {_fmt_int(kpis["non_leaf_functions"])} non-leaf</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Live Hybrid Hooks</div>
      <div class="kpi-value" style="color:var(--cyan)">{_fmt_int(kpis["manifest_hooks"])}</div>
      <div class="kpi-sub">{_fmt_int(kpis["matched_hooks"])} matched &middot; {_fmt_int(kpis["total_live_hits"])} live hits</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Native x64 Modules</div>
      <div class="kpi-value" style="color:var(--emerald)">{_fmt_int(kpis["native_x64_modules"])}</div>
      <div class="kpi-sub">{_fmt_int(kpis["native_x64_functions"])} widened functions</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Hot-Path Blockers</div>
      <div class="kpi-value" style="color:var(--amber)">{_fmt_int(kpis["hot_path_blockers_total"])}</div>
      <div class="kpi-sub">Top blocker: {_fmt_int(kpis["top_blocker_callers"])} callers</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Call Graph &amp; Fields</div>
      <div class="kpi-value">{_fmt_int(kpis["total_callee_edges"])}</div>
      <div class="kpi-sub">{_fmt_int(kpis["total_field_accesses"])} field accesses</div>
    </div>
  </section>

  <section class="card" aria-label="5-State Reconstruction Progress">
    <h2>5-State Reconstruction Progress</h2>
    <div class="stack-bar" role="img" aria-label="Stacked progress bar across 5 reconstruction states">
      {"".join(bar_segments_html)}
    </div>
    <div class="legend-grid">
      {"".join(legend_items_html)}
    </div>
  </section>

  <section class="charts-grid" aria-label="Interactive Coverage Charts">
    <div class="card">
      <h2>Subsystem Coverage Breakdown <span class="muted small">(click a bar to filter profiles)</span></h2>
      {subsystem_svg}
    </div>
    <div class="card">
      <h2>Top Hot-Path Unrecovered Callees <span class="muted small">(callers / call sites)</span></h2>
      {blockers_svg}
    </div>
  </section>

  <section class="card" aria-label="Top Hot-Path Blockers">
    <div class="toolbar">
      <h2 style="margin:0">Top {len(blockers)} Hot-Path Blockers</h2>
      <input id="blocker-search" type="search" placeholder="Filter blockers by VA or caller profile...">
      <span id="blocker-count" class="count-note">{len(blockers)} shown</span>
    </div>
    <div class="table-wrap">
      <table id="blockers-table">
        <thead>
          <tr>
            <th>Rank</th>
            <th>Callee VA</th>
            <th>Severity</th>
            <th class="num">Callers</th>
            <th class="num">Call Sites</th>
            <th>Sample Callers</th>
          </tr>
        </thead>
        <tbody>
          {"".join(blocker_rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <section class="card" aria-label="Subsystem and Profile Coverage">
    <div class="toolbar">
      <h2 style="margin:0">Subsystem &amp; Profile Coverage</h2>
      <input id="profile-search" type="search" placeholder="Search profiles, subsystems, or states...">
      <select id="subsystem-filter" aria-label="Filter by subsystem">
        <option value="all">All Subsystems</option>
        {sub_options_html}
      </select>
      <div class="filter-pills" id="state-filters" role="group" aria-label="Filter by state">
        <button type="button" class="filter-btn active" data-state="all">All</button>
        <button type="button" class="filter-btn" data-state="native_x64">Native x64</button>
        <button type="button" class="filter-btn" data-state="live_hooked">Live-Hooked</button>
        <button type="button" class="filter-btn" data-state="phase1_verified">Phase 1 Verified</button>
      </div>
      <span id="profile-count" class="count-note">{len(profiles)} shown</span>
    </div>
    <div class="table-wrap">
      <table id="profiles-table">
        <thead>
          <tr>
            <th class="sortable" data-col="0" data-type="text">Profile</th>
            <th class="sortable" data-col="1" data-type="text">Subsystem</th>
            <th class="sortable" data-col="2" data-type="text">State</th>
            <th class="sortable num" data-col="3" data-type="num">Functions</th>
            <th class="num">Leaf / Non-Leaf</th>
            <th class="sortable num" data-col="5" data-type="num">Live Hooks</th>
            <th class="sortable num" data-col="6" data-type="num">Live Hits</th>
            <th class="sortable num" data-col="7" data-type="num">Unrec. Callees</th>
          </tr>
        </thead>
        <tbody>
          {"".join(profile_rows_html)}
        </tbody>
      </table>
    </div>
  </section>
</div>

<script id="win2win-dashboard-data" type="application/json">{embedded_json}</script>
<script>
(function() {{
  "use strict";
  var dataEl = document.getElementById("win2win-dashboard-data");
  if (!dataEl) return;
  try {{ JSON.parse(dataEl.textContent); }} catch (e) {{ return; }}

  var profileSearch = document.getElementById("profile-search");
  var subsystemSelect = document.getElementById("subsystem-filter");
  var stateButtons = document.querySelectorAll("#state-filters .filter-btn");
  var profileRows = Array.prototype.slice.call(document.querySelectorAll("#profiles-table tbody tr"));
  var profileCount = document.getElementById("profile-count");
  var activeState = "all";

  function applyProfileFilters() {{
    var q = (profileSearch ? profileSearch.value : "").trim().toLowerCase();
    var sub = subsystemSelect ? subsystemSelect.value : "all";
    var shown = 0;
    profileRows.forEach(function(row) {{
      var rState = row.getAttribute("data-state") || "";
      var rSub = row.getAttribute("data-subsystem") || "";
      var rSearch = row.getAttribute("data-search") || "";
      var okState = (activeState === "all" || rState === activeState);
      var okSub = (sub === "all" || rSub === sub);
      var okQuery = (!q || rSearch.indexOf(q) !== -1);
      var visible = okState && okSub && okQuery;
      row.style.display = visible ? "" : "none";
      if (visible) shown += 1;
    }});
    if (profileCount) profileCount.textContent = shown + " shown";
  }}

  if (profileSearch) profileSearch.addEventListener("input", applyProfileFilters);
  if (subsystemSelect) subsystemSelect.addEventListener("change", applyProfileFilters);
  stateButtons.forEach(function(btn) {{
    btn.addEventListener("click", function() {{
      stateButtons.forEach(function(b) {{ b.classList.remove("active"); }});
      btn.classList.add("active");
      activeState = btn.getAttribute("data-state") || "all";
      applyProfileFilters();
    }});
  }});

  // Clicking a subsystem SVG bar filters the profile table
  document.querySelectorAll(".svg-sub-row").forEach(function(g) {{
    g.addEventListener("click", function() {{
      var subName = g.getAttribute("data-subsystem");
      if (!subsystemSelect || !subName) return;
      subsystemSelect.value = (subsystemSelect.value === subName) ? "all" : subName;
      applyProfileFilters();
    }});
  }});

  // Blocker table instant search
  var blockerSearch = document.getElementById("blocker-search");
  var blockerRows = Array.prototype.slice.call(document.querySelectorAll("#blockers-table tbody tr"));
  var blockerCount = document.getElementById("blocker-count");
  if (blockerSearch) {{
    blockerSearch.addEventListener("input", function() {{
      var q = blockerSearch.value.trim().toLowerCase();
      var shown = 0;
      blockerRows.forEach(function(row) {{
        var key = row.getAttribute("data-search") || "";
        var visible = !q || key.indexOf(q) !== -1;
        row.style.display = visible ? "" : "none";
        if (visible) shown += 1;
      }});
      if (blockerCount) blockerCount.textContent = shown + " shown";
    }});
  }}

  // Column sorting on profiles table
  var tbody = document.querySelector("#profiles-table tbody");
  var sortState = {{ col: -1, asc: true }};
  document.querySelectorAll("#profiles-table thead th.sortable").forEach(function(th) {{
    th.addEventListener("click", function() {{
      var col = parseInt(th.getAttribute("data-col"), 10);
      var dtype = th.getAttribute("data-type") || "text";
      var asc = (sortState.col === col) ? !sortState.asc : (dtype === "text");
      sortState = {{ col: col, asc: asc }};
      profileRows.sort(function(a, b) {{
        var av = (a.children[col] ? a.children[col].textContent : "").trim();
        var bv = (b.children[col] ? b.children[col].textContent : "").trim();
        if (dtype === "num") {{
          var an = parseFloat(av.replace(/,/g, "")) || 0;
          var bn = parseFloat(bv.replace(/,/g, "")) || 0;
          return asc ? (an - bn) : (bn - an);
        }}
        return asc ? av.localeCompare(bv) : bv.localeCompare(av);
      }});
      profileRows.forEach(function(r) {{ tbody.appendChild(r); }});
    }});
  }});
}})();
</script>
</body>
</html>
"""


def generate_dashboard(
    *,
    out_html: Path,
    json_out: Path | None = None,
    db_path: Path | None = None,
    profiles_dir: Path | None = None,
    hooks_manifest: Path | None = DEFAULT_HOOKS_MANIFEST,
    telemetry_paths: list[Path] | None = None,
    total_target_functions: int = DEFAULT_TOTAL_TARGET_FUNCTIONS,
    x64_modules: set[str] | None = None,
    top_blockers: int = DEFAULT_TOP_BLOCKERS,
) -> dict[str, Any]:
    """Collect dashboard data, render HTML, and write outputs to disk."""
    data = collect_dashboard_data(
        db_path=db_path,
        profiles_dir=profiles_dir,
        hooks_manifest=hooks_manifest,
        telemetry_paths=telemetry_paths,
        total_target_functions=total_target_functions,
        x64_modules=x64_modules,
        top_blockers=top_blockers,
    )
    html_doc = render_dashboard_html(data)

    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(html_doc, encoding="utf-8")

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(data, indent=2), encoding="utf-8")

    return data


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate Win2Win visual coverage & bottleneck HTML dashboard (win2win.dashboard.v1)."
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output self-contained HTML dashboard path",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional output path for the win2win.dashboard.v1 JSON model",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Existing program_db.sqlite path (if omitted, auto-built from --profiles-dir)",
    )
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory containing reconstruction profiles (used when --db is omitted)",
    )
    parser.add_argument(
        "--hooks-manifest",
        type=Path,
        default=DEFAULT_HOOKS_MANIFEST,
        help="Path to hybrid hook manifest JSON (win2win.hybrid-hook-manifest.v1)",
    )
    parser.add_argument(
        "--telemetry",
        type=Path,
        action="append",
        default=[],
        help="Optional win2win.hybrid-telemetry.v1 JSON file(s) (repeatable)",
    )
    parser.add_argument(
        "--total-target-functions",
        type=int,
        default=DEFAULT_TOTAL_TARGET_FUNCTIONS,
        help=f"Total target binary function count (default: {DEFAULT_TOTAL_TARGET_FUNCTIONS})",
    )
    parser.add_argument(
        "--top-blockers",
        type=int,
        default=DEFAULT_TOP_BLOCKERS,
        help=f"Number of top hot-path unrecovered callees to include (default: {DEFAULT_TOP_BLOCKERS})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print dashboard JSON summary to stdout",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    data = generate_dashboard(
        out_html=args.out,
        json_out=args.json_out,
        db_path=args.db,
        profiles_dir=args.profiles_dir,
        hooks_manifest=args.hooks_manifest,
        telemetry_paths=args.telemetry,
        total_target_functions=args.total_target_functions,
        top_blockers=args.top_blockers,
    )

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        k = data["kpis"]
        print(
            f"Generated {args.out.resolve()} ({data['schema']}): "
            f"{k['verified_pct']:.2f}% verified "
            f"({k['total_verified_functions']:,}/{k['effective_total_functions']:,}), "
            f"{k['total_profiles']} profiles, {k['native_x64_modules']} native x64 modules, "
            f"{k['manifest_hooks']:,} live hooks, {k['hot_path_blockers_total']:,} hot-path blockers."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
