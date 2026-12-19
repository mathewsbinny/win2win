"""Hardware-Level Hotspot & Antipattern Detector + Interactive Flame Graph for Win2Win.

Consumes sampling / RDTSC / ETW / PMU profiling JSON, optional ``program_db.sqlite``
(schema ``win2win.program-db.v1``), and optional C++ source directories to:

1. Map sample virtual addresses (VAs) onto ``program_db.sqlite`` symbols, regions,
   subsystems, call graphs, field accesses, and calling-convention signatures.
2. Automatically diagnose all 4 performance antipattern classes per hotspot:
   - **Algorithmic hotspots**: nested O(N^2) scan patterns, repeated string hashing
     in hot loops, redundant sorting, tight-loop ``malloc``/``free``/``new``/``delete``
     allocation churn.
   - **Microarchitecture bottlenecks**: high L1/LLC cache miss rates (AoS -> SoA
     candidate), high branch misprediction rates, scalarized float loops
     (SSE2/AVX2 vectorization candidate).
   - **Multithreading & scaling bottlenecks**: single-core saturation (1 core >= 85%
     while remaining cores < 20%), ``CRITICAL_SECTION`` / mutex lock contention,
     cache-line false sharing (<64B cross-thread write stride).
   - **Lifter/bridge overhead**: hot loops retaining compatibility shims
     (``ops->read_u32`` / ``ops->write_u32`` / etc.), un-inlined indirect calls
     (``invoke_callee`` / ``invoke_vcall``), memory barriers, or unnecessary ``x87``
     precision guards.
3. Emit ``hotspot_report.json`` (schema ``win2win.hotspot-profile.v1``) with ranked
   Top-N hotspots, per-subsystem breakdown, antipattern diagnoses, and structured
   **Optimization Briefs** targeting ``targets/<app>/overrides/<symbol>.cpp``.
4. Render ``flamegraph.html``: a standalone, zero-external-CDN interactive HTML5/SVG
   Flame Graph + Subsystem & Antipattern Report with live search, category filtering,
   click-to-zoom, and hover tooltips.

Clean Python API:
    - ``analyze_hotspots(profile_data, *, program_db_path=None, source_dir=None, top_n=20, app=None)``
    - ``diagnose_antipatterns(hotspot, *, source_code=None, profile_context=None)``
    - ``render_flamegraph_html(report)``
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Any

REPORT_SCHEMA = "win2win.hotspot-profile.v1"

# ---------------------------------------------------------------------------
# Address & symbol helpers
# ---------------------------------------------------------------------------

_HEX_VA_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{6,16})$")
_SANITIZE_SYMBOL_RE = re.compile(r"[^a-zA-Z0-9_]+")

# Source-level pattern detectors
_LOOP_HEAD_RE = re.compile(r"\b(for|while)\s*\([^;{}]*")
_STRING_HASH_RE = re.compile(
    r"\b(?:fnv1a|crc32|djb2|murmur|hash_str|hash_cstr|string_hash|str_hash|"
    r"fb_hash_\w+|std::hash\s*<\s*std::string|strcmp|_stricmp|stricmp|strlen)\s*\(",
    re.I,
)
_SORT_CALL_RE = re.compile(
    r"\b(?:std::sort|std::stable_sort|std::partial_sort|qsort|bubble_sort)\s*\("
)
_ALLOC_CHURN_RE = re.compile(
    r"(?:\b(?:malloc|calloc|realloc|free|HeapAlloc|HeapFree|VirtualAlloc|VirtualFree|"
    r"_aligned_malloc|_aligned_free)\s*\(|\bnew\s+(?:\[|\w)|\bdelete(?:\s*\[\])?\s+\w)"
)
_SCALAR_FLOAT_ARITH_RE = re.compile(
    r"\b(?:float|double)\b[^;]*[=+\-*/]|"
    r"\b(?:sqrtf|fabsf|sinf|cosf|tanf|powf|fmaf|floorf|ceilf)\s*\(|"
    r"\b\d+\.\d+[fF]\b|"
    r"(?:\.[xyzw]|->[xyzw])\s*[+\-*/]?="
)
_SIMD_INTRINSIC_RE = re.compile(
    r"\b(?:__m128|__m256|__m512|_mm_|_mm256_|_mm512_|vaddq_|vmulq_)"
)
_LOCK_API_RE = re.compile(
    r"\b(?:EnterCriticalSection|TryEnterCriticalSection|LeaveCriticalSection|"
    r"CRITICAL_SECTION|AcquireSRWLockExclusive|AcquireSRWLockShared|"
    r"WaitForSingleObject|WaitForMultipleObjects|"
    r"std::mutex|std::recursive_mutex|std::lock_guard|std::unique_lock)\b"
)
_COMPAT_SHIM_RE = re.compile(
    r"\bops->(?:read_u8|write_u8|read_u16|write_u16|read_i16|write_i16|"
    r"read_u32|write_u32|read_u64|write_u64|read_f32|write_f32|"
    r"read_f64|write_f64|read_vptr|ptr_read|ptr_write)\s*\("
)
_INDIRECT_CALL_RE = re.compile(
    r"\b(?:ops->)?(?:invoke_callee|invoke_vcall|call_fn)\s*\("
)
_MEMORY_BARRIER_RE = re.compile(
    r"\b(?:_mm_mfence|_mm_sfence|_mm_lfence|MemoryBarrier|ReadWriteBarrier|"
    r"std::atomic_thread_fence|__sync_synchronize|__dmb|__dsb)\s*\("
)
_X87_GUARD_RE = re.compile(
    r"\b(?:_controlfp|_controlfp_s|_control87|_fpreset|fldcw|fstcw|"
    r"fesetround|ScopedX87Precision|x87_precision_guard|x87_guard)\b"
)


def parse_va(value: Any) -> int | None:
    """Parse an integer or hex-string virtual address, returning None if invalid."""
    if isinstance(value, bool) or value is None:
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


def format_va(va: int | None) -> str:
    """Format a virtual address as canonical 0x-prefixed hex."""
    if va is None or va <= 0:
        return "0x00000000"
    if va > 0xFFFFFFFF:
        return f"0x{va:016x}"
    return f"0x{va:08x}"


def sanitize_symbol_filename(symbol: str) -> str:
    """Convert a C++ symbol into a safe override filename stem."""
    cleaned = _SANITIZE_SYMBOL_RE.sub("_", symbol.strip()).strip("_")
    return cleaned or "unnamed_hotspot"


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# program_db.sqlite integration
# ---------------------------------------------------------------------------


def load_program_db_index(db_path: str | Path | None) -> dict[str, Any]:
    """Load function metadata, call graph edges, field accesses, and signatures
    from a ``program_db.sqlite`` database (schema ``win2win.program-db.v1``).
    """
    empty: dict[str, Any] = {
        "loaded": False,
        "db_path": str(db_path) if db_path else None,
        "functions_by_va": {},
        "function_ranges": [],
        "symbol_to_va": {},
        "callers_by_va": defaultdict(list),
        "callees_by_va": defaultdict(list),
        "field_accesses_by_va": defaultdict(list),
        "signatures_by_va": {},
    }
    if not db_path:
        return empty
    path = Path(db_path)
    if not path.is_file():
        return empty

    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        functions_by_va: dict[int, dict[str, Any]] = {}
        function_ranges: list[tuple[int, int, int]] = []
        symbol_to_va: dict[str, int] = {}

        if "functions" in tables:
            for row in conn.execute(
                "SELECT va, end_va, size, profile, region_name, symbol, family, "
                "is_leaf, live_hits FROM functions"
            ):
                va = int(row["va"])
                end_va = int(row["end_va"]) if row["end_va"] is not None else None
                size = int(row["size"]) if row["size"] is not None else None
                if end_va is None and size is not None and size > 0:
                    end_va = va + size
                sym = row["symbol"] or row["region_name"] or f"sub_{va:08x}"
                entry = {
                    "va": va,
                    "end_va": end_va,
                    "size": size,
                    "profile": row["profile"] or "unknown",
                    "region_name": row["region_name"] or sym,
                    "symbol": sym,
                    "family": row["family"],
                    "is_leaf": bool(row["is_leaf"]),
                    "live_hits": int(row["live_hits"] or 0),
                }
                functions_by_va[va] = entry
                if end_va is not None and end_va > va:
                    function_ranges.append((va, end_va, va))
                symbol_to_va[sym] = va
                if row["region_name"]:
                    symbol_to_va[row["region_name"]] = va

        function_ranges.sort(key=lambda item: item[0])

        callers_by_va: dict[int, list[dict[str, Any]]] = defaultdict(list)
        callees_by_va: dict[int, list[dict[str, Any]]] = defaultdict(list)
        if "callees" in tables:
            for row in conn.execute(
                "SELECT caller_va, callee_va, call_kind, self_offset, count FROM callees"
            ):
                caller_va = int(row["caller_va"])
                callee_va = int(row["callee_va"])
                edge = {
                    "caller_va": caller_va,
                    "callee_va": callee_va,
                    "call_kind": row["call_kind"] or "direct",
                    "self_offset": row["self_offset"],
                    "count": int(row["count"] or 1),
                }
                callees_by_va[caller_va].append(edge)
                callers_by_va[callee_va].append(edge)

        field_accesses_by_va: dict[int, list[dict[str, Any]]] = defaultdict(list)
        if "field_accesses" in tables:
            for row in conn.execute(
                "SELECT func_va, base_kind, offset, width, op, inferred_type "
                "FROM field_accesses"
            ):
                field_accesses_by_va[int(row["func_va"])].append(
                    {
                        "base_kind": row["base_kind"],
                        "offset": int(row["offset"]),
                        "width": int(row["width"]),
                        "op": row["op"],
                        "inferred_type": row["inferred_type"],
                    }
                )

        signatures_by_va: dict[int, dict[str, Any]] = {}
        if "callee_signatures" in tables:
            for row in conn.execute(
                "SELECT va, name, calling_convention, stack_cleanup_bytes, "
                "param_count, return_reg, uses_ecx, source_profile, verified "
                "FROM callee_signatures"
            ):
                signatures_by_va[int(row["va"])] = {
                    "va": int(row["va"]),
                    "name": row["name"],
                    "calling_convention": row["calling_convention"],
                    "stack_cleanup_bytes": int(row["stack_cleanup_bytes"] or 0),
                    "param_count": int(row["param_count"] or 0),
                    "return_reg": row["return_reg"] or "eax",
                    "uses_ecx": bool(row["uses_ecx"]),
                    "source_profile": row["source_profile"],
                    "verified": bool(row["verified"]),
                }

        return {
            "loaded": True,
            "db_path": str(path),
            "functions_by_va": functions_by_va,
            "function_ranges": function_ranges,
            "symbol_to_va": symbol_to_va,
            "callers_by_va": callers_by_va,
            "callees_by_va": callees_by_va,
            "field_accesses_by_va": field_accesses_by_va,
            "signatures_by_va": signatures_by_va,
        }
    finally:
        conn.close()


def _resolve_va_in_db(va: int | None, db_index: dict[str, Any]) -> dict[str, Any] | None:
    if va is None or not db_index.get("loaded"):
        return None
    funcs = db_index["functions_by_va"]
    if va in funcs:
        return funcs[va]
    # Binary search over sorted (start_va, end_va, canonical_va)
    ranges = db_index["function_ranges"]
    lo, hi = 0, len(ranges) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        start_va, end_va, canon_va = ranges[mid]
        if start_va <= va < end_va:
            return funcs.get(canon_va)
        if va < start_va:
            hi = mid - 1
        else:
            lo = mid + 1
    return None


def _normalize_symbol_map(raw_map: Any) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    if not isinstance(raw_map, dict):
        return result
    for k, v in raw_map.items():
        va = parse_va(k)
        if va is None:
            continue
        if isinstance(v, str):
            result[va] = {"va": va, "symbol": v, "subsystem": None}
        elif isinstance(v, dict):
            result[va] = {
                "va": va,
                "symbol": v.get("symbol") or v.get("name") or f"sub_{va:08x}",
                "subsystem": v.get("subsystem") or v.get("profile"),
                "source_path": v.get("source_path"),
            }
    return result


# ---------------------------------------------------------------------------
# C++ source inspection helpers
# ---------------------------------------------------------------------------


def _extract_loop_blocks(source_code: str) -> tuple[int, list[str]]:
    """Return ``(max_loop_nesting_depth, list_of_loop_body_texts)``.

    Uses a lightweight brace/statement scanner so nested ``for``/``while`` loops
    and constructs inside loop bodies (hashing, sorting, malloc/free, scalar FP,
    locks, lifter shims) are detected reliably without needing a full C++ parser.
    """
    if not source_code:
        return 0, []

    # Strip single-line and block comments to avoid false positives in comments.
    cleaned = re.sub(r"//[^\n]*", "", source_code)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)

    loop_bodies: list[str] = []
    max_depth = 0
    brace_depth = 0
    loop_brace_stack: list[int] = []
    n = len(cleaned)
    i = 0

    while i < n:
        ch = cleaned[i]
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if cleaned[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if cleaned[i] == quote:
                    i += 1
                    break
                i += 1
            continue

        # Check for 'for' or 'while' keyword
        if (cleaned.startswith("for", i) or cleaned.startswith("while", i)):
            kw = "for" if cleaned.startswith("for", i) else "while"
            prev_ok = i == 0 or not (cleaned[i - 1].isalnum() or cleaned[i - 1] == "_")
            after_idx = i + len(kw)
            next_ok = after_idx < n and not (
                cleaned[after_idx].isalnum() or cleaned[after_idx] == "_"
            )
            if prev_ok and next_ok:
                # Skip whitespace to '('
                j = after_idx
                while j < n and cleaned[j].isspace():
                    j += 1
                if j < n and cleaned[j] == "(":
                    # Find matching ')'
                    paren = 0
                    while j < n:
                        if cleaned[j] == "(":
                            paren += 1
                        elif cleaned[j] == ")":
                            paren -= 1
                            if paren == 0:
                                j += 1
                                break
                        j += 1
                    while j < n and cleaned[j].isspace():
                        j += 1
                    if j < n and cleaned[j] == "{":
                        # Find matching '}' to capture entire loop body
                        body_start = j + 1
                        k = j
                        depth = 0
                        while k < n:
                            if cleaned[k] == "{":
                                depth += 1
                            elif cleaned[k] == "}":
                                depth -= 1
                                if depth == 0:
                                    break
                            k += 1
                        loop_bodies.append(cleaned[body_start:k])
                        brace_depth += 1
                        loop_brace_stack.append(brace_depth)
                        if len(loop_brace_stack) > max_depth:
                            max_depth = len(loop_brace_stack)
                        i = j + 1
                        continue
                    elif j < n and cleaned[j] != ";":
                        # Single-statement loop body
                        semi = cleaned.find(";", j)
                        if semi != -1:
                            stmt = cleaned[j : semi + 1]
                            loop_bodies.append(stmt)
                            cur_depth = len(loop_brace_stack) + 1
                            if cur_depth > max_depth:
                                max_depth = cur_depth
                            # Check if single-statement body itself starts another loop
                            if _LOOP_HEAD_RE.search(stmt):
                                if cur_depth + 1 > max_depth:
                                    max_depth = cur_depth + 1
                            i = j
                            continue

        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            if loop_brace_stack and loop_brace_stack[-1] == brace_depth:
                loop_brace_stack.pop()
            brace_depth = max(0, brace_depth - 1)
        i += 1

    return max_depth, loop_bodies


def _extract_function_snippet(file_text: str, symbol: str) -> str:
    """Extract the body of ``symbol`` from a C++ file if found; else return full text."""
    if not file_text or not symbol:
        return file_text
    pattern = re.compile(rf"\b{re.escape(symbol)}\s*\([^;{{}}]*\)\s*\{{")
    m = pattern.search(file_text)
    if not m:
        return file_text
    brace_start = m.end() - 1
    depth = 0
    for idx in range(brace_start, len(file_text)):
        if file_text[idx] == "{":
            depth += 1
        elif file_text[idx] == "}":
            depth -= 1
            if depth == 0:
                return file_text[m.start() : idx + 1]
    return file_text[m.start() :]


def _load_source_for_hotspot(
    hotspot: dict[str, Any],
    source_dir: Path | None,
    source_cache: dict[Path, str],
) -> tuple[str | None, str | None]:
    """Resolve C++ source code for a hotspot from inline code, source_path, or source_dir."""
    inline_code = hotspot.get("source_code") or hotspot.get("source_snippet")
    source_path_raw = hotspot.get("source_path")
    symbol = str(hotspot.get("symbol") or "")

    if isinstance(inline_code, str) and inline_code.strip():
        return inline_code, str(source_path_raw) if source_path_raw else None

    candidates: list[Path] = []
    if source_path_raw:
        p = Path(str(source_path_raw))
        if p.is_file():
            candidates.append(p)
        elif source_dir is not None and (source_dir / p).is_file():
            candidates.append(source_dir / p)

    if not candidates and source_dir is not None and source_dir.is_dir():
        # Search for matching symbol in .cpp/.hpp/.h/.cc files under source_dir
        sanitized = sanitize_symbol_filename(symbol)
        direct = [
            source_dir / f"{sanitized}.cpp",
            source_dir / f"{symbol}.cpp",
        ]
        for d in direct:
            if d.is_file():
                candidates.append(d)
        if not candidates and symbol:
            for ext in ("*.cpp", "*.cc", "*.cxx", "*.hpp", "*.h"):
                for f in sorted(source_dir.rglob(ext)):
                    if f not in source_cache:
                        try:
                            source_cache[f] = f.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            source_cache[f] = ""
                    if symbol in source_cache[f]:
                        candidates.append(f)
                        break
                if candidates:
                    break

    for path in candidates:
        if path not in source_cache:
            try:
                source_cache[path] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                source_cache[path] = ""
        text = source_cache[path]
        if text:
            return _extract_function_snippet(text, symbol), str(path)

    return None, str(source_path_raw) if source_path_raw else None


# ---------------------------------------------------------------------------
# Antipattern Diagnosis Engine (All 4 Classes)
# ---------------------------------------------------------------------------


def _extract_core_utilization(util: Any) -> list[tuple[str, float]]:
    """Normalize core utilization into a list of ``(core_label, pct)`` tuples."""
    if isinstance(util, list):
        return [(f"core{i}", _safe_float(v)) for i, v in enumerate(util)]
    if isinstance(util, dict):
        return [(str(k), _safe_float(v)) for k, v in util.items()]
    return []


def _check_single_core_saturation(
    core_utils: list[tuple[str, float]],
) -> tuple[bool, str | None, float, float]:
    """Return ``(is_saturated, hot_core_label, hot_pct, max_other_pct)``.

    Rule: exactly 1 core >= 85% while all remaining cores < 20%.
    """
    if len(core_utils) < 2:
        return False, None, 0.0, 0.0
    hot = [(c, v) for c, v in core_utils if v >= 85.0]
    if len(hot) != 1:
        return False, None, 0.0, 0.0
    hot_core, hot_pct = hot[0]
    others = [v for c, v in core_utils if c != hot_core]
    if not others:
        return False, None, 0.0, 0.0
    max_other = max(others)
    if max_other < 20.0:
        return True, hot_core, hot_pct, max_other
    return False, None, 0.0, 0.0


def diagnose_antipatterns(
    hotspot: dict[str, Any],
    *,
    source_code: str | None = None,
    profile_context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Diagnose all 4 antipattern classes for a single hotspot entry.

    Parameters
    ----------
    hotspot:
        Normalized hotspot dict (or raw sample dict) with metrics such as
        ``pmu``, ``l1_misses``, ``llc_misses``, ``branch_misses``, ``instructions``,
        ``lock_wait_ms``, ``memory_stride_bytes``, ``core_utilization``,
        ``loop_metrics``, ``lifter_metrics``, etc.
    source_code:
        Optional C++ source code string for this hotspot.
    profile_context:
        Optional profile-level context (e.g., system-wide ``core_utilization``).

    Returns
    -------
    list[dict[str, Any]]
        List of structured antipattern diagnoses across the 4 classes:
        ``algorithmic``, ``microarchitecture``, ``multithreading``, ``lifter_bridge``.
    """
    findings: list[dict[str, Any]] = []
    ctx = profile_context or {}
    code = source_code if source_code is not None else (
        hotspot.get("source_code") or hotspot.get("source_snippet") or ""
    )
    if not isinstance(code, str):
        code = ""

    pmu = hotspot.get("pmu") if isinstance(hotspot.get("pmu"), dict) else {}
    loop_m = (
        hotspot.get("loop_metrics")
        if isinstance(hotspot.get("loop_metrics"), dict)
        else {}
    )
    lifter_m = (
        hotspot.get("lifter_metrics")
        if isinstance(hotspot.get("lifter_metrics"), dict)
        else {}
    )

    instructions = _safe_float(
        pmu.get("instructions", hotspot.get("instructions", 0))
    )
    l1_misses = _safe_float(pmu.get("l1_misses", hotspot.get("l1_misses", 0)))
    l1_accesses = _safe_float(pmu.get("l1_accesses", hotspot.get("l1_accesses", 0)))
    llc_misses = _safe_float(pmu.get("llc_misses", hotspot.get("llc_misses", 0)))
    llc_accesses = _safe_float(pmu.get("llc_accesses", hotspot.get("llc_accesses", 0)))
    branch_misses = _safe_float(
        pmu.get("branch_misses", hotspot.get("branch_misses", 0))
    )
    branches = _safe_float(pmu.get("branches", hotspot.get("branches", 0)))
    scalar_fp_ops = _safe_float(
        pmu.get("scalar_fp_ops", hotspot.get("scalar_fp_ops", 0))
    )
    simd_fp_ops = _safe_float(pmu.get("simd_fp_ops", hotspot.get("simd_fp_ops", 0)))

    inclusive_ms = _safe_float(hotspot.get("inclusive_ms", 0.0))
    lock_wait_ms = _safe_float(hotspot.get("lock_wait_ms", 0.0))
    memory_stride = _safe_int(hotspot.get("memory_stride_bytes", 0))
    cross_thread_stride = _safe_int(
        hotspot.get("cross_thread_write_stride_bytes", 0)
    )
    writer_threads = _safe_int(
        hotspot.get("writer_threads", hotspot.get("shared_write_threads", 0))
    )
    cross_thread_writes = bool(hotspot.get("cross_thread_writes", False))

    max_loop_depth, loop_bodies = _extract_loop_blocks(code)
    joined_loops = "\n".join(loop_bodies)

    # =========================================================================
    # 1. ALGORITHMIC HOTSPOTS
    # =========================================================================

    # 1a. Nested O(N^2) scan patterns
    metric_depth = _safe_int(
        loop_m.get("nesting_depth", hotspot.get("loop_nesting_depth", 0))
    )
    est_complexity = str(
        loop_m.get("estimated_complexity", hotspot.get("estimated_complexity", ""))
    )
    nested_scan_flag = bool(
        loop_m.get("nested_o_n2_scan", hotspot.get("nested_o_n2_scan", False))
    )
    if (
        max_loop_depth >= 2
        or metric_depth >= 2
        or "n^2" in est_complexity.lower()
        or "n2" in est_complexity.lower()
        or nested_scan_flag
    ):
        depth_seen = max(max_loop_depth, metric_depth, 2)
        findings.append(
            {
                "category": "algorithmic",
                "kind": "nested_o_n2_scan",
                "severity": "high",
                "confidence": 0.9 if max_loop_depth >= 2 else 0.8,
                "evidence": (
                    f"Nested loop scan detected (depth={depth_seen}"
                    + (f", complexity={est_complexity}" if est_complexity else "")
                    + ")."
                ),
                "recommendation": (
                    "Replace nested O(N^2) linear scan with a spatial hash, "
                    "flat_hash_map / radix index, or sorted merge sweep (O(N log N) or O(N))."
                ),
            }
        )

    # 1b. Repeated string hashing in hot loops
    hash_in_loop = bool(_STRING_HASH_RE.search(joined_loops))
    hash_metric = _safe_int(
        loop_m.get("string_hashes_in_loop", hotspot.get("string_hashes_in_loop", 0))
    )
    if hash_in_loop or hash_metric > 0 or bool(hotspot.get("repeated_string_hashing")):
        findings.append(
            {
                "category": "algorithmic",
                "kind": "repeated_string_hashing",
                "severity": "medium",
                "confidence": 0.9 if hash_in_loop else 0.8,
                "evidence": (
                    "String hashing / string comparison invoked inside a hot loop"
                    + (f" ({hash_metric} calls/iter)." if hash_metric > 0 else ".")
                ),
                "recommendation": (
                    "Intern strings to 32/64-bit StringId handles at load time and "
                    "compare integer IDs directly in hot loops."
                ),
            }
        )

    # 1c. Redundant sorting
    sort_in_loop = bool(_SORT_CALL_RE.search(joined_loops))
    sorts_per_frame = _safe_int(
        loop_m.get("sorts_per_frame", hotspot.get("sorts_per_frame", 0))
    )
    if sort_in_loop or sorts_per_frame > 1 or bool(hotspot.get("redundant_sorting")):
        findings.append(
            {
                "category": "algorithmic",
                "kind": "redundant_sorting",
                "severity": "medium",
                "confidence": 0.9 if sort_in_loop else 0.8,
                "evidence": (
                    "Sorting routine called repeatedly inside hot loop"
                    + (f" ({sorts_per_frame} sorts/frame)." if sorts_per_frame > 1 else ".")
                ),
                "recommendation": (
                    "Hoist sorting out of the inner loop, maintain an incrementally "
                    "sorted / dirty-flagged array, or use radix/counting sort for bounded keys."
                ),
            }
        )

    # 1d. Tight-loop malloc/free churn
    alloc_in_loop = bool(_ALLOC_CHURN_RE.search(joined_loops))
    alloc_count = _safe_int(
        loop_m.get(
            "alloc_count",
            hotspot.get("alloc_count", hotspot.get("allocs_per_call", 0)),
        )
    )
    if alloc_in_loop or alloc_count >= 16 or bool(hotspot.get("tight_loop_alloc_churn")):
        findings.append(
            {
                "category": "algorithmic",
                "kind": "tight_loop_alloc_churn",
                "severity": "high",
                "confidence": 0.95 if alloc_in_loop else 0.85,
                "evidence": (
                    "Heap allocation/deallocation (malloc/free/new/delete) inside tight loop"
                    + (f" (alloc_count={alloc_count})." if alloc_count > 0 else ".")
                ),
                "recommendation": (
                    "Hoist temporary buffers outside the loop and back transient "
                    "allocations with a reusable frame arena, ring buffer, or fixed pool."
                ),
            }
        )

    # =========================================================================
    # 2. MICROARCHITECTURE BOTTLENECKS
    # =========================================================================

    # 2a. High L1 / LLC cache miss rates (AoS -> SoA candidate)
    l1_miss_rate = (l1_misses / l1_accesses) if l1_accesses > 0 else 0.0
    l1_mpki = (l1_misses * 1000.0 / instructions) if instructions > 0 else 0.0
    llc_miss_rate = (llc_misses / llc_accesses) if llc_accesses > 0 else 0.0
    llc_mpki = (llc_misses * 1000.0 / instructions) if instructions > 0 else 0.0

    high_l1 = (l1_accesses > 0 and l1_miss_rate >= 0.05) or (
        instructions > 0 and l1_mpki >= 20.0
    )
    high_llc = (llc_accesses > 0 and llc_miss_rate >= 0.03) or (
        instructions > 0 and llc_mpki >= 5.0
    )
    if high_l1 or high_llc:
        parts: list[str] = []
        if high_l1:
            if l1_accesses > 0:
                parts.append(f"L1 miss rate={l1_miss_rate * 100:.1f}%")
            else:
                parts.append(f"L1 MPKI={l1_mpki:.1f}")
        if high_llc:
            if llc_accesses > 0:
                parts.append(f"LLC miss rate={llc_miss_rate * 100:.1f}%")
            else:
                parts.append(f"LLC MPKI={llc_mpki:.1f}")
        if memory_stride > 0:
            parts.append(f"stride={memory_stride}B")
        findings.append(
            {
                "category": "microarchitecture",
                "kind": "cache_miss_aos_to_soa",
                "severity": "high" if high_llc else "medium",
                "confidence": 0.9,
                "evidence": f"Cache bottleneck ({', '.join(parts)}): strong AoS -> SoA candidate.",
                "recommendation": (
                    "Refactor hot Array-of-Structures (AoS) records into cache-friendly "
                    "Structure-of-Arrays (SoA) contiguous lanes, shrink hot fields to fit "
                    "64B cache lines, and add software prefetching where stride is irregular."
                ),
            }
        )

    # 2b. High branch misprediction rates
    branch_miss_rate = (branch_misses / branches) if branches > 0 else 0.0
    branch_mpki = (branch_misses * 1000.0 / instructions) if instructions > 0 else 0.0
    if (branches > 0 and branch_miss_rate >= 0.05) or (
        instructions > 0 and branch_mpki >= 10.0
    ):
        ev = (
            f"Branch miss rate={branch_miss_rate * 100:.1f}%"
            if branches > 0
            else f"Branch MPKI={branch_mpki:.1f}"
        )
        findings.append(
            {
                "category": "microarchitecture",
                "kind": "branch_misprediction",
                "severity": "high" if (branch_miss_rate >= 0.10 or branch_mpki >= 20.0) else "medium",
                "confidence": 0.9,
                "evidence": f"High branch misprediction ({ev}).",
                "recommendation": (
                    "Convert unpredictable data-dependent branches into branchless "
                    "conditional moves (cmov/bitmasks), partition work by predicate, "
                    "or split cold error paths with [[unlikely]]."
                ),
            }
        )

    # 2c. Scalarized float loops (SSE2/AVX2 vectorization candidate)
    scalar_loop_in_src = bool(
        joined_loops
        and _SCALAR_FLOAT_ARITH_RE.search(joined_loops)
        and not _SIMD_INTRINSIC_RE.search(joined_loops)
    )
    total_fp = scalar_fp_ops + simd_fp_ops
    scalar_fp_ratio = (scalar_fp_ops / total_fp) if total_fp > 0 else 0.0
    scalar_fp_metric = (scalar_fp_ops > 0 and scalar_fp_ratio >= 0.75) or bool(
        hotspot.get("scalar_float_loop", False)
    )
    if scalar_loop_in_src or scalar_fp_metric:
        ev_parts = []
        if scalar_loop_in_src:
            ev_parts.append("scalar float arithmetic loop without SSE2/AVX2 intrinsics")
        if scalar_fp_ops > 0:
            ev_parts.append(f"scalar FP share={scalar_fp_ratio * 100:.1f}%")
        findings.append(
            {
                "category": "microarchitecture",
                "kind": "scalarized_float_loop",
                "severity": "medium",
                "confidence": 0.85,
                "evidence": (
                    "Scalarized floating-point loop ("
                    + (", ".join(ev_parts) or "flagged")
                    + "): SSE2/AVX2 vectorization candidate."
                ),
                "recommendation": (
                    "Vectorize hot scalar float loop with SSE2/AVX2 (4-wide __m128 or "
                    "8-wide __m256 lanes) over 16/32-byte aligned SoA arrays."
                ),
            }
        )

    # =========================================================================
    # 3. MULTITHREADING & SCALING BOTTLENECKS
    # =========================================================================

    # 3a. Single-core saturation (1 core >= 85% while remaining cores < 20%)
    sample_core_utils = _extract_core_utilization(hotspot.get("core_utilization"))
    profile_core_utils = _extract_core_utilization(ctx.get("core_utilization"))
    core_utils_to_check = sample_core_utils or profile_core_utils
    is_sat, hot_core, hot_pct, max_other = _check_single_core_saturation(
        core_utils_to_check
    )
    if is_sat:
        # Ensure this hotspot actually runs on the saturated core (or core_id is unspecified
        # and the hotspot itself carries the core_utilization or has >= 5% share).
        hs_core = hotspot.get("core_id")
        hs_core_label = (
            f"core{hs_core}"
            if isinstance(hs_core, int)
            else (str(hs_core) if hs_core is not None else None)
        )
        on_hot_core = (
            hs_core_label is None
            or hs_core_label == hot_core
            or str(hs_core) == hot_core
        )
        if on_hot_core and (
            bool(sample_core_utils)
            or _safe_float(hotspot.get("inclusive_pct", 0.0)) >= 5.0
            or _safe_float(hotspot.get("self_pct", 0.0)) >= 5.0
        ):
            findings.append(
                {
                    "category": "multithreading",
                    "kind": "single_core_saturation",
                    "severity": "high",
                    "confidence": 0.95,
                    "evidence": (
                        f"Single-core saturation: {hot_core} at {hot_pct:.1f}% "
                        f"while remaining cores <= {max_other:.1f}% (<20%)."
                    ),
                    "recommendation": (
                        "Decompose frame/batch work into independent parallel jobs "
                        "dispatched across a worker thread pool (fiber/job system) "
                        "to scale across idle CPU cores."
                    ),
                }
            )

    # 3b. CRITICAL_SECTION / mutex lock contention
    lock_ratio = (lock_wait_ms / inclusive_ms) if inclusive_ms > 0 else 0.0
    lock_in_src = bool(_LOCK_API_RE.search(code))
    lock_in_loop = bool(_LOCK_API_RE.search(joined_loops))
    if lock_wait_ms >= 1.0 or lock_ratio >= 0.10 or lock_in_loop or (
        lock_in_src and lock_wait_ms > 0
    ):
        ev_parts = []
        if lock_wait_ms > 0:
            ev_parts.append(f"lock_wait={lock_wait_ms:.2f}ms")
        if lock_ratio >= 0.10:
            ev_parts.append(f"{lock_ratio * 100:.1f}% of inclusive time")
        if lock_in_src:
            ev_parts.append("CRITICAL_SECTION/mutex primitive in hot path")
        findings.append(
            {
                "category": "multithreading",
                "kind": "lock_contention",
                "severity": "high" if (lock_wait_ms >= 2.0 or lock_ratio >= 0.20) else "medium",
                "confidence": 0.9,
                "evidence": f"Lock contention detected ({', '.join(ev_parts)}).",
                "recommendation": (
                    "Replace coarse CRITICAL_SECTION / mutex locks with lock-free "
                    "atomics, striped/sharded locks, SRWLock reader-writer locks, "
                    "or thread-local staging queues merged once per frame."
                ),
            }
        )

    # 3c. Cache-line false sharing (<64B cross-thread write stride)
    effective_write_stride = (
        cross_thread_stride
        if cross_thread_stride > 0
        else (memory_stride if (writer_threads >= 2 or cross_thread_writes) else 0)
    )
    if 0 < effective_write_stride < 64 and (
        cross_thread_stride > 0 or writer_threads >= 2 or cross_thread_writes
    ):
        findings.append(
            {
                "category": "multithreading",
                "kind": "cache_line_false_sharing",
                "severity": "high",
                "confidence": 0.9,
                "evidence": (
                    f"Cross-thread write stride is {effective_write_stride}B (<64B cache line)"
                    + (f" across {writer_threads} writer threads." if writer_threads >= 2 else ".")
                ),
                "recommendation": (
                    "Pad per-thread mutable state with alignas(64) (64-byte cache-line "
                    "isolation) or accumulate into stack/thread-local variables before publishing."
                ),
            }
        )

    # =========================================================================
    # 4. LIFTER / BRIDGE OVERHEAD
    # =========================================================================

    # 4a. Compatibility memory shims (ops->read_u32 / ops->write_u32 / etc.)
    shim_matches = _COMPAT_SHIM_RE.findall(code)
    shim_in_loop = bool(_COMPAT_SHIM_RE.search(joined_loops))
    shim_metric = _safe_int(
        lifter_m.get("compat_shim_calls", hotspot.get("compat_shim_calls", 0))
    )
    if shim_matches or shim_metric > 0:
        count = max(len(shim_matches), shim_metric)
        findings.append(
            {
                "category": "lifter_bridge",
                "kind": "compat_memory_shim",
                "severity": "high" if (shim_in_loop or count >= 4) else "medium",
                "confidence": 0.95,
                "evidence": (
                    f"Lifter compatibility memory shims (ops->read_*/write_*) present "
                    f"(count={count}"
                    + (", inside hot loop" if shim_in_loop else "")
                    + ")."
                ),
                "recommendation": (
                    "Promote virtual-address memory shims (ops->read_u32/write_u32) "
                    "to direct typed native C++ struct pointer dereferences in an override."
                ),
            }
        )

    # 4b. Un-inlined indirect calls (invoke_callee / invoke_vcall / call_fn)
    indirect_matches = _INDIRECT_CALL_RE.findall(code)
    indirect_metric = _safe_int(
        lifter_m.get(
            "invoke_callee_calls",
            hotspot.get("invoke_callee_calls", hotspot.get("indirect_calls", 0)),
        )
    )
    if indirect_matches or indirect_metric > 0:
        count = max(len(indirect_matches), indirect_metric)
        findings.append(
            {
                "category": "lifter_bridge",
                "kind": "uninlined_indirect_call",
                "severity": "high" if count >= 2 else "medium",
                "confidence": 0.95,
                "evidence": (
                    f"Un-inlined lifter indirect dispatch (invoke_callee / invoke_vcall) "
                    f"detected (count={count})."
                ),
                "recommendation": (
                    "Devirtualize and directly link known target callees (or inline "
                    "small leaf callees) in the native C++ override."
                ),
            }
        )

    # 4c. Memory barriers in hot paths
    barrier_matches = _MEMORY_BARRIER_RE.findall(code)
    barrier_metric = _safe_int(
        lifter_m.get("memory_barriers", hotspot.get("memory_barriers", 0))
    )
    if barrier_matches or barrier_metric > 0:
        count = max(len(barrier_matches), barrier_metric)
        findings.append(
            {
                "category": "lifter_bridge",
                "kind": "memory_barrier_overhead",
                "severity": "medium",
                "confidence": 0.9,
                "evidence": (
                    f"Explicit memory barrier/fence in hot path (count={count})."
                ),
                "recommendation": (
                    "Hoist or remove redundant full fences (_mm_mfence / MemoryBarrier) "
                    "and downgrade to acquire/release semantics where needed."
                ),
            }
        )

    # 4d. Unnecessary x87 precision guards
    x87_matches = _X87_GUARD_RE.findall(code)
    x87_metric = _safe_int(
        lifter_m.get("x87_guards", hotspot.get("x87_guards", 0))
    )
    if x87_matches or x87_metric > 0:
        count = max(len(x87_matches), x87_metric)
        findings.append(
            {
                "category": "lifter_bridge",
                "kind": "x87_precision_guard",
                "severity": "medium",
                "confidence": 0.9,
                "evidence": (
                    f"x87 FPU control-word / precision guard in hot path (count={count})."
                ),
                "recommendation": (
                    "Remove per-call x87 control-word guards (_controlfp/fldcw) and "
                    "use native IEEE-754 SSE2 scalar/vector floating-point instructions."
                ),
            }
        )

    return findings


# ---------------------------------------------------------------------------
# Optimization Brief builder
# ---------------------------------------------------------------------------


def _build_optimization_brief(
    rank: int,
    hotspot: dict[str, Any],
    app_name: str,
    db_index: dict[str, Any],
) -> dict[str, Any]:
    """Construct a structured Optimization Brief for a Top-N hotspot."""
    va_int = parse_va(hotspot.get("va"))
    symbol = str(hotspot.get("symbol") or format_va(va_int))
    sanitized = sanitize_symbol_filename(symbol)
    app_slug = sanitize_symbol_filename(app_name or "app").lower()
    target_override = f"targets/{app_slug}/overrides/{sanitized}.cpp"

    invariants: list[str] = []
    if va_int is not None and db_index.get("loaded"):
        func_info = _resolve_va_in_db(va_int, db_index)
        if func_info:
            if func_info.get("is_leaf"):
                invariants.append("Leaf function (no outgoing non-inline calls in program_db)")
            if func_info.get("size"):
                invariants.append(f"Original binary span: {func_info['size']} bytes")
        sig = db_index["signatures_by_va"].get(va_int)
        if sig:
            invariants.append(
                f"ABI: {sig['calling_convention']} "
                f"(params={sig['param_count']}, stack_cleanup={sig['stack_cleanup_bytes']}B, "
                f"ret={sig['return_reg']})"
            )
        fields = db_index["field_accesses_by_va"].get(va_int, [])
        if fields:
            offsets = sorted({f["offset"] for f in fields})
            invariants.append(
                f"Struct field accesses at {len(offsets)} distinct offsets "
                f"(range 0x{offsets[0]:x}..0x{offsets[-1]:x})"
            )

    if hotspot.get("invariants") and isinstance(hotspot["invariants"], list):
        for inv in hotspot["invariants"]:
            if isinstance(inv, str) and inv not in invariants:
                invariants.append(inv)

    if not invariants:
        invariants.append("Preserve observable outputs, memory side-effects, and ABI contract")

    antipatterns = hotspot.get("antipatterns", [])
    if antipatterns:
        strategies = [ap["recommendation"] for ap in antipatterns]
        recommended_strategy = " ".join(strategies)
    else:
        recommended_strategy = (
            "Profile assembly hot inner loop, verify compiler auto-vectorization, "
            "and specialize native C++ implementation in override."
        )

    return {
        "rank": rank,
        "va": format_va(va_int) if va_int is not None else hotspot.get("va", "0x00000000"),
        "symbol": symbol,
        "subsystem": hotspot.get("subsystem", "unknown"),
        "self_pct": round(_safe_float(hotspot.get("self_pct")), 3),
        "inclusive_pct": round(_safe_float(hotspot.get("inclusive_pct")), 3),
        "self_ms": round(_safe_float(hotspot.get("self_ms")), 4),
        "inclusive_ms": round(_safe_float(hotspot.get("inclusive_ms")), 4),
        "callers": hotspot.get("callers", []),
        "callees": hotspot.get("callees", []),
        "invariants": invariants,
        "memory_stride_bytes": _safe_int(hotspot.get("memory_stride_bytes", 0)),
        "antipatterns": [
            {"category": ap["category"], "kind": ap["kind"], "severity": ap["severity"]}
            for ap in antipatterns
        ],
        "recommended_strategy": recommended_strategy,
        "target_override_path": target_override,
    }


# ---------------------------------------------------------------------------
# Flame Graph tree builder
# ---------------------------------------------------------------------------


def build_flame_tree(
    stack_records: list[dict[str, Any]],
    hotspot_by_symbol: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Build a merged call-stack tree for interactive SVG flame graph rendering."""
    root: dict[str, Any] = {
        "name": "all",
        "va": "",
        "subsystem": "root",
        "value": 0.0,
        "self_value": 0.0,
        "antipatterns": [],
        "children": {},
    }

    for rec in stack_records:
        frames: list[str] = rec["frames"]
        weight = max(0.0, _safe_float(rec["weight"]))
        if weight <= 0.0 or not frames:
            continue
        root["value"] += weight
        node = root
        for idx, frame_sym in enumerate(frames):
            children = node["children"]
            if frame_sym not in children:
                hs = hotspot_by_symbol.get(frame_sym, {})
                children[frame_sym] = {
                    "name": frame_sym,
                    "va": hs.get("va", ""),
                    "subsystem": hs.get("subsystem", "unknown"),
                    "value": 0.0,
                    "self_value": 0.0,
                    "antipatterns": [
                        f"{ap['category']}:{ap['kind']}"
                        for ap in hs.get("antipatterns", [])
                    ],
                    "children": {},
                }
            child = children[frame_sym]
            child["value"] += weight
            if idx == len(frames) - 1:
                child["self_value"] += weight
            node = child

    def _finalize(n: dict[str, Any]) -> dict[str, Any]:
        kids = sorted(
            (_finalize(c) for c in n["children"].values()),
            key=lambda c: (-c["value"], c["name"]),
        )
        return {
            "name": n["name"],
            "va": n["va"],
            "subsystem": n["subsystem"],
            "value": round(n["value"], 4),
            "self_value": round(n["self_value"], 4),
            "antipatterns": n["antipatterns"],
            "children": kids,
        }

    return _finalize(root)


# ---------------------------------------------------------------------------
# Main analysis pipeline
# ---------------------------------------------------------------------------


def _resolve_frame_label(
    frame: Any,
    db_index: dict[str, Any],
    sym_map: dict[int, dict[str, Any]],
) -> tuple[int | None, str]:
    if isinstance(frame, dict):
        va = parse_va(frame.get("va"))
        sym = frame.get("symbol") or frame.get("name")
        if va is not None:
            db_fn = _resolve_va_in_db(va, db_index)
            if db_fn and not sym:
                sym = db_fn["symbol"]
            elif va in sym_map and not sym:
                sym = sym_map[va]["symbol"]
        return va, str(sym or format_va(va))
    va = parse_va(frame)
    if va is not None:
        db_fn = _resolve_va_in_db(va, db_index)
        if db_fn:
            return va, db_fn["symbol"]
        if va in sym_map:
            return va, sym_map[va]["symbol"]
        return va, f"sub_{va:08x}"
    sym_str = str(frame).strip()
    if db_index.get("loaded") and sym_str in db_index["symbol_to_va"]:
        return db_index["symbol_to_va"][sym_str], sym_str
    return None, sym_str or "unknown"


def analyze_hotspots(
    profile_data: dict[str, Any],
    *,
    program_db_path: str | Path | None = None,
    source_dir: str | Path | None = None,
    top_n: int = 20,
    app: str | None = None,
) -> dict[str, Any]:
    """Analyze sampling/RDTSC/ETW/PMU profiling data and return a
    ``win2win.hotspot-profile.v1`` report dict.
    """
    db_index = load_program_db_index(program_db_path)
    sym_map = _normalize_symbol_map(profile_data.get("symbol_map"))
    src_dir_path = Path(source_dir) if source_dir else None
    source_cache: dict[Path, str] = {}

    app_name = str(
        app or profile_data.get("app") or profile_data.get("target_app") or "bfbc2"
    )
    samples = profile_data.get("samples", [])
    if not isinstance(samples, list):
        samples = []

    profile_context = {
        "core_utilization": profile_data.get("core_utilization"),
        "source_type": profile_data.get("source") or profile_data.get("profiler") or "sampling",
    }

    # Aggregate samples by canonical key (VA if known, else symbol)
    aggregated: dict[str, dict[str, Any]] = {}
    stack_records: list[dict[str, Any]] = []
    inferred_callers: dict[str, set[tuple[str, str]]] = defaultdict(set)
    inferred_callees: dict[str, set[tuple[str, str]]] = defaultdict(set)

    for sample in samples:
        if not isinstance(sample, dict):
            continue
        va = parse_va(sample.get("va"))
        raw_sym = sample.get("symbol") or sample.get("function") or sample.get("name")

        db_fn = _resolve_va_in_db(va, db_index)
        if db_fn is not None:
            va = db_fn["va"]
        elif raw_sym and db_index.get("loaded"):
            mapped_va = db_index["symbol_to_va"].get(str(raw_sym))
            if mapped_va is not None:
                va = mapped_va
                db_fn = db_index["functions_by_va"].get(mapped_va)

        sm_entry = sym_map.get(va) if va is not None else None
        symbol = str(
            (db_fn["symbol"] if db_fn else None)
            or raw_sym
            or (sm_entry["symbol"] if sm_entry else None)
            or (f"sub_{va:08x}" if va is not None else "unknown")
        )
        subsystem = str(
            sample.get("subsystem")
            or (db_fn["profile"] if db_fn else None)
            or (sm_entry.get("subsystem") if sm_entry else None)
            or "unknown"
        )
        key = format_va(va) if va is not None else f"sym:{symbol}"

        if key not in aggregated:
            aggregated[key] = {
                "va_int": va,
                "va": format_va(va) if va is not None else "0x00000000",
                "symbol": symbol,
                "subsystem": subsystem,
                "sample_count": 0,
                "self_cycles": 0.0,
                "inclusive_cycles": 0.0,
                "self_ms": 0.0,
                "inclusive_ms": 0.0,
                "pmu": {
                    "l1_misses": 0.0,
                    "l1_accesses": 0.0,
                    "llc_misses": 0.0,
                    "llc_accesses": 0.0,
                    "branch_misses": 0.0,
                    "branches": 0.0,
                    "instructions": 0.0,
                    "scalar_fp_ops": 0.0,
                    "simd_fp_ops": 0.0,
                },
                "lock_wait_ms": 0.0,
                "memory_stride_bytes": 0,
                "cross_thread_write_stride_bytes": 0,
                "writer_threads": 0,
                "cross_thread_writes": False,
                "core_id": sample.get("core_id"),
                "thread_ids": set(),
                "core_utilization": sample.get("core_utilization"),
                "source_path": sample.get("source_path")
                or (sm_entry.get("source_path") if sm_entry else None),
                "source_code": sample.get("source_code") or sample.get("source_snippet"),
                "loop_metrics": dict(sample.get("loop_metrics") or {}),
                "lifter_metrics": dict(sample.get("lifter_metrics") or {}),
                "extra_flags": {},
                "explicit_callers": [],
                "explicit_callees": [],
                "invariants": list(sample.get("invariants") or []),
            }

        entry = aggregated[key]
        entry["sample_count"] += 1
        self_cycles = _safe_float(sample.get("self_cycles", 0.0))
        incl_cycles = _safe_float(sample.get("inclusive_cycles", self_cycles))
        self_ms = _safe_float(sample.get("self_ms", 0.0))
        incl_ms = _safe_float(sample.get("inclusive_ms", self_ms))

        entry["self_cycles"] += self_cycles
        entry["inclusive_cycles"] += max(incl_cycles, self_cycles)
        entry["self_ms"] += self_ms
        entry["inclusive_ms"] += max(incl_ms, self_ms)

        pmu_in = sample.get("pmu") if isinstance(sample.get("pmu"), dict) else {}
        for counter_name in entry["pmu"]:
            val = _safe_float(pmu_in.get(counter_name, sample.get(counter_name, 0.0)))
            entry["pmu"][counter_name] += val

        entry["lock_wait_ms"] += _safe_float(sample.get("lock_wait_ms", 0.0))
        stride = _safe_int(sample.get("memory_stride_bytes", 0))
        if stride > 0:
            entry["memory_stride_bytes"] = stride
        ct_stride = _safe_int(sample.get("cross_thread_write_stride_bytes", 0))
        if ct_stride > 0:
            entry["cross_thread_write_stride_bytes"] = ct_stride
        wt = _safe_int(
            sample.get("writer_threads", sample.get("shared_write_threads", 0))
        )
        if wt > entry["writer_threads"]:
            entry["writer_threads"] = wt
        if sample.get("cross_thread_writes"):
            entry["cross_thread_writes"] = True
        if sample.get("thread_id") is not None:
            entry["thread_ids"].add(str(sample["thread_id"]))
        if sample.get("core_utilization") and not entry["core_utilization"]:
            entry["core_utilization"] = sample["core_utilization"]
        if sample.get("source_path") and not entry["source_path"]:
            entry["source_path"] = sample["source_path"]
        if (sample.get("source_code") or sample.get("source_snippet")) and not entry[
            "source_code"
        ]:
            entry["source_code"] = sample.get("source_code") or sample.get(
                "source_snippet"
            )

        # Preserve optional flat diagnostic hints
        for flag_key in (
            "loop_nesting_depth",
            "estimated_complexity",
            "nested_o_n2_scan",
            "string_hashes_in_loop",
            "repeated_string_hashing",
            "sorts_per_frame",
            "redundant_sorting",
            "alloc_count",
            "allocs_per_call",
            "tight_loop_alloc_churn",
            "scalar_float_loop",
            "compat_shim_calls",
            "invoke_callee_calls",
            "indirect_calls",
            "memory_barriers",
            "x87_guards",
        ):
            if flag_key in sample and sample[flag_key] is not None:
                entry["extra_flags"][flag_key] = sample[flag_key]

        for c in sample.get("callers", []) or []:
            c_va, c_sym = _resolve_frame_label(c, db_index, sym_map)
            entry["explicit_callers"].append(
                {"va": format_va(c_va), "symbol": c_sym}
            )
        for c in sample.get("callees", []) or []:
            c_va, c_sym = _resolve_frame_label(c, db_index, sym_map)
            entry["explicit_callees"].append(
                {"va": format_va(c_va), "symbol": c_sym}
            )

        # Process call stack(s) for flame graph and caller/callee edges
        raw_stacks: list[list[Any]] = []
        if isinstance(sample.get("call_stack"), list) and sample["call_stack"]:
            raw_stacks.append(sample["call_stack"])
        if isinstance(sample.get("call_stacks"), list):
            for st in sample["call_stacks"]:
                if isinstance(st, list) and st:
                    raw_stacks.append(st)
        if not raw_stacks:
            raw_stacks.append([symbol])

        weight_base = self_ms if self_ms > 0 else (self_cycles if self_cycles > 0 else 1.0)
        per_stack_weight = weight_base / len(raw_stacks)

        for st in raw_stacks:
            resolved = [_resolve_frame_label(f, db_index, sym_map) for f in st]
            frame_syms = [sym for _, sym in resolved]
            # Normalize leaf-to-root stacks to root-to-leaf if needed
            if len(frame_syms) >= 2 and frame_syms[0] == symbol and frame_syms[-1] != symbol:
                resolved.reverse()
                frame_syms.reverse()
            if frame_syms[-1] != symbol:
                resolved.append((va, symbol))
                frame_syms.append(symbol)
            stack_records.append({"frames": frame_syms, "weight": per_stack_weight})
            for idx in range(len(resolved) - 1):
                p_va, p_sym = resolved[idx]
                c_va, c_sym = resolved[idx + 1]
                inferred_callees[p_sym].add((format_va(c_va), c_sym))
                inferred_callers[c_sym].add((format_va(p_va), p_sym))

    # Compute totals for percentage normalization
    total_self_cycles = sum(e["self_cycles"] for e in aggregated.values())
    total_self_ms = sum(e["self_ms"] for e in aggregated.values())
    total_cycles = max(
        _safe_float(profile_data.get("total_cycles", 0.0)), total_self_cycles
    )
    total_ms = max(_safe_float(profile_data.get("total_ms", 0.0)), total_self_ms)

    # Enrich each hotspot with percentages, program_db callers/callees, and antipatterns
    all_hotspots: list[dict[str, Any]] = []
    for entry in aggregated.values():
        va_int = entry["va_int"]
        sym = entry["symbol"]

        if total_ms > 0:
            self_pct = (entry["self_ms"] / total_ms) * 100.0
            incl_pct = min(100.0, (entry["inclusive_ms"] / total_ms) * 100.0)
        elif total_cycles > 0:
            self_pct = (entry["self_cycles"] / total_cycles) * 100.0
            incl_pct = min(100.0, (entry["inclusive_cycles"] / total_cycles) * 100.0)
        else:
            self_pct = 0.0
            incl_pct = 0.0

        # Merge callers & callees from explicit, call stacks, and program_db.sqlite
        callers_map: dict[str, dict[str, str]] = {}
        callees_map: dict[str, dict[str, str]] = {}

        for c in entry["explicit_callers"]:
            callers_map[c["symbol"]] = c
        for c in entry["explicit_callees"]:
            callees_map[c["symbol"]] = c
        for c_va, c_sym in inferred_callers.get(sym, ()):
            callers_map.setdefault(c_sym, {"va": c_va, "symbol": c_sym})
        for c_va, c_sym in inferred_callees.get(sym, ()):
            callees_map.setdefault(c_sym, {"va": c_va, "symbol": c_sym})

        if va_int is not None and db_index.get("loaded"):
            for edge in db_index["callers_by_va"].get(va_int, []):
                c_va = edge["caller_va"]
                c_info = db_index["functions_by_va"].get(c_va)
                c_sym = c_info["symbol"] if c_info else f"sub_{c_va:08x}"
                callers_map.setdefault(c_sym, {"va": format_va(c_va), "symbol": c_sym})
            for edge in db_index["callees_by_va"].get(va_int, []):
                c_va = edge["callee_va"]
                c_info = db_index["functions_by_va"].get(c_va)
                c_sym = c_info["symbol"] if c_info else f"sub_{c_va:08x}"
                callees_map.setdefault(c_sym, {"va": format_va(c_va), "symbol": c_sym})

        # Build hotspot dict for diagnosis
        diag_input: dict[str, Any] = {
            "va": entry["va"],
            "symbol": sym,
            "subsystem": entry["subsystem"],
            "self_cycles": entry["self_cycles"],
            "inclusive_cycles": entry["inclusive_cycles"],
            "self_ms": entry["self_ms"],
            "inclusive_ms": entry["inclusive_ms"],
            "self_pct": self_pct,
            "inclusive_pct": incl_pct,
            "pmu": entry["pmu"],
            "lock_wait_ms": entry["lock_wait_ms"],
            "memory_stride_bytes": entry["memory_stride_bytes"],
            "cross_thread_write_stride_bytes": entry["cross_thread_write_stride_bytes"],
            "writer_threads": entry["writer_threads"],
            "cross_thread_writes": entry["cross_thread_writes"],
            "core_id": entry["core_id"],
            "core_utilization": entry["core_utilization"],
            "loop_metrics": entry["loop_metrics"],
            "lifter_metrics": entry["lifter_metrics"],
            "source_path": entry["source_path"],
            "source_code": entry["source_code"],
        }
        diag_input.update(entry["extra_flags"])

        src_code, resolved_src_path = _load_source_for_hotspot(
            diag_input, src_dir_path, source_cache
        )
        antipatterns = diagnose_antipatterns(
            diag_input, source_code=src_code, profile_context=profile_context
        )

        all_hotspots.append(
            {
                "va": entry["va"],
                "symbol": sym,
                "subsystem": entry["subsystem"],
                "sample_count": entry["sample_count"],
                "self_cycles": round(entry["self_cycles"], 2),
                "inclusive_cycles": round(entry["inclusive_cycles"], 2),
                "self_ms": round(entry["self_ms"], 4),
                "inclusive_ms": round(entry["inclusive_ms"], 4),
                "self_pct": round(self_pct, 3),
                "inclusive_pct": round(incl_pct, 3),
                "pmu": {k: round(v, 2) for k, v in entry["pmu"].items() if v > 0},
                "lock_wait_ms": round(entry["lock_wait_ms"], 4),
                "memory_stride_bytes": entry["memory_stride_bytes"],
                "threads": sorted(entry["thread_ids"]),
                "core_id": entry["core_id"],
                "source_path": resolved_src_path,
                "callers": sorted(callers_map.values(), key=lambda x: x["symbol"]),
                "callees": sorted(callees_map.values(), key=lambda x: x["symbol"]),
                "invariants": entry["invariants"],
                "antipatterns": antipatterns,
            }
        )

    # Sort descending by self_ms, then self_cycles, then inclusive_ms, then symbol
    all_hotspots.sort(
        key=lambda h: (
            -h["self_ms"],
            -h["self_cycles"],
            -h["inclusive_ms"],
            h["symbol"],
        )
    )

    top_hotspots = all_hotspots[: max(1, int(top_n))]
    for rank, hs in enumerate(top_hotspots, start=1):
        hs["rank"] = rank

    # Subsystem breakdown
    sub_acc: dict[str, dict[str, Any]] = {}
    for hs in all_hotspots:
        sub = hs["subsystem"]
        if sub not in sub_acc:
            sub_acc[sub] = {
                "subsystem": sub,
                "self_ms": 0.0,
                "inclusive_ms": 0.0,
                "self_pct": 0.0,
                "function_count": 0,
                "antipattern_counts": Counter(),
                "top_symbol": hs["symbol"],
            }
        sa = sub_acc[sub]
        sa["self_ms"] += hs["self_ms"]
        sa["inclusive_ms"] = max(sa["inclusive_ms"], hs["inclusive_ms"])
        sa["self_pct"] += hs["self_pct"]
        sa["function_count"] += 1
        for ap in hs["antipatterns"]:
            sa["antipattern_counts"][ap["category"]] += 1

    subsystems = sorted(
        (
            {
                "subsystem": v["subsystem"],
                "self_ms": round(v["self_ms"], 4),
                "inclusive_ms": round(v["inclusive_ms"], 4),
                "self_pct": round(v["self_pct"], 3),
                "function_count": v["function_count"],
                "antipattern_counts": dict(v["antipattern_counts"]),
                "top_symbol": v["top_symbol"],
            }
            for v in sub_acc.values()
        ),
        key=lambda x: (-x["self_ms"], -x["self_pct"], x["subsystem"]),
    )

    # Antipattern summary counters
    by_category: Counter[str] = Counter()
    by_kind: Counter[str] = Counter()
    for hs in all_hotspots:
        for ap in hs["antipatterns"]:
            by_category[ap["category"]] += 1
            by_kind[ap["kind"]] += 1

    # Optimization briefs for Top-N hotspots
    briefs = [
        _build_optimization_brief(rank, hs, app_name, db_index)
        for rank, hs in enumerate(top_hotspots, start=1)
    ]

    # Flame tree
    hotspot_by_symbol = {hs["symbol"]: hs for hs in all_hotspots}
    flame_tree = build_flame_tree(stack_records, hotspot_by_symbol)

    return {
        "schema": REPORT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "app": app_name,
        "summary": {
            "total_samples": len(samples),
            "unique_functions": len(all_hotspots),
            "top_n": len(top_hotspots),
            "total_cycles": round(total_cycles, 2),
            "total_ms": round(total_ms, 4),
            "program_db_loaded": bool(db_index["loaded"]),
            "program_db_path": db_index["db_path"],
            "antipatterns_by_category": dict(by_category),
            "antipatterns_by_kind": dict(by_kind),
            "core_utilization": profile_data.get("core_utilization"),
        },
        "subsystems": subsystems,
        "hotspots": top_hotspots,
        "optimization_briefs": briefs,
        "flame_tree": flame_tree,
    }


# ---------------------------------------------------------------------------
# Standalone Zero-CDN Interactive HTML5/SVG Flame Graph Renderer
# ---------------------------------------------------------------------------


def render_flamegraph_html(report: dict[str, Any]) -> str:
    """Render a standalone, zero-external-CDN interactive HTML5/SVG Flame Graph
    and Subsystem & Antipattern Report from a ``win2win.hotspot-profile.v1`` report.
    """
    app = html.escape(str(report.get("app", "win2win")))
    summary = report.get("summary", {})
    subsystems = report.get("subsystems", [])
    hotspots = report.get("hotspots", [])
    briefs = report.get("optimization_briefs", [])
    flame_tree = report.get("flame_tree", {"name": "all", "value": 0, "children": []})

    # Safely serialize JSON for inline <script> (escape </ to prevent script breakouts)
    flame_json = json.dumps(flame_tree, ensure_ascii=True).replace("</", "<\\/")
    hotspots_json = json.dumps(hotspots, ensure_ascii=True).replace("</", "<\\/")

    # Build static subsystem table rows
    sub_rows_html = []
    for sub in subsystems:
        counts = sub.get("antipattern_counts", {})
        tags = " ".join(
            f'<span class="badge cat-{html.escape(k)}">{html.escape(k)}: {int(v)}</span>'
            for k, v in sorted(counts.items())
        ) or '<span class="muted">none</span>'
        pct = _safe_float(sub.get("self_pct", 0.0))
        sub_rows_html.append(
            f"<tr>"
            f"<td><strong>{html.escape(str(sub.get('subsystem', 'unknown')))}</strong></td>"
            f"<td>{_safe_float(sub.get('self_ms', 0.0)):.3f} ms</td>"
            f"<td><div class='bar-wrap'><div class='bar-fill' style='width:{min(100.0, pct):.1f}%'></div>"
            f"<span>{pct:.2f}%</span></div></td>"
            f"<td>{int(sub.get('function_count', 0))}</td>"
            f"<td><code>{html.escape(str(sub.get('top_symbol', '')))}</code></td>"
            f"<td>{tags}</td>"
            f"</tr>"
        )

    # Build static optimization brief rows
    brief_rows_html = []
    for br in briefs:
        ap_tags = " ".join(
            f'<span class="badge cat-{html.escape(ap["category"])}">'
            f'{html.escape(ap["kind"])}</span>'
            for ap in br.get("antipatterns", [])
        ) or '<span class="muted">clean</span>'
        cats_attr = " ".join(
            sorted({ap["category"] for ap in br.get("antipatterns", [])})
        )
        brief_rows_html.append(
            f'<tr class="brief-row" data-symbol="{html.escape(str(br.get("symbol", "")).lower())}" '
            f'data-categories="{html.escape(cats_attr)}">'
            f"<td>#{int(br.get('rank', 0))}</td>"
            f"<td><code>{html.escape(str(br.get('symbol', '')))}</code><br>"
            f"<span class='muted'>{html.escape(str(br.get('va', '')))} &middot; "
            f"{html.escape(str(br.get('subsystem', '')))}</span></td>"
            f"<td>{br.get('self_pct', 0.0):.2f}%<br><span class='muted'>{br.get('self_ms', 0.0):.2f} ms</span></td>"
            f"<td>{br.get('inclusive_pct', 0.0):.2f}%<br><span class='muted'>{br.get('inclusive_ms', 0.0):.2f} ms</span></td>"
            f"<td>{ap_tags}</td>"
            f"<td>{html.escape(str(br.get('recommended_strategy', '')))}<br>"
            f"<code class='override-path'>{html.escape(str(br.get('target_override_path', '')))}</code></td>"
            f"</tr>"
        )

    cat_counts = summary.get("antipatterns_by_category", {})
    total_ms = _safe_float(summary.get("total_ms", 0.0))
    total_samples = int(summary.get("total_samples", 0))
    unique_funcs = int(summary.get("unique_functions", 0))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Win2Win Hotspot Profiler &amp; Flame Graph — {app}</title>
<style>
  :root {{
    --bg: #0f1419;
    --panel: #171e26;
    --border: #2a3441;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --alg: #d29922;
    --uarch: #f85149;
    --mt: #a371f7;
    --lifter: #3fb950;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 20px; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace, sans-serif;
    font-size: 13px; line-height: 1.45;
  }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border); padding-bottom: 12px; margin-bottom: 16px;
  }}
  h1 {{ margin: 0; font-size: 20px; }}
  h2 {{ margin: 20px 0 10px; font-size: 15px; color: var(--accent); }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; }}
  .stat-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 6px;
    padding: 8px 12px; min-width: 130px;
  }}
  .stat-card .label {{ color: var(--muted); font-size: 11px; text-transform: uppercase; }}
  .stat-card .val {{ font-size: 16px; font-weight: 700; }}
  .controls {{
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
    background: var(--panel); border: 1px solid var(--border); border-radius: 6px;
    padding: 10px 12px; margin-bottom: 12px;
  }}
  input[type="search"] {{
    flex: 1; min-width: 240px; padding: 6px 10px; border-radius: 4px;
    border: 1px solid var(--border); background: #0d1117; color: var(--text);
  }}
  button {{
    padding: 6px 10px; border-radius: 4px; border: 1px solid var(--border);
    background: #21262d; color: var(--text); cursor: pointer; font-size: 12px;
  }}
  button:hover {{ border-color: var(--accent); }}
  button.active {{ background: var(--accent); color: #0d1117; font-weight: 600; }}
  #flame-container {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 6px;
    padding: 10px; overflow-x: auto; position: relative;
  }}
  #flame-svg {{ width: 100%; display: block; }}
  .frame-rect {{ stroke: #0f1419; stroke-width: 0.7; cursor: pointer; }}
  .frame-rect:hover {{ opacity: 0.88; stroke: #ffffff; stroke-width: 1.2; }}
  .frame-rect.matched {{ stroke: #fff; stroke-width: 1.6; }}
  .frame-rect.dimmed {{ opacity: 0.25; }}
  .frame-label {{ fill: #0d1117; font-size: 11px; font-weight: 600; pointer-events: none; }}
  #tooltip {{
    position: fixed; display: none; pointer-events: none; z-index: 1000;
    background: rgba(13, 17, 23, 0.96); border: 1px solid var(--accent);
    border-radius: 6px; padding: 8px 10px; max-width: 420px; font-size: 12px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.5);
  }}
  table {{
    width: 100%; border-collapse: collapse; background: var(--panel);
    border: 1px solid var(--border); border-radius: 6px; overflow: hidden;
  }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ background: #1c2430; color: var(--muted); font-size: 11px; text-transform: uppercase; }}
  .badge {{
    display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px;
    font-weight: 600; margin: 1px 2px 1px 0; color: #0d1117;
  }}
  .cat-algorithmic {{ background: var(--alg); }}
  .cat-microarchitecture {{ background: var(--uarch); color: #fff; }}
  .cat-multithreading {{ background: var(--mt); color: #fff; }}
  .cat-lifter_bridge {{ background: var(--lifter); }}
  .muted {{ color: var(--muted); font-size: 11px; }}
  .override-path {{ color: var(--accent); font-size: 11px; }}
  .bar-wrap {{ display: flex; align-items: center; gap: 6px; }}
  .bar-fill {{ height: 8px; background: var(--accent); border-radius: 4px; min-width: 2px; }}
  #match-status {{ color: var(--accent); font-weight: 600; margin-left: auto; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>Win2Win Hardware Hotspot &amp; Antipattern Flame Graph — {app}</h1>
    <div class="muted">Schema: {html.escape(REPORT_SCHEMA)} &middot; Zero-CDN Standalone Report</div>
  </div>
  <div class="stats">
    <div class="stat-card"><div class="label">Total Time</div><div class="val">{total_ms:.2f} ms</div></div>
    <div class="stat-card"><div class="label">Samples</div><div class="val">{total_samples}</div></div>
    <div class="stat-card"><div class="label">Functions</div><div class="val">{unique_funcs}</div></div>
    <div class="stat-card"><div class="label">Algorithmic</div><div class="val">{int(cat_counts.get('algorithmic', 0))}</div></div>
    <div class="stat-card"><div class="label">Microarch</div><div class="val">{int(cat_counts.get('microarchitecture', 0))}</div></div>
    <div class="stat-card"><div class="label">Multithreading</div><div class="val">{int(cat_counts.get('multithreading', 0))}</div></div>
    <div class="stat-card"><div class="label">Lifter/Bridge</div><div class="val">{int(cat_counts.get('lifter_bridge', 0))}</div></div>
  </div>
</header>

<div class="controls">
  <input id="search-input" type="search" placeholder="Search symbol, VA, subsystem, or antipattern..." aria-label="Search hotspots">
  <button class="cat-btn active" data-cat="all">All</button>
  <button class="cat-btn" data-cat="algorithmic">Algorithmic</button>
  <button class="cat-btn" data-cat="microarchitecture">Microarch</button>
  <button class="cat-btn" data-cat="multithreading">Multithreading</button>
  <button class="cat-btn" data-cat="lifter_bridge">Lifter/Bridge</button>
  <button id="reset-zoom">Reset Zoom</button>
  <span id="match-status"></span>
</div>

<div id="flame-container">
  <svg id="flame-svg" viewBox="0 0 1200 320" preserveAspectRatio="xMinYMin meet"></svg>
</div>
<div id="tooltip"></div>

<h2>Subsystem Breakdown</h2>
<table>
  <thead>
    <tr><th>Subsystem</th><th>Self Time</th><th>Share</th><th>Functions</th><th>Top Symbol</th><th>Antipatterns</th></tr>
  </thead>
  <tbody>
    {"".join(sub_rows_html) if sub_rows_html else '<tr><td colspan="6" class="muted">No subsystems recorded.</td></tr>'}
  </tbody>
</table>

<h2>Top Hotspots &amp; Optimization Briefs</h2>
<table id="briefs-table">
  <thead>
    <tr><th>Rank</th><th>Function / VA</th><th>Self</th><th>Inclusive</th><th>Antipatterns</th><th>Recommended Strategy &amp; Override Path</th></tr>
  </thead>
  <tbody>
    {"".join(brief_rows_html) if brief_rows_html else '<tr><td colspan="6" class="muted">No hotspots recorded.</td></tr>'}
  </tbody>
</table>

<script>
(function() {{
  const FLAME_ROOT = {flame_json};
  const HOTSPOTS = {hotspots_json};
  const HOTSPOT_BY_NAME = Object.create(null);
  for (const h of HOTSPOTS) {{ HOTSPOT_BY_NAME[h.symbol] = h; }}

  const SVG_NS = "http://www.w3.org/2000/svg";
  const svg = document.getElementById("flame-svg");
  const tooltip = document.getElementById("tooltip");
  const searchInput = document.getElementById("search-input");
  const matchStatus = document.getElementById("match-status");
  const resetBtn = document.getElementById("reset-zoom");

  let currentRoot = FLAME_ROOT;
  let activeCategory = "all";
  const ROW_H = 22;
  const WIDTH = 1200;

  function hashColor(name, antipatterns) {{
    if (antipatterns && antipatterns.length > 0) {{
      const first = antipatterns[0];
      if (first.startsWith("microarchitecture:")) return "#f85149";
      if (first.startsWith("algorithmic:")) return "#d29922";
      if (first.startsWith("multithreading:")) return "#a371f7";
      if (first.startsWith("lifter_bridge:")) return "#3fb950";
    }}
    let h = 0;
    for (let i = 0; i < name.length; i++) h = ((h << 5) - h + name.charCodeAt(i)) | 0;
    const hue = 18 + (Math.abs(h) % 36);
    const light = 52 + (Math.abs(h >> 4) % 16);
    return "hsl(" + hue + ", 82%, " + light + "%)";
  }}

  function maxDepth(node) {{
    if (!node.children || node.children.length === 0) return 1;
    let d = 0;
    for (const c of node.children) d = Math.max(d, maxDepth(c));
    return d + 1;
  }}

  function matchesFilter(node, query) {{
    const aps = node.antipatterns || [];
    if (activeCategory !== "all") {{
      const hasCat = aps.some(a => a.startsWith(activeCategory + ":"));
      if (!hasCat) return false;
    }}
    if (!query) return true;
    const hay = (node.name + " " + (node.va || "") + " " + (node.subsystem || "") + " " + aps.join(" ")).toLowerCase();
    return hay.includes(query);
  }}

  function render() {{
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    const total = currentRoot.value || 1;
    const depth = maxDepth(currentRoot);
    const height = Math.max(120, (depth + 1) * ROW_H + 16);
    svg.setAttribute("viewBox", "0 0 " + WIDTH + " " + height);

    const query = (searchInput.value || "").trim().toLowerCase();
    const filtering = Boolean(query) || activeCategory !== "all";
    let matchedSelf = 0;

    function drawNode(node, level, x, w) {{
      if (w < 1.5) return;
      const y = height - (level + 1) * ROW_H - 8;
      const isMatch = matchesFilter(node, query);
      if (filtering && isMatch && node.name !== "all") {{
        matchedSelf += (node.self_value || 0);
      }}

      const g = document.createElementNS(SVG_NS, "g");
      const rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("x", x.toFixed(2));
      rect.setAttribute("y", y.toFixed(2));
      rect.setAttribute("width", Math.max(1, w - 0.8).toFixed(2));
      rect.setAttribute("height", (ROW_H - 2).toFixed(2));
      rect.setAttribute("rx", "2");
      rect.setAttribute("fill", node.name === "all" ? "#30363d" : hashColor(node.name, node.antipatterns));
      let cls = "frame-rect";
      if (filtering && node.name !== "all") {{
        cls += isMatch ? " matched" : " dimmed";
      }}
      rect.setAttribute("class", cls);

      rect.addEventListener("mousemove", function(ev) {{
        const hs = HOTSPOT_BY_NAME[node.name];
        const inclPct = ((node.value / (FLAME_ROOT.value || 1)) * 100).toFixed(2);
        const selfPct = hs ? hs.self_pct.toFixed(2) : ((node.self_value / (FLAME_ROOT.value || 1)) * 100).toFixed(2);
        const aps = (node.antipatterns || []).map(a => "<span class='badge cat-" + a.split(":")[0] + "'>" + a + "</span>").join(" ");
        tooltip.innerHTML =
          "<div><strong>" + node.name + "</strong> " + (node.va ? "(" + node.va + ")" : "") + "</div>" +
          "<div class='muted'>Subsystem: " + (node.subsystem || "unknown") + "</div>" +
          "<div>Self: <strong>" + selfPct + "%</strong> &middot; Inclusive: <strong>" + inclPct + "%</strong></div>" +
          (aps ? "<div style='margin-top:4px'>" + aps + "</div>" : "");
        tooltip.style.display = "block";
        tooltip.style.left = Math.min(window.innerWidth - 430, ev.clientX + 14) + "px";
        tooltip.style.top = Math.max(10, ev.clientY - 10) + "px";
      }});
      rect.addEventListener("mouseleave", function() {{ tooltip.style.display = "none"; }});
      rect.addEventListener("click", function() {{
        currentRoot = node;
        render();
      }});
      g.appendChild(rect);

      if (w >= 38) {{
        const text = document.createElementNS(SVG_NS, "text");
        text.setAttribute("x", (x + 4).toFixed(2));
        text.setAttribute("y", (y + 14).toFixed(2));
        text.setAttribute("class", "frame-label");
        const maxChars = Math.max(3, Math.floor((w - 8) / 6.5));
        const label = node.name.length > maxChars ? node.name.slice(0, maxChars - 1) + "\u2026" : node.name;
        text.textContent = label;
        g.appendChild(text);
      }}
      svg.appendChild(g);

      let cx = x;
      for (const child of (node.children || [])) {{
        const cw = (child.value / total) * w;
        drawNode(child, level + 1, cx, cw);
        cx += cw;
      }}
    }}

    drawNode(currentRoot, 0, 0, WIDTH);

    if (filtering) {{
      const pct = ((matchedSelf / (FLAME_ROOT.value || 1)) * 100).toFixed(2);
      matchStatus.textContent = "Matched self: " + pct + "%";
    }} else {{
      matchStatus.textContent = "";
    }}

    // Filter Optimization Brief rows in sync
    for (const row of document.querySelectorAll(".brief-row")) {{
      const sym = row.getAttribute("data-symbol") || "";
      const cats = (row.getAttribute("data-categories") || "").split(" ").filter(Boolean);
      const catOk = activeCategory === "all" || cats.includes(activeCategory);
      const qOk = !query || sym.includes(query) || row.textContent.toLowerCase().includes(query);
      row.style.display = (catOk && qOk) ? "" : "none";
    }}
  }}

  searchInput.addEventListener("input", render);
  resetBtn.addEventListener("click", function() {{
    currentRoot = FLAME_ROOT;
    render();
  }});
  for (const btn of document.querySelectorAll(".cat-btn")) {{
    btn.addEventListener("click", function() {{
      for (const b of document.querySelectorAll(".cat-btn")) b.classList.remove("active");
      btn.classList.add("active");
      activeCategory = btn.getAttribute("data-cat") || "all";
      render();
    }});
  }}
  render();
}})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hotspot_profiler.py",
        description=(
            "Hardware-level hotspot & antipattern detector + standalone SVG Flame Graph "
            "generator (schema win2win.hotspot-profile.v1)."
        ),
    )
    parser.add_argument(
        "--profile-json",
        required=True,
        help="Path to sampling / RDTSC / ETW / PMU profiling JSON file.",
    )
    parser.add_argument(
        "--program-db",
        default=None,
        help="Optional path to program_db.sqlite for VA -> symbol/callgraph/field resolution.",
    )
    parser.add_argument(
        "--source-dir",
        default=None,
        help="Optional directory containing recovered or override C++ source files.",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for hotspot_report.json and flamegraph.html.",
    )
    parser.add_argument(
        "--top-n",
        type=int,
        default=20,
        help="Number of top hotspots and optimization briefs to emit (default: 20).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Explicit output path for hotspot_report.json (overrides --out-dir default).",
    )
    parser.add_argument(
        "--flamegraph-out",
        default=None,
        help="Explicit output path for flamegraph.html (overrides --out-dir default).",
    )
    parser.add_argument(
        "--app",
        default=None,
        help="Target application slug for targets/<app>/overrides/<symbol>.cpp paths.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    profile_path = Path(args.profile_json)
    if not profile_path.is_file():
        print(f"error: profile JSON not found: {profile_path}", file=sys.stderr)
        return 2

    try:
        profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: failed to parse profile JSON: {exc}", file=sys.stderr)
        return 2

    report = analyze_hotspots(
        profile_data,
        program_db_path=args.program_db,
        source_dir=args.source_dir,
        top_n=args.top_n,
        app=args.app,
    )

    out_dir = Path(args.out_dir) if args.out_dir else (
        Path(args.report_out).parent if args.report_out else Path.cwd()
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    report_path = Path(args.report_out) if args.report_out else (out_dir / "hotspot_report.json")
    flame_path = Path(args.flamegraph_out) if args.flamegraph_out else (out_dir / "flamegraph.html")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    flame_path.parent.mkdir(parents=True, exist_ok=True)

    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    flame_path.write_text(render_flamegraph_html(report), encoding="utf-8")

    print(
        f"Wrote {report_path} ({report['summary']['top_n']} hotspots) "
        f"and {flame_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
