"""Derived SQLite Program Database for Win2Win Source Reconstruction.

Builds a fast, derived, read-only SQLite index (schema ``win2win.program-db.v1``)
from ``tools/source-reconstruction/profiles/*/profile.json``, recovered ``.hpp``
and ``.cpp`` sources, and optional ``win2win.hybrid-telemetry.v1`` JSON logs.

CLI commands:
    --build --profiles-dir ... --out ... [--telemetry ...] [--pe ...] [--export-lifting-order ...] [--export-callee-sigs ...] [--json]
    --summary --db ... [--json]
    --hot-unrecovered --db ... [--limit 50] [--json]
    --overlap-check --db ... [--json]
    --export-lifting-order <path> --db ... [--json]
    --export-callee-sigs <path> --db ... [--json]
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import sys
from typing import Any

DB_SCHEMA = "win2win.program-db.v1"
TELEMETRY_SCHEMA = "win2win.hybrid-telemetry.v1"
CALLEE_SIGS_SCHEMA = "win2win.callee-signatures.v1"
LIFTING_ORDER_SCHEMA = "win2win.lifting-order.v1"
DEFAULT_PROFILES_DIR = Path(__file__).resolve().parent / "profiles"

_HEX_VA_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{6,8})$")
_VA_SUFFIX_RE = re.compile(r"_([0-9a-fA-F]{8})$")
_CG_FAMILY_RE = re.compile(r"^cg_(.+)_[0-9a-fA-F]{8}$")
_LEAF_COMMENT_RE = re.compile(
    r"//\s*0x([0-9a-fA-F]{6,8})\s*\(([a-zA-Z0-9_]+)"
)
_COMMENT_VA_RE = re.compile(r"//\s*0x([0-9a-fA-F]{6,8})\s*:")

# Matches single- or multi-line C++ function definitions in recovered .cpp files.
_FUNC_DEF_RE = re.compile(
    r"^(?:__declspec\([^)]*\)\s+)?"
    r"((?:(?:const\s+)?(?!__(?:cdecl|stdcall|fastcall|thiscall)\b)[\w:]+(?:\s*[*&])?\s+)+)"
    r"(?:(__cdecl|__stdcall|__fastcall|__thiscall)\s+)?"
    r"((?:recovered_|bulk_leaf_|ghidra_giant_|fb_|hk|granny_|kaim_|snd_|cg_|sub_)\w+)\s*"
    r"\(([^;{}]*?)\)\s*\{",
    re.M,
)

# Matches function prototype declarations in recovered .hpp files.
_HPP_PROTO_RE = re.compile(
    r"^\s*(?:__declspec\([^)]*\)\s+)?"
    r"(?:extern\s+\"C\"\s+)?"
    r"((?:(?:const\s+)?(?!__(?:cdecl|stdcall|fastcall|thiscall)\b)[\w:]+(?:\s*[*&])?\s+)+)"
    r"(?:(__cdecl|__stdcall|__fastcall|__thiscall)\s+)?"
    r"((?:recovered_|bulk_leaf_|ghidra_giant_|fb_|hk|granny_|kaim_|snd_|cg_|sub_)\w+)\s*"
    r"\(([^;{}]*?)\)\s*;",
    re.M,
)

# Matches ops->invoke_callee(0x...u, ...) and ops->call_fn(0x...u, ...)
_INVOKE_CALLEE_RE = re.compile(
    r"ops->(?:invoke_callee|call_fn)\(\s*0x([0-9a-fA-F]+)u?\s*(?:,\s*)?"
)
_INVOKE_VCALL_RE = re.compile(r"ops->invoke_vcall\(")

# Matches ops->read_* / ops->write_* / ops->read_vptr / ptr_read / ptr_write
_OPS_MEM_RE = re.compile(
    r"(?:ops->)?(read_u8|read_u16|read_i16|read_u32|read_u64|read_f32|read_f64|"
    r"write_u8|write_u16|write_i16|write_u32|write_u64|write_f32|write_f64|"
    r"read_vptr|ptr_read|ptr_write)\s*\(\s*"
)

# Matches self->words[N] with optional shift/mask or assignment
_SELF_WORD_BYTE_SHIFT_RE = re.compile(
    r"\(\s*self->words\[(\d+)u?\]\s*>>\s*(\d+)u?\s*\)\s*&\s*0x([0-9a-fA-F]+)u?"
)
_SELF_WORD_MASK_RE = re.compile(
    r"self->words\[(\d+)u?\]\s*&\s*0x([0-9a-fA-F]+)u?"
)
_SELF_WORD_WRITE_RE = re.compile(
    r"self->words\[(\d+)u?\]\s*=\s*([^;]+);"
)
_SELF_WORD_READ_RE = re.compile(
    r"self->words\[(\d+)u?\]"
)
_SELF_VTABLE_RE = re.compile(r"self->vtable_va\b")

# Base expression parsers for address arguments like:
#   self_va
#   self_va + 0x18u
#   static_cast<std::uint32_t>(self_va + 0x18u)
#   static_cast<std::uint32_t>(arg0 + 0x7Cu)
_STATIC_CAST_WRAP_RE = re.compile(
    r"^static_cast<[^>]+>\s*\((.+)\)$"
)
_BASE_OFFSET_RE = re.compile(
    r"^(self_va|this_va|self|arg\d+|call_ret_\d+|tmp_\d+|src_va|dst_va|va)\s*"
    r"(?:([+-])\s*(?:0x([0-9a-fA-F]+)|(\d+))u?)?$"
)

_MEM_OP_META: dict[str, tuple[str, int, str]] = {
    "read_u8": ("read", 1, "uint8_t"),
    "write_u8": ("write", 1, "uint8_t"),
    "read_u16": ("read", 2, "uint16_t"),
    "write_u16": ("write", 2, "uint16_t"),
    "read_i16": ("read", 2, "int16_t"),
    "write_i16": ("write", 2, "int16_t"),
    "read_u32": ("read", 4, "uint32_t"),
    "write_u32": ("write", 4, "uint32_t"),
    "read_u64": ("read", 8, "uint64_t"),
    "write_u64": ("write", 8, "uint64_t"),
    "read_f32": ("read", 4, "float"),
    "write_f32": ("write", 4, "float"),
    "read_f64": ("read", 8, "double"),
    "write_f64": ("write", 8, "double"),
    "read_vptr": ("read", 4, "vtable_ptr"),
    "ptr_read": ("read", 4, "void*"),
    "ptr_write": ("write", 4, "void*"),
}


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


def _read_balanced_arg(text: str, pos: int) -> str:
    """Read a C++ call argument starting at `pos` up to the next top-level `,` or `)`."""
    depth = 0
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        elif ch == "\n" and depth == 0:
            break
        i += 1
    return text[pos:i].strip()


def _unwrap_cast(expr: str) -> str:
    s = expr.strip()
    while True:
        if s.startswith("(") and s.endswith(")"):
            inner = s[1:-1].strip()
            # Only unwrap balanced outer parens
            depth = 0
            balanced = True
            for ch in inner:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth < 0:
                        balanced = False
                        break
            if balanced and depth == 0:
                s = inner
                continue
        m = _STATIC_CAST_WRAP_RE.match(s)
        if m:
            s = m.group(1).strip()
            continue
        break
    return s


def _parse_base_offset(expr: str) -> tuple[str, int] | None:
    """Parse an address expression into (base_kind, offset) or None."""
    clean = _unwrap_cast(expr)
    m = _BASE_OFFSET_RE.match(clean)
    if not m:
        return None
    raw_base = m.group(1)
    sign = m.group(2)
    hex_off = m.group(3)
    dec_off = m.group(4)

    if raw_base in ("self_va", "this_va", "self"):
        base_kind = "self"
    elif raw_base.startswith("arg"):
        base_kind = raw_base
    elif raw_base.startswith("call_ret_"):
        base_kind = "call_ret"
    else:
        base_kind = "local"

    offset = 0
    if hex_off is not None:
        offset = int(hex_off, 16)
    elif dec_off is not None:
        offset = int(dec_off, 10)
    if sign == "-":
        offset = -offset
    return base_kind, offset


def _parse_self_offset_for_callee(this_expr: str | None) -> int | None:
    """If a callee's this_va argument is self_va (+ offset), return offset."""
    if not this_expr:
        return None
    parsed = _parse_base_offset(this_expr)
    if parsed is None:
        return None
    base_kind, offset = parsed
    if base_kind == "self" and offset >= 0:
        return offset
    return None


def _infer_family(region_name: str, profile_name: str, comment_family: str | None) -> str:
    if comment_family:
        return comment_family
    m = _CG_FAMILY_RE.match(region_name)
    if m:
        return m.group(1)
    if region_name.startswith("bulk_leaf_"):
        return "bulk_leaf"
    # Strip trailing _<8hex> if present
    stripped = _VA_SUFFIX_RE.sub("", region_name)
    if stripped and stripped != region_name:
        return stripped
    # Hand-recovered Frostbite/Kaim/Havok regions: group by prefix or profile
    if "_" in region_name:
        prefix = region_name.split("_", 1)[0]
        if prefix in ("kaim", "fb", "hk", "granny", "snd", "rtti"):
            return f"{prefix}_{profile_name}"
    return profile_name


def _extract_field_accesses(
    body: str,
    family: str,
) -> list[tuple[str, int, int, str, str]]:
    """Extract (base_kind, offset, width, op, inferred_type) tuples from a C++ function body."""
    accesses: list[tuple[str, int, int, str, str]] = []
    seen: set[tuple[str, int, int, str, str]] = set()

    def _add(base_kind: str, offset: int, width: int, op: str, inferred_type: str) -> None:
        if offset < 0:
            return
        key = (base_kind, offset, width, op, inferred_type)
        if key not in seen:
            seen.add(key)
            accesses.append(key)

    # 1. ops->read_*/write_*/read_vptr/ptr_read/ptr_write
    for m in _OPS_MEM_RE.finditer(body):
        method = m.group(1)
        addr_expr = _read_balanced_arg(body, m.end())
        op_kind, width, inferred_type = _MEM_OP_META[method]
        parsed = _parse_base_offset(addr_expr)
        if parsed is None:
            continue
        base_kind, offset = parsed
        _add(base_kind, offset, width, op_kind, inferred_type)

    # 2. self->vtable_va
    if _SELF_VTABLE_RE.search(body):
        op_kind = "write" if re.search(r"self->vtable_va\s*=", body) else "read"
        _add("self", 0, 4, op_kind, "vtable_ptr")

    # Track word indices already classified by narrower shift/mask or write
    handled_word_reads: set[int] = set()

    # 3. (self->words[N] >> shift) & mask
    for m in _SELF_WORD_BYTE_SHIFT_RE.finditer(body):
        word_idx = int(m.group(1))
        shift = int(m.group(2))
        mask = int(m.group(3), 16)
        byte_off = word_idx * 4 + (shift // 8)
        if mask <= 0xFF:
            _add("self", byte_off, 1, "read", "uint8_t")
        elif mask <= 0xFFFF:
            _add("self", byte_off, 2, "read", "uint16_t")
        else:
            _add("self", word_idx * 4, 4, "read", "uint32_t")
        handled_word_reads.add(word_idx)

    # 4. self->words[N] & mask
    for m in _SELF_WORD_MASK_RE.finditer(body):
        word_idx = int(m.group(1))
        mask = int(m.group(2), 16)
        if mask <= 0xFF:
            _add("self", word_idx * 4, 1, "read", "uint8_t")
            handled_word_reads.add(word_idx)
        elif mask <= 0xFFFF:
            _add("self", word_idx * 4, 2, "read", "uint16_t")
            handled_word_reads.add(word_idx)

    # 5. self->words[N] = rhs;
    is_vtable_family = ("vtable" in family.lower()) or ("ctor" in family.lower()) or ("dtor" in family.lower())
    for m in _SELF_WORD_WRITE_RE.finditer(body):
        word_idx = int(m.group(1))
        rhs = m.group(2).strip()
        byte_off = word_idx * 4
        inferred = "uint32_t"
        if byte_off == 0 and is_vtable_family:
            # Non-zero constant or vtable symbol written to +0x00 in ctor/dtor
            if rhs not in ("0u", "0", "0x00000000u", "0x0u"):
                inferred = "vtable_ptr"
        _add("self", byte_off, 4, "write", inferred)
        handled_word_reads.add(word_idx)

    # 6. self->words[N] passed as pointer (this_va in invoke_callee or read_vptr)
    ptr_word_indices: set[int] = set()
    for pm in re.finditer(
        r"(?:ops->invoke_callee\([^,]+,\s*self->words\[(\d+)u?\]|"
        r"ops->read_vptr\(\s*self->words\[(\d+)u?\]\s*\))",
        body,
    ):
        idx_s = pm.group(1) or pm.group(2)
        if idx_s is not None:
            w = int(idx_s)
            ptr_word_indices.add(w)
            _add("self", w * 4, 4, "read", "void*")

    # 7. Remaining self->words[N] reads
    for m in _SELF_WORD_READ_RE.finditer(body):
        word_idx = int(m.group(1))
        if word_idx in handled_word_reads or word_idx in ptr_word_indices:
            continue
        _add("self", word_idx * 4, 4, "read", "uint32_t")

    return accesses


def compute_tarjan_scc(
    nodes: Iterable[int],
    edges: Mapping[int, Iterable[int]],
) -> list[list[int]]:
    """Iterative (non-recursive) Tarjan Strongly Connected Components.

    Returns SCCs in **bottom-up topological order**: leaves/callees come first,
    callers come after every callee in a distinct SCC, with deterministic
    tie-breaking by ``(topo_rank, min_va)`` and sorted VAs within each SCC.
    Safe for 100k+ deep call chains (zero Python recursion).
    """
    all_nodes_set: set[int] = set(nodes)
    adj_sets: dict[int, set[int]] = defaultdict(set)
    for u, vs in edges.items():
        all_nodes_set.add(u)
        for v in vs:
            all_nodes_set.add(v)
            adj_sets[u].add(v)

    if not all_nodes_set:
        return []

    sorted_nodes = sorted(all_nodes_set)
    adj: dict[int, list[int]] = {u: sorted(adj_sets[u]) for u in sorted_nodes}

    index_counter = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    tarjan_stack: list[int] = []
    raw_sccs: list[list[int]] = []

    for start in sorted_nodes:
        if start in indices:
            continue
        indices[start] = index_counter
        lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        # Explicit call stack frames: [node, next_neighbor_idx]
        call_stack: list[list[int]] = [[start, 0]]
        while call_stack:
            frame = call_stack[-1]
            u = frame[0]
            nbrs = adj[u]
            if frame[1] < len(nbrs):
                v = nbrs[frame[1]]
                frame[1] += 1
                if v not in indices:
                    indices[v] = index_counter
                    lowlink[v] = index_counter
                    index_counter += 1
                    tarjan_stack.append(v)
                    on_stack.add(v)
                    call_stack.append([v, 0])
                elif v in on_stack:
                    if indices[v] < lowlink[u]:
                        lowlink[u] = indices[v]
            else:
                call_stack.pop()
                if lowlink[u] == indices[u]:
                    scc: list[int] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        scc.append(w)
                        if w == u:
                            break
                    scc.sort()
                    raw_sccs.append(scc)
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[u] < lowlink[parent]:
                        lowlink[parent] = lowlink[u]

    # Compute bottom-up stratum depth (topo_rank) on the condensation DAG.
    # Tarjan already emits raw_sccs in reverse topological order (callees before callers).
    node_to_raw: dict[int, int] = {}
    for raw_idx, scc in enumerate(raw_sccs):
        for va in scc:
            node_to_raw[va] = raw_idx

    raw_rank: list[int] = [0] * len(raw_sccs)
    for raw_idx, scc in enumerate(raw_sccs):
        max_callee_rank = -1
        for u in scc:
            for v in adj[u]:
                target_raw = node_to_raw[v]
                if target_raw != raw_idx:
                    r = raw_rank[target_raw]
                    if r > max_callee_rank:
                        max_callee_rank = r
        raw_rank[raw_idx] = max_callee_rank + 1

    # Canonical bottom-up order: lowest topo_rank (leaves) first, tie-broken by lowest VA.
    order = sorted(range(len(raw_sccs)), key=lambda i: (raw_rank[i], raw_sccs[i][0]))
    return [raw_sccs[i] for i in order]


def compute_call_graph_order(
    nodes: Iterable[int],
    edges: Mapping[int, Iterable[int]],
) -> tuple[list[dict[str, Any]], dict[int, tuple[int, int, int]]]:
    """Compute bottom-up SCC ordering and per-VA ``(scc_id, topo_rank, scc_size)``."""
    sccs = compute_tarjan_scc(nodes, edges)
    if not sccs:
        return [], {}

    adj_sets: dict[int, set[int]] = defaultdict(set)
    for u, vs in edges.items():
        for v in vs:
            adj_sets[u].add(v)

    node_to_scc: dict[int, int] = {}
    for scc_id, scc in enumerate(sccs):
        for va in scc:
            node_to_scc[va] = scc_id

    scc_ranks: list[int] = [0] * len(sccs)
    for scc_id, scc in enumerate(sccs):
        max_callee_rank = -1
        for u in scc:
            for v in adj_sets.get(u, ()):
                target_scc = node_to_scc.get(v)
                if target_scc is not None and target_scc != scc_id:
                    r = scc_ranks[target_scc]
                    if r > max_callee_rank:
                        max_callee_rank = r
        scc_ranks[scc_id] = max_callee_rank + 1

    sccs_meta: list[dict[str, Any]] = []
    node_order: dict[int, tuple[int, int, int]] = {}
    for scc_id, scc in enumerate(sccs):
        rank = scc_ranks[scc_id]
        size = len(scc)
        sccs_meta.append(
            {
                "scc_id": scc_id,
                "topo_rank": rank,
                "size": size,
                "members": scc,
            }
        )
        for va in scc:
            node_order[va] = (scc_id, rank, size)

    return sccs_meta, node_order


def validate_tarjan_scc(
    sccs_meta: list[dict[str, Any]],
    node_order: Mapping[int, tuple[int, int, int]],
    edges: Mapping[int, Iterable[int]],
) -> dict[str, Any]:
    """Validate Tarjan SCC condensation-DAG invariants and count cyclic SCCs.

    Counts both mutual-recursion SCCs (``size > 1``) and direct self-recursion
    cycles (``size == 1`` with edge ``u -> u``).
    """
    errors: list[str] = []
    edge_sets: dict[int, set[int]] = {u: set(vs) for u, vs in edges.items()}

    seen_nodes: set[int] = set()
    mutual_cycle_sccs = 0
    self_loop_sccs = 0

    for scc in sccs_meta:
        scc_id = int(scc["scc_id"])
        rank = int(scc["topo_rank"])
        members = [int(v) for v in scc["members"]]
        member_set = set(members)
        if len(members) != int(scc["size"]):
            errors.append(f"SCC {scc_id}: size mismatch ({len(members)} != {scc['size']})")
        for va in members:
            if va in seen_nodes:
                errors.append(f"Node {format_va(va)} appears in multiple SCCs")
            seen_nodes.add(va)
            order_entry = node_order.get(va)
            if order_entry != (scc_id, rank, len(members)):
                errors.append(f"Node {format_va(va)} order mismatch: {order_entry}")
        if len(members) > 1:
            mutual_cycle_sccs += 1
            for va in members:
                if not (edge_sets.get(va, set()) & member_set):
                    errors.append(
                        f"SCC {scc_id} member {format_va(va)} has no in-SCC outgoing edge"
                    )
        elif len(members) == 1:
            u = members[0]
            if u in edge_sets.get(u, set()):
                self_loop_sccs += 1

    for u, vs in edge_sets.items():
        if u not in node_order:
            continue
        u_scc, u_rank, _ = node_order[u]
        for v in vs:
            if v not in node_order:
                continue
            v_scc, v_rank, _ = node_order[v]
            if u_scc == v_scc:
                if u_rank != v_rank:
                    errors.append(
                        f"Same-SCC rank mismatch for edge {format_va(u)}->{format_va(v)}"
                    )
            elif v_rank >= u_rank:
                errors.append(
                    f"Condensation DAG violation: {format_va(u)} (rank {u_rank}) -> "
                    f"{format_va(v)} (rank {v_rank})"
                )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "scc_cycle_count": mutual_cycle_sccs + self_loop_sccs,
        "mutual_cycle_sccs": mutual_cycle_sccs,
        "self_loop_sccs": self_loop_sccs,
    }


def detect_signature_conflicts(
    base_signatures: Mapping[int, Mapping[str, Any]],
    call_site_hints: Mapping[int, list[tuple[bool, int | None]]],
    call_spec_by_va: Mapping[int, Mapping[str, Any]],
    code_info_by_va: Mapping[int, Mapping[str, Any]],
    proto_by_va: Mapping[int, Mapping[str, Any]],
    region_meta_by_va: Mapping[int, Mapping[str, Any]],
    cross_profile_sigs: Mapping[int, list[tuple[str, str | None, int | None]]] | None = None,
) -> list[dict[str, Any]]:
    """Detect ABI/callee-signature conflicts across profiles, code bytes, scenarios, and call sites."""
    conflicts: list[dict[str, Any]] = []

    # 1. Scenario expected_cleanup vs machine-code epilogue ret N conflict
    for va in sorted(set(call_spec_by_va.keys()) & set(code_info_by_va.keys())):
        spec_clean = call_spec_by_va[va].get("stack_cleanup_bytes")
        code_clean = code_info_by_va[va].get("stack_cleanup_bytes")
        if spec_clean is not None and code_clean is not None and int(spec_clean) != int(code_clean):
            conflicts.append(
                {
                    "va": format_va(va),
                    "kind": "stack_cleanup_mismatch",
                    "detail": f"scenario cleanup={spec_clean} vs code_hex cleanup={code_clean}",
                }
            )

    # 2. Explicit profile region calling_convention vs prototype explicit calling_convention
    for va in sorted(set(region_meta_by_va.keys()) & set(proto_by_va.keys())):
        rmeta_cc = region_meta_by_va[va].get("calling_convention")
        proto_cc = proto_by_va[va].get("explicit_cc")
        if (
            isinstance(rmeta_cc, str)
            and rmeta_cc
            and isinstance(proto_cc, str)
            and proto_cc
            and rmeta_cc != proto_cc
        ):
            conflicts.append(
                {
                    "va": format_va(va),
                    "kind": "calling_convention_mismatch",
                    "detail": f"region_meta={rmeta_cc} vs proto={proto_cc}",
                }
            )

    # 3. Cross-profile signature disagreements for the same VA
    if cross_profile_sigs:
        for va, entries in sorted(cross_profile_sigs.items()):
            if len(entries) < 2:
                continue
            ccs = {cc for _, cc, _ in entries if cc}
            cleanups = {cl for _, _, cl in entries if cl is not None}
            if len(ccs) > 1:
                conflicts.append(
                    {
                        "va": format_va(va),
                        "kind": "cross_profile_cc_conflict",
                        "detail": f"profiles disagree on calling_convention: {sorted(ccs)}",
                    }
                )
            if len(cleanups) > 1:
                conflicts.append(
                    {
                        "va": format_va(va),
                        "kind": "cross_profile_cleanup_conflict",
                        "detail": f"profiles disagree on stack_cleanup_bytes: {sorted(cleanups)}",
                    }
                )

    # 4. Call-site consistency checks (among call sites and against verified signatures)
    for callee_va, hints in sorted(call_site_hints.items()):
        if not hints:
            continue
        ecx_vals = {bool(h[0]) for h in hints}
        argc_vals = {int(h[1]) for h in hints if h[1] is not None}
        if len(ecx_vals) > 1:
            conflicts.append(
                {
                    "va": format_va(callee_va),
                    "kind": "callsite_ecx_conflict",
                    "detail": "call sites disagree on non-zero this_va (uses_ecx)",
                }
            )
        if len(argc_vals) > 1:
            conflicts.append(
                {
                    "va": format_va(callee_va),
                    "kind": "callsite_argc_conflict",
                    "detail": f"call sites disagree on argc: {sorted(argc_vals)}",
                }
            )

        sig = base_signatures.get(callee_va)
        if sig is not None:
            sig_ecx = bool(sig["uses_ecx"])
            if len(ecx_vals) == 1 and next(iter(ecx_vals)) != sig_ecx:
                conflicts.append(
                    {
                        "va": format_va(callee_va),
                        "kind": "callsite_vs_verified_ecx_conflict",
                        "detail": f"call sites uses_ecx={next(iter(ecx_vals))} vs verified uses_ecx={sig_ecx}",
                    }
                )
            sig_params = int(sig["param_count"])
            if len(argc_vals) == 1 and sig_params > 0 and next(iter(argc_vals)) != sig_params:
                conflicts.append(
                    {
                        "va": format_va(callee_va),
                        "kind": "callsite_vs_verified_argc_conflict",
                        "detail": f"call sites argc={next(iter(argc_vals))} vs verified param_count={sig_params}",
                    }
                )

    return conflicts


def infer_return_reg(return_type: str | None, body: str = "", region_name: str = "") -> str:
    """Infer x86 return register (``void``, ``st0``, ``xmm0``, or ``eax``)."""
    rt = (return_type or "").strip()
    rt = re.sub(r"\b(?:const|volatile|inline|static|__cdecl|__stdcall|__fastcall|__thiscall)\b", "", rt).strip()
    rt_low = rt.lower()

    if rt_low == "void":
        return "void"
    if rt_low in ("__m128", "__m128d", "__m128i"):
        return "xmm0"
    if rt_low in ("float", "double", "long double"):
        if body and ("xmm0" in body or "_mm_" in body) and ("fpu_push" not in body and "fpu_reg" not in body):
            return "xmm0"
        return "st0"
    if body:
        # Lifted CFG FP functions return st.eax in C++ harness but leave float/double in FPU st0
        if ("_cfg_fp_" in region_name or "fpu_push(" in body) and "fpu_push(" in body:
            # Check if fpu_push occurs after the last fpu_pop (net value left on x87 stack)
            if body.rfind("fpu_push(") > body.rfind("fpu_pop("):
                return "st0"
    return "eax"


def parse_code_hex_info(code_hex: str, start_va: int | None = None) -> dict[str, Any]:
    """Inspect x86 machine code hex for trailing ``ret N``, direct jump thunks, and ``ecx`` usage."""
    clean = re.sub(r"[^0-9a-fA-F]", "", code_hex or "")
    if not clean or len(clean) % 2 != 0:
        return {"stack_cleanup_bytes": None, "is_thunk": False, "thunk_target": None, "uses_ecx_hint": False}

    try:
        raw = bytes.fromhex(clean)
    except ValueError:
        return {"stack_cleanup_bytes": None, "is_thunk": False, "thunk_target": None, "uses_ecx_hint": False}

    if not raw:
        return {"stack_cleanup_bytes": None, "is_thunk": False, "thunk_target": None, "uses_ecx_hint": False}

    # Trim trailing int3 (0xCC) / nop (0x90) padding when inspecting epilogue
    trimmed = raw.rstrip(b"\xCC\x90")
    if not trimmed:
        trimmed = raw

    stack_cleanup: int | None = None
    if trimmed[-1] == 0xC3:
        stack_cleanup = 0
    elif len(trimmed) >= 3 and trimmed[-3] == 0xC2:
        imm16 = int.from_bytes(trimmed[-2:], "little", signed=False)
        if imm16 % 4 == 0 and imm16 <= 256:
            stack_cleanup = imm16

    is_thunk = False
    thunk_target: int | None = None
    if len(trimmed) == 5 and trimmed[0] == 0xE9:
        is_thunk = True
        if start_va is not None:
            rel32 = int.from_bytes(trimmed[1:5], "little", signed=True)
            thunk_target = (start_va + 5 + rel32) & 0xFFFFFFFF
    elif len(trimmed) == 2 and trimmed[0] == 0xEB:
        is_thunk = True
        if start_va is not None:
            rel8 = int.from_bytes(trimmed[1:2], "little", signed=True)
            thunk_target = (start_va + 2 + rel8) & 0xFFFFFFFF

    # Quick heuristic for [ecx+disp] or mov reg, ecx
    uses_ecx_hint = False
    if len(trimmed) >= 2:
        b0, b1 = trimmed[0], trimmed[1]
        # 8B /r or 8A /r or 89 /r with ModRM rm==1 (ecx) and mod in (0,1,2)
        if b0 in (0x8A, 0x8B, 0x89, 0x88, 0x39, 0x3B) and (b1 & 0xC0) != 0xC0 and (b1 & 0x07) == 0x01:
            uses_ecx_hint = True
        # mov eax, ecx (8B C1) or mov esi, ecx (8B F1) or push esi; mov esi, ecx (56 8B F1)
        elif trimmed[:2] in (b"\x8b\xc1", b"\x8b\xf1", b"\x8b\xd9") or trimmed[:3] in (b"\x56\x8b\xf1", b"\x57\x8b\xf9", b"\x53\x8b\xd9"):
            uses_ecx_hint = True

    return {
        "stack_cleanup_bytes": stack_cleanup,
        "is_thunk": is_thunk,
        "thunk_target": thunk_target,
        "uses_ecx_hint": uses_ecx_hint,
    }


def _split_params(params_str: str) -> list[str]:
    text = params_str.strip()
    if not text or text == "void":
        return []
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch in "(<":
            depth += 1
            cur.append(ch)
        elif ch in ")>":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_proto_signature(
    return_type: str,
    calling_conv: str | None,
    params_str: str,
    *,
    body: str = "",
    region_name: str = "",
) -> dict[str, Any]:
    """Extract guest signature metadata from a C++ prototype/definition header."""
    params = _split_params(params_str)
    uses_ecx = (calling_conv == "__thiscall")
    has_self_ptr = False
    guest_stack_params = 0

    for idx, p in enumerate(params):
        # Extract parameter variable name (last identifier token)
        tokens = re.findall(r"[A-Za-z_]\w*", p)
        pname = tokens[-1] if tokens else ""
        # Skip synthetic harness parameters
        if pname in ("ops", "ctx") or "Ops*" in p.replace(" ", ""):
            continue
        if idx == 0 and pname in ("self", "this_va", "this_ptr", "this"):
            uses_ecx = True
            if pname == "self":
                has_self_ptr = True
            continue
        if idx == 1 and has_self_ptr and pname == "self_va":
            # Harness passes both Object* self and uint32_t self_va for the same ecx register
            continue
        guest_stack_params += 1

    return {
        "explicit_cc": calling_conv,
        "return_reg": infer_return_reg(return_type, body=body, region_name=region_name),
        "uses_ecx": uses_ecx,
        "param_count": guest_stack_params,
    }


def _scan_pe_functions(
    pe_path: Path,
    func_ranges: dict[int, int | None],
    known_vas: set[int],
) -> tuple[dict[int, dict[str, Any]], dict[tuple[int, int], int]]:
    """Pure-Python PE32 scanner extracting function epilogue/thunk bytes and direct ``call rel32`` edges."""
    data = pe_path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE file: {pe_path}")

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {pe_path}")

    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x10B:
        raise ValueError(f"Expected PE32 (0x10B), got 0x{magic:x} in {pe_path}")
    image_base = struct.unpack_from("<I", data, opt_off + 28)[0]

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int, int, str]] = []
    text_ranges: list[tuple[int, int]] = []
    for i in range(num_sections):
        off = sec_off + i * 40
        sec_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        va_start = image_base + vaddr
        va_end = va_start + max(vsize, rsize)
        sections.append((va_start, va_end, rptr, rsize, sec_name))
        if chars & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            text_ranges.append((va_start, va_start + min(vsize, rsize) if vsize else va_start + rsize))

    def _va_to_off(va: int) -> tuple[int, int] | None:
        for va_s, va_e, rptr, rsize, _ in sections:
            if va_s <= va < va_s + rsize:
                return rptr + (va - va_s), rptr + rsize
        return None

    def _in_exec(va: int) -> bool:
        for ts, te in text_ranges:
            if ts <= va < te:
                return True
        return False

    code_info_by_va: dict[int, dict[str, Any]] = {}
    pe_call_edges: dict[tuple[int, int], int] = {}

    for start_va, end_va in func_ranges.items():
        if end_va is None or end_va <= start_va:
            continue
        loc = _va_to_off(start_va)
        if loc is None:
            continue
        f_off, sec_file_end = loc
        f_size = min(end_va - start_va, sec_file_end - f_off, 0x10000)
        if f_size <= 0:
            continue
        fbytes = data[f_off : f_off + f_size]
        code_info_by_va[start_va] = parse_code_hex_info(fbytes.hex(), start_va=start_va)

        # Scan for direct call rel32 (0xE8) targeting known function VAs or 16-byte aligned exec targets
        pos = 0
        limit = len(fbytes) - 5
        while pos <= limit:
            idx = fbytes.find(b"\xE8", pos, limit + 1)
            if idx < 0:
                break
            rel32 = struct.unpack_from("<i", fbytes, idx + 1)[0]
            target_va = (start_va + idx + 5 + rel32) & 0xFFFFFFFF
            if target_va != start_va and _in_exec(target_va):
                if target_va in known_vas or (target_va & 0xF) == 0:
                    key = (start_va, target_va)
                    pe_call_edges[key] = pe_call_edges.get(key, 0) + 1
            pos = idx + 1

    return code_info_by_va, pe_call_edges


def propagate_callee_signatures(
    signatures: dict[int, dict[str, Any]],
    thunk_targets: dict[int, int],
    call_site_hints: Mapping[int, list[tuple[bool, int | None]]],
    topo_sccs: list[dict[str, Any]],
) -> dict[int, dict[str, Any]]:
    """Propagate verified signatures across thunks/tail-jumps and direct call sites.

    1. Bottom-up pass over SCCs: if a thunk ``T`` jumps directly to callee ``C``
       whose signature is known, ``T`` inherits ``C``'s exact calling convention,
       ``stack_cleanup_bytes``, ``param_count``, ``return_reg``, and ``uses_ecx``.
    2. Reverse pass: if a verified thunk ``T`` jumps to an unrecovered callee ``C``
       with no signature yet, ``C`` inherits ``T``'s signature (with ``verified=False``).
    3. Call-site pass: for any remaining unrecovered callee ``C`` called from verified
       functions with observed ``(uses_ecx, argc)`` hints, synthesize a propagated
       signature (``verified=False``).
    """
    sigs = {va: dict(info) for va, info in signatures.items()}

    # Pass 1: bottom-up thunk inheritance (callees before callers, iterate to fixed point for thunk chains)
    topo_vas = [va for scc in topo_sccs for va in scc["members"]]
    for va in thunk_targets:
        if va not in topo_vas:
            topo_vas.append(va)

    for _ in range(4):
        changed = False
        for va in topo_vas:
            target = thunk_targets.get(va)
            if target is None or target == va:
                continue
            target_sig = sigs.get(target)
            if target_sig is None:
                continue
            cur = sigs.get(va)
            if cur is None:
                sigs[va] = {
                    "va": va,
                    "name": f"thunk_{format_va(va)}",
                    "calling_convention": target_sig["calling_convention"],
                    "stack_cleanup_bytes": target_sig["stack_cleanup_bytes"],
                    "param_count": target_sig["param_count"],
                    "return_reg": target_sig["return_reg"],
                    "uses_ecx": target_sig["uses_ecx"],
                    "source_profile": f"propagated_thunk:{target_sig['source_profile']}",
                    "verified": bool(target_sig["verified"]),
                }
                changed = True
            else:
                # Thunk already exists (e.g. verified tail_jmp_direct); inherit exact callee ABI
                updated = False
                for field in ("calling_convention", "stack_cleanup_bytes", "param_count", "return_reg", "uses_ecx"):
                    if cur.get(field) != target_sig.get(field):
                        cur[field] = target_sig[field]
                        updated = True
                if updated:
                    changed = True
        if not changed:
            break

    # Pass 2: forward propagation from verified thunks to unrecovered direct jump targets
    for _ in range(4):
        changed = False
        for va, target in sorted(thunk_targets.items()):
            if target == va or target in sigs:
                continue
            src_sig = sigs.get(va)
            if src_sig is None:
                continue
            sigs[target] = {
                "va": target,
                "name": f"sub_{target:08x}",
                "calling_convention": src_sig["calling_convention"],
                "stack_cleanup_bytes": src_sig["stack_cleanup_bytes"],
                "param_count": src_sig["param_count"],
                "return_reg": src_sig["return_reg"],
                "uses_ecx": src_sig["uses_ecx"],
                "source_profile": f"propagated_from_thunk:{format_va(va)}",
                "verified": False,
            }
            changed = True
        if not changed:
            break

    # Pass 3: infer propagated signatures for unrecovered callees from verified call sites
    for callee_va, hints in sorted(call_site_hints.items()):
        if callee_va in sigs or not hints:
            continue
        uses_ecx = any(h[0] for h in hints)
        argcs = [h[1] for h in hints if h[1] is not None]
        param_count = Counter(argcs).most_common(1)[0][0] if argcs else 0
        cc = "__thiscall" if uses_ecx else "__cdecl"
        sigs[callee_va] = {
            "va": callee_va,
            "name": f"sub_{callee_va:08x}",
            "calling_convention": cc,
            "stack_cleanup_bytes": 0,
            "param_count": int(param_count),
            "return_reg": "eax",
            "uses_ecx": bool(uses_ecx),
            "source_profile": "propagated_callsite",
            "verified": False,
        }

    return sigs


def load_telemetry_hits(telemetry_paths: list[Path]) -> Counter[int]:
    """Load live hit counts per target VA from one or more hybrid-telemetry JSON files."""
    hits: Counter[int] = Counter()
    for path in telemetry_paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != TELEMETRY_SCHEMA:
            raise ValueError(
                f"{path}: expected schema {TELEMETRY_SCHEMA!r}, got "
                f"{data.get('schema') if isinstance(data, dict) else type(data).__name__!r}"
            )
        for hook in data.get("hooks", []):
            if not isinstance(hook, dict):
                continue
            va = parse_va(hook.get("target_va"))
            if va is None:
                continue
            h = hook.get("hits", 0)
            if isinstance(h, (int, float)) and not isinstance(h, bool) and int(h) > 0:
                hits[va] += int(h)
    return hits


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE profiles (
            name TEXT PRIMARY KEY,
            dir_name TEXT NOT NULL,
            schema TEXT,
            image_sha256 TEXT,
            function_count INTEGER NOT NULL DEFAULT 0,
            has_cpp INTEGER NOT NULL DEFAULT 0,
            has_hpp INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE functions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            va INTEGER NOT NULL,
            end_va INTEGER,
            size INTEGER,
            profile TEXT NOT NULL,
            region_name TEXT NOT NULL,
            symbol TEXT,
            family TEXT,
            is_leaf INTEGER NOT NULL DEFAULT 0,
            live_hits INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE callees (
            caller_va INTEGER NOT NULL,
            callee_va INTEGER NOT NULL,
            call_kind TEXT NOT NULL DEFAULT 'direct',
            self_offset INTEGER,
            count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (caller_va, callee_va, call_kind)
        );

        CREATE TABLE field_accesses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            func_va INTEGER NOT NULL,
            base_kind TEXT NOT NULL,
            offset INTEGER NOT NULL,
            width INTEGER NOT NULL,
            op TEXT NOT NULL,
            inferred_type TEXT NOT NULL
        );

        CREATE TABLE call_graph_order (
            va INTEGER PRIMARY KEY,
            scc_id INTEGER NOT NULL,
            scc_size INTEGER NOT NULL,
            topo_rank INTEGER NOT NULL,
            is_recovered INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE callee_signatures (
            va INTEGER PRIMARY KEY,
            name TEXT,
            calling_convention TEXT NOT NULL,
            stack_cleanup_bytes INTEGER NOT NULL DEFAULT 0,
            param_count INTEGER NOT NULL DEFAULT 0,
            return_reg TEXT NOT NULL DEFAULT 'eax',
            uses_ecx INTEGER NOT NULL DEFAULT 0,
            source_profile TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0
        );
        """
    )


def _create_indexes(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE INDEX idx_functions_va ON functions(va);
        CREATE INDEX idx_functions_va_end ON functions(va, end_va);
        CREATE INDEX idx_functions_profile ON functions(profile);
        CREATE INDEX idx_functions_family ON functions(family);
        CREATE INDEX idx_functions_is_leaf ON functions(is_leaf);
        CREATE INDEX idx_callees_caller ON callees(caller_va);
        CREATE INDEX idx_callees_callee_va ON callees(callee_va, caller_va, count);
        CREATE INDEX idx_field_accesses_func ON field_accesses(func_va);
        CREATE INDEX idx_field_accesses_base_off ON field_accesses(base_kind, offset);
        CREATE INDEX idx_call_graph_order_rank ON call_graph_order(topo_rank, scc_id, va);
        CREATE INDEX idx_call_graph_order_scc ON call_graph_order(scc_id);
        CREATE INDEX idx_callee_signatures_verified ON callee_signatures(verified);
        CREATE INDEX idx_callee_signatures_cc ON callee_signatures(calling_convention);
        ANALYZE;
        """
    )


def _executemany_batched(
    conn: sqlite3.Connection,
    sql: str,
    rows: list[tuple[Any, ...]],
    *,
    batch_size: int = 5000,
) -> None:
    """Insert rows in fixed-size batches inside the active transaction."""
    if not rows:
        return
    if len(rows) <= batch_size:
        conn.executemany(sql, rows)
        return
    for start in range(0, len(rows), batch_size):
        conn.executemany(sql, rows[start : start + batch_size])


def _parse_single_profile(
    prof_json: Path,
    live_hits_by_va: Mapping[int, int],
) -> dict[str, Any] | None:
    """Parse one profile directory (profile.json + *.hpp + *.cpp) into thread-safe data."""
    prof_dir = prof_json.parent
    dir_name = prof_dir.name
    try:
        data = json.loads(prof_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None

    prof_name = str(data.get("name") or dir_name)
    prof_schema = str(data.get("schema") or "")
    image_sha256 = str(data.get("image_sha256") or "")

    cpp_files = [p for p in sorted(prof_dir.glob("*.cpp")) if p.name != "fixture_entry.cpp"]
    hpp_files = sorted(prof_dir.glob("*.hpp"))

    func_ranges: dict[int, int | None] = {}
    func_names_by_va: dict[int, str] = {}
    func_family_by_va: dict[int, str] = {}
    proto_by_va: dict[int, dict[str, Any]] = {}
    call_spec_by_va: dict[int, dict[str, Any]] = {}
    region_meta_by_va: dict[int, dict[str, Any]] = {}
    code_info_by_va: dict[int, dict[str, Any]] = {}
    thunk_targets: dict[int, int] = {}
    call_site_hints: dict[int, list[tuple[bool, int | None]]] = defaultdict(list)
    callee_counts: dict[tuple[int, int, str], list[Any]] = {}
    field_rows: list[tuple[int, str, int, int, str, str]] = []

    regions = data.get("regions", {})
    region_by_va: dict[int, tuple[str, int, int | None]] = {}
    va_by_region: dict[str, int] = {}
    if isinstance(regions, dict):
        for rname, rmeta in regions.items():
            if not isinstance(rmeta, dict):
                continue
            sva = parse_va(rmeta.get("start"))
            eva = parse_va(rmeta.get("end"))
            if sva is None:
                continue
            region_by_va[sva] = (rname, sva, eva)
            va_by_region[rname] = sva
            region_meta_by_va[sva] = rmeta
            if sva not in func_ranges or (eva is not None and func_ranges[sva] is None):
                func_ranges[sva] = eva
            code_hex = rmeta.get("code_hex")
            if isinstance(code_hex, str) and code_hex.strip():
                cinfo = parse_code_hex_info(code_hex, start_va=sva)
                code_info_by_va[sva] = cinfo
                if cinfo["is_thunk"] and cinfo["thunk_target"] is not None:
                    thunk_targets[sva] = cinfo["thunk_target"]
                    ckey = (sva, cinfo["thunk_target"], "direct")
                    if ckey not in callee_counts:
                        callee_counts[ckey] = [1, 0]

    # Parse scenarios[*].calls for verified expected_cleanup, ecx, args, and optional code_hex
    for sc in data.get("scenarios", []):
        if not isinstance(sc, dict):
            continue
        for call in sc.get("calls", []):
            if not isinstance(call, dict):
                continue
            cva = parse_va(call.get("entry"))
            if cva is None:
                continue
            spec = call_spec_by_va.get(cva)
            if spec is None:
                spec = {"has_ecx": False, "stack_cleanup_bytes": None, "args_len": None}
                call_spec_by_va[cva] = spec
            if "ecx" in call and call["ecx"] is not None:
                spec["has_ecx"] = True
            exp_clean = call.get("expected_cleanup")
            if isinstance(exp_clean, int) and not isinstance(exp_clean, bool) and exp_clean >= 4:
                spec["stack_cleanup_bytes"] = max(0, exp_clean - 4)
            cargs = call.get("args")
            if isinstance(cargs, list):
                if spec["args_len"] is None:
                    spec["args_len"] = len(cargs)
            ccode = call.get("code_hex")
            if isinstance(ccode, str) and ccode.strip() and cva not in code_info_by_va:
                cinfo = parse_code_hex_info(ccode, start_va=cva)
                code_info_by_va[cva] = cinfo
                if cinfo["is_thunk"] and cinfo["thunk_target"] is not None:
                    thunk_targets[cva] = cinfo["thunk_target"]
                    ckey = (cva, cinfo["thunk_target"], "direct")
                    if ckey not in callee_counts:
                        callee_counts[ckey] = [1, 0]

    def _resolve_fn_va(fn_name: str, full_text: str, match_start: int) -> int | None:
        if fn_name in va_by_region:
            return va_by_region[fn_name]
        m_suf = _VA_SUFFIX_RE.search(fn_name)
        if m_suf:
            return int(m_suf.group(1), 16)
        if fn_name.startswith("recovered_"):
            stripped = fn_name[len("recovered_") :]
            if stripped in va_by_region:
                return va_by_region[stripped]
        lookback = full_text[max(0, match_start - 240) : match_start]
        cm_list = list(_COMMENT_VA_RE.finditer(lookback))
        if cm_list:
            return int(cm_list[-1].group(1), 16)
        return None

    for hpp_file in hpp_files:
        try:
            htext = hpp_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for hm in _HPP_PROTO_RE.finditer(htext):
            h_ret, h_cc, h_name, h_params = hm.group(1), hm.group(2), hm.group(3), hm.group(4)
            h_va = _resolve_fn_va(h_name, htext, hm.start())
            if h_va is None:
                continue
            pinfo = parse_proto_signature(h_ret, h_cc, h_params, region_name=h_name)
            proto_by_va[h_va] = pinfo
            if h_va not in func_names_by_va:
                func_names_by_va[h_va] = h_name

    symbol_by_va: dict[int, str] = {}
    comment_family_by_va: dict[int, str] = {}
    has_calls_by_va: dict[int, bool] = {}

    for cpp_file in cpp_files:
        try:
            text = cpp_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for lm in _LEAF_COMMENT_RE.finditer(text):
            cva = int(lm.group(1), 16)
            comment_family_by_va[cva] = lm.group(2)

        matches = list(_FUNC_DEF_RE.finditer(text))
        for idx, m in enumerate(matches):
            fn_ret_type = m.group(1)
            fn_cc = m.group(2)
            fn_name = m.group(3)
            fn_params = m.group(4)
            body_start = m.end()
            body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            body = text[body_start:body_end]

            fn_va = _resolve_fn_va(fn_name, text, m.start())
            if fn_va is None:
                continue

            symbol_by_va[fn_va] = fn_name
            func_names_by_va[fn_va] = fn_name
            rinfo = region_by_va.get(fn_va)
            rname = rinfo[0] if rinfo else fn_name
            family = _infer_family(rname, dir_name, comment_family_by_va.get(fn_va))

            cpp_proto = parse_proto_signature(
                fn_ret_type,
                fn_cc,
                fn_params,
                body=body,
                region_name=rname,
            )
            existing_proto = proto_by_va.get(fn_va)
            if existing_proto is None:
                proto_by_va[fn_va] = cpp_proto
            else:
                if existing_proto["return_reg"] == "eax" and cpp_proto["return_reg"] != "eax":
                    existing_proto["return_reg"] = cpp_proto["return_reg"]
                if existing_proto["explicit_cc"] is None and cpp_proto["explicit_cc"] is not None:
                    existing_proto["explicit_cc"] = cpp_proto["explicit_cc"]
                if cpp_proto["uses_ecx"]:
                    existing_proto["uses_ecx"] = True

            made_call = False
            fn_direct_callees: list[int] = []
            for cm in _INVOKE_CALLEE_RE.finditer(body):
                callee_va = int(cm.group(1), 16)
                if callee_va <= 0:
                    continue
                made_call = True
                fn_direct_callees.append(callee_va)
                this_expr = _read_balanced_arg(body, cm.end())
                self_off = _parse_self_offset_for_callee(this_expr)
                ckey = (fn_va, callee_va, "direct")
                entry = callee_counts.get(ckey)
                if entry is None:
                    callee_counts[ckey] = [1, self_off]
                else:
                    entry[0] += 1
                    if entry[1] is None and self_off is not None:
                        entry[1] = self_off

                if body[cm.start() : cm.end()].startswith("ops->invoke_callee"):
                    after_this_pos = cm.end() + len(this_expr)
                    comma_pos = body.find(",", after_this_pos)
                    argc_val: int | None = None
                    if comma_pos >= 0 and comma_pos < body.find(";", cm.end()):
                        argc_expr = _read_balanced_arg(body, comma_pos + 1).rstrip("uU")
                        if argc_expr.isdigit():
                            argc_val = int(argc_expr)
                    this_nonzero = this_expr not in ("", "0", "0u", "0x0", "0x0u", "0x00000000u")
                    call_site_hints[callee_va].append((this_nonzero, argc_val))

            if _INVOKE_VCALL_RE.search(body):
                made_call = True

            if (
                fn_va not in thunk_targets
                and len(set(fn_direct_callees)) == 1
                and (
                    "tail_jmp" in rname.lower()
                    or "tail_jmp" in family.lower()
                    or "thunk" in rname.lower()
                    or "thunk" in family.lower()
                )
            ):
                thunk_targets[fn_va] = fn_direct_callees[0]

            has_calls_by_va[fn_va] = has_calls_by_va.get(fn_va, False) or made_call

            for base_kind, offset, width, op, inferred_type in _extract_field_accesses(body, family):
                field_rows.append((fn_va, base_kind, offset, width, op, inferred_type))

    function_rows: list[tuple[Any, ...]] = []
    prof_sig_obs: dict[int, tuple[str, str | None, int | None]] = {}
    for sva, (rname, start_va, end_va) in region_by_va.items():
        size = (end_va - start_va) if (end_va is not None and end_va >= start_va) else None
        symbol = symbol_by_va.get(sva)
        family = _infer_family(rname, dir_name, comment_family_by_va.get(sva))
        if sva in has_calls_by_va:
            is_leaf = 0 if has_calls_by_va[sva] else 1
        else:
            is_leaf = 1 if ("leaves" in dir_name or rname.startswith("bulk_leaf_")) else 0
        hits = int(live_hits_by_va.get(sva, 0))
        function_rows.append(
            (start_va, end_va, size, dir_name, rname, symbol, family, is_leaf, hits)
        )
        if sva not in func_names_by_va:
            func_names_by_va[sva] = symbol or rname
        func_family_by_va[sva] = family

        rmeta = region_meta_by_va.get(sva, {})
        proto = proto_by_va.get(sva)
        cspec = call_spec_by_va.get(sva)
        cinfo = code_info_by_va.get(sva)
        obs_cc = (
            rmeta.get("calling_convention")
            if isinstance(rmeta.get("calling_convention"), str) and rmeta.get("calling_convention")
            else (proto["explicit_cc"] if proto else None)
        )
        obs_cleanup = (
            cspec["stack_cleanup_bytes"]
            if (cspec and cspec["stack_cleanup_bytes"] is not None)
            else (cinfo["stack_cleanup_bytes"] if cinfo else None)
        )
        prof_sig_obs[sva] = (dir_name, obs_cc, obs_cleanup)

    profile_row = (
        dir_name,
        prof_name,
        prof_schema,
        image_sha256,
        len(function_rows),
        1 if cpp_files else 0,
        1 if hpp_files else 0,
    )

    return {
        "dir_name": dir_name,
        "profile_row": profile_row,
        "function_rows": function_rows,
        "callee_counts": callee_counts,
        "field_rows": field_rows,
        "func_ranges": func_ranges,
        "func_names_by_va": func_names_by_va,
        "func_family_by_va": func_family_by_va,
        "proto_by_va": proto_by_va,
        "call_spec_by_va": call_spec_by_va,
        "region_meta_by_va": region_meta_by_va,
        "code_info_by_va": code_info_by_va,
        "thunk_targets": thunk_targets,
        "call_site_hints": dict(call_site_hints),
        "prof_sig_obs": prof_sig_obs,
    }


def build_program_db(
    profiles_dir: Path,
    out_path: Path,
    telemetry_paths: list[Path] | None = None,
    pe_path: Path | None = None,
    max_workers: int | None = None,
) -> dict[str, Any]:
    """Build the derived SQLite program database and return build stats."""
    if not profiles_dir.exists():
        raise FileNotFoundError(f"Profiles directory not found: {profiles_dir}")

    live_hits_by_va: Counter[int] = Counter()
    if telemetry_paths:
        live_hits_by_va = load_telemetry_hits(telemetry_paths)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(out_path) + suffix)
        if candidate.exists():
            candidate.unlink()

    prof_jsons = sorted(profiles_dir.glob("*/profile.json"))
    if max_workers is None:
        worker_count = min(8, max(1, os.cpu_count() or 1), max(1, len(prof_jsons)))
    else:
        worker_count = max(1, int(max_workers))

    if worker_count > 1 and len(prof_jsons) > 1:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            parsed_profiles = list(
                pool.map(lambda p: _parse_single_profile(p, live_hits_by_va), prof_jsons)
            )
    else:
        parsed_profiles = [_parse_single_profile(p, live_hits_by_va) for p in prof_jsons]

    conn = sqlite3.connect(str(out_path), isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("PRAGMA cache_size = -32768")
        _create_schema(conn)

        profile_rows: list[tuple[Any, ...]] = []
        function_rows: list[tuple[Any, ...]] = []
        callee_counts: dict[tuple[int, int, str], list[Any]] = {}
        field_rows: list[tuple[int, str, int, int, str, str]] = []

        # Signature & call-graph tracking across all profiles
        func_ranges: dict[int, int | None] = {}
        func_names_by_va: dict[int, str] = {}
        func_profile_by_va: dict[int, str] = {}
        func_family_by_va: dict[int, str] = {}
        proto_by_va: dict[int, dict[str, Any]] = {}
        call_spec_by_va: dict[int, dict[str, Any]] = {}
        region_meta_by_va: dict[int, dict[str, Any]] = {}
        code_info_by_va: dict[int, dict[str, Any]] = {}
        thunk_targets: dict[int, int] = {}
        call_site_hints: dict[int, list[tuple[bool, int | None]]] = defaultdict(list)
        cross_profile_sigs: dict[int, list[tuple[str, str | None, int | None]]] = defaultdict(list)

        for parsed in parsed_profiles:
            if parsed is None:
                continue
            dir_name = parsed["dir_name"]
            profile_rows.append(parsed["profile_row"])
            function_rows.extend(parsed["function_rows"])
            field_rows.extend(parsed["field_rows"])

            for sva, eva in parsed["func_ranges"].items():
                if sva not in func_ranges or (eva is not None and func_ranges[sva] is None):
                    func_ranges[sva] = eva
                func_profile_by_va[sva] = dir_name
            for sva, rmeta in parsed["region_meta_by_va"].items():
                region_meta_by_va[sva] = rmeta
            for sva, fname in parsed["func_names_by_va"].items():
                func_names_by_va[sva] = fname
            for sva, fam in parsed["func_family_by_va"].items():
                func_family_by_va[sva] = fam
            for sva, pinfo in parsed["proto_by_va"].items():
                proto_by_va[sva] = pinfo
            for sva, cspec in parsed["call_spec_by_va"].items():
                existing = call_spec_by_va.get(sva)
                if existing is None:
                    call_spec_by_va[sva] = dict(cspec)
                else:
                    if cspec["has_ecx"]:
                        existing["has_ecx"] = True
                    if cspec["stack_cleanup_bytes"] is not None:
                        existing["stack_cleanup_bytes"] = cspec["stack_cleanup_bytes"]
                    if existing["args_len"] is None and cspec["args_len"] is not None:
                        existing["args_len"] = cspec["args_len"]
            for sva, cinfo in parsed["code_info_by_va"].items():
                code_info_by_va[sva] = cinfo
            for sva, target in parsed["thunk_targets"].items():
                thunk_targets[sva] = target
            for cva, hints in parsed["call_site_hints"].items():
                call_site_hints[cva].extend(hints)
            for ckey, vals in parsed["callee_counts"].items():
                entry = callee_counts.get(ckey)
                if entry is None:
                    callee_counts[ckey] = [vals[0], vals[1]]
                else:
                    entry[0] += vals[0]
                    if entry[1] is None and vals[1] is not None:
                        entry[1] = vals[1]
            for sva, obs in parsed["prof_sig_obs"].items():
                cross_profile_sigs[sva].append(obs)

        # Optional PE32 binary scan for direct call rel32 edges & exact epilogue/thunk bytes
        pe_edges_added = 0
        if pe_path is not None:
            known_vas = set(func_ranges.keys())
            for _, cva, _ in callee_counts:
                known_vas.add(cva)
            pe_code_info, pe_call_edges = _scan_pe_functions(pe_path, func_ranges, known_vas)
            for sva, cinfo in pe_code_info.items():
                if sva not in code_info_by_va:
                    code_info_by_va[sva] = cinfo
                if sva not in thunk_targets and cinfo["is_thunk"] and cinfo["thunk_target"] is not None:
                    thunk_targets[sva] = cinfo["thunk_target"]
                    ckey = (sva, cinfo["thunk_target"], "direct")
                    if ckey not in callee_counts:
                        callee_counts[ckey] = [1, 0]
                        pe_edges_added += 1
            for (caller_va, callee_va), cnt in pe_call_edges.items():
                ckey = (caller_va, callee_va, "direct")
                if ckey not in callee_counts:
                    callee_counts[ckey] = [cnt, None]
                    pe_edges_added += 1

        # Build call graph & run iterative Tarjan SCC + bottom-up topological ordering
        recovered_vas: set[int] = set(func_ranges.keys())
        cg_edges: dict[int, set[int]] = defaultdict(set)
        all_cg_nodes: set[int] = set(recovered_vas)
        for caller_va, callee_va, _ in callee_counts:
            all_cg_nodes.add(caller_va)
            all_cg_nodes.add(callee_va)
            cg_edges[caller_va].add(callee_va)

        sccs_meta, node_order = compute_call_graph_order(all_cg_nodes, cg_edges)
        scc_validation = validate_tarjan_scc(sccs_meta, node_order, cg_edges)
        max_scc_size = max((s["size"] for s in sccs_meta), default=0)
        strata_count = (max((s["topo_rank"] for s in sccs_meta), default=-1) + 1) if sccs_meta else 0
        cyclic_scc_count = sum(1 for s in sccs_meta if s["size"] > 1)
        scc_cycle_count = int(scc_validation["scc_cycle_count"])

        order_rows = [
            (va, scc_id, scc_size, topo_rank, 1 if va in recovered_vas else 0)
            for va, (scc_id, topo_rank, scc_size) in sorted(node_order.items())
        ]

        # Extract verified callee signatures for all recovered functions
        base_signatures: dict[int, dict[str, Any]] = {}
        for va in sorted(recovered_vas):
            proto = proto_by_va.get(va)
            cspec = call_spec_by_va.get(va)
            rmeta = region_meta_by_va.get(va, {})
            cinfo = code_info_by_va.get(va)

            stack_cleanup = 0
            if cspec is not None and cspec["stack_cleanup_bytes"] is not None:
                stack_cleanup = int(cspec["stack_cleanup_bytes"])
            elif cinfo is not None and cinfo["stack_cleanup_bytes"] is not None:
                stack_cleanup = int(cinfo["stack_cleanup_bytes"])

            explicit_cc = (
                rmeta.get("calling_convention")
                if isinstance(rmeta.get("calling_convention"), str)
                else (proto["explicit_cc"] if proto else None)
            )
            uses_ecx = bool(
                (cspec and cspec["has_ecx"])
                or (proto and proto["uses_ecx"])
                or explicit_cc == "__thiscall"
                or (cinfo and cinfo["uses_ecx_hint"])
            )

            if isinstance(rmeta.get("calling_convention"), str) and rmeta["calling_convention"]:
                cc = rmeta["calling_convention"]
            elif explicit_cc in ("__thiscall", "__stdcall", "__fastcall"):
                cc = explicit_cc
            elif uses_ecx:
                cc = "__thiscall"
            elif stack_cleanup > 0:
                cc = "__stdcall"
            else:
                cc = "__cdecl"

            if proto is not None:
                param_count = int(proto["param_count"])
            elif cspec is not None and cspec["args_len"] is not None:
                param_count = int(cspec["args_len"])
            else:
                param_count = 0
            if stack_cleanup > 0:
                param_count = max(param_count, stack_cleanup // 4)

            if proto is not None:
                return_reg = proto["return_reg"]
            else:
                return_reg = infer_return_reg(
                    rmeta.get("return_type") if isinstance(rmeta.get("return_type"), str) else None
                )

            base_signatures[va] = {
                "va": va,
                "name": func_names_by_va.get(va, f"sub_{va:08x}"),
                "calling_convention": cc,
                "stack_cleanup_bytes": stack_cleanup,
                "param_count": param_count,
                "return_reg": return_reg,
                "uses_ecx": uses_ecx,
                "source_profile": func_profile_by_va.get(va, ""),
                "verified": True,
            }

        sig_conflicts = detect_signature_conflicts(
            base_signatures=base_signatures,
            call_site_hints=call_site_hints,
            call_spec_by_va=call_spec_by_va,
            code_info_by_va=code_info_by_va,
            proto_by_va=proto_by_va,
            region_meta_by_va=region_meta_by_va,
            cross_profile_sigs=cross_profile_sigs,
        )

        all_signatures = propagate_callee_signatures(
            base_signatures,
            thunk_targets=thunk_targets,
            call_site_hints=call_site_hints,
            topo_sccs=sccs_meta,
        )
        verified_sig_count = sum(1 for s in all_signatures.values() if s["verified"])
        propagated_sig_count = len(all_signatures) - verified_sig_count

        sig_rows = [
            (
                va,
                s["name"],
                s["calling_convention"],
                int(s["stack_cleanup_bytes"]),
                int(s["param_count"]),
                s["return_reg"],
                1 if s["uses_ecx"] else 0,
                s["source_profile"],
                1 if s["verified"] else 0,
            )
            for va, s in sorted(all_signatures.items())
        ]

        callee_rows = [
            (caller_va, callee_va, call_kind, vals[1], vals[0])
            for (caller_va, callee_va, call_kind), vals in callee_counts.items()
        ]

        conn.execute("BEGIN")
        try:
            _executemany_batched(
                conn,
                "INSERT INTO profiles (name, dir_name, schema, image_sha256, function_count, has_cpp, has_hpp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                profile_rows,
            )
            _executemany_batched(
                conn,
                "INSERT INTO functions (va, end_va, size, profile, region_name, symbol, family, is_leaf, live_hits) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                function_rows,
            )
            _executemany_batched(
                conn,
                "INSERT INTO callees (caller_va, callee_va, call_kind, self_offset, count) "
                "VALUES (?, ?, ?, ?, ?)",
                callee_rows,
            )
            _executemany_batched(
                conn,
                "INSERT INTO field_accesses (func_va, base_kind, offset, width, op, inferred_type) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                field_rows,
            )
            _executemany_batched(
                conn,
                "INSERT INTO call_graph_order (va, scc_id, scc_size, topo_rank, is_recovered) "
                "VALUES (?, ?, ?, ?, ?)",
                order_rows,
            )
            _executemany_batched(
                conn,
                "INSERT INTO callee_signatures "
                "(va, name, calling_convention, stack_cleanup_bytes, param_count, return_reg, uses_ecx, source_profile, verified) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                sig_rows,
            )

            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

        _create_indexes(conn)

        unique_vas = conn.execute("SELECT COUNT(DISTINCT va) FROM functions").fetchone()[0]
        meta_rows = [
            ("schema", DB_SCHEMA),
            ("built_at_utc", datetime.now(timezone.utc).isoformat()),
            ("profiles_dir", str(profiles_dir.resolve())),
            ("telemetry_files", json.dumps([str(p.resolve()) for p in (telemetry_paths or [])])),
            ("pe_path", str(pe_path.resolve()) if pe_path is not None else ""),
            ("total_profiles", str(len(profile_rows))),
            ("total_functions", str(len(function_rows))),
            ("unique_vas", str(unique_vas)),
            ("total_callee_edges", str(len(callee_counts))),
            ("pe_edges_added", str(pe_edges_added)),
            ("total_field_accesses", str(len(field_rows))),
            ("scc_count", str(len(sccs_meta))),
            ("max_scc_size", str(max_scc_size)),
            ("strata_count", str(strata_count)),
            ("cyclic_scc_count", str(cyclic_scc_count)),
            ("scc_cycle_count", str(scc_cycle_count)),
            ("scc_validation_ok", "1" if scc_validation["valid"] else "0"),
            ("signature_conflicts", str(len(sig_conflicts))),
            ("total_callee_signatures", str(len(sig_rows))),
            ("verified_callee_signatures", str(verified_sig_count)),
            ("propagated_callee_signatures", str(propagated_sig_count)),
        ]
        conn.execute("BEGIN")
        conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", meta_rows)
        conn.execute("COMMIT")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

        return {
            "schema": DB_SCHEMA,
            "db_path": str(out_path.resolve()),
            "total_profiles": len(profile_rows),
            "total_functions": len(function_rows),
            "unique_vas": unique_vas,
            "total_callee_edges": len(callee_counts),
            "pe_edges_added": pe_edges_added,
            "total_field_accesses": len(field_rows),
            "scc_count": len(sccs_meta),
            "max_scc_size": max_scc_size,
            "strata_count": strata_count,
            "cyclic_scc_count": cyclic_scc_count,
            "scc_cycle_count": scc_cycle_count,
            "scc_validation_ok": bool(scc_validation["valid"]),
            "signature_conflicts": len(sig_conflicts),
            "signature_conflict_details": sig_conflicts[:50],
            "total_callee_signatures": len(sig_rows),
            "verified_callee_signatures": verified_sig_count,
            "propagated_callee_signatures": propagated_sig_count,
            "workers_used": worker_count,
        }
    finally:
        conn.close()


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.exists():
        raise FileNotFoundError(f"Database not found: {db_path}")
    uri = db_path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA cache_size = -32768")
    return conn


def find_function_containing_va(
    db_or_conn: Path | sqlite3.Connection,
    va: int | str,
) -> dict[str, Any] | None:
    """O(log N) indexed range lookup for the function whose ``[va, end_va)`` contains ``va``."""
    target_va = parse_va(va)
    if target_va is None:
        return None

    owns_conn = isinstance(db_or_conn, Path)
    conn = _open_readonly(db_or_conn) if owns_conn else db_or_conn
    try:
        row = conn.execute(
            """
            SELECT va, end_va, size, profile, region_name, symbol, family, is_leaf, live_hits
            FROM functions
            WHERE va <= ?
            ORDER BY va DESC
            LIMIT 1
            """,
            (target_va,),
        ).fetchone()
        if row is None:
            return None

        start_va = int(row[0])
        end_va = int(row[1]) if row[1] is not None else None
        if end_va is not None:
            if not (start_va <= target_va < end_va or (end_va == start_va and target_va == start_va)):
                return None
        elif target_va != start_va:
            return None

        return {
            "va": format_va(start_va),
            "va_int": start_va,
            "end_va": format_va(end_va) if end_va is not None else None,
            "end_va_int": end_va,
            "size": int(row[2]) if row[2] is not None else None,
            "profile": str(row[3]),
            "region_name": str(row[4]),
            "symbol": str(row[5]) if row[5] is not None else None,
            "family": str(row[6]) if row[6] is not None else None,
            "is_leaf": bool(row[7]),
            "live_hits": int(row[8]),
        }
    finally:
        if owns_conn:
            conn.close()


def find_overlaps(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Detect exact duplicate VAs and overlapping [va, end_va) ranges across profiles."""
    rows = conn.execute(
        "SELECT va, end_va, profile, region_name FROM functions ORDER BY va ASC, end_va ASC"
    ).fetchall()

    overlaps: list[dict[str, Any]] = []
    # Sweep line: track the active interval with the largest end_va seen so far
    active_va: int | None = None
    active_end: int | None = None
    active_prof: str = ""
    active_reg: str = ""

    for row in rows:
        va = int(row["va"])
        end_va = int(row["end_va"]) if row["end_va"] is not None else va + 1
        prof = str(row["profile"])
        reg = str(row["region_name"])

        if active_va is not None:
            if va == active_va:
                overlaps.append(
                    {
                        "kind": "duplicate_va",
                        "va": format_va(va),
                        "first": {"profile": active_prof, "region": active_reg, "start": format_va(active_va), "end": format_va(active_end or active_va)},
                        "second": {"profile": prof, "region": reg, "start": format_va(va), "end": format_va(end_va)},
                    }
                )
            elif active_end is not None and va < active_end:
                overlaps.append(
                    {
                        "kind": "range_overlap",
                        "va": format_va(va),
                        "first": {"profile": active_prof, "region": active_reg, "start": format_va(active_va), "end": format_va(active_end)},
                        "second": {"profile": prof, "region": reg, "start": format_va(va), "end": format_va(end_va)},
                    }
                )

        if active_end is None or end_va > active_end:
            active_va = va
            active_end = end_va
            active_prof = prof
            active_reg = reg

    return overlaps


def query_summary(db_path: Path, *, top_n: int = 15) -> dict[str, Any]:
    """Return summary statistics from a program_db SQLite file."""
    conn = _open_readonly(db_path)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        total_profiles = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
        total_functions = conn.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        unique_vas = conn.execute("SELECT COUNT(DISTINCT va) FROM functions").fetchone()[0]
        leaf_count = conn.execute("SELECT COUNT(*) FROM functions WHERE is_leaf = 1").fetchone()[0]
        non_leaf_count = total_functions - leaf_count
        total_callee_edges = conn.execute("SELECT COUNT(*) FROM callees").fetchone()[0]
        total_field_accesses = conn.execute("SELECT COUNT(*) FROM field_accesses").fetchone()[0]
        total_live_hits = conn.execute("SELECT COALESCE(SUM(live_hits), 0) FROM functions").fetchone()[0]

        overlaps = find_overlaps(conn)

        top_families = [
            {"family": r["family"], "count": int(r["cnt"])}
            for r in conn.execute(
                "SELECT family, COUNT(*) AS cnt FROM functions GROUP BY family ORDER BY cnt DESC, family ASC LIMIT ?",
                (top_n,),
            )
        ]

        top_callees = [
            {
                "callee_va": format_va(int(r["callee_va"])),
                "caller_count": int(r["caller_cnt"]),
                "total_call_sites": int(r["total_sites"]),
                "is_recovered": bool(r["is_rec"]),
            }
            for r in conn.execute(
                """
                SELECT
                    c.callee_va,
                    COUNT(DISTINCT c.caller_va) AS caller_cnt,
                    SUM(c.count) AS total_sites,
                    EXISTS(SELECT 1 FROM functions f WHERE f.va = c.callee_va) AS is_rec
                FROM callees c
                GROUP BY c.callee_va
                ORDER BY caller_cnt DESC, total_sites DESC, c.callee_va ASC
                LIMIT ?
                """,
                (top_n,),
            )
        ]

        return {
            "schema": meta.get("schema", DB_SCHEMA),
            "db_path": str(db_path.resolve()),
            "total_profiles": total_profiles,
            "total_functions": total_functions,
            "unique_vas": unique_vas,
            "overlap_count": len(overlaps),
            "leaf_functions": leaf_count,
            "non_leaf_functions": non_leaf_count,
            "total_callee_edges": total_callee_edges,
            "total_field_accesses": total_field_accesses,
            "total_live_hits": total_live_hits,
            "scc_cycle_count": int(meta.get("scc_cycle_count", meta.get("cyclic_scc_count", "0"))),
            "scc_validation_ok": meta.get("scc_validation_ok", "1") == "1",
            "signature_conflicts": int(meta.get("signature_conflicts", "0")),
            "top_families": top_families,
            "top_callees": top_callees,
        }
    finally:
        conn.close()


def query_hot_unrecovered(db_path: Path, *, limit: int = 50) -> dict[str, Any]:
    """Return the most-called unrecovered callee VAs across the recovered call graph."""
    conn = _open_readonly(db_path)
    try:
        rows = conn.execute(
            """
            SELECT
                c.callee_va,
                COUNT(DISTINCT c.caller_va) AS caller_count,
                SUM(c.count) AS total_call_sites
            FROM callees c
            WHERE NOT EXISTS (SELECT 1 FROM functions f WHERE f.va = c.callee_va)
            GROUP BY c.callee_va
            ORDER BY caller_count DESC, total_call_sites DESC, c.callee_va ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        total_unrecovered = conn.execute(
            """
            SELECT COUNT(DISTINCT c.callee_va)
            FROM callees c
            WHERE NOT EXISTS (SELECT 1 FROM functions f WHERE f.va = c.callee_va)
            """
        ).fetchone()[0]

        items: list[dict[str, Any]] = []
        for r in rows:
            cva = int(r["callee_va"])
            sample_rows = conn.execute(
                """
                SELECT c.caller_va, f.profile, f.region_name
                FROM callees c
                LEFT JOIN functions f ON f.va = c.caller_va
                WHERE c.callee_va = ?
                GROUP BY c.caller_va
                ORDER BY c.count DESC, c.caller_va ASC
                LIMIT 3
                """,
                (cva,),
            ).fetchall()
            items.append(
                {
                    "callee_va": format_va(cva),
                    "caller_count": int(r["caller_count"]),
                    "total_call_sites": int(r["total_call_sites"]),
                    "sample_callers": [
                        {
                            "caller_va": format_va(int(sr["caller_va"])),
                            "profile": sr["profile"],
                            "region_name": sr["region_name"],
                        }
                        for sr in sample_rows
                    ],
                }
            )

        return {
            "schema": DB_SCHEMA,
            "db_path": str(db_path.resolve()),
            "total_unrecovered_callees": int(total_unrecovered),
            "limit": limit,
            "hot_unrecovered": items,
        }
    finally:
        conn.close()


def query_overlap_check(db_path: Path) -> dict[str, Any]:
    """Run VA overlap check against the program database."""
    conn = _open_readonly(db_path)
    try:
        overlaps = find_overlaps(conn)
        return {
            "schema": DB_SCHEMA,
            "db_path": str(db_path.resolve()),
            "clean": len(overlaps) == 0,
            "overlap_count": len(overlaps),
            "overlaps": overlaps,
        }
    finally:
        conn.close()


def _sig_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    va = int(row["va"])
    return {
        "va": format_va(va),
        "name": row["name"] or f"sub_{va:08x}",
        "calling_convention": str(row["calling_convention"]),
        "stack_cleanup_bytes": int(row["stack_cleanup_bytes"]),
        "param_count": int(row["param_count"]),
        "return_reg": str(row["return_reg"]),
        "uses_ecx": bool(row["uses_ecx"]),
        "source_profile": str(row["source_profile"]),
        "verified": bool(row["verified"]),
    }


def export_callee_signatures(db_path: Path, out_path: Path) -> dict[str, Any]:
    """Export ``win2win.callee-signatures.v1`` JSON for O(1) lookup by hex VA."""
    conn = _open_readonly(db_path)
    try:
        rows = conn.execute(
            """
            SELECT va, name, calling_convention, stack_cleanup_bytes,
                   param_count, return_reg, uses_ecx, source_profile, verified
            FROM callee_signatures
            ORDER BY va ASC
            """
        ).fetchall()

        sigs_map: dict[str, dict[str, Any]] = {}
        verified_count = 0
        for row in rows:
            entry = _sig_row_to_dict(row)
            sigs_map[entry["va"]] = entry
            if entry["verified"]:
                verified_count += 1

        doc: dict[str, Any] = {
            "schema": CALLEE_SIGS_SCHEMA,
            "db_path": str(db_path.resolve()),
            "total_signatures": len(sigs_map),
            "verified_signatures": verified_count,
            "propagated_signatures": len(sigs_map) - verified_count,
            "signatures": sigs_map,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return {
            "schema": CALLEE_SIGS_SCHEMA,
            "out_path": str(out_path.resolve()),
            "total_signatures": len(sigs_map),
            "verified_signatures": verified_count,
            "propagated_signatures": len(sigs_map) - verified_count,
        }
    finally:
        conn.close()


def export_lifting_order(db_path: Path, out_path: Path) -> dict[str, Any]:
    """Export ``win2win.lifting-order.v1`` JSON (unrecovered VAs ordered bottom-up by topo_rank)."""
    conn = _open_readonly(db_path)
    try:
        order_rows = conn.execute(
            """
            SELECT va, scc_id, scc_size, topo_rank, is_recovered
            FROM call_graph_order
            ORDER BY topo_rank ASC, scc_id ASC, va ASC
            """
        ).fetchall()

        total_call_edges = conn.execute("SELECT COUNT(*) FROM callees").fetchone()[0]

        callees_by_caller: dict[int, list[int]] = defaultdict(list)
        caller_count_by_va: Counter[int] = Counter()
        for r in conn.execute(
            "SELECT caller_va, callee_va FROM callees GROUP BY caller_va, callee_va ORDER BY callee_va ASC"
        ):
            caller_va = int(r["caller_va"])
            callee_va = int(r["callee_va"])
            callees_by_caller[caller_va].append(callee_va)
            caller_count_by_va[callee_va] += 1

        sigs_by_va: dict[int, dict[str, Any]] = {}
        for r in conn.execute(
            """
            SELECT va, name, calling_convention, stack_cleanup_bytes,
                   param_count, return_reg, uses_ecx, source_profile, verified
            FROM callee_signatures
            """
        ):
            sigs_by_va[int(r["va"])] = _sig_row_to_dict(r)

        scc_members: dict[int, list[int]] = defaultdict(list)
        scc_rank_map: dict[int, int] = {}
        strata_counts: Counter[int] = Counter()
        recovered_nodes = 0
        unrecovered_order: list[dict[str, Any]] = []

        for r in order_rows:
            va = int(r["va"])
            scc_id = int(r["scc_id"])
            scc_size = int(r["scc_size"])
            topo_rank = int(r["topo_rank"])
            is_rec = bool(r["is_recovered"])

            scc_members[scc_id].append(va)
            scc_rank_map[scc_id] = topo_rank
            strata_counts[topo_rank] += 1
            if is_rec:
                recovered_nodes += 1
                continue

            direct_callees = callees_by_caller.get(va, [])
            known_callee_sigs: dict[str, dict[str, Any]] = {}
            for cva in direct_callees:
                csig = sigs_by_va.get(cva)
                if csig is not None:
                    known_callee_sigs[format_va(cva)] = csig

            unrecovered_order.append(
                {
                    "va": format_va(va),
                    "scc_id": scc_id,
                    "scc_size": scc_size,
                    "topo_rank": topo_rank,
                    "caller_count": int(caller_count_by_va.get(va, 0)),
                    "callee_count": len(direct_callees),
                    "callees": [format_va(cva) for cva in direct_callees],
                    "known_callee_signatures": known_callee_sigs,
                }
            )

        cyclic_sccs = [
            {
                "scc_id": sid,
                "topo_rank": scc_rank_map[sid],
                "size": len(members),
                "members": [format_va(v) for v in sorted(members)],
            }
            for sid, members in sorted(scc_members.items())
            if len(members) > 1
        ]

        scc_count = len(scc_members)
        max_scc_size = max((len(m) for m in scc_members.values()), default=0)
        strata_count = (max(strata_counts.keys()) + 1) if strata_counts else 0

        summary = {
            "total_nodes": len(order_rows),
            "recovered_nodes": recovered_nodes,
            "unrecovered_nodes": len(unrecovered_order),
            "total_call_edges": int(total_call_edges),
            "scc_count": scc_count,
            "max_scc_size": max_scc_size,
            "strata_count": strata_count,
            "cyclic_scc_count": len(cyclic_sccs),
        }

        doc: dict[str, Any] = {
            "schema": LIFTING_ORDER_SCHEMA,
            "db_path": str(db_path.resolve()),
            "summary": summary,
            "strata_counts": {str(k): int(v) for k, v in sorted(strata_counts.items())},
            "cyclic_sccs": cyclic_sccs,
            "unrecovered_order": unrecovered_order,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return {
            "schema": LIFTING_ORDER_SCHEMA,
            "out_path": str(out_path.resolve()),
            **summary,
        }
    finally:
        conn.close()


def _print_summary_human(summary: dict[str, Any]) -> None:
    print(f"Win2Win Program DB Summary ({summary['schema']})")
    print(f"  DB:               {summary['db_path']}")
    print(f"  Profiles:         {summary['total_profiles']}")
    print(f"  Functions:        {summary['total_functions']} (unique VAs: {summary['unique_vas']})")
    print(f"  Overlaps:         {summary['overlap_count']}")
    print(f"  Leaf / Non-leaf:  {summary['leaf_functions']} / {summary['non_leaf_functions']}")
    print(f"  Callee edges:     {summary['total_callee_edges']}")
    print(f"  Field accesses:   {summary['total_field_accesses']}")
    print(f"  Live hits:        {summary['total_live_hits']}")
    print(f"  SCC cycles:       {summary.get('scc_cycle_count', 0)}")
    print(f"  Sig conflicts:    {summary.get('signature_conflicts', 0)}")
    print("  Top families:")
    for fam in summary["top_families"][:10]:
        print(f"    - {fam['family']}: {fam['count']}")
    print("  Top callees:")
    for cal in summary["top_callees"][:10]:
        status = "recovered" if cal["is_recovered"] else "UNRECOVERED"
        print(
            f"    - {cal['callee_va']}: {cal['caller_count']} callers "
            f"({cal['total_call_sites']} sites) [{status}]"
        )


def _print_hot_unrecovered_human(result: dict[str, Any]) -> None:
    print(
        f"Hot Unrecovered Callees (showing {len(result['hot_unrecovered'])} "
        f"of {result['total_unrecovered_callees']}):"
    )
    for item in result["hot_unrecovered"]:
        print(
            f"  {item['callee_va']}  callers={item['caller_count']:>4d}  "
            f"sites={item['total_call_sites']:>4d}"
        )


def _print_overlap_human(result: dict[str, Any]) -> None:
    if result["clean"]:
        print(f"OK: 0 VA overlaps detected in {result['db_path']}")
    else:
        print(f"FAIL: {result['overlap_count']} VA overlap(s) detected in {result['db_path']}:")
        for ov in result["overlaps"][:25]:
            a = ov["first"]
            b = ov["second"]
            print(
                f"  [{ov['kind']}] {ov['va']}: "
                f"{a['profile']}:{a['region']} ({a['start']}..{a['end']}) vs "
                f"{b['profile']}:{b['region']} ({b['start']}..{b['end']})"
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Win2Win Derived SQLite Program Database (win2win.program-db.v1)."
    )
    mode = parser.add_mutually_exclusive_group(required=False)
    mode.add_argument("--build", action="store_true", help="Build SQLite DB from profiles/")
    mode.add_argument("--summary", action="store_true", help="Print DB summary statistics")
    mode.add_argument(
        "--hot-unrecovered",
        action="store_true",
        help="List most-called unrecovered callee VAs",
    )
    mode.add_argument(
        "--overlap-check",
        action="store_true",
        help="Check for VA overlaps across profiles (exits non-zero if any exist)",
    )

    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory containing reconstruction profile subdirectories",
    )
    parser.add_argument("--out", type=Path, help="Output SQLite database path (for --build)")
    parser.add_argument("--db", type=Path, help="Existing SQLite database path (for query/export commands)")
    parser.add_argument(
        "--pe",
        type=Path,
        default=None,
        help="Optional PE32 executable path to also extract direct call rel32 edges & epilogue bytes",
    )
    parser.add_argument(
        "--export-lifting-order",
        type=Path,
        default=None,
        help="Export win2win.lifting-order.v1 JSON (unrecovered VAs ordered bottom-up by Tarjan SCC topo_rank)",
    )
    parser.add_argument(
        "--export-callee-sigs",
        type=Path,
        default=None,
        help="Export win2win.callee-signatures.v1 JSON (O(1) hex VA -> signature map)",
    )
    parser.add_argument(
        "--telemetry",
        type=Path,
        action="append",
        default=[],
        help="Optional win2win.hybrid-telemetry.v1 JSON file(s) (repeatable)",
    )
    parser.add_argument("--limit", type=int, default=50, help="Result limit for --hot-unrecovered")
    parser.add_argument("--top", type=int, default=15, help="Top-N families/callees for --summary")
    parser.add_argument(
        "--jobs",
        "-j",
        type=int,
        default=None,
        help="Worker threads for parallel profile ingestion during --build (default: auto up to 8)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    has_export = (args.export_lifting_order is not None) or (args.export_callee_sigs is not None)
    if not (args.build or args.summary or args.hot_unrecovered or args.overlap_check or has_export):
        parser.error(
            "One of --build, --summary, --hot-unrecovered, --overlap-check, "
            "--export-lifting-order, or --export-callee-sigs is required"
        )

    if args.build:
        if args.out is None:
            parser.error("--build requires --out <path.sqlite>")
        stats = build_program_db(
            profiles_dir=args.profiles_dir,
            out_path=args.out,
            telemetry_paths=args.telemetry,
            pe_path=args.pe,
            max_workers=args.jobs,
        )
        if args.export_callee_sigs is not None:
            stats["callee_sigs_export"] = export_callee_signatures(args.out, args.export_callee_sigs)
        if args.export_lifting_order is not None:
            stats["lifting_order_export"] = export_lifting_order(args.out, args.export_lifting_order)
        if args.json:
            print(json.dumps(stats, indent=2))
        else:
            print(
                f"Built {stats['db_path']} ({stats['schema']}): "
                f"{stats['total_profiles']} profiles, {stats['total_functions']} functions "
                f"({stats['unique_vas']} unique VAs), {stats['total_callee_edges']} callee edges, "
                f"{stats['scc_count']} SCCs (max={stats['max_scc_size']}, strata={stats['strata_count']}), "
                f"{stats['total_callee_signatures']} callee sigs "
                f"({stats['verified_callee_signatures']} verified, {stats['propagated_callee_signatures']} propagated), "
                f"{stats['total_field_accesses']} field accesses."
            )
        return 0

    if args.db is None:
        parser.error(
            "Query/export commands (--summary, --hot-unrecovered, --overlap-check, "
            "--export-lifting-order, --export-callee-sigs) require --db <path.sqlite>"
        )

    if args.summary:
        summary = query_summary(args.db, top_n=args.top)
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            _print_summary_human(summary)
        return 0

    if args.hot_unrecovered:
        result = query_hot_unrecovered(args.db, limit=args.limit)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_hot_unrecovered_human(result)
        return 0

    if args.overlap_check:
        result = query_overlap_check(args.db)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_overlap_human(result)
        return 0 if result["clean"] else 1

    export_results: dict[str, Any] = {}
    if args.export_callee_sigs is not None:
        export_results["callee_sigs_export"] = export_callee_signatures(args.db, args.export_callee_sigs)
    if args.export_lifting_order is not None:
        export_results["lifting_order_export"] = export_lifting_order(args.db, args.export_lifting_order)
    if args.json:
        print(json.dumps(export_results, indent=2))
    else:
        for key, res in export_results.items():
            print(f"{key}: {res['out_path']} ({res['schema']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
