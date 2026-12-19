#!/usr/bin/env python3
"""Multi-Function & Tarjan-SCC Differential Verifier with Real Callee Linking.

Solves the stub-return-0 bottleneck in Win2Win source reconstruction by:
  1. Partitioning target functions and their direct call graph into Strongly
     Connected Components via iterative Tarjan's SCC algorithm (`tarjan_scc`).
  2. Indexing already-verified C++ callees in `tools/source-reconstruction/profiles/`
     (`index_verified_callees`) across CFG-ops (`engine_bulk_cfg_*`,
     `frostbite_called_blockers_*`, etc.) and leaf (`engine_bulk_leaves_*`)
     profiles.
  3. Mapping the REAL x86 machine bytes of already-verified callees into
     Unicorn at their exact guest VAs via `profile.json` `data_regions`
     (guaranteeing 0 VA overlap in `regions` and zero `return 0` stubs for
     linked callees).
  4. Linking and invoking the REAL already-verified C++ callee implementations
     inside `fixture_entry.cpp` via `cb_call_fn` dispatch, with bounded
     recursion (`kMaxCallDepth` + RAII `CallDepthGuard`), per-depth stack
     frame banking, and clean per-scenario state reset.
  5. Enforcing all 6 verification gates:
       - MSVC `/W4 /WX /MD /O2 /EHsc /std:c++20` (0 warnings)
       - Unicorn vs Native Win32 10/10 bit-exact parity (`run_profile.py`)
       - `classify_widths.py` (0 unknown width classifications)
       - `widen_x64.py --check-only` (0 widening violations)
       - 0 VA / range overlaps against existing `profiles/` and Top-N blockers
       - Clean-room deterministic PE SHA-256 pinning
"""

from __future__ import annotations

import argparse
from collections import Counter, deque
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Sequence

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bulk_cfg_recovery as bcr  # noqa: E402
import classify_widths  # noqa: E402
import run_profile  # noqa: E402
import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.multi-func-verify.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

DEFAULT_MAX_CALL_DEPTH = 32
DEFAULT_LAUNCHES = 10
DEFAULT_TOP_BLOCKERS = 300
DEFAULT_SCENARIOS = 4
MAX_LINKED_LEAF_WORDS = 256

# Virtual memory layout aligned with bulk_cfg_recovery.py
STACK_FRAME_BASE_VA = bcr.STACK_FRAME_BASE_VA
STACK_FRAME_SIZE = bcr.STACK_FRAME_SIZE
STACK_TOP_VA = bcr.STACK_TOP_VA
RETURN_SENTINEL_VA = bcr.RETURN_SENTINEL_VA
CALL_LOG_IDX_VA = bcr.CALL_LOG_IDX_VA
CALL_LOG_VA = bcr.CALL_LOG_VA
OBJ_MUT_BASE_VA = bcr.OBJ_MUT_BASE_VA
OBJ_MUT_STRIDE = bcr.OBJ_MUT_STRIDE
OBJ_MUT_TAIL_PAD = bcr.OBJ_MUT_TAIL_PAD
AUX_MEM_BASE_VA = bcr.AUX_MEM_VA
AUX_MEM_SIZE = bcr.AUX_MEM_SIZE
CALLEE_RET_BUF_VA = bcr.CALLEE_RET_BUF_VA
CALLEE_RET_BUF_SIZE = bcr.CALLEE_RET_BUF_SIZE
PTR_POOL_L1_VA = bcr.PTR_POOL_L1_VA
PTR_POOL_L1_SIZE = bcr.PTR_POOL_L1_SIZE
PTR_POOL_L2_VA = bcr.PTR_POOL_L2_VA
PTR_POOL_L2_SIZE = bcr.PTR_POOL_L2_SIZE
INDIRECT_VCALL_VA = 0x60606060
INDIRECT_VCALL_RET = 0x52000011
IAT_TRAMP_BASE_VA = 0x20020000

_DECL_RE = re.compile(
    r"^(?P<ret>std::(?:uint8_t|uint16_t|uint32_t|int32_t)|void)\s+"
    r"(?:__cdecl\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>[^)]*)\)\s*;"
)
_OBJ_WORDS_RE = re.compile(
    r"struct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{\s*std::uint32_t\s+words\[(?P<count>\d+)u?\]\s*;\s*\}\s*;",
    re.S,
)
_VA_SUFFIX_RE = re.compile(r"_([0-9a-fA-F]{8})$")


def _parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _camel_case(name: str) -> str:
    return "".join(part.capitalize() for part in re.split(r"[^A-Za-z0-9]+", name) if part)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Iterative Tarjan Strongly Connected Components
# ---------------------------------------------------------------------------


def tarjan_scc(graph: dict[int, Sequence[int]]) -> list[list[int]]:
    """Compute Strongly Connected Components in callee-first topological order.

    Uses an explicit iterative stack so deep call graphs never overflow
    Python's recursion limit. Each SCC is sorted ascending by VA, and SCCs
    are returned in deterministic reverse-topological order (callees before
    callers).
    """
    nodes: set[int] = set(graph.keys())
    for targets in graph.values():
        nodes.update(targets)

    index_counter = 0
    indices: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    tarjan_stack: list[int] = []
    sccs: list[list[int]] = []

    for start in sorted(nodes):
        if start in indices:
            continue
        call_stack: list[tuple[int, list[int], int]] = []
        indices[start] = index_counter
        lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)
        neighbors = sorted(set(graph.get(start, ())))
        call_stack.append((start, neighbors, 0))

        while call_stack:
            v, nbrs, pos = call_stack[-1]
            if pos < len(nbrs):
                w = nbrs[pos]
                call_stack[-1] = (v, nbrs, pos + 1)
                if w not in indices:
                    indices[w] = index_counter
                    lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    w_nbrs = sorted(set(graph.get(w, ())))
                    call_stack.append((w, w_nbrs, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[int] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    comp.sort()
                    sccs.append(comp)

    return sccs


# ---------------------------------------------------------------------------
# Verified Callee Indexing & Blocker Exclusion
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedCallee:
    """Metadata for an already-verified C++ callee in `profiles/`."""

    va: int
    end_va: int
    sha256: str
    symbol_name: str
    profile_name: str
    profile_dir: Path
    header_path: Path
    source_path: Path
    abi_kind: str  # "cfg_ops" | "leaf_obj" | "leaf_scalar"
    ops_type: str | None
    obj_type: str | None
    obj_words: int
    arg_count: int
    return_type: str
    stdcall_bytes: int = 0


def _classify_header_decl(
    ret_type: str,
    name: str,
    params_raw: str,
    obj_word_counts: dict[str, int],
) -> tuple[str, str | None, str | None, int, int] | None:
    """Classify a C++ declaration from a verified profile header.

    Returns `(abi_kind, ops_type, obj_type, obj_words, arg_count)` or None
    if the signature cannot be directly marshaled through `cb_call_fn`.
    """
    params = [p.strip() for p in params_raw.split(",") if p.strip()]
    if not params:
        if ret_type in ("std::uint32_t", "std::uint16_t", "std::uint8_t", "std::int32_t", "void"):
            return ("leaf_scalar", None, None, 0, 0)
        return None

    # Case 1: CFG-ops callee:
    # std::uint32_t __cdecl fn(std::uint32_t this_va[, std::uint32_t arg0..3], const <Ops>* ops)
    last = params[-1]
    m_ops = re.match(r"^const\s+([A-Za-z_][A-Za-z0-9_]*Ops)\s*\*\s*ops$", last)
    if m_ops and ret_type == "std::uint32_t":
        ops_type = m_ops.group(1)
        if not params[0].startswith("std::uint32_t"):
            return None
        middle = params[1:-1]
        # Skip LTCG live-in register parameters (in_eax, in_xmm0, etc.)
        for mp in middle:
            if not re.match(r"^std::uint32_t\s+arg\d+$", mp):
                return None
        if len(middle) > 4:
            return None
        return ("cfg_ops", ops_type, None, 0, len(middle))

    # Case 2: Leaf object callee:
    # <ret> __cdecl fn(const <Obj>* self[, std::uint32_t arg0..3])
    m_obj = re.match(r"^const\s+([A-Za-z_][A-Za-z0-9_]*Object)\s*\*\s*self$", params[0])
    if m_obj and ret_type in ("std::uint32_t", "std::uint16_t", "std::uint8_t", "std::int32_t"):
        obj_type = m_obj.group(1)
        rest = params[1:]
        if len(rest) > 4:
            return None
        for rp in rest:
            if not re.match(r"^std::uint32_t\s+\w+$", rp):
                return None
        words = obj_word_counts.get(obj_type, 0)
        if words <= 0 or words > 4096:
            return None
        return ("leaf_obj", None, obj_type, words, len(rest))

    # Case 3: Pure scalar leaf callee:
    # <ret> __cdecl fn(std::uint32_t arg0[, ...])
    if (
        len(params) <= 4
        and ret_type in ("std::uint32_t", "std::uint16_t", "std::uint8_t", "std::int32_t", "void")
        and all(re.match(r"^std::uint32_t\s+\w+$", p) for p in params)
    ):
        return ("leaf_scalar", None, None, 0, len(params))

    return None


def index_verified_callees(
    profiles_dir: Path,
    *,
    allowed_prefixes: Sequence[str] | None = None,
) -> tuple[dict[int, VerifiedCallee], set[int], list[tuple[int, int]]]:
    """Index linkable verified callees and all excluded VAs/ranges from `profiles_dir`.

    Returns:
      - `callees`: mapping `va -> VerifiedCallee` for callees whose C++ ABI can be
        directly linked and invoked inside `fixture_entry.cpp`.
      - `all_vas`: set of all region start VAs across every profile (for 0-overlap gate).
      - `all_ranges`: list of `(start, end)` intervals across every profile.
    """
    callees: dict[int, VerifiedCallee] = {}
    all_vas: set[int] = set()
    all_ranges: list[tuple[int, int]] = []

    if not profiles_dir.is_dir():
        return callees, all_vas, all_ranges

    for prof_json in sorted(profiles_dir.glob("*/profile.json")):
        prof_dir = prof_json.parent
        prof_name = prof_dir.name
        try:
            data = json.loads(prof_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue

        regions = data.get("regions", {})
        if not isinstance(regions, dict):
            continue

        region_by_name: dict[str, tuple[int, int, str]] = {}
        region_by_va: dict[int, tuple[int, int, str]] = {}
        for rname, rspec in regions.items():
            if not isinstance(rspec, dict):
                continue
            start = _parse_int(rspec["start"])
            end = _parse_int(rspec["end"])
            sha = str(rspec.get("sha256", ""))
            all_vas.add(start)
            all_ranges.append((start, end))
            region_by_name[rname] = (start, end, sha)
            region_by_va[start] = (start, end, sha)

        if allowed_prefixes is not None and not any(prof_name.startswith(p) for p in allowed_prefixes):
            continue

        # Locate primary header and .cpp source
        hpp_path = prof_dir / f"{prof_name}.hpp"
        cpp_path = prof_dir / f"{prof_name}.cpp"
        if not hpp_path.is_file() or not cpp_path.is_file():
            # Try build.sources fallback
            build_sources = data.get("build", {}).get("sources", [])
            non_fixture = [s for s in build_sources if Path(s).name != "fixture_entry.cpp"]
            if len(non_fixture) == 1:
                cand_cpp = (prof_dir / non_fixture[0]).resolve()
                cand_hpp = cand_cpp.with_suffix(".hpp")
                if cand_cpp.is_file() and cand_hpp.is_file():
                    cpp_path = cand_cpp
                    hpp_path = cand_hpp
        if not hpp_path.is_file() or not cpp_path.is_file():
            continue

        # Only index profiles whose stubs are empty or whose callees are self-contained
        # (we still index all CFG/leaf symbols, and transitive closure validates closure).
        try:
            hpp_text = hpp_path.read_text(encoding="utf-8")
        except OSError:
            continue

        obj_word_counts: dict[str, int] = {}
        for om in _OBJ_WORDS_RE.finditer(hpp_text):
            obj_word_counts[om.group("name")] = int(om.group("count"))

        # Check if header's Ops struct matches the standard 7-field CfgOps ABI
        has_std_cfg_ops = (
            "call_fn" in hpp_text
            and "read_u8" in hpp_text
            and "read_u16" in hpp_text
            and "read_u32" in hpp_text
            and "write_u8" in hpp_text
            and "write_u16" in hpp_text
            and "write_u32" in hpp_text
        )

        for raw_line in hpp_text.splitlines():
            line = raw_line.strip()
            m = _DECL_RE.match(line)
            if not m:
                continue
            ret_type = m.group("ret")
            sym_name = m.group("name")
            params_raw = m.group("params")
            classified = _classify_header_decl(ret_type, sym_name, params_raw, obj_word_counts)
            if classified is None:
                continue
            abi_kind, ops_type, obj_type, obj_words, arg_count = classified
            if abi_kind == "cfg_ops" and not has_std_cfg_ops:
                continue

            # Resolve VA from region name or symbol VA suffix
            reg_info = region_by_name.get(sym_name)
            if reg_info is None:
                vm = _VA_SUFFIX_RE.search(sym_name)
                if vm:
                    va_cand = int(vm.group(1), 16)
                    reg_info = region_by_va.get(va_cand)
            if reg_info is None:
                continue

            va, end_va, sha = reg_info
            if va in callees:
                continue
            callees[va] = VerifiedCallee(
                va=va,
                end_va=end_va,
                sha256=sha,
                symbol_name=sym_name,
                profile_name=prof_name,
                profile_dir=prof_dir.resolve(),
                header_path=hpp_path.resolve(),
                source_path=cpp_path.resolve(),
                abi_kind=abi_kind,
                ops_type=ops_type,
                obj_type=obj_type,
                obj_words=obj_words,
                arg_count=arg_count,
                return_type=ret_type,
            )

    return callees, all_vas, all_ranges


def compute_top_blocker_vas(
    profiles_dir: Path,
    verified_vas: set[int],
    top_n: int = DEFAULT_TOP_BLOCKERS,
) -> set[int]:
    """Compute the Top-N unrecovered called-VA blockers referenced across profiles."""
    if top_n <= 0 or not profiles_dir.is_dir():
        return set()
    stub_refs: Counter[int] = Counter()
    for prof_json in profiles_dir.glob("*/profile.json"):
        try:
            data = json.loads(prof_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        stubs = data.get("stubs")
        if not isinstance(stubs, dict):
            continue
        seen: set[int] = set()
        for sname, smeta in stubs.items():
            if isinstance(sname, str) and sname.startswith("tramp_"):
                continue
            if not isinstance(smeta, dict):
                continue
            raw = smeta.get("address") or smeta.get("va") or smeta.get("target_va")
            if raw is None:
                continue
            try:
                va = _parse_int(raw)
            except (TypeError, ValueError):
                continue
            if va not in verified_vas and va not in seen:
                seen.add(va)
                stub_refs[va] += 1
    return {va for va, _ in stub_refs.most_common(top_n)}


def load_excluded_vas_from_json(path: Path) -> set[int]:
    """Load VAs from any Win2Win exclusion or link-audit JSON file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    vas: set[int] = set()
    if isinstance(data, list):
        for item in data:
            if isinstance(item, (int, str)):
                vas.add(_parse_int(item))
            elif isinstance(item, dict) and "va" in item:
                vas.add(_parse_int(item["va"]))
    elif isinstance(data, dict):
        for key in ("vas", "excluded_vas", "top_unresolved_callees", "blockers", "functions"):
            seq = data.get(key)
            if isinstance(seq, list):
                for item in seq:
                    if isinstance(item, (int, str)):
                        vas.add(_parse_int(item))
                    elif isinstance(item, dict):
                        for k in ("va", "callee_va", "target_va", "start"):
                            if k in item:
                                vas.add(_parse_int(item[k]))
                                break
    return vas


# ---------------------------------------------------------------------------
# Transitive Callee Resolution & Real-Callee Unicorn Validation
# ---------------------------------------------------------------------------


def _scan_direct_callees_in_range(
    view: bcr.PEImageView,
    start_va: int,
    end_va: int,
    md: Cs,
) -> set[int]:
    """Disassemble `[start_va, end_va)` and return all direct call/tail-jmp targets outside it."""
    raw = view.read_bytes(start_va, max(0, end_va - start_va))
    if not raw:
        return set()
    targets: set[int] = set()
    for insn in md.disasm(raw, start_va):
        if insn.mnemonic in ("call", "jmp") and insn.operands:
            op0 = insn.operands[0]
            if op0.type == bcr.X86_OP_IMM:
                tgt = op0.imm & 0xFFFFFFFF
                if not (start_va <= tgt < end_va) and (view.text_va <= tgt < view.text_end):
                    targets.add(tgt)
    return targets


def _scan_rdata_and_globals_in_range(
    view: bcr.PEImageView,
    start_va: int,
    end_va: int,
    md: Cs,
) -> tuple[set[int], set[int]]:
    """Scan `[start_va, end_va)` for static `.rdata`/`.data` absolute memory addresses."""
    raw = view.read_bytes(start_va, max(0, end_va - start_va))
    if not raw:
        return set(), set()
    rdata_vas: set[int] = set()
    global_vas: set[int] = set()
    for insn in md.disasm(raw, start_va):
        for op in insn.operands:
            if op.type == bcr.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
                disp = op.mem.disp & 0xFFFFFFFF
                if disp == 0:
                    continue
                if view.is_writable(disp):
                    global_vas.add(disp & ~3)
                elif view.is_rdata(disp):
                    rdata_vas.add(disp)
    return rdata_vas, global_vas


def resolve_transitive_callees(
    view: bcr.PEImageView,
    seed_callees: set[int],
    own_vas: set[int],
    verified_index: dict[int, VerifiedCallee],
    md: Cs,
    *,
    max_depth: int = DEFAULT_MAX_CALL_DEPTH,
    require_closed: bool = True,
) -> tuple[dict[int, VerifiedCallee], set[int]] | None:
    """Resolve transitive verified callees reachable from `seed_callees`.

    Returns `(linked_verified, unverified_leaves)` or `None` if `require_closed`
    is True and any reachable callee is not in `verified_index` or `own_vas`.
    """
    linked: dict[int, VerifiedCallee] = {}
    unverified: set[int] = set()
    queue: deque[tuple[int, int]] = deque((va, 0) for va in sorted(seed_callees))
    visited: set[int] = set(own_vas)

    while queue:
        cva, depth = queue.popleft()
        if cva in visited:
            continue
        visited.add(cva)
        if depth > max_depth:
            if require_closed:
                return None
            unverified.add(cva)
            continue
        vc = verified_index.get(cva)
        if vc is None:
            if require_closed:
                return None
            unverified.add(cva)
            continue
        linked[cva] = vc
        nested = _scan_direct_callees_in_range(view, vc.va, vc.end_va, md)
        for nva in sorted(nested):
            if nva not in visited:
                queue.append((nva, depth + 1))

    return linked, unverified


def _scenario_inputs(func: bcr.CFGFunction, func_idx: int, scenario: int) -> tuple[int, list[int]]:
    """Deterministic per-scenario `(this_va, args)` shared between Unicorn and C++."""
    this_va = OBJ_MUT_BASE_VA + func_idx * OBJ_MUT_STRIDE + 0x100
    args: list[int] = []
    for aidx in range(func.arg_count):
        if aidx in func.ptr_args:
            args.append(AUX_MEM_BASE_VA + 0x100 + aidx * 0x100)
        else:
            args.append((scenario + 1) * 7 + aidx * 3 + 1)
    return this_va, args


def _init_obj_word_value(scenario: int, word_idx: int) -> int:
    # Valid 4-byte aligned pointer inside PTR_POOL_L1 [0x40400000..0x40410000),
    # distinct per scenario and word index so both scalar ops and pointer derefs succeed.
    return (PTR_POOL_L1_VA + 0x100 + ((scenario * 0x200 + word_idx * 4) & 0x3FFC)) & 0xFFFFFFFF


def _init_l1_word_value(scenario: int, word_idx: int) -> int:
    return (PTR_POOL_L2_VA + 0x100 + ((scenario * 0x100 + word_idx * 4) & 0x1FFC)) & 0xFFFFFFFF


def _emulate_candidate_with_real_callees(
    pe: pefile.PE,
    view: bcr.PEImageView,
    func: bcr.CFGFunction,
    linked_callees: dict[int, VerifiedCallee],
    unverified_stubs: dict[int, tuple[int, int]],
    rdata_slices: list[tuple[int, int]],
    all_globals: list[int],
    *,
    num_scenarios: int = DEFAULT_SCENARIOS,
    budget: int = 16384,
) -> tuple[bool, str]:
    """Quick Unicorn smoke-check executing `func` + REAL linked callee x86 bytes."""
    emu = bcr.X86Emulator()
    base = pe.OPTIONAL_HEADER.ImageBase

    # Map caller bytes
    caller_raw = view.read_bytes(func.va, func.end_va - func.va)
    if not caller_raw:
        return False, "unreadable caller bytes"
    emu.install(func.va, caller_raw)

    # Map REAL verified callee x86 bytes at their exact guest VAs
    for cva, vc in linked_callees.items():
        craw = view.read_bytes(vc.va, vc.end_va - vc.va)
        if not craw:
            return False, f"unreadable callee bytes at {cva:#x}"
        emu.install(vc.va, craw)

    # Install deterministic stubs ONLY for unverified external callees
    for uva, (rval, sb) in unverified_stubs.items():
        if sb == 0:
            code = b"\xb8" + struct.pack("<I", rval & 0xFFFFFFFF) + b"\xc3"
        else:
            code = b"\xb8" + struct.pack("<I", rval & 0xFFFFFFFF) + struct.pack("<BH", 0xC2, sb)
        emu.install(uva, code)

    # Map .rdata slices
    for lo, hi in rdata_slices:
        rraw = pe.get_data(lo - base, hi - lo)
        emu.install(lo, rraw)

    # Map stack, obj_mut, aux_mem, pointer pools, indirect vcall stub, globals
    emu.install(STACK_FRAME_BASE_VA, bytes(STACK_FRAME_SIZE))
    emu.install(OBJ_MUT_BASE_VA, bytes(OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD))
    emu.install(AUX_MEM_BASE_VA, bytes(AUX_MEM_SIZE))
    emu.install(PTR_POOL_L1_VA, bytes([0x60]) * PTR_POOL_L1_SIZE)
    emu.install(PTR_POOL_L2_VA, bytes(PTR_POOL_L2_SIZE))
    emu.install(INDIRECT_VCALL_VA, b"\xb8" + struct.pack("<I", INDIRECT_VCALL_RET) + b"\xc3")
    for gva in all_globals:
        emu.write_u32(gva, 0)

    for sc in range(num_scenarios):
        # Reset obj_mut & aux_mem & stack & pointer pools deterministically
        emu.install(STACK_FRAME_BASE_VA + STACK_FRAME_SIZE - 0x1000, bytes(0x1000))
        obj_words = bytearray([0x40] * OBJ_MUT_STRIDE)
        for wi in range(64):
            struct.pack_into("<I", obj_words, 0x100 + wi * 4, _init_obj_word_value(sc, wi))
        emu.install(OBJ_MUT_BASE_VA, bytes(obj_words))
        aux_words = bytearray([0x40] * 0x1000)
        for wi in range(64):
            struct.pack_into("<I", aux_words, 0x100 + wi * 4, _init_obj_word_value(sc + 3, wi))
        emu.install(AUX_MEM_BASE_VA, bytes(aux_words))
        emu.install(PTR_POOL_L1_VA, bytes([0x60]) * 0x4000)
        emu.install(PTR_POOL_L2_VA, bytes(0x4000))
        for gidx, gva in enumerate(all_globals):
            emu.write_u32(gva, _init_obj_word_value(sc + 1, gidx))

        this_va, args = _scenario_inputs(func, 0, sc)
        try:
            emu.call(
                func.va,
                STACK_TOP_VA,
                RETURN_SENTINEL_VA,
                args=tuple(args),
                ecx=this_va,
                count=budget,
                expected_cleanup=4 + func.ret_imm,
            )
        except Exception as exc:
            return False, f"scenario {sc} emulation failed: {exc}"
    return True, "ok"


# ---------------------------------------------------------------------------
# Profile Emission (Real Callee Linking in Unicorn + C++)
# ---------------------------------------------------------------------------


def _emit_scc_header(
    profile_name: str,
    ops_type: str,
    decls: list[str],
) -> str:
    lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace win2win::recovered {",
        "",
        f"struct {ops_type} {{",
        "    std::uint32_t(__cdecl* call_fn)(",
        "        std::uint32_t callee_va,",
        "        std::uint32_t ecx_va,",
        "        std::uint32_t arg0,",
        "        std::uint32_t arg1,",
        "        std::uint32_t arg2,",
        "        std::uint32_t arg3);",
        "    std::uint8_t(__cdecl* read_u8)(std::uint32_t addr);",
        "    std::uint16_t(__cdecl* read_u16)(std::uint32_t addr);",
        "    std::uint32_t(__cdecl* read_u32)(std::uint32_t addr);",
        "    void(__cdecl* write_u8)(std::uint32_t addr, std::uint8_t val);",
        "    void(__cdecl* write_u16)(std::uint32_t addr, std::uint16_t val);",
        "    void(__cdecl* write_u32)(std::uint32_t addr, std::uint32_t val);",
        "};",
        "",
        'extern "C" {',
        *decls,
        '} // extern "C"',
        "",
        "} // namespace win2win::recovered",
        "",
    ]
    return "\n".join(lines)


def _emit_scc_cpp(
    profile_name: str,
    ops_type: str,
    defs: list[str],
) -> str:
    preamble = bcr._cpp_runtime_preamble(ops_type)
    lines = [
        f'#include "{profile_name}.hpp"',
        "",
        "#include <cstdint>",
        "#include <emmintrin.h>",
        "",
        "namespace win2win::recovered {",
        "",
        preamble,
        "",
        'extern "C" {',
        "",
        *defs,
        '} // extern "C"',
        "",
        "} // namespace win2win::recovered",
        "",
    ]
    return "\n".join(lines)


def _relative_posix(target: Path, base_dir: Path) -> str:
    return Path(os.path.relpath(target.resolve(), base_dir.resolve())).as_posix()


def _emit_scc_fixture_entry_cpp(
    *,
    profile_name: str,
    ops_type: str,
    out_dir: Path,
    selected_funcs: list[bcr.CFGFunction],
    fn_names: list[str],
    linked_callees: dict[int, VerifiedCallee],
    unverified_stubs: dict[int, tuple[int, int]],
    view: bcr.PEImageView,
    rdata_slices: list[tuple[int, int]],
    all_globals: list[int],
    max_call_depth: int,
    num_scenarios: int,
    stub_mode: bool = False,
) -> str:
    """Emit `fixture_entry.cpp` with real C++ callee linking, depth guard, and state reset."""
    obj_mut_total_bytes = max(1, len(selected_funcs)) * OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD
    aux_mem_total_bytes = AUX_MEM_SIZE
    # Record layout per scenario:
    #   - return value of each selected function
    #   - first 16 u32 words of each selected function's obj_mut window (offset 0x100..0x13c)
    #   - all tracked globals
    obj_sample_words = 16
    record_len = (
        len(selected_funcs)
        + len(selected_funcs) * obj_sample_words
        + len(all_globals)
    )

    # Collect unique external verified callee headers
    ext_headers: list[str] = []
    if not stub_mode:
        seen_hdrs: set[Path] = set()
        for vc in sorted(linked_callees.values(), key=lambda c: c.va):
            if vc.header_path not in seen_hdrs:
                seen_hdrs.add(vc.header_path)
                ext_headers.append(_relative_posix(vc.header_path, out_dir))

    lines: list[str] = [
        "#define WIN32_LEAN_AND_MEAN",
        "#include <windows.h>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstring>",
        "",
        f'#include "{profile_name}.hpp"',
    ]
    for hdr in ext_headers:
        lines.append(f'#include "{hdr}"')

    lines.extend(
        [
            "",
            "namespace {",
            "",
            f"using win2win::recovered::{ops_type};",
            "",
            f"constexpr std::uint32_t kMaxCallDepth = {max_call_depth}u;",
            f"constexpr std::uint32_t kStackFrameBaseVa = {STACK_FRAME_BASE_VA:#010x}u;",
            f"constexpr std::uint32_t kStackFrameSize = {STACK_FRAME_SIZE:#x}u;",
            f"constexpr std::uint32_t kObjMutBaseVa = {OBJ_MUT_BASE_VA:#010x}u;",
            f"constexpr std::uint32_t kObjMutTotalBytes = {obj_mut_total_bytes}u;",
            f"constexpr std::uint32_t kAuxMemBaseVa = {AUX_MEM_BASE_VA:#010x}u;",
            f"constexpr std::uint32_t kAuxMemTotalBytes = {aux_mem_total_bytes}u;",
            f"constexpr std::uint32_t kPtrPoolL1Va = {PTR_POOL_L1_VA:#010x}u;",
            f"constexpr std::uint32_t kPtrPoolL1Size = {PTR_POOL_L1_SIZE:#x}u;",
            f"constexpr std::uint32_t kPtrPoolL2Va = {PTR_POOL_L2_VA:#010x}u;",
            f"constexpr std::uint32_t kPtrPoolL2Size = {PTR_POOL_L2_SIZE:#x}u;",
            "",
        ]
    )

    # Embed .rdata slices
    for i, (lo, hi) in enumerate(rdata_slices):
        raw = view.read_bytes(lo, hi - lo) or b""
        lines.append(f"constexpr std::uint8_t kRdata{i}[{max(1, len(raw))}u] = {{")
        for off in range(0, len(raw), 16):
            chunk = raw[off : off + 16]
            lines.append("    " + ", ".join(f"0x{b:02x}u" for b in chunk) + ",")
        if not raw:
            lines.append("    0x00u,")
        lines.append("};")
    lines.append("struct RdataSlice { std::uint32_t va; std::uint32_t size; const std::uint8_t* data; };")
    if rdata_slices:
        lines.append(f"constexpr std::size_t kRdataSliceCount = {len(rdata_slices)}u;")
        lines.append("constexpr RdataSlice kRdataSlices[] = {")
        for i, (lo, hi) in enumerate(rdata_slices):
            lines.append(f"    {{ {lo:#010x}u, {hi - lo}u, kRdata{i} }},")
        lines.append("};")
    else:
        lines.append("constexpr std::size_t kRdataSliceCount = 0u;")
        lines.append("constexpr RdataSlice kRdataSlices[] = { { 0u, 0u, nullptr } };")
    lines.append("")

    # Globals table
    lines.append(f"constexpr std::size_t kGlobalCount = {len(all_globals)}u;")
    if all_globals:
        lines.append("constexpr std::uint32_t kGlobalVas[] = {")
        for gva in all_globals:
            lines.append(f"    {gva:#010x}u,")
        lines.append("};")
    else:
        lines.append("constexpr std::uint32_t kGlobalVas[] = { 0u };")
    lines.append("")

    # Harness state with per-depth stack frame banks for safe nested real-callee execution
    lines.extend(
        [
            "struct HarnessState {",
            f"    std::uint8_t obj_mut[{obj_mut_total_bytes}u];",
            f"    std::uint8_t aux_mem[{aux_mem_total_bytes}u];",
            f"    std::uint8_t ptr_pool_l1[{PTR_POOL_L1_SIZE}u];",
            f"    std::uint8_t ptr_pool_l2[{PTR_POOL_L2_SIZE}u];",
            f"    std::uint8_t stack_banks[{max_call_depth}u][{STACK_FRAME_SIZE}u];",
            f"    std::uint32_t globals[{max(1, len(all_globals))}u];",
            "    std::uint32_t call_depth;",
            "};",
            "",
            "HarnessState g_state{};",
            f"std::uint32_t g_record[{max(1, record_len)}u];",
            "",
            "struct CallDepthGuard {",
            "    bool active;",
            "    CallDepthGuard() noexcept : active(false) {",
            "        if (g_state.call_depth + 1u < kMaxCallDepth) {",
            "            ++g_state.call_depth;",
            "            volatile std::uint8_t* bank = g_state.stack_banks[g_state.call_depth];",
            "            // Clean top 4 KiB of nested stack frame before callee entry",
            "            for (std::size_t i = kStackFrameSize - 0x1000u; i < kStackFrameSize; ++i) {",
            "                bank[i] = 0u;",
            "            }",
            "            active = true;",
            "        }",
            "    }",
            "    ~CallDepthGuard() noexcept {",
            "        if (active && g_state.call_depth > 0u) {",
            "            --g_state.call_depth;",
            "        }",
            "    }",
            "};",
            "",
            "std::uint8_t __cdecl cb_read_u8(std::uint32_t addr) {",
            "    if (addr >= kStackFrameBaseVa && addr < kStackFrameBaseVa + kStackFrameSize) {",
            "        return g_state.stack_banks[g_state.call_depth][addr - kStackFrameBaseVa];",
            "    }",
            "    if (addr >= kObjMutBaseVa && addr < kObjMutBaseVa + kObjMutTotalBytes) {",
            "        return g_state.obj_mut[addr - kObjMutBaseVa];",
            "    }",
            "    if (addr >= kAuxMemBaseVa && addr < kAuxMemBaseVa + kAuxMemTotalBytes) {",
            "        return g_state.aux_mem[addr - kAuxMemBaseVa];",
            "    }",
            "    if (addr >= kPtrPoolL1Va && addr < kPtrPoolL1Va + kPtrPoolL1Size) {",
            "        return g_state.ptr_pool_l1[addr - kPtrPoolL1Va];",
            "    }",
            "    if (addr >= kPtrPoolL2Va && addr < kPtrPoolL2Va + kPtrPoolL2Size) {",
            "        return g_state.ptr_pool_l2[addr - kPtrPoolL2Va];",
            "    }",
            "    for (std::size_t i = 0u; i < kRdataSliceCount; ++i) {",
            "        if (addr >= kRdataSlices[i].va && addr < kRdataSlices[i].va + kRdataSlices[i].size) {",
            "            return kRdataSlices[i].data[addr - kRdataSlices[i].va];",
            "        }",
            "    }",
            "    for (std::size_t i = 0u; i < kGlobalCount; ++i) {",
            "        if (addr >= kGlobalVas[i] && addr < kGlobalVas[i] + 4u) {",
            "            std::uint32_t shift = (addr - kGlobalVas[i]) * 8u;",
            "            return static_cast<std::uint8_t>((g_state.globals[i] >> shift) & 0xFFu);",
            "        }",
            "    }",
            "    return 0u;",
            "}",
            "",
            "std::uint16_t __cdecl cb_read_u16(std::uint32_t addr) {",
            "    std::uint16_t b0 = cb_read_u8(addr);",
            "    std::uint16_t b1 = cb_read_u8(addr + 1u);",
            "    return static_cast<std::uint16_t>(b0 | (b1 << 8u));",
            "}",
            "",
            "std::uint32_t __cdecl cb_read_u32(std::uint32_t addr) {",
            "    std::uint32_t b0 = cb_read_u8(addr);",
            "    std::uint32_t b1 = cb_read_u8(addr + 1u);",
            "    std::uint32_t b2 = cb_read_u8(addr + 2u);",
            "    std::uint32_t b3 = cb_read_u8(addr + 3u);",
            "    return b0 | (b1 << 8u) | (b2 << 16u) | (b3 << 24u);",
            "}",
            "",
            "void __cdecl cb_write_u8(std::uint32_t addr, std::uint8_t val) {",
            "    if (addr >= kStackFrameBaseVa && addr < kStackFrameBaseVa + kStackFrameSize) {",
            "        g_state.stack_banks[g_state.call_depth][addr - kStackFrameBaseVa] = val;",
            "        return;",
            "    }",
            "    if (addr >= kObjMutBaseVa && addr < kObjMutBaseVa + kObjMutTotalBytes) {",
            "        g_state.obj_mut[addr - kObjMutBaseVa] = val;",
            "        return;",
            "    }",
            "    if (addr >= kAuxMemBaseVa && addr < kAuxMemBaseVa + kAuxMemTotalBytes) {",
            "        g_state.aux_mem[addr - kAuxMemBaseVa] = val;",
            "        return;",
            "    }",
            "    if (addr >= kPtrPoolL1Va && addr < kPtrPoolL1Va + kPtrPoolL1Size) {",
            "        g_state.ptr_pool_l1[addr - kPtrPoolL1Va] = val;",
            "        return;",
            "    }",
            "    if (addr >= kPtrPoolL2Va && addr < kPtrPoolL2Va + kPtrPoolL2Size) {",
            "        g_state.ptr_pool_l2[addr - kPtrPoolL2Va] = val;",
            "        return;",
            "    }",
            "    for (std::size_t i = 0u; i < kGlobalCount; ++i) {",
            "        if (addr >= kGlobalVas[i] && addr < kGlobalVas[i] + 4u) {",
            "            std::uint32_t shift = (addr - kGlobalVas[i]) * 8u;",
            "            g_state.globals[i] = (g_state.globals[i] & ~(0xFFu << shift)) | (static_cast<std::uint32_t>(val) << shift);",
            "            return;",
            "        }",
            "    }",
            "}",
            "",
            "void __cdecl cb_write_u16(std::uint32_t addr, std::uint16_t val) {",
            "    cb_write_u8(addr, static_cast<std::uint8_t>(val & 0xFFu));",
            "    cb_write_u8(addr + 1u, static_cast<std::uint8_t>((val >> 8u) & 0xFFu));",
            "}",
            "",
            "void __cdecl cb_write_u32(std::uint32_t addr, std::uint32_t val) {",
            "    cb_write_u8(addr, static_cast<std::uint8_t>(val & 0xFFu));",
            "    cb_write_u8(addr + 1u, static_cast<std::uint8_t>((val >> 8u) & 0xFFu));",
            "    cb_write_u8(addr + 2u, static_cast<std::uint8_t>((val >> 16u) & 0xFFu));",
            "    cb_write_u8(addr + 3u, static_cast<std::uint8_t>((val >> 24u) & 0xFFu));",
            "}",
            "",
            "std::uint32_t __cdecl cb_call_fn(",
            "    std::uint32_t callee_va,",
            "    std::uint32_t ecx_va,",
            "    std::uint32_t arg0,",
            "    std::uint32_t arg1,",
            "    std::uint32_t arg2,",
            "    std::uint32_t arg3);",
            "",
            f"const {ops_type} kSelfOps = {{",
            "    &cb_call_fn,",
            "    &cb_read_u8,",
            "    &cb_read_u16,",
            "    &cb_read_u32,",
            "    &cb_write_u8,",
            "    &cb_write_u16,",
            "    &cb_write_u32,",
            "};",
            "",
        ]
    )

    # Emit static ops tables for each unique external CFG ops type
    if not stub_mode:
        seen_ops: set[str] = set()
        for vc in sorted(linked_callees.values(), key=lambda c: c.va):
            if vc.abi_kind == "cfg_ops" and vc.ops_type and vc.ops_type not in seen_ops:
                seen_ops.add(vc.ops_type)
                lines.extend(
                    [
                        f"const win2win::recovered::{vc.ops_type} kOps_{vc.ops_type} = {{",
                        "    &cb_call_fn,",
                        "    &cb_read_u8,",
                        "    &cb_read_u16,",
                        "    &cb_read_u32,",
                        "    &cb_write_u8,",
                        "    &cb_write_u16,",
                        "    &cb_write_u32,",
                        "};",
                        "",
                    ]
                )

    # Emit cb_call_fn with real callee dispatch + depth guard
    lines.extend(
        [
            "std::uint32_t __cdecl cb_call_fn(",
            "    std::uint32_t callee_va,",
            "    std::uint32_t ecx_va,",
            "    std::uint32_t arg0,",
            "    std::uint32_t arg1,",
            "    std::uint32_t arg2,",
            "    std::uint32_t arg3) {",
            "    (void)ecx_va;",
            "    (void)arg0;",
            "    (void)arg1;",
            "    (void)arg2;",
            "    (void)arg3;",
        ]
    )
    if stub_mode:
        lines.extend(
            [
                "    (void)callee_va;",
                "    return 0u;",
                "}",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "    CallDepthGuard guard;",
                "    if (!guard.active) {",
                "        return 0u;",
                "    }",
                "    switch (callee_va) {",
            ]
        )
        # 1. Same-SCC co-lifted functions (enables mutual recursion & intra-SCC calls)
        emitted_cases: set[int] = set()
        for func, fn_name in zip(selected_funcs, fn_names):
            if func.va in emitted_cases or func.arg_count > 4 or func.live_in_gprs or func.live_in_xmms:
                continue
            emitted_cases.add(func.va)
            call_args = ["ecx_va"] + [f"arg{i}" for i in range(func.arg_count)] + ["&kSelfOps"]
            lines.append(f"    case {func.va:#010x}u:")
            lines.append(f"        return win2win::recovered::{fn_name}({', '.join(call_args)});")

        # 2. Already-verified external callees from profiles/
        for cva, vc in sorted(linked_callees.items()):
            if cva in emitted_cases:
                continue
            emitted_cases.add(cva)
            lines.append(f"    case {cva:#010x}u: {{")
            if vc.abi_kind == "cfg_ops" and vc.ops_type:
                call_args = ["ecx_va"] + [f"arg{i}" for i in range(vc.arg_count)] + [f"&kOps_{vc.ops_type}"]
                lines.append(f"        return win2win::recovered::{vc.symbol_name}({', '.join(call_args)});")
            elif vc.abi_kind == "leaf_obj" and vc.obj_type:
                copy_words = min(vc.obj_words, MAX_LINKED_LEAF_WORDS)
                lines.append(f"        static win2win::recovered::{vc.obj_type} tmp_obj;")
                lines.append(f"        for (std::uint32_t wi = 0u; wi < {copy_words}u; ++wi) {{")
                lines.append("            tmp_obj.words[wi] = cb_read_u32(ecx_va + wi * 4u);")
                lines.append("        }")
                call_args = ["&tmp_obj"] + [f"arg{i}" for i in range(vc.arg_count)]
                lines.append(
                    f"        return static_cast<std::uint32_t>(win2win::recovered::{vc.symbol_name}({', '.join(call_args)}));"
                )
            elif vc.abi_kind == "leaf_scalar":
                call_args = [f"arg{i}" for i in range(vc.arg_count)]
                if vc.return_type == "void":
                    lines.append(f"        win2win::recovered::{vc.symbol_name}({', '.join(call_args)});")
                    lines.append("        return 0u;")
                else:
                    lines.append(
                        f"        return static_cast<std::uint32_t>(win2win::recovered::{vc.symbol_name}({', '.join(call_args)}));"
                    )
            lines.append("    }")

        # 3. Deterministic stubs ONLY for unverified external callees & indirect vcalls (if any)
        for uva, (rval, _sb) in sorted(unverified_stubs.items()):
            if uva in emitted_cases:
                continue
            emitted_cases.add(uva)
            lines.append(f"    case {uva:#010x}u:")
            lines.append(f"        return {rval:#010x}u;")
        lines.append(f"    case {INDIRECT_VCALL_VA:#010x}u:")
        lines.append(f"        return {INDIRECT_VCALL_RET:#010x}u;")

        lines.extend(
            [
                "    default:",
                "        return 0u;",
                "    }",
                "}",
                "",
            ]
        )

    # Clean per-call / per-scenario state reset
    lines.extend(
        [
            "std::uint32_t init_word_val(std::uint32_t sc, std::uint32_t wi) {",
            f"    return ({PTR_POOL_L1_VA:#010x}u + 0x100u + ((sc * 0x200u + wi * 4u) & 0x3FFCu));",
            "}",
            "",
            "void reset_scenario_state(std::uint32_t sc) {",
            "    g_state.call_depth = 0u;",
            "    volatile std::uint8_t* obj_dst = g_state.obj_mut;",
            "    for (std::size_t i = 0u; i < kObjMutTotalBytes; ++i) {",
            "        obj_dst[i] = 0x40u;",
            "    }",
            "    volatile std::uint8_t* aux_dst = g_state.aux_mem;",
            "    for (std::size_t i = 0u; i < kAuxMemTotalBytes; ++i) {",
            "        aux_dst[i] = 0x40u;",
            "    }",
            "    volatile std::uint8_t* l1_dst = g_state.ptr_pool_l1;",
            "    for (std::size_t i = 0u; i < kPtrPoolL1Size; ++i) {",
            "        l1_dst[i] = 0x60u;",
            "    }",
            "    volatile std::uint8_t* l2_dst = g_state.ptr_pool_l2;",
            "    for (std::size_t i = 0u; i < kPtrPoolL2Size; ++i) {",
            "        l2_dst[i] = 0x00u;",
            "    }",
            *(
                (
                    "    g_state.ptr_pool_l2[0x6060u] = 0xb8u;",
                    "    g_state.ptr_pool_l2[0x6061u] = 0x11u;",
                    "    g_state.ptr_pool_l2[0x6062u] = 0x00u;",
                    "    g_state.ptr_pool_l2[0x6063u] = 0x00u;",
                    "    g_state.ptr_pool_l2[0x6064u] = 0x52u;",
                    "    g_state.ptr_pool_l2[0x6065u] = 0xc3u;",
                )
                if any(f.indirect_calls for f in selected_funcs)
                else ()
            ),
            "    volatile std::uint8_t* stk_dst = g_state.stack_banks[0];",
            "    for (std::size_t i = kStackFrameSize - 0x1000u; i < kStackFrameSize; ++i) {",
            "        stk_dst[i] = 0u;",
            "    }",
            f"    for (std::uint32_t fi = 0u; fi < {len(selected_funcs)}u; ++fi) {{",
            f"        std::uint32_t base = kObjMutBaseVa + fi * {OBJ_MUT_STRIDE:#x}u + 0x100u;",
            "        for (std::uint32_t wi = 0u; wi < 64u; ++wi) {",
            "            cb_write_u32(base + wi * 4u, init_word_val(sc, wi));",
            "        }",
            "    }",
            "    for (std::uint32_t wi = 0u; wi < 64u; ++wi) {",
            "        cb_write_u32(kAuxMemBaseVa + 0x100u + wi * 4u, init_word_val(sc + 3u, wi));",
            "    }",
            "    for (std::size_t gi = 0u; gi < kGlobalCount; ++gi) {",
            "        g_state.globals[gi] = init_word_val(sc + 1u, static_cast<std::uint32_t>(gi));",
            "    }",
            "}",
            "",
            "void emit_u32_buffer(HANDLE out, const std::uint32_t* data, std::size_t count) {",
            "    DWORD written = 0u;",
            "    const DWORD bytes = static_cast<DWORD>(count * sizeof(std::uint32_t));",
            "    if (!WriteFile(out, data, bytes, &written, nullptr) || written != bytes) {",
            "        ExitProcess(2u);",
            "    }",
            "}",
            "",
            "void run_scenario(HANDLE out, std::uint32_t sc) {",
            "    reset_scenario_state(sc);",
            "    std::size_t out_idx = 0u;",
        ]
    )

    for fi, (func, fn_name) in enumerate(zip(selected_funcs, fn_names)):
        this_va_expr = f"kObjMutBaseVa + {fi}u * {OBJ_MUT_STRIDE:#x}u + 0x100u"
        call_args = [this_va_expr]
        for aidx in range(func.arg_count):
            if aidx in func.ptr_args:
                call_args.append(f"kAuxMemBaseVa + {0x100 + aidx * 0x100:#x}u")
            else:
                call_args.append(f"((sc + 1u) * 7u + {aidx * 3 + 1}u)")
        call_args.append("&kSelfOps")
        lines.append(
            f"    g_record[out_idx++] = win2win::recovered::{fn_name}({', '.join(call_args)});"
        )

    lines.extend(
        [
            f"    for (std::uint32_t fi = 0u; fi < {len(selected_funcs)}u; ++fi) {{",
            f"        std::uint32_t base = kObjMutBaseVa + fi * {OBJ_MUT_STRIDE:#x}u + 0x100u;",
            f"        for (std::uint32_t wi = 0u; wi < {obj_sample_words}u; ++wi) {{",
            "            g_record[out_idx++] = cb_read_u32(base + wi * 4u);",
            "        }",
            "    }",
            "    for (std::size_t gi = 0u; gi < kGlobalCount; ++gi) {",
            "        g_record[out_idx++] = g_state.globals[gi];",
            "    }",
            "    emit_u32_buffer(out, g_record, out_idx);",
            "}",
            "",
            "} // namespace",
            "",
            'extern "C" void __stdcall fixture_start() {',
            "    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);",
            f"    for (std::uint32_t sc = 0u; sc < {num_scenarios}u; ++sc) {{",
            "        run_scenario(out, sc);",
            "    }",
            "    ExitProcess(0u);",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def emit_scc_linked_profile(
    pe_path: Path,
    profile_name: str,
    out_dir: Path,
    *,
    selected_funcs: list[bcr.CFGFunction],
    linked_callees: dict[int, VerifiedCallee],
    callee_stdcall_map: dict[int, int],
    unverified_stubs: dict[int, tuple[int, int]] | None = None,
    view: bcr.PEImageView | None = None,
    max_call_depth: int = DEFAULT_MAX_CALL_DEPTH,
    num_scenarios: int = DEFAULT_SCENARIOS,
    stub_mode: bool = False,
) -> dict[str, Any]:
    """Emit `<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, and `profile.json`."""
    if not selected_funcs:
        raise ValueError("selected_funcs must be non-empty")

    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if view is None:
        view = bcr.load_pe_view(pe_path)
    uv_stubs = unverified_stubs or {}

    raw_pe = pe_path.read_bytes()
    image_sha = _sha256_bytes(raw_pe)
    ops_type = f"{_camel_case(profile_name)}Ops"

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    # Collect .rdata slices & globals across callers AND linked callees
    rdata_addrs: set[int] = set()
    global_addrs: set[int] = set()
    for func in selected_funcs:
        rdata_addrs.update(func.rdata_reads)
        global_addrs.update(func.global_vas)
    for vc in linked_callees.values():
        r_set, g_set = _scan_rdata_and_globals_in_range(view, vc.va, vc.end_va, md)
        rdata_addrs.update(r_set)
        global_addrs.update(g_set)

    rdata_slices = bcr._coalesce_rdata_slices(view, rdata_addrs)
    all_globals = sorted(global_addrs)

    # Lift each selected function to C++20
    fn_names: list[str] = []
    decls: list[str] = []
    defs: list[str] = []
    for func in selected_funcs:
        fn_name = f"recovered_{profile_name}_{func.va:08x}"
        fn_names.append(fn_name)
        decl, body = bcr.lift_cfg_to_cpp(
            func,
            fn_name,
            ops_type,
            callee_stdcall_map,
            {},
            structured=True,
            emit_simd_intrinsics=True,
        )
        decls.append(decl)
        defs.append(body)

    hpp_text = _emit_scc_header(profile_name, ops_type, decls)
    cpp_text = _emit_scc_cpp(profile_name, ops_type, defs)
    fixture_text = _emit_scc_fixture_entry_cpp(
        profile_name=profile_name,
        ops_type=ops_type,
        out_dir=out_dir,
        selected_funcs=selected_funcs,
        fn_names=fn_names,
        linked_callees=linked_callees,
        unverified_stubs=uv_stubs,
        view=view,
        rdata_slices=rdata_slices,
        all_globals=all_globals,
        max_call_depth=max_call_depth,
        num_scenarios=num_scenarios,
        stub_mode=stub_mode,
    )

    (out_dir / f"{profile_name}.hpp").write_text(hpp_text, encoding="utf-8")
    (out_dir / f"{profile_name}.cpp").write_text(cpp_text, encoding="utf-8")
    (out_dir / "fixture_entry.cpp").write_text(fixture_text, encoding="utf-8")

    # Build profile.json (`win2win.reconstruction-profile.v1`)
    regions: dict[str, dict[str, Any]] = {}
    for func, fn_name in zip(selected_funcs, fn_names):
        raw = view.read_bytes(func.va, func.end_va - func.va) or b""
        regions[fn_name] = {
            "start": f"{func.va:#010x}",
            "end": f"{func.end_va:#010x}",
            "sha256": _sha256_bytes(raw),
        }

    # Map .rdata slices AND real verified callee x86 bytes in `data_regions`
    # (0 VA overlap in `regions` while Unicorn executes REAL callee code!)
    data_regions: dict[str, dict[str, str]] = {}
    for i, (lo, hi) in enumerate(rdata_slices):
        data_regions[f"rdata_{i}"] = {"start": f"{lo:#010x}", "end": f"{hi:#010x}"}

    own_vas = {f.va for f in selected_funcs}
    if not stub_mode:
        for cva, vc in sorted(linked_callees.items()):
            if cva in own_vas:
                continue
            data_regions[f"linked_callee_{cva:08x}"] = {
                "start": f"{vc.va:#010x}",
                "end": f"{vc.end_va:#010x}",
            }

    stubs: dict[str, dict[str, Any]] = {}
    if stub_mode:
        # Stub-return-0 ablation mode: Unicorn runs REAL callee bytes while C++ returns 0
        for cva, vc in sorted(linked_callees.items()):
            if cva in own_vas:
                continue
            data_regions[f"linked_callee_{cva:08x}"] = {
                "start": f"{vc.va:#010x}",
                "end": f"{vc.end_va:#010x}",
            }
    else:
        for uva, (rval, sb) in sorted(uv_stubs.items()):
            if uva in own_vas or uva in linked_callees:
                continue
            if sb == 0:
                code = b"\xb8" + struct.pack("<I", rval & 0xFFFFFFFF) + b"\xc3"
            else:
                code = b"\xb8" + struct.pack("<I", rval & 0xFFFFFFFF) + struct.pack("<BH", 0xC2, sb)
            stubs[f"stub_{uva:08x}"] = {
                "address": f"{uva:#010x}",
                "stdcall_bytes": sb,
                "code_hex": code.hex(),
                "preserve_eax": True,
            }
        if any(f.indirect_calls for f in selected_funcs):
            vcode = b"\xb8" + struct.pack("<I", INDIRECT_VCALL_RET) + b"\xc3"
            stubs["tramp_indirect_vcall"] = {
                "address": f"{INDIRECT_VCALL_VA:#010x}",
                "stdcall_bytes": 0,
                "code_hex": vcode.hex(),
                "preserve_eax": True,
            }

    obj_mut_total_bytes = max(1, len(selected_funcs)) * OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD
    buffers: dict[str, dict[str, Any]] = {
        "obj_mut": {"va": f"{OBJ_MUT_BASE_VA:#010x}", "size": f"{obj_mut_total_bytes:#x}", "fill": 0x40},
        "aux_mem": {"va": f"{AUX_MEM_BASE_VA:#010x}", "size": f"{AUX_MEM_SIZE:#x}", "fill": 0x40},
        "ptr_pool_l1": {"va": f"{PTR_POOL_L1_VA:#010x}", "size": f"{PTR_POOL_L1_SIZE:#x}", "fill": 0x60},
        "ptr_pool_l2": {"va": f"{PTR_POOL_L2_VA:#010x}", "size": f"{PTR_POOL_L2_SIZE:#x}", "fill": 0x00},
    }
    globals_spec: dict[str, dict[str, Any]] = {}
    for gi, gva in enumerate(all_globals):
        globals_spec[f"g_{gi}"] = {"va": f"{gva:#010x}", "width": 4, "initial": 0}

    obj_sample_words = 16
    extract: list[dict[str, Any]] = []
    for fi in range(len(selected_funcs)):
        extract.append({"kind": "call_return", "index": fi})
    for fi in range(len(selected_funcs)):
        extract.append(
            {
                "kind": "buffer_u32",
                "name": "obj_mut",
                "offset": f"{fi * OBJ_MUT_STRIDE + 0x100:#x}",
                "count": obj_sample_words,
            }
        )
    for gi in range(len(all_globals)):
        extract.append({"kind": "global", "name": f"g_{gi}"})

    scenarios: list[dict[str, Any]] = []
    for sc in range(num_scenarios):
        mem_writes: list[dict[str, Any]] = []
        for fi in range(len(selected_funcs)):
            base_va = OBJ_MUT_BASE_VA + fi * OBJ_MUT_STRIDE + 0x100
            for wi in range(64):
                mem_writes.append(
                    {
                        "va": f"{base_va + wi * 4:#010x}",
                        "width": 4,
                        "value": _init_obj_word_value(sc, wi),
                    }
                )
        for wi in range(64):
            mem_writes.append(
                {
                    "va": f"{AUX_MEM_BASE_VA + 0x100 + wi * 4:#010x}",
                    "width": 4,
                    "value": _init_obj_word_value(sc + 3, wi),
                }
            )
        sc_globals = {
            f"g_{gi}": _init_obj_word_value(sc + 1, gi) for gi in range(len(all_globals))
        }
        calls: list[dict[str, Any]] = []
        for fi, func in enumerate(selected_funcs):
            this_va, args = _scenario_inputs(func, fi, sc)
            calls.append(
                {
                    "entry": f"{func.va:#010x}",
                    "ecx": f"{this_va:#010x}",
                    "args": [f"{a:#x}" for a in args],
                    "expected_cleanup": 4 + func.ret_imm,
                    "count": 32768,
                }
            )
        scenarios.append(
            {
                "name": f"scenario_{sc}",
                "memory_writes": mem_writes,
                "globals": sc_globals,
                "calls": calls,
            }
        )

    build_sources = [f"{profile_name}.cpp", "fixture_entry.cpp"]
    if not stub_mode:
        seen_srcs: set[Path] = set()
        for vc in sorted(linked_callees.values(), key=lambda c: c.va):
            if vc.source_path not in seen_srcs:
                seen_srcs.add(vc.source_path)
                build_sources.append(_relative_posix(vc.source_path, out_dir))

    profile_doc: dict[str, Any] = {
        "schema": PROFILE_SCHEMA,
        "name": profile_name,
        "image_sha256": image_sha,
        "ordered_slots": [],
        "regions": regions,
        "data_regions": data_regions,
        "globals": globals_spec,
        "buffers": buffers,
        "stubs": stubs,
        "extract": extract,
        "scenarios": scenarios,
        "build": {
            "sources": build_sources,
            "entry_symbol": "fixture_start",
        },
        "comparisons": [],
    }
    (out_dir / "profile.json").write_text(
        json.dumps(profile_doc, indent=2) + "\n", encoding="utf-8"
    )
    return {
        "profile_name": profile_name,
        "out_dir": str(out_dir),
        "function_count": len(selected_funcs),
        "total_bytes": sum(f.end_va - f.va for f in selected_funcs),
        "linked_callee_count": len(linked_callees),
        "linked_callee_profiles": sorted({vc.profile_name for vc in linked_callees.values()}),
        "stub_mode": stub_mode,
    }


# ---------------------------------------------------------------------------
# All-6-Gates Verification Runner
# ---------------------------------------------------------------------------


_CACHED_VCVARS32_ENV: dict[str, str] | None = None


def get_vcvars32_env() -> dict[str, str]:
    """Locate and cache the MSVC x86 (`vcvars32.bat`) environment."""
    global _CACHED_VCVARS32_ENV
    if _CACHED_VCVARS32_ENV is not None:
        return dict(_CACHED_VCVARS32_ENV)
    if shutil.which("cl.exe") is not None:
        _CACHED_VCVARS32_ENV = dict(os.environ)
        return dict(_CACHED_VCVARS32_ENV)
    vcvars = classify_widths.find_vcvars("x86")
    if vcvars is None:
        raise RuntimeError("MSVC x86 vcvars32.bat not found")
    with tempfile.NamedTemporaryFile(mode="w", suffix=".bat", delete=False, encoding="ascii") as tf:
        tf.write("@echo off\r\n")
        tf.write(f'call "{vcvars}" >nul\r\n')
        tf.write("set\r\n")
        bat_path = Path(tf.name)
    try:
        res = subprocess.run(
            ["cmd.exe", "/c", str(bat_path)],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
    finally:
        bat_path.unlink(missing_ok=True)
    env: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    _CACHED_VCVARS32_ENV = env
    return dict(env)


def check_msvc_w4_wx(profile_dir: Path, profile: dict[str, Any]) -> tuple[bool, str]:
    """Gate 1: Compile all profile sources with MSVC `/W4 /WX /MD /O2 /EHsc /std:c++20`."""
    env = get_vcvars32_env()
    cl_exe = shutil.which("cl.exe", path=env.get("Path") or env.get("PATH")) or "cl.exe"
    sources = [str((profile_dir / rel).resolve(strict=True)) for rel in profile["build"]["sources"]]
    entry_symbol = profile["build"].get("entry_symbol", "fixture_start")
    with tempfile.TemporaryDirectory() as td:
        out_exe = Path(td) / "w4wx_check.exe"
        cmd = [
            cl_exe,
            "/nologo",
            "/W4",
            "/WX",
            "/MD",
            "/O2",
            "/EHsc",
            "/std:c++20",
            *sources,
            f"/Fe:{out_exe}",
            "/link",
            "/MACHINE:X86",
            "/Brepro",
            "/INCREMENTAL:NO",
            f"/ENTRY:{entry_symbol}",
            "/SUBSYSTEM:CONSOLE",
            "kernel32.lib",
        ]
        proc = subprocess.run(
            cmd,
            cwd=td,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0:
            msg = (proc.stdout + "\n" + proc.stderr).strip()
            return False, msg[-2000:]
    return True, "ok"


def check_unicorn_parity(
    profile_dir: Path,
    pe_path: Path,
    *,
    launches: int = DEFAULT_LAUNCHES,
) -> tuple[bool, dict[str, Any]]:
    """Gate 2: Run `run_profile.py` for 10/10 Unicorn vs Native Win32 parity."""
    env = get_vcvars32_env()
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td) / "verify_out"
        cmd = [
            sys.executable,
            "-B",
            str(SCRIPT_DIR / "run_profile.py"),
            "--profile",
            str(profile_dir / "profile.json"),
            "--image",
            str(pe_path),
            "--out",
            str(out_dir),
            "--launches",
            str(launches),
        ]
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        beh_path = out_dir / "behavior.json"
        if proc.returncode != 0 or not beh_path.is_file():
            detail = (proc.stdout + "\n" + proc.stderr).strip()[-2000:]
            return False, {"error": detail, "returncode": proc.returncode}
        beh = json.loads(beh_path.read_text(encoding="utf-8"))
        matched = bool(beh.get("all_matched")) and int(beh.get("native_launches", 0)) == launches
        return matched, {
            "all_matched": beh.get("all_matched"),
            "native_launches": beh.get("native_launches"),
            "scenario_count": beh.get("scenario_count"),
            "first_divergent_launch": beh.get("first_divergent_launch"),
        }


def check_width_classification(profile_dir: Path, profile_name: str) -> tuple[bool, dict[str, Any]]:
    """Gate 3: Run `classify_widths.py` on the profile header and verify 0 unknown."""
    hpp = profile_dir / f"{profile_name}.hpp"
    with tempfile.TemporaryDirectory() as td:
        out_json = Path(td) / "widths.json"
        cmd = [
            sys.executable,
            "-B",
            str(SCRIPT_DIR / "classify_widths.py"),
            str(hpp),
            "-I",
            str(profile_dir),
            "-o",
            str(out_json),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0 or not out_json.is_file():
            return False, {"error": (proc.stdout + "\n" + proc.stderr).strip()[-1000:]}
        rep = json.loads(out_json.read_text(encoding="utf-8"))
        summary = rep.get("summary", {})
        field_unk = int(summary.get("field_counts", {}).get("unknown", 0))
        param_unk = int(summary.get("param_and_return_counts", {}).get("unknown", 0))
        unknown = field_unk + param_unk
        return unknown == 0, {"unknown": unknown, "summary": summary}


def check_widen_x64(profile_dir: Path, profile_name: str) -> tuple[bool, dict[str, Any]]:
    """Gate 4: Run `widen_x64.py --check-only` and verify 0 violations."""
    hpp = profile_dir / f"{profile_name}.hpp"
    cpp = profile_dir / f"{profile_name}.cpp"
    with tempfile.TemporaryDirectory() as td:
        manifest_path = Path(td) / "manifest.json"
        out_dir = Path(td) / "widen_out"
        manifest = {
            "schema": widen_x64.MANIFEST_SCHEMA,
            "module": profile_name,
            "sources": [str(hpp), str(cpp)],
            "include_dirs": [str(profile_dir)],
            "host_address_typedefs": [],
            "fixed_wire_structs": [],
            "rewrite_win32_apis": True,
            "strip_x86_calling_conventions": True,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        rep = widen_x64.run_widening(manifest_path, out_dir, check_only=True)
        violations = rep.get("violations", [])
        passed = rep.get("status") == "passed" and len(violations) == 0
        return passed, {
            "status": rep.get("status"),
            "violation_count": len(violations),
            "clang_available": rep.get("clang", {}).get("available"),
        }


def check_va_overlaps(
    profile: dict[str, Any],
    *,
    existing_vas: set[int],
    existing_ranges: list[tuple[int, int]],
    excluded_vas: set[int] | None = None,
) -> tuple[bool, list[str]]:
    """Gate 5: Verify 0 VA and 0 byte-range overlaps with existing profiles and blockers."""
    ex_starts, ex_ends = bcr._merge_ranges(existing_ranges)
    ex_extra = excluded_vas or set()
    overlaps: list[str] = []
    seen_local: list[tuple[int, int, str]] = []
    for rname, rspec in profile.get("regions", {}).items():
        lo = _parse_int(rspec["start"])
        hi = _parse_int(rspec["end"])
        if lo in existing_vas:
            overlaps.append(f"{rname} ({lo:#010x}): VA already verified")
        if lo in ex_extra:
            overlaps.append(f"{rname} ({lo:#010x}): VA in excluded/blocker set")
        if bcr._range_overlaps_merged(lo, hi, ex_starts, ex_ends):
            overlaps.append(f"{rname} ({lo:#010x}..{hi:#010x}): range overlaps existing profile")
        for slo, shi, sname in seen_local:
            if not (hi <= slo or lo >= shi):
                overlaps.append(f"{rname} overlaps sibling {sname}")
        seen_local.append((lo, hi, rname))
    return len(overlaps) == 0, overlaps


def verify_profile_all_gates(
    profile_dir: Path,
    pe_path: Path,
    *,
    existing_vas: set[int] | None = None,
    existing_ranges: list[tuple[int, int]] | None = None,
    excluded_vas: set[int] | None = None,
    launches: int = DEFAULT_LAUNCHES,
) -> dict[str, Any]:
    """Run all 6 verification gates on an emitted profile directory."""
    profile_dir = profile_dir.resolve()
    profile = json.loads((profile_dir / "profile.json").read_text(encoding="utf-8"))
    profile_name = profile["name"]

    w4_ok, w4_detail = check_msvc_w4_wx(profile_dir, profile)
    uni_ok, uni_detail = check_unicorn_parity(profile_dir, pe_path, launches=launches)
    width_ok, width_detail = check_width_classification(profile_dir, profile_name)
    x64_ok, x64_detail = check_widen_x64(profile_dir, profile_name)
    ov_ok, ov_list = check_va_overlaps(
        profile,
        existing_vas=existing_vas or set(),
        existing_ranges=existing_ranges or [],
        excluded_vas=excluded_vas or set(),
    )

    all_passed = w4_ok and uni_ok and width_ok and x64_ok and ov_ok
    return {
        "schema": REPORT_SCHEMA,
        "profile": profile_name,
        "passed": all_passed,
        "gates": {
            "msvc_w4_wx": {"passed": w4_ok, "detail": w4_detail if not w4_ok else "ok"},
            "unicorn_parity": {"passed": uni_ok, **uni_detail},
            "classify_widths": {"passed": width_ok, **width_detail},
            "widen_x64": {"passed": x64_ok, **x64_detail},
            "zero_va_overlaps": {"passed": ov_ok, "overlap_count": len(ov_list), "overlaps": ov_list[:10]},
        },
    }


# ---------------------------------------------------------------------------
# Candidate Discovery & Multi-Shard Harvest
# ---------------------------------------------------------------------------


def discover_and_select_callers(
    pe_path: Path,
    profiles_dir: Path,
    *,
    max_candidates: int = 120,
    exclude_top_blockers: int = DEFAULT_TOP_BLOCKERS,
    exclude_vas_json: Sequence[Path] = (),
    max_callee_profiles_per_shard: int = 16,
    max_func_bytes: int = 16384,
) -> tuple[
    bcr.PEImageView,
    list[tuple[bcr.CFGFunction, dict[int, VerifiedCallee], dict[int, int], dict[int, tuple[int, int]]]],
    set[int],
    list[tuple[int, int]],
    set[int],
]:
    """Discover unrecovered callers whose direct callees are verified in `profiles_dir`.

    Strictly excludes:
      - All VAs and ranges already in `profiles_dir`
      - Top-N unrecovered called-VA blockers (default 300)
      - Any VAs listed in `exclude_vas_json`
    """
    verified_index, ex_vas, ex_ranges = index_verified_callees(profiles_dir)
    ex_starts, ex_ends = bcr._merge_ranges(ex_ranges)

    blocker_vas = compute_top_blocker_vas(profiles_dir, ex_vas, top_n=exclude_top_blockers)
    for jp in exclude_vas_json:
        blocker_vas.update(load_excluded_vas_from_json(jp))

    view = bcr.load_pe_view(pe_path)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    all_targets, _ = bcr.discover_candidates(view)
    raw_pe = pe_path.read_bytes()

    # Fast O(N) byte pre-filter: only inspect unrecovered candidates whose first
    # 4096 bytes contain at least one `call rel32` (0xE8) or `jmp rel32` (0xE9)
    # targeting a VA in `verified_index`.
    tdata = view.text_data
    tstart = view.text_va
    tlen = len(tdata)
    prefiltered: list[int] = []
    for va in all_targets:
        if va in ex_vas or va in blocker_vas:
            continue
        if bcr._va_in_merged_ranges(va, ex_starts, ex_ends):
            continue
        off = va - tstart
        if off < 0 or off >= tlen:
            continue
        scan_end = min(tlen - 5, off + 4096)
        hit = False
        for op_byte in (b"\xe8", b"\xe9"):
            pos = off
            while True:
                idx = tdata.find(op_byte, pos, scan_end)
                if idx < 0:
                    break
                rel = struct.unpack_from("<i", tdata, idx + 1)[0]
                tgt = (tstart + idx + 5 + rel) & 0xFFFFFFFF
                if tgt in verified_index:
                    hit = True
                    break
                pos = idx + 1
            if hit:
                break
        if hit:
            prefiltered.append(va)

    accepted: list[
        tuple[bcr.CFGFunction, dict[int, VerifiedCallee], dict[int, int], dict[int, tuple[int, int]]]
    ] = []
    chosen_ranges: list[tuple[int, int]] = []
    chosen_vas: set[int] = set()

    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        for va in prefiltered:
            if len(accepted) >= max_candidates:
                break
            if va in chosen_vas:
                continue

            func = bcr.build_cfg_function(
                view,
                va,
                md,
                allow_indirect_calls=True,
                allow_self_recursion=True,
                allow_seh=False,
                allow_ltcg_regs=False,
                max_func_bytes=max_func_bytes,
                max_insns=2048,
                max_blocks=256,
            )
            if not func.emittable:
                continue
            # Must have at least 1 direct callee (non-self) to exercise real callee linking
            ext_callees = {c for c in func.direct_callees if c != func.va}
            if not ext_callees or func.iat_callees:
                continue
            if func.arg_count > 16 or func.live_in_gprs or func.live_in_xmms:
                continue
            if bcr._range_overlaps_merged(func.va, func.end_va, ex_starts, ex_ends):
                continue
            if any(not (func.end_va <= lo or func.va >= hi) for lo, hi in chosen_ranges):
                continue

            # Resolve transitive verified callees (require >= 1 real verified callee)
            resolved = resolve_transitive_callees(
                view,
                ext_callees,
                {func.va},
                verified_index,
                md,
                max_depth=DEFAULT_MAX_CALL_DEPTH,
                require_closed=False,
            )
            if resolved is None:
                continue
            linked_callees, unverified_set = resolved
            if not linked_callees:
                continue
            # Ensure no callee range overlaps the caller or any unverified stub
            if any(not (func.end_va <= vc.va or func.va >= vc.end_va) for vc in linked_callees.values()):
                continue
            if any(
                (func.va <= uva < func.end_va)
                or any(vc.va <= uva < vc.end_va for vc in linked_callees.values())
                for uva in unverified_set
            ):
                continue
            callee_profs = {vc.profile_name for vc in linked_callees.values()}
            if len(callee_profs) > max_callee_profiles_per_shard:
                continue

            # Detect stdcall cleanup bytes for every direct & unverified callee
            stdcall_map: dict[int, int] = {}
            uv_stubs: dict[int, tuple[int, int]] = {}
            ok_sb = True
            for cva in ext_callees | unverified_set:
                sb = bcr.detect_callee_stdcall_bytes(view, cva, md)
                if sb is None:
                    ok_sb = False
                    break
                stdcall_map[cva] = sb
                if cva in unverified_set:
                    rval = (0x51000011 + ((cva & 0xFFFF) * 3)) & 0xFFFFFFFF
                    uv_stubs[cva] = (rval, sb)
            if not ok_sb:
                continue

            # Quick Unicorn smoke-test with REAL callee x86 bytes
            rdata_addrs = set(func.rdata_reads)
            global_addrs = set(func.global_vas)
            for vc in linked_callees.values():
                rs, gs = _scan_rdata_and_globals_in_range(view, vc.va, vc.end_va, md)
                rdata_addrs.update(rs)
                global_addrs.update(gs)
            rdata_slices = bcr._coalesce_rdata_slices(view, rdata_addrs)
            emu_ok, _ = _emulate_candidate_with_real_callees(
                pe,
                view,
                func,
                linked_callees,
                uv_stubs,
                rdata_slices,
                sorted(global_addrs),
            )
            if not emu_ok:
                continue

            accepted.append((func, linked_callees, stdcall_map, uv_stubs))
            chosen_vas.add(func.va)
            chosen_ranges.append((func.va, func.end_va))

    return view, accepted, ex_vas, ex_ranges, blocker_vas


# ---------------------------------------------------------------------------
# CLI Entry Point (`win2win verify-scc`)
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="multi_func_verifier.py",
        description=__doc__,
    )
    parser.add_argument("--image", required=True, type=Path, help="Path to Win32 PE32 executable")
    parser.add_argument(
        "--profiles-dir",
        type=Path,
        default=DEFAULT_PROFILES_DIR,
        help="Directory of existing verified profiles (default: tools/source-reconstruction/profiles)",
    )
    parser.add_argument(
        "--vas",
        help="Comma-separated hex VAs of caller/SCC functions to verify with real callee linking",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Auto-discover unrecovered callers whose direct callees are already verified",
    )
    parser.add_argument("--profile-name", default="scc_linked", help="Output profile name or shard prefix")
    parser.add_argument("--out-dir", required=True, type=Path, help="Output directory (profile dir or parent dir for --shards)")
    parser.add_argument("--shards", type=int, default=1, help="Number of shards to emit (default: 1)")
    parser.add_argument("--limit", type=int, default=20, help="Max functions per shard (default: 20)")
    parser.add_argument(
        "--exclude-vas-json",
        type=Path,
        action="append",
        default=[],
        help="Optional JSON file(s) of VAs to exclude (repeatable)",
    )
    parser.add_argument(
        "--exclude-top-blockers",
        type=int,
        default=DEFAULT_TOP_BLOCKERS,
        help="Exclude Top-N unrecovered called-VA blockers (default: 300)",
    )
    parser.add_argument(
        "--max-call-depth",
        type=int,
        default=DEFAULT_MAX_CALL_DEPTH,
        help="Bounded recursion / nested call depth guard (default: 32)",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=DEFAULT_LAUNCHES,
        help="Native Win32 launches for Unicorn parity check (default: 10)",
    )
    parser.add_argument(
        "--verify-all-gates",
        action="store_true",
        help="Verify every emitted profile against all 6 gates (/W4 /WX, Unicorn 10/10, widths, x64, 0 overlaps)",
    )
    parser.add_argument("--json-out", type=Path, help="Optional path to write JSON verification report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    pe_path = args.image.resolve()
    profiles_dir = args.profiles_dir.resolve()

    if not args.vas and not args.discover:
        parser.error("specify either --vas <hex,...> or --discover")

    results: list[dict[str, Any]] = []

    if args.vas:
        target_vas = [_parse_int(tok.strip()) for tok in args.vas.split(",") if tok.strip()]
        verified_index, ex_vas, ex_ranges = index_verified_callees(profiles_dir)
        blocker_vas = compute_top_blocker_vas(profiles_dir, ex_vas, top_n=args.exclude_top_blockers)
        for jp in args.exclude_vas_json:
            blocker_vas.update(load_excluded_vas_from_json(jp))

        view = bcr.load_pe_view(pe_path)
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True

        funcs: list[bcr.CFGFunction] = []
        own_vas = set(target_vas)
        call_graph: dict[int, list[int]] = {}
        all_ext_callees: set[int] = set()
        stdcall_map: dict[int, int] = {}

        for va in target_vas:
            func = bcr.build_cfg_function(
                view,
                va,
                md,
                allow_indirect_calls=False,
                allow_self_recursion=True,
                allow_seh=False,
                allow_ltcg_regs=False,
            )
            if not func.emittable:
                raise ValueError(f"Function {va:#010x} is not CFG-emittable: {func.reject_reason}")
            funcs.append(func)
            call_graph[va] = sorted(func.direct_callees)
            for cva in func.direct_callees:
                if cva not in own_vas:
                    all_ext_callees.add(cva)
                sb = bcr.detect_callee_stdcall_bytes(view, cva, md)
                stdcall_map[cva] = sb if sb is not None else 0

        sccs = tarjan_scc(call_graph)
        resolved = resolve_transitive_callees(
            view,
            all_ext_callees,
            own_vas,
            verified_index,
            md,
            max_depth=args.max_call_depth,
            require_closed=True,
        )
        if resolved is None:
            raise ValueError("One or more direct callees are not verified in --profiles-dir")
        linked_callees, _ = resolved

        meta = emit_scc_linked_profile(
            pe_path,
            args.profile_name,
            args.out_dir,
            selected_funcs=funcs,
            linked_callees=linked_callees,
            callee_stdcall_map=stdcall_map,
            view=view,
            max_call_depth=args.max_call_depth,
        )
        meta["sccs"] = [[f"{v:#010x}" for v in comp] for comp in sccs]
        if args.verify_all_gates:
            gate_rep = verify_profile_all_gates(
                args.out_dir,
                pe_path,
                existing_vas=ex_vas,
                existing_ranges=ex_ranges,
                excluded_vas=blocker_vas,
                launches=args.launches,
            )
            meta["verification"] = gate_rep
        results.append(meta)
    else:
        total_wanted = args.shards * args.limit * 2
        view, candidates, ex_vas, ex_ranges, blocker_vas = discover_and_select_callers(
            pe_path,
            profiles_dir,
            max_candidates=total_wanted,
            exclude_top_blockers=args.exclude_top_blockers,
            exclude_vas_json=args.exclude_vas_json,
        )

        def _bisect_passing(
            chunk: list[
                tuple[bcr.CFGFunction, dict[int, VerifiedCallee], dict[int, int], dict[int, tuple[int, int]]]
            ],
            shard_name: str,
        ) -> list[
            tuple[bcr.CFGFunction, dict[int, VerifiedCallee], dict[int, int], dict[int, tuple[int, int]]]
        ]:
            if not chunk:
                return []
            with tempfile.TemporaryDirectory() as td:
                tmp_dir = Path(td) / shard_name
                s_funcs = [c[0] for c in chunk]
                s_linked: dict[int, VerifiedCallee] = {}
                s_stdcall: dict[int, int] = {}
                s_uv: dict[int, tuple[int, int]] = {}
                for _, lmap, smap, uvmap in chunk:
                    s_linked.update(lmap)
                    s_stdcall.update(smap)
                    s_uv.update(uvmap)
                emit_scc_linked_profile(
                    pe_path,
                    shard_name,
                    tmp_dir,
                    selected_funcs=s_funcs,
                    linked_callees=s_linked,
                    callee_stdcall_map=s_stdcall,
                    unverified_stubs=s_uv,
                    view=view,
                    max_call_depth=args.max_call_depth,
                )
                prof = json.loads((tmp_dir / "profile.json").read_text(encoding="utf-8"))
                w4_ok, _ = check_msvc_w4_wx(tmp_dir, prof)
                if w4_ok:
                    uni_ok, _ = check_unicorn_parity(tmp_dir, pe_path, launches=2)
                    if uni_ok:
                        return chunk
            if len(chunk) == 1:
                return []
            mid = len(chunk) // 2
            return _bisect_passing(chunk[:mid], shard_name) + _bisect_passing(chunk[mid:], shard_name)

        # Partition verified candidates into shards
        cursor = 0
        for sidx in range(args.shards):
            shard_name = f"{args.profile_name}_{sidx}" if args.shards > 1 else args.profile_name
            shard_dir = args.out_dir / shard_name if args.shards > 1 else args.out_dir
            passing_chunk: list[
                tuple[bcr.CFGFunction, dict[int, VerifiedCallee], dict[int, int], dict[int, tuple[int, int]]]
            ] = []
            while cursor < len(candidates) and len(passing_chunk) < args.limit:
                need = args.limit - len(passing_chunk)
                batch = candidates[cursor : cursor + need]
                cursor += len(batch)
                if args.verify_all_gates:
                    passing_chunk.extend(_bisect_passing(batch, shard_name))
                else:
                    passing_chunk.extend(batch)
            if not passing_chunk:
                break
            if args.verify_all_gates and len(passing_chunk) > 1:
                passing_chunk = _bisect_passing(passing_chunk, shard_name)
                if not passing_chunk:
                    continue
            shard_funcs = [c[0] for c in passing_chunk]
            shard_linked: dict[int, VerifiedCallee] = {}
            shard_stdcall: dict[int, int] = {}
            shard_uv: dict[int, tuple[int, int]] = {}
            for _, lmap, smap, uvmap in passing_chunk:
                shard_linked.update(lmap)
                shard_stdcall.update(smap)
                shard_uv.update(uvmap)
            meta = emit_scc_linked_profile(
                pe_path,
                shard_name,
                shard_dir,
                selected_funcs=shard_funcs,
                linked_callees=shard_linked,
                callee_stdcall_map=shard_stdcall,
                unverified_stubs=shard_uv,
                view=view,
                max_call_depth=args.max_call_depth,
            )
            if args.verify_all_gates:
                gate_rep = verify_profile_all_gates(
                    shard_dir,
                    pe_path,
                    existing_vas=ex_vas,
                    existing_ranges=ex_ranges,
                    excluded_vas=blocker_vas,
                    launches=args.launches,
                )
                meta["verification"] = gate_rep
                for f in shard_funcs:
                    ex_vas.add(f.va)
                    ex_ranges.append((f.va, f.end_va))
            results.append(meta)

    payload = {
        "schema": REPORT_SCHEMA,
        "image": str(pe_path),
        "shards": results,
        "all_passed": all(
            r.get("verification", {}).get("passed", True) for r in results
        ),
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0 if payload["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
