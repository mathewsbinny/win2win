"""Template-instantiation clustering via normalized x86 opcode-skeleton hashing.

Scans unrecovered candidate functions in a Win32 PE32/i386 executable's `.text`
section, extracts each function's intra-procedural instruction sequence via a
bounded CFG walk, normalizes every instruction into a register-role / operand-kind
opcode skeleton (stripping immediate constants, memory displacements, scale
constants, and external call targets while preserving internal branch shape),
hashes each skeleton with SHA-256, and ranks the highest-impact unrecovered
template clusters (`eastl::vector<T>`, `hkArray<T>`, `RefPtr<T>`, etc.).
"""

from __future__ import annotations

import argparse
import bisect
from collections import defaultdict
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import statistics
import struct
import sys
import time
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AH,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BH,
    X86_REG_BL,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CH,
    X86_REG_CL,
    X86_REG_CX,
    X86_REG_DH,
    X86_REG_DI,
    X86_REG_DL,
    X86_REG_DX,
    X86_REG_EAX,
    X86_REG_EBP,
    X86_REG_EBX,
    X86_REG_ECX,
    X86_REG_EDI,
    X86_REG_EDX,
    X86_REG_ESI,
    X86_REG_ESP,
    X86_REG_INVALID,
    X86_REG_SI,
    X86_REG_SP,
    X86_REG_ST0,
    X86_REG_ST1,
    X86_REG_ST2,
    X86_REG_ST3,
    X86_REG_ST4,
    X86_REG_ST5,
    X86_REG_ST6,
    X86_REG_ST7,
    X86_REG_XMM0,
    X86_REG_XMM1,
    X86_REG_XMM2,
    X86_REG_XMM3,
    X86_REG_XMM4,
    X86_REG_XMM5,
    X86_REG_XMM6,
    X86_REG_XMM7,
)
import pefile

SCHEMA = "win2win.template-clusters.v1"

_GPR32 = frozenset({
    X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX,
    X86_REG_ESI, X86_REG_EDI,
})
_GPR16 = frozenset({
    X86_REG_AX, X86_REG_BX, X86_REG_CX, X86_REG_DX,
    X86_REG_SI, X86_REG_DI, X86_REG_BP, X86_REG_SP,
})
_GPR8 = frozenset({
    X86_REG_AL, X86_REG_AH, X86_REG_BL, X86_REG_BH,
    X86_REG_CL, X86_REG_CH, X86_REG_DL, X86_REG_DH,
})
_XMM = frozenset({
    X86_REG_XMM0, X86_REG_XMM1, X86_REG_XMM2, X86_REG_XMM3,
    X86_REG_XMM4, X86_REG_XMM5, X86_REG_XMM6, X86_REG_XMM7,
})
_ST = frozenset({
    X86_REG_ST0, X86_REG_ST1, X86_REG_ST2, X86_REG_ST3,
    X86_REG_ST4, X86_REG_ST5, X86_REG_ST6, X86_REG_ST7,
})

_COND_JUMPS = frozenset({
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
    "jcxz", "jecxz", "loop", "loope", "loopne",
})
_TERMINATORS = frozenset({
    "ret", "retn", "retf", "iret", "iretd", "int3", "ud2", "hlt",
})


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _merge_ranges(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not ranges:
        return [], []
    ordered = sorted(ranges)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi:
            merged[-1] = (p_lo, max(p_hi, hi))
        else:
            merged.append((lo, hi))
    return [r[0] for r in merged], [r[1] for r in merged]


def _va_in_merged_ranges(va: int, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, va) - 1
    return idx >= 0 and va < ends[idx]


def load_excluded_from_profiles_dir(
    profiles_dir: Path | None,
) -> tuple[set[int], list[tuple[int, int]], int]:
    """Return (excluded_start_vas, excluded_ranges, profile_count) from profiles/."""
    vas: set[int] = set()
    ranges: list[tuple[int, int]] = []
    profile_count = 0
    if profiles_dir is None or not profiles_dir.is_dir():
        return vas, ranges, 0
    for pjson in sorted(profiles_dir.glob("*/profile.json")):
        try:
            data = json.loads(pjson.read_bytes())
        except Exception:
            continue
        profile_count += 1
        for reg in data.get("regions", {}).values():
            if not isinstance(reg, dict):
                continue
            start = reg.get("start")
            end = reg.get("end")
            if start is not None:
                s = parse_int(start)
                vas.add(s)
                if end is not None:
                    e = parse_int(end)
                    if e > s:
                        ranges.append((s, e))
    return vas, ranges, profile_count


def load_pe_text_and_rdata(
    pe_path: Path,
) -> tuple[str, int, int, bytes, list[bytes]]:
    """Return (image_sha256, image_base, text_va, text_data, rdata_blobs)."""
    raw = pe_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    with pefile.PE(data=raw, fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        text_sec = None
        rdata_blobs: list[bytes] = []
        for sec in pe.sections:
            sname = sec.Name.rstrip(b"\x00")
            if sname == b".text":
                text_sec = sec
            elif (sec.Characteristics & 0x40000000) and not (sec.Characteristics & 0x80000000):
                rdata_blobs.append(sec.get_data())
        if text_sec is None:
            # Fallback to first executable section
            for sec in pe.sections:
                if sec.Characteristics & 0x20000000:
                    text_sec = sec
                    break
        if text_sec is None:
            raise ValueError(f"no executable .text section found in {pe_path}")
        text_va = base + text_sec.VirtualAddress
        text_data = text_sec.get_data()
    return sha, base, text_va, text_data, rdata_blobs


def _is_plausible_entry(tdata: bytes, tstart: int, va: int) -> bool:
    off = va - tstart
    if off < 0 or off >= len(tdata):
        return False
    b0 = tdata[off]
    if b0 in (0xCC, 0x90, 0x00, 0xC3):
        return False
    if off == 0:
        return True
    prev = tdata[off - 1]
    if prev in (0xCC, 0x90, 0xC3):
        return True
    if off >= 3 and tdata[off - 3] == 0xC2:
        return True
    if b0 in (0x55, 0x56, 0x57, 0x53, 0x51, 0x83, 0x81, 0x8B, 0xA1, 0x6A, 0x68, 0xB8, 0x33, 0xD9, 0xF3):
        return True
    return False


def discover_candidate_vas(
    text_va: int,
    text_data: bytes,
    rdata_blobs: list[bytes],
    scan_mode: str = "full",
) -> tuple[list[int], dict[str, int]]:
    """Discover candidate function entry VAs in `.text`."""
    tstart = text_va
    tlen = len(text_data)
    tend = tstart + tlen

    # 1. Direct call rel32 (0xE8)
    call_targets: set[int] = set()
    pos = 0
    while True:
        idx = text_data.find(b"\xe8", pos)
        if idx < 0 or idx + 5 > tlen:
            break
        rel = struct.unpack_from("<i", text_data, idx + 1)[0]
        target = tstart + idx + 5 + rel
        if tstart <= target < tend and text_data[target - tstart] not in (0xCC, 0x90, 0x00):
            call_targets.add(target)
        pos = idx + 1

    counts: dict[str, int] = {"call_rel32": len(call_targets)}
    all_targets = set(call_targets)

    if scan_mode in ("vtables", "full"):
        ptr_targets: set[int] = set()
        for blob in rdata_blobs:
            for off in range(0, len(blob) - 3, 4):
                va = struct.unpack_from("<I", blob, off)[0]
                if tstart <= va < tend and _is_plausible_entry(text_data, tstart, va):
                    ptr_targets.add(va)
        counts["rdata_ptrs"] = len(ptr_targets)
        all_targets |= ptr_targets

    if scan_mode == "full":
        pad_targets: set[int] = set()
        for off in range(16, tlen, 16):
            if text_data[off] in (0xCC, 0x90, 0x00):
                continue
            p1 = text_data[off - 1]
            p2 = text_data[off - 2]
            if (
                p1 == 0xCC
                and (
                    p2 in (0xCC, 0xC3, 0x90)
                    or (off >= 4 and text_data[off - 4] == 0xC2 and p2 == 0x00)
                )
            ) or (
                p1 == 0x90
                and (
                    p2 in (0x90, 0xC3)
                    or (off >= 4 and text_data[off - 4] == 0xC2 and p2 == 0x00)
                )
            ):
                pad_targets.add(tstart + off)
        counts["aligned_prologues"] = len(pad_targets)
        all_targets |= pad_targets

    return sorted(all_targets), counts


def _normalize_reg(md: Cs, reg_id: int, norm_level: str) -> str:
    if norm_level == "exact":
        return md.reg_name(reg_id) or "reg"
    if norm_level == "coarse":
        return "reg"
    # Default: "role"
    if reg_id == X86_REG_ESP:
        return "esp"
    if reg_id == X86_REG_EBP:
        return "ebp"
    if reg_id in _GPR32:
        return "reg"
    if reg_id in _GPR16:
        return "reg16"
    if reg_id in _GPR8:
        return "reg8"
    if reg_id in _XMM:
        return "xmm"
    if reg_id in _ST:
        return "st"
    return "reg"


def _normalize_mem(md: Cs, mem: Any, norm_level: str) -> str:
    base = mem.base
    index = mem.index
    disp = mem.disp
    if norm_level == "coarse":
        return "mem"
    if index != X86_REG_INVALID:
        if norm_level == "exact":
            b_str = md.reg_name(base) if base != X86_REG_INVALID else ""
            i_str = md.reg_name(index)
            return f"mem_base_idx_scale_disp({b_str},{i_str})"
        if base in (X86_REG_ESP, X86_REG_EBP):
            b_role = "esp" if base == X86_REG_ESP else "ebp"
            return f"mem_base_idx_scale_disp({b_role})"
        return "mem_base_idx_scale_disp"
    if base != X86_REG_INVALID:
        kind = "mem_base_disp" if disp != 0 else "mem_base"
        if norm_level == "exact":
            return f"{kind}({md.reg_name(base)})"
        if base == X86_REG_ESP:
            return f"{kind}(esp)"
        if base == X86_REG_EBP:
            return f"{kind}(ebp)"
        return kind
    return "mem_abs"


def extract_and_normalize_function(
    md: Cs,
    text_va: int,
    text_data: bytes,
    entry_va: int,
    *,
    min_insns: int = 6,
    max_insns: int = 512,
    max_span: int = 4096,
    min_size: int = 0,
    max_size: int | None = None,
    norm_level: str = "role",
) -> tuple[str, int, int, list[str]] | None:
    """Disassemble a candidate function via bounded CFG walk and compute its opcode skeleton.

    Returns `(skeleton_hash, insn_count, byte_size, skeleton_lines)` or `None` if
    the function is invalid, truncated, or smaller than `min_insns`.
    """
    tlen = len(text_data)
    tend = text_va + tlen
    if entry_va < text_va or entry_va >= tend:
        return None
    if text_data[entry_va - text_va] in (0xCC, 0x90, 0x00):
        return None

    span_end = min(tend, entry_va + max_span)
    insns_by_addr: dict[int, Any] = {}
    visited_starts: set[int] = set()
    worklist: list[int] = [entry_va]
    truncated = False

    while worklist:
        block_va = worklist.pop()
        if block_va in visited_starts or block_va in insns_by_addr:
            continue
        if block_va < entry_va or block_va >= span_end:
            continue
        visited_starts.add(block_va)

        off = block_va - text_va
        chunk_end = min(span_end - text_va, off + 512)
        if off >= chunk_end:
            continue

        cur_va = block_va
        while cur_va < span_end:
            if cur_va in insns_by_addr:
                break
            if len(insns_by_addr) >= max_insns:
                truncated = True
                break
            cur_off = cur_va - text_va
            if cur_off >= chunk_end:
                chunk_end = min(span_end - text_va, cur_off + 512)
                if cur_off >= chunk_end:
                    break
            decoded_any = False
            for ins in md.disasm(text_data[cur_off:chunk_end], cur_va):
                decoded_any = True
                if ins.address in insns_by_addr:
                    cur_va = span_end
                    break
                mnem = ins.mnemonic
                if mnem in ("int3", "ud2") and ins.address == entry_va:
                    return None
                insns_by_addr[ins.address] = ins
                next_va = ins.address + ins.size
                cur_va = next_va

                if len(insns_by_addr) >= max_insns:
                    truncated = True
                    cur_va = span_end
                    break

                if mnem in _TERMINATORS:
                    cur_va = span_end
                    break
                if mnem == "jmp":
                    if ins.operands and ins.operands[0].type == X86_OP_IMM:
                        target = ins.operands[0].imm & 0xFFFFFFFF
                        if entry_va <= target < span_end:
                            # Guard against tail-calling another function past int3 padding
                            t_off = target - text_va
                            if t_off > 0 and text_data[t_off - 1] != 0xCC:
                                worklist.append(target)
                    cur_va = span_end
                    break
                if mnem in _COND_JUMPS:
                    if ins.operands and ins.operands[0].type == X86_OP_IMM:
                        target = ins.operands[0].imm & 0xFFFFFFFF
                        if entry_va <= target < span_end:
                            worklist.append(target)
                    # Continue fallthrough in same loop
            if not decoded_any:
                # Hit invalid opcode bytes
                if cur_va == entry_va:
                    return None
                break

    if truncated or len(insns_by_addr) < min_insns:
        return None

    sorted_addrs = sorted(insns_by_addr)
    addr_to_idx = {va: idx for idx, va in enumerate(sorted_addrs)}
    insns = [insns_by_addr[va] for va in sorted_addrs]

    byte_size = (insns[-1].address + insns[-1].size) - entry_va
    if byte_size <= 0 or byte_size < min_size:
        return None
    if max_size is not None and byte_size > max_size:
        return None

    skeleton_lines: list[str] = []
    for idx, ins in enumerate(insns):
        mnem = ins.mnemonic
        ops = ins.operands
        if not ops:
            skeleton_lines.append(mnem)
            continue

        norm_ops: list[str] = []
        is_branch = mnem == "jmp" or mnem in _COND_JUMPS
        is_call = mnem == "call"

        for op_i, op in enumerate(ops):
            if op.type == X86_OP_IMM:
                target = op.imm & 0xFFFFFFFF
                if op_i == 0 and is_branch:
                    target_idx = addr_to_idx.get(target)
                    if target_idx is not None:
                        norm_ops.append(f"rel_internal:{target_idx - idx:+d}")
                    else:
                        norm_ops.append("rel_call")
                elif op_i == 0 and is_call:
                    target_idx = addr_to_idx.get(target)
                    if target_idx is not None:
                        norm_ops.append(f"rel_internal:{target_idx - idx:+d}")
                    else:
                        norm_ops.append("rel_call")
                else:
                    norm_ops.append("imm")
            elif op.type == X86_OP_REG:
                norm_ops.append(_normalize_reg(md, op.reg, norm_level))
            elif op.type == X86_OP_MEM:
                norm_ops.append(_normalize_mem(md, op.mem, norm_level))
            else:
                norm_ops.append("other")

        skeleton_lines.append(f"{mnem} {', '.join(norm_ops)}")

    skeleton_text = "\n".join(skeleton_lines)
    skeleton_hash = hashlib.sha256(skeleton_text.encode("utf-8")).hexdigest()
    return skeleton_hash, len(insns), byte_size, skeleton_lines


# ---------------------------------------------------------------------------
# Multiprocessing worker state
# ---------------------------------------------------------------------------

_W_TEXT_VA: int = 0
_W_TEXT_DATA: bytes = b""
_W_MD: Cs | None = None
_W_MIN_INSNS: int = 6
_W_MAX_INSNS: int = 512
_W_MAX_SPAN: int = 4096
_W_MIN_SIZE: int = 0
_W_MAX_SIZE: int | None = None
_W_NORM_LEVEL: str = "role"


def _init_worker(
    pe_path_str: str,
    min_insns: int,
    max_insns: int,
    max_span: int,
    min_size: int,
    max_size: int | None,
    norm_level: str,
) -> None:
    global _W_TEXT_VA, _W_TEXT_DATA, _W_MD, _W_MIN_INSNS, _W_MAX_INSNS, _W_MAX_SPAN, _W_MIN_SIZE, _W_MAX_SIZE, _W_NORM_LEVEL
    _, _, text_va, text_data, _ = load_pe_text_and_rdata(Path(pe_path_str))
    _W_TEXT_VA = text_va
    _W_TEXT_DATA = text_data
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    _W_MD = md
    _W_MIN_INSNS = min_insns
    _W_MAX_INSNS = max_insns
    _W_MAX_SPAN = max_span
    _W_MIN_SIZE = min_size
    _W_MAX_SIZE = max_size
    _W_NORM_LEVEL = norm_level


def _worker_process_chunk(
    vas: list[int],
) -> list[tuple[int, str, int, int, list[str] | None]]:
    assert _W_MD is not None
    seen_hashes: set[str] = set()
    out: list[tuple[int, str, int, int, list[str] | None]] = []
    for va in vas:
        res = extract_and_normalize_function(
            _W_MD,
            _W_TEXT_VA,
            _W_TEXT_DATA,
            va,
            min_insns=_W_MIN_INSNS,
            max_insns=_W_MAX_INSNS,
            max_span=_W_MAX_SPAN,
            min_size=_W_MIN_SIZE,
            max_size=_W_MAX_SIZE,
            norm_level=_W_NORM_LEVEL,
        )
        if res is None:
            continue
        shash, insn_count, byte_size, lines = res
        # Only transmit skeleton preview once per hash per worker chunk to save IPC overhead
        preview = lines[:24] if shash not in seen_hashes else None
        seen_hashes.add(shash)
        out.append((va, shash, insn_count, byte_size, preview))
    return out


def cluster_pe_templates(
    pe_path: Path,
    *,
    exclude_profiles_dir: Path | None = None,
    workers: int = 1,
    top: int = 25,
    min_insns: int = 6,
    max_insns: int = 512,
    max_span: int = 4096,
    min_size: int = 0,
    max_size: int | None = None,
    min_cluster_size: int = 2,
    norm_level: str = "role",
    rank_by: str = "impact",
    scan_mode: str = "full",
) -> dict[str, Any]:
    """Run template-instantiation clustering on a PE32 executable and return the report dict."""
    t0 = time.perf_counter()
    image_sha256, _base, text_va, text_data, rdata_blobs = load_pe_text_and_rdata(pe_path)
    all_candidates, discovery_counts = discover_candidate_vas(
        text_va, text_data, rdata_blobs, scan_mode=scan_mode
    )

    excl_vas, excl_ranges, profiles_indexed = load_excluded_from_profiles_dir(exclude_profiles_dir)
    excl_starts, excl_ends = _merge_ranges(excl_ranges)

    candidates: list[int] = []
    excluded_count = 0
    for va in all_candidates:
        if va in excl_vas or _va_in_merged_ranges(va, excl_starts, excl_ends):
            excluded_count += 1
        else:
            candidates.append(va)

    groups: dict[str, list[tuple[int, int, int]]] = defaultdict(list)
    previews: dict[str, list[str]] = {}
    disassembled_count = 0

    if workers <= 1 or len(candidates) < 256:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        for va in candidates:
            res = extract_and_normalize_function(
                md,
                text_va,
                text_data,
                va,
                min_insns=min_insns,
                max_insns=max_insns,
                max_span=max_span,
                min_size=min_size,
                max_size=max_size,
                norm_level=norm_level,
            )
            if res is None:
                continue
            shash, insn_count, byte_size, lines = res
            disassembled_count += 1
            groups[shash].append((va, insn_count, byte_size))
            if shash not in previews:
                previews[shash] = lines[:24]
    else:
        chunk_size = max(128, (len(candidates) + workers * 4 - 1) // (workers * 4))
        chunks = [candidates[i : i + chunk_size] for i in range(0, len(candidates), chunk_size)]
        with multiprocessing.Pool(
            processes=workers,
            initializer=_init_worker,
            initargs=(str(pe_path), min_insns, max_insns, max_span, min_size, max_size, norm_level),
        ) as pool:
            for chunk_res in pool.imap_unordered(_worker_process_chunk, chunks):
                for va, shash, insn_count, byte_size, preview in chunk_res:
                    disassembled_count += 1
                    groups[shash].append((va, insn_count, byte_size))
                    if preview is not None and shash not in previews:
                        previews[shash] = preview

    cluster_records: list[dict[str, Any]] = []
    clustered_functions_count = 0

    for shash, members in groups.items():
        count = len(members)
        if count < min_cluster_size:
            continue
        clustered_functions_count += count
        members.sort(key=lambda m: m[0])
        sizes = [m[2] for m in members]
        insn_counts = [m[1] for m in members]
        med_size = int(statistics.median(sizes))
        impact = count * med_size
        cluster_records.append({
            "skeleton_hash": shash,
            "instance_count": count,
            "insn_count": insn_counts[0],
            "min_size": min(sizes),
            "median_size": med_size,
            "max_size": max(sizes),
            "impact_score": impact,
            "exemplar_va": f"0x{members[0][0]:08x}",
            "sample_vas": [f"0x{m[0]:08x}" for m in members[:16]],
            "skeleton_preview": previews.get(shash, []),
        })

    if rank_by == "count":
        cluster_records.sort(
            key=lambda c: (-c["instance_count"], -c["impact_score"], c["exemplar_va"])
        )
    else:
        cluster_records.sort(
            key=lambda c: (-c["impact_score"], -c["instance_count"], c["exemplar_va"])
        )

    top_clusters: list[dict[str, Any]] = []
    for rank, rec in enumerate(cluster_records[:top], start=1):
        rec_with_rank = {"rank": rank, **rec}
        top_clusters.append(rec_with_rank)

    elapsed = round(time.perf_counter() - t0, 3)
    return {
        "schema": SCHEMA,
        "image_path": str(pe_path),
        "image_sha256": image_sha256,
        "norm_level": norm_level,
        "rank_by": rank_by,
        "scan_mode": scan_mode,
        "min_insns": min_insns,
        "max_insns": max_insns,
        "min_size": min_size,
        "max_size": max_size,
        "min_cluster_size": min_cluster_size,
        "profiles_excluded": profiles_indexed,
        "discovery_counts": discovery_counts,
        "total_candidates": len(all_candidates),
        "excluded_count": excluded_count,
        "unrecovered_candidates": len(candidates),
        "disassembled_count": disassembled_count,
        "unique_clusters_count": len(cluster_records),
        "clustered_functions_count": clustered_functions_count,
        "top_k_functions_covered": sum(c["instance_count"] for c in top_clusters),
        "elapsed_seconds": elapsed,
        "top_clusters": top_clusters,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", required=True, type=Path, help="Path to PE32/i386 executable")
    parser.add_argument(
        "--exclude-profiles-dir",
        type=Path,
        default=None,
        help="Directory of recovered profiles (each with profile.json) to exclude",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Parallel worker processes (default: min(cpu_count, 8))",
    )
    parser.add_argument("--top", type=int, default=25, help="Number of top clusters to report (default: 25)")
    parser.add_argument("--min-insns", type=int, default=6, help="Minimum instructions per function (default: 6)")
    parser.add_argument("--max-insns", type=int, default=512, help="Maximum instructions per function (default: 512)")
    parser.add_argument("--min-size", type=int, default=0, help="Minimum function byte size (default: 0)")
    parser.add_argument(
        "--max-size",
        type=int,
        default=None,
        help="Maximum function byte size (default: unbounded)",
    )
    parser.add_argument(
        "--min-cluster-size",
        type=int,
        default=2,
        help="Minimum instances to form a cluster (default: 2)",
    )
    parser.add_argument(
        "--norm-level",
        choices=("role", "exact", "coarse"),
        default="role",
        help="Register/memory normalization level (default: role)",
    )
    parser.add_argument(
        "--rank-by",
        choices=("impact", "count"),
        default="impact",
        help="Ranking metric: impact (count * median_size) or count (default: impact)",
    )
    parser.add_argument(
        "--scan-mode",
        choices=("calls", "vtables", "full"),
        default="full",
        help="Candidate VA discovery mode (default: full)",
    )
    parser.add_argument("--out", type=Path, default=None, help="Output JSON report path")
    args = parser.parse_args()

    report_data = cluster_pe_templates(
        args.pe.resolve(),
        exclude_profiles_dir=args.exclude_profiles_dir.resolve() if args.exclude_profiles_dir else None,
        workers=max(1, args.workers),
        top=max(1, args.top),
        min_insns=max(1, args.min_insns),
        max_insns=max(1, args.max_insns),
        min_size=max(0, args.min_size),
        max_size=None if args.max_size is None else max(0, args.max_size),
        min_cluster_size=max(2, args.min_cluster_size),
        norm_level=args.norm_level,
        rank_by=args.rank_by,
        scan_mode=args.scan_mode,
    )

    if args.out is not None:
        out_path = args.out.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")

    print(
        f"Template clustering complete in {report_data['elapsed_seconds']:.2f}s: "
        f"{report_data['unrecovered_candidates']} unrecovered candidates "
        f"({report_data['excluded_count']} excluded across {report_data['profiles_excluded']} profiles), "
        f"{report_data['disassembled_count']} disassembled, "
        f"{report_data['unique_clusters_count']} clusters covering "
        f"{report_data['clustered_functions_count']} functions."
    )
    print(
        f"Top {len(report_data['top_clusters'])} clusters cover "
        f"{report_data['top_k_functions_covered']} functions:"
    )
    print(f"{'Rank':>4}  {'Count':>6}  {'Insns':>5}  {'MedSz':>5}  {'Impact':>8}  {'Exemplar':>10}  {'Hash':>12}  Preview")
    for c in report_data["top_clusters"]:
        preview_str = "; ".join(c["skeleton_preview"][:4])
        print(
            f"{c['rank']:>4}  {c['instance_count']:>6}  {c['insn_count']:>5}  "
            f"{c['median_size']:>5}  {c['impact_score']:>8}  {c['exemplar_va']:>10}  "
            f"{c['skeleton_hash'][:12]}  {preview_str}"
        )


if __name__ == "__main__":
    main()
