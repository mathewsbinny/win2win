#!/usr/bin/env python3
"""Iterative native indirect-branch onboarding tool for Win2Win PE32 targets.

Automates the static-CFG -> unresolved indirect-site plan -> bounded native
capture -> seed-batch validation -> profile merge loop so any 2000-2015
Win32 executable can build a near-complete, SHA-bound seed profile in minutes
while keeping the recompiled x64 output 100% pure static code.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_or_init_profile(profile_path: Path, image_sha256: str) -> dict:
    if profile_path.is_file():
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        if profile.get("sha256") != image_sha256:
            raise ValueError(f"Profile SHA-256 mismatch for {profile_path}")
        profile["seeds"] = sorted({int(s, 0) if isinstance(s, str) else int(s) for s in profile.get("seeds", [])})
        return profile
    return {"schema": "winrecomp.runtime-profile.v1", "sha256": image_sha256, "seeds": []}


def save_profile(profile_path: Path, profile: dict) -> None:
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    profile["seeds"] = sorted({int(s) for s in profile["seeds"]})
    profile_path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")


def build_site_plan(tool: Path, exe: Path, profile_path: Path, profile: dict,
                    out_plan: Path, max_instructions: int) -> tuple[dict, set[int]]:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as seed_tmp:
        seed_tmp.write("\n".join(hex(s) for s in profile["seeds"]) + "\n")
        seed_file = Path(seed_tmp.name)
    try:
        cmd = [str(tool), "cfg", str(exe), "--max-instructions", str(max_instructions)]
        if profile["seeds"]:
            cmd += ["--seed-file", str(seed_file)]
        cfg_bytes = subprocess.check_output(cmd)
    finally:
        seed_file.unlink(missing_ok=True)

    cfg = json.loads(cfg_bytes)
    if cfg.get("diagnostics") or cfg.get("budget_exhausted"):
        raise RuntimeError(f"CFG failed: diagnostics={len(cfg.get('diagnostics', []))} budget_exhausted={cfg.get('budget_exhausted')}")

    admitted = {int(ins["address"]) for ins in cfg["instructions"]}
    site_set = {
        int(edge["from"])
        for edge in cfg["edges"]
        if edge["to"] is None and edge["kind"] in {"call_indirect", "jump_indirect"}
    }
    sites = [
        {"va": ins["address"], "bytes": ins["bytes"], "text": ins["text"]}
        for ins in cfg["instructions"]
        if ins["address"] in site_set
    ]
    plan = {
        "schema": "win2win.native-breakpoints.v1",
        "image_sha256": profile["sha256"],
        "tool_sha256": sha256_file(tool),
        "profile_sha256": sha256_file(profile_path),
        "cfg_sha256": hashlib.sha256(cfg_bytes).hexdigest(),
        "sites": sites,
    }
    out_plan.parent.mkdir(parents=True, exist_ok=True)
    out_plan.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return plan, admitted


def extract_observed_targets(trace_path: Path, image_sha256: str) -> set[int]:
    targets: set[int] = set()
    image_base = 0
    exec_ranges: list[tuple[int, int]] = []
    for raw_line in trace_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not raw_line.startswith("{"):
            continue
        row = json.loads(raw_line)
        kind = row.get("type")
        if kind == "run":
            if row.get("sha256") and row["sha256"] != image_sha256:
                raise ValueError(f"Trace image SHA-256 mismatch in {trace_path}")
            image_base = int(row.get("image_base", 0))
            exec_ranges = [(int(lo), int(hi)) for lo, hi in row.get("executable_ranges", [])]
        elif kind == "indirect":
            dst = row.get("target") or {}
            va = int(dst.get("preferred_va", 0))
            rva = int(dst.get("rva", va - image_base))
            if va and (not exec_ranges or any(lo <= rva < hi for lo, hi in exec_ranges)):
                targets.add(va)
    return targets


def select_hot_blocks(generated_dir: Path, diagnostics_paths: list[Path], limit: int) -> list[tuple[int, int, int]]:
    counts: Counter[int] = Counter()
    for diag_path in diagnostics_paths:
        for line in diag_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            pc = row.get("guest_pc")
            if isinstance(pc, int) and pc > 0:
                counts[pc] += 1

    if not counts:
        return []

    clusters: list[list[tuple[int, int]]] = []
    for pc, count in sorted(counts.items()):
        if clusters and pc - clusters[-1][-1][0] <= 64:
            clusters[-1].append((pc, count))
        else:
            clusters.append([(pc, count)])
    clusters.sort(key=lambda cl: -sum(c for _, c in cl))

    page_cache: dict[int, dict[int, tuple[bool, int | None]]] = {}

    def parse_page(page_num: int) -> dict[int, tuple[bool, int | None]]:
        if page_num in page_cache:
            return page_cache[page_num]
        page_file = generated_dir / f"code_page_{page_num}.cpp"
        if not page_file.is_file():
            page_cache[page_num] = {}
            return {}
        text = page_file.read_text(encoding="utf-8")
        cases: dict[int, tuple[bool, int | None]] = {}
        parts = re.split(r"case 0x([0-9a-fA-F]+)u:", text)
        for index in range(1, len(parts), 2):
            addr = int(parts[index], 16)
            body = parts[index + 1].split("return true;")[0]
            matches = re.findall(r"s\.eip=(0x[0-9a-fA-F]+u);", body)
            is_branch = ("if(" in body) or ("wr::pop(" in body) or (len(matches) != 1) or ("call" in body)
            nxt = int(matches[0][:-1], 16) if len(matches) == 1 else None
            straight = (not is_branch) and (nxt is not None) and (addr < nxt <= addr + 15) and ((nxt >> 12) == (addr >> 12))
            cases[addr] = (straight, nxt)
        page_cache[page_num] = cases
        return cases

    results: list[tuple[int, int, int]] = []
    for cluster in clusters[:max(limit, 15)]:
        lo, hi = cluster[0][0], cluster[-1][0]
        cases = parse_page(lo >> 12)
        if not cases:
            continue
        in_run: set[int] = set()
        for addr in sorted(cases):
            if addr < lo - 32 or addr > hi + 32 or addr in in_run:
                continue
            cur = addr
            run: list[int] = []
            while cur in cases and len(run) < 16:
                straight, nxt = cases[cur]
                run.append(cur)
                if not straight or nxt is None:
                    break
                cur = nxt
            if len(run) >= 3:
                samples = sum(counts[a] for a in run)
                if samples > 0:
                    results.append((samples, run[0], len(run)))
                    in_run.update(run)

    results.sort(reverse=True)
    return results[:limit]


def seed_batch_command(tool: Path | None, *, win2win: Path | None = None) -> list[str]:
    if tool is not None:
        return [str(tool.resolve(strict=True))]
    if win2win is not None:
        name = "win2win-seed-batch.exe" if sys.platform == "win32" else "win2win-seed-batch"
        sibling = shutil.which(str(win2win.resolve().with_name(name)))
        if sibling:
            return [sibling]
    installed = shutil.which("win2win-seed-batch")
    if installed:
        return [installed]
    return [sys.executable, str(Path(__file__).with_name("compile_seed_batch.py"))]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sweep = sub.add_parser("sweep", help="Run iterative CFG, native capture, and seed validation")
    sweep.add_argument("--tool", type=Path, required=True, help="Path to win2win executable")
    sweep.add_argument("--seed-batch-tool", type=Path, help="Path to win2win-seed-batch executable")
    sweep.add_argument("--exe", type=Path, required=True, help="Path to target x86 PE32 executable")
    sweep.add_argument("--module", type=Path, action="append", default=[], help="Optional translated helper DLLs")
    sweep.add_argument("--profile", type=Path, required=True, help="Path to winrecomp.runtime-profile.v1 JSON")
    sweep.add_argument("--work-dir", type=Path, required=True, help="Working directory for site plans and traces")
    sweep.add_argument("--collector", required=True,
                       help="Native collector command template using {sites} and {out} placeholders")
    sweep.add_argument("--passes", type=int, default=2, help="Maximum iterative sweep passes (default: 2)")
    sweep.add_argument("--max-instructions", type=int, default=1500000)

    hot = sub.add_parser("hot-blocks", help="Recommend straight-line --hot-block entries from live diagnostics")
    hot.add_argument("--generated", type=Path, required=True, help="Path to generated project directory")
    hot.add_argument("--limit", type=int, default=20, help="Maximum hot-block entries to print")
    hot.add_argument("diagnostics", type=Path, nargs="+", help="One or more Win2Win diagnostics JSONL files")

    args = parser.parse_args()

    if args.command == "hot-blocks":
        blocks = select_hot_blocks(args.generated, args.diagnostics, args.limit)
        for samples, entry, length in blocks:
            print(f"--hot-block 0x{entry:08X}  # {length} insns, {samples} samples")
        return 0

    batch_command = seed_batch_command(args.seed_batch_tool, win2win=args.tool)
    image_sha = sha256_file(args.exe)
    profile = load_or_init_profile(args.profile, image_sha)
    save_profile(args.profile, profile)

    for step in range(1, args.passes + 1):
        plan_path = args.work_dir / f"site-plan-pass{step}.json"
        trace_path = args.work_dir / f"trace-pass{step}.jsonl"
        plan, admitted = build_site_plan(args.tool, args.exe, args.profile, profile, plan_path, args.max_instructions)
        print(f"[pass {step}] {len(plan['sites'])} unresolved indirect sites across {len(admitted)} instructions")

        collector_cmd = args.collector.format(sites=str(plan_path), out=str(trace_path))
        subprocess.run(collector_cmd, shell=True, check=True)

        observed = extract_observed_targets(trace_path, image_sha)
        missing = sorted(observed - admitted)
        print(f"[pass {step}] {len(observed)} unique observed targets; {len(missing)} not yet admitted")
        if not missing:
            print(f"[pass {step}] converged with 0 missing targets")
            break

        cand_path = args.work_dir / f"candidates-pass{step}.txt"
        cand_path.write_text("\n".join(f"0x{va:08x}" for va in missing) + "\n", encoding="utf-8")
        out_prof = args.work_dir / f"profile-pass{step}.json"
        report_path = args.work_dir / f"proposal-pass{step}.json"
        ev_dir = args.work_dir / f"evidence-pass{step}"
        validate_cmd = [
            *batch_command,
            "--tool", str(args.tool), "--image", str(args.exe),
            "--profile", str(args.profile), "--candidates", str(cand_path),
            "--evidence-dir", str(ev_dir), "--out-profile", str(out_prof),
            "--report", str(report_path),
        ]
        for mod in args.module:
            validate_cmd += ["--module", str(mod)]
        subprocess.run(validate_cmd, check=True)

        validated = json.loads(out_prof.read_text(encoding="utf-8"))
        before = len(profile["seeds"])
        profile["seeds"] = sorted(set(profile["seeds"]) | {int(s) for s in validated["seeds"]})
        save_profile(args.profile, profile)
        added = len(profile["seeds"]) - before
        print(f"[pass {step}] merged +{added} validated seeds ({before} -> {len(profile['seeds'])})")
        if added == 0:
            break

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
