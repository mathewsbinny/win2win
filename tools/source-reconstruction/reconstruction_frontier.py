"""Rank unresolved constructor dependencies and derive bounded ABI and object-access evidence."""

from bisect import bisect_left
from collections import Counter, deque
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from export_leaf import read_code
from reconstruction_coverage import PINNED_KINDS


def run_cfg(tool, image, entry, budget):
    command = [tool, "cfg", image, "--entry", hex(entry), "--max-instructions", str(budget)]
    scan = subprocess.run(command, capture_output=True, timeout=90)
    if scan.returncode not in (0, 3):
        raise ValueError(f"CFG failed at {entry:#x}: {scan.stderr.decode(errors='replace').strip()}")
    cfg = json.loads(scan.stdout)
    if cfg["entry"] != entry or (scan.returncode == 3 and not cfg["budget_exhausted"]):
        raise ValueError(f"CFG did not produce the requested entry at {entry:#x}")
    return cfg, scan.stdout


def number(operand):
    return int(operand["value_hex"], 16)


def abi_evidence(cfg, entry, limit):
    """Report instruction-backed facts without guessing a complete calling convention."""
    instructions = {row["address"]: row for row in cfg["instructions"] if entry <= row["address"] < limit}
    regions = [block for block in cfg["blocks"] if entry <= block["start"] < limit]
    block_head = {va: block["start"] for block in regions for va in block["instructions"]}
    returns = []
    calls = []
    previous_pushes = []
    previous_end = previous_block = None
    for pc, insn in sorted(instructions.items()):
        operands = insn["operands"]
        block = block_head.get(pc)
        if block is None or block != previous_block or pc != previous_end:
            previous_pushes.clear()
        previous_end = pc + insn["size"]
        previous_block = block
        if insn["mnemonic"] == "push":
            previous_pushes.append({"site_va": pc, "operand": operands[0]})
            continue
        pushes = previous_pushes[::-1] if insn["mnemonic"] == "call" else []
        previous_pushes.clear()
        if insn["mnemonic"] == "ret":
            returns.append({"site_va": pc, "popped_argument_bytes": number(operands[0]) if operands else 0})
        if insn["mnemonic"] != "call":
            continue
        next_pc = pc + insn["size"]
        successor = instructions.get(next_pc, {})
        cleanup = None
        next_ops = successor.get("operands", [])
        if (successor.get("mnemonic") == "add" and len(next_ops) == 2 and
                next_ops[0].get("register") == "esp" and next_ops[1]["kind"] == "immediate"):
            cleanup = number(next_ops[1])
        calls.append({"site_va": pc, "adjacent_pushes_in_argument_order": pushes,
                      "adjacent_caller_stack_adjust_bytes": cleanup})
    return {"observed_returns": returns, "call_sites": calls,
            "complete_abi": None, "scope": "bounded instruction window"}


def object_accesses(cfg, entry, limit):
    """Track direct ECX field accesses along the entry block until ECX is redefined."""
    block = next((row for row in cfg["blocks"] if row["start"] == entry), None)
    if block is None:
        return []
    instructions = {row["address"]: row for row in cfg["instructions"]
                    if entry <= row["address"] < limit}
    aliases = {"ecx"}
    accesses = []
    for pc in block["instructions"]:
        row = instructions.get(pc)
        if row is None or not aliases:
            break
        operands = row["operands"]
        mnemonic = row["mnemonic"]
        if mnemonic not in ("mov", "movzx", "movsx", "cmp", "test", "lea", "push", "nop"):
            break
        for index, operand in enumerate(operands):
            if (operand["kind"] == "memory" and operand["base"] in aliases and operand["index"] == "none"
                    and operand["segment"] not in ("fs", "gs") and mnemonic != "lea"):
                accesses.append({"site_va": pc, "field_offset": operand["displacement"],
                                 "width_bits": operand["width"],
                                 "direction": "write" if mnemonic == "mov" and index == 0 else "read"})
        if mnemonic in ("mov", "movzx", "movsx", "lea") and operands[0]["kind"] == "register":
            destination = operands[0]["register"]
            aliases.discard(destination)
            if destination in ("cl", "ch", "cx"):
                aliases.discard("ecx")
            elif destination in ("al", "ah", "ax", "bl", "bh", "bx", "dl", "dh", "dx",
                                 "di", "si", "bp", "sp"):
                aliases.clear()
            if mnemonic == "mov" and operands[1].get("register") in aliases:
                aliases.add(destination)
    return accesses


def scan_node(tool, image, pe, entry, budget, window, out, pins):
    cfg, raw = run_cfg(tool, image, entry, budget)
    name = f"{entry:08x}.json"
    (out / name).write_bytes(raw)
    limit = entry + window
    selected = {row["address"]: row for row in cfg["instructions"] if entry <= row["address"] < limit}
    for va, row in selected.items():
        data = bytes.fromhex(row["bytes"])
        if read_code(pe, va, len(data), exact=True) != data:
            raise ValueError(f"{va:#x}: dependency CFG differs from source image")
    edges = [edge for edge in cfg["edges"] if edge["from"] in selected and
             (edge["kind"].startswith("call") or edge["kind"] == "jump_direct")]
    return {"entry_va": entry, "window_end_va": limit, "cfg": name, "budget_exhausted": cfg["budget_exhausted"],
            "instruction_vas": sorted(selected), "not_in_pinned_pcs": [va for va in sorted(selected)
                if pins is not None and (bisect_left(pins, va) == len(pins) or pins[bisect_left(pins, va)] != va)],
            "dispatch_edges": edges, "abi": abi_evidence(cfg, entry, limit),
            "entry_ecx_accesses": object_accesses(cfg, entry, limit)}


def verify_slot(pe, row):
    rva = row["slot_va"] - pe.OPTIONAL_HEADER.ImageBase
    if pe.get_data(rva, 4) != (row["target_va"] or 0).to_bytes(4, "little"):
        raise ValueError(f"{row['slot_va']:#x}: initializer slot differs from the original image")


def checkpoint_start(directory, digest, slots, pe):
    project_data = (directory / "project-manifest.json").read_bytes()
    promotion_data = (directory / "promotion.json").read_bytes()
    project = json.loads(project_data)
    promotion = json.loads(promotion_data)
    if (project["original_image_sha256"] != digest or
            promotion.get("schema") != "win2win.checkpoint-promotion.v1" or
            promotion.get("promoted") is not True):
        raise ValueError("dependency frontier requires a promoted checkpoint for the original image")
    builds = promotion["builds"]
    if len(builds) != 2 or builds[0] != builds[1]:
        raise ValueError("checkpoint promotion did not produce two matching builds")
    frontier = project["first_unresolved_initializer"]
    if frontier is None:
        index = len(slots)
        expected_target = 0
    else:
        index = next((i for i, row in enumerate(slots) if row["slot_va"] == frontier["slot_va"]), None)
        if index is None or slots[index]["target_va"] != frontier["target_va"]:
            raise ValueError("checkpoint frontier does not match the initializer table")
        expected_target = frontier["target_va"]
    targets = [row["target_va"] for row in slots[:index] if row["target_va"] is not None]
    if project["verified_ordered_cpp_prefix"] != targets:
        raise ValueError("checkpoint prefix does not match the initializer table")
    for row in slots[:index + 1]:
        verify_slot(pe, row)
    launches = promotion["launches"]
    if ({row["build"] for row in launches} != {"first", "repeat"} or any(
            row["exit_code"] != 64 or row["observed"]["first_unresolved_initializer"] != expected_target or
            (frontier is None and (row["observed"].get("crt_state") != 2
                                   or row["observed"].get("startup_lock_released") is not True))
            for row in launches)):
        raise ValueError("native checkpoint launches did not reach the declared frontier")
    return index, {"project_manifest_sha256": sha256(project_data).hexdigest(),
                   "promotion_sha256": sha256(promotion_data).hexdigest(),
                   "verified_non_null_slots": len(targets)}


def build_frontier(tool, image, pe, digest, manifest_path, verified_kinds, out, pcs, graph_edges,
                   *, depth=2, max_nodes=12, budget=512, window=96, lookahead=0, checkpoint=None):
    if min(max_nodes, budget, window) < 1 or min(lookahead, depth) < 0:
        raise ValueError("invalid dependency frontier limits")
    data = manifest_path.read_bytes()
    manifest = json.loads(data)
    if manifest["image_sha256"] != digest:
        raise ValueError("dependency table and original image differ")
    slots = manifest["ordered_slots"]
    checkpoint_evidence = None
    if checkpoint is not None:
        first_open, checkpoint_evidence = checkpoint_start(checkpoint, digest, slots, pe)
        slots = slots[first_open:]
    known = {"null", *verified_kinds}
    unresolved = [row for row in slots if row["kind"] not in known]
    first = unresolved[0] if unresolved else None
    uses = Counter((row[key], key) for row in unresolved
                   for key in ("constructor_va", "cleanup_va", "callback_va") if row.get(key) is not None)
    ranked = [{"target_va": va, "role": role, "dependent_slots": count}
              for (va, role), count in sorted(uses.items(), key=lambda pair: (-pair[1], pair[0]))]
    # Walk the actual blocked prefix while reserving room for shared callees.
    todo = deque([(first["target_va"], 0)] if first else [])
    scanned = {}
    out.mkdir()
    # Adjacent wrappers often expose shared callees even when the classifier
    # has no pattern for the wrapper. Reserve space for dependency scans.
    slot_calls = {}
    for row in unresolved[:min(lookahead, max(1, max_nodes // 2))]:
        verify_slot(pe, row)
        va = row["target_va"]
        if va not in scanned:
            scanned[va] = scan_node(tool, image, pe, va, budget, window, out, pcs)
        slot_calls[row["slot_va"]] = scanned[va]["dispatch_edges"]
    expanded = set()
    prefix_limit = max(1, max_nodes // 2)
    while todo:
        target, level = todo[0]
        if target not in scanned and len(scanned) >= prefix_limit:
            break
        todo.popleft()
        if target in expanded:
            continue
        expanded.add(target)
        if target not in scanned:
            scanned[target] = scan_node(tool, image, pe, target, budget, window, out, pcs)
        node = scanned[target]
        if level < depth:
            todo.extend((edge["to"], level + 1) for edge in node["dispatch_edges"]
                        if edge["to"] is not None and edge["kind"] in ("call_direct", "jump_direct"))
    call_slots = {}
    for slot, edges in slot_calls.items():
        for edge in edges:
            if edge["kind"] == "call_direct" and edge["to"] is not None:
                call_slots.setdefault(edge["to"], set()).add(slot)
    shared = [{"target_va": va, "slot_vas": sorted(call_slots[va]), "dependent_slots": len(call_slots[va])}
              for va in sorted(call_slots, key=lambda va: (-len(call_slots[va]), va)) if len(call_slots[va]) > 1]
    for item in shared + ranked:
        va = item["target_va"]
        if len(scanned) >= max_nodes:
            break
        if va not in scanned:
            scanned[va] = scan_node(tool, image, pe, va, budget, window, out, pcs)
    if graph_edges is not None:
        wanted = {(edge["from"], edge["to"], PINNED_KINDS[edge["kind"]])
                  for node in scanned.values() for edge in node["dispatch_edges"]
                  if edge["to"] is not None and edge["kind"] in PINNED_KINDS}
        found = graph_edges.matching_records(wanted)
        for node in scanned.values():
            for edge in node["dispatch_edges"]:
                if edge["to"] is not None and edge["kind"] in PINNED_KINDS:
                    edge["pinned"] = (edge["from"], edge["to"], PINNED_KINDS[edge["kind"]]) in found
        for item in shared:
            item["pinned_slot_vas"] = [slot for slot in item["slot_vas"] if any(
                edge["to"] == item["target_va"] and edge["kind"] == "call_direct" and edge["pinned"]
                for edge in slot_calls[slot])]
    return {"image_sha256": digest, "initializer_manifest_sha256": sha256(data).hexdigest(),
            "fixture_verified_kinds": sorted(verified_kinds), "first_unresolved_slot": first,
            "checkpoint": checkpoint_evidence, "unresolved_slot_count": len(unresolved),
            "ranked_dependencies": ranked, "scanned": list(scanned.values()),
            "lookahead_slot_vas": list(slot_calls), "lookahead_shared_direct_calls": shared,
            "unscanned_prefix_targets": sorted({target for target, _ in todo} - scanned.keys()),
            "limits": {"depth": depth, "max_nodes": max_nodes, "instructions_per_cfg": budget,
                       "window_bytes": window, "lookahead_slots": lookahead}}
