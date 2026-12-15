"""Explain rejected graph expansion with a read-only condition-code analysis."""

import argparse
from bisect import bisect_left
from collections import deque
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_ESP, X86_REG_SS
import pefile

from export_leaf import read_code
from plan_image import has_pc, load_pcs
from reconstruction_cache import digest
from reconstruction_coverage import GraphEdges, PINNED_KINDS
from verify_graph_export import RECORDS, compare, iter_records, load_manifest, record_delta


UNKNOWN = (None, None, None)  # CF, ZF, OF
FALLTHROUGH = PINNED_KINDS["fallthrough"]
TAKEN = PINNED_KINDS["branch_taken"]
NOT_TAKEN = PINNED_KINDS["branch_not_taken"]
JUMP = PINNED_KINDS["jump_direct"]
CALL = PINNED_KINDS["call_direct"]
CONTINUATION = PINNED_KINDS["call_continuation"]
BRANCHES = (TAKEN, NOT_TAKEN)
SIMPLE_TESTS = {"jb": (0, True), "jae": (0, False), "je": (1, True), "jne": (1, False),
                "jo": (2, True), "jno": (2, False)}
PRESERVES = {"mov", "movzx", "movsx", "lea", "push", "pop", "nop", "xchg", "cld", "std"}


def arithmetic_flags(instruction, flags):
    mnemonic, operands = instruction.mnemonic, instruction.operands
    same_register = (len(operands) == 2 and all(op.type == X86_OP_REG for op in operands)
                     and operands[0].reg == operands[1].reg)
    if same_register and mnemonic in ("xor", "sub", "cmp"):
        return False, True, False
    if mnemonic in ("and", "or", "xor", "test"):
        return False, None, False
    if mnemonic in ("clc", "stc"):
        return mnemonic == "stc", flags[1], flags[2]
    if mnemonic in ("inc", "dec"):
        return flags[0], None, None
    if mnemonic in PRESERVES:
        return flags
    if (mnemonic in ("shl", "sal", "shr", "sar") and len(operands) == 2
            and operands[0].size <= 4 and operands[1].type == X86_OP_IMM
            and operands[1].imm & 31 == 0):
        return flags
    return UNKNOWN


def branch_flags(instruction, flags, taken):
    mnemonic = instruction.mnemonic
    if mnemonic in SIMPLE_TESTS:
        index, sense = SIMPLE_TESTS[mnemonic]
        observed = taken == sense
        if flags[index] is not None and observed != flags[index]:
            return None
        return flags[:index] + (observed,) + flags[index + 1:]
    if mnemonic in ("ja", "jbe"):
        carry, zero, overflow = flags
        if taken == (mnemonic == "ja"):
            return None if carry or zero else (False, False, overflow)
        if carry is False and zero is False:
            return None
        if carry is False:
            return False, True, overflow
        if zero is False:
            return True, False, overflow
    return flags


def transfer(instruction, target, kind, flags):
    if instruction is None:
        return UNKNOWN
    next_pc = instruction.address + instruction.size
    if kind == FALLTHROUGH and target == next_pc:
        return arithmetic_flags(instruction, flags)
    if kind == NOT_TAKEN and target == next_pc:
        return branch_flags(instruction, flags, False)
    operands = instruction.operands
    if len(operands) == 1 and operands[0].type == X86_OP_IMM and (operands[0].imm & 0xffffffff) == target:
        if kind == TAKEN:
            return branch_flags(instruction, flags, True)
        if kind == JUMP and instruction.mnemonic == "jmp":
            return flags
    # Calls, assumed continuations, and indirect transfers carry no flag proof.
    return UNKNOWN


def reach(starts, outgoing, omit=frozenset()):
    paths = dict.fromkeys(starts)
    queue = deque(starts)
    while queue:
        source = queue.popleft()
        for edge in outgoing(source):
            target = edge[1]
            if target not in paths and edge not in omit:
                paths[target] = edge
                queue.append(target)
    return paths


def infer_flags(external, outgoing, instruction_at):
    states = dict.fromkeys(external, UNKNOWN)
    queue = deque(external)
    queued = set(external)
    while queue:
        source = queue.popleft()
        queued.remove(source)
        for _, target, kind in outgoing(source):
            flags = transfer(instruction_at(source), target, kind, states[source])
            if flags is None:
                continue
            former = states.get(target)
            merged = flags if former is None else tuple(a if a == b else None for a, b in zip(former, flags))
            if merged != former:
                states[target] = merged
                if target not in queued:
                    queue.append(target)
                    queued.add(target)
    return states


def walk_path(target, paths):
    result = []
    while (edge := paths[target]) is not None:
        result.append(edge)
        target = edge[0]
    return list(reversed(result))


def describe(instruction):
    return {"pc": instruction.address, "bytes": instruction.bytes.hex(),
            "instruction": f"{instruction.mnemonic} {instruction.op_str}".strip()}


def return_slot_prefix(callee, resume, instruction_at, limit=16):
    """Track only exact word pushes and pops relative to the callee entry ESP."""
    initial = {"kind": "saved-continuation", "address": resume}
    unknown = {"kind": "unknown"}
    stack = {0: initial}
    registers = {}
    pc, esp = callee, 0
    steps = []
    for _ in range(limit):
        insn = instruction_at(pc)
        if (insn is None or insn.mnemonic not in {"push", "pop"} or any(insn.prefix)
                or len(insn.operands) != 1 or insn.operands[0].size != 4):
            break
        op = insn.operands[0]
        before = esp
        track = op.type == X86_OP_REG and op.reg != X86_REG_ESP
        name = insn.reg_name(op.reg) if track else None
        write_offset = None
        if insn.mnemonic == "push":
            if track:
                value = registers.get(op.reg, {"kind": "incoming-register", "register": name})
            elif op.type == X86_OP_IMM:
                value = {"kind": "literal", "value": op.imm & 0xffffffff}
            else:
                break
            esp -= 4
            write_offset = esp
            stack[esp] = value
        elif track:
            registers[op.reg] = stack.get(esp, unknown)
            esp += 4
        elif (op.type == X86_OP_MEM and op.mem.base == X86_REG_ESP and not op.mem.index
              and op.mem.segment in (0, X86_REG_SS) and op.mem.disp % 4 == 0):
            value = stack.get(esp, unknown)
            esp += 4
            # An ESP-based POP destination uses the incremented ESP.
            write_offset = esp + op.mem.disp
            stack[write_offset] = value
        else:
            break
        steps.append({**describe(insn), "esp_before": before, "esp_after": esp,
                      "written_stack_offset": write_offset, "original_slot": stack.get(0, unknown)})
        pc += insn.size
    return {"steps": steps, "next_unmodeled_pc": pc, "original_slot": stack.get(0, unknown)}


def explicit_return_targets(local, edges, ingress, instruction_at):
    returns = [pc for pc in local if (insn := instruction_at(pc)) is not None and insn.mnemonic == "ret" and not any(insn.prefix)]
    incoming = edges.incoming_for(returns)
    witnesses = []
    for pc in sorted(returns):
        predecessors = incoming[pc]
        if pc in ingress or len(predecessors) != 1:
            continue
        predecessor = predecessors[0]
        push = instruction_at(predecessor["site_va"])
        if (predecessor["graph_edge_kind"] != FALLTHROUGH or predecessor["site_va"] not in local
                or push is None or push.mnemonic != "push" or any(push.prefix)
                or push.address + push.size != pc or len(push.operands) != 1):
            continue
        operand = push.operands[0]
        if operand.type == X86_OP_IMM and operand.size == 4:
            witnesses.append({"push": describe(push), "return": describe(instruction_at(pc)),
                              "target": operand.imm & 0xffffffff})
    return {"return_instruction_count": len(returns), "explicit_targets": witnesses}


def inspect_continuation(edge, entry, external, root_walk, external_walk, blockers, cuts,
                         outgoing, edges, ingress, instruction_at):
    source, resume, _ = edge
    call = instruction_at(source)
    if (edge not in outgoing(source) or source not in root_walk or call is None or call.mnemonic != "call"
            or call.address + call.size != resume or len(call.operands) != 1
            or call.operands[0].type != X86_OP_IMM or call.operands[0].size != 4 or any(call.prefix)):
        raise ValueError("requested continuation does not match a reachable direct near call in the trial")
    callee = call.operands[0].imm & 0xffffffff
    if (source, callee, CALL) not in edges.outgoing_for(source):
        raise ValueError("requested call target is absent from the trial graph")

    omit = cuts | {edge}
    after_root = reach([entry], outgoing, omit)
    after_external = reach(external, outgoing, omit)

    def local_edges(pc):
        # Follow retained intraprocedural edges, without entering nested calls.
        return [candidate for candidate in outgoing(pc)
                if candidate[2] in (FALLTHROUGH, TAKEN, NOT_TAKEN, CONTINUATION, JUMP)]

    local = reach([callee], local_edges, cuts)
    return {"call": describe(call), "callee": callee, "continuation": resume, "edge": edge,
            "required_from_trial_root": sorted((blockers & root_walk.keys()) - after_root.keys()),
            "required_from_recorded_ingress": sorted((blockers & external_walk.keys()) - after_external.keys()),
            "unliftable_after_hypothetical_omission_from_root": sorted(blockers & after_root.keys()),
            "unliftable_after_hypothetical_omission_from_ingress": sorted(blockers & after_external.keys()),
            "return_slot_prefix": return_slot_prefix(callee, resume, instruction_at),
            "local_returns": explicit_return_targets(local, edges, ingress, instruction_at)}


def read_ingress_provenance(trial, manifest, external):
    provenance = manifest.get("ingress_provenance")
    if provenance is None:
        return {}, None
    path = trial / "ingress-provenance.u32le"
    layout = RECORDS["edges.u32le"]
    identity = digest(path)
    labels = provenance["kinds"]
    if (identity != provenance["sha256"] or path.stat().st_size != provenance["records"] * layout.size
            or not isinstance(labels, list) or any(not isinstance(label, str) for label in labels)
            or labels != sorted(set(labels))):
        raise ValueError("trial ingress provenance differs from the manifest")
    selected = set(external)
    witnesses = {}
    for target, source, kind in iter_records(path, layout):
        if kind >= len(labels):
            raise ValueError("trial ingress provenance has an unknown kind")
        if target in selected:
            witnesses.setdefault(target, []).append({"source": source, "kind": labels[kind]})
    return witnesses, identity


def ingress_kind(provenance, outside_edges):
    names = {row["kind"] for row in provenance}
    if names & {"explicit_seed", "image_root"}:
        return "graph-root"
    if any(row["source_in_accepted_graph"] for row in outside_edges):
        return "edge-from-accepted-boundary"
    if outside_edges:
        return "edge-from-outside-trial-region"
    if provenance:
        return "discovery-candidate"
    return "unattributed-recorded-ingress"


def attribute_blockers(external, incoming, reachable, blockers, omit, provenance,
                       accepted_boundary, source_predecessors=None):
    if source_predecessors is None:
        source_predecessors = {}
    external_set = set(external)
    candidates = {}
    residual = blockers & reachable
    attributed = set()
    for blocker in sorted(residual):
        forward = {blocker: None}
        queue = deque([blocker])
        while queue:
            target = queue.popleft()
            if target in external_set:
                attributed.add(blocker)
                row = candidates.setdefault(target, {"entry": target, "blockers": []})
                row["blockers"].append(blocker)
                if "example_path" not in row:
                    path = []
                    current = target
                    while (edge := forward[current]) is not None:
                        path.append(edge)
                        current = edge[1]
                    row["example_path"] = path
            for evidence in incoming[target]:
                source = evidence["site_va"]
                edge = (source, target, evidence["graph_edge_kind"])
                if source in reachable and source not in forward and edge not in omit:
                    forward[source] = edge
                    queue.append(source)

    if attributed != residual:
        raise ValueError("residual blockers are missing recorded ingress paths")

    kinds = ("graph-root", "edge-from-accepted-boundary", "edge-from-outside-trial-region",
             "discovery-candidate", "unattributed-recorded-ingress")
    clusters = {}
    defer_candidates = set()
    for target, row in candidates.items():
        sources = provenance.get(target, [])
        outside = []
        for evidence in incoming[target]:
            source = evidence["site_va"]
            if source in incoming:
                continue
            source_is_accepted = accepted_boundary(source)
            source_provenance = provenance.get(source, [])
            source_kinds = {record["kind"] for record in source_provenance}
            previous = source_predecessors.get(source)
            if (not source_is_accepted and previous == [] and "linear_prologue_candidate" in source_kinds
                    and source_kinds <= {"linear_prologue_candidate", "function_candidate"}):
                defer_candidates.add(source)
            outside.append({"source": source, "kind": evidence["graph_edge_kind"],
                            "source_in_accepted_graph": source_is_accepted,
                            "source_provenance": source_provenance,
                            "source_incoming_edge_count": len(previous) if previous is not None else None})
        category = ingress_kind(sources, outside)
        row.update(provenance=sources, outside_edges=outside, attribution=category)
        clusters.setdefault(tuple(row["blockers"]), []).append(target)
    ranked = sorted(candidates.values(), key=lambda row: (
        kinds.index(row["attribution"]), -len(row["blockers"]), row["entry"]))
    return {
        "contributing_ingresses": ranked,
        "trial_prologue_deferral_candidates": sorted(defer_candidates),
        "shared_blocker_sets": [
            {"blockers": list(group), "ingresses": sorted(entries)}
            for group, entries in sorted(clusters.items(), key=lambda item: (
                -len(item[0]), -len(item[1]), item[0]))
        ],
    }


def audit(image_path, pins_path, accepted, trial, gate_path, entry, continuation=None):
    baseline = compare(pins_path, accepted)
    if not baseline["matches"]:
        raise ValueError("accepted graph export failed its pinned comparison")
    old_manifest, new_manifest = load_manifest(accepted), load_manifest(trial)
    old_discovery = old_manifest["discovery"].copy()
    new_discovery = new_manifest["discovery"].copy()
    old_seeds = set(old_discovery.pop("seeds"))
    new_seeds = set(new_discovery.pop("seeds"))
    if (old_manifest["images"] != new_manifest["images"] or old_discovery != new_discovery
            or new_seeds != old_seeds | {entry} or entry in old_seeds):
        raise ValueError("trial must use the accepted discovery profile plus only the requested entry")

    payload = image_path.read_bytes()
    image_hash = sha256(payload).hexdigest()
    gate_bytes = gate_path.read_bytes()
    gate = json.loads(gate_bytes)
    if gate.get("input_sha256") != image_hash or new_manifest["images"][0]["sha256"] != image_hash:
        raise ValueError("the image, trial manifest, and gate report disagree")
    base_sha = baseline["streams"]["pcs.u32le"]["actual"]
    trial_hashes = {name: digest(trial / name) for name in (*RECORDS, "ingress.u32le")}
    ingress = new_manifest["ingress"]
    if trial_hashes["ingress.u32le"] != ingress["sha256"]:
        raise ValueError("trial ingress stream digest differs from the manifest")
    old_pcs = load_pcs(accepted / "pcs.u32le", base_sha)
    new_pcs = load_pcs(trial / "pcs.u32le", trial_hashes["pcs.u32le"])
    potential_ingress = set(load_pcs(trial / "ingress.u32le", ingress["sha256"]))
    if (len(potential_ingress), len(old_pcs), len(new_pcs)) != (
            ingress["records"], gate["prior_boundaries"], gate["trial_boundaries"]):
        raise ValueError("trial ledger sizes differ from the gate report")
    retired = gate["retired_prologue_artifacts"]
    lost = gate["lost_boundaries"]
    lost_or_retired = set(lost) | set(retired)
    delta = record_delta(accepted / "pcs.u32le", trial / "pcs.u32le", RECORDS["pcs.u32le"])
    if (delta["added"] != gate["added_boundaries"] or delta["removed"] != len(lost_or_retired)
            or any(not has_pc(old_pcs, pc) or has_pc(new_pcs, pc) for pc in lost_or_retired)):
        raise ValueError("trial PC changes differ from the gate report")
    if has_pc(old_pcs, entry) or not has_pc(new_pcs, entry):
        raise ValueError("the requested trial root must be newly admitted in the isolated graph")
    blockers = set(gate["unliftable_new_boundaries"])
    if any(not has_pc(new_pcs, pc) or has_pc(old_pcs, pc) for pc in blockers):
        raise ValueError("reported unliftable sites are outside the new graph boundaries")

    pe = pefile.PE(data=payload, fast_load=True)
    if pe.OPTIONAL_HEADER.ImageBase != new_manifest["images"][0]["base"]:
        raise ValueError("analysis requires the original primary image base")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    edges = GraphEdges(trial / "edges.u32le", trial_hashes["edges.u32le"])

    @lru_cache(maxsize=None)
    def new_boundary(pc):
        return pc != 0 and has_pc(new_pcs, pc) and not has_pc(old_pcs, pc)

    @lru_cache(maxsize=None)
    def outgoing(pc):
        return [edge for edge in edges.outgoing_for(pc) if new_boundary(edge[1])]

    @lru_cache(maxsize=None)
    def instruction_at(pc):
        try:
            data = read_code(pe, pc, 15)
        except ValueError:
            return None
        return next(decoder.disasm(data, pc, count=1), None)

    original = reach([entry], outgoing)
    incoming = edges.incoming_for(original)
    external = sorted({entry} | {pc for pc in original if pc in potential_ingress
                                 or any(edge["site_va"] not in original for edge in incoming[pc])})
    states = infer_flags(external, outgoing, instruction_at)
    cuts = {edge for source, flags in states.items() for edge in outgoing(source)
            if edge[2] in BRANCHES and transfer(instruction_at(source), edge[1], edge[2], flags) is None}
    root_walk = reach([entry], outgoing, cuts)
    external_walk = reach(external, outgoing, cuts)
    witnesses = [
        {"edge": edge, "flags": dict(zip(("CF", "ZF", "OF"), states[edge[0]])),
         "branch": describe(instruction_at(edge[0]))}
        for edge in sorted(cuts)
    ]

    overlap = []
    for address in sorted(lost):
        old = instruction_at(address)
        if old is None:
            continue
        first = max(0, bisect_left(new_pcs, address) - 1)
        last = bisect_left(new_pcs, address + old.size)
        candidates = []
        for pc in new_pcs[first:last]:
            other = instruction_at(pc)
            if other and pc + other.size > address:
                candidates.append({**describe(other), "reachable_from_root": pc in root_walk,
                                   "reachable_from_recorded_ingress": pc in external_walk})
        if candidates:
            overlap.append({"pinned_instruction": describe(old), "trial_overlaps": candidates})

    overlaps = {candidate["pc"] for row in overlap for candidate in row["trial_overlaps"]}
    competing_edges = edges.incoming_for(overlaps)
    for row in overlap:
        for candidate in row["trial_overlaps"]:
            candidate["incoming_edges"] = [{
                **record, "source_in_accepted_graph": has_pc(old_pcs, record["site_va"]),
            } for record in competing_edges[candidate["pc"]]]

    retained_predecessors = []
    if lost:
        prior_edges = GraphEdges(accepted / "edges.u32le", baseline["streams"]["edges.u32le"]["actual"],
                                 lost)
        for pc, records in sorted(prior_edges.incoming_for(lost).items()):
            retained = [record for record in records if has_pc(new_pcs, record["site_va"])]
            if retained:
                retained_predecessors.append({"lost_boundary": pc, "accepted_incoming_from_retained_sources": retained})

    residual = sorted(blockers & root_walk.keys())
    continuation_report = None
    if continuation is not None:
        continuation_report = inspect_continuation((*continuation, CONTINUATION), entry, external, root_walk,
                                                   external_walk, blockers, cuts, outgoing, edges,
                                                   potential_ingress, instruction_at)
    outside_sources = {edge["site_va"] for target in external for edge in incoming[target]
                       if edge["site_va"] not in original}
    source_predecessors = edges.incoming_for(outside_sources) if outside_sources else {}
    provenance, provenance_hash = read_ingress_provenance(trial, new_manifest, set(external) | outside_sources)
    if provenance_hash is not None:
        trial_hashes["ingress-provenance.u32le"] = provenance_hash
    omitted_continuation = None if continuation_report is None else continuation_report["edge"]
    omissions = cuts if omitted_continuation is None else cuts | {omitted_continuation}
    residual_walk = external_walk if omitted_continuation is None else reach(external, outgoing, omissions)
    attribution = attribute_blockers(external, incoming, residual_walk.keys(), blockers, omissions,
                                     provenance, lambda pc: has_pc(old_pcs, pc), source_predecessors)
    attribution["hypothetically_omitted_continuation"] = omitted_continuation
    attribution["provenance_available"] = provenance_hash is not None
    return {
        "schema": "win2win.trial-frontier-audit.v1", "entry": entry, "image_sha256": image_hash,
        "accepted_pc_sha256": base_sha, "trial_stream_sha256": trial_hashes,
        "gate_sha256": sha256(gate_bytes).hexdigest(),
        "recorded_external_ingresses": external, "infeasible_branch_records": witnesses,
        "unliftable_reachable_before": len(blockers & original.keys()),
        "unliftable_reachable_after": len(residual),
        "unliftable_reachable_from_recorded_ingress": sorted(blockers & external_walk.keys()),
        "remaining_witness_paths": [{"pc": pc, "path": walk_path(pc, root_walk)} for pc in residual],
        "lost_pinned_overlaps": overlap,
        "lost_boundaries_with_retained_predecessors": retained_predecessors,
        "continuation_hypothesis": continuation_report,
        "residual_ingress_attribution": attribution,
        "scope": "Diagnostic reachability in the new graph region. Recorded ingress starts unknown. "
                 "The analysis stops at accepted boundaries and leaves call continuations in place.",
    }


def continuation_pair(value):
    try:
        source, resume = (int(address, 0) for address in value.split(":"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected CALL_VA:RESUME_VA") from error
    return source, resume


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--accepted", type=Path, required=True, help="export of the accepted pinned graph")
    parser.add_argument("--trial", type=Path, required=True, help="isolated graph export including ingress.u32le")
    parser.add_argument("--gate", type=Path, required=True, help="matching verify-indirect-batch report")
    parser.add_argument("--entry", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--continuation", type=continuation_pair, help="inspect CALL_VA:RESUME_VA")
    args = parser.parse_args()
    try:
        report = audit(args.image, args.pins, args.accepted, args.trial, args.gate, args.entry, args.continuation)
    except (OSError, ValueError, KeyError, TypeError, pefile.PEFormatError) as error:
        parser.exit(2, f"trial frontier audit failed: {error}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
