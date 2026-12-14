"""Rank bounded x86 leaf shapes on the pinned graph without emitting them."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
import pefile

from export_leaf import read_code
from plan_image import has_pc, indexed_functions, load_pcs, read_verified_ledger
from plan_shared_blockers import verify_graph
from reconstruction_coverage import GraphEdges, PINNED_KINDS


def leaf_shape(decoder, body, entry, instruction_budget, pins, image_range):
    image_base, image_limit = image_range
    end = entry + len(body)
    pending = [entry]
    instructions, occupied, transfers, edges = {}, set(), {}, set()
    while pending:
        pc = pending.pop()
        if pc in instructions:
            continue
        if len(instructions) == instruction_budget:
            return "instruction-budget", None, None
        if not entry <= pc < end:
            return "outside-leaf-window", None, None
        if not has_pc(pins, pc):
            return "unpinned-instruction", None, None
        instruction = next(decoder.disasm(body[pc-entry:], pc, count=1), None)
        if instruction is None:
            return "undecoded-instruction", None, None
        following = pc + instruction.size
        footprint = set(range(pc, following))
        if not footprint.isdisjoint(occupied):
            return "overlapping-instructions", None, None
        occupied.update(footprint)
        instructions[pc] = instruction
        if instruction.mnemonic == "ret":
            edges.add((pc, 0, 18))
            continue
        if (instruction.group(capstone.CS_GRP_CALL) or instruction.group(capstone.CS_GRP_PRIVILEGE)
                or instruction.group(capstone.CS_GRP_INT) or instruction.group(capstone.CS_GRP_RET)
                or instruction.mnemonic in ("ud2", "ud1", "int3", "hlt", "syscall", "sysenter")):
            return "other-control-flow", None, None
        if instruction.group(capstone.CS_GRP_JUMP) or instruction.group(capstone.CS_GRP_BRANCH_RELATIVE):
            operands = instruction.operands
            if len(operands) != 1 or operands[0].type != X86_OP_IMM:
                return "indirect-transfer", None, None
            target = operands[0].imm
            if target < following:
                return "nonforward-transfer", None, None
            transfers[pc] = target
            direct = "jump_direct" if instruction.mnemonic == "jmp" else "branch_taken"
            edges.add((pc, target, PINNED_KINDS[direct]))
            pending.append(target)
            if direct == "jump_direct":
                continue
            edges.add((pc, following, PINNED_KINDS["branch_not_taken"]))
        else:
            edges.add((pc, following, PINNED_KINDS["fallthrough"]))
        pending.append(following)

    order = {pc: ordinal for ordinal, pc in enumerate(sorted(instructions))}
    signature = []
    for pc in order:
        instruction = instructions[pc]
        operands = []
        for operand in instruction.operands:
            if operand.type == X86_OP_REG:
                key = ("register", operand.size, instruction.reg_name(operand.reg))
            elif operand.type == X86_OP_MEM:
                mem = operand.mem
                key = ("memory", operand.size, instruction.reg_name(mem.segment),
                       instruction.reg_name(mem.base), instruction.reg_name(mem.index), mem.scale)
                if not mem.base and not mem.index:
                    key += ("absolute",)
            elif operand.type == X86_OP_IMM:
                if pc in transfers:
                    key = ("branch-target", order[transfers[pc]])
                elif instruction.mnemonic == "ret":
                    key = ("cleanup", operand.imm)
                else:
                    is_va = image_base <= operand.imm < image_limit
                    key = ("image-immediate" if is_va else "integer-immediate", operand.size)
            else:
                key = ("operand", operand.type, operand.size)
            operands.append(key)
        signature.append((instruction.mnemonic, tuple(operands)))
    return "decoded", tuple(signature), edges


def rank(image, functions, verified, pcs, graph, byte_budget, instruction_budget):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    decoder.detail = True
    image_base = image.OPTIONAL_HEADER.ImageBase
    image_limit = image_base + image.OPTIONAL_HEADER.SizeOfImage
    candidates, needed = [], set()
    counts = Counter()
    for index, function in enumerate(functions):
        va = function["preferred_va"]
        if va in verified:
            if function["translation_status"] != "admitted" or not has_pc(pcs, va):
                raise ValueError(f"verified ledger contains an unadmitted entry {va:#x}")
            counts["previously-verified"] += 1
            continue
        if function["translation_status"] != "admitted" or not has_pc(pcs, va):
            counts["needs-entry-evidence"] += 1
            continue
        bound = min(va + byte_budget, functions[index + 1]["preferred_va"] if index + 1 < len(functions) else image_limit)
        try:
            body = read_code(image, va, bound - va)
        except ValueError:
            counts["not-file-backed-executable"] += 1
            continue
        disposition, signature, records = leaf_shape(decoder, body, va, instruction_budget, pcs,
                                                     (image_base, image_limit))
        if disposition != "decoded":
            counts[disposition] += 1
            continue
        candidates.append((va, signature, records))
        needed.update(records)
    if counts["previously-verified"] != len(verified):
        raise ValueError("verified ledger contains entries absent from the function index")
    found = graph.matching_records(needed)
    groups = defaultdict(list)
    for va, signature, records in candidates:
        if records <= found:
            groups[signature].append(va)
            counts["pinned-leaf-candidate"] += 1
        else:
            counts["unpinned-edge"] += 1
    return sorted(groups.items(), key=lambda row: (-len(row[1]), json.dumps(row[0]))), counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "index", "graph", "ledger", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--byte-budget", type=int, default=64)
    parser.add_argument("--instruction-budget", type=int, default=16)
    parser.add_argument("--min-members", type=int, default=2)
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    if min(args.byte_budget, args.instruction_budget, args.min_members, args.limit) < 1:
        parser.error("budgets and report limits must be positive")
    try:
        image_bytes = args.image.read_bytes()
        image_hash = sha256(image_bytes).hexdigest()
        index_bytes = args.index.read_bytes()
        index_hash = sha256(index_bytes).hexdigest()
        graph_spec = json.loads(args.graph.read_bytes())
        directory, pins = Path(graph_spec["directory"]), graph_spec["sha256"]
        verify_graph(directory, pins)
        ledger_bytes = args.ledger.read_bytes()
        if json.loads(ledger_bytes)["graph_pins"] != pins:
            raise ValueError("verified ledger belongs to a different pinned full graph")
        verified, ledger_hash = read_verified_ledger(args.ledger, image_hash, index_hash, pins["pcs.u32le"])
        if ledger_hash != sha256(ledger_bytes).hexdigest():
            raise ValueError("verified body ledger changed while it was read")
        pcs = load_pcs(directory / "pcs.u32le", pins["pcs.u32le"])
        edges = GraphEdges(directory / "edges.u32le", pins["edges.u32le"])
        with pefile.PE(data=image_bytes, fast_load=True) as image:
            if (image.FILE_HEADER.Machine, image.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
                raise ValueError("expected i386 PE32")
            functions = indexed_functions(json.loads(index_bytes), image, image_hash)
            groups, counts = rank(image, functions, verified, pcs, edges, args.byte_budget, args.instruction_budget)
        verify_graph(directory, pins)
        if counts.total() != len(functions):
            raise ValueError("shape census did not classify every indexed entry")
        rows = [dict(instructions=shape, count=len(entries), entries=entries)
                for shape, entries in groups if len(entries) >= args.min_members][:args.limit]
        report = dict(schema="win2win.pinned-leaf-shapes.v1", image_sha256=image_hash, index_sha256=index_hash,
                      graph_pins=pins, verified_ledger_sha256=ledger_hash, indexed_entries=len(functions),
                      byte_budget=args.byte_budget, instruction_budget=args.instruction_budget,
                      disposition_counts=dict(sorted(counts.items())), distinct_pinned_shapes=len(groups),
                      groups=rows)
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")
    print(f'{counts["pinned-leaf-candidate"]:,} pinned candidates, {len(groups):,} shapes, {len(rows):,} ranked groups')


if __name__ == "__main__":
    main()
