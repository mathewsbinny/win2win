"""Check a recovered Win32 object's constructor against the original PE32 code."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP, CS_GRP_RET
import pefile

from compare_bytes import RelocationIndex, compare
from compare_pe import compare_relocations
from export_leaf import read_code
from reconstruction_coverage import GraphEdges, PINNED_KINDS
from run_reconstruction_batch import first_difference
from verify_call_frontier import replay

ABI = {"machine": "i386", "calling_convention": "thiscall", "this_register": "ecx",
       "argument_words": 1, "stack_cleanup_bytes": 4, "returns": "this_in_eax"}
GRAPH_FILES = {"edges.u32le", "graph-manifest.json", "ingress-provenance.u32le",
               "ingress.u32le", "pcs.u32le", "switches.u32le"}
# The same object address fits the stack range of tests/conformance.py.
OBJECT = 0x07009000
STACK = 0x07008000
STOP = 0x0BADF00D
NONVOLATILE = {"ebx": 0x12345678, "esi": 0x23456789, "edi": 0x3456789A, "ebp": 0x456789AB}


def digest(data):
    return sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inspect_vtables(pe, symbols):
    targets = set()
    for name, table in symbols.items():
        require(name.startswith(table["class"] + "::") and bool(table["slot_targets"]),
                f"invalid guest vtable symbol: {name}")
        address = table["address"]
        rva = address - pe.OPTIONAL_HEADER.ImageBase
        size = 4 * len(table["slot_targets"])
        section = pe.get_section_by_rva(rva)
        require(address % 4 == 0 and section is not None
                and section.Characteristics & 0x40000000
                and not section.Characteristics & 0xA0000000
                and rva + size <= section.VirtualAddress + min(section.SizeOfRawData, section.Misc_VirtualSize),
                f"guest vtable {name} needs file-backed read-only data at {address:#x}")
        slots = list(unpack(f"<{len(table['slot_targets'])}I", pe.get_data(rva, size)))
        require(slots == table["slot_targets"], f"guest vtable slots differ: {name}")
        targets.update(slots)
    for address in targets:
        read_code(pe, address, 1, exact=True)
    return targets


def inspect_source(pe, record, graph):
    pins = record["graph_pins"]
    require(set(pins) == GRAPH_FILES, "expected all six graph pins")
    for name, expected in pins.items():
        require(digest((graph / name).read_bytes()) == expected, f"graph pin changed: {name}")

    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    relocations = RelocationIndex(pe)
    instructions, ranges, byte_evidence = {}, [], []
    for body in record["bodies"]:
        entry, size = body["entry"], body["bytes"]
        raw = read_code(pe, entry, size, exact=True)
        require(digest(raw) == body["body_sha256"], f"body changed: {entry:#x}")
        ops = list(decoder.disasm(raw, entry))
        require(bool(ops) and sum(op.size for op in ops) == size, "incomplete function decode")
        tail = ops[-1]
        require(tail.address == body["return"] and tail.bytes == bytearray(b"\xc2\x04\x00"),
                "expected a terminal ret 4")
        instructions.update((op.address, op) for op in ops)
        ranges.append({"start": entry, "end": entry + size})
        byte_evidence.append({**body, "relocations": sum(relocations.function_entries(entry, size).values())})

    vtable_symbols = record.get("vtable_symbols", {})
    needed = set(instructions) | inspect_vtables(pe, vtable_symbols)
    pinned = {pc for pc, in iter_unpack("<I", (graph / "pcs.u32le").read_bytes()) if pc in needed}
    require(pinned == needed, "decoded bodies or guest vtables reference an unpinned instruction")
    edges = GraphEdges(graph / "edges.u32le", pins["edges.u32le"])
    call_sites = {call["source"]: call["target"] for call in record["direct_calls"]}
    require(set(call_sites) == {at for at, op in instructions.items() if op.mnemonic == "call"},
            "direct-call record differs from the decoded bodies")
    call_edges = [(at, target, PINNED_KINDS["call_direct"]) for at, target in call_sites.items()]
    require(edges.matching_records(call_edges) == set(call_edges), "a declared call edge is absent")
    size = record["object"]["size"]
    covered, field_writers = set(), {}
    symbol_writers, used_symbols = {}, set()
    for field in record["object"]["fields"]:
        extent = set(range(field["offset"], field["offset"] + field["size"]))
        require(extent and not covered & extent, "object fields are empty or overlap")
        covered.update(extent)
        for site in field["writes"]:
            require(site in instructions and site not in field_writers, "invalid field writer")
            field_writers[site] = (OBJECT + field["offset"], field["size"])
        bindings = field.get("symbol_writes", [])
        if bindings:
            sites = [row["site"] for row in bindings]
            require(field["kind"] == "guest_address" and field["size"] == 4
                    and len(sites) == len(field["writes"]) and set(sites) == set(field["writes"]),
                    f"symbol bindings must cover every guest address write: {field['name']}")
            for binding in bindings:
                symbol = binding["symbol"]
                require(symbol in vtable_symbols, f"unknown guest vtable symbol: {symbol}")
                symbol_writers[binding["site"]] = vtable_symbols[symbol]["address"]
                used_symbols.add(symbol)
    require(used_symbols == vtable_symbols.keys(), "guest vtable symbols require constructor write evidence")
    require(covered == set(range(size)), "object field layout has gaps or extends past the object")
    return ranges, byte_evidence, edges, instructions, field_writers, symbol_writers


def compare_linked_bodies(original, probe, map_file, bodies):
    symbols = {body["probe_symbol"] for body in bodies}
    entries = {}
    for line in map_file.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[1] in symbols and fields[3] == "f":
            name = fields[1]
            require(name not in entries, f"duplicate probe symbol: {name}")
            entries[name] = int(fields[2], 16)
    require(set(entries) == symbols, "probe map is missing recovered function symbols")

    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    original_index = RelocationIndex(original)
    probe_index = RelocationIndex(probe)
    comparisons = []
    for body in bodies:
        address = entries[body["probe_symbol"]]
        raw = read_code(probe, address, 128)
        size = 0
        for op in decoder.disasm(raw, address):
            require(address + size == op.address and not op.group(CS_GRP_JUMP),
                    "probe comparison expects a straight-line function with calls")
            size += op.size
            if op.group(CS_GRP_RET):
                break
        else:
            raise ValueError(f"probe function has no near return at {address:#x}")
        require(op.bytes == bytearray(b"\xc2\x04\x00"), "probe function must use ret 4")
        source = read_code(original, body["entry"], body["bytes"], exact=True)
        rebuilt = raw[:size]
        comparisons.append({"entry": body["entry"], "probe_entry": address,
                            "bytes": compare(source, rebuilt, body["entry"], address, "linked source body"),
                            "relocations": compare_relocations(
                                original_index.function_entries(body["entry"], len(source)),
                                probe_index.function_entries(address, size))})
    return comparisons


def compare_cases(pe, record, probe, evidence):
    ranges, _, edges, instructions, field_writers, symbol_writers = evidence
    entry = record["bodies"][0]["entry"]
    stop = record["bodies"][0]["return"]
    object_size = record["object"]["size"]
    call = {"entry": entry, "return": stop, "target": STOP, "ranges": ranges}
    results, compatibility_cases = [], []
    for case in record["cases"]:
        argument, prefill = case["argument"], case["prefill"]
        padding = 128
        frame = b"\0" * padding + pack("<II", STOP, argument)
        object_input = bytes([prefill]) * object_size
        registers = {**NONVOLATILE, "esp": STACK, "ecx": OBJECT, "eax": 0, "edx": 0, "eflags": 0x202}
        original = replay(pe, call, registers, [(STACK - padding, frame, 0), (OBJECT, object_input, 0)], 128)
        steps = original.instruction_vas
        require(set(steps) <= set(instructions), "original replay used undeclared instructions")
        pairs = set(zip(steps, steps[1:]))
        returns = set()
        for nested in record["direct_calls"]:
            callee_return = next(body["return"] for body in record["bodies"] if body["entry"] == nested["target"])
            require((nested["source"], nested["target"]) in pairs, "original replay skipped declared call")
            require((callee_return, nested["continuation"]) in pairs, "original replay skipped declared return")
            returns.add((callee_return, nested["continuation"]))
        require(all(edges.matching_kinds(pairs - returns).values()), "original replay used an unpinned edge")
        observed = original.observation
        after = observed["registers"]
        expected = {"returns_self": after["eax"] == OBJECT, "stack_balanced": after["esp"] == STACK + 8,
                    "preserves_nonvolatile": all(after[name] == value for name, value in NONVOLATILE.items()),
                    "object": observed["memory"][1]}
        require(all(expected[key] for key in expected if key != "object"), "original violates the ABI record")
        writer_sites = [pc for pc in steps if pc in field_writers]
        object_writes = [row for row in observed["writes"] if OBJECT <= row["address"] < OBJECT + object_size]
        locations = [(row["address"], len(row["after"]) // 2) for row in object_writes]
        require(locations == [field_writers[pc] for pc in writer_sites],
                "original object write order differs from declared fields")
        for pc, write in zip(writer_sites, object_writes, strict=True):
            if pc in symbol_writers:
                require(bytes.fromhex(write["after"]) == pack("<I", symbol_writers[pc]),
                        f"constructor write at {pc:#x} differs from its guest vtable symbol")
        native = subprocess.run([str(probe.resolve()), f"{argument:x}", f"{prefill:x}"],
                                capture_output=True, text=True, timeout=10)
        actual = json.loads(native.stdout) if native.returncode == 0 else {
            "exit_code": native.returncode, "stderr": native.stderr}
        difference = first_difference(expected, actual)
        results.append({**case, "original": expected, "rebuilt_win32": actual, "first_difference": difference,
                        "matched_nested_returns": len(returns), "object_write_count": len(object_writes)})
        compatibility_cases.append({"name": f"{argument:08x}-{prefill:02x}", "args": [argument],
                                    "registers": {**NONVOLATILE, "ecx": OBJECT},
                                    "memory": [{"address": OBJECT, "hex": object_input.hex()}]})
    return results, {"functions": [{"name": record["object"]["name"], "entry": entry,
                                   "cases": compatibility_cases}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("record", "original", "graph", "probe", "probe-map", "report", "compatibility-cases"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    raw_record = args.record.read_bytes()
    record = json.loads(raw_record)
    require(record["schema"] == "win2win.source-recovery-object.v1" and record["abi"] == ABI
            and not record["imports"] and bool(record["cases"]), "unsupported constructor recovery record")
    original = args.original.read_bytes()
    require(digest(original) == record["image_sha256"], "original image digest changed")
    with pefile.PE(data=original, fast_load=True) as pe:
        require((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) == (0x14c, 0x10b), "expected PE32/i386")
        evidence = inspect_source(pe, record, args.graph)
        with pefile.PE(str(args.probe), fast_load=True) as probe:
            require((probe.FILE_HEADER.Machine, probe.OPTIONAL_HEADER.Magic) == (0x14c, 0x10b),
                    "expected a PE32/i386 native probe")
            comparisons = compare_linked_bodies(pe, probe, args.probe_map, record["bodies"])
        results, cases = compare_cases(pe, record, args.probe, evidence)
    case_bytes = (json.dumps(cases, indent=2) + "\n").encode()
    passed = all(row["first_difference"] is None for row in results)
    report = {"schema": "win2win.source-recovery-verification.v1", "behavior_matches": passed,
              "record_sha256": digest(raw_record), "original_sha256": record["image_sha256"],
              "native_probe_sha256": digest(args.probe.read_bytes()),
              "probe_map_sha256": digest(args.probe_map.read_bytes()), "graph_pins": record["graph_pins"],
              "pinned_instructions": len(evidence[3]), "original_bodies": evidence[1],
              "linked_body_comparisons": comparisons, "vtable_symbols": record.get("vtable_symbols", {}),
              "compatibility_cases_sha256": digest(case_bytes),
              "whole_pe_identity": False, "cases": results}
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.compatibility_cases.write_bytes(case_bytes)
    return int(not passed)


if __name__ == "__main__":
    raise SystemExit(main())
