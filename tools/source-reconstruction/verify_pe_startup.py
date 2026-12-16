"""Compare original and rebuilt Win32 PE startup from fresh process launches."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
import pefile

from export_call_chain import read_imports, read_relocations


def run(*command, **options):
    return subprocess.run(command, check=True, timeout=120, **options)


def symbols(path):
    return {name: int(value, 16) for name, value in re.findall(
        r"^\s+[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{8})\s",
        path.read_text(), re.M)}


def graph(tool, image, entries):
    seeds = [argument for entry in sorted(set(entries)) for argument in ("--seed", hex(entry))]
    return json.loads(run(tool, "cfg", image, "--entry-only", *seeds, "--max-instructions", "4096",
                          capture_output=True).stdout)


def function_body(cfg, entry):
    by_address = {row["address"]: row for row in cfg["instructions"]}
    by_source = {}
    for edge in cfg["edges"]:
        by_source.setdefault(edge["from"], []).append(edge)
    todo, seen = [entry], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        if pc not in by_address:
            raise ValueError(f"{pc:#x}: missing function instruction")
        seen.add(pc)
        edges = by_source.get(pc, [])
        if any(edge["kind"] == "call_import" and edge["detail"].lower() == "kernel32.dll!exitprocess"
               for edge in edges):
            continue
        if any(edge["kind"] in ("jump_indirect", "call_indirect", "stop") for edge in edges):
            raise ValueError(f"{pc:#x}: independent graph contains an unresolved or stopped path")
        todo.extend(edge["to"] for edge in edges if edge["kind"] in
                    ("fallthrough", "branch_taken", "branch_not_taken", "call_continuation", "jump_direct")
                    and edge["to"] is not None)
    return [by_address[pc] for pc in sorted(seen)]


def bytes_of(rows):
    return bytes.fromhex("".join(row["bytes"] for row in rows))


def relocations_for(pe, rows):
    base = pe.OPTIONAL_HEADER.ImageBase
    result = []
    imports = read_imports(pe)
    for rva, kind in read_relocations(pe):
        va = base + rva
        for row in rows:
            if row["address"] <= va < row["address"] + row["size"]:
                value = pe.get_dword_at_rva(rva) if kind == 3 else None
                imported = imports.get(value)
                result.append({"rva": rva, "type": kind, "linked_value": value,
                               "import": b"!".join(imported).decode("ascii") if imported and imported[1] else None})
                break
    return result


def inspect(original, rebuilt, manifest, tool):
    names = symbols(rebuilt.with_suffix(".map"))
    pairs = []
    for routine in manifest["routines"]:
        address = routine["original_va"]
        name = "_recovered_pe_entry" if address == manifest["entry_va"] else f"_fn_{address:08x}"
        if routine.get("convention") == "stdcall":
            name += f"@{routine['arity'] * 4}"
        pairs.append((routine, names[name]))
    for slot, callback in enumerate(manifest["tls_callbacks"]):
        name, = (symbol for symbol in names if symbol.startswith(f"?initialize_{slot}@@"))
        pairs.append((callback, names[name]))
    original_graph = graph(tool, original, [routine["original_va"] for routine, _ in pairs])
    rebuilt_graph = graph(tool, rebuilt, [candidate for _, candidate in pairs])
    if original_graph["entry"] != manifest["entry_va"] or rebuilt_graph["entry"] != names["_recovered_pe_entry"]:
        raise ValueError("the declared entries differ from the real PE entries")
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    graph_edges = {(edge["from"], edge["to"], edge["kind"], edge["detail"].lower())
                   for edge in original_graph["edges"]}
    graph_bytes = {row["address"]: row["bytes"] for row in original_graph["instructions"]}
    result = []
    with pefile.PE(str(original), fast_load=True) as before, pefile.PE(str(rebuilt), fast_load=True) as after:
        for routine, candidate in pairs:
            old, new = function_body(original_graph, routine["original_va"]), function_body(rebuilt_graph, candidate)
            reported = bytes.fromhex(routine["x86_bytes"])
            if bytes_of(old) != reported:
                raise ValueError(f"{routine['original_va']:#x}: recovered bytes differ from independent graph")
            for row in routine.get("instructions", ()):
                if graph_bytes.get(row["va"]) != row["bytes"]:
                    raise ValueError("decoded instruction fails the graph boundary check")
            for edge in routine.get("edges", ()):
                pc, target, kind = edge["from"], edge["to"], edge["kind"]
                if kind == "iat":
                    valid = (pc, None, "call_import", "kernel32.dll!" + edge["symbol"].lower()) in graph_edges
                elif kind == "call":
                    valid = (pc, target, "call_direct", "") in graph_edges
                else:
                    valid = any((pc, target, category, "") in graph_edges for category in
                                ("fallthrough", "branch_taken", "branch_not_taken", "call_continuation",
                                 "jump_direct", "jump"))
                if not valid:
                    raise ValueError(f"{pc:#x}: recovered edge differs from independent graph")
            for row in new:
                data = bytes.fromhex(row["bytes"])
                decoded = next(decoder.disasm(data, row["address"], count=1), None)
                if decoded is None or decoded.size != len(data):
                    raise ValueError("rebuilt instruction is not independently decodable")
            before_bytes, after_bytes = bytes_of(old), bytes_of(new)
            result.append({"original_va": routine["original_va"], "rebuilt_va": candidate,
                           "original_bytes": before_bytes.hex(), "rebuilt_bytes": after_bytes.hex(),
                           "exact": before_bytes == after_bytes,
                           "original_code_relocations": relocations_for(before, old),
                           "rebuilt_code_relocations": relocations_for(after, new)})
        images = {}
        for name, pe in (("original", before), ("rebuilt", after)):
            cells = read_relocations(pe)
            images[name] = {"base": pe.OPTIONAL_HEADER.ImageBase, "entry": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                            "counts_by_type": dict(Counter(kind for _, kind in cells)), "records": cells}
        original_sites = set(images["original"]["records"])
        rebuilt_sites = set(images["rebuilt"]["records"])
        images["changed_sites"] = {"removed": sorted(original_sites - rebuilt_sites),
                                   "added": sorted(rebuilt_sites - original_sites)}
    original_data, rebuilt_data = original.read_bytes(), rebuilt.read_bytes()
    return {"functions": result, "relocations": images,
            "whole_pe": {"exact": original_data == rebuilt_data,
                         "original_sha256": hashlib.sha256(original_data).hexdigest(),
                         "rebuilt_sha256": hashlib.sha256(rebuilt_data).hexdigest()}}


def check_rejection(original, manifest, exporter, out, name, instruction, source_byte, expected):
    row = next(row for routine in manifest["routines"] for row in routine.get("instructions", ())
               if row["bytes"] == instruction)
    malformed = bytearray(original.read_bytes())
    with pefile.PE(data=bytes(malformed), fast_load=True) as pe:
        offset = pe.get_offset_from_rva(row["va"] - pe.OPTIONAL_HEADER.ImageBase)
    malformed[offset + len(instruction) // 2 - 1] = source_byte
    negative = out / f"{name}.exe"
    negative.write_bytes(malformed)
    project = out / f"{name}-project"
    rejected = subprocess.run([sys.executable, exporter, "--input", negative, "--pe-entry", "--out", project],
                              capture_output=True, text=True, timeout=30)
    if rejected.returncode != 1 or expected not in rejected.stderr or project.exists():
        raise ValueError(f"{name} was not rejected before emission: {rejected.stderr}")
    return rejected.stderr.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    original = out / "original.exe"
    builder = here / "build_win32.py"
    exporter = here / "export_call_chain.py"
    run(sys.executable, builder, here / "fixtures/pe_startup.cpp", "--out", original, "--map",
        "--entry-symbol", "fixture_start")
    project = out / "reconstructed"
    run(sys.executable, exporter, "--input", original, "--pe-entry", "--out", project, "--build")
    manifest = json.loads((project / "source-manifest.json").read_bytes())
    if hashlib.sha256(original.read_bytes()).hexdigest() != manifest["image_sha256"]:
        raise ValueError("source manifest is for a different original")
    rebuilt = project / "program.exe"
    rebased = out / "rebased.exe"
    env = os.environ | {"LINK": "/BASE:0x00600000"}
    run(sys.executable, builder, *(project / name for name in manifest["sources"]), "--out", rebased,
        "--map", "--entry-symbol", "recovered_pe_entry", env=env)
    reports = {name: inspect(original, exe, manifest, args.tool)
               for name, exe in (("rebuilt", rebuilt), ("rebased", rebased))}
    if reports["rebased"]["relocations"]["rebuilt"]["base"] != 0x00600000:
        raise ValueError("rebase control did not use the requested preferred address")
    behavior = {}
    for name, image in (("original", original), ("rebuilt", rebuilt), ("rebased", rebased)):
        behavior[name] = [subprocess.run([image], cwd=out, timeout=10).returncode for _ in range(10)]
    if any(codes != [36] * 10 for codes in behavior.values()):
        raise ValueError(f"startup behavior differs: {behavior}")
    entry, = (row for row in manifest["routines"] if row["original_va"] == manifest["entry_va"])
    if not any(edge["kind"] == "flow" and edge["to"] < entry["original_va"] <= edge["from"]
               for edge in entry["edges"]):
        raise ValueError("fixture did not exercise the backward entry handoff")
    cases = (("wrong-cleanup", "83c404", 8, "not proved caller cleanup"),
             ("wrong-restore", "5f", 0x5e, "register restore does not match"),
             ("undersized-output", "8d45f8", 0xfc, "two consecutive dwords"))
    rejected = {name: check_rejection(original, manifest, exporter, out, name, saved_bytes, new_byte, reason)
                for name, saved_bytes, new_byte, reason in cases}
    (out / "verification.json").write_text(json.dumps({"behavior": behavior, "images": reports,
                                                       "negative": rejected},
                                                       indent=2) + "\n")


if __name__ == "__main__":
    main()
