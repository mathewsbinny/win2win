"""Audit fixed-address publications against indexed PE32 code and retained traces."""

import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct, unpack

import pefile

from export_leaf import read_code, recover
from leaf_decode import IMMEDIATE_STORE_KINDS
from plan_image import has_pc, indexed_functions, load_pcs


PIN_FILES = {"pcs.u32le", "edges.u32le", "switches.u32le"}
U32 = Struct("<I")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def verify_graph(directory, pins):
    if set(pins) != PIN_FILES or any(digest(directory / name) != pins[name] for name in PIN_FILES):
        raise ValueError("full graph does not match the supplied pins")


def section_at(pe, va):
    return pe.get_section_by_rva(va - pe.OPTIONAL_HEADER.ImageBase)


def read_only_bytes(pe, va, size):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    section = section_at(pe, va)
    if section is None or section.Characteristics & 0xa0000000 or not section.Characteristics & 0x40000000:
        return None
    end = section.VirtualAddress + min(section.SizeOfRawData, section.Misc_VirtualSize)
    if rva < section.VirtualAddress or rva + size > end:
        return None
    raw = pe.get_data(rva, size)
    return raw if len(raw) == size else None


def rtti_locator(pe, table_va):
    """Identify a Microsoft PE32 complete-object locator when its linked fields agree."""
    header = read_only_bytes(pe, table_va - 4, 4)
    if header is None:
        return None
    address, = U32.unpack(header)
    raw = read_only_bytes(pe, address, 20)
    if raw is None:
        return None
    signature, offset, constructor_offset, descriptor, hierarchy = unpack("<IIIII", raw)
    name_prefix = read_only_bytes(pe, descriptor + 8, 4)
    # The type descriptor can be writable on Win32. Its name still has to be file-backed.
    if name_prefix is None:
        section = section_at(pe, descriptor + 8)
        if section is None or section.Characteristics & 0x20000000:
            return None
        rva = descriptor + 8 - pe.OPTIONAL_HEADER.ImageBase
        offset_in_section = rva - section.VirtualAddress
        if not 0 <= offset_in_section <= min(section.SizeOfRawData, section.Misc_VirtualSize) - 4:
            return None
        name_prefix = pe.get_data(rva, 4)
    raw = read_only_bytes(pe, hierarchy, 16)
    if signature != 0 or name_prefix not in (b".?AV", b".?AU") or raw is None:
        return None
    hierarchy_signature, _, count, bases = unpack("<IIII", raw)
    if hierarchy_signature != 0 or not 1 <= count <= 1024:
        return None
    entries = read_only_bytes(pe, bases, count * 4)
    if entries is None:
        return None
    first_base, = U32.unpack_from(entries)
    first_descriptor = read_only_bytes(pe, first_base, 4)
    if first_descriptor is None or U32.unpack(first_descriptor)[0] != descriptor:
        return None
    return {"locator_va": address, "object_offset": offset, "constructor_displacement": constructor_offset,
            "type_descriptor_va": descriptor, "hierarchy_va": hierarchy, "base_count": count}


def publication_rows(pe, records, indexed, pcs):
    publications = defaultdict(list)
    seen = set()
    for record in records:
        entry = int(record["entry_va"], 0)
        written = int(record["written_va"], 0)
        if entry in seen or indexed.get(entry) != "admitted" or not has_pc(pcs, entry):
            raise ValueError(f"{entry:#x}: duplicate or missing pinned publication entry")
        seen.add(entry)
        leaf = recover(pe, entry)
        operands = leaf["operand"]
        section = section_at(pe, written)
        if (leaf["kind"] not in IMMEDIATE_STORE_KINDS or operands["width"] != 4
                or operands["value"] != written or section is None):
            raise ValueError(f"{entry:#x}: publication does not match the PE")
        publications[written].append({"entry_va": entry, "field_displacement": operands["offset"], "kind": leaf["kind"],
                                      "original_bytes": leaf["x86_bytes"]})
    return publications


def inspect_publication(pe, address, writers, published_addresses, indexed, pcs, slot_limit):
    section = section_at(pe, address)
    name = section.Name.rstrip(b"\0").decode("ascii", "replace")
    record = {"address_va": address, "section": name, "writers": writers, "slots": []}
    if section.Characteristics & 0x20000000:
        record.update(disposition="executable_address", graph_target=has_pc(pcs, address),
                      index_status=indexed.get(address))
        return record
    if address % 4 or read_only_bytes(pe, address, 4) is None:
        record["disposition"] = "unaligned_or_non_read_only_data"
        return record
    record["rtti"] = rtti_locator(pe, address)
    reason = "slot_budget"
    for slot in range(slot_limit):
        cell = address + slot * 4
        if slot and cell in published_addresses:
            reason = "next_published_address"
            break
        raw = read_only_bytes(pe, cell, 4)
        if raw is None:
            reason = "outside_read_only_storage"
            break
        target, = U32.unpack(raw)
        target_section = section_at(pe, target)
        if target_section is None or not target_section.Characteristics & 0x20000000:
            reason = "cell_is_not_an_executable_address"
            break
        admitted = has_pc(pcs, target)
        status = indexed.get(target)
        if not admitted or status != "admitted":
            reason = "target_lacks_pinned_instruction" if not admitted else "target_lacks_admitted_index_entry"
            record["boundary_target"] = {"slot_va": cell, "target_va": target, "pinned_instruction": admitted,
                                         "index_status": status}
            break
        record["slots"].append({"slot_va": cell, "slot_index": slot, "target_va": target})
    record["disposition"] = "pinned_code_pointer_prefix" if record["slots"] else "no_pinned_code_pointer_prefix"
    record["stop_reason"] = reason
    return record


def archived_target_overlap(path, pe, pcs, targets, boundary_targets):
    """Match already witnessed site-target pairs to slot values, without assigning receiver ownership."""
    hits, boundary_hits, rejected = [], [], []
    if path is None:
        return hits, boundary_hits, rejected
    with path.open(newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            target, source = int(row["target"], 0), int(row["source"], 0)
            if target not in targets and target not in boundary_targets:
                continue
            byte_evidence = [(source, bytes.fromhex(row["source_bytes"])), (target, bytes.fromhex(row["target_bytes"]))]
            try:
                matched = all(expected and read_code(pe, address, len(expected), exact=True) == expected
                              for address, expected in byte_evidence)
            except ValueError:
                matched = False
            if not matched or not has_pc(pcs, source):
                rejected.append({"site_va": source, "target_va": target,
                                 "reason": "archived_bytes_or_source_graph_boundary_differ"})
                continue
            record = {"site_va": source, "target_va": target, "observations": int(row["observations"]),
                      "branch": row["branch"], "static_status": row["static_status"],
                      "source_bytes": row["source_bytes"], "target_bytes": row["target_bytes"],
                      "receiver_ownership": "unproven_by_target_overlap"}
            if target in targets:
                hits.append({**record, "table_slots": targets[target]})
            if target in boundary_targets:
                boundary_hits.append({**record, "boundary_slots": boundary_targets[target]})
    return hits, boundary_hits, rejected


def audit(image, index, graph, publications_file, archive=None, slot_limit=32):
    image_bytes, index_bytes = image.read_bytes(), index.read_bytes()
    image_hash, index_hash = sha256(image_bytes).hexdigest(), sha256(index_bytes).hexdigest()
    publications_raw = publications_file.read_bytes()
    publications = json.loads(publications_raw)
    pins = publications["pinned_graph"]
    if publications["image_sha256"] != image_hash or publications["index_sha256"] != index_hash:
        raise ValueError("publication receipt does not match the input image and index")
    verify_graph(graph, pins)
    archive_hash = digest(archive) if archive else None
    pcs = load_pcs(graph / "pcs.u32le", pins["pcs.u32le"])
    with pefile.PE(data=image_bytes, fast_load=True) as pe:
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
            raise ValueError("expected i386 PE32")
        indexed = {row["preferred_va"]: row["translation_status"]
                   for row in indexed_functions(json.loads(index_bytes), pe, image_hash)}
        written = publication_rows(pe, publications["fixed_image_address_stores"], indexed, pcs)
        records = [inspect_publication(pe, address, writers, written, indexed, pcs, slot_limit)
                   for address, writers in sorted(written.items())]
        targets, boundary_targets = defaultdict(list), defaultdict(list)
        for record in records:
            for slot in record["slots"]:
                targets[slot["target_va"]].append({"table_va": record["address_va"], "slot_va": slot["slot_va"]})
            boundary = record.get("boundary_target")
            if boundary is not None:
                boundary_targets[boundary["target_va"]].append({**boundary, "table_va": record["address_va"]})
        overlap, boundary_overlap, rejected = archived_target_overlap(archive, pe, pcs, targets, boundary_targets)
        review = defaultdict(list)
        for row in boundary_overlap:
            target = row["target_va"]
            if row["branch"] == "call" and indexed.get(target) != "admitted":
                review[target].append(row["site_va"])
    verify_graph(graph, pins)
    if digest(image) != image_hash or digest(index) != index_hash or (archive and digest(archive) != archive_hash):
        raise ValueError("an audit input changed during verification")
    return {
        "schema": "win2win.pointer-publication-audit.v1", "image_sha256": image_hash,
        "index_sha256": index_hash, "graph_pins": pins, "publications_sha256": sha256(publications_raw).hexdigest(),
        "archive_sha256": archive_hash, "slot_limit": slot_limit, "dispositions": dict(Counter(
            row["disposition"] for row in records)),
        "unique_targets_in_prefix": len(targets), "publications": records,
        "archived_target_overlap": overlap, "archived_boundary_target_overlap": boundary_overlap,
        "function_entry_review": [{"target_va": target, "pinned_instruction": has_pc(pcs, target),
                                   "index_status": indexed.get(target), "observed_call_sites": sorted(set(sites))}
                                  for target, sites in sorted(review.items())],
        "rejected_archive_rows": rejected,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "index", "graph", "publications", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--archive", type=Path, help="existing archived indirect-pair CSV")
    parser.add_argument("--slot-limit", type=int, default=32)
    args = parser.parse_args()
    if not 1 <= args.slot_limit <= 128:
        parser.error("--slot-limit must be in [1, 128]")
    try:
        result = audit(args.image, args.index, args.graph, args.publications, args.archive, args.slot_limit)
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(2, f"{error}\n")
    print(f'{len(result["publications"])} distinct addresses, {result["unique_targets_in_prefix"]} indexed '
          f'prefix targets, {len(result["archived_target_overlap"])} byte-checked archived pair overlaps')


if __name__ == "__main__":
    main()
