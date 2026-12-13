"""Inventory source reconstruction across a SHA-bound i386 function index."""

import argparse
from array import array
from bisect import bisect_left
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

import pefile

from export_leaf import emit, recover


def load_pcs(path, expected_hash):
    if path is None:
        return None
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_hash.lower():
        raise ValueError("graph instruction-address hash does not match the supplied pin")
    pcs = array("I")
    if pcs.itemsize != 4 or not data or len(data) % 4:
        raise ValueError("expected a nonempty little-endian u32 instruction-address stream")
    pcs.frombytes(data)
    if sys.byteorder != "little":
        pcs.byteswap()
    if any(current >= following for current, following in zip(pcs, memoryview(pcs)[1:])):
        raise ValueError("graph instruction addresses are not strictly increasing")
    return pcs


def indexed_functions(index, pe, image_hash):
    base = pe.OPTIONAL_HEADER.ImageBase
    size = pe.OPTIONAL_HEADER.SizeOfImage
    if (index.get("schema"), index.get("image_sha256"), index.get("preferred_image_base"),
            index.get("image_size")) != ("win2win.function-index.v1", image_hash, base, size):
        raise ValueError("function index identity does not match the local PE")
    functions = sorted(index["functions"], key=lambda row: row["preferred_va"])
    if index.get("function_count") != len(functions):
        raise ValueError("function index row count does not match its declared count")
    previous = base - 1
    for row in functions:
        entry = row["preferred_va"]
        if not previous < entry < base + size or row["rva"] != entry - base:
            raise ValueError(f"invalid or duplicate indexed entry {entry:#x}")
        previous = entry
    return functions


def has_pc(pcs, entry):
    offset = bisect_left(pcs, entry)
    return offset < len(pcs) and pcs[offset] == entry


def plan(pe, functions, pcs):
    dispositions, candidates = [], []
    entry_set = {row["preferred_va"] for row in functions}
    for function in functions:
        entry = function["preferred_va"]
        status = function["translation_status"]
        row = {"original_va": entry, "index_status": status}
        if pcs is not None:
            row["graph_entry_admitted"] = has_pc(pcs, entry)
        if status != "admitted" or row.get("graph_entry_admitted") is False:
            row["source_status"] = "needs-entry-evidence"
        else:
            try:
                routine = recover(pe, entry)
            except ValueError as error:
                row.update(source_status="unsupported-source", reason=str(error))
            else:
                size = len(bytes.fromhex(routine["x86_bytes"]))
                end = entry + size
                if any(interior in entry_set for interior in range(entry + 1, end)):
                    row["source_status"] = "overlapping-index-entry"
                elif pcs is not None and not has_pc(pcs, end - 1):
                    row["source_status"] = "missing-return-boundary"
                else:
                    row.update(source_status="source-ready", kind=routine["kind"], size=size)
                    candidates.append(routine)
        dispositions.append(row)
    return dispositions, candidates


def image_layout(pe):
    optional = pe.OPTIONAL_HEADER
    return {
        "preferred_base": optional.ImageBase,
        "size_of_image": optional.SizeOfImage,
        "entry_point_va": optional.ImageBase + optional.AddressOfEntryPoint,
        "sections": [{"name": section.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                      "rva": section.VirtualAddress, "virtual_size": section.Misc_VirtualSize,
                      "file_offset": section.PointerToRawData, "file_size": section.SizeOfRawData,
                      "characteristics": section.Characteristics} for section in pe.sections],
        "directories": [{"name": directory.name, "address": directory.VirtualAddress,
                         "size": directory.Size, "address_kind":
                         "file-offset" if index == 4 else "rva"}
                        for index, directory in enumerate(optional.DATA_DIRECTORY)
                        if directory.VirtualAddress or directory.Size],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--graph-pcs", type=Path)
    parser.add_argument("--graph-pcs-sha256")
    parser.add_argument("--out", required=True, type=Path, help="new output directory")
    parser.add_argument("--batch-size", type=int, default=0,
                        help="emit Win32 replay projects for source-ready leaves in batches of this size")
    args = parser.parse_args()
    if bool(args.graph_pcs) != bool(args.graph_pcs_sha256):
        parser.error("--graph-pcs and --graph-pcs-sha256 must be provided together")
    if args.batch_size < 0 or args.batch_size > 256:
        parser.error("--batch-size must be between 0 and 256")
    try:
        image, index_input = args.input.read_bytes(), args.index.read_bytes()
        image_hash = hashlib.sha256(image).hexdigest()
        index = json.loads(index_input)
        pcs = load_pcs(args.graph_pcs, args.graph_pcs_sha256)
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            functions = indexed_functions(index, pe, image_hash)
            layout = image_layout(pe)
            dispositions, candidates = plan(pe, functions, pcs)
        args.out.mkdir(parents=True, exist_ok=False)
        batches = []
        if args.batch_size:
            for offset in range(0, len(candidates), args.batch_size):
                name = f"leaves-{len(batches) + 1:04d}"
                batch = candidates[offset:offset + args.batch_size]
                emit(args.out / name, batch, image_hash)
                batches.append({"project": name, "routines": len(batch)})
        counts = dict(Counter(row["source_status"] for row in dispositions))
        report = {"schema": "win2win.win32-source-plan.v1", "image_sha256": image_hash,
                  "index_sha256": hashlib.sha256(index_input).hexdigest(),
                  "graph_pcs_sha256": args.graph_pcs_sha256, "image": layout,
                  "indexed_entries": len(dispositions), "source_status_counts": counts,
                  "batches": batches, "functions": dispositions}
        (args.out / "source-plan.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")
    print(f'{len(candidates):,}/{len(dispositions):,} indexed entries source-ready; {len(batches)} projects')


if __name__ == "__main__":
    main()
