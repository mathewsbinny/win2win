"""Inventory source reconstruction across a SHA-bound i386 function index."""

import argparse
from array import array
from bisect import bisect_left
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from functools import partial
from pathlib import Path
import subprocess
import sys

import pefile

from export_leaf import recover
from leaf_emit import emit, fixed_data_operands, validate_fixed_fixture_base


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


def read_verified_ledger(path, image_hash, index_hash, pc_hash):
    payload = path.read_bytes()
    ledger = json.loads(payload)
    if (ledger.get("schema"), ledger.get("image_sha256"), ledger.get("index_sha256"),
            ledger.get("graph_pins", {}).get("pcs.u32le")) != (
            "win2win.verified-body-ledger.v1", image_hash, index_hash, pc_hash.lower()):
        raise ValueError("verified ledger identity does not match the image, index and graph PC pin")
    entries = ledger["verified_body_entries"]
    if (not isinstance(entries, list) or any(type(entry) is not int for entry in entries)
            or entries != sorted(set(entries))
            or ledger.get("verified_body_count") != len(entries)):
        raise ValueError("verified ledger entries must be a sorted list of unique addresses")
    return set(entries), hashlib.sha256(payload).hexdigest()


def plan(pe, functions, pcs, *, verified=frozenset(), allow_fixed_addresses=False):
    dispositions, candidates = [], []
    entry_set = {row["preferred_va"] for row in functions}
    for function in functions:
        entry = function["preferred_va"]
        status = function["translation_status"]
        row = {"original_va": entry, "index_status": status}
        if pcs is not None:
            row["graph_entry_admitted"] = has_pc(pcs, entry)
        if entry in verified:
            if status != "admitted" or row.get("graph_entry_admitted") is not True:
                raise ValueError(f"verified ledger includes an entry outside the admitted graph: {entry:#x}")
            row["source_status"] = "verified-body"
        elif status != "admitted" or row.get("graph_entry_admitted") is False:
            row["source_status"] = "needs-entry-evidence"
        else:
            try:
                routine = recover(pe, entry, allow_fixed_addresses=allow_fixed_addresses)
            except ValueError as error:
                row.update(source_status="unsupported-source", reason=str(error))
            else:
                size = len(bytes.fromhex(routine["x86_bytes"]))
                end = entry + size
                if any(interior in entry_set for interior in range(entry + 1, end)):
                    row["source_status"] = "overlapping-index-entry"
                elif pcs is not None and not all(has_pc(pcs, at) for at in routine.get("return_vas", [routine["return_va"]])):
                    row["source_status"] = "missing-return-boundary"
                else:
                    row.update(source_status="source-ready", kind=routine["kind"], size=size,
                               stack_bytes=routine["stack_bytes"])
                    candidates.append(routine)
        dispositions.append(row)
    if verified - entry_set:
        raise ValueError("verified ledger contains addresses absent from the function index")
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



def verify_replay_batch(batch, output, original):
    tools = Path(__file__).resolve().parent
    project = output / batch["project"]
    rebuilt = project / "replay.exe"
    report = project / "byte-comparison.json"
    log = project / "verification.log"
    build = [sys.executable, "-B", str(tools / "build_win32.py"),
             str(project / "leaves.cpp"), str(project / "main.cpp"),
             "--out", str(rebuilt), "--map", "--deterministic"]
    if "fixed_data_fixture_base" in batch:
        build.extend(("--fixed-base", hex(batch["fixed_data_fixture_base"])))
    compare = [sys.executable, "-B", str(tools / "compare_bytes.py"), "--original", str(original),
               "--rebuilt", str(rebuilt), "--manifest", str(project / "source-manifest.json"),
               "--map", str(rebuilt.with_suffix(".map")), "--out", str(report)]
    with log.open("w", encoding="utf-8") as stream:
        for argv, valid_codes in ((build, (0,)), (compare, (0, 1))):
            stream.write(json.dumps(argv) + "\n")
            stream.flush()
            outcome = subprocess.run(argv, stdout=stream, stderr=subprocess.STDOUT, timeout=180)
            if outcome.returncode not in valid_codes:
                raise ValueError(f"Replay command exited {outcome.returncode}; see {log}")
    payload = report.read_bytes()
    counts = json.loads(payload)
    total = sum(counts[key] for key in ("exact", "different", "unresolved"))
    if total != batch["routines"]:
        raise ValueError(f"Replay comparison omitted indexed routines: {report}")
    return {**batch, "report": report.relative_to(output).as_posix(),
            "report_sha256": hashlib.sha256(payload).hexdigest(),
            **{key: counts[key] for key in ("exact", "different", "unresolved")}}


def verify_replay_batches(output, original, plan):
    verify = partial(verify_replay_batch, output=output, original=original)
    with ThreadPoolExecutor(max_workers=3) as pool:
        batches = list(pool.map(verify, plan["batches"]))
    counts = {key: sum(batch[key] for batch in batches) for key in ("exact", "different", "unresolved")}
    return {
        "schema": "win2win.win32-batch-comparison.v1",
        "image_sha256": plan["image_sha256"],
        "index_sha256": plan["index_sha256"],
        "graph_pcs_sha256": plan["graph_pcs_sha256"],
        "indexed_entries": plan["indexed_entries"],
        "source_status_counts": plan["source_status_counts"],
        "linked_functions": sum(counts.values()),
        "byte_comparison": counts,
        "batches": batches,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--graph-pcs", type=Path)
    parser.add_argument("--graph-pcs-sha256")
    parser.add_argument("--verified-ledger", type=Path,
                        help="reuse a merged body ledger and omit those entries from new replay projects")
    parser.add_argument("--allow-fixed-addresses", action="store_true",
                        help="include opt-in fixed-address leaves from relocation-stripped input images")
    parser.add_argument("--fixed-data-fixture-base", type=lambda value: int(value, 0),
                        help="map fixed-address replay data in batches that use absolute operands")
    parser.add_argument("--out", required=True, type=Path, help="new output directory")
    parser.add_argument("--batch-size", type=int, default=0,
                        help="emit Win32 replay projects for source-ready leaves in batches of this size")
    parser.add_argument("--verify-linked", action="store_true",
                        help="compile each emitted batch with an MSVC x86 environment and compare linked bodies")
    args = parser.parse_args()
    if bool(args.graph_pcs) != bool(args.graph_pcs_sha256):
        parser.error("--graph-pcs and --graph-pcs-sha256 must be provided together")
    if args.verified_ledger and not args.graph_pcs:
        parser.error("--verified-ledger requires the graph PC stream and its SHA-256 pin")
    if args.batch_size < 0 or args.batch_size > 256:
        parser.error("--batch-size must be between 0 and 256")
    if args.verify_linked and not args.batch_size:
        parser.error("--verify-linked requires --batch-size")
    fixture_base = args.fixed_data_fixture_base
    if fixture_base is not None and (not args.allow_fixed_addresses or not args.batch_size):
        parser.error("--fixed-data-fixture-base requires --allow-fixed-addresses and --batch-size")
    try:
        if fixture_base is not None:
            validate_fixed_fixture_base(fixture_base)
        image, index_input = args.input.read_bytes(), args.index.read_bytes()
        image_hash = hashlib.sha256(image).hexdigest()
        index_hash = hashlib.sha256(index_input).hexdigest()
        index = json.loads(index_input)
        pcs = load_pcs(args.graph_pcs, args.graph_pcs_sha256)
        verified, ledger_hash = (read_verified_ledger(args.verified_ledger, image_hash, index_hash,
                                                     args.graph_pcs_sha256)
                                 if args.verified_ledger else (frozenset(), None))
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            functions = indexed_functions(index, pe, image_hash)
            layout = image_layout(pe)
            dispositions, candidates = plan(pe, functions, pcs, verified=verified,
                                            allow_fixed_addresses=args.allow_fixed_addresses)
        if fixture_base is not None and any(op["target_va"] <= fixture_base for op in
                                           fixed_data_operands(candidates, include_published_pointers=True)):
            raise ValueError("the fixed-data fixture base must precede its absolute data targets")
        args.out.mkdir(parents=True, exist_ok=False)
        batches = []
        if args.batch_size:
            for offset in range(0, len(candidates), args.batch_size):
                name = f"leaves-{len(batches) + 1:04d}"
                batch = candidates[offset:offset + args.batch_size]
                project = {"project": name, "routines": len(batch)}
                if fixture_base is not None and fixed_data_operands(batch, include_published_pointers=True):
                    project["fixed_data_fixture_base"] = fixture_base
                emit(args.out / name, batch, image_hash,
                     fixed_data_fixture_base=project.get("fixed_data_fixture_base"))
                batches.append(project)
        counts = dict(Counter(row["source_status"] for row in dispositions))
        report = {"schema": "win2win.win32-source-plan.v1", "image_sha256": image_hash,
                  "index_sha256": index_hash,
                  "graph_pcs_sha256": args.graph_pcs_sha256, "image": layout,
                  "indexed_entries": len(dispositions), "source_status_counts": counts,
                  "batches": batches, "functions": dispositions}
        if ledger_hash is not None:
            report["verified_ledger_sha256"] = ledger_hash
        (args.out / "source-plan.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.verify_linked:
            comparison = verify_replay_batches(args.out.resolve(), args.input.resolve(), report)
            if (args.graph_pcs is not None
                    and hashlib.sha256(args.graph_pcs.read_bytes()).hexdigest() != args.graph_pcs_sha256.lower()):
                raise ValueError("graph instruction-address hash changed during replay verification")
            (args.out / "batch-comparison.json").write_text(
                json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
            counts = comparison["byte_comparison"]
            print(f'{counts["exact"]:,} byte-exact, {counts["different"]:,} different, '
                  f'{counts["unresolved"]:,} unresolved')
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")
    print(f'{len(candidates):,}/{len(dispositions):,} indexed entries source-ready; {len(batches)} projects')


if __name__ == "__main__":
    main()
