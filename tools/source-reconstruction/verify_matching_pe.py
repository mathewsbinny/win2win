"""Recover x86 leaves and a guarded function, then require exact PE file bytes."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import pefile

from compare_pe import compare
from compare_bytes import link_symbols
from export_leaf import recover as recover_leaf
from export_seh_region import emit, recover


def verify_scopes(tool, original, addresses):
    entry = addresses["_fixture_observe"]
    end = min(va for va in addresses.values() if va > entry)

    def graph(seeds):
        return json.loads(subprocess.check_output(
            [tool, "cfg", original, "--entry", hex(entry), "--max-instructions", "4096",
             *(arg for seed in seeds for arg in ("--seed", hex(seed)))], timeout=60))

    normal = graph(())
    with pefile.PE(str(original), fast_load=True) as pe:
        region = recover(pe, normal, entry, end)
    scopes = region["scope_evidence"]
    rows = scopes["observed_table_prefix"]
    if (scopes["registration"]["kind"] != "inline" or
            [(row["kind"], row["enclosing_scope"]) for row in rows] != [("except", -2), ("finally", 0)]):
        raise ValueError("fixture SEH4 scope nesting differs")
    targets = sorted({address for row in rows for address in row["not_in_normal_cfg"]})
    if len(targets) != 3 or any(row["outside_function_window"] for row in rows):
        raise ValueError("expected the fixture's filter, handler and finally entry outside the normal CFG")
    seeded = graph(targets)
    addresses_after = {row["address"] for row in seeded["instructions"]}
    expected_addresses = set(targets) | {row["address"] for row in normal["instructions"]}
    if seeded["budget_exhausted"] or not expected_addresses <= addresses_after:
        raise ValueError("exception seeds lost normal instructions or did not decode")
    scopes["fixture_seeded_exception_entries"] = targets
    return region, normal, end


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--tool", type=Path, required=True, help="Win2Win executable used for CFG validation")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    original = out / "original" / "fixture.exe"
    rebuilt = out / "rebuilt" / "fixture.exe"
    project = out / "source"
    driver = here / "fixtures/matching_seh_driver.cpp"
    builder = here / "build_win32.py"

    def python(script, *arguments):
        subprocess.run([sys.executable, "-B", script, *arguments], check=True, timeout=120)

    tool = args.tool.resolve()
    python(builder, here / "fixtures/matching_leaves.cpp", here / "fixtures/matching_seh_region.cpp", driver,
           "--out", original, "--map", "--deterministic")
    addresses = link_symbols(original.with_suffix(".map"))
    region, normal, end = verify_scopes(tool, original, addresses)
    python(here / "export_leaf.py", "--input", original,
           "--named-entry", f"fixture_constant={addresses['@fixture_constant@0']:#x}",
           "--named-entry", f"fixture_field={addresses['@fixture_field@4']:#x}",
           "--named-entry", f"fixture_empty_plain={addresses['_fixture_empty_plain']:#x}",
           "--named-entry", f"fixture_empty_zero={addresses['_fixture_empty_zero']:#x}",
           "--named-entry", f"fixture_empty_pop={addresses['_fixture_empty_pop@4']:#x}",
           "--named-entry", f"fixture_store_argument={addresses['@fixture_store_argument@12']:#x}",
           "--named-entry", f"fixture_store_field={addresses['@fixture_store_field@12']:#x}",
           "--named-entry", f"fixture_store_adjusted={addresses['@fixture_store_adjusted@12']:#x}",
           "--named-entry", f"fixture_byte_constant={addresses['@fixture_byte_constant@0']:#x}",
           "--named-entry", f"fixture_byte_zero={addresses['_fixture_byte_zero@4']:#x}",
           "--named-entry", f"fixture_byte_field={addresses['@fixture_byte_field@4']:#x}",
           "--named-entry", f"fixture_shift_stack={addresses['_fixture_shift_stack']:#x}",
           "--named-entry", f"fixture_shift_fields={addresses['@fixture_shift_fields@4']:#x}",
           "--named-entry", f"fixture_field_address={addresses['@fixture_field_address@4']:#x}",
           "--named-entry", f"fixture_stack_pointer={addresses['_fixture_stack_pointer@8']:#x}",
           "--named-entry", f"fixture_field_pointer={addresses['@fixture_field_pointer@4']:#x}",
           "--named-entry", f"fixture_store_byte={addresses['@fixture_store_byte@4']:#x}",
           "--named-entry", f"fixture_store_return_receiver={addresses['@fixture_store_return_receiver@4']:#x}",
           "--named-entry", f"fixture_store_immediate_stack={addresses['_fixture_store_immediate_stack@8']:#x}",
           "--named-entry", f"fixture_atomic_increment={addresses['@fixture_atomic_increment@4']:#x}",
           "--named-entry", f"fixture_boolean_field={addresses['@fixture_boolean_field@4']:#x}",
           "--named-entry", f"fixture_pointer_low_byte={addresses['@fixture_pointer_low_byte@4']:#x}",
           "--named-entry", f"fixture_pointer_signed_word={addresses['_fixture_pointer_signed_word@8']:#x}",
           "--named-entry", f"fixture_pointer_unsigned_word={addresses['_fixture_pointer_unsigned_word']:#x}",
           "--named-entry", f"fixture_publish_range={addresses['@fixture_publish_range@12']:#x}",
           "--named-entry", f"fixture_indexed_dword={addresses['@fixture_indexed_dword@16']:#x}",
           "--named-entry", f"fixture_indexed_address={addresses['@fixture_indexed_address@12']:#x}",
           "--named-entry", f"fixture_copy_overlapping={addresses['@fixture_copy_overlapping@16']:#x}",
           "--named-entry", f"fixture_framed_zero={addresses['_fixture_framed_zero']:#x}",
           "--named-entry", f"fixture_framed_load={addresses['_fixture_framed_load@4']:#x}",
           "--named-entry", f"fixture_stack_sub={addresses['_fixture_stack_sub']:#x}",
           "--named-entry", f"fixture_x87_one={addresses['_fixture_x87_one']:#x}",
           "--named-entry", f"fixture_branch_growth={addresses['_fixture_branch_growth@4']:#x}",
           "--named-entry", f"fixture_branch_signed_byte={addresses['@fixture_branch_signed_byte@4']:#x}",
           "--named-entry", f"fixture_guarded_load={addresses['@fixture_guarded_load@4']:#x}",
           "--named-entry", f"fixture_repeated_fill={addresses['_fixture_repeated_fill']:#x}",
           "--named-entry", f"fixture_ordered_receiver_copy={addresses['@fixture_ordered_receiver_copy@12']:#x}",
           "--named-entry", f"fixture_receiver_bit_select={addresses['@fixture_receiver_bit_select@4']:#x}",
           "--named-entry", f"fixture_framed_sse={addresses['@fixture_framed_sse@12']:#x}",
           "--named-entry", f"fixture_framed_x87={addresses['@fixture_framed_x87@12']:#x}",
           "--named-entry", f"fixture_receiver_masked_load={addresses['@fixture_receiver_masked_load@4']:#x}",
           "--named-entry", f"fixture_receiver_dirty_state={addresses['@fixture_receiver_dirty_state@4']:#x}",
           "--named-entry", f"fixture_stack_boolean={addresses['@fixture_stack_boolean@12']:#x}",
           "--named-entry", f"fixture_stack_order={addresses['@fixture_stack_order@20']:#x}",
           "--named-entry", f"fixture_receiver_compare={addresses['@fixture_receiver_compare@4']:#x}",
           "--named-entry", f"fixture_stack_sse_copy={addresses['_fixture_stack_sse_copy']:#x}",
           "--out", project)
    with pefile.PE(str(original), fast_load=True) as pe:
        relocated_entry = addresses["@fixture_store_relocated@4"]
        try:
            recover_leaf(pe, relocated_entry)
        except ValueError as error:
            if str(error) != f"{relocated_entry:#x}: immediate store intersects a base relocation":
                raise
        else:
            raise ValueError("the leaf exporter accepted a relocated immediate")
    recovered_source = project / "seh_region.cpp"
    recovered_source.write_text(emit("fixture_observe", region), encoding="utf-8")
    (project / "seh-manifest.json").write_text(json.dumps(region, indent=2) + "\n", encoding="utf-8")
    python(builder, project / "leaves.cpp", recovered_source, driver,
           "--out", rebuilt, "--map", "--deterministic")
    rebuilt_region, _, _ = verify_scopes(tool, rebuilt, link_symbols(rebuilt.with_suffix(".map")))

    def body_range(proof):
        return f"{proof['entry_va']:#x}:{proof['end_va'] - proof['entry_va']}"

    python(here / "compare_bytes.py", "--original", original, "--rebuilt", rebuilt,
           "--manifest", project / "source-manifest.json", "--map", rebuilt.with_suffix(".map"),
           "--pair", f"{body_range(region)}:{body_range(rebuilt_region)}",
           "--out", out / "function-comparison.json")
    functions = json.loads((out / "function-comparison.json").read_bytes())["functions"]
    empty_bodies = {row["symbol"]: row["rebuilt_hex"] for row in functions
                    if row["symbol"] and row["symbol"].startswith("fixture_empty_")}
    if empty_bodies != {"fixture_empty_plain": "c3", "fixture_empty_zero": "c20000", "fixture_empty_pop": "c20400"}:
        raise ValueError(f"fixture return encodings changed: {empty_bodies}")
    if [row["base_relocations"] for row in functions] != [
        {"original_count": count, "candidate_count": count, "removed": [], "added": []}
        for count in (*([0] * 46), 4)
    ]:
        raise ValueError("unexpected relocation evidence for the matched fixture functions")
    left, right = original.read_bytes(), rebuilt.read_bytes()
    result = compare(left, right)
    (out / "pe-comparison.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    with pefile.PE(data=left, fast_load=True) as pe:
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        required = ("IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_BASERELOC",
                    "IMAGE_DIRECTORY_ENTRY_TLS", "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG")
        if not all(directory[pefile.DIRECTORY_ENTRY[key]].Size for key in required):
            raise ValueError("fixture image is missing import, relocation, TLS or load configuration evidence")
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"]])
        if pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.SEHandlerCount == 0:
            raise ValueError("fixture image has no registered SafeSEH handlers")
        control = bytearray(left)
        timestamp = pe.DOS_HEADER.e_lfanew + 8
        control[timestamp] ^= 1
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        image_base = pe.OPTIONAL_HEADER.ImageBase
        relocation = next(
            item for block in pe.DIRECTORY_ENTRY_BASERELOC for item in block.entries
            if item.type == 3 and all(
                region["entry_va"] <= image_base + rva < region["end_va"]
                for rva in (item.rva, item.rva ^ 1)
            )
        )
        changed_reloc = bytearray(left)
        offset = relocation.struct.get_file_offset()
        changed_reloc[offset] ^= 1
        filter_va = region["scope_evidence"]["observed_table_prefix"][0]["filter_va"]
        filter_literal = pe.get_offset_from_rva(filter_va - pe.OPTIONAL_HEADER.ImageBase + 14)
    changed_filter = bytearray(left)
    changed_filter[filter_literal] ^= 1
    with pefile.PE(data=bytes(changed_filter), fast_load=True) as pe:
        try:
            recover(pe, normal, region["entry_va"], end)
        except ValueError as error:
            if str(error) != "raised exception and filter predicate disagree":
                raise
        else:
            raise ValueError("SEH exporter accepted a different filter predicate")
    header_only = compare(left, control)
    if (header_only["file"]["first_difference"] != timestamp or
            header_only["file"]["different_file_bytes"] != 1 or
            any(not row["raw_comparison"]["exact"] for row in header_only["sections_by_index"]) or
            header_only["base_relocations"]["added"] or header_only["base_relocations"]["removed"]):
        raise ValueError("PE verifier did not isolate a timestamp-only difference")
    relocation_only = compare(left, changed_reloc)
    if (not relocation_only["headers"]["exact"] or
            relocation_only["file"]["first_difference"] != offset or
            relocation_only["base_relocations"]["removed"] != [(relocation.rva, 3, 1)] or
            relocation_only["base_relocations"]["added"] != [(relocation.rva ^ 1, 3, 1)]):
        raise ValueError("PE verifier did not isolate a relocation-only difference")

    # Changing a relocation table entry leaves the underlying function bytes intact.
    changed_reloc_path = out / "relocation-control.exe"
    changed_reloc_path.write_bytes(changed_reloc)
    relocation_report = out / "function-relocation-control.json"
    python(here / "compare_bytes.py", "--original", original, "--rebuilt", changed_reloc_path,
           "--pair", f"{body_range(region)}:{body_range(region)}", "--out", relocation_report)
    row, = json.loads(relocation_report.read_bytes())["functions"]
    entry_rva = region["entry_va"] - image_base
    if not row["byte_exact"] or row["base_relocations"] != {
        "original_count": 4, "candidate_count": 4,
        "removed": [[relocation.rva - entry_rva, 3, 1]],
        "added": [[(relocation.rva ^ 1) - entry_rva, 3, 1]],
    }:
        raise ValueError("function verifier did not isolate a relocation-only difference")

    expected = "1f2e3d4c fedcba98 32 33 32 33 e12345ab 1 1 1 0"
    observations = {}
    for name, path in (("original", original), ("rebuilt", rebuilt)):
        observations[name] = []
        for _ in range(10):
            process = subprocess.run([path], capture_output=True, text=True, timeout=15, check=True)
            observations[name].append(process.stdout.strip())
    if any(items != [expected] * 10 for items in observations.values()):
        raise ValueError(f"SEH/TLS behavior differs: {observations}")
    (out / "behavior.json").write_text(json.dumps(observations, indent=2) + "\n", encoding="utf-8")
    if not result["file"]["exact"]:
        raise ValueError(f"complete PE files differ: {result['file']}")
    print(f"20 native launches passed. Exact PE, SHA-256 {result['candidate']['sha256']}")


if __name__ == "__main__":
    main()
