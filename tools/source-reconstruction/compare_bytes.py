"""Compare original and rebuilt i386 function bodies as linked PE bytes."""

import argparse
from bisect import bisect_left
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

import pefile

from compare_pe import base_relocations, compare_relocations
from export_leaf import read_code
from leaf_decode import (
    CONDITIONAL_SCALAR_KIND, NULL_GUARDED_POINTER_KIND, REPEATED_FILL_KIND,
    FRAMED_SSE_TRANSFER_KIND, REALIGNED_X87_COPY_KIND, RECEIVER_BIT_SELECT_KIND, RECEIVER_BYTE_BIT_KIND,
    RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND, STACK_BOOL_KIND, ORDERED_STACK_RECEIVER_KIND,
    RECEIVER_COMPARE_KIND, RECIPROCAL_DIFFERENCE_KIND,
    ORDERED_RECEIVER_COPY_KIND,
    FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, X87_CONSTANT_KIND,
    FIELD_TYPES, FIXED_ADDRESS_LOAD_KIND, FIXED_DESCRIPTOR_STORE_KIND, FIXED_STACK_STORE_KIND, INDEXED_ADDRESS_KIND, INDEXED_RECEIVER_KIND, INLINE_DESCRIPTOR_KIND,
    INTERLEAVED_PAIR_KIND, NARROW_POINTER_LOAD_KIND, PAIR_STORE_KIND, POINTER_PUBLICATION_KIND, RECEIVER_FIELDS_INIT_KIND, ARGUMENT_INIT_KIND,
    SCALAR_ADD_KIND, SCALED_RECEIVER_ADD_KIND, SCALED_UPDATE_KIND, SOURCE_READ_LIMIT, STACK_COMPARE_KIND, STACK_DWORD_COPY_KIND, STACK_REMAINDER_KIND,
    STACK_SLOT_KIND, STACK_SWAP_KIND, STACK_SSE_COPY_KIND, STACK_TRANSFER_KIND, STATE_LEAF_KINDS, X87_LOAD_KIND,
    decode_source_leaf,
)


def link_symbols(path):
    symbols = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(r"\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]+)\s+f\b", line)
        if match:
            symbol = re.sub(r"^[@_](leaf_[0-9a-f]+)(?:@\d+)?$", r"\1", match[1])
            address = int(match[2], 16)
            if symbol in symbols and symbols[symbol] != address:
                raise ValueError(f"ambiguous linker symbol {symbol}")
            symbols[symbol] = address
    return symbols


def compare(original, rebuilt, original_va, candidate_va, name):
    difference = next((i for i, (left, right) in enumerate(zip(original, rebuilt)) if left != right), None)
    if difference is None and len(original) != len(rebuilt):
        difference = min(len(original), len(rebuilt))
    return {
        "symbol": name,
        "original_va": hex(original_va),
        "rebuilt_va": hex(candidate_va),
        "original_size": len(original),
        "rebuilt_size": len(rebuilt),
        "byte_exact": difference is None,
        "first_different_offset": difference,
        "original_hex": original.hex(),
        "rebuilt_hex": rebuilt.hex(),
    }


class RelocationIndex:
    def __init__(self, pe):
        self.image_base = pe.OPTIONAL_HEADER.ImageBase
        self.counts = base_relocations(pe)
        self.positions = sorted(self.counts)

    def function_entries(self, entry_va, size):
        entry_rva = entry_va - self.image_base
        first = bisect_left(self.positions, (entry_rva, 0))
        end = bisect_left(self.positions, (entry_rva + size, 0), lo=first)
        return Counter({(rva - entry_rva, kind): self.counts[rva, kind]
                        for rva, kind in self.positions[first:end]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path)
    parser.add_argument("--rebuilt", required=True, type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--map", type=Path)
    parser.add_argument("--pair", action="append", default=[], metavar="ORIGINAL_VA:SIZE:REBUILT_VA:SIZE",
                        help="independently bounded function bodies; repeat as needed")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if bool(args.manifest) != bool(args.map) or not (args.pair or args.manifest):
        parser.error("provide --manifest and --map together, one or more --pair values, or both")
    try:
        original_image, rebuilt_image = args.original.read_bytes(), args.rebuilt.read_bytes()
        original_hash = hashlib.sha256(original_image).hexdigest()
        rows = []
        with pefile.PE(data=original_image, fast_load=True) as original, \
                pefile.PE(data=rebuilt_image, fast_load=True) as rebuilt:
            for pe in (original, rebuilt):
                if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                    raise ValueError("expected two i386 PE32 files")
            original_relocations = RelocationIndex(original)
            rebuilt_relocations = RelocationIndex(rebuilt)
            if args.manifest:
                manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
                if manifest["original_sha256"] != original_hash:
                    raise ValueError("manifest and original PE hashes differ")
                symbols = link_symbols(args.map)
                for routine in manifest["routines"]:
                    name = routine["symbol"]
                    entry = int(routine["original_va"], 16)
                    reference = bytes.fromhex(routine["x86_bytes"])
                    if read_code(original, entry, len(reference), exact=True) != reference:
                        raise ValueError(f"manifest bytes differ at {entry:#x}")
                    stack_bytes = routine.get("stack_bytes", 0)
                    kind = routine["kind"]
                    uses_register = kind in FIELD_TYPES or kind in STATE_LEAF_KINDS or kind in (
                        NULL_GUARDED_POINTER_KIND, RECEIVER_COMPARE_KIND, ORDERED_RECEIVER_COPY_KIND,
                        FRAMED_SSE_TRANSFER_KIND, REALIGNED_X87_COPY_KIND, RECEIVER_BIT_SELECT_KIND, RECEIVER_BYTE_BIT_KIND,
                        RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND, ORDERED_STACK_RECEIVER_KIND,
                        INDEXED_ADDRESS_KIND, INDEXED_RECEIVER_KIND, PAIR_STORE_KIND, POINTER_PUBLICATION_KIND,
                        FIXED_DESCRIPTOR_STORE_KIND, INLINE_DESCRIPTOR_KIND, INTERLEAVED_PAIR_KIND, RECEIVER_FIELDS_INIT_KIND, ARGUMENT_INIT_KIND, SCALED_RECEIVER_ADD_KIND,
                        "return_ecx", "store_ecx_to_stack_pointer", "store_adjusted_ecx_to_stack_pointer",
                        "store_stack_value_to_field", "subtract_shift_fields", "field_address",
                        "dereference_field_pointer", "store_immediate_field", "store_immediate_return_receiver")
                    if uses_register:
                        decoration = f"@{name}@{stack_bytes + (8 if stack_bytes else 4)}"
                    elif (kind == STACK_TRANSFER_KIND or (kind == STACK_DWORD_COPY_KIND and routine["operand"]["receiver"])
                          or (kind == STACK_BOOL_KIND and routine["operand"]["receiver"])
                          or (kind == CONDITIONAL_SCALAR_KIND and routine["operand"]["receiver"])
                          or (kind == RECIPROCAL_DIFFERENCE_KIND and routine["operand"]["source"] == "receiver")
                          or (kind == SCALAR_SUBTRACT_KIND and routine["operand"]["receiver"])
                          or (kind == SCALAR_ADD_KIND and routine["operand"]["field"] is not None)
                          or (kind == X87_LOAD_KIND and routine["operand"]["receiver"])
                          or (kind == NARROW_POINTER_LOAD_KIND and not routine["operand"]["stack_slot"])):
                        decoration = f"@{name}@{stack_bytes + (8 if stack_bytes else 4)}"
                    elif stack_bytes:
                        decoration = f"_{name}@{stack_bytes}"
                    elif kind in (STACK_BOOL_KIND, CONDITIONAL_SCALAR_KIND, REPEATED_FILL_KIND, RECIPROCAL_DIFFERENCE_KIND, FIXED_ADDRESS_LOAD_KIND, FIXED_STACK_STORE_KIND, STACK_DWORD_COPY_KIND, NARROW_POINTER_LOAD_KIND, X87_LOAD_KIND, X87_CONSTANT_KIND, FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, SCALAR_ADD_KIND, SCALED_UPDATE_KIND, STACK_COMPARE_KIND, STACK_REMAINDER_KIND, STACK_SLOT_KIND, STACK_SWAP_KIND, "empty", "return_stack_argument", "subtract_shift_stack", "dereference_stack_pointer",
                                  STACK_SSE_COPY_KIND, "store_immediate_stack_pointer"):
                        decoration = f"_{name}"
                    else:
                        decoration = f"@{name}@0"
                    candidate = symbols[name] if name in symbols else symbols[decoration]
                    try:
                        _, _, body, _ = decode_source_leaf(read_code(rebuilt, candidate, max(SOURCE_READ_LIMIT, len(reference))))
                    except ValueError as error:
                        rows.append({"symbol": name, "original_va": hex(entry), "rebuilt_va": hex(candidate),
                                     "byte_exact": None, "reason": str(error)})
                        continue
                    rows.append(compare(reference, body, entry, candidate, name))
            for pair in args.pair:
                entry, size, candidate, candidate_size = (int(field, 0) for field in pair.split(":"))
                original_bytes = read_code(original, entry, size, exact=True)
                rebuilt_bytes = read_code(rebuilt, candidate, candidate_size, exact=True)
                rows.append(compare(original_bytes, rebuilt_bytes, entry, candidate, None))
        for row in rows:
            if row["byte_exact"] is None:
                row["base_relocations"] = None
                continue
            reference_entries = original_relocations.function_entries(
                int(row["original_va"], 16), row["original_size"])
            candidate_entries = rebuilt_relocations.function_entries(
                int(row["rebuilt_va"], 16), row["rebuilt_size"])
            row["base_relocations"] = compare_relocations(reference_entries, candidate_entries)
        if not rows:
            raise ValueError("no functions to compare")
        proof = {"schema": "win2win.win32-byte-comparison.v1",
                 "original_sha256": original_hash,
                 "rebuilt_sha256": hashlib.sha256(rebuilt_image).hexdigest(),
                 "exact": sum(row["byte_exact"] is True for row in rows),
                 "different": sum(row["byte_exact"] is False for row in rows),
                 "unresolved": sum(row["byte_exact"] is None for row in rows),
                 "functions": rows}
        with args.out.open("x", encoding="utf-8") as report:
            json.dump(proof, report, indent=2)
            report.write("\n")
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(2, f"{error}\n")
    print(f'{proof["exact"]}/{len(rows)} byte-exact; {proof["different"]} different; '
          f'{proof["unresolved"]} unresolved')
    return int(proof["exact"] != len(rows))


if __name__ == "__main__":
    raise SystemExit(main())
