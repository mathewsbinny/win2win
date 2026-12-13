"""Compare original and rebuilt i386 function bodies as linked PE bytes."""

import argparse
import hashlib
import json
from pathlib import Path
import re

import pefile

from export_leaf import decode_leaf, read_code


def link_symbols(path):
    symbols = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(r"\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]+)\s+f\b", line)
        if match:
            symbol = re.sub(r"^@(leaf_[0-9a-f]+)@\d+$", r"\1", match[1])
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
                    candidate = symbols[name]
                    try:
                        _, _, body = decode_leaf(read_code(rebuilt, candidate, 7))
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
