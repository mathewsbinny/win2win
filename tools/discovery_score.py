"""Score PE32 fixture discovery against known primary and alternate MAP symbols."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys


MAP_SYMBOL = re.compile(r"^\s*[0-9a-f]+:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{8})\s", re.I | re.M)


def fingerprint(path):
    return sha256(path.read_bytes()).hexdigest()


def score(entries, instructions, primary, alternate):
    return {
        "matched_primary": sorted(name for name, va in primary.items() if va in entries),
        "missed_primary": sorted(name for name, va in primary.items() if va not in entries),
        "recognized_alternate": sorted(name for name, va in alternate.items() if va in entries),
        "missed_alternate": sorted(name for name, va in alternate.items() if va not in entries),
        "decoded_alternate_without_entry": sorted(
            name for name, va in alternate.items() if va in instructions and va not in entries
        ) if instructions is not None else None,
        "unexpected_entries": sorted(entries - set(primary.values()) - set(alternate.values())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "pcrecomp", "image", "map", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--primary", action="append", required=True)
    parser.add_argument("--alternate", action="append", default=[])
    args = parser.parse_args()
    if set(args.primary) & set(args.alternate):
        parser.error("a symbol cannot be both a primary and alternate entry")
    symbols = {}
    requested = set(args.primary + args.alternate)
    for name, va in MAP_SYMBOL.findall(args.map.read_text(encoding="utf-8-sig")):
        if name in requested:
            if name in symbols:
                parser.error(f"duplicate MAP symbol {name}")
            symbols[name] = int(va, 16)
    if requested - symbols.keys() or len(set(symbols.values())) != len(symbols):
        parser.error("the MAP must contain a distinct address for every requested symbol")
    primary = {name: symbols[name] for name in args.primary}
    alternate = {name: symbols[name] for name in args.alternate}
    win = json.loads(subprocess.check_output([args.tool, "cfg", args.image], encoding="utf-8"))
    if win["guest_bits"] != 32 or win["budget_exhausted"] or win["entry"] not in primary.values():
        parser.error("expected a complete-budget PE32 fixture with the known entry point")
    catalog = args.output.with_name(args.output.stem + "-pcrecomp.json")
    subprocess.run(
        [sys.executable, args.pcrecomp / "tools" / "disasm" / "disasm32.py",
         args.image, "--output", catalog],
        check=True,
    )
    pc = json.loads(catalog.read_text(encoding="utf-8"))
    all_addresses = set(symbols.values())
    if any(not pc["code_start"] <= address < pc["code_end"] for address in all_addresses):
        parser.error("a MAP entry lies outside the fixture's executable code")
    report = {
        "schema": "win2win.discovery-score.v1",
        "image_sha256": fingerprint(args.image),
        "map_sha256": fingerprint(args.map),
        "primary": primary,
        "alternate": alternate,
        "win2win": score(set(win["roots"]) | set(win["function_candidates"]),
                        {row["address"] for row in win["instructions"]}, primary, alternate),
        "pcrecomp": score({row["address"] for row in pc["functions"]}, None, primary, alternate),
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
