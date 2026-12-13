"""Export audited BFBC2 x86 leaf routines as a self-contained Win32 source project."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct

import pefile


IMAGE_SHA = "c603f686b2ea9cc7ec84e8548fddf3b2e8e0be5a62f3f4860148e543906b0162"
LEAVES = (
    ("fixed_value", 0x875550, bytes.fromhex("b825000000 c3")),
    ("FieldReader::read", 0x40EDB0, bytes.fromhex("8b4138 c3")),
    ("LookupTable::expand", 0xC80130, bytes.fromhex(
        "55 8bec 83e4f0 83ec08 56 57 8b7d0c 83c7ff 782b 8b5510 8b7508 "
        "8da42400000000 0fb706 0f28440120 0d0000003f 0f2902 89420c "
        "83c210 83c602 83ef01 79e2 5f 5e 8be5 5d c20c00")),
)


def inspect_game(game):
    image = game.read_bytes()
    if hashlib.sha256(image).hexdigest() != IMAGE_SHA:
        raise ValueError("BFBC2 image does not match the audited build")
    with pefile.PE(data=image, fast_load=True) as pe:
        if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
            raise ValueError("expected i386 PE32")
        base = pe.OPTIONAL_HEADER.ImageBase
        for name, entry, expected in LEAVES:
            rva = entry - base
            section = pe.get_section_by_rva(rva)
            if (section is None or not section.Characteristics & 0x20000000
                    or pe.get_data(rva, len(expected)) != expected):
                raise ValueError(f"audited instructions changed for {name} at {entry:#x}")
        return image, base, pe.OPTIONAL_HEADER.get_field_absolute_offset("AddressOfEntryPoint")


def write_project(out, image_data, emit_lift_input):
    image, base, entry_field = image_data
    templates = Path(__file__).resolve().parent
    out.mkdir(parents=True, exist_ok=False)
    for name in ("build_win32.py", "main.cpp", "leaves.hpp", "leaves.cpp"):
        shutil.copyfile(templates / name, out / name)
    manifest = {
        "schema": "win2win.win32-source.v1",
        "original_sha256": IMAGE_SHA,
        "machine": "i386",
        "sources": ["leaves.cpp", "main.cpp"],
        "routines": [
            {"name": name, "original_va": hex(entry), "x86_bytes": code.hex(),
             "method": "audited-source-template"}
            for name, entry, code in LEAVES
        ],
    }
    if emit_lift_input:
        lift_input = bytearray(image)
        struct.pack_into("<I", lift_input, entry_field, LEAVES[0][1] - base)
        name = "BFBC2Game-leaf-input.exe"
        (out / name).write_bytes(lift_input)
        manifest["x64_lift_input"] = {
            "path": name, "sha256": hashlib.sha256(lift_input).hexdigest(),
            "changed_pe_field": "AddressOfEntryPoint",
        }
    (out / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--game", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new project directory")
    parser.add_argument("--emit-lift-input", action="store_true",
                        help="also write a private BFBC2 PE copy for x64 differential replay")
    args = parser.parse_args()
    try:
        write_project(args.out, inspect_game(args.game), args.emit_lift_input)
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")
    print(args.out / "source-manifest.json")


if __name__ == "__main__":
    main()
