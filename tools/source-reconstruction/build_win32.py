"""Build a supplied reconstruction and its replay driver as a Win32 PE."""
import argparse
from pathlib import Path
import re
import struct
import subprocess


def pe_kind(path):
    image = path.read_bytes()
    if len(image) < 64 or image[:2] != b"MZ":
        raise ValueError("expected an MZ executable")
    pe, = struct.unpack_from("<I", image, 0x3c)
    if pe + 26 > len(image) or image[pe:pe + 4] != b"PE\0\0":
        raise ValueError("invalid PE header")
    return struct.unpack_from("<H", image, pe + 4)[0], struct.unpack_from("<H", image, pe + 24)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="+", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--map", action="store_true", help="emit a linker map with Win32 function addresses")
    parser.add_argument("--entry-symbol", help="use a custom Win32 PE entry instead of the CRT startup")
    parser.add_argument("--deterministic", action="store_true", help="link without a wall-clock PE timestamp")
    parser.add_argument("--fixed-base", type=lambda value: int(value, 0),
                        help="link a fixture PE at the supplied preferred base without base relocations")
    args = parser.parse_args()
    output = args.out.resolve()
    sources = [str(path.resolve(strict=True)) for path in args.sources]
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        parser.error("use a new executable path")
    link_flags = ["/MACHINE:X86"]
    if args.fixed_base is not None:
        if not 0x10000 <= args.fixed_base < 0x80000000 or args.fixed_base % 0x10000:
            parser.error("--fixed-base must be a 64 KiB-aligned Win32 image address")
        link_flags.extend([f"/BASE:{args.fixed_base:#x}", "/FIXED", "/DYNAMICBASE:NO"])
    if args.deterministic:
        link_flags.extend(("/Brepro", "/INCREMENTAL:NO"))
    if args.entry_symbol:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", args.entry_symbol):
            parser.error("invalid entry symbol")
        link_flags.extend(["/ENTRY:" + args.entry_symbol, "/SUBSYSTEM:CONSOLE", "kernel32.lib"])
    if args.map:
        map_file = output.with_suffix(".map")
        if map_file.exists():
            parser.error("use a new linker map path")
        link_flags.extend(["/MAP:" + str(map_file), "/OPT:NOICF", "/OPT:NOREF"])
        if not args.deterministic:
            link_flags.append("/INCREMENTAL:NO")
    subprocess.run(["cl.exe", "/nologo", "/MD", "/O2", "/EHsc", "/std:c++20",
                    *sources, "/Fe:" + str(output), "/link", *link_flags],
                   cwd=output.parent, check=True)
    if pe_kind(output) != (0x14c, 0x10b):
        raise ValueError("MSVC did not emit i386 PE32")
    print(output)


if __name__ == "__main__":
    main()
