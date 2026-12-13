"""Recover C++ for selected i386 leaf functions and optionally compile a replay PE."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import pefile


def decode_leaf(code):
    # mov eax, imm32; ret
    if len(code) >= 6 and code[0] == 0xb8 and code[5] == 0xc3:
        return "constant", struct.unpack_from("<I", code, 1)[0], code[:6]
    # mov eax, [ecx + disp8]; ret, or the disp32 form
    if len(code) >= 4 and code[:2] == b"\x8b\x41" and code[3] == 0xc3:
        return "field", struct.unpack_from("<b", code, 2)[0], code[:4]
    if len(code) >= 7 and code[:2] == b"\x8b\x81" and code[6] == 0xc3:
        return "field", struct.unpack_from("<i", code, 2)[0], code[:7]
    if code.startswith(b"\x8b\x01\xc3"):
        return "field", 0, code[:3]
    raise ValueError("unsupported leaf instruction sequence")


def read_code(pe, entry, size, *, exact=False):
    if size <= 0:
        raise ValueError('function body size must be positive')
    rva = entry - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    if section is None or not section.Characteristics & 0x20000000:
        raise ValueError(f"{entry:#x}: entry is outside an executable section")
    offset = rva - section.VirtualAddress
    if not 0 <= offset < section.SizeOfRawData:
        raise ValueError(f"{entry:#x}: entry has no file-backed instructions")
    remaining = section.SizeOfRawData - offset
    data = pe.get_data(rva, min(size, remaining))
    if exact and len(data) != size:
        raise ValueError(f"{entry:#x}: body extends beyond file-backed instructions")
    return data


def recover(pe, entry):
    code = read_code(pe, entry, 7)
    try:
        kind, operand, code = decode_leaf(code)
    except ValueError as error:
        raise ValueError(f"{entry:#x}: {error}") from error
    return {"original_va": f"{entry:#x}", "symbol": f"leaf_{entry:08x}",
            "kind": kind, "operand": operand, "x86_bytes": code.hex()}


def emit(out, routines, digest):
    declarations = ['#pragma once', '#include <cstdint>', '']
    bodies = ['#include "leaves.hpp"', '#include <cstring>', '']
    replay = [
        '#include "leaves.hpp"', '#include <charconv>', '#include <cstdio>',
        '#include <cstring>', '#include <string_view>', '',
        'static_assert(sizeof(void*) == 4, "Compile this replay as Win32");', '',
        'int main(int argc, char** argv) {',
        '    if (argc != 3) return 2;',
        '    const std::string_view symbol = argv[1];',
        '    const std::string_view input = argv[2];',
        '    std::uint32_t field;',
        '    const auto parsed = std::from_chars(input.data(), input.data() + input.size(), field, 16);',
        '    if (parsed.ec != std::errc{} || parsed.ptr != input.data() + input.size()) return 2;',
        '    const auto print_result = [](std::uint32_t result) {',
        '        return std::printf("%08x\\n", static_cast<unsigned>(result)) < 0 ? 1 : 0;',
        '    };',
    ]
    for routine in routines:
        symbol, operand = routine["symbol"], routine["operand"]
        if routine["kind"] == "constant":
            declaration = f'extern "C" std::uint32_t __fastcall {symbol}()'
            body = [f"    return {operand:#010x}u;"]
            case = [f"        return print_result({symbol}());"]
        else:
            declaration = f'extern "C" std::uint32_t __fastcall {symbol}(const void* context)'
            body = [
                "    std::uint32_t value;",
                f"    std::memcpy(&value, static_cast<const unsigned char*>(context) + ({operand}), sizeof value);",
                "    return value;",
            ]
            if abs(operand) > 65536:
                case = ["        return 3;"]  # The exported function still accepts caller-supplied storage.
            else:
                field = max(operand, 0)
                context = max(-operand, 0)
                case = [
                    f"        unsigned char storage[{field + context + 4}]{{}};",
                    f"        std::memcpy(storage + {field}, &field, sizeof field);",
                    f"        return print_result({symbol}(storage + {context}));",
                ]
        declarations.append(declaration + ";")
        bodies.extend([declaration + " {", *body, "}", ""])
        replay.extend([f'    if (symbol == "{symbol}") {{', *case, "    }"])
    replay.extend(["    return 2;", "}"])
    out.mkdir(parents=True, exist_ok=False)
    for name, lines in (("leaves.hpp", declarations), ("leaves.cpp", bodies), ("main.cpp", replay)):
        (out / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = {"schema": "win2win.win32-source.v1", "machine": "i386",
                "original_sha256": digest, "sources": ["leaves.cpp", "main.cpp"], "routines": routines}
    (out / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--entry", required=True, action="append", type=lambda value: int(value, 0),
                        help="original virtual address; repeat for multiple leaves")
    parser.add_argument("--out", required=True, type=Path, help="new project directory")
    parser.add_argument("--build", action="store_true", help="compile replay.exe with MSVC x86")
    args = parser.parse_args()
    try:
        image = args.input.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            routines = [recover(pe, entry) for entry in dict.fromkeys(args.entry)]
        emit(args.out, routines, hashlib.sha256(image).hexdigest())
        if args.build:
            build = Path(__file__).with_name("build_win32.py")
            subprocess.run([sys.executable, "-B", build, args.out / "leaves.cpp",
                            args.out / "main.cpp", "--out", args.out / "replay.exe", "--map"], check=True)
    except (OSError, ValueError, pefile.PEFormatError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(args.out / "source-manifest.json")


if __name__ == "__main__":
    main()
