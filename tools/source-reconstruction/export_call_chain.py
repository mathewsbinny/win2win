"""Recover closed i386 zero-argument call and branch routines as a Win32 program."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import pefile

from export_leaf import decode_leaf, read_code


def relative_target(code, offset, address):
    opcode = code[offset:offset + 1]
    if opcode == b"\xe9" and len(code) >= offset + 5:
        end = offset + 5
        displacement = struct.unpack_from("<i", code, offset + 1)[0]
    elif opcode == b"\xeb" and len(code) >= offset + 2:
        end = offset + 2
        displacement = struct.unpack_from("<b", code, offset + 1)[0]
    else:
        raise ValueError(f"{address + offset:#x}: expected a direct relative jump")
    return (address + end + displacement) & 0xffffffff, end


# The fixture signatures are known zero-argument Win32 APIs returning an unsigned value.
IMPORT_APIS = {"GetACP", "GetOEMCP"}


def read_imports(pe):
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    return {
        item.address: (library.dll.lower(), item.name)
        for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ())
        for item in library.imports
    }


def inspect_routine(pe, address, imports):
    code = read_code(pe, address, 19)
    # call [abs32]; ret, or a direct import tail jump through the IAT
    if ((len(code) >= 7 and code[:2] == bytes.fromhex("ff15") and code[6] == 0xc3)
            or (len(code) >= 6 and code[:2] == bytes.fromhex("ff25"))):
        iat_slot = struct.unpack_from("<I", code, 2)[0]
        dll, symbol = imports.get(iat_slot, (b"", None))
        api = symbol.decode("ascii", errors="replace") if symbol else ""
        if dll != b"kernel32.dll" or api not in IMPORT_APIS:
            raise ValueError(f"{address:#x}: unsupported import at IAT slot {iat_slot:#x}")
        length = 7 if code[1] == 0x15 else 6
        return {"kind": "import", "api": api, "iat_va": iat_slot,
                "x86_bytes": code[:length].hex()}, ()
    if len(code) >= 6 and code[0] == 0xe8:
        target = (address + 5 + struct.unpack_from("<i", code, 1)[0]) & 0xffffffff
        if code[5] == 0xc3:
            return {"kind": "call", "target_va": target, "x86_bytes": code[:6].hex()}, (target,)
        # call test; test eax, eax; jz zero; jmp nonzero; zero: jmp zero_target
        if len(code) >= 13 and code[5:8] == b"\x85\xc0\x74":
            zero_offset = 9 + struct.unpack_from("<b", code, 8)[0]
            nonzero, after_first_jump = relative_target(code, 9, address)
            if zero_offset != after_first_jump:
                raise ValueError(f"{address:#x}: zero branch does not lead to the adjacent jump")
            zero, end = relative_target(code, zero_offset, address)
            return {"kind": "branch", "test_va": target, "zero_va": zero,
                    "nonzero_va": nonzero, "x86_bytes": code[:end].hex()}, (target, zero, nonzero)
    try:
        kind, operand, body = decode_leaf(code)
    except ValueError as error:
        raise ValueError(f"{address:#x}: unsupported routine") from error
    if kind != "constant":
        raise ValueError(f"{address:#x}: expected a supported zero-argument routine")
    return {"kind": "constant", "value": operand, "x86_bytes": body.hex()}, ()


def recover_chain(pe, entry):
    routines, visiting = {}, set()
    imports = read_imports(pe)

    def visit(address):
        if address in visiting:
            raise ValueError(f"{address:#x}: recursive call or branch")
        if address in routines:
            return
        if len(routines) + len(visiting) >= 256:
            raise ValueError("reachable routine count exceeds 256")
        visiting.add(address)
        routine, targets = inspect_routine(pe, address, imports)
        for target in targets:
            visit(target)
        visiting.remove(address)
        routines[address] = routine

    visit(entry)
    ordered = sorted(routines)
    for left, right in zip(ordered, ordered[1:]):
        if left + len(routines[left]["x86_bytes"]) // 2 > right:
            raise ValueError(f"{right:#x}: target overlaps another recovered routine")
    return routines


def emit(out, routines, entry, image_hash):
    source = ["#include <cstdint>", "#include <windows.h>", "",
              'static_assert(sizeof(void*) == 4, "Compile this source project as Win32");', ""]
    # The recovered routines are ordered with callees before callers.
    for address, routine in routines.items():
        if routine["kind"] == "constant":
            expression = f"{routine['value']:#010x}u"
        elif routine["kind"] == "import":
            expression = f"::{routine['api']}()"
        elif routine["kind"] == "call":
            expression = f"fn_{routine['target_va']:08x}()"
        else:
            expression = (f"fn_{routine['test_va']:08x}() == 0 ? "
                          f"fn_{routine['zero_va']:08x}() : fn_{routine['nonzero_va']:08x}()")
        source.extend([f"static __declspec(noinline) std::uint32_t fn_{address:08x}() {{",
                       f"    return {expression};", "}", ""])
    source.extend(["int main() {", f"    ::ExitProcess(fn_{entry:08x}());", "}", ""])
    out.mkdir(parents=True, exist_ok=False)
    (out / "program.cpp").write_text("\n".join(source), encoding="utf-8")
    report = {"schema": "win2win.win32-call-chain.v1", "image_sha256": image_hash,
              "entry_va": entry, "routines": [
                  {"original_va": address, **routine} for address, routine in routines.items()
              ]}
    (out / "source-manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--entry", type=lambda value: int(value, 0), required=True,
                        help="preferred VA of the explicitly selected zero-argument routine")
    parser.add_argument("--out", type=Path, required=True, help="new project directory")
    parser.add_argument("--build", action="store_true", help="build a Win32 executable using MSVC")
    args = parser.parse_args()
    try:
        image = args.input.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            routines = recover_chain(pe, args.entry)
        emit(args.out, routines, args.entry, hashlib.sha256(image).hexdigest())
        if args.build:
            builder = Path(__file__).with_name("build_win32.py")
            subprocess.run([sys.executable, "-B", builder, args.out / "program.cpp",
                            "--out", args.out / "program.exe"], check=True)
    except (OSError, ValueError, pefile.PEFormatError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(f"{len(routines)} recovered routines: {args.out / 'source-manifest.json'}")


if __name__ == "__main__":
    main()
