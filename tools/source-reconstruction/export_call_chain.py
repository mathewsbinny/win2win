"""Recover closed i386 zero-argument call and branch routines as a Win32 program."""

import argparse
from bisect import bisect_left
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import pefile

from export_leaf import read_code
from leaf_decode import decode_leaf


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


def read_relocations(pe):
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    return sorted({
        (entry.rva, entry.type) for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ())
        for entry in block.entries if entry.type != 0
    })


def read_data_cell(pe, address, relocations, *, pointer=False):
    rva = address - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    if section is None or section.Characteristics & 0x20000000 or not section.Characteristics & 0x40000000:
        raise ValueError(f"{address:#x}: expected readable, non-executable data")
    offset = rva - section.VirtualAddress
    if offset < 0 or offset + 4 > min(section.SizeOfRawData, section.Misc_VirtualSize):
        raise ValueError(f"{address:#x}: expected four file-backed data bytes")
    position = bisect_left(relocations, (rva - 7, 0))
    overlaps = []
    for index in range(position, len(relocations)):
        site, kind = relocations[index]
        if site >= rva + 4:
            break
        width = {1: 2, 2: 2, 3: 4, 4: 2}.get(kind, 8)
        if site + width > rva:
            overlaps.append((site, kind))
    if pointer and overlaps != [(rva, 3)]:
        raise ValueError(f"{address:#x}: expected a single HIGHLOW relocation on the pointer cell")
    if not pointer and overlaps:
        raise ValueError(f"{address:#x}: scalar data overlaps a base-relocation site")
    data = pe.get_data(rva, 4)
    if len(data) != 4:
        raise ValueError(f"{address:#x}: expected four file-backed data bytes")
    return {"va": address, "initial": struct.unpack("<I", data)[0],
            "writable": bool(section.Characteristics & 0x80000000),
            "kind": "pointer" if pointer else "scalar"}


def read_tls_directory(pe):
    directory = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]
    pe.parse_data_directories(directories=[directory])
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    return tls.struct if tls else None


TLS_REASONS = ("DLL_PROCESS_DETACH", "DLL_PROCESS_ATTACH", "DLL_THREAD_ATTACH", "DLL_THREAD_DETACH")


def recover_startup(pe, fields, routines):
    if fields is None:
        raise ValueError("input has no PE TLS directory")
    template_size = fields.EndAddressOfRawData - fields.StartAddressOfRawData
    if not 0 <= template_size <= 4096 or fields.SizeOfZeroFill:
        raise ValueError("unsupported TLS storage template")
    if template_size:
        template = bytearray(pe.get_data(
            fields.StartAddressOfRawData - pe.OPTIONAL_HEADER.ImageBase, template_size))
        if len(template) != template_size:
            raise ValueError("TLS storage template is truncated")
        for routine in routines.values():
            for cell in routine.get("data", ()):
                if cell["kind"] == "tls-scalar":
                    offset = cell["tls_offset"]
                    template[offset:offset + 4] = bytes(4)
        if any(template):
            raise ValueError("unaccounted initialized TLS template bytes")
    if not fields.AddressOfCallBacks:
        raise ValueError("input has no TLS callback vector")
    relocations = read_relocations(pe)
    base = pe.OPTIONAL_HEADER.ImageBase
    callbacks = []
    for slot in range(64):
        cell = fields.AddressOfCallBacks + slot * 4
        address = pe.get_dword_at_rva(cell - base)
        if address == 0:
            return callbacks
        if address is None:
            raise ValueError("unterminated TLS callback vector")
        read_data_cell(pe, cell, relocations, pointer=True)
        body = read_code(pe, address, 20)
        # cmp [esp+8], reason; jne skip; update a global; skip: ret 12
        if len(body) < 17 or body[:4] != bytes.fromhex("837c2408") or body[4] >= len(TLS_REASONS):
            raise ValueError(f"{address:#x}: unsupported TLS callback reason check")
        reason = body[4]
        update = {}
        if body[5:9] == bytes.fromhex("750ac705") and body[17:20] == bytes.fromhex("c20c00"):
            target, value = struct.unpack_from("<II", body, 9)
            update = {"kind": "store", "value": value}
            length = 20
        elif body[5:10] == bytes.fromhex("7507f0ff05") and body[14:17] == bytes.fromhex("c20c00"):
            target = struct.unpack_from("<I", body, 10)[0]
            if target % 4:
                raise ValueError(f"{target:#x}: TLS atomic initializer target is unaligned")
            update = {"kind": "atomic-increment"}
            length = 17
        else:
            raise ValueError(f"{address:#x}: unsupported TLS callback update")
        data = read_data_cell(pe, target, relocations)
        if not data["writable"]:
            raise ValueError(f"{target:#x}: TLS initializer target is read-only")
        callbacks.append({"original_va": address, "data_va": target, "reason": TLS_REASONS[reason],
                          "data": [data], "x86_bytes": body[:length].hex(), **update})
    raise ValueError("too many TLS callbacks or missing callback terminator")


def write_startup(out, startup, declaration, globals_by_address):
    lines = [
        "#include <windows.h>", "#include <atomic>", "#include <cstdint>", "",
        '#pragma section(".CRT$XLB", long, read)',
        '#pragma comment(linker, "/INCLUDE:__tls_used")',
        '#pragma comment(linker, "/INCLUDE:_recovered_tls_callbacks")', "",
    ]
    addresses = sorted({callback["data_va"] for callback in startup})
    lines.extend(declaration(globals_by_address[address]) + ";" for address in addresses)
    for slot, callback in enumerate(startup):
        cell = f"data_{callback['data_va']:08x}"
        if callback["kind"] == "atomic-increment":
            statement = f"std::atomic_ref<std::uint32_t>({cell}).fetch_add(1u);"
        else:
            statement = f"{cell} = {callback['value']:#010x}u;"
        lines.extend(["",
                      f"static void NTAPI initialize_{slot}(PVOID, DWORD reason, PVOID) {{",
                      f"    if (reason == {callback['reason']}) {{",
                      f"        {statement}", "    }", "}"])
    lines.extend(["", 'extern "C" {',
                  '__declspec(allocate(".CRT$XLB")) extern PIMAGE_TLS_CALLBACK const recovered_tls_callbacks[] = {'])
    lines.extend(f"    initialize_{slot}," for slot in range(len(startup)))
    lines.extend(["};", "}", ""])
    (out / "program_tls.cpp").write_text("\n".join(lines), encoding="utf-8")


def inspect_routine(pe, address, imports, relocations, tls):
    code = read_code(pe, address, 31)
    # MSVC i386 static TLS access, followed by a load, LEA update, store and return.
    if (len(code) >= 31 and code[:2] == bytes.fromhex("8b0d")
            and code[6:17] == bytes.fromhex("64a12c0000008b14888b82")
            and code[21:23] == bytes.fromhex("8d48") and code[24:26] == bytes.fromhex("898a")
            and code[30] == 0xc3):
        index = struct.unpack_from("<I", code, 2)[0]
        offset = struct.unpack_from("<I", code, 17)[0]
        store_offset = struct.unpack_from("<I", code, 26)[0]
        if tls is None or index != tls.AddressOfIndex:
            raise ValueError(f"{address:#x}: TLS index operand does not match the PE TLS directory")
        if offset != store_offset or offset % 4:
            raise ValueError(f"{address:#x}: inconsistent TLS slot")
        target = tls.StartAddressOfRawData + offset
        if target + 4 > tls.EndAddressOfRawData:
            raise ValueError(f"{address:#x}: TLS slot falls outside the initialized template")
        cell = read_data_cell(pe, target, relocations)
        cell.update(kind="tls-scalar", tls_offset=offset, writable=True)
        delta = struct.unpack_from("<b", code, 23)[0] & 0xffffffff
        return {"kind": "tls-update", "data_va": target, "delta": delta, "data": [cell],
                "x86_bytes": code[:31].hex()}, ()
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
    # mov eax, [abs32]; [mov eax, [eax];] ret
    if code[:1] == bytes.fromhex("a1"):
        data_offset = 1
    elif code[:2] == bytes.fromhex("8b05"):
        data_offset = 2
    else:
        data_offset = None
    if data_offset is not None and len(code) >= data_offset + 5:
        end = data_offset + 4
        target = struct.unpack_from("<I", code, data_offset)[0]
        if code[end] == 0xc3:
            cell = read_data_cell(pe, target, relocations)
            return {"kind": "data-read", "data_va": target, "data": [cell],
                    "x86_bytes": code[:end + 1].hex()}, ()
        if code[end:end + 3] == bytes.fromhex("8b00c3"):
            pointer = read_data_cell(pe, target, relocations, pointer=True)
            scalar = read_data_cell(pe, pointer["initial"], relocations)
            return {"kind": "pointer-read", "data_va": target, "data": [pointer, scalar],
                    "x86_bytes": code[:end + 3].hex()}, ()
    # mov eax, imm32; mov [abs32], eax; ret
    if code[:1] == bytes.fromhex("b8"):
        if code[5:6] == bytes.fromhex("a3"):
            store_offset = 6
        elif code[5:7] == bytes.fromhex("8905"):
            store_offset = 7
        else:
            store_offset = None
        if store_offset is not None and code[store_offset + 4:store_offset + 5] == bytes.fromhex("c3"):
            target = struct.unpack_from("<I", code, store_offset)[0]
            cell = read_data_cell(pe, target, relocations)
            if not cell["writable"]:
                raise ValueError(f"{target:#x}: store target is read-only")
            value = struct.unpack_from("<I", code, 1)[0]
            return {"kind": "data-write", "data_va": target, "value": value, "data": [cell],
                    "x86_bytes": code[:store_offset + 5].hex()}, ()
    if len(code) >= 6 and code[0] == 0xe8:
        target = (address + 5 + struct.unpack_from("<i", code, 1)[0]) & 0xffffffff
        if code[5] == 0xc3:
            return {"kind": "call", "target_va": target, "x86_bytes": code[:6].hex()}, (target,)
        if len(code) >= 11 and code[5] == 0xe8 and code[10] == 0xc3:
            second = (address + 10 + struct.unpack_from("<i", code, 6)[0]) & 0xffffffff
            return {"kind": "two-calls", "first_va": target, "target_va": second,
                    "x86_bytes": code[:11].hex()}, (target, second)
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


def recover_chain(pe, entries, tls, *, pe_entry=None):
    routines, visiting = {}, set()
    imports = read_imports(pe)
    relocations = read_relocations(pe)

    def import_at(address):
        from startup_flow import LOCAL_OUTPUT_IMPORTS

        dll, symbol = imports.get(address, (b"", None))
        api = symbol.decode("ascii", errors="replace") if symbol else ""
        scalar_apis = IMPORT_APIS | {"GetCurrentProcessId", "GetCurrentThreadId", "GetTickCount"}
        if dll != b"kernel32.dll" or api not in scalar_apis | {"ExitProcess"} | LOCAL_OUTPUT_IMPORTS.keys():
            raise ValueError(f"{address:#x}: unsupported IAT call ({dll!r}, {symbol!r})")
        return (int(api == "ExitProcess" or api in LOCAL_OUTPUT_IMPORTS), "stdcall", api == "ExitProcess"), api

    def data_at(address):
        return read_data_cell(pe, address, relocations)

    def check_relocation(start, end, allowed):
        base = pe.OPTIONAL_HEADER.ImageBase
        rva = start - base
        index = bisect_left(relocations, (rva - 7, 0))
        for position in range(index, len(relocations)):
            offset, kind = relocations[position]
            address = base + offset
            if address >= end:
                break
            width = 4 if kind == 3 else 8
            if address + width <= start:
                continue
            if address != allowed or kind != 3 or address + 4 > end:
                raise ValueError(f"{start:#x}: unmodeled relocation overlaps a decoded instruction")

    def visit(address):
        if address in visiting:
            raise ValueError(f"{address:#x}: recursive call or branch")
        if address in routines:
            return signature(routines[address])
        if len(routines) + len(visiting) >= 256:
            raise ValueError("reachable routine count exceeds 256")
        visiting.add(address)
        try:
            if address == pe_entry:
                raise ValueError("decode from PE entry")
            routine, targets = inspect_routine(pe, address, imports, relocations, tls)
        except ValueError:
            if pe_entry is None:
                raise
            from startup_flow import recover_flow
            routine = recover_flow(pe, address, visit, import_at, data_at, check_relocation,
                                   entry_point=address == pe_entry)
        else:
            for target in targets:
                if visit(target)[0]:
                    raise ValueError(f"{address:#x}: zero-argument pattern calls a function with arguments")
        visiting.remove(address)
        routines[address] = routine
        return signature(routine)

    def signature(routine):
        return routine.get("arity", 0), routine.get("convention", "cdecl"), routine.get("noreturn", False)

    for entry in entries:
        visit(entry)
    ranges = sorted((row["va"], row["va"] + len(row["bytes"]) // 2)
                    for address, routine in routines.items()
                    for row in routine.get("instructions", ({"va": address, "bytes": routine["x86_bytes"]},)))
    for (_, end), (start, _) in zip(ranges, ranges[1:]):
        if end > start:
            raise ValueError(f"{start:#x}: target overlaps another recovered routine")
    return routines


def emit(out, routines, entry, image_hash, startup, exports, *, pe_entry=False):
    source = ["#include <cstdint>", "#include <windows.h>", "",
              'static_assert(sizeof(void*) == 4, "Compile this source project as Win32");', ""]
    globals_by_address = {}
    for routine in (*routines.values(), *startup):
        for cell in routine.get("data", ()):
            address = cell["va"]
            if globals_by_address.setdefault(address, cell) != cell:
                raise ValueError(f"{address:#x}: conflicting data types")
    addresses = sorted(globals_by_address)
    if any(right - left < 4 for left, right in zip(addresses, addresses[1:])):
        raise ValueError("overlapping data cells")

    def declaration(cell):
        if cell["kind"] == "tls-scalar":
            return f"extern __declspec(thread) constinit std::uint32_t data_{cell['va']:08x}"
        if cell["kind"] == "scalar":
            qualifiers = "" if cell["writable"] else "const "
        else:
            pointee = globals_by_address[cell["initial"]]
            prefix = "" if pointee["writable"] else "const "
            qualifiers = prefix + "std::uint32_t*"
            if not cell["writable"]:
                qualifiers += " const"
            return f"extern {qualifiers} data_{cell['va']:08x}"
        return f"extern {qualifiers}std::uint32_t data_{cell['va']:08x}"

    image_data = []
    for address in addresses:
        cell = globals_by_address[address]
        if cell["kind"] == "tls-scalar":
            source.append(f"{declaration(cell)} = {cell['initial']:#010x}u;")
        else:
            image_data.append(address)
            source.append(declaration(cell) + ";")
    if addresses:
        source.append("")
    # The recovered routines are ordered with callees before callers.
    for address, routine in routines.items():
        statements = []
        if routine["kind"] == "decoded-flow":
            parameters = ", ".join(f"std::uint32_t arg{i}" for i in range(routine["arity"]))
            name = "recovered_pe_entry" if pe_entry and address == entry else f"fn_{address:08x}"
            result = "void" if routine["noreturn"] else "std::uint32_t"
            source.append(f'extern "C" __declspec(noinline) {result} __{routine["convention"]} {name}({parameters}) {{')
            source.append("    std::uint32_t eax = 0, ebx = 0, esi = 0, edi = 0;")
            source.append("    bool zero = false;")
            if routine["slots"]:
                source.append(f'    std::uint32_t slots[{routine["slots"]}]{{}};')
            if routine["locals"]:
                source.append(f'    std::uint32_t locals[{routine["locals"]}]{{}};')
            source.append(f"    goto loc_{address:08x};")
            for row in routine["instructions"]:
                source.extend([f'loc_{row["va"]:08x}:', *(f"    {line}" for line in row["statements"])])
            source.extend(["}", ""])
            continue
        if routine["kind"] == "constant":
            expression = f"{routine['value']:#010x}u"
        elif routine["kind"] == "import":
            expression = f"::{routine['api']}()"
        elif routine["kind"] == "tls-update":
            cell = f"data_{routine['data_va']:08x}"
            statements.append(f"    const auto previous = {cell};")
            statements.append(f"    {cell} += {routine['delta']:#010x}u;")
            expression = "previous"
        elif routine["kind"] == "data-read":
            expression = f"data_{routine['data_va']:08x}"
        elif routine["kind"] == "pointer-read":
            expression = f"*data_{routine['data_va']:08x}"
        elif routine["kind"] == "data-write":
            expression = f"{routine['value']:#010x}u"
            statements.append(f"    data_{routine['data_va']:08x} = {expression};")
        elif routine["kind"] == "two-calls":
            statements.append(f"    fn_{routine['first_va']:08x}();")
            expression = f"fn_{routine['target_va']:08x}()"
        elif routine["kind"] == "call":
            expression = f"fn_{routine['target_va']:08x}()"
        else:
            expression = (f"fn_{routine['test_va']:08x}() == 0 ? "
                          f"fn_{routine['zero_va']:08x}() : fn_{routine['nonzero_va']:08x}()")
        linkage = 'extern "C"' if pe_entry else "static"
        source.extend([f"{linkage} __declspec(noinline) std::uint32_t fn_{address:08x}() {{",
                       *statements, f"    return {expression};", "}", ""])
    if exports:
        for name, address in exports.items():
            source.extend([f'extern "C" std::uint32_t {name}() {{',
                           f"    return fn_{address:08x}();", "}", ""])
    elif not pe_entry:
        source.extend(["int main() {", f"    ::ExitProcess(fn_{entry:08x}());", "}", ""])
    out.mkdir(parents=True, exist_ok=False)
    (out / "program.cpp").write_text("\n".join(source), encoding="utf-8")
    sources = ["program.cpp"]
    if image_data:
        data_lines = ["#include <cstdint>", ""]
        data_lines.extend(declaration(globals_by_address[address]) + ";" for address in image_data)
        data_lines.append("")
        for address in image_data:
            cell = globals_by_address[address]
            value = cell["initial"]
            initializer = f"&data_{value:08x}" if cell["kind"] == "pointer" else f"{value:#010x}u"
            data_lines.append(f"{declaration(cell)} = {initializer};")
        (out / "program_data.cpp").write_text("\n".join(data_lines) + "\n", encoding="utf-8")
        sources.append("program_data.cpp")
    if startup:
        write_startup(out, startup, declaration, globals_by_address)
        sources.append("program_tls.cpp")
    report = {"sources": sources, "tls_callbacks": startup, "schema": "win2win.win32-call-chain.v1", "image_sha256": image_hash,
              "entry_va": entry, "pe_entry": pe_entry, "exports": exports,
              "data": [globals_by_address[address] for address in addresses],
              "routines": [
                  {"original_va": address, **routine} for address, routine in routines.items()
              ]}
    (out / "source-manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return [out / name for name in sources]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    entry_options = parser.add_mutually_exclusive_group(required=True)
    entry_options.add_argument("--entry", type=lambda value: int(value, 0),
                        help="preferred VA of the explicitly selected zero-argument routine")
    entry_options.add_argument("--pe-entry", action="store_true", help="decode from the input PE entry point")
    parser.add_argument("--out", type=Path, required=True, help="new project directory")
    parser.add_argument("--build", action="store_true", help="build a Win32 executable using MSVC")
    parser.add_argument("--startup-tls", action="store_true",
                        help="recover supported process-attach callbacks from the PE TLS directory")
    parser.add_argument("--driver", type=Path,
                        help="use a C++ driver that defines main and calls recovered_entry")
    parser.add_argument("--export", action="append", default=[], metavar="NAME=VA",
                        help="expose another recovered routine to the selected C++ driver")
    args = parser.parse_args()
    if args.driver and not args.build:
        parser.error("--driver requires --build")
    if args.export and not args.driver:
        parser.error("--export requires --driver")
    if args.pe_entry and args.driver:
        parser.error("--pe-entry supplies the rebuilt PE entry and cannot use a driver")
    try:
        exports = {"recovered_entry": args.entry} if args.driver else {}
        for declaration in args.export:
            name, separator, value = declaration.partition("=")
            if not separator or not re.fullmatch(r"recovered_[a-zA-Z0-9_]+", name) or name in exports:
                raise ValueError(f"invalid or duplicate export {declaration}")
            exports[name] = int(value, 0)
        driver = args.driver.resolve(strict=True) if args.driver else None
        image = args.input.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            tls = read_tls_directory(pe)
            entry = pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint if args.pe_entry else args.entry
            routines = recover_chain(pe, (entry, *exports.values()), tls, pe_entry=entry if args.pe_entry else None)
            startup = recover_startup(pe, tls, routines) if args.startup_tls or (args.pe_entry and tls) else []
        sources = emit(args.out, routines, entry, hashlib.sha256(image).hexdigest(), startup, exports,
                       pe_entry=args.pe_entry)
        if driver:
            sources.append(driver)
        if args.build:
            builder = Path(__file__).with_name("build_win32.py")
            flags = ["--map", "--entry-symbol", "recovered_pe_entry"] if args.pe_entry else []
            subprocess.run([sys.executable, "-B", builder, *sources,
                            "--out", args.out / "program.exe", *flags], check=True)
    except (OSError, ValueError, pefile.PEFormatError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(f"{len(routines)} recovered routines: {args.out / 'source-manifest.json'}")


if __name__ == "__main__":
    main()
