"""Compare BFBC2 platform initialization against the rebuilt native Win32 routine."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP

from compare_bytes import link_symbols
from export_leaf import read_code
from export_platform_initializer import recover
from verify_startup_guard import relocations, report


def emulate(pe, proof, scenario):
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    mapped = set()

    def install(address, data):
        for page in range(address & -4096, ((address + len(data) - 1) & -4096) + 4096, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
        uc.mem_write(address, data)

    def read(address):
        return struct.unpack("<I", uc.mem_read(address, 4))[0]

    def byte(address):
        return uc.mem_read(address, 1)[0]

    def write(address, value, width=4):
        install(address, value.to_bytes(width, "little"))

    for begin, end in proof["regions"].values():
        install(begin, read_code(pe, begin, end - begin, exact=True))
    state = {name: item["va"] for name, item in proof["globals"].items()}
    flags = ("reserve_started", "tls_guard")
    prepared = {"reserve_started": 1, "reserve_size": 0x4000, "reserve_used": 52, "reserve_base": 0x33000000,
                "registry_current": 0x33000010, "registry_active": 6, "registry_descriptor": 0x33000020,
                "tls_guard": 1, "tls1": 63}
    for name, address in state.items():
        write(address, prepared.get(name, 0) if scenario == 3 else 0, 1 if name in flags else 4)
    reserve, tls, diagnostic, returned = 0x20000000, 0x20000004, 0x20000008, 0x20001000
    for name, address, data in (("reserve", reserve, b"\xc2\x10\x00"), ("tls_alloc", tls, b"\xc3"),
                                ("diagnostic", diagnostic, b"\xc3")):
        install(address, data)
        write(proof["imports"][name], address)
    onexit = proof["onexit_binding_va"]
    install(onexit, b"\xc3")
    stack = 0x31003f00
    install(stack & -4096, bytes(4096))
    trace = []
    pending = []
    allocations = tls_calls = registrations = 0

    def hook(machine, address, _size, _context):
        nonlocal allocations, tls_calls, registrations
        args = machine.reg_read(UC_X86_REG_ESP) + 4
        if address == reserve:
            base, size, mode, protection = struct.unpack("<4I", machine.mem_read(args, 16))
            assert (base, mode, protection) == (0, 0x2000, 4) and read(state["reserve_size"]) == size
            assert byte(state["reserve_started"]) == 1 and read(state["reserve_used"]) == 0
            trace.append(size)
            allocations += 1
            result = 0 if scenario == 4 or (scenario == 1 and allocations <= 3) else 0x32000000
        elif address == tls:
            trace.append(0xf0000001)
            tls_calls += 1
            result = 0xffffffff if scenario == 2 and tls_calls == 2 else 100 + tls_calls
        elif address == diagnostic:
            assert read(args) == proof["message_va"]
            trace.append(0xf0000002)
            result = 0
        elif address == onexit:
            assert read(args) == proof["cleanup_va"]
            trace.append(0xf0000003)
            registrations += 1
            result = 0 if scenario == 2 else 1
            if result:
                pending.append(read(args))
        elif address == proof["breakpoint_va"]:
            machine.emu_stop()
            return
        else:
            return
        machine.reg_write(UC_X86_REG_EAX, result)

    uc.hook_add(UC_HOOK_CODE, hook)
    broke = False
    for _ in range(2 if scenario == 0 else 1):
        write(stack, returned)
        uc.reg_write(UC_X86_REG_ESP, stack)
        uc.emu_start(proof["entry_va"], returned, count=1024)
        exit_pc = uc.reg_read(UC_X86_REG_EIP)
        broke = exit_pc == proof["breakpoint_va"]
        if not broke and (exit_pc != returned or uc.reg_read(UC_X86_REG_ESP) != stack + 4):
            raise ValueError("original platform initializer did not return with balanced stack")
    expected_registrations = 2 if scenario == 0 else (0 if scenario == 4 else 1)
    if registrations != expected_registrations or broke != (scenario == 4):
        raise ValueError("unexpected original cleanup registration or breakpoint")
    before_cleanup = {name: byte(va) if name in flags else read(va) for name, va in state.items()}
    for cleanup in reversed(pending):
        write(stack, returned)
        uc.reg_write(UC_X86_REG_ESP, stack)
        uc.emu_start(cleanup, returned, count=1)
        if uc.reg_read(UC_X86_REG_EIP) != returned or uc.reg_read(UC_X86_REG_ESP) != stack + 4:
            raise ValueError("original cleanup did not return with a balanced stack")
    if before_cleanup != {name: byte(va) if name in flags else read(va) for name, va in state.items()}:
        raise ValueError("original cleanup changed platform state")
    current = read(state["registry_current"])
    normalized = 1 if current == state["registry_descriptor"] else (2 if current else 0)
    if normalized == 1 and read(state["registry_descriptor"]) != proof["descriptor_va"]:
        raise ValueError("original registry did not publish its verified descriptor")
    scalars = [byte(state["reserve_started"]), read(state["reserve_size"]), read(state["reserve_used"]),
               read(state["reserve_base"]), normalized, read(state["registry_active"]), byte(state["tls_guard"])]
    scalars.extend(read(state[f"tls{index}"]) for index in range(4))
    scalars.extend((int(broke), len(pending), len(trace), *trace, *([0] * (32 - len(trace)))))
    return scalars


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "startup", "cpp-manifest", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    project = out / "source"
    exe = out / "fixture" / "fixture.exe"

    def python(script, *parameters):
        subprocess.run([sys.executable, "-B", here / script, *parameters], check=True, timeout=120)

    python("export_platform_initializer.py", "--image", args.image, "--cpp-manifest", args.cpp_manifest,
           "--out", project)
    fixture = project / "platform_initializer_entry.cpp"
    shutil.copyfile(here / "fixtures" / fixture.name, fixture)
    source_sets = (
        (args.startup.parent, ("startup_guard.cpp", "startup_guard.hpp", "startup_lock.cpp",
                               "startup_lock.hpp", "startup_begin.cpp")),
        (args.cpp_manifest.parent, ("cpp_initializers.cpp", "cpp_initializers.hpp")),
    )
    for directory, names in source_sets:
        for name in names:
            shutil.copyfile(directory / name, project / name)
    sources = ("platform_initializer.cpp", fixture.name, "cpp_initializers.cpp",
               "startup_guard.cpp", "startup_lock.cpp", "startup_begin.cpp")
    python("build_win32.py", *(project / name for name in sources), "--out", exe,
           "--map", "--deterministic", "--entry-symbol", "fixture_start")
    proof = json.loads((project / "platform-initializer-manifest.json").read_bytes())
    original_image = args.image.read_bytes()
    original_sha256 = hashlib.sha256(original_image).hexdigest()
    if proof["image_sha256"] != original_sha256 or json.loads(args.startup.read_bytes())["image_sha256"] != original_sha256:
        raise ValueError("input image and startup receipts differ")
    fixture_image = exe.read_bytes()
    report(out / "whole-pe.json", {"original_sha256": original_sha256,
           "fixture_sha256": hashlib.sha256(fixture_image).hexdigest(),
           "exact": original_image == fixture_image, "scope": "BFBC2 image and authored startup fixture"})
    with pefile.PE(data=original_image, fast_load=True) as original, pefile.PE(data=fixture_image, fast_load=True) as rebuilt:
        expected = [emulate(original, proof, scenario) for scenario in range(5)]
        symbols = link_symbols(exe.with_suffix(".map"))
        if symbols["_fixture_start"] != rebuilt.OPTIONAL_HEADER.ImageBase + rebuilt.OPTIONAL_HEADER.AddressOfEntryPoint:
            raise ValueError("unexpected Win32 PE entry point")
        entry = symbols["_recovered_initialize_platform"]
        limit = min(va for va in symbols.values() if va > entry)
        body = read_code(rebuilt, entry, limit - entry, exact=True).rstrip(b"\xcc")
        cleanup = symbols["_recovered_platform_cleanup"]
        cleanup_bytes = read_code(original, proof["cleanup_va"], 1, exact=True)
        if cleanup_bytes != b"\xc3" or cleanup_bytes != read_code(rebuilt, cleanup, 1, exact=True):
            raise ValueError("linked cleanup is not the original immediate return")
        report(out / "bytes.json", {"cleanup_byte_exact": True, "cleanup_bytes": cleanup_bytes.hex(),"original_regions": proof["regions"], "rebuilt_body_size": len(body),
                                   "exact_function_bytes": None, "scope": "multiple original routines were composed"})
        report(out / "relocations.json", {"original": proof["relocations"],
                                          "rebuilt": relocations(rebuilt, [(entry, entry + len(body))])})
        # Substitute a different, valid IAT slot in the VirtualAlloc operand.
        begin, end = proof["regions"]["virtual reservation"]
        binary = bytearray(original_image)
        operand = binary.find(struct.pack("<I", proof["imports"]["reserve"]),
                              original.get_offset_from_rva(begin - original.OPTIONAL_HEADER.ImageBase),
                              original.get_offset_from_rva(end - original.OPTIONAL_HEADER.ImageBase))
        if operand < 0:
            raise ValueError("could not locate the reservation import operand")
        struct.pack_into("<I", binary, operand, proof["imports"]["tls_alloc"])
        with pefile.PE(data=bytes(binary), fast_load=True) as changed:
            try:
                recover(changed, json.loads(args.cpp_manifest.read_bytes()))
            except ValueError as error:
                if str(error) != "unexpected platform import reserve":
                    raise
            else:
                raise ValueError("accepted a different reservation import")
    observations = []
    for _ in range(10):
        observations.append([list(row) for row in struct.iter_unpack("<46I", subprocess.check_output([exe], timeout=15))])
    wrong = next((index for index, observed in enumerate(observations) if observed != expected), None)
    report(out / "behavior.json", {"original": expected, "rebuilt": observations[wrong if wrong is not None else 0],
           "first_divergent_launch": wrong, "native_launches": 10, "native_matches_emulation": wrong is None,
           "native_resource_check": "both ordered C++ initializers ran under the startup lock, and resources survived cleanup",
           "cleanup": "executed successful registrations after initialization; failed registration was omitted",
           "controlled_boundary": "legacy CRT registration backend, C initializer runner, and registry descriptor methods",
           "wrong_reservation_import_rejected": True})
    if wrong is not None:
        raise ValueError(f"platform observations diverged in launch {wrong + 1}")
    print("Five original platform cases matched ten Win32 launches, including real VirtualAlloc and TlsAlloc.")


if __name__ == "__main__":
    main()
