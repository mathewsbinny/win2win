"""Compare BFBC2 platform initialization against the rebuilt native Win32 routine."""

import argparse
import json
from pathlib import Path
import shutil
import struct

import pefile
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP

from export_leaf import read_code
from export_platform_initializer import recover
from reconstruction_runner import (
    X86Emulator,
    build_win32_fixture,
    copy_files,
    digest,
    linked_body,
    relocations,
    report,
    require,
    run_native_u32_launches,
    run_python,
    write_whole_pe_report,
)


def emulate(pe, proof, scenario):
    emu = X86Emulator()
    for begin, end in proof["regions"].values():
        emu.install_code(pe, begin, end - begin)
    state = {name: item["va"] for name, item in proof["globals"].items()}
    flags = ("reserve_started", "tls_guard")
    prepared = {"reserve_started": 1, "reserve_size": 0x4000, "reserve_used": 52, "reserve_base": 0x33000000,
                "registry_current": 0x33000010, "registry_active": 6, "registry_descriptor": 0x33000020,
                "tls_guard": 1, "tls1": 63}
    for name, address in state.items():
        emu.write_int(address, prepared.get(name, 0) if scenario == 3 else 0, 1 if name in flags else 4)
    reserve, tls, diagnostic, returned = 0x20000000, 0x20000004, 0x20000008, 0x20001000
    emu.install_stub(reserve, proof["imports"]["reserve"], stdcall_bytes=16)
    emu.install_stub(tls, proof["imports"]["tls_alloc"], stdcall_bytes=0)
    emu.install_stub(diagnostic, proof["imports"]["diagnostic"], stdcall_bytes=0)
    onexit = proof["onexit_binding_va"]
    emu.install_stub(onexit, None, stdcall_bytes=0)
    stack = 0x31003f00
    emu.install(stack & -4096, bytes(4096))
    trace = []
    pending = []
    allocations = tls_calls = registrations = 0

    def hook(machine, address, _size, _context):
        nonlocal allocations, tls_calls, registrations
        args = machine.reg_read(UC_X86_REG_ESP) + 4
        if address == reserve:
            base, size, mode, protection = emu.read_u32(args, 4)
            require((base, mode, protection) == (0, 0x2000, 4) and emu.read_u32(state["reserve_size"]) == size,
                    "unexpected VirtualAlloc arguments or reserve_size")
            require(emu.read_u8(state["reserve_started"]) == 1 and emu.read_u32(state["reserve_used"]) == 0,
                    "unexpected reserve_started or reserve_used state")
            trace.append(size)
            allocations += 1
            result = 0 if scenario == 4 or (scenario == 1 and allocations <= 3) else 0x32000000
        elif address == tls:
            trace.append(0xf0000001)
            tls_calls += 1
            result = 0xffffffff if scenario == 2 and tls_calls == 2 else 100 + tls_calls
        elif address == diagnostic:
            require(emu.read_u32(args) == proof["message_va"], "unexpected diagnostic message pointer")
            trace.append(0xf0000002)
            result = 0
        elif address == onexit:
            require(emu.read_u32(args) == proof["cleanup_va"], "unexpected onexit cleanup pointer")
            trace.append(0xf0000003)
            registrations += 1
            result = 0 if scenario == 2 else 1
            if result:
                pending.append(emu.read_u32(args))
        elif address == proof["breakpoint_va"]:
            machine.emu_stop()
            return
        else:
            return
        machine.reg_write(UC_X86_REG_EAX, result)

    emu.add_code_hook(hook)
    broke = False
    for _ in range(2 if scenario == 0 else 1):
        emu.write_u32(stack, returned)
        emu.set_reg("esp", stack)
        emu.uc.emu_start(proof["entry_va"], returned, count=1024)
        exit_pc = emu.reg("eip")
        broke = exit_pc == proof["breakpoint_va"]
        if not broke and (exit_pc != returned or emu.reg("esp") != stack + 4):
            raise ValueError("original platform initializer did not return with balanced stack")
    expected_registrations = 2 if scenario == 0 else (0 if scenario == 4 else 1)
    if registrations != expected_registrations or broke != (scenario == 4):
        raise ValueError("unexpected original cleanup registration or breakpoint")
    before_cleanup = {name: emu.read_u8(va) if name in flags else emu.read_u32(va) for name, va in state.items()}
    for cleanup in reversed(pending):
        emu.call(cleanup, stack, returned, count=1, expected_cleanup=4)
    if before_cleanup != {name: emu.read_u8(va) if name in flags else emu.read_u32(va) for name, va in state.items()}:
        raise ValueError("original cleanup changed platform state")
    current = emu.read_u32(state["registry_current"])
    normalized = 1 if current == state["registry_descriptor"] else (2 if current else 0)
    if normalized == 1 and emu.read_u32(state["registry_descriptor"]) != proof["descriptor_va"]:
        raise ValueError("original registry did not publish its verified descriptor")
    scalars = [emu.read_u8(state["reserve_started"]), emu.read_u32(state["reserve_size"]),
               emu.read_u32(state["reserve_used"]), emu.read_u32(state["reserve_base"]),
               normalized, emu.read_u32(state["registry_active"]), emu.read_u8(state["tls_guard"])]
    scalars.extend(emu.read_u32(state[f"tls{index}"]) for index in range(4))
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

    run_python("export_platform_initializer.py", "--image", args.image, "--cpp-manifest", args.cpp_manifest,
               "--out", project)
    fixture = project / "platform_initializer_entry.cpp"
    shutil.copyfile(here / "fixtures" / fixture.name, fixture)
    copy_files(args.startup.parent, project,
               ("startup_guard.cpp", "startup_guard.hpp", "startup_lock.cpp", "startup_lock.hpp", "startup_begin.cpp"))
    copy_files(args.cpp_manifest.parent, project, ("cpp_initializers.cpp", "cpp_initializers.hpp"))
    sources = ("platform_initializer.cpp", fixture.name, "cpp_initializers.cpp",
               "startup_guard.cpp", "startup_lock.cpp", "startup_begin.cpp")
    build_win32_fixture([project / name for name in sources], exe)
    proof = json.loads((project / "platform-initializer-manifest.json").read_bytes())
    original_image = args.image.read_bytes()
    original_sha256 = digest(original_image)
    if proof["image_sha256"] != original_sha256 or json.loads(args.startup.read_bytes())["image_sha256"] != original_sha256:
        raise ValueError("input image and startup receipts differ")
    fixture_image = exe.read_bytes()
    write_whole_pe_report(out / "whole-pe.json", original_image, fixture_image)
    with pefile.PE(data=original_image, fast_load=True) as original, pefile.PE(data=fixture_image, fast_load=True) as rebuilt:
        expected = [emulate(original, proof, scenario) for scenario in range(5)]
        entry, body, symbols = linked_body(exe, rebuilt, "_recovered_initialize_platform")
        cleanup = symbols["_recovered_platform_cleanup"]
        cleanup_bytes = read_code(original, proof["cleanup_va"], 1, exact=True)
        if cleanup_bytes != b"\xc3" or cleanup_bytes != read_code(rebuilt, cleanup, 1, exact=True):
            raise ValueError("linked cleanup is not the original immediate return")
        report(out / "bytes.json", {"cleanup_byte_exact": True, "cleanup_bytes": cleanup_bytes.hex(),
                                    "original_regions": proof["regions"], "rebuilt_body_size": len(body),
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
    observations, wrong = run_native_u32_launches(exe, expected, launches=10)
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
