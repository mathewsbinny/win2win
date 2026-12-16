"""Compare the original C initializer table with source running from a Win32 PE entry."""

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
from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                               UC_X86_REG_EIP, UC_X86_REG_ESP)

from compare_bytes import compare, link_symbols
from export_c_initializers import recover
from export_leaf import read_code
from reconstruction_runner import relocations, report, require


def emulate(pe, proof, scenario):
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    mapped = set()

    def install(address, content):
        for page in range(address & -4096, ((address + len(content) - 1) & -4096) + 4096, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
        uc.mem_write(address, content)

    def read(va, count=1):
        values = struct.unpack(f"<{count}I", uc.mem_read(va, count * 4))
        return values[0] if count == 1 else values

    def write(va, value):
        uc.mem_write(va, struct.pack("<I", value))

    spans = {row["name"]: row["range"] for row in proof["regions"]}
    frame = proof["sse2_frame"]
    for begin, end in (*spans.values(),
                       (frame["registration"]["helper"], frame["prologue_instruction_vas"][-1] + 1),
                       (frame["epilogue_va"], frame["epilogue_instruction_vas"][-1] + 1)):
        install(begin, read_code(pe, begin, end - begin, exact=True))
    install(frame["cookie_va"], struct.pack("<I", 0xbb40e64e))
    install(0, bytes(4))
    data = {name: row["va"] for name, row in proof["globals"].items()}
    values = {"fmode": 123, "commode": 456, "math_default": int(scenario == 1),
              "locale_mode": 0xffffffff if scenario == 0 else 0}
    for field, address in data.items():
        install(address, struct.pack("<I", values.get(field, proof["globals"][field]["initial"])))
    base = pe.OPTIONAL_HEADER.ImageBase
    install(base, bytes(512))
    wide = scenario in (1, 3)
    for offset, value in ((0, 0 if scenario == 2 else 0x5a4d), (60, 0x80), (0x80, 0x4550),
                          (0x98, 0x20b if wide else 0x10b), (0xf4, 16),
                          (0x104, 14 if scenario == 3 else 16), (0x168, 0xfee0), (0x178, 0)):
        write(base + offset, value)

    stack = 0x31003f00
    storage = 0x31002000
    returned = 0x20001000
    filter_return = returned + 4
    install(0x31002000, bytes(0x2000))
    apis = proof["imports"]
    write(storage + 8, 37)
    install(apis["fdiv_data"], struct.pack("<I", storage + 8))
    trace = []
    callback = None
    stubs = {}
    events = ("app_type", "encode", "fmode_ptr", "commode_ptr", "set_math", "control",
              "watson", "locale", "install", "terminate")
    for index, name in enumerate(events):
        stub = 0x20000000 + index * 16
        install(stub, b"\xc2\x04\x00" if name == "install" else b"\xc3")
        install(apis[name], struct.pack("<I", stub))
        stubs[stub] = (index + 1, name)

    cpuid_begin, cpuid_end = spans["CPUID probe"]
    cpuid_bytes = read_code(pe, cpuid_begin, cpuid_end - cpuid_begin, exact=True)
    cpuid_sites = {cpuid_begin + offset for offset in range(len(cpuid_bytes) - 1)
                   if cpuid_bytes[offset:offset + 2] == b"\x0f\xa2"}
    sse = proof["sse2_probe_va"]
    sse_instruction = sse + 16
    require(read_code(pe, sse_instruction, 4, exact=True) == b"\x66\x0f\x28\xc1", "unexpected SSE2 instruction bytes")
    finished_exception_filter = False

    def hook(machine, address, _size, _context):
        nonlocal callback, finished_exception_filter
        if address in cpuid_sites:
            leaf = machine.reg_read(UC_X86_REG_EAX)
            for reg, value in ((UC_X86_REG_EAX, 1), (UC_X86_REG_EBX, 0),
                               (UC_X86_REG_ECX, 0), (UC_X86_REG_EDX, (1 << 26) if leaf == 1 and scenario != 1 else 0)):
                machine.reg_write(reg, value)
            machine.reg_write(UC_X86_REG_EIP, address + 2)
        elif address == sse_instruction and scenario in (2, 3):
            ebp = machine.reg_read(UC_X86_REG_EBP)
            machine.reg_write(UC_X86_REG_ESP, machine.reg_read(UC_X86_REG_ESP) - 4)
            write(machine.reg_read(UC_X86_REG_ESP), filter_return)
            write(ebp - 20, storage + 16)
            write(storage + 16, storage + 32)
            write(storage + 32, 0xc000001d if scenario == 2 else 0xc0000005)
            machine.reg_write(UC_X86_REG_EIP, sse + 29)
        elif address == filter_return:
            if machine.reg_read(UC_X86_REG_EAX) != 1:
                raise ValueError("original SSE2 filter declined its expected exception")
            finished_exception_filter = True
            machine.reg_write(UC_X86_REG_EIP, sse + 57)
        elif address in stubs:
            number, name = stubs[address]
            args = machine.reg_read(UC_X86_REG_ESP) + 4
            result = 0
            if name == "app_type":
                require(read(args) == 2, "unexpected __set_app_type argument")
            elif name == "encode":
                require(read(args) == 0xffffffff, "unexpected _encode_pointer argument")
                result = 0x12345678
            elif name == "fmode_ptr":
                result = storage
            elif name == "commode_ptr":
                result = storage + 4
            elif name == "set_math":
                require(spans["math callback"][0] == read(args), "unexpected math callback argument")
            elif name == "control":
                require(read(args, 3) == (0, 0x10000, 0x30000), "unexpected _controlfp_s arguments")
                result = int(scenario == 1)
            elif name == "watson":
                require(read(args, 5) == (0, 0, 0, 0, 0), "unexpected watson arguments")
            elif name == "locale":
                require(read(args) == 0xffffffff, "unexpected locale argument")
            elif name == "install":
                callback = read(args)
            trace.append(number)
            machine.reg_write(UC_X86_REG_EAX, result)

    install(filter_return, b"\x90")
    uc.hook_add(UC_HOOK_CODE, hook)
    for row in proof["original_slots"]:
        if row["target_va"] is not None:
            write(stack, returned)
            uc.reg_write(UC_X86_REG_ESP, stack)
            uc.emu_start(row["target_va"], returned, count=500)
            if (uc.reg_read(UC_X86_REG_EIP) != returned or uc.reg_read(UC_X86_REG_EAX) != 0 or
                    uc.reg_read(UC_X86_REG_ESP) != stack + 4):
                raise ValueError("C initializer did not return zero with cdecl cleanup")
    if finished_exception_filter != (scenario in (2, 3)) or callback != proof["filter_va"]:
        raise ValueError("expected SSE2 exception state or installed callback differs")
    # The C++ table is a controlled dependency in the native integration fixture.
    trace.append(11)
    write(stack, returned)
    write(stack + 4, storage + 16)
    write(storage + 16, storage + 32)
    write(storage + 32, 123 if scenario == 1 else 0xe06d7363)
    write(storage + 32 + 16, 2 if scenario == 2 else 3)
    write(storage + 32 + 20, 0x1994000 if scenario == 3 else 0x19930522)
    uc.reg_write(UC_X86_REG_ESP, stack)
    uc.emu_start(callback, returned, count=100)
    if (uc.reg_read(UC_X86_REG_EIP) != returned or uc.reg_read(UC_X86_REG_EAX) != 0 or
            uc.reg_read(UC_X86_REG_ESP) != stack + 8):
        raise ValueError("exception filter did not continue search with stdcall cleanup")
    observed = [read(data[name]) for name in ("managed", "onexit_begin", "onexit_end")]
    observed += [read(storage), read(storage + 4), read(data["fdiv"]), read(data["sse2"]), 2]
    return struct.pack("<25I", *observed, len(trace), *trace, *([0] * (16 - len(trace)))), {
        "state_dwords": observed, "callback_order": trace, "sse2_filter_and_action_seeded": finished_exception_filter,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "startup", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    project = out / "source"
    startup_dir = args.startup.resolve().parent
    exe = out / "fixture" / "fixture.exe"

    def python(script, *arguments):
        subprocess.run([sys.executable, "-B", here / script, *arguments], check=True, timeout=120)

    python("export_c_initializers.py", "--image", args.image, "--startup", args.startup, "--out", project)
    for name in ("startup_begin.cpp", "startup_guard.cpp", "startup_guard.hpp", "startup_lock.cpp", "startup_lock.hpp"):
        shutil.copyfile(startup_dir / name, project / name)
    shutil.copyfile(here / "fixtures/c_initializers_entry.cpp", project / "c_initializers_entry.cpp")
    python("build_win32.py", *(project / name for name in ("c_initializers.cpp", "c_initializers_entry.cpp",
           "startup_begin.cpp", "startup_guard.cpp", "startup_lock.cpp")),
           "--out", exe, "--entry-symbol", "fixture_start", "--map", "--deterministic")
    proof = json.loads((project / "c-initializer-manifest.json").read_bytes())
    original_image = args.image.read_bytes()
    original_digest = hashlib.sha256(original_image).hexdigest()
    if proof["image_sha256"] != original_digest:
        raise ValueError("input image changed during verification")
    fixture_image = exe.read_bytes()
    with pefile.PE(data=original_image, fast_load=True) as original, \
            pefile.PE(data=fixture_image, fast_load=True) as rebuilt:
        cases = [emulate(original, proof, scenario) for scenario in range(4)]
        expected = b"".join(payload for payload, _ in cases)
        symbols = link_symbols(exe.with_suffix(".map"))
        fixture_entry = rebuilt.OPTIONAL_HEADER.ImageBase + rebuilt.OPTIONAL_HEADER.AddressOfEntryPoint
        if symbols["_fixture_start"] != fixture_entry:
            raise ValueError("fixture PE entry point did not match")
        bytes_report = []
        reloc_report = []
        spans = {row["name"]: row["range"] for row in proof["regions"]}
        for name, label in (("application", "recovered_configure_crt"), ("CPU initializer", "recovered_initialize_cpu"),
                            ("install unhandled C++ exception filter", "recovered_install_exception_filter")):
            beg, end = spans[name]
            entry = symbols["_" + label]
            next_symbol = min(va for va in symbols.values() if va > entry)
            body = read_code(rebuilt, entry, next_symbol - entry, exact=True).rstrip(b"\xcc")
            row = compare(read_code(original, beg, end - beg, exact=True), body, beg, entry, label)
            bytes_report.append(row)
            reloc_report.append({"symbol": label, "original": relocations(original, [(beg, end)]),
                                 "rebuilt": relocations(rebuilt, [(entry, entry + len(body))])})
        app_begin, app_end = spans["application"]
        original_app = read_code(original, app_begin, app_end - app_begin, exact=True)
        operand = original_app.index(struct.pack("<I", proof["imports"]["app_type"]))
        mutant = bytearray(original_image)
        offset = original.get_offset_from_rva(app_begin - original.OPTIONAL_HEADER.ImageBase) + operand
        struct.pack_into("<I", mutant, offset, proof["imports"]["fmode_ptr"])
        with pefile.PE(data=bytes(mutant), fast_load=True) as pe:
            try:
                recover(pe, json.loads(args.startup.read_bytes()))
            except ValueError as error:
                if not str(error).endswith("expected __set_app_type"):
                    raise
            else:
                raise ValueError("accepted a different CRT import in the configuration initializer")
    runs = [subprocess.check_output([exe], timeout=15) for _ in range(10)]
    original_rows = [[*payload] for payload, _ in cases]
    divergence = next((index for index, run in enumerate(runs) if run != expected), None)
    sample = runs[divergence] if divergence is not None else runs[0]
    rebuilt_rows = [list(sample[i:i + 100]) for i in range(0, len(sample), 100)]
    matched = divergence is None
    report(out / "bytes.json", bytes_report)
    report(out / "relocations.json", reloc_report)
    report(out / "whole-pe.json", {"original_sha256": original_digest,
           "fixture_sha256": hashlib.sha256(fixture_image).hexdigest(),
           "exact": original_image == fixture_image, "scope": "BFBC2 image and authored startup fixture"})
    report(out / "behavior.json", {"native_launches": len(runs), "native_matches_emulation": matched,
           "fixture_pe_entry_va": fixture_entry,
           "original_case_bytes": original_rows, "rebuilt_case_bytes": rebuilt_rows,
           "first_divergent_launch": divergence,
           "scenarios": [observations for _, observations in cases],
           "wrong_crt_import_rejected": True,
           "dependency_boundary": "legacy CRT calls and C++ initializers controlled; native x86 exceptions tested"})
    if not matched:
        raise ValueError("emulated and rebuilt initializer observations differ")
    print("Four original initializer scenarios matched 10 fresh launches of the rebuilt Win32 startup fixture.")


if __name__ == "__main__":
    main()
