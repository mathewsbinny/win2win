"""Compare the first C++ initializer and decoded copy routines in native Win32."""

import argparse
from collections import Counter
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

from compare_bytes import compare, link_symbols
from export_leaf import read_code
from verify_startup_guard import relocations, report


def emulate(pe, first, copies, scenario):
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    mapped = set()

    def install(address, content):
        for page in range(address & -4096, ((address + len(content) - 1) & -4096) + 4096, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
        uc.mem_write(address, content)

    def read(va, count=1):
        words = struct.unpack(f"<{count}I", uc.mem_read(va, count * 4))
        return words[0] if count == 1 else words

    def write(va, value):
        install(va, struct.pack("<I", value & 0xffffffff))

    def install_code(address, size):
        install(address, read_code(pe, address, size, exact=True))

    stack = 0x31003f00
    sentinel = 0x20001000
    install(stack & -4096, bytes(4096))
    data = first["globals"]
    seed = 0x10203040 if scenario == 0 else 0xfedcba98
    expected_status = 0 if scenario == 0 else 0xffffffef
    result = [0, 0, 0]
    install_code(first["target_va"], first["size"])
    install_code(first["empty_cleanup_va"], first["empty_cleanup_size"])
    install_code(first["atexit_wrapper_va"], first["atexit_wrapper_size"])
    install_code(first["fatal_thunk"], 6)
    install(first["onexit_body_va"], b"\xc3")
    args_stub, fatal_stub = 0x20000000, 0x20000004
    install(args_stub, b"\xc3")
    install(fatal_stub, b"\xc3")
    write(first["getmainargs_iat"], args_stub)
    write(first["fatal_iat"], fatal_stub)
    for name, va in data.items():
        write(va, {"new_mode": 17, "wildcard": scenario}.get(name, 0))

    def hook(machine, address, _size, _context):
        if address == first["onexit_body_va"]:
            assert read(machine.reg_read(UC_X86_REG_ESP) + 4) == first["empty_cleanup_va"]
            result[0] = 1
            machine.reg_write(UC_X86_REG_EAX, int(scenario == 0))
        elif address == args_stub:
            actual = read(machine.reg_read(UC_X86_REG_ESP) + 4, 5)
            assert actual == (data["argc"], data["argv"], data["envp"], scenario, data["startup"])
            assert read(data["startup"]) == 17 and result[0] == 1
            result[1] = 2
            for name, value in (("argc", 3), ("argv", 0x31102000), ("envp", 0x31102100), ("startup", 19)):
                write(data[name], value)
            machine.reg_write(UC_X86_REG_EAX, expected_status)
        elif address == fatal_stub:
            assert read(data["status"]) == expected_status and result[1] == 2
            result[2] = read(machine.reg_read(UC_X86_REG_ESP) + 4)

    def run(entry):
        write(stack, sentinel)
        uc.reg_write(UC_X86_REG_ESP, stack)
        uc.emu_start(entry, sentinel, count=128)
        if uc.reg_read(UC_X86_REG_EIP) != sentinel or uc.reg_read(UC_X86_REG_ESP) != stack + 4:
            raise ValueError(f"{entry:#x}: did not return with a balanced stack")

    uc.hook_add(UC_HOOK_CODE, hook)
    run(first["target_va"])
    run(first["empty_cleanup_va"])
    result += [read(data[name]) for name in ("startup", "argc", "argv", "envp", "status")] + [seed, 2]
    for row in copies:
        src, dst, entry = row["read_va"], row["write_va"], row["target_va"]
        install_code(entry, row["size"])
        write(dst, 0xabababab)
        write(src, seed ^ entry)
        run(entry)
        result += [dst, read(dst)]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "startup", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    opts = parser.parse_args()
    here = Path(__file__).resolve().parent
    out = opts.out.resolve()
    project = out / "source"
    exe = out / "fixture" / "fixture.exe"

    def python(script, *args):
        subprocess.run([sys.executable, "-B", here / script, *args], check=True, timeout=120)

    python("export_cpp_initializers.py", "--image", opts.image, "--startup", opts.startup, "--out", project)
    plan = json.loads((project / "cpp-initializer-manifest.json").read_bytes())
    slots = plan["ordered_slots"]
    first = next(row for row in slots if row["kind"] != "null")
    if first["kind"] != "prepare_main_arguments":
        raise ValueError("first non-null C++ initializer is not the proved argument initializer")
    copies = [row for row in slots if row["kind"] == "copy_dword"]
    if not copies:
        raise ValueError("expected at least one verified copy initializer")
    rows = "\n".join(f"    {{{row['target_va']:#x}u, {row['read_va']:#x}u, {row['write_va']:#x}u}},"
                     for row in copies)
    (project / "copy_cases.hpp").write_text(f"static DWORD copy_cases[][3] = {{\n{rows}\n}};\n", encoding="ascii")
    for name in ("startup_begin.cpp", "startup_guard.cpp", "startup_guard.hpp", "startup_lock.cpp", "startup_lock.hpp"):
        shutil.copyfile(opts.startup.resolve().parent / name, project / name)
    fixture = project / "cpp_initializers_entry.cpp"
    shutil.copyfile(here / "fixtures" / fixture.name, fixture)
    python("build_win32.py", *(project / name for name in ("cpp_initializers.cpp", fixture.name, "startup_begin.cpp",
           "startup_guard.cpp", "startup_lock.cpp")), "--out", exe, "--entry-symbol", "fixture_start", "--map",
           "--deterministic")
    original_image = opts.image.read_bytes()
    original_sha256 = hashlib.sha256(original_image).hexdigest()
    if plan["image_sha256"] != original_sha256:
        raise ValueError("input image changed during verification")
    fixture_image = exe.read_bytes()
    with pefile.PE(data=original_image, fast_load=True) as original, \
            pefile.PE(data=fixture_image, fast_load=True) as rebuilt:
        expected = [emulate(original, first, copies, scenario) for scenario in range(2)]
        byte_width = len(expected[0]) * 4
        observations = []
        for _ in range(10):
            payload = subprocess.check_output([exe], timeout=15)
            observations.append([list(struct.unpack(f"<{len(expected[0])}I", payload[index:index + byte_width]))
                                 for index in range(0, len(payload), byte_width)])
        wrong = next((index for index, sample in enumerate(observations) if sample != expected), None)
        report(out / "behavior.json", {"original": expected, "rebuilt": observations[wrong if wrong is not None else 0],
               "first_divergent_launch": wrong, "native_launches": len(observations),
               "dword_copy_count": len(copies), "verified_crt_prefix": 1,
               "note": "copy initializers tested independently; unresolved slots were not traversed"})
        symbols = link_symbols(exe.with_suffix(".map"))
        fixture_entry = rebuilt.OPTIONAL_HEADER.ImageBase + rebuilt.OPTIONAL_HEADER.AddressOfEntryPoint
        if symbols["_fixture_start"] != fixture_entry:
            raise ValueError("unexpected Win32 PE entry point")
        entry = symbols["_recovered_prepare_main_arguments"]
        limit = min(va for va in symbols.values() if va > entry)
        rebuilt_body = read_code(rebuilt, entry, limit - entry, exact=True).rstrip(b"\xcc")
        target = first["target_va"]
        body = read_code(original, target, first["size"], exact=True)
        report(out / "bytes.json", compare(body, rebuilt_body, target, entry, "prepare_main_arguments"))
        report(out / "relocations.json", {"original": first["relocations"],
               "rebuilt": relocations(rebuilt, [(entry, entry + len(rebuilt_body))])})
    report(out / "whole-pe.json", {"original_sha256": original_sha256,
           "fixture_sha256": hashlib.sha256(fixture_image).hexdigest(),
           "exact": original_image == fixture_image, "fixture_pe_entry_va": fixture_entry,
           "scope": "BFBC2 image and authored startup fixture"})
    report(out / "coverage.json", {"slot_dispositions": dict(Counter(row["kind"] for row in slots)),
           "unresolved_prefix_slot": next(row for row in slots
                                          if row["kind"] not in ("null", "prepare_main_arguments", "copy_dword")),
           "constructor_dependencies_by_use": Counter(row["constructor_va"] for row in slots
                                                        if row["kind"] == "constructor_then_cleanup").most_common()})
    if wrong is not None:
        raise ValueError(f"initializer behavior first differed in native launch {wrong + 1}")
    print(f"First C++ initializer and {len(copies)} isolated copies matched both cases in 10 native launches.")


if __name__ == "__main__":
    main()
