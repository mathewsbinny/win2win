"""Compare the first C++ initializer and decoded copy routines in native Win32."""

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil

import pefile
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP

from compare_bytes import compare
from export_leaf import read_code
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


def emulate(pe, first, copies, scenario):
    emu = X86Emulator()
    stack = 0x31003f00
    sentinel = 0x20001000
    emu.install(stack & -4096, bytes(4096))
    data = first["globals"]
    seed = 0x10203040 if scenario == 0 else 0xfedcba98
    expected_status = 0 if scenario == 0 else 0xffffffef
    result = [0, 0, 0]
    emu.install_code(pe, first["target_va"], first["size"])
    emu.install_code(pe, first["empty_cleanup_va"], first["empty_cleanup_size"])
    emu.install_code(pe, first["atexit_wrapper_va"], first["atexit_wrapper_size"])
    emu.install_code(pe, first["fatal_thunk"], 6)
    emu.install_stub(first["onexit_body_va"], None, stdcall_bytes=0)
    args_stub, fatal_stub = 0x20000000, 0x20000004
    emu.install_stub(args_stub, first["getmainargs_iat"], stdcall_bytes=0)
    emu.install_stub(fatal_stub, first["fatal_iat"], stdcall_bytes=0)
    for name, va in data.items():
        emu.write_u32(va, {"new_mode": 17, "wildcard": scenario}.get(name, 0))

    def hook(machine, address, _size, _context):
        if address == first["onexit_body_va"]:
            require(emu.read_u32(machine.reg_read(UC_X86_REG_ESP) + 4) == first["empty_cleanup_va"],
                    "unexpected onexit cleanup argument")
            result[0] = 1
            machine.reg_write(UC_X86_REG_EAX, int(scenario == 0))
        elif address == args_stub:
            actual = emu.read_u32(machine.reg_read(UC_X86_REG_ESP) + 4, 5)
            require(actual == (data["argc"], data["argv"], data["envp"], scenario, data["startup"]),
                    "unexpected __getmainargs arguments")
            require(emu.read_u32(data["startup"]) == 17 and result[0] == 1,
                    "unexpected startup mode or onexit ordering")
            result[1] = 2
            for name, value in (("argc", 3), ("argv", 0x31102000), ("envp", 0x31102100), ("startup", 19)):
                emu.write_u32(data[name], value)
            machine.reg_write(UC_X86_REG_EAX, expected_status)
        elif address == fatal_stub:
            require(emu.read_u32(data["status"]) == expected_status and result[1] == 2,
                    "unexpected fatal status or call ordering")
            result[2] = emu.read_u32(machine.reg_read(UC_X86_REG_ESP) + 4)

    emu.add_code_hook(hook)
    emu.call(first["target_va"], stack, sentinel, count=128)
    emu.call(first["empty_cleanup_va"], stack, sentinel, count=128)
    result += [emu.read_u32(data[name]) for name in ("startup", "argc", "argv", "envp", "status")] + [seed, 2]
    for row in copies:
        src, dst, entry = row["read_va"], row["write_va"], row["target_va"]
        emu.install_code(pe, entry, row["size"])
        emu.write_u32(dst, 0xabababab)
        emu.write_u32(src, seed ^ entry)
        emu.call(entry, stack, sentinel, count=128)
        result += [dst, emu.read_u32(dst)]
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

    run_python("export_cpp_initializers.py", "--image", opts.image, "--startup", opts.startup, "--out", project)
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
    copy_files(opts.startup.resolve().parent, project,
               ("startup_begin.cpp", "startup_guard.cpp", "startup_guard.hpp", "startup_lock.cpp", "startup_lock.hpp"))
    fixture = project / "cpp_initializers_entry.cpp"
    shutil.copyfile(here / "fixtures" / fixture.name, fixture)
    build_win32_fixture(
        [project / name for name in ("cpp_initializers.cpp", fixture.name, "startup_begin.cpp",
                                     "startup_guard.cpp", "startup_lock.cpp")],
        exe,
    )
    original_image = opts.image.read_bytes()
    original_sha256 = digest(original_image)
    if plan["image_sha256"] != original_sha256:
        raise ValueError("input image changed during verification")
    fixture_image = exe.read_bytes()
    with pefile.PE(data=original_image, fast_load=True) as original, \
            pefile.PE(data=fixture_image, fast_load=True) as rebuilt:
        expected = [emulate(original, first, copies, scenario) for scenario in range(2)]
        observations, wrong = run_native_u32_launches(exe, expected, launches=10)
        report(out / "behavior.json", {"original": expected, "rebuilt": observations[wrong if wrong is not None else 0],
               "first_divergent_launch": wrong, "native_launches": len(observations),
               "dword_copy_count": len(copies), "verified_crt_prefix": 1,
               "note": "copy initializers tested independently; unresolved slots were not traversed"})
        entry, rebuilt_body, symbols = linked_body(exe, rebuilt, "_recovered_prepare_main_arguments")
        fixture_entry = symbols["_fixture_start"]
        target = first["target_va"]
        body = read_code(original, target, first["size"], exact=True)
        report(out / "bytes.json", compare(body, rebuilt_body, target, entry, "prepare_main_arguments"))
        report(out / "relocations.json", {"original": first["relocations"],
               "rebuilt": relocations(rebuilt, [(entry, entry + len(rebuilt_body))])})
    write_whole_pe_report(out / "whole-pe.json", original_image, fixture_image,
                          extra={"fixture_pe_entry_va": fixture_entry})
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
