"""Compare a recovered startup guard against x86 emulation and native reference code."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pefile
from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_EIP, UC_X86_REG_ESP

from compare_bytes import compare, link_symbols
from compare_pe import compare as compare_pe
from export_call_chain import read_relocations
from export_leaf import read_code
from export_startup_guard import STARTUP_INFO_SIZE, recover
from inspect_seh4_frame import EPILOGUE, recover as recover_frame


def emulate(pe, proof, scenario):
    frame = proof["frame"]
    caller = proof["caller_va"]
    epilogue = frame["epilogue_va"]
    _, prologue = recover_frame(pe, caller, epilogue)
    normal = proof["normal_continuation_va"]
    layout = frame["registration"]
    bounds = ((caller, normal), proof["filter_range"], proof["action_range"])
    code = [(begin, read_code(pe, begin, end - begin, exact=True)) for begin, end in bounds]
    code.extend(((layout["helper"], prologue), (epilogue, EPILOGUE)))
    stack_base = 0x31000000
    stack_entry = stack_base + 0x3e00
    main_return = 0x20000000
    fake_import = main_return + 4
    fake_filter_return = main_return + 8
    prior_chain = 0x31003f00
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(0, 4096)
    uc.mem_map(stack_base, 0x4000)
    pages = set()

    def install(address, data):
        for page in range(address & -4096, ((address + len(data) - 1) & -4096) + 4096, 4096):
            if page not in pages:
                uc.mem_map(page, 4096)
                pages.add(page)
        uc.mem_write(address, data)

    def read(address):
        return struct.unpack("<I", uc.mem_read(address, 4))[0]

    def write(address, value):
        uc.mem_write(address, struct.pack("<I", value))

    def run(start, stop):
        uc.emu_start(start, stop, count=256)
        if uc.reg_read(UC_X86_REG_EIP) != stop:
            raise ValueError(f"emulation did not reach {stop:#x}")

    for address, data in code:
        install(address, data)
    install(frame["cookie_va"], struct.pack("<I", 0xbb40e64e))
    install(proof["import_iat_va"], struct.pack("<I", fake_import))
    write(0, prior_chain)
    write(stack_entry, main_return)
    uc.reg_write(UC_X86_REG_ESP, stack_entry)
    startup_info = stack_entry - 4 + proof["startup_info_ebp_offset"]
    uc.mem_write(startup_info, bytes([0xa5]) * STARTUP_INFO_SIZE)
    run(caller, fake_import)
    esp = uc.reg_read(UC_X86_REG_ESP)
    ebp = uc.reg_read(UC_X86_REG_EBP)
    if (read(esp + 4) != startup_info or read(ebp + frame["frame_slots_from_ebp"]["scope_level"]) != 0
            or read(ebp + proof["initialized_local_ebp_offset"]) != proof["initialized_local_value"]):
        raise ValueError("original import arguments or guarded frame state differ")
    if scenario != 1:
        write(startup_info, STARTUP_INFO_SIZE)
    if scenario == 0:
        write(startup_info + 44, 0x10203040)
        uc.reg_write(UC_X86_REG_ESP, esp + 8)
        run(read(esp), normal)
        if read(ebp - 4) != 0xfffffffe:
            raise ValueError("normal path did not leave scope zero")
        return struct.pack("<II", 1, 0) + bytes(uc.mem_read(startup_info, STARTUP_INFO_SIZE))

    # Supply the two entry states a native dispatcher would provide. The reference
    # and generated Win32 PEs below exercise real exception dispatch independently.
    write(esp, fake_filter_return)
    run(proof["filter_range"][0], fake_filter_return)
    if uc.reg_read(UC_X86_REG_EAX) != 1:
        raise ValueError("scope zero did not select its handler")
    run(proof["action_range"][0], main_return)
    if read(0) != prior_chain or uc.reg_read(UC_X86_REG_ESP) != stack_entry + 4:
        raise ValueError("exception action failed to restore the chain and return")
    return struct.pack("<II", 0, uc.reg_read(UC_X86_REG_EAX)) + bytes(uc.mem_read(startup_info, STARTUP_INFO_SIZE))


def linked_body(executable, pe):
    symbols = link_symbols(executable.with_suffix(".map"))
    aep = pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if symbols["_fixture_start"] != aep:
        raise ValueError("fixture does not use the requested PE entry point")
    entry = symbols["_recovered_startup_guard"]
    end = min(address for address in symbols.values() if address > entry)
    return entry, read_code(pe, entry, end - entry, exact=True).rstrip(b"\xcc")


def relocations(pe, bounds):
    base = pe.OPTIONAL_HEADER.ImageBase
    return [{"va": rva + base, "type": kind} for rva, kind in read_relocations(pe)
            if any(begin <= rva + base < end for begin, end in bounds)]


def report(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "cfg", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("caller", "end", "epilogue"):
        parser.add_argument(f"--{name}", required=True, type=lambda value: int(value, 0))
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    out = args.out.resolve()
    project = out / "source"

    def python(script, *parameters):
        subprocess.run([sys.executable, "-B", here / script, *parameters], check=True, timeout=120)

    python("export_startup_guard.py", "--image", args.image, "--cfg", args.cfg, "--out", project,
           "--caller", hex(args.caller), "--end", hex(args.end), "--epilogue", hex(args.epilogue))
    proof = json.loads((project / "guard-manifest.json").read_bytes())
    entry_source = project / "startup_guard_entry.cpp"
    reference_source = project / "startup_guard_reference.cpp"
    for source in (entry_source, reference_source):
        shutil.copyfile(here / "fixtures" / source.name, source)
    exes = {name: out / name / "fixture.exe" for name in ("reference", "rebuilt")}
    for name, source in (("reference", reference_source), ("rebuilt", project / "startup_guard.cpp")):
        python("build_win32.py", source, entry_source, "--out", exes[name], "--map",
               "--deterministic", "--entry-symbol", "fixture_start")

    report(out / "fixture-pe-comparison.json",
           compare_pe(exes["reference"].read_bytes(), exes["rebuilt"].read_bytes()))
    image = args.image.read_bytes()
    with pefile.PE(data=image, fast_load=True) as original, \
            pefile.PE(str(exes["reference"]), fast_load=True) as reference, \
            pefile.PE(str(exes["rebuilt"]), fast_load=True) as rebuilt:
        if proof["image_sha256"] != hashlib.sha256(image).hexdigest():
            raise ValueError("input image changed during verification")
        production_ranges = [proof[key] for key in ("guard_range", "filter_range", "action_range")]
        original_code = [read_code(original, begin, end - begin, exact=True) for begin, end in production_ranges]
        reference_va, reference_body = linked_body(exes["reference"], reference)
        rebuilt_va, rebuilt_body = linked_body(exes["rebuilt"], rebuilt)
        report(out / "bytes.json", {
            "fixture_functions": compare(reference_body, rebuilt_body, reference_va, rebuilt_va,
                                         "recovered_startup_guard"),
            "original_bfbc2_ranges": [{"start": begin, "end": end, "size": len(code),
                                       "sha256": hashlib.sha256(code).hexdigest()}
                                      for (begin, end), code in zip(production_ranges, original_code, strict=True)],
            "original_layout": "three discontiguous regions of a larger startup function",
            "original_function_byte_match": None,
        })
        reference_relocs = relocations(reference, [(reference_va, reference_va + len(reference_body))])
        rebuilt_relocs = relocations(rebuilt, [(rebuilt_va, rebuilt_va + len(rebuilt_body))])
        report(out / "relocations.json", {
            "original_bfbc2_guard_filter_action": relocations(original, production_ranges),
            "reference_fixture_function": reference_relocs,
            "rebuilt_fixture_function": rebuilt_relocs,
            "fixture_function_relative_sites_match": (
                [(site["va"] - reference_va, site["type"]) for site in reference_relocs] ==
                [(site["va"] - rebuilt_va, site["type"]) for site in rebuilt_relocs]
            ),
        })
        expected = b"".join(emulate(original, proof, case) for case in range(3))

        # Reject a changed branch target before source emission would begin.
        action = proof["action_range"][0]
        offset = original.get_offset_from_rva(action - original.OPTIONAL_HEADER.ImageBase + 16)
        mutant = bytearray(image)
        mutant[offset] ^= 1
        with pefile.PE(data=bytes(mutant), fast_load=True) as pe:
            try:
                recover(pe, json.loads(args.cfg.read_bytes()), args.caller, args.end, args.epilogue)
            except ValueError as error:
                if str(error) != "unsupported scope zero exit action":
                    raise
            else:
                raise ValueError("accepted a changed early-return epilogue target")

    observations = {}
    for name, executable in exes.items():
        observations[name] = [subprocess.check_output([executable], timeout=15) for _ in range(10)]
        if observations[name] != [expected] * 10:
            raise ValueError(f"{name} native results differ from the emulated original")
    report(out / "behavior.json", {
        "original_emulation_scenarios": ["normal", "exception_before_write", "exception_after_partial_write"],
        "original_emulation_dispatch": "filter and action entries seeded explicitly",
        "native_launches": {name: len(outputs) for name, outputs in observations.items()},
        "native_matches_emulation": True,
        "observation_bytes_hex": expected.hex(),
        "changed_epilogue_branch_rejected": True,
    })
    print("Three original emulation cases matched both Win32 programs across 20 fresh native launches.")


if __name__ == "__main__":
    main()
