"""Compare recovered startup locking and initializer control flow in Win32 and Unicorn."""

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
from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_EIP,
                               UC_X86_REG_ESP)

from compare_bytes import compare, link_symbols
from compare_pe import compare as compare_pe
from export_leaf import read_code
from export_startup_lock import recover
from reconstruction_runner import relocations, report


CASES = (
    (0, 0, 0, 0), (1, 2, 0, 0), (2, 0, 2, 0), (0, 0, 0, 9),
    (0, 1, 0, 0), (1, 1, 0, 0), (0, 2, 0, 0), (1, 0, 0, 0),
)
NAMES = ("first_initialization", "nested_after_initialization", "retry_twice", "c_initializer_failure",
         "initializing_fatal_returns", "nested_initializing_fatal_returns", "already_initialized",
         "nested_before_initialization")


def emulate(pe, proof, case):
    initial_lock, initial_state, retries, c_result = case
    entry, normal = proof["range"]
    failure = proof["early_return_path_va"]
    guard = proof["preceding_guard"]
    failure_call = guard["action_range"][1] - 6
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    mapped = set()

    def install(va, data):
        for page in range(va & -4096, ((va + len(data) - 1) & -4096) + 4096, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096)
                mapped.add(page)
        uc.mem_write(va, data)

    def read(va, count=1):
        values = struct.unpack(f"<{count}I", uc.mem_read(va, count * 4))
        return values[0] if count == 1 else values

    def write(va, value):
        uc.mem_write(va, struct.pack("<I", value))

    install(entry, read_code(pe, entry, normal - entry, exact=True))
    install(failure, read_code(pe, failure, failure_call - failure, exact=True))
    tib = 0x18000000
    stack = 0x31003e00
    owner = 0x31004000
    foreign = owner ^ 4
    install(0x18, struct.pack("<I", tib))
    install(tib + 4, struct.pack("<I", owner))
    install(stack & -4096, bytes(4096))
    uc.reg_write(UC_X86_REG_EBP, stack + 0x100)
    uc.reg_write(UC_X86_REG_ESP, stack)
    uc.reg_write(UC_X86_REG_EBX, 0)
    lock, state, seen = (proof["globals"][name]["va"] for name in ("lock", "state", "seen"))
    for address, initial in ((lock, (0, owner, foreign)[initial_lock]), (state, initial_state), (seen, 0)):
        install(address, struct.pack("<I", initial))

    stubs = {}
    for index, (name, row) in enumerate(proof["calls"].items()):
        stub = 0x20000000 + index * 16
        install(row["iat_va"], struct.pack("<I", stub))
        if row["thunk_va"] is not None:
            install(row["thunk_va"], read_code(pe, row["thunk_va"], 6, exact=True))
        cleanup = row["argument_count"] * 4
        install(stub, b"\xc3" if row["caller_cleans_stack"] else b"\xc2" + struct.pack("<H", cleanup))
        stubs[stub] = (name, row["argument_count"])

    trace = []
    atomics = []
    endpoints = (normal, failure_call)

    def hook(machine, address, _size, _context):
        nonlocal retries
        if address in endpoints:
            machine.emu_stop()
            return
        if address not in stubs:
            return
        name, argc = stubs[address]
        args = read(machine.reg_read(UC_X86_REG_ESP) + 4, argc)
        result = 0
        if name == "compare_exchange":
            if args != (lock, owner, 0):
                raise ValueError("wrong InterlockedCompareExchange arguments")
            result = read(lock)
            if result == 0:
                write(lock, owner)
            atomics.append((name, result))
        elif name == "exchange":
            if args != (lock, 0):
                raise ValueError("wrong InterlockedExchange arguments")
            result = read(lock)
            write(lock, 0)
            atomics.append((name, result))
        elif name == "sleep":
            if args != proof["delay_ms"] or retries == 0:
                raise ValueError("unexpected retry")
            trace.append(0x20000 + args)
            retries -= 1
            if retries == 0:
                write(lock, 0)
        elif name == "fatal":
            trace.append(0x10000 + args)
        else:
            table = proof["initializers"]["c" if name == "init_c" else "cpp"]
            if args != (table["begin_va"], table["end_va"]) or read(lock) == 0 or read(state) != 1:
                raise ValueError("wrong initializer table or startup state")
            trace.append(1 if name == "init_c" else 2)
            result = c_result if name == "init_c" else 0
        machine.reg_write(UC_X86_REG_EAX, result)

    # Stop before either the continuation or the failure path's epilogue call.
    for site in endpoints:
        install(site, b"\x90")
    uc.hook_add(UC_HOOK_CODE, hook)
    uc.emu_start(entry, 0, count=512)
    stopped = uc.reg_read(UC_X86_REG_EIP)
    if stopped not in endpoints or uc.reg_read(UC_X86_REG_ESP) != stack or retries:
        raise ValueError("startup fragment did not reach a balanced exit")
    continued = stopped == normal
    owner_state = {0: 0, owner: 1, foreign: 2}[read(lock)]
    result = (continued, 0 if continued else uc.reg_read(UC_X86_REG_EAX), owner_state, read(state), read(seen))
    packed = struct.pack("<14I", *result, len(trace), *trace, *([0] * (8 - len(trace))))
    return packed, {"continued": continued, "exit_code": result[1], "ownership": owner_state,
                    "state": result[3], "already_initialized": result[4], "call_trace": trace,
                    "atomic_observations": atomics}


def fixture_body(pe, path):
    symbols = link_symbols(path.with_suffix(".map"))
    actual_entry = pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if symbols["_fixture_start"] != actual_entry:
        raise ValueError("fixture is not linked at its declared PE entry")
    entry = symbols["_recovered_startup_lock"]
    limit = min(address for address in symbols.values() if address > entry)
    return entry, read_code(pe, entry, limit - entry, exact=True).rstrip(b"\xcc")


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

    def python(script, *arguments):
        subprocess.run([sys.executable, "-B", here / script, *arguments], check=True, timeout=120)

    python("export_startup_lock.py", "--image", args.image, "--cfg", args.cfg, "--out", project,
           "--caller", hex(args.caller), "--end", hex(args.end), "--epilogue", hex(args.epilogue))
    proof = json.loads((project / "startup-lock-manifest.json").read_bytes())
    for name in ("startup_lock_entry.cpp", "startup_lock_reference.cpp"):
        shutil.copyfile(here / "fixtures" / name, project / name)
    executables = {name: out / name / "fixture.exe" for name in ("reference", "rebuilt")}
    for name, implementation in (("reference", "startup_lock_reference.cpp"), ("rebuilt", "startup_lock.cpp")):
        python("build_win32.py", *(project / source for source in
                (implementation, "startup_guard.cpp", "startup_begin.cpp", "startup_lock_entry.cpp")),
               "--out", executables[name], "--map", "--deterministic", "--entry-symbol", "fixture_start")

    report(out / "fixture-pe-comparison.json",
           compare_pe(executables["reference"].read_bytes(), executables["rebuilt"].read_bytes()))
    image = args.image.read_bytes()
    if proof["image_sha256"] != hashlib.sha256(image).hexdigest():
        raise ValueError("input image changed during verification")
    with pefile.PE(data=image, fast_load=True) as original, \
            pefile.PE(str(executables["reference"]), fast_load=True) as reference, \
            pefile.PE(str(executables["rebuilt"]), fast_load=True) as rebuilt:
        cases = [emulate(original, proof, case) for case in CASES]
        expected = b"".join(data for data, _ in cases)
        reference_va, reference_body = fixture_body(reference, executables["reference"])
        rebuilt_va, rebuilt_body = fixture_body(rebuilt, executables["rebuilt"])
        report(out / "bytes.json", {
            "native_fixture_functions": compare(reference_body, rebuilt_body, reference_va, rebuilt_va,
                                                "recovered_startup_lock"),
            "original_fragment_range": proof["range"],
            "original_fragment_size": proof["range"][1] - proof["range"][0],
            "original_function_byte_match": None,
        })
        report(out / "relocations.json", {
            "original_bfbc2_fragment": relocations(original, [proof["range"]]),
            "reference_fixture_function": relocations(reference, [(reference_va, reference_va + len(reference_body))]),
            "rebuilt_fixture_function": relocations(rebuilt, [(rebuilt_va, rebuilt_va + len(rebuilt_body))]),
        })
        mutated = bytearray(image)
        branch = proof["calls"]["sleep"]["site_va"] + 7
        offset = original.get_offset_from_rva(branch - original.OPTIONAL_HEADER.ImageBase)
        mutated[offset] ^= 1
        cfg = json.loads(args.cfg.read_bytes())
        with pefile.PE(data=bytes(mutated), fast_load=True) as changed:
            try:
                recover(changed, cfg, proof["preceding_guard"])
            except ValueError as error:
                if str(error) != "unproved startup branch loop":
                    raise
            else:
                raise ValueError("accepted a changed retry edge")

    for executable in executables.values():
        for _ in range(10):
            if subprocess.check_output([executable], timeout=15) != expected:
                raise ValueError(f"{executable}: native and emulated lock observations differ")
    report(out / "behavior.json", {
        "scenarios": {name: observations for name, (_, observations) in zip(NAMES, cases, strict=True)},
        "native_launches": {name: 10 for name in executables},
        "native_matches_emulation": True,
        "changed_retry_edge_rejected": True,
        "dependency_boundary": "initializer and fatal callbacks are controlled, real Win32 atomics run in the fixtures",
    })
    print("Eight original emulation cases matched both Win32 programs across 20 fresh native launches.")


if __name__ == "__main__":
    main()
