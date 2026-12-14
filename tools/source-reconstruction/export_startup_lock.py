"""Recover the Win32 CRT initialization lock and initializer table boundaries."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile

from export_call_chain import read_imports
from export_leaf import read_code
from export_startup_guard import HEADER as GUARD_HEADER, emit as emit_guard, recover as recover_guard, relative
from inspect_seh4 import u32


LOCK = re.compile(
    rb"\xc7\x45\xfc\x01\0\0\0\x64\xa1\x18\0\0\0\x8b\x70\x04"
    rb"\xbf(?P<lock>.{4})(?P<retry>\x6a\0\x56\x57\xff\x15)(?P<compare_exchange>.{4})"
    rb"\x85\xc0\x74(?P<claim>.)\x3b\xc6\x75(?P<busy>.)\x33\xf6\x46\x8b\xde\xeb(?P<own>.)"
    rb"(?P<delay>\x68)(?P<delay_ms>.{4})\xff\x15(?P<sleep>.{4})\xeb(?P<loop>.)"
    rb"(?P<claimed>\x33\xf6\x46)(?P<test_state>\xa1)(?P<state>.{4})"
    rb"\x3b\xc6\x75(?P<state_not_initializing>.)\x6a(?P<fatal_code>.)\xe8(?P<fatal>.{4})"
    rb"\x59\xeb(?P<fatal_returned>.)"
    rb"(?P<check_zero>\xa1)(?P<state_zero>.{4})\x85\xc0\x75(?P<already_initialized>.)"
    rb"\x89\x35(?P<set_initializing>.{4})\x68(?P<c_end>.{4})\x68(?P<c_begin>.{4})"
    rb"\xe8(?P<init_c>.{4})\x59\x59\x85\xc0\x74(?P<c_succeeded>.)\xe9(?P<c_failed>.{4})"
    rb"(?P<set_seen>\x89\x35)(?P<seen>.{4})"
    rb"(?P<check_constructors>\xa1)(?P<state_constructors>.{4})\x3b\xc6\x75(?P<constructors_done>.)"
    rb"\x68(?P<cpp_end>.{4})\x68(?P<cpp_begin>.{4})\xe8(?P<init_cpp>.{4})\x59\x59"
    rb"\xc7\x05(?P<set_initialized>.{4})\x02\0\0\0"
    rb"(?P<release>\x85\xdb)\x75(?P<keep_owner>.)\x53\x57\xff\x15(?P<exchange>.{4})", re.S)


def image_data(pe, va, size, *, writable=False):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    if section is None or not section.Characteristics & 0x40000000 or section.Characteristics & 0x20000000:
        raise ValueError(f"{va:#x}: expected readable non-code storage")
    if writable != bool(section.Characteristics & 0x80000000):
        raise ValueError(f"{va:#x}: unexpected data permissions")
    offset = rva - section.VirtualAddress
    if not 0 <= offset < offset + size <= section.Misc_VirtualSize:
        raise ValueError(f"{va:#x}: selection crosses virtual section bounds")
    available = max(0, min(size, section.SizeOfRawData - offset))
    if not writable and available != size:
        raise ValueError("initializer table is not file-backed")
    raw = pe.get_data(rva, available) if available else b""
    if len(raw) != available:
        raise ValueError("truncated image data")
    return raw + bytes(size - available), section.Name.rstrip(b"\0").decode("ascii")


def init_table(pe, begin, end):
    size = end - begin
    if not 0 < size <= 65536 or size % 4 or begin % 4:
        raise ValueError("invalid initializer table bounds")
    raw, section = image_data(pe, begin, size)
    targets = []
    for index, (target,) in enumerate(struct.iter_unpack("<I", raw)):
        if target:
            read_code(pe, target, 1, exact=True)
        targets.append({"slot_va": begin + index * 4, "target_va": target or None})
    return {"begin_va": begin, "end_va": end, "table_section": section, "slots": targets}


def verify_calls(pe, match, entry):
    imports = read_imports(pe)
    calls = {}
    for name, symbol, argc, dll in (
        ("compare_exchange", b"InterlockedCompareExchange", 3, b"kernel32.dll"),
        ("sleep", b"Sleep", 1, b"kernel32.dll"),
        ("exchange", b"InterlockedExchange", 2, b"kernel32.dll"),
        ("fatal", b"_amsg_exit", 1, b"msvcr80.dll"),
        ("init_c", b"_initterm_e", 2, b"msvcr80.dll"),
        ("init_cpp", b"_initterm", 2, b"msvcr80.dll"),
    ):
        cdecl = dll == b"msvcr80.dll"
        if cdecl:
            target = relative(match, name, entry)
            thunk = read_code(pe, target, 6, exact=True)
            if thunk[:2] != b"\xff\x25":
                raise ValueError(f"{name}: expected an import tail thunk")
            iat = u32(thunk[2:])
        else:
            iat = u32(match[name])
            target = None
        if imports.get(iat) != (dll, symbol):
            raise ValueError(f"{name}: unexpected import identity")
        calls[name] = {"site_va": entry + match.start(name) - (1 if cdecl else 2),
                       "iat_va": iat, "thunk_va": target, "argument_count": argc,
                       "caller_cleans_stack": cdecl, "symbol": symbol.decode("ascii"),
                       "dll": dll.decode("ascii")}
    return calls


def recover(pe, cfg, guard):
    entry = guard["normal_continuation_va"]
    match = LOCK.match(read_code(pe, entry, 256))
    if match is None:
        raise ValueError("unsupported CRT lock and initialization sequence")
    end = entry + match.end()
    branches = {branch: entry + match.start(target) for branch, target in (
        ("claim", "claimed"), ("busy", "delay"), ("own", "test_state"), ("loop", "retry"),
        ("state_not_initializing", "check_zero"), ("fatal_returned", "check_constructors"),
        ("already_initialized", "set_seen"), ("c_succeeded", "check_constructors"),
        ("constructors_done", "release"),
    )}
    branches["keep_owner"] = end
    branches["c_failed"] = guard["action_range"][0] + 3
    for branch, target in branches.items():
        if relative(match, branch, entry) != target:
            raise ValueError(f"unproved startup branch {branch}")

    state = u32(match["state"])
    if any(u32(match[name]) != state for name in ("state_zero", "state_constructors",
                                                   "set_initializing", "set_initialized")):
        raise ValueError("inconsistent startup state storage")
    globals_ = {name: u32(match[name]) for name in ("lock", "state", "seen")}
    if len(set(globals_.values())) != 3:
        raise ValueError("startup globals overlap")
    data = {}
    for name, va in globals_.items():
        initial, section = image_data(pe, va, 4, writable=True)
        if va % 4 or u32(initial):
            raise ValueError(f"{name}: expected an aligned, zero-initialized dword")
        data[name] = {"va": va, "initial": 0, "section": section}

    inside = {row["address"]: bytes.fromhex(row["bytes"]) for row in cfg["instructions"]
              if entry <= row["address"] < end}
    pc = entry
    while pc < end:
        instruction = inside.get(pc)
        if not instruction or not match[0].startswith(instruction, pc - entry):
            raise ValueError(f"{pc:#x}: CFG does not cover the startup lock")
        pc += len(instruction)
    if pc != end:
        raise ValueError("unproved startup lock boundary")
    calls = verify_calls(pe, match, entry)
    cfg_edges = {(row["from"], row["to"], row["kind"]) for row in cfg["edges"]}
    for row in calls.values():
        target = row["thunk_va"]
        edge = (row["site_va"], target, "call_direct" if target else "call_import")
        if edge not in cfg_edges:
            raise ValueError(f"startup CFG is missing call to {row['symbol']}")
    branch_edges = []
    for name, target in branches.items():
        site = entry + match.start(name) - 1
        kind = "jump_direct" if name in ("own", "loop", "fatal_returned", "c_failed") else "branch_taken"
        if (site, target, kind) not in cfg_edges:
            raise ValueError(f"startup CFG is missing branch {name}")
        branch_edges.append({"name": name, "site_va": site, "target_va": target, "kind": kind})

    return {
        "schema": "win2win.x86-startup-lock.v1",
        "range": [entry, end],
        "instruction_vas": sorted(inside),
        "early_return_path_va": relative(match, "c_failed", entry),
        "owner_source": "x86 NT_TIB.StackBase",
        "delay_ms": u32(match["delay_ms"]),
        "fatal_code": match["fatal_code"][0],
        "initializer_failure_code": guard["exception_return_value"],
        "globals": data,
        "calls": calls,
        "branches": branch_edges,
        "initializers": {name: init_table(pe, u32(match[f"{name}_begin"]), u32(match[f"{name}_end"]))
                         for name in ("c", "cpp")},
    }


HEADER = """#pragma once
#include "startup_guard.hpp"

struct Win2WinStartupGlobals {
    volatile LONG lock;
    LONG state;
    LONG already_initialized;
};

struct Win2WinInitializers {
    int (__cdecl* run_c)();
    void (__cdecl* run_cpp)();
    void (__cdecl* report_fatal)(unsigned);
    void (WINAPI* delay)(DWORD);
};

extern "C" LONG __cdecl recovered_startup_owner();
extern "C" Win2WinStartupGuardResult __cdecl recovered_startup_lock(
    Win2WinStartupGlobals* globals, LONG owner, const Win2WinInitializers* initializers);
extern "C" Win2WinStartupGuardResult __cdecl recovered_startup_begin(
    STARTUPINFOA* startup_info, Win2WinStartupGlobals* globals, const Win2WinInitializers* initializers,
    Win2WinStartupInfoCall read_info = &GetStartupInfoA);
"""


def emit(proof):
    return f'''#include "startup_lock.hpp"

extern "C" __declspec(noinline) Win2WinStartupGuardResult __cdecl recovered_startup_lock(
    Win2WinStartupGlobals* globals, LONG owner, const Win2WinInitializers* initializers) {{
    bool nested = false;
    for (;;) {{
        const LONG previous = InterlockedCompareExchange(&globals->lock, owner, 0);
        if (previous == 0) {{
            break;
        }}
        if (previous == owner) {{
            nested = true;
            break;
        }}
        initializers->delay({proof["delay_ms"]}u);
    }}
    if (globals->state == 1) {{
        initializers->report_fatal({proof["fatal_code"]}u);
    }} else if (globals->state == 0) {{
        globals->state = 1;
        if (initializers->run_c() != 0) {{
            return {{false, {proof["initializer_failure_code"]:#x}u}};
        }}
    }} else {{
        globals->already_initialized = 1;
    }}
    if (globals->state == 1) {{
        initializers->run_cpp();
        globals->state = 2;
    }}
    if (!nested) {{
        InterlockedExchange(&globals->lock, 0);
    }}
    return {{true, 0}};
}}
'''


BEGIN = '''#include "startup_lock.hpp"
#include <cstddef>
#include <intrin.h>

static_assert(sizeof(void*) == 4);
static_assert(offsetof(NT_TIB, Self) == 0x18);
static_assert(offsetof(NT_TIB, StackBase) == 4);

extern "C" LONG __cdecl recovered_startup_owner() {
    const auto tib = reinterpret_cast<const NT_TIB*>(__readfsdword(offsetof(NT_TIB, Self)));
    return static_cast<LONG>(reinterpret_cast<ULONG_PTR>(tib->StackBase));
}

extern "C" Win2WinStartupGuardResult __cdecl recovered_startup_begin(
    STARTUPINFOA* startup_info, Win2WinStartupGlobals* globals, const Win2WinInitializers* initializers,
    Win2WinStartupInfoCall read_info) {
    const auto guard = recovered_startup_guard(startup_info, read_info);
    if (!guard.continue_startup) {
        return guard;
    }
    return recovered_startup_lock(globals, recovered_startup_owner(), initializers);
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "cfg", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("caller", "end", "epilogue"):
        parser.add_argument(f"--{name}", required=True, type=lambda value: int(value, 0))
    args = parser.parse_args()
    try:
        image = args.image.read_bytes()
        cfg = json.loads(args.cfg.read_bytes())
        with pefile.PE(data=image, fast_load=True) as pe:
            guard = recover_guard(pe, cfg, args.caller, args.end, args.epilogue)
            proof = recover(pe, cfg, guard)
        proof["image_sha256"] = hashlib.sha256(image).hexdigest()
        proof["preceding_guard"] = guard
        args.out.mkdir(parents=True, exist_ok=False)
        for name, contents in (
            ("startup_guard.hpp", GUARD_HEADER), ("startup_guard.cpp", emit_guard(guard)),
            ("startup_lock.hpp", HEADER), ("startup_lock.cpp", emit(proof)),
            ("startup_begin.cpp", BEGIN),
            ("startup-lock-manifest.json", json.dumps(proof, indent=2) + "\n"),
        ):
            (args.out / name).write_text(contents, encoding="utf-8")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
