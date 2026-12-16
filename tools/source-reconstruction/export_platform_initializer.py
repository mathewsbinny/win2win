"""Reconstruct a verified Win32 platform initializer and its six callees."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import iter_unpack

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

from export_call_chain import read_imports, read_relocations
from export_leaf import read_code
from export_startup_guard import relative
from export_startup_lock import image_data
from inspect_seh4 import u32


ENTRY = re.compile(rb"\xe8(?P<group>.{4})\x68(?P<cleanup>.{4})\xe8(?P<atexit>.{4})\x59\xc3", re.S)
ATEXIT = re.compile(rb"\xff\x74\x24\x04\xe8(?P<onexit>.{4})\xf7\xd8\x1b\xc0\xf7\xd8\x59\x48\xc3", re.S)
GROUP = re.compile(rb"\xe8(?P<reserve>.{4})\xe8(?P<tls0>.{4})\xe8(?P<registry>.{4})"
                   rb"\xe8(?P<tls1>.{4})\xe8(?P<tls2>.{4})\xe9(?P<tls3>.{4})", re.S)
RESERVE = re.compile(
    rb"\x80\x3d(?P<started>.{4})\0\x0f\x85\x8d\0\0\0\x56\x8b\x35(?P<allocate>.{4})"
    rb"\x6a\x04\x68\0\x20\0\0\x68(?P<size_initial>.{4})\xc6\x05(?P<mark_started>.{4})\x01"
    rb"\x6a\0\xc7\x05(?P<used>.{4})\0\0\0\0\xc7\x05(?P<base_clear>.{4})\0\0\0\0"
    rb"\xc7\x05(?P<size_store>.{4})(?P<size_saved>.{4})\xff\xd6\x85\xc0\xa3(?P<base_store>.{4})\x75\x47"
    rb"\x57\x8b\x3d(?P<diagnostic>.{4})\x8d\xa4\x24\0\0\0\0"
    rb"\xa1(?P<size_load>.{4})\xd1\xe8\x3d(?P<minimum>.{4})\xa3(?P<size_shr>.{4})\x73\x0b"
    rb"\x68(?P<message>.{4})\xff\xd7\x83\xc4\x04\xcc"
    rb"\xa1(?P<size_retry>.{4})\x6a\x04\x68\0\x20\0\0\x50\x6a\0\xff\xd6\x85\xc0"
    rb"\xa3(?P<base_retry>.{4})\x74\xc8\x5f\x5e\xc3", re.S)
REGISTRY = re.compile(
    rb"\x83\x3d(?P<current>.{4})\0\x75\x1e\xc7\x05(?P<active>.{4})\x01\0\0\0"
    rb"\xc7\x05(?P<descriptor_cell>.{4})(?P<descriptor>.{4})"
    rb"\xc7\x05(?P<set_current>.{4})(?P<current_value>.{4})\xc3", re.S)
TLS = re.compile(rb"\xff\x15(?P<tls_alloc>.{4})\xa3(?P<index>.{4})\xc3", re.S)
TLS_GUARDED = re.compile(rb"\x80\x3d(?P<guard>.{4})\0\x75\x12\xc6\x05(?P<mark_guard>.{4})\x01"
                         rb"\xff\x15(?P<tls_alloc>.{4})\xa3(?P<index>.{4})\xc3", re.S)


def recover(pe, ordered):
    slots = ordered["ordered_slots"]
    first = next(row for row in slots if row["kind"] not in ("null", "prepare_main_arguments", "copy_dword"))
    entry = first["target_va"]
    regions = {}

    def shape(pattern, va, name):
        result = pattern.match(read_code(pe, va, 256))
        if result is None:
            raise ValueError(f"{va:#x}: unsupported {name}")
        regions[name] = (va, va + result.end())
        return result

    wrapper = shape(ENTRY, entry, "initializer")
    cleanup = u32(wrapper["cleanup"])
    if read_code(pe, cleanup, 1, exact=True) != b"\xc3":
        raise ValueError("platform cleanup is not an immediate return")
    regions["cleanup"] = (cleanup, cleanup + 1)
    atexit = relative(wrapper, "atexit", entry)
    args_initializer = next(row for row in slots if row["kind"] == "prepare_main_arguments")
    if atexit != args_initializer["atexit_wrapper_va"]:
        raise ValueError("platform initializer uses a different cleanup registration path")
    atexit_body = shape(ATEXIT, atexit, "atexit wrapper")
    onexit = relative(atexit_body, "onexit", atexit)
    read_code(pe, onexit, 1, exact=True)
    group_va = relative(wrapper, "group", entry)
    group = shape(GROUP, group_va, "platform dispatch")
    callees = {name: relative(group, name, group_va) for name in ("reserve", "tls0", "registry", "tls1", "tls2", "tls3")}
    reserve = shape(RESERVE, callees["reserve"], "virtual reservation")
    registry = shape(REGISTRY, callees["registry"], "registry insertion")
    tls = [shape(TLS_GUARDED if index == 1 else TLS, callees[f"tls{index}"], f"TLS slot {index}")
           for index in range(4)]

    for match, names in (
        (reserve, ("started", "mark_started")), (reserve, ("size_initial", "size_saved")),
        (reserve, ("size_store", "size_load", "size_shr", "size_retry")),
        (reserve, ("base_clear", "base_store", "base_retry")), (registry, ("current", "set_current")),
        (registry, ("descriptor_cell", "current_value")), (tls[1], ("guard", "mark_guard")),
    ):
        if len({match[name] for name in names}) != 1:
            raise ValueError(f"inconsistent operands: {', '.join(names)}")
    if len({row["tls_alloc"] for row in tls}) != 1:
        raise ValueError("TLS initializers use different imports")
    imports = read_imports(pe)
    apis = {"reserve": u32(reserve["allocate"]), "diagnostic": u32(reserve["diagnostic"]),
            "tls_alloc": u32(tls[0]["tls_alloc"])}
    for name, identity in {
        "reserve": (b"kernel32.dll", b"VirtualAlloc"), "tls_alloc": (b"kernel32.dll", b"TlsAlloc"),
        "diagnostic": (b"msvcr80.dll", b"printf"),
    }.items():
        if imports.get(apis[name]) != identity:
            raise ValueError(f"unexpected platform import {name}")

    addresses = {name: (u32(reserve[group]), width) for name, group, width in (
        ("reserve_started", "started", 1), ("reserve_size", "size_store", 4), ("reserve_used", "used", 4),
        ("reserve_base", "base_store", 4),
    )}
    addresses.update({name: (u32(registry[group]), 4) for name, group in (
        ("registry_current", "current"), ("registry_active", "active"), ("registry_descriptor", "descriptor_cell"),
    )})
    addresses.update({f"tls{index}": (u32(match["index"]), 4) for index, match in enumerate(tls)})
    addresses["tls_guard"] = (u32(tls[1]["guard"]), 1)
    globals_ = {}
    used_bytes = set()
    for name, (address, width) in addresses.items():
        expected, section = image_data(pe, address, width, writable=True)
        extent = set(range(address, address + width))
        if expected != bytes(width) or (width == 4 and address % 4) or extent & used_bytes:
            raise ValueError("platform state has overlapping or nonzero initial storage")
        used_bytes.update(extent)
        globals_[name] = {"va": address, "width": width, "section": section, "initial": 0}
    descriptor = u32(registry["descriptor"])
    raw, _ = image_data(pe, descriptor, 20)
    descriptor_targets = [va for va, in iter_unpack("<I", raw)]
    for target in descriptor_targets:
        read_code(pe, target, 1, exact=True)
    message = u32(reserve["message"])
    text, _ = image_data(pe, message, 128)
    if b"\0" not in text:
        raise ValueError("reservation diagnostic is not a bounded string")
    initial_size, minimum = u32(reserve["size_initial"]), u32(reserve["minimum"])
    if not 0 < minimum <= initial_size <= 0x80000000:
        raise ValueError("unbounded reservation policy")

    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    pcs = []
    for begin, end in regions.values():
        instructions = list(decoder.disasm(read_code(pe, begin, end - begin, exact=True), begin))
        if not instructions or instructions[-1].address + instructions[-1].size != end:
            raise ValueError("incomplete platform instruction decode")
        pcs.extend(row.address for row in instructions)
    base = pe.OPTIONAL_HEADER.ImageBase
    relocs = [{"va": rva + base, "type": kind} for rva, kind in read_relocations(pe)
              if any(lo <= rva + base < hi for lo, hi in regions.values())]
    return {"schema": "win2win.x86-platform-initializer.v1", "entry_va": entry,
            "init_slot_va": first["slot_va"], "regions": regions, "instruction_vas": sorted(set(pcs)),
            "globals": globals_, "ordered_callees": list(callees.values()), "imports": apis,
            "onexit_binding_va": onexit, "cleanup_va": cleanup, "descriptor_va": descriptor,
            "descriptor_targets": descriptor_targets, "message_va": message,
            "breakpoint_va": callees["reserve"] + reserve.end("message") + 5,
            "initial_reservation": initial_size, "minimum_reservation": minimum, "relocations": relocs}


HEADER = """#pragma once
#include <windows.h>

struct Win2WinPlatformState {
    BYTE reserve_started;
    SIZE_T reserve_size;
    DWORD reserve_used;
    void* reserve_base;
    const void** registry_current;
    DWORD registry_active;
    const void* registry_descriptor;
    DWORD tls[4];
    BYTE tls_guard;
};

struct Win2WinPlatformImports {
    decltype(&VirtualAlloc) reserve;
    decltype(&TlsAlloc) tls_alloc;
    void (__cdecl* diagnostic)(const char*);
    int (__cdecl* register_cleanup)(void (__cdecl*)());
};

extern "C" void __cdecl recovered_platform_cleanup();
extern "C" void __cdecl recovered_initialize_platform(
    Win2WinPlatformState*, const Win2WinPlatformImports*, const void* descriptor, const char* diagnostic);
"""


def emit(proof):
    return f'''#include "platform_initializer.hpp"
#include <intrin.h>

// The original callback is a single near return. MSVC can encode an empty body as RET 0.
extern "C" __declspec(naked) void __cdecl recovered_platform_cleanup() {{ __asm _emit 0xc3 }}

extern "C" __declspec(noinline) void __cdecl recovered_initialize_platform(
    Win2WinPlatformState* state, const Win2WinPlatformImports* imports, const void* descriptor,
    const char* diagnostic) {{
    if (!state->reserve_started) {{
        state->reserve_started = 1;
        state->reserve_used = 0;
        state->reserve_base = nullptr;
        state->reserve_size = {proof["initial_reservation"]:#x}u;
        state->reserve_base = imports->reserve(nullptr, state->reserve_size, MEM_RESERVE, PAGE_READWRITE);
        while (!state->reserve_base) {{
            state->reserve_size >>= 1;
            if (state->reserve_size < {proof["minimum_reservation"]:#x}u) {{
                imports->diagnostic(diagnostic);
                __debugbreak();
            }}
            state->reserve_base = imports->reserve(nullptr, state->reserve_size, MEM_RESERVE, PAGE_READWRITE);
        }}
    }}

    state->tls[0] = imports->tls_alloc();
    if (!state->registry_current) {{
        state->registry_active = 1;
        state->registry_descriptor = descriptor;
        state->registry_current = &state->registry_descriptor;
    }}
    if (!state->tls_guard) {{
        state->tls_guard = 1;
        state->tls[1] = imports->tls_alloc();
    }}
    state->tls[2] = imports->tls_alloc();
    state->tls[3] = imports->tls_alloc();
    imports->register_cleanup(recovered_platform_cleanup);
}}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "cpp-manifest", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    try:
        image = args.image.read_bytes()
        manifest = json.loads(args.cpp_manifest.read_bytes())
        digest = sha256(image).hexdigest()
        if manifest["image_sha256"] != digest:
            raise ValueError("C++ initializer manifest and source image differ")
        with pefile.PE(data=image, fast_load=True) as pe:
            proof = recover(pe, manifest)
        proof["image_sha256"] = digest
        args.out.mkdir(parents=True, exist_ok=False)
        for name, text in (("platform_initializer.hpp", HEADER), ("platform_initializer.cpp", emit(proof)),
                           ("platform-initializer-manifest.json", json.dumps(proof, indent=2) + "\n")):
            (args.out / name).write_text(text, encoding="utf-8")
    except (OSError, ValueError, KeyError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
