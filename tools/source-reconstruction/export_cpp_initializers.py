"""Plan the ordered C++ initializer table and emit supported Win32 routines."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

import pefile

from export_call_chain import read_imports, read_relocations
from export_leaf import read_code
from export_startup_guard import relative
from export_startup_lock import image_data, init_table
from inspect_seh4 import u32


ARGS = re.compile(
    rb"\x68(?P<cleanup>.{4})\xe8(?P<register>.{4})\xa1(?P<new_mode>.{4})"
    rb"\xc7\x04\x24(?P<startup>.{4})\xff\x35(?P<wildcard>.{4})\xa3(?P<startup_store>.{4})"
    rb"\x68(?P<envp>.{4})\x68(?P<argv>.{4})\x68(?P<argc>.{4})\xff\x15(?P<getargs>.{4})"
    rb"\x83\xc4\x14\x85\xc0\xa3(?P<status>.{4})\x7d\x08\x6a(?P<fatal_code>.)"
    rb"\xe8(?P<fatal>.{4})\x59\xc3", re.S)
EMPTY_CLEANUP = re.compile(
    rb"\x56\x57\xb8(?P<first>.{4})\xbf(?P<last>.{4})"
    rb"\x3b\xc7\x8b\xf0\x73\x0f\x8b\x06\x85\xc0\x74\x02\xff\xd0"
    rb"\x83\xc6\x04\x3b\xf7\x72\xf1\x5f\x5e\xc3", re.S)
ATEXIT = re.compile(rb"\xff\x74\x24\x04\xe8(?P<impl>.{4})\xf7\xd8\x1b\xc0\xf7\xd8\x59\x48\xc3", re.S)
COPY = re.compile(rb"\xa1(?P<src>.{4})\xa3(?P<dst>.{4})\xc3", re.S)
REGISTER_ONLY = re.compile(rb"\x68(?P<callback>.{4})\xe8(?P<register>.{4})\x59\xc3", re.S)
CONSTRUCTOR = re.compile(
    rb"(?P<pushes>(?:\x6a.|\x68.{4}){0,16})\xb9(?P<object>.{4})\xe8(?P<construct>.{4})"
    rb"\x68(?P<callback>.{4})\xe8(?P<register>.{4})\x59\xc3", re.S)


def constructor_dependencies(pe, shape, entry):
    object_va = u32(shape["object"])
    image_data(pe, object_va, 1, writable=True)
    constructor = relative(shape, "construct", entry)
    cleanup = u32(shape["callback"])
    for target in (constructor, cleanup):
        read_code(pe, target, 1, exact=True)
    stack_words = []
    data = shape["pushes"]
    pos = 0
    while pos < len(data):
        width = 1 if data[pos] == 0x6a else 4
        stack_words.append(int.from_bytes(data[pos + 1:pos + 1 + width], "little", signed=True) & 0xffffffff)
        pos += width + 1
    return {"kind": "constructor_then_cleanup", "size": shape.end(), "constructor_va": constructor,
            "object_va": object_va, "cleanup_va": cleanup, "stack_words": stack_words[::-1],
            "reason": "callee cleanup, object layout, argument types and both target bodies remain open"}


def verify_args(pe, entry):
    match = ARGS.match(read_code(pe, entry, 96))
    if match is None:
        raise ValueError("unsupported first C++ initializer")
    cleanup = u32(match["cleanup"])
    register = relative(match, "register", entry)
    cleanup_code = EMPTY_CLEANUP.match(read_code(pe, cleanup, 64))
    registration = ATEXIT.match(read_code(pe, register, 32))
    if cleanup_code is None or cleanup_code["first"] != cleanup_code["last"] or registration is None:
        raise ValueError("unsupported cleanup initializer or CRT registration wrapper")
    internal_onexit = relative(registration, "impl", register)
    read_code(pe, internal_onexit, 1, exact=True)
    args_iat = u32(match["getargs"])
    imports = read_imports(pe)
    fatal_thunk = relative(match, "fatal", entry)
    thunk = read_code(pe, fatal_thunk, 6, exact=True)
    if (thunk[:2] != b"\xff\x25" or imports.get(u32(thunk[2:])) != (b"msvcr80.dll", b"_amsg_exit")
            or imports.get(args_iat) != (b"msvcr80.dll", b"__getmainargs")):
        raise ValueError("unsupported C++ initializer import identities")
    names = ("new_mode", "startup", "wildcard", "argc", "argv", "envp", "status")
    data = {name: u32(match[name]) for name in names}
    if data["startup"] != u32(match["startup_store"]) or len(set(data.values())) != len(data):
        raise ValueError("overlapping or inconsistent command-line globals")
    for address in data.values():
        image_data(pe, address, 4, writable=True)
    return {"kind": "prepare_main_arguments", "size": match.end(), "globals": data,
            "empty_cleanup_va": cleanup, "empty_cleanup_size": cleanup_code.end(),
            "atexit_wrapper_va": register, "atexit_wrapper_size": registration.end(),
            "onexit_body_va": internal_onexit, "getmainargs_iat": args_iat,
            "fatal_thunk": fatal_thunk, "fatal_iat": u32(thunk[2:]), "fatal_code": match["fatal_code"][0]}


def recover(pe, startup):
    table = startup["initializers"]["cpp"]
    if init_table(pe, table["begin_va"], table["end_va"]) != table:
        raise ValueError("C++ initializer table differs from the startup manifest")
    first = next(row["target_va"] for row in table["slots"] if row["target_va"] is not None)
    args = verify_args(pe, first)
    base = pe.OPTIONAL_HEADER.ImageBase
    relocations = read_relocations(pe)
    records = []
    for row in table["slots"]:
        target = row["target_va"]
        record = dict(row)
        if target is None:
            record["kind"] = "null"
        elif target == first:
            record.update(args)
        else:
            code = read_code(pe, target, 64)
            copy = COPY.match(code)
            cleanup = REGISTER_ONLY.match(code)
            construct = CONSTRUCTOR.match(code)
            if copy:
                src, dst = u32(copy["src"]), u32(copy["dst"])
                try:
                    image_data(pe, src, 4, writable=True)
                    image_data(pe, dst, 4, writable=True)
                except ValueError:
                    record.update(kind="unresolved", reason="copy storage is outside verified writable data")
                else:
                    record.update(kind="copy_dword", size=copy.end(), read_va=src, write_va=dst)
            elif cleanup and relative(cleanup, "register", target) == args["atexit_wrapper_va"]:
                callback = u32(cleanup["callback"])
                read_code(pe, callback, 1, exact=True)
                record.update(kind="register_cleanup", size=cleanup.end(), callback_va=callback,
                              reason="registered target proven; cleanup body remains a dependency")
            elif construct and relative(construct, "register", target) == args["atexit_wrapper_va"]:
                try:
                    record.update(constructor_dependencies(pe, construct, target))
                except ValueError as error:
                    record.update(kind="unresolved", reason=str(error))
            else:
                record.update(kind="unresolved", reason="routine has no supported reconstruction")
        if "size" in record:
            record["relocations"] = [{"offset": rva + base - target, "type": kind} for rva, kind in relocations
                                     if target <= rva + base < target + record["size"]]
        records.append(record)
    return {"schema": "win2win.x86-cpp-initializers.v1", "range": [table["begin_va"], table["end_va"]],
            "ordered_slots": records}


HEADER = """#pragma once
#include <windows.h>

struct Win2WinMainArguments {
    int new_mode;
    int crt_startup_mode;
    int expand_wildcards;
    int argc;
    char** argv;
    char** envp;
    int status;
};

using Win2WinCleanup = void (__cdecl*)();
struct Win2WinCppInitializerImports {
    int (__cdecl* register_cleanup)(Win2WinCleanup);
    int (__cdecl* get_main_args)(int*, char***, char***, int, int*);
    void (__cdecl* report_fatal)(unsigned);
};

struct Win2WinInitializerStorage {
    DWORD (__cdecl* read)(DWORD);
    void (__cdecl* write)(DWORD, DWORD);
};

extern "C" void __cdecl recovered_prepare_main_arguments(Win2WinMainArguments*, const Win2WinCppInitializerImports*);
bool __cdecl recovered_cpp_copy_initializer(DWORD, const Win2WinInitializerStorage*);
"""


def emit(records):
    args = next(record for record in records if record["kind"] == "prepare_main_arguments")
    selected = [row for row in records if row["kind"] == "copy_dword"]
    copies = "\n".join(
        f"    {{{row['target_va']:#x}u, {row['read_va']:#x}u, {row['write_va']:#x}u}},"
        for row in selected)
    return f'''#include "cpp_initializers.hpp"
#include <array>

namespace {{

void __cdecl run_empty_cleanup_table() {{}}

struct CopyInitializer {{
    DWORD entry;
    DWORD source;
    DWORD destination;
}};

constexpr std::array<CopyInitializer, {len(selected)}> copy_initializers{{{{
{copies}
}}}};

}}

extern "C" __declspec(noinline) void __cdecl recovered_prepare_main_arguments(
    Win2WinMainArguments* args, const Win2WinCppInitializerImports* imports) {{
    imports->register_cleanup(run_empty_cleanup_table);
    args->crt_startup_mode = args->new_mode;
    args->status = imports->get_main_args(&args->argc, &args->argv, &args->envp,
                                          args->expand_wildcards, &args->crt_startup_mode);
    if (args->status < 0) {{
        imports->report_fatal({args["fatal_code"]}u);
    }}
}}

bool __cdecl recovered_cpp_copy_initializer(DWORD original_entry, const Win2WinInitializerStorage* storage) {{
    for (const auto& copy : copy_initializers) {{
        if (copy.entry == original_entry) {{
            storage->write(copy.destination, storage->read(copy.source));
            return true;
        }}
    }}
    return false;
}}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "startup", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    try:
        payload = args.image.read_bytes()
        startup = json.loads(args.startup.read_bytes())
        digest = sha256(payload).hexdigest()
        if startup["image_sha256"] != digest:
            raise ValueError("startup manifest and source image differ")
        with pefile.PE(data=payload, fast_load=True) as pe:
            plan = recover(pe, startup)
        plan["image_sha256"] = digest
        args.out.mkdir(parents=True, exist_ok=False)
        for name, data in (("cpp_initializers.hpp", HEADER),
                           ("cpp_initializers.cpp", emit(plan["ordered_slots"])),
                           ("cpp-initializer-manifest.json", json.dumps(plan, indent=2) + "\n")):
            (args.out / name).write_text(data, encoding="utf-8")
    except (ValueError, OSError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
