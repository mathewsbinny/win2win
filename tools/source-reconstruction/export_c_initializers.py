"""Recover the pinned Win32 C initializer table and its three routine bodies."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

from export_call_chain import read_imports
from export_leaf import read_code
from export_startup_guard import relative
from export_startup_lock import image_data, init_table
from inspect_seh4 import u32
from inspect_seh4_frame import recover as recover_frame


APPLICATION = re.compile(
    rb"\x66\x81\x3d(?P<base>.{4})\x4d\x5a\x74\x04\x33\xc0\xeb\x4d"
    rb"\xa1(?P<lfanew>.{4})\x8d\x80(?P<base_again>.{4})\x81\x38\x50\x45\0\0\x75\xe9"
    rb"\x0f\xb7\x48\x18\x81\xf9\x0b\x01\0\0\x74\x1b\x81\xf9\x0b\x02\0\0\x75\xd5"
    rb"\x83\xb8\x84\0\0\0\x0e\x76\xcc\x33\xc9\x39\x88\xf8\0\0\0\xeb\x0e"
    rb"\x83\x78\x74\x0e\x76\xbc\x33\xc9\x39\x88\xe8\0\0\0\x0f\x95\xc1\x8b\xc1"
    rb"\x6a\x02\xa3(?P<managed>.{4})\xff\x15(?P<app_type>.{4})"
    rb"\x6a\xff\xff\x15(?P<encode>.{4})\x59\x59\xa3(?P<onexit_begin>.{4})\xa3(?P<onexit_end>.{4})"
    rb"\xff\x15(?P<fmode_ptr>.{4})\x8b\x0d(?P<fmode>.{4})\x89\x08"
    rb"\xff\x15(?P<commode_ptr>.{4})\x8b\x0d(?P<commode>.{4})\x89\x08"
    rb"\xa1(?P<fdiv_data>.{4})\x8b\x00\xa3(?P<fdiv>.{4})"
    rb"\xe8(?P<empty_init>.{4})\xe8(?P<noop>.{4})"
    rb"\x83\x3d(?P<math_default>.{4})\x00\x75\x0c"
    rb"\x68(?P<math_callback>.{4})\xff\x15(?P<set_math>.{4})\x59"
    rb"\xe8(?P<precision>.{4})\x83\x3d(?P<locale_mode>.{4})\xff\x75\x09"
    rb"\x6a\xff\xff\x15(?P<locale>.{4})\x59\x33\xc0\xc3", re.S)
EMPTY_INIT = re.compile(
    rb"\x56\x57\xb8(?P<first>.{4})\xbf(?P<last>.{4})"
    rb"\x3b\xc7\x8b\xf0\x73\x0f\x8b\x06\x85\xc0\x74\x02\xff\xd0"
    rb"\x83\xc6\x04\x3b\xf7\x72\xf1\x5f\x5e\xc3", re.S)
PRECISION = re.compile(
    rb"\x56\x68\0\0\x03\0\x68\0\0\x01\0\x33\xf6\x56\xe8(?P<control>.{4})"
    rb"\x83\xc4\x0c\x85\xc0\x74\x0d\x56\x56\x56\x56\x56\xe8(?P<watson>.{4})"
    rb"\x83\xc4\x14\x5e\xc3", re.S)
CPU_INIT = re.compile(rb"\xe8(?P<probe>.{4})\xa3(?P<sse2_global>.{4})\x33\xc0\xc3", re.S)
CPUID = re.compile(
    re.escape(bytes.fromhex("558bec83ec1833c0538945fc8945f48945f8539c588bc83500002000509d9c5a2bd1741f519d33c00fa2"
                            "8945f4895de88955ec894df0b8010000000fa28955fc8945f85bf745fc00000004740e"))
    + rb"\xe8(?P<sse2>.{4})" + re.escape(bytes.fromhex("85c0740533c040eb0233c05bc9c3")), re.S)
SSE2 = re.compile(
    rb"\x6a\x0c\x68(?P<table>.{4})\xe8(?P<prologue>.{4})"
    rb"\x83\x65\xfc\0\x66\x0f\x28\xc1\xc7\x45\xe4\x01\0\0\0\xeb\x23"
    rb"\x8b\x45\xec\x8b\x00\x8b\x00\x3d\x05\0\0\xc0\x74\x0a"
    rb"\x3d\x1d\0\0\xc0\x74\x03\x33\xc0\xc3\x33\xc0\x40\xc3"
    rb"\x8b\x65\xe8\x83\x65\xe4\0\xc7\x45\xfc\xfe\xff\xff\xff"
    rb"\x8b\x45\xe4\xe8(?P<epilogue>.{4})\xc3", re.S)
INSTALL = re.compile(rb"\x68(?P<filter>.{4})\xff\x15(?P<install>.{4})\x33\xc0\xc3", re.S)
FILTER = re.compile(
    rb"\x8b\x44\x24\x04\x8b\x00\x81\x38(?P<code>.{4})\x75\x2a"
    rb"\x83\x78\x10\x03\x75\x24\x8b\x40\x14"
    rb"\x3d(?P<magic0>.{4})\x74\x15\x3d(?P<magic1>.{4})\x74\x0e"
    rb"\x3d(?P<magic2>.{4})\x74\x07\x3d(?P<magic3>.{4})\x75\x05"
    rb"\xe8(?P<terminate>.{4})\x33\xc0\xc2\x04\x00", re.S)


def recover(pe, startup):
    regions = []
    imports = read_imports(pe)

    def match(shape, va, name):
        found = shape.match(read_code(pe, va, 256))
        if not found:
            raise ValueError(f"{va:#x}: unsupported {name}")
        regions.append({"name": name, "range": [va, va + found.end()]})
        return found

    def import_slot(va, symbol, dll=b"msvcr80.dll"):
        if imports.get(va) != (dll, symbol):
            raise ValueError(f"{va:#x}: expected {symbol.decode()}")
        return va

    def thunk(target, symbol):
        body = read_code(pe, target, 6, exact=True)
        if body[:2] != b"\xff\x25":
            raise ValueError(f"{target:#x}: expected a CRT import thunk")
        regions.append({"name": symbol.decode(), "range": [target, target + 6]})
        return import_slot(u32(body[2:]), symbol)

    def simple_leaf(va, name):
        if read_code(pe, va, 3, exact=True) != b"\x33\xc0\xc3":
            raise ValueError(f"{va:#x}: unsupported {name}")
        regions.append({"name": name, "range": [va, va + 3]})

    table = startup["initializers"]["c"]
    verified_table = init_table(pe, table["begin_va"], table["end_va"])
    if verified_table != table:
        raise ValueError("C initializer table differs from the startup manifest")
    slots = verified_table["slots"]
    if len(slots) != 4 or slots[0]["target_va"] is not None or any(row["target_va"] is None for row in slots[1:]):
        raise ValueError("unsupported C initializer table shape")
    application, cpu, install = (row["target_va"] for row in slots[1:])
    app = match(APPLICATION, application, "application")
    base = pe.OPTIONAL_HEADER.ImageBase
    if (u32(app["base"]), u32(app["lfanew"]), u32(app["base_again"])) != (base, base + 60, base):
        raise ValueError("application checks a different image")
    data = {}
    for name in ("managed", "onexit_begin", "onexit_end", "fmode", "commode", "fdiv", "math_default", "locale_mode"):
        va = u32(app[name])
        raw, _ = image_data(pe, va, 4, writable=True)
        data[name] = {"va": va, "initial": u32(raw)}
    apis = {name: import_slot(u32(app[name]), symbol) for name, symbol in (
        ("app_type", b"__set_app_type"), ("encode", b"_encode_pointer"), ("fmode_ptr", b"__p__fmode"),
        ("commode_ptr", b"__p__commode"), ("fdiv_data", b"_adjust_fdiv"), ("set_math", b"__setusermatherr"),
        ("locale", b"_configthreadlocale"),
    )}
    empty_va = relative(app, "empty_init", application)
    empty = match(EMPTY_INIT, empty_va, "empty initializer table helper")
    if empty["first"] != empty["last"]:
        raise ValueError("additional early initializers are present")
    simple_leaf(relative(app, "noop", application), "no-op CRT hook")
    simple_leaf(u32(app["math_callback"]), "math callback")
    precision_va = relative(app, "precision", application)
    precision = match(PRECISION, precision_va, "floating-point precision")
    apis["control"] = thunk(relative(precision, "control", precision_va), b"_controlfp_s")
    apis["watson"] = thunk(relative(precision, "watson", precision_va), b"_invoke_watson")

    cpu_init = match(CPU_INIT, cpu, "CPU initializer")
    cpu_probe = relative(cpu_init, "probe", cpu)
    cpuid = match(CPUID, cpu_probe, "CPUID probe")
    sse2_probe = relative(cpuid, "sse2", cpu_probe)
    sse = match(SSE2, sse2_probe, "guarded SSE2 instruction")
    sse_frame, _ = recover_frame(pe, sse2_probe, relative(sse, "epilogue", sse2_probe))
    if sse_frame["registration"]["helper"] != relative(sse, "prologue", sse2_probe):
        raise ValueError("unsupported SSE2 exception frame")
    scope, _ = image_data(pe, u32(sse["table"]), 28)
    if struct.unpack("<7I", scope) != (
        0xfffffffe, 0, 0xffffffd4, 0, 0xfffffffe, sse2_probe + 29, sse2_probe + 57
    ):
        raise ValueError("SSE2 exception scope differs")
    sse2_va = u32(cpu_init["sse2_global"])
    initial, _ = image_data(pe, sse2_va, 4, writable=True)
    data["sse2"] = {"va": sse2_va, "initial": u32(initial)}

    install_filter = match(INSTALL, install, "install unhandled C++ exception filter")
    apis["install"] = import_slot(u32(install_filter["install"]), b"SetUnhandledExceptionFilter", b"kernel32.dll")
    callback = u32(install_filter["filter"])
    filter_ = match(FILTER, callback, "unhandled C++ exception filter")
    apis["terminate"] = thunk(relative(filter_, "terminate", callback), b"?terminate@@YAXXZ")
    if len({row["va"] for row in data.values()}) != len(data):
        raise ValueError("initializer scalar storage overlaps")

    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    instructions = []
    for region in regions:
        begin, end = region["range"]
        decoded = list(decoder.disasm(read_code(pe, begin, end - begin, exact=True), begin))
        if not decoded or decoded[-1].address + decoded[-1].size != end:
            raise ValueError("initializer decode does not cover the complete body")
        instructions.extend(instruction.address for instruction in decoded)
    registrations = [
        {"site_va": application + app.start("set_math") - 2, "iat_va": apis["set_math"],
         "target_va": u32(app["math_callback"]), "argument_index": 0, "callback_abi": "cdecl"},
        {"site_va": install + install_filter.start("install") - 2, "iat_va": apis["install"],
         "target_va": callback, "argument_index": 0, "callback_abi": "stdcall"},
    ]
    return {"schema": "win2win.x86-c-initializers.v1", "original_slots": slots, "regions": regions,
            "instruction_vas": sorted(set(instructions)), "globals": data, "imports": apis, "cpu_probe_va": cpu_probe,
            "sse2_probe_va": sse2_probe, "sse2_frame": sse_frame, "filter_va": callback,
            "callback_registrations": registrations,
            "exception_code": u32(filter_["code"]),
            "exception_magic": [u32(filter_[f"magic{index}"]) for index in range(4)]}


HEADER = """#pragma once
#include <windows.h>
#include <cstddef>
#include <cstdint>

struct Win2WinCInitializerState {
    int managed;
    void* onexit_begin;
    void* onexit_end;
    int fmode;
    int commode;
    int fdiv;
    int math_default;
    int locale_mode;
    int sse2;
};

using Win2WinMathCallback = int (__cdecl*)(void*);

struct Win2WinCInitializerImports {
    void (__cdecl* set_app_type)(int);
    void* (__cdecl* encode_pointer)(void*);
    int* (__cdecl* fmode_ptr)();
    int* (__cdecl* commode_ptr)();
    const int* adjust_fdiv;
    void (__cdecl* set_usermatherr)(Win2WinMathCallback);
    int (__cdecl* controlfp)(unsigned*, unsigned, unsigned);
    void (__cdecl* invoke_watson)(const wchar_t*, const wchar_t*, const wchar_t*, unsigned, uintptr_t);
    int (__cdecl* config_thread_locale)(int);
    unsigned (__cdecl* cpu_features)();
    void (__cdecl* execute_sse2)();
    LPTOP_LEVEL_EXCEPTION_FILTER (WINAPI* install_filter)(LPTOP_LEVEL_EXCEPTION_FILTER);
    void (__cdecl* terminate_cpp)();
};

unsigned __cdecl recovered_cpu_features();
void __cdecl recovered_execute_sse2();
int __cdecl recovered_c_initializers(Win2WinCInitializerState*, const Win2WinCInitializerImports*,
                                      const void* image, size_t image_size);
"""


def emit(proof):
    magic_cases = "\n".join(f"        case {value:#x}u:" for value in proof["exception_magic"])
    return f'''#include "c_initializers.hpp"
#include <cstring>
#include <intrin.h>

namespace {{

template <class T>
T read_header(const unsigned char* data, size_t length, size_t offset) {{
    T result{{}};
    if (offset <= length && sizeof(result) <= length - offset) {{
        std::memcpy(&result, data + offset, sizeof(result));
    }}
    return result;
}}

bool has_managed_header(const void* image, size_t size) {{
    const auto* data = static_cast<const unsigned char*>(image);
    if (read_header<WORD>(data, size, 0) != IMAGE_DOS_SIGNATURE) {{
        return false;
    }}
    const DWORD pe = read_header<DWORD>(data, size, 60);
    if (pe > size || size - pe < 0x1a || read_header<DWORD>(data, size, pe) != IMAGE_NT_SIGNATURE) {{
        return false;
    }}
    const WORD magic = read_header<WORD>(data, size, pe + 24);
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && size - pe >= 0xec) {{
        return read_header<DWORD>(data, size, pe + 0x74) > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
               read_header<DWORD>(data, size, pe + 0xe8) != 0;
    }}
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && size - pe >= 0xfc) {{
        return read_header<DWORD>(data, size, pe + 0x84) > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
               read_header<DWORD>(data, size, pe + 0xf8) != 0;
    }}
    return false;
}}

int __cdecl ignore_math_error(void*) {{
    return 0;
}}

bool cpu_supports_sse2(const Win2WinCInitializerImports* imports) {{
    if ((imports->cpu_features() & (1u << 26)) == 0) {{
        return false;
    }}
    __try {{
        imports->execute_sse2();
        return true;
    }} __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ||
                GetExceptionCode() == EXCEPTION_ILLEGAL_INSTRUCTION
                ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {{
        return false;
    }}
}}

void (__cdecl* terminate_cpp)();

LONG WINAPI cpp_exception_filter(EXCEPTION_POINTERS* pointers) {{
    const auto* record = pointers->ExceptionRecord;
    if (record->ExceptionCode == {proof["exception_code"]:#x}u && record->NumberParameters == 3) {{
        switch (record->ExceptionInformation[0]) {{
{magic_cases}
            terminate_cpp();
            break;
        }}
    }}
    return EXCEPTION_CONTINUE_SEARCH;
}}

}}

unsigned __cdecl recovered_cpu_features() {{
    constexpr unsigned id_flag = 1u << 21;
    const auto flags = __readeflags();
    __writeeflags(flags ^ id_flag);
    const bool cpuid_available = (__readeflags() & id_flag) != (flags & id_flag);
    __writeeflags(flags);
    if (!cpuid_available) {{
        return 0;
    }}
    int registers[4];
    __cpuid(registers, 0);
    __cpuid(registers, 1);
    return static_cast<unsigned>(registers[3]);
}}

void __cdecl recovered_execute_sse2() {{
    __asm movapd xmm0, xmm1
}}

extern "C" __declspec(noinline) int __cdecl recovered_configure_crt(
    Win2WinCInitializerState* state, const Win2WinCInitializerImports* imports,
    const void* image, size_t image_size) {{
    state->managed = has_managed_header(image, image_size);
    imports->set_app_type(2);
    state->onexit_begin = imports->encode_pointer(reinterpret_cast<void*>(UINTPTR_MAX));
    state->onexit_end = state->onexit_begin;
    *imports->fmode_ptr() = state->fmode;
    *imports->commode_ptr() = state->commode;
    state->fdiv = *imports->adjust_fdiv;
    if (state->math_default == 0) {{
        imports->set_usermatherr(ignore_math_error);
    }}
    if (imports->controlfp(nullptr, 0x10000, 0x30000) != 0) {{
        imports->invoke_watson(nullptr, nullptr, nullptr, 0, 0);
    }}
    if (state->locale_mode == -1) {{
        imports->config_thread_locale(-1);
    }}
    return 0;
}}

extern "C" __declspec(noinline) int __cdecl recovered_initialize_cpu(
    Win2WinCInitializerState* state, const Win2WinCInitializerImports* imports) {{
    state->sse2 = cpu_supports_sse2(imports);
    return 0;
}}

extern "C" __declspec(noinline) int __cdecl recovered_install_exception_filter(
    const Win2WinCInitializerImports* imports) {{
    terminate_cpp = imports->terminate_cpp;
    imports->install_filter(cpp_exception_filter);
    return 0;
}}

int __cdecl recovered_c_initializers(Win2WinCInitializerState* state, const Win2WinCInitializerImports* imports,
                                      const void* image, size_t image_size) {{
    // The first table slot is null. The three recovered routines all return zero.
    recovered_configure_crt(state, imports, image, image_size);
    recovered_initialize_cpu(state, imports);
    return recovered_install_exception_filter(imports);
}}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "startup", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    try:
        image = args.image.read_bytes()
        startup = json.loads(args.startup.read_bytes())
        digest = hashlib.sha256(image).hexdigest()
        if startup["image_sha256"] != digest:
            raise ValueError("startup manifest and source image differ")
        with pefile.PE(data=image, fast_load=True) as pe:
            proof = recover(pe, startup)
        proof["image_sha256"] = digest
        args.out.mkdir(parents=True, exist_ok=False)
        for name, contents in (("c_initializers.hpp", HEADER), ("c_initializers.cpp", emit(proof)),
                               ("c-initializer-manifest.json", json.dumps(proof, indent=2) + "\n")):
            (args.out / name).write_text(contents, encoding="utf-8")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
