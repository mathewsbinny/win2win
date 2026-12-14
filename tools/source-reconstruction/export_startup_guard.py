"""Recover a called-SEH4 GetStartupInfoA guard and its early return as Win32 C++."""

import argparse
import hashlib
import json
from pathlib import Path
import re

import pefile

from export_call_chain import read_imports
from export_leaf import read_code
from inspect_seh4 import recover as recover_scopes, u32
from inspect_seh4_frame import recover as recover_frame


GUARD = re.compile(
    rb"\x33\xdb\x89\x5d(?P<local>.)\x89\x5d\xfc\x8d\x45(?P<buffer>.)"
    rb"\x50\xff\x15(?P<iat>.{4})\xc7\x45\xfc\xfe\xff\xff\xff", re.S)
ACTION = re.compile(
    rb"\x8b\x65\xe8\xc7\x45\xfc\xfe\xff\xff\xff\xb8(?P<status>.{4})"
    rb"\xe8(?P<epilogue>.{4})\xc3", re.S)
HANDLER = re.compile(
    rb"(?:\xff\x74\x24\x10){4}\x68(?P<check>.{4})\x68(?P<cookie>.{4})"
    rb"\xe8(?P<common>.{4})\x83\xc4\x18\xc3", re.S)
ALWAYS_HANDLE = bytes.fromhex("33c040c3")
STARTUP_INFO_SIZE = 68


def relative(match, group, address):
    return address + match.end(group) + int.from_bytes(match[group], "little", signed=True)


def verify_handler(pe, layout, frame, imports):
    handler = layout["handler"]
    match = HANDLER.match(read_code(pe, handler, 64))
    if not match or u32(match["cookie"]) != frame["cookie_va"]:
        raise ValueError("unsupported called SEH4 handler")
    check = u32(match["check"])
    read_code(pe, check, 1, exact=True)
    target = relative(match, "common", handler)
    thunk = read_code(pe, target, 6, exact=True)
    if (thunk[:2] != b"\xff\x25" or
            imports.get(u32(thunk[2:])) != (b"msvcr80.dll", b"_except_handler4_common")):
        raise ValueError("unsupported CRT exception dispatch import")
    return {"handler_va": handler, "security_check_va": check, "thunk_va": target,
            "iat_va": u32(thunk[2:])}


def recover(pe, cfg, caller, end, epilogue):
    frame, _ = recover_frame(pe, caller, epilogue)
    scopes = recover_scopes(pe, cfg, caller, end)
    layout = scopes["registration"]
    scope = scopes["observed_table_prefix"][0]
    if scope["kind"] != "except" or scope["enclosing_scope"] != -2 or not scope["observed_scope_write"]:
        raise ValueError("expected a top-level scope zero exception guard")
    if scopes["cookie_offsets"] != {"gs_cookie": -2, "gs_xor": 0,
                                    "eh_cookie": frame["prologue_body_esp_from_ebp"], "eh_xor": 0}:
        raise ValueError("scope table cookie offsets disagree with verified frame")
    enter_edges = [row for row in cfg["edges"] if row["kind"] == "call_direct"
                   and row["to"] == layout["helper"] and caller <= row["from"] < caller + 16]
    if len(enter_edges) != 1:
        raise ValueError("expected one direct call to the registration helper")
    guard_va = enter_edges[0]["from"] + 5
    decode = GUARD.match(read_code(pe, guard_va, 64))
    if decode is None:
        raise ValueError("unrecognized guarded startup call")
    imports = read_imports(pe)
    slot = u32(decode["iat"])
    if imports.get(slot) != (b"kernel32.dll", b"GetStartupInfoA"):
        raise ValueError("unsupported startup import")
    buffer = int.from_bytes(decode["buffer"], "little", signed=True)
    local = int.from_bytes(decode["local"], "little", signed=True)
    saved_ebx = frame["frame_slots_from_ebp"]["saved_ebx"]
    buffer_end = buffer + STARTUP_INFO_SIZE
    if not saved_ebx + 4 <= buffer < buffer_end <= local <= -28 or buffer % 4 or local % 4:
        raise ValueError("startup storage overlaps a frame slot")
    normal = guard_va + decode.end()
    if normal > end:
        raise ValueError("guard ends outside the supplied window")
    inside = {row["address"]: bytes.fromhex(row["bytes"]) for row in cfg["instructions"]
              if guard_va <= row["address"] < normal}
    pc = guard_va
    while pc < normal:
        instruction = inside.get(pc)
        if not instruction or not decode[0].startswith(instruction, pc - guard_va):
            raise ValueError("normal CFG does not prove the complete startup guard")
        pc += len(instruction)
    if pc != normal or not any(row["instruction_va"] == guard_va + 5 and row["scope"] == 0
                              for row in scopes["scope_writes"]):
        raise ValueError("startup guard lacks a verified scope activation")
    if read_code(pe, scope["filter_va"], len(ALWAYS_HANDLE), exact=True) != ALWAYS_HANDLE:
        raise ValueError("unsupported scope zero filter")
    action_va = scope["action_va"]
    action = ACTION.match(read_code(pe, action_va, 32))
    if action is None or relative(action, "epilogue", action_va) != epilogue:
        raise ValueError("unsupported scope zero exit action")
    return {
        "schema": "win2win.x86-startup-guard.v1",
        "caller_va": caller,
        "guard_range": [guard_va, normal],
        "normal_continuation_va": normal,
        "import_iat_va": slot,
        "startup_info_ebp_offset": buffer,
        "startup_info_size": STARTUP_INFO_SIZE,
        "initialized_local_ebp_offset": local,
        "initialized_local_value": 0,
        "filter_range": [scope["filter_va"], scope["filter_va"] + len(ALWAYS_HANDLE)],
        "action_range": [action_va, action_va + action.end()],
        "exception_return_value": u32(action["status"]),
        "crt_dispatch": verify_handler(pe, layout, frame, imports),
        "frame": frame,
    }


HEADER = """#pragma once
#include <windows.h>

struct Win2WinStartupGuardResult {
    bool continue_startup;
    DWORD exit_code;
};

using Win2WinStartupInfoCall = void (WINAPI*)(LPSTARTUPINFOA);
extern "C" Win2WinStartupGuardResult __cdecl recovered_startup_guard(
    STARTUPINFOA* startup_info, Win2WinStartupInfoCall invoke = &GetStartupInfoA);
"""


def emit(proof):
    status = proof["exception_return_value"]
    return f'''#include "startup_guard.hpp"

static_assert(sizeof(STARTUPINFOA) == {STARTUP_INFO_SIZE});

extern "C" __declspec(noinline) Win2WinStartupGuardResult __cdecl recovered_startup_guard(
    STARTUPINFOA* startup_info, Win2WinStartupInfoCall invoke) {{
    __try {{
        invoke(startup_info);
    }} __except (EXCEPTION_EXECUTE_HANDLER) {{
        return {{false, {status:#x}u}};
    }}
    return {{true, 0}};
}}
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
        with pefile.PE(data=image, fast_load=True) as pe:
            proof = recover(pe, json.loads(args.cfg.read_bytes()), args.caller, args.end, args.epilogue)
        proof["image_sha256"] = hashlib.sha256(image).hexdigest()
        args.out.mkdir(parents=True, exist_ok=False)
        for name, contents in (("startup_guard.hpp", HEADER), ("startup_guard.cpp", emit(proof)),
                               ("guard-manifest.json", json.dumps(proof, indent=2) + "\n")):
            (args.out / name).write_text(contents, encoding="utf-8")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
