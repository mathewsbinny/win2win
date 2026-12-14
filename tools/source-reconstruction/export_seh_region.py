"""Reconstruct a supported MSVC x86 nested SEH region as C++."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile

from export_call_chain import read_imports, read_relocations
from export_leaf import read_code
from inspect_seh4 import recover as recover_scopes, u32


# Absolute operands and control transfers are captured and checked below.
# The grammar also fixes the caller arguments and each outcome-field write.
REGION = re.compile(
    rb"\x55\x8b\xec\x6a\xfe\x68(?P<scope>.{4})\x68(?P<handler>.{4})"
    rb"\x64\xa1\0\0\0\0\x50\x83\xec\x0c\x53\x56\x57\xa1(?P<cookie>.{4})"
    rb"\x31\x45\xf8\x33\xc5\x50\x8d\x45\xf0\x64\xa3\0\0\0\0\x89\x65\xe8"
    rb"\xc7\x45\xfc\0\0\0\0\xc7\x45\xfc\x01\0\0\0"
    rb"\x80\x7d\x08\0\x74(?P<normal_branch>.)"
    rb"\x6a\0\x6a\0\x6a\0\x68(?P<raise_code>.{4})\xff\x15(?P<raise_iat>.{4})"
    rb"(?P<normal>\x8b\x4d\x0c\xc6\x41\x08\x01)"
    rb"\xc7\x45\xfc\0\0\0\0\xe8(?P<normal_finally>.{4})\xeb(?P<normal_done>.)"
    rb"(?P<finally>\x8b\x4d\x0c)(?P<finally_effect>\x8b\x41\x04\x40\x89\x41\x04\xc3)"
    rb"\xeb(?P<exception_done>.)"
    rb"(?P<filter>\x8b\x45\xec\x8b\x00\x8b\x08\x89\x4d\xe4\x33\xc0\x81\xf9)"
    rb"(?P<filter_code>.{4})\x0f\x94\xc0\xc3"
    rb"(?P<except>\x8b\x65\xe8\x8b\x4d\x0c\x8b\x45\xe4\x89\x01)"
    rb"(?P<done>\xc7\x45\xfc\xfe\xff\xff\xff\x8b\x4d\xf0\x64\x89\x0d\0\0\0\0"
    rb"\x59\x5f\x5e\x5b\x8b\xe5\x5d\xc3)", re.S)

HANDLER = re.compile(
    rb"\x55\x8b\xec\x56\x8b\x75\x08\xff\x36\xe8.{4}"
    rb"\xff\x75\x14\x89\x06\xff\x75\x10\xff\x75\x0c\x56\x68.{4}"
    rb"\x68(?P<cookie>.{4})\xe8(?P<common>.{4})\x83\xc4\x1c\x5e\x5d\xc3", re.S)


def relative(match, group, base):
    return base + match.end(group) + int.from_bytes(match[group], "little", signed=True)


def verify_handler(pe, handler, cookie, imports):
    match = HANDLER.match(read_code(pe, handler, 64))
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"]])
    config = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    if not match or u32(match["cookie"]) != cookie or config is None:
        raise ValueError("handler does not match the supported CRT SEH4 wrapper")
    base = pe.OPTIONAL_HEADER.ImageBase
    table, count = config.struct.SEHandlerTable - base, config.struct.SEHandlerCount
    if not 1 <= count <= 65536 or table < 0:
        raise ValueError("unsupported SafeSEH table")
    raw = pe.get_data(table, count * 4)
    if len(raw) != count * 4 or handler - base not in {va for va, in struct.iter_unpack("<I", raw)}:
        raise ValueError("CRT wrapper is absent from the SafeSEH table")
    thunk = read_code(pe, relative(match, "common", handler), 6, exact=True)
    dll, symbol = imports.get(u32(thunk[2:]), (b"", None))
    if thunk[:2] != b"\xff\x25" or (dll, symbol) != (b"vcruntime140.dll", b"_except_handler4_common"):
        raise ValueError("handler does not forward to the supported CRT import")


def recover(pe, cfg, entry, end):
    scopes = recover_scopes(pe, cfg, entry, end)
    layout = scopes["registration"]
    if cfg["budget_exhausted"] or layout["kind"] != "inline":
        raise ValueError("requires a complete CFG and an inline SEH4 registration")
    match = REGION.match(read_code(pe, entry, end - entry, exact=True))
    if not match:
        raise ValueError(f"{entry:#x}: unrecognized nested SEH region")
    tail = read_code(pe, entry + match.end(), end - entry - match.end(), exact=True) if entry + match.end() < end else b""
    if any(byte != 0xcc for byte in tail):
        raise ValueError("non-padding instructions follow the supported region")
    for branch, block in (("normal_branch", "normal"), ("normal_finally", "finally_effect"),
                          ("normal_done", "done"), ("exception_done", "done")):
        if relative(match, branch, entry) != entry + match.start(block):
            raise ValueError(f"unproved edge from {branch} to {block}")
    records = scopes["observed_table_prefix"]
    if (len(records) != 2 or
            (records[0]["enclosing_scope"], records[0]["filter_va"], records[0]["action_va"]) !=
            (-2, entry + match.start("filter"), entry + match.start("except")) or
            (records[1]["enclosing_scope"], records[1]["filter_va"], records[1]["action_va"]) !=
            (0, None, entry + match.start("finally"))):
        raise ValueError("scope entries disagree with the decoded region")
    if any(not item["observed_scope_write"] for item in records):
        raise ValueError("scope level is absent from the normal CFG")
    if scopes["cookie_offsets"] != {"gs_cookie": -2, "gs_xor": 0, "eh_cookie": -44, "eh_xor": 0}:
        raise ValueError("unproved frame cookie layout")
    if u32(match["raise_code"]) != u32(match["filter_code"]):
        raise ValueError("raised exception and filter predicate disagree")
    imports = read_imports(pe)
    if imports.get(u32(match["raise_iat"])) != (b"kernel32.dll", b"RaiseException"):
        raise ValueError("decoded call is not the supported RaiseException import")
    verify_handler(pe, layout["handler"], u32(match["cookie"]), imports)

    base = pe.OPTIONAL_HEADER.ImageBase
    expected = {(entry + match.start(group) - base, 3) for group in ("scope", "handler", "cookie", "raise_iat")}
    observed = {(rva, kind) for rva, kind in read_relocations(pe)
                if entry <= base + rva < entry + match.end()}
    if expected != observed:
        raise ValueError("unexpected relocations inside the SEH region")
    return {"schema": "win2win.x86-seh-region.v1", "entry_va": entry, "end_va": entry + match.end(),
            "raise_code": u32(match["raise_code"]), "scope_evidence": scopes,
            "highlow_rvas": sorted(rva for rva, _ in observed)}


def emit(symbol, region):
    code = region["raise_code"]
    return f'''#include <windows.h>

struct Win2WinSehOutcome {{
    DWORD code;
    unsigned finally_calls;
    bool returned;
}};

extern "C" __declspec(noinline) void __cdecl {symbol}(bool fail, Win2WinSehOutcome* outcome) {{
    constexpr DWORD raised_code = {code:#010x}u;
    __try {{
        __try {{
            if (fail) RaiseException(raised_code, 0, 0, nullptr);
            outcome->returned = true;
        }} __finally {{
            ++outcome->finally_calls;
        }}
    }} __except (GetExceptionCode() == raised_code ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {{
        outcome->code = GetExceptionCode();
    }}
}}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("input", "cfg", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("entry", "end"):
        parser.add_argument(f"--{name}", required=True, type=lambda item: int(item, 0))
    parser.add_argument("--symbol", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", args.symbol):
        parser.error("expected a C linkage symbol")
    try:
        image = args.input.read_bytes()
        cfg = json.loads(args.cfg.read_bytes())
        with pefile.PE(data=image, fast_load=True) as pe:
            proof = recover(pe, cfg, args.entry, args.end)
        proof["input_sha256"] = hashlib.sha256(image).hexdigest()
        args.out.mkdir(parents=True, exist_ok=False)
        (args.out / "seh_region.cpp").write_text(emit(args.symbol, proof), encoding="utf-8")
        (args.out / "seh-manifest.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
