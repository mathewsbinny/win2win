"""Synthetic CRT initializer discovery-to-native-dispatch regression.

The author-created PE32 fixture contains no game code.  Its entry point reaches
MSVCR80 _initterm through a conventional direct-call thunk whose body is an
indirect IAT jump.  A three-callback table includes a null slot and encodes an
order-sensitive result, exercising discovery, emitted dispatch, the x64 build,
and Process::callback end to end. The final initializer calls an object method
through EDX after loading it from a read-only table.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

from fixtures import make_pe, put32


BASE = 0x400000
ENTRY = 0x401000
CALL_SITE = 0x40100A
THUNK = 0x401030
CALLBACKS = (0x401040, 0x401050, 0x401060)
METHOD_CALL = 0x401071
METHOD = 0x401090
RELOADED_CALL = 0x401078
RELOADED_METHOD = 0x4010A0
TABLE = 0x402100
TABLE_END = 0x402110
RESULT = 0x402120
OBJECT = 0x402130
METHOD_TABLE = 0x403000
EXPECTED_EXIT = 56  # (10 + 7) * 3 + 5; proves callback order and both methods.


def fixture(stop_on_error: bool = False) -> bytearray:
    code = bytearray()
    code.extend(b"\x68" + struct.pack("<I", TABLE_END))
    code.extend(b"\x68" + struct.pack("<I", TABLE))
    code.extend(b"\xe8" + struct.pack("<i", THUNK - (ENTRY + len(code) + 5)))
    code.extend(bytes.fromhex("83c408"))                  # caller cleans initializer args
    if not stop_on_error:
        code.extend(b"\xa1" + struct.pack("<I", RESULT)) # EAX = callback record
    code.extend(b"\x50")                                 # _exit(record)
    code.extend(bytes.fromhex("ff15a4204000 cc"))         # CALL [_exit IAT]; INT3

    code = code.ljust(THUNK - ENTRY, b"\xcc")
    code.extend(bytes.fromhex("ff25a0204000"))            # JMP [_initterm IAT]
    code = code.ljust(CALLBACKS[0] - ENTRY, b"\xcc")
    code.extend(bytes.fromhex("c705202140000a000000 31c0 c3"))
    code = code.ljust(CALLBACKS[1] - ENTRY, b"\xcc")
    code.extend(bytes.fromhex("83052021400007"))
    code.extend(bytes.fromhex("b817000000" if stop_on_error else "31c0"))
    code.extend(b"\xc3")
    code = code.ljust(CALLBACKS[2] - ENTRY, b"\xcc")
    code.extend(b"\x56\xbe" + struct.pack("<I", OBJECT))       # save ESI; address object
    code.extend(b"\xc7\x06" + struct.pack("<I", METHOD_TABLE)) # set object table pointer
    code.extend(bytes.fromhex("8b06 8b5004 ffd2"))              # load method; call EDX
    code.extend(bytes.fromhex("8b06 8b4008 ffd0 5e c3"))        # reload table; call EAX
    code = code.ljust(METHOD - ENTRY, b"\xcc")
    code.extend(bytes.fromhex("6b052021400003 a320214000 31c0 c3"))
    code = code.ljust(RELOADED_METHOD - ENTRY, b"\xcc")
    code.extend(bytes.fromhex("83052021400005 c3"))

    data = bytearray(0x200)
    # One import descriptor with _initterm and _exit.  Both OFT and IAT are
    # populated so the original PE is structurally valid before loader fixups.
    struct.pack_into("<IIIII", data, 0, 0x2080, 0, 0, 0x2060, 0x20A0)
    data[0x60:0x6D] = b"MSVCR80.dll\0"
    struct.pack_into("<III", data, 0x80, 0x20C0, 0x20E0, 0)
    struct.pack_into("<III", data, 0xA0, 0x20C0, 0x20E0, 0)
    initializer = b"_initterm_e" if stop_on_error else b"_initterm"
    data[0xC0:0xE0] = (b"\0\0" + initializer + b"\0").ljust(0x20, b"\0")
    data[0xE0:0xE8] = b"\0\0_exit\0"
    struct.pack_into("<IIIII", data, 0x100, CALLBACKS[0], 0,
                     CALLBACKS[1], CALLBACKS[2], 0xDEADBEEF)

    image = make_pe(code, data, BASE)
    put32(image, 0x98 + 104, 0x2000)  # import directory RVA
    put32(image, 0x98 + 108, 40)      # descriptor plus terminator
    raw = len(image)
    image.extend(bytes(0x200))
    put32(image, raw + 4, METHOD)
    put32(image, raw + 8, RELOADED_METHOD)
    struct.pack_into("<H", image, 0x86, 3)  # number of sections
    put32(image, 0x98 + 56, 0x4000)        # size of image
    section = 0x98 + 224 + 2 * 40
    struct.pack_into("<8sIIIIIIHHI", image, section, b".rdata", 12,
                     METHOD_TABLE - BASE, 0x200, raw, 0, 0, 0, 0, 0x40000040)
    return image


def run(command: list[str], *, expected: int = 0,
        **kwargs) -> subprocess.CompletedProcess:
    completed = subprocess.run(command, capture_output=True, text=True,
                               timeout=120, **kwargs)
    if completed.returncode != expected:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {command}\n"
            f"{completed.stdout}\n{completed.stderr}")
    return completed


def verify_case(args: argparse.Namespace, label: str, stop_on_error: bool,
                expected_exit: int, expected_instructions: int) -> dict:
    output = (args.out / label).resolve()
    if output.parent != args.out:
        raise RuntimeError("case output escaped the explicit output root")
    output.mkdir(parents=True, exist_ok=True)
    image = fixture(stop_on_error)
    pe = output / "crt-initializers.exe"
    pe.write_bytes(image)

    graph = json.loads(run([str(args.tool), "cfg", str(pe)]).stdout)
    assert graph["diagnostics"] == [], graph
    initializer_edges = [
        (edge["from"], edge["to"], edge["detail"])
        for edge in graph["edges"] if edge["kind"] == "crt_initializer_static"
    ]
    symbol = "_initterm_e" if stop_on_error else "_initterm"
    expected_edges = [
        (CALL_SITE, target, f"MSVCR80.dll!{symbol}") for target in CALLBACKS
    ]
    assert initializer_edges == expected_edges, initializer_edges
    object_edges = [(edge["from"], edge["to"]) for edge in graph["edges"]
                    if edge["kind"] == "call_object_method"]
    assert object_edges == [(METHOD_CALL, METHOD)], object_edges
    candidate_edges = [(edge["from"], edge["to"]) for edge in graph["edges"]
                       if edge["kind"] == "object_method_after_call_candidate"]
    assert candidate_edges == [(RELOADED_CALL, RELOADED_METHOD)], candidate_edges
    assert {*CALLBACKS, METHOD, RELOADED_METHOD}.issubset(graph["function_candidates"])
    assert not any(edge["to"] == 0 for edge in graph["edges"])

    project = (output / "project").resolve()
    if project.parent != output:
        raise RuntimeError("generated project escaped its case output directory")
    if project.exists():
        shutil.rmtree(project)
    run([str(args.tool), "project", str(pe), str(project)])
    manifest = json.loads((project / "manifest.json").read_text())
    assert manifest["sha256"] == hashlib.sha256(image).hexdigest()
    emitted = (project / "code_page_1025.cpp").read_text()
    for target in (*CALLBACKS, METHOD, RELOADED_METHOD):
        assert f"case 0x{target:x}u:" in emitted
    assert f"case 0x{THUNK:x}u:" in emitted

    build = project / "build"
    run([str(args.cmake), "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={args.source}",
         f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"])
    run([str(args.cmake), "--build", str(build), "--target", "recompiled_program",
         "--parallel", "2"])

    executable = build / ("recompiled_program.exe" if os.name == "nt"
                          else "recompiled_program")
    report_path = output / "runtime-report.json"
    run([str(executable), str(pe), "--report", str(report_path)],
        expected=expected_exit)
    report = json.loads(report_path.read_text())
    assert report["exited"] and report["exit_code"] == expected_exit, report
    assert report["native_instructions"] == expected_instructions, report
    assert report["api_calls"] == 2, report
    assert [(row["api"], row["arguments"], row["completed"], row["result"])
            for row in report["recent_transfers"]] == [
        (f"msvcr80.dll!{symbol}", [TABLE, TABLE_END], True,
         23 if stop_on_error else 0),
        ("msvcr80.dll!_exit", [expected_exit], True, 0),
    ]
    totals = {(row["dll"], row["symbol"]): (row["attempted"], row["completed"])
              for row in report["api_dispatch_totals"]}
    assert totals[("msvcr80.dll", symbol)] == (1, 1)
    assert totals[("msvcr80.dll", "_exit")] == (1, 1)
    if not stop_on_error:
        fault_path = output / "callback-fault.json"
        run([str(executable), str(pe), "--budget", "6", "--report", str(fault_path)], expected=2)
        failure = json.loads(fault_path.read_text())
        fault = failure["fault"]
        assert fault["kind"] == "budget" and fault["phase"] == "callback", failure
        assert fault["callback_depth"] == 1 and fault["active_api"] == "msvcr80.dll!_initterm", failure
        assert fault["guest_pc"] == failure["process"]["eip"], failure
    return {
        "name": label,
        "initializer": symbol,
        "exit_code": report["exit_code"],
        "native_instructions": report["native_instructions"],
        "api_calls": report["api_calls"],
        "discovery_edges": len(initializer_edges),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--source", type=Path,
                        default=Path(__file__).resolve().parents[1])
    parser.add_argument("--cmake", type=Path, default=Path("cmake"))
    parser.add_argument("--ninja", type=Path, default=Path("ninja"))
    parser.add_argument("--cxx", default="c++")
    args = parser.parse_args()
    args.tool = args.tool.resolve()
    args.out = args.out.resolve()
    args.source = args.source.resolve()
    args.out.mkdir(parents=True, exist_ok=True)

    cases = [
        verify_case(args, "ordered", False, EXPECTED_EXIT, 31),
        verify_case(args, "short-circuit", True, 23, 13),
    ]

    acceptance = {
        "schema": "win2win.crt-initializer-startup.v1",
        "fixture": "author-created PE32",
        "callbacks": [hex(target) for target in CALLBACKS],
        "indirect_method": {"call_site": hex(METHOD_CALL), "target": hex(METHOD)},
        "reloaded_method": {"call_site": hex(RELOADED_CALL), "target": hex(RELOADED_METHOD)},
        "null_slots": 1,
        "import_path": "direct CALL -> indirect IAT JMP -> msvcr80!_initterm",
        "cases": cases,
        "all_passed": True,
    }
    (args.out / "acceptance.json").write_text(
        json.dumps(acceptance, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(acceptance, indent=2))


if __name__ == "__main__":
    main()
