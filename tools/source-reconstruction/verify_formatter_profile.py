"""Verify two native formatter builds directly against bounded original PE replay."""

from __future__ import annotations

import argparse
import json
import subprocess
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from struct import iter_unpack, pack, unpack

import pefile
from export_leaf import read_code
from reconstruction_coverage import GraphEdges
from verify_call_frontier import REGISTERS, replay
from verify_native_formatter import (
    AMD64,
    GRAPH_FILES,
    I386,
    build_contract,
    digest,
    execute,
    failure_cases,
    pe_details,
    require,
)

CLOCK = 0x4E96C0
CLOCK_RETURN = 0x4E97C2
FORMATTER = 0x4EEC00
FORMATTER_RETURN = 0x4EEC62
INNER_RETURN_TARGET = 0x4EEC0F
CLOCK_IAT = 0x1405338
CLOCK_STATE = 0x15625D4
CLOCK_CALLS = {0x4E96DE, 0x4E9718, 0x4E9761}
IMPORT_STUB = 0x30000000
RETURN_STOP = 0x30001000
STACK_BASE = 0x30010000
INITIAL_ESP = STACK_BASE + 0x800
SEED = 0x30020000
RESULT = 0x30020020
INSTRUCTION_BUDGET = 384


def original_case(pe, case, pinned_pcs, graph_edges):
    seed = bytes.fromhex(case["seed"])
    initial_clock = bytes.fromhex(case["initial_clock"])
    require(len(seed) == 8 and len(initial_clock) == 16, "Invalid formatter data width")
    stack = bytearray(b"\xa5" * 0x1000)
    initial_stack = pack("<III", RETURN_STOP, SEED, RESULT)
    stack[INITIAL_ESP - STACK_BASE : INITIAL_ESP - STACK_BASE + 12] = initial_stack
    spans = [
        (STACK_BASE, bytes(stack), 0),
        (CLOCK_STATE, initial_clock, 0),
        (CLOCK_IAT, pack("<I", IMPORT_STUB), 0),
        (SEED, seed, 0),
        (RESULT, b"\xcc" * 16, 0),
    ]
    saved_registers = {
        "ebx": 0x12345678,
        "ebp": 0xF1234567,
        "esi": 0xABCDEF02,
        "edi": 0x1ABCDEF0,
    }
    state = (
        {name: 0 for name in REGISTERS}
        | saved_registers
        | {"esp": INITIAL_ESP, "eflags": 2}
    )
    format_range = {"start": FORMATTER, "end": FORMATTER_RETURN + 1}
    models = []
    indirect = {"slot": CLOCK_IAT, "register": "edi", "target": IMPORT_STUB}
    sites = [int(sample["site"], 16) for sample in case["samples"]]
    require(
        bool(sites) and set(sites) <= CLOCK_CALLS and len(set(sites)) == len(sites),
        "Invalid clock call sequence",
    )
    for site, sample in zip(sites, case["samples"], strict=True):
        require(
            read_code(pe, site, 2, exact=True) == b"\xff\xd7",
            "Changed original clock call instruction",
        )
        prefix = replay(
            pe,
            {
                "entry": FORMATTER,
                "call": site,
                **indirect,
                "ranges": [format_range, {"start": CLOCK, "end": site + 2}],
                "modeled_returns": models,
            },
            state,
            spans,
            INSTRUCTION_BUDGET,
        )
        current_stack = bytes.fromhex(prefix.observation["memory"][0])
        offset = prefix.observation["registers"]["esp"] - STACK_BASE
        require(0 <= offset <= len(current_stack) - 4, "Clock argument out of bounds")
        address = unpack("<I", current_stack[offset : offset + 4])[0]
        pos = address - STACK_BASE
        require(0 <= pos <= len(current_stack) - 8, "Clock output out of bounds")
        models.append(
            {
                "call": site,
                **indirect,
                "arguments": [address],
                "outputs": [
                    {
                        "argument": 0,
                        "before": current_stack[pos : pos + 8].hex(),
                        "after": pack("<Q", int(sample["value"], 16)).hex(),
                    }
                ],
            }
        )

    result = replay(
        pe,
        {
            "entry": FORMATTER,
            "return": FORMATTER_RETURN,
            "target": RETURN_STOP,
            "ranges": [format_range, {"start": CLOCK, "end": CLOCK_RETURN + 1}],
            "modeled_returns": models,
        },
        state,
        spans,
        INSTRUCTION_BUDGET,
    )
    observation = result.observation
    register_after = observation["registers"]
    require(
        register_after["eax"] == 1
        and register_after["esp"] == INITIAL_ESP + 4
        and all(
            register_after[name] == value for name, value in saved_registers.items()
        ),
        "Original formatter did not return with the expected Win32 ABI",
    )
    stack_after, clock_after, iat_after, seed_after, formatted = [
        bytes.fromhex(item) for item in observation["memory"]
    ]
    require(
        stack_after[INITIAL_ESP - STACK_BASE : INITIAL_ESP - STACK_BASE + 12]
        == initial_stack
        and iat_after == pack("<I", IMPORT_STUB)
        and seed_after == seed,
        "Original formatter changed its incoming arguments or immutable input",
    )
    for write in observation["writes"]:
        address = write["address"]
        end = address + len(bytes.fromhex(write["after"]))
        require(
            STACK_BASE <= address < end <= INITIAL_ESP
            or CLOCK_STATE <= address < end <= CLOCK_STATE + 16
            or RESULT <= address < end <= RESULT + 16,
            "Original formatter wrote beyond its stack, clock state, or output",
        )
    path = result.instruction_vas
    require(
        set(path) <= pinned_pcs, "Original formatter reached an unpinned instruction"
    )
    transitions = set(pairwise(path))
    modeled_returns = {(site, site + 2) for site in sites} | {
        (CLOCK_RETURN, INNER_RETURN_TARGET)
    }
    require(
        modeled_returns <= transitions,
        "Original formatter execution omitted a declared transition",
    )
    pairs = transitions - modeled_returns
    require(
        all(graph_edges.matching_kinds(pairs).values()),
        "Original formatter reached an unpinned static edge",
    )
    adjustment, previous, initialized = unpack("<H2xQI", clock_after)
    before_adjustment, before_previous, before_initialized = unpack(
        "<H2xQI", initial_clock
    )
    args = [
        seed.hex(),
        f"{before_initialized:x}",
        f"{before_previous:x}",
        f"{before_adjustment:x}",
        *(f"{int(sample['value'], 16):x}" for sample in case["samples"]),
    ]
    expected = {
        "output": formatted.hex(),
        "previous": f"{previous:016x}",
        "adjustment": adjustment,
        "initialized": bool(initialized),
        "reads": len(observation["modeled_calls"]),
    }
    evidence = {
        "instruction_count": len(path),
        "pinned_edge_count": len(pairs),
        "ordered_guest_writes": observation["writes"],
        "modeled_clock_calls": observation["modeled_calls"],
        "guest_instruction_sha256": sha256(result.executed).hexdigest(),
        "return_value": register_after["eax"],
        "stack_delta": register_after["esp"] - INITIAL_ESP,
        "preserved_registers": sorted(saved_registers),
    }
    return args, expected, evidence


def build(project, out, generator, architecture, executable):
    directory = out / architecture
    steps = (
        [
            "cmake",
            "-S",
            str(project),
            "-B",
            str(directory),
            "-G",
            generator,
            "-A",
            architecture,
        ],
        ["cmake", "--build", str(directory), "--config", "Release", "--parallel", "2"],
    )
    with (out / f"build-{architecture}.log").open("w", encoding="utf-8") as log:
        for step in steps:
            log.write(subprocess.list2cmdline(step) + "\n")
            log.flush()
            subprocess.run(
                step, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=120
            )
    return directory / "Release" / executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("original", "graph", "out"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    tools = Path(__file__).resolve().parent
    project = tools / "native_formatter_profile"
    native_project = tools / "native_formatter"
    parser.add_argument(
        "--profile", type=Path, default=project / "formatter-profile.json"
    )
    parser.add_argument("--generator", default="Visual Studio 18 2026")
    args = parser.parse_args()
    original, graph, out = (
        arg.resolve() for arg in (args.original, args.graph, args.out)
    )

    profile = json.loads(args.profile.read_bytes())
    require(
        profile["schema"] == "win2win.bfbc2.registration-formatter-profile.v1",
        "Wrong profile schema",
    )
    require(
        digest(original) == profile["original_sha256"],
        "Original PE does not match the formatter profile",
    )
    pins = profile["graph_pins"]
    require(
        set(pins) == GRAPH_FILES
        and all(
            digest(graph / path) == hash_value for path, hash_value in pins.items()
        ),
        "Pinned graph changed",
    )
    require(
        [(int(row["entry"], 16), row["bytes"]) for row in profile["bodies"]]
        == [
            (CLOCK, CLOCK_RETURN - CLOCK + 1),
            (FORMATTER, FORMATTER_RETURN - FORMATTER + 1),
        ],
        "Profile does not describe the original formatter and clock bodies",
    )
    with pefile.PE(str(original)) as pe:
        require(
            (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) == (I386, 0x10B),
            "Expected original PE32/i386",
        )
        imports = {
            entry.address: (dll.dll.lower(), entry.name)
            for dll in pe.DIRECTORY_ENTRY_IMPORT
            for entry in dll.imports
        }
        require(
            imports.get(CLOCK_IAT) == (b"kernel32.dll", b"GetSystemTimeAsFileTime"),
            "Changed original clock import",
        )
        offsets = set()
        for row in profile["bodies"]:
            start, length = int(row["entry"], 16), row["bytes"]
            body = read_code(pe, start, length, exact=True)
            require(
                sha256(body).hexdigest() == row["sha256"],
                "Original formatter body SHA-256 changed",
            )
            offsets.update(range(start, start + length))
        pinned = {
            site
            for (site,) in iter_unpack("<I", (graph / "pcs.u32le").read_bytes())
            if site in offsets
        }
        edge_index = GraphEdges(graph / "edges.u32le", pins["edges.u32le"])
        evidence = [
            original_case(pe, case, pinned, edge_index) for case in profile["cases"]
        ]
    require(bool(evidence), "The formatter profile contains no cases")
    out.mkdir(parents=True, exist_ok=False)
    win32 = build(
        project, out, args.generator, "Win32", "registration-formatter-win32.exe"
    )
    x64 = build(
        native_project, out, args.generator, "x64", "registration-formatter-native.exe"
    )
    architectures = {
        "win32": pe_details(win32, I386),
        "native_x64": pe_details(x64, AMD64),
    }
    comparisons = []
    for case, (argv, expected, trace) in zip(profile["cases"], evidence, strict=True):
        executions = [execute(binary, argv) for binary in (win32, x64, x64)]
        observed = [
            json.loads(run.stdout) if run.returncode == 0 else None
            for run in executions
        ]
        comparisons.append(
            {
                "name": case["name"],
                "arguments": argv,
                "original_x86": expected,
                "rebuilt_win32": observed[0],
                "native_x64": observed[1],
                "native_x64_repeat": observed[2],
                "return_codes": [run.returncode for run in executions],
                "original_trace": trace,
                "passed": all(row == expected for row in observed)
                and all(run.returncode == 0 and not run.stderr for run in executions),
            }
        )
    probe_failures = failure_cases(x64, win32)
    report = {
        "schema": "win2win.source-only-formatter-verification.v1",
        "scope": "standalone registration formatter module",
        "profile_sha256": digest(args.profile),
        "original_sha256": digest(original),
        "graph_pins": pins,
        "original_input": "read-only original PE and replay through two profiled functions",
        "original_clock_model": "GetSystemTimeAsFileTime outputs and stdcall cleanup at pinned calls",
        "architectures": architectures,
        "driver_sha256": digest(Path(__file__)),
        "cmake_project_sha256": {
            "Win32": digest(project / "CMakeLists.txt"),
            "x64": digest(native_project / "CMakeLists.txt"),
        },
        "native_build": build_contract(
            out / "x64", native_project, tools / "fixtures/registration_format"
        ),
        "build_log_sha256": {
            arch: digest(out / f"build-{arch}.log") for arch in ("Win32", "x64")
        },
        "source_sha256": {
            str(name.relative_to(tools)): digest(name)
            for name in [
                tools / "fixtures/registration_format/native_probe.cpp",
                tools / "fixtures/registration_format/registration_format.hpp",
                tools / "native_formatter/native_layout.cpp",
            ]
        },
        "positive_cases": comparisons,
        "authored_failure_cases": probe_failures,
        "passed": all(row["passed"] for row in comparisons + probe_failures),
    }
    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    require(report["passed"], f"Formatter comparison failed: {report_path}")
    print(
        f"Source-only formatter gate passed {len(comparisons)} original replay vectors and {len(probe_failures)} authored failure cases. {report_path}"
    )


if __name__ == "__main__":
    main()
