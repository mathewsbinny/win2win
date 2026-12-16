"""Build and verify the native Win64 registration formatter from a qualified Win32 replay."""

from __future__ import annotations

import argparse
import json
import subprocess
from hashlib import file_digest
from pathlib import Path
from struct import unpack

import pefile

GRAPH_FILES = {
    "edges.u32le",
    "graph-manifest.json",
    "ingress-provenance.u32le",
    "ingress.u32le",
    "pcs.u32le",
    "switches.u32le",
}
CLOCK_STATE = 0x15625D4
SEED_ADDRESS = 0x155CFE0
CLOCK_CALLS = {0x4E96DE, 0x4E9718, 0x4E9761}
STOP = 0x4FC69D
AMD64 = 0x8664
I386 = 0x14C


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def load(path: Path):
    return json.loads(path.read_bytes())


def require(condition: bool, reason: str):
    if not condition:
        raise ValueError(reason)


def preserved_memory(contract, report, address, size):
    for span, memory in zip(
        contract["memory_inputs"], report["original"]["memory"], strict=True
    ):
        offset = address - span["address"]
        data = bytes.fromhex(memory)
        if 0 <= offset <= len(data) - size:
            return data[offset : offset + size]
    raise ValueError(f"Missing original memory at {address:#x}+{size}")


def reference(cases_root: Path, index: int, case, summary, batch):
    contract_path = cases_root / f"joined-{index}-contract.json"
    contract = load(contract_path)
    batch_path = cases_root / "automated-batch" / Path(batch["report"])
    receipt = load(batch_path)
    report_path = batch_path.parent / receipt["behavior"]["observations"]
    report = load(report_path)
    require(
        batch["passed"]
        and receipt["batch_passed"]
        and receipt["pinned_graph_preserved"]
        and receipt["pinned_graph"] == summary["graph_pins"]
        and receipt["required_pinned_coverage"]["passed"]
        and receipt["behavior"]["status"] == "matched"
        and receipt["behavior"]["sha256"] == digest(report_path),
        f"{case['name']}: missing qualified graph or behavior receipt",
    )
    require(
        report["contract_sha256"] == digest(contract_path)
        and contract["original"]["sha256"] == summary["original_sha256"]
        and report["inputs"]["original"]["sha256"] == summary["original_sha256"]
        and report["inputs"]["rebuilt"]["sha256"] == summary["rebuilt_sha256"]
        and report["inputs"]["original"]["call"] == STOP
        and report["executed_bytes"]["byte_exact"]
        and report["behavior_matches"],
        f"{case['name']}: original replay does not match the admitted contract",
    )
    clock_inputs = [
        span["bytes"]
        for span in contract["memory_inputs"]
        if span["address"] == CLOCK_STATE
    ]
    require(
        clock_inputs == [case["initial_clock"]],
        f"{case['name']}: clock preimage changed",
    )
    adjust, previous, initialized = unpack("<H2xQI", bytes.fromhex(clock_inputs[0]))
    clocks = [
        unpack("<Q", bytes.fromhex(call["outputs"][0]["after"]))[0]
        for call in contract["original"]["modeled_returns"]
        if call["call"] in CLOCK_CALLS
    ]
    require(
        clocks == [int(sample, 16) for sample in case["clock_samples"]],
        f"{case['name']}: clock inputs changed",
    )
    stack = report["original"]["registers"]["esp"]
    output_pointer = unpack("<I", preserved_memory(contract, report, stack + 24, 4))[0]
    clock_after = preserved_memory(contract, report, CLOCK_STATE, 16)
    require(
        clock_after.hex() == case["clock_after"],
        f"{case['name']}: clock observation changed",
    )
    after_adjust, after_previous, after_initialized = unpack("<H2xQI", clock_after)
    seed = preserved_memory(contract, report, SEED_ADDRESS, 8)
    expected = {
        "output": preserved_memory(contract, report, output_pointer, 16).hex(),
        "previous": f"{after_previous:016x}",
        "adjustment": after_adjust,
        "initialized": bool(after_initialized),
        "reads": len(clocks),
    }
    require(
        expected == case["native_source_observation"],
        f"{case['name']}: original and recorded native probe diverge",
    )
    argv = [
        seed.hex(),
        f"{initialized:x}",
        f"{previous:x}",
        f"{adjust:x}",
        *(f"{sample:x}" for sample in clocks),
    ]
    return (
        argv,
        expected,
        {
            "contract_sha256": digest(contract_path),
            "original_observation_sha256": digest(report_path),
        },
    )


def pe_details(path: Path, machine: int):
    with pefile.PE(str(path)) as image:
        optional = image.OPTIONAL_HEADER
        require(
            image.FILE_HEADER.Machine == machine
            and optional.Magic == (0x20B if machine == AMD64 else 0x10B)
            and not image.FILE_HEADER.Characteristics & 0x2000
            and optional.Subsystem == 3,
            f"{path.name}: unexpected PE architecture or executable kind",
        )
        entry_section = image.get_section_by_rva(optional.AddressOfEntryPoint)
        require(
            entry_section is not None and entry_section.Characteristics & 0x20000000,
            f"{path.name}: missing executable entry",
        )
        require(
            not optional.DATA_DIRECTORY[14].VirtualAddress,
            f"{path.name}: managed CLR dependency",
        )
        normal = sorted(
            entry.dll.decode("ascii").lower()
            for entry in getattr(image, "DIRECTORY_ENTRY_IMPORT", [])
        )
        delay = sorted(
            entry.dll.decode("ascii").lower()
            for entry in getattr(image, "DIRECTORY_ENTRY_DELAY_IMPORT", [])
        )
        require(
            normal == ["kernel32.dll"] and not delay,
            f"{path.name}: non-allowlisted imports {normal}/{delay}",
        )
        # Preserve imported symbols for review alongside the source-only build recipe.
        symbols = {
            entry.dll.decode(): sorted(
                item.name.decode() if item.name else f"#{item.ordinal}"
                for item in entry.imports
            )
            for entry in image.DIRECTORY_ENTRY_IMPORT
        }
        return {
            "sha256": digest(path),
            "machine": f"0x{machine:04x}",
            "pe": "PE32+" if machine == AMD64 else "PE32",
            "entry_rva": f"0x{optional.AddressOfEntryPoint:x}",
            "imports": symbols,
            "delay_imports": delay,
        }


def build_contract(build_dir: Path, project: Path, source: Path):
    activity = build_dir / "registration-formatter-native.dir" / "Release"
    compile_logs = list(activity.glob("*.tlog/CL.command.1.tlog"))
    link_logs = list(activity.glob("*.tlog/link.command.1.tlog"))
    require(
        len(compile_logs) == len(link_logs) == 1,
        "Missing native target compiler or linker command log",
    )
    compile_log, link_log = compile_logs[0], link_logs[0]
    compile_args = compile_log.read_text(encoding="utf-16").splitlines()
    link_args = link_log.read_text(encoding="utf-16").splitlines()
    compile_inputs = {
        str(Path(row[1:])).lower() for row in compile_args if row.startswith("^")
    }
    expected_inputs = {
        str(p).lower()
        for p in (project / "native_layout.cpp", source / "native_probe.cpp")
    }
    compile_commands = [
        row.lower().split() for row in compile_args if not row.startswith("^")
    ]
    require(
        compile_inputs == expected_inputs and len(compile_commands) == 2,
        "The native target did not build from only the expected source files",
    )
    require(
        all(
            "/mt" in command and not {"/md", "/mdd", "/mtd"} & set(command)
            for command in compile_commands
        ),
        "The native target is not using the release static MSVC runtime",
    )
    require(
        any("/machine:x64" in row.lower().split() for row in link_args),
        "Missing native AMD64 linker command",
    )
    link_objects = {
        Path(obj).name.lower()
        for row in link_args
        if row.startswith("^")
        for obj in row[1:].split("|")
    }
    require(
        link_objects == {"native_layout.obj", "native_probe.obj"},
        "Unexpected native link objects",
    )
    return {
        "visual_studio_compiler_command_sha256": digest(compile_log),
        "visual_studio_linker_command_sha256": digest(link_log),
        "sources": sorted(str(p) for p in expected_inputs),
        "linked_objects": sorted(link_objects),
        "runtime_switch": "/MT",
        "machine_switch": "/MACHINE:X64",
    }


def execute(image: Path, args: list[str]):
    return subprocess.run(
        [str(image), *args], check=False, capture_output=True, text=True, timeout=15
    )


def match_cases(x64: Path, x86: Path, cases_root: Path, summary, suite):
    results = []
    for index, (case, batch) in enumerate(
        zip(summary["cases"], suite["batches"], strict=True)
    ):
        argv, original, proofs = reference(cases_root, index, case, summary, batch)
        win32, win64, repeated = (execute(binary, argv) for binary in (x86, x64, x64))
        results.append(
            {
                "name": case["name"],
                "arguments": argv,
                **proofs,
                "original_x86": original,
                "rebuilt_win32": json.loads(win32.stdout)
                if win32.returncode == 0
                else None,
                "native_x64": json.loads(win64.stdout)
                if win64.returncode == 0
                else None,
                "exit_codes": [win32.returncode, win64.returncode, repeated.returncode],
                "native_x64_repeat_match": (
                    win64.returncode,
                    win64.stdout,
                    win64.stderr,
                )
                == (repeated.returncode, repeated.stdout, repeated.stderr),
            }
        )
    return results


def failure_cases(x64: Path, x86: Path):
    seed = "0001020304050607"
    time = "1da123400000200"
    valid = [seed, "1", "0", "0", time]
    cases = [
        ("missing arguments", [seed], 2),
        ("malformed seed", ["x" + seed[1:], *valid[1:]], 4),
        ("invalid initialized flag", [seed, "2", *valid[2:]], 2),
        ("invalid adjustment", [*valid[:3], "10000", time], 2),
        ("unused clock sample", [*valid, time], 3),
        ("exhausted cold clock", [seed, "0", "0", "0", time], 4),
    ]
    evidence = []
    for name, argv, expected in cases:
        win32, win64 = (execute(binary, argv) for binary in (x86, x64))
        evidence.append(
            {
                "name": name,
                "arguments": argv,
                "expected_exit_code": expected,
                "rebuilt_win32_exit_code": win32.returncode,
                "native_x64_exit_code": win64.returncode,
                "no_partial_output": not win32.stdout and not win64.stdout,
                "stderr_matches": win32.stderr == win64.stderr,
                "passed": (
                    win32.returncode == win64.returncode == expected
                    and not win32.stdout
                    and not win64.stdout
                    and win32.stderr == win64.stderr
                ),
            }
        )
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("replay", "original", "graph", "out"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    parser.add_argument("--generator", default="Visual Studio 18 2026")
    args = parser.parse_args()
    replay, original, graph, out = (
        x.resolve() for x in (args.replay, args.original, args.graph, args.out)
    )
    summary = load(replay / "summary.json")
    suite_path = replay / "automated-batch" / "report.json"
    suite = load(suite_path)
    require(
        digest(original) == summary["original_sha256"],
        "Original BFBC2 image does not match the replay",
    )
    pins = summary["graph_pins"]
    require(
        set(pins) == GRAPH_FILES
        and all(digest(graph / f) == hash_value for f, hash_value in pins.items()),
        "Pinned graph changed",
    )
    require(
        suite["verification_mode_passed"]
        and len(suite["verification_mode_tests"]) == 22,
        "Reference Verification Mode is incomplete",
    )
    require(
        len(summary["cases"]) == len(suite["batches"]) > 0,
        "Replay case and batch counts differ",
    )

    x86 = replay / "format-probe.exe"
    require(
        digest(x86) == summary["probe_sha256"],
        "Rebuilt Win32 probe does not match the reference",
    )

    reconstruction = Path(__file__).resolve().parent
    project = reconstruction / "native_formatter"
    source = reconstruction / "fixtures" / "registration_format"
    out.mkdir(parents=True, exist_ok=False)
    build_dir = out / "build"
    command = [
        "cmake",
        "-S",
        str(project),
        "-B",
        str(build_dir),
        "-G",
        args.generator,
        "-A",
        "x64",
    ]
    build = [
        "cmake",
        "--build",
        str(build_dir),
        "--config",
        "Release",
        "--parallel",
        "2",
    ]
    with (out / "build.log").open("w", encoding="utf-8") as log:
        for step in (command, build):
            log.write(subprocess.list2cmdline(step) + "\n")
            log.flush()
            subprocess.run(
                step, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=120
            )
    x64 = build_dir / "Release" / "registration-formatter-native.exe"
    pe32, pe64 = pe_details(x86, I386), pe_details(x64, AMD64)
    cases = match_cases(x64, x86, replay, summary, suite)
    failures = failure_cases(x64, x86)
    passed = all(
        case["original_x86"] == case["rebuilt_win32"] == case["native_x64"]
        and case["exit_codes"] == [0, 0, 0]
        and case["native_x64_repeat_match"]
        for case in cases
    ) and all(case["passed"] for case in failures)
    source_hashes = {
        name: digest(root / name)
        for root, name in (
            (project, "CMakeLists.txt"),
            (project, "native_layout.cpp"),
            (source, "native_probe.cpp"),
            (source, "registration_format.hpp"),
        )
    }
    result = {
        "scope": "standalone registration formatter module",
        "source_sha256": source_hashes,
        "original_bfbc2_sha256": digest(original),
        "reference_verification_sha256": digest(suite_path),
        "reference_verification_mode_passed": 22,
        "reference_graph_pins": pins,
        "rebuilt_win32": pe32,
        "native_x64": pe64,
        "native_build": build_contract(build_dir, project, source),
        "native_x64_executable": str(x64),
        "cases": cases,
        "authored_failure_cases": failures,
        "passed": passed,
    }
    report = out / "report.json"
    report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    require(passed, f"Formatter comparison failed: {report}")
    print(
        f"Native x64 formatter passed {len(cases)} original comparisons and {len(failures)} shared failure cases. {report}"
    )


if __name__ == "__main__":
    main()
