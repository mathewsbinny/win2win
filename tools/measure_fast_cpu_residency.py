"""Measure native generated C++ register residency with matching guest state."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from fixtures import make_pe


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, *, cwd=None):
    result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        sys.stderr.buffer.write(result.stdout)
    result.check_returncode()
    return result.stdout


def build_pair(args, base, generated, hardware):
    label = "hardware" if hardware else "software"
    build = base / label
    build.mkdir()
    group = generated / "fn_group_0.cpp"
    fixture = ROOT / "tests" / "fast_cpu_residency_probe.cpp"
    cmake_source = r'''
cmake_minimum_required(VERSION 3.20)
project(FastCpuResidency LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(WIN2WIN_RUNTIME_ONLY_CORE ON CACHE BOOL "" FORCE)
add_subdirectory("@ROOT@" win2win)
foreach(variant IN ITEMS baseline local)
  add_executable(${variant} "@FIXTURE@" "@GROUP@" "@DISPATCH@")
  target_link_libraries(${variant} PRIVATE win2win_core)
  target_compile_options(${variant} PRIVATE /Gy)
  target_link_options(${variant} PRIVATE /OPT:REF /OPT:ICF)
endforeach()
target_compile_definitions(local PRIVATE WIN2WIN_LOCAL_FAST_CPU=1)
'''
    for name, path in {"ROOT": ROOT, "FIXTURE": fixture, "GROUP": group,
                       "DISPATCH": generated / "dispatch.cpp"}.items():
        cmake_source = cmake_source.replace(f"@{name}@", path.as_posix())
    (build / "CMakeLists.txt").write_text(cmake_source, encoding="utf-8")
    with (build / "build.log").open("wb") as log:
        subprocess.run([args.cmake, "-G", "Ninja", "-S", build, "-B", build / "build",
                        "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_C_COMPILER={args.clang_cl}",
                        f"-DCMAKE_CXX_COMPILER={args.clang_cl}", "-DCMAKE_LINKER_TYPE=LLD",
                        f"-DWIN2WIN_HW_FAULT_MEM={'ON' if hardware else 'OFF'}",
                        f"-DWIN2WIN_TRACK_DEFINED_FLAGS={'ON' if args.track_defined_flags else 'OFF'}"],
                       check=True, stdout=log, stderr=subprocess.STDOUT)
        subprocess.run([args.cmake, "--build", build / "build", "--parallel", str(args.jobs), "--target", "baseline", "local"],
                       check=True, stdout=log, stderr=subprocess.STDOUT)
    return build


def measure(args, mode, raw, expected_snapshot):
    build = mode / "build"
    results = {}
    times = {"baseline": [], "local": []}
    for label in times:
        obj = next((build / "CMakeFiles" / f"{label}.dir").rglob("fn_group_0.cpp.obj"))
        exe = build / f"{label}.exe"
        outcome = run([exe, raw, "compare"])
        if expected_snapshot is None:
            expected_snapshot = outcome
        if outcome != expected_snapshot:
            comparison = mode / f"{label}-snapshots.csv"
            comparison.write_bytes(outcome)
            for index, (first, second) in enumerate(zip(expected_snapshot.splitlines(), outcome.splitlines())):
                if first != second:
                    raise RuntimeError(f"{comparison} first differs at row {index + 1}")
            raise RuntimeError(f"{comparison} has a different number of snapshots")
        (mode / f"{label}-snapshots.csv").write_bytes(outcome)
        instructions = run([args.objdump, "--disassemble", "--no-show-raw-insn", "--demangle", obj])
        # Identify the emitted entry slice and exclude its separate exception funclets.
        symbol = re.search(rb"(?m)^\w+ <[^\r\n]*\bfn_401000\([^\r\n]*>:\r?$", instructions)
        if not symbol:
            raise RuntimeError(f"no entry slice symbol in {obj}")
        tail = re.split(rb"(?m)^(?:Disassembly of section |[0-9a-f]+ <.*>:\r?$)",
                        instructions[symbol.end():], maxsplit=1)[0]
        body = symbol.group() + tail
        (mode / f"{label}-entry.asm").write_bytes(body)
        lines = re.findall(rb"(?m)^\s*[0-9a-f]+:[ \t]+([^\r\n]+)", body)
        results[label] = {
            "object_bytes": obj.stat().st_size,
            "exe_bytes": exe.stat().st_size,
            "entry_host_instructions": len(lines),
            "entry_stack_operand_instructions": sum(b"(%rsp)" in line or b"(%rbp)" in line for line in lines),
            "snapshot_rows": len(outcome.splitlines()),
            "snapshot_sha256": hashlib.sha256(outcome).hexdigest(),
        }
    retired = set()
    for pair in range(args.repetitions + 1):
        order = ("baseline", "local") if pair % 2 == 0 else ("local", "baseline")
        for label in order:
            timing = json.loads(run([build / f"{label}.exe", raw, "time"]))
            retired.add((timing["instructions"], timing["flags"]))
            if pair != 0:
                times[label].append(timing["seconds"])
    if len(retired) != 1:
        raise RuntimeError(f"timed fixture state mismatch in {mode}")
    for label, values in times.items():
        results[label]["seconds"] = values
        results[label]["median_seconds"] = statistics.median(values)
    results["retired_instructions"], results["final_flags"] = retired.pop()
    return results, expected_snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "clang-cl", "objdump", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--repetitions", type=int, default=8)
    parser.add_argument("--track-defined-flags", action=argparse.BooleanOptionalAction, default=True,
                        help="include differential flag metadata in the compiled probe")
    args = parser.parse_args()
    if args.repetitions < 2:
        parser.error("--repetitions must be at least two")
    args.clang_cl = args.clang_cl.resolve()
    args.objdump = args.objdump.resolve()
    base = args.out.resolve()
    base.mkdir(parents=True, exist_ok=False)
    raw = base / "guest-code.bin"
    image = base / "guest-image.exe"
    # The entry is a register-only loop. Adjacent seeded slices keep the same
    # register prefix and test successful and faulting loads and stores.
    code = bytes.fromhex("b9c0c62d00 f8 40 89c2 7203 43 eb02 4b 90 49 75f3 c3").ljust(0x40, b"\xcc")
    code += bytes.fromhex("40 01c2 31cb 01d0 a300000300 8b3500000300 c3")
    code = code.ljust(0x80, b"\xcc") + bytes.fromhex("40 01c2 31cb 01d0 8b3500000300 c3")
    raw.write_bytes(code)
    image.write_bytes(make_pe(code))
    generated = base / "project"
    run([args.tool.resolve(), "project", image, generated, "--entry-only", "--function-lift", "--fast-codegen",
         "--seed", "0x401040", "--seed", "0x401080"])
    shared_source = {path.name: {"bytes": path.stat().st_size, "sha256": digest(path)}
                     for path in sorted(generated.glob("*.cpp"))}
    report = {"fixture_sha256": digest(image), "compiler": run([args.clang_cl, "--version"]).decode().strip(),
              "track_defined_flags": args.track_defined_flags, "generated_source": shared_source, "modes": {}}
    snapshot = None
    for hardware in (False, True):
        mode = build_pair(args, base, generated, hardware)
        report["modes"][mode.name], snapshot = measure(args, mode, raw, snapshot)
    (base / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(base / "comparison.json")


if __name__ == "__main__":
    main()
