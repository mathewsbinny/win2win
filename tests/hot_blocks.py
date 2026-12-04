
"""Exercise generated hot blocks through the normal Win2Win process runner."""

import argparse
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from fixtures import make_pe


BASE = 0x401000


def run(command, *, expected=0):
    proc = subprocess.run([str(arg) for arg in command], capture_output=True, text=True, timeout=180)
    if proc.returncode != expected:
        raise RuntimeError(f"{command!r} returned {proc.returncode}, expected {expected}\n"
                           f"{proc.stdout}\n{proc.stderr}")
    return proc


def build(args, work, name, code, start):
    root = work / name
    root.mkdir()
    target = root / "fixture.exe"
    target.write_bytes(make_pe(code))
    project = root / "project"
    run([args.tool, "project", target, project, "--hot-block", hex(start)])
    manifest = json.loads((project / "manifest.json").read_text())
    assert manifest["hot_blocks"][0]["entry"] == start, manifest
    build_dir = project / "build"
    run([args.cmake, "-S", project, "-B", build_dir, "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={Path(__file__).resolve().parents[1]}"])
    run([args.cmake, "--build", build_dir, "--target", "recompiled_program", "--parallel", "6"])
    runner = build_dir / ("recompiled_program.exe" if os.name == "nt" else "recompiled_program")
    return runner, target, root


def script_run(fixture, label, options=(), hot=False, expected=0):
    runner, target, root = fixture
    report = root / f"{label}.json"
    command = [runner, target, "--root", root, "--quiet-report", "--report", report, *options]
    if hot:
        command.append("--run-hot-blocks")
    start = time.perf_counter()
    proc = run(command, expected=expected)
    seconds = time.perf_counter() - start
    events = []
    for line in proc.stderr.splitlines():
        event = json.loads(line)
        if event.get("schema") in {"win2win.progress.v1", "win2win.first-hit.v1"}:
            events.append(event)
    return json.loads(report.read_bytes()), events, seconds


def compare(single, grouped, expected_fault=None):
    before, before_events, _ = single
    after, after_events, _ = grouped
    if expected_fault:
        assert before["fault"]["kind"] == expected_fault, before
        stats = after["process"].pop("hot_blocks")
    else:
        stats = after.pop("hot_blocks")
    assert stats["runs"] > 0 and stats["instructions"] >= stats["runs"], stats
    assert before == after, (before, after)
    assert before_events == after_events, (before_events, after_events)
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "cxx", "cmake", "ninja"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    args.out = args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="hot-block-fixture-", dir=args.out) as temporary:
        work = Path(temporary).resolve()
        if work.parent != args.out:
            raise ValueError("unexpected fixture scratch directory")
        summary = check(args, work)
    (args.out / "hot-block-evidence.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


def check(args, work):
    rounds = 120000 if args.benchmark else 4096
    code = bytearray(b"\x31\xc0\xb9" + struct.pack("<I", rounds))
    loop_offset = len(code)
    code.extend(b"\x05\x01\x00\x00\x00" * 16)
    code.extend(b"\x49\x0f\x85")
    code.extend(struct.pack("<i", loop_offset - (len(code) + 4)))
    code.append(0xc3)
    start = BASE + loop_offset
    main_loop = build(args, work, "loop", bytes(code), start)
    baseline = script_run(main_loop, "single")
    grouped = script_run(main_loop, "grouped", hot=True)
    stats = compare(baseline, grouped)
    assert grouped[0]["exit_code"] == 16 * rounds
    assert stats["runs"] == rounds and stats["instructions"] == 16 * rounds, stats

    options = ("--budget", "123", "--progress-every", "5", "--first-hit", hex(start + 10))
    baseline_trace = script_run(main_loop, "single_trace", options, expected=2)
    grouped_trace = script_run(main_loop, "grouped_trace", options, hot=True, expected=2)
    compare(baseline_trace, grouped_trace, "budget")
    assert [event["guest_pc"] for event in grouped_trace[1] if event["schema"] == "win2win.first-hit.v1"] == [start+10]

    code_with_fault = bytes.fromhex("b8010000008b1500000050c3")
    faulting = build(args, work, "fault", code_with_fault, BASE)
    compare(script_run(faulting, "single_fault", expected=2),
            script_run(faulting, "grouped_fault", hot=True, expected=2), "memory")

    summary = {"grouped_runs": stats["runs"], "grouped_instructions": stats["instructions"],
               "budget_trace_equivalent": True, "mid_block_memory_fault_equivalent": True}
    if args.benchmark:
        times = {"single": [baseline[2]], "grouped": [grouped[2]]}
        for index in range(1, 3):
            for hot in (True, False):
                mode = "grouped" if hot else "single"
                times[mode].append(script_run(main_loop, f"{mode}_{index}", hot=hot)[2])
        summary["seconds"] = times
        summary["median_speedup"] = statistics.median(times["single"]) / statistics.median(times["grouped"])
    return summary


if __name__ == "__main__":
    main()
