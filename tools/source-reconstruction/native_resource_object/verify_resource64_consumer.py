"""Build and compare the owned Win64 resource consumer with the original and Win32."""

import argparse
import json
import subprocess
import sys
from hashlib import file_digest
from itertools import pairwise
from pathlib import Path
from struct import pack

import pefile

PROJECT = Path(__file__).resolve().parent
GUEST_FIELDS = {
    "vtable_address": (0, 4, "guest_address"),
    "cleared_word": (4, 4, "zeroed_unknown"),
    "cleared_halfword": (8, 2, "zeroed_unknown"),
    "constructor_argument": (10, 2, "uint16"),
    "cleared_byte": (12, 1, "zeroed_unknown"),
    "opaque_tail": (13, 3, "opaque"),
}
SELF_TESTS = (
    "input_snapshot",
    "copy_out",
    "independent_owners",
    "independent_destruction",
    "bad_buffers_rejected",
    "output_bounds",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def build(out, generator, arch):
    directory = out / arch
    steps = (
        [
            "cmake",
            "-S",
            str(PROJECT),
            "-B",
            str(directory),
            "-G",
            generator,
            "-A",
            arch,
        ],
        ["cmake", "--build", str(directory), "--config", "Release", "--parallel", "2"],
    )
    with (out / f"build-{arch}.log").open("w", encoding="utf-8") as log:
        for step in steps:
            log.write(subprocess.list2cmdline(step) + "\n")
            log.flush()
            subprocess.run(
                step, check=True, stdout=log, stderr=subprocess.STDOUT, timeout=120
            )
    return directory / "Release" / "resource-consumer.exe"


def command(image, *args):
    return subprocess.run(
        [str(image), *args], check=False, capture_output=True, text=True, timeout=15
    )


def native_case(image, argument, input_bytes, expected):
    result = command(image, f"{argument:x}", input_bytes.hex())
    observation = json.loads(result.stdout) if result.returncode == 0 else None
    return {
        "argument": argument,
        "guest_input": input_bytes.hex(),
        "expected_guest_output": expected,
        "native_x64": observation,
        "return_code": result.returncode,
        "stderr": result.stderr,
        "passed": (
            result.returncode == 0
            and not result.stderr
            and observation["object"] == expected
            and observation["pointer_bits"] == 64
        ),
    }


def verify_record(record, previous, original, graph, record_path):
    require(
        record["object"]["size"] == 16
        and {
            row["name"]: (row["offset"], row["size"], row["kind"])
            for row in record["object"]["fields"]
        }
        == GUEST_FIELDS,
        "ResourceObject32 field profile changed",
    )
    require(
        digest(original) == record["image_sha256"],
        "Original PE does not match the resource recovery record",
    )
    require(
        len(record["graph_pins"]) == 6
        and all(
            digest(graph / name) == expected
            for name, expected in record["graph_pins"].items()
        ),
        "Pinned graph changed",
    )
    require(
        previous["behavior_matches"]
        and previous["record_sha256"] == digest(record_path)
        and previous["original_sha256"] == record["image_sha256"]
        and previous["graph_pins"] == record["graph_pins"],
        "Historical resource evidence does not match the original and record",
    )


def verify_nonuniform_inputs(original, record, graph, x64, tag):
    from verify_call_frontier import replay
    from verify_source_object import NONVOLATILE, OBJECT, STACK, STOP, inspect_source

    vectors = (
        (0xDEADBEEF, bytes(range(16))),
        (0x10000, bytes(reversed(range(16)))),
    )
    with pefile.PE(str(original), fast_load=True) as image:
        ranges, _, edges, instructions, _, _ = inspect_source(image, record, graph)
        top, base = record["bodies"]
        modeled_return = (base["return"], record["direct_calls"][0]["continuation"])
        side = {
            "entry": top["entry"],
            "return": top["return"],
            "target": STOP,
            "ranges": ranges,
        }
        rows = []
        for argument, data in vectors:
            frame = bytes(128) + pack("<II", STOP, argument)
            state = {
                **NONVOLATILE,
                "esp": STACK,
                "ecx": OBJECT,
                "eax": 0,
                "edx": 0,
                "eflags": 0x202,
            }
            original_case = replay(
                image, side, state, [(STACK - 128, frame, 0), (OBJECT, data, 0)], 128
            )
            steps = original_case.instruction_vas
            pairs = set(pairwise(steps))
            require(
                set(steps) <= set(instructions)
                and modeled_return in pairs
                and all(edges.matching_kinds(pairs - {modeled_return}).values()),
                "Nonuniform original replay left the pinned constructor scope",
            )
            after = original_case.observation["registers"]
            require(
                after["eax"] == OBJECT
                and after["esp"] == STACK + 8
                and all(after[name] == value for name, value in NONVOLATILE.items()),
                "Nonuniform original replay changed the constructor ABI",
            )
            expected = pack("<IIHHB", tag, 0, 0, argument & 0xFFFF, 0) + data[13:]
            original_output = original_case.observation["memory"][1]
            require(
                original_output == expected.hex(),
                "Original nonuniform byte interpretation diverged",
            )
            row = native_case(x64, argument, data, original_output)
            row["original_instruction_count"] = len(steps)
            row["original_object"] = original_output
            rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("original", "graph", "reference", "out"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    parser.add_argument("--generator", default="Visual Studio 18 2026")
    args = parser.parse_args()
    tools = PROJECT.parent
    fixture = tools / "fixtures/resource_object"
    record_path = fixture / "resource_object.json"
    original, graph, reference, out = (
        path.resolve() for path in (args.original, args.graph, args.reference, args.out)
    )
    record, previous = load(record_path), load(reference)
    verify_record(record, previous, original, graph, record_path)

    sys.path.insert(0, str(tools))
    from verify_native_formatter import AMD64, I386, pe_details

    out.mkdir(parents=True, exist_ok=False)
    win32 = build(out, args.generator, "Win32")
    x64 = build(out, args.generator, "x64")
    pe32, pe64 = pe_details(win32, I386), pe_details(x64, AMD64)
    fresh = out / "fresh-win32-source-report.json"
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(tools / "verify_source_object.py"),
            "--record",
            str(record_path),
            "--original",
            str(original),
            "--graph",
            str(graph),
            "--probe",
            str(win32),
            "--probe-map",
            str(win32.with_suffix(".map")),
            "--report",
            str(fresh),
            "--compatibility-cases",
            str(out / "win32-cases.json"),
        ],
        check=True,
        timeout=120,
    )
    win32_report = load(fresh)
    require(
        win32_report["behavior_matches"],
        "Fresh Win32 probe differs from pinned original",
    )
    for old, new in zip(previous["cases"], win32_report["cases"], strict=True):
        require(
            (old["argument"], old["prefill"], old["original"])
            == (new["argument"], new["prefill"], new["original"]),
            "Fresh original replay differs from historical reference",
        )

    comparisons = []
    for case in win32_report["cases"]:
        row = native_case(
            x64,
            case["argument"],
            bytes([case["prefill"]]) * 16,
            case["original"]["object"],
        )
        row["original_x86"] = case["original"]
        row["rebuilt_win32"] = case["rebuilt_win32"]
        repeated = command(x64, f"{case['argument']:x}", row["guest_input"])
        if row["native_x64"] is not None:
            first, second = (
                row["native_x64"],
                json.loads(repeated.stdout) if repeated.returncode == 0 else {},
            )
            # Heap location is reported separately as an observation, never compared to guest address bytes.
            row["stable_native_snapshot"] = first["object"] == second.get("object")
            row["passed"] = (
                row["passed"] and row["stable_native_snapshot"] and not repeated.stderr
            )
        comparisons.append(row)

    tag = record["vtable_symbols"]["ResourceObject32::guest_vtable"]["address"]
    authored = verify_nonuniform_inputs(original, record, graph, x64, tag)
    for argv in (("10", "00"), ("100000000", bytes(16).hex()), ("0", "zz" * 16)):
        invalid = command(x64, *argv)
        authored.append(
            {
                "arguments": argv,
                "return_code": invalid.returncode,
                "stdout": invalid.stdout,
                "passed": invalid.returncode == 2 and not invalid.stdout,
            }
        )
    ownership = command(x64, "--self-test")
    checks = json.loads(ownership.stdout) if ownership.returncode == 0 else {}
    passed = (
        all(row["passed"] for row in comparisons + authored)
        and checks == dict.fromkeys(SELF_TESTS, True)
        and not ownership.stderr
    )
    report = {
        "schema": "win2win.native-x64-resource-consumer.v1",
        "scope": "owned native ResourceObject constructor state and explicit guest snapshot",
        "original_sha256": digest(original),
        "vtable_record_sha256": digest(record_path),
        "historical_reference_sha256": digest(reference),
        "fresh_win32_original_replay_sha256": digest(fresh),
        "graph_pins": record["graph_pins"],
        "driver_sha256": digest(Path(__file__)),
        "source_sha256": {
            name: digest(base / name)
            for base, name in (
                (PROJECT, "CMakeLists.txt"),
                (PROJECT, "resource64_bridge.cpp"),
                (PROJECT, "resource64_bridge.h"),
                (PROJECT, "resource64_consumer.cpp"),
                (fixture, "resource_object.cpp"),
                (fixture, "resource_object.hpp"),
                (fixture, "native_resource_probe.cpp"),
                (fixture.parent, "native_constructor_probe.hpp"),
            )
        },
        "architecture": {"win32": pe32, "native_x64": pe64},
        "build_log_sha256": {
            arch: digest(out / f"build-{arch}.log") for arch in ("Win32", "x64")
        },
        "classification": {
            "guest_vtable": {
                "offset": 0,
                "width": 4,
                "symbol": "ResourceObject32::guest_vtable",
                "guest_value": f"0x{tag:08x}",
            },
            "guest_opaque_tail": {
                "offset": 13,
                "width": 3,
                "policy": "preserve input bytes by value",
            },
            "constructor_argument": {
                "offset": 10,
                "width": 2,
                "policy": "low 16 bits of DWORD argument",
            },
            "cleared_fields": {"offsets": [4, 8, 12], "values": [0, 0, 0]},
            "native_owner": {
                "pointer_bits": 64,
                "allocation": "create/destroy within the bridge",
                "guest_snapshot_bytes": 16,
                "serialization": "explicit little-endian writes",
            },
        },
        "comparisons": comparisons,
        "authored_cases": authored,
        "ownership_checks": checks,
        "passed": passed,
    }
    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    require(passed, f"Resource consumer comparison failed: {report_path}")
    print(
        f"Native x64 resource consumer passed {len(comparisons)} fresh original/Win32 comparisons, "
        f"{len(authored)} authored cases, and {len(checks)} ownership checks. {report_path}"
    )


if __name__ == "__main__":
    main()
