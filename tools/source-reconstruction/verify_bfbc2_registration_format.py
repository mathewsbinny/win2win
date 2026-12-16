"""Rebuild and verify the pinned BFBC2 Win32 registration formatter offline."""

import argparse
import json
import subprocess
import sys
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack

import pefile
from compare_bytes import RelocationIndex
from export_leaf import read_code
from reconstruction_coverage import GraphEdges
from verify_call_frontier import verify

FIXTURE = Path(__file__).resolve().parent / "fixtures/registration_format"
CLOCK_STATE = 0x15625D4
CLOCK_START, CLOCK_END = 0x4E96C0, 0x4E97C3
FORMAT_START, FORMAT_END = 0x4EEC00, 0x4EEC63
INSERT_START, INSERT_END = 0x4FC680, 0x4FC6EB
STOP, STOP_TARGET = 0x4FC69D, 0x508F50
FORMATTER_CALL = 0x4FE15D
BODIES = (
    (CLOCK_START, CLOCK_END),
    (FORMAT_START, FORMAT_END),
    (INSERT_START, INSERT_END),
)


def reemit(pe, start, end):
    code = read_code(pe, start, end - start, exact=True)
    return "\n".join(
        "    DB " + ",".join(f"0{byte:02x}h" for byte in code[i : i + 12])
        for i in range(0, len(code), 12)
    )


def build(out, prior, original):
    source = (prior / "reconstructed-registration-return.asm").read_text(
        encoding="ascii"
    )
    boundary = """ORG 0edc00h
_registration_format_boundary PROC
    int 3
_registration_format_boundary ENDP

ORG 0fb680h
_registration_insert_boundary PROC
    int 3
_registration_insert_boundary ENDP"""
    if source.count(boundary) != 1:
        raise ValueError(
            "expected the prior formatter and insertion boundary placeholders"
        )
    names = (
        "_registration_clock",
        "_registration_format_boundary",
        "_registration_insert_boundary",
    )
    with pefile.PE(str(original), fast_load=True) as pe:
        bodies = [
            f"ORG 0{start - 0x401000:x}h\n{name} PROC\n{reemit(pe, start, end)}\n{name} ENDP"
            for name, (start, end) in zip(names, BODIES, strict=True)
        ]
    (out / "registration-format.asm").write_text(
        source.replace(boundary, "\n\n".join(bodies)), encoding="ascii"
    )
    subprocess.run(
        [
            "ml",
            "/nologo",
            "/c",
            "/coff",
            "/safeseh",
            "/Foregistration-format.obj",
            "registration-format.asm",
        ],
        cwd=out,
        check=True,
        timeout=120,
    )
    subprocess.run(
        [
            "link",
            "/nologo",
            "/subsystem:console",
            "/machine:x86",
            "/nodefaultlib",
            "/entry:owner_entry",
            "/fixed",
            "/dynamicbase:no",
            "/base:0x400000",
            "/incremental:no",
            "/Brepro",
            "/map:registration-format.map",
            "/out:registration-format.exe",
            "registration-format.obj",
        ],
        cwd=out,
        check=True,
        timeout=120,
    )
    subprocess.run(
        [
            "cl",
            "/nologo",
            "/std:c++17",
            "/O2",
            "/Oy-",
            "/WX",
            "/W4",
            "/EHsc",
            "/MT",
            str(FIXTURE / "native_probe.cpp"),
            "/Feformat-probe.exe",
            "/link",
            "/Brepro",
        ],
        cwd=out,
        check=True,
        timeout=120,
    )


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def save(out, name, value):
    (out / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def verify_to_call(contract, original, rebuilt, call, target, clock_slot=None):
    for side in (contract["original"], contract["rebuilt"]):
        side.update(call=call, target=target)
        side["ranges"][-1]["end"] = call + 2 if clock_slot is not None else CLOCK_END
        if clock_slot is not None:
            side.update(register="edi", slot=clock_slot)
        else:
            side.pop("register", None)
            side.pop("slot", None)
    report = verify(contract, original, rebuilt)
    assert report["behavior_matches"] and report["executed_bytes"]["byte_exact"]
    assert report["call_bytes"]["byte_exact"]
    assert (
        report["relocations"]["original_count"]
        == report["relocations"]["candidate_count"]
        == 0
    )
    return report


def verify_batch(here, prior, original, graph):
    rebuilt = here / "registration-format.exe"
    probe = here / "format-probe.exe"
    previous = load(prior / "summary.json")
    pins = previous["graph_pins"]
    assert len(pins) == 6 and all(
        digest(graph / key) == value for key, value in pins.items()
    )
    original_sha, rebuilt_sha = digest(original), digest(rebuilt)
    assert original_sha == previous["original_sha256"]
    pc_set = {pc for (pc,) in iter_unpack("<I", (graph / "pcs.u32le").read_bytes())}
    edges = GraphEdges(graph / "edges.u32le", pins["edges.u32le"])
    with (
        pefile.PE(str(original)) as src,
        pefile.PE(str(rebuilt), fast_load=True) as dst,
    ):
        clock_rva = CLOCK_STATE - src.OPTIONAL_HEADER.ImageBase
        section = src.get_section_by_rva(clock_rva)
        assert section.VirtualAddress + section.SizeOfRawData <= clock_rva
        assert clock_rva + 0x10 <= section.VirtualAddress + section.Misc_VirtualSize
        imports = {
            entry.address: (dll.dll.lower(), entry.name)
            for dll in src.DIRECTORY_ENTRY_IMPORT
            for entry in dll.imports
        }
        assert imports[0x1405338] == (b"kernel32.dll", b"GetSystemTimeAsFileTime")
        assert imports[0x1405354] == (b"kernel32.dll", b"TlsGetValue")
        exact = []
        for start, end in BODIES:
            code = read_code(src, start, end - start, exact=True)
            assert code == read_code(dst, start, end - start, exact=True)
            assert not any(
                RelocationIndex(pe).function_entries(start, end - start)
                for pe in (src, dst)
            )
            exact.append(
                {
                    "entry": hex(start),
                    "bytes": len(code),
                    "sha256": sha256(code).hexdigest(),
                }
            )

    def slice_memory(contract, report, address, size):
        for span, data in zip(
            contract["memory_inputs"], report["original"]["memory"], strict=True
        ):
            offset = address - span["address"]
            blob = bytes.fromhex(data)
            if 0 <= offset <= len(blob) - size:
                return blob[offset : offset + size]
        raise ValueError(f"missing retained bytes at {address:#x}+{size}")

    def word(contract, report, at):
        return unpack("<I", slice_memory(contract, report, at, 4))[0]

    # The vectors exercise cold progress, same-tick retry, backward-clock retry,
    # and restored clock state with equal or earlier time.
    t0 = 0x01DA123400000200
    t1 = 0x01DA1234C1BD3FFF
    t2 = 0x01DC1234FFFFFE00
    scenarios = [
        ("cold-advance", 0, [t0, t0 + 1], None),
        ("cold-equal-tick-retry", 1, [t1, t1, t1 + 1], None),
        ("cold-backward-retry", 2, [t2, t2 - 1, t2 + 1], None),
        ("restored-equal-tick", 0, [t0 + 1], 0),
        ("restored-backward", 0, [t0], 3),
    ]
    results = []
    for index, (name, prior_index, times, restore_case) in enumerate(scenarios):
        old_contract = load(prior / f"joined-{prior_index}-contract.json")
        old = load(prior / f"joined-{prior_index}-comparison.json")
        assert old["behavior_matches"] and old["executed_bytes"]["byte_exact"]
        contract = deepcopy(old_contract)
        contract["instruction_budget"] += 512
        frame = old["original"]["registers"]["esp"]
        seed_address, output_address, subobject = (
            word(old_contract, old, frame + offset) for offset in (0, 4, 0x20)
        )
        assert seed_address == 0x155CFE0 and subobject >= 4
        object_pointer = subobject - 4
        seed = slice_memory(old_contract, old, seed_address, 8)
        clock_data = b"\0" * 16
        if restore_case is not None:
            restored_contract = load(here / f"joined-{restore_case}-contract.json")
            restored_report = load(here / f"joined-{restore_case}-comparison.json")
            clock_data = slice_memory(
                restored_contract, restored_report, CLOCK_STATE, 16
            )
        adjustment, previous_clock, initialized = unpack("<H2xQI", clock_data)
        clock_output = subprocess.check_output(
            [
                str(probe),
                seed.hex(),
                f"{initialized:x}",
                f"{previous_clock:x}",
                f"{adjustment:x}",
                *(f"{sample:x}" for sample in times),
            ],
            text=True,
            timeout=15,
        )
        native = json.loads(clock_output)
        contract["memory_inputs"].append(
            {"address": CLOCK_STATE, "bytes": clock_data.hex()}
        )

        clock_slot, tls_slot = 0x1405338, 0x1405354
        clock_target, tls_target = (
            word(old_contract, old, slot) for slot in (clock_slot, tls_slot)
        )
        initialization_tls = next(
            row
            for row in reversed(old_contract["original"]["modeled_returns"])
            if row["slot"] == 0x1405358 and row["arguments"][0] == 7
        )
        assert initialization_tls["eax"] == 1
        tls_value = initialization_tls["arguments"][1]
        assert tls_value != 0
        for lane, side in (
            ("original", contract["original"]),
            ("rebuilt", contract["rebuilt"]),
        ):
            assert side["call"] == FORMATTER_CALL and side["target"] == FORMAT_START
            side["sha256"] = original_sha if lane == "original" else rebuilt_sha
            existing_range = next(
                row for row in side["ranges"] if row["start"] == 0x4FE130
            )
            existing_range["end"] = 0x4FE18A
            side["ranges"] += [
                {"start": start, "end": end}
                for start, end in [
                    (FORMAT_START, FORMAT_END),
                    (INSERT_START, STOP + 5),
                    (CLOCK_START, CLOCK_END),
                ]
            ]

        sites = ([0x4E96DE] if not initialized else []) + [0x4E9718]
        sites += [0x4E9761] * (len(times) - len(sites))
        assert len(sites) == len(times)
        for site, sample in zip(sites, times, strict=True):
            first = verify_to_call(
                contract, original, rebuilt, site, clock_target, clock_slot
            )
            parameter = word(contract, first, first["original"]["registers"]["esp"])
            before = slice_memory(contract, first, parameter, 8)
            model = {
                "call": site,
                "slot": clock_slot,
                "target": clock_target,
                "register": "edi",
                "arguments": [parameter],
                "outputs": [
                    {
                        "argument": 0,
                        "before": before.hex(),
                        "after": pack("<Q", sample).hex(),
                    }
                ],
            }
            for side in (contract["original"], contract["rebuilt"]):
                side["modeled_returns"].append(model)
        for side in (contract["original"], contract["rebuilt"]):
            side["modeled_returns"].append(
                {
                    "call": 0x50ECE6,
                    "slot": tls_slot,
                    "target": tls_target,
                    "arguments": [7],
                    "eax": tls_value,
                }
            )
        result = verify_to_call(contract, original, rebuilt, STOP, STOP_TARGET)
        clock_bytes = slice_memory(contract, result, CLOCK_STATE, 16)
        after_adjustment, after_previous, after_initialized = unpack(
            "<H2xQI", clock_bytes
        )
        formatted = slice_memory(contract, result, output_address, 16)
        assert (
            formatted.hex(),
            f"{after_previous:016x}",
            after_adjustment,
            bool(after_initialized),
            len(times),
        ) == (
            native["output"],
            native["previous"],
            native["adjustment"],
            native["initialized"],
            native["reads"],
        )
        observation = result["original"]
        assert (
            observation["modeled_calls"][: -len(times) - 1]
            == old["original"]["modeled_calls"]
        )
        assert observation["modeled_calls"][-1]["eax"] == tls_value
        assert (
            observation["writes"][: len(old["original"]["writes"])]
            == old["original"]["writes"]
        )
        esp = observation["registers"]["esp"]
        assert unpack("<IIII", slice_memory(contract, result, esp + 16, 16)) == (
            0x4FE183,
            object_pointer,
            output_address,
            0,
        )
        assert word(contract, result, esp + 12) == tls_value
        assert word(contract, result, esp) == 0
        assert observation["registers"]["esi"] == 0x1BF05B4
        assert observation["registers"]["ecx"] == 0x1561AA0

        old_path = old["inputs"]["original"]["instruction_vas"]
        path = result["inputs"]["original"]["instruction_vas"]
        assert path[: len(old_path)] == old_path
        steps = path[len(old_path) :]
        assert set(steps) | {STOP, STOP_TARGET} <= pc_set
        pairs = set(zip(steps, steps[1:] + [STOP], strict=True)) | {(STOP, STOP_TARGET)}
        returns = {(0x4E97C2, 0x4EEC0F), (0x4EEC62, 0x4FE162), (0x50ECEC, 0x4FC693)}
        modeled = {(call, call + 2) for call in sites} | {(0x50ECE6, 0x50ECEC)}
        assert returns | modeled <= pairs
        matched = edges.matching_kinds(pairs - returns - modeled)
        assert all(matched.values()), [
            (hex(a), hex(b)) for (a, b), kinds in matched.items() if not kinds
        ]
        results.append(
            {
                "name": name,
                "base_vector": prior_index,
                "restored_from": restore_case,
                "clock_samples": [hex(sample) for sample in times],
                "initial_clock": clock_data.hex(),
                "clock_after": clock_bytes.hex(),
                "native_source_observation": native,
                "tls_slot_7": hex(tls_value),
                "modeled_lock_entry_executed": False,
                "additional_instructions": len(steps),
                "additional_executed_bytes": result["executed_bytes"]["original_size"]
                - old["executed_bytes"]["original_size"],
                "additional_ordered_guest_writes": len(observation["writes"])
                - len(old["original"]["writes"]),
                "witnessed_returns": [[hex(a), hex(b)] for a, b in sorted(returns)],
            }
        )
        save(here, f"joined-{index}-contract.json", contract)
        save(here, f"joined-{index}-comparison.json", result)
    save(
        here,
        "summary.json",
        {
            "prior_summary_sha256": digest(prior / "summary.json"),
            "graph_pins": pins,
            "original_sha256": original_sha,
            "rebuilt_sha256": rebuilt_sha,
            "probe_sha256": digest(probe),
            "exact_linked_bodies": exact,
            "cases": results,
            "stop": hex(STOP),
            "target": hex(STOP_TARGET),
            "whole_pe_identity": False,
        },
    )
    print(f"Matched native source and exact replay on {len(results)} formatter cases.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prior", "original", "graph", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    if sys.flags.optimize:
        parser.error("run with assertions enabled to verify the replay evidence")
    here, prior, original, graph = (
        value.resolve() for value in (args.out, args.prior, args.original, args.graph)
    )
    previous = load(prior / "summary.json")
    if digest(original) != previous["original_sha256"]:
        raise ValueError(
            "original image differs from the prior registration checkpoint"
        )
    here.mkdir(parents=True)
    build(here, prior, original)
    verify_batch(here, prior, original, graph)


if __name__ == "__main__":
    main()
