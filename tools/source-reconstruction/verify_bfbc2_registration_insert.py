"""Rebuild and verify a bounded BFBC2 Win32 registry insertion offline."""

import argparse
import json
import subprocess
import sys
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from compare_bytes import RelocationIndex
from export_leaf import read_code
from reconstruction_coverage import GraphEdges
from verify_call_frontier import verify

registry, pool_global, switch_global = 0x1BF05B4, 0x155D0B4, 0x155D0B1
stop, allocation = 0x4FA9B2, 0x4E5040
release, caller = 0x42A90F, 0x4BA124


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def save(here, name, value):
    (here / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def memory(contract, report, address, size):
    for span, hexdata in zip(
        contract["memory_inputs"], report["original"]["memory"], strict=True
    ):
        data = bytes.fromhex(hexdata)
        offset = address - span["address"]
        if 0 <= offset <= len(data) - size:
            return data[offset : offset + size]
    raise ValueError(f"missing retained data at {address:#x}+{size}")


def word(contract, report, address):
    return unpack("<I", memory(contract, report, address, 4))[0]


BODIES = ((0x4FC680, 0x4FC6EB), (0x4FA8F0, 0x4FAA1B), (0x4E5040, 0x4E5070))


def build(out, formatter, original):
    # The two added bodies are re-emitted locally at the original addresses.
    source = (formatter / "registration-format.asm").read_text(encoding="ascii")
    if source.count("\nEND\n") != 1:
        raise ValueError(
            "expected one end directive in the retained registration assembly"
        )
    names = ("_registry_commit", "_registry_pool_take")
    sections = []
    with pefile.PE(str(original), fast_load=True) as pe:
        for name, (start, end) in zip(names, BODIES[1:], strict=True):
            raw = read_code(pe, start, end - start, exact=True)
            encoded = "\n".join(
                "    DB " + ",".join(f"0{byte:02x}h" for byte in raw[i : i + 12])
                for i in range(0, len(raw), 12)
            )
            sections.append(
                f"ORG 0{start - 0x401000:x}h\n{name} PROC\n{encoded}\n{name} ENDP"
            )
    source = source.replace("\nEND\n", "\n\n" + "\n\n".join(sections) + "\n\nEND\n")
    (out / "registration-insert.asm").write_text(source, encoding="ascii")
    subprocess.run(
        [
            "ml",
            "/nologo",
            "/c",
            "/coff",
            "/safeseh",
            "/Foregistration-insert.obj",
            "registration-insert.asm",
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
            "/map:registration-insert.map",
            "/out:registration-insert.exe",
            "registration-insert.obj",
        ],
        cwd=out,
        check=True,
        timeout=120,
    )


def native_lock_evidence(path):
    report = load(path)
    observation = report["native_observation"]
    fixture = (
        Path(__file__).resolve().parent / "fixtures/registration_locks/native_probe.cpp"
    )
    # Preserve identity across Git line-ending conversion.
    fixture_bytes = fixture.read_bytes().replace(b"\r\n", b"\n")
    exact = {
        digest(fixture),
        sha256(fixture_bytes).hexdigest(),
        sha256(fixture_bytes.replace(b"\n", b"\r\n")).hexdigest(),
    }
    assert report["source_sha256"] in exact
    assert report["architecture"] == "x86"
    assert (
        observation["schema"] == "win2win.authored.win32-insertion-locks.v1"
        and observation["frame_size"] == 8
    )
    assert len(report["launches"]) == 10 and report["worker_observations"] == 180
    assert len({run["output_sha256"] for run in report["launches"]}) == 1
    assert len(observation["cases"]) == 2
    assert all(
        len(case["observations"]) == 9
        and all(row["worker_tls_isolated"] for row in case["observations"])
        for case in observation["cases"]
    )


def verify_batch(here, prior, pool, lock_report, original, graph):
    rebuilt = here / "registration-insert.exe"
    previous = load(prior / "summary.json")
    pins = previous["graph_pins"]
    assert len(pins) == 6 and all(
        digest(graph / name) == pin for name, pin in pins.items()
    )
    original_hash, rebuilt_hash = digest(original), digest(rebuilt)
    assert original_hash == previous["original_sha256"]
    pcs = {pc for (pc,) in iter_unpack("<I", (graph / "pcs.u32le").read_bytes())}
    edges = GraphEdges(graph / "edges.u32le", pins["edges.u32le"])
    pool_receipt = load(pool / "batch-report.json")
    pool_cases = pool / "check/input-vectors.json"
    pool_behavior = pool / "check/behavior.json"
    assert (
        digest(pool_cases)
        == "c5a5fcee1c9c08d0ffb17b09b277dfd8396391f06468d99f19a88db73650b394"
    )
    assert pool_receipt["batch_passed"] and pool_receipt["pinned_graph_preserved"]
    assert all(
        pins[name] == value for name, value in pool_receipt["pinned_graph"].items()
    )
    assert pool_receipt["images"]["original"]["sha256"] == original_hash
    native = load(pool_behavior)
    assert (
        native["native_matches_emulation"]
        and native["original"] == native["rebuilt"]
        and native["native_launches"] == 10
    )
    pool_case = load(pool_cases)["cases"][0]
    assert (
        pool_case["entry_va"] == 0x136F310 and pool_case["bytes_requested"] == 0x280000
    )
    assert pool_case["backing_sha256"] == native["original"][0]["backing_sha256"]
    control_address, raw, pool_end = pool_case["storage"][:3]
    stride, alignment, capacity, block, head, *_ = pool_case["control_words"]
    assert (stride, alignment, capacity, block) == (16, 8, 0x28000, raw)
    assert head == (raw + 8 + alignment - 1) & -alignment
    count = pool_case["free_list_nodes"]
    assert (
        count == capacity + 2 and pool_end - raw == capacity * stride + 2 * stride + 12
    )
    backing = bytearray(b"\xaa") * (pool_end - raw)
    pack_into("<II", backing, 0, 0, len(backing))
    for offset in range(count):
        pack_into(
            "<I",
            backing,
            head - raw + offset * stride,
            head + (offset + 1) * stride if offset + 1 < count else 0,
        )
    assert sha256(backing).hexdigest() == pool_case["backing_sha256"]

    with pefile.PE(str(original)) as pe, pefile.PE(str(rebuilt), fast_load=True) as out:
        imports = {
            symbol.address: (dll.dll.lower(), symbol.name)
            for dll in pe.DIRECTORY_ENTRY_IMPORT
            for symbol in dll.imports
        }
        assert [
            imports[slot] for slot in (0x1405324, 0x1405328, 0x1405354, 0x1405358)
        ] == [
            (b"kernel32.dll", name)
            for name in (
                b"EnterCriticalSection",
                b"LeaveCriticalSection",
                b"TlsGetValue",
                b"TlsSetValue",
            )
        ]
        assert read_code(pe, 0x4FC6C0, 4, exact=True) == b"\x83\x46\x20\x01"
        sentinel = pe.get_data(0x1411134 - pe.OPTIONAL_HEADER.ImageBase, 12)
        assert len(sentinel) == 12
        initial_count = unpack(
            "<I", pe.get_data(registry + 0x20 - pe.OPTIONAL_HEADER.ImageBase, 4)
        )[0]
        assert initial_count == 0
        exact = []
        for start, end in BODIES:
            body = read_code(pe, start, end - start, exact=True)
            assert body == read_code(out, start, end - start, exact=True)
            assert all(
                not RelocationIndex(img).function_entries(start, end - start)
                for img in (pe, out)
            )
            exact.append(
                {
                    "entry": hex(start),
                    "bytes": len(body),
                    "sha256": sha256(body).hexdigest(),
                }
            )

    def classify(path, boundary, terminal_call, model_sites):
        pairs = set(zip(path, path[1:] + [boundary], strict=True))
        if terminal_call:
            pairs.add((boundary, allocation))
        matching = edges.matching_kinds(pairs)
        returns, modeled = set(), set()
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        with pefile.PE(str(original), fast_load=True) as pe:
            for (source, destination), kinds in matching.items():
                if not kinds:
                    op = next(decoder.disasm(read_code(pe, source, 15), source))
                    if op.mnemonic == "ret":
                        returns.add((source, destination))
                    else:
                        assert (
                            source in model_sites and destination == source + op.size
                        ), (hex(source), hex(destination))
                        modeled.add((source, destination))
        return returns, modeled

    def compare(case_index, controlled):
        base = load(prior / f"joined-{case_index}-contract.json")
        old = load(prior / f"joined-{case_index}-comparison.json")
        assert old["behavior_matches"] and old["executed_bytes"]["byte_exact"]
        assert (
            base["original"]["call"] == 0x4FC69D
            and base["original"]["target"] == 0x508F50
        )
        assert (
            base["original"]["sha256"] == original_hash
            and base["rebuilt"]["sha256"] == previous["rebuilt_sha256"]
        )
        contract = deepcopy(base)
        contract["instruction_budget"] += 700
        contract["memory_inputs"].append(
            {"address": 0x1411134, "bytes": sentinel.hex()}
        )
        registers = old["original"]["registers"]
        esp = registers["esp"]
        old_tls = word(base, old, esp + 12)
        assert old_tls == old["original"]["modeled_calls"][-1]["eax"]
        object_pointer = word(base, old, esp + 20)
        identifier = word(base, old, esp + 24)
        assert (
            memory(base, old, identifier, 16).hex()
            == previous["cases"][case_index]["native_source_observation"]["output"]
        )
        frame_a, frame_b = esp + 8, esp - 40
        lock_a, lock_b = 0x1561AA0, 0x1561CC0

        def model(call, slot, args, eax=None):
            item = {
                "call": call,
                "slot": slot,
                "target": word(base, old, slot),
                "arguments": args,
            }
            if eax is not None:
                item["eax"] = eax
            return item

        enter, leave, get, set_value = 0x1405324, 0x1405328, 0x1405354, 0x1405358
        models = [
            model(0x508F66, enter, [lock_a]),
            model(0x50ECCC, set_value, [7, frame_a], 1),
            model(0x50ECE6, get, [7], frame_a),
            model(0x508F66, enter, [lock_b]),
            model(0x50ECCC, set_value, [7, frame_b], 1),
        ]
        if controlled:
            models += [
                model(0x50ECCC, set_value, [7, frame_a], 1),
                model(0x508F81, leave, [lock_b]),
                model(0x50ECCC, set_value, [7, old_tls], 1),
                model(0x508F81, leave, [lock_a]),
            ]
            contract["memory_inputs"] += [
                {"address": switch_global, "bytes": "01"},
                {
                    "address": pool_global,
                    "bytes": pack("<III", *pool_case["storage"][:3]).hex(),
                },
                {
                    "address": control_address,
                    "bytes": pack("<8I", *pool_case["control_words"]).hex(),
                },
                {"address": raw, "bytes": backing[:48].hex()},
                {"address": registry + 0x20, "bytes": pack("<I", initial_count).hex()},
            ]
        for side in (contract["original"], contract["rebuilt"]):
            side["modeled_returns"] += models
            ext = next(row for row in side["ranges"] if row["start"] == 0x4FC680)
            ext["end"] = 0x4FC6EB
            side["ranges"].append(
                {"start": 0x4FA8F0, "end": 0x4FAA1B if controlled else stop + 5}
            )
            if controlled:
                side.pop("call")
                side.update({"return": release, "target": caller})
                side["ranges"].append({"start": allocation, "end": 0x4E5070})
                ext = next(row for row in side["ranges"] if row["start"] == 0x42A8E8)
                ext["end"] = release + 1
            else:
                side.update(call=stop, target=allocation)
        contract["rebuilt"]["sha256"] = rebuilt_hash
        report = verify(contract, original, rebuilt)
        assert report["behavior_matches"] and report["executed_bytes"]["byte_exact"]
        assert report["return_bytes" if controlled else "call_bytes"]["byte_exact"]
        assert (
            report["relocations"]["original_count"]
            == report["relocations"]["candidate_count"]
            == 0
        )
        observation = report["original"]
        assert (
            observation["modeled_calls"][: -len(models)]
            == old["original"]["modeled_calls"]
        )
        assert (
            observation["writes"][: len(old["original"]["writes"])]
            == old["original"]["writes"]
        )
        assert memory(contract, report, identifier, 16) == memory(
            base, old, identifier, 16
        )
        if controlled:
            assert observation["registers"]["eax"] == object_pointer
            assert word(contract, report, object_pointer + 4) == head
            assert word(contract, report, control_address + 0x10) == head + stride
            assert memory(contract, report, head, 16) == memory(
                base, old, identifier, 16
            )
            assert word(contract, report, registry + 0x20) == initial_count + 1
        else:
            assert word(contract, report, object_pointer + 4) == 0
            assert observation["registers"]["ecx"] == pool_global
        path = report["inputs"]["original"]["instruction_vas"]
        old_path = old["inputs"]["original"]["instruction_vas"]
        assert path[: len(old_path)] == old_path
        steps = path[len(old_path) :]
        final = caller if controlled else stop
        assert set(steps) | {final} <= pcs
        returns, modeled = classify(
            steps, final, not controlled, {m["call"] for m in models}
        )
        name = f"{'pool' if controlled else 'handoff'}-{case_index}"
        save(here, f"{name}-contract.json", contract)
        save(here, f"{name}-comparison.json", report)
        return {
            "vector": case_index,
            "controlled_pool_and_counter": controlled,
            "additional_instructions": len(steps),
            "additional_executed_bytes": report["executed_bytes"]["original_size"]
            - old["executed_bytes"]["original_size"],
            "additional_ordered_guest_writes": len(observation["writes"])
            - len(old["original"]["writes"]),
            "witnessed_returns": [[hex(a), hex(b)] for a, b in sorted(returns)],
            "modeled_continuations": [[hex(a), hex(b)] for a, b in sorted(modeled)],
            "identifier": memory(contract, report, identifier, 16).hex(),
            "control_head": hex(word(contract, report, control_address + 0x10))
            if controlled
            else None,
            "node": hex(head) if controlled else None,
        }

    results = [
        compare(index, controlled)
        for controlled in (False, True)
        for index in range(len(previous["cases"]))
    ]
    save(
        here,
        "summary.json",
        {
            "original_sha256": original_hash,
            "rebuilt_sha256": rebuilt_hash,
            "graph_pins": pins,
            "prior_summary_sha256": digest(prior / "summary.json"),
            "exact_linked_bodies": exact,
            "native_lock_report_sha256": digest(lock_report),
            "pool_initializer_source": str(pool_cases),
            "pool_initializer_sha256": digest(pool_cases),
            "pool_behavior_sha256": digest(pool_behavior),
            "pool_backing_sha256": sha256(backing).hexdigest(),
            "handoff": {"stop": hex(stop), "target": hex(allocation)},
            "controlled_return": {"stop": hex(release), "target": hex(caller)},
            "cases": results,
            "whole_pe_identity": False,
        },
    )
    print(
        "Verified",
        len(results),
        "replays across the pool handoff and evidence-backed controlled insertion return.",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "formatter",
        "pool-evidence",
        "lock-report",
        "original",
        "graph",
        "out",
    ):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args()
    if sys.flags.optimize:
        parser.error("enable assertions to verify the replay evidence")
    here, formatter, pool, lock_report, original, graph = (
        path.resolve()
        for path in (
            args.out,
            args.formatter,
            args.pool_evidence,
            args.lock_report,
            args.original,
            args.graph,
        )
    )
    native_lock_evidence(lock_report)
    if digest(original) != load(formatter / "summary.json")["original_sha256"]:
        raise ValueError("original image differs from the prior formatter checkpoint")
    here.mkdir(parents=True)
    build(here, formatter, original)
    verify_batch(here, formatter, pool, lock_report, original, graph)


if __name__ == "__main__":
    main()
