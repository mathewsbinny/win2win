"""Check checkpoint evidence, recipe forwarding, and Verification Mode selection."""

import argparse
import json
from inspect import signature
from struct import pack
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/source-reconstruction"))

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

import assemble_recovered_project as composition
import plan_image as source_planner
import pefile

from audit_trial_frontier import (UNKNOWN, attribute_blockers, explicit_return_targets, infer_flags, reach,
                                  return_slot_prefix, transfer)
from audit_graph_index import audit as audit_graph_index, open_priority
from fixtures import make_pe, put16, put32
from export_leaf import recover
from leaf_decode import FRAMED_SSE_SHUFFLE_KIND, ORDERED_DWORD_SWAP_KIND, RECEIVER_BYTE_BIT_KIND
from reconstruction_cache import digest
from promote_recovered_checkpoint import promote
from checkpoint_receipts import extend_interleaved_order, load_module_receipts, verified_initializer_prefix
from checkpoint_sources import emit_verified_sources
from checkpoint_recipe import (OPTIONAL_COMPOSITION_PATHS, OPTIONAL_RECIPE_PATHS,
                               REQUIRED_COMPOSITION_PATHS, REQUIRED_RECIPE_PATHS, validate_recipe)
from reconstruction_cache import external_argument_inputs, fingerprint, publish, restore
from run_reconstruction_batch import checkpoint_command, compare_observations, expand_recipe_argument, run_batch
from reconstruction_verification import (JUNIT_NAME, WINDOWS_CHECKPOINT_TESTS,
                                         require_checkpoint_suite, verification_suite)
from summarize_startup_coverage import checkpoint_diff, summarize


def check_recipe():
    keys = REQUIRED_RECIPE_PATHS + OPTIONAL_RECIPE_PATHS
    config = {key: "{recipe}/" + key for key in keys}
    config.update({"name": "authored fixture", "launches": 2, "replay-cleanup": True})
    validate_recipe(config)
    recipe = Path.cwd()
    argv = checkpoint_command(config, {"recipe": str(recipe)}, recipe / "report.json", recipe / "out")
    for name in keys:
        assert argv.count(f"--{name}") == 1
        assert argv[argv.index(f"--{name}") + 1] == str(recipe / name)
    assert argv[argv.index("--launches") + 1] == "2" and "--replay-cleanup" in argv
    for invalid in ({"launches": 0}, {"post-physics-regsitry": "misspelled"}, {"replay-cleanup": "false"}):
        try:
            validate_recipe(config | invalid)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted invalid recipe {invalid}")



def check_composition_arguments():
    names = ("out", *REQUIRED_RECIPE_PATHS, *OPTIONAL_RECIPE_PATHS)
    args = argparse.Namespace(**{name.replace("-", "_"): Path(name) for name in names})
    assembler_parameters = signature(composition.assemble)
    with patch.object(composition, "assemble") as assemble:
        composition.compose_checkpoint(args)
    bound = assembler_parameters.bind(*assemble.call_args.args, **assemble.call_args.kwargs)
    assert bound.arguments["out"] == Path("out")
    assert bound.arguments["verified"] == tuple(map(Path, REQUIRED_COMPOSITION_PATHS))
    assert set(assemble.call_args.kwargs) == set(assembler_parameters.parameters) - {"out", "verified"}
    assert set(assemble.call_args.kwargs.values()) == set(map(Path, OPTIONAL_COMPOSITION_PATHS))
    assert bound.arguments["platform"] == Path("platform-initializer")
    assert bound.arguments["config_resource"] == Path("config-initializers")
    assert bound.arguments["embedded_image"] == Path("embedded-image")
    assert bound.arguments["resource_async_loader"] == Path("resource-async-loader")

    argv = ["assemble_recovered_project.py", "--out", "out"]
    for name in REQUIRED_COMPOSITION_PATHS:
        argv.extend((f"--{name}", name))
    argv.extend(("--runtime-resource-manager-secure", "secure-receipt", "--entry-source", "entry.cpp"))
    with patch.object(sys, "argv", argv), patch.object(composition, "assemble") as assemble:
        assemble.return_value = {"first_unresolved_initializer": None}
        composition.main()
    assert assemble.call_args.kwargs["runtime_resource_manager_secure"] == Path("secure-receipt")
    assert assemble.call_args.kwargs["entry_source"] == Path("entry.cpp")

    with TemporaryDirectory(prefix="w2w-missing-entry-") as tmp:
        out = Path(tmp) / "checkpoint"
        try:
            composition.assemble(out, (), entry_source=Path(tmp) / "missing.cpp")
        except ValueError as error:
            assert "Supply --entry-source" in str(error)
        else:
            raise AssertionError("assembly accepted a missing entry source")
        assert not out.exists()




def check_checkpoint_source_emission():
    with TemporaryDirectory(prefix="w2w-checkpoint-sources-") as tmp:
        root = Path(tmp)
        receipts = []
        contents = {
            "data_mount": {"data_mount.cpp": "superseded module"},
            "runtime_profile_handoff": {
                "first_runtime_owner.cpp": "superseded source",
                "runtime_render_bridge.cpp": "retained source",
            },
            "post_e120_registry": {
                "post_e120_registry_checkpoint.inc":
                    "    if (!row.existing_receiver) return &post_e120_registry_objects[row.local_index];\n",
            },
        }
        for module, sources in contents.items():
            source = root / module
            source.mkdir()
            for name, body in sources.items():
                (source / name).write_text(body, encoding="utf-8")
            manifest = source / "manifest.json"
            behavior = source / "behavior.json"
            manifest.write_text('{"image_sha256": "fixture"}', encoding="utf-8")
            behavior.write_text('{"native_matches_emulation": true}', encoding="utf-8")
            receipts.append((module, source, tuple(sources), manifest, behavior))

        out = root / "project"
        files, evidence = emit_verified_sources(
            out, receipts,
            exclude=composition.superseded_sources(("local_mount_reacquire", "dxgi_adapter_continuation")),
            transforms={("post_e120_registry", "post_e120_registry_checkpoint.inc"):
                        composition.inherit_post_e120_receivers},
        )
        retained_path = "src/runtime_profile_handoff/runtime_render_bridge.cpp"
        patched_path = "src/post_e120_registry/post_e120_registry_checkpoint.inc"
        assert list(files) == [retained_path, patched_path]
        assert (out / "src/data_mount").is_dir()  # CMake retains the module's include directory.
        assert not (out / "src/runtime_profile_handoff/first_runtime_owner.cpp").exists()
        assert "startup_registry_math_future_owner" in (out / patched_path).read_text(encoding="utf-8")
        assert "startup_embedded_pool_owner" in (out / patched_path).read_text(encoding="utf-8")
        assert all(files[name] == digest(out / name) for name in files)
        assert list(evidence) == list(contents)
        for module, _, _, manifest, behavior in receipts:
            assert evidence[module] == {"source_manifest_sha256": digest(manifest),
                                        "behavior_report_sha256": digest(behavior)}


def check_ordered_swap_recovery():
    stack = bytes.fromhex("8b4c240c 8b442408 8b10 56 8b7004 57 8b39 8938 "
                          "8b7904 897804 5f 897104 8911 5e c3")
    member = bytes.fromhex("8b442408 8b11 56 8b30 8931 8910 "
                           "8b7004 8b5104 897104 895004 5e c20800")
    for body, receiver, left, right, cleanup in ((stack, False, 8, 12, 0), (member, True, None, 8, 8)):
        with pefile.PE(data=make_pe(body), fast_load=True) as pe:
            routine = recover(pe, 0x401000)
        assert routine["kind"] == ORDERED_DWORD_SWAP_KIND and routine["x86_bytes"] == body.hex()
        assert routine["operand"]["receiver"] is receiver
        assert routine["operand"].get("left_slot") == left and routine["operand"]["right_slot"] == right
        assert routine["operand"]["offsets"] == [0, 4] and routine["stack_bytes"] == cleanup

    unbalanced = member[:-4] + b"\x5f" + member[-3:]
    with pefile.PE(data=make_pe(unbalanced), fast_load=True) as pe:
        try:
            recover(pe, 0x401000)
        except ValueError as error:
            assert "unsupported leaf instruction sequence" in str(error)
        else:
            raise AssertionError("accepted a swap with an unmatched register restore")



def check_framed_shuffle_recovery():
    frame = bytes.fromhex("55 8bec 83e4f0")
    returned = frame + bytes.fromhex("8b4508 0f2800 0fc6c093 8be5 5d c3")
    stored = frame + bytes.fromhex("0f2881f0ffffff 8b4508 0fc6c04e 0f2900 8be5 5d c20400")
    for body, operand, cleanup in (
        (returned, {"receiver": False, "offset": 0, "control": 0x93}, 0),
        (stored, {"receiver": True, "offset": -16, "control": 0x4e}, 4),
    ):
        with pefile.PE(data=make_pe(body), fast_load=True) as image:
            routine = recover(image, 0x401000)
        assert routine["kind"] == FRAMED_SSE_SHUFFLE_KIND
        assert routine["operand"] == operand and routine["stack_bytes"] == cleanup
        assert routine["x86_bytes"] == body.hex()

    other_register = returned.replace(bytes.fromhex("0fc6c093"), bytes.fromhex("0fc6c193"))
    with pefile.PE(data=make_pe(other_register), fast_load=True) as image:
        try:
            recover(image, 0x401000)
        except ValueError as error:
            assert "unsupported leaf instruction sequence" in str(error)
        else:
            raise AssertionError("a second XMM input needs its own calling convention evidence")


def check_delayed_zero_receiver_fields():
    from leaf_decode import RECEIVER_FIELDS_INIT_KIND, decode_receiver_fields_init_leaf

    # An immediate field may precede the first ECX zeroing instruction.
    for zero in ("33c9", "31c9"):
        code = bytes.fromhex(f"8bc1 c70001020304 {zero} 884801 894804 c3")
        kind, operand, body, cleanup = decode_receiver_fields_init_leaf(code)
        assert kind == RECEIVER_FIELDS_INIT_KIND and body == code and cleanup == 0
        assert operand == {"ecx": "zero", "stack_slot": 0, "stores": [
            {"offset": 0, "width": 4, "immediate": 0x04030201},
            {"offset": 1, "width": 1},
            {"offset": 4, "width": 4},
        ]}
    assert decode_receiver_fields_init_leaf(bytes.fromhex(
        "8bc1 8908 c7400401020304 33c9 894808 c3")) is None
    assert decode_receiver_fields_init_leaf(bytes.fromhex(
        "8bc1 c70001020304 33c9 33c9 894804 c3")) is None


def check_fixed_byte_load_recovery():
    from leaf_decode import FIXED_ADDRESS_LOAD_KIND, decode_fixed_address_load_leaf

    for opcode in ("a0", "8a05"):
        code = bytes.fromhex(opcode + "00204000c3")
        kind, operand, body, stack_bytes = decode_fixed_address_load_leaf(code)
        assert kind == FIXED_ADDRESS_LOAD_KIND and stack_bytes == 0
        assert operand == {"target_va": 0x402000, "width": 1, "result": "al"}
        assert body == code
    assert decode_fixed_address_load_leaf(bytes.fromhex("a000204000")) is None


def check_receiver_byte_bit_recovery():
    cases = (
        ("8a41f8 2401 c3", -8, 0),
        ("8a01 d0e8 2401 c3", 0, 1),
        ("8a8180010000 c0e807 2401 c3", 384, 7),
    )
    for text, offset, position in cases:
        body = bytes.fromhex(text)
        with pefile.PE(data=make_pe(body), fast_load=True) as image:
            result = recover(image, 0x401000)
        assert result["kind"] == RECEIVER_BYTE_BIT_KIND
        assert result["operand"] == {"offset": offset, "shift": position}
        assert result["x86_bytes"] == body.hex()
        assert result["stack_bytes"] == 0 and result["return_va"] == 0x401000 + len(body) - 1

    for malformed in ("8a09 2401 c3", "8a01 c0e808 2401 c3", "8a01 2403 c3", "8a01 2401 c20400"):
        with pefile.PE(data=make_pe(bytes.fromhex(malformed)), fast_load=True) as image:
            try:
                result = recover(image, 0x401000)
            except ValueError:
                pass
            else:
                assert result["kind"] != RECEIVER_BYTE_BIT_KIND

    # A relocation starting just before the first instruction still intersects it.
    data = pack("<IIHH", 0x1000, 12, 0x3002, 0)
    raw = make_pe(b"\x90" * 4 + bytes.fromhex(cases[2][0]), data)
    directory = 0x98 + 96 + 5 * 8
    put32(raw, directory, 0x2000)
    put32(raw, directory + 4, len(data))
    with pefile.PE(data=raw, fast_load=True) as image:
        try:
            recover(image, 0x401004, allow_fixed_addresses=True)
        except ValueError as error:
            assert "intersects a base relocation" in str(error)
        else:
            raise AssertionError("receiver bit read accepted an overlapping relocation")


def check_fixed_batch_replay():
    with TemporaryDirectory(prefix="w2w-fixed-replay-") as tmp:
        work = Path(tmp)
        image = work / "fixture.exe"
        data = make_pe(bytes.fromhex("a100204000 c3 b801000000 c3"))
        put16(data, 0x96, 0x103)  # Relocation-stripped PE with a readable data section.
        image.write_bytes(data)
        index = work / "functions.json"
        index.write_text(json.dumps({
            "schema": "win2win.function-index.v1", "image_sha256": digest(image),
            "preferred_image_base": 0x400000, "image_size": 0x3000, "function_count": 2,
            "functions": [{"rva": rva, "preferred_va": 0x400000 + rva, "translation_status": "admitted"}
                          for rva in (0x1000, 0x1006)],
        }), encoding="utf-8")
        out = work / "out"
        args = ["plan_image.py", "--input", str(image), "--index", str(index), "--out", str(out),
                "--batch-size", "1", "--allow-fixed-addresses", "--fixed-data-fixture-base", "0x400000"]
        with patch.object(sys, "argv", args):
            source_planner.main()
        result = json.loads((out / "source-plan.json").read_bytes())
        fixed, ordinary = result["batches"]
        assert fixed["fixed_data_fixture_base"] == 0x400000
        assert "fixed_data_fixture_base" not in ordinary
        manifest = json.loads((out / fixed["project"] / "source-manifest.json").read_bytes())
        assert manifest["fixed_data_fixture_base"] == 0x400000

        for batch in (fixed, ordinary):
            (out / batch["project"] / "byte-comparison.json").write_text(
                '{"exact": 1, "different": 0, "unresolved": 0}', encoding="utf-8")
            with patch.object(source_planner.subprocess, "run") as run:
                run.return_value.returncode = 0
                source_planner.verify_replay_batch(batch, out, image)
            build, comparison = (call.args[0] for call in run.call_args_list)
            if batch is fixed:
                assert build[-2:] == ["--fixed-base", "0x400000"]
            else:
                assert "--fixed-base" not in build
            assert "--fixed-base" not in comparison


def check_receipts():
    def validate_behavior(module, verification_dir, report):
        if not report["matches"]:
            raise ValueError(f"{module} did not match")

    with TemporaryDirectory(prefix="w2w-receipts-") as tmp:
        paths = [Path(tmp) / module for module in ("first", "second")]
        modules = [(path.name, "receipt.json", ("entry.cpp",)) for path in paths]
        slots = [{"slot_va": 0x4000, "target_va": 0x5000}]
        for path in paths:
            (path / "source").mkdir(parents=True)
            (path / "source/receipt.json").write_text(json.dumps({
                "image_sha256": "a" * 64, "ordered_groups": [{"ordered_slots": slots}]
            }), encoding="utf-8")
            (path / "behavior.json").write_text('{"matches": true}', encoding="utf-8")

        image, manifests, sources = load_module_receipts(modules, paths, validate_behavior)
        assert image == "a" * 64
        assert list(manifests) == ["first", "second"]
        assert [source[0] for source in sources] == ["first", "second"]
        assert manifests["second"]["ordered_slots"] == slots
        (paths[1] / "source/receipt.json").write_text('{"image_sha256": "different"}', encoding="utf-8")
        try:
            load_module_receipts(modules, paths, validate_behavior)
        except ValueError as error:
            assert str(error) == "second was recovered from a different image"
        else:
            raise AssertionError("accepted receipts from different images")


def check_initializer_order():
    def row(slot, target, kind="unknown"):
        return {"slot_va": slot, "target_va": target, "kind": kind}

    base = row(0x4000, 0x5000, "prepare_main_arguments")
    empty = row(0x4004, None, "null")
    first, second, third = row(0x4008, 0x5008), row(0x400c, 0x500c), row(0x4010, 0x5010)
    table = [base, empty, first, second, third]
    assert verified_initializer_prefix(table, [(0x5008, 0x4008)]) == ([0x5000, 0x5008], second)

    group_a = {"predecessor": empty, "ordered_slots": [first], "next_initializer": second}
    group_b = {"predecessor": first, "ordered_slots": [second], "next_initializer": third}
    prefix = [(0x5000, 0x4000)]
    extend_interleaved_order(prefix, table, [group_b, group_a])
    assert prefix == [(0x5000, 0x4000), (0x5008, 0x4008), (0x500c, 0x400c)]

    for extra in ([(0x500c, 0x400c)], [(0x5008, 0x4008), (0x5008, 0x4008)]):
        try:
            verified_initializer_prefix(table, extra)
        except ValueError as error:
            assert "next unresolved slot" in str(error)
        else:
            raise AssertionError("accepted a skipped or duplicate initializer")
    for groups in ([group_b], [group_a, group_a]):
        prefix = [(0x5000, 0x4000)]
        try:
            extend_interleaved_order(prefix, table, groups)
        except ValueError as error:
            assert "duplicate slots or an unresolved gap" in str(error)
            assert prefix == [(0x5000, 0x4000)]
        else:
            raise AssertionError("accepted a skipped or duplicate interleaved initializer")


def check_cache_dependencies():
    with TemporaryDirectory(prefix="w2w-cache-contract-") as tmp:
        root=Path(tmp)
        tools=root/"tools"
        fixtures=tools/"fixtures"
        fixtures.mkdir(parents=True)
        script=tools/"verify.py"
        script.write_text('source = "fixtures/driver.cpp"\n', encoding="utf-8")
        (fixtures/"driver.cpp").write_text('#include "outer.hpp"\n', encoding="utf-8")
        (fixtures/"outer.hpp").write_text('# include "inner.h"\n', encoding="utf-8")
        header=fixtures/"inner.h"
        header.write_text("constexpr int seed = 1;\n", encoding="utf-8")
        input_dir=root/"receipts"
        input_dir.mkdir()
        receipt=input_dir/"input.json"
        receipt.write_text('{"ok":true}', encoding="utf-8")
        out=root/"batch"
        out.mkdir()
        (out/"ignored.json").write_text("{}", encoding="utf-8")
        tool=root/"win2win.exe"
        tool.write_bytes(b"authored verifier tool")
        arguments=["--inputs", str(input_dir), "--report", str(out/"ignored.json")]
        extra=external_argument_inputs(arguments, out)
        assert extra==[input_dir.resolve()]

        def key():
            return fingerprint(script, arguments, None, tool, {}, extra, {})[0]

        baseline=key()
        cache=root/"cache"
        cache.mkdir()
        payload=out/"artifacts"
        payload.mkdir()
        (payload/"proof.json").write_text('{"ok":true}', encoding="utf-8")
        publish(cache,baseline,payload)
        assert restore(cache,key(),out/"restored")
        (fixtures/"unrelated.hpp").write_text("unreferenced", encoding="utf-8")
        (out/"ignored.json").write_text('{"ok":false}', encoding="utf-8")
        assert key()==baseline

        header.write_text("constexpr int seed = 2;\n", encoding="utf-8")
        assert key()!=baseline and not restore(cache,key(),out/"header-miss")
        header.write_text("constexpr int seed = 1;\n", encoding="utf-8")
        assert key()==baseline

        receipt.write_text('{"ok":false}', encoding="utf-8")
        assert key()!=baseline and not restore(cache,key(),out/"directory-miss")
        arguments = [f"--inputs={input_dir}", f'--report={out / "ignored.json"}']
        extra = external_argument_inputs(arguments, out)
        assert extra == [input_dir.resolve()]
        attached = key()
        receipt.write_text('{"ok":true}', encoding="utf-8")
        assert key() != attached


def check_graph_index():
    callback = {"evidence_group": "pinned_callback_publication"}
    assert open_priority([], None, callback) < open_priority([], None, dict(callback, blocked_by=[0x401010]))
    with TemporaryDirectory() as work:
        root = Path(work)
        image = root / "fixture.exe"
        image.write_bytes(make_pe(bytes.fromhex("b890909090 e906000000")))
        graph = root / "graph"
        graph.mkdir()
        (graph / "pcs.u32le").write_bytes(pack("<2I", 0x401000, 0x401005))
        (graph / "edges.u32le").write_bytes(pack("<6I", 0x401000, 0x401005, 0, 0x401005, 0x401010, 5))
        (graph / "switches.u32le").write_bytes(b"")
        # The graph stream can retain an edge to a candidate whose decode is still open.
        (graph / "graph-manifest.json").write_text(json.dumps({
            "schema": "win2win.graph-export.v1",
            "images": [{"sha256": digest(image), "base": 0x400000, "size": 0x3000}],
            "discovery": {}, "excluded_edges": {}, "diagnostics": [],
            "records": {"pcs.u32le": 2, "edges.u32le": 2, "switches.u32le": 0},
        }), encoding="utf-8")
        pins = root / "pins.json"
        hashes = {path.name: digest(path) for path in graph.glob("*.u32le")}
        pins.write_text(json.dumps({"directory": graph.name, "sha256": hashes}), encoding="utf-8")
        index = root / "raw.csv"
        index.write_text("pc,name\n0x401000,root\n0x401002,overlap\n0x401010,open-target\n",
                         encoding="ascii")
        index_hash = digest(index)
        witness = root / "witness.txt"
        witness.write_text("Decoded owner covers the indexed interior address. Target ingress needs review.",
                           encoding="ascii")
        ref = {"path": witness.name, "sha256": digest(witness)}
        review_path = root / "review.json"
        def review(records):
            review_path.write_text(json.dumps({
                "schema": "win2win.graph-index-review.v1", "image_sha256": digest(image),
                "index_sha256": index_hash, "graph_pins": hashes, "entries": records,
            }), encoding="utf-8")

        first = audit_graph_index(image, index, index_hash, pins, graph, None, root / "unreviewed")
        assert first["dispositions"]["open_unreviewed"] == 2
        assert not first["all_unadmitted_reviewed"]
        assert first["priority_entries"][0]["priority"] == "pinned-incoming-edge"
        assert first["priority_entries"][1]["pinned_instruction_owner"]["pc"] == 0x401000

        records = [
            {"entry": 0x401002, "disposition": "explained", "reason": "indexed interior",
             "evidence": [ref]},
            {"entry": 0x401010, "disposition": "open", "reason": "retained jump needs decode evidence",
             "evidence": [ref]},
        ]
        review(records)
        final = audit_graph_index(image, index, index_hash, pins, graph, review_path, root / "reviewed")
        assert final["all_unadmitted_reviewed"]
        assert final["dispositions"] == {
            "graph_admitted": 1, "historical_exclusion": 0, "explained": 1,
            "open_reviewed": 1, "open_unreviewed": 0, "open_review_conflict": 0,
        }
        ledger = (root / "reviewed" / "index-entries.jsonl").read_text(encoding="utf-8").splitlines()
        assert [json.loads(row)["entry"] for row in ledger] == [0x401000, 0x401002, 0x401010]

        review([records[0], dict(records[1], disposition="explained")])
        conflict = audit_graph_index(image, index, index_hash, pins, graph, review_path, root / "conflict")
        assert not conflict["all_unadmitted_reviewed"]
        assert conflict["dispositions"]["open_review_conflict"] == 1

        review([dict(records[0], entry=0x401000)])
        try:
            audit_graph_index(image, index, index_hash, pins, graph, review_path, root / "stale")
        except ValueError as error:
            assert "unique unadmitted" in str(error)
        else:
            raise AssertionError("stale review of an admitted entry passed the gate")
        review([dict(records[1], blocked_by=[0x401000])])
        try:
            audit_graph_index(image, index, index_hash, pins, graph, review_path, root / "invalid-blocker")
        except ValueError as error:
            assert "invalid blocked_by" in str(error)
        else:
            raise AssertionError("admitted entry was accepted as an open blocker")
        review(records)
        witness.write_text("changed", encoding="ascii")
        try:
            audit_graph_index(image, index, index_hash, pins, graph, review_path, root / "tampered")
        except ValueError as error:
            assert "evidence digest changed" in str(error)
        else:
            raise AssertionError("changed review evidence passed its digest check")


def check_trial_flags():
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    body = bytes.fromhex("25ff000000 7206 7504 7404 cf 90 c3 90 c3")
    instructions = {instruction.address: instruction for instruction in decoder.disasm(body, 0x1000)}
    graph = {
        0x1000: [(0x1000, 0x1005, 0)],
        0x1005: [(0x1005, 0x100d, 1), (0x1005, 0x1007, 2)],
        0x1007: [(0x1007, 0x100d, 1), (0x1007, 0x1009, 2)],
        0x1009: [(0x1009, 0x100f, 1), (0x1009, 0x100b, 2)],
    }

    def outgoing(pc):
        return graph.get(pc, [])

    def cuts(ingress):
        states = infer_flags(ingress, outgoing, instructions.get)
        return {
            (source, target, kind) for pc, flags in states.items() for source, target, kind in outgoing(pc)
            if transfer(instructions[pc], target, kind, flags) is None
        }

    assert 0x100b in reach([0x1000], outgoing)
    assert cuts([0x1000]) == {(0x1005, 0x100d, 1), (0x1009, 0x100b, 2)}
    assert 0x100b not in reach([0x1000], outgoing, cuts([0x1000]))
    assert cuts([0x1000, 0x1009]) == {(0x1005, 0x100d, 1)}
    assert not cuts([0x1000, 0x1005, 0x1009])
    call = next(decoder.disasm(bytes.fromhex("e805000000"), 0x2000))
    assert transfer(call, 0x2005, 3, (False, True, False)) == UNKNOWN


def check_return_slot():
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    instructions = {insn.address: insn for insn in decoder.disasm(
        bytes.fromhex("8f4424fc 53 6812345678 c3"), 0x401000)}
    report = return_slot_prefix(0x401000, 0x402005, instructions.get)
    first, second, third = report["steps"]
    assert first["esp_after"] == 4 and first["written_stack_offset"] == 0
    assert first["original_slot"] == {"kind": "saved-continuation", "address": 0x402005}
    assert second["esp_after"] == 0 and second["written_stack_offset"] == 0
    assert second["original_slot"] == {"kind": "incoming-register", "register": "ebx"}
    assert third["esp_after"] == -4 and third["written_stack_offset"] == -4

    class Incoming:
        def __init__(self, *rows):
            self.rows = rows

        def incoming_for(self, targets):
            return {pc: list(self.rows) for pc in targets}

    fallthrough = {"site_va": 0x401005, "graph_edge_kind": 0}
    proof = explicit_return_targets(instructions, Incoming(fallthrough), set(), instructions.get)
    assert proof["return_instruction_count"] == 1
    assert proof["explicit_targets"][0]["target"] == 0x78563412
    assert not explicit_return_targets(instructions, Incoming(fallthrough), {0x40100a},
                                       instructions.get)["explicit_targets"]
    alternate = {"site_va": 0x401003, "graph_edge_kind": 5}
    assert not explicit_return_targets(instructions, Incoming(fallthrough, alternate), set(),
                                       instructions.get)["explicit_targets"]


def check_ingress_attribution():
    incoming = {
        1: [],
        2: [{"site_va": 99, "graph_edge_kind": 4}],
        3: [],
        10: [{"site_va": 1, "graph_edge_kind": 0}, {"site_va": 2, "graph_edge_kind": 5}],
        11: [{"site_va": 3, "graph_edge_kind": 3}],
    }
    sources = {1: [{"source": 0, "kind": "function_candidate"}],
               3: [{"source": 0, "kind": "explicit_seed"}]}
    report = attribute_blockers([1, 2, 3], incoming, incoming.keys(), {10, 11}, set(), sources,
                                lambda pc: pc == 99)
    rows = report["contributing_ingresses"]
    assert [row["entry"] for row in rows] == [3, 2, 1]
    assert rows[1]["attribution"] == "edge-from-accepted-boundary"
    assert rows[1]["example_path"] == [(2, 10, 5)]
    assert rows[2]["attribution"] == "discovery-candidate"
    assert {"blockers": [10], "ingresses": [1, 2]} in report["shared_blocker_sets"]

    omitted = attribute_blockers([1, 2, 3], incoming, incoming.keys() - {11}, {10, 11},
                                 {(3, 11, 3)}, sources, lambda pc: pc == 99)
    assert [row["entry"] for row in omitted["contributing_ingresses"]] == [2, 1]
    assert omitted["shared_blocker_sets"] == [{"blockers": [10], "ingresses": [1, 2]}]

    incoming[1] = [{"site_va": 98, "graph_edge_kind": 0}]
    sources[98] = [{"source": 100, "kind": "linear_prologue_candidate"}]
    report = attribute_blockers([1, 2, 3], incoming, incoming.keys(), {10, 11}, set(),
                                sources, lambda pc: pc == 99, {98: []})
    assert report["trial_prologue_deferral_candidates"] == [98]
    report = attribute_blockers([1, 2, 3], incoming, incoming.keys(), {10, 11}, set(),
                                sources, lambda pc: pc == 99, {98: [{"site_va": 6}]})
    assert not report["trial_prologue_deferral_candidates"]



def check_startup_coverage():
    image = "a" * 64
    pins = {"pcs": "b" * 64, "edges": "c" * 64}
    slots = [dict(slot_va=0x1000 + 4*i, target_va=target)
             for i, target in enumerate((0x4100, 0x4200, None, 0x4300, 0x4400))]
    plan = {"image_sha256": image, "ordered_slots": slots}

    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return digest(path)

    def batch(directory, manifest):
        source_hash = write(directory / "check/source/receipt.json", manifest)
        behavior_hash = write(directory / "check/behavior.json",
                              {"native_matches_emulation": True, "native_launches": 2})
        batch_hash = write(directory / "batch-report.json", {
            "name": directory.name, "batch_passed": True, "pinned_graph_preserved": True,
            "images": {"original": {"sha256": image}}, "required_pinned_coverage": {"passed": True},
            "pinned_graph": pins,
        })
        return batch_hash, {"source_manifest_sha256": source_hash, "behavior_report_sha256": behavior_hash}

    def checkpoint(directory, covered, hashes=(), evidence=None):
        frontier = slots[covered]
        write(directory / "project-manifest.json",
              {"original_image_sha256": image, "first_unresolved_initializer": frontier,
               "verified_ordered_cpp_prefix": [row["target_va"] for row in slots[:covered]
                                               if row["target_va"] is not None],
               "module_evidence": evidence or {}})
        write(directory / "promotion.json",
              {"schema": "win2win.checkpoint-promotion.v1", "promoted": True,
               "builds": [{"sha256": "d" * 64, "size": 1024}] * 2,
               "verified_batches": [{"sha256": sha} for sha in hashes],
               "launches": [{"build": name, "exit_code": 64,
                             "observed": {"first_unresolved_initializer": frontier["target_va"]}}
                            for name in ("first", "repeat")]})

    with TemporaryDirectory(prefix="w2w-startup-coverage-") as tmp:
        root = Path(tmp)
        independent = root / "independent"
        batch(independent, {"image_sha256": image, "graph_pins": pins, "independent_slots": slots[3:]})
        ordered = root / "ordered"
        batch_hash, module = batch(ordered, {"image_sha256": image, "graph_pins": pins,
                                            "ordered_slots": slots[1:4], "instruction_vas": [0x4200, 0x4300],
                                            "direct_edges": [[0x4200, 0x4300]]})
        old, current = root / "old", root / "current"
        checkpoint(old, 1)
        checkpoint(current, 4, (batch_hash,), {"module": module})
        explicit = [(independent, "receipt.json")]
        summary = summarize(plan, current, (), explicit)
        assert summary["ordered_prefix_slots"] == 3 and summary["independent_slots_outside_prefix"] == 1
        diff = checkpoint_diff(plan, old, current, (), [(ordered, "receipt.json")], explicit)
        assert diff["newly_behavior_checked"] == 1 and diff["verified_null_slots"] == [0x1008]
        assert diff["added_slots"] == [slots[1], slots[3]] and diff["lost_slots"] == []
        assert diff["pinned_direct_edges"] == [[0x4200, 0x4300]]

        manifest = independent / "check/source/receipt.json"
        payload = json.loads(manifest.read_bytes())
        write(manifest, payload | {"graph_pins": {"pcs": "wrong"}})
        for command in (lambda: summarize(plan, current, (), explicit),
                        lambda: checkpoint_diff(plan, old, current, (), [(ordered, "../receipt.json")])):
            try:
                command()
            except ValueError:
                pass
            else:
                raise AssertionError("accepted changed graph pins or a nonlocal manifest name")


def check_ctest(ctest):
    with TemporaryDirectory(prefix="w2w-ctest-policy-") as tmp:
        build = Path(tmp)
        counter = build / "attempts.txt"
        python = Path(sys.executable).as_posix()
        attempt = (
            "from pathlib import Path; from sys import argv; file = Path(argv[1]); "
            "existed = file.exists(); file.write_text('2' if existed else '1'); raise SystemExit(not existed)"
        )
        (build / "CTestTestfile.cmake").write_text(
            f'add_test(unstable "{python}" "-c" "{attempt}" "{counter.as_posix()}")\n'
            'set_tests_properties(unstable PROPERTIES LABELS verification)\n'
            f'add_test(extra "{python}" "-c" "raise SystemExit(99)")\n', encoding="utf-8")
        suite = verification_suite(ctest, build, "Release", build)
        assert suite["tests"] == ["unstable"] and not suite["passed"] and counter.read_text() == "1"
        failure = json.loads((build / "verification-replay.json").read_bytes())
        assert failure["exit_code"] != 0 and "--repeat" not in failure["argv"]
        suite = verification_suite(ctest, build, "Release", build)
        assert suite["passed"] and suite["tests"] == ["unstable"] and counter.read_text() == "2"


def rejects(function, message):
    try:
        function()
    except ValueError as exc:
        assert message in str(exc), str(exc)
    else:
        raise AssertionError("expected rejection: " + message)


def check_checkpoint_suite(ctest):
    with TemporaryDirectory(prefix="w2w-promotion-suite-") as tmp:
        root = Path(tmp)
        python = Path(sys.executable).as_posix()
        assert len(WINDOWS_CHECKPOINT_TESTS) == 22
        for mode in ("complete", "missing", "skipped", "disabled"):
            folder = root / mode
            folder.mkdir()
            lines = []
            for name in sorted(WINDOWS_CHECKPOINT_TESTS):
                front = name == "frontend"
                if front and mode == "missing":
                    continue
                skip = front and mode == "skipped"
                code = "77" if skip else "0"
                properties = " SKIP_RETURN_CODE 77" if skip else (
                    " DISABLED TRUE" if front and mode == "disabled" else "")
                lines.extend([f'add_test({name} "{python}" "-c" "raise SystemExit({code})")',
                              f'set_tests_properties({name} PROPERTIES LABELS verification{properties})'])
            (folder / "CTestTestfile.cmake").write_text("\n".join(lines), encoding="utf-8")
            receipt = verification_suite(ctest, folder, "Release", folder, checkpoint=True)
            assert receipt["passed"] == (mode == "complete"), receipt
            if mode in ("disabled", "skipped"):
                assert receipt["exit_code"] == 0 and receipt["outcomes"]["frontend"] is False
            if mode == "complete":
                suite = {"verification_mode_passed": True, "verification_mode": receipt}
                require_checkpoint_suite(suite, folder)
                rejects(lambda: require_checkpoint_suite({"verification_mode_passed": True}, folder),
                        "current passing Verification Mode receipt")
                observations = folder / "observations.json"
                observations.write_text('{"original":3,"rebuilt":3}', encoding="utf-8")
                batch = folder / "batch.json"
                batch.write_text(json.dumps({
                    "name": "authored batch", "mode": "reconstruction", "batch_passed": True,
                    "behavior": {"status": "matched", "method": "paired", "observations": observations.name,
                                 "sha256": digest(observations)},
                }), encoding="utf-8")
                summary = folder / "report.json"
                suite["batches"] = [{"report": batch.name, "passed": True}]
                summary.write_text(json.dumps(suite), encoding="utf-8")
                args = SimpleNamespace(batch_report=summary)
                with patch("promote_recovered_checkpoint.compose_checkpoint",
                           side_effect=ValueError("reached checkpoint assembly")) as compose:
                    rejects(lambda: promote(args), "reached checkpoint assembly")
                    compose.reset_mock()
                    observations.write_text('{"original":3,"rebuilt":4}', encoding="utf-8")
                    rejects(lambda: promote(args), "behavior evidence digest mismatch")
                    compose.assert_not_called()
                junit = folder / JUNIT_NAME
                junit.write_bytes(junit.read_bytes() + b"\n")
                rejects(lambda: require_checkpoint_suite(suite, folder), "JUnit digest mismatch")


def check_behavior_gate():
    with TemporaryDirectory(prefix="w2w-behavior-gate-") as tmp:
        root = Path(tmp) / "workspace.{native-path}"
        root.mkdir()
        assert expand_recipe_argument("{{out}}/{recipe}/{literal}", {"recipe": "path/{out}"}) == "{out}/path/{out}/{literal}"
        image = root / "fixture.exe"
        image.write_bytes(make_pe(b"\xC3"))
        recipe = root / "recipe.json"
        config = {"name": "behavior fixture", "original": str(image), "boundaries": [],
                  "verifier": {"script": "plan_image.py"}, "observations": {"path": "{out}/observations.json"}}
        for step, payload in enumerate(({}, {"original": [], "rebuilt": []},
                                        {"original": {"return": 3}, "rebuilt": {"return": 4}},
                                        {"original": {"return": 3}, "rebuilt": {"return": 3}})):
            out = root / f"batch-{step}"
            recipe.write_text(json.dumps(config), encoding="utf-8")

            def run_verifier(*args, **kwargs):
                (out / "observations.json").write_text(json.dumps(payload), encoding="utf-8")
                return SimpleNamespace(returncode=0)

            with patch("run_reconstruction_batch.subprocess.run", side_effect=run_verifier):
                assert run_batch(Path(sys.executable), recipe, out) == (step == 3)
            result = json.loads((out / "batch-report.json").read_bytes())
            if step < 2:
                assert result["behavior"]["status"] == "unverified"
            elif step == 2:
                assert result["behavior"]["status"] == "divergent"
                assert result["behavior"]["first_difference"]["path"] == "/return"
            else:
                assert result["behavior"]["method"] == "paired"
                assert result["behavior"]["sha256"] == digest(out / "observations.json")

        images = {"original": {"sha256": "original"}, "rebuilt": {"sha256": "rebuilt"}}
        observed = {"schema": "win2win.reconstruction-behavior.v1", "passed": True,
                    "original_sha256": "original", "rebuilt_sha256": "rebuilt",
                    "checks": [{"name": "call_order", "passed": True}]}
        assert compare_observations({"attestation": True}, observed, images) is None
        rejects(lambda: compare_observations({"attestation": True}, observed, {"original": images["original"]}),
                "does not match the rebuilt image")
        rejects(lambda: compare_observations({"attestation": True}, dict(observed, checks=[]), images),
                "invalid or nonpassing behavior attestation")
        external = root / "preexisting.json"
        external.write_text(json.dumps({"original": 0, "rebuilt": 0}), encoding="utf-8")
        config["observations"]["path"] = str(external)
        recipe.write_text(json.dumps(config), encoding="utf-8")
        with patch("run_reconstruction_batch.subprocess.run") as verifier:
            assert not run_batch(Path(sys.executable), recipe, root / "stale-batch")
            verifier.assert_not_called()


def check_call_frontier():
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    # Increment a global, push an argument, and stop before calling a stub.
    body = bytes.fromhex("83050000007201 6a05")
    tail = bytes.fromhex("e801000000 cc c3")
    with TemporaryDirectory(prefix="w2w-call-frontier-") as tmp:
        original = Path(tmp) / "original.exe"
        rebuilt = Path(tmp) / "rebuilt.exe"
        original.write_bytes(make_pe(body + tail))
        rebuilt.write_bytes(make_pe(body + tail, base=0x600000))

        def side(path, entry):
            return {"sha256": digest(path), "entry": entry, "call": entry + len(body),
                    "target": entry + len(body) + 6}

        contract = {
            "schema": SCHEMA,
            "original": side(original, 0x401000),
            "rebuilt": side(rebuilt, 0x601000),
            "registers": dict.fromkeys(REGISTERS, 0) | {"esp": 0x71001000, "eflags": 2},
            "memory_inputs": [{"address": 0x72000000, "bytes": "03000000"},
                              {"address": 0x71000ffc, "bytes": "ffffffff"}],
            "instruction_budget": 2,
        }
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"] and result["prefix_bytes"]["byte_exact"]
        assert not result["whole_pe_identity"]
        assert result["inputs"]["original"]["steps"] == 2
        assert result["original"]["writes"] == [
            {"address": 0x72000000, "before": "03000000", "after": "04000000"},
            {"address": 0x71000ffc, "before": "ffffffff", "after": "05000000"},
        ]
        rejects(lambda: verify(dict(contract, instruction_budget=1), original, rebuilt),
                "instruction budget exhausted")
        partial = [{"address": 0x72000000, "bytes": "030000"}, contract["memory_inputs"][1]]
        rejects(lambda: verify(dict(contract, memory_inputs=partial), original, rebuilt),
                "undeclared prefix memory access")
        wrong_target = dict(contract["rebuilt"], target=0x601000)
        rejects(lambda: verify(dict(contract, rebuilt=wrong_target), original, rebuilt),
                "does not match its declared direct target")

        rebuilt.write_bytes(make_pe(body[:-1] + b"\x06" + tail, base=0x600000))
        rejects(lambda: verify(contract, original, rebuilt), "PE differs from the contract hash")
        result = verify(dict(contract, rebuilt=side(rebuilt, 0x601000)), original, rebuilt)
        assert not result["behavior_matches"] and not result["prefix_bytes"]["byte_exact"]
        assert result["first_difference"] == {"path": "/writes/1/after", "original": "05000000",
                                              "rebuilt": "06000000"}

        # The absolute memory slot carries a modeled external target.
        indirect = bytes.fromhex("ff1504000072")
        original.write_bytes(make_pe(body + indirect))
        rebuilt.write_bytes(make_pe(body + indirect, base=0x600000))
        slot = 0x72000004
        target = 0x73001000
        contract["original"] = dict(side(original, 0x401000), slot=slot, target=target)
        contract["rebuilt"] = dict(side(rebuilt, 0x601000), slot=slot, target=target)
        rejects(lambda: verify(contract, original, rebuilt), "undeclared indirect slot")
        contract["memory_inputs"].append({"address": slot, "bytes": "00100073"})
        assert verify(contract, original, rebuilt)["behavior_matches"]
        wrong_slot = dict(contract["rebuilt"], slot=slot + 4)
        rejects(lambda: verify(dict(contract, rebuilt=wrong_slot), original, rebuilt),
                "does not match its declared indirect slot")
        contract["memory_inputs"][-1]["bytes"] = "00200073"
        rejects(lambda: verify(contract, original, rebuilt), "contains 0x73002000")



def check_multirange_call_frontier():
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    # The first call enters a separate range and returns before the second call.
    entry = 0x401000
    front = bytes.fromhex("e81b000000 6a07 e824000000")
    helper = bytes.fromhex("b844332211 c3")
    code = front.ljust(0x20, b"\xcc") + helper
    code = code.ljust(0x30, b"\xcc") + b"\xc3"
    with TemporaryDirectory(prefix="w2w-call-ranges-") as tmp:
        original, rebuilt = (Path(tmp) / name for name in ("original.exe", "rebuilt.exe"))
        original.write_bytes(make_pe(code))
        rebuilt.write_bytes(make_pe(code))
        ranges = [{"start": entry, "end": entry + len(front)},
                  {"start": entry + 0x20, "end": entry + 0x20 + len(helper)}]
        side = {"sha256": digest(original), "entry": entry, "call": entry + 7, "target": entry + 0x30,
                "ranges": ranges}
        contract = {
            "schema": SCHEMA, "original": side, "rebuilt": side,
            "registers": dict.fromkeys(REGISTERS, 0) | {"esp": 0x71001000, "eflags": 2},
            "memory_inputs": [{"address": 0x71000ffc, "bytes": "00000000"}],
            "instruction_budget": 4,
        }
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"] and result["whole_pe_identity"]
        assert result["original"]["registers"]["eax"] == 0x11223344
        assert result["inputs"]["original"]["instruction_vas"] == [
            entry, entry + 0x20, entry + 0x25, entry + 5,
        ]
        assert result["original"]["writes"] == [
            {"address": 0x71000ffc, "before": "00000000", "after": "05104000"},
            {"address": 0x71000ffc, "before": "05104000", "after": "07000000"},
        ]
        missing_helper = dict(side, ranges=ranges[:1])
        rejects(lambda: verify(dict(contract, rebuilt=missing_helper), original, rebuilt),
                "execution left the declared executable ranges")
        overlapping = dict(side, ranges=[*ranges, dict(ranges[1])])
        rejects(lambda: verify(dict(contract, rebuilt=overlapping), original, rebuilt),
                "overlapping executable ranges")


def check_return_frontier():
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    # RET 12 consumes a return address followed by three stdcall arguments.
    code = bytes.fromhex("b807000000 c20c00")
    with TemporaryDirectory(prefix="w2w-return-frontier-") as tmp:
        original, rebuilt = (Path(tmp) / name for name in ("original.exe", "rebuilt.exe"))
        original.write_bytes(make_pe(code))
        rebuilt.write_bytes(make_pe(code))
        side = {"sha256": digest(original), "entry": 0x401000, "return": 0x401005, "target": 0x71008000}
        contract = {
            "schema": SCHEMA, "original": side, "rebuilt": side,
            "registers": dict.fromkeys(REGISTERS, 0) | {"esp": 0x71000ff0, "eflags": 2},
            "memory_inputs": [{"address": 0x71000ff0, "bytes": "00800071010000000200000003000000"}],
            "instruction_budget": 2,
        }
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"] and result["return_bytes"]["byte_exact"]
        assert result["original"]["registers"]["esp"] == 0x71001000
        assert result["original"]["registers"]["eax"] == 7
        assert result["inputs"]["original"]["instruction_vas"] == [0x401000, 0x401005]
        rejects(lambda: verify(dict(contract, instruction_budget=1), original, rebuilt),
                "instruction budget exhausted")
        rejects(lambda: verify(dict(contract, rebuilt=dict(side, target=0x71008004)), original, rebuilt),
                "targets 0x71008000")
        rebuilt.write_bytes(make_pe(bytes.fromhex("b807000000 c20800")))
        result = verify(dict(contract, rebuilt=dict(side, sha256=digest(rebuilt))), original, rebuilt)
        assert not result["behavior_matches"] and not result["return_bytes"]["byte_exact"]
        assert result["first_difference"]["path"] == "/registers/esp"


def check_modeled_stdcall():
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    entry, slot, target = 0x401000, 0x72000000, 0x73001000
    # Push an argument, call the modeled import, then push its return value.
    code = bytes.fromhex("6a05 ff1500000072 50 e802000000 cc cc c3")
    with TemporaryDirectory(prefix="w2w-modeled-stdcall-") as tmp:
        original, rebuilt = (Path(tmp) / name for name in ("original.exe", "rebuilt.exe"))
        original.write_bytes(make_pe(code))
        rebuilt.write_bytes(make_pe(code))
        model = {"call": entry + 2, "slot": slot, "target": target, "arguments": [5], "eax": 9}
        side = {"sha256": digest(original), "entry": entry, "call": entry + 9, "target": entry + 16,
                "stdcall_returns": [model]}
        contract = {
            "schema": SCHEMA, "original": side, "rebuilt": side,
            "registers": dict.fromkeys(REGISTERS, 0) | {"esp": 0x71001000, "eflags": 2},
            "memory_inputs": [{"address": 0x71000ff8, "bytes": "0000000000000000"},
                              {"address": slot, "bytes": "00100073"}],
            "instruction_budget": 3,
        }
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"] and result["executed_bytes"]["byte_exact"]
        assert result["original"]["registers"]["esp"] == 0x71000ffc
        assert result["original"]["modeled_calls"] == [{"arguments": [5], "eax": 9}]
        assert result["inputs"]["original"]["instruction_vas"] == [entry, entry + 2, entry + 8]
        assert [write["after"] for write in result["original"]["writes"]] == [
            "05000000", "08104000", "09000000",
        ]
        rejects(lambda: verify(dict(contract, rebuilt=dict(side, stdcall_returns=[dict(model, arguments=[6])])),
                                original, rebuilt), "unexpected arguments")
        rejects(lambda: verify(dict(contract, rebuilt=dict(side, stdcall_returns=[dict(model, target=target+4)])),
                                original, rebuilt), "unexpected slot value")
        result = verify(dict(contract, rebuilt=dict(side, stdcall_returns=[dict(model, eax=10)])), original, rebuilt)
        assert not result["behavior_matches"] and result["executed_bytes"]["byte_exact"]
        assert result["first_difference"]["path"] == "/writes/2/after"

        # A terminal indirect call can resolve to a different target from the
        # earlier modeled import. Only the earlier call is executed.
        indirect = code[:9] + bytes.fromhex("ff1504000072")
        original.write_bytes(make_pe(indirect))
        rebuilt.write_bytes(make_pe(indirect))
        terminal = dict(side, sha256=digest(original), slot=slot+4, target=target+0x1000)
        contract.update(original=terminal, rebuilt=terminal)
        contract["memory_inputs"].append({"address": slot+4, "bytes": "00200073"})
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"]
        assert result["original"]["modeled_calls"] == [{"arguments": [5], "eax": 9}]


def check_repeated_register_stdcall():
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    entry, slot, target = 0x401000, 0x72000000, 0x73001000
    # Call the same register-indirect import from a helper twice. The second
    # return makes a result page available to the caller.
    caller = bytes.fromhex("b901000000 e816000000 b902000000 e80c000000 a100000074 e816000000")
    helper = bytes.fromhex("51 8b1d00000072 ffd3 c3")
    code = caller.ljust(0x20, bytes([0xcc])) + helper
    code = code.ljust(0x34, bytes([0xcc])) + bytes([0xc3])
    with TemporaryDirectory(prefix="w2w-repeated-register-stdcall-") as tmp:
        original, rebuilt = (Path(tmp) / name for name in ("original.exe", "rebuilt.exe"))
        original.write_bytes(make_pe(code))
        rebuilt.write_bytes(make_pe(code))
        call = {"call": entry + 0x27, "slot": slot, "target": target, "register": "ebx"}
        models = [dict(call, arguments=[1], eax=11), dict(call, arguments=[2], eax=22)]
        side = {"sha256": digest(original), "entry": entry, "call": entry + 25, "target": entry + 0x34,
                "ranges": [{"start": entry, "end": entry + len(caller)},
                           {"start": entry + 0x20, "end": entry + 0x20 + len(helper)}],
                "stdcall_returns": models}
        inputs = [{"address": 0x71000ff4, "bytes": "000000000000000000000000"},
                  {"address": slot, "bytes": "00100073"},
                  {"address": 0x74000000, "bytes": "7b000000", "after_model": 2}]
        contract = {"schema": SCHEMA, "original": side, "rebuilt": side,
                    "registers": dict.fromkeys(REGISTERS, 0) | {"esp": 0x71001000, "eflags": 2},
                    "memory_inputs": inputs}
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"] and result["original"]["registers"]["eax"] == 123
        assert result["original"]["modeled_calls"] == [
            {"arguments": [1], "eax": 11}, {"arguments": [2], "eax": 22},
        ]
        reversed_calls = dict(side, stdcall_returns=list(reversed(models)))
        rejects(lambda: verify(dict(contract, rebuilt=reversed_calls), original, rebuilt),
                "unexpected arguments")
        wrong_register = dict(side, stdcall_returns=[dict(models[0], register="ecx"), models[1]])
        rejects(lambda: verify(dict(contract, rebuilt=wrong_register), original, rebuilt),
                "does not match its declared target register")
        rejects(lambda: verify(dict(contract, memory_inputs=inputs[:2]+[dict(inputs[2], after_model=3)]),
                               original, rebuilt), "memory activation refers to an undeclared modeled return")

        # Map a neighbor on the same page so the check must enforce the
        # activation boundary rather than relying on a page fault.
        early_read = code[:10] + bytes.fromhex("a100000074") + code[15:]
        rebuilt.write_bytes(make_pe(early_read))
        rejects(lambda: verify(dict(contract, rebuilt=dict(side, sha256=digest(rebuilt)),
                                    memory_inputs=inputs+[{"address": 0x74000010, "bytes": "00"}]),
                               original, rebuilt), "undeclared prefix memory access at 0x74000000")


def check_modeled_thunk_output():
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    entry, slot, target = 0x401000, 0x72000000, 0x73001000
    output = 0x74001000
    # The import returns without popping the argument. The caller removes it.
    front = bytes.fromhex("6800100074 e816000000 83c404 e81e000000")
    thunk = bytes.fromhex("ff2500000072")
    code = front.ljust(0x20, bytes([0xcc])) + thunk
    code = code.ljust(0x30, bytes([0xcc])) + bytes([0xc3])
    with TemporaryDirectory(prefix="w2w-modeled-thunk-") as tmp:
        original, rebuilt = (Path(tmp) / name for name in ("original.exe", "rebuilt.exe"))
        original.write_bytes(make_pe(code))
        rebuilt.write_bytes(make_pe(code))
        effect = {"argument": 0, "before": "01020304", "after": "aabbccdd"}
        model = {"call": entry + 5, "slot": slot, "target": target, "thunk": entry + 0x20,
                 "cleanup": "cdecl", "arguments": [output], "eax": 1, "outputs": [effect]}
        side = {"sha256": digest(original), "entry": entry, "call": entry + 13, "target": entry + 0x30,
                "ranges": [{"start": entry, "end": entry + len(front)},
                           {"start": entry + 0x20, "end": entry + 0x20 + len(thunk)}],
                "modeled_returns": [model]}
        contract = {"schema": SCHEMA, "original": side, "rebuilt": side,
                    "registers": dict.fromkeys(REGISTERS, 0) | {"esp": 0x71001000, "eflags": 2},
                    "memory_inputs": [{"address": 0x71000ff8, "bytes": "0000000000000000"},
                                      {"address": slot, "bytes": "00100073"},
                                      {"address": output, "bytes": "01020304"}]}
        result = verify(contract, original, rebuilt)
        assert result["behavior_matches"] and result["executed_bytes"]["byte_exact"]
        assert result["inputs"]["original"]["instruction_vas"] == [entry, entry + 5, entry + 0x20, entry + 10]
        assert result["original"]["registers"]["esp"] == 0x71001000
        assert result["original"]["memory"][-1] == effect["after"]
        assert result["original"]["modeled_calls"] == [
            {"arguments": [output], "eax": 1, "outputs": [
                {"address": output, "before": effect["before"], "after": effect["after"]}]},
        ]
        wrong = dict(model, outputs=[dict(effect, before="00000000")])
        rejects(lambda: verify(dict(contract, rebuilt=dict(side, modeled_returns=[wrong])),
                               original, rebuilt), "unexpected modeled output preimage")
        rejects(lambda: verify(dict(contract, memory_inputs=contract["memory_inputs"][:-1]),
                               original, rebuilt), "undeclared modeled output")


def check_modeled_memory_operations():
    from struct import pack
    from verify_call_frontier import REGISTERS, SCHEMA, verify

    entry, slot, target = 0x401000, 0x72000000, 0x73001000
    stack, destination, source = 0x71001000, 0x74001000, 0x74002000
    call, terminal, thunk, end = entry + 12, entry + 20, entry + 0x30, entry + 0x40
    with TemporaryDirectory(prefix="w2w-modeled-memory-") as tmp:
        image = Path(tmp) / "fixture.exe"
        for operation, value, count, expected in (
            ("memcpy", source, 4, "aabbccdd"),
            ("memset", 0x1a5, 4, "a5a5a5a5"),
            ("memmove", destination + 1, 4, "020304aa"),
            ("memcpy", source, 0, "01020304"),
        ):
            front = (bytes([0x6a, count, 0x68]) + pack("<I", value) + b"\x68" + pack("<I", destination)
                     + b"\xe8" + pack("<i", thunk - call - 5) + bytes.fromhex("83c40c")
                     + b"\xe8" + pack("<i", end - terminal - 5))
            code = front.ljust(0x30, b"\xcc") + b"\xff\x25" + pack("<I", slot)
            image.write_bytes(make_pe(code.ljust(0x40, b"\xcc") + b"\xc3"))
            model = {"call": call, "slot": slot, "target": target, "thunk": thunk, "cleanup": "cdecl",
                     "arguments": [destination, value, count], "memory_operation": operation}
            side = {"sha256": digest(image), "entry": entry, "call": terminal, "target": end,
                    "ranges": [{"start": entry, "end": terminal + 5}, {"start": thunk, "end": thunk + 6}],
                    "modeled_returns": [model]}
            tail = "aa" if operation == "memmove" else ""
            inputs = [{"address": stack - 16, "bytes": "00" * 16},
                      {"address": slot, "bytes": pack("<I", target).hex()},
                      {"address": destination, "bytes": "01020304" + tail}]
            if operation == "memcpy" and count:
                inputs.append({"address": source, "bytes": "aabbccdd"})
            contract = {"schema": SCHEMA, "original": side, "rebuilt": side, "memory_inputs": inputs,
                        "registers": dict.fromkeys(REGISTERS, 0) | {"esp": stack, "eflags": 2}}
            result = verify(contract, image, image)
            assert result["behavior_matches"] and result["executed_bytes"]["byte_exact"]
            original = result["original"]
            assert original["memory"][2] == expected + tail and original["registers"]["esp"] == stack
            recorded = original["modeled_calls"][0]
            assert recorded["eax"] == destination and recorded["memory_operation"] == operation
            if count:
                assert recorded["outputs"] == [{"address": destination, "before": "01020304", "after": expected}]
            else:
                assert "outputs" not in recorded
            if operation == "memcpy" and count:
                rejects(lambda: verify(dict(contract, memory_inputs=inputs[:-1]), image, image),
                        "undeclared modeled memcpy source")
                overlap = dict(model, arguments=[destination, destination + 1, count])
                rejects(lambda: verify(dict(contract, original=dict(side, modeled_returns=[overlap])),
                                       image, image), "overlapping modeled memcpy")
            conflicting = dict(model, eax=0)
            rejects(lambda: verify(dict(contract, original=dict(side, modeled_returns=[conflicting])),
                                   image, image), "invalid modeled memory operation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctest", type=Path, default=shutil.which("ctest"))
    args = parser.parse_args()
    if args.ctest is None:
        parser.error("CTest is required")
    check_recipe()
    check_composition_arguments()
    check_checkpoint_source_emission()
    check_fixed_batch_replay()
    check_ordered_swap_recovery()
    check_framed_shuffle_recovery()
    check_delayed_zero_receiver_fields()
    check_fixed_byte_load_recovery()
    check_receiver_byte_bit_recovery()
    check_receipts()
    check_initializer_order()
    check_cache_dependencies()
    check_graph_index()
    check_trial_flags()
    check_return_slot()
    check_ingress_attribution()
    check_startup_coverage()
    check_ctest(args.ctest)
    check_checkpoint_suite(args.ctest)
    check_behavior_gate()
    check_call_frontier()
    check_multirange_call_frontier()
    check_return_frontier()
    check_modeled_stdcall()
    check_repeated_register_stdcall()
    check_modeled_thunk_output()
    check_modeled_memory_operations()
    print("Checkpoint receipts, initializer order, cache, recipe, graph-index and labelled Verification Mode contracts passed.")


if __name__ == "__main__":
    main()
