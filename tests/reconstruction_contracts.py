"""Check checkpoint evidence, recipe forwarding, and Verification Mode selection."""

import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/source-reconstruction"))

from checkpoint_receipts import extend_interleaved_order, load_module_receipts, verified_initializer_prefix
from checkpoint_recipe import OPTIONAL_RECIPE_PATHS, REQUIRED_RECIPE_PATHS, validate_recipe
from reconstruction_cache import external_argument_inputs, fingerprint, publish, restore
from run_reconstruction_batch import checkpoint_command, verification_suite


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
        succeeded, names = verification_suite(ctest, build, "Release", build)
        assert names == ["unstable"] and not succeeded and counter.read_text() == "1"
        failure = json.loads((build / "verification-replay.json").read_bytes())
        assert failure["exit_code"] != 0 and "--repeat" not in failure["argv"]
        succeeded, names = verification_suite(ctest, build, "Release", build)
        assert succeeded and names == ["unstable"] and counter.read_text() == "2"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctest", type=Path, default=shutil.which("ctest"))
    args = parser.parse_args()
    if args.ctest is None:
        parser.error("CTest is required")
    check_recipe()
    check_receipts()
    check_initializer_order()
    check_cache_dependencies()
    check_ctest(args.ctest)
    print("Checkpoint receipts, initializer order, cache, recipe and labelled Verification Mode contracts passed.")


if __name__ == "__main__":
    main()
