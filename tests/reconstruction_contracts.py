"""Check recipe forwarding and Verification Mode selection and retry behavior."""

import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/source-reconstruction"))

from checkpoint_recipe import OPTIONAL_RECIPE_PATHS, REQUIRED_RECIPE_PATHS, validate_recipe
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
    check_ctest(args.ctest)
    print("Checkpoint recipe and labelled Verification Mode contracts passed.")


if __name__ == "__main__":
    main()
