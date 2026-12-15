"""Verify the named test inventory and actual CTest execution for checkpoint promotion."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
from xml.etree import ElementTree


WINDOWS_CHECKPOINT_TESTS = frozenset({
    "directdraw_boundary", "gui_boundary", "xinput_boundary", "resources", "core",
    "fp_faults", "target_fp_selector", "dev_loop", "trace_profile", "index_gaps",
    "function_index", "diff_unicorn", "frida_trace", "seed_batch", "scenario_ledger",
    "nls_data", "exception_unwind", "nls", "process", "helper_tls", "runtime", "frontend",
})
JUNIT_NAME = "verification-mode.xml"
LOG_NAME = "verification-mode.log"
SCHEMA = "win2win.verification-mode.v1"


def check_names(names, required):
    if (not isinstance(names, list) or not names
            or any(not isinstance(name, str) or not name for name in names)
            or len(names) != len(set(names))):
        raise ValueError("expected a nonempty set of uniquely labelled Verification Mode tests")
    missing = sorted(required.difference(names))
    if missing:
        raise ValueError("missing required Verification Mode tests: " + ", ".join(missing))


def executed_tests(blob, inventory):
    root = ElementTree.fromstring(blob)
    if root.tag not in ("testsuite", "testsuites"):
        raise ValueError("expected a CTest JUnit report")
    cases = {}
    for test in root.iter("testcase"):
        name = test.attrib["name"]
        if name in cases:
            raise ValueError(f"duplicate CTest JUnit result: {name}")
        cases[name] = test.get("status") == "run" and all(
            test.find(tag) is None for tag in ("failure", "error", "skipped")
        )
    if set(cases) != set(inventory):
        raise ValueError("CTest JUnit results differ from the discovered Verification Mode inventory")
    return cases


def verification_suite(ctest, build, configuration, out, *, checkpoint=False):
    required = WINDOWS_CHECKPOINT_TESTS if checkpoint else frozenset()
    base = [str(ctest), "--test-dir", str(build), "-C", configuration, "-L", "^verification$"]
    junit = out / JUNIT_NAME
    run = [*base, "--output-on-failure", "-j", "1", "--no-tests=error", "--output-junit", str(junit.resolve())]
    receipt = {"schema": SCHEMA, "configuration": configuration, "tests": [],
               "outcomes": {}, "exit_code": None, "junit_sha256": None, "passed": False}
    with (out / LOG_NAME).open("wb") as log:
        try:
            junit.unlink(missing_ok=True)
            discovery = subprocess.run([*base, "--show-only=json-v1"], check=True,
                                       capture_output=True, timeout=60)
            receipt["tests"] = [row["name"] for row in json.loads(discovery.stdout)["tests"]]
            check_names(receipt["tests"], required)
            receipt["exit_code"] = subprocess.run(
                run, stdout=log, stderr=subprocess.STDOUT, timeout=240).returncode
            blob = junit.read_bytes()
            receipt["junit_sha256"] = sha256(blob).hexdigest()
            receipt["outcomes"] = executed_tests(blob, receipt["tests"])
            receipt["passed"] = receipt["exit_code"] == 0 and all(receipt["outcomes"].values())
            if not receipt["passed"]:
                failures = [name for name, passed in receipt["outcomes"].items() if not passed]
                raise ValueError("Verification Mode did not pass: " + (", ".join(failures) or "CTest failed"))
        except (OSError, KeyError, TypeError, subprocess.SubprocessError, ValueError, ElementTree.ParseError) as exc:
            receipt["error"] = str(exc)
            log.write(receipt["error"].encode("utf-8", errors="replace"))
    if not receipt["passed"]:
        replay = dict(argv=run, cwd=str(Path.cwd()), exit_code=receipt["exit_code"],
                      log=LOG_NAME, error=receipt.get("error"))
        (out / "verification-replay.json").write_text(json.dumps(replay, indent=2) + "\n", encoding="utf-8")
    return receipt


def require_checkpoint_suite(suite, directory):
    receipt = suite.get("verification_mode")
    if (not isinstance(receipt, dict) or receipt.get("schema") != SCHEMA
            or receipt.get("passed") is not True or suite.get("verification_mode_passed") is not True
            or type(receipt.get("exit_code")) is not int or receipt["exit_code"] != 0):
        raise ValueError("checkpoint promotion requires a current passing Verification Mode receipt")
    names = receipt.get("tests")
    check_names(names, WINDOWS_CHECKPOINT_TESTS)
    try:
        blob = (directory / JUNIT_NAME).read_bytes()
        if sha256(blob).hexdigest() != receipt.get("junit_sha256"):
            raise ValueError("Verification Mode JUnit digest mismatch")
        outcomes = executed_tests(blob, names)
    except (OSError, KeyError, ElementTree.ParseError) as exc:
        raise ValueError(f"invalid Verification Mode JUnit evidence: {exc}") from exc
    if not all(outcomes.values()) or outcomes != receipt.get("outcomes"):
        raise ValueError("checkpoint promotion requires passing execution of every Verification Mode test")
