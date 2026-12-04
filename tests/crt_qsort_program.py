"""Compare VC80 qsort and comparator reentrancy through an original PE32."""

from pathlib import Path
import json
import struct
import subprocess

from crt_case_program import compare_fixture, fixture_options

EXPECTED = (1, 77, 2, 2, 5, 8, 9, 1, 1, 1, 77, 77, 65558, 65558, 65558, 65558, 1)


def main():
    args = fixture_options()
    fixture = Path(__file__).with_suffix(".c")
    code = compare_fixture(args, fixture, {"qsort", "_errno", "_set_invalid_parameter_handler"},
                           struct.pack("<17I", *EXPECTED))
    if code:
        return code
    out = Path(args.out)
    result = subprocess.run([args.tool, "cfg", str(out / "fixture.exe")],
                            capture_output=True, text=True, check=True)
    graph = json.loads(result.stdout)
    targets = {edge["to"] for edge in graph["edges"] if edge["kind"] == "crt_sort_static"}
    assert len(targets) == 2, targets
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
