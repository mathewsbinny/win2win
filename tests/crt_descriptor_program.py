"""Compare VC80 descriptors and verify the guest write gate."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_close", "_errno", "_open", "_set_invalid_parameter_handler", "_wopen",
    "fclose", "fopen", "fwrite",
}

# Ordered records from the original x86 VC80 fixture.
EXPECTED_ROWS = (
    (3, 73, 0),
    (4, 73, 0),
    (0, 73, 0),
    (-1, 9, 1),
    (0, 73, 0),
    (-1, 9, 1),
    (-1, 9, 1),
    (-1, 22, 1),
    (-1, 2, 0),
    (-1, 2, 0),
    (-1, 22, 1),
    (3, 73, 0),
    (3, 73, 0),
    (-1, 17, 0),
    (3, 73, 0),
    (3, 73, 0),
    (-1, 22, 0),
    (3, 73, 0),
    (3, 73, 0),
    (4, 73, 0),
    (0, 73, 0),
    (0, 73, 0),
    (3, 73, 0),
    (0, 73, 0),
    (3, 73, 0),
    (0, 73, 0),
    (3, 73, 0),
    (0, 73, 0),
    (3, 73, 0),
    (-1, 9, 1),
    (-1, 13, 0),
    (3, 22, 0),
    (0, 73, 0),
    (1, 73, 0),
    (0, 73, 0),
    (0, 73, 0),
    (0, 73, 0),
)
EXPECTED = b"".join(struct.pack("<iii", *row) for row in EXPECTED_ROWS)


def verify_write_policy(args, source):
    out = Path(args.out).resolve()
    executable_paths = (Path(shutil.which(item) or item).resolve()
                        for item in (args.cmake, args.cxx, args.ninja))
    settings = (source.parents[1], *executable_paths)
    key = sha256(json.dumps(tuple(map(str, settings))).encode()).hexdigest()[:16]
    translated = out / "build" / key / "recompiled_program.exe"
    report = out / "deny-write" / "process.json"
    report.parent.mkdir(exist_ok=True)
    with TemporaryDirectory(prefix="policy-", dir=out) as directory:
        root = Path(directory)
        (root / "deny-mode").touch()
        data = b"descriptor policy fixture"
        (root / "input.txt").write_bytes(data)
        result = subprocess.run(
            [str(translated), str(out / "fixture.exe"), "--root", str(root),
             "--report", str(report)],
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert (root / "input.txt").read_bytes() == data
        assert not (root / "deny-new.txt").exists()


if __name__ == "__main__":
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    status = compare_fixture(args, source, FUNCTIONS, EXPECTED)
    if status == 0:
        verify_write_policy(args, source)
    raise SystemExit(status)
