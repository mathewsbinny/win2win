"""Compare VC80 multibyte records and verify the translated buffer boundary."""

from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory

from crt_case_program import compare_fixture, fixture_options
from winsock_program import run


FUNCTIONS = {
    "_errno", "_set_invalid_parameter_handler", "_getmbcp", "_setmbcp",
    "_mbscmp", "_mbsnbcpy_s", "wcsrtombs_s",
}


def compare_records(expected, observed):
    record = struct.Struct("<iiiiIIIii")
    native = list(record.iter_unpack(expected))
    translated = list(record.iter_unpack(observed))
    assert len(native) == len(translated) == 58
    differences = [(i, a, b) for i, (a, b) in enumerate(zip(native, translated)) if a != b]
    assert not differences, differences


def verify_bounded(args, source):
    out = Path(args.out).resolve()
    tools = [Path(shutil.which(exe) or exe).resolve()
             for exe in (args.cmake, args.cxx, args.ninja)]
    settings = (source.parents[1], *tools)
    key = sha256(json.dumps(tuple(map(str, settings))).encode()).hexdigest()[:16]
    executable = out / "build" / key / "recompiled_program.exe"
    report = out / "bounded.json"
    with TemporaryDirectory(prefix="crt-bounds-", dir=out) as temporary:
        data = Path(temporary)
        (data / "check-bounds").touch()
        run([str(executable), str(out / "fixture.exe"), "--root", str(data),
             "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    result = compare_fixture(args, source, FUNCTIONS, None, compare_records)
    if not result:
        verify_bounded(args, source)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
