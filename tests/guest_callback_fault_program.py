"""Compare native and cooperative translated data-fault retries inside a Win32 APC."""
import json
from pathlib import Path
import re
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


EXPECTED = (
    0xc0, 0xc0000005, 0, 1, 4, 1, 0x11223344, 0xd0, 0xc0,
    0xc1, 0xc0000005, 1, 1, 8, 1, 0xaabbccdd, 0xd1, 0xc0,
)


def prepare_fixture(tool, source, out):
    out.mkdir(parents=True, exist_ok=True)
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE /MAP /Brepro kernel32.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native = out / "native"
    native.mkdir(exist_ok=True)
    record = native / "record.bin"
    record.unlink(missing_ok=True)
    run([str(fixture)], native)
    expected = record.read_bytes()
    assert tuple(row[0] for row in struct.iter_unpack("<I", expected)) == EXPECTED
    symbols = re.findall(r"\b_(?:repair_fault|exercise_callback)@4\s+([a-fA-F0-9]+)\b",
                         (out / "fixture.map").read_text())
    assert len(symbols) == len(set(symbols)) == 2, symbols
    project = out / "project"
    seeds = [item for symbol in symbols for item in ("--seed", "0x" + symbol)]
    refresh_project(tool, fixture, project, seeds=seeds)
    return fixture, project, expected


def compare_translated(exe, fixture, expected, out):
    translated = out / "translated"
    translated.mkdir(exist_ok=True)
    report = translated / "process.json"
    record = translated / "record.bin"
    for previous in (report, record):
        previous.unlink(missing_ok=True)
    run([str(exe), str(fixture), "--root", str(translated), "--allow-write", "--report", str(report)], out)
    assert record.read_bytes() == expected
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    api_calls = {item["symbol"]: item for item in result["api_dispatch_totals"]}
    assert api_calls["SleepEx"]["attempted"] == api_calls["SleepEx"]["completed"] == 2
    print("Matched 18 native observations across read and write faults inside a suspended SleepEx thunk.")


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    fixture, project, expected = prepare_fixture(args.tool, source, out)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "6"], out)
    compare_translated(build / "fixture Recompiled.exe", fixture, expected, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
