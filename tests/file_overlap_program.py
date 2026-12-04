"""Compare native PE32 and recompiled x64 offset I/O and OVERLAPPED state."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe /link '
        "/NODEFAULTLIB /Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib libcmt.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native, translated = out / "native", out / "translated"
    for folder in (native, translated):
        folder.mkdir(exist_ok=True)
        (folder / "record.bin").unlink(missing_ok=True)
        (folder / "data.bin").unlink(missing_ok=True)
    run([str(fixture)], native)

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = translated / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)

    expected, actual = ([item[0] for item in struct.iter_unpack("<I", (folder / "record.bin").read_bytes())]
                        for folder in (native, translated))
    assert len(expected) == len(actual)
    assert expected == actual, [(i, hex(a), hex(b)) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    assert (native / "data.bin").read_bytes() == (translated / "data.bin").read_bytes() == b"abcXYfgh"
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    calls = [item for item in result["api_dispatch_totals"] if item["symbol"] == "GetOverlappedResult"]
    assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == 10, calls
    print(f"Matched {len(expected)} native observations, ten result calls, and the offset-written file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
