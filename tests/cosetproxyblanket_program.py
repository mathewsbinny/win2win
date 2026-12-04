"""Verify CoSetProxyBlanket dispatch with an authored PE32 guest IStream proxy."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def build_fixture(source, out, name):
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / f"build-{name}.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:{name}.exe /link '
        "/Brepro /NODEFAULTLIB /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib ole32.lib uuid.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    return out / f"{name}.exe"


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    native, translated = (out / folder for folder in ("native", "translated"))
    for directory in (native, translated):
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    fixture = build_fixture(source, out, "fixture")
    oracle = build_fixture(source.with_name("cosetproxyblanket_apartment_oracle.c"), out, "apartment")
    run([str(fixture)], native)
    (native / "apartment.bin").unlink(missing_ok=True)
    run([str(oracle)], native)
    apartment = [word[0] for word in struct.iter_unpack("<I", (native / "apartment.bin").read_bytes())]
    assert apartment[:11] == [0,0,0,1,0,0,0,0,0,4,1], apartment
    # The subsequent record describes whether the system's own HGLOBAL stream
    # also uses an apartment proxy on this Windows version.
    assert len(apartment) >= 12 and apartment[11] == 0, apartment

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = translated / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    expected = (0x80070057,0x80004002,0,1,1,1,1,1,10,0,6,2,0,0,1,0x1234ABCD,
                0x80070005,0x80004004,3,2,2,1)
    observations = [struct.unpack(f"<{len(expected)}I", (path / "record.bin").read_bytes())
                    for path in (native, translated)]
    assert observations[0] == observations[1] == expected, observations
    trace = json.loads(report.read_text())
    assert trace["exited"] and trace["exit_code"] == 0, trace
    dispatch = [row for row in trace["api_dispatch_totals"]
                if row["dll"] == "ole32.dll" and row["symbol"] == "CoSetProxyBlanket"]
    assert len(dispatch) == 1 and dispatch[0]["attempted"] == dispatch[0]["completed"] == 5, dispatch
    print("Matched 22 native CoSetProxyBlanket proxy observations; native STA/MTA oracle passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
