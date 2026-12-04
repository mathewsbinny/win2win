"""Compare native PE32 and generated x64 global interface table operations."""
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
        "/NODEFAULTLIB /Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib ole32.lib uuid.lib libcmt.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native, translated, limited = (out / folder for folder in ("native", "translated", "limited"))
    for folder in (native, translated, limited):
        folder.mkdir(exist_ok=True)
        (folder / "record.bin").unlink(missing_ok=True)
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
    execute = [str(build / "recompiled_program.exe"), str(fixture), "--allow-write", "--root"]
    run(execute + [str(translated), "--report", str(report)], out)

    expected, actual = (struct.unpack("<37I", (folder / "record.bin").read_bytes()) for folder in (native, translated))
    assert expected == actual, [(i, hex(a), hex(b)) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    ole_calls = {row["symbol"]: row for row in result["api_dispatch_totals"] if row["dll"] == "ole32.dll"}
    for symbol, count in (("CoCreateInstance", 7), ("GlobalInterfaceTable::RegisterInterfaceInGlobal", 2),
                          ("GlobalInterfaceTable::RevokeInterfaceFromGlobal", 3),
                          ("GlobalInterfaceTable::GetInterfaceFromGlobal", 4)):
        assert ole_calls[symbol]["attempted"] == ole_calls[symbol]["completed"] == count, ole_calls
    (limited / "limited.flag").touch()
    run(execute + [str(limited)], out)
    print("Matched 37 native COM identity, lifetime, and failure observations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
