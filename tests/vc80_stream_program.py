"""Compare native VC80 PE32 thiscalls with generated x64 across object and heap state."""
import argparse
import json
from pathlib import Path
import struct
from crt_case_program import refresh_project, installed_vc80
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    dirs = [out / name for name in ("native", "translated")]
    for directory in dirs:
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /MANIFEST:EMBED /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], dirs[0])
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "3"], out)
    report = dirs[1] / "process.json"
    report.unlink(missing_ok=True)
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(dirs[1]),
         "--allow-write", "--report", str(report)], dirs[1])
    fmt = struct.Struct("<11I")
    expected, observed = [list(fmt.iter_unpack((d / "record.bin").read_bytes())) for d in dirs]
    assert len(expected) == len(observed) == 70
    for i, (a, b) in enumerate(zip(expected, observed, strict=True)):
        assert a == b, (i, a, b)
    trace = json.loads(report.read_text())
    assert trace["exited"] and trace["exit_code"] == 0, trace
    counts = [row for row in trace["api_dispatch_totals"] if row["dll"].lower() == "msvcp80.dll" and ("basic_istringstream" in row["symbol"] or "basic_istream" in row["symbol"])]
    assert len(counts) == 4 and all(row["completed"] == row["attempted"] for row in counts), counts
    print(f"VC80 PE32 and generated x64 matched {len(expected)} stream state and extraction records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
