"""Compare native PE32 MMX/SSE2 instructions against the lifted program."""
import argparse
import json
from pathlib import Path
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "build-oracle.cmd").write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)
    fixture = out / "fixture.exe"
    original = out / "native"
    translated = out / "translated"
    for directory in (original, translated):
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    run([str(fixture)], original)

    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, fixture, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = translated / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    decode = lambda path: [value for value, in struct.iter_unpack("<I", path.read_bytes())]
    expected = decode(original / "record.bin")
    observed = decode(translated / "record.bin")
    assert len(expected) == len(observed), (len(expected),len(observed))
    delta = [(i, before, after) for i, (before, after) in enumerate(zip(expected, observed))
             if before != after]
    assert not delta, delta
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"]==0,evidence
    assert len(expected)==40,expected
    print(f"Native PE32 and translated x64 matched {len(expected)} MMX/SSE2 and x87 state fields.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
