
"""Compare native PE32 and translated D3DX9_42 half-float arrays byte for byte."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from crt_program import visual_studio
from winsock_program import run


EXPECTED = {"D3DXFloat16To32Array": 1702, "D3DXFloat32To16Array": 2221}


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()

    if not (Path(os.environ["SystemRoot"]) / "SysWOW64" / "d3dx9_42.dll").is_file():
        print("The optional x86 D3DX9_42 native oracle is unavailable.")
        return 77

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "d3dx9.def").write_text(
        "LIBRARY d3dx9_42.dll\nEXPORTS\n"
        "D3DXFloat16To32Array\nD3DXFloat32To16Array\n", encoding="ascii")
    (out / "build-oracle.cmd").write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:d3dx9.def /machine:x86 /out:d3dx9_fixture.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib d3dx9_fixture.lib\n", encoding="ascii")
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)

    image = out / "fixture.exe"
    original = out / "original"
    translated = out / "translated"
    for directory in (original, translated):
        directory.mkdir(exist_ok=True)
        (directory / "native.bin").unlink(missing_ok=True)
    run([str(image)], original)

    from crt_case_program import refresh_project
    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, image, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)

    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(translated),
         "--allow-write", "--budget", "30000000", "--report", str(report)], translated)
    expected = (original / "native.bin").read_bytes()
    actual = (translated / "native.bin").read_bytes()
    assert len(actual) == len(expected)
    if actual != expected:
        offset = next(i for i, (a,b) in enumerate(zip(actual,expected)) if a!=b)
        raise AssertionError(f"D3DX byte mismatch at output offset {offset}: "
                             f"expected {expected[offset]:02x}, got {actual[offset]:02x}")
    evidence = json.loads(report.read_text(encoding="utf-8"))
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    completed = {row["symbol"]: row["completed"] for row in evidence["api_dispatch_totals"]
                 if row["dll"].lower() == "d3dx9_42.dll"}
    assert completed == EXPECTED, completed
    print(f"Native PE32 and translated x64 agree on {len(actual)} bytes: {hashlib.sha256(actual).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
