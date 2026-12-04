"""Compare original PE32 D3DX9 shader reflection with the Win2Win x64 bridge."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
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
    windows = Path(os.environ["SystemRoot"])
    if not all((windows / folder / "d3dx9_42.dll").is_file()
               for folder in ("SysWOW64", "System32")):
        print("The optional x86 or x64 D3DX9_42 library is unavailable.")
        return 77

    sdk = Path(os.environ["ProgramFiles(x86)"]) / "Windows Kits" / "10" / "bin"
    compilers = sorted(sdk.glob("*/x64/fxc.exe"), reverse=True)
    if not compilers:
        print("The Windows SDK shader compiler is unavailable.")
        return 77

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    shader = source.with_name("d3dx9_ctab_fixture.hlsl")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    run([str(compilers[0]), "/nologo", "/T", "ps_3_0", "/Fo", "shader.bin", str(shader)], out)
    data = (out / "shader.bin").read_bytes()
    (out / "shader.inc").write_text(",".join(map(str, data)), encoding="ascii")
    (out / "d3dx9.def").write_text(
        "LIBRARY d3dx9_42.dll\nEXPORTS\nD3DXGetShaderConstantTableEx\n", encoding="ascii",
    )
    (out / "build-oracle.cmd").write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:d3dx9.def /machine:x86 /out:d3dx9_fixture.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 /I. "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib d3dx9_fixture.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)
    image = out / "fixture.exe"

    original = out / "original"
    translated = out / "translated"
    names = ("normal.bin", "normal.ctab", "large.bin", "large.ctab")
    for directory in (original, translated):
        directory.mkdir(exist_ok=True)
        for name in names:
            (directory / name).unlink(missing_ok=True)
    run([str(image)], original)

    project = out / "project"
    build = project / "build"
    refresh_project(str(Path(args.tool).resolve()), image, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)

    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(translated),
         "--allow-write", "--report", str(report)], translated)
    for name in names:
        expected = (original / name).read_bytes()
        observed = (translated / name).read_bytes()
        print(f"{name}: {len(observed)} bytes, sha256 {sha256(observed).hexdigest()}")
        if name.endswith(".bin"):
            expected_words = list(struct.iter_unpack("<I", expected))
            observed_words = list(struct.iter_unpack("<I", observed))
            assert observed_words == expected_words, {
                index: (hex(before[0]), hex(after[0]))
                for index, (before, after) in enumerate(zip(expected_words, observed_words))
                if before != after
            }
        assert observed == expected, name
    evidence = json.loads(report.read_text(encoding="utf-8"))
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    completed = {row["symbol"]: row["completed"] for row in evidence["api_dispatch_totals"]
                 if row["dll"].lower() == "d3dx9_42.dll"}
    assert completed == {"D3DXGetShaderConstantTableEx": 6}, completed
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
