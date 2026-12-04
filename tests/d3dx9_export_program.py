"""Compare an original PE32 D3DX9 texture export and buffer lifetime with translation."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re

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

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "d3dx9.def").write_text(
        "LIBRARY d3dx9_42.dll\nEXPORTS\nD3DXCreateTextureFromFileInMemory\nD3DXSaveTextureToFileInMemory\n",
        encoding="ascii",
    )
    (out / "build-oracle.cmd").write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:d3dx9.def /machine:x86 /out:d3dx9_fixture.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map "
        "kernel32.lib user32.lib d3d9.lib d3dx9_fixture.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)
    image = out / "fixture.exe"
    symbol = re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b",
                       (out / "fixture.map").read_text())
    if not symbol:
        raise RuntimeError("Missing x86 window callback address in fixture.map")

    original = out / "original"
    translated = out / "translated"
    for directory in (original, translated):
        directory.mkdir(exist_ok=True)
        for name in ("export-record.bin", "export.bmp", "export.png", "export.dds", "export.tga"):
            (directory / name).unlink(missing_ok=True)
    run([str(image)], original)

    project = out / "project"
    build = project / "build"
    refresh_project(str(Path(args.tool).resolve()), image, project, seeds=["--seed", "0x" + symbol[1]])
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)

    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(translated),
         "--allow-write", "--report", str(report)], translated)
    from hashlib import sha256
    for name in ("export-record.bin", "export.bmp", "export.png", "export.dds", "export.tga"):
        expected=(original/name).read_bytes()
        observed=(translated/name).read_bytes()
        print(f"{name}: {len(observed)} bytes, sha256 {sha256(observed).hexdigest()}")
        assert observed==expected,(name,len(expected),len(observed),sha256(expected).hexdigest())
    evidence=json.loads(report.read_text(encoding="utf-8"))
    assert evidence["exited"] and evidence["exit_code"]==0,evidence
    completed={row["symbol"]:row["completed"] for row in evidence["api_dispatch_totals"]
               if row["dll"].lower()=="d3dx9_42.dll"}
    assert completed=={"D3DXCreateTextureFromFileInMemory":1,"D3DXSaveTextureToFileInMemory":7},completed
    assert evidence["direct3d9"]["buffers_wrapped"]==4,evidence["direct3d9"]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
