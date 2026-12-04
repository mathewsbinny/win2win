"""Compare D3DX10/11 memory textures and DDS export under native PE32 and translation."""
import argparse
import json
import os
from pathlib import Path
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    os_files = Path(os.environ["SystemRoot"])
    if not all((os_files / arch / dll).exists() for arch in ("SysWOW64", "System32")
               for dll in ("d3dx10_42.dll", "d3dx11_42.dll")):
        return 77
    out = Path(args.out).resolve()
    host, guest = out / "native", out / "guest"
    outputs = ("texture-record.bin", "dx10-memory.dds", "dx11-memory.dds", "dx10-file.dds")
    for path in (host, guest):
        path.mkdir(exist_ok=True, parents=True)
        for file in outputs:
            (path / file).unlink(missing_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    script.write_text(f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
                      "@if errorlevel 1 exit /b %errorlevel%\n"
                      f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
                      '/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib d3d10.lib d3d11.lib\n')
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], host)

    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, fixture, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = guest / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(guest),
         "--allow-write", "--report", str(report)], guest)

    for name in outputs:
        expected = (host / name).read_bytes()
        observed = (guest / name).read_bytes()
        if name.endswith(".dds"):
            assert observed.startswith(b"DDS "), name
        else:
            assert len(expected) == len(observed) == 51 * 4, (len(expected), len(observed))
            assert struct.unpack("<51I", expected) == struct.unpack("<51I", observed), (
                struct.unpack("<51I", expected), struct.unpack("<51I", observed))
        assert expected == observed, name
        print(f"{name} matched native PE32 byte-for-byte ({len(observed)} bytes)")
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    expected = {"D3DX10CreateTextureFromMemory":2,"D3DX11CreateTextureFromMemory":2,
                "D3DX10SaveTextureToMemory":1,"D3DX11SaveTextureToMemory":1,"D3DX10SaveTextureToFileA":1}
    calls = {row["symbol"]: row["completed"] for row in evidence["api_dispatch_totals"]
             if row["symbol"] in expected}
    assert calls == expected, calls
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
