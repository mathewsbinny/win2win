"""Exercise D3DX11 shader file compilation and guest ID3DBlob ABI."""
import argparse
import json
from pathlib import Path
import os
import re
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def shader_sources(directory):
    folder = directory / "shaders"
    folder.mkdir(exist_ok=True)
    sources = {
        "plain.hlsl": "float4 main() : SV_Target { return GUEST_VALUE; }\n",
        "included.hlsl": '#include "outer.inc"\nfloat4 main() : SV_Target { return val(); }\n',
        "outer.inc": '#include "nested.inc"\n',
        "nested.inc": "float val() { return GUEST_VALUE; }\n",
        "invalid.hlsl": "float4 main() : SV_Target { return unknown_value; }\n",
        "escape.hlsl": '#include "../../outside.inc"\nfloat4 main() : SV_Target { return val(); }\n',
    }
    for name, contents in sources.items():
        (folder / name).write_text(contents)


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    windows = Path(os.environ["SystemRoot"])
    if not all((windows / folder / "d3dx11_42.dll").is_file()
               for folder in ("SysWOW64", "System32")):
        print("The optional x86 or x64 D3DX11_42 library is unavailable.")
        return 77
    out = Path(args.out).resolve()
    native, guest = out / "native", out / "guest"
    for directory in (native, guest):
        directory.mkdir(exist_ok=True, parents=True)
        for name in ("plain.dxbc", "included.dxbc", "standard.dxbc", "record.bin", "guest-only"):
            (directory / name).unlink(missing_ok=True)
        shader_sources(directory)
    (guest / "guest-only").touch()
    (out / "outside.inc").write_text("float val() { return GUEST_VALUE; }\n")
    (out / "outside.hlsl").write_text("float4 main() : SV_Target { return GUEST_VALUE; }\n")

    source = Path(__file__).resolve().with_suffix(".c")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    image = out / "fixture.exe"
    map_text = (out / "fixture.map").read_text()
    seeds = []
    for name in ("_test_open@24", "_test_close@8"):
        match = re.search(re.escape(name) + r"\s+([0-9a-fA-F]{8})\b", map_text)
        if not match:
            raise RuntimeError(f"Missing include callback in x86 map: {name}")
        seeds += ["--seed", "0x" + match[1]]
    run([str(image)], native)

    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, image, project, seeds=seeds)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = guest / "process.json"
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(guest),
         "--allow-write", "--report", str(report)], guest)
    host = struct.unpack("<29I", (native / "record.bin").read_bytes())
    translated = struct.unpack("<29I", (guest / "record.bin").read_bytes())
    assert host[:26] == translated[:26], (host, translated)
    assert host[:3] == (0, 1, 0) and host[4:13] == (1, 0, 1, 1, 2, 1, 0x80004002, 1, 0), host
    assert host[13:19] == (0, 1, 0, 2, 2, 1), host
    assert host[19] & 0x80000000 and host[20:24] == (0, 1, 1, 0), host
    assert host[24:26] == (0, 0), host
    assert translated[26] == 0 and translated[27] & 0x80000000 and translated[28] == 0x80070005, translated
    for name in ("plain.dxbc", "included.dxbc"):
        observed = (guest / name).read_bytes()
        assert observed.startswith(b"DXBC") and observed == (native / name).read_bytes(), name
        print(f"{name} matched native PE32 byte-for-byte ({len(observed)} bytes)")
    assert (guest / "standard.dxbc").read_bytes() == (native / "included.dxbc").read_bytes()
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    calls = [row for row in evidence["api_dispatch_totals"] if row["symbol"] == "D3DX11CompileFromFileA"]
    assert len(calls) == 1 and calls[0]["completed"] == calls[0]["attempted"] == 7, calls
    print("26 native/translated records matched. Nested standard includes resolved; external path and include rejected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
