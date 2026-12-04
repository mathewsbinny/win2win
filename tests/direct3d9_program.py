"""Compare an original Windows PE32 Direct3D 9 fixture with its x64 translation."""
import argparse
import json
from pathlib import Path
import re
import subprocess

from crt_program import visual_studio


def run(command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"{command[0]} exited with {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    build_script = out / "build-oracle.cmd"
    build_script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        '@if errorlevel 1 exit /b %errorlevel%\n'
        f'@cl /nologo /O1 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        '/ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib d3d9.lib\n'
    )
    run(["cmd.exe", "/d", "/c", str(build_script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], out)
    symbol = re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b",
                       (out / "fixture.map").read_text())
    if not symbol:
        raise RuntimeError("Missing x86 window callback address in fixture.map")

    project = out / "project"
    build = project / "build"
    run([args.tool, "project", str(fixture), str(project), "--seed", "0x" + symbol[1]], out)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(out),
         "--budget", "100000", "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    graphics = evidence["direct3d9"]
    assert graphics["backend"] == "native-d3d9", graphics
    for counter in ("roots_created", "devices_created", "surfaces_wrapped", "clears", "presents", "locks", "unlocks"):
        assert graphics[counter] == 1, graphics
    print("Original PE32 and generated x64 passed Direct3D 9 device, COM, and backbuffer checks.")


if __name__ == "__main__":
    main()
