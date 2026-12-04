
"""Compare cooperative guest SleepEx and APC delivery with the original PE32 program."""

import argparse
import json
from pathlib import Path
import re
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    native, guest = out / "native", out / "guest"
    for folder in (native, guest):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "sleep-records.bin").unlink(missing_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    script.write_text(f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
                      "@if errorlevel 1 exit /b %errorlevel%\n"
                      f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
                      "/BREPRO /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib\n")
    run(["cmd.exe", "/d", "/c", str(script)], out)
    image = out / "fixture.exe"
    symbols = (out / "fixture.map").read_text()
    seeds = []
    for name in ("fixture_sleeper", "fixture_peer", "fixture_apc"):
        match = re.search(rf"\b_{name}@4\s+([0-9a-fA-F]{{8}})\b", symbols)
        assert match, f"missing guest callback {name}"
        seeds.extend(["--seed", "0x" + match[1]])
    run([str(image)], native)

    project, build = out / "project", out / "project" / "build"
    refresh_project(args.tool, image, project, seeds=seeds)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "6"], out)
    report = guest / "process.json"
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(guest), "--allow-write",
         "--wait-budget-ms", "5000", "--trace-api", "SleepEx", "--trace-api", "QueueUserAPC",
         "--diagnostics-ms", "20", "--report", str(report)], guest)
    native_values = struct.unpack("<20I", (native / "sleep-records.bin").read_bytes())
    guest_values = struct.unpack("<20I", (guest / "sleep-records.bin").read_bytes())
    expected = (0, 0, 192, 1, 7, 0, 7, 1, 1, 0, 0, 0, 0, 1, 0, 192, 7, 1, 1, 0)
    assert native_values == guest_values == expected, (native_values, guest_values)
    evidence = json.loads(report.read_text())
    sleeps = [row for row in evidence["traced_transfers"] if row["api"].endswith("!SleepEx")
              and row["arguments"][0] == 300]
    assert [row["result"] for row in sleeps] == [192, 0], sleeps
    assert all(row["completed"] for row in sleeps)
    print("All 20 native and translated wait observations match, including both APC delivery paths.")


if __name__ == "__main__":
    main()
