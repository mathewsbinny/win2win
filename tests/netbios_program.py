"""Compare original PE32 and translated local Netbios calls without touching real adapters."""
import argparse
import json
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
    out = Path(args.out).resolve()
    original, translated = out / "original", out / "translated"
    for path in (original, translated):
        path.mkdir(exist_ok=True, parents=True)
        (path / "netbios.bin").unlink(missing_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    script.write_text(f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
                      "@if errorlevel 1 exit /b %errorlevel%\n"
                      f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
                      '/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib netapi32.lib\n')
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    run([str(fixture)], original)

    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, fixture, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         "-DWIN2WIN_OUTPUT_NAME=recompiled_program",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = translated / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], translated)

    expected = (original / "netbios.bin").read_bytes()
    observed = (translated / "netbios.bin").read_bytes()
    words = 55
    host_fields = struct.unpack(f"<{words}I", expected[:words * 4])
    guest_fields = struct.unpack(f"<{words}I", observed[:words * 4])
    host_results = host_fields[::11]
    assert host_fields == guest_fields, (host_fields, guest_fields)
    assert expected == observed, [(i, x, y) for i, (x, y) in enumerate(zip(expected, observed)) if x != y]
    if host_results[0] == 0:
        assert host_results[2] == 1 and host_results[3] == 0x23 and host_results[4] == 0, host_results
        assert observed[220] == observed[220 + 4 * 260], observed[220]
        print(f"Windows returned {observed[220]} local LANA entries; native and translated buffers matched.")
    else:
        assert host_results[0] == 0x3f, host_results
        print("Windows returned NRC_OPENERR for its local Netbios driver; native and translated errors matched.")
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    calls = [row for row in evidence["api_dispatch_totals"] if row["symbol"] == "Netbios"]
    assert len(calls) == 1 and calls[0]["completed"] == calls[0]["attempted"] == 5, calls
    print(f"Netbios original and translated fixture matched {words} fields and {len(observed) - words * 4} output bytes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
