"""Compare native and translated XInput 1.3 ordinal imports."""
import argparse
import ctypes
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    try:
        ctypes.WinDLL("xinput1_3.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    except OSError:
        print("Native XInput 1.3 is unavailable.")
        return 77

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_suffix(".c").resolve()
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    (out / "xinput.def").write_text(
        "LIBRARY XINPUT1_3.dll\nEXPORTS\n"
        "XInputGetState@8 @2 NONAME\n"
        "XInputSetState@8 @3 NONAME\n"
        "XInputGetCapabilities@12 @4 NONAME\n",
    )
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:xinput.def /machine:x86 /out:xinput_fixture.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib xinput_fixture.lib\n",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    image = out / "fixture.exe"
    run([str(image)], out)
    import_report = out / "imports.json"
    run([args.tool, "imports", str(image), str(import_report)], out)
    registry = json.loads(import_report.read_text())
    assert {item["symbol"] for item in registry["imports"] if item["dll"].lower() == "xinput1_3.dll"
            and item["support"] == "function"} == {"#2", "#3", "#4"}, registry

    report = out / "process.json"
    with TemporaryDirectory(prefix="xinput-", dir=out) as temporary:
        project = Path(temporary) / "project"
        build = project / "build"
        run([args.tool, "project", str(image), str(project)], out)
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
        run([str(build / "recompiled_program.exe"), str(image), "--budget", "100000",
             "--report", str(report)], out)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    completed = {entry["symbol"] for entry in evidence["api_dispatch_totals"]
                 if entry["dll"] == "xinput1_3.dll" and entry["completed"]}
    assert completed == {"#2", "#3", "#4"}, completed
    print("Native PE32 and translated x64 passed XInput ordinal conformance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
