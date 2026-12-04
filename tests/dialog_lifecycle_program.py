"""Compare native and translated PE32 dialog behavior on private desktops."""
import argparse
import ctypes as ct
from ctypes import wintypes as wt
import json
from pathlib import Path
import re
import struct
import subprocess

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run
from user32_messagebox_program import (
    DesktopUnavailable, ProcessInfo, StartupInfo, close_handle, create_process,
    exit_code, private_desktop, terminate, wait,
)


def drive(command, cwd):
    with private_desktop() as (name, _):
        startup = StartupInfo(cb=ct.sizeof(StartupInfo), desktop=name)
        process = ProcessInfo()
        commandline = ct.create_unicode_buffer(subprocess.list2cmdline(command))
        if not create_process(command[0], commandline, None, None, False, 0x08000000,
                              None, str(cwd), ct.byref(startup), ct.byref(process)):
            raise ct.WinError(ct.get_last_error())
        close_handle(process.thread)
        try:
            if wait(process.process, 10_000) == 258:
                raise TimeoutError("The private-desktop dialog fixture did not exit")
            result = wt.DWORD()
            if not exit_code(process.process, ct.byref(result)):
                raise ct.WinError(ct.get_last_error())
            if result.value:
                report = cwd / "process.json"
                detail = report.read_text() if report.exists() else ""
                raise RuntimeError(f"{command[0]} exited with {result.value:#x}. {detail}")
        finally:
            if wait(process.process, 0) == 258:
                terminate(process.process, 1)
                wait(process.process, 2000)
            close_handle(process.process)


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool","cxx","cmake","ninja","out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    native, translated = out / "native", out / "translated"
    for directory in (native, translated):
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    report = translated / "process.json"
    report.unlink(missing_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    resource = source.with_suffix(".rc")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@rc /nologo /fo fixture.res "{resource}"\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map fixture.res kernel32.lib user32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    callback = re.search(r"\b_fixture_dialog@16\s+([0-9a-fA-F]{8})\b",
                         (out / "fixture.map").read_text())
    assert callback, "No authored callback address in fixture map"
    try:
        drive([str(fixture)], native)
    except DesktopUnavailable as error:
        print(f"Private desktop unavailable: {error}")
        return 77

    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, fixture, project, seeds=["--seed", "0x" + callback[1]])
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    drive([str(build / "recompiled_program.exe"),str(fixture),"--root",str(translated),
           "--allow-write","--report",str(report)], translated)
    words = lambda path: [x for x, in struct.iter_unpack("<I", path.read_bytes())]
    original = words(native / "record.bin")
    generated = words(translated / "record.bin")
    assert len(original)==len(generated), (len(original),len(generated))
    differences = [(i,hex(a),hex(b)) for i,(a,b) in enumerate(zip(original,generated)) if a!=b]
    assert not differences, differences
    evidence = json.loads(report.read_text())
    names = {"CreateDialogParamA","CreateDialogIndirectParamA","DialogBoxIndirectParamA","IsDialogMessageA","EndDialog"}
    dispatches = [row for row in evidence["api_dispatch_totals"] if row["symbol"] in names]
    assert {row["symbol"] for row in dispatches} == names, dispatches
    assert all(row["attempted"] == row["completed"] for row in dispatches), dispatches
    print(f"Original PE32 and translated x64 matched {len(original)} dialog records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
