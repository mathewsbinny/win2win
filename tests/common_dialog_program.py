"""Exercise common-dialog marshalling against PE32 Windows on isolated desktops."""
import argparse
import ctypes as ct
from ctypes import wintypes as wt
import json
from pathlib import Path
import struct
import subprocess
import time

from crt_case_program import refresh_project
from crt_program import visual_studio
from user32_messagebox_program import (
    DesktopUnavailable, ProcessInfo, StartupInfo, WNDENUMPROC, bind, caption, class_name,
    close_handle, create_process, dlg_item, enumerate_windows, exit_code, is_enabled, is_visible,
    post_message, private_desktop, terminate, user, wait, window_pid,
)
from winsock_program import run


enum_children = bind(user, "EnumChildWindows", wt.BOOL, wt.HWND, WNDENUMPROC, wt.LPARAM)
send_timeout = bind(user, "SendMessageTimeoutW", wt.LPARAM, wt.HWND, wt.UINT, wt.WPARAM,
                    wt.LPARAM, wt.UINT, wt.UINT, ct.POINTER(ct.c_size_t))


def drive(command, cwd, expected):
    with private_desktop() as (name, desktop):
        startup = StartupInfo(cb=ct.sizeof(StartupInfo), desktop=name)
        process = ProcessInfo()
        commandline = ct.create_unicode_buffer(subprocess.list2cmdline(command))
        if not create_process(command[0], commandline, None, None, False, 0x08000000,
                              None, str(cwd), ct.byref(startup), ct.byref(process)):
            raise ct.WinError(ct.get_last_error())
        close_handle(process.thread)
        seen = set()
        responded = set()
        failures = []

        @WNDENUMPROC
        def respond(hwnd, _):
            pid = wt.DWORD()
            window_pid(hwnd, ct.byref(pid))
            if pid.value != process.pid or not is_visible(hwnd):
                return True
            title = ct.create_unicode_buffer(128)
            if not caption(hwnd, title, len(title)):
                return True
            seen.add(title.value)
            if title.value not in expected or title.value in responded:
                return True
            chosen = expected[title.value]
            control = dlg_item(hwnd, 2 if chosen is False else 1)
            if not control or not is_enabled(control):
                return True
            if isinstance(chosen, Path):
                edits = []

                @WNDENUMPROC
                def edit(hwnd, _):
                    name = ct.create_unicode_buffer(64)
                    if class_name(hwnd, name, len(name)) and name.value == "Edit" and is_visible(hwnd):
                        edits.append(hwnd)
                    return True

                enum_children(hwnd, edit, 0)
                if not edits:
                    return True
                text = ct.create_unicode_buffer(str(chosen))
                result = ct.c_size_t()
                if not send_timeout(edits[-1], 0x000C, 0, ct.addressof(text), 2, 1000, ct.byref(result)):
                    failures.append(f"Could not set private dialog edit: {ct.get_last_error()}")
                    return True
            if not post_message(hwnd, 0x0111, 2 if chosen is False else 1, control):
                failures.append(f"Could not select private dialog button: {ct.get_last_error()}")
            responded.add(title.value)
            return True

        try:
            deadline = time.monotonic() + 25
            while wait(process.process, 25) == 258:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Private dialog did not exit. Seen {seen}, responded {responded}.")
                enumerate_windows(desktop, respond, 0)
                if failures:
                    raise RuntimeError(failures[0])
            result = wt.DWORD()
            if not exit_code(process.process, ct.byref(result)):
                raise ct.WinError(ct.get_last_error())
            report = cwd / "process.json"
            if result.value:
                raise RuntimeError(f"Fixture exited with {result.value:#x}. "
                                   f"{report.read_text() if report.exists() else ''}")
            if responded != expected.keys():
                raise RuntimeError(f"Expected {expected.keys()}, saw {seen}, answered {responded}")
        finally:
            if wait(process.process, 0) == 258:
                terminate(process.process, 1)
                wait(process.process, 2000)
            close_handle(process.process)


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    native, translated = out / "native", out / "translated"
    for directory in (native, translated):
        directory.mkdir(exist_ok=True, parents=True)
        (directory / "chosen.txt").write_text("Win2Win fixture")
        for name in ("common-dialog.bin", "chosen-path.bin", "process.json", "try-outside.txt"):
            (directory / name).unlink(missing_ok=True)
    outside = out / "outside.txt"
    outside.write_text("Outside declared fixture root")
    (translated / "try-outside.txt").touch()

    source = Path(__file__).resolve().with_suffix(".c")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-common-dialog-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib comdlg32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    expected = {"Win2Win choose": True, "Win2Win cancel": False, "Win2Win small buffer": True}
    try:
        drive([str(fixture)], native, expected | {"Win2Win choose": native / "chosen.txt",
                                                  "Win2Win small buffer": native / "chosen.txt"})
    except DesktopUnavailable as reason:
        print(f"Private Win32 desktop unavailable: {reason}")
        return 77

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = translated / "process.json"
    drive([str(build / "recompiled_program.exe"), str(fixture),
           "--root", str(translated), "--allow-write", "--report", str(report)],
          translated, expected | {"Win2Win outside": outside})
    host = struct.unpack("<22I", (native / "common-dialog.bin").read_bytes())
    guest = struct.unpack("<22I", (translated / "common-dialog.bin").read_bytes())
    assert host[:18] == guest[:18], (host, guest)
    assert host[:7] == (1, 0, 1, 1, 7, 1, 1), host
    assert host[8:18] == (0, 0, 0, 0, 1, 1, 0, 1, 0, 0x3003), host
    host_path = (native / "chosen-path.bin").read_bytes().split(b"\0")[0].decode("cp1252")
    guest_path = (translated / "chosen-path.bin").read_bytes().split(b"\0")[0].decode("cp1252")
    assert Path(host_path).resolve() == native / "chosen.txt", host_path
    assert guest_path == r"C:\Win2Win\chosen.txt", guest_path
    assert host[18] > guest[18] == len(guest_path) + 1, (host, guest)
    assert guest[19:] == (0, 0x3002, 0), guest
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    totals = {row["symbol"]: (row["attempted"], row["completed"])
              for row in evidence["api_dispatch_totals"]
              if row["dll"].lower() == "comdlg32.dll"}
    assert totals == {"GetOpenFileNameA": (5, 5), "CommDlgExtendedError": (5, 5)}, totals
    print("18 native/translated values matched. Path and required size translate to the guest root.")
    print("External selection was rejected without exposing its host path.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
