"""Compare native PE32 and translated USER32 calls on a private desktop."""
import argparse
import contextlib
import ctypes as ct
from ctypes import wintypes as wt
import json
from pathlib import Path
import re
import subprocess
import time
import uuid

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


APIS = {"MessageBoxA", "MessageBeep"}
CAPTIONS = {"Win2Win owned", "Win2Win unowned", "Win2Win invalid owner"}
WNDENUMPROC = ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)


class StartupInfo(ct.Structure):
    _fields_ = [
        ("cb", wt.DWORD), ("reserved", wt.LPWSTR), ("desktop", wt.LPWSTR),
        ("title", wt.LPWSTR),
        *((name, wt.DWORD) for name in (
            "x", "y", "xsize", "ysize", "xcount", "ycount", "fill", "flags")),
        ("show", wt.WORD), ("reserved2_size", wt.WORD),
        ("reserved2", ct.POINTER(wt.BYTE)),
        *((name, wt.HANDLE) for name in ("stdin", "stdout", "stderr")),
    ]


class ProcessInfo(ct.Structure):
    _fields_ = [("process", wt.HANDLE), ("thread", wt.HANDLE),
                ("pid", wt.DWORD), ("tid", wt.DWORD)]


def bind(module, name, result, *args):
    function = getattr(module, name)
    function.restype = result
    function.argtypes = args
    return function


kernel = ct.WinDLL("kernel32", use_last_error=True)
user = ct.WinDLL("user32", use_last_error=True)
create_desktop = bind(user, "CreateDesktopW", wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR,
                      wt.LPVOID, wt.DWORD, wt.DWORD, wt.LPVOID)
close_desktop = bind(user, "CloseDesktop", wt.BOOL, wt.HANDLE)
get_desktop = bind(user, "GetThreadDesktop", wt.HANDLE, wt.DWORD)
set_desktop = bind(user, "SetThreadDesktop", wt.BOOL, wt.HANDLE)
enumerate_windows = bind(user, "EnumDesktopWindows", wt.BOOL, wt.HANDLE, WNDENUMPROC, wt.LPARAM)
window_pid = bind(user, "GetWindowThreadProcessId", wt.DWORD, wt.HWND, ct.POINTER(wt.DWORD))
is_visible = bind(user, "IsWindowVisible", wt.BOOL, wt.HWND)
caption = bind(user, "GetWindowTextW", ct.c_int, wt.HWND, wt.LPWSTR, ct.c_int)
class_name = bind(user, "GetClassNameW", ct.c_int, wt.HWND, wt.LPWSTR, ct.c_int)
dlg_item = bind(user, "GetDlgItem", wt.HWND, wt.HWND, ct.c_int)
get_window = bind(user, "GetWindow", wt.HWND, wt.HWND, wt.UINT)
is_enabled = bind(user, "IsWindowEnabled", wt.BOOL, wt.HWND)
post_message = bind(user, "PostMessageW", wt.BOOL, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
thread_id = bind(kernel, "GetCurrentThreadId", wt.DWORD)
close_handle = bind(kernel, "CloseHandle", wt.BOOL, wt.HANDLE)
wait = bind(kernel, "WaitForSingleObject", wt.DWORD, wt.HANDLE, wt.DWORD)
terminate = bind(kernel, "TerminateProcess", wt.BOOL, wt.HANDLE, wt.UINT)
exit_code = bind(kernel, "GetExitCodeProcess", wt.BOOL, wt.HANDLE, ct.POINTER(wt.DWORD))
create_process = bind(kernel, "CreateProcessW", wt.BOOL, wt.LPCWSTR, wt.LPWSTR, wt.LPVOID,
                      wt.LPVOID, wt.BOOL, wt.DWORD, wt.LPVOID, wt.LPCWSTR,
                      ct.POINTER(StartupInfo), ct.POINTER(ProcessInfo))


class DesktopUnavailable(RuntimeError):
    pass


@contextlib.contextmanager
def private_desktop():
    name = "Win2WinFixture-" + uuid.uuid4().hex
    previous = get_desktop(thread_id())
    desktop = create_desktop(name, None, None, 0, 0x10000000, None)  # GENERIC_ALL
    if not desktop:
        raise DesktopUnavailable(str(ct.WinError(ct.get_last_error())))
    try:
        if not set_desktop(desktop):
            raise DesktopUnavailable(str(ct.WinError(ct.get_last_error())))
        try:
            yield name, desktop
        finally:
            if not set_desktop(previous):
                raise ct.WinError(ct.get_last_error())
    finally:
        close_desktop(desktop)


def drive_fixture(command, cwd):
    with private_desktop() as (name, desktop):
        startup = StartupInfo(cb=ct.sizeof(StartupInfo), desktop=name)
        process = ProcessInfo()
        commandline = ct.create_unicode_buffer(subprocess.list2cmdline(command))
        if not create_process(command[0], commandline, None, None, False, 0x08000000,
                              None, str(cwd), ct.byref(startup), ct.byref(process)):
            raise ct.WinError(ct.get_last_error())
        close_handle(process.thread)
        presented = {}
        observed = set()
        posted = {}
        issues = []

        @WNDENUMPROC
        def respond(hwnd, _):
            pid = wt.DWORD()
            window_pid(hwnd, ct.byref(pid))
            if pid.value != process.pid or not is_visible(hwnd):
                return True
            buffer = ct.create_unicode_buffer(128)
            if not class_name(hwnd, buffer, len(buffer)) or buffer.value != "#32770":
                return True
            if not caption(hwnd, buffer, len(buffer)):
                return True
            title = buffer.value
            observed.add(title)
            if title not in CAPTIONS or time.monotonic() - posted.get(title, 0) < 0.25:
                return True
            owner = get_window(hwnd, 4)  # GW_OWNER
            presented.setdefault(title, (bool(owner), bool(owner and is_enabled(owner))))
            posted[title] = time.monotonic()
            if title == "Win2Win owned":
                button = dlg_item(hwnd, 7)  # IDNO
                if not button:
                    return True
                sent = post_message(hwnd, 0x0111, 7, button)  # WM_COMMAND
            else:
                sent = post_message(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            if not sent:
                issues.append(str(ct.WinError(ct.get_last_error())))
            return True

        try:
            deadline = time.monotonic() + 12
            while wait(process.process, 20) == 258:  # WAIT_TIMEOUT
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Modal fixture did not exit. Dialogs: {presented}, observed {observed}")
                enumerate_windows(desktop, respond, 0)
                if issues:
                    raise RuntimeError(issues[0])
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
        return presented


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(exist_ok=True, parents=True)
    native, translated = out / "native", out / "translated"
    for directory in (native, translated):
        directory.mkdir(exist_ok=True)
        (directory / "messagebox.bin").unlink(missing_ok=True)
    report = translated / "process.json"
    report.unlink(missing_ok=True)

    source = Path(__file__).resolve().with_suffix(".c")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-modal-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    callback = re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b",
                         (out / "fixture.map").read_text())
    if not callback:
        raise RuntimeError("Original fixture has no mapped window procedure")
    try:
        host_dialogs = drive_fixture([str(fixture)], native)
    except DesktopUnavailable as reason:
        print(f"Private Win32 desktop unavailable: {reason}")
        return 77
    assert host_dialogs == {"Win2Win owned": (True, False),
                            "Win2Win unowned": (False, False)}, host_dialogs

    project = out / "project"
    refresh_project(args.tool, fixture, project, seeds=["--seed", "0x" + callback[1]])
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    guest_dialogs = drive_fixture([str(build / "recompiled_program.exe"), str(fixture),
                                   "--root", str(translated), "--allow-write", "--report", str(report)],
                                  translated)
    assert guest_dialogs == host_dialogs, (guest_dialogs, host_dialogs)
    native_result = (native / "messagebox.bin").read_bytes()
    guest_result = (translated / "messagebox.bin").read_bytes()
    assert guest_result == native_result, (guest_result.hex(), native_result.hex())
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    totals = {row["symbol"]: (row["attempted"], row["completed"])
              for row in evidence["api_dispatch_totals"]
              if row["dll"].lower() == "user32.dll" and row["symbol"] in APIS}
    assert totals == {"MessageBoxA": (3, 3), "MessageBeep": (4, 4)}, totals
    print("Native and translated modal responses, owner state, beep return values and errors match.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
