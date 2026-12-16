"""Compare synchronous named-pipe APIs through an original PE32 fixture."""
import ctypes
import json
from pathlib import Path
import secrets
import struct
import subprocess

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def verify_isolation(executable, fixture, workspace):
    """A physical host pipe with a guest-supplied name cannot be opened."""
    root = workspace / "isolation"
    root.mkdir(exist_ok=True)
    name = r"\\.\pipe\Win2Win-NamedPipe-HostOnly-" + secrets.token_hex(16)
    (root / "external-case").write_bytes(name.encode("ascii"))
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateNamedPipeW
    create.argtypes = [ctypes.c_wchar_p, *[ctypes.c_uint32] * 6, ctypes.c_void_p]
    create.restype = ctypes.c_void_p
    close = kernel.CloseHandle
    close.argtypes = [ctypes.c_void_p]
    native = create(name, 0x80002, 1, 1, 4096, 4096, 0, None)
    assert native != ctypes.c_void_p(-1).value, ctypes.get_last_error()
    try:
        # The control shows the original PE32 can access the existing host pipe.
        native_run = subprocess.run([str(fixture)], cwd=root, capture_output=True, timeout=10)
        assert native_run.returncode == 20, native_run
    finally:
        close(native)
    native = create(name, 0x80002, 1, 1, 4096, 4096, 0, None)
    assert native != ctypes.c_void_p(-1).value, ctypes.get_last_error()
    try:
        run([str(executable), str(fixture), "--root", str(root),
             "--report", str(root / "process.json")], root)
    finally:
        close(native)


def main():
    args = fixture_options()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    compiler = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{compiler}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe '
        "/link /NODEFAULTLIB /Brepro /INCREMENTAL:NO /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native = out / "native"
    native.mkdir(exist_ok=True)
    subprocess.run([str(fixture)], cwd=native, capture_output=True, timeout=10, check=True)
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", "-DWIN2WIN_OUTPUT_NAME=recompiled_program"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)

    executable = build / "recompiled_program.exe"
    translated = out / "translated"
    translated.mkdir(exist_ok=True)
    report = translated / "process.json"
    run([str(executable), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], translated)
    native_bytes = (native / "record.bin").read_bytes()
    translated_bytes = (translated / "record.bin").read_bytes()
    unpack = lambda data: tuple(value[0] for value in struct.iter_unpack("<I", data))
    assert native_bytes == translated_bytes, (unpack(native_bytes), unpack(translated_bytes))
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    entries = {row["symbol"]: row for row in evidence["api_dispatch_totals"]}
    for symbol, count in {"CreateNamedPipeA": 2, "ConnectNamedPipe": 7}.items():
        assert entries[symbol]["attempted"] == entries[symbol]["completed"] == count, entries[symbol]
    workers = out / "workers"
    workers.mkdir(exist_ok=True)
    run([str(executable), str(fixture), "--root", str(workers), "--allow-write",
         "--multithreaded", "--play", "--report", str(workers / "process.json")], workers)
    worker_bytes = (workers / "record.bin").read_bytes()
    assert native_bytes == worker_bytes, (unpack(native_bytes), unpack(worker_bytes))
    worker_report = json.loads((workers / "process.json").read_text())
    assert worker_report["exited"] and worker_report["exit_code"] == 0, worker_report
    verify_isolation(executable, fixture, out)
    print(f"Matched {len(native_bytes)//4} native and translated records plus host namespace isolation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
