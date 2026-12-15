"""Compare repeated real x86 stack overflow and guard repair with VC80."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, installed_vc80, refresh_project
from crt_program import visual_studio
from winsock_program import run


def observations(folder):
    return tuple(row[0] for row in struct.iter_unpack("<I", (folder / "record.bin").read_bytes()))


def check_reference(reference):
    assert len(reference) == 27 and reference[0] == 1, reference
    for start in (1, 14):
        chunk = reference[start:start + 13]
        assert chunk[:7] == (0xC00000FD, 0, 2, 1, 1, 1, 1), chunk
        assert chunk[7] < 1024, chunk  # The faulting PC is inside descend.
        assert chunk[8:] == (0xC00000FD, 1, 0, 1, 1), chunk


def main():
    args = fixture_options()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n_except_handler4_common\n_resetstkoflw\n", encoding="ascii")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:crt.def /machine:x86 /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB /MANIFEST:EMBED '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /STACK:1048576,4096 kernel32.lib crt.lib libcmt.lib libvcruntime.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native, translated, scope = (out / folder for folder in ("native", "translated", "scope"))
    for folder in (native, translated, scope):
        folder.mkdir(exist_ok=True)
        (folder / "record.bin").unlink(missing_ok=True)
    run([str(fixture)], native)

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = translated / "process.json"
    execute = [str(build / f"{fixture.stem} Recompiled.exe"), str(fixture), "--allow-write", "--root"]
    run(execute + [str(translated), "--report", str(report)], out)
    reference = observations(native)
    check_reference(reference)
    assert observations(translated) == reference, (reference, observations(translated))
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    calls = {row["symbol"]: row for row in result["api_dispatch_totals"]}
    assert "RaiseException" not in calls
    for api in ("_resetstkoflw", "_except_handler4_common"):
        assert calls[api]["attempted"] == calls[api]["completed"] == 2, calls
    (scope / "scope.flag").touch()
    run(execute + [str(scope)], out)
    first, second = reference[1:14], reference[14:27]
    assert observations(scope) == (1,) + first[:8] + (1,) + first[8:] + second[:8] + (1,) + second[8:]
    host_main = out / "host-main"
    host_main.mkdir(exist_ok=True)
    (host_main / "record.bin").unlink(missing_ok=True)
    run(execute[:-1] + ["--multithreaded", "--root", str(host_main)], out)
    assert observations(host_main) == reference

    native_worker = out / "native-worker"
    native_worker.mkdir(exist_ok=True)
    (native_worker / "record.bin").unlink(missing_ok=True)
    (native_worker / "worker.flag").touch()
    run([str(fixture)], native_worker)
    worker_reference = observations(native_worker)
    check_reference(worker_reference)
    for mode, options in (("cooperative-worker", []), ("host-worker", ["--multithreaded"])):
        folder = out / mode
        folder.mkdir(exist_ok=True)
        (folder / "record.bin").unlink(missing_ok=True)
        (folder / "worker.flag").touch()
        run(execute[:-1] + [*options, "--root", str(folder)], out)
        assert observations(folder) == worker_reference, mode
    print("Matched native stack recovery on the main thread and worker in both execution modes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
