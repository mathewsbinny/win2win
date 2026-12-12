"""Compare VC80 frame-based RaiseException in native PE32 and generated x64."""
import json
from pathlib import Path
import struct
import subprocess

from crt_case_program import fixture_options, installed_vc80, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n_except_handler3\n", encoding="ascii")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:crt.def /machine:x86 /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB /MANIFEST:EMBED '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib libcmt.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    cfg = out / "cfg.json"
    run([args.tool, "cfg", str(fixture), str(cfg)], out)
    edges = json.loads(cfg.read_text())["edges"]
    targets = {kind: {edge["to"] for edge in edges if edge["kind"] == kind}
               for kind in ("seh_filter_static", "seh_handler_static", "seh_finally_static")}
    assert list(map(len, targets.values())) == [3, 3, 1], targets

    native = out / "native"
    translated = out / "translated"
    for folder in (native, translated):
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
    exe = build / f"{fixture.stem} Recompiled.exe"
    report = translated / "process.json"
    run([str(exe), str(fixture), "--root", str(translated), "--allow-write", "--report", str(report)], out)
    expected_bytes, actual_bytes = ((path / "record.bin").read_bytes() for path in (native, translated))
    assert len(expected_bytes) % 4 == 0 and len(expected_bytes) == len(actual_bytes)
    expected, actual = (struct.unpack(f"<{len(data)//4}I", data) for data in (expected_bytes, actual_bytes))
    assert expected == actual, [(i, hex(a), hex(b)) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    # The two registrations must see the same complete integer/control context.
    # Raw stack and API addresses differ between WOW64 and the guest.
    assert expected[0] == 0x1234 and expected[11] == 0x4321, expected
    assert (expected[10], expected[21], expected[22]) == (1, 1, 0xa1), expected
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    for name, count in (("RaiseException", 3), ("_except_handler3", 4)):
        calls = [item for item in result["api_dispatch_totals"] if item["symbol"] == name]
        assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == count, calls

    execute_native, execute_translated = (out / "execute-handler-native", out / "execute-handler-translated")
    for folder in (execute_native, execute_translated):
        folder.mkdir(exist_ok=True)
        (folder / "execute-handler").touch()
        (folder / "record.bin").unlink(missing_ok=True)
    native_process = subprocess.run([str(fixture)], cwd=execute_native, timeout=30)
    translated_process = subprocess.run(
        [str(exe), str(fixture), "--root", str(execute_translated), "--allow-write"],
        cwd=execute_translated, capture_output=True, text=True, timeout=30)
    assert native_process.returncode == translated_process.returncode == 0, translated_process.stderr
    assert (execute_native / "record.bin").read_bytes() == (execute_translated / "record.bin").read_bytes()

    for mode, fault in (
        ("noncontinuable", "attempted to continue a noncontinuable exception"),
        ("modified-context", "modified continuation context or registration chain"),
    ):
        folder = out / mode
        folder.mkdir(exist_ok=True)
        (folder / mode).touch()
        process = subprocess.run([str(exe), str(fixture), "--root", str(folder), "--allow-write"],
                                 capture_output=True, text=True, timeout=30)
        assert process.returncode == 2 and fault in process.stderr, (mode, process.stderr)
    print(f"Matched {len(expected)} native observations including handler order, saved registers across filters, Handler3 recovery, and two explicit continuation faults.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
