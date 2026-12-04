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
    filters = {edge["to"] for edge in edges if edge["kind"] == "seh_filter_static"}
    assert len(filters) == 2, filters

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
    exe = build / "recompiled_program.exe"
    report = translated / "process.json"
    run([str(exe), str(fixture), "--root", str(translated), "--allow-write", "--report", str(report)], out)
    expected, actual = (struct.unpack("<33I", (path / "record.bin").read_bytes())
                        for path in (native, translated))
    assert expected == actual, [(i, hex(a), hex(b)) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    for name, count in (("RaiseException", 2), ("_except_handler3", 3)):
        calls = [item for item in result["api_dispatch_totals"] if item["symbol"] == name]
        assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == count, calls

    for mode, fault in (
        ("noncontinuable", "attempted to continue a noncontinuable exception"),
        ("execute-handler", "VC80 execute-handler requires guest unwind"),
        ("modified-context", "modified continuation context or registration chain"),
    ):
        folder = out / mode
        folder.mkdir(exist_ok=True)
        (folder / mode).touch()
        process = subprocess.run([str(exe), str(fixture), "--root", str(folder), "--allow-write"],
                                 capture_output=True, text=True, timeout=30)
        assert process.returncode == 2 and fault in process.stderr, (mode, process.stderr)
    print("Matched 33 native observations, three handler calls, and three explicit unsupported continuation faults.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
