"""Compare VC80 fatal-call diagnostics, callbacks and exit codes with translated x64."""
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
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    symbols = ["_purecall", "_set_purecall_handler", "_amsg_exit", "__set_app_type", "_onexit"]
    (out / "crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n" + "\n".join(symbols) + "\n")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /machine:x86 /def:crt.def /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /Brepro /NODEFAULTLIB /MANIFEST:EMBED '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib\n",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)

    native = out / "native"
    translated = out / "translated"
    native.mkdir(exist_ok=True)
    translated.mkdir(exist_ok=True)
    codes = (2, 8, 9, 10, 16, 17, 18, 19, 24, 25, 26, 27, 28, 30, 31, 32, 33, 34,
             120, 121, 122, 252, 255, -1, 1000)
    for mode in ("handler", "no-handler", *codes):
        for directory in (native, translated):
            for name in ("no-handler", "code.bin"):
                (directory / name).unlink(missing_ok=True)
            if isinstance(mode, int):
                (directory / "code.bin").write_bytes(struct.pack("<i", mode))
            elif mode == "no-handler":
                (directory / mode).touch()
        reference = subprocess.run([str(fixture)], cwd=native, capture_output=True, timeout=15)
        report = translated / f"{mode}.json"
        observed = subprocess.run([
            str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
            "--report", str(report),
        ], cwd=translated, capture_output=True, timeout=15)
        report_text = report.read_bytes().rstrip(b"\n")
        newline = b"\r\n" if observed.stdout.endswith(b"\r\n") else b"\n"
        report_line = report_text + newline
        assert observed.stdout.endswith(report_line), (mode, observed)
        guest_stdout = observed.stdout[:-len(report_line)]
        assert (reference.returncode, reference.stdout, reference.stderr) == (
            observed.returncode, guest_stdout, observed.stderr), (mode, reference, observed)
        evidence = json.loads(report.read_text())
        assert evidence["exited"]
        symbol = "_amsg_exit" if isinstance(mode, int) else "_purecall"
        totals = {entry["symbol"]: entry for entry in evidence["api_dispatch_totals"]}
        assert totals[symbol]["attempted"] == totals[symbol]["completed"] == 1
        assert totals["_set_purecall_handler"]["completed"] == (3 if mode == "no-handler" else 2)
        assert guest_stdout == (b"h" if mode == "handler" else b"")
    print(f"{len(codes)+2} VC80 termination cases matched native PE32.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
