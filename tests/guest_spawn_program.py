"""Compare a native PE32 parent and child with authorized Win2Win child launch."""
import json
from pathlib import Path
import shutil
import struct

from crt_case_program import fixture_options, installed_vc80, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve().with_suffix(".c")
    child_source = source.with_name("guest_spawn_child.c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n_spawnv\n_errno\n", encoding="ascii")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:crt.def /machine:x86 /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{child_source}" /Fe:child.exe /link '
        "/NODEFAULTLIB /Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:parent.exe /link /NODEFAULTLIB /MANIFEST:EMBED /Brepro '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)

    names = ("native", "translated", "scope", "unconfigured", "mismatched", "readonly")
    native, translated, scope, unconfigured, mismatched, readonly = (out / name for name in names)
    for name in names:
        folder = out / name
        folder.mkdir(exist_ok=True)
        for filename in ("parent-results.bin", "child-command.bin"):
            (folder / filename).unlink(missing_ok=True)
        shutil.copyfile(out / "child.exe", folder / "child.exe")
    run([str(out / "parent.exe")], native)

    def build(name):
        project = out / f"project-{name}"
        refresh_project(args.tool, out / f"{name}.exe", project)
        build_dir = project / "build"
        run([args.cmake, "-S", str(project), "-B", str(build_dir), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
        run([args.cmake, "--build", str(build_dir), "--target", "recompiled_program", "--parallel", "3"], out)
        return str(build_dir / "recompiled_program.exe")

    parent, child = build("parent"), build("child")
    execute = [parent, str(out / "parent.exe"), "--wait-budget-ms", "5000", "--root"]
    registration = ["--guest-child", "child.exe", child]
    report = translated / "process.json"
    run(execute + [str(translated), "--allow-write", "--report", str(report)] + registration, out)
    expected_results = struct.pack("<4I", 0x12345678, 91, 0xFFFFFFFF, 2)
    expected_command = b'alias.exe plain alpha beta "quoted two"  x\\y'
    for folder in (native, translated):
        assert (folder / "parent-results.bin").read_bytes() == expected_results
        assert (folder / "child-command.bin").read_bytes() == expected_command
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    calls = [row for row in result["api_dispatch_totals"] if row["symbol"] == "_spawnv"]
    assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == 2, calls
    (scope / "scope.flag").touch()
    run(execute + [str(scope), "--allow-write"] + registration, out)
    for folder, extra in (
        (unconfigured, []),
        (mismatched, ["--guest-child", "child.exe", parent]),
        (readonly, registration),
    ):
        (folder / f"{folder.name}.flag").touch()
        run(execute + [str(folder)] + extra, out)
        assert not (folder / "child-command.bin").exists()
    print("Matched native command-line bytes, full exit status, errno preservation, and missing-file error.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
