"""Verify VC80 _popen with an authored PE32 command processor and generated runners."""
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
    command_source = source.with_name("guest_popen_command.c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    exports = ("_popen", "_pclose", "_errno", "_putenv", "getenv", "fread", "fwrite", "feof", "ferror")
    (out / "crt.def").write_text("LIBRARY msvcr80.dll\nEXPORTS\n" + "\n".join(exports) + "\n", encoding="ascii")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:crt.def /machine:x86 /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{command_source}" /Fe:command.exe /link '
        "/NODEFAULTLIB /Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:parent.exe /link /NODEFAULTLIB /MANIFEST:EMBED /Brepro '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)

    names = ("native", "translated", "unregistered", "timeout")
    native, translated, unregistered, timeout = (out / name for name in names)
    for name in names:
        folder = out / name
        folder.mkdir(exist_ok=True)
        for filename in ("record.bin", "received.bin", "command-tail.bin", "translated.flag"):
            (folder / filename).unlink(missing_ok=True)
        shutil.copyfile(out / "command.exe", folder / "command.exe")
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

    parent, command = build("parent"), build("command")
    execute = [parent, str(out / "parent.exe"), "--allow-write", "--root"]
    pin = ["--guest-command-processor", "command.exe", command]
    for folder in (translated, unregistered, timeout):
        (folder / "translated.flag").touch()
    report = translated / "process.json"
    run(execute + [str(translated), "--wait-budget-ms", "5000", "--report", str(report)] + pin, out)
    expected = ((19, 6, 97, 13, 10, 98, 26, 122, 1, 0, 0x12345678) +
                (19, 3, 97, 10, 98, 1, 0, 0x12345678) * 2 +
                (8, 0x01020304))
    for folder in (native, translated):
        observations = tuple(item[0] for item in struct.iter_unpack("<I", (folder / "record.bin").read_bytes()))
        assert observations == expected, observations
        assert (folder / "received.bin").read_bytes() == b"1\r\n2\r\r\n3\x1a4"
        assert (folder / "command-tail.bin").read_bytes() == b' /c rem guest-read "marker value"'
    process = json.loads(report.read_text())
    assert process["exited"] and process["exit_code"] == 0
    calls = {row["symbol"]: row for row in process["api_dispatch_totals"]}
    for entry in ("_popen", "_pclose"):
        assert calls[entry]["attempted"] == calls[entry]["completed"] == 5, calls
    (unregistered / "unregistered.flag").touch()
    run(execute + [str(unregistered)], out)
    assert not (unregistered / "command-tail.bin").exists()
    (timeout / "timeout.flag").touch()
    run(execute + [str(timeout), "--wait-budget-ms", "500"] + pin, out)
    assert not (timeout / "command-tail.bin").exists()
    print("Matched 29 native observations, exact pipe payloads and command bytes, EOF, and full child statuses.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
