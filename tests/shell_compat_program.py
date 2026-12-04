"""Exercise Shell and Advapi32 guest layouts against native Windows x86."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from crt_program import visual_studio
from winsock_program import run


APIS = {
    "GetUserNameW", "GetCurrentHwProfileA",
    "ConvertStringSecurityDescriptorToSecurityDescriptorA", "SHGetFolderPathW",
    "SHGetSpecialFolderPathA", "SHCreateDirectoryExA",
}


def compare(args, workspace):
    source = Path(__file__).resolve().with_suffix(".c")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = workspace / "build-probe.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe '
        "/link /NODEFAULTLIB /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib advapi32.lib shell32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], workspace)
    fixture = workspace / "fixture.exe"
    native = workspace / "native"
    native.mkdir()
    run([str(fixture)], native)

    translated = workspace / "translated"
    translated.mkdir()
    (translated / "Windows").mkdir()
    project = workspace / "project"
    build = workspace / "build"
    report = Path(args.out).resolve() / "process.json"
    run([args.tool, "project", str(fixture), str(project)], workspace)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], workspace)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], workspace)
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--budget", "100000", "--report", str(report)], workspace)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and not evidence["exit_code"], evidence
    completed = {item["symbol"] for item in evidence["api_dispatch_totals"] if item["completed"]}
    assert APIS <= completed, APIS - completed
    assert (native / "descriptor.bin").read_bytes() == (translated / "descriptor.bin").read_bytes()
    assert (native / "parent" / "child").is_dir()
    assert (translated / "parent" / "child").is_dir()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="shell-", dir=out) as temporary:
        compare(args, Path(temporary))
