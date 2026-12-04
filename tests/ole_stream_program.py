"""Compare native PE32 and generated x64 HGLOBAL IStream operations."""
import argparse
import json
from pathlib import Path
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    native = out / "native"
    translated = out / "translated"
    native.mkdir(exist_ok=True)
    translated.mkdir(exist_ok=True)
    for workspace in (native, translated):
        (workspace / "record.bin").unlink(missing_ok=True)

    source = Path(__file__).resolve().with_suffix(".c")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-oracle.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:SSE2 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib ole32.lib uuid.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    image = out / "fixture.exe"
    run([str(image)], native)
    imports = out / "imports.json"
    run([args.tool, "imports", str(image), str(imports)], out)
    expected_exports = {"CreateStreamOnHGlobal", "GetHGlobalFromStream"}
    supported = {row["symbol"] for row in json.loads(imports.read_text(encoding="utf-8"))["imports"]
                 if row["dll"].lower() == "ole32.dll" and row["support"] == "function"}
    assert expected_exports <= supported, supported

    project = out / "project"
    refresh_project(args.tool, image, project)
    build = project / "build"
    report = translated / "process.json"
    report.unlink(missing_ok=True)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    observed = (translated / "record.bin").read_bytes()
    expected = (native / "record.bin").read_bytes()
    words = lambda data: [word for word, in struct.iter_unpack("<I", data)]
    diff = [(i, hex(a), hex(b)) for i, (a, b) in enumerate(zip(words(expected), words(observed))) if a != b]
    assert len(expected) == len(observed) == 416 and not diff, diff
    evidence = json.loads(report.read_text(encoding="utf-8"))
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    completed = {row["symbol"]: row["completed"] for row in evidence["api_dispatch_totals"]
                 if row["dll"].lower() == "ole32.dll" and row["completed"]}
    assert expected_exports <= completed.keys(), completed
    print("Native PE32 and translated x64 matched 104 HGLOBAL stream records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
