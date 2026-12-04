
"""Compare guest-local OLE apartment state and Automation data with Windows PE32."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from crt_program import visual_studio
from winsock_program import run


AUTOMATION = {"#2", "#6", "#8", "#9"}
COM = {"CoInitialize", "CoInitializeEx", "CoUninitialize"}


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_suffix(".c").resolve()
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "automation.def").write_text(
        "LIBRARY OLEAUT32.dll\nEXPORTS\n"
        "SysAllocString@4 @2 NONAME\nSysFreeString@4 @6 NONAME\n"
        "VariantInit@4 @8 NONAME\nVariantClear@4 @9 NONAME\n",
        encoding="ascii",
    )
    script = out / "build-oracle.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:automation.def /machine:x86 /out:automation_fixture.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib ole32.lib automation_fixture.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    image = out / "fixture.exe"
    run([str(image)], out)
    import_report = out / "imports.json"
    run([args.tool, "imports", str(image), str(import_report)], out)
    imports = json.loads(import_report.read_text(encoding="utf-8"))["imports"]
    report = out / "process.json"
    with TemporaryDirectory(prefix="ole-", dir=out) as temporary:
        project = Path(temporary) / "project"
        build = project / "build"
        run([args.tool, "project", str(image), str(project)], out)
        run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             f"-DCMAKE_CXX_COMPILER={args.cxx}",
             f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
        run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
        run([str(build / "recompiled_program.exe"), str(image), "--budget", "100000",
             "--report", str(report)], out)

    evidence = json.loads(report.read_text(encoding="utf-8"))
    assert evidence["exited"] and evidence["exit_code"] == 0, evidence
    for dll, symbols in (("oleaut32.dll", AUTOMATION), ("ole32.dll", COM)):
        assert {row["symbol"] for row in imports if row["dll"].lower() == dll
                and row["support"] == "function"} == symbols, imports
        completed = {row["symbol"] for row in evidence["api_dispatch_totals"]
                     if row["dll"].lower() == dll and row["completed"]}
        assert completed == symbols, completed
    print("Native PE32 and translated x64 passed OLE apartment and Automation conformance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
