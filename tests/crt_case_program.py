"""Compare 32-bit MSVCR80 casing with an x64 build of the same fixture."""
import argparse
from hashlib import sha256
import json
import msvcrt
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from crt_program import visual_studio
from winsock_program import run


FUNCTIONS = {
    "_stricmp", "_strnicmp", "_wcsicmp", "_wcsnicmp",
    "_strlwr", "_strupr", "_wcslwr", "_wcsupr",
}
EXPECTED = (
    2, -25, 1, -25, -32, -32, 65534, 0, 0, 1, 1, 1, 196, 937, 1, 55296,
    127, 6, -1, 1, 1, 3, 1, 97, -25, 65534, -1, -97, 0, 0, 0, 0,
)


def installed_vc80(library="msvcr80.dll"):
    root = Path(os.environ["WINDIR"]) / "WinSxS"
    pattern = re.compile(r"x86_microsoft\.vc80\.crt_1fc8b3b9a1e18e3b_(\d+(?:\.\d+){3})_none_\w+")
    versions = []
    for path in root.glob("x86_microsoft.vc80.crt_*"):
        match = pattern.fullmatch(path.name)
        if match and (path / library).is_file():
            versions.append(tuple(map(int, match[1].split("."))))
    if versions:
        return ".".join(map(str, max(versions)))
    return None


def fixture_options():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    return parser.parse_args()

def refresh_project(tool, fixture, project, *, seeds=()):
    # Regenerate from the current lifter and exact PE32 on every run.
    with TemporaryDirectory(prefix="crt-project-", dir=project.parent) as temporary:
        generated = Path(temporary) / "project"
        run([tool, "project", str(fixture), str(generated), *seeds], project.parent)
        manifest = json.loads((generated / "manifest.json").read_text())
        if manifest["sha256"] != sha256(fixture.read_bytes()).hexdigest():
            raise RuntimeError("Generated project is bound to a different PE32")
        project.mkdir(exist_ok=True)
        generated_files = {path.name: path for path in generated.iterdir()}
        for name, current in generated_files.items():
            previous = project / name
            if not previous.is_file() or current.read_bytes() != previous.read_bytes():
                current.replace(previous)
        for stale in project.glob("code_page_*.cpp"):
            if stale.name not in generated_files:
                stale.unlink()


def compare_fixture(args, source, functions, expected_record, compare_records=None, *, data_symbols=(), library="msvcr80.dll"):
    version = installed_vc80(library)
    if not version:
        print("The requested x86 Visual C++ 2005 side-by-side library is unavailable.")
        return 77
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    # One invocation at a time owns the native records and incremental tree.
    with (out / "fixture.lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        return compare_in_workspace(args, source, functions, expected_record, version, out, compare_records, data_symbols, library)


def compare_in_workspace(args, source, functions, expected_record, version, out, compare_records, data_symbols, library):
    native_root = out / "native"
    translated_root = out / "translated"
    native_root.mkdir(exist_ok=True)
    translated_root.mkdir(exist_ok=True)
    expected_path = native_root / "record.bin"
    report = translated_root / "process.json"
    result = translated_root / "record.bin"
    for prior in (expected_path, report, result):
        prior.unlink(missing_ok=True)
    exports = sorted(functions) + [f"{name} DATA" for name in sorted(data_symbols)]
    (out / "crt.def").write_text(f"LIBRARY {library}\nEXPORTS\n" + "\n".join(exports) + "\n")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /machine:x86 /def:crt.def /out:crt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /Brepro /INCREMENTAL:NO /NODEFAULTLIB /MANIFEST:EMBED '
        "/ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib crt.lib\n",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    subprocess.run([str(fixture)], cwd=native_root, capture_output=True, timeout=30, check=True)
    expected = expected_path.read_bytes()
    if expected_record is not None:
        assert expected == expected_record, expected.hex()


    project = out / "project"
    refresh_project(args.tool, fixture, project)
    cmake, cxx, ninja = (Path(shutil.which(exe) or exe).resolve()
                         for exe in (args.cmake, args.cxx, args.ninja))
    output_name = "recompiled_program"
    settings = (source.parents[1], cmake, cxx, ninja, output_name)
    build_key = sha256(json.dumps(tuple(map(str, settings))).encode()).hexdigest()[:16]
    build = out / "build" / build_key
    if not (build / "build.ninja").is_file():
        run([str(cmake), "-S", str(project), "-B", str(build), "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
             f"-DWIN2WIN_OUTPUT_NAME={output_name}",
             f"-DCMAKE_CXX_COMPILER={cxx}",
             f"-DCMAKE_MAKE_PROGRAM={ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([str(cmake), "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    run([str(build / f"{output_name}.exe"), str(fixture), "--root", str(translated_root),
         "--allow-write", "--report", str(report)], out)
    observed = result.read_bytes()
    if compare_records is None:
        assert observed == expected, (observed.hex(), expected.hex())
    else:
        compare_records(expected, observed)
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    completed = {entry["symbol"] for entry in evidence["api_dispatch_totals"]
                 if entry["dll"] == library and entry["completed"]}
    assert completed == functions, completed
    if compare_records is None:
        print(f"{Path(library).stem.upper()} {version} and translated x64 produced identical records.")
    else:
        print(f"{Path(library).stem.upper()} {version} and translated x64 passed the fixture comparison.")
    return 0


def main():
    return compare_fixture(
        fixture_options(), Path(__file__).resolve().with_suffix(".c"),
        FUNCTIONS, struct.pack("<32i", *EXPECTED),
    )

if __name__ == "__main__":
    raise SystemExit(main())
