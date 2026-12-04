"""Compare original PE32 VC80 exception objects and fatal exits with Win2Win x64."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from crt_case_program import refresh_project, installed_vc80
from crt_program import visual_studio
from winsock_program import run


def build(args, out, source, version):
    out.mkdir(parents=True, exist_ok=True)
    vs = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vs}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- /DVC80_CRT_VERSION=\\"{version}\\" '
        f'"{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /MANIFEST:EMBED /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib\n"
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    target = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(target), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(target), "--target", "recompiled_program", "--parallel", "3"], out)
    return fixture, target / "recompiled_program.exe"


def translated(binary, fixture, root, report, *args):
    return [str(binary), str(fixture), "--root", str(root), "--allow-write",
            "--report", str(report), *args]


def verify_dispatch(path, symbols, code):
    trace = json.loads(path.read_text())
    assert (trace["exited"], trace["exit_code"]) == (True, code), trace
    counts = {row["symbol"]: row for row in trace["api_dispatch_totals"]
              if row["dll"].lower() == "msvcr80.dll" and row["symbol"] in symbols}
    assert set(counts) == symbols and all(
        row["completed"] == row["attempted"] and row["completed"] > 0
        for row in counts.values()), counts


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    version = installed_vc80()
    if not version:
        return 77
    source = Path(__file__).resolve()
    out = Path(args.out).resolve()
    native, guest = (out / mode for mode in ("native", "translated"))
    for directory in (native, guest):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    fixture, binary = build(args, out / "exception", source.with_suffix(".c"), version)
    run([str(fixture)], native)
    report = guest / "exception.json"
    run(translated(binary, fixture, guest, report), guest)
    reference, observed = [struct.unpack("<27I", (d / "record.bin").read_bytes()) for d in (native, guest)]
    assert reference == observed == (1,) * 27, (reference, observed)
    verify_dispatch(report, {
        "??0exception@std@@QAE@XZ", "??0exception@std@@QAE@ABQBD@Z",
        "??0exception@std@@QAE@ABQBDH@Z", "??0exception@std@@QAE@ABV01@@Z",
        "??1exception@std@@UAE@XZ", "?what@exception@std@@UBEPBDXZ",
        "?_type_info_dtor_internal_method@type_info@@QAEXXZ",
    }, 0)

    fixture, binary = build(args, out / "terminate", source.with_name("vc80_terminate_program.c"), version)
    message = (b"\r\nThis application has requested the Runtime to terminate it in an unusual way.\n"
               b"Please contact the application's support team for more information.\r\n")
    for mode, code, stdout, stderr in [
        ("d", 3, b"a", message),
        ("r", 3, b"ar", message),
        ("x", 42, b"ax", b""),
        ("c", 3, b"a", message),
    ]:
        reference = subprocess.run([str(fixture), "~" + mode + "!"], cwd=native,
                                   capture_output=True, timeout=20)
        report = guest / f"terminate-{mode}.json"
        result = subprocess.run(
            translated(binary, fixture, guest, report, "--command-line", "fixture.exe ~" + mode),
            cwd=guest, capture_output=True, timeout=20,
        )
        assert (reference.returncode, reference.stdout, reference.stderr) == (code, stdout, stderr), reference
        assert (result.returncode, result.stdout[:len(stdout)], result.stderr) == (code, stdout, stderr), result
        assert json.loads(result.stdout[len(stdout):]) == json.loads(report.read_text()), result
        symbols = {"?terminate@@YAXXZ"}
        if mode != "d":
            symbols.add("?set_terminate@@YAP6AXXZP6AXXZ@Z")
        verify_dispatch(report, symbols, code)
    print("Matched 27 native VC80 object/thiscall checks and 4 terminate process outcomes.")


if __name__ == "__main__":
    raise SystemExit(main())
