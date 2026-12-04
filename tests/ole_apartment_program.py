"""Compare a cross-apartment HGLOBAL IStream proxy with native PE32 Windows COM."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe /link '
        "/Brepro /NODEFAULTLIB /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib ole32.lib uuid.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native, translated = (out / folder for folder in ("native", "translated"))
    for directory in (native, translated):
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    run([str(fixture)], native)
    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)
    report = translated / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    reference, actual = [tuple(x[0] for x in struct.iter_unpack("<I", (path / "record.bin").read_bytes()))
                         for path in (native, translated)]
    assert reference == actual, [(i, hex(a), hex(b))
                                for i,(a,b) in enumerate(zip(reference,actual,strict=True)) if a!=b]
    trace = json.loads(report.read_text())
    assert trace["exited"] and trace["exit_code"] == 0, trace
    counts = {row["symbol"]: row for row in trace["api_dispatch_totals"] if row["dll"] == "ole32.dll"}
    for symbol, calls in (("CoMarshalInterThreadInterfaceInStream",4),("CoGetInterfaceAndReleaseStream",3),
                          ("CoReleaseMarshalData",1),("CoSetProxyBlanket",3),("CoWaitForMultipleHandles",1)):
        assert counts[symbol]["attempted"] == counts[symbol]["completed"] == calls, counts[symbol]
    stream_methods = [row for row in trace["recent_transfers"]
                      if row["api"] in ("ole32.dll!HGlobalStream::Read","ole32.dll!HGlobalStream::Write")]
    assert stream_methods and all(row["thread_id"] != 1 for row in stream_methods), stream_methods

    reject = out / "reject-identity"
    reject.mkdir(exist_ok=True)
    (reject / "reject-identity").touch()
    rejection_report = reject / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(reject),
         "--allow-write", "--report", str(rejection_report)], reject)
    rejection = json.loads(rejection_report.read_text())
    assert rejection["exited"] and rejection["exit_code"] == 0, rejection
    refused = [row for row in rejection["api_dispatch_totals"]
               if row["dll"] == "ole32.dll" and row["symbol"] == "CoSetProxyBlanket"]
    assert len(refused) == 1 and refused[0]["completed"] == refused[0]["attempted"] == 4, refused
    assert (reject / "record.bin").read_bytes() == (native / "record.bin").read_bytes()

    reverse_native, reverse_guest = (out / name for name in ("reverse-native", "reverse-guest"))
    for directory in (reverse_native, reverse_guest):
        directory.mkdir(exist_ok=True)
        (directory / "reverse-apartment").touch()
        (directory / "record.bin").unlink(missing_ok=True)
    run([str(fixture)], reverse_native)
    reverse_report = reverse_guest / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(reverse_guest),
         "--allow-write", "--report", str(reverse_report)], reverse_guest)
    expected_reverse = struct.pack("<9I", 0,0,0,0,0,4,0,0,0x99887766)
    assert (reverse_native / "record.bin").read_bytes() == (reverse_guest / "record.bin").read_bytes() == expected_reverse
    reverse_trace = json.loads(reverse_report.read_text())
    assert reverse_trace["exited"] and reverse_trace["exit_code"] == 0, reverse_trace
    transfer = reverse_trace["recent_transfers"]
    assert any(row["api"] == "ole32.dll!ApartmentStream::Write" and row["thread_id"] != 1 for row in transfer), transfer
    assert any(row["api"] == "ole32.dll!HGlobalStream::Write" and row["thread_id"] == 1 for row in transfer), transfer
    print(f"Matched {len(reference)} native HGLOBAL apartment observations; IStream ran on the owner worker.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
