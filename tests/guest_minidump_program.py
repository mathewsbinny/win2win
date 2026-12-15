"""Validate every stream of a guest-only MiniDumpNormal snapshot."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def dump_facts(folder, fixture, translated):
    dump = (folder / "capture.dmp").read_bytes()
    image_base, image_size, thread_id, process_id, marker = struct.unpack("<5I", (folder / "facts.bin").read_bytes())
    signature, version, streams, directory, _, _, flags = struct.unpack_from("<IIIIIIQ", dump)
    assert signature == 0x504D444D and version & 0xFFFF == 0xA793 and not flags & 2
    entries = {kind: (offset, size) for kind, size, offset in
               struct.iter_unpack("<III", dump[directory:directory + streams * 12])}
    assert {3, 4, 5, 7, 15} <= entries.keys()
    if translated:
        assert flags == 0 and streams == 5 and len(dump) < 1024 * 1024 + 4096
    for offset, size in entries.values():
        assert offset + size <= len(dump)

    system, system_size = entries[7]
    assert system_size >= 56 and struct.unpack_from("<H", dump, system)[0] == 0
    assert dump[system + 6] > 0 and struct.unpack_from("<I", dump, system + 20)[0] == 2
    if translated:
        assert dump[system + 6] == 1
    misc, misc_size = entries[15]
    size, misc_flags, captured_pid = struct.unpack_from("<III", dump, misc)
    assert 24 <= size <= misc_size and misc_flags & 1 and captured_pid == process_id

    modules, _ = entries[4]
    module_count = struct.unpack_from("<I", dump, modules)[0]
    module_rows = [modules + 4 + index * 108 for index in range(module_count)]
    module, = [row for row in module_rows if struct.unpack_from("<Q", dump, row)[0] == image_base]
    dumped_size, checksum, timestamp, name_rva = struct.unpack_from("<4I", dump, module + 8)
    name_length = struct.unpack_from("<I", dump, name_rva)[0]
    name = dump[name_rva + 4:name_rva + 4 + name_length].decode("utf-16-le")
    assert dumped_size == image_size and name.casefold().endswith("\\fixture.exe")
    cv_length, cv_rva = struct.unpack_from("<II", dump, module + 76)
    assert cv_length >= 25 and cv_rva + cv_length <= len(dump)
    cv = dump[cv_rva:cv_rva + cv_length]
    pe = fixture.read_bytes()
    rsds = pe.index(b"RSDS")
    pe_header = struct.unpack_from("<I", pe, 0x3C)[0]
    assert cv[:24] == pe[rsds:rsds + 24] and cv[24:].endswith(b"fixture.pdb\0")
    assert checksum == struct.unpack_from("<I", pe, pe_header + 88)[0]
    assert timestamp == struct.unpack_from("<I", pe, pe_header + 8)[0]
    if translated:
        assert module_count == 1 and name == "C:\\Win2Win\\fixture.exe" and cv[24:] == b"fixture.pdb\0"

    threads, _ = entries[3]
    thread_count = struct.unpack_from("<I", dump, threads)[0]
    thread_rows = [threads + 4 + index * 48 for index in range(thread_count)]
    thread, = [row for row in thread_rows if struct.unpack_from("<I", dump, row)[0] == thread_id]
    teb, stack, stack_size, stack_data, context_size, context = struct.unpack_from("<QQ4I", dump, thread + 16)
    assert teb and context_size >= 716 and context + context_size <= len(dump)
    assert struct.unpack_from("<I", dump, context)[0] & 0x10001 == 0x10001
    pc = struct.unpack_from("<I", dump, context + 0xB8)[0]
    sp = struct.unpack_from("<I", dump, context + 0xC4)[0]
    assert pc and stack <= sp < stack + stack_size and stack + stack_size > marker >= stack
    marker_bytes = struct.pack("<4I", 0x153BA965, 0x54445631, 0xF9EAB3C4, 0x7DC929DE)
    offset = stack_data + marker - stack
    assert dump[offset:offset + len(marker_bytes)] == marker_bytes

    memory, _ = entries[5]
    range_count = struct.unpack_from("<I", dump, memory)[0]
    ranges = [struct.unpack_from("<QII", dump, memory + 4 + index * 16) for index in range(range_count)]
    matching = [(start, size, data) for start, size, data in ranges if start <= marker < start + size]
    start, size, data = matching[0]
    assert data + size <= len(dump) and dump[data + marker - start:data + marker - start + 16] == marker_bytes
    if translated:
        assert thread_count == range_count == 1 and context_size == 716
        assert image_base <= pc < image_base + image_size and sp == stack
        assert (start, size, data) == (stack, stack_size, stack_data)


def main():
    args = fixture_options()
    source = Path(__file__).resolve().with_suffix(".c")
    reader = source.with_name("guest_minidump_reader.c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    script = out / "build-fixture.cmd"
    script.write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oy- /Oi- /Zi /Fd:fixture-obj.pdb /arch:IA32 /GS- "{source}" /Fe:fixture.exe '
        "/link /NODEFAULTLIB /DEBUG:FULL /INCREMENTAL:NO /PDB:fixture.pdb /Brepro /ENTRY:probe "
        "/SUBSYSTEM:CONSOLE kernel32.lib dbghelp.lib libcmt.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 "{reader}" /Fe:reader.exe /link kernel32.lib dbghelp.lib\n',
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(script)], out)
    fixture = out / "fixture.exe"
    native, translated, limited, readonly = (
        out / folder for folder in ("native", "translated", "limited", "readonly")
    )
    for folder in (native, translated, limited, readonly):
        folder.mkdir(exist_ok=True)
        (folder / "facts.bin").unlink(missing_ok=True)
        (folder / "capture.dmp").unlink(missing_ok=True)
    run([str(fixture)], native)

    project = out / "project"
    refresh_project(args.tool, fixture, project)
    build = project / "build"
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         "-DWIN2WIN_OUTPUT_NAME=recompiled_program",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    report = translated / "process.json"
    execute = [str(build / "recompiled_program.exe"), str(fixture), "--root"]
    run(execute + [str(translated), "--allow-write", "--report", str(report)], out)
    for folder in (native, translated):
        run([str(out / "reader.exe"), str(folder / "capture.dmp")], out)
        dump_facts(folder, fixture, folder == translated)
    result = json.loads(report.read_text())
    assert result["exited"] and result["exit_code"] == 0
    calls = [row for row in result["api_dispatch_totals"] if row["symbol"] == "MiniDumpWriteDump"]
    assert len(calls) == 1 and calls[0]["attempted"] == calls[0]["completed"] == 1, calls

    (limited / "scope.flag").touch()
    run(execute + [str(limited), "--allow-write"], out)
    assert (limited / "capture.dmp").read_bytes() == b"KEEP"
    (readonly / "readonly.flag").touch()
    run(execute + [str(readonly)], out)
    assert not (readonly / "capture.dmp").exists()
    print("Windows read each of the five guest minidump streams. Local stack, context, and module checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
