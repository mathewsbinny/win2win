"""Compare Win32 wait status, last error, consumption, and COM output bytes."""
import json
from pathlib import Path
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


EXPECTED = {
    "same_wait_any": (0, 0x1234),
    "same_after_any": (258, 0x1234),
    "same_wait_all": (0xffffffff, 87),
    "same_after_all": (0, 87),
    "alias_wait_any": (1, 0x1234),
    "alias_after_any": (258, 0x1234),
    "com_wait_any": (0, 0),
    "com_wait_all": (0x80070057, 0xffffffff),
    "com_wait_timeout": (0x80010115, 258),
    "com_wait_invalid_handle": (0x80070006, 0xffffffff),
    "com_wait_empty": (0x80010120, 0),
    "mta_input_available": (0, 0),
    "mta_input_available_timeout": (0x80010115, 258),
    "mta_dispatch_window_messages": (0x80004021, 0x12345678),
    "mta_unknown_flag": (0x80070057, 0),
    "mta_rejected_wait_preserves_event": (0, 0x1234),
    "mta_apc_hresult": (0x80071234, 192),
    "mta_apc_observation": (0x1234, 0xa17),
    "mta_apc_zero_error": (0, 192),
    "mta_apc_zero_error_observation": (0, 0xa17),
    "mta_apc_high_error": (0x80000006, 192),
    "mta_apc_high_error_observation": (0x80000006, 0xa17),
    "worker_wait_any": (1, 0x1234),
    "worker_after_any": (258, 0x1234),
    "abandoned_wait_any": (129, 0x1234),
    "abandoned_release": (1, 0x1234),
    "abandoned_release_twice": (0, 288),
    "abandoned_wait_all": (128, 0x1234),
    "abandoned_event_consumed": (258, 0x1234),
    "abandoned_wait_all_release": (1, 0x1234),
    "com_abandoned_with_last_error": (0x80070005, 129),
    "com_abandoned_with_last_error_release": (1, 5),
    "com_abandoned_without_last_error": (0, 129),
    "com_abandoned_without_last_error_release": (1, 0),
    "sta_timeout_preserves_index": (0x80010115, 0x12345678),
    "sta_input_available": (0, 0),
    "sta_input_available_timeout": (0x80010115, 0x12345678),
    "sta_invalid_handle_preserves_index": (0x80010115, 0x12345678),
    "sta_dispatch_window_messages": (0x80004021, 0x12345678),
    "sta_unknown_flag": (0x80070057, 0),
    "sta_apc_hresult": (0, 192),
    "sta_apc_observation": (0x1234, 0xa17),
    "sta_abandoned_mutex": (0, 128),
    "sta_abandoned_mutex_release": (1, 0x1234),
    "worker_alias_wait_all": (0xffffffff, 87),
    "worker_alias_wait_all_preserves_event": (0, 87),
    "worker_alias_wait_any": (0, 87),
    "worker_alias_wait_any_preserves_event": (0, 87),
    "process_alias_wait_all": (0xffffffff, 87),
    "process_alias_wait_all_preserves_event": (0, 87),
}


def observe(root):
    rows = list(struct.iter_unpack("<II", (root / "record.bin").read_bytes()))
    return dict(zip(EXPECTED, rows, strict=True))


def main():
    args = fixture_options()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_suffix(".c").resolve()
    fixture = out / "fixture.exe"
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    command = out / "build-fixture.cmd"
    command.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe '
        "/link /Brepro /NODEFAULTLIB /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib ole32.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", str(command)], out)

    native = out / "native"
    native.mkdir(exist_ok=True)
    run([str(fixture)], native)
    expected = observe(native)
    assert expected == EXPECTED, expected

    project, build = out / "project", out / "build"
    refresh_project(args.tool, fixture, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", "-DWIN2WIN_OUTPUT_NAME=recompiled_program"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "4"], out)

    runner = build / "recompiled_program.exe"
    for mode, extra in (("cooperative", []), ("multithreaded", ["--multithreaded"])):
        root = out / mode
        root.mkdir(exist_ok=True)
        report = root / "process.json"
        run([str(runner), str(fixture), "--root", str(root), "--allow-write", "--quiet-report",
             "--report", str(report), *extra], root)
        observed = observe(root)
        assert observed == expected, {name: (expected[name], actual) for name, actual in observed.items()
                                     if actual != expected[name]}
        rows = json.loads(report.read_text(encoding="utf-8"))["api_dispatch_totals"]
        for name, count in (("WaitForMultipleObjects", 7), ("WaitForMultipleObjectsEx", 2),
                            ("CoWaitForMultipleHandles", 23)):
            matches = [(row["attempted"], row["completed"]) for row in rows if row["symbol"] == name]
            assert matches == [(count, count)], (name, matches)
        print(f"{mode}: matched {len(expected)} native observations")


if __name__ == "__main__":
    main()
