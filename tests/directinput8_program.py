"""Compare guest DirectInput 8 keyboard, mouse and COM against original PE32."""
import argparse
import json
from pathlib import Path
import re
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


def main():
    parser = argparse.ArgumentParser()
    for name in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().with_suffix(".c")
    vc = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "build-oracle.cmd").write_text(
        f'@call "{vc}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /arch:IA32 /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib dinput8.lib dxguid.lib uuid.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)
    fixture = out / "fixture.exe"
    original = out / "native"
    translated = out / "translated"
    for directory in (original, translated):
        directory.mkdir(exist_ok=True)
        (directory / "record.bin").unlink(missing_ok=True)
    run([str(fixture)], original)

    seeds = []
    mappings = (out / "fixture.map").read_text()
    for callback in ("dinput_device_fixture","dinput_object_fixture","dinput_window_fixture"):
        match = re.search(rf"\b_{callback}@\d+\s+([0-9a-fA-F]{{8}})\b", mappings)
        assert match, callback
        seeds.extend(["--seed", "0x"+match[1]])
    project = out / "project"
    build = project / "build"
    refresh_project(args.tool, fixture, project, seeds=seeds)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DCMAKE_CXX_COMPILER={args.cxx}", f"-DCMAKE_MAKE_PROGRAM={args.ninja}",
         f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    runner = build / f"{fixture.stem} Recompiled.exe"
    report = translated / "process.json"
    run([str(runner), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    decode = lambda path: [value for value, in struct.iter_unpack("<I", path.read_bytes())]
    expected = decode(original / "record.bin")
    observed = decode(translated / "record.bin")
    assert len(expected) == len(observed), (len(expected),len(observed))
    delta = [(i, hex(before), hex(after)) for i, (before, after) in enumerate(zip(expected, observed))
             if before != after]
    assert not delta, delta
    for marker in (0xa0010001, 0xa0010002):
        start = expected.index(marker) + 1
        # Creation delivered an interface, followed by format, cooperative
        # level, and the first acquisition. Later statuses are oracle values.
        assert expected[start:start + 5] == [0, 1, 0, 0, 0], expected[start:start + 10]
    unacquired = expected.index(0xa0010003) + 1
    assert expected[unacquired + 2:unacquired + 5] == [0x12345678, 0x76543210, 1]
    evidence = json.loads(report.read_text())
    assert "buffered_input" not in evidence
    assert "boundary_profile" not in evidence
    names = {"DirectInput8Create","IDirectInput8A::EnumDevices","IDirectInput8A::CreateDevice",
             "IDirectInputDevice8A::GetDeviceState","IDirectInputDevice8A::SetDataFormat",
             "IDirectInputDevice8A::SetCooperativeLevel","IDirectInputDevice8A::Acquire",
             "IDirectInputDevice8A::Unacquire","IDirectInputDevice8A::GetDeviceData"}
    dispatches = [row for row in evidence["api_dispatch_totals"] if row["symbol"] in names]
    assert {row["symbol"] for row in dispatches} == names, dispatches
    assert all(row["attempted"] == row["completed"] for row in dispatches), dispatches
    policy = out / "policy"
    policy.mkdir(exist_ok=True)
    (policy / "check-policy").touch()
    run([str(runner), str(fixture), "--root", str(policy),
         "--allow-write", "--profile-input", "--profile-boundaries",
         "--report", str(policy / "process.json")], out)
    assert decode(policy / "record.bin") == expected
    policy_evidence = json.loads((policy / "process.json").read_text())
    boundaries = {row["api"]: row for row in policy_evidence["boundary_profile"]}
    for symbol, width, context in (("IDirectInput8A::EnumDevices", 5, 0x71),
                                   ("IDirectInputDevice8A::EnumObjects", 4, 0x77)):
        row = boundaries[f"dinput8.dll!{symbol}"]
        assert (row["calls"], row["fast_calls"], row["argument_bytes"]) == (1, 0, 4 * width), row
        assert 0 <= row["callback_ns"] <= row["service_ns"], row
        if context in expected:
            assert row["callback_ns"] > 0, row
    profile = policy_evidence["buffered_input"]
    assert profile["keyboard"]["polls"] == 3, profile
    assert profile["keyboard"]["delivered_events"] == 0, profile
    assert profile["keyboard"]["count_only_polls"] == 1, profile
    assert profile["keyboard"]["failed_polls"] == 1, profile
    assert profile["mouse"]["polls"] == 0, profile
    timeline = profile["keyboard"]["timeline"]
    assert profile["keyboard"]["timeline_samples"] == len(timeline), timeline
    assert [event["elapsed_ms"] for event in timeline] == sorted(event["elapsed_ms"] for event in timeline)
    configured = [event for event in timeline if event["operation"] == "set_cooperative_level"]
    assert any(event["guest_window"] and event["hresult"] == 0 for event in configured), timeline
    assert any(event["operation"] == "acquire" and event["hresult"] == 0 for event in timeline), timeline
    assert any(event["operation"] == "unacquire" for event in timeline), timeline
    reads = [event for event in timeline if event["operation"] == "get_device_data"]
    assert [read["record_bytes"] for read in reads] == [20, 20, 20], reads
    assert [read["has_output"] for read in reads] == [True, False, True], reads
    state_bytes = boundaries["dinput8.dll!IDirectInputDevice8A::GetDeviceState"]
    assert state_bytes["calls"] == 5, state_bytes
    assert state_bytes["payload_to_guest_bytes"] == 256 + 20, state_bytes
    assert state_bytes["payload_from_guest_bytes"] == 0, state_bytes
    event_bytes = boundaries["dinput8.dll!IDirectInputDevice8A::GetDeviceData"]
    assert event_bytes["calls"] == 3, event_bytes
    assert event_bytes["payload_to_guest_bytes"] == sum(
        read["copied"] * read["record_bytes"] for read in reads), event_bytes
    assert event_bytes["payload_from_guest_bytes"] == 0, event_bytes
    for event in timeline:
        for field in ("foreground_present", "foreground_process", "foreground_window", "focus_known", "focused_window"):
            assert isinstance(event[field], bool), event
    print(f"Original PE32 and translated x64 matched all {len(expected)} DirectInput records.")
    print("Translated-only acquisition policy checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
