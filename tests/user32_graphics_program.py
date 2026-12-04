
"""Compare Win32 graphics and keyboard APIs in native PE32 and generated x64."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct

from crt_case_program import refresh_project
from crt_program import visual_studio
from winsock_program import run


USER32 = {
    "CloseWindow", "DrawIconEx", "DrawTextExA", "FrameRect", "InvertRect",
    "GetWindowThreadProcessId", "MapVirtualKeyA", "RedrawWindow",
    "SetActiveWindow", "SetForegroundWindow",
    "ToAscii",
}


IMAGE_USER32 = {"DestroyIcon", "LoadBitmapA", "LoadCursorA", "LoadImageA", "SetCursor"}


def prepare_image_resources(out):
    # Solid-color originals exercise embedded RT_BITMAP / RT_ICON and a
    # path relative to the guest data root, without distributing opaque assets.
    bitmap_pixels = b"\0\xff\0" * 16
    bitmap_info = struct.pack("<IiiHHIIiiII", 40, 4, 4, 1, 24, 0, len(bitmap_pixels),
                              0, 0, 0, 0)
    bitmap_file = struct.pack("<2sIHHI", b"BM", 54 + len(bitmap_pixels), 0, 0, 54)
    (out / "fixture.bmp").write_bytes(bitmap_file + bitmap_info + bitmap_pixels)
    icon_pixels = b"\0\0\xff\xff" * (16 * 16)
    icon_info = struct.pack("<IiiHHIIiiII", 40, 16, 32, 1, 32, 0, len(icon_pixels),
                            0, 0, 0, 0)
    icon = icon_info + icon_pixels + bytes(4 * 16)
    directory = struct.pack("<HHHBBBBHHII", 0, 1, 1, 16, 16, 0, 0, 1, 32, len(icon), 22)
    (out / "fixture.ico").write_bytes(directory + icon)
    cursor_pixels = b"\xff\0\0\xff" * (32 * 32)
    cursor_info = struct.pack("<IiiHHIIiiII", 40, 32, 64, 1, 32, 0, len(cursor_pixels),
                              0, 0, 0, 0)
    cursor = cursor_info + cursor_pixels + bytes(4 * 32)
    cursor_directory = struct.pack("<HHHBBBBHHII", 0, 2, 1, 32, 32, 0, 0, 2, 3, len(cursor), 22)
    (out / "fixture.cur").write_bytes(cursor_directory + cursor)
    (out / "fixture.rc").write_text('101 ICON "fixture.ico"\n201 BITMAP "fixture.bmp"\n'
                                    '103 CURSOR "fixture.cur"\nNAMED_CURSOR CURSOR "fixture.cur"\n')


def main():
    parser = argparse.ArgumentParser()
    for option in ("tool", "cxx", "cmake", "ninja", "out"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--images", action="store_true")
    args = parser.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    source = Path(__file__).resolve().with_name(
        "user32_image_program.c" if args.images else "user32_graphics_program.c")
    if args.images:
        prepare_image_resources(out)
    resources = " fixture.res" if args.images else ""
    build_rc = "@rc /nologo /fo fixture.res fixture.rc\n@if errorlevel 1 exit /b %errorlevel%\n" if args.images else ""
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    build_script = out / "build-oracle.cmd"
    build_script.write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        + build_rc
        + f'@cl /nologo /O1 /Oi- /GS- "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        f"/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE /MAP:fixture.map kernel32.lib user32.lib gdi32.lib{resources}\n"
    )
    run(["cmd.exe", "/d", "/c", str(build_script)], out)
    fixture = out / "fixture.exe"
    proc = re.search(r"\b_fixture_window@16\s+([0-9a-fA-F]{8})\b",
                     (out / "fixture.map").read_text())
    if not args.images and not proc:
        raise RuntimeError("Missing fixture window procedure in linker map")

    native = out / "native"
    translated = out / "translated"
    for result in (native, translated):
        result.mkdir(exist_ok=True)
        (result / "graphics.bin").unlink(missing_ok=True)
        if args.images:
            shutil.copyfile(out / "fixture.bmp", result / "fixture.bmp")
    run([str(fixture)], native)

    project = out / "project"
    build = project / "build"
    seeds = [] if args.images else ["--seed", "0x" + proc[1]]
    refresh_project(args.tool, fixture, project, seeds=seeds)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}", f"-DWIN2WIN_SOURCE={source.parents[1]}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "3"], out)
    report = out / "process.json"
    run([str(build / "recompiled_program.exe"), str(fixture), "--root", str(translated),
         "--allow-write", "--report", str(report)], out)
    assert (native / "graphics.bin").read_bytes() == (translated / "graphics.bin").read_bytes()
    evidence = json.loads(report.read_text())
    assert evidence["exited"] and evidence["exit_code"] == 0
    dispatches = {row["symbol"]: row for row in evidence["api_dispatch_totals"]
                  if row["dll"].lower() == "user32.dll"}
    symbols = IMAGE_USER32 if args.images else USER32
    for symbol in symbols:
        row = dispatches[symbol]
        assert row["completed"] == row["attempted"] > 0, row
    print(f"Original PE32 and generated x64 matched across {len(symbols)} USER32 bridges")


if __name__ == "__main__":
    main()
