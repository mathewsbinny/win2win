"""Probe the Compiler 42 PE32 reflection ABI against translated Windows x64."""
import ctypes as c
import os
from pathlib import Path
import struct

from crt_case_program import fixture_options, refresh_project
from crt_program import visual_studio
from winsock_program import run


def compile_shader(source, compiler):
    dll = c.WinDLL(str(compiler))
    compile_entry = dll.D3DCompile
    compile_entry.argtypes = [
        c.c_void_p, c.c_size_t, c.c_char_p, c.c_void_p, c.c_void_p,
        c.c_char_p, c.c_char_p, c.c_uint32, c.c_uint32,
        c.POINTER(c.c_void_p), c.POINTER(c.c_void_p),
    ]
    compile_entry.restype = c.c_int32
    shader = c.c_void_p()
    error = c.c_void_p()
    code = source.read_bytes()
    hr = compile_entry(code, len(code), source.name.encode(), None, None, b"main",
                       b"ps_5_0", 0, 0, c.byref(shader), c.byref(error))

    def method(blob, index, result):
        table = c.cast(blob, c.POINTER(c.POINTER(c.c_void_p)))[0]
        return c.WINFUNCTYPE(result, c.c_void_p)(table[index])(blob)

    def read(blob):
        return c.string_at(method(blob, 3, c.c_void_p), method(blob, 4, c.c_size_t))

    try:
        if hr:
            message = read(error) if error else b""
            raise RuntimeError(f"D3DCompile failed (0x{hr & 0xffffffff:08x}): {message!r}")
        return read(shader)
    finally:
        if error:
            method(error, 2, c.c_uint32)
        if shader:
            method(shader, 2, c.c_uint32)


def main():
    args = fixture_options()
    system = Path(os.environ["SystemRoot"])
    compiler = system / "System32/d3dcompiler_42.dll"
    if not compiler.is_file() or not (system / "SysWOW64/d3dcompiler_42.dll").is_file():
        return 77
    source = Path(__file__).resolve().with_suffix(".c")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    data = compile_shader(source.with_name("d3d_reflect_fixture.hlsl"), compiler)
    (out / "shader.inc").write_text(",".join(map(str, data)), encoding="ascii")
    (out / "d3dcompiler.def").write_text("LIBRARY d3dcompiler_42.dll\nEXPORTS\nD3DReflect\n", encoding="ascii")
    devcmd = visual_studio() / "Common7" / "Tools" / "VsDevCmd.bat"
    (out / "build-oracle.cmd").write_text(
        f'@call "{devcmd}" -no_logo -arch=x86 -host_arch=x64\n'
        "@if errorlevel 1 exit /b %errorlevel%\n"
        "@lib /nologo /def:d3dcompiler.def /machine:x86 /out:d3dcompiler_fixture.lib\n"
        "@if errorlevel 1 exit /b %errorlevel%\n"
        f'@cl /nologo /O1 /Oi- /GS- /arch:IA32 /I. "{source}" /Fe:fixture.exe /link /NODEFAULTLIB '
        "/Brepro /ENTRY:probe /SUBSYSTEM:CONSOLE kernel32.lib d3dcompiler_fixture.lib\n",
        encoding="ascii",
    )
    run(["cmd.exe", "/d", "/c", "build-oracle.cmd"], out)
    image = out / "fixture.exe"
    directories = [out / name for name in ("native", "translated")]
    for directory in directories:
        directory.mkdir(exist_ok=True)
        (directory / "reflection.bin").unlink(missing_ok=True)
    native, translated = directories
    run([str(image)], native)

    project = out / "project"
    build = project / "build"
    refresh_project(str(Path(args.tool).resolve()), image, project)
    run([args.cmake, "-S", str(project), "-B", str(build), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_TRY_COMPILE_CONFIGURATION=Release",
         f"-DWIN2WIN_SOURCE={source.parents[1]}", f"-DCMAKE_CXX_COMPILER={args.cxx}",
         f"-DCMAKE_MAKE_PROGRAM={args.ninja}"], out)
    run([args.cmake, "--build", str(build), "--target", "recompiled_program", "--parallel", "2"], out)
    run([str(build / "recompiled_program.exe"), str(image), "--root", str(translated),
         "--allow-write", "--report", str(translated / "process.json")], out)
    expected, actual = ((directory / "reflection.bin").read_bytes() for directory in directories)
    old, new = list(struct.iter_unpack("<I", expected)), list(struct.iter_unpack("<I", actual))
    assert len(old) == len(new), (len(old), len(new))
    assert old == new, [(i, hex(before[0]), hex(after[0])) for i, (before, after) in enumerate(zip(old, new)) if before != after]
    print(f"Matched {len(old)} native Compiler 42 reflection observations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
