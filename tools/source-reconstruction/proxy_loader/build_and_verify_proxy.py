"""Build and audit the Win2Win AV/EDR-friendly Win32 x86 proxy DLLs (dinput8.dll, version.dll)."""

from __future__ import annotations

import argparse
from functools import lru_cache
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Any

HERE = Path(__file__).resolve().parent

COMPILER_FLAGS = [
    "cl.exe",
    "/nologo",
    "/W4",
    "/WX",
    "/O2",
    "/MT",
    "/std:c++20",
    "/LD",
]

FORBIDDEN_INJECTION_APIS = frozenset(
    {
        "VirtualAllocEx",
        "VirtualAllocExNuma",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "WriteProcessMemory",
        "NtUnmapViewOfSection",
        "ZwUnmapViewOfSection",
        "NtCreateThreadEx",
        "NtQueueApcThread",
        "QueueUserAPC",
        "SetThreadContext",
        "SuspendThread",
    }
)

DINPUT8_EXPECTED_EXPORTS = (
    "DirectInput8Create",
    "DllCanUnloadNow",
    "DllGetClassObject",
    "DllRegisterServer",
    "DllUnregisterServer",
    "Win2WinProxyInit",
)

VERSION_EXPECTED_EXPORTS = (
    "GetFileVersionInfoA",
    "GetFileVersionInfoW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
    "Win2WinProxyInit",
)


def find_vcvars32() -> Path | None:
    """Locate MSVC vcvars32.bat via vswhere.exe or standard Visual Studio paths."""
    vswhere_candidates = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe",
    ]
    for vswhere in vswhere_candidates:
        if not vswhere.is_file():
            continue
        result = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        install_path = result.stdout.strip()
        if install_path:
            vcvars = Path(install_path) / "VC" / "Auxiliary" / "Build" / "vcvars32.bat"
            if vcvars.is_file():
                return vcvars

    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not root.is_dir():
            continue
        for candidate in sorted(root.glob(r"*\*\VC\Auxiliary\Build\vcvars32.bat"), reverse=True):
            if candidate.is_file():
                return candidate
    return None


@lru_cache(maxsize=1)
def get_msvc_x86_env() -> dict[str, str]:
    """Return a process environment configured for Win32 x86 MSVC cl.exe."""
    vcvars = find_vcvars32()
    if vcvars is not None:
        proc = subprocess.run(
            f'cmd.exe /d /c "call "{vcvars}" >nul && set"',
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        env: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key:
                env[key] = value
        return env

    if shutil.which("cl.exe"):
        return dict(os.environ)

    raise RuntimeError(
        "Could not locate MSVC x86 toolchain (vcvars32.bat or cl.exe on PATH)."
    )


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int:
    for virt_addr, virt_size, raw_size, raw_ptr in sections:
        span = max(virt_size, raw_size)
        if virt_addr <= rva < virt_addr + span:
            return raw_ptr + (rva - virt_addr)
    raise ValueError(f"RVA {rva:#x} does not fall inside any PE section")


def _read_cstr(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end < 0:
        raise ValueError(f"Unterminated C string at file offset {offset:#x}")
    return data[offset:end].decode("ascii", errors="replace")


def parse_pe32_imports_and_exports(pe_path: Path) -> dict[str, Any]:
    """Parse a Win32 PE32 binary's machine type, static IAT imports, and named exports."""
    data = pe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{pe_path} is not a valid MZ executable")

    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"{pe_path} has an invalid PE signature")

    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    (magic,) = struct.unpack_from("<H", data, opt_off)
    if machine != 0x014C or magic != 0x010B:
        raise ValueError(
            f"{pe_path} is not a 32-bit x86 PE32 binary "
            f"(machine={machine:#x}, magic={magic:#x})"
        )

    (num_rva_and_sizes,) = struct.unpack_from("<I", data, opt_off + 92)
    dd_off = opt_off + 96
    data_dirs: list[tuple[int, int]] = []
    for idx in range(min(num_rva_and_sizes, 16)):
        rva, size = struct.unpack_from("<II", data, dd_off + idx * 8)
        data_dirs.append((rva, size))

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int, int]] = []
    for idx in range(num_sections):
        entry = sec_off + idx * 40
        virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, entry + 8
        )
        sections.append((virt_addr, virt_size, raw_size, raw_ptr))

    # Parse static Import Directory (DataDirectory[1])
    imports: dict[str, list[str]] = {}
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_off = _rva_to_offset(data_dirs[1][0], sections)
        while True:
            orig_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", data, imp_off
            )
            if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break
            dll_name = _read_cstr(data, _rva_to_offset(name_rva, sections)).lower()
            thunk_rva = orig_first_thunk or first_thunk
            thunk_off = _rva_to_offset(thunk_rva, sections)
            funcs: list[str] = []
            while True:
                (thunk_val,) = struct.unpack_from("<I", data, thunk_off)
                if thunk_val == 0:
                    break
                if thunk_val & 0x80000000:
                    funcs.append(f"#{thunk_val & 0xFFFF}")
                else:
                    hint_name_off = _rva_to_offset(thunk_val, sections)
                    funcs.append(_read_cstr(data, hint_name_off + 2))
                thunk_off += 4
            imports[dll_name] = funcs
            imp_off += 20

    # Parse Export Directory (DataDirectory[0])
    exports: list[str] = []
    if len(data_dirs) > 0 and data_dirs[0][0] != 0:
        exp_off = _rva_to_offset(data_dirs[0][0], sections)
        num_names, _, names_rva, _ = struct.unpack_from("<IIII", data, exp_off + 24)
        if num_names > 0 and names_rva != 0:
            names_off = _rva_to_offset(names_rva, sections)
            for idx in range(num_names):
                (name_rva,) = struct.unpack_from("<I", data, names_off + idx * 4)
                exports.append(_read_cstr(data, _rva_to_offset(name_rva, sections)))

    return {
        "path": str(pe_path),
        "machine": machine,
        "magic": magic,
        "imports": imports,
        "exports": exports,
    }


def audit_proxy_dll(
    dll_path: Path, expected_exports: tuple[str, ...] | list[str]
) -> dict[str, Any]:
    """Audit a compiled proxy DLL for strict kernel32-only IAT and exact exports."""
    info = parse_pe32_imports_and_exports(dll_path)
    imported_dlls = sorted(info["imports"].keys())
    if imported_dlls != ["kernel32.dll"]:
        raise AssertionError(
            f"{dll_path.name}: expected static imports == ['kernel32.dll'], "
            f"got {imported_dlls}"
        )

    all_imported_apis = {
        api for funcs in info["imports"].values() for api in funcs
    }
    forbidden_found = sorted(all_imported_apis & FORBIDDEN_INJECTION_APIS)
    if forbidden_found:
        raise AssertionError(
            f"{dll_path.name}: forbidden injection APIs found in IAT: {forbidden_found}"
        )

    exported_set = set(info["exports"])
    missing_exports = [name for name in expected_exports if name not in exported_set]
    if missing_exports:
        raise AssertionError(
            f"{dll_path.name}: missing expected exports: {missing_exports} "
            f"(actual: {sorted(exported_set)})"
        )

    return {
        "dll": dll_path.name,
        "path": str(dll_path),
        "imported_dlls": imported_dlls,
        "imported_api_count": len(all_imported_apis),
        "forbidden_apis_found": forbidden_found,
        "exports": sorted(info["exports"]),
        "verified": True,
    }


def resolve_cl_exe(env: dict[str, str]) -> str:
    """Resolve full path to cl.exe using the MSVC environment's PATH."""
    path_val = env.get("PATH") or env.get("Path") or os.environ.get("PATH", "")
    cl_path = shutil.which("cl.exe", path=path_val)
    if not cl_path:
        raise RuntimeError("cl.exe not found in MSVC x86 environment PATH.")
    return cl_path


def compile_proxy_dll(
    source_cpp: Path,
    out_dll: Path,
    env: dict[str, str] | None = None,
) -> Path:
    """Compile a single Win32 x86 proxy DLL with /W4 /WX /O2 /MT /std:c++20."""
    out_dll = out_dll.resolve()
    out_dll.parent.mkdir(parents=True, exist_ok=True)
    build_env = env if env is not None else get_msvc_x86_env()
    cl_exe = resolve_cl_exe(build_env)

    cmd = [
        cl_exe,
        *COMPILER_FLAGS[1:],
        f"/I{HERE}",
        str(source_cpp.resolve()),
        f"/Fe:{out_dll}",
        f"/Fo:{out_dll.with_suffix('.obj')}",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
        "/INCREMENTAL:NO",
        "kernel32.lib",
    ]
    result = subprocess.run(
        cmd,
        cwd=out_dll.parent,
        env=build_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"MSVC compilation failed for {source_cpp.name} (exit {result.returncode}):\n"
            f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )
    return out_dll


def build_and_audit_all(out_dir: Path) -> dict[str, Any]:
    """Build both dinput8.dll and version.dll and audit their IAT & export tables."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    env = get_msvc_x86_env()

    dinput8_dll = compile_proxy_dll(
        HERE / "dinput8_proxy.cpp", out_dir / "dinput8.dll", env=env
    )
    version_dll = compile_proxy_dll(
        HERE / "version_proxy.cpp", out_dir / "version.dll", env=env
    )

    dinput8_audit = audit_proxy_dll(dinput8_dll, DINPUT8_EXPECTED_EXPORTS)
    version_audit = audit_proxy_dll(version_dll, VERSION_EXPECTED_EXPORTS)

    return {
        "schema": "win2win.proxy-loader-audit.v1",
        "out_dir": str(out_dir),
        "dinput8": dinput8_audit,
        "version": version_audit,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        required=True,
        type=Path,
        help="Output directory for compiled dinput8.dll and version.dll",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the full audit report as JSON",
    )
    args = parser.parse_args()
    report = build_and_audit_all(args.out)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for key in ("dinput8", "version"):
            item = report[key]
            print(
                f"[PASS] {item['dll']}: imports={item['imported_dlls']} "
                f"({item['imported_api_count']} kernel32 APIs, 0 injection APIs), "
                f"exports={len(item['exports'])}"
            )


if __name__ == "__main__":
    main()
