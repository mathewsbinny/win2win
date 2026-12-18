#!/usr/bin/env python3
"""Modern MSVC CRT packaging (/MT static vs /MD dynamic + redistributable DLLs)
and legacy MSVCR80 boundary compatibility verifier.

Schema: ``win2win.crt-packaging.v1``

Supports both deployment strategies for rebuilt x86 and x64 executables/DLLs:
  - ``static`` (``/MT``): Links modern MSVC UCRT/VCRuntime statically with zero
    external CRT DLL imports (verified via ``pefile``).
  - ``dynamic`` (``/MD``): Links dynamically and bundles the matching official
    MSVC redistributable DLLs (``vcruntime140.dll``, ``vcruntime140_1.dll``,
    ``msvcp140.dll``) alongside the output binary with a SHA-256 manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pefile

SCHEMA_VERSION = "win2win.crt-packaging.v1"

CRT_DLL_PREFIXES = (
    "vcruntime",
    "msvcp",
    "msvcr",
    "ucrtbase",
    "api-ms-win-crt-",
)

REDIST_DLLS_X86 = ("vcruntime140.dll", "msvcp140.dll")
REDIST_DLLS_X64 = ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll")

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_INC_DIR = REPO_ROOT / "tools" / "source-reconstruction" / "runtime"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_vcvars(arch: str) -> Path | None:
    bat = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not root.exists():
            continue
        for candidate in sorted(root.glob(f"*/*/VC/Auxiliary/Build/{bat}"), reverse=True):
            if candidate.is_file():
                return candidate
    return None


def find_msvc_redist_dir(arch: str) -> Path | None:
    """Locate the active Visual Studio MSVC CRT redistributable directory for x86 or x64."""
    arch_dir = "x86" if arch == "x86" else "x64"
    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not root.exists():
            continue
        pattern = f"*/*/VC/Redist/MSVC/*/{arch_dir}/Microsoft.VC*.CRT"
        for candidate in sorted(root.glob(pattern), reverse=True):
            if candidate.is_dir() and (candidate / "vcruntime140.dll").is_file():
                return candidate
    return None


def inspect_pe_crt_imports(pe_path: Path) -> dict[str, Any]:
    """Inspect a PE32/PE32+ binary's import table for CRT DLL dependencies."""
    pe = pefile.PE(str(pe_path), fast_load=False)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        imports: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                imports.append(entry.dll.decode("ascii", errors="replace").lower())
        crt_imports = [dll for dll in imports if dll.startswith(CRT_DLL_PREFIXES)]
        return {
            "binary": str(pe_path),
            "machine": "i386" if machine == 0x014C else ("AMD64" if machine == 0x8664 else f"0x{machine:04x}"),
            "imports": sorted(set(imports)),
            "crt_imports": sorted(set(crt_imports)),
            "is_static_crt": len(crt_imports) == 0,
        }
    finally:
        pe.close()


def package_binary_with_crt(
    binary_path: Path,
    *,
    out_dir: Path,
    arch: str,
    crt_mode: str,
) -> dict[str, Any]:
    """Stage a built binary into ``out_dir`` with either static verification or bundled /MD redist DLLs."""
    binary_path = Path(binary_path).resolve()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    staged_bin = out_dir / binary_path.name
    if staged_bin != binary_path:
        shutil.copy2(binary_path, staged_bin)

    import_info = inspect_pe_crt_imports(staged_bin)
    bundled_dlls: list[dict[str, str]] = []

    if crt_mode == "static":
        if not import_info["is_static_crt"]:
            raise RuntimeError(
                f"Static /MT verification failed for {staged_bin.name}: found dynamic CRT imports {import_info['crt_imports']}"
            )
    elif crt_mode == "dynamic":
        redist_dir = find_msvc_redist_dir(arch)
        if redist_dir is None:
            raise RuntimeError(f"Could not locate MSVC redistributable CRT directory for arch={arch}")
        dll_names = REDIST_DLLS_X86 if arch == "x86" else REDIST_DLLS_X64
        for dll_name in dll_names:
            src_dll = redist_dir / dll_name
            if not src_dll.is_file():
                raise RuntimeError(f"Missing redistributable DLL {src_dll}")
            dst_dll = out_dir / dll_name
            shutil.copy2(src_dll, dst_dll)
            bundled_dlls.append({
                "name": dll_name,
                "source": str(src_dll),
                "sha256": _sha256_file(dst_dll),
            })
    else:
        raise ValueError(f"Invalid crt_mode: {crt_mode!r} (expected 'static' or 'dynamic')")

    manifest = {
        "schema": SCHEMA_VERSION,
        "arch": arch,
        "crt_mode": crt_mode,
        "binary": staged_bin.name,
        "binary_sha256": _sha256_file(staged_bin),
        "imports": import_info["imports"],
        "crt_imports": import_info["crt_imports"],
        "is_static_crt": import_info["is_static_crt"],
        "bundled_redist_dlls": bundled_dlls,
    }
    (out_dir / "crt_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def _run_in_vs_env(vcvars: Path, cmd: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        f'call "{vcvars}" >nul && {cmd}',
        shell=True,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def run_self_test() -> dict[str, Any]:
    """Compile and verify x86 + x64 binaries in both /MT static and /MD dynamic modes
    plus legacy_crt_compat.hpp (time32_t + opaque LegacyFileHandle)."""
    vcvars32 = find_vcvars("x86")
    vcvars64 = find_vcvars("x64")
    if vcvars32 is None or vcvars64 is None:
        raise RuntimeError("MSVC vcvars32.bat and vcvars64.bat are required for crt_packaging --self-test")

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="w2w_crt_selftest_") as td:
        work = Path(td)
        src = work / "crt_probe.cpp"
        src.write_text(
            """#include "legacy_crt_compat.hpp"
#include <cstdio>
#include <cstring>

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    const win2win::crt::time32_t t32 = 1267488000; // 2010-03-02 (BFBC2 launch)
    const std::time_t t64 = win2win::crt::time32_to_time64(t32);
    if (win2win::crt::time64_to_time32(t64) != t32) return 3;

    auto* h = win2win::crt::legacy_fopen(argv[1], "wb");
    if (!h) return 4;
    const char payload[] = "WIN2WIN_CRT_OK";
    if (win2win::crt::legacy_fwrite(payload, 1, sizeof(payload) - 1, h) != sizeof(payload) - 1) {
        win2win::crt::legacy_fclose(h);
        return 5;
    }
    win2win::crt::legacy_fclose(h);

    auto* hr = win2win::crt::legacy_fopen(argv[1], "rb");
    if (!hr) return 6;
    char buf[32] = {};
    const std::size_t n = win2win::crt::legacy_fread(buf, 1, sizeof(payload) - 1, hr);
    win2win::crt::legacy_fclose(hr);
    if (n != sizeof(payload) - 1 || std::memcmp(buf, payload, n) != 0) return 7;
    std::printf("CRT_PROBE_OK time32=%d\\n", t32);
    return 0;
}
""",
            encoding="utf-8",
        )

        for arch, vcvars in (("x86", vcvars32), ("x64", vcvars64)):
            for crt_mode, flag in (("static", "/MT"), ("dynamic", "/MD")):
                stage = work / f"{arch}_{crt_mode}"
                stage.mkdir(parents=True, exist_ok=True)
                exe_path = stage / f"crt_probe_{arch}_{crt_mode}.exe"
                r = _run_in_vs_env(
                    vcvars,
                    f'cl /nologo /std:c++17 /O2 /W4 /WX {flag} /I"{RUNTIME_INC_DIR}" "{src}" /Fe:"{exe_path}"',
                    stage,
                )
                if r.returncode != 0:
                    raise RuntimeError(f"Compile failed ({arch}/{crt_mode}):\n{r.stdout}\n{r.stderr}")
                manifest = package_binary_with_crt(exe_path, out_dir=stage, arch=arch, crt_mode=crt_mode)
                probe_file = stage / "io_test.bin"
                run_r = subprocess.run([str(exe_path), str(probe_file)], capture_output=True, text=True, check=False)
                if run_r.returncode != 0 or "CRT_PROBE_OK time32=1267488000" not in run_r.stdout:
                    raise RuntimeError(f"Execution failed ({arch}/{crt_mode}): rc={run_r.returncode} out={run_r.stdout} err={run_r.stderr}")
                results.append(manifest)

    return {
        "schema": SCHEMA_VERSION,
        "self_test_passed": True,
        "configurations_verified": len(results),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Win2Win modern MSVC CRT packager (/MT static vs /MD dynamic).")
    parser.add_argument("--binary", type=Path, help="Built .exe or .dll to package.")
    parser.add_argument("--out-dir", type=Path, help="Output staging directory.")
    parser.add_argument("--arch", choices=("x86", "x64"), default="x64")
    parser.add_argument("--crt-mode", choices=("static", "dynamic"), default="static")
    parser.add_argument("--self-test", action="store_true", help="Compile & verify x86/x64 in /MT and /MD modes.")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.self_test:
        res = run_self_test()
    elif args.binary and args.out_dir:
        res = package_binary_with_crt(args.binary, out_dir=args.out_dir, arch=args.arch, crt_mode=args.crt_mode)
    else:
        parser.error("Specify --self-test or both --binary and --out-dir")

    text = json.dumps(res, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
