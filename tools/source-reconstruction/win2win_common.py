"""Shared toolchain, hashing, subprocess, and PE header utilities for Win2Win.

Single source of truth for common helpers used across `tools/source-reconstruction/`:
- Streaming SHA-256 hashing (`sha256_bytes`, `sha256_file`)
- Cached Visual Studio / LLVM toolchain discovery (`find_vcvars`, `find_lld_link`, `find_clang`)
- Hardened subprocess execution (`run_subprocess_safe`: `shell=False` + mandatory finite timeout)
- Bounds-checked pure-Python PE32 / PE32+ header parsing (`parse_pe_basic_headers`)
"""

from __future__ import annotations

import functools
import hashlib
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Any, Literal, Mapping, Sequence

__all__ = [
    "PE_MACHINE_I386",
    "PE_MACHINE_AMD64",
    "PE32_MAGIC",
    "PE32_PLUS_MAGIC",
    "IMAGE_FILE_DLL",
    "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA",
    "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE",
    "IMAGE_DLLCHARACTERISTICS_NX_COMPAT",
    "IMAGE_DLLCHARACTERISTICS_GUARD_CF",
    "sha256_bytes",
    "sha256_file",
    "find_vcvars",
    "find_lld_link",
    "find_clang",
    "run_subprocess_safe",
    "parse_pe_basic_headers",
]

# Standard PE constants
PE_MACHINE_I386 = 0x014C
PE_MACHINE_AMD64 = 0x8664
PE32_MAGIC = 0x010B
PE32_PLUS_MAGIC = 0x020B
IMAGE_FILE_DLL = 0x2000
IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

_HASH_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming chunks
_VS_YEARS = ("18", "2022", "2019")
_VS_EDITIONS = ("Community", "Professional", "Enterprise", "BuildTools")


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of `data`."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"sha256_bytes expects bytes-like input, got {type(data).__name__}")
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a file using chunked streaming."""
    file_path = Path(path)
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def run_subprocess_safe(
    cmd: Sequence[str | os.PathLike[str]],
    *,
    timeout: float = 300.0,
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess with strict `shell=False` and a mandatory positive finite timeout.

    Rejects shell command strings (`str`/`bytes`), empty commands, and non-finite or
    non-positive timeouts to prevent command injection and unbounded hangs.
    """
    if isinstance(cmd, (str, bytes, bytearray)):
        raise TypeError(
            "run_subprocess_safe requires a sequence of arguments, not a shell string or bytes"
        )
    if not isinstance(cmd, Sequence):
        raise TypeError(
            f"run_subprocess_safe requires a sequence of arguments, got {type(cmd).__name__}"
        )
    if len(cmd) == 0:
        raise ValueError("run_subprocess_safe requires a non-empty command sequence")

    argv: list[str] = []
    for item in cmd:
        if isinstance(item, (bytes, bytearray)):
            raise TypeError("run_subprocess_safe command elements must be str or PathLike, not bytes")
        if not isinstance(item, (str, os.PathLike)):
            raise TypeError(
                f"run_subprocess_safe command elements must be str or PathLike, got {type(item).__name__}"
            )
        argv.append(os.fspath(item))

    if (
        timeout is None
        or isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0.0
    ):
        raise ValueError(f"timeout must be a positive finite number, got {timeout!r}")

    resolved_cwd = os.fspath(cwd) if cwd is not None else None
    resolved_env = dict(env) if env is not None else None

    return subprocess.run(
        argv,
        cwd=resolved_cwd,
        env=resolved_env,
        capture_output=True,
        text=True,
        timeout=float(timeout),
        check=check,
        shell=False,
    )


def _iter_vs_install_roots() -> list[Path]:
    """Discover Visual Studio installation roots via vswhere.exe and standard paths."""
    roots: list[Path] = []
    seen: set[str] = set()

    def _add(path: Path) -> None:
        key = str(path).lower()
        if key not in seen and path.is_dir():
            seen.add(key)
            roots.append(path)

    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.is_file():
        try:
            proc = run_subprocess_safe(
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
                timeout=30.0,
                check=False,
            )
            inst = proc.stdout.strip()
            if inst:
                _add(Path(inst))
        except (OSError, subprocess.SubprocessError):
            pass

    for pf_root in (
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio",
    ):
        if not pf_root.is_dir():
            continue
        for year in _VS_YEARS:
            year_dir = pf_root / year
            if not year_dir.is_dir():
                continue
            for edition in _VS_EDITIONS:
                _add(year_dir / edition)

    return roots


@functools.lru_cache(maxsize=4)
def find_vcvars(arch: Literal["x86", "x64"] = "x64") -> Path | None:
    """Locate MSVC `vcvars32.bat` (`x86`) or `vcvars64.bat` (`x64`).

    Uses `vswhere.exe` first, then falls back to standard Visual Studio 18 / 2022 / 2019
    installation directories. Results are cached with `functools.lru_cache`.
    """
    if arch == "x64":
        script_name = "vcvars64.bat"
    elif arch == "x86":
        script_name = "vcvars32.bat"
    else:
        raise ValueError(f"Unsupported arch {arch!r}; expected 'x86' or 'x64'")

    for inst_root in _iter_vs_install_roots():
        cand = inst_root / "VC" / "Auxiliary" / "Build" / script_name
        if cand.is_file():
            return cand
    return None


def _find_llvm_tool(tool_stem: str) -> Path | None:
    """Locate an LLVM binary on PATH, in Program Files\\LLVM\\bin, or in VS-bundled LLVM."""
    for name in (tool_stem, f"{tool_stem}.exe"):
        found = shutil.which(name)
        if found:
            return Path(found)

    exe_name = f"{tool_stem}.exe"
    for env_var, default_root in (
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ):
        cand = Path(os.environ.get(env_var, default_root)) / "LLVM" / "bin" / exe_name
        if cand.is_file():
            return cand

    for inst_root in _iter_vs_install_roots():
        for rel in (
            Path("VC") / "Tools" / "Llvm" / "x64" / "bin" / exe_name,
            Path("VC") / "Tools" / "Llvm" / "bin" / exe_name,
        ):
            cand = inst_root / rel
            if cand.is_file():
                return cand

    return None


@functools.lru_cache(maxsize=1)
def find_lld_link() -> Path | None:
    """Locate LLVM `lld-link.exe` (cached)."""
    return _find_llvm_tool("lld-link")


@functools.lru_cache(maxsize=1)
def find_clang() -> Path | None:
    """Locate LLVM `clang.exe` (cached)."""
    return _find_llvm_tool("clang")


def parse_pe_basic_headers(pe_path: Path | str) -> dict[str, Any]:
    """Parse and bounds-check basic PE32 / PE32+ headers in pure Python.

    Returns a dictionary containing:
        machine, magic, is_pe32_plus, is_dll, dll_characteristics,
        high_entropy_va, dynamic_base, nx_compat, guard_cf,
        image_base, num_sections, sha256.

    Raises `ValueError` on malformed or truncated PE files and `FileNotFoundError`
    if `pe_path` does not exist.
    """
    path = Path(pe_path)
    data = path.read_bytes()
    file_size = len(data)
    digest = sha256_bytes(data)

    if file_size < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path} is not a valid MZ/PE executable (size={file_size})")

    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    # Require NT signature (4 bytes) + COFF header (20 bytes) within file bounds.
    if e_lfanew < 4 or e_lfanew + 24 > file_size:
        raise ValueError(
            f"{path} has out-of-bounds PE header offset (e_lfanew=0x{e_lfanew:X}, size={file_size})"
        )
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{path} missing PE\\0\\0 signature at offset 0x{e_lfanew:X}")

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _sym_cnt, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )

    opt_off = coff_off + 20
    if opt_size < 72 or opt_off + opt_size > file_size:
        raise ValueError(
            f"{path} has truncated or invalid optional header "
            f"(SizeOfOptionalHeader={opt_size}, opt_off=0x{opt_off:X}, size={file_size})"
        )

    sections_off = opt_off + opt_size
    sections_end = sections_off + num_sections * 40
    if sections_end > file_size:
        raise ValueError(
            f"{path} has truncated section table "
            f"(num_sections={num_sections}, end=0x{sections_end:X}, size={file_size})"
        )

    (magic,) = struct.unpack_from("<H", data, opt_off)
    if magic == PE32_MAGIC:
        is_pe32_plus = False
        (image_base,) = struct.unpack_from("<I", data, opt_off + 28)
    elif magic == PE32_PLUS_MAGIC:
        is_pe32_plus = True
        (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
    else:
        raise ValueError(f"{path} has unsupported PE optional header magic 0x{magic:04X}")

    (dll_characteristics,) = struct.unpack_from("<H", data, opt_off + 70)

    return {
        "machine": machine,
        "magic": magic,
        "is_pe32_plus": is_pe32_plus,
        "is_dll": bool(characteristics & IMAGE_FILE_DLL),
        "dll_characteristics": dll_characteristics,
        "high_entropy_va": bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
        "dynamic_base": bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        "nx_compat": bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        "guard_cf": bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF),
        "image_base": image_base,
        "num_sections": num_sections,
        "sha256": digest,
    }
