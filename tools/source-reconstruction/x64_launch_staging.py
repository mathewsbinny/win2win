#!/usr/bin/env python3
"""Clean isolated x64 launch staging tool for Win2Win native AMD64 executables.

Given a native AMD64 PE32+ executable (`--exe`) and an original 32-bit game
install directory (`--game-dir`), constructs a clean x64 staging directory
(`--out-dir`) that:

  1. Verifies `--exe` (and optional `--binkw64` / `--extra-x64-dll`) are real
     AMD64 PE32+ (`Machine=0x8664`) binaries and copies them (plus optional
     `.pdb`) into `--out-dir`.
  2. Links/junctions (`mklink /J` on Windows with safe symlink/copy fallback)
     all architecture-independent asset subdirectories (e.g. `Dist/`, `Package/`)
     and copies non-PE root data/config files.
  3. Explicitly audits and EXCLUDES all 32-bit x86 (`Machine=0x014c`) DLLs &
     EXEs (`dinput8.dll`, `D3DX9_42.dll`, `d3dx10_42.dll`, `d3dx11_42.dll`,
     `D3DCompiler_42.dll`, `xinput1_3.dll`, `binkw32.dll`, `Nexus.dll`,
     `winui.dll`, etc.) from the staging root so Windows loads native 64-bit
     `System32` DirectX/DirectInput DLLs cleanly with zero `ERROR_BAD_EXE_FORMAT`
     (`0xC1`) load failures.
  4. Performs an independent post-staging root audit and emits a structured
     `win2win.x64-launch-staging.v1` JSON receipt (`x64_launch_staging.json`)
     with `zero_x86_dlls_in_staging_root: true`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
from typing import Any, Sequence

SCHEMA_VERSION = "win2win.x64-launch-staging.v1"

PE_MACHINE_I386 = 0x014C
PE_MACHINE_AMD64 = 0x8664
PE32_OPT_MAGIC = 0x010B
PE32_PLUS_OPT_MAGIC = 0x020B

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".dll",
        ".exe",
        ".ocx",
        ".cpl",
        ".scr",
        ".sys",
        ".asi",
        ".flt",
        ".m3d",
    }
)

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def inspect_pe_binary(path: Path) -> dict[str, Any]:
    """Inspect a file's PE headers (without reading the entire file into RAM)."""
    file_size = path.stat().st_size
    result: dict[str, Any] = {
        "is_pe": False,
        "machine": None,
        "machine_hex": None,
        "magic": None,
        "magic_hex": None,
        "arch": "non_pe",
        "size_bytes": file_size,
    }
    if file_size < 0x40:
        return result

    with path.open("rb") as fh:
        dos_hdr = fh.read(0x40)
        if len(dos_hdr) < 0x40 or dos_hdr[:2] != b"MZ":
            return result
        e_lfanew = struct.unpack_from("<I", dos_hdr, 0x3C)[0]
        if e_lfanew + 24 > file_size:
            return result

        fh.seek(e_lfanew)
        pe_hdr = fh.read(26)
        if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
            return result

        machine, _num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
            "<HHIIIHH", pe_hdr, 4
        )
        magic: int | None = None
        if opt_size >= 2 and len(pe_hdr) >= 26:
            magic = struct.unpack_from("<H", pe_hdr, 24)[0]

    result["is_pe"] = True
    result["machine"] = machine
    result["machine_hex"] = f"0x{machine:04x}"
    result["magic"] = magic
    result["magic_hex"] = f"0x{magic:03x}" if magic is not None else None
    if machine == PE_MACHINE_I386:
        result["arch"] = "x86"
    elif machine == PE_MACHINE_AMD64:
        result["arch"] = "x64"
    else:
        result["arch"] = "other_pe"
    return result


def verify_amd64_pe(path: Path, *, label: str = "binary") -> dict[str, Any]:
    """Verify `path` is a valid AMD64 PE32+ (`Machine=0x8664`, `Magic=0x20b`) binary."""
    if not path.is_file():
        raise FileNotFoundError(f"{label} not found: {path}")
    info = inspect_pe_binary(path)
    if not info["is_pe"] or info["machine"] != PE_MACHINE_AMD64 or info["magic"] != PE32_PLUS_OPT_MAGIC:
        raise ValueError(
            f"{label} {path} is not a valid AMD64 PE32+ binary "
            f"(is_pe={info['is_pe']}, machine={info['machine_hex']}, magic={info['magic_hex']})"
        )
    info["sha256"] = _sha256_file(path)
    return info


def _is_reparse_point_or_symlink(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows directory junction/reparse point."""
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(path):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return stat.S_ISLNK(st.st_mode)


def _remove_existing_staging_entry(path: Path) -> None:
    """Safely remove an existing file, junction, symlink, or directory inside `--out-dir`.

    Never follows NTFS directory junctions or symlinks into `--game-dir`.
    """
    if not (path.exists() or path.is_symlink() or _is_reparse_point_or_symlink(path)):
        return
    if _is_reparse_point_or_symlink(path):
        # On Windows, directory junctions are removed via os.rmdir() (leaving target untouched);
        # file symlinks are removed via os.unlink().
        try:
            os.rmdir(path)
            return
        except OSError:
            os.unlink(path)
            return
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()


def _link_asset_directory(src_dir: Path, dst_dir: Path) -> str:
    """Link `src_dir` into `dst_dir` via Windows `mklink /J`, symlink, or copy fallback."""
    _remove_existing_staging_entry(dst_dir)

    if os.name == "nt":
        proc = subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(dst_dir), str(src_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and dst_dir.is_dir():
            return "junction"

    try:
        os.symlink(src_dir, dst_dir, target_is_directory=True)
        if dst_dir.is_dir():
            return "symlink"
    except (OSError, NotImplementedError):
        pass

    shutil.copytree(src_dir, dst_dir)
    return "copy"


def audit_staging_root(out_dir: Path) -> dict[str, Any]:
    """Independently audit every file in the staging root for 32-bit x86 binaries."""
    x86_binaries: list[dict[str, Any]] = []
    x64_binaries: list[dict[str, Any]] = []
    other_pe_binaries: list[dict[str, Any]] = []
    total_root_files = 0
    total_linked_asset_dirs = 0

    for entry in sorted(out_dir.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_dir():
            total_linked_asset_dirs += 1
            continue
        if not entry.is_file():
            continue
        total_root_files += 1
        pe_info = inspect_pe_binary(entry)
        if pe_info["arch"] == "x86":
            x86_binaries.append(
                {
                    "name": entry.name,
                    "path": str(entry),
                    "pe_machine": pe_info["machine_hex"],
                    "pe_magic": pe_info["magic_hex"],
                    "size_bytes": pe_info["size_bytes"],
                }
            )
        elif pe_info["arch"] == "x64":
            x64_binaries.append(
                {
                    "name": entry.name,
                    "path": str(entry),
                    "pe_machine": pe_info["machine_hex"],
                    "pe_magic": pe_info["magic_hex"],
                    "size_bytes": pe_info["size_bytes"],
                }
            )
        elif pe_info["is_pe"]:
            other_pe_binaries.append(
                {
                    "name": entry.name,
                    "path": str(entry),
                    "pe_machine": pe_info["machine_hex"],
                    "pe_magic": pe_info["magic_hex"],
                    "size_bytes": pe_info["size_bytes"],
                }
            )

    return {
        "x86_binaries_in_staging_root": x86_binaries,
        "x64_binaries_in_staging_root": x64_binaries,
        "other_pe_binaries_in_staging_root": other_pe_binaries,
        "total_root_files": total_root_files,
        "total_linked_asset_dirs": total_linked_asset_dirs,
        "zero_x86_dlls_in_staging_root": len(x86_binaries) == 0,
    }


def stage_x64_launch_dir(
    *,
    exe_path: Path,
    game_dir: Path,
    out_dir: Path,
    exe_name: str | None = None,
    pdb_path: Path | None = None,
    binkw64_path: Path | None = None,
    extra_x64_dlls: Sequence[Path] = (),
    exclude_dirs: Sequence[str] = (),
    auto_copy_sibling_pdb: bool = True,
) -> dict[str, Any]:
    """Create a clean isolated x64 launch staging directory and emit `x64_launch_staging.json`."""
    src_exe = Path(exe_path).resolve()
    src_game_dir = Path(game_dir).resolve()
    dst_out_dir = Path(out_dir).resolve()

    if not src_game_dir.is_dir():
        raise FileNotFoundError(f"Game directory not found: {src_game_dir}")
    if dst_out_dir == src_game_dir:
        raise ValueError("--out-dir must be a distinct isolated directory, not --game-dir itself.")

    # 1. Verify native AMD64 PE32+ executable before creating staging root
    exe_pe_info = verify_amd64_pe(src_exe, label="Native AMD64 executable (--exe)")

    # Validate optional x64 DLL inputs up front (fail closed on any 32-bit DLL)
    x64_dll_inputs: list[Path] = []
    if binkw64_path is not None:
        x64_dll_inputs.append(Path(binkw64_path).resolve())
    for extra in extra_x64_dlls:
        x64_dll_inputs.append(Path(extra).resolve())
    verified_x64_dlls: list[tuple[Path, dict[str, Any]]] = [
        (p, verify_amd64_pe(p, label=f"x64 DLL ({p.name})")) for p in x64_dll_inputs
    ]

    resolved_pdb: Path | None = None
    if pdb_path is not None:
        resolved_pdb = Path(pdb_path).resolve()
        if not resolved_pdb.is_file():
            raise FileNotFoundError(f"PDB file not found: {resolved_pdb}")
    elif auto_copy_sibling_pdb:
        cand_pdb = src_exe.with_suffix(".pdb")
        if cand_pdb.is_file():
            resolved_pdb = cand_pdb

    dst_out_dir.mkdir(parents=True, exist_ok=True)

    # Clean any stale x86 binaries left in an existing out_dir so re-staging stays spotless
    for stale in list(dst_out_dir.iterdir()):
        if stale.is_file() and not _is_reparse_point_or_symlink(stale):
            pe_check = inspect_pe_binary(stale)
            if pe_check["arch"] == "x86":
                stale.unlink()

    # 2. Copy native AMD64 executable, optional PDB, and optional x64 DLLs
    final_exe_name = exe_name.strip() if exe_name else src_exe.name
    if not final_exe_name.lower().endswith(".exe"):
        final_exe_name = f"{final_exe_name}.exe"
    staged_exe_path = dst_out_dir / final_exe_name
    _remove_existing_staging_entry(staged_exe_path)
    shutil.copy2(src_exe, staged_exe_path)

    staged_pdb_path: Path | None = None
    if resolved_pdb is not None:
        staged_pdb_path = dst_out_dir / resolved_pdb.name
        _remove_existing_staging_entry(staged_pdb_path)
        shutil.copy2(resolved_pdb, staged_pdb_path)

    staged_x64_dll_records: list[dict[str, Any]] = []
    reserved_root_names: set[str] = {
        final_exe_name.lower(),
        "x64_launch_staging.json",
    }
    if staged_pdb_path is not None:
        reserved_root_names.add(staged_pdb_path.name.lower())

    for dll_src, dll_pe in verified_x64_dlls:
        dll_dst = dst_out_dir / dll_src.name
        _remove_existing_staging_entry(dll_dst)
        shutil.copy2(dll_src, dll_dst)
        reserved_root_names.add(dll_src.name.lower())
        staged_x64_dll_records.append(
            {
                "name": dll_src.name,
                "source_path": str(dll_src),
                "staged_path": str(dll_dst),
                "pe_machine": dll_pe["machine_hex"],
                "pe_magic": dll_pe["magic_hex"],
                "size_bytes": dll_pe["size_bytes"],
                "sha256": dll_pe["sha256"],
            }
        )

    # 3. Walk --game-dir root: link asset dirs, copy non-PE data files, EXCLUDE all 32-bit x86 binaries
    excluded_dir_names = {d.strip().lower() for d in exclude_dirs if d.strip()}
    linked_asset_dirs: list[dict[str, Any]] = []
    staged_data_files: list[dict[str, Any]] = []
    excluded_x86_binaries: list[dict[str, Any]] = []
    excluded_other_binaries: list[dict[str, Any]] = []

    for entry in sorted(src_game_dir.iterdir(), key=lambda p: p.name.lower()):
        entry_resolved = entry.resolve()
        # Guard against self-linking if --out-dir is placed inside --game-dir
        if entry_resolved == dst_out_dir or dst_out_dir.is_relative_to(entry_resolved):
            continue

        if entry.is_dir():
            if entry.name.lower() in excluded_dir_names:
                continue
            dst_sub = dst_out_dir / entry.name
            link_method = _link_asset_directory(entry_resolved, dst_sub)
            linked_asset_dirs.append(
                {
                    "name": entry.name,
                    "source_path": str(entry_resolved),
                    "staged_path": str(dst_sub),
                    "link_method": link_method,
                    "accessible": dst_sub.is_dir(),
                }
            )
            continue

        if not entry.is_file():
            continue

        ext = entry.suffix.lower()
        pe_info = inspect_pe_binary(entry)

        # Explicitly audit and EXCLUDE all 32-bit x86 (Machine=0x014c) DLLs & EXEs
        if pe_info["arch"] == "x86":
            if ext == ".dll":
                reason = "x86_pe32_dll_excluded"
            elif ext == ".exe":
                reason = "x86_pe32_exe_excluded"
            else:
                reason = "x86_pe32_binary_excluded"
            excluded_x86_binaries.append(
                {
                    "name": entry.name,
                    "source_path": str(entry_resolved),
                    "extension": ext,
                    "size_bytes": pe_info["size_bytes"],
                    "pe_machine": pe_info["machine_hex"],
                    "pe_magic": pe_info["magic_hex"],
                    "reason": reason,
                }
            )
            continue

        # Exclude any other executable/DLL/binary image from the 32-bit game root
        if pe_info["is_pe"] or ext in BINARY_EXTENSIONS:
            excluded_other_binaries.append(
                {
                    "name": entry.name,
                    "source_path": str(entry_resolved),
                    "extension": ext,
                    "size_bytes": pe_info["size_bytes"],
                    "pe_machine": pe_info["machine_hex"],
                    "pe_magic": pe_info["magic_hex"],
                    "reason": "non_x86_binary_excluded_from_game_root",
                }
            )
            continue

        # Skip colliding reserved names (staged exe / pdb / x64 dlls / receipt)
        if entry.name.lower() in reserved_root_names:
            continue

        # Architecture-independent data/config file in game root -> copy into staging root
        dst_file = dst_out_dir / entry.name
        _remove_existing_staging_entry(dst_file)
        shutil.copy2(entry_resolved, dst_file)
        staged_data_files.append(
            {
                "name": entry.name,
                "source_path": str(entry_resolved),
                "staged_path": str(dst_file),
                "size_bytes": pe_info["size_bytes"],
            }
        )

    # 4. Independent post-staging root audit (fail closed if ANY x86 binary is present)
    audit = audit_staging_root(dst_out_dir)
    if not audit["zero_x86_dlls_in_staging_root"]:
        raise RuntimeError(
            f"Staging root audit failed: found 32-bit x86 binaries in {dst_out_dir}: "
            f"{audit['x86_binaries_in_staging_root']}"
        )

    receipt: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "exe_source": str(src_exe),
        "staged_exe": str(staged_exe_path),
        "staged_exe_pe": {
            "machine": exe_pe_info["machine_hex"],
            "magic": exe_pe_info["magic_hex"],
            "size_bytes": exe_pe_info["size_bytes"],
            "sha256": exe_pe_info["sha256"],
        },
        "staged_pdb": str(staged_pdb_path) if staged_pdb_path is not None else None,
        "staged_x64_dlls": staged_x64_dll_records,
        "game_dir": str(src_game_dir),
        "out_dir": str(dst_out_dir),
        "linked_asset_dirs": linked_asset_dirs,
        "staged_data_files": staged_data_files,
        "excluded_x86_binaries": excluded_x86_binaries,
        "excluded_x86_count": len(excluded_x86_binaries),
        "excluded_other_binaries": excluded_other_binaries,
        "audit": audit,
        "zero_x86_dlls_in_staging_root": bool(audit["zero_x86_dlls_in_staging_root"]),
    }

    receipt_path = dst_out_dir / "x64_launch_staging.json"
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    receipt["receipt_path"] = str(receipt_path)
    return receipt


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Create a clean isolated x64 launch staging directory from a native AMD64 .exe "
            "and an original 32-bit game install folder, excluding all 32-bit x86 DLLs/EXEs."
        )
    )
    parser.add_argument(
        "--exe",
        type=Path,
        required=True,
        help="Path to the native AMD64 PE32+ executable to stage.",
    )
    parser.add_argument(
        "--game-dir",
        type=Path,
        required=True,
        help="Path to the original 32-bit game install folder containing assets and legacy DLLs.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output isolated x64 staging directory.",
    )
    parser.add_argument(
        "--exe-name",
        type=str,
        default=None,
        help="Optional override filename for the staged AMD64 executable.",
    )
    parser.add_argument(
        "--pdb",
        type=Path,
        default=None,
        help="Optional .pdb symbol file to copy into the staging root.",
    )
    parser.add_argument(
        "--binkw64",
        type=Path,
        default=None,
        help="Optional native AMD64 binkw64.dll to verify and copy into the staging root.",
    )
    parser.add_argument(
        "--extra-x64-dll",
        action="append",
        type=Path,
        default=[],
        help="Optional additional native AMD64 DLL to verify and copy into the staging root (repeatable).",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Optional subdirectory name under --game-dir to exclude from linking (repeatable).",
    )
    parser.add_argument(
        "--no-auto-pdb",
        action="store_true",
        default=False,
        help="Disable automatic copying of a sibling <exe>.pdb file if present.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional additional path to write the win2win.x64-launch-staging.v1 JSON receipt.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    receipt = stage_x64_launch_dir(
        exe_path=args.exe,
        game_dir=args.game_dir,
        out_dir=args.out_dir,
        exe_name=args.exe_name,
        pdb_path=args.pdb,
        binkw64_path=args.binkw64,
        extra_x64_dlls=args.extra_x64_dll,
        exclude_dirs=args.exclude_dir,
        auto_copy_sibling_pdb=not args.no_auto_pdb,
    )
    payload = json.dumps(receipt, indent=2)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
