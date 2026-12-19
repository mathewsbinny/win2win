"""Shared build, PE verification, and manifest validation core for BFBC2 hybrid verifiers.

Consolidates the shared Stage S2 Win32 x86 hybrid DLL (`bfbc2_hybrid.dll`) build
configuration, `/MT` import-isolation checks, `vcvars32` toolchain discovery/invocation,
and `bfbc2_hooks.json` manifest prefix verification used by both
`verify_bfbc2_hybrid_dll.py` and `verify_hybrid_end_to_end.py`.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import Mapping

import pefile

HERE = Path(__file__).resolve().parent
RECON_ROOT = HERE.parent
if str(RECON_ROOT) not in sys.path:
    sys.path.insert(0, str(RECON_ROOT))

from win2win_common import (  # noqa: E402
    PE32_MAGIC,
    PE_MACHINE_I386,
    find_vcvars,
    run_subprocess_safe,
    sha256_file,
)

__all__ = [
    "HERE",
    "RECON_ROOT",
    "COMPILER",
    "DYNAMIC_CRT_PREFIXES",
    "EXPECTED_EXPORTS",
    "DEFAULT_SUBPROCESS_TIMEOUT",
    "run",
    "find_vcvars32",
    "load_vcvars32_env",
    "verify_dll_pe",
    "verify_dll_pe_isolated",
    "verify_manifest_against_image",
    "build_bfbc2_hybrid_cl_args",
    "build_bfbc2_hybrid_dll",
]

COMPILER = [
    "cl",
    "/nologo",
    "/MP",
    "/bigobj",
    "/std:c++20",
    "/O2",
    "/Oy-",
    "/W4",
    "/WX",
    "/wd4324",
    "/EHsc",
]

DYNAMIC_CRT_PREFIXES = (
    "vcruntime",
    "ucrtbase",
    "api-ms-win-crt-",
    "msvcr",
    "msvcp",
)

EXPECTED_EXPORTS = (
    "w2w_bfbc2_hook_count",
    "w2w_bfbc2_install_hooks",
    "w2w_bfbc2_uninstall_hooks",
    "w2w_bfbc2_self_test",
)

DEFAULT_SUBPROCESS_TIMEOUT = 900.0


def run(
    cwd: Path,
    *args: object,
    env: Mapping[str, str] | None = None,
    check: bool = True,
    timeout: float = DEFAULT_SUBPROCESS_TIMEOUT,
) -> subprocess.CompletedProcess[str]:
    """Run a build or verification command safely (`shell=False`, finite timeout)."""
    cmd = [str(a) for a in args]
    result = run_subprocess_safe(
        cmd,
        timeout=timeout,
        cwd=cwd,
        env=env,
        check=False,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def find_vcvars32() -> Path | None:
    """Locate MSVC `vcvars32.bat` via `win2win_common.find_vcvars('x86')`."""
    return find_vcvars("x86")


def load_vcvars32_env(*, timeout: float = 60.0) -> dict[str, str]:
    """Capture the Windows x86 MSVC build environment by invoking `vcvars32.bat`."""
    vcvars32 = find_vcvars32()
    if vcvars32 is None:
        raise RuntimeError("Could not locate MSVC vcvars32.bat via vswhere or standard VS paths")
    proc = run_subprocess_safe(
        ["cmd.exe", "/d", "/s", "/c", f'call "{vcvars32}" >nul && set'],
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"vcvars32.bat failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    env: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key:
                env[key] = value
    if not env:
        raise RuntimeError("vcvars32.bat produced an empty environment")
    return env


def verify_dll_pe(dll_path: Path) -> list[str]:
    """Verify `bfbc2_hybrid.dll` is i386 PE32, `/MT`-isolated (`kernel32.dll` only), and exports required symbols."""
    pe = pefile.PE(str(dll_path))
    try:
        if pe.FILE_HEADER.Machine != PE_MACHINE_I386:
            raise ValueError(
                f"expected i386 (0x{PE_MACHINE_I386:04x}), got 0x{pe.FILE_HEADER.Machine:04x}"
            )
        if pe.OPTIONAL_HEADER.Magic != PE32_MAGIC:
            raise ValueError(
                f"expected PE32 (0x{PE32_MAGIC:04x}), got 0x{pe.OPTIONAL_HEADER.Magic:04x}"
            )

        imported_dlls: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("ascii", errors="replace").lower()
                imported_dlls.append(dll_name)
                if any(dll_name.startswith(prefix) for prefix in DYNAMIC_CRT_PREFIXES):
                    raise ValueError(f"bfbc2_hybrid.dll has dynamic CRT import: {dll_name}")

        if imported_dlls != ["kernel32.dll"]:
            raise ValueError(
                f"bfbc2_hybrid.dll must import ONLY kernel32.dll (/MT-isolated), got {imported_dlls}"
            )

        exported_names: set[str] = set()
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if sym.name:
                    exported_names.add(sym.name.decode("ascii", errors="replace"))
        missing = [name for name in EXPECTED_EXPORTS if name not in exported_names]
        if missing:
            raise ValueError(f"bfbc2_hybrid.dll missing expected exports: {missing}")
        return imported_dlls
    finally:
        pe.close()


# Backwards-compatible alias used by verify_hybrid_end_to_end.py
verify_dll_pe_isolated = verify_dll_pe


def verify_manifest_against_image(manifest: dict, image_path: Path) -> None:
    """Verify `bfbc2_hooks.json` SHA-256, `ImageBase`, and every 5-byte hook prefix against `image_path`."""
    actual_sha = sha256_file(image_path)
    expected_sha = manifest["image_sha256"].lower()
    if actual_sha != expected_sha:
        raise ValueError(
            f"image sha256 mismatch: expected {expected_sha}, got {actual_sha}"
        )

    pe = pefile.PE(str(image_path), fast_load=True)
    try:
        preferred_base = int(manifest["preferred_image_base"], 16)
        if pe.OPTIONAL_HEADER.ImageBase != preferred_base:
            raise ValueError(
                f"ImageBase mismatch: manifest=0x{preferred_base:08x}, "
                f"pe=0x{pe.OPTIONAL_HEADER.ImageBase:08x}"
            )
        for hook in manifest["hooks"]:
            va = int(hook["target_va"], 16)
            expected_hex = hook["expected_prefix_hex"].lower()
            expected_bytes = bytes.fromhex(expected_hex)
            if len(expected_bytes) != 5:
                raise ValueError(
                    f"hook {hook['name']} prefix must be 5 bytes, got {len(expected_bytes)}"
                )
            rva = va - preferred_base
            actual_bytes = pe.get_data(rva, len(expected_bytes))
            if actual_bytes != expected_bytes:
                raise ValueError(
                    f"hook {hook['name']} at 0x{va:08x} prefix mismatch: "
                    f"expected {expected_hex}, got {actual_bytes.hex()}"
                )
    finally:
        pe.close()


# Exact ordered profile directory sequence for bfbc2_hybrid.dll include paths.
_PROFILE_INCLUDE_NAMES: tuple[str, ...] = (
    "thread_handle_table",
    "startup_slots_01405b6c",
    "startup_slot_01405b70",
    "startup_slots_01405b74",
    "startup_slots_01405b80",
    "startup_slots_01405b8c",
    "startup_slots_01405b9c",
    "startup_slots_01405bb4",
    "startup_bulk_auto",
    "startup_bulk_typeinfo",
    *(f"startup_bulk_typeinfo_4arg_{n}" for n in range(4)),
    "startup_bulk_ctors",
    "rtti_bulk_methods",
    "havok_mopp_assembler",
    "havok_core_classes",
    "havok_physics_and_anim",
    *(f"engine_bulk_callgraph_{n}" for n in range(126)),
    *(f"engine_bulk_callgraph_{n}" for n in range(128, 147)),
    *(f"engine_bulk_leaves_{n}" for n in range(27)),
    "frostbite_ai_and_pathfinding",
    "frostbite_animation_and_ik",
    "frostbite_audio_and_net",
    "frostbite_bundles_and_streaming",
    "frostbite_core_rtti",
    "frostbite_dx11_and_lighting",
    "frostbite_entity_and_gameplay",
    "frostbite_math_and_io",
    "frostbite_memory_and_streams",
    "frostbite_mp_and_replication",
    "frostbite_ragdoll_and_collision",
    "frostbite_render_and_input",
    "frostbite_rtti_and_reflection",
    "frostbite_scripting_and_events",
    "frostbite_sound_and_mixer",
    "frostbite_terrain_and_destruction",
    "frostbite_ui_and_hud",
    "frostbite_vfs_and_platform",
    "frostbite_weapons_and_vehicles",
    "frostbite_world_and_fx",
    "frostbite_hot_path_callees",
    "frostbite_hot_path_callees_2",
    *(f"engine_bulk_cfg_{n}" for n in range(32)),
    "engine_ghidra_giant_0",
    "frostbite_top_blockers",
    "engine_ghidra_giant_1",
    *(f"engine_bulk_cfg_{n}" for n in range(32, 56)),
    *(f"frostbite_called_blockers_{n}" for n in range(6)),
    *(f"engine_ghidra_giant_{n}" for n in range(2, 5)),
    *(f"engine_bulk_cfg_{n}" for n in range(56, 72)),
    *(f"frostbite_called_blockers_{n}" for n in range(6, 9)),
    *(f"engine_ghidra_giant_{n}" for n in range(5, 13)),
    *(f"engine_bulk_cfg_giant_{n}" for n in range(4)),
    *(f"engine_ghidra_giant_{n}" for n in range(13, 18)),
    *(f"engine_bulk_cfg_{n}" for n in range(72, 88)),
    "engine_bulk_cfg_giant_4",
    "engine_bulk_cfg_giant_5",
    "engine_ghidra_giant_18",
    *(f"engine_bulk_cfg_{n}" for n in range(88, 114)),
    "engine_bulk_cfg_giant_6",
    *(f"engine_ghidra_giant_{n}" for n in range(19, 36)),
    *(f"frostbite_called_blockers_{n}" for n in range(9, 13)),
    *(f"engine_bulk_cfg_{n}" for n in range(114, 126)),
    *(f"engine_bulk_cfg_giant_{n}" for n in range(7, 17)),
    *(f"frostbite_called_blockers_{n}" for n in range(13, 17)),
    *(f"engine_ghidra_giant_{n}" for n in range(36, 46)),
    *(f"engine_bulk_cfg_ltcg_{n}" for n in range(8)),
    *(f"engine_ghidra_giant_{n}" for n in range(46, 90)),
    *(f"engine_ghidra_medium_{n}" for n in range(8)),
    *(f"engine_bulk_cfg_ltcg_giant_{n}" for n in range(4)),
    *(f"engine_ghidra_medium_{n}" for n in range(8, 64)),
    *(f"engine_ghidra_small_{n}" for n in range(40)),
    *(f"engine_ghidra_tiny_{n}" for n in (0, 2, 3, 5, 6, 7, 8, 10, 11)),
    "engine_bulk_cfg_simd_0",
    "engine_bulk_cfg_simd_1",
    *(f"frostbite_called_blockers_{n}" for n in range(17, 23)),
)

# Profiles whose .cpp basename differs from their directory name.
_PROFILE_CPP_OVERRIDES: dict[str, str] = {
    "startup_slots_01405b6c": "single_mgr.cpp",
    "startup_slot_01405b70": "timer_calibration.cpp",
}


def _write_isolated_stub_wrapper(
    out: Path,
    profile_name: str,
    suffix: str,
    *,
    disable_warning_4172: bool = False,
) -> Path:
    """Emit a tiny wrapper `.cpp` that namespaces shared Ghidra stub helper symbols."""
    src_path = RECON_ROOT / "profiles" / profile_name / f"{profile_name}.cpp"
    wrapper_path = out / f"w2w_wrap_{profile_name}.cpp"
    lines: list[str] = []
    if disable_warning_4172:
        lines.append("#pragma warning(disable: 4172)")
    lines.extend(
        [
            f"#define win2win_reset_stub_ret_buf win2win_reset_stub_ret_buf_{suffix}",
            f"#define win2win_vtable_ptr_stub win2win_vtable_ptr_stub_{suffix}",
            f"#define win2win_reset_pe_globals win2win_reset_pe_globals_{suffix}",
            f'#include "{src_path.as_posix()}"',
        ]
    )
    wrapper_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return wrapper_path


def _profile_cpp(profile_name: str) -> Path:
    cpp_name = _PROFILE_CPP_OVERRIDES.get(profile_name, f"{profile_name}.cpp")
    return RECON_ROOT / "profiles" / profile_name / cpp_name


def build_bfbc2_hybrid_cl_args(out: Path, dll_path: Path | None = None) -> list[str | Path]:
    """Assemble the complete MSVC `cl` argument list (and emit wrapper TUs) for `bfbc2_hybrid.dll`."""
    target_dll = dll_path if dll_path is not None else (out / "bfbc2_hybrid.dll")

    # Direct profiles compiled before the wrapped Ghidra giant/medium/small/tiny batches.
    pre_wrap_profiles: tuple[str, ...] = (
        "thread_handle_table",
        "startup_slots_01405b6c",
        "startup_slot_01405b70",
        "startup_slots_01405b74",
        "startup_slots_01405b80",
        "startup_slots_01405b8c",
        "startup_slots_01405b9c",
        "startup_slots_01405bb4",
        "startup_bulk_auto",
        "startup_bulk_typeinfo",
        *(f"startup_bulk_typeinfo_4arg_{n}" for n in range(4)),
        "startup_bulk_ctors",
        "rtti_bulk_methods",
        "havok_mopp_assembler",
        "havok_core_classes",
        "havok_physics_and_anim",
        *(f"engine_bulk_callgraph_{n}" for n in range(126)),
        *(f"engine_bulk_callgraph_{n}" for n in range(128, 147)),
        *(f"engine_bulk_leaves_{n}" for n in range(27)),
        "frostbite_ai_and_pathfinding",
        "frostbite_animation_and_ik",
        "frostbite_audio_and_net",
        "frostbite_bundles_and_streaming",
        "frostbite_core_rtti",
        "frostbite_dx11_and_lighting",
        "frostbite_entity_and_gameplay",
        "frostbite_math_and_io",
        "frostbite_memory_and_streams",
        "frostbite_mp_and_replication",
        "frostbite_ragdoll_and_collision",
        "frostbite_render_and_input",
        "frostbite_rtti_and_reflection",
        "frostbite_scripting_and_events",
        "frostbite_sound_and_mixer",
        "frostbite_terrain_and_destruction",
        "frostbite_ui_and_hud",
        "frostbite_vfs_and_platform",
        "frostbite_weapons_and_vehicles",
        "frostbite_world_and_fx",
        "frostbite_hot_path_callees",
        "frostbite_hot_path_callees_2",
        *(f"engine_bulk_cfg_{n}" for n in range(32)),
        "engine_ghidra_giant_0",
        "frostbite_top_blockers",
        "engine_ghidra_giant_1",
        *(f"engine_bulk_cfg_{n}" for n in range(32, 56)),
        *(f"frostbite_called_blockers_{n}" for n in range(6)),
        *(f"engine_ghidra_giant_{n}" for n in range(2, 5)),
        *(f"engine_bulk_cfg_{n}" for n in range(56, 72)),
        *(f"frostbite_called_blockers_{n}" for n in range(6, 9)),
        *(f"engine_ghidra_giant_{n}" for n in range(5, 13)),
        *(f"engine_bulk_cfg_giant_{n}" for n in range(4)),
        *(f"engine_ghidra_giant_{n}" for n in range(13, 18)),
        *(f"engine_bulk_cfg_{n}" for n in range(72, 88)),
        "engine_bulk_cfg_giant_4",
        "engine_bulk_cfg_giant_5",
        "engine_ghidra_giant_18",
        *(f"engine_bulk_cfg_{n}" for n in range(88, 114)),
        "engine_bulk_cfg_giant_6",
        *(f"engine_ghidra_giant_{n}" for n in range(19, 36)),
        *(f"frostbite_called_blockers_{n}" for n in range(9, 13)),
        *(f"engine_bulk_cfg_{n}" for n in range(114, 126)),
        *(f"engine_bulk_cfg_giant_{n}" for n in range(7, 17)),
        *(f"frostbite_called_blockers_{n}" for n in range(13, 17)),
        "engine_ghidra_giant_36",
    )

    cl_args: list[str | Path] = [
        *COMPILER[1:],
        "/MT",
        "/LD",
        f"/I{HERE}",
        *(f"/I{RECON_ROOT / 'profiles' / name}" for name in _PROFILE_INCLUDE_NAMES),
        f"/I{RECON_ROOT / 'fixtures' / 'resource_object'}",
        HERE / "hybrid_detour.cpp",
        HERE / "bfbc2_hybrid_dll.cpp",
        HERE / "bfbc2_rtti_reflection_bridge.cpp",
        *(_profile_cpp(name) for name in pre_wrap_profiles),
        *(
            _write_isolated_stub_wrapper(
                out,
                f"engine_ghidra_giant_{n}",
                f"g{n}",
                disable_warning_4172=True,
            )
            for n in range(37, 90)
        ),
        *(_profile_cpp(f"engine_bulk_cfg_ltcg_{n}") for n in range(8)),
        *(_profile_cpp(f"engine_bulk_cfg_ltcg_giant_{n}") for n in range(4)),
        *(
            _write_isolated_stub_wrapper(out, f"engine_ghidra_medium_{n}", f"gm{n}")
            for n in range(64)
        ),
        *(
            _write_isolated_stub_wrapper(out, f"engine_ghidra_small_{n}", f"gs{n}")
            for n in range(40)
        ),
        *(
            _write_isolated_stub_wrapper(out, f"engine_ghidra_tiny_{n}", f"gt{n}")
            for n in (0, 2, 3, 5, 6, 7, 8, 10, 11)
        ),
        _profile_cpp("engine_bulk_cfg_simd_0"),
        _profile_cpp("engine_bulk_cfg_simd_1"),
        _profile_cpp("frostbite_called_blockers_17"),
        _profile_cpp("frostbite_called_blockers_18"),
        *(
            _write_isolated_stub_wrapper(out, f"frostbite_called_blockers_{n}", f"cblk{n}")
            for n in (19, 20, 21)
        ),
        _profile_cpp("frostbite_called_blockers_22"),
        RECON_ROOT / "fixtures" / "resource_object" / "resource_object.cpp",
        f"/Fe{target_dll}",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    ]
    return cl_args


def build_bfbc2_hybrid_dll(
    out: Path,
    *,
    dll_path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Compile and link `/MT`-isolated `bfbc2_hybrid.dll` via response file in `out`."""
    target_dll = dll_path if dll_path is not None else (out / "bfbc2_hybrid.dll")
    cl_args = build_bfbc2_hybrid_cl_args(out, dll_path=target_dll)
    rsp_path = out / "bfbc2_hybrid_cl_args.rsp"
    rsp_path.write_text(
        "\n".join(f'"{a}"' if " " in str(a) else str(a) for a in cl_args) + "\n",
        encoding="utf-8",
    )
    run(out, COMPILER[0], f"@{rsp_path}", env=env)
    return target_dll
