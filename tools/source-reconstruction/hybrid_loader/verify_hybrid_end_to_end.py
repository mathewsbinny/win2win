"""Unified Stage S2 end-to-end hybrid verification.

Compiles the real /MT-isolated bfbc2_hybrid.dll (strictly kernel32.dll-only),
bfbc2_hybrid_launcher.exe (CREATE_SUSPENDED injector), and a lightweight native
Win32 x86 /MD host executable, injects bfbc2_hybrid.dll before main(), verifies
live 5-byte JMP rel32 detours execute real recovered BFBC2 C++ bodies with
register/stack preservation, validates win2win.hybrid-telemetry.v1 output, and
confirms fail-closed prefix rejection. 100% CI-portable (no BFBC2Game.exe needed).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

import pefile

HERE = Path(__file__).resolve().parent
RECON_ROOT = HERE.parent
COMPILER = ["cl", "/nologo", "/MP", "/bigobj", "/std:c++20", "/O2", "/Oy-", "/W4", "/WX", "/wd4324", "/EHsc"]

EXPECTED_EXPORTS = (
    "w2w_bfbc2_hook_count",
    "w2w_bfbc2_install_hooks",
    "w2w_bfbc2_uninstall_hooks",
    "w2w_bfbc2_self_test",
)

E2E_HOST_SRC = r"""#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

struct ResourceBase32 {
    static constexpr std::uint32_t kExpectedVtable = 0x01411330u;

    std::uint32_t vtable_address;
    std::uint32_t cleared_word;
    std::uint16_t cleared_halfword;
    std::uint16_t constructor_argument;
};

struct ResourceObject32 {
    static constexpr std::uint32_t kExpectedVtable = 0x01412d20u;

    ResourceBase32 base;
    std::uint8_t cleared_byte;
    std::uint8_t opaque_tail[3];
};

struct alignas(16) Vec4f32 {
    float lanes[4];
};

static_assert(sizeof(ResourceBase32) == 12 && alignof(ResourceBase32) == 4);
static_assert(sizeof(ResourceObject32) == 16 && alignof(ResourceObject32) == 4);
static_assert(sizeof(Vec4f32) == 16 && alignof(Vec4f32) == 16);

// Unmodified host stubs with exact BFBC2 x86 calling conventions.
// Their unhooked bodies write sentinel failure values so main() can ONLY pass
// if bfbc2_hybrid.dll installed live detours before main() and executed the
// real recovered BFBC2 C++ implementations.
extern "C" __declspec(dllexport) __declspec(noinline) ResourceObject32* __fastcall
host_resource_object_init(ResourceObject32* self, void* /*edx*/, std::uint32_t argument) {
    volatile std::uint32_t sentinel = 0xDEADBEEFu ^ argument;
    if (self) {
        self->base.vtable_address = sentinel;
        self->base.cleared_word = sentinel;
        self->cleared_byte = 0xFFu;
    }
    return nullptr;
}

extern "C" __declspec(dllexport) __declspec(noinline) std::uint32_t __cdecl
host_init_atomic_reset(volatile long* flag) {
    volatile std::uint32_t sentinel = 0xBAD00001u;
    if (flag) {
        *flag = static_cast<long>(sentinel);
    }
    return 0xDEADBEEFu;
}

extern "C" __declspec(dllexport) __declspec(noinline) void __cdecl
host_init_vec4_1e9(Vec4f32* out_vec) {
    volatile float sentinel = -1.0f;
    if (out_vec) {
        for (int i = 0; i < 4; ++i) {
            out_vec->lanes[i] = sentinel;
        }
    }
}

int main() {
    // Non-volatile local sentinels to catch stack or callee-saved register corruption.
    const std::uint32_t guard_a = 0x13579BDFu;
    const std::uint32_t guard_b = 0x2468ACE0u;
    std::uint32_t checksum = 0u;

    for (std::uint32_t i = 0; i < 3u; ++i) {
        // 1. __fastcall / __thiscall: ResourceObject32::initialize
        ResourceObject32 obj{};
        std::memset(&obj, 0xCC, sizeof(obj));
        const std::uint32_t arg = 0x4100u + i;
        ResourceObject32* ret = host_resource_object_init(&obj, nullptr, arg);
        if (ret != &obj ||
            obj.base.vtable_address != ResourceObject32::kExpectedVtable ||
            obj.base.cleared_word != 0u ||
            obj.base.cleared_halfword != 0u ||
            obj.base.constructor_argument != static_cast<std::uint16_t>(arg) ||
            obj.cleared_byte != 0u) {
            std::fprintf(
                stderr,
                "resource_object_initialize detour mismatch iter=%u ret=%p vtable=0x%08x\n",
                i,
                static_cast<void*>(ret),
                obj.base.vtable_address);
            return 1;
        }
        checksum ^= obj.base.vtable_address + obj.base.constructor_argument;

        // 2. __cdecl: recovered_init_atomic_reset
        volatile long flag = static_cast<long>(0x55AA0001u + i);
        const std::uint32_t prev = host_init_atomic_reset(&flag);
        if (prev != (0x55AA0001u + i) || flag != 0L) {
            std::fprintf(
                stderr,
                "init_atomic_reset detour mismatch iter=%u prev=0x%08x flag=%ld\n",
                i,
                prev,
                flag);
            return 2;
        }
        checksum ^= prev;

        // 3. __cdecl: recovered_init_vec4_1e9_slot
        alignas(16) Vec4f32 vec{};
        host_init_vec4_1e9(&vec);
        for (int lane = 0; lane < 4; ++lane) {
            std::uint32_t bits = 0u;
            std::memcpy(&bits, &vec.lanes[lane], sizeof(bits));
            if (bits != 0x4E6E6B28u) {
                std::fprintf(
                    stderr,
                    "init_vec4_1e9_slot detour mismatch iter=%u lane=%d bits=0x%08x\n",
                    i,
                    lane,
                    bits);
                return 3;
            }
            checksum ^= bits;
        }
    }

    if (guard_a != 0x13579BDFu || guard_b != 0x2468ACE0u) {
        std::fprintf(stderr, "stack/register guard corrupted\n");
        return 4;
    }

    std::printf("E2E_HOST_OK checksum=0x%08x\n", checksum);
    return 0;
}
"""


def run(
    cwd: Path,
    *args: object,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(a) for a in args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(str(a) for a in args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def verify_dll_pe_isolated(dll_path: Path) -> list[str]:
    pe = pefile.PE(str(dll_path))
    try:
        if pe.FILE_HEADER.Machine != 0x014C:
            raise ValueError(f"expected i386 (0x014c), got 0x{pe.FILE_HEADER.Machine:04x}")
        if pe.OPTIONAL_HEADER.Magic != 0x010B:
            raise ValueError(f"expected PE32 (0x010b), got 0x{pe.OPTIONAL_HEADER.Magic:04x}")

        imported_dlls: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                imported_dlls.append(entry.dll.decode("ascii", errors="replace").lower())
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


def discover_host_export(exe_path: Path, symbol_substring: str) -> tuple[int, str]:
    pe = pefile.PE(str(exe_path))
    try:
        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            raise ValueError(f"{exe_path} has no export table")
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if not sym.name:
                continue
            name = sym.name.decode("ascii", errors="replace")
            if symbol_substring in name:
                rva = int(sym.address)
                prefix = pe.get_data(rva, 5)
                if len(prefix) != 5:
                    raise ValueError(f"failed to read 5-byte prefix for {name} at 0x{rva:x}")
                return rva, prefix.hex()
        raise ValueError(f"export matching {symbol_substring!r} not found in {exe_path}")
    finally:
        pe.close()


def verify_end_to_end(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)

    # 1. Build real /MT-isolated bfbc2_hybrid.dll
    dll_path = out / "bfbc2_hybrid.dll"
    cl_args = [
        *COMPILER[1:],
        "/MT",
        "/LD",
        f"/I{HERE}",
        f"/I{RECON_ROOT / 'profiles' / 'thread_handle_table'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slots_01405b6c'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slot_01405b70'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slots_01405b74'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slots_01405b80'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slots_01405b8c'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slots_01405b9c'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_slots_01405bb4'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_auto'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_typeinfo'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_typeinfo_4arg_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_typeinfo_4arg_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_typeinfo_4arg_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_typeinfo_4arg_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'startup_bulk_ctors'}",
        f"/I{RECON_ROOT / 'profiles' / 'rtti_bulk_methods'}",
        f"/I{RECON_ROOT / 'profiles' / 'havok_mopp_assembler'}",
        f"/I{RECON_ROOT / 'profiles' / 'havok_core_classes'}",
        f"/I{RECON_ROOT / 'profiles' / 'havok_physics_and_anim'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_11'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_12'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_13'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_14'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_15'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_16'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_17'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_18'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_19'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_20'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_21'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_22'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_23'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_24'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_25'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_26'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_27'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_28'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_29'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_30'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_31'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_32'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_33'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_34'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_35'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_36'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_37'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_38'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_39'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_40'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_41'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_42'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_43'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_44'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_45'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_46'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_47'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_48'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_49'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_50'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_51'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_52'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_53'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_54'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_55'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_56'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_57'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_58'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_59'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_60'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_61'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_62'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_63'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_64'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_65'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_66'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_67'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_68'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_69'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_70'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_71'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_72'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_73'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_74'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_75'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_76'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_77'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_78'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_79'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_80'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_81'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_82'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_83'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_84'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_85'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_86'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_87'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_88'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_89'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_90'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_91'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_92'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_93'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_94'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_95'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_96'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_97'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_98'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_99'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_100'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_101'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_102'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_103'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_104'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_105'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_106'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_107'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_108'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_109'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_110'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_111'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_112'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_113'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_114'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_115'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_116'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_117'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_118'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_119'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_120'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_121'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_122'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_123'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_124'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_125'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_128'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_129'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_130'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_131'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_132'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_133'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_134'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_135'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_136'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_137'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_138'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_139'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_140'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_141'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_142'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_143'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_144'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_145'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_callgraph_146'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_11'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_12'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_13'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_14'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_15'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_16'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_17'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_18'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_19'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_20'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_21'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_22'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_23'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_24'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_25'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_leaves_26'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_ai_and_pathfinding'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_animation_and_ik'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_audio_and_net'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_bundles_and_streaming'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_core_rtti'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_dx11_and_lighting'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_entity_and_gameplay'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_math_and_io'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_memory_and_streams'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_mp_and_replication'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_ragdoll_and_collision'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_render_and_input'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_rtti_and_reflection'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_scripting_and_events'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_sound_and_mixer'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_terrain_and_destruction'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_ui_and_hud'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_vfs_and_platform'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_weapons_and_vehicles'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_world_and_fx'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_hot_path_callees'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_hot_path_callees_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_11'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_12'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_13'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_14'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_15'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_16'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_17'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_18'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_19'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_20'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_21'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_22'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_23'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_24'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_25'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_26'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_27'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_28'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_29'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_30'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_31'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_top_blockers'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_32'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_33'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_34'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_35'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_36'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_37'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_38'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_39'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_40'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_41'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_42'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_43'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_44'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_45'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_46'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_47'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_48'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_49'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_50'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_51'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_52'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_53'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_54'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_55'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_56'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_57'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_58'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_59'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_60'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_61'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_62'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_63'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_64'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_65'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_66'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_67'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_68'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_69'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_70'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_71'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_11'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_12'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_13'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_14'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_15'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_16'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_17'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_72'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_73'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_74'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_75'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_76'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_77'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_78'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_79'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_80'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_81'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_82'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_83'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_84'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_85'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_86'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_87'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_18'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_88'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_89'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_90'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_91'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_92'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_93'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_94'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_95'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_96'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_97'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_98'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_99'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_100'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_101'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_102'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_103'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_104'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_105'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_106'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_107'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_108'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_109'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_110'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_111'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_112'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_113'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_19'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_20'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_21'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_22'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_23'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_24'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_25'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_26'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_27'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_28'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_29'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_30'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_31'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_32'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_33'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_34'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_35'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_11'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_12'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_114'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_115'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_116'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_117'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_118'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_119'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_120'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_121'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_122'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_123'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_124'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_125'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_giant_11'}",
        *[f"/I{RECON_ROOT / 'profiles' / f'engine_bulk_cfg_giant_{n}'}" for n in range(12, 17)],
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_13'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_14'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_15'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_16'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_36'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_37'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_38'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_39'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_40'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_41'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_42'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_43'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_44'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_45'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_46'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_47'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_48'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_49'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_50'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_giant_51'}",
        *[f"/I{RECON_ROOT / 'profiles' / f'engine_ghidra_giant_{n}'}" for n in range(52, 90)],
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_4'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_5'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_6'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_7'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_giant_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_giant_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_giant_2'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_ltcg_giant_3'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_8'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_9'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_10'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_11'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_12'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_13'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_14'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_15'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_16'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_17'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_18'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_ghidra_medium_19'}",
        *[f"/I{RECON_ROOT / 'profiles' / f'engine_ghidra_medium_{n}'}" for n in range(20, 64)],
        *[f"/I{RECON_ROOT / 'profiles' / f'engine_ghidra_small_{n}'}" for n in range(40)],
        *[f"/I{RECON_ROOT / 'profiles' / f'engine_ghidra_tiny_{n}'}" for n in (0, 2, 3, 5, 6, 7, 8, 10, 11)],
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_simd_0'}",
        f"/I{RECON_ROOT / 'profiles' / 'engine_bulk_cfg_simd_1'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_17'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_18'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_19'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_20'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_21'}",
        f"/I{RECON_ROOT / 'profiles' / 'frostbite_called_blockers_22'}",
        f"/I{RECON_ROOT / 'fixtures' / 'resource_object'}",
        HERE / "hybrid_detour.cpp",
        HERE / "bfbc2_hybrid_dll.cpp",
        HERE / "bfbc2_rtti_reflection_bridge.cpp",
        RECON_ROOT / "profiles" / "thread_handle_table" / "thread_handle_table.cpp",
        RECON_ROOT / "profiles" / "startup_slots_01405b6c" / "single_mgr.cpp",
        RECON_ROOT / "profiles" / "startup_slot_01405b70" / "timer_calibration.cpp",
        RECON_ROOT / "profiles" / "startup_slots_01405b74" / "startup_slots_01405b74.cpp",
        RECON_ROOT / "profiles" / "startup_slots_01405b80" / "startup_slots_01405b80.cpp",
        RECON_ROOT / "profiles" / "startup_slots_01405b8c" / "startup_slots_01405b8c.cpp",
        RECON_ROOT / "profiles" / "startup_slots_01405b9c" / "startup_slots_01405b9c.cpp",
        RECON_ROOT / "profiles" / "startup_slots_01405bb4" / "startup_slots_01405bb4.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_auto" / "startup_bulk_auto.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_typeinfo" / "startup_bulk_typeinfo.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_typeinfo_4arg_0" / "startup_bulk_typeinfo_4arg_0.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_typeinfo_4arg_1" / "startup_bulk_typeinfo_4arg_1.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_typeinfo_4arg_2" / "startup_bulk_typeinfo_4arg_2.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_typeinfo_4arg_3" / "startup_bulk_typeinfo_4arg_3.cpp",
        RECON_ROOT / "profiles" / "startup_bulk_ctors" / "startup_bulk_ctors.cpp",
        RECON_ROOT / "profiles" / "rtti_bulk_methods" / "rtti_bulk_methods.cpp",
        RECON_ROOT / "profiles" / "havok_mopp_assembler" / "havok_mopp_assembler.cpp",
        RECON_ROOT / "profiles" / "havok_core_classes" / "havok_core_classes.cpp",
        RECON_ROOT / "profiles" / "havok_physics_and_anim" / "havok_physics_and_anim.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_0" / "engine_bulk_callgraph_0.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_1" / "engine_bulk_callgraph_1.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_2" / "engine_bulk_callgraph_2.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_3" / "engine_bulk_callgraph_3.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_4" / "engine_bulk_callgraph_4.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_5" / "engine_bulk_callgraph_5.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_6" / "engine_bulk_callgraph_6.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_7" / "engine_bulk_callgraph_7.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_8" / "engine_bulk_callgraph_8.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_9" / "engine_bulk_callgraph_9.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_10" / "engine_bulk_callgraph_10.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_11" / "engine_bulk_callgraph_11.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_12" / "engine_bulk_callgraph_12.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_13" / "engine_bulk_callgraph_13.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_14" / "engine_bulk_callgraph_14.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_15" / "engine_bulk_callgraph_15.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_16" / "engine_bulk_callgraph_16.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_17" / "engine_bulk_callgraph_17.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_18" / "engine_bulk_callgraph_18.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_19" / "engine_bulk_callgraph_19.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_20" / "engine_bulk_callgraph_20.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_21" / "engine_bulk_callgraph_21.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_22" / "engine_bulk_callgraph_22.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_23" / "engine_bulk_callgraph_23.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_24" / "engine_bulk_callgraph_24.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_25" / "engine_bulk_callgraph_25.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_26" / "engine_bulk_callgraph_26.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_27" / "engine_bulk_callgraph_27.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_28" / "engine_bulk_callgraph_28.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_29" / "engine_bulk_callgraph_29.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_30" / "engine_bulk_callgraph_30.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_31" / "engine_bulk_callgraph_31.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_32" / "engine_bulk_callgraph_32.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_33" / "engine_bulk_callgraph_33.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_34" / "engine_bulk_callgraph_34.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_35" / "engine_bulk_callgraph_35.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_36" / "engine_bulk_callgraph_36.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_37" / "engine_bulk_callgraph_37.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_38" / "engine_bulk_callgraph_38.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_39" / "engine_bulk_callgraph_39.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_40" / "engine_bulk_callgraph_40.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_41" / "engine_bulk_callgraph_41.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_42" / "engine_bulk_callgraph_42.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_43" / "engine_bulk_callgraph_43.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_44" / "engine_bulk_callgraph_44.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_45" / "engine_bulk_callgraph_45.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_46" / "engine_bulk_callgraph_46.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_47" / "engine_bulk_callgraph_47.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_48" / "engine_bulk_callgraph_48.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_49" / "engine_bulk_callgraph_49.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_50" / "engine_bulk_callgraph_50.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_51" / "engine_bulk_callgraph_51.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_52" / "engine_bulk_callgraph_52.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_53" / "engine_bulk_callgraph_53.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_54" / "engine_bulk_callgraph_54.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_55" / "engine_bulk_callgraph_55.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_56" / "engine_bulk_callgraph_56.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_57" / "engine_bulk_callgraph_57.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_58" / "engine_bulk_callgraph_58.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_59" / "engine_bulk_callgraph_59.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_60" / "engine_bulk_callgraph_60.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_61" / "engine_bulk_callgraph_61.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_62" / "engine_bulk_callgraph_62.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_63" / "engine_bulk_callgraph_63.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_64" / "engine_bulk_callgraph_64.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_65" / "engine_bulk_callgraph_65.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_66" / "engine_bulk_callgraph_66.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_67" / "engine_bulk_callgraph_67.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_68" / "engine_bulk_callgraph_68.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_69" / "engine_bulk_callgraph_69.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_70" / "engine_bulk_callgraph_70.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_71" / "engine_bulk_callgraph_71.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_72" / "engine_bulk_callgraph_72.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_73" / "engine_bulk_callgraph_73.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_74" / "engine_bulk_callgraph_74.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_75" / "engine_bulk_callgraph_75.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_76" / "engine_bulk_callgraph_76.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_77" / "engine_bulk_callgraph_77.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_78" / "engine_bulk_callgraph_78.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_79" / "engine_bulk_callgraph_79.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_80" / "engine_bulk_callgraph_80.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_81" / "engine_bulk_callgraph_81.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_82" / "engine_bulk_callgraph_82.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_83" / "engine_bulk_callgraph_83.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_84" / "engine_bulk_callgraph_84.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_85" / "engine_bulk_callgraph_85.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_86" / "engine_bulk_callgraph_86.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_87" / "engine_bulk_callgraph_87.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_88" / "engine_bulk_callgraph_88.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_89" / "engine_bulk_callgraph_89.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_90" / "engine_bulk_callgraph_90.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_91" / "engine_bulk_callgraph_91.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_92" / "engine_bulk_callgraph_92.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_93" / "engine_bulk_callgraph_93.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_94" / "engine_bulk_callgraph_94.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_95" / "engine_bulk_callgraph_95.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_96" / "engine_bulk_callgraph_96.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_97" / "engine_bulk_callgraph_97.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_98" / "engine_bulk_callgraph_98.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_99" / "engine_bulk_callgraph_99.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_100" / "engine_bulk_callgraph_100.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_101" / "engine_bulk_callgraph_101.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_102" / "engine_bulk_callgraph_102.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_103" / "engine_bulk_callgraph_103.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_104" / "engine_bulk_callgraph_104.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_105" / "engine_bulk_callgraph_105.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_106" / "engine_bulk_callgraph_106.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_107" / "engine_bulk_callgraph_107.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_108" / "engine_bulk_callgraph_108.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_109" / "engine_bulk_callgraph_109.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_110" / "engine_bulk_callgraph_110.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_111" / "engine_bulk_callgraph_111.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_112" / "engine_bulk_callgraph_112.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_113" / "engine_bulk_callgraph_113.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_114" / "engine_bulk_callgraph_114.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_115" / "engine_bulk_callgraph_115.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_116" / "engine_bulk_callgraph_116.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_117" / "engine_bulk_callgraph_117.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_118" / "engine_bulk_callgraph_118.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_119" / "engine_bulk_callgraph_119.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_120" / "engine_bulk_callgraph_120.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_121" / "engine_bulk_callgraph_121.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_122" / "engine_bulk_callgraph_122.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_123" / "engine_bulk_callgraph_123.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_124" / "engine_bulk_callgraph_124.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_125" / "engine_bulk_callgraph_125.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_128" / "engine_bulk_callgraph_128.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_129" / "engine_bulk_callgraph_129.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_130" / "engine_bulk_callgraph_130.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_131" / "engine_bulk_callgraph_131.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_132" / "engine_bulk_callgraph_132.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_133" / "engine_bulk_callgraph_133.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_134" / "engine_bulk_callgraph_134.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_135" / "engine_bulk_callgraph_135.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_136" / "engine_bulk_callgraph_136.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_137" / "engine_bulk_callgraph_137.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_138" / "engine_bulk_callgraph_138.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_139" / "engine_bulk_callgraph_139.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_140" / "engine_bulk_callgraph_140.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_141" / "engine_bulk_callgraph_141.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_142" / "engine_bulk_callgraph_142.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_143" / "engine_bulk_callgraph_143.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_144" / "engine_bulk_callgraph_144.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_145" / "engine_bulk_callgraph_145.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_callgraph_146" / "engine_bulk_callgraph_146.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_0" / "engine_bulk_leaves_0.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_1" / "engine_bulk_leaves_1.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_2" / "engine_bulk_leaves_2.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_3" / "engine_bulk_leaves_3.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_4" / "engine_bulk_leaves_4.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_5" / "engine_bulk_leaves_5.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_6" / "engine_bulk_leaves_6.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_7" / "engine_bulk_leaves_7.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_8" / "engine_bulk_leaves_8.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_9" / "engine_bulk_leaves_9.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_10" / "engine_bulk_leaves_10.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_11" / "engine_bulk_leaves_11.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_12" / "engine_bulk_leaves_12.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_13" / "engine_bulk_leaves_13.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_14" / "engine_bulk_leaves_14.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_15" / "engine_bulk_leaves_15.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_16" / "engine_bulk_leaves_16.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_17" / "engine_bulk_leaves_17.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_18" / "engine_bulk_leaves_18.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_19" / "engine_bulk_leaves_19.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_20" / "engine_bulk_leaves_20.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_21" / "engine_bulk_leaves_21.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_22" / "engine_bulk_leaves_22.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_23" / "engine_bulk_leaves_23.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_24" / "engine_bulk_leaves_24.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_25" / "engine_bulk_leaves_25.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_leaves_26" / "engine_bulk_leaves_26.cpp",
        RECON_ROOT / "profiles" / "frostbite_ai_and_pathfinding" / "frostbite_ai_and_pathfinding.cpp",
        RECON_ROOT / "profiles" / "frostbite_animation_and_ik" / "frostbite_animation_and_ik.cpp",
        RECON_ROOT / "profiles" / "frostbite_audio_and_net" / "frostbite_audio_and_net.cpp",
        RECON_ROOT / "profiles" / "frostbite_bundles_and_streaming" / "frostbite_bundles_and_streaming.cpp",
        RECON_ROOT / "profiles" / "frostbite_core_rtti" / "frostbite_core_rtti.cpp",
        RECON_ROOT / "profiles" / "frostbite_dx11_and_lighting" / "frostbite_dx11_and_lighting.cpp",
        RECON_ROOT / "profiles" / "frostbite_entity_and_gameplay" / "frostbite_entity_and_gameplay.cpp",
        RECON_ROOT / "profiles" / "frostbite_math_and_io" / "frostbite_math_and_io.cpp",
        RECON_ROOT / "profiles" / "frostbite_memory_and_streams" / "frostbite_memory_and_streams.cpp",
        RECON_ROOT / "profiles" / "frostbite_mp_and_replication" / "frostbite_mp_and_replication.cpp",
        RECON_ROOT / "profiles" / "frostbite_ragdoll_and_collision" / "frostbite_ragdoll_and_collision.cpp",
        RECON_ROOT / "profiles" / "frostbite_render_and_input" / "frostbite_render_and_input.cpp",
        RECON_ROOT / "profiles" / "frostbite_rtti_and_reflection" / "frostbite_rtti_and_reflection.cpp",
        RECON_ROOT / "profiles" / "frostbite_scripting_and_events" / "frostbite_scripting_and_events.cpp",
        RECON_ROOT / "profiles" / "frostbite_sound_and_mixer" / "frostbite_sound_and_mixer.cpp",
        RECON_ROOT / "profiles" / "frostbite_terrain_and_destruction" / "frostbite_terrain_and_destruction.cpp",
        RECON_ROOT / "profiles" / "frostbite_ui_and_hud" / "frostbite_ui_and_hud.cpp",
        RECON_ROOT / "profiles" / "frostbite_vfs_and_platform" / "frostbite_vfs_and_platform.cpp",
        RECON_ROOT / "profiles" / "frostbite_weapons_and_vehicles" / "frostbite_weapons_and_vehicles.cpp",
        RECON_ROOT / "profiles" / "frostbite_world_and_fx" / "frostbite_world_and_fx.cpp",
        RECON_ROOT / "profiles" / "frostbite_hot_path_callees" / "frostbite_hot_path_callees.cpp",
        RECON_ROOT / "profiles" / "frostbite_hot_path_callees_2" / "frostbite_hot_path_callees_2.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_0" / "engine_bulk_cfg_0.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_1" / "engine_bulk_cfg_1.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_2" / "engine_bulk_cfg_2.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_3" / "engine_bulk_cfg_3.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_4" / "engine_bulk_cfg_4.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_5" / "engine_bulk_cfg_5.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_6" / "engine_bulk_cfg_6.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_7" / "engine_bulk_cfg_7.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_8" / "engine_bulk_cfg_8.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_9" / "engine_bulk_cfg_9.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_10" / "engine_bulk_cfg_10.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_11" / "engine_bulk_cfg_11.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_12" / "engine_bulk_cfg_12.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_13" / "engine_bulk_cfg_13.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_14" / "engine_bulk_cfg_14.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_15" / "engine_bulk_cfg_15.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_16" / "engine_bulk_cfg_16.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_17" / "engine_bulk_cfg_17.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_18" / "engine_bulk_cfg_18.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_19" / "engine_bulk_cfg_19.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_20" / "engine_bulk_cfg_20.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_21" / "engine_bulk_cfg_21.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_22" / "engine_bulk_cfg_22.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_23" / "engine_bulk_cfg_23.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_24" / "engine_bulk_cfg_24.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_25" / "engine_bulk_cfg_25.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_26" / "engine_bulk_cfg_26.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_27" / "engine_bulk_cfg_27.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_28" / "engine_bulk_cfg_28.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_29" / "engine_bulk_cfg_29.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_30" / "engine_bulk_cfg_30.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_31" / "engine_bulk_cfg_31.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_0" / "engine_ghidra_giant_0.cpp",
        RECON_ROOT / "profiles" / "frostbite_top_blockers" / "frostbite_top_blockers.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_1" / "engine_ghidra_giant_1.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_32" / "engine_bulk_cfg_32.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_33" / "engine_bulk_cfg_33.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_34" / "engine_bulk_cfg_34.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_35" / "engine_bulk_cfg_35.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_36" / "engine_bulk_cfg_36.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_37" / "engine_bulk_cfg_37.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_38" / "engine_bulk_cfg_38.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_39" / "engine_bulk_cfg_39.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_40" / "engine_bulk_cfg_40.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_41" / "engine_bulk_cfg_41.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_42" / "engine_bulk_cfg_42.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_43" / "engine_bulk_cfg_43.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_44" / "engine_bulk_cfg_44.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_45" / "engine_bulk_cfg_45.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_46" / "engine_bulk_cfg_46.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_47" / "engine_bulk_cfg_47.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_48" / "engine_bulk_cfg_48.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_49" / "engine_bulk_cfg_49.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_50" / "engine_bulk_cfg_50.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_51" / "engine_bulk_cfg_51.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_52" / "engine_bulk_cfg_52.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_53" / "engine_bulk_cfg_53.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_54" / "engine_bulk_cfg_54.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_55" / "engine_bulk_cfg_55.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_0" / "frostbite_called_blockers_0.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_1" / "frostbite_called_blockers_1.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_2" / "frostbite_called_blockers_2.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_3" / "frostbite_called_blockers_3.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_4" / "frostbite_called_blockers_4.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_5" / "frostbite_called_blockers_5.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_2" / "engine_ghidra_giant_2.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_3" / "engine_ghidra_giant_3.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_4" / "engine_ghidra_giant_4.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_56" / "engine_bulk_cfg_56.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_57" / "engine_bulk_cfg_57.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_58" / "engine_bulk_cfg_58.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_59" / "engine_bulk_cfg_59.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_60" / "engine_bulk_cfg_60.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_61" / "engine_bulk_cfg_61.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_62" / "engine_bulk_cfg_62.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_63" / "engine_bulk_cfg_63.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_64" / "engine_bulk_cfg_64.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_65" / "engine_bulk_cfg_65.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_66" / "engine_bulk_cfg_66.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_67" / "engine_bulk_cfg_67.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_68" / "engine_bulk_cfg_68.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_69" / "engine_bulk_cfg_69.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_70" / "engine_bulk_cfg_70.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_71" / "engine_bulk_cfg_71.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_6" / "frostbite_called_blockers_6.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_7" / "frostbite_called_blockers_7.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_8" / "frostbite_called_blockers_8.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_5" / "engine_ghidra_giant_5.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_6" / "engine_ghidra_giant_6.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_7" / "engine_ghidra_giant_7.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_8" / "engine_ghidra_giant_8.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_9" / "engine_ghidra_giant_9.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_10" / "engine_ghidra_giant_10.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_11" / "engine_ghidra_giant_11.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_12" / "engine_ghidra_giant_12.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_0" / "engine_bulk_cfg_giant_0.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_1" / "engine_bulk_cfg_giant_1.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_2" / "engine_bulk_cfg_giant_2.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_3" / "engine_bulk_cfg_giant_3.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_13" / "engine_ghidra_giant_13.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_14" / "engine_ghidra_giant_14.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_15" / "engine_ghidra_giant_15.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_16" / "engine_ghidra_giant_16.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_17" / "engine_ghidra_giant_17.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_72" / "engine_bulk_cfg_72.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_73" / "engine_bulk_cfg_73.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_74" / "engine_bulk_cfg_74.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_75" / "engine_bulk_cfg_75.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_76" / "engine_bulk_cfg_76.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_77" / "engine_bulk_cfg_77.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_78" / "engine_bulk_cfg_78.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_79" / "engine_bulk_cfg_79.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_80" / "engine_bulk_cfg_80.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_81" / "engine_bulk_cfg_81.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_82" / "engine_bulk_cfg_82.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_83" / "engine_bulk_cfg_83.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_84" / "engine_bulk_cfg_84.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_85" / "engine_bulk_cfg_85.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_86" / "engine_bulk_cfg_86.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_87" / "engine_bulk_cfg_87.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_4" / "engine_bulk_cfg_giant_4.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_5" / "engine_bulk_cfg_giant_5.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_18" / "engine_ghidra_giant_18.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_88" / "engine_bulk_cfg_88.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_89" / "engine_bulk_cfg_89.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_90" / "engine_bulk_cfg_90.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_91" / "engine_bulk_cfg_91.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_92" / "engine_bulk_cfg_92.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_93" / "engine_bulk_cfg_93.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_94" / "engine_bulk_cfg_94.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_95" / "engine_bulk_cfg_95.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_96" / "engine_bulk_cfg_96.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_97" / "engine_bulk_cfg_97.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_98" / "engine_bulk_cfg_98.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_99" / "engine_bulk_cfg_99.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_100" / "engine_bulk_cfg_100.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_101" / "engine_bulk_cfg_101.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_102" / "engine_bulk_cfg_102.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_103" / "engine_bulk_cfg_103.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_104" / "engine_bulk_cfg_104.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_105" / "engine_bulk_cfg_105.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_106" / "engine_bulk_cfg_106.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_107" / "engine_bulk_cfg_107.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_108" / "engine_bulk_cfg_108.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_109" / "engine_bulk_cfg_109.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_110" / "engine_bulk_cfg_110.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_111" / "engine_bulk_cfg_111.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_112" / "engine_bulk_cfg_112.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_113" / "engine_bulk_cfg_113.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_6" / "engine_bulk_cfg_giant_6.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_19" / "engine_ghidra_giant_19.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_20" / "engine_ghidra_giant_20.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_21" / "engine_ghidra_giant_21.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_22" / "engine_ghidra_giant_22.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_23" / "engine_ghidra_giant_23.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_24" / "engine_ghidra_giant_24.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_25" / "engine_ghidra_giant_25.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_26" / "engine_ghidra_giant_26.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_27" / "engine_ghidra_giant_27.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_28" / "engine_ghidra_giant_28.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_29" / "engine_ghidra_giant_29.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_30" / "engine_ghidra_giant_30.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_31" / "engine_ghidra_giant_31.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_32" / "engine_ghidra_giant_32.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_33" / "engine_ghidra_giant_33.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_34" / "engine_ghidra_giant_34.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_35" / "engine_ghidra_giant_35.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_9" / "frostbite_called_blockers_9.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_10" / "frostbite_called_blockers_10.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_11" / "frostbite_called_blockers_11.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_12" / "frostbite_called_blockers_12.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_114" / "engine_bulk_cfg_114.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_115" / "engine_bulk_cfg_115.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_116" / "engine_bulk_cfg_116.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_117" / "engine_bulk_cfg_117.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_118" / "engine_bulk_cfg_118.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_119" / "engine_bulk_cfg_119.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_120" / "engine_bulk_cfg_120.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_121" / "engine_bulk_cfg_121.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_122" / "engine_bulk_cfg_122.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_123" / "engine_bulk_cfg_123.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_124" / "engine_bulk_cfg_124.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_125" / "engine_bulk_cfg_125.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_7" / "engine_bulk_cfg_giant_7.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_8" / "engine_bulk_cfg_giant_8.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_9" / "engine_bulk_cfg_giant_9.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_10" / "engine_bulk_cfg_giant_10.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_giant_11" / "engine_bulk_cfg_giant_11.cpp",
        *[
            RECON_ROOT / "profiles" / f"engine_bulk_cfg_giant_{n}" / f"engine_bulk_cfg_giant_{n}.cpp"
            for n in range(12, 17)
        ],
        RECON_ROOT / "profiles" / "frostbite_called_blockers_13" / "frostbite_called_blockers_13.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_14" / "frostbite_called_blockers_14.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_15" / "frostbite_called_blockers_15.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_16" / "frostbite_called_blockers_16.cpp",
        RECON_ROOT / "profiles" / "engine_ghidra_giant_36" / "engine_ghidra_giant_36.cpp",
        *[
            (lambda n: (
                (out / f"w2w_wrap_engine_ghidra_giant_{n}.cpp").write_text(
                    f"#pragma warning(disable: 4172)\n"
                    f"#define win2win_reset_stub_ret_buf win2win_reset_stub_ret_buf_g{n}\n"
                    f"#define win2win_vtable_ptr_stub win2win_vtable_ptr_stub_g{n}\n"
                    f"#define win2win_reset_pe_globals win2win_reset_pe_globals_g{n}\n"
                    f'#include "{(RECON_ROOT / "profiles" / f"engine_ghidra_giant_{n}" / f"engine_ghidra_giant_{n}.cpp").as_posix()}"\n',
                    encoding="utf-8",
                ),
                out / f"w2w_wrap_engine_ghidra_giant_{n}.cpp",
            )[1])(n)
            for n in range(37, 90)
        ],
        *[
            RECON_ROOT / "profiles" / f"engine_bulk_cfg_ltcg_{n}" / f"engine_bulk_cfg_ltcg_{n}.cpp"
            for n in range(8)
        ],
        *[
            RECON_ROOT / "profiles" / f"engine_bulk_cfg_ltcg_giant_{n}" / f"engine_bulk_cfg_ltcg_giant_{n}.cpp"
            for n in range(4)
        ],
        *[
            (lambda n: (
                (out / f"w2w_wrap_engine_ghidra_medium_{n}.cpp").write_text(
                    f"#define win2win_reset_stub_ret_buf win2win_reset_stub_ret_buf_gm{n}\n"
                    f"#define win2win_vtable_ptr_stub win2win_vtable_ptr_stub_gm{n}\n"
                    f"#define win2win_reset_pe_globals win2win_reset_pe_globals_gm{n}\n"
                    f'#include "{(RECON_ROOT / "profiles" / f"engine_ghidra_medium_{n}" / f"engine_ghidra_medium_{n}.cpp").as_posix()}"\n',
                    encoding="utf-8",
                ),
                out / f"w2w_wrap_engine_ghidra_medium_{n}.cpp",
            )[1])(n)
            for n in range(64)
        ],
        *[
            (lambda n: (
                (out / f"w2w_wrap_engine_ghidra_small_{n}.cpp").write_text(
                    f"#define win2win_reset_stub_ret_buf win2win_reset_stub_ret_buf_gs{n}\n"
                    f"#define win2win_vtable_ptr_stub win2win_vtable_ptr_stub_gs{n}\n"
                    f"#define win2win_reset_pe_globals win2win_reset_pe_globals_gs{n}\n"
                    f'#include "{(RECON_ROOT / "profiles" / f"engine_ghidra_small_{n}" / f"engine_ghidra_small_{n}.cpp").as_posix()}"\n',
                    encoding="utf-8",
                ),
                out / f"w2w_wrap_engine_ghidra_small_{n}.cpp",
            )[1])(n)
            for n in range(40)
        ],
        *[
            (lambda n: (
                (out / f"w2w_wrap_engine_ghidra_tiny_{n}.cpp").write_text(
                    f"#define win2win_reset_stub_ret_buf win2win_reset_stub_ret_buf_gt{n}\n"
                    f"#define win2win_vtable_ptr_stub win2win_vtable_ptr_stub_gt{n}\n"
                    f"#define win2win_reset_pe_globals win2win_reset_pe_globals_gt{n}\n"
                    f'#include "{(RECON_ROOT / "profiles" / f"engine_ghidra_tiny_{n}" / f"engine_ghidra_tiny_{n}.cpp").as_posix()}"\n',
                    encoding="utf-8",
                ),
                out / f"w2w_wrap_engine_ghidra_tiny_{n}.cpp",
            )[1])(n)
            for n in (0, 2, 3, 5, 6, 7, 8, 10, 11)
        ],
        RECON_ROOT / "profiles" / "engine_bulk_cfg_simd_0" / "engine_bulk_cfg_simd_0.cpp",
        RECON_ROOT / "profiles" / "engine_bulk_cfg_simd_1" / "engine_bulk_cfg_simd_1.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_17" / "frostbite_called_blockers_17.cpp",
        RECON_ROOT / "profiles" / "frostbite_called_blockers_18" / "frostbite_called_blockers_18.cpp",
        *[
            (lambda n: (
                (out / f"w2w_wrap_frostbite_called_blockers_{n}.cpp").write_text(
                    f"#define win2win_reset_stub_ret_buf win2win_reset_stub_ret_buf_cblk{n}\n"
                    f"#define win2win_vtable_ptr_stub win2win_vtable_ptr_stub_cblk{n}\n"
                    f"#define win2win_reset_pe_globals win2win_reset_pe_globals_cblk{n}\n"
                    f'#include "{(RECON_ROOT / "profiles" / f"frostbite_called_blockers_{n}" / f"frostbite_called_blockers_{n}.cpp").as_posix()}"\n',
                    encoding="utf-8",
                ),
                out / f"w2w_wrap_frostbite_called_blockers_{n}.cpp",
            )[1])(n)
            for n in (19, 20, 21)
        ],
        RECON_ROOT / "profiles" / "frostbite_called_blockers_22" / "frostbite_called_blockers_22.cpp",
        RECON_ROOT / "fixtures" / "resource_object" / "resource_object.cpp",
        f"/Fe{dll_path}",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    ]
    rsp_path = out / "bfbc2_hybrid_cl_args.rsp"
    rsp_path.write_text(
        "\n".join(f'"{a}"' if " " in str(a) else str(a) for a in cl_args) + "\n",
        encoding="utf-8",
    )
    run(out, COMPILER[0], f"@{rsp_path}")
    imported_dlls = verify_dll_pe_isolated(dll_path)

    # 2. Build CREATE_SUSPENDED launcher
    launcher_exe = out / "bfbc2_hybrid_launcher.exe"
    run(
        out,
        *COMPILER,
        "/MT",
        HERE / "bfbc2_hybrid_launcher.cpp",
        f"/Fe{launcher_exe}",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )

    # 3. Build lightweight /MD Win32 x86 host executable
    host_cpp = out / "e2e_host.cpp"
    host_exe = out / "e2e_host.exe"
    host_cpp.write_text(E2E_HOST_SRC, encoding="utf-8")
    run(
        out,
        *COMPILER,
        "/MD",
        host_cpp,
        f"/Fe{host_exe}",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )

    rva_res_obj, pfx_res_obj = discover_host_export(host_exe, "host_resource_object_init")
    rva_atomic, pfx_atomic = discover_host_export(host_exe, "host_init_atomic_reset")
    rva_vec4, pfx_vec4 = discover_host_export(host_exe, "host_init_vec4_1e9")

    # 4. Launch host suspended, inject bfbc2_hybrid.dll before main(), verify live detours
    telemetry_path = out / "e2e-telemetry.json"
    env = os.environ.copy()
    env["WIN2WIN_HYBRID_AUTO_HOOK_TARGETS"] = (
        f"resource_object_initialize=0x{rva_res_obj:x}:{pfx_res_obj},"
        f"init_atomic_reset=0x{rva_atomic:x}:{pfx_atomic},"
        f"init_vec4_1e9_slot=0x{rva_vec4:x}:{pfx_vec4}"
    )
    env["WIN2WIN_HYBRID_TELEMETRY_PATH"] = str(telemetry_path)

    res = run(out, launcher_exe, host_exe, dll_path, telemetry_path, env=env)
    stdout = res.stdout.strip()
    if "E2E_HOST_OK" not in stdout:
        raise ValueError(f"unexpected host stdout: {stdout!r}")

    telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
    if telemetry.get("schema") != "win2win.hybrid-telemetry.v1":
        raise ValueError(f"unexpected telemetry schema: {telemetry}")
    if telemetry.get("dll_imports_isolated") is not True:
        raise ValueError(f"expected dll_imports_isolated=true, got {telemetry}")
    if telemetry.get("detours_installed") != 3:
        raise ValueError(f"expected detours_installed=3, got {telemetry}")
    if telemetry.get("recovered_calls_executed") != 9:
        raise ValueError(f"expected recovered_calls_executed=9, got {telemetry}")
    host_base_hex = telemetry.get("host_module_base", "")
    if not isinstance(host_base_hex, str) or int(host_base_hex, 16) == 0:
        raise ValueError(f"invalid host_module_base: {host_base_hex!r}")
    if telemetry.get("hooks_registered") != 3 or telemetry.get("hooks_active") != 3:
        raise ValueError(f"unexpected hook registration counts: {telemetry}")
    if telemetry.get("total_recovered_hits") != 9 or telemetry.get("total_fallback_hits") != 0:
        raise ValueError(f"unexpected hit counts: {telemetry}")

    hooks_by_name = {h["name"]: h for h in telemetry.get("hooks", [])}
    for expected_name in (
        "resource_object_initialize",
        "init_atomic_reset",
        "init_vec4_1e9_slot",
    ):
        rec = hooks_by_name.get(expected_name)
        if not rec or not rec.get("installed") or rec.get("hits") != 3:
            raise ValueError(f"unexpected hook record for {expected_name}: {rec}")

    # 5. Fail-closed check: bad expected prefix must abort DllMain (launcher exit 9)
    bad_env = os.environ.copy()
    bad_env["WIN2WIN_HYBRID_AUTO_HOOK_TARGETS"] = (
        f"resource_object_initialize=0x{rva_res_obj:x}:deadbeef00"
    )
    bad_tel = out / "e2e-fail-closed.json"
    bad_env["WIN2WIN_HYBRID_TELEMETRY_PATH"] = str(bad_tel)
    bad_res = run(out, launcher_exe, host_exe, dll_path, bad_tel, env=bad_env, check=False)
    if bad_res.returncode != 9:
        raise ValueError(
            f"expected fail-closed launcher exit 9 on prefix mismatch, got {bad_res.returncode}\n"
            f"stdout: {bad_res.stdout}\nstderr: {bad_res.stderr}"
        )

    print(
        f"Stage S2 end-to-end hybrid verification passed ({stdout}, "
        f"imports={imported_dlls}, detours_installed={telemetry['detours_installed']}, "
        f"recovered_calls_executed={telemetry['recovered_calls_executed']}, "
        f"host_module_base={host_base_hex}, fail_closed=ok)."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    if args.out is not None:
        verify_end_to_end(args.out.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="w2w_hybrid_e2e_") as tmpdir:
            verify_end_to_end(Path(tmpdir))


if __name__ == "__main__":
    main()
