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
import sys
import tempfile

import pefile

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from bfbc2_hybrid_common import (  # noqa: E402
    COMPILER,
    EXPECTED_EXPORTS,
    HERE,
    RECON_ROOT,
    build_bfbc2_hybrid_dll,
    run,
    verify_dll_pe_isolated,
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
    dll_path = build_bfbc2_hybrid_dll(out)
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
