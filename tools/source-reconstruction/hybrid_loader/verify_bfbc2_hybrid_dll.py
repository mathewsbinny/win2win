"""Build and verify the Stage S2 BFBC2 Win32 x86 hybrid DLL (bfbc2_hybrid.dll)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from bfbc2_hybrid_common import (  # noqa: E402
    COMPILER,
    DYNAMIC_CRT_PREFIXES,
    EXPECTED_EXPORTS,
    HERE,
    RECON_ROOT,
    build_bfbc2_hybrid_dll,
    run,
    verify_dll_pe,
    verify_manifest_against_image,
)

RUNNER_SRC = r"""#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstdio>

using HookCountFn = int(__cdecl*)();
using InstallFn = int(__cdecl*)(std::uintptr_t);
using UninstallFn = int(__cdecl*)(const char*);
using SelfTestFn = int(__cdecl*)();

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: runner.exe <bfbc2_hybrid.dll> <telemetry.json>\n");
        return 2;
    }
    HMODULE mod = LoadLibraryA(argv[1]);
    if (!mod) {
        std::fprintf(stderr, "LoadLibraryA failed (%lu)\n", GetLastError());
        return 3;
    }
    auto hook_count = reinterpret_cast<HookCountFn>(GetProcAddress(mod, "w2w_bfbc2_hook_count"));
    auto install = reinterpret_cast<InstallFn>(GetProcAddress(mod, "w2w_bfbc2_install_hooks"));
    auto uninstall = reinterpret_cast<UninstallFn>(GetProcAddress(mod, "w2w_bfbc2_uninstall_hooks"));
    auto self_test = reinterpret_cast<SelfTestFn>(GetProcAddress(mod, "w2w_bfbc2_self_test"));
    if (!hook_count || !install || !uninstall || !self_test) {
        std::fprintf(stderr, "missing required BFBC2 hybrid exports\n");
        FreeLibrary(mod);
        return 4;
    }

    const int count = hook_count();
    if (count <= 0) {
        std::fprintf(stderr, "invalid hook count: %d\n", count);
        FreeLibrary(mod);
        return 5;
    }

    const int st = self_test();
    if (st != 0) {
        std::fprintf(stderr, "w2w_bfbc2_self_test failed: %d\n", st);
        FreeLibrary(mod);
        return 6;
    }

    // Fail-closed check: image_base == 0 must be rejected.
    if (install(0u) == 0) {
        std::fprintf(stderr, "w2w_bfbc2_install_hooks(0) unexpectedly succeeded\n");
        FreeLibrary(mod);
        return 7;
    }

    if (uninstall(argv[2]) != 0) {
        std::fprintf(stderr, "w2w_bfbc2_uninstall_hooks failed\n");
        FreeLibrary(mod);
        return 8;
    }

    FreeLibrary(mod);
    std::printf("OK hook_count=%d self_test=%d\n", count, st);
    return 0;
}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--image", type=Path, default=None)
    args = parser.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    manifest_path = HERE / "bfbc2_hooks.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "win2win.hybrid-hook-manifest.v1":
        raise ValueError(f"unexpected manifest schema: {manifest.get('schema')}")
    expected_hook_count = len(manifest["hooks"])
    if expected_hook_count < 20:
        raise ValueError(
            f"bfbc2_hooks.json must contain at least 20 verified hooks, got {expected_hook_count}"
        )

    if args.image is not None:
        verify_manifest_against_image(manifest, args.image.resolve())

    dll_path = build_bfbc2_hybrid_dll(out)
    imported_dlls = verify_dll_pe(dll_path)

    runner_cpp = out / "bfbc2_hybrid_runner.cpp"
    runner_exe = out / "bfbc2_hybrid_runner.exe"
    telemetry_path = out / "bfbc2_hybrid_telemetry.json"
    runner_cpp.write_text(RUNNER_SRC, encoding="utf-8")

    run(
        out,
        *COMPILER,
        "/MD",
        runner_cpp,
        f"/Fe{runner_exe}",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )

    runner_res = run(out, runner_exe, dll_path, telemetry_path)
    stdout = runner_res.stdout.strip()
    expected_token = f"hook_count={expected_hook_count} self_test=0"
    if expected_token not in stdout:
        raise ValueError(f"unexpected runner output: {stdout!r} (expected {expected_token!r})")

    telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
    if telemetry.get("schema") != "win2win.hybrid-telemetry.v1":
        raise ValueError(f"unexpected telemetry schema: {telemetry}")

    image_note = (
        f", verified {expected_hook_count} BFBC2 prefixes"
        if args.image is not None
        else ""
    )
    print(
        f"BFBC2 hybrid DLL verification passed ({stdout}, "
        f"imports={imported_dlls}{image_note})."
    )


if __name__ == "__main__":
    main()
