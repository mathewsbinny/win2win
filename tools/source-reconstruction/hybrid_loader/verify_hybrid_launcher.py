"""Build and verify the Stage S2 CREATE_SUSPENDED Win32 x86 hybrid launcher end-to-end."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
COMPILER = ["cl", "/nologo", "/std:c++17", "/O2", "/Oy-", "/W4", "/WX", "/EHsc"]


def run(cwd: Path, *args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(a) for a in args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    run(
        out,
        *COMPILER,
        "/MT",
        HERE / "bfbc2_hybrid_launcher.cpp",
        "/Febfbc2_hybrid_launcher.exe",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )
    run(
        out,
        *COMPILER,
        "/MD",
        HERE / "launcher_target.cpp",
        "/Felauncher_target.exe",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )
    run(
        out,
        *COMPILER,
        "/MT",
        "/LD",
        f"/I{HERE}",
        HERE / "hybrid_detour.cpp",
        HERE / "auto_hook_dll.cpp",
        "/Feauto_hook_dll.dll",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )

    telemetry_path = out / "launcher-telemetry.json"
    res = run(
        out,
        out / "bfbc2_hybrid_launcher.exe",
        out / "launcher_target.exe",
        out / "auto_hook_dll.dll",
        telemetry_path,
    )
    telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
    if telemetry.get("schema") != "win2win.hybrid-telemetry.v1":
        raise ValueError(f"unexpected telemetry schema: {telemetry}")
    if telemetry["hooks_registered"] != 1 or telemetry["total_recovered_hits"] != 5:
        raise ValueError(f"expected 5 recovered hits via suspended injection, got {telemetry}")
    print(
        f"Stage S2 suspended-process hybrid launcher passed ({res.stdout.strip()}, "
        f"recovered_hits={telemetry['total_recovered_hits']})."
    )


if __name__ == "__main__":
    main()
