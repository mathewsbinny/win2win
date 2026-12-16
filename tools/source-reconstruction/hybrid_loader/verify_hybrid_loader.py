"""Build and verify the Stage S2 Win32 x86 in-process hybrid detour & telemetry harness."""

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

    # Host uses /MD (dynamic CRT); recovered DLL uses /MT (isolated static CRT).
    run(
        out,
        *COMPILER,
        "/MT",
        "/LD",
        f"/I{HERE}",
        HERE / "hybrid_detour.cpp",
        HERE / "test_recovered_dll.cpp",
        "/Ferecovered_hooks.dll",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )
    run(
        out,
        *COMPILER,
        "/MD",
        HERE / "test_host.cpp",
        "/Fetest_host.exe",
        "/link",
        "/MACHINE:X86",
        "/Brepro",
    )

    telemetry_path = out / "telemetry.json"
    result = run(out, out / "test_host.exe", out / "recovered_hooks.dll", telemetry_path)
    telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
    if telemetry.get("schema") != "win2win.hybrid-telemetry.v1":
        raise ValueError(f"unexpected telemetry schema: {telemetry}")
    if telemetry["hooks_registered"] != 1 or telemetry["hooks_active"] != 1:
        raise ValueError(f"unexpected hook counts: {telemetry}")
    if telemetry["total_recovered_hits"] != 4:
        raise ValueError(f"expected 4 recovered hits, got {telemetry['total_recovered_hits']}")
    hook = telemetry["hooks"][0]
    if hook["name"] != "original_compute" or hook["hits"] != 4 or not hook["installed"]:
        raise ValueError(f"unexpected hook telemetry: {hook}")

    print(
        f"Hybrid Win32 x86 detour harness passed ({result.stdout.strip()}, "
        f"recovered_hits={telemetry['total_recovered_hits']})."
    )


if __name__ == "__main__":
    main()
