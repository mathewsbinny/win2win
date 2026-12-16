"""Build and qualify the authored x86 Win32 lock and TLS fixture."""

import argparse
import json
import platform
import shutil
import subprocess
from hashlib import sha256
from pathlib import Path

import pefile

SOURCE = (
    Path(__file__).resolve().parent / "fixtures/registration_locks/native_probe.cpp"
)
LAUNCH_COUNT = 10


def expected(initial):
    events = (
        ("initial", initial, True, True),
        ("outer_locked", initial, False, True),
        ("outer_published", "outer", False, True),
        ("inner_locked", "outer", False, False),
        ("inner_published", "inner", False, False),
        ("inner_tls_restored", "outer", False, False),
        ("inner_left", "outer", False, True),
        ("outer_tls_restored", initial, False, True),
        ("outer_left", initial, True, True),
    )
    return {
        "initial_tls": initial,
        "observations": [
            {
                "stage": stage,
                "owner_tls": owner_tls,
                "first_available_to_worker": first_available,
                "second_available_to_worker": second_available,
                "worker_tls_isolated": True,
            }
            for stage, owner_tls, first_available, second_available in events
        ],
    }


def build(compiler, out):
    probe = out / "native-locks.exe"
    subprocess.run(
        [
            compiler,
            "/nologo",
            "/std:c++17",
            "/O2",
            "/Oy-",
            "/WX",
            "/W4",
            "/EHsc",
            "/MT",
            str(SOURCE),
            f"/Fe{probe}",
            "/link",
            "/Brepro",
        ],
        cwd=out,
        check=True,
        timeout=120,
    )
    with pefile.PE(str(probe), fast_load=True) as image:
        if image.FILE_HEADER.Machine != 0x14C or image.OPTIONAL_HEADER.Magic != 0x10B:
            raise ValueError("expected a native x86 PE32 fixture")
    return probe


def verify(probe):
    template = {
        "schema": "win2win.authored.win32-insertion-locks.v1",
        "frame_size": 8,
        "cases": [expected("null"), expected("seed")],
    }
    launches = []
    for index in range(1, LAUNCH_COUNT + 1):
        result = subprocess.run(
            [str(probe)], check=True, capture_output=True, text=True, timeout=30
        )
        observed = json.loads(result.stdout)
        if observed != template:
            raise ValueError(
                f"launch {index} diverged from the authored lock and TLS sequence"
            )
        launches.append(
            {
                "index": index,
                "output_sha256": sha256(result.stdout.encode()).hexdigest(),
            }
        )

    return {
        "fixture": "authored Win32 sequence with two initialized critical sections and an OS-allocated TLS slot",
        "scope": "native lock and TLS protocol on authored state",
        "architecture": "x86",
        "windows": platform.version(),
        "source_sha256": sha256(SOURCE.read_bytes()).hexdigest(),
        "executable_sha256": sha256(probe.read_bytes()).hexdigest(),
        "launches": launches,
        "worker_observations": sum(
            len(case["observations"]) for case in observed["cases"]
        )
        * len(launches),
        "native_observation": observed,
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Run from an x86 MSVC developer shell."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("build/registration-locks"),
        help="new output directory (default: build/registration-locks)",
    )
    args = parser.parse_args()
    compiler = shutil.which("cl.exe")
    if not compiler:
        parser.error("cl.exe is required. Start an x86 MSVC developer shell.")
    out = args.out.resolve()
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        parser.error(f"output directory already exists: {out}")

    report = verify(build(compiler, out))
    receipt = out / "native-lock-report.json"
    receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"Verified {len(report['launches'])} authored Win32 launches and "
        f"{report['worker_observations']} worker observations. Report: {receipt}"
    )


if __name__ == "__main__":
    main()
