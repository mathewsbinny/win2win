"""Parallel declarative profile verifier for Win2Win source reconstruction.

Accepts multiple `profile.json` paths, directories, or glob patterns and runs
`run_profile.py --launches N` concurrently across `--workers K` with isolated
temporary `--out` directories. Prints a concise pass/fail + timing summary and
exits 0 only if ALL profiles pass.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import classify_widths  # noqa: E402

RUN_PROFILE_SCRIPT = SCRIPT_DIR / "run_profile.py"
DEFAULT_BFBC2_IMAGE = Path(r"C:\Games\Battlefield Bad Company 2\BFBC2Game.exe")


def capture_vcvars32_env() -> dict[str, str]:
    """Capture the MSVC x86 environment once so workers don't need vcvars32.bat per profile."""
    if shutil.which("cl.exe") is not None:
        return dict(os.environ)
    vcvars = classify_widths.find_vcvars("x86")
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".cmd",
        prefix="w2w_vpp_env_",
        delete=False,
        encoding="utf-8",
    ) as tf:
        tf.write("@echo off\r\n")
        tf.write(f'call "{vcvars}" >nul\r\n')
        tf.write("if errorlevel 1 exit /b %errorlevel%\r\n")
        tf.write("set\r\n")
        bat_path = Path(tf.name)
    try:
        res = subprocess.run(
            ["cmd", "/d", "/c", str(bat_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to initialize vcvars32.bat:\n{res.stdout}\n{res.stderr}")
        env: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k:
                    env[k] = v
        return env
    finally:
        bat_path.unlink(missing_ok=True)


def expand_profile_args(raw_args: list[str]) -> list[Path]:
    """Expand explicit profile.json paths, directories, and glob patterns in order."""
    resolved: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        rp = p.resolve()
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            resolved.append(rp)

    for raw in raw_args:
        if any(ch in raw for ch in ("*", "?", "[")):
            matches = sorted(glob.glob(raw, recursive=True))
            for m in matches:
                mp = Path(m)
                if mp.is_dir():
                    for child in sorted(mp.glob("*/profile.json")):
                        _add(child)
                else:
                    _add(mp)
        else:
            p = Path(raw)
            if p.is_dir():
                direct = p / "profile.json"
                if direct.is_file():
                    _add(direct)
                else:
                    for child in sorted(p.glob("*/profile.json")):
                        _add(child)
            elif p.is_file():
                _add(p)
            else:
                raise FileNotFoundError(f"Profile path not found: {raw}")

    return resolved


def verify_single_profile(
    profile_path: Path,
    *,
    image_path: Path,
    launches: int = 10,
    graph_dir: Path | None = None,
    emulate_only: bool = False,
    timeout_s: float = 300.0,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run run_profile.py on a single profile in an isolated temporary output directory."""
    t0 = time.perf_counter()
    profile_name = profile_path.parent.name
    try:
        meta = json.loads(profile_path.read_text(encoding="utf-8"))
        if isinstance(meta, dict) and meta.get("name"):
            profile_name = str(meta["name"])
    except Exception:
        pass

    with tempfile.TemporaryDirectory(prefix=f"w2w_vpp_{profile_name}_") as tmp:
        cmd = [
            sys.executable,
            "-B",
            str(RUN_PROFILE_SCRIPT),
            "--profile",
            str(profile_path),
            "--image",
            str(image_path),
            "--out",
            tmp,
            "--launches",
            str(launches),
        ]
        if graph_dir is not None:
            cmd.extend(["--graph", str(graph_dir)])
        if emulate_only:
            cmd.append("--emulate-only")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_s,
                env=env,
            )
            elapsed_s = round(time.perf_counter() - t0, 3)
            passed = proc.returncode == 0
            detail = (proc.stdout.strip() or proc.stderr.strip()).splitlines()
            summary_line = detail[-1] if detail else ""
            return {
                "profile": profile_name,
                "path": str(profile_path),
                "passed": passed,
                "returncode": proc.returncode,
                "elapsed_s": elapsed_s,
                "summary": summary_line,
                "stdout": proc.stdout if not passed else "",
                "stderr": proc.stderr if not passed else "",
            }
        except subprocess.TimeoutExpired as exc:
            elapsed_s = round(time.perf_counter() - t0, 3)
            return {
                "profile": profile_name,
                "path": str(profile_path),
                "passed": False,
                "returncode": -1,
                "elapsed_s": elapsed_s,
                "summary": f"TIMEOUT after {timeout_s}s",
                "stdout": str(exc.stdout or ""),
                "stderr": str(exc.stderr or ""),
            }


def verify_profiles(
    profile_paths: list[Path],
    *,
    image_path: Path,
    launches: int = 10,
    workers: int = 4,
    graph_dir: Path | None = None,
    emulate_only: bool = False,
    timeout_s: float = 300.0,
) -> dict[str, Any]:
    """Verify multiple profiles concurrently and return a structured summary."""
    t_wall = time.perf_counter()
    max_workers = max(1, min(workers, len(profile_paths)))
    worker_env = None if emulate_only else capture_vcvars32_env()

    def _run(p: Path) -> dict[str, Any]:
        return verify_single_profile(
            p,
            image_path=image_path,
            launches=launches,
            graph_dir=graph_dir,
            emulate_only=emulate_only,
            timeout_s=timeout_s,
            env=worker_env,
        )

    if max_workers > 1 and len(profile_paths) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            results = list(pool.map(_run, profile_paths))
    else:
        results = [_run(p) for p in profile_paths]

    wall_s = round(time.perf_counter() - t_wall, 3)
    passed_count = sum(1 for r in results if r["passed"])
    failed_count = len(results) - passed_count
    return {
        "all_passed": failed_count == 0 and len(results) > 0,
        "total": len(results),
        "passed": passed_count,
        "failed": failed_count,
        "workers": max_workers,
        "launches": launches,
        "wall_elapsed_s": wall_s,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    default_workers = min(6, max(4, os.cpu_count() or 4))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "profiles",
        nargs="+",
        help="One or more profile.json paths, profile directories, or glob patterns.",
    )
    parser.add_argument(
        "--image",
        type=Path,
        default=None,
        help=f"Target PE image path (default: {DEFAULT_BFBC2_IMAGE} if present).",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh native Win32 launches per profile (default: 10).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=default_workers,
        help=f"Concurrent worker count (default: {default_workers}).",
    )
    parser.add_argument(
        "--graph",
        type=Path,
        default=None,
        help="Optional graph directory forwarded to run_profile.py.",
    )
    parser.add_argument(
        "--emulate-only",
        action="store_true",
        help="Forward --emulate-only to run_profile.py.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Per-profile timeout in seconds (default: 300).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full JSON summary instead of human-readable table.",
    )
    args = parser.parse_args(argv)

    image_path = args.image
    if image_path is None:
        if DEFAULT_BFBC2_IMAGE.is_file():
            image_path = DEFAULT_BFBC2_IMAGE
        else:
            parser.error("--image is required when default BFBC2Game.exe is not present.")
    elif not image_path.is_file():
        parser.error(f"Image file not found: {image_path}")

    profile_paths = expand_profile_args(args.profiles)
    if not profile_paths:
        print("verify_profiles_parallel: no profile.json files matched.", file=sys.stderr)
        return 1

    report = verify_profiles(
        profile_paths,
        image_path=image_path,
        launches=args.launches,
        workers=args.workers,
        graph_dir=args.graph,
        emulate_only=args.emulate_only,
        timeout_s=args.timeout,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for r in report["results"]:
            status = "PASS" if r["passed"] else "FAIL"
            print(f"[{status}] {r['profile']:<36} {r['elapsed_s']:>6.2f}s  {r['summary']}")
            if not r["passed"]:
                if r["stdout"].strip():
                    print(f"  STDOUT: {r['stdout'].strip()}")
                if r["stderr"].strip():
                    print(f"  STDERR: {r['stderr'].strip()}")
        print(
            f"\nSummary: {report['passed']}/{report['total']} passed, "
            f"{report['failed']} failed, workers={report['workers']}, "
            f"launches={report['launches']}, wall={report['wall_elapsed_s']:.2f}s"
        )

    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
