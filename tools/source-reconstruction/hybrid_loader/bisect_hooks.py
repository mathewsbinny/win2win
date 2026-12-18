"""Automated Live Hook Bisector for Win2Win hybrid DLLs.

Performs exact binary search in <= ceil(log2(N)) runs over a hook manifest
(such as bfbc2_hooks.json) using WIN2WIN_HYBRID_HOOK_RANGE=<lo>:<hi> and/or
WIN2WIN_HYBRID_HOOK_ALLOWLIST=<path> to pinpoint the single culprit hook.

Schema: win2win.hook-bisect.v1
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence, TextIO

SCHEMA_VERSION = "win2win.hook-bisect.v1"


@dataclass(frozen=True)
class HookEntry:
    index: int
    name: str
    target_va: str | None = None
    module: str | None = None

    def to_allowlist_token(self) -> str:
        if self.target_va:
            return self.target_va
        return self.name

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "index": self.index,
            "name": self.name,
        }
        if self.target_va is not None:
            data["target_va"] = self.target_va
        if self.module is not None:
            data["module"] = self.module
        return data


def load_hooks_manifest(source: Path | str | Sequence[Any]) -> list[HookEntry]:
    """Load hooks from bfbc2_hooks.json, a JSON list, a text list, or a Python sequence."""
    raw_items: Sequence[Any]
    if isinstance(source, (str, Path)):
        path = Path(source)
        text = path.read_text(encoding="utf-8")
        stripped = text.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                if "hooks" not in parsed or not isinstance(parsed["hooks"], list):
                    raise ValueError(f"manifest {path} JSON object must contain a 'hooks' list")
                raw_items = parsed["hooks"]
            elif isinstance(parsed, list):
                raw_items = parsed
            else:
                raise ValueError(f"unsupported manifest JSON root type in {path}")
        else:
            raw_items = [
                line.strip()
                for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
    else:
        raw_items = source

    entries: list[HookEntry] = []
    for idx, item in enumerate(raw_items):
        if isinstance(item, HookEntry):
            entries.append(
                HookEntry(
                    index=idx,
                    name=item.name,
                    target_va=item.target_va,
                    module=item.module,
                )
            )
        elif isinstance(item, dict):
            name = str(item.get("name") or item.get("symbol") or f"hook_{idx}")
            va = item.get("target_va") or item.get("va")
            target_va = str(va) if va is not None else None
            mod = item.get("module")
            module = str(mod) if mod is not None else None
            entries.append(HookEntry(index=idx, name=name, target_va=target_va, module=module))
        elif isinstance(item, str):
            token = item.strip()
            if token.lower().startswith("0x"):
                entries.append(HookEntry(index=idx, name=f"hook_{idx}", target_va=token))
            else:
                entries.append(HookEntry(index=idx, name=token))
        else:
            raise ValueError(f"unsupported hook entry at index {idx}: {item!r}")
    return entries


def _write_allowlist_file(path: Path, hooks: Sequence[HookEntry], lo: int, hi: int) -> None:
    lines = [hooks[i].to_allowlist_token() for i in range(lo, hi)]
    content = ("\n".join(lines) + "\n") if lines else ""
    path.write_text(content, encoding="utf-8")


def _run_reproducer_cmd(
    reproducer_cmd: str,
    hooks: Sequence[HookEntry],
    lo: int,
    hi: int,
    *,
    mode: str,
    allowlist_path: Path,
    timeout_sec: float,
    cwd: Path | None,
    base_env: dict[str, str] | None,
) -> tuple[int, float]:
    env = dict(base_env if base_env is not None else os.environ)
    env.pop("WIN2WIN_HYBRID_HOOK_RANGE", None)
    env.pop("WIN2WIN_HYBRID_HOOK_ALLOWLIST", None)

    if mode in ("range", "both"):
        env["WIN2WIN_HYBRID_HOOK_RANGE"] = f"{lo}:{hi}"
    if mode in ("allowlist", "both"):
        _write_allowlist_file(allowlist_path, hooks, lo, hi)
        env["WIN2WIN_HYBRID_HOOK_ALLOWLIST"] = str(allowlist_path)

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            reproducer_cmd,
            shell=True,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        rc = int(proc.returncode)
    except subprocess.TimeoutExpired:
        rc = 124
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return rc, dt_ms


def bisect_hooks(
    hooks: Sequence[HookEntry],
    *,
    reproducer_cmd: str | None = None,
    evaluator: Callable[[int, int, Sequence[HookEntry]], int] | None = None,
    verify_endpoints: bool = False,
    mode: str = "both",
    prefix_mode: bool = False,
    timeout_sec: float = 120.0,
    cwd: Path | None = None,
    base_env: dict[str, str] | None = None,
    progress_stream: TextIO | None = None,
) -> dict[str, Any]:
    """Binary-search a hook list to pinpoint the single culprit hook.

    Exit code 0 means good (PASS); non-zero means bad (FAIL/crash/glitch).
    """
    if reproducer_cmd is None and evaluator is None:
        raise ValueError("either reproducer_cmd or evaluator must be provided")
    if mode not in ("range", "allowlist", "both"):
        raise ValueError(f"invalid mode {mode!r}; expected 'range', 'allowlist', or 'both'")

    n = len(hooks)
    max_bisect_steps = 0 if n <= 1 else math.ceil(math.log2(n))
    history: list[dict[str, Any]] = []
    endpoint_checks: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="w2w_bisect_") as tmp_dir:
        allowlist_path = Path(tmp_dir) / "allowlist.txt"

        def run_probe(lo: int, hi: int, kind: str, step_num: int | None = None) -> bool:
            if evaluator is not None:
                t0 = time.perf_counter()
                rc = int(evaluator(lo, hi, hooks[lo:hi]))
                dt_ms = (time.perf_counter() - t0) * 1000.0
            else:
                assert reproducer_cmd is not None
                rc, dt_ms = _run_reproducer_cmd(
                    reproducer_cmd,
                    hooks,
                    lo,
                    hi,
                    mode=mode,
                    allowlist_path=allowlist_path,
                    timeout_sec=timeout_sec,
                    cwd=cwd,
                    base_env=base_env,
                )
            passed = rc == 0
            rec: dict[str, Any] = {
                "kind": kind,
                "lo": lo,
                "hi": hi,
                "range": f"{lo}:{hi}",
                "hook_count": hi - lo,
                "returncode": rc,
                "passed": passed,
                "duration_ms": round(dt_ms, 3),
            }
            if step_num is not None:
                rec["step"] = step_num
            history.append(rec)
            return passed

        if n == 0:
            return {
                "schema": SCHEMA_VERSION,
                "status": "empty_manifest",
                "total_hooks": 0,
                "mode": mode,
                "verify_endpoints": verify_endpoints,
                "max_bisect_steps": 0,
                "bisect_steps": 0,
                "total_runs": 0,
                "endpoint_checks": endpoint_checks,
                "culprit_index": None,
                "culprit_hook": None,
                "history": history,
            }

        if verify_endpoints:
            if progress_stream is not None:
                print("endpoint check: testing [0..0) (0 hooks baseline) ...", file=progress_stream, flush=True)
            zero_ok = run_probe(0, 0, "endpoint_zero")
            endpoint_checks["zero_hooks_passed"] = zero_ok
            if not zero_ok:
                return {
                    "schema": SCHEMA_VERSION,
                    "status": "baseline_failed",
                    "total_hooks": n,
                    "mode": mode,
                    "verify_endpoints": verify_endpoints,
                    "max_bisect_steps": max_bisect_steps,
                    "bisect_steps": 0,
                    "total_runs": len(history),
                    "endpoint_checks": endpoint_checks,
                    "culprit_index": None,
                    "culprit_hook": None,
                    "history": history,
                }

            if progress_stream is not None:
                print(f"endpoint check: testing [0..{n}) (all hooks) ...", file=progress_stream, flush=True)
            all_ok = run_probe(0, n, "endpoint_all")
            endpoint_checks["all_hooks_passed"] = all_ok
            if all_ok:
                return {
                    "schema": SCHEMA_VERSION,
                    "status": "all_hooks_passed",
                    "total_hooks": n,
                    "mode": mode,
                    "verify_endpoints": verify_endpoints,
                    "max_bisect_steps": max_bisect_steps,
                    "bisect_steps": 0,
                    "total_runs": len(history),
                    "endpoint_checks": endpoint_checks,
                    "culprit_index": None,
                    "culprit_hook": None,
                    "history": history,
                }

        lo = 0
        hi = n
        step = 0
        while hi - lo > 1:
            step += 1
            mid = (lo + hi) // 2
            probe_lo = 0 if prefix_mode else lo
            probe_hi = mid
            if progress_stream is not None:
                print(
                    f"step {step}/{max_bisect_steps}: testing [{probe_lo}..{probe_hi}) ...",
                    file=progress_stream,
                    flush=True,
                )
            passed = run_probe(probe_lo, probe_hi, "bisect", step_num=step)
            if passed:
                lo = mid
            else:
                hi = mid

        culprit = hooks[lo]
        if progress_stream is not None:
            va_suffix = f" ({culprit.target_va})" if culprit.target_va else ""
            print(
                f"culprit pinpointed: index={culprit.index} name={culprit.name}{va_suffix} "
                f"in {step} bisect steps ({len(history)} total runs)",
                file=progress_stream,
                flush=True,
            )

        return {
            "schema": SCHEMA_VERSION,
            "status": "culprit_found",
            "total_hooks": n,
            "mode": mode,
            "verify_endpoints": verify_endpoints,
            "max_bisect_steps": max_bisect_steps,
            "bisect_steps": step,
            "total_runs": len(history),
            "endpoint_checks": endpoint_checks,
            "culprit_index": culprit.index,
            "culprit_hook": culprit.to_dict(),
            "history": history,
        }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Automated binary-search bisector for Win2Win hybrid DLL hooks."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="Path to hooks manifest (bfbc2_hooks.json, JSON list, or newline-separated list).",
    )
    parser.add_argument(
        "--reproducer-cmd",
        type=str,
        required=True,
        help=(
            "Command executed per bisect step with WIN2WIN_HYBRID_HOOK_RANGE and/or "
            "WIN2WIN_HYBRID_HOOK_ALLOWLIST set. Exit 0 = good, non-zero = bad."
        ),
    )
    parser.add_argument(
        "--mode",
        choices=("range", "allowlist", "both"),
        default="both",
        help="Which env filter(s) to pass to the reproducer (default: both).",
    )
    parser.add_argument(
        "--verify-endpoints",
        action="store_true",
        help="Confirm 0 hooks = good and all hooks = bad before bisecting.",
    )
    parser.add_argument(
        "--prefix-mode",
        action="store_true",
        help="Test cumulative prefixes [0..mid) instead of slices [lo..mid).",
    )
    parser.add_argument(
        "--timeout-sec",
        type=float,
        default=120.0,
        help="Per-run timeout in seconds (default: 120).",
    )
    parser.add_argument(
        "--cwd",
        type=Path,
        default=None,
        help="Working directory for the reproducer command.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write the win2win.hook-bisect.v1 JSON report.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress step-by-step progress output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    hooks = load_hooks_manifest(args.manifest)
    report = bisect_hooks(
        hooks,
        reproducer_cmd=args.reproducer_cmd,
        verify_endpoints=args.verify_endpoints,
        mode=args.mode,
        prefix_mode=args.prefix_mode,
        timeout_sec=args.timeout_sec,
        cwd=args.cwd,
        progress_stream=None if args.quiet else sys.stdout,
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if report["status"] in ("baseline_failed", "empty_manifest"):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
