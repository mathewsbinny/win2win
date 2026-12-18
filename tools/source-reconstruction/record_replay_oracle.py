"""Deterministic Record-and-Replay Oracle for Win2Win.

Defines the win2win.replay-session.v1 deterministic recording format capturing
ordered frame events (inputs, QPC/time ticks, RNG seeds, file/network I/O read
digests, and per-frame oracle checkpoints for framebuffer, audio, memory, and
state words) and provides frame-by-frame comparison between original x86 and
rebuilt x86 / native x64 executions.

Schemas:
  - Session: win2win.replay-session.v1
  - Compare report: win2win.replay-compare.v1
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
from typing import Any, Mapping, Sequence

SESSION_SCHEMA = "win2win.replay-session.v1"
COMPARE_SCHEMA = "win2win.replay-compare.v1"


def sha256_hex(data: bytes | bytearray | memoryview | str) -> str:
    """Return lowercase SHA-256 hex digest for raw bytes or UTF-8 string."""
    if isinstance(data, str):
        # If caller already passed a 64-char hex digest, normalize it; otherwise hash UTF-8.
        if len(data) == 64 and all(c in "0123456789abcdefABCDEF" for c in data):
            return data.lower()
        return hashlib.sha256(data.encode("utf-8")).hexdigest()
    return hashlib.sha256(bytes(data)).hexdigest()


def float32_ulp_distance(a: float, b: float) -> int:
    """Return exact IEEE-754 single-precision ULP distance between a and b."""
    fa = float(a)
    fb = float(b)
    if math.isnan(fa) or math.isnan(fb):
        return 0xFFFFFFFF
    if fa == fb:
        return 0
    if math.isinf(fa) or math.isinf(fb):
        return 0xFFFFFFFF
    ia = struct.unpack("<I", struct.pack("<f", fa))[0]
    ib = struct.unpack("<I", struct.pack("<f", fb))[0]
    oa = (ia ^ 0x80000000) if (ia & 0x80000000) == 0 else (~ia & 0xFFFFFFFF)
    ob = (ib ^ 0x80000000) if (ib & 0x80000000) == 0 else (~ib & 0xFFFFFFFF)
    return abs(oa - ob)


def _normalize_digest_field(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return hashlib.sha256(bytes(value)).hexdigest()
    if isinstance(value, str):
        text = value.strip().lower()
        if len(text) == 64 and all(c in "0123456789abcdef" for c in text):
            return text
        raise ValueError(f"{field_name} must be a 64-char SHA-256 hex string or raw bytes, got {value!r}")
    raise ValueError(f"{field_name} must be str/bytes/None, got {type(value).__name__}")


def _normalize_frame(raw_frame: Mapping[str, Any], expected_index: int) -> dict[str, Any]:
    frame_index = int(raw_frame.get("frame_index", expected_index))

    inputs_raw = raw_frame.get("inputs") or {}
    inputs = {
        "keys": list(inputs_raw.get("keys", [])),
        "mouse": dict(inputs_raw.get("mouse", {})),
        "pad": dict(inputs_raw.get("pad", {})),
    }

    qpc_ticks = int(raw_frame.get("qpc_ticks", raw_frame.get("time_ticks", frame_index)))
    sim_time_ms = float(raw_frame.get("sim_time_ms", 0.0))

    rng_seeds_raw = raw_frame.get("rng_seeds", [])
    if isinstance(rng_seeds_raw, Mapping):
        rng_seeds: Any = {str(k): int(v) for k, v in rng_seeds_raw.items()}
    else:
        rng_seeds = [int(v) for v in rng_seeds_raw]

    io_raw = raw_frame.get("io_digests") or {}
    io_digests = {
        "file_reads": [
            {
                "path": str(item.get("path", "")),
                "offset": int(item.get("offset", 0)),
                "length": int(item.get("length", 0)),
                "sha256": _normalize_digest_field(item.get("sha256"), "io_digests.file_reads[].sha256"),
            }
            for item in io_raw.get("file_reads", [])
        ],
        "network_reads": [
            {
                "endpoint": str(item.get("endpoint", "")),
                "length": int(item.get("length", 0)),
                "sha256": _normalize_digest_field(item.get("sha256"), "io_digests.network_reads[].sha256"),
            }
            for item in io_raw.get("network_reads", [])
        ],
    }

    oracle_raw = raw_frame.get("oracle") if isinstance(raw_frame.get("oracle"), Mapping) else raw_frame
    fb_digest = _normalize_digest_field(
        oracle_raw.get("framebuffer_sha256", raw_frame.get("framebuffer_bytes")),
        "framebuffer_sha256",
    )
    audio_digest = _normalize_digest_field(
        oracle_raw.get("audio_sha256", raw_frame.get("audio_bytes")),
        "audio_sha256",
    )
    mem_digest = _normalize_digest_field(
        oracle_raw.get("memory_sha256", raw_frame.get("memory_bytes")),
        "memory_sha256",
    )

    state_words_raw = oracle_raw.get("state_words", raw_frame.get("state_words", {}))
    if isinstance(state_words_raw, Mapping):
        state_words: Any = {str(k): v for k, v in state_words_raw.items()}
    elif isinstance(state_words_raw, list):
        state_words = list(state_words_raw)
    else:
        raise ValueError(f"state_words must be a mapping or list, got {type(state_words_raw).__name__}")

    return {
        "frame_index": frame_index,
        "inputs": inputs,
        "qpc_ticks": qpc_ticks,
        "sim_time_ms": sim_time_ms,
        "rng_seeds": rng_seeds,
        "io_digests": io_digests,
        "oracle": {
            "framebuffer_sha256": fb_digest,
            "audio_sha256": audio_digest,
            "memory_sha256": mem_digest,
            "state_words": state_words,
        },
    }


def record_session(
    frames: Sequence[Mapping[str, Any]],
    *,
    target: str = "BFBC2Game.exe",
    arch: str = "x86",
    qpc_frequency: int = 10_000_000,
    initial_rng_seed: int = 0,
    metadata: Mapping[str, Any] | None = None,
    json_out: Path | str | None = None,
) -> dict[str, Any]:
    """Build a canonical win2win.replay-session.v1 recording and optionally write it to disk."""
    normalized_frames = [_normalize_frame(f, idx) for idx, f in enumerate(frames)]
    canonical_body = {
        "schema": SESSION_SCHEMA,
        "target": str(target),
        "arch": str(arch),
        "qpc_frequency": int(qpc_frequency),
        "initial_rng_seed": int(initial_rng_seed),
        "frame_count": len(normalized_frames),
        "metadata": dict(metadata) if metadata else {},
        "frames": normalized_frames,
    }
    digest_bytes = json.dumps(canonical_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    session = dict(canonical_body)
    session["session_sha256"] = hashlib.sha256(digest_bytes).hexdigest()

    if json_out is not None:
        out_path = Path(json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(session, indent=2) + "\n", encoding="utf-8")
    return session


def _load_session(session_or_path: Mapping[str, Any] | Path | str) -> dict[str, Any]:
    if isinstance(session_or_path, (str, Path)):
        data = json.loads(Path(session_or_path).read_text(encoding="utf-8"))
    else:
        data = dict(session_or_path)
    if data.get("schema") != SESSION_SCHEMA:
        raise ValueError(
            f"unsupported replay session schema {data.get('schema')!r}; expected {SESSION_SCHEMA!r}"
        )
    if not isinstance(data.get("frames"), list):
        raise ValueError("replay session missing 'frames' list")
    return data


def _compare_state_values(base_val: Any, cand_val: Any, max_ulp: int) -> tuple[bool, dict[str, Any] | None]:
    if isinstance(base_val, bool) or isinstance(cand_val, bool):
        if base_val == cand_val:
            return True, None
        return False, {"baseline": base_val, "candidate": cand_val}

    if isinstance(base_val, float) and isinstance(cand_val, float):
        ulp = float32_ulp_distance(base_val, cand_val)
        if ulp <= max_ulp:
            return True, None
        return False, {
            "baseline": base_val,
            "candidate": cand_val,
            "ulp_distance": ulp,
            "max_ulp": max_ulp,
        }

    if isinstance(base_val, (int, float)) and isinstance(cand_val, (int, float)):
        if isinstance(base_val, int) and isinstance(cand_val, int):
            if base_val == cand_val:
                return True, None
            return False, {
                "baseline": base_val,
                "candidate": cand_val,
                "delta": cand_val - base_val,
            }
        ulp = float32_ulp_distance(float(base_val), float(cand_val))
        if ulp <= max_ulp:
            return True, None
        return False, {
            "baseline": base_val,
            "candidate": cand_val,
            "ulp_distance": ulp,
            "max_ulp": max_ulp,
        }

    if base_val == cand_val:
        return True, None
    return False, {"baseline": base_val, "candidate": cand_val}


def _compare_state_words(base_state: Any, cand_state: Any, max_ulp: int) -> dict[str, Any] | None:
    if type(base_state) is not type(cand_state):
        return {
            "reason": "state_words_type_mismatch",
            "baseline_type": type(base_state).__name__,
            "candidate_type": type(cand_state).__name__,
        }
    if isinstance(base_state, Mapping):
        base_keys = sorted(base_state.keys())
        cand_keys = sorted(cand_state.keys())
        if base_keys != cand_keys:
            return {
                "reason": "state_words_keys_mismatch",
                "missing_in_candidate": [k for k in base_keys if k not in cand_state],
                "extra_in_candidate": [k for k in cand_keys if k not in base_state],
            }
        for key in base_keys:
            ok, diff = _compare_state_values(base_state[key], cand_state[key], max_ulp)
            if not ok:
                assert diff is not None
                return {"key": key, **diff}
        return None
    if isinstance(base_state, list):
        if len(base_state) != len(cand_state):
            return {
                "reason": "state_words_length_mismatch",
                "baseline_len": len(base_state),
                "candidate_len": len(cand_state),
            }
        for idx, (bv, cv) in enumerate(zip(base_state, cand_state)):
            ok, diff = _compare_state_values(bv, cv, max_ulp)
            if not ok:
                assert diff is not None
                return {"word_index": idx, **diff}
        return None
    if base_state != cand_state:
        return {"baseline": base_state, "candidate": cand_state}
    return None


def replay_and_compare(
    baseline_session: Mapping[str, Any] | Path | str,
    candidate_session: Mapping[str, Any] | Path | str,
    *,
    max_ulp: int = 0,
    check_inputs: bool = True,
) -> dict[str, Any]:
    """Compare baseline (e.g. original x86) vs candidate (rebuilt x86 / native x64) frame-by-frame.

    Reports the exact first diverging frame, subsystem (framebuffer/audio/memory/state), and diff.
    """
    if max_ulp < 0:
        raise ValueError(f"max_ulp must be >= 0, got {max_ulp}")

    base = _load_session(baseline_session)
    cand = _load_session(candidate_session)
    base_frames: list[dict[str, Any]] = base["frames"]
    cand_frames: list[dict[str, Any]] = cand["frames"]

    divergences: list[dict[str, Any]] = []
    common_count = min(len(base_frames), len(cand_frames))

    for i in range(common_count):
        bf = base_frames[i]
        cf = cand_frames[i]
        frame_idx = int(bf.get("frame_index", i))

        if check_inputs:
            if bf.get("inputs") != cf.get("inputs"):
                divergences.append(
                    {
                        "frame_index": frame_idx,
                        "subsystem": "input_stream",
                        "diff": {
                            "field": "inputs",
                            "baseline": bf.get("inputs"),
                            "candidate": cf.get("inputs"),
                        },
                    }
                )
            elif bf.get("qpc_ticks") != cf.get("qpc_ticks"):
                divergences.append(
                    {
                        "frame_index": frame_idx,
                        "subsystem": "input_stream",
                        "diff": {
                            "field": "qpc_ticks",
                            "baseline": bf.get("qpc_ticks"),
                            "candidate": cf.get("qpc_ticks"),
                        },
                    }
                )

        bo = bf.get("oracle", {})
        co = cf.get("oracle", {})

        for subsystem, field in (
            ("framebuffer", "framebuffer_sha256"),
            ("audio", "audio_sha256"),
            ("memory", "memory_sha256"),
        ):
            bv = bo.get(field)
            cv = co.get(field)
            if bv != cv:
                divergences.append(
                    {
                        "frame_index": frame_idx,
                        "subsystem": subsystem,
                        "diff": {
                            "field": field,
                            "baseline": bv,
                            "candidate": cv,
                        },
                    }
                )

        state_diff = _compare_state_words(
            bo.get("state_words", {}),
            co.get("state_words", {}),
            max_ulp=max_ulp,
        )
        if state_diff is not None:
            divergences.append(
                {
                    "frame_index": frame_idx,
                    "subsystem": "state",
                    "diff": state_diff,
                }
            )

    if len(base_frames) != len(cand_frames):
        divergences.append(
            {
                "frame_index": common_count,
                "subsystem": "frame_count",
                "diff": {
                    "baseline_frame_count": len(base_frames),
                    "candidate_frame_count": len(cand_frames),
                },
            }
        )

    passed = len(divergences) == 0
    return {
        "schema": COMPARE_SCHEMA,
        "passed": passed,
        "baseline_target": base.get("target"),
        "candidate_target": cand.get("target"),
        "baseline_arch": base.get("arch"),
        "candidate_arch": cand.get("arch"),
        "baseline_frame_count": len(base_frames),
        "candidate_frame_count": len(cand_frames),
        "frames_compared": common_count,
        "max_ulp": max_ulp,
        "divergence_count": len(divergences),
        "first_divergence": None if passed else divergences[0],
        "divergences": divergences,
    }


def _synthesize_deterministic_frames(count: int, seed: int) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    for i in range(count):
        tag = f"seed={seed}:frame={i}".encode("utf-8")
        frames.append(
            {
                "frame_index": i,
                "inputs": {
                    "keys": ["W"] if (i % 2 == 0) else [],
                    "mouse": {"dx": i % 5, "dy": -(i % 3), "buttons": 0},
                    "pad": {"lx": 0, "ly": 0, "buttons": 0},
                },
                "qpc_ticks": 166_667 * (i + 1),
                "sim_time_ms": round((i + 1) * (1000.0 / 60.0), 4),
                "rng_seeds": [seed + i],
                "io_digests": {
                    "file_reads": [],
                    "network_reads": [],
                },
                "oracle": {
                    "framebuffer_sha256": sha256_hex(b"fb:" + tag),
                    "audio_sha256": sha256_hex(b"audio:" + tag),
                    "memory_sha256": sha256_hex(b"mem:" + tag),
                    "state_words": {
                        "tick": i,
                        "pos_x": float(i) * 0.25,
                    },
                },
            }
        )
    return frames


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic record-and-replay oracle (win2win.replay-session.v1)."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--record",
        action="store_true",
        help="Record a win2win.replay-session.v1 session from --frames-json or --synthetic-frames.",
    )
    mode.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASELINE_JSON", "CANDIDATE_JSON"),
        help="Compare two win2win.replay-session.v1 recordings frame-by-frame.",
    )
    parser.add_argument(
        "--frames-json",
        type=Path,
        default=None,
        help="Input JSON file containing a list of frame dicts (for --record).",
    )
    parser.add_argument(
        "--synthetic-frames",
        type=int,
        default=None,
        help="Generate N deterministic synthetic frames (for --record smoke tests).",
    )
    parser.add_argument("--target", type=str, default="BFBC2Game.exe", help="Target binary name.")
    parser.add_argument("--arch", type=str, default="x86", help="Execution architecture (e.g. x86, x64).")
    parser.add_argument("--qpc-frequency", type=int, default=10_000_000, help="Deterministic QPC frequency.")
    parser.add_argument("--seed", type=int, default=0, help="Initial RNG seed.")
    parser.add_argument(
        "--max-ulp",
        type=int,
        default=0,
        help="Maximum allowed float32 ULP tolerance for state_words (for --compare).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write JSON output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.record:
        if args.frames_json is not None:
            raw_frames = json.loads(args.frames_json.read_text(encoding="utf-8"))
            if not isinstance(raw_frames, list):
                raise ValueError("--frames-json must contain a JSON list of frames")
        elif args.synthetic_frames is not None:
            raw_frames = _synthesize_deterministic_frames(args.synthetic_frames, args.seed)
        else:
            raise ValueError("--record requires either --frames-json or --synthetic-frames")

        session = record_session(
            raw_frames,
            target=args.target,
            arch=args.arch,
            qpc_frequency=args.qpc_frequency,
            initial_rng_seed=args.seed,
            json_out=args.json_out,
        )
        if args.json_out is None:
            print(json.dumps(session, indent=2))
        else:
            print(
                f"recorded {session['frame_count']} frames ({session['arch']}) -> {args.json_out} "
                f"sha256={session['session_sha256'][:16]}"
            )
        return 0

    baseline_path, candidate_path = args.compare
    report = replay_and_compare(baseline_path, candidate_path, max_ulp=args.max_ulp)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if report["passed"]:
        print(
            f"REPLAY PASS: {report['frames_compared']} frames matched "
            f"({report['baseline_arch']} vs {report['candidate_arch']}, max_ulp={report['max_ulp']})"
        )
        return 0

    first = report["first_divergence"]
    print(
        f"REPLAY FAIL: first divergence at frame {first['frame_index']} "
        f"subsystem={first['subsystem']} diff={first['diff']}"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
