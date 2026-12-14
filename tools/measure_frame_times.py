"""Compare retained frame-time captures of the same scene and settings."""

import argparse
import csv
from hashlib import sha256
import io
import json
import math
from pathlib import Path
from statistics import fmean


def capture(path, min_frames, stutter_ms):
    metadata = json.loads(path.read_bytes())
    for field in ("scene", "hardware", "settings", "build", "samples"):
        if not metadata.get(field):
            raise ValueError(f"{path}: missing {field}")
    samples = (path.parent / metadata["samples"]).read_bytes()
    frames = [float(row["frame_ms"]) for row in csv.DictReader(io.StringIO(samples.decode("utf-8-sig")))]
    if len(frames) < min_frames or any(not math.isfinite(frame) or frame <= 0 for frame in frames):
        raise ValueError(f"{path}: expected at least {min_frames} positive finite frame times")
    ordered = sorted(frames)

    def percentile(p):
        index = (len(ordered) - 1) * p
        lo, hi = math.floor(index), math.ceil(index)
        return ordered[lo] + (ordered[hi] - ordered[lo]) * (index - lo)

    worst = sorted(enumerate(frames), key=lambda row: (-row[1], row[0]))[:10]
    stats = {"sample_sha256": sha256(samples).hexdigest(), "frames": len(frames),
             "mean_fps": 1000 / fmean(frames),
             "median_ms": percentile(.5), "p95_ms": percentile(.95), "p99_ms": percentile(.99),
             "maximum_ms": ordered[-1], "stutter_frames": sum(frame >= stutter_ms for frame in frames),
             "worst_frames": [{"index": index, "frame_ms": value} for index, value in worst]}
    return metadata, stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "candidate", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--min-frames", type=int, default=60)
    parser.add_argument("--stutter-ms", type=float, default=50)
    parser.add_argument("--max-p99-regression-pct", type=float)
    args = parser.parse_args()
    if args.min_frames < 2 or not math.isfinite(args.stutter_ms) or args.stutter_ms <= 0:
        parser.error("expected at least two frames and a positive finite stutter threshold")
    if args.max_p99_regression_pct is not None and (
        not math.isfinite(args.max_p99_regression_pct) or args.max_p99_regression_pct < 0
    ):
        parser.error("expected a nonnegative finite p99 regression budget")
    try:
        left, old = capture(args.baseline, args.min_frames, args.stutter_ms)
        right, new = capture(args.candidate, args.min_frames, args.stutter_ms)
        for key in ("scene", "hardware", "settings"):
            if left[key] != right[key]:
                raise ValueError(f"capture {key} differs")
        delta = {key: 100 * (new[key] / old[key] - 1)
                 for key in ("mean_fps", "median_ms", "p95_ms", "p99_ms", "maximum_ms")}
        passed = args.max_p99_regression_pct is None or delta["p99_ms"] <= args.max_p99_regression_pct
        report = {"schema": "win2win.frame-comparison.v1", "scene": left["scene"],
                  "hardware": left["hardware"], "settings": left["settings"], "stutter_threshold_ms": args.stutter_ms,
                  "baseline": {"build": left["build"], **old}, "candidate": {"build": right["build"], **new},
                  "delta_pct": delta, "p99_budget_pct": args.max_p99_regression_pct, "passed": passed}
        with args.out.open("x", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f"{error}\n")
    print(f"Compared {old['frames']} and {new['frames']} frames; p99 change {delta['p99_ms']:+.2f}%.")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
