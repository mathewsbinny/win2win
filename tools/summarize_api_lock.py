"""Summarize optional Win2Win API dispatch lock telemetry from a saved report."""

import argparse
from collections import defaultdict
import json
from pathlib import Path


WAIT_COUNTERS = ("acquisitions", "contended", "total_wait_ns", "max_wait_ns")
HOLD_COUNTERS = ("hold_segments", "total_hold_ns", "max_hold_segment_ns")
ATTRIBUTION_FIELDS = ("by_wait_pair", "unattributed_contended", "unattributed_wait_ns")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uint(row, field, maximum=(1 << 64) - 1):
    value = row.get(field)
    require(type(value) is int and 0 <= value <= maximum, f"invalid {field}")
    return value


def items(row, field):
    value = row.get(field)
    require(isinstance(value, list) and all(isinstance(item, dict) for item in value),
            f"{field} must be an array of objects")
    return value


def totals(row):
    result = {field: uint(row, field) for field in WAIT_COUNTERS}
    require(result["contended"] <= result["acquisitions"], "contended waits exceed acquisitions")
    durations = [("contended", "total_wait_ns", "max_wait_ns")]
    if any(field in row for field in HOLD_COUNTERS):
        result.update({field: uint(row, field) for field in HOLD_COUNTERS})
        require(result["acquisitions"] <= result["hold_segments"], "hold segments are fewer than acquisitions")
        durations.append(HOLD_COUNTERS)
    for count, elapsed, maximum in durations:
        require(result[maximum] <= result[elapsed] <= result[count] * result[maximum],
                f"{elapsed} is inconsistent with its sample count and maximum")
    return result


def duration(lock, field, count, elapsed, maximum):
    result = {"sample_count": count, "total_ns": elapsed, "max_ns": maximum}
    if field not in lock:
        return {**result, "status": "unavailable"}

    cumulative = []
    total_count = minimum_total = maximum_total = 0
    previous_upper = -1
    for row in items(lock, field):
        lower, upper, count_in_bucket = (uint(row, key) for key in ("lower_ns", "upper_ns", "count"))
        valid_bounds = upper == 0 if lower == 0 else (lower & (lower - 1)) == 0 and upper == 2 * lower - 1
        require(valid_bounds and previous_upper < lower and count_in_bucket > 0,
                f"invalid or out-of-order bucket in {field}")
        total_count += count_in_bucket
        minimum_total += lower * count_in_bucket
        maximum_total += min(upper, maximum) * count_in_bucket
        cumulative.append((total_count, lower, upper))
        previous_upper = upper
    require(total_count == count, f"{field} count differs from the lock total")
    if not cumulative:
        return {**result, "status": "empty"}

    _, last_lower, last_upper = cumulative[-1]
    require(last_lower <= maximum <= last_upper and minimum_total + maximum - last_lower <= elapsed <= maximum_total,
            f"{field} disagrees with the elapsed time or maximum")
    percentiles = {}
    for percentile in (50, 95, 99):
        rank = (percentile * count + 99)//100
        lower, upper = next((lo, hi) for limit, lo, hi in cumulative if limit >= rank)
        percentiles[f"p{percentile}"] = {"lower_ns": lower, "upper_ns": upper}
    return {**result, "status": "available", "percentile_bounds_ns": percentiles}


def timing_by_thunk(lock, summary):
    if "by_api" not in lock:
        return None
    observed = {}
    for row in items(lock, "by_api"):
        thunk = uint(row, "thunk_va", (1 << 32) - 1)
        require(thunk not in observed, "duplicate thunk in by_api")
        counters = totals(row)
        require(counters.keys() == summary.keys(), "by_api timing fields differ from the lock total")
        observed[thunk] = {**counters, "api": row.get("api")}
    for field in summary:
        values = [row[field] for row in observed.values()]
        combined = max(values, default=0) if field.startswith("max_") else sum(values)
        require(combined == summary[field], f"by_api {field} differs from the lock total")
    return observed


def wait_pairs(lock, summary, by_thunk):
    supplied = [field in lock for field in ATTRIBUTION_FIELDS]
    if not any(supplied):
        return {"status": "unavailable"}
    require(all(supplied), "incomplete wait-pair attribution fields")
    unattributed_count = uint(lock, "unattributed_contended")
    unattributed_time = uint(lock, "unattributed_wait_ns")
    require(unattributed_time <= unattributed_count * summary["max_wait_ns"],
            "unattributed wait time is inconsistent with its count and maximum")

    pairs = {}
    by_waiter = defaultdict(lambda: [0, 0])
    for row in items(lock, "by_wait_pair"):
        waiter, holder = (uint(row, f"{role}_thunk_va", (1 << 32) - 1)
                          for role in ("waiter", "initial_holder"))
        count, elapsed = (uint(row, field) for field in ("contended", "total_wait_ns"))
        require((waiter, holder) not in pairs and count > 0 and elapsed <= count * summary["max_wait_ns"],
                "invalid or duplicate wait pair")
        if by_thunk is not None:
            require(waiter in by_thunk and holder in by_thunk, "wait pair references a thunk absent from by_api")
            require(row.get("waiter_api") == by_thunk[waiter]["api"] and
                    row.get("initial_holder_api") == by_thunk[holder]["api"], "wait-pair labels differ from by_api")
        pairs[waiter, holder] = row
        by_waiter[waiter][0] += count
        by_waiter[waiter][1] += elapsed

    for index, aggregate, unattributed in ((0, "contended", unattributed_count),
                                           (1, "total_wait_ns", unattributed_time)):
        require(sum(values[index] for values in by_waiter.values()) + unattributed == summary[aggregate],
                f"wait-pair attribution does not reconcile {aggregate}")
        if by_thunk is not None:
            require(all(values[index] <= by_thunk[waiter][aggregate] for waiter, values in by_waiter.items()),
                    f"wait-pair attribution exceeds waiter {aggregate}")
    return {"status": "available", "unattributed_contended": unattributed_count,
            "unattributed_wait_ns": unattributed_time, "ranked": sorted(
                pairs.values(), key=lambda row: (-row["total_wait_ns"], row["waiter_thunk_va"],
                                                  row["initial_holder_thunk_va"]))}


def summarize(document):
    require(isinstance(document, dict), "report must be a JSON object")
    process = document.get("process", document)
    require(process is None or isinstance(process, dict), "process must be a JSON object or null")
    output = {"schema": "win2win.api-lock-summary.v1"}
    if process is None or "api_dispatch_lock" not in process:
        return {**output, "status": "unavailable", "reason": "no API dispatch lock telemetry"}
    lock = process["api_dispatch_lock"]
    require(isinstance(lock, dict), "api_dispatch_lock must be a JSON object")
    summary = totals(lock)
    by_thunk = timing_by_thunk(lock, summary)
    hold = {"status": "unavailable"}
    if "hold_segments" in summary:
        hold = duration(lock, "hold_segment_ns_histogram", *(summary[field] for field in HOLD_COUNTERS))
    else:
        require("hold_segment_ns_histogram" not in lock, "hold histogram has no associated totals")
    return {**output, "status": "available", "acquisitions": summary["acquisitions"],
            "contended_wait": duration(lock, "contended_wait_ns_histogram", summary["contended"],
                                      summary["total_wait_ns"], summary["max_wait_ns"]),
            "hold_segment": hold,
            "wait_pair_attribution": wait_pairs(lock, summary, by_thunk)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Win2Win process report or fault envelope")
    args = parser.parse_args()
    try:
        result = summarize(json.loads(args.report.read_text(encoding="utf-8-sig")))
    except (OSError, ValueError) as error:
        parser.exit(2, f"API lock analysis failed: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
