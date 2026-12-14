"""Check ownership and ordering rules against recorded reconstruction traces."""

import argparse
import json
from pathlib import Path


def validate_trace(events, operations, initial, expected):
    held = set(initial)
    for index, opcode in enumerate(events):
        operation = operations.get(str(opcode))
        if operation is None:
            return {"index": index, "event": opcode, "error": "unknown event"}
        name = operation["name"]
        required = set(operation.get("requires", ())) | set(operation.get("release", ()))
        acquired = set(operation.get("acquire", ()))
        forbidden = set(operation.get("forbids", ())) | acquired
        missing = required - held
        conflicts = forbidden & held
        if missing or conflicts:
            return {"index": index, "event": opcode, "operation": name,
                    "missing_resources": sorted(missing), "unexpected_resources": sorted(conflicts)}
        held.difference_update(operation.get("release", ()))
        held.update(acquired)
    if held != set(expected):
        return {"index": len(events), "expected_resources": sorted(expected),
                "remaining_resources": sorted(held)}
    return None


def verify(contract, observations):
    cases = contract["cases"]
    operations = contract["operations"]
    start = contract["trace_start"]
    count = contract["trace_count_index"]
    reports = []
    for side in ("original", "rebuilt"):
        rows = observations[side]
        if len(rows) != len(cases):
            raise ValueError(f"{side}: scenario count differs from lifecycle contract")
        for case, row in zip(cases, rows, strict=True):
            length = row[count]
            if type(length) is not int or not 0 <= length <= len(row) - start:
                raise ValueError(f"{side}/{case['name']}: invalid recorded trace length")
            effects = dict(operations)
            effects.update(case.get("operations", {}))
            events = row[start:start + length]
            issue = validate_trace(events, effects, case.get("initial", []), case.get("expected_remaining", []))
            reports.append({"side": side, "case": case["name"], "events": len(events), "first_violation": issue,
                            "expected_remaining": case.get("expected_remaining", []),
                            "remaining_reason": case.get("remaining_reason")})
    return {"schema": "win2win.lifecycle-check.v1", "traces": reports,
            "passed": all(row["first_violation"] is None for row in reports)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("contract", "observations", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = verify(json.loads(args.contract.read_bytes()), json.loads(args.observations.read_bytes()))
        with args.out.open("x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
            handle.write("\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f"{error}\n")
    print(f"{len(result['traces'])} lifecycle traces evaluated; passed={result['passed']}.")
    return int(not result["passed"])


if __name__ == "__main__":
    raise SystemExit(main())
