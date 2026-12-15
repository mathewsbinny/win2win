"""Summarize distinct original initializer slots backed by promoted and independent evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path


def load(path):
    return json.loads(path.read_bytes())


def manifest_file(directory, name):
    if not name.endswith(".json") or "/" in name or "\\" in name or ":" in name:
        raise ValueError(f"{directory}: specify an evidence manifest filename")
    return directory / "check/source" / name


def checkpoint_slots(directory, digest, slots):
    checkpoint = load(directory / "project-manifest.json")
    promotion = load(directory / "promotion.json")
    if (promotion.get("schema") != "win2win.checkpoint-promotion.v1" or
            promotion.get("promoted") is not True or checkpoint["original_image_sha256"] != digest):
        raise ValueError("checkpoint promotion did not attest the expected image")
    builds = promotion["builds"]
    if len(builds) != 2 or builds[0] != builds[1]:
        raise ValueError("checkpoint promotion did not produce two matching builds")
    boundary = checkpoint["first_unresolved_initializer"]
    if boundary is None:
        count = len(slots)
        target = 0
    else:
        match = next((i for i, row in enumerate(slots) if row["slot_va"] == boundary["slot_va"]), None)
        if match is None or slots[match]["target_va"] is None or slots[match]["target_va"] != boundary["target_va"]:
            raise ValueError("checkpoint frontier does not match the original initializer table")
        count = match
        target = boundary["target_va"]
    prefix = [row for row in slots[:count] if row["target_va"] is not None]
    if [row["target_va"] for row in prefix] != checkpoint["verified_ordered_cpp_prefix"]:
        raise ValueError("promoted prefix does not match the original slot table")
    launches = promotion["launches"]
    if ({row["build"] for row in launches} != {"first", "repeat"} or
            any(row["exit_code"] != 64 or row["observed"]["first_unresolved_initializer"] != target or
                (boundary is None and (row["observed"].get("crt_state") != 2 or
                                      row["observed"].get("startup_lock_released") is not True))
                for row in launches)):
        raise ValueError("native checkpoint launches did not reach the declared frontier")
    return checkpoint, prefix


def require_batch(directory, digest):
    report = load(directory / "batch-report.json")
    if report["batch_passed"] is not True or report["pinned_graph_preserved"] is not True:
        raise ValueError(f"{directory}: batch did not preserve the required evidence")
    if report["images"]["original"]["sha256"] != digest or not report["required_pinned_coverage"]["passed"]:
        raise ValueError(f"{directory}: different original image or failed graph scope")
    behavior = load(directory / "check/behavior.json")
    launches = behavior["native_launches"]
    launch_count = len(launches) if isinstance(launches, list) else launches
    if behavior["native_matches_emulation"] is not True or type(launch_count) is not int or launch_count < 1:
        raise ValueError(f"{directory}: native replay did not match")
    return report


def independent_slots(directory, digest, indexed, expected_pins=None, manifest_name=None):
    batch = require_batch(directory, digest)
    source = directory / "check/source"
    candidates = ((manifest_file(directory, manifest_name),) if manifest_name else (
        source / "base-registry-group-manifest.json",
        source / "large-registry-cohort-manifest.json",
    ))
    manifests = [path for path in candidates if path.is_file()]
    if len(manifests) != 1:
        raise ValueError(f"{directory}: expected exactly one supported independent replay manifest")
    manifest_path = manifests[0]
    data = manifest_path.read_bytes()
    manifest = json.loads(data)
    pins = manifest["graph_pins"]
    if not pins or manifest["image_sha256"] != digest or pins != batch["pinned_graph"]:
        raise ValueError(f"{directory}: manifest does not match the batch image or graph")
    if expected_pins is not None and expected_pins != pins:
        raise ValueError(f"{directory}: independent replay graph differs")
    rows = manifest.get("independent_slots")
    if rows is None and manifest_name:
        rows = [row for group in manifest["ordered_groups"] for row in group["ordered_slots"]]
    if not rows:
        raise ValueError(f"{directory}: no independently verified slots were declared")
    slots = set()
    for row in rows:
        slot = row["slot_va"]
        if slot not in indexed or indexed[slot] != row["target_va"] or slot in slots:
            raise ValueError(f"{directory}: independent entries differ from the original slot table")
        slots.add(slot)
    return slots, pins, batch["name"], sha256(data).hexdigest()


def summarize(plan, checkpoint_dir, independent, explicit_independent=()):
    digest = plan["image_sha256"]
    startup = plan["ordered_slots"]
    addresses = [row["slot_va"] for row in startup]
    if addresses != sorted(set(addresses)):
        raise ValueError("original initializer slots must be sorted and unique")
    indexed = {row["slot_va"]: row["target_va"] for row in startup if row["target_va"] is not None}
    if not indexed:
        raise ValueError("original initializer table has no non-null slots")
    checkpoint, prefix = checkpoint_slots(checkpoint_dir, digest, startup)
    prefix_slots = {row["slot_va"] for row in prefix}
    later = set()
    pins = None
    counts = []
    receipts = [(directory, None) for directory in independent]
    receipts.extend(explicit_independent)
    for directory, manifest_name in receipts:
        slots, pins, name, manifest_digest = independent_slots(directory, digest, indexed, pins, manifest_name)
        new = slots - (prefix_slots | later)
        counts.append({"batch": name, "verified_slots": len(slots), "distinct_added_slots": len(new),
                       "manifest_sha256": manifest_digest})
        later.update(slots)
    total = len(prefix_slots | later)
    return {"original_image_sha256": digest, "graph_pins": pins, "non_null_cpp_initializer_slots": len(indexed),
            "ordered_prefix_slots": len(prefix_slots), "independent_slots_outside_prefix": len(later - prefix_slots),
            "distinct_behavior_checked_slots": total, "distinct_behavior_checked_share": total / len(indexed),
            "first_unresolved_ordered_initializer": checkpoint["first_unresolved_initializer"],
            "independent_evidence": counts}



def checkpoint_diff(plan, previous, current, independent, batches, explicit_independent=()):
    before = summarize(plan, previous, independent, explicit_independent)
    after = summarize(plan, current, independent, explicit_independent)
    old_project = load(previous / "project-manifest.json")
    new_project = load(current / "project-manifest.json")
    promotion = load(current / "promotion.json")
    old_prefix = old_project["verified_ordered_cpp_prefix"]
    new_prefix = new_project["verified_ordered_cpp_prefix"]
    if new_prefix[:len(old_prefix)] != old_prefix:
        raise ValueError("the checkpoint dropped or reordered an already verified initializer")

    digest = after["original_image_sha256"]
    pins = after["graph_pins"]
    promoted_reports = {row["sha256"] for row in promotion["verified_batches"]}
    promoted_evidence = {(row["source_manifest_sha256"], row["behavior_report_sha256"])
                         for row in new_project["module_evidence"].values()}
    ordered, instructions, edges = [], set(), set()
    first_slots = []
    verified_null_slots = []
    if before["first_unresolved_ordered_initializer"] is None:
        raise ValueError("previous checkpoint already covered the complete initializer table")
    old_boundary = before["first_unresolved_ordered_initializer"]["slot_va"]
    original_targets = {row["slot_va"]: row["target_va"] for row in plan["ordered_slots"]}
    for directory, manifest_selector in batches:
        manifest_name, separator, group_index = manifest_selector.partition("#")
        batch = require_batch(directory, digest)
        if sha256((directory / "batch-report.json").read_bytes()).hexdigest() not in promoted_reports:
            raise ValueError(f"{directory}: batch did not participate in checkpoint promotion")
        manifest_data = manifest_file(directory, manifest_name).read_bytes()
        behavior_data = (directory / "check/behavior.json").read_bytes()
        if (sha256(manifest_data).hexdigest(), sha256(behavior_data).hexdigest()) not in promoted_evidence:
            raise ValueError(f"{directory}: manifest or behavior differs from the composed checkpoint")
        manifest = json.loads(manifest_data)
        if pins is None:
            pins = batch["pinned_graph"]
        if (not pins or manifest["image_sha256"] != digest or batch["pinned_graph"] != pins or
                manifest["graph_pins"] != pins):
            raise ValueError(f"{directory}: evidence belongs to a different image or graph")
        rows = manifest.get("ordered_slots")
        if rows is None:
            rows = [row for group in manifest["ordered_groups"] for row in group["ordered_slots"]]
            if "independent_slots" in manifest and rows != manifest["independent_slots"]:
                raise ValueError(f"{directory}: ordered subgroups differ from the independent replay rows")
        if separator:
            groups = manifest.get("ordered_groups", ())
            if not group_index.isdecimal() or int(group_index) >= len(groups):
                raise ValueError(f"{directory}: invalid ordered group {group_index}")
            rows = groups[int(group_index)]["ordered_slots"]
        slot_ids = [row["slot_va"] for row in rows]
        if not slot_ids or slot_ids != sorted(set(slot_ids)):
            raise ValueError(f"{directory}: newly promoted table interval has disordered or duplicate entries")
        if any(row["slot_va"] not in original_targets or original_targets[row["slot_va"]] != row["target_va"]
               for row in rows):
            raise ValueError(f"{directory}: ordered evidence disagrees with the original initializer table")
        verified_null_slots.extend(row["slot_va"] for row in rows
                                   if row["slot_va"] >= old_boundary and row["target_va"] is None)
        additions = [row for row in rows if row["slot_va"] >= old_boundary and row["target_va"] is not None]
        if not additions:
            raise ValueError(f"{directory}: ordered evidence adds no new initializer")
        first_slots.append(additions[0]["slot_va"])
        ordered.extend(additions)
        instructions.update(manifest["instruction_vas"])
        edges.update(tuple(edge) for edge in manifest["direct_edges"])

    unresolved = after["first_unresolved_ordered_initializer"]
    expected = [(row["slot_va"], row["target_va"]) for row in plan["ordered_slots"]
                if old_boundary <= row["slot_va"] and row["target_va"] is not None
                and (unresolved is None or row["slot_va"] < unresolved["slot_va"])]
    ordered.sort(key=lambda row: row["slot_va"])
    if (first_slots != sorted(set(first_slots)) or not expected or
            [(row["slot_va"], row["target_va"]) for row in ordered] != expected):
        raise ValueError("the ordered batch evidence differs from the newly promoted table interval")
    return {
        "original_image_sha256": digest,
        "graph_pins": pins,
        "previous_ordered_slots": before["ordered_prefix_slots"],
        "ordered_slots": after["ordered_prefix_slots"],
        "added_slots": ordered,
        "verified_null_slots": sorted(set(verified_null_slots)),
        "lost_slots": [],
        "newly_behavior_checked": after["distinct_behavior_checked_slots"] - before["distinct_behavior_checked_slots"],
        "pinned_instruction_vas": sorted(instructions),
        "pinned_direct_edges": [list(edge) for edge in sorted(edges)],
        "next_initializer": after["first_unresolved_ordered_initializer"],
        "checkpoint_native_launches": len(promotion["launches"]),
        "evidence_scope": "original startup slots and previously verified promotion and replay receipts",
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-manifest", required=True, type=Path)
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--independent", action="append", type=Path, default=[])
    parser.add_argument("--independent-replay", nargs=2, action="append", default=[],
                        metavar=("DIRECTORY", "MANIFEST"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--previous-checkpoint", type=Path)
    parser.add_argument("--ordered-batch", nargs=2, action="append", default=[], metavar=("DIRECTORY", "MANIFEST[#GROUP]"))
    parser.add_argument("--diff", type=Path)
    args = parser.parse_args()
    diff_options = (bool(args.previous_checkpoint), bool(args.ordered_batch), bool(args.diff))
    if any(diff_options) and not all(diff_options):
        parser.error("--previous-checkpoint, --ordered-batch, and --diff must be supplied together")
    plan = load(args.cpp_manifest)
    explicit = [(Path(directory), name) for directory, name in args.independent_replay]
    result = json.dumps(summarize(plan, args.checkpoint, args.independent, explicit), indent=2)
    if args.diff:
        batches = [(Path(directory), name) for directory, name in args.ordered_batch]
        diff = checkpoint_diff(plan, args.previous_checkpoint, args.checkpoint, args.independent, batches, explicit)
        args.diff.write_text(json.dumps(diff, indent=2) + "\n", encoding="utf-8")
    if args.out:
        args.out.write_text(result + "\n", encoding="utf-8")
    else:
        print(result)


if __name__ == "__main__":
    main()
