"""Input receipts and original initializer order for recovered checkpoints."""

import json


def load_module_receipts(modules, verified, validate_behavior):
    """Read the receipts in composition order and require a common input image."""
    source_dirs = []
    binary_hash = None
    manifests = {}
    for (module, manifest_name, sources), verification_dir in zip(modules, verified, strict=True):
        source = verification_dir / "source"
        manifest_path = source / manifest_name
        manifest = json.loads(manifest_path.read_bytes())
        if "ordered_slots" not in manifest and "ordered_groups" in manifest:
            manifest["ordered_slots"] = [row for group in manifest["ordered_groups"] for row in group["ordered_slots"]]
        behavior_path = verification_dir / "behavior.json"
        behavior = json.loads(behavior_path.read_bytes())
        validate_behavior(module, verification_dir, behavior)
        if binary_hash is None:
            binary_hash = manifest["image_sha256"]
        if manifest["image_sha256"] != binary_hash:
            raise ValueError(f"{module} was recovered from a different image")
        manifests[module] = manifest
        source_dirs.append((module, source, sources, manifest_path, behavior_path))
    return binary_hash, manifests, source_dirs


def extend_interleaved_order(prefix, table, parts):
    """Verify each declared group against the actual PE table before merging."""
    physical = [(row["target_va"], row["slot_va"]) for row in table]
    physical_indices = {slot: i for i, (_, slot) in enumerate(physical)}
    original = [entry for entry in physical if entry[0] is not None]
    indices = {slot: i for i, (_, slot) in enumerate(original)}
    selected = []
    for part in parts:
        groups = part.get("ordered_groups", (part,))
        if [row for group in groups for row in group["ordered_slots"]] != part["ordered_slots"]:
            raise ValueError("interleaved startup manifest does not enumerate its declared slots")
        for group in groups:
            rows = [(row["target_va"], row["slot_va"]) for row in group["ordered_slots"]]
            previous = group["predecessor"]
            following = group["next_initializer"]
            window = [(previous["target_va"], previous["slot_va"]), *rows]
            if following is not None:
                window.append((following["target_va"], following["slot_va"]))
            if any(target is None for target, _ in window):
                start = physical_indices[previous["slot_va"]]
                reference = physical
            else:
                start = indices[previous["slot_va"]]
                reference = original
            if (reference[start:start + len(window)] != window or
                    (following is None and start + len(window) != len(reference))):
                raise ValueError("interleaved startup group does not match its original neighbors")
            selected.extend(entry for entry in rows if entry[0] is not None)
    start = indices[prefix[-1][1]] + 1
    selected.sort(key=lambda row: row[1])
    if selected != original[start:start + len(selected)]:
        raise ValueError("interleaved startup has duplicate slots or an unresolved gap")
    prefix.extend(selected)


def verified_initializer_prefix(slots, extra):
    """Stop at the first initializer that lacks a verified body."""
    prefix = []
    remaining = iter(extra)
    expected = next(remaining, None)
    for row in slots:
        if row["kind"] not in ("null", "prepare_main_arguments"):
            if expected is not None:
                if (row["target_va"], row["slot_va"]) != expected:
                    raise ValueError("verified initializer does not occupy the next unresolved slot")
                prefix.append(row["target_va"])
                expected = next(remaining, None)
                continue
            first_open = row
            break
        if row["target_va"] is not None:
            prefix.append(row["target_va"])
    else:
        first_open = None
    if expected is not None or len(prefix) != 1 + len(extra):
        raise ValueError("checkpoint requires the verified main-argument initializer prefix")
    return prefix, first_open
