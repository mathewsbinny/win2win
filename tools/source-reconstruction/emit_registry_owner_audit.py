"""Emit pinned registry-owner evidence for the recovered PE checkpoint."""

from hashlib import sha256
import json
from pathlib import Path
import re

_EARLY_CELLS = {
    "registry_parent_placeholder": ("undefined_type",),
    "registry_parent_bindings": ("component_base", "application_base", "service_base", "applet_base"),
}


def emit_registry_owner_candidates(path, output, entry, module_sources, image_hash, inventory_hash):
    raw = path.read_bytes()
    inventory = json.loads(raw)
    if sha256(raw).hexdigest() != inventory_hash or inventory["image_sha256"] != image_hash:
        raise ValueError("registry parent inventory does not match the early typed receipt")
    output_rows = ["// Generated from the verified original CRT registrations.\n",
                   "constinit const RegistryOwnerCandidate registry_owner_candidates[]{\n"]
    native_keys = set()
    for family in inventory["placeholder_families"]:
        cell = family["cell"]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cell):
            raise ValueError(f"invalid registry cell: {cell}")
        location = Path(family["production_file"])
        if location.as_posix() == "fixtures/entry.cpp":
            source = entry
        elif len(location.parts) == 3 and location.parts[0] == "src":
            source = module_sources[location.parts[1]] / location.name
        else:
            raise ValueError(f"invalid registry source: {location}")
        declaration = " ".join(family["declaration"].split())
        # Older receipts retain the declaration text even when line numbers move.
        if declaration not in " ".join(source.read_text(encoding="utf-8").split()):
            raise ValueError(f"registry holder declaration changed: {cell}")
        rows = family["rows"]
        if family["count"] != len(rows):
            raise ValueError(f"registry inventory extent changed: {cell}")
        for row in rows:
            index = row["index"]
            original = row.get("bindings", row.get("original_candidates"))
            if original is None or len(original) != 1 or not 0 <= index < len(rows):
                raise ValueError(f"ambiguous registry evidence for {cell}[{index}]")
            if (cell, index) in native_keys:
                raise ValueError(f"duplicate registry storage: {cell}[{index}]")
            native_keys.add((cell,index))
            found = original[0]
            header = found["parent"]
            vector_only = row["current_header_disposition"] == "Registry vector entry is outside the startup head chain"
            if header is None and not vector_only:
                raise ValueError(f"live registry header is absent: {cell}[{index}]")
            if header is not None and not re.fullmatch(r"[\x20-\x7e]+", header["name"]):
                raise ValueError(f"unsupported original type name at {header['va']:#x}")
            type_address = header["va"] if header is not None else 0
            type_name = json.dumps(header["name"]) if header is not None else "nullptr"
            if cell in _EARLY_CELLS:
                pointer = "&early_registry_headers." + _EARLY_CELLS[cell][index]
            else:
                pointer = f"&{cell}" if family["declared_extent"] == 1 else f"&{cell}[{index}]"
            output_rows.append(
                f"    {{{pointer}, {found['slot']:#x}u, {found['receiver']:#x}u, "
                f"{type_address:#x}u, {{{type_name}, {header['kind_and_size'] if header else 0:#x}u, "
                f"nullptr, {header['layout'] if header else 0:#x}u}}, {'true' if vector_only else 'false'}}},\n"
            )
    output_rows.append("};\n")
    for family in inventory["placeholder_families"]:
        if family["declared_extent"] != 1 and family["cell"] not in _EARLY_CELLS:
            output_rows.append(f"static_assert(_countof({family['cell']}) == {family['count']});\n")
    output.write_text("".join(output_rows), encoding="ascii")



def emit_original_registry_seal(output, order_path, seal_path, image_hash, inventory_hash, graph_pins):
    order_bytes = order_path.read_bytes()
    order = json.loads(order_bytes)
    seal = json.loads(seal_path.read_bytes())
    if (order["original_image_sha256"] != image_hash or seal["original_image_sha256"] != image_hash
            or order["inventory_sha256"] != inventory_hash or seal["expected_head_order_sha256"] != sha256(order_bytes).hexdigest()
            or order["graph_pins"] != graph_pins or seal["graph_pins"] != graph_pins):
        raise ValueError("original registry order and seal do not match the pinned startup evidence")

    vector = order["ordered_vector"]
    ordinals = {row["receiver"]: row["index"] for row in vector}
    ordinals[0] = 0
    names = {entry["receiver"]: entry["name"] for bucket in seal["buckets"] for entry in bucket["entries"]}
    if len(ordinals) != len(vector) + 1 or len(names) != len(order["terminal_head"]):
        raise ValueError("original registry inputs lack unique vector or head identities")
    lines = ["// Generated from the original full registry projection and seal.\n",
             "constexpr OriginalRegistryRow original_registry_rows[]{\n    {0, 0, 0, nullptr},\n"]
    for index,row in enumerate(vector,1):
        if row["index"] != index:
            raise ValueError("original vector ordinal is out of order")
        name = json.dumps(names[row["receiver"]]) if row["receiver"] in names else "nullptr"
        lines.append(f"    {{{row['slot']:#x}u, {row['receiver']:#x}u, {(row['header'] or 0):#x}u, {name}}},\n")
    lines.append("};\nconstexpr unsigned original_registry_head[]{\n")
    for row in order["terminal_head"]:
        lines.append(f"    {ordinals[row['receiver']]},\n")
    lines.append("};\nconstexpr OriginalRegistryLink original_registry_links[]{\n")
    for row in seal["head_and_recursive_nodes"]:
        if row["field_interpretation"] != "class_record" and not row["recursively_visited"]:
            continue
        before,after = row["fields_before"],row["fields_after"]
        ids = [row["receiver"],before["owner"],before["child"],before["sibling"]]
        values = [ordinals[n] for n in ids] + before["interval"] + after["interval"]
        lines.append("    {" + ", ".join(map(str,values)) + "},\n")
    lines.append("};\nconstexpr OriginalRegistryBucket original_registry_buckets[]{\n")
    for bucket in seal["buckets"]:
        for entry in bucket["entries"]:
            lines.append(f"    {{{bucket['index']}, {ordinals[entry['receiver']]}}},\n")
    lines.extend(("};\n", f"constexpr unsigned original_registry_bucket_count = {seal['bucket_count']};\n",
                  f"constexpr unsigned original_registry_threshold = {seal['threshold']};\n"))
    output.write_text("".join(lines),encoding="ascii")
