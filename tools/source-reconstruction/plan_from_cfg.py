"""Bulk CFG + RTTI + PE32 module-plan generator for Stage S3 source reconstruction.

Reads either a `win2win.function-index.v1` JSON (`--index`/`--cfg`, plus optional
`win2win.semantic-rtti.v1` JSON via `--rtti`) or directly parses a Win32 PE32/i386
executable (`--pe`, optionally combined with `--rtti`) to extract MSVC x86 RTTI
(`TypeDescriptor`, `RTTICompleteObjectLocator`, vtable method pointers) and direct
`call rel32` targets.

Groups functions by recovered class (emitting class-named modules with inferred
`__thiscall` signatures and struct declarations) and chunks ungrouped free functions
into deterministic `--batch-size` address-window modules.

Every emitted plan is validated via `recover_module.validate_plan()` before being
written to `<out-dir>/<module>.plan.json` (with optional `<module>.hpp` headers)
and summarized in `<out-dir>/plan-index.json` (`win2win.module-plan-index.v1`).
"""

from __future__ import annotations

import argparse
from array import array
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from recover_module import (  # noqa: E402
    CPP_PRIMITIVE_TYPES,
    IDENT_RE,
    KIND_TO_CPP,
    NAMESPACE_RE,
    SCHEMA,
    SHA256_RE,
    generate_header,
    validate_plan,
)

INDEX_SCHEMA = "win2win.function-index.v1"
RTTI_SCHEMA = "win2win.semantic-rtti.v1"
PLAN_INDEX_SCHEMA = "win2win.module-plan-index.v1"

PRIMITIVE_SIZES = {
    "bool": 1,
    "char": 1,
    "signed char": 1,
    "int8_t": 1,
    "i8": 1,
    "schar": 1,
    "unsigned char": 1,
    "uint8_t": 1,
    "u8": 1,
    "byte": 1,
    "uchar": 1,
    "short": 2,
    "short int": 2,
    "int16_t": 2,
    "i16": 2,
    "unsigned short": 2,
    "unsigned short int": 2,
    "uint16_t": 2,
    "u16": 2,
    "ushort": 2,
    "int": 4,
    "signed": 4,
    "signed int": 4,
    "long": 4,
    "long int": 4,
    "int32_t": 4,
    "i32": 4,
    "unsigned": 4,
    "unsigned int": 4,
    "unsigned long": 4,
    "unsigned long int": 4,
    "uint32_t": 4,
    "u32": 4,
    "uint": 4,
    "dword": 4,
    "float": 4,
    "f32": 4,
    "float32": 4,
    "long long": 8,
    "long long int": 8,
    "int64_t": 8,
    "i64": 8,
    "unsigned long long": 8,
    "unsigned long long int": 8,
    "uint64_t": 8,
    "u64": 8,
    "qword": 8,
    "double": 8,
    "f64": 8,
    "float64": 8,
}


def parse_int(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"expected integer, got boolean {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value.strip(), 0)
    raise ValueError(f"expected integer or hex string, got {type(value).__name__}")


def sanitize_identifier(raw: str, fallback: str = "unnamed") -> str:
    """Convert an arbitrary class, symbol, or prefix name into a valid C identifier."""
    text = raw.strip()
    if not text:
        return fallback
    text = text.replace("::", "_")
    text = re.sub(r"[^A-Za-z0-9_]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_")
    if not text:
        return fallback
    if text[0].isdigit():
        text = f"_{text}"
    if not IDENT_RE.fullmatch(text):
        return fallback
    return text


def normalize_align(value: Any) -> int:
    try:
        align = parse_int(value)
    except (TypeError, ValueError):
        return 4
    if align > 0 and (align & (align - 1)) == 0:
        return align
    return 4


def _infer_field_size(field: dict[str, Any], max_avail: int) -> int:
    if "size" in field and field["size"] is not None:
        try:
            explicit = parse_int(field["size"])
            if explicit > 0:
                return min(explicit, max_avail)
        except (TypeError, ValueError):
            pass

    raw_type = str(field.get("type") or field.get("kind") or "").strip()
    if raw_type.endswith("*"):
        return min(4, max_avail)
    key = raw_type[5:].strip().lower() if raw_type.startswith("std::") else raw_type.lower()
    if key in PRIMITIVE_SIZES:
        return min(PRIMITIVE_SIZES[key], max_avail)
    return min(4, max_avail)


def _normalize_field_spec(field: dict[str, Any], fsize: int) -> dict[str, Any]:
    raw_kind = str(field.get("kind") or "").strip().lower()
    raw_type = str(field.get("type") or "").strip()

    spec: dict[str, Any] = {
        "name": field["name"],
        "offset": field["offset"],
        "size": fsize,
    }
    if raw_kind and (raw_kind == "opaque" or raw_kind in KIND_TO_CPP):
        spec["kind"] = raw_kind
        return spec

    if raw_type:
        base = raw_type.rstrip("*").strip()
        base_key = base[5:].strip().lower() if base.startswith("std::") else base.lower()
        if raw_type.endswith("*"):
            spec["kind"] = "pointer"
            return spec
        if base_key in CPP_PRIMITIVE_TYPES and PRIMITIVE_SIZES.get(base_key) == fsize:
            spec["type"] = raw_type
            return spec

    width_kind = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}.get(fsize)
    spec["kind"] = width_kind if width_kind else "opaque"
    return spec


def build_struct_decl(
    struct_name: str,
    layout: dict[str, Any] | None,
    has_vtable: bool,
) -> dict[str, Any]:
    """Build a `validate_plan`-compliant struct declaration from known or placeholder layout."""
    if layout is None:
        return {
            "name": struct_name,
            "size": 4,
            "align": 4,
            "fields": [
                {
                    "name": "vftable",
                    "offset": 0,
                    "size": 4,
                    "kind": "vtable",
                }
            ],
        }

    raw_size = 0
    if "size" in layout and layout["size"] is not None:
        try:
            raw_size = parse_int(layout["size"])
        except (TypeError, ValueError):
            raw_size = 0
    align = normalize_align(layout.get("align", layout.get("alignment", 4)))

    raw_fields = layout.get("fields") or []
    parsed_raw: list[tuple[int, dict[str, Any]]] = []
    for raw_f in raw_fields:
        if not isinstance(raw_f, dict) or "offset" not in raw_f:
            continue
        try:
            offset = parse_int(raw_f["offset"])
        except (TypeError, ValueError):
            continue
        if offset < 0:
            continue
        parsed_raw.append((offset, raw_f))

    parsed_raw.sort(key=lambda item: (item[0], str(item[1].get("name", ""))))

    # Ensure struct size is positive and large enough for all fields (and vftable if present)
    inferred_min_size = 4 if has_vtable else 1
    if parsed_raw:
        last_off, last_f = parsed_raw[-1]
        last_sz = _infer_field_size(last_f, max(4, raw_size - last_off) if raw_size > last_off else 4)
        inferred_min_size = max(inferred_min_size, last_off + last_sz)
    ssize = max(raw_size, inferred_min_size)

    fields: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    cursor = 0

    if has_vtable and ssize >= 4 and (not parsed_raw or parsed_raw[0][0] >= 4):
        fields.append({"name": "vftable", "offset": 0, "size": 4, "kind": "vtable"})
        seen_names.add("vftable")
        cursor = 4

    for idx, (offset, raw_f) in enumerate(parsed_raw):
        if offset < cursor or offset >= ssize:
            continue
        next_limit = ssize
        for next_off, _ in parsed_raw[idx + 1 :]:
            if next_off > offset:
                next_limit = min(next_limit, next_off)
                break
        max_avail = next_limit - offset
        if max_avail <= 0:
            continue
        fsize = _infer_field_size(raw_f, max_avail)
        if fsize <= 0 or offset + fsize > ssize:
            continue
        base_name = sanitize_identifier(str(raw_f.get("name") or f"field_{offset:x}"), f"field_{offset:x}")
        fname = base_name
        suffix = 2
        while fname in seen_names:
            fname = f"{base_name}_{suffix}"
            suffix += 1
        seen_names.add(fname)
        normalized = _normalize_field_spec(
            {
                "name": fname,
                "offset": offset,
                "kind": raw_f.get("kind"),
                "type": raw_f.get("type"),
                "size": fsize,
            },
            fsize,
        )
        fields.append(normalized)
        cursor = offset + fsize

    return {
        "name": struct_name,
        "size": ssize,
        "align": align,
        "fields": fields,
    }


def _collect_rtti_maps(
    index_data: dict[str, Any],
    rtti_data: dict[str, Any] | None,
) -> tuple[dict[int, list[dict[str, Any]]], dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Return (method_owners_by_va, struct_layouts_by_class, vtables_by_class)."""
    method_owners: dict[int, list[dict[str, Any]]] = {}
    struct_layouts: dict[str, dict[str, Any]] = {}
    vtables_by_class: dict[str, list[dict[str, Any]]] = {}

    def ingest_vtables(vtables: list[dict[str, Any]]) -> None:
        for vt in vtables:
            if not isinstance(vt, dict):
                continue
            cls = str(vt.get("class_name") or "").strip()
            if not cls:
                continue
            ns = str(vt.get("namespace") or "")
            vt_va = parse_int(vt["vtable_va"]) if "vtable_va" in vt else None
            if vt_va is not None:
                entry_list = vtables_by_class.setdefault(cls, [])
                if not any(existing["address"] == vt_va for existing in entry_list):
                    entry_list.append({"class_name": cls, "namespace": ns, "address": vt_va})
            for method in vt.get("methods") or []:
                if not isinstance(method, dict) or "preferred_va" not in method:
                    continue
                va = parse_int(method["preferred_va"])
                slot = parse_int(method.get("slot", 0))
                owners = method_owners.setdefault(va, [])
                rec = {
                    "class_name": cls,
                    "namespace": ns,
                    "vtable_va": vt_va if vt_va is not None else 0,
                    "slot": slot,
                }
                if rec not in owners:
                    owners.append(rec)

    def ingest_layouts(layouts: list[dict[str, Any]]) -> None:
        for layout in layouts:
            if not isinstance(layout, dict):
                continue
            cls = str(layout.get("class_name") or layout.get("name") or "").strip()
            if cls:
                struct_layouts[cls] = layout

    # 1. Embedded RTTI in function index (if present)
    if isinstance(index_data.get("rtti_vtables"), list):
        ingest_vtables(index_data["rtti_vtables"])
    if isinstance(index_data.get("struct_layouts"), list):
        ingest_layouts(index_data["struct_layouts"])

    # 2. External semantic RTTI file (takes precedence for layouts and augments vtables)
    if rtti_data is not None:
        if isinstance(rtti_data.get("vtables"), list):
            ingest_vtables(rtti_data["vtables"])
        if isinstance(rtti_data.get("struct_layouts"), list):
            ingest_layouts(rtti_data["struct_layouts"])

    # 3. Inline semantic_owners on function rows
    for fn in index_data.get("functions") or []:
        if not isinstance(fn, dict) or "preferred_va" not in fn:
            continue
        va = parse_int(fn["preferred_va"])
        for owner in fn.get("semantic_owners") or []:
            if not isinstance(owner, dict):
                continue
            cls = str(owner.get("class_name") or "").strip()
            if not cls:
                continue
            ns = str(owner.get("namespace") or "")
            vt_va = parse_int(owner["vtable_va"]) if "vtable_va" in owner else 0
            slot = parse_int(owner.get("slot", 0))
            rec = {
                "class_name": cls,
                "namespace": ns,
                "vtable_va": vt_va,
                "slot": slot,
            }
            owners = method_owners.setdefault(va, [])
            if rec not in owners:
                owners.append(rec)
            if vt_va > 0:
                entry_list = vtables_by_class.setdefault(cls, [])
                if not any(existing["address"] == vt_va for existing in entry_list):
                    entry_list.append({"class_name": cls, "namespace": ns, "address": vt_va})

    for cls in vtables_by_class:
        vtables_by_class[cls].sort(key=lambda item: item["address"])

    return method_owners, struct_layouts, vtables_by_class


def parse_status_filter(raw: str | None) -> set[str] | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "all":
        return None
    parts = {part.strip() for part in cleaned.split(",") if part.strip()}
    return parts or None


def _unique_module_name(base: str, used: set[str]) -> str:
    candidate = sanitize_identifier(base, "module")
    if candidate not in used:
        used.add(candidate)
        return candidate
    suffix = 2
    while f"{candidate}_{suffix}" in used:
        suffix += 1
    final_name = f"{candidate}_{suffix}"
    used.add(final_name)
    return final_name


def _function_bytes(fn: dict[str, Any]) -> int:
    entry = parse_int(fn["preferred_va"])
    if "range_end" in fn and fn["range_end"] is not None:
        end = parse_int(fn["range_end"])
        if end > entry:
            return end - entry
    if "bytes" in fn and fn["bytes"] is not None:
        size = parse_int(fn["bytes"])
        if size > 0:
            return size
    return 1


def generate_plans(
    index_data: dict[str, Any],
    *,
    rtti_data: dict[str, Any] | None = None,
    module_prefix: str = "",
    batch_size: int = 64,
    class_filter: str | None = None,
    status_filter: str | None = "admitted",
    namespace: str = "win2win::recovered",
    source_index_label: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build validated module recovery plans and a top-level plan index."""
    if not isinstance(index_data, dict) or index_data.get("schema") != INDEX_SCHEMA:
        raise ValueError(f"expected function index schema {INDEX_SCHEMA!r}, got {index_data.get('schema')!r}")
    if batch_size <= 0:
        raise ValueError(f"batch_size must be positive, got {batch_size}")
    if namespace and not NAMESPACE_RE.fullmatch(namespace):
        raise ValueError(f"invalid C++ namespace: {namespace!r}")

    image_sha = index_data.get("image_sha256")
    if not isinstance(image_sha, str) or not SHA256_RE.fullmatch(image_sha):
        raise ValueError("function index missing valid 64-character hex image_sha256")

    if rtti_data is not None:
        if not isinstance(rtti_data, dict):
            raise ValueError("RTTI input must be a JSON object")
        rtti_schema = rtti_data.get("schema")
        if rtti_schema is not None and rtti_schema != RTTI_SCHEMA:
            raise ValueError(f"expected RTTI schema {RTTI_SCHEMA!r}, got {rtti_schema!r}")
        rtti_sha = rtti_data.get("image_sha256")
        if rtti_sha is not None and rtti_sha != image_sha:
            raise ValueError(f"RTTI image_sha256 {rtti_sha} does not match function index {image_sha}")

    allowed_statuses = parse_status_filter(status_filter)
    class_regex = re.compile(class_filter) if class_filter else None
    prefix_clean = sanitize_identifier(module_prefix, "") if module_prefix.strip() else ""

    method_owners, struct_layouts, vtables_by_class = _collect_rtti_maps(index_data, rtti_data)

    raw_functions = index_data.get("functions") or []
    if not isinstance(raw_functions, list):
        raise ValueError("function index 'functions' must be a list")

    # Deduplicate by entry VA and apply status filter deterministically
    by_va: dict[int, dict[str, Any]] = {}
    for fn in raw_functions:
        if not isinstance(fn, dict) or "preferred_va" not in fn:
            continue
        status = str(fn.get("translation_status") or "admitted")
        if allowed_statuses is not None and status not in allowed_statuses:
            continue
        va = parse_int(fn["preferred_va"])
        if va not in by_va:
            by_va[va] = fn

    class_groups: dict[str, list[tuple[int, dict[str, Any], dict[str, Any]]]] = {}
    free_functions: list[tuple[int, dict[str, Any]]] = []

    for va in sorted(by_va):
        fn = by_va[va]
        owners = method_owners.get(va)
        if owners:
            primary = sorted(
                owners,
                key=lambda o: (o["class_name"], o.get("vtable_va", 0), o.get("slot", 0)),
            )[0]
            class_groups.setdefault(primary["class_name"], []).append((va, fn, primary))
        else:
            free_functions.append((va, fn))

    used_module_names: set[str] = set()
    plans: list[dict[str, Any]] = []
    module_entries: list[dict[str, Any]] = []

    # 1. Emit class-named modules (sorted deterministically by class_name)
    for class_name in sorted(class_groups):
        struct_name = sanitize_identifier(class_name, "RecoveredClass")
        if class_regex is not None:
            if not (class_regex.search(class_name) or class_regex.search(struct_name)):
                continue

        members = class_groups[class_name]
        layout = struct_layouts.get(class_name) or struct_layouts.get(struct_name)
        class_vtables = vtables_by_class.get(class_name, [])
        has_vtable = bool(class_vtables) or any(owner.get("vtable_va", 0) > 0 for _, _, owner in members)
        struct_decl = build_struct_decl(struct_name, layout, has_vtable=has_vtable)

        vtable_symbols: list[dict[str, Any]] = []
        if class_vtables:
            for vt_idx, vt in enumerate(class_vtables):
                sym = f"guest_vtable_{struct_name}" if vt_idx == 0 else f"guest_vtable_{struct_name}_{vt_idx}"
                vtable_symbols.append(
                    {
                        "class": struct_name,
                        "address": vt["address"],
                        "symbol": sym,
                    }
                )

        # Keep class methods together in one module when <= batch_size; chunk only if oversized
        chunks = [members[i : i + batch_size] for i in range(0, len(members), batch_size)]
        for chunk_idx, chunk in enumerate(chunks):
            base_mod = f"{prefix_clean}_{struct_name}" if prefix_clean else struct_name
            if len(chunks) > 1:
                base_mod = f"{base_mod}_part{chunk_idx}"
            module_name = _unique_module_name(base_mod, used_module_names)

            fn_entries: list[dict[str, Any]] = []
            used_fn_names: set[str] = set()
            for va, fn, owner in chunk:
                slot = owner.get("slot")
                if slot is not None and owner.get("vtable_va", 0) > 0:
                    raw_fn_name = f"{struct_name}_vslot_{slot}_{va:08x}"
                else:
                    raw_fn_name = f"{struct_name}_method_{va:08x}"
                fn_name = sanitize_identifier(raw_fn_name, f"sub_{va:08x}")
                if fn_name in used_fn_names:
                    fn_name = f"{fn_name}_{va:08x}"
                used_fn_names.add(fn_name)
                fn_entries.append(
                    {
                        "name": fn_name,
                        "entry": va,
                        "bytes": _function_bytes(fn),
                        "calling_convention": "__thiscall",
                        "return_type": "uint32_t",
                        "params": [{"name": "self", "type": f"{struct_name}*"}],
                    }
                )

            plan: dict[str, Any] = {
                "schema": SCHEMA,
                "module": module_name,
                "namespace": namespace,
                "image_sha256": image_sha,
                "structs": [struct_decl],
                "vtable_symbols": vtable_symbols,
                "globals": [],
                "functions": fn_entries,
            }
            validate_plan(plan)
            plans.append(plan)
            module_entries.append(
                {
                    "module": module_name,
                    "kind": "class",
                    "class_name": class_name,
                    "struct_name": struct_name,
                    "function_count": len(fn_entries),
                    "struct_count": 1,
                    "entry_min": fn_entries[0]["entry"],
                    "entry_max": fn_entries[-1]["entry"],
                }
            )

    # 2. Emit chunked address-window modules for ungrouped/free functions (skipped if --class-filter is set)
    if class_regex is None and free_functions:
        for start_idx in range(0, len(free_functions), batch_size):
            chunk = free_functions[start_idx : start_idx + batch_size]
            lo_va = chunk[0][0]
            hi_va = chunk[-1][0]
            window_label = f"free_{lo_va:08x}_{hi_va:08x}"
            base_mod = f"{prefix_clean}_{window_label}" if prefix_clean else window_label
            module_name = _unique_module_name(base_mod, used_module_names)

            fn_entries = [
                {
                    "name": f"sub_{va:08x}",
                    "entry": va,
                    "bytes": _function_bytes(fn),
                    "calling_convention": "__cdecl",
                    "return_type": "uint32_t",
                    "params": [],
                }
                for va, fn in chunk
            ]

            plan = {
                "schema": SCHEMA,
                "module": module_name,
                "namespace": namespace,
                "image_sha256": image_sha,
                "structs": [],
                "vtable_symbols": [],
                "globals": [],
                "functions": fn_entries,
            }
            validate_plan(plan)
            plans.append(plan)
            module_entries.append(
                {
                    "module": module_name,
                    "kind": "address_window",
                    "class_name": None,
                    "struct_name": None,
                    "function_count": len(fn_entries),
                    "struct_count": 0,
                    "entry_min": lo_va,
                    "entry_max": hi_va,
                }
            )

    plan_index: dict[str, Any] = {
        "schema": PLAN_INDEX_SCHEMA,
        "image_sha256": image_sha,
        "source_index": source_index_label,
        "batch_size": batch_size,
        "status_filter": sorted(allowed_statuses) if allowed_statuses is not None else ["all"],
        "class_filter": class_filter,
        "module_count": len(plans),
        "total_functions": sum(entry["function_count"] for entry in module_entries),
        "modules": module_entries,
    }
    return plans, plan_index


def write_plans(
    out_dir: Path,
    plans: list[dict[str, Any]],
    plan_index: dict[str, Any],
    *,
    emit_headers: bool = False,
) -> dict[str, Any]:
    """Write `<module>.plan.json`, optional `<module>.hpp`, and `plan-index.json`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    enriched_modules: list[dict[str, Any]] = []

    for plan, meta in zip(plans, plan_index["modules"]):
        module_name = plan["module"]
        plan_filename = f"{module_name}.plan.json"
        plan_text = json.dumps(plan, indent=2) + "\n"
        plan_bytes = plan_text.encode("utf-8")
        (out_dir / plan_filename).write_bytes(plan_bytes)

        header_filename: str | None = None
        if emit_headers:
            header_filename = f"{module_name}.hpp"
            header_text = generate_header(plan)
            (out_dir / header_filename).write_text(header_text, encoding="utf-8")

        enriched = dict(meta)
        enriched["plan_file"] = plan_filename
        enriched["header_file"] = header_filename
        enriched["plan_sha256"] = sha256(plan_bytes).hexdigest()
        enriched_modules.append(enriched)

    final_index = dict(plan_index)
    final_index["modules"] = enriched_modules
    index_text = json.dumps(final_index, indent=2) + "\n"
    (out_dir / "plan-index.json").write_text(index_text, encoding="utf-8")
    return final_index


IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
PE32_MAGIC = 0x10B
IMAGE_FILE_MACHINE_I386 = 0x014C

MSVC_RTTI_NAME_RE = re.compile(rb"\.\?A[VU][^\x00]{1,256}\x00")
MAX_VTABLE_SLOTS = 1024
MAX_CLASS_NAME_LEN = 80
MAX_ESTIMATED_FN_BYTES = 0x4000


def parse_address_window(raw: str | None) -> tuple[int, int] | None:
    """Parse an address window like '0x00401000:0x00410000' or '0x00401000-0x00410000'."""
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    for sep in (":", "-", ","):
        if sep in text:
            parts = [part.strip() for part in text.split(sep)]
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(f"invalid --address-window {raw!r}; expected LO:HI")
            lo = parse_int(parts[0])
            hi = parse_int(parts[1])
            if lo < 0 or hi <= lo:
                raise ValueError(f"invalid --address-window {raw!r}; require 0 <= LO < HI")
            return lo, hi
    raise ValueError(f"invalid --address-window {raw!r}; expected LO:HI or LO-HI")


def demangle_msvc_rtti_name(mangled: str) -> tuple[str, str]:
    """Convert an MSVC RTTI TypeDescriptor name ('.?AVFoo@ns@@') into (class_name, namespace)."""
    text = mangled.strip()
    if text.startswith(".?AV") or text.startswith(".?AU"):
        body = text[4:]
    else:
        body = text
    while body.endswith("@"):
        body = body[:-1]

    parts: list[str] = []
    for seg in body.split("@"):
        cleaned = seg.strip()
        if not cleaned:
            continue
        if cleaned.startswith("?$"):
            cleaned = cleaned[2:]
        if cleaned:
            parts.append(cleaned)

    if not parts:
        return "RecoveredClass", ""

    # MSVC encodes innermost class first, outer namespaces last (e.g. ClientSoldier@fb).
    if "?$" not in text:
        parts.reverse()
        class_name = "::".join(parts)
        namespace = "::".join(parts[:-1]) if len(parts) > 1 else ""
    else:
        # For templates, keep deterministic readable name and avoid oversized filenames.
        outer = parts[-1] if len(parts) > 1 and parts[-1].isidentifier() else ""
        if outer:
            reordered = [outer] + parts[:-1]
            namespace = outer
        else:
            reordered = parts
            namespace = ""
        class_name = "::".join(reordered)

    if len(class_name) > MAX_CLASS_NAME_LEN:
        digest_suffix = sha256(mangled.encode("utf-8", errors="ignore")).hexdigest()[:8]
        class_name = f"{class_name[: MAX_CLASS_NAME_LEN - 9]}_{digest_suffix}"

    return class_name, namespace


def _in_sorted_ranges(va: int, starts: list[int], ends: list[int]) -> int:
    """Return section index if `va` falls in [starts[i], ends[i]), else -1."""
    idx = bisect_right(starts, va) - 1
    if idx >= 0 and va < ends[idx]:
        return idx
    return -1


def extract_pe_index(
    pe_path: Path,
    *,
    max_functions: int | None = None,
    address_window: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Parse a Win32 PE32/i386 executable and synthesize a `win2win.function-index.v1` dict."""
    try:
        import pefile
    except ImportError as exc:
        raise RuntimeError("pefile is required for --pe mode (install with `pip install pefile`)") from exc

    if max_functions is not None and max_functions <= 0:
        raise ValueError(f"--max-functions must be positive, got {max_functions}")

    pe_bytes = pe_path.read_bytes()
    image_sha = sha256(pe_bytes).hexdigest()

    try:
        pe = pefile.PE(data=pe_bytes, fast_load=True)
    except Exception as exc:  # pragma: no cover - pefile raises PEFormatError
        raise ValueError(f"failed to parse PE file {pe_path}: {exc}") from exc

    try:
        machine = getattr(pe.FILE_HEADER, "Machine", 0)
        magic = getattr(pe.OPTIONAL_HEADER, "Magic", 0)
        if machine != IMAGE_FILE_MACHINE_I386 or magic != PE32_MAGIC:
            raise ValueError(
                f"expected Win32 PE32/i386 executable (machine=0x14c, magic=0x10b), "
                f"got machine={machine:#x}, magic={magic:#x}"
            )

        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        image_size = int(pe.OPTIONAL_HEADER.SizeOfImage)

        code_sections: list[tuple[int, int, bytes]] = []
        data_sections: list[tuple[int, int, bytes]] = []
        all_sections: list[tuple[int, int, bytes]] = []

        for sec in pe.sections:
            raw = sec.get_data()
            if not raw:
                continue
            va_start = image_base + int(sec.VirtualAddress)
            va_end = va_start + len(raw)
            chars = int(sec.Characteristics)
            is_exec = bool(chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE))
            is_read = bool(chars & IMAGE_SCN_MEM_READ)
            entry = (va_start, va_end, raw)
            all_sections.append(entry)
            if is_exec:
                code_sections.append(entry)
            elif is_read:
                data_sections.append(entry)
    finally:
        pe.close()

    code_sections.sort(key=lambda item: item[0])
    data_sections.sort(key=lambda item: item[0])
    all_sections.sort(key=lambda item: item[0])

    if not code_sections:
        raise ValueError(f"PE image {pe_path} contains no executable code sections")

    # Fallback: if a minimal synthetic PE omitted READ flags on data sections, scan non-exec sections.
    rtti_scan_sections = data_sections if data_sections else [s for s in all_sections if s not in code_sections]

    code_starts = [s[0] for s in code_sections]
    code_ends = [s[1] for s in code_sections]
    data_starts = [s[0] for s in rtti_scan_sections]
    data_ends = [s[1] for s in rtti_scan_sections]

    def code_byte_at(va: int) -> int | None:
        idx = _in_sorted_ranges(va, code_starts, code_ends)
        if idx < 0:
            return None
        return code_sections[idx][2][va - code_starts[idx]]

    # 1. Scan readable data sections for MSVC RTTI TypeDescriptor strings (".?AV..." / ".?AU...")
    type_descriptors: dict[int, str] = {}
    for sec_va, _sec_end, raw in rtti_scan_sections:
        for match in MSVC_RTTI_NAME_RE.finditer(raw):
            td_off = match.start() - 8
            if td_off < 0:
                continue
            mangled_bytes = match.group(0)[:-1]  # strip trailing NUL
            if not mangled_bytes.endswith(b"@@"):
                continue
            try:
                mangled = mangled_bytes.decode("ascii")
            except UnicodeDecodeError:
                continue
            td_va = sec_va + td_off
            type_descriptors[td_va] = mangled

    # 2. Scan 4-byte aligned DWORDs for RTTICompleteObjectLocator records pointing to TypeDescriptors
    col_map: dict[int, dict[str, Any]] = {}
    section_dwords: list[tuple[int, array]] = []
    if type_descriptors:
        td_va_set = set(type_descriptors)
        for sec_va, _sec_end, raw in rtti_scan_sections:
            aligned_len = len(raw) & ~3
            if aligned_len < 20:
                continue
            dwords = array("I")
            dwords.frombytes(raw[:aligned_len])
            if sys.byteorder != "little":  # pragma: no cover
                dwords.byteswap()
            section_dwords.append((sec_va, dwords))

            n_dwords = len(dwords)
            for idx in range(3, n_dwords - 1):
                td_va = dwords[idx]
                if td_va not in td_va_set:
                    continue
                signature = dwords[idx - 3]
                offset = dwords[idx - 2]
                cd_offset = dwords[idx - 1]
                chd_va = dwords[idx + 1]
                if signature != 0:
                    continue
                if offset >= 0x100000 or (offset & 3) != 0 or cd_offset >= 0x100000:
                    continue
                if _in_sorted_ranges(chd_va, data_starts, data_ends) < 0:
                    continue
                col_va = sec_va + (idx - 3) * 4
                mangled = type_descriptors[td_va]
                class_name, namespace = demangle_msvc_rtti_name(mangled)
                col_map[col_va] = {
                    "class_name": class_name,
                    "mangled_name": mangled,
                    "namespace": namespace,
                    "offset": int(offset),
                    "td_va": td_va,
                }

    # 3. Scan for vtable meta-pointers (col_ptr = vtable_va - 4) and extract executable method pointers
    rtti_vtables: list[dict[str, Any]] = []
    rtti_method_vas: set[int] = set()
    if col_map:
        col_va_set = set(col_map)
        for sec_va, dwords in section_dwords:
            n_dwords = len(dwords)
            for idx in range(n_dwords - 1):
                col_va = dwords[idx]
                if col_va not in col_va_set:
                    continue
                vtable_va = sec_va + (idx + 1) * 4
                methods: list[dict[str, Any]] = []
                slot = 0
                cur = idx + 1
                while cur < n_dwords and slot < MAX_VTABLE_SLOTS:
                    fn_va = int(dwords[cur])
                    first_byte = code_byte_at(fn_va)
                    if first_byte is None:
                        break
                    if address_window is None or (address_window[0] <= fn_va < address_window[1]):
                        methods.append(
                            {
                                "slot": slot,
                                "preferred_va": fn_va,
                                "rva": fn_va - image_base,
                            }
                        )
                        rtti_method_vas.add(fn_va)
                    slot += 1
                    cur += 1
                if methods:
                    meta = col_map[col_va]
                    rtti_vtables.append(
                        {
                            "class_name": meta["class_name"],
                            "mangled_name": meta["mangled_name"],
                            "namespace": meta["namespace"],
                            "vtable_va": vtable_va,
                            "vtable_rva": vtable_va - image_base,
                            "locator_va": col_va,
                            "offset": meta["offset"],
                            "base_classes": [],
                            "method_count": len(methods),
                            "methods": methods,
                        }
                    )

    rtti_vtables.sort(key=lambda vt: (vt["class_name"], vt["vtable_va"]))

    # 4. Extract direct `call rel32` (0xE8) targets in executable sections
    call_targets: set[int] = set()
    need_call_scan = max_functions is None or len(rtti_method_vas) < max_functions
    if need_call_scan:
        unpack_i32 = struct.Struct("<i").unpack_from
        remaining_budget = None if max_functions is None else max(0, max_functions - len(rtti_method_vas))
        for sec_va, sec_end, raw in code_sections:
            if address_window is not None:
                if sec_end <= address_window[0] or sec_va >= address_window[1]:
                    continue
                scan_start = max(0, address_window[0] - sec_va)
                scan_end = min(len(raw), address_window[1] - sec_va)
            else:
                scan_start = 0
                scan_end = len(raw)

            limit = scan_end - 4
            if limit <= scan_start:
                continue

            pos = raw.find(b"\xe8", scan_start, limit)
            while pos != -1:
                rel32 = unpack_i32(raw, pos + 1)[0]
                target_va = (sec_va + pos + 5 + rel32) & 0xFFFFFFFF
                if address_window is None or (address_window[0] <= target_va < address_window[1]):
                    first_byte = code_byte_at(target_va)
                    if first_byte is not None and first_byte not in (0xCC, 0x90, 0x00):
                        if target_va not in rtti_method_vas and target_va not in call_targets:
                            call_targets.add(target_va)
                            if remaining_budget is not None and len(call_targets) >= remaining_budget:
                                break
                pos = raw.find(b"\xe8", pos + 1, limit)
            if remaining_budget is not None and len(call_targets) >= remaining_budget:
                break

    # 5. Merge and bound discovered function VAs deterministically
    sorted_rtti = sorted(rtti_method_vas)
    sorted_calls = sorted(call_targets)
    if max_functions is not None:
        selected_rtti = sorted_rtti[:max_functions]
        rem = max_functions - len(selected_rtti)
        selected_calls = sorted_calls[:rem] if rem > 0 else []
    else:
        selected_rtti = sorted_rtti
        selected_calls = sorted_calls

    rtti_set = set(selected_rtti)
    call_set = set(selected_calls)
    all_vas = sorted(rtti_set | call_set)

    # Estimate function byte ranges from sorted entry boundaries within the same code section
    functions: list[dict[str, Any]] = []
    for idx, va in enumerate(all_vas):
        sec_idx = _in_sorted_ranges(va, code_starts, code_ends)
        sec_end = code_ends[sec_idx] if sec_idx >= 0 else va + 1
        next_va = all_vas[idx + 1] if idx + 1 < len(all_vas) and all_vas[idx + 1] < sec_end else sec_end
        est_bytes = max(1, min(next_va - va, MAX_ESTIMATED_FN_BYTES))
        sources: list[str] = []
        if va in rtti_set:
            sources.append("rtti")
        if va in call_set:
            sources.append("pe-call")
        functions.append(
            {
                "rva": va - image_base,
                "preferred_va": va,
                "sources": sources,
                "trace_hits": 0,
                "callers": [],
                "range_end": va + est_bytes,
                "admitted_instructions": 0,
                "translation_status": "admitted",
                "blocking_forms": [],
            }
        )

    return {
        "schema": INDEX_SCHEMA,
        "image_sha256": image_sha,
        "preferred_image_base": image_base,
        "image_size": image_size,
        "function_count": len(functions),
        "functions": functions,
        "rtti_vtables": rtti_vtables,
        "trace_entry_count": 0,
        "trace_entries": [],
        "range_note": f"Extracted directly from PE32 image {pe_path.name}.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--index", "--cfg", dest="index", type=Path, help="Path to win2win.function-index.v1 JSON")
    src_group.add_argument(
        "--pe",
        type=Path,
        help="Path to Win32 PE32/i386 executable for direct RTTI + call-target plan generation",
    )
    parser.add_argument("--out-dir", "--out", dest="out_dir", required=True, type=Path, help="Output directory for module plans")
    parser.add_argument("--rtti", type=Path, help="Optional path to win2win.semantic-rtti.v1 JSON")
    parser.add_argument("--max-functions", type=int, default=None, help="Optional max function count in --pe mode")
    parser.add_argument(
        "--address-window",
        default=None,
        help="Optional VA range 'LO:HI' (or 'LO-HI') restricting --pe extraction",
    )
    parser.add_argument("--module-prefix", default="", help="Optional identifier prefix for generated modules")
    parser.add_argument("--batch-size", type=int, default=64, help="Max functions per address-window batch (default: 64)")
    parser.add_argument("--class-filter", default=None, help="Optional regex selecting recovered class modules")
    parser.add_argument(
        "--status-filter",
        default="admitted",
        help="Comma-separated translation_status filter or 'all' (default: admitted)",
    )
    parser.add_argument("--namespace", default="win2win::recovered", help="Target C++ namespace for plans")
    parser.add_argument("--emit-headers", action="store_true", help="Also emit <module>.hpp via generate_header()")
    args = parser.parse_args(argv)

    if args.pe is not None:
        window = parse_address_window(args.address_window)
        index_data = extract_pe_index(
            args.pe,
            max_functions=args.max_functions,
            address_window=window,
        )
        source_label = args.pe.name
    else:
        index_data = json.loads(args.index.read_text(encoding="utf-8"))
        source_label = args.index.name

    rtti_data = json.loads(args.rtti.read_text(encoding="utf-8")) if args.rtti else None

    plans, plan_index = generate_plans(
        index_data,
        rtti_data=rtti_data,
        module_prefix=args.module_prefix,
        batch_size=args.batch_size,
        class_filter=args.class_filter,
        status_filter=args.status_filter,
        namespace=args.namespace,
        source_index_label=source_label,
    )
    final_index = write_plans(args.out_dir, plans, plan_index, emit_headers=args.emit_headers)
    print(
        f"Generated {final_index['module_count']} validated module plans "
        f"({final_index['total_functions']} functions) in {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, re.error) as error:
        print(f"plan_from_cfg: {error}", file=sys.stderr)
        raise SystemExit(1)
