#!/usr/bin/env python3
"""Auto-generated C++20 Modding & Enterprise Extension SDK Exporter for Win2Win.

Exports a clean, versioned, zero-hex-patching C++20 Modding / Enterprise
Extension SDK from recovered reconstruction profiles and RTTI/vtable/struct
metadata.

Emitted layout under `<out-dir>`:
  - `include/sdk/w2w_sdk.hpp`        : `W2W_SDK_API_VERSION`, `PluginInfo`,
                                       `HookDecision` (`Continue`, `OverrideReturn`),
                                       and thread-safe, type-safe `HookRegistry`
                                       (`register_pre_hook`, `register_post_hook`,
                                       `register_replace_hook`, `unregister_hook`,
                                       `dispatch`) with zero hex-patching.
  - `include/sdk/rtti_vtables.hpp`   : Recovered class hierarchy & `constexpr`
                                       vtable slot indices and metadata.
  - `include/sdk/structs.hpp`        : Recovered C++20 struct layouts with
                                       dual-arch (`x86` / `x64`) `static_assert`
                                       `sizeof` and `offsetof` guards.
  - `registry/hook_registry.json`    : Canonical JSON table mapping every
                                       hookable VA -> symbol name, subsystem,
                                       calling convention, signature, and
                                       safety tier.
  - `examples/sample_extension.cpp`  : Working C++20 example extension
                                       demonstrating pre-hook logging,
                                       post-hook telemetry, clean return
                                       override, and unregister restoration.
  - `CMakeLists.txt`                 : CMake 3.20+ build file exposing the
                                       `w2w_sdk` INTERFACE library and
                                       `sample_extension` example target.
  - `sdk_manifest.json`              : `win2win.sdk-export.v1` manifest with
                                       SHA-256 provenance of all emitted files.

Schema: `win2win.sdk-export.v1`
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "win2win.sdk-export.v1"
HOOK_REGISTRY_SCHEMA = "win2win.sdk-hook-registry.v1"
SDK_API_VERSION_HEX = "0x00010000u"
SDK_API_VERSION_INT = 0x00010000
SDK_API_VERSION_STR = "1.0.0"

# kind -> (cpp_type, x86_size, x86_align, x64_size, x64_align, is_pointer)
_FIELD_KIND_TABLE: dict[str, tuple[str, int, int, int, int, bool]] = {
    "u8": ("std::uint8_t", 1, 1, 1, 1, False),
    "i8": ("std::int8_t", 1, 1, 1, 1, False),
    "u16": ("std::uint16_t", 2, 2, 2, 2, False),
    "i16": ("std::int16_t", 2, 2, 2, 2, False),
    "u32": ("std::uint32_t", 4, 4, 4, 4, False),
    "i32": ("std::int32_t", 4, 4, 4, 4, False),
    "u64": ("std::uint64_t", 8, 8, 8, 8, False),
    "i64": ("std::int64_t", 8, 8, 8, 8, False),
    "f32": ("float", 4, 4, 4, 4, False),
    "f64": ("double", 8, 8, 8, 8, False),
    "bool": ("bool", 1, 1, 1, 1, False),
    "ptr": ("void*", 4, 4, 8, 8, True),
    "struct_ptr": ("void*", 4, 4, 8, 8, True),
    "vtable_ptr": ("void**", 4, 4, 8, 8, True),
    "uintptr": ("std::uintptr_t", 4, 4, 8, 8, True),
}

_FIELD_KIND_ALIASES: dict[str, str] = {
    "u8": "u8",
    "uint8": "u8",
    "uint8_t": "u8",
    "std::uint8_t": "u8",
    "byte": "u8",
    "i8": "i8",
    "int8": "i8",
    "int8_t": "i8",
    "std::int8_t": "i8",
    "u16": "u16",
    "uint16": "u16",
    "uint16_t": "u16",
    "std::uint16_t": "u16",
    "i16": "i16",
    "int16": "i16",
    "int16_t": "i16",
    "std::int16_t": "i16",
    "u32": "u32",
    "uint32": "u32",
    "uint32_t": "u32",
    "std::uint32_t": "u32",
    "dword": "u32",
    "i32": "i32",
    "int32": "i32",
    "int32_t": "i32",
    "std::int32_t": "i32",
    "int": "i32",
    "u64": "u64",
    "uint64": "u64",
    "uint64_t": "u64",
    "std::uint64_t": "u64",
    "i64": "i64",
    "int64": "i64",
    "int64_t": "i64",
    "std::int64_t": "i64",
    "f32": "f32",
    "float": "f32",
    "f64": "f64",
    "double": "f64",
    "bool": "bool",
    "ptr": "ptr",
    "pointer": "ptr",
    "void*": "ptr",
    "struct_ptr": "struct_ptr",
    "vtable_ptr": "vtable_ptr",
    "void**": "vtable_ptr",
    "uintptr": "uintptr",
    "uintptr_t": "uintptr",
    "std::uintptr_t": "uintptr",
}

_VALID_SAFETY_TIERS: frozenset[str] = frozenset(
    {"verified", "safe", "guarded", "experimental", "restricted"}
)

_KNOWN_SUBSYSTEM_PREFIXES: tuple[tuple[str, str], ...] = (
    ("frostbite", "frostbite"),
    ("fb_", "frostbite"),
    ("havok", "havok"),
    ("hk_", "havok"),
    ("eastl", "eastl"),
    ("scaleform", "scaleform"),
    ("bink", "video"),
    ("audio", "audio"),
    ("render", "render"),
    ("d3d", "render"),
    ("network", "network"),
    ("net_", "network"),
    ("physics", "physics"),
    ("engine", "engine"),
    ("crt", "crt"),
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_va(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"Invalid virtual address: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"Virtual address must be non-negative: {value}")
        return value
    text = str(value).strip()
    if not text:
        raise ValueError("Empty virtual address")
    va = int(text, 0)
    if va < 0:
        raise ValueError(f"Virtual address must be non-negative: {value!r}")
    return va


def _format_va(va: int) -> str:
    if va > 0xFFFFFFFF:
        return f"0x{va:016x}"
    return f"0x{va:08x}"


def _sanitize_cpp_ident(name: str, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned


def _cpp_escape_string(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _infer_subsystem(name: str, explicit: str | None = None) -> str:
    if explicit and explicit.strip():
        return explicit.strip().lower()
    low = name.strip().lower()
    for prefix, subsystem in _KNOWN_SUBSYSTEM_PREFIXES:
        if low.startswith(prefix):
            return subsystem
    if "_" in low:
        head = low.split("_", 1)[0]
        if head:
            return head
    return "core"


def _normalize_safety_tier(value: str | None, default: str = "guarded") -> str:
    if not value:
        return default
    norm = value.strip().lower()
    return norm if norm in _VALID_SAFETY_TIERS else default


def _align_up(value: int, align: int) -> int:
    if align <= 1:
        return value
    return (value + align - 1) & ~(align - 1)


def _extract_hpp_signatures(hpp_path: Path) -> dict[str, str]:
    """Best-effort extraction of C++ function declarations from a profile header."""
    if not hpp_path.is_file():
        return {}
    text = hpp_path.read_text(encoding="utf-8", errors="replace")
    sigs: dict[str, str] = {}
    decl_re = re.compile(
        r"^\s*([A-Za-z_][\w:<>\s\*&]+?)\s+([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:noexcept\s*)?;",
        re.MULTILINE,
    )
    for m in decl_re.finditer(text):
        ret_type = " ".join(m.group(1).split())
        func_name = m.group(2).strip()
        params = " ".join(m.group(3).split())
        if ret_type in ("return", "typedef", "using", "struct", "class", "enum"):
            continue
        sigs[func_name] = f"{ret_type} {func_name}({params})"
    return sigs


def _normalize_hook_entry(raw: Mapping[str, Any], default_profile: str = "") -> dict[str, Any]:
    va_raw = raw.get("va", raw.get("start", raw.get("address")))
    if va_raw is None:
        raise ValueError(f"Hook entry missing VA: {raw!r}")
    va_int = _parse_va(va_raw)
    symbol = str(raw.get("symbol", raw.get("name", f"sub_{va_int:08x}"))).strip()
    if not symbol:
        symbol = f"sub_{va_int:08x}"
    profile = str(raw.get("profile", default_profile)).strip()
    subsystem = _infer_subsystem(profile or symbol, raw.get("subsystem"))
    calling_convention = str(raw.get("calling_convention", "cdecl")).strip() or "cdecl"
    signature = str(
        raw.get("signature", f"std::int64_t {symbol}(w2w::sdk::HookContext&)")
    ).strip()
    safety_tier = _normalize_safety_tier(
        raw.get("safety_tier"),
        default="verified" if raw.get("sha256") else "guarded",
    )
    entry: dict[str, Any] = {
        "va": _format_va(va_int),
        "va_int": va_int,
        "symbol": symbol,
        "subsystem": subsystem,
        "calling_convention": calling_convention,
        "signature": signature,
        "safety_tier": safety_tier,
    }
    if profile:
        entry["profile"] = profile
    if raw.get("end") is not None:
        end_int = _parse_va(raw["end"])
        entry["end_va"] = _format_va(end_int)
        if end_int >= va_int:
            entry["size_bytes"] = end_int - va_int
    return entry


def _normalize_rtti_class(raw: Mapping[str, Any]) -> dict[str, Any]:
    name = str(raw.get("name", raw.get("class_name", ""))).strip()
    if not name:
        raise ValueError(f"RTTI class entry missing name: {raw!r}")
    base_name = str(raw.get("base_name", "")).strip()
    if not base_name:
        bases = raw.get("bases")
        if isinstance(bases, list) and bases:
            base_name = str(bases[0]).strip()
    vtable_va_int = _parse_va(raw.get("vtable_va", 0))
    instance_size_x86 = int(raw.get("instance_size_x86", raw.get("size_x86", 0)))
    instance_size_x64 = int(
        raw.get("instance_size_x64", raw.get("size_x64", instance_size_x86))
    )
    raw_slots = raw.get("slots", raw.get("vtable_slots", []))
    slots: list[dict[str, Any]] = []
    if isinstance(raw_slots, list):
        for idx, slot in enumerate(raw_slots):
            if not isinstance(slot, Mapping):
                continue
            slot_index = int(slot.get("index", slot.get("slot_index", idx)))
            target_va_int = _parse_va(
                slot.get("va", slot.get("target_va", slot.get("address", 0)))
            )
            slot_name = str(
                slot.get("name", slot.get("symbol", f"slot_{slot_index}"))
            ).strip()
            slot_sig = str(
                slot.get("signature", f"std::int64_t {slot_name}(void*)")
            ).strip()
            slots.append(
                {
                    "index": slot_index,
                    "name": slot_name,
                    "cpp_ident": _sanitize_cpp_ident(slot_name, f"slot_{slot_index}"),
                    "va": _format_va(target_va_int),
                    "va_int": target_va_int,
                    "signature": slot_sig,
                }
            )
    slots.sort(key=lambda s: (s["index"], s["va_int"], s["name"]))
    return {
        "name": name,
        "cpp_ident": _sanitize_cpp_ident(name, "RecoveredClass"),
        "base_name": base_name,
        "vtable_va": _format_va(vtable_va_int),
        "vtable_va_int": vtable_va_int,
        "instance_size_x86": instance_size_x86,
        "instance_size_x64": instance_size_x64,
        "slots": slots,
    }


def _normalize_struct(raw: Mapping[str, Any]) -> dict[str, Any]:
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError(f"Struct entry missing name: {raw!r}")
    cpp_ident = _sanitize_cpp_ident(name, "RecoveredStruct")
    fixed_wire = bool(raw.get("fixed_wire", False))
    raw_fields = raw.get("fields", [])
    if not isinstance(raw_fields, list):
        raise ValueError(f"Struct {name!r} fields must be a list")

    off32 = 0
    off64 = 0
    max_align32 = 1
    max_align64 = 1
    emitted_fields: list[dict[str, Any]] = []
    pad_counter = 0

    for idx, f in enumerate(raw_fields):
        if not isinstance(f, Mapping):
            continue
        fname = _sanitize_cpp_ident(str(f.get("name", f"field_{idx}")), f"field_{idx}")
        raw_kind = str(f.get("kind", f.get("type", "u32"))).strip().lower()
        kind = _FIELD_KIND_ALIASES.get(raw_kind)
        if kind is None:
            raise ValueError(f"Unsupported field kind {raw_kind!r} in struct {name!r}")
        cpp_type, sz32, al32, sz64, al64, is_ptr = _FIELD_KIND_TABLE[kind]
        if fixed_wire and is_ptr:
            raise ValueError(
                f"Fixed-wire struct {name!r} cannot contain pointer-widened field {fname!r} ({kind})"
            )
        count = int(f.get("count", 1))
        if count < 1:
            raise ValueError(f"Field {fname!r} in struct {name!r} has invalid count {count}")

        aligned32 = _align_up(off32, al32)
        aligned64 = _align_up(off64, al64)

        req_off32 = f.get("offset_x86")
        req_off64 = f.get("offset_x64")
        if req_off32 is not None and req_off64 is not None:
            gap32 = int(req_off32) - aligned32
            gap64 = int(req_off64) - aligned64
            if gap32 < 0 or gap64 < 0:
                raise ValueError(
                    f"Overlapping offset for field {fname!r} in struct {name!r}: "
                    f"requested ({req_off32}, {req_off64}), minimum ({aligned32}, {aligned64})"
                )
            if gap32 > 0 or gap64 > 0:
                if gap32 != gap64:
                    raise ValueError(
                        f"Asymmetric explicit padding in struct {name!r} before {fname!r}: "
                        f"x86 gap={gap32}, x64 gap={gap64}"
                    )
                pad_name = f"_pad_{pad_counter}"
                pad_counter += 1
                emitted_fields.append(
                    {
                        "name": pad_name,
                        "kind": "u8",
                        "cpp_type": "std::uint8_t",
                        "count": gap32,
                        "offset_x86": aligned32,
                        "offset_x64": aligned64,
                        "size_x86": gap32,
                        "size_x64": gap64,
                        "is_padding": True,
                    }
                )
                off32 = aligned32 + gap32
                off64 = aligned64 + gap64
                aligned32 = _align_up(off32, al32)
                aligned64 = _align_up(off64, al64)

        total_sz32 = sz32 * count
        total_sz64 = sz64 * count
        emitted_fields.append(
            {
                "name": fname,
                "kind": kind,
                "cpp_type": cpp_type,
                "count": count,
                "offset_x86": aligned32,
                "offset_x64": aligned64,
                "size_x86": total_sz32,
                "size_x64": total_sz64,
                "is_padding": False,
            }
        )
        off32 = aligned32 + total_sz32
        off64 = aligned64 + total_sz64
        max_align32 = max(max_align32, al32)
        max_align64 = max(max_align64, al64)

    size_x86 = max(1, _align_up(off32, max_align32)) if emitted_fields else 1
    size_x64 = max(1, _align_up(off64, max_align64)) if emitted_fields else 1

    return {
        "name": name,
        "cpp_ident": cpp_ident,
        "fixed_wire": fixed_wire,
        "size_x86": size_x86,
        "size_x64": size_x64,
        "align_x86": max_align32,
        "align_x64": max_align64,
        "fields": emitted_fields,
    }


def collect_sdk_metadata(
    *,
    profiles_dir: str | Path | None = None,
    metadata_json: str | Path | None = None,
    metadata: Mapping[str, Any] | None = None,
    project_name: str = "win2win_target",
) -> dict[str, Any]:
    """Collect and normalize hookable functions, RTTI/vtables, and struct layouts."""
    hooks_by_va: dict[int, dict[str, Any]] = {}
    classes_by_name: dict[str, dict[str, Any]] = {}
    structs_by_name: dict[str, dict[str, Any]] = {}
    source_profiles: list[str] = []

    if profiles_dir is not None:
        pdir = Path(profiles_dir)
        if not pdir.is_dir():
            raise FileNotFoundError(f"Profiles directory not found: {pdir}")
        for profile_json in sorted(pdir.rglob("profile.json")):
            data = json.loads(profile_json.read_text(encoding="utf-8"))
            prof_name = str(data.get("name", profile_json.parent.name)).strip()
            source_profiles.append(prof_name)
            hpp_sigs = _extract_hpp_signatures(profile_json.parent / f"{prof_name}.hpp")
            regions = data.get("regions", {})
            if isinstance(regions, Mapping):
                for sym_name, region in sorted(regions.items()):
                    if not isinstance(region, Mapping):
                        continue
                    merged = dict(region)
                    merged.setdefault("symbol", sym_name)
                    merged.setdefault("profile", prof_name)
                    if sym_name in hpp_sigs and "signature" not in merged:
                        merged["signature"] = hpp_sigs[sym_name]
                    entry = _normalize_hook_entry(merged, default_profile=prof_name)
                    hooks_by_va[entry["va_int"]] = entry

    loaded_meta: dict[str, Any] = {}
    if metadata_json is not None:
        mpath = Path(metadata_json)
        if not mpath.is_file():
            raise FileNotFoundError(f"Metadata JSON file not found: {mpath}")
        loaded_meta = json.loads(mpath.read_text(encoding="utf-8"))
    if metadata is not None:
        loaded_meta = dict(loaded_meta)
        for key, val in metadata.items():
            loaded_meta[key] = val

    for key in ("hooks", "functions"):
        items = loaded_meta.get(key)
        if isinstance(items, list):
            for raw in items:
                if isinstance(raw, Mapping):
                    entry = _normalize_hook_entry(raw)
                    hooks_by_va[entry["va_int"]] = entry

    for key in ("rtti_classes", "classes"):
        items = loaded_meta.get(key)
        if isinstance(items, list):
            for raw in items:
                if isinstance(raw, Mapping):
                    cls = _normalize_rtti_class(raw)
                    classes_by_name[cls["name"]] = cls
                    for slot in cls["slots"]:
                        if slot["va_int"] > 0 and slot["va_int"] not in hooks_by_va:
                            hooks_by_va[slot["va_int"]] = _normalize_hook_entry(
                                {
                                    "va": slot["va_int"],
                                    "symbol": f"{cls['cpp_ident']}_{slot['cpp_ident']}",
                                    "subsystem": _infer_subsystem(cls["name"]),
                                    "calling_convention": "thiscall",
                                    "signature": slot["signature"],
                                    "safety_tier": "guarded",
                                }
                            )

    raw_structs = loaded_meta.get("structs")
    if isinstance(raw_structs, list):
        for raw in raw_structs:
            if isinstance(raw, Mapping):
                st = _normalize_struct(raw)
                structs_by_name[st["name"]] = st

    hooks = sorted(hooks_by_va.values(), key=lambda h: (h["va_int"], h["symbol"]))
    rtti_classes = sorted(classes_by_name.values(), key=lambda c: c["name"])
    structs = sorted(structs_by_name.values(), key=lambda s: s["name"])

    return {
        "project_name": project_name,
        "source_profiles": sorted(set(source_profiles)),
        "hooks": hooks,
        "rtti_classes": rtti_classes,
        "structs": structs,
    }


def _render_w2w_sdk_hpp(project_name: str) -> str:
    escaped_proj = _cpp_escape_string(project_name)
    return f"""#pragma once
// Auto-generated by Win2Win SDK Exporter ({SCHEMA_VERSION})
// Project: {escaped_proj}
// Zero-hex-patching C++20 Modding & Enterprise Extension SDK

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef W2W_SDK_API_VERSION
#define W2W_SDK_API_VERSION {SDK_API_VERSION_HEX}
#endif

namespace w2w::sdk {{

inline constexpr std::uint32_t kSdkApiVersion = W2W_SDK_API_VERSION;
inline constexpr std::string_view kSdkSchemaVersion = "{SCHEMA_VERSION}";
inline constexpr std::string_view kSdkTargetProject = "{escaped_proj}";

using HookId = std::uint64_t;
using GuestVa = std::uint64_t;

struct PluginInfo {{
    std::string_view name{{}};
    std::string_view version{{}};
    std::string_view author{{}};
    std::string_view target_project{{kSdkTargetProject}};
    std::uint32_t api_version{{W2W_SDK_API_VERSION}};
}};

enum class HookDecision : std::uint8_t {{
    Continue = 0,
    OverrideReturn = 1,
}};

enum class HookPhase : std::uint8_t {{
    Pre = 0,
    Replace = 1,
    Post = 2,
}};

struct HookContext {{
    GuestVa target_va{{0}};
    void* this_ptr{{nullptr}};
    std::array<std::uint64_t, 8> args{{}};
    std::uint8_t arg_count{{0}};
    std::int64_t return_value{{0}};
    bool return_overridden{{false}};
    void* user_data{{nullptr}};
}};

using PreHookCallback = std::function<HookDecision(HookContext&)>;
using ReplaceHookCallback = std::function<HookDecision(HookContext&)>;
using PostHookCallback = std::function<void(HookContext&)>;

class HookRegistry {{
public:
    HookRegistry() = default;
    HookRegistry(const HookRegistry&) = delete;
    HookRegistry& operator=(const HookRegistry&) = delete;

    [[nodiscard]] HookId register_pre_hook(GuestVa va, PreHookCallback cb) {{
        std::scoped_lock lock(mutex_);
        const HookId id = next_id_++;
        auto& bucket = buckets_[va];
        bucket.pre_hooks.push_back(PreEntry{{id, std::move(cb)}});
        index_[id] = HookLocator{{va, HookPhase::Pre}};
        return id;
    }}

    [[nodiscard]] HookId register_post_hook(GuestVa va, PostHookCallback cb) {{
        std::scoped_lock lock(mutex_);
        const HookId id = next_id_++;
        auto& bucket = buckets_[va];
        bucket.post_hooks.push_back(PostEntry{{id, std::move(cb)}});
        index_[id] = HookLocator{{va, HookPhase::Post}};
        return id;
    }}

    [[nodiscard]] HookId register_replace_hook(GuestVa va, ReplaceHookCallback cb) {{
        std::scoped_lock lock(mutex_);
        const HookId id = next_id_++;
        auto& bucket = buckets_[va];
        bucket.replace_hooks.push_back(ReplaceEntry{{id, std::move(cb)}});
        index_[id] = HookLocator{{va, HookPhase::Replace}};
        return id;
    }}

    bool unregister_hook(HookId id) {{
        std::scoped_lock lock(mutex_);
        const auto idx_it = index_.find(id);
        if (idx_it == index_.end()) {{
            return false;
        }}
        const HookLocator loc = idx_it->second;
        index_.erase(idx_it);

        const auto bucket_it = buckets_.find(loc.va);
        if (bucket_it == buckets_.end()) {{
            return false;
        }}
        auto& bucket = bucket_it->second;
        bool removed = false;
        if (loc.phase == HookPhase::Pre) {{
            removed = erase_by_id(bucket.pre_hooks, id);
        }} else if (loc.phase == HookPhase::Replace) {{
            removed = erase_by_id(bucket.replace_hooks, id);
        }} else if (loc.phase == HookPhase::Post) {{
            removed = erase_by_id(bucket.post_hooks, id);
        }}

        if (bucket.pre_hooks.empty() && bucket.replace_hooks.empty() && bucket.post_hooks.empty()) {{
            buckets_.erase(bucket_it);
        }}
        return removed;
    }}

    template <typename OriginalFn>
    auto dispatch(GuestVa va, HookContext& ctx, OriginalFn&& original_fn)
        -> std::invoke_result_t<OriginalFn, HookContext&> {{
        using Ret = std::invoke_result_t<OriginalFn, HookContext&>;

        ctx.target_va = va;
        ctx.return_overridden = false;

        std::vector<PreHookCallback> pre_snapshot;
        std::vector<ReplaceHookCallback> replace_snapshot;
        std::vector<PostHookCallback> post_snapshot;
        {{
            std::scoped_lock lock(mutex_);
            const auto it = buckets_.find(va);
            if (it != buckets_.end()) {{
                const auto& bucket = it->second;
                pre_snapshot.reserve(bucket.pre_hooks.size());
                for (const auto& entry : bucket.pre_hooks) {{
                    pre_snapshot.push_back(entry.callback);
                }}
                replace_snapshot.reserve(bucket.replace_hooks.size());
                for (const auto& entry : bucket.replace_hooks) {{
                    replace_snapshot.push_back(entry.callback);
                }}
                post_snapshot.reserve(bucket.post_hooks.size());
                for (const auto& entry : bucket.post_hooks) {{
                    post_snapshot.push_back(entry.callback);
                }}
            }}
        }}

        for (const auto& pre : pre_snapshot) {{
            if (pre) {{
                const HookDecision decision = pre(ctx);
                if (decision == HookDecision::OverrideReturn) {{
                    ctx.return_overridden = true;
                    break;
                }}
            }}
        }}

        if (!ctx.return_overridden) {{
            for (const auto& rep : replace_snapshot) {{
                if (rep) {{
                    const HookDecision decision = rep(ctx);
                    if (decision == HookDecision::OverrideReturn) {{
                        ctx.return_overridden = true;
                        break;
                    }}
                }}
            }}
        }}

        if (!ctx.return_overridden) {{
            if constexpr (std::is_void_v<Ret>) {{
                std::invoke(std::forward<OriginalFn>(original_fn), ctx);
            }} else {{
                const Ret orig_val = std::invoke(std::forward<OriginalFn>(original_fn), ctx);
                ctx.return_value = static_cast<std::int64_t>(orig_val);
            }}
        }}

        for (const auto& post : post_snapshot) {{
            if (post) {{
                post(ctx);
            }}
        }}

        if constexpr (!std::is_void_v<Ret>) {{
            return static_cast<Ret>(ctx.return_value);
        }}
    }}

    [[nodiscard]] std::size_t hook_count() const {{
        std::scoped_lock lock(mutex_);
        return index_.size();
    }}

    [[nodiscard]] std::size_t hook_count_for(GuestVa va) const {{
        std::scoped_lock lock(mutex_);
        const auto it = buckets_.find(va);
        if (it == buckets_.end()) {{
            return 0;
        }}
        return it->second.pre_hooks.size() +
               it->second.replace_hooks.size() +
               it->second.post_hooks.size();
    }}

    void clear() {{
        std::scoped_lock lock(mutex_);
        buckets_.clear();
        index_.clear();
    }}

private:
    struct PreEntry {{
        HookId id{{0}};
        PreHookCallback callback;
    }};

    struct ReplaceEntry {{
        HookId id{{0}};
        ReplaceHookCallback callback;
    }};

    struct PostEntry {{
        HookId id{{0}};
        PostHookCallback callback;
    }};

    struct HookBucket {{
        std::vector<PreEntry> pre_hooks;
        std::vector<ReplaceEntry> replace_hooks;
        std::vector<PostEntry> post_hooks;
    }};

    struct HookLocator {{
        GuestVa va{{0}};
        HookPhase phase{{HookPhase::Pre}};
    }};

    template <typename Vec>
    static bool erase_by_id(Vec& vec, HookId id) {{
        const auto it = std::find_if(
            vec.begin(),
            vec.end(),
            [id](const auto& item) noexcept {{ return item.id == id; }}
        );
        if (it == vec.end()) {{
            return false;
        }}
        vec.erase(it);
        return true;
    }}

    mutable std::mutex mutex_;
    HookId next_id_{{1}};
    std::unordered_map<GuestVa, HookBucket> buckets_;
    std::unordered_map<HookId, HookLocator> index_;
}};

}} // namespace w2w::sdk
"""


def _render_rtti_vtables_hpp(project_name: str, rtti_classes: Sequence[Mapping[str, Any]]) -> str:
    escaped_proj = _cpp_escape_string(project_name)
    lines: list[str] = [
        "#pragma once",
        f"// Auto-generated by Win2Win SDK Exporter ({SCHEMA_VERSION})",
        f"// Project: {escaped_proj}",
        "// Recovered C++20 RTTI class hierarchy & constexpr vtable slot metadata",
        "",
        "#include <array>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <string_view>",
        "",
        "namespace w2w::sdk::rtti {",
        "",
        "struct VtableSlotMeta {",
        "    std::uint32_t slot_index{0};",
        "    std::uint64_t target_va{0};",
        "    std::string_view name{};",
        "    std::string_view signature{};",
        "};",
        "",
        "struct RttiClassMeta {",
        "    std::string_view name{};",
        "    std::string_view base_name{};",
        "    std::uint64_t vtable_va{0};",
        "    std::uint32_t slot_count{0};",
        "    std::uint32_t instance_size_x86{0};",
        "    std::uint32_t instance_size_x64{0};",
        "};",
        "",
    ]

    for cls in rtti_classes:
        ident = cls["cpp_ident"]
        slots = cls["slots"]
        lines.append(f"namespace {ident} {{")
        lines.append(f'inline constexpr std::string_view kClassName = "{_cpp_escape_string(cls["name"])}";')
        lines.append(f'inline constexpr std::string_view kBaseClassName = "{_cpp_escape_string(cls["base_name"])}";')
        lines.append(f"inline constexpr std::uint64_t kVtableVa = {cls['vtable_va']}ull;")
        lines.append(f"inline constexpr std::uint32_t kSlotCount = {len(slots)}u;")
        lines.append(f"inline constexpr std::uint32_t kInstanceSizeX86 = {cls['instance_size_x86']}u;")
        lines.append(f"inline constexpr std::uint32_t kInstanceSizeX64 = {cls['instance_size_x64']}u;")
        for slot in slots:
            lines.append(f"inline constexpr std::uint32_t kSlot_{slot['cpp_ident']} = {slot['index']}u;")
            lines.append(f"inline constexpr std::uint64_t kVa_{slot['cpp_ident']} = {slot['va']}ull;")
        if slots:
            lines.append(f"inline constexpr std::array<VtableSlotMeta, {len(slots)}> kVtableSlots{{{{")
            for slot in slots:
                lines.append(
                    f"    VtableSlotMeta{{{slot['index']}u, {slot['va']}ull, "
                    f'"{_cpp_escape_string(slot["name"])}", "{_cpp_escape_string(slot["signature"])}"}},'
                )
            lines.append("}};")
        else:
            lines.append("inline constexpr std::array<VtableSlotMeta, 0> kVtableSlots{};")
        lines.append(f"}} // namespace {ident}")
        lines.append("")

    if rtti_classes:
        lines.append(f"inline constexpr std::array<RttiClassMeta, {len(rtti_classes)}> kRecoveredClasses{{{{")
        for cls in rtti_classes:
            lines.append(
                f'    RttiClassMeta{{"{_cpp_escape_string(cls["name"])}", '
                f'"{_cpp_escape_string(cls["base_name"])}", '
                f"{cls['vtable_va']}ull, {len(cls['slots'])}u, "
                f"{cls['instance_size_x86']}u, {cls['instance_size_x64']}u}},"
            )
        lines.append("}};")
    else:
        lines.append("inline constexpr std::array<RttiClassMeta, 0> kRecoveredClasses{};")

    lines.extend(
        [
            "",
            "[[nodiscard]] constexpr const RttiClassMeta* find_class(std::string_view name) noexcept {",
            "    for (const auto& cls : kRecoveredClasses) {",
            "        if (cls.name == name) {",
            "            return &cls;",
            "        }",
            "    }",
            "    return nullptr;",
            "}",
            "",
            "} // namespace w2w::sdk::rtti",
            "",
        ]
    )
    return "\n".join(lines)


def _render_structs_hpp(project_name: str, structs: Sequence[Mapping[str, Any]]) -> str:
    escaped_proj = _cpp_escape_string(project_name)
    lines: list[str] = [
        "#pragma once",
        f"// Auto-generated by Win2Win SDK Exporter ({SCHEMA_VERSION})",
        f"// Project: {escaped_proj}",
        "// Recovered C++20 struct layouts with dual-arch (x86 / x64) static_assert guards",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <type_traits>",
        "",
        "namespace w2w::sdk::structs {",
        "",
    ]

    for st in structs:
        ident = st["cpp_ident"]
        fields = st["fields"]
        wire_note = "fixed-wire (layout invariant)" if st["fixed_wire"] else "dual-arch pointer-widened"
        lines.append(f"// Recovered struct `{st['name']}` ({wire_note})")
        lines.append(f"struct {ident} {{")
        if fields:
            for f in fields:
                if f["count"] > 1:
                    lines.append(f"    {f['cpp_type']} {f['name']}[{f['count']}]{{}};")
                else:
                    lines.append(f"    {f['cpp_type']} {f['name']}{{}};")
        else:
            lines.append("    std::uint8_t _empty_placeholder{0};")
        lines.append("};")
        lines.append(f'static_assert(std::is_standard_layout_v<{ident}>, "{ident} must be standard layout");')
        lines.append("#if defined(_M_X64) || defined(__x86_64__) || defined(_M_ARM64) || defined(__aarch64__)")
        lines.append(f'static_assert(sizeof({ident}) == {st["size_x64"]}u, "{ident} x64 sizeof mismatch");')
        for f in fields:
            if not f["is_padding"]:
                lines.append(
                    f'static_assert(offsetof({ident}, {f["name"]}) == {f["offset_x64"]}u, '
                    f'"{ident}::{f["name"]} x64 offsetof mismatch");'
                )
        lines.append("#else")
        lines.append(f'static_assert(sizeof({ident}) == {st["size_x86"]}u, "{ident} x86 sizeof mismatch");')
        for f in fields:
            if not f["is_padding"]:
                lines.append(
                    f'static_assert(offsetof({ident}, {f["name"]}) == {f["offset_x86"]}u, '
                    f'"{ident}::{f["name"]} x86 offsetof mismatch");'
                )
        lines.append("#endif")
        lines.append("")

    lines.append("} // namespace w2w::sdk::structs")
    lines.append("")
    return "\n".join(lines)


def _render_hook_registry_json(project_name: str, hooks: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    by_va: dict[str, dict[str, Any]] = {}
    for h in hooks:
        record: dict[str, Any] = {
            "va": h["va"],
            "symbol": h["symbol"],
            "subsystem": h["subsystem"],
            "calling_convention": h["calling_convention"],
            "signature": h["signature"],
            "safety_tier": h["safety_tier"],
        }
        if "profile" in h:
            record["profile"] = h["profile"]
        if "end_va" in h:
            record["end_va"] = h["end_va"]
        if "size_bytes" in h:
            record["size_bytes"] = h["size_bytes"]
        entries.append(record)
        by_va[h["va"]] = record

    return {
        "schema_version": HOOK_REGISTRY_SCHEMA,
        "sdk_schema_version": SCHEMA_VERSION,
        "sdk_api_version": SDK_API_VERSION_STR,
        "project_name": project_name,
        "entry_count": len(entries),
        "entries": entries,
        "by_va": by_va,
    }


def _render_sample_extension_cpp(
    project_name: str,
    hooks: Sequence[Mapping[str, Any]],
    rtti_classes: Sequence[Mapping[str, Any]],
) -> str:
    escaped_proj = _cpp_escape_string(project_name)
    sample_va = hooks[0]["va"] if hooks else "0x00401000"
    sample_sym = _cpp_escape_string(hooks[0]["symbol"]) if hooks else "sample_damage_calc"
    rtti_check = ""
    if rtti_classes:
        first_cls = _cpp_escape_string(rtti_classes[0]["name"])
        rtti_check = (
            f'    const auto* cls = w2w::sdk::rtti::find_class("{first_cls}");\n'
            f"    if (cls == nullptr) {{\n"
            f'        std::fprintf(stderr, "FAIL: RTTI class lookup failed\\n");\n'
            f"        return 2;\n"
            f"    }}\n"
            f'    std::printf("RTTI_CLASS=%.*s VTABLE=0x%llx SLOTS=%u\\n",\n'
            f"                static_cast<int>(cls->name.size()),\n"
            f"                cls->name.data(),\n"
            f"                static_cast<unsigned long long>(cls->vtable_va),\n"
            f"                static_cast<unsigned>(cls->slot_count));\n"
        )

    return f"""// Auto-generated by Win2Win SDK Exporter ({SCHEMA_VERSION})
// Project: {escaped_proj}
// Example zero-hex-patching extension demonstrating pre-hook logging,
// post-hook telemetry, clean return-override, and unregister restoration.

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "sdk/rtti_vtables.hpp"
#include "sdk/structs.hpp"
#include "sdk/w2w_sdk.hpp"

namespace {{

constexpr w2w::sdk::PluginInfo kPluginInfo{{
    "sample_telemetry_extension",
    "1.0.0",
    "Win2Win SDK",
    "{escaped_proj}",
    W2W_SDK_API_VERSION,
}};

constexpr w2w::sdk::GuestVa kTargetVa = {sample_va}ull;

std::int64_t original_target_fn(w2w::sdk::HookContext& ctx) {{
    const auto a = static_cast<std::int64_t>(ctx.args[0]);
    const auto b = static_cast<std::int64_t>(ctx.args[1]);
    return (a * 3) + b;
}}

}} // namespace

int main() {{
    static_assert(kPluginInfo.api_version == W2W_SDK_API_VERSION, "SDK API version mismatch");

    std::printf("PLUGIN=%.*s API=0x%08x TARGET=%s\\n",
                static_cast<int>(kPluginInfo.name.size()),
                kPluginInfo.name.data(),
                static_cast<unsigned>(kPluginInfo.api_version),
                "{sample_sym}");

{rtti_check}    w2w::sdk::HookRegistry registry;
    std::vector<std::string> trace;
    std::int64_t last_telemetry_ret = 0;
    bool last_telemetry_overridden = false;

    // 1. Register pre-hook (logging) and post-hook (telemetry).
    const auto pre_id = registry.register_pre_hook(
        kTargetVa,
        [&trace](w2w::sdk::HookContext& ctx) -> w2w::sdk::HookDecision {{
            trace.emplace_back("pre");
            std::printf("PRE_HOOK va=0x%llx arg0=%llu arg1=%llu\\n",
                        static_cast<unsigned long long>(ctx.target_va),
                        static_cast<unsigned long long>(ctx.args[0]),
                        static_cast<unsigned long long>(ctx.args[1]));
            return w2w::sdk::HookDecision::Continue;
        }}
    );

    const auto post_id = registry.register_post_hook(
        kTargetVa,
        [&trace, &last_telemetry_ret, &last_telemetry_overridden](w2w::sdk::HookContext& ctx) {{
            trace.emplace_back("post");
            last_telemetry_ret = ctx.return_value;
            last_telemetry_overridden = ctx.return_overridden;
            std::printf("POST_HOOK va=0x%llx ret=%lld overridden=%d\\n",
                        static_cast<unsigned long long>(ctx.target_va),
                        static_cast<long long>(ctx.return_value),
                        ctx.return_overridden ? 1 : 0);
        }}
    );

    auto invoke_traced = [&trace](w2w::sdk::HookContext& ctx) -> std::int64_t {{
        trace.emplace_back("orig");
        return original_target_fn(ctx);
    }};

    // Phase A: Pre + Original + Post
    w2w::sdk::HookContext ctx1{{}};
    ctx1.args[0] = 10u;
    ctx1.args[1] = 5u;
    ctx1.arg_count = 2u;
    const std::int64_t ret1 = registry.dispatch(kTargetVa, ctx1, invoke_traced);
    if (ret1 != 35 || last_telemetry_ret != 35 || last_telemetry_overridden) {{
        std::fprintf(stderr, "FAIL: Phase A unexpected result=%lld\\n", static_cast<long long>(ret1));
        return 10;
    }}
    if (trace.size() != 3 || trace[0] != "pre" || trace[1] != "orig" || trace[2] != "post") {{
        std::fprintf(stderr, "FAIL: Phase A call order mismatch\\n");
        return 11;
    }}
    std::printf("PHASE_A_OK ret=%lld order=pre->orig->post\\n", static_cast<long long>(ret1));

    // Phase B: Replace/override hook overrides return value without calling original_fn
    trace.clear();
    const auto replace_id = registry.register_replace_hook(
        kTargetVa,
        [&trace](w2w::sdk::HookContext& ctx) -> w2w::sdk::HookDecision {{
            trace.emplace_back("replace");
            ctx.return_value = 999;
            return w2w::sdk::HookDecision::OverrideReturn;
        }}
    );

    w2w::sdk::HookContext ctx2{{}};
    ctx2.args[0] = 10u;
    ctx2.args[1] = 5u;
    ctx2.arg_count = 2u;
    const std::int64_t ret2 = registry.dispatch(kTargetVa, ctx2, invoke_traced);
    if (ret2 != 999 || last_telemetry_ret != 999 || !last_telemetry_overridden) {{
        std::fprintf(stderr, "FAIL: Phase B unexpected result=%lld\\n", static_cast<long long>(ret2));
        return 20;
    }}
    if (trace.size() != 3 || trace[0] != "pre" || trace[1] != "replace" || trace[2] != "post") {{
        std::fprintf(stderr, "FAIL: Phase B call order mismatch\\n");
        return 21;
    }}
    std::printf("PHASE_B_OK ret=%lld order=pre->replace->post\\n", static_cast<long long>(ret2));

    // Phase C: Unregister all hooks -> restores 100% original behavior
    if (!registry.unregister_hook(replace_id) ||
        !registry.unregister_hook(pre_id) ||
        !registry.unregister_hook(post_id) ||
        registry.unregister_hook(replace_id)) {{
        std::fprintf(stderr, "FAIL: Phase C unregister_hook state mismatch\\n");
        return 30;
    }}
    if (registry.hook_count() != 0u || registry.hook_count_for(kTargetVa) != 0u) {{
        std::fprintf(stderr, "FAIL: Phase C registry not empty\\n");
        return 31;
    }}

    trace.clear();
    w2w::sdk::HookContext ctx3{{}};
    ctx3.args[0] = 10u;
    ctx3.args[1] = 5u;
    ctx3.arg_count = 2u;
    const std::int64_t ret3 = registry.dispatch(kTargetVa, ctx3, invoke_traced);
    if (ret3 != 35 || ctx3.return_overridden) {{
        std::fprintf(stderr, "FAIL: Phase C unexpected restored result=%lld\\n", static_cast<long long>(ret3));
        return 32;
    }}
    if (trace.size() != 1 || trace[0] != "orig") {{
        std::fprintf(stderr, "FAIL: Phase C restored call order mismatch\\n");
        return 33;
    }}
    std::printf("PHASE_C_OK ret=%lld order=orig\\n", static_cast<long long>(ret3));
    std::printf("ALL_SDK_CHECKS_PASSED\\n");
    return 0;
}}
"""


def _render_cmakelists(project_name: str) -> str:
    safe_proj = _sanitize_cpp_ident(project_name, "win2win_sdk")
    return f"""cmake_minimum_required(VERSION 3.20)
project({safe_proj}_sdk VERSION {SDK_API_VERSION_STR} LANGUAGES CXX)

add_library(w2w_sdk INTERFACE)
target_include_directories(w2w_sdk INTERFACE
    "${{CMAKE_CURRENT_SOURCE_DIR}}/include"
)
target_compile_features(w2w_sdk INTERFACE cxx_std_20)

add_executable(sample_extension
    examples/sample_extension.cpp
)
target_link_libraries(sample_extension PRIVATE w2w_sdk)
if(MSVC)
    target_compile_options(sample_extension PRIVATE /W4 /WX /permissive- /Zc:__cplusplus)
else()
    target_compile_options(sample_extension PRIVATE -Wall -Wextra -Werror)
endif()
"""


def export_sdk(
    out_dir: str | Path,
    *,
    project_name: str = "win2win_target",
    profiles_dir: str | Path | None = None,
    metadata_json: str | Path | None = None,
    metadata: Mapping[str, Any] | None = None,
    report_out: str | Path | None = None,
) -> dict[str, Any]:
    """Export the complete C++20 Modding / Enterprise Extension SDK and manifest."""
    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    collected = collect_sdk_metadata(
        profiles_dir=profiles_dir,
        metadata_json=metadata_json,
        metadata=metadata,
        project_name=project_name,
    )

    hooks = collected["hooks"]
    rtti_classes = collected["rtti_classes"]
    structs = collected["structs"]

    files_to_write: dict[str, str] = {
        "include/sdk/w2w_sdk.hpp": _render_w2w_sdk_hpp(project_name),
        "include/sdk/rtti_vtables.hpp": _render_rtti_vtables_hpp(project_name, rtti_classes),
        "include/sdk/structs.hpp": _render_structs_hpp(project_name, structs),
        "registry/hook_registry.json": json.dumps(
            _render_hook_registry_json(project_name, hooks), indent=2
        )
        + "\n",
        "examples/sample_extension.cpp": _render_sample_extension_cpp(
            project_name, hooks, rtti_classes
        ),
        "CMakeLists.txt": _render_cmakelists(project_name),
    }

    emitted_files: list[dict[str, Any]] = []
    for rel_path in sorted(files_to_write.keys()):
        dest = out_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = files_to_write[rel_path].encode("utf-8")
        dest.write_bytes(payload)
        emitted_files.append(
            {
                "path": rel_path,
                "size_bytes": len(payload),
                "sha256": _sha256_bytes(payload),
            }
        )

    total_vtable_slots = sum(len(cls["slots"]) for cls in rtti_classes)
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "sdk_api_version": SDK_API_VERSION_STR,
        "sdk_api_version_int": SDK_API_VERSION_INT,
        "project_name": project_name,
        "source_profiles": collected["source_profiles"],
        "counts": {
            "hookable_functions": len(hooks),
            "rtti_classes": len(rtti_classes),
            "vtable_slots": total_vtable_slots,
            "structs": len(structs),
            "emitted_files": len(emitted_files),
        },
        "files": emitted_files,
    }

    manifest_path = out_root / "sdk_manifest.json"
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)

    if report_out is not None:
        rpath = Path(report_out)
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_bytes(manifest_bytes)

    return manifest


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sdk_exporter.py",
        description=(
            "Export a versioned, zero-hex-patching C++20 Modding / Enterprise "
            "Extension SDK (`win2win.sdk-export.v1`) from recovered profiles "
            "and RTTI/vtable/struct metadata."
        ),
    )
    parser.add_argument(
        "--project-name",
        default="win2win_target",
        help="Target project name embedded into SDK headers and manifest.",
    )
    parser.add_argument(
        "--profiles-dir",
        default=None,
        help="Optional directory containing `profile.json` reconstruction profiles.",
    )
    parser.add_argument(
        "--metadata-json",
        default=None,
        help="Optional JSON file containing hooks, RTTI classes/vtables, and struct layouts.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Output directory where the generated SDK tree will be written.",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path to write a copy of the `win2win.sdk-export.v1` JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    manifest = export_sdk(
        out_dir=args.out_dir,
        project_name=args.project_name,
        profiles_dir=args.profiles_dir,
        metadata_json=args.metadata_json,
        report_out=args.report_out,
    )
    counts = manifest["counts"]
    print(
        f"Exported {manifest['schema_version']} SDK for {manifest['project_name']}: "
        f"{counts['hookable_functions']} hooks, "
        f"{counts['rtti_classes']} RTTI classes ({counts['vtable_slots']} vtable slots), "
        f"{counts['structs']} structs, "
        f"{counts['emitted_files']} files -> {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
