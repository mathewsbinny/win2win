"""Phase 2 Value-Width & Layout Classifier for recovered Win32 C++ sources.

Inspects recovered C++ headers and sources using Clang's JSON AST dump
(`clang++ -fsyntax-only -Xclang -ast-dump=json`) when available, with a
deterministic C++ fallback parser for CI portability.

Classifies every struct, struct field, and function parameter/return into
explicit Phase 2 width categories:
  - `fixed_wire_struct`: structs with `static_assert(sizeof(...))` or
    fixed-width guest memory layouts (tagged as `invariant_fixed_wire` vs
    `widening_fixed_wire` when they embed host pointers)
  - `host_struct`: host-side structs without wire `static_assert`s that contain
    host pointers (e.g., runtime ops/callback tables)
  - `host_pointer`: native C++ pointers (`T*`, function pointers) widening
    from 4 -> 8 bytes on x64
  - `guest_handle_or_va`: 32-bit integer fields/params named `*handle*`,
    `*va*`, `*addr*`, `*ptr32*`, `*tls*`, `*vtable*` (or 32-bit integer `*_ptr`)
    flagged with explicit boundary/width metadata
  - `fixed_scalar`: fixed-width scalar types (`uint8_t`, `uint16_t`,
    `uint32_t`, `uint64_t`, `int32_t`, `float`, `double`, etc.)

Emits a structured `win2win.width-classification.v1` JSON report and can
generate a dual-architecture layout assertion header (`--emit-layout-asserts`)
with `#if defined(_M_X64) || defined(__x86_64__)` vs `#else` `static_assert`
guards for every classified struct.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import widen_x64  # noqa: E402

REPORT_SCHEMA = "win2win.width-classification.v1"
CACHE_SCHEMA_VERSION = "w2w.classify-cache.v2"
_UNSET: Any = object()


class GpuStructPinError(ValueError):
    """Raised (fail-closed) when a GPU-pinned struct violates layout or width invariants."""


GPU_ANNOTATION_MACROS: dict[str, str] = {
    "WIN2WIN_GPU_CBUFFER": "cbuffer",
    "WIN2WIN_GPU_VERTEX": "vertex",
    "WIN2WIN_GPU_DESCRIPTOR": "descriptor",
    "WIN2WIN_FIXED_WIRE": "descriptor",
}

_GPU_COMMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cbuffer", re.compile(r"\b(?:WIN2WIN_GPU_CBUFFER|@gpu_cbuffer|cbuffer|ConstantBuffer|ShaderParams)\b", re.IGNORECASE)),
    ("vertex", re.compile(r"\b(?:WIN2WIN_GPU_VERTEX|@gpu_vertex|GpuVertex)\b", re.IGNORECASE)),
    ("descriptor", re.compile(r"\b(?:WIN2WIN_GPU_DESCRIPTOR|WIN2WIN_FIXED_WIRE|@gpu_descriptor)\b", re.IGNORECASE)),
)

_GPU_NAME_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cbuffer", re.compile(r"(?:CBuffer|ConstantBuffer|ShaderParams|ShaderConstants)", re.IGNORECASE)),
    ("vertex", re.compile(r"(?:GpuVertex|ShaderVertex)", re.IGNORECASE)),
    ("descriptor", re.compile(r"(?:GpuDescriptor|ShaderDescriptor)", re.IGNORECASE)),
)

# CPU-side D3D11 manager/device/ring/dynamic-buffer wrapper classes are NOT HLSL
# wire structs unless explicitly annotated with a WIN2WIN_GPU_* / @gpu_* tag.
_GPU_HEURISTIC_CPU_EXCLUDE = re.compile(
    r"(?:Device|Ring|Manager|Mgr|DynamicBuffer|Pool|Allocator|Controller|Context|System)(?:32|64)?$",
    re.IGNORECASE,
)

_GPU_EXPLICIT_COMMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cbuffer", re.compile(r"\b(?:WIN2WIN_GPU_CBUFFER|@gpu_cbuffer)\b", re.IGNORECASE)),
    ("vertex", re.compile(r"\b(?:WIN2WIN_GPU_VERTEX|@gpu_vertex)\b", re.IGNORECASE)),
    ("descriptor", re.compile(r"\b(?:WIN2WIN_GPU_DESCRIPTOR|WIN2WIN_FIXED_WIRE|@gpu_descriptor)\b", re.IGNORECASE)),
)

ALL_BFBC2_PROFILE_HEADERS: tuple[Path, ...] = (
    PROFILES_DIR / "thread_handle_table" / "thread_handle_table.hpp",
    PROFILES_DIR / "startup_slots_01405b6c" / "single_mgr.hpp",
    PROFILES_DIR / "startup_slot_01405b70" / "timer_calibration.hpp",
    PROFILES_DIR / "startup_slots_01405b74" / "startup_slots_01405b74.hpp",
    PROFILES_DIR / "startup_slots_01405b80" / "startup_slots_01405b80.hpp",
    PROFILES_DIR / "startup_slots_01405b8c" / "startup_slots_01405b8c.hpp",
    PROFILES_DIR / "startup_slots_01405b9c" / "startup_slots_01405b9c.hpp",
    PROFILES_DIR / "startup_slots_01405bb4" / "startup_slots_01405bb4.hpp",
)

# 32-bit integer types eligible for `guest_handle_or_va` classification.
UINT32_LIKE_TYPES: frozenset[str] = frozenset(
    {
        "uint32_t",
        "std::uint32_t",
        "unsigned int",
        "unsigned long",
        "DWORD",
        "ULONG",
        "UINT",
    }
)

# Fixed-width scalar base types -> (size_bytes, align_bytes) on MSVC i386 & LLP64 x64.
FIXED_SCALAR_LAYOUT: dict[str, tuple[int, int]] = {
    "bool": (1, 1),
    "char": (1, 1),
    "signed char": (1, 1),
    "unsigned char": (1, 1),
    "int8_t": (1, 1),
    "uint8_t": (1, 1),
    "short": (2, 2),
    "short int": (2, 2),
    "signed short": (2, 2),
    "unsigned short": (2, 2),
    "unsigned short int": (2, 2),
    "int16_t": (2, 2),
    "uint16_t": (2, 2),
    "int": (4, 4),
    "signed int": (4, 4),
    "unsigned int": (4, 4),
    "long": (4, 4),
    "signed long": (4, 4),
    "unsigned long": (4, 4),
    "int32_t": (4, 4),
    "uint32_t": (4, 4),
    "DWORD": (4, 4),
    "LONG": (4, 4),
    "ULONG": (4, 4),
    "UINT": (4, 4),
    "INT": (4, 4),
    "float": (4, 4),
    "long long": (8, 8),
    "signed long long": (8, 8),
    "unsigned long long": (8, 8),
    "int64_t": (8, 8),
    "uint64_t": (8, 8),
    "double": (8, 8),
}

POINTER_SIZED_INT_TYPES: frozenset[str] = frozenset(
    {
        "size_t",
        "std::size_t",
        "uintptr_t",
        "std::uintptr_t",
        "intptr_t",
        "std::intptr_t",
        "ptrdiff_t",
        "std::ptrdiff_t",
        "SIZE_T",
        "ULONG_PTR",
        "UINT_PTR",
        "LONG_PTR",
        "INT_PTR",
        "DWORD_PTR",
    }
)

GUEST_HANDLE_OR_VA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("handle", re.compile(r"handle", re.IGNORECASE)),
    ("va", re.compile(r"(?:^|_)va(?:$|_)|table_va|base_va", re.IGNORECASE)),
    ("addr", re.compile(r"addr", re.IGNORECASE)),
    ("ptr32", re.compile(r"ptr32", re.IGNORECASE)),
    ("tls", re.compile(r"tls", re.IGNORECASE)),
    ("vtable", re.compile(r"vtable", re.IGNORECASE)),
    ("int_ptr_name", re.compile(r"(?:^|_)ptr(?:$|_)", re.IGNORECASE)),
)


# ---------------------------------------------------------------------------
# Type normalization and classification
# ---------------------------------------------------------------------------


def _normalize_type_str(type_str: str) -> str:
    """Collapse whitespace and strip x86 calling conventions from a C++ type."""
    s = type_str.strip()
    for cc in widen_x64.X86_CALLING_CONVENTIONS:
        s = re.sub(rf"\b{re.escape(cc)}\b", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _strip_cv_qualifiers(type_str: str) -> str:
    s = re.sub(r"\b(?:const|volatile)\b", "", type_str)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def _strip_array_suffix(type_str: str) -> tuple[str, list[str]]:
    """Split 'uint32_t[128]' -> ('uint32_t', ['128'])."""
    dims: list[str] = []
    base = type_str.strip()
    while True:
        m = re.search(r"\[([^\]]*)\]\s*$", base)
        if not m:
            break
        dims.insert(0, m.group(1).strip())
        base = base[: m.start()].strip()
    return base, dims


def _is_pointer_type(type_str: str) -> bool:
    """Detect data pointers (`T*`, `T**`) and function pointers (`void (*)()`)."""
    norm = _normalize_type_str(type_str)
    # Function pointer patterns: `(*)` or `(*name)` or `(* )(...)`
    if re.search(r"\(\s*\*", norm):
        return True
    # Strip trailing array brackets to check element pointer type (e.g. `void*[4]`)
    base, _ = _strip_array_suffix(norm)
    return "*" in base


def _is_reference_type(type_str: str) -> bool:
    """Detect C++ lvalue/rvalue references (`T&`, `const T&`, `T&&`)."""
    norm = _normalize_type_str(type_str)
    base, _ = _strip_array_suffix(norm)
    return "&" in base


def _match_guest_handle_or_va_name(name: str) -> str | None:
    if not name:
        return None
    for label, pat in GUEST_HANDLE_OR_VA_PATTERNS:
        if pat.search(name):
            return label
    return None


def _base_scalar_key(type_str: str) -> str:
    cleaned = _strip_cv_qualifiers(_normalize_type_str(type_str))
    if cleaned.startswith("std::"):
        cleaned = cleaned[len("std::") :]
    return cleaned


def classify_value(
    name: str,
    type_str: str,
    *,
    desugared_type: str = "",
    known_structs: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Classify a single field, parameter, or return value into Phase 2 categories."""
    norm = _normalize_type_str(type_str)
    norm_desugared = _normalize_type_str(desugared_type) if desugared_type else norm
    base_type, array_dims = _strip_array_suffix(norm)
    base_desugared, _ = _strip_array_suffix(norm_desugared)

    result: dict[str, Any] = {
        "name": name,
        "type": norm,
        "is_array": bool(array_dims),
        "array_dims": array_dims,
    }

    # 1. void
    if _strip_cv_qualifiers(base_type) == "void" and not _is_pointer_type(norm):
        result.update(
            {
                "category": "void",
                "guest_width_bytes": 0,
                "host_width_bytes": 0,
                "widens_on_x64": False,
            }
        )
        return result

    # 2. Native C++ pointers and references (including function pointers)
    is_ptr = _is_pointer_type(norm) or _is_pointer_type(norm_desugared)
    is_ref = (not is_ptr) and (
        _is_reference_type(norm) or _is_reference_type(norm_desugared)
    )
    if is_ptr or is_ref:
        is_fn_ptr = bool(re.search(r"\(\s*\*", norm) or re.search(r"\(\s*\*", norm_desugared))
        result.update(
            {
                "category": "host_pointer",
                "is_function_pointer": is_fn_ptr,
                "guest_width_bytes": 4,
                "host_width_bytes": 8,
                "widens_on_x64": True,
            }
        )
        if is_ref:
            result["is_reference"] = True
        return result

    # 3. Pointer-sized integers (size_t, uintptr_t, intptr_t, ptrdiff_t)
    stripped_base = _strip_cv_qualifiers(base_type)
    if stripped_base in POINTER_SIZED_INT_TYPES:
        result.update(
            {
                "category": "host_pointer_sized_int",
                "guest_width_bytes": 4,
                "host_width_bytes": 8,
                "widens_on_x64": True,
            }
        )
        return result

    # 4. 32-bit guest handles / VAs / TLS indices / vtable pointers
    is_u32_like = (
        stripped_base in UINT32_LIKE_TYPES
        or _strip_cv_qualifiers(base_desugared) in UINT32_LIKE_TYPES
    )
    if is_u32_like:
        matched_pat = _match_guest_handle_or_va_name(name)
        if matched_pat is not None:
            result.update(
                {
                    "category": "guest_handle_or_va",
                    "guest_width_bytes": 4,
                    "host_width_bytes": 4,
                    "widens_on_x64": False,
                    "boundary_metadata": {
                        "matched_pattern": matched_pat,
                        "guest_width_bits": 32,
                        "host_pointer_width_bits": 64,
                        "requires_boundary_translation": True,
                        "reason": (
                            f"32-bit integer '{name}' matches guest token pattern "
                            f"'{matched_pat}'; preserve 4-byte wire width and marshal "
                            "explicitly across the x64 host boundary."
                        ),
                    },
                }
            )
            return result

    # 5. Fixed-width scalars
    scalar_key = _base_scalar_key(base_type)
    if scalar_key not in FIXED_SCALAR_LAYOUT:
        scalar_key = _base_scalar_key(base_desugared)
    if scalar_key in FIXED_SCALAR_LAYOUT:
        elem_size, elem_align = FIXED_SCALAR_LAYOUT[scalar_key]
        result.update(
            {
                "category": "fixed_scalar",
                "scalar_type": scalar_key,
                "guest_width_bytes": elem_size,
                "host_width_bytes": elem_size,
                "align_bytes": elem_align,
                "widens_on_x64": False,
            }
        )
        return result

    # 6. Embedded struct (by value or array of structs)
    struct_lookup_name = stripped_base.split("::")[-1]
    if known_structs is not None and (
        stripped_base in known_structs or struct_lookup_name in known_structs
    ):
        s_info = known_structs.get(stripped_base) or known_structs[struct_lookup_name]
        result.update(
            {
                "category": "embedded_struct",
                "struct_name": s_info["name"],
                "guest_width_bytes": s_info.get("i386_size"),
                "host_width_bytes": s_info.get("amd64_size"),
                "widens_on_x64": bool(s_info.get("widens_on_x64", False)),
            }
        )
        return result

    # 7. Fallback
    result.update(
        {
            "category": "unknown",
            "guest_width_bytes": None,
            "host_width_bytes": None,
            "widens_on_x64": False,
        }
    )
    return result


# ---------------------------------------------------------------------------
# Layout computation (MSVC i386 / LLP64 x64) for deterministic fallback
# ---------------------------------------------------------------------------


def _align_up(offset: int, align: int) -> int:
    if align <= 1:
        return offset
    rem = offset % align
    return offset if rem == 0 else offset + (align - rem)


def _eval_array_dim(dim_expr: str, constants: dict[str, int]) -> int | None:
    expr = dim_expr.strip()
    if not expr:
        return None
    if expr in constants:
        return constants[expr]
    try:
        return int(expr, 0)
    except ValueError:
        return None


def compute_struct_layout_fallback(
    fields: list[dict[str, Any]],
    *,
    ptr_size: int,
    explicit_align: int = 1,
    constants: dict[str, int] | None = None,
    struct_layouts: dict[str, tuple[int, int]] | None = None,
) -> tuple[int | None, int | None]:
    """Compute (sizeof, alignof) using standard MSVC struct packing rules."""
    total_size, max_align, _ = compute_struct_layout_with_offsets(
        fields,
        ptr_size=ptr_size,
        explicit_align=explicit_align,
        constants=constants,
        struct_layouts=struct_layouts,
    )
    return total_size, max_align


def compute_struct_layout_with_offsets(
    fields: list[dict[str, Any]],
    *,
    ptr_size: int,
    explicit_align: int = 1,
    constants: dict[str, int] | None = None,
    struct_layouts: dict[str, tuple[int, int]] | None = None,
) -> tuple[int | None, int | None, dict[str, int] | None]:
    """Compute (sizeof, alignof, {field_name: byte_offset}) under MSVC packing rules."""
    consts = constants or {}
    slayouts = struct_layouts or {}
    offset = 0
    max_align = max(1, explicit_align)
    offsets: dict[str, int] = {}

    for fld in fields:
        cat = fld["category"]
        if cat in ("host_pointer", "host_pointer_sized_int"):
            elem_size, elem_align = ptr_size, ptr_size
        elif cat == "guest_handle_or_va":
            elem_size, elem_align = 4, 4
        elif cat == "fixed_scalar":
            elem_size = int(fld["guest_width_bytes"])
            elem_align = int(fld.get("align_bytes", elem_size))
        elif cat == "embedded_struct":
            sname = fld.get("struct_name", "")
            if sname not in slayouts:
                return None, None, None
            elem_size, elem_align = slayouts[sname]
        else:
            return None, None, None

        count = 1
        for dim in fld.get("array_dims", []):
            n = _eval_array_dim(dim, consts)
            if n is None:
                return None, None, None
            count *= n

        offset = _align_up(offset, elem_align)
        if fld.get("name"):
            offsets[fld["name"]] = offset
        offset += elem_size * count
        if elem_align > max_align:
            max_align = elem_align

    total_size = _align_up(offset, max_align) if offset > 0 else 1
    return total_size, max_align, offsets


# ---------------------------------------------------------------------------
# GPU / Shader struct pinning discovery & fail-closed validation
# ---------------------------------------------------------------------------


def detect_gpu_struct_annotations(source_text: str) -> dict[str, dict[str, str]]:
    """Detect GPU/shader-pinned structs from macros, comments, and naming conventions.

    Recognizes:
      - Macros: WIN2WIN_GPU_CBUFFER, WIN2WIN_GPU_VERTEX, WIN2WIN_GPU_DESCRIPTOR, WIN2WIN_FIXED_WIRE
      - Comments (up to 3 lines immediately preceding `struct`): cbuffer, ConstantBuffer,
        GpuVertex, ShaderParams, or the WIN2WIN_* tags above
      - Struct names: *CBuffer*, *ConstantBuffer*, *ShaderParams*, *ShaderConstants*,
        *GpuVertex*, *ShaderVertex*, *GpuDescriptor*, *ShaderDescriptor*

    Returns a mapping `struct_name -> {"gpu_kind": "cbuffer"|"vertex"|"descriptor", "source": str}`.
    """
    annotations: dict[str, dict[str, str]] = {}
    lines = source_text.splitlines()
    # Map character offset -> line index
    line_starts: list[int] = []
    pos = 0
    for ln in lines:
        line_starts.append(pos)
        pos += len(ln) + 1

    # Strip comments/strings only for finding `struct ... {` headers, preserving offsets.
    code_masked = "".join(
        text if kind == "code" else " " * len(text)
        for kind, text, _, _ in widen_x64.split_cpp_segments(source_text)
    )
    code_no_pp = re.sub(
        r"^[ \t]*#[^\n]*$",
        lambda m: " " * len(m.group(0)),
        code_masked,
        flags=re.M,
    )

    macro_alt = "|".join(GPU_ANNOTATION_MACROS.keys())
    struct_hdr_pat = re.compile(
        rf"\bstruct\s+"
        rf"(?P<mods>(?:(?:{macro_alt}|alignas\s*\([^)]*\)|__declspec\s*\([^)]*\))\s+)*)"
        rf"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{{"
    )

    import bisect

    for m in struct_hdr_pat.finditer(code_no_pp):
        name = m.group("name")
        mods = m.group("mods") or ""
        line_idx = bisect.bisect_right(line_starts, m.start()) - 1
        line_idx = max(0, min(line_idx, len(lines) - 1))

        # 1. Check inline modifiers between `struct` and `name`
        found_kind: str | None = None
        found_source = ""
        for macro_tok, gkind in GPU_ANNOTATION_MACROS.items():
            if re.search(rf"\b{macro_tok}\b", mods):
                found_kind = gkind
                found_source = f"macro:{macro_tok}"
                break

        # 2. Check prefix on the same line before `struct` + up to 3 preceding lines
        if found_kind is None:
            start_ln = max(0, line_idx - 3)
            context_lines: list[str] = []
            for idx in range(start_ln, line_idx + 1):
                ln_text = lines[idx]
                if idx == line_idx:
                    # Include anything before `struct` and any trailing comment on the struct line
                    col = m.start() - line_starts[line_idx]
                    prefix = ln_text[: max(0, col)]
                    # Also check trailing comment on the same line after `{`
                    comment_pos = ln_text.find("//")
                    trailing_comment = ln_text[comment_pos:] if comment_pos != -1 else ""
                    context_lines.append(prefix + " " + trailing_comment)
                else:
                    stripped = ln_text.strip()
                    # Stop looking further back if we hit a previous declaration terminator
                    if stripped.endswith("};") or stripped.endswith("}"):
                        context_lines.clear()
                        continue
                    context_lines.append(ln_text)
            context_blob = "\n".join(context_lines)
            comment_pats = (
                _GPU_EXPLICIT_COMMENT_PATTERNS
                if _GPU_HEURISTIC_CPU_EXCLUDE.search(name)
                else _GPU_COMMENT_PATTERNS
            )
            for gkind, pat in comment_pats:
                cm = pat.search(context_blob)
                if cm:
                    found_kind = gkind
                    found_source = f"annotation:{cm.group(0)}"
                    break

        # 3. Check struct name convention (skipped for CPU-side manager/device/ring wrappers)
        if found_kind is None and not _GPU_HEURISTIC_CPU_EXCLUDE.search(name):
            for gkind, pat in _GPU_NAME_PATTERNS:
                if pat.search(name):
                    found_kind = gkind
                    found_source = f"name_convention:{name}"
                    break

        if found_kind is not None:
            annotations[name] = {
                "gpu_kind": found_kind,
                "source": found_source,
            }

    return annotations


def validate_gpu_struct_entry(entry: dict[str, Any]) -> list[str]:
    """Validate a GPU-pinned struct entry; return a list of fail-closed error messages."""
    if not entry.get("gpu_pinned"):
        return []
    errors: list[str] = []
    name = entry["name"]
    gpu_kind = entry.get("gpu_kind", "descriptor")

    # 1. Reject any pointer or pointer-sized integer field (GPU buffers can NEVER widen!)
    for fld in entry.get("fields", []):
        fcat = fld.get("category")
        fname = fld.get("name", "<unnamed>")
        ftype = fld.get("type", "")
        if fcat == "host_pointer":
            errors.append(
                f"GPU-pinned {gpu_kind} struct '{name}' contains forbidden pointer field "
                f"'{fname}' ({ftype}): GPU buffers can never contain host pointers or widen on x64."
            )
        elif fcat == "host_pointer_sized_int":
            errors.append(
                f"GPU-pinned {gpu_kind} struct '{name}' contains forbidden pointer-sized integer "
                f"field '{fname}' ({ftype}): use fixed-width uint32_t/uint64_t instead."
            )
        elif fld.get("widens_on_x64"):
            errors.append(
                f"GPU-pinned {gpu_kind} struct '{name}' contains widening field "
                f"'{fname}' ({ftype}): GPU layouts must be x86/x64 invariant."
            )

    s32 = entry.get("i386_size")
    a32 = entry.get("i386_align")
    s64 = entry.get("amd64_size")
    a64 = entry.get("amd64_align")

    # 2. Enforce exact x86 vs x64 size & alignment parity
    if s32 is not None and s64 is not None and s32 != s64:
        errors.append(
            f"GPU-pinned {gpu_kind} struct '{name}' size differs between x86 ({s32}) and x64 ({s64})."
        )
    if a32 is not None and a64 is not None and a32 != a64:
        errors.append(
            f"GPU-pinned {gpu_kind} struct '{name}' alignment differs between x86 ({a32}) and x64 ({a64})."
        )

    # 3. Enforce exact x86 vs x64 field offsetof parity
    foff = entry.get("field_offsets") or {}
    off32 = foff.get("i386") or {}
    off64 = foff.get("amd64") or {}
    for fname in off32:
        if fname in off64 and off32[fname] != off64[fname]:
            errors.append(
                f"GPU-pinned {gpu_kind} struct '{name}' field '{fname}' offsetof differs "
                f"between x86 ({off32[fname]}) and x64 ({off64[fname]})."
            )

    # 4. Enforce 16-byte HLSL cbuffer packing (alignas(16) and sizeof(T) % 16 == 0)
    if gpu_kind == "cbuffer":
        if a32 is None or a64 is None or a32 < 16 or a64 < 16 or (a32 % 16 != 0) or (a64 % 16 != 0):
            errors.append(
                f"HLSL cbuffer struct '{name}' must have 16-byte alignment (alignas(16)); "
                f"got alignof x86={a32}, x64={a64}."
            )
        if s32 is None or s64 is None or (s32 % 16 != 0) or (s64 % 16 != 0):
            errors.append(
                f"HLSL cbuffer struct '{name}' sizeof must be a multiple of 16 bytes; "
                f"got sizeof x86={s32}, x64={s64}."
            )

    return errors


def validate_gpu_pinned_structs(
    report: dict[str, Any], *, raise_on_error: bool = True
) -> list[str]:
    """Collect all GPU-pinned struct validation errors across a classification report."""
    all_errors: list[str] = []
    for frep in report.get("files", []):
        for s in frep.get("structs", []):
            if s.get("gpu_pinned"):
                errs = (s.get("gpu_validation") or {}).get("errors")
                if errs is None:
                    errs = validate_gpu_struct_entry(s)
                all_errors.extend(errs)
    if all_errors and raise_on_error:
        raise GpuStructPinError(
            "GPU/shader struct pinning validation failed:\n  - " + "\n  - ".join(all_errors)
        )
    return all_errors


# ---------------------------------------------------------------------------
# static_assert discovery in source text
# ---------------------------------------------------------------------------


def find_static_assert_structs(source_text: str) -> set[str]:
    """Return struct names referenced in `static_assert(sizeof(S) ...)` or `offsetof(S, ...)`."""
    code_only = "".join(
        text for kind, text, _, _ in widen_x64.split_cpp_segments(source_text) if kind == "code"
    )
    structs: set[str] = set()
    for stmt in re.finditer(r"\bstatic_assert\s*\(([^;]+)\)\s*;", code_only, re.DOTALL):
        body = stmt.group(1)
        for m in re.finditer(r"\b(?:sizeof|alignof)\s*\(\s*(?:::)?([A-Za-z_][A-Za-z0-9_:]*)\s*\)", body):
            qname = m.group(1)
            structs.add(qname)
            structs.add(qname.split("::")[-1])
        for m in re.finditer(r"\boffsetof\s*\(\s*(?:::)?([A-Za-z_][A-Za-z0-9_:]*)\s*,", body):
            qname = m.group(1)
            structs.add(qname)
            structs.add(qname.split("::")[-1])
    return structs


# ---------------------------------------------------------------------------
# Clang AST backend
# ---------------------------------------------------------------------------


def _strip_static_asserts_for_probe(source_text: str) -> str:
    """Comment out static_assert statements in a temp copy so x64 layout probes succeed."""
    out: list[str] = []
    for kind, text, _, _ in widen_x64.split_cpp_segments(source_text):
        if kind != "code":
            out.append(text)
            continue
        cleaned = re.sub(
            r"\bstatic_assert\s*\([^;]+\)\s*;",
            "/* static_assert stripped for dual-arch layout probe */",
            text,
            flags=re.DOTALL,
        )
        out.append(cleaned)
    return "".join(out)


def _probe_dual_arch_layouts_with_clang(
    clang: Path,
    source_path: Path,
    qualified_names: list[str],
    include_dirs: list[Path],
    system_includes: list[Path],
) -> dict[str, dict[str, int | None]]:
    """Measure exact i386 and amd64 sizeof/alignof for every struct via Clang."""
    if not qualified_names:
        return {}

    with tempfile.TemporaryDirectory(prefix="w2w_classify_probe_") as tmp:
        tmp_dir = Path(tmp)
        sanitized_header = tmp_dir / source_path.name
        sanitized_header.write_text(
            _strip_static_asserts_for_probe(source_path.read_text(encoding="utf-8")),
            encoding="utf-8",
        )

        lines = [f'#include "{sanitized_header.as_posix()}"', ""]
        for idx, qname in enumerate(qualified_names):
            lines.append(f"enum __w2w_cls_probe_{idx} {{")
            lines.append(f"    __w2w_cls_sizeof_{idx} = sizeof(::{qname}),")
            lines.append(f"    __w2w_cls_alignof_{idx} = alignof(::{qname}),")
            lines.append("};")

        probe_cpp = tmp_dir / "layout_probe.cpp"
        probe_cpp.write_text("\n".join(lines) + "\n", encoding="utf-8")

        probe_includes = [tmp_dir, source_path.parent, *include_dirs]
        _rc32, ast32, _err32 = widen_x64.run_clang_ast(
            clang, widen_x64.I386_TARGET, probe_cpp, probe_includes, system_includes, dump_ast=True
        )
        _rc64, ast64, _err64 = widen_x64.run_clang_ast(
            clang, widen_x64.AMD64_TARGET, probe_cpp, probe_includes, system_includes, dump_ast=True
        )

        c32 = widen_x64._extract_enum_constants(ast32) if ast32 else {}
        c64 = widen_x64._extract_enum_constants(ast64) if ast64 else {}

        out: dict[str, dict[str, int | None]] = {}
        for idx, qname in enumerate(qualified_names):
            out[qname] = {
                "i386_size": c32.get(f"__w2w_cls_sizeof_{idx}"),
                "i386_align": c32.get(f"__w2w_cls_alignof_{idx}"),
                "amd64_size": c64.get(f"__w2w_cls_sizeof_{idx}"),
                "amd64_align": c64.get(f"__w2w_cls_alignof_{idx}"),
            }
        return out


def _extract_with_clang_ast(
    clang: Path,
    source_path: Path,
    include_dirs: list[Path],
    system_includes: list[Path],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract raw structs and functions from source_path using Clang's JSON AST."""
    all_includes = [source_path.parent, *include_dirs]
    rc, ast, stderr = widen_x64.run_clang_ast(
        clang, widen_x64.I386_TARGET, source_path, all_includes, system_includes, dump_ast=True
    )
    if ast is None:
        raise RuntimeError(f"Clang AST dump failed for {source_path} (rc={rc}): {stderr.strip()}")

    target_norm = source_path.resolve().as_posix().lower()
    target_name = source_path.name.lower()

    raw_structs: list[dict[str, Any]] = []
    raw_functions: list[dict[str, Any]] = []
    seen_funcs: set[tuple[str, str]] = set()

    def _in_target(file_str: str) -> bool:
        if not file_str:
            return False
        norm = file_str.replace("\\", "/").lower()
        return norm == target_norm or norm.endswith("/" + target_name)

    def _visit(node: dict[str, Any], ns_stack: list[str], current_file: str) -> None:
        loc = node.get("loc") or {}
        if "file" in loc:
            current_file = str(loc["file"])
        elif "begin" in (node.get("range") or {}) and "file" in node["range"]["begin"]:
            current_file = str(node["range"]["begin"]["file"])

        kind = node.get("kind")

        if kind == "NamespaceDecl":
            ns_name = node.get("name", "")
            next_ns = ns_stack + ([ns_name] if ns_name else [])
            for child in node.get("inner", []):
                if isinstance(child, dict):
                    _visit(child, next_ns, current_file)
            return

        if kind == "LinkageSpecDecl":
            for child in node.get("inner", []):
                if isinstance(child, dict):
                    _visit(child, ns_stack, current_file)
            return

        if kind == "CXXRecordDecl" and node.get("completeDefinition") and node.get("name"):
            if _in_target(current_file):
                name = node["name"]
                qualified = "::".join([*ns_stack, name]) if ns_stack else name
                fields: list[dict[str, Any]] = []
                for child in node.get("inner", []):
                    if isinstance(child, dict) and child.get("kind") == "FieldDecl":
                        tinfo = child.get("type") or {}
                        fields.append(
                            {
                                "name": child.get("name", ""),
                                "type": tinfo.get("qualType", ""),
                                "desugared_type": tinfo.get("desugaredQualType", ""),
                            }
                        )
                raw_structs.append(
                    {
                        "name": name,
                        "qualified_name": qualified,
                        "fields": fields,
                        "explicit_align": 1,
                        "constants": {},
                    }
                )
            return

        if kind == "FunctionDecl" and node.get("name") and _in_target(current_file):
            fname = node["name"]
            qualified = "::".join([*ns_stack, fname]) if ns_stack else fname
            sig_type = (node.get("type") or {}).get("qualType", "")
            key = (qualified, sig_type)
            if key not in seen_funcs:
                seen_funcs.add(key)
                # Return type is the portion before the first '(' in Clang's function qualType
                ret_type = sig_type.split("(", 1)[0].strip() if "(" in sig_type else sig_type
                params: list[dict[str, Any]] = []
                for idx, child in enumerate(node.get("inner", [])):
                    if isinstance(child, dict) and child.get("kind") == "ParmVarDecl":
                        tinfo = child.get("type") or {}
                        params.append(
                            {
                                "name": child.get("name") or f"arg{idx}",
                                "type": tinfo.get("qualType", ""),
                                "desugared_type": tinfo.get("desugaredQualType", ""),
                            }
                        )
                raw_functions.append(
                    {
                        "name": fname,
                        "qualified_name": qualified,
                        "return_type": ret_type,
                        "params": params,
                    }
                )
            return

        for child in node.get("inner", []):
            if isinstance(child, dict):
                _visit(child, ns_stack, current_file)

    _visit(ast, [], "")
    return raw_structs, raw_functions


# ---------------------------------------------------------------------------
# Deterministic C++ fallback parser (zero external dependencies)
# ---------------------------------------------------------------------------


def _find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth_paren = 0
    depth_angle = 0
    start = 0
    for i, ch in enumerate(text):
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "<":
            depth_angle += 1
        elif ch == ">":
            depth_angle = max(0, depth_angle - 1)
        elif ch == "," and depth_paren == 0 and depth_angle == 0:
            part = text[start:i].strip()
            if part:
                parts.append(part)
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_decl_name_and_type(decl: str, default_name: str = "") -> tuple[str, str]:
    """Parse a C++ field or parameter declaration into (name, type_str)."""
    s = _normalize_type_str(decl)
    # Strip default initializer `= ...`
    s = re.sub(r"\s*=\s*.*$", "", s).strip()
    if not s or s == "void":
        return default_name, s

    # Function pointer declaration: `ret (*name)(args...)`
    fn_ptr_m = re.match(
        r"^(?P<ret>.+?)\(\s*\*\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)?\s*\)\s*\((?P<args>.*)\)$",
        s,
    )
    if fn_ptr_m:
        ret = fn_ptr_m.group("ret").strip()
        name = fn_ptr_m.group("name") or default_name
        args = fn_ptr_m.group("args").strip()
        return name, f"{ret} (*)({args})"

    # Array declaration: `type name[dim1][dim2]`
    arr_m = re.match(
        r"^(?P<prefix>.+?)\s+(?P<stars>\*+)?\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<dims>(?:\[[^\]]*\])+)$",
        s,
    )
    if arr_m:
        prefix = arr_m.group("prefix").strip()
        stars = arr_m.group("stars") or ""
        name = arr_m.group("name")
        dims = arr_m.group("dims")
        return name, f"{prefix}{stars}{dims}"

    # Regular declaration: `type * name` or `type name`
    reg_m = re.match(r"^(?P<type>.+?[\s\*&])(?P<name>[A-Za-z_][A-Za-z0-9_]*)$", s)
    if reg_m:
        t_part = reg_m.group("type").strip()
        name = reg_m.group("name")
        # Guard against unnamed scalar types like `unsigned int` or `const char*`
        if name not in {
            "int",
            "long",
            "short",
            "char",
            "float",
            "double",
            "bool",
            "void",
            "unsigned",
            "signed",
            "const",
            "volatile",
        }:
            return name, _normalize_type_str(t_part)

    return default_name, s


def _extract_with_fallback_parser(
    source_path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministic regex/brace C++ extractor used when Clang is unavailable."""
    raw_text = source_path.read_text(encoding="utf-8")
    code_only = "".join(
        text if kind == "code" else " " * len(text)
        for kind, text, _, _ in widen_x64.split_cpp_segments(raw_text)
    )
    # Remove preprocessor directive lines
    code_no_pp = re.sub(r"^[ \t]*#[^\n]*$", "", code_only, flags=re.M)

    # Detect primary namespace (handles `namespace a::b {`)
    ns_match = re.search(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_:]*)\s*\{", code_no_pp)
    ns_prefix = ns_match.group(1) if ns_match else ""

    raw_structs: list[dict[str, Any]] = []
    struct_spans: list[tuple[int, int]] = []

    macro_alt = "|".join(GPU_ANNOTATION_MACROS.keys())
    struct_pat = re.compile(
        rf"\bstruct\s+"
        rf"(?P<mods>(?:(?:{macro_alt}|alignas\s*\([^)]*\)|__declspec\s*\([^)]*\))\s+)*)"
        rf"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{{"
    )
    for m in struct_pat.finditer(code_no_pp):
        mods = m.group("mods") or ""
        align_m = re.search(r"\balignas\s*\(\s*(\d+)\s*\)", mods)
        explicit_align = int(align_m.group(1)) if align_m else 1
        name = m.group("name")
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(code_no_pp, open_brace)
        if close_brace == -1:
            continue
        struct_spans.append((m.start(), close_brace + 1))
        body = code_no_pp[open_brace + 1 : close_brace]

        constants: dict[str, int] = {}
        fields: list[dict[str, Any]] = []
        for stmt in body.split(";"):
            line = stmt.strip()
            if not line:
                continue
            # Static constexpr constant inside struct (e.g. `static constexpr std::size_t kSlotCount = 128`)
            const_m = re.match(
                r"^static\s+constexpr\s+.+?\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*$",
                line,
            )
            if const_m:
                constants[const_m.group(1)] = int(const_m.group(2), 0)
                continue
            if line.startswith(("static ", "using ", "typedef ", "enum ")):
                continue
            fname, ftype = _parse_decl_name_and_type(line)
            if fname and ftype:
                fields.append({"name": fname, "type": ftype, "desugared_type": ftype})

        qualified = f"{ns_prefix}::{name}" if ns_prefix else name
        raw_structs.append(
            {
                "name": name,
                "qualified_name": qualified,
                "fields": fields,
                "explicit_align": explicit_align,
                "constants": constants,
            }
        )

    # Blank out struct bodies before scanning function declarations
    masked = list(code_no_pp)
    for s, e in struct_spans:
        for i in range(s, e):
            masked[i] = " "
    func_text = "".join(masked)

    raw_functions: list[dict[str, Any]] = []
    seen_funcs: set[str] = set()
    func_pat = re.compile(
        r"(?:__declspec\s*\([^)]*\)\s*)?"
        r"(?P<ret>(?:const\s+|volatile\s+|struct\s+|unsigned\s+|signed\s+)*"
        r"[A-Za-z_][A-Za-z0-9_:]*[\s\*]*?)\s+"
        r"(?:(?:__cdecl|__stdcall|__thiscall|__fastcall)\s+)?"
        r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>[^;{}]*)\)\s*(?:;|\{)",
        re.DOTALL,
    )
    skip_names = {"if", "for", "while", "switch", "return", "static_assert", "sizeof", "alignof"}
    for m in func_pat.finditer(func_text):
        fname = m.group("name").strip()
        if fname in skip_names or fname in seen_funcs:
            continue
        ret = _normalize_type_str(m.group("ret"))
        if not ret or ret.startswith(("namespace", "extern", "return", "inline constexpr")):
            continue
        seen_funcs.add(fname)
        params_raw = m.group("params").strip()
        params: list[dict[str, Any]] = []
        if params_raw and params_raw != "void":
            for idx, p_str in enumerate(_split_top_level_commas(params_raw)):
                pname, ptype = _parse_decl_name_and_type(p_str, default_name=f"arg{idx}")
                params.append({"name": pname, "type": ptype, "desugared_type": ptype})
        qualified = f"{ns_prefix}::{fname}" if ns_prefix else fname
        raw_functions.append(
            {
                "name": fname,
                "qualified_name": qualified,
                "return_type": ret,
                "params": params,
            }
        )

    return raw_structs, raw_functions


# ---------------------------------------------------------------------------
# Content-hash incremental cache helpers
# ---------------------------------------------------------------------------

_TOOL_VERSION_HASH_CACHE: str | None = None


def _tool_version_hash() -> str:
    """Return a stable SHA-256 digest of classify_widths.py + cache schema."""
    global _TOOL_VERSION_HASH_CACHE
    if _TOOL_VERSION_HASH_CACHE is None:
        h = hashlib.sha256()
        h.update(CACHE_SCHEMA_VERSION.encode("utf-8"))
        h.update(b"\0")
        h.update(Path(__file__).resolve().read_bytes())
        _TOOL_VERSION_HASH_CACHE = h.hexdigest()
    return _TOOL_VERSION_HASH_CACHE


def _compute_classification_cache_key(
    source_path: Path,
    source_bytes: bytes,
    *,
    include_dirs: list[Path],
    use_clang: bool,
    clang_version: str,
    tool_hash: str,
) -> str:
    h = hashlib.sha256()
    h.update(tool_hash.encode("utf-8"))
    h.update(b"\0")
    h.update(f"use_clang={int(use_clang)}|clang={clang_version}".encode("utf-8"))
    h.update(b"\0")
    h.update(source_path.as_posix().encode("utf-8"))
    h.update(b"\0")
    h.update(source_bytes)
    # Also hash any local quoted #include "..." headers that resolve in source_path.parent
    # or include_dirs so edits to included local headers invalidate the cache entry.
    search_dirs = [source_path.parent, *include_dirs]
    seen_inc: set[Path] = set()
    for m in re.finditer(r'^\s*#\s*include\s*"([^"]+)"', source_bytes.decode("utf-8", errors="ignore"), re.M):
        inc_rel = m.group(1)
        for sdir in search_dirs:
            cand = (sdir / inc_rel).resolve()
            if cand.is_file() and cand not in seen_inc:
                seen_inc.add(cand)
                h.update(b"\0inc:")
                h.update(inc_rel.encode("utf-8"))
                h.update(b"\0")
                h.update(cand.read_bytes())
                break
    return h.hexdigest()


def _read_cache_json(cache_file: Path) -> dict[str, Any] | None:
    if not cache_file.is_file():
        return None
    try:
        data = json.loads(cache_file.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("cache_schema") == CACHE_SCHEMA_VERSION:
            payload = data.get("payload")
            if isinstance(payload, dict):
                return payload
    except Exception:
        return None
    return None


def _write_cache_json(cache_file: Path, payload: dict[str, Any]) -> None:
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    wrapper = {
        "cache_schema": CACHE_SCHEMA_VERSION,
        "payload": payload,
    }
    raw = json.dumps(wrapper, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_w2w_", suffix=".json", dir=str(cache_file.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(raw)
        os.replace(tmp_name, cache_file)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# High-level classification pipeline
# ---------------------------------------------------------------------------


def classify_file(
    source_path: Path,
    *,
    include_dirs: list[Path] | None = None,
    use_clang: bool = True,
    clang_path: Path | None = None,
    cache_dir: Path | None = None,
    strict_gpu: bool = False,
    _resolved_clang: Any = _UNSET,
    _system_includes: list[Path] | None = None,
    _clang_version: str | None = None,
    _tool_hash: str | None = None,
) -> dict[str, Any]:
    """Classify all structs, fields, and functions in a single C++ file."""
    source_path = source_path.resolve()
    inc_dirs = [p.resolve() for p in (include_dirs or [])]
    source_bytes = source_path.read_bytes()
    source_text = source_bytes.decode("utf-8")

    clang: Path | None = None
    backend = "fallback_parser"
    clang_version = ""
    probed_layouts: dict[str, dict[str, int | None]] = {}

    if use_clang:
        if _resolved_clang is _UNSET:
            clang = widen_x64.find_clang(clang_path)
        else:
            clang = _resolved_clang

    if clang is not None:
        clang_version = _clang_version if _clang_version is not None else widen_x64.get_clang_version(clang)

    cache_file: Path | None = None
    if cache_dir is not None:
        thash = _tool_hash if _tool_hash is not None else _tool_version_hash()
        ckey = _compute_classification_cache_key(
            source_path,
            source_bytes,
            include_dirs=inc_dirs,
            use_clang=bool(clang is not None),
            clang_version=clang_version,
            tool_hash=thash,
        )
        cache_file = cache_dir.resolve() / f"classify_{ckey}.json"
        cached = _read_cache_json(cache_file)
        if cached is not None:
            return cached

    asserted_structs = find_static_assert_structs(source_text)
    gpu_annotations = detect_gpu_struct_annotations(source_text)

    if clang is not None:
        system_includes = (
            _system_includes
            if _system_includes is not None
            else widen_x64.discover_windows_system_includes()
        )
        try:
            raw_structs, raw_functions = _extract_with_clang_ast(
                clang, source_path, inc_dirs, system_includes
            )
            backend = "clang_ast"
            probed_layouts = _probe_dual_arch_layouts_with_clang(
                clang,
                source_path,
                [s["qualified_name"] for s in raw_structs],
                inc_dirs,
                system_includes,
            )
        except Exception:
            raw_structs, raw_functions = _extract_with_fallback_parser(source_path)
            backend = "fallback_parser"
            clang_version = ""
    else:
        raw_structs, raw_functions = _extract_with_fallback_parser(source_path)

    # Classify structs in declaration order so embedded structs resolve cleanly.
    classified_structs: list[dict[str, Any]] = []
    known_structs: dict[str, dict[str, Any]] = {}
    i386_layouts_fb: dict[str, tuple[int, int]] = {}
    amd64_layouts_fb: dict[str, tuple[int, int]] = {}

    for rs in raw_structs:
        name = rs["name"]
        qname = rs["qualified_name"]
        classified_fields = [
            classify_value(
                f["name"],
                f["type"],
                desugared_type=f.get("desugared_type", ""),
                known_structs=known_structs,
            )
            for f in rs["fields"]
        ]

        probed = probed_layouts.get(qname, {})
        i386_size = probed.get("i386_size")
        i386_align = probed.get("i386_align")
        amd64_size = probed.get("amd64_size")
        amd64_align = probed.get("amd64_align")

        fb_s32, fb_a32, off32 = compute_struct_layout_with_offsets(
            classified_fields,
            ptr_size=4,
            explicit_align=rs.get("explicit_align", 1),
            constants=rs.get("constants"),
            struct_layouts=i386_layouts_fb,
        )
        if i386_size is None or i386_align is None:
            i386_size = i386_size if i386_size is not None else fb_s32
            i386_align = i386_align if i386_align is not None else fb_a32

        fb_s64, fb_a64, off64 = compute_struct_layout_with_offsets(
            classified_fields,
            ptr_size=8,
            explicit_align=rs.get("explicit_align", 1),
            constants=rs.get("constants"),
            struct_layouts=amd64_layouts_fb,
        )
        if amd64_size is None or amd64_align is None:
            amd64_size = amd64_size if amd64_size is not None else fb_s64
            amd64_align = amd64_align if amd64_align is not None else fb_a64

        if i386_size is not None and i386_align is not None:
            i386_layouts_fb[name] = (i386_size, i386_align)
        if amd64_size is not None and amd64_align is not None:
            amd64_layouts_fb[name] = (amd64_size, amd64_align)

        gpu_ann = gpu_annotations.get(name) or gpu_annotations.get(qname)
        gpu_pinned = gpu_ann is not None
        gpu_kind = gpu_ann["gpu_kind"] if gpu_ann else None

        has_static_assert = (name in asserted_structs) or (qname in asserted_structs)
        has_host_pointers = any(
            f["category"] in ("host_pointer", "host_pointer_sized_int") or f.get("widens_on_x64")
            for f in classified_fields
        )
        has_guest_tokens = any(f["category"] == "guest_handle_or_va" for f in classified_fields)
        widens_on_x64 = bool(
            has_host_pointers
            or (
                i386_size is not None
                and amd64_size is not None
                and (i386_size != amd64_size or i386_align != amd64_align)
            )
        )

        if gpu_pinned:
            struct_category = "fixed_wire_struct"
            layout_kind = "widening_fixed_wire" if widens_on_x64 else "invariant_fixed_wire"
        elif has_static_assert or not has_host_pointers:
            struct_category = "fixed_wire_struct"
            layout_kind = "widening_fixed_wire" if widens_on_x64 else "invariant_fixed_wire"
        else:
            struct_category = "host_struct"
            layout_kind = "host_widening_struct"

        entry: dict[str, Any] = {
            "name": name,
            "qualified_name": qname,
            "category": struct_category,
            "layout_kind": layout_kind,
            "gpu_pinned": gpu_pinned,
            "gpu_kind": gpu_kind,
            "has_static_assert": has_static_assert,
            "has_host_pointers": has_host_pointers,
            "has_guest_handle_or_va": has_guest_tokens,
            "widens_on_x64": widens_on_x64,
            "i386_size": i386_size,
            "i386_align": i386_align,
            "amd64_size": amd64_size,
            "amd64_align": amd64_align,
            "fields": classified_fields,
        }
        if gpu_pinned:
            entry["gpu_annotation_source"] = gpu_ann["source"]
            entry["field_offsets"] = {
                "i386": off32 or {},
                "amd64": off64 or {},
            }
            gpu_errors = validate_gpu_struct_entry(entry)
            entry["gpu_validation"] = {
                "valid": len(gpu_errors) == 0,
                "errors": gpu_errors,
            }
        classified_structs.append(entry)
        known_structs[name] = entry
        known_structs[qname] = entry

    classified_functions: list[dict[str, Any]] = []
    for rf in raw_functions:
        ret_cls = classify_value(
            "return",
            rf["return_type"],
            known_structs=known_structs,
        )
        param_cls = [
            classify_value(
                p["name"],
                p["type"],
                desugared_type=p.get("desugared_type", ""),
                known_structs=known_structs,
            )
            for p in rf["params"]
        ]
        classified_functions.append(
            {
                "name": rf["name"],
                "qualified_name": rf["qualified_name"],
                "return": ret_cls,
                "parameters": param_cls,
            }
        )

    file_report = {
        "source": source_path.as_posix(),
        "backend": backend,
        "clang_version": clang_version,
        "structs": classified_structs,
        "functions": classified_functions,
    }
    if cache_file is not None:
        _write_cache_json(cache_file, file_report)
    if strict_gpu:
        validate_gpu_pinned_structs({"files": [file_report]}, raise_on_error=True)
    return file_report


def classify_files(
    source_paths: list[Path],
    *,
    include_dirs: list[Path] | None = None,
    use_clang: bool = True,
    clang_path: Path | None = None,
    cache_dir: Path | None = None,
    workers: int | None = None,
    strict_gpu: bool = False,
) -> dict[str, Any]:
    """Classify multiple C++ files in parallel and aggregate into a v1 report."""
    clang: Path | None = widen_x64.find_clang(clang_path) if use_clang else None
    system_includes: list[Path] | None = None
    clang_version = ""
    if clang is not None:
        system_includes = widen_x64.discover_windows_system_includes()
        clang_version = widen_x64.get_clang_version(clang)

    tool_hash = _tool_version_hash() if cache_dir is not None else None

    def _run_one(p: Path) -> dict[str, Any]:
        return classify_file(
            p,
            include_dirs=include_dirs,
            use_clang=use_clang,
            clang_path=clang_path,
            cache_dir=cache_dir,
            _resolved_clang=clang,
            _system_includes=system_includes,
            _clang_version=clang_version,
            _tool_hash=tool_hash,
        )

    max_workers = workers if (workers is not None and workers > 0) else max(1, os.cpu_count() or 4)
    if len(source_paths) > 1 and max_workers > 1:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(len(source_paths), max_workers)
        ) as pool:
            files_reports = list(pool.map(_run_one, source_paths))
    else:
        files_reports = [_run_one(p) for p in source_paths]

    summary = {
        "file_count": len(files_reports),
        "struct_count": 0,
        "fixed_wire_struct_count": 0,
        "invariant_fixed_wire_count": 0,
        "widening_fixed_wire_count": 0,
        "host_struct_count": 0,
        "gpu_pinned_struct_count": 0,
        "gpu_validation_error_count": 0,
        "field_counts": {
            "host_pointer": 0,
            "guest_handle_or_va": 0,
            "fixed_scalar": 0,
            "host_pointer_sized_int": 0,
            "embedded_struct": 0,
            "unknown": 0,
        },
        "function_count": 0,
        "param_and_return_counts": {
            "host_pointer": 0,
            "guest_handle_or_va": 0,
            "fixed_scalar": 0,
            "host_pointer_sized_int": 0,
            "embedded_struct": 0,
            "void": 0,
            "unknown": 0,
        },
    }

    for frep in files_reports:
        for s in frep["structs"]:
            summary["struct_count"] += 1
            if s.get("gpu_pinned"):
                summary["gpu_pinned_struct_count"] += 1
                summary["gpu_validation_error_count"] += len(
                    (s.get("gpu_validation") or {}).get("errors", [])
                )
            if s["category"] == "fixed_wire_struct":
                summary["fixed_wire_struct_count"] += 1
                if s["layout_kind"] == "invariant_fixed_wire":
                    summary["invariant_fixed_wire_count"] += 1
                else:
                    summary["widening_fixed_wire_count"] += 1
            else:
                summary["host_struct_count"] += 1
            for f in s["fields"]:
                cat = f["category"]
                summary["field_counts"][cat] = summary["field_counts"].get(cat, 0) + 1

        for fn in frep["functions"]:
            summary["function_count"] += 1
            rcat = fn["return"]["category"]
            summary["param_and_return_counts"][rcat] = (
                summary["param_and_return_counts"].get(rcat, 0) + 1
            )
            for p in fn["parameters"]:
                pcat = p["category"]
                summary["param_and_return_counts"][pcat] = (
                    summary["param_and_return_counts"].get(pcat, 0) + 1
                )

    backends = sorted({f["backend"] for f in files_reports})
    report = {
        "schema": REPORT_SCHEMA,
        "backends_used": backends,
        "summary": summary,
        "files": files_reports,
    }
    if strict_gpu:
        validate_gpu_pinned_structs(report, raise_on_error=True)
    return report


def render_layout_asserts_header(report: dict[str, Any]) -> str:
    """Emit a dual-architecture static_assert header for every classified struct.

    Fails closed (raises GpuStructPinError) if any GPU-pinned struct has validation errors.
    For valid GPU-pinned structs, also emits 16-byte HLSL cbuffer packing guards and
    per-field offsetof parity static_asserts across x86 and x64.
    """
    validate_gpu_pinned_structs(report, raise_on_error=True)

    lines = [
        "#pragma once",
        "// Auto-generated by classify_widths.py",
        f"// Schema: {report.get('schema', REPORT_SCHEMA)}",
        "// Dual-architecture sizeof/alignof guards for every classified struct.",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
    ]

    emitted: set[str] = set()
    for frep in report.get("files", []):
        for s in frep.get("structs", []):
            qname = s["qualified_name"]
            if qname in emitted:
                continue
            emitted.add(qname)

            s64 = s.get("amd64_size")
            a64 = s.get("amd64_align")
            s32 = s.get("i386_size")
            a32 = s.get("i386_align")
            if s64 is None or a64 is None or s32 is None or a32 is None:
                continue

            gpu_tag = f" / gpu_pinned:{s.get('gpu_kind')}" if s.get("gpu_pinned") else ""
            lines.append(
                f"// {qname} [{s['category']} / {s['layout_kind']}{gpu_tag}]"
            )
            lines.append("#if defined(_M_X64) || defined(__x86_64__)")
            lines.append(
                f'static_assert(sizeof(::{qname}) == {s64} && alignof(::{qname}) == {a64}, '
                f'"x64 layout mismatch for {s["name"]}");'
            )
            lines.append("#else")
            lines.append(
                f'static_assert(sizeof(::{qname}) == {s32} && alignof(::{qname}) == {a32}, '
                f'"x86 layout mismatch for {s["name"]}");'
            )
            lines.append("#endif")

            if s.get("gpu_pinned"):
                if s.get("gpu_kind") == "cbuffer":
                    lines.append(
                        f'static_assert(sizeof(::{qname}) % 16 == 0, '
                        f'"HLSL cbuffer {s["name"]} sizeof must be 16-byte aligned");'
                    )
                    lines.append(
                        f'static_assert(alignof(::{qname}) >= 16 && (alignof(::{qname}) % 16 == 0), '
                        f'"HLSL cbuffer {s["name"]} must be 16-byte aligned (alignas(16))");'
                    )
                foff_32 = (s.get("field_offsets") or {}).get("i386") or {}
                for fname, foff in foff_32.items():
                    lines.append(
                        f'static_assert(offsetof(::{qname}, {fname}) == {foff}, '
                        f'"GPU wire offsetof parity mismatch for {s["name"]}::{fname}");'
                    )
            lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Batched dual-architecture MSVC compile-check helpers
# ---------------------------------------------------------------------------


def find_vcvars(arch: str) -> Path:
    """Locate MSVC vcvars32.bat (x86) or vcvars64.bat (x64)."""
    bat_name = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    candidates = [
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\{bat_name}"),
        Path(rf"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\{bat_name}"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    if vswhere.is_file():
        res = subprocess.run(
            [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            bat = Path(res.stdout.strip()) / "VC" / "Auxiliary" / "Build" / bat_name
            if bat.is_file():
                return bat
    raise FileNotFoundError(f"Could not locate {bat_name}")


def run_in_vs_env(arch: str, cmd_str: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run a command string inside a single vcvars32.bat / vcvars64.bat shell."""
    vcvars = find_vcvars(arch)
    cwd.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".cmd",
        prefix=f"w2w_{arch}_",
        dir=str(cwd),
        delete=False,
        encoding="utf-8",
    ) as tf:
        tf.write("@echo off\r\n")
        tf.write(f'call "{vcvars}" >nul\r\n')
        tf.write("if errorlevel 1 exit /b %errorlevel%\r\n")
        tf.write(f"{cmd_str}\r\n")
        bat_path = Path(tf.name)
    try:
        return subprocess.run(
            ["cmd", "/d", "/c", str(bat_path)],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        bat_path.unlink(missing_ok=True)


def _compute_compile_cache_key(
    staged_header_path: Path,
    asserts_text: str,
    archs: tuple[str, ...],
    tool_hash: str,
) -> str:
    h = hashlib.sha256()
    h.update(tool_hash.encode("utf-8"))
    h.update(b"\0compile:")
    h.update(",".join(archs).encode("utf-8"))
    h.update(b"\0")
    h.update(staged_header_path.name.encode("utf-8"))
    h.update(b"\0")
    h.update(staged_header_path.read_bytes())
    h.update(b"\0")
    h.update(asserts_text.encode("utf-8"))
    return h.hexdigest()


def batch_compile_check_headers(
    header_specs: list[tuple[Path, str]],
    work_dir: Path,
    *,
    include_dirs: list[Path] | None = None,
    cache_dir: Path | None = None,
    archs: tuple[str, ...] = ("x86", "x64"),
) -> dict[str, Any]:
    """Batch-compile per-header dual-arch layout checks via one cl.exe /MP pass per arch.

    Each element of `header_specs` is `(staged_header_path, per_header_asserts_text)`.
    All uncached TUs are compiled in a single `vcvars32.bat` + `cl /MP /c @rsp` pass (x86)
    and a single `vcvars64.bat` + `cl /MP /c @rsp` pass (x64) running concurrently.
    Falls back to per-file isolation ONLY if a batch fails, preserving exact failing header
    diagnostics.
    """
    work_dir = work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    extra_incs = [p.resolve() for p in (include_dirs or [])]
    tool_hash = _tool_version_hash() if cache_dir is not None else ""

    pending: list[dict[str, Any]] = []
    cache_hits = 0

    for idx, (staged_hdr, asserts_text) in enumerate(header_specs):
        staged_hdr = staged_hdr.resolve()
        cache_file: Path | None = None
        if cache_dir is not None:
            ckey = _compute_compile_cache_key(staged_hdr, asserts_text, archs, tool_hash)
            cache_file = cache_dir.resolve() / f"compile_{ckey}.json"
            cached = _read_cache_json(cache_file)
            if cached is not None and cached.get("status") == "passed":
                cache_hits += 1
                continue

        safe_stem = re.sub(r"[^A-Za-z0-9_]", "_", staged_hdr.stem)
        per_asserts = work_dir / f"asserts_{idx}_{safe_stem}.hpp"
        per_asserts.write_text(asserts_text, encoding="utf-8")

        per_cpp = work_dir / f"check_{idx}_{safe_stem}.cpp"
        per_cpp.write_text(
            "\n".join(
                [
                    f'#include "{staged_hdr.as_posix()}"',
                    f'#include "{per_asserts.name}"',
                    "int w2w_stage1_5_layout_anchor() { return static_cast<int>(sizeof(void*)); }",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        pending.append(
            {
                "idx": idx,
                "header": staged_hdr,
                "cpp": per_cpp,
                "stem": per_cpp.stem,
                "cache_file": cache_file,
            }
        )

    if not pending:
        return {
            "total_headers": len(header_specs),
            "compiled_headers": 0,
            "cache_hits": cache_hits,
            "batched": True,
            "archs": list(archs),
        }

    def _run_arch_batch(arch: str) -> None:
        obj_dir = work_dir / f"obj_{arch}"
        obj_dir.mkdir(parents=True, exist_ok=True)
        rsp_path = work_dir / f"batch_{arch}.rsp"
        rsp_lines = [
            "/nologo",
            "/std:c++20",
            "/W4",
            "/MP",
            "/c",
            f'/I"{work_dir.as_posix()}"',
            *(f'/I"{d.as_posix()}"' for d in extra_incs),
            f'/Fo"{obj_dir.as_posix()}/"',
            *(f'"{item["cpp"].as_posix()}"' for item in pending),
        ]
        rsp_path.write_text("\n".join(rsp_lines) + "\n", encoding="utf-8")

        res = run_in_vs_env(arch, f'cl @"{rsp_path.as_posix()}"', work_dir)
        missing = [
            item for item in pending if not (obj_dir / f"{item['stem']}.obj").is_file()
        ]
        if res.returncode == 0 and not missing:
            return

        # Batch failed: isolate the exact failing header(s) for precise diagnostics.
        candidates = missing if missing else pending
        iso_dir = work_dir / f"iso_{arch}"
        iso_dir.mkdir(parents=True, exist_ok=True)
        inc_flags = " ".join(
            [f'/I"{work_dir.as_posix()}"', *(f'/I"{d.as_posix()}"' for d in extra_incs)]
        )
        for item in candidates:
            iso_obj = iso_dir / f"{item['stem']}_{arch}.obj"
            iso_cmd = (
                f'cl /nologo /std:c++20 /W4 /c {inc_flags} '
                f'"{item["cpp"].as_posix()}" /Fo:"{iso_obj.as_posix()}"'
            )
            iso_res = run_in_vs_env(arch, iso_cmd, iso_dir)
            if iso_res.returncode != 0 or not iso_obj.is_file():
                raise RuntimeError(
                    f"MSVC {arch} compile-check failed for {item['header'].name}:\n"
                    f"{iso_res.stdout}\n{iso_res.stderr}"
                )

        raise RuntimeError(
            f"MSVC {arch} batched compile-check failed (rc={res.returncode}):\n"
            f"{res.stdout}\n{res.stderr}"
        )

    if len(archs) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(archs)) as pool:
            futs = [pool.submit(_run_arch_batch, arch) for arch in archs]
            for fut in futs:
                fut.result()
    else:
        for arch in archs:
            _run_arch_batch(arch)

    if cache_dir is not None:
        for item in pending:
            if item["cache_file"] is not None:
                _write_cache_json(
                    item["cache_file"],
                    {"status": "passed", "header": item["header"].as_posix(), "archs": list(archs)},
                )

    return {
        "total_headers": len(header_specs),
        "compiled_headers": len(pending),
        "cache_hits": cache_hits,
        "batched": True,
        "archs": list(archs),
    }


def _expand_source_args(raw_paths: list[Path], all_bfbc2: bool) -> list[Path]:
    paths: list[Path] = []
    if all_bfbc2:
        paths.extend(ALL_BFBC2_PROFILE_HEADERS)
    for p in raw_paths:
        if p.is_dir():
            for child in sorted(p.rglob("*.hpp")):
                paths.append(child)
        else:
            paths.append(p)
    # Preserve order while deduplicating
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in paths:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            unique.append(rp)
    return unique


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Phase 2 Value-Width & Layout Classifier for recovered Win32 C++ sources."
        )
    )
    parser.add_argument(
        "sources",
        nargs="*",
        type=Path,
        help="C++ header/source files or directories to classify.",
    )
    parser.add_argument(
        "--all-bfbc2-profiles",
        action="store_true",
        help="Classify all 8 recovered BFBC2 startup profile headers.",
    )
    parser.add_argument(
        "-I",
        "--include-dir",
        action="append",
        type=Path,
        default=[],
        help="Additional include directory (repeatable).",
    )
    parser.add_argument(
        "-o",
        "--out",
        type=Path,
        default=None,
        help="Output path for the win2win.width-classification.v1 JSON report.",
    )
    parser.add_argument(
        "--emit-layout-asserts",
        type=Path,
        default=None,
        help="Optional output path for the dual-architecture static_assert header.",
    )
    parser.add_argument(
        "--no-clang",
        action="store_true",
        help="Force deterministic Python fallback parser instead of Clang AST.",
    )
    parser.add_argument(
        "--clang",
        type=Path,
        default=None,
        help="Explicit path to clang++/clang/clang-cl.",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Optional directory for SHA-256 content-hashed incremental classification cache.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Max parallel workers for multi-header classification (default: CPU count).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full JSON report to stdout.",
    )
    args = parser.parse_args(argv)

    source_paths = _expand_source_args(args.sources, args.all_bfbc2_profiles)
    if not source_paths:
        parser.error("Provide at least one source path or pass --all-bfbc2-profiles.")

    report = classify_files(
        source_paths,
        include_dirs=args.include_dir,
        use_clang=not args.no_clang,
        clang_path=args.clang,
        cache_dir=args.cache_dir,
        workers=args.workers,
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    gpu_errors = validate_gpu_pinned_structs(report, raise_on_error=False)
    if gpu_errors:
        print(
            "classify_widths: FAIL-CLOSED GPU/shader struct pinning errors:\n  - "
            + "\n  - ".join(gpu_errors),
            file=sys.stderr,
        )
        return 2

    if args.emit_layout_asserts is not None:
        header_text = render_layout_asserts_header(report)
        args.emit_layout_asserts.parent.mkdir(parents=True, exist_ok=True)
        args.emit_layout_asserts.write_text(header_text, encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(
            f"classify_widths: files={s['file_count']} structs={s['struct_count']} "
            f"(fixed_wire={s['fixed_wire_struct_count']} "
            f"[invariant={s['invariant_fixed_wire_count']}, "
            f"widening={s['widening_fixed_wire_count']}], "
            f"host={s['host_struct_count']}) "
            f"functions={s['function_count']} "
            f"fields={s['field_counts']} "
            f"backends={report['backends_used']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
