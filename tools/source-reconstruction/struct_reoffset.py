#!/usr/bin/env python3
"""Struct Field Re-Offsetting & Symbolic Member Access Engine for Win2Win.

Synthesizes typed C++20 struct definitions from recovered x86 guest-offset
memory accesses (`ops->read_u32(this_va + 0x10u)`, `ops->write_u32(...)`, etc.)
and field type metadata, rewrites raw offset-arithmetic memory accesses into
idiomatic symbolic member accesses (`self->field_0x10`, `self->next->value`),
and emits dual-architecture (`x86` vs `x64`) `static_assert(offsetof(...))` and
`static_assert(sizeof(...))` layout verification headers.

Fail-closed fixed-wire protection:
  Structs marked as `fixed_wire` or annotated with `WIN2WIN_GPU_CBUFFER`,
  `WIN2WIN_GPU_VERTEX`, or `WIN2WIN_GPU_DESCRIPTOR` are NEVER widened or
  re-offset. Requesting pointer widening on a fixed-wire struct raises
  `FixedWireReoffsetError`.

Schema: `win2win.struct-reoffset.v1`
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "win2win.struct-reoffset.v1"

FIXED_WIRE_ANNOTATIONS: frozenset[str] = frozenset(
    {
        "WIN2WIN_GPU_CBUFFER",
        "WIN2WIN_GPU_VERTEX",
        "WIN2WIN_GPU_DESCRIPTOR",
    }
)

# kind -> (cpp_type, x86_size, x86_align, x64_size, x64_align, is_pointer)
_KIND_TABLE: dict[str, tuple[str, int, int, int, int, bool]] = {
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
    "ptr": ("void*", 4, 4, 8, 8, True),
    "struct_ptr": ("void*", 4, 4, 8, 8, True),
    "vtable_ptr": ("void**", 4, 4, 8, 8, True),
    "uintptr": ("std::uintptr_t", 4, 4, 8, 8, True),
}

_KIND_ALIASES: dict[str, str] = {
    "u8": "u8",
    "uint8": "u8",
    "uint8_t": "u8",
    "std::uint8_t": "u8",
    "byte": "u8",
    "unsigned char": "u8",
    "i8": "i8",
    "s8": "i8",
    "int8": "i8",
    "int8_t": "i8",
    "std::int8_t": "i8",
    "signed char": "i8",
    "u16": "u16",
    "uint16": "u16",
    "uint16_t": "u16",
    "std::uint16_t": "u16",
    "word": "u16",
    "i16": "i16",
    "s16": "i16",
    "int16": "i16",
    "int16_t": "i16",
    "std::int16_t": "i16",
    "u32": "u32",
    "uint32": "u32",
    "uint32_t": "u32",
    "std::uint32_t": "u32",
    "dword": "u32",
    "unsigned int": "u32",
    "i32": "i32",
    "s32": "i32",
    "int32": "i32",
    "int32_t": "i32",
    "std::int32_t": "i32",
    "int": "i32",
    "u64": "u64",
    "uint64": "u64",
    "uint64_t": "u64",
    "std::uint64_t": "u64",
    "qword": "u64",
    "i64": "i64",
    "s64": "i64",
    "int64": "i64",
    "int64_t": "i64",
    "std::int64_t": "i64",
    "f32": "f32",
    "float": "f32",
    "float32": "f32",
    "f64": "f64",
    "double": "f64",
    "float64": "f64",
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

_OP_TO_KIND: dict[str, str] = {
    "u8": "u8",
    "i8": "i8",
    "s8": "i8",
    "u16": "u16",
    "i16": "i16",
    "s16": "i16",
    "u32": "u32",
    "i32": "i32",
    "s32": "i32",
    "u64": "u64",
    "i64": "i64",
    "s64": "i64",
    "f32": "f32",
    "f64": "f64",
    "ptr": "ptr",
    "vptr": "vtable_ptr",
}


class FixedWireReoffsetError(ValueError):
    """Raised when a fixed-wire / GPU struct is requested to widen or re-offset."""


def normalize_kind(kind: str) -> str:
    """Normalize a field type name or alias to a canonical internal kind."""
    cleaned = " ".join(kind.strip().split())
    low = cleaned.lower()
    if low in _KIND_ALIASES:
        return _KIND_ALIASES[low]
    if cleaned in _KIND_ALIASES:
        return _KIND_ALIASES[cleaned]
    if cleaned.endswith("*"):
        return "ptr"
    raise ValueError(f"Unsupported field kind: {kind!r}")


def cpp_struct_name(name: str) -> str:
    """Return canonical C++ struct identifier `W2W_Struct_<name>`."""
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name.strip())
    if not clean:
        raise ValueError("Struct name must not be empty")
    if clean.startswith("W2W_Struct_"):
        return clean
    return f"W2W_Struct_{clean}"


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def _parse_int_literal(token: str) -> int:
    """Parse a C++ integer literal such as `0x10u`, `16U`, `0x04UL`, or `8`."""
    s = token.strip()
    s = re.sub(r"[uUlL]+$", "", s)
    return int(s, 0)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldSpec:
    """Input description of a single struct field at its x86 guest offset."""

    offset: int
    kind: str
    name: str | None = None
    target_struct: str | None = None
    array_len: int = 1

    def __post_init__(self) -> None:
        if self.offset < 0:
            raise ValueError(f"Field offset must be non-negative, got {self.offset}")
        if self.array_len < 1:
            raise ValueError(f"Field array_len must be >= 1, got {self.array_len}")
        norm = normalize_kind(self.kind)
        if self.target_struct is not None and norm == "ptr":
            norm = "struct_ptr"
        object.__setattr__(self, "kind", norm)
        if self.name is None:
            default_name = "vtable" if (self.offset == 0 and norm == "vtable_ptr") else f"field_0x{self.offset:02x}"
            object.__setattr__(self, "name", default_name)

    @property
    def is_pointer(self) -> bool:
        return _KIND_TABLE[self.kind][5]

    @property
    def cpp_type(self) -> str:
        if self.kind == "struct_ptr" and self.target_struct:
            return f"{cpp_struct_name(self.target_struct)}*"
        return _KIND_TABLE[self.kind][0]

    @property
    def x86_elem_size(self) -> int:
        return _KIND_TABLE[self.kind][1]

    @property
    def x86_align(self) -> int:
        return _KIND_TABLE[self.kind][2]

    @property
    def x64_elem_size(self) -> int:
        return _KIND_TABLE[self.kind][3]

    @property
    def x64_align(self) -> int:
        return _KIND_TABLE[self.kind][4]

    @property
    def x86_size(self) -> int:
        return self.x86_elem_size * self.array_len

    @property
    def x64_size(self) -> int:
        return self.x64_elem_size * self.array_len


@dataclass(frozen=True)
class StructSpec:
    """Input description of a recovered struct to synthesize and re-offset."""

    name: str
    fields: tuple[FieldSpec, ...]
    fixed_wire: bool = False
    wire_annotation: str | None = None
    align_override: int | None = None
    total_guest_size: int | None = None
    base_vars: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.wire_annotation is not None and self.wire_annotation not in FIXED_WIRE_ANNOTATIONS:
            raise ValueError(
                f"Unknown wire_annotation {self.wire_annotation!r}; "
                f"expected one of {sorted(FIXED_WIRE_ANNOTATIONS)}"
            )
        if self.align_override is not None and (
            self.align_override < 1 or (self.align_override & (self.align_override - 1)) != 0
        ):
            raise ValueError(f"align_override must be a power of 2, got {self.align_override}")

    @property
    def cpp_name(self) -> str:
        return cpp_struct_name(self.name)


@dataclass(frozen=True)
class LayoutMember:
    """Resolved member (field or explicit padding) in both x86 and x64 layouts."""

    name: str
    cpp_type: str
    is_padding: bool
    is_pointer: bool
    array_len: int
    x86_offset: int
    x86_size: int
    x86_align: int
    x64_offset: int
    x64_size: int
    x64_align: int
    target_struct: str | None = None
    kind: str = "u8"

    def to_cpp_decl(self) -> str:
        if self.array_len > 1 or self.is_padding:
            return f"{self.cpp_type} {self.name}[{self.array_len}];"
        return f"{self.cpp_type} {self.name};"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cpp_type": self.cpp_type,
            "kind": self.kind,
            "is_padding": self.is_padding,
            "is_pointer": self.is_pointer,
            "array_len": self.array_len,
            "target_struct": self.target_struct,
            "x86_offset": self.x86_offset,
            "x86_size": self.x86_size,
            "x64_offset": self.x64_offset,
            "x64_size": self.x64_size,
        }


@dataclass(frozen=True)
class StructLayout:
    """Complete dual-architecture layout for a synthesized C++20 struct."""

    logical_name: str
    cpp_name: str
    fixed_wire: bool
    wire_annotation: str | None
    align_override: int | None
    members: tuple[LayoutMember, ...]
    x86_size: int
    x86_align: int
    x64_size: int
    x64_align: int
    fields_by_guest_offset: Mapping[int, LayoutMember] = field(repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "logical_name": self.logical_name,
            "cpp_name": self.cpp_name,
            "fixed_wire": self.fixed_wire,
            "wire_annotation": self.wire_annotation,
            "align_override": self.align_override,
            "x86_size": self.x86_size,
            "x86_align": self.x86_align,
            "x64_size": self.x64_size,
            "x64_align": self.x64_align,
            "widened": (self.x64_size != self.x86_size) or any(
                m.x64_offset != m.x86_offset for m in self.members if not m.is_padding
            ),
            "members": [m.to_dict() for m in self.members],
        }


@dataclass(frozen=True)
class SynthesizedStructsResult:
    """Result of `synthesize_structs`."""

    layouts: dict[str, StructLayout]
    structs_header: str
    layout_asserts_header: str
    combined_header: str


@dataclass(frozen=True)
class RewriteRecord:
    """Record of a single raw `ops->read_*/write_*` rewrite."""

    original: str
    rewritten: str
    op_kind: str
    struct_name: str
    member_chain: str


@dataclass(frozen=True)
class RewriteResult:
    """Result of `rewrite_symbolic_accesses`."""

    rewritten_code: str
    rewrites: tuple[RewriteRecord, ...]
    unmatched_accesses: tuple[str, ...]


# ---------------------------------------------------------------------------
# Struct layout computation & code generation
# ---------------------------------------------------------------------------


def _coerce_struct_spec(raw: StructSpec | Mapping[str, Any]) -> StructSpec:
    if isinstance(raw, StructSpec):
        return raw
    fields_raw = raw.get("fields", [])
    fields: list[FieldSpec] = []
    for f in fields_raw:
        if isinstance(f, FieldSpec):
            fields.append(f)
        else:
            offset_val = f["offset"]
            if isinstance(offset_val, str):
                offset_val = _parse_int_literal(offset_val)
            fields.append(
                FieldSpec(
                    offset=int(offset_val),
                    kind=str(f.get("kind") or f.get("type") or "u32"),
                    name=f.get("name"),
                    target_struct=f.get("target_struct"),
                    array_len=int(f.get("array_len", 1)),
                )
            )
    total_guest_size = raw.get("total_guest_size")
    if isinstance(total_guest_size, str):
        total_guest_size = _parse_int_literal(total_guest_size)
    return StructSpec(
        name=str(raw["name"]),
        fields=tuple(fields),
        fixed_wire=bool(raw.get("fixed_wire", False)),
        wire_annotation=raw.get("wire_annotation"),
        align_override=int(raw["align_override"]) if raw.get("align_override") is not None else None,
        total_guest_size=int(total_guest_size) if total_guest_size is not None else None,
        base_vars=tuple(str(v) for v in raw.get("base_vars", ())),
    )


def _compute_struct_layout(
    spec: StructSpec,
    fixed_wire_names: frozenset[str],
) -> StructLayout:
    is_fixed_wire = (
        spec.fixed_wire
        or (spec.wire_annotation in FIXED_WIRE_ANNOTATIONS)
        or (spec.name in fixed_wire_names)
        or (spec.cpp_name in fixed_wire_names)
    )

    align_override = spec.align_override
    if spec.wire_annotation == "WIN2WIN_GPU_CBUFFER":
        align_override = max(16, align_override or 16)

    sorted_fields = sorted(spec.fields, key=lambda f: f.offset)

    # Fail-closed fixed-wire pointer widening check
    if is_fixed_wire:
        for f in sorted_fields:
            if f.is_pointer:
                pin_reason = spec.wire_annotation or "fixed_wire_struct"
                raise FixedWireReoffsetError(
                    f"Cannot widen pointer field '{f.name}' (offset 0x{f.offset:02x}, "
                    f"kind={f.kind}) in {pin_reason} struct '{spec.name}' ({spec.cpp_name}). "
                    f"Fixed-wire / GPU structures must remain arch-invariant."
                )

    members: list[LayoutMember] = []
    fields_by_offset: dict[int, LayoutMember] = {}

    x86_cursor = 0
    x64_cursor = 0
    x86_max_align = align_override or 1
    x64_max_align = align_override or 1

    for f in sorted_fields:
        if f.offset < x86_cursor:
            raise ValueError(
                f"Struct '{spec.name}': overlapping field '{f.name}' at offset "
                f"0x{f.offset:02x} (previous field ends at 0x{x86_cursor:02x})"
            )

        # Insert explicit padding for any unaccessed gap before this field
        if f.offset > x86_cursor:
            gap = f.offset - x86_cursor
            pad_member = LayoutMember(
                name=f"_pad_0x{x86_cursor:02x}",
                cpp_type="std::uint8_t",
                is_padding=True,
                is_pointer=False,
                array_len=gap,
                x86_offset=x86_cursor,
                x86_size=gap,
                x86_align=1,
                x64_offset=x64_cursor,
                x64_size=gap,
                x64_align=1,
                kind="u8",
            )
            members.append(pad_member)
            x86_cursor += gap
            x64_cursor += gap

        x86_off = _align_up(x86_cursor, f.x86_align)
        if x86_off != f.offset:
            raise ValueError(
                f"Struct '{spec.name}': field '{f.name}' at guest offset 0x{f.offset:02x} "
                f"is misaligned for x86 alignment {f.x86_align} (expected 0x{x86_off:02x})"
            )
        x64_off = _align_up(x64_cursor, f.x64_align)

        member = LayoutMember(
            name=f.name or f"field_0x{f.offset:02x}",
            cpp_type=f.cpp_type,
            is_padding=False,
            is_pointer=f.is_pointer,
            array_len=f.array_len,
            x86_offset=x86_off,
            x86_size=f.x86_size,
            x86_align=f.x86_align,
            x64_offset=x64_off,
            x64_size=f.x64_size,
            x64_align=f.x64_align,
            target_struct=f.target_struct,
            kind=f.kind,
        )
        members.append(member)
        fields_by_offset[f.offset] = member

        x86_cursor = x86_off + f.x86_size
        x64_cursor = x64_off + f.x64_size
        x86_max_align = max(x86_max_align, f.x86_align)
        x64_max_align = max(x64_max_align, f.x64_align)

    # Optional explicit tail padding if total_guest_size exceeds current x86 extent
    if spec.total_guest_size is not None:
        if spec.total_guest_size < x86_cursor:
            raise ValueError(
                f"Struct '{spec.name}': total_guest_size ({spec.total_guest_size}) "
                f"is smaller than last field end ({x86_cursor})"
            )
        natural_x86_total = _align_up(x86_cursor, x86_max_align)
        if spec.total_guest_size > natural_x86_total:
            tail_gap = spec.total_guest_size - x86_cursor
            members.append(
                LayoutMember(
                    name=f"_pad_0x{x86_cursor:02x}",
                    cpp_type="std::uint8_t",
                    is_padding=True,
                    is_pointer=False,
                    array_len=tail_gap,
                    x86_offset=x86_cursor,
                    x86_size=tail_gap,
                    x86_align=1,
                    x64_offset=x64_cursor,
                    x64_size=tail_gap,
                    x64_align=1,
                    kind="u8",
                )
            )
            x86_cursor += tail_gap
            x64_cursor += tail_gap

    # Empty struct in C++ has sizeof == 1
    if not members:
        x86_size = max(1, align_override or 1)
        x64_size = max(1, align_override or 1)
    else:
        x86_size = _align_up(x86_cursor, x86_max_align)
        x64_size = _align_up(x64_cursor, x64_max_align)

    # Final fail-closed invariant check for fixed-wire structs
    if is_fixed_wire:
        if x86_size != x64_size or x86_max_align != x64_max_align:
            raise FixedWireReoffsetError(
                f"Fixed-wire struct '{spec.name}' ({spec.cpp_name}) diverged between x86 "
                f"(size={x86_size}, align={x86_max_align}) and x64 "
                f"(size={x64_size}, align={x64_max_align})"
            )
        for m in members:
            if m.x86_offset != m.x64_offset or m.x86_size != m.x64_size:
                raise FixedWireReoffsetError(
                    f"Fixed-wire struct '{spec.name}' member '{m.name}' diverged between x86 "
                    f"(off={m.x86_offset}, size={m.x86_size}) and x64 "
                    f"(off={m.x64_offset}, size={m.x64_size})"
                )

    return StructLayout(
        logical_name=spec.name,
        cpp_name=spec.cpp_name,
        fixed_wire=is_fixed_wire,
        wire_annotation=spec.wire_annotation,
        align_override=align_override,
        members=tuple(members),
        x86_size=x86_size,
        x86_align=x86_max_align,
        x64_size=x64_size,
        x64_align=x64_max_align,
        fields_by_guest_offset=fields_by_offset,
    )


def _emit_structs_cpp(
    layouts: Sequence[StructLayout],
    namespace: str | None = None,
) -> str:
    lines: list[str] = [
        "#pragma once",
        "",
        "// Auto-generated by tools/source-reconstruction/struct_reoffset.py",
        f"// Schema: {SCHEMA_VERSION}",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
    ]
    if namespace:
        lines.append(f"namespace {namespace} {{")
        lines.append("")

    # Forward declarations for self-referential / mutually recursive pointer fields
    for layout in layouts:
        lines.append(f"struct {layout.cpp_name};")
    if layouts:
        lines.append("")

    for layout in layouts:
        if layout.fixed_wire:
            tag = layout.wire_annotation or "FIXED_WIRE_STRUCT"
            lines.append(f"// {tag}: arch-invariant wire layout (never widened)")
        align_prefix = f"alignas({layout.align_override}) " if layout.align_override else ""
        lines.append(f"struct {align_prefix}{layout.cpp_name} {{")
        for m in layout.members:
            if m.is_padding:
                lines.append(f"    {m.to_cpp_decl()}  // unaccessed gap at guest +0x{m.x86_offset:02x}")
            else:
                lines.append(
                    f"    {m.to_cpp_decl()}  // guest +0x{m.x86_offset:02x} -> x64 +0x{m.x64_offset:02x}"
                )
        lines.append("};")
        lines.append("")

    if namespace:
        lines.append(f"}}  // namespace {namespace}")
        lines.append("")

    return "\n".join(lines)


def _emit_layout_asserts_cpp(
    layouts: Sequence[StructLayout],
    namespace: str | None = None,
    include_structs_header: str | None = None,
) -> str:
    lines: list[str] = [
        "#pragma once",
        "",
        "// Dual-architecture (x86 vs x64) layout static_asserts",
        f"// Schema: {SCHEMA_VERSION}",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
    ]
    if include_structs_header:
        lines.append(f'#include "{include_structs_header}"')
    lines.append("")

    if namespace:
        lines.append(f"namespace {namespace} {{")
        lines.append("")

    for layout in layouts:
        name = layout.cpp_name
        non_pad = [m for m in layout.members if not m.is_padding]
        if layout.fixed_wire:
            tag = layout.wire_annotation or "fixed-wire"
            lines.append(f"// {name} ({tag}: identical layout on x86 and x64)")
            lines.append(
                f'static_assert(sizeof({name}) == {layout.x86_size}u, '
                f'"{name} {tag} sizeof mismatch");'
            )
            lines.append(
                f'static_assert(alignof({name}) == {layout.x86_align}u, '
                f'"{name} {tag} alignof mismatch");'
            )
            for m in non_pad:
                lines.append(
                    f'static_assert(offsetof({name}, {m.name}) == {m.x86_offset}u, '
                    f'"{name}::{m.name} {tag} offsetof mismatch");'
                )
            lines.append("")
        else:
            lines.append(f"// {name} (dual-arch layout verification)")
            lines.append("#if defined(_M_X64) || defined(__x86_64__)")
            lines.append(
                f'static_assert(sizeof({name}) == {layout.x64_size}u, '
                f'"{name} x64 sizeof mismatch");'
            )
            lines.append(
                f'static_assert(alignof({name}) == {layout.x64_align}u, '
                f'"{name} x64 alignof mismatch");'
            )
            for m in non_pad:
                lines.append(
                    f'static_assert(offsetof({name}, {m.name}) == {m.x64_offset}u, '
                    f'"{name}::{m.name} x64 offsetof mismatch");'
                )
            lines.append("#else")
            lines.append(
                f'static_assert(sizeof({name}) == {layout.x86_size}u, '
                f'"{name} x86 guest sizeof mismatch");'
            )
            lines.append(
                f'static_assert(alignof({name}) == {layout.x86_align}u, '
                f'"{name} x86 guest alignof mismatch");'
            )
            for m in non_pad:
                lines.append(
                    f'static_assert(offsetof({name}, {m.name}) == {m.x86_offset}u, '
                    f'"{name}::{m.name} x86 guest offsetof mismatch");'
                )
            lines.append("#endif")
            lines.append("")

    if namespace:
        lines.append(f"}}  // namespace {namespace}")
        lines.append("")

    return "\n".join(lines)


def synthesize_structs(
    specs: Sequence[StructSpec | Mapping[str, Any]] | Mapping[str, Any],
    *,
    fixed_wire_structs: Sequence[str] | frozenset[str] | set[str] | None = None,
    namespace: str | None = None,
) -> SynthesizedStructsResult:
    """Synthesize typed C++20 struct definitions and dual-arch layout assertions."""
    if isinstance(specs, Mapping):
        if "structs" in specs:
            raw_list = list(specs["structs"])
        else:
            raw_list = [dict(v, name=k) if isinstance(v, Mapping) and "name" not in v else v for k, v in specs.items()]
    else:
        raw_list = list(specs)

    fixed_set = frozenset(fixed_wire_structs or ())
    coerced = [_coerce_struct_spec(item) for item in raw_list]

    layouts_list: list[StructLayout] = []
    layouts_map: dict[str, StructLayout] = {}
    for spec in coerced:
        layout = _compute_struct_layout(spec, fixed_set)
        layouts_list.append(layout)
        layouts_map[layout.logical_name] = layout

    structs_hdr = _emit_structs_cpp(layouts_list, namespace=namespace)
    asserts_hdr = _emit_layout_asserts_cpp(
        layouts_list,
        namespace=namespace,
        include_structs_header="w2w_structs.hpp",
    )

    # Combined self-contained header (structs + layout asserts without external include)
    asserts_inline = _emit_layout_asserts_cpp(
        layouts_list,
        namespace=namespace,
        include_structs_header=None,
    )
    # Strip duplicate #pragma once / includes from inline asserts
    asserts_body_lines = [
        ln
        for ln in asserts_inline.splitlines()
        if not ln.startswith("#pragma once") and not ln.startswith("#include ")
    ]
    combined = structs_hdr.rstrip() + "\n\n" + "\n".join(asserts_body_lines).lstrip()

    return SynthesizedStructsResult(
        layouts=layouts_map,
        structs_header=structs_hdr,
        layout_asserts_header=asserts_hdr,
        combined_header=combined,
    )


# ---------------------------------------------------------------------------
# Balanced-paren parser & symbolic member-access rewriter
# ---------------------------------------------------------------------------

_OPS_CALL_START_RE = re.compile(r"\bops\s*(?:->|\.)\s*(read|write)_([A-Za-z0-9_]+)\s*\(")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INT_LIT_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*$")


def _find_matching_paren(text: str, open_idx: int) -> int:
    """Return index of matching ')' for '(' at open_idx, or -1 if unmatched."""
    depth = 0
    i = open_idx
    n = len(text)
    in_str: str | None = None
    while i < n:
        ch = text[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top_level_args(arg_str: str) -> list[str]:
    """Split comma-separated arguments respecting parentheses, brackets, braces, and strings."""
    args: list[str] = []
    cur: list[str] = []
    depth_paren = 0
    depth_brack = 0
    depth_brace = 0
    in_str: str | None = None
    i = 0
    n = len(arg_str)
    while i < n:
        ch = arg_str[i]
        if in_str is not None:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                cur.append(arg_str[i])
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            cur.append(ch)
        elif ch == "(":
            depth_paren += 1
            cur.append(ch)
        elif ch == ")":
            depth_paren -= 1
            cur.append(ch)
        elif ch == "[":
            depth_brack += 1
            cur.append(ch)
        elif ch == "]":
            depth_brack -= 1
            cur.append(ch)
        elif ch == "{":
            depth_brace += 1
            cur.append(ch)
        elif ch == "}":
            depth_brace -= 1
            cur.append(ch)
        elif ch == "," and depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        if _find_matching_paren(s, 0) == len(s) - 1:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_base_plus_offset(expr: str) -> tuple[str, int] | None:
    """Split `base_expr + INT_LITERAL` at the rightmost top-level `+`."""
    s = _strip_outer_parens(expr)
    if _IDENT_RE.match(s):
        return (s, 0)

    depth_paren = 0
    depth_brack = 0
    in_str: str | None = None
    plus_pos = -1
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren -= 1
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack -= 1
        elif ch == "+" and depth_paren == 0 and depth_brack == 0:
            # Skip unary/increment '++'
            if i + 1 < n and s[i + 1] == "+":
                i += 2
                continue
            plus_pos = i
        i += 1

    if plus_pos != -1:
        lhs = s[:plus_pos].strip()
        rhs = _strip_outer_parens(s[plus_pos + 1 :].strip())
        if _INT_LIT_RE.match(rhs):
            return (lhs, _parse_int_literal(rhs))
    # Also handle bare nested read with implicit +0 offset
    if _OPS_CALL_START_RE.match(s):
        return (s, 0)
    return None


def _lookup_layout(
    layouts: Mapping[str, StructLayout],
    name: str,
) -> StructLayout | None:
    if name in layouts:
        return layouts[name]
    for layout in layouts.values():
        if layout.cpp_name == name or layout.logical_name == name:
            return layout
    return None


def _normalize_var_bindings(
    var_bindings: Mapping[str, str | tuple[str, str]] | None,
    layouts: Mapping[str, StructLayout],
) -> dict[str, tuple[str, str]]:
    """Normalize var_bindings to `raw_var -> (symbolic_alias, struct_name)`."""
    result: dict[str, tuple[str, str]] = {}
    if var_bindings:
        for raw_var, target in var_bindings.items():
            if isinstance(target, tuple):
                alias, struct_name = target
            else:
                struct_name = target
                alias = "self" if raw_var in ("this_va", "self_va", "this_ptr") else raw_var
            result[raw_var] = (alias, struct_name)
    elif len(layouts) == 1:
        only_name = next(iter(layouts.keys()))
        result["this_va"] = ("self", only_name)
        result["self_va"] = ("self", only_name)
        result["self"] = ("self", only_name)
    return result


def _resolve_address_chain(
    addr_expr: str,
    layouts: Mapping[str, StructLayout],
    bindings: Mapping[str, tuple[str, str]],
) -> tuple[str, StructLayout, LayoutMember] | None:
    """Resolve an address expression (including nested pointer hops) to `(cpp_expr, parent_layout, member)`."""
    split = _split_base_plus_offset(addr_expr)
    if split is None:
        return None
    base_expr, offset = split
    base_clean = _strip_outer_parens(base_expr)

    # Case 1: direct bound variable (e.g., `this_va`, `node`)
    if _IDENT_RE.match(base_clean):
        if base_clean not in bindings:
            return None
        alias, struct_name = bindings[base_clean]
        layout = _lookup_layout(layouts, struct_name)
        if layout is None:
            return None
        member = layout.fields_by_guest_offset.get(offset)
        if member is None:
            return None
        return (f"{alias}->{member.name}", layout, member)

    # Case 2: nested `ops->read_u32(...)` / `ops->read_ptr(...)` pointer dereference
    m = _OPS_CALL_START_RE.match(base_clean)
    if m and m.group(1) == "read":
        open_paren = m.end() - 1
        close_paren = _find_matching_paren(base_clean, open_paren)
        if close_paren == len(base_clean) - 1:
            inner_args = _split_top_level_args(base_clean[open_paren + 1 : close_paren])
            if len(inner_args) == 1:
                inner_res = _resolve_address_chain(inner_args[0], layouts, bindings)
                if inner_res is None:
                    return None
                inner_cpp, _, inner_member = inner_res
                if not inner_member.is_pointer or not inner_member.target_struct:
                    return None
                next_layout = _lookup_layout(layouts, inner_member.target_struct)
                if next_layout is None:
                    return None
                member = next_layout.fields_by_guest_offset.get(offset)
                if member is None:
                    return None
                return (f"{inner_cpp}->{member.name}", next_layout, member)

    return None


def rewrite_symbolic_accesses(
    source_code: str,
    struct_layouts: SynthesizedStructsResult | Mapping[str, StructLayout],
    *,
    var_bindings: Mapping[str, str | tuple[str, str]] | None = None,
) -> RewriteResult:
    """Rewrite raw `ops->read_*(base + off)` / `ops->write_*(base + off, val)` into typed member accesses."""
    layouts = (
        struct_layouts.layouts
        if isinstance(struct_layouts, SynthesizedStructsResult)
        else dict(struct_layouts)
    )
    bindings = _normalize_var_bindings(var_bindings, layouts)

    rewrites: list[RewriteRecord] = []
    unmatched: list[str] = []

    def _rewrite_segment(text: str) -> str:
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _OPS_CALL_START_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            open_paren = m.end() - 1
            close_paren = _find_matching_paren(text, open_paren)
            if close_paren == -1:
                out.append(text[m.start() :])
                break

            full_call = text[m.start() : close_paren + 1]
            action = m.group(1)  # "read" or "write"
            op_suffix = m.group(2)
            arg_str = text[open_paren + 1 : close_paren]
            args = _split_top_level_args(arg_str)

            replaced: str | None = None
            if action == "read" and len(args) == 1:
                resolved = _resolve_address_chain(args[0], layouts, bindings)
                if resolved is not None:
                    cpp_expr, parent_layout, _ = resolved
                    replaced = cpp_expr
                    rewrites.append(
                        RewriteRecord(
                            original=full_call,
                            rewritten=replaced,
                            op_kind=f"read_{op_suffix}",
                            struct_name=parent_layout.logical_name,
                            member_chain=cpp_expr,
                        )
                    )
            elif action == "write" and len(args) == 2:
                resolved = _resolve_address_chain(args[0], layouts, bindings)
                if resolved is not None:
                    cpp_expr, parent_layout, _ = resolved
                    rewritten_val = _rewrite_segment(args[1])
                    replaced = f"{cpp_expr} = {rewritten_val}"
                    rewrites.append(
                        RewriteRecord(
                            original=full_call,
                            rewritten=replaced,
                            op_kind=f"write_{op_suffix}",
                            struct_name=parent_layout.logical_name,
                            member_chain=cpp_expr,
                        )
                    )

            if replaced is not None:
                out.append(replaced)
            else:
                unmatched.append(full_call)
                out.append(full_call)
            pos = close_paren + 1

        return "".join(out)

    rewritten_code = _rewrite_segment(source_code)
    return RewriteResult(
        rewritten_code=rewritten_code,
        rewrites=tuple(rewrites),
        unmatched_accesses=tuple(unmatched),
    )


# ---------------------------------------------------------------------------
# Automatic raw-access inference from C++ source (when no explicit JSON specs)
# ---------------------------------------------------------------------------

_WIRE_TAG_RE = re.compile(
    r"\b(WIN2WIN_GPU_CBUFFER|WIN2WIN_GPU_VERTEX|WIN2WIN_GPU_DESCRIPTOR)\b"
)


def extract_accesses_from_cpp(
    source_code: str,
    *,
    default_struct_name: str = "Recovered",
) -> tuple[list[StructSpec], dict[str, tuple[str, str]]]:
    """Scan raw `ops->read_*/write_*` accesses in C++ source to build candidate StructSpecs."""
    fields_by_var: dict[str, dict[int, str]] = {}
    pos = 0
    while True:
        m = _OPS_CALL_START_RE.search(source_code, pos)
        if m is None:
            break
        open_paren = m.end() - 1
        close_paren = _find_matching_paren(source_code, open_paren)
        if close_paren == -1:
            break
        op_suffix = m.group(2).lower()
        kind = _OP_TO_KIND.get(op_suffix, "u32")
        args = _split_top_level_args(source_code[open_paren + 1 : close_paren])
        if args:
            split = _split_base_plus_offset(args[0])
            if split is not None:
                base_expr, offset = split
                base_clean = _strip_outer_parens(base_expr)
                if _IDENT_RE.match(base_clean):
                    fields_by_var.setdefault(base_clean, {})
                    # Prefer more specific type over generic u32
                    prev = fields_by_var[base_clean].get(offset)
                    if prev is None or (prev == "u32" and kind != "u32"):
                        fields_by_var[base_clean][offset] = kind
        pos = open_paren + 1

    wire_match = _WIRE_TAG_RE.search(source_code)
    wire_annotation = wire_match.group(1) if wire_match else None

    specs: list[StructSpec] = []
    bindings: dict[str, tuple[str, str]] = {}
    for idx, (var_name, off_map) in enumerate(sorted(fields_by_var.items())):
        sname = default_struct_name if len(fields_by_var) == 1 else f"{default_struct_name}_{idx}"
        fspecs = tuple(
            FieldSpec(offset=off, kind=k) for off, k in sorted(off_map.items())
        )
        specs.append(
            StructSpec(
                name=sname,
                fields=fspecs,
                fixed_wire=wire_annotation is not None,
                wire_annotation=wire_annotation,
                base_vars=(var_name,),
            )
        )
        alias = "self" if var_name in ("this_va", "self_va", "this_ptr") else var_name
        bindings[var_name] = (alias, sname)

    return specs, bindings


# ---------------------------------------------------------------------------
# End-to-end module orchestrator
# ---------------------------------------------------------------------------


def reoffset_module(
    input_spec: Path | str | Mapping[str, Any],
    *,
    out_dir: Path | str | None = None,
    fixed_wire_structs: Sequence[str] | frozenset[str] | set[str] | None = None,
    report_out: Path | str | None = None,
) -> dict[str, Any]:
    """Run struct synthesis, symbolic member-access rewriting, and emit a `win2win.struct-reoffset.v1` report."""
    extra_fixed = set(fixed_wire_structs or ())
    source_entries: list[dict[str, Any]] = []
    namespace: str | None = None
    module_name = "module"
    raw_structs: list[StructSpec | Mapping[str, Any]] = []
    global_bindings: dict[str, str | tuple[str, str]] = {}

    if isinstance(input_spec, (str, Path)):
        in_path = Path(input_spec)
        if in_path.suffix.lower() == ".json":
            payload = json.loads(in_path.read_text(encoding="utf-8"))
            module_name = str(payload.get("module", in_path.stem))
            namespace = payload.get("namespace")
            extra_fixed.update(payload.get("fixed_wire_structs", ()))
            raw_structs = list(payload.get("structs", ()))
            global_bindings = dict(payload.get("var_bindings", {}))
            for src in payload.get("sources", ()):
                if isinstance(src, str):
                    src_path = Path(src)
                    if not src_path.is_absolute():
                        src_path = in_path.parent / src_path
                    source_entries.append(
                        {
                            "name": src_path.name,
                            "code": src_path.read_text(encoding="utf-8"),
                            "var_bindings": {},
                        }
                    )
                else:
                    code = src.get("code")
                    if code is None and "path" in src:
                        src_path = Path(src["path"])
                        if not src_path.is_absolute():
                            src_path = in_path.parent / src_path
                        code = src_path.read_text(encoding="utf-8")
                    source_entries.append(
                        {
                            "name": str(src.get("name", "function.cpp")),
                            "code": str(code or ""),
                            "var_bindings": dict(src.get("var_bindings", {})),
                        }
                    )
        else:
            # Raw C++ source file
            module_name = in_path.stem
            code = in_path.read_text(encoding="utf-8")
            extracted_specs, extracted_bindings = extract_accesses_from_cpp(
                code, default_struct_name=in_path.stem
            )
            raw_structs = list(extracted_specs)
            global_bindings = dict(extracted_bindings)
            source_entries.append(
                {"name": in_path.name, "code": code, "var_bindings": {}}
            )
    else:
        payload = dict(input_spec)
        module_name = str(payload.get("module", "module"))
        namespace = payload.get("namespace")
        extra_fixed.update(payload.get("fixed_wire_structs", ()))
        raw_structs = list(payload.get("structs", ()))
        global_bindings = dict(payload.get("var_bindings", {}))
        for src in payload.get("sources", ()):
            if isinstance(src, Mapping):
                source_entries.append(
                    {
                        "name": str(src.get("name", "function.cpp")),
                        "code": str(src.get("code", "")),
                        "var_bindings": dict(src.get("var_bindings", {})),
                    }
                )

    synth = synthesize_structs(
        raw_structs,
        fixed_wire_structs=extra_fixed,
        namespace=namespace,
    )

    # Also populate var_bindings from struct `base_vars` if not explicitly bound
    for raw_s in raw_structs:
        spec = _coerce_struct_spec(raw_s)
        for bv in spec.base_vars:
            if bv not in global_bindings:
                alias = "self" if bv in ("this_va", "self_va", "this_ptr") else bv
                global_bindings[bv] = (alias, spec.name)

    rewritten_sources: list[dict[str, Any]] = []
    total_rewrites = 0
    total_unmatched = 0

    for entry in source_entries:
        merged_bindings = dict(global_bindings)
        merged_bindings.update(entry.get("var_bindings", {}))
        rw = rewrite_symbolic_accesses(
            entry["code"],
            synth,
            var_bindings=merged_bindings or None,
        )
        total_rewrites += len(rw.rewrites)
        total_unmatched += len(rw.unmatched_accesses)
        rewritten_sources.append(
            {
                "name": entry["name"],
                "rewritten_code": rw.rewritten_code,
                "rewrite_count": len(rw.rewrites),
                "unmatched_count": len(rw.unmatched_accesses),
                "rewrites": [
                    {
                        "original": r.original,
                        "rewritten": r.rewritten,
                        "op_kind": r.op_kind,
                        "struct_name": r.struct_name,
                        "member_chain": r.member_chain,
                    }
                    for r in rw.rewrites
                ],
                "unmatched_accesses": list(rw.unmatched_accesses),
            }
        )

    emitted_files: dict[str, str] = {}
    out_path: Path | None = Path(out_dir) if out_dir is not None else None
    if out_path is not None:
        out_path.mkdir(parents=True, exist_ok=True)
        structs_hpp = out_path / "w2w_structs.hpp"
        asserts_hpp = out_path / "w2w_layout_asserts.hpp"
        structs_hpp.write_text(synth.structs_header, encoding="utf-8")
        asserts_hpp.write_text(synth.layout_asserts_header, encoding="utf-8")
        emitted_files["structs_header"] = str(structs_hpp)
        emitted_files["layout_asserts_header"] = str(asserts_hpp)
        for src_res in rewritten_sources:
            dest = out_path / src_res["name"]
            dest.write_text(src_res["rewritten_code"], encoding="utf-8")
            emitted_files[f"source:{src_res['name']}"] = str(dest)

    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "status": "passed",
        "module": module_name,
        "namespace": namespace,
        "fixed_wire_structs": sorted(
            layout.logical_name for layout in synth.layouts.values() if layout.fixed_wire
        ),
        "structs": {name: layout.to_dict() for name, layout in synth.layouts.items()},
        "summary": {
            "struct_count": len(synth.layouts),
            "fixed_wire_count": sum(1 for l in synth.layouts.values() if l.fixed_wire),
            "widened_struct_count": sum(
                1 for l in synth.layouts.values() if l.x64_size != l.x86_size
            ),
            "source_count": len(rewritten_sources),
            "total_rewrites": total_rewrites,
            "total_unmatched": total_unmatched,
        },
        "sources": [
            {k: v for k, v in s.items() if k != "rewritten_code"}
            for s in rewritten_sources
        ],
        "emitted_files": emitted_files,
    }

    report_path: Path | None = None
    if report_out is not None:
        report_path = Path(report_out)
    elif out_path is not None:
        report_path = out_path / "struct-reoffset-report.json"

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="struct_reoffset.py",
        description=(
            "Win2Win Struct Field Re-Offsetting & Symbolic Member Access Engine "
            f"(schema: {SCHEMA_VERSION})."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to input JSON struct-reoffset specification or raw recovered .cpp source.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for synthesized C++20 headers (w2w_structs.hpp, w2w_layout_asserts.hpp) and rewritten sources.",
    )
    parser.add_argument(
        "--fixed-wire",
        action="append",
        default=[],
        help=(
            "Struct name(s) pinned as fixed-wire (never widened; repeatable or comma-separated)."
        ),
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help=f"Path to write the {SCHEMA_VERSION} JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    fixed_wire: list[str] = []
    for item in args.fixed_wire:
        for part in item.split(","):
            part = part.strip()
            if part:
                fixed_wire.append(part)

    try:
        report = reoffset_module(
            args.input,
            out_dir=args.out_dir,
            fixed_wire_structs=fixed_wire,
            report_out=args.report_out,
        )
    except FixedWireReoffsetError as exc:
        print(f"ERROR [FixedWireReoffsetError]: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: {report['module']} | structs={report['summary']['struct_count']} "
        f"widened={report['summary']['widened_struct_count']} "
        f"fixed_wire={report['summary']['fixed_wire_count']} "
        f"rewrites={report['summary']['total_rewrites']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
