"""Recover C++ for selected i386 leaf functions and optionally compile a replay PE."""

import argparse
from bisect import bisect_left
from functools import lru_cache
import hashlib
from pathlib import Path
import re
import subprocess
import sys

import pefile

import leaf_decode
import leaf_emit

from compare_pe import base_relocations
from leaf_decode import (
    ARGUMENT_INIT_KIND,
    ARGUMENT_INIT_READ_LIMIT,
    CONDITIONAL_SCALAR_KIND,
    FIXED_ADDRESS_KINDS,
    FIXED_ADDRESS_LOAD_KIND,
    FIXED_STACK_STORE_KIND,
    FIXED_STACK_STORE_READ_LIMIT,
    FRAMED_SCALAR_KIND,
    FRAMED_SSE_READ_LIMIT,
    FRAMED_SSE_SHUFFLE_KIND,
    FRAMED_SSE_TRANSFER_KIND,
    FRAME_ZERO_LOW8_KIND,
    IMMEDIATE_STORE_KINDS,
    INDEXED_ADDRESS_KIND,
    INDEXED_RECEIVER_KIND,
    INLINE_DESCRIPTOR_KIND,
    INTERLEAVED_PAIR_KIND,
    NARROW_POINTER_LOAD_KIND,
    NULL_GUARDED_POINTER_KIND,
    ORDERED_DWORD_SWAP_KIND,
    ORDERED_DWORD_SWAP_READ_LIMIT,
    ORDERED_RECEIVER_COPY_KIND,
    ORDERED_RECEIVER_COPY_READ_LIMIT,
    ORDERED_STACK_RECEIVER_KIND,
    PAIR_STORE_KIND,
    POINTER_PUBLICATION_KIND,
    REALIGNED_FRAME,
    REALIGNED_FRAME_ARGUMENT,
    REALIGNED_X87_COPY_KIND,
    REALIGNED_X87_COPY_READ_LIMIT,
    RECEIVER_BIT_SELECT_KIND,
    RECEIVER_BIT_SELECT_READ_LIMIT,
    RECEIVER_BYTE_BIT_KIND,
    RECEIVER_COMPARE_KIND,
    RECEIVER_COMPARE_READ_LIMIT,
    RECEIVER_DIRTY_STATE_KIND,
    RECEIVER_FIELDS_INIT_KIND,
    RECEIVER_MASKED_LOAD_KIND,
    RECIPROCAL_DIFFERENCE_KIND,
    RECIPROCAL_DIFFERENCE_READ_LIMIT,
    REPEATED_FILL_KIND,
    SCALAR_ADD_KIND,
    SCALAR_SUBTRACT_KIND,
    SCALED_RECEIVER_ADD_KIND,
    SCALED_UPDATE_KIND,
    SOURCE_READ_LIMIT,
    STACK_BOOL_KIND,
    STACK_COMPARE_KIND,
    STACK_DWORD_COPY_KIND,
    STACK_RECEIVER_READ_LIMIT,
    STACK_REMAINDER_KIND,
    STACK_SLOT_KIND,
    STACK_SWAP_KIND,
    STACK_SSE_COPY_KIND,
    STACK_TRANSFER_KIND,
    X87_CONSTANT_KIND,
    X87_LOAD_KIND,
    decode_base_displacement,
    decode_fixed_stack_store_leaf,
    decode_ordered_dword_swap_leaf,
    decode_framed_sse_shuffle_leaf,
    decode_framed_sse_transfer_leaf,
    decode_ordered_receiver_copy_leaf,
    decode_ordered_stack_receiver_leaf,
    decode_realigned_x87_copy_leaf,
    decode_receiver_argument_init_leaf,
    decode_receiver_bit_select_leaf,
    decode_receiver_compare_leaf,
    decode_reciprocal_difference_leaf,
    decode_source_leaf,
    decode_stack_boolean_leaf,
    decode_stack_load,
)
from leaf_emit import emit


# Archived tools also import helpers and kind tags through this CLI module.
def __getattr__(name):
    if name in {"fixed_data_replay", "fixed_initializer_replay", "fixed_store_replay", "ordered_copy_replay"}:
        return getattr(leaf_emit, name)
    return getattr(leaf_decode, name)


def read_code(pe, entry, size, *, exact=False):
    if size <= 0:
        raise ValueError('function body size must be positive')
    rva = entry - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva)
    if section is None or not section.Characteristics & 0x20000000:
        raise ValueError(f"{entry:#x}: entry is outside an executable section")
    offset = rva - section.VirtualAddress
    if not 0 <= offset < section.SizeOfRawData:
        raise ValueError(f"{entry:#x}: entry has no file-backed instructions")
    remaining = section.SizeOfRawData - offset
    data = pe.get_data(rva, min(size, remaining))
    if exact and len(data) != size:
        raise ValueError(f"{entry:#x}: body extends beyond file-backed instructions")
    return data


@lru_cache(maxsize=1)
def relocation_sites(pe):
    return sorted({rva for rva, _ in base_relocations(pe)})


def qualify_fixed_data_operand(pe, entry, operand, operation, allow_fixed_addresses):
    if not allow_fixed_addresses:
        raise ValueError(f"{entry:#x}: {operation} requires --allow-fixed-addresses")
    directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]]
    if not pe.FILE_HEADER.Characteristics & 1 or directory.VirtualAddress or directory.Size:
        raise ValueError(f"{entry:#x}: {operation} requires a relocation-stripped input image")
    rva = operand["target_va"] - pe.OPTIONAL_HEADER.ImageBase
    section = pe.get_section_by_rva(rva) if rva >= 0 else None
    if (section is None or not section.Characteristics & 0x40000000 or section.Characteristics & 0x20000000
            or operand["target_va"] + operand["width"] > 0x100000000
            or rva + operand["width"] > section.VirtualAddress + max(section.Misc_VirtualSize, section.SizeOfRawData)
            or rva + operand["width"] > pe.OPTIONAL_HEADER.SizeOfImage):
        raise ValueError(f"{entry:#x}: {operation} does not point into readable image data")
    operand["image_base"] = pe.OPTIONAL_HEADER.ImageBase
    operand["writable"] = bool(section.Characteristics & 0x80000000)


def recover(pe, entry, *, allow_fixed_addresses=False):
    code = read_code(pe, entry, SOURCE_READ_LIMIT)
    try:
        kind, operand, code, stack_bytes = decode_source_leaf(code)
    except ValueError as error:
        extended = None
        if len(code) == SOURCE_READ_LIMIT:
            if code.startswith((REALIGNED_FRAME + REALIGNED_FRAME_ARGUMENT)):
                extended = decode_realigned_x87_copy_leaf(read_code(pe, entry, REALIGNED_X87_COPY_READ_LIMIT))
            if code[:1] in (b"\x8a", b"\x8b") and code[2:3] == b"\x24":
                if decode_stack_load(code) is not None:
                    window = read_code(pe, entry, max(FIXED_STACK_STORE_READ_LIMIT, ORDERED_RECEIVER_COPY_READ_LIMIT))
                    extended = (decode_fixed_stack_store_leaf(window[:FIXED_STACK_STORE_READ_LIMIT])
                                or decode_ordered_receiver_copy_leaf(window[:ORDERED_RECEIVER_COPY_READ_LIMIT]))
                else:
                    extended = decode_fixed_stack_store_leaf(read_code(pe, entry, FIXED_STACK_STORE_READ_LIMIT))
            if extended is None and decode_base_displacement(code, 0, 0x8b, 1) is not None:
                extended = (decode_receiver_compare_leaf(read_code(pe, entry, RECEIVER_COMPARE_READ_LIMIT))
                            or decode_receiver_bit_select_leaf(read_code(pe, entry, RECEIVER_BIT_SELECT_READ_LIMIT)))
            if (extended is None and (code.startswith(b"\x56\x8b")
                    or decode_base_displacement(code, 0, 0x8b, 0x11) is not None
                    or decode_stack_load(code, destination=1) is not None)):
                extended = decode_reciprocal_difference_leaf(read_code(pe, entry, RECIPROCAL_DIFFERENCE_READ_LIMIT))
            if (extended is None and code.startswith(b"\x8b\x54\x24")
                    and code[4:6] in (b"\x8b\xc1", b"\x89\xc8")):
                extended = decode_receiver_argument_init_leaf(read_code(pe, entry, ARGUMENT_INIT_READ_LIMIT))
            if extended is None and code.startswith(REALIGNED_FRAME):
                window = read_code(pe, entry, FRAMED_SSE_READ_LIMIT)
                extended = decode_framed_sse_transfer_leaf(window) or decode_framed_sse_shuffle_leaf(window)
        if extended is None and len(code) == SOURCE_READ_LIMIT:
            if code[:3] in (b"\x8b\x44\x24", b"\x8b\x4c\x24"):
                extended = decode_ordered_dword_swap_leaf(read_code(pe, entry, ORDERED_DWORD_SWAP_READ_LIMIT))
        if extended is None and len(code) == SOURCE_READ_LIMIT:
            if code[:3] in (b"\x8b\x44\x24", b"\x8b\x54\x24"):
                extended = decode_ordered_stack_receiver_leaf(read_code(pe, entry, STACK_RECEIVER_READ_LIMIT))
            elif code[:5] in (b"\x33\xc0\x38\x44\x24", b"\x31\xc0\x38\x44\x24"):
                extended = decode_stack_boolean_leaf(read_code(pe, entry, 40))
        if extended is None:
            raise ValueError(f"{entry:#x}: {error}") from error
        kind, operand, code, stack_bytes = extended
    if kind == FIXED_STACK_STORE_KIND:
        for op in operand["operations"]:
            if "store" in op:
                qualify_fixed_data_operand(pe, entry, op, "fixed stack store", allow_fixed_addresses)
                if not op["writable"]:
                    raise ValueError(f"{entry:#x}: fixed stack store requires writable image data")
    if kind in FIXED_ADDRESS_KINDS:
        operation = "absolute load" if kind == FIXED_ADDRESS_LOAD_KIND else "descriptor pointer store"
        qualify_fixed_data_operand(pe, entry, operand, operation, allow_fixed_addresses)
    if kind in (ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND):
        image_base = pe.OPTIONAL_HEADER.ImageBase
        image_limit = image_base + pe.OPTIONAL_HEADER.SizeOfImage
        fixed = []
        stores = operand["stores"] if kind == RECEIVER_FIELDS_INIT_KIND else operand["operations"]
        for index, store in enumerate(stores):
            value = store.get("immediate")
            if value is not None and image_base <= value < image_limit:
                candidate = {"target_va": value, "width": 1, "store_index": index}
                qualify_fixed_data_operand(pe, entry, candidate, "receiver initialization pointer", allow_fixed_addresses)
                fixed.append(candidate)
        operand["fixed_data_operands"] = fixed
    if kind in IMMEDIATE_STORE_KINDS or kind in (INLINE_DESCRIPTOR_KIND, ARGUMENT_INIT_KIND, RECEIVER_FIELDS_INIT_KIND,
                                                   FIXED_STACK_STORE_KIND):
        rva = entry - pe.OPTIONAL_HEADER.ImageBase
        sites = relocation_sites(pe)
        position = bisect_left(sites, rva - 3)
        if position < len(sites) and sites[position] < rva + len(code):
            raise ValueError(f"{entry:#x}: immediate store intersects a base relocation")
    if kind in (STACK_COMPARE_KIND, PAIR_STORE_KIND, STACK_SWAP_KIND, ORDERED_DWORD_SWAP_KIND, STACK_SLOT_KIND,
                FRAME_ZERO_LOW8_KIND, INDEXED_ADDRESS_KIND, INDEXED_RECEIVER_KIND, STACK_REMAINDER_KIND, STACK_TRANSFER_KIND,
                STACK_SSE_COPY_KIND,
                SCALAR_ADD_KIND, SCALED_UPDATE_KIND, X87_LOAD_KIND, NARROW_POINTER_LOAD_KIND, STACK_DWORD_COPY_KIND,
                POINTER_PUBLICATION_KIND, INTERLEAVED_PAIR_KIND, SCALED_RECEIVER_ADD_KIND,
                FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, X87_CONSTANT_KIND, CONDITIONAL_SCALAR_KIND,
                NULL_GUARDED_POINTER_KIND, REPEATED_FILL_KIND, RECEIVER_COMPARE_KIND, RECIPROCAL_DIFFERENCE_KIND,
                ORDERED_RECEIVER_COPY_KIND, FRAMED_SSE_TRANSFER_KIND, FRAMED_SSE_SHUFFLE_KIND,
                REALIGNED_X87_COPY_KIND, RECEIVER_BIT_SELECT_KIND,
                RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND, RECEIVER_BYTE_BIT_KIND,
                STACK_BOOL_KIND, ORDERED_STACK_RECEIVER_KIND):
        sites = relocation_sites(pe)
        rva = entry - pe.OPTIONAL_HEADER.ImageBase
        extends_before_entry = kind in (INDEXED_RECEIVER_KIND, STACK_DWORD_COPY_KIND, INTERLEAVED_PAIR_KIND,
                                       ORDERED_DWORD_SWAP_KIND, STACK_SSE_COPY_KIND)
        extends_before_entry |= kind == PAIR_STORE_KIND and operand.get("reversed_arguments", False)
        extends_before_entry |= kind == SCALED_RECEIVER_ADD_KIND or (
            kind == SCALED_UPDATE_KIND and "target_offset" in operand)
        extends_before_entry |= kind in (FRAMED_SCALAR_KIND, SCALAR_SUBTRACT_KIND, X87_CONSTANT_KIND,
                                          CONDITIONAL_SCALAR_KIND, NULL_GUARDED_POINTER_KIND, REPEATED_FILL_KIND,
                                          RECEIVER_COMPARE_KIND, RECIPROCAL_DIFFERENCE_KIND, ORDERED_RECEIVER_COPY_KIND,
                                          FRAMED_SSE_TRANSFER_KIND, FRAMED_SSE_SHUFFLE_KIND,
                                          REALIGNED_X87_COPY_KIND, RECEIVER_BIT_SELECT_KIND,
                                          RECEIVER_MASKED_LOAD_KIND, RECEIVER_DIRTY_STATE_KIND,
                                          RECEIVER_BYTE_BIT_KIND, STACK_BOOL_KIND, ORDERED_STACK_RECEIVER_KIND)
        position = bisect_left(sites, rva - 3 if extends_before_entry else rva)
        if position < len(sites) and sites[position] < rva + len(code):
            raise ValueError(f"{entry:#x}: scalar leaf intersects a base relocation")
    routine = {"original_va": f"{entry:#x}", "symbol": f"leaf_{entry:08x}",
            "kind": kind, "operand": operand, "x86_bytes": code.hex(),
            "stack_bytes": stack_bytes, "return_va": entry + len(code) - (1 if code[-1] == 0xc3 else 3)}
    if kind in (CONDITIONAL_SCALAR_KIND, RECEIVER_COMPARE_KIND):
        routine["return_vas"] = sorted({entry + arm["return_offset"] for arm in (operand["fallthrough"], operand["taken"])})
    if kind == RECEIVER_BIT_SELECT_KIND:
        routine["return_vas"] = [entry + operand[key] for key in ("success_return", "failure_return")]
    if kind == NULL_GUARDED_POINTER_KIND:
        routine["return_vas"] = [entry + operand[arm]["return_offset"] for arm in ("success", "failure")]
    return routine


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--entry", action="append", default=[], type=lambda value: int(value, 0),
                        help="original virtual address; repeat for multiple leaves")
    parser.add_argument("--named-entry", action="append", default=[], metavar="NAME=VA",
                        help="emit a leaf under a supplied C identifier")
    parser.add_argument("--out", required=True, type=Path, help="new project directory")
    parser.add_argument("--build", action="store_true", help="compile replay.exe with MSVC x86")
    parser.add_argument("--allow-fixed-addresses", action="store_true",
                        help="allow absolute data operands from a relocation-stripped input PE")
    parser.add_argument("--fixed-data-fixture-base", type=lambda value: int(value, 0),
                        help="reserve synthetic replay data inside a fixture PE linked at this address")
    args = parser.parse_args()
    if not args.entry and not args.named_entry:
        parser.error("supply --entry or --named-entry")
    try:
        entries = dict.fromkeys(args.entry)
        for item in args.named_entry:
            name, separator, value = item.partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise ValueError(f"invalid named entry {item!r}")
            address = int(value, 0)
            if address in entries:
                raise ValueError(f"duplicate entry address {address:#x}")
            entries[address] = name
        image = args.input.read_bytes()
        with pefile.PE(data=image, fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
                raise ValueError("expected i386 PE32")
            routines = []
            for entry, name in entries.items():
                routine = recover(pe, entry, allow_fixed_addresses=args.allow_fixed_addresses)
                if name is not None:
                    routine["symbol"] = name
                routines.append(routine)
        if len({routine["symbol"] for routine in routines}) != len(routines):
            raise ValueError("duplicate emitted symbol")
        fixture_base = args.fixed_data_fixture_base
        emit(args.out, routines, hashlib.sha256(image).hexdigest(), fixed_data_fixture_base=fixture_base)
        if args.build:
            build = Path(__file__).with_name("build_win32.py")
            placement = ["--fixed-base", hex(fixture_base)] if fixture_base is not None else []
            subprocess.run([sys.executable, "-B", build, args.out / "leaves.cpp",
                            args.out / "main.cpp", "--out", args.out / "replay.exe", "--map", *placement], check=True)
    except (OSError, ValueError, pefile.PEFormatError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
    print(args.out / "source-manifest.json")


if __name__ == "__main__":
    main()
