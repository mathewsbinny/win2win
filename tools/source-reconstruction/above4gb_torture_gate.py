#!/usr/bin/env python3
"""Clean-room >4 GB guest-heap torture gate for true native64 widened C++ code.

Verifies bit-exact semantic parity and 10/10 fresh-launch determinism between:
  1. An original 32-bit x86 machine-code function executed in Unicorn (x86-32)
     on 32-bit guest structs, and
  2. Its truly widened `native64` C++20 counterpart compiled with MSVC x64
     (`/W4 /WX /O2 /std:c++20 /MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE`) where
     EVERY game object, linked-list node, array, and vtable is allocated above
     `0x1'0000'0000` (4 GB) via `VirtualAlloc(nullptr, ..., MEM_RESERVE |
     MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE)` with zero 32-bit guest-VA
     bridge and hard runtime assertions `(std::uintptr_t)ptr >= 0x100000000ULL`.

Any silent 32-bit pointer truncation (`uint32_t`) deterministically triggers an
OS access violation (`0xC0000005`) or address-below-4GB violation, causing the
gate to fail closed.

Emits a `win2win.above4gb-torture.v1` JSON report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import Any

from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_EIP,
    UC_X86_REG_ESP,
)

SCHEMA_VERSION = "win2win.above4gb-torture.v1"
ABOVE_4GB_THRESHOLD = 0x1_0000_0000
EXCEPTION_ACCESS_VIOLATION = 0xC0000005
BELOW_4GB_EXIT_CODE = 0xE0004004

PE_MACHINE_AMD64 = 0x8664
PE32_PLUS_OPT_MAGIC = 0x020B
IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040

# Scalar type metadata: (size_bytes, align_bytes, struct_fmt, cpp_type)
SCALAR_TYPES: dict[str, tuple[int, int, str, str]] = {
    "u8": (1, 1, "<B", "std::uint8_t"),
    "i8": (1, 1, "<b", "std::int8_t"),
    "u16": (2, 2, "<H", "std::uint16_t"),
    "i16": (2, 2, "<h", "std::int16_t"),
    "u32": (4, 4, "<I", "std::uint32_t"),
    "i32": (4, 4, "<i", "std::int32_t"),
    "u64": (8, 8, "<Q", "std::uint64_t"),
    "i64": (8, 8, "<q", "std::int64_t"),
    "f32": (4, 4, "<f", "float"),
    "f64": (8, 8, "<d", "double"),
}


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def _normalize_exit_code(returncode: int) -> int:
    """Normalize a Windows subprocess exit code to an unsigned 32-bit integer."""
    return returncode & 0xFFFFFFFF


def _canonical_state_checksum(return_value: Any, objects_state: dict[str, Any]) -> str:
    """Compute a deterministic, address-independent SHA-256 semantic state checksum."""
    payload = {
        "return_value": return_value,
        "objects": objects_state,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(encoded).hexdigest().upper()


def find_vcvars64() -> Path | None:
    """Locate MSVC `vcvars64.bat` via `vswhere.exe` or standard Visual Studio paths."""
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio"
        / "Installer"
        / "vswhere.exe"
    )
    if vswhere.is_file():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        inst = proc.stdout.strip()
        if inst:
            cand = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if cand.is_file():
                return cand

    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not root.is_dir():
            continue
        for year in ("18", "2022", "2019"):
            year_dir = root / year
            if not year_dir.is_dir():
                continue
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                cand = year_dir / edition / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if cand.is_file():
                    return cand
    return None


def verify_pe32_plus_x64(exe_path: Path) -> dict[str, Any]:
    """Verify that `exe_path` is an AMD64 PE32+ executable with HIGHENTROPYVA & DYNAMICBASE."""
    data = exe_path.read_bytes()
    file_size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    if file_size < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{exe_path} is not a valid MZ executable")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 72 > file_size:
        raise ValueError(f"{exe_path} has truncated PE headers (e_lfanew=0x{e_lfanew:X})")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{exe_path} missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_size < 72 or opt_off + opt_size > file_size:
        raise ValueError(f"{exe_path} has invalid optional header size {opt_size}")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    dll_characteristics = struct.unpack_from("<H", data, opt_off + 70)[0]

    is_amd64 = machine == PE_MACHINE_AMD64
    is_pe32_plus = magic == PE32_PLUS_OPT_MAGIC
    high_entropy_va = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA)
    dynamic_base = bool(dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)

    if not (is_amd64 and is_pe32_plus):
        raise ValueError(
            f"{exe_path} is not AMD64 PE32+: Machine=0x{machine:04X}, Magic=0x{magic:04X}"
        )
    if not high_entropy_va:
        raise ValueError(
            f"{exe_path} missing IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA "
            f"(DllCharacteristics=0x{dll_characteristics:04X})"
        )
    if not dynamic_base:
        raise ValueError(
            f"{exe_path} missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE "
            f"(DllCharacteristics=0x{dll_characteristics:04X})"
        )

    return {
        "valid_pe32_plus_x64": True,
        "machine": f"0x{machine:04X}",
        "magic": f"0x{magic:04X}",
        "dll_characteristics": f"0x{dll_characteristics:04X}",
        "characteristics": f"0x{characteristics:04X}",
        "high_entropy_va": high_entropy_va,
        "dynamic_base": dynamic_base,
        "num_sections": num_sections,
        "file_size_bytes": file_size,
        "sha256": sha256,
    }


def _compute_struct_layout_32(fields: list[dict[str, Any]]) -> tuple[int, int, list[dict[str, Any]]]:
    """Compute 32-bit x86 C struct layout (offsets, total size, alignment)."""
    offset = 0
    max_align = 1
    laid_out: list[dict[str, Any]] = []
    for field in fields:
        ftype = field["type"]
        if ftype in ("ptr", "vtable"):
            size, align = 4, 4
        elif ftype in SCALAR_TYPES:
            size, align, _, _ = SCALAR_TYPES[ftype]
        else:
            raise ValueError(f"Unsupported field type in struct layout: {ftype!r}")
        offset = _align_up(offset, align)
        max_align = max(max_align, align)
        laid_out.append({**field, "offset": offset, "size": size, "align": align})
        offset += size
    total_size = _align_up(max(offset, 1), max_align)
    return total_size, max_align, laid_out


def _resolve_ref_name(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str) and val.startswith("@"):
        return val[1:]
    raise ValueError(f"Pointer field value must be null or '@object_id', got {val!r}")


def run_x86_unicorn_baseline(spec: dict[str, Any]) -> dict[str, Any]:
    """Execute the original 32-bit x86 machine code in Unicorn on 32-bit guest structs."""
    x86_cfg = spec["x86_baseline"]
    structs_spec: dict[str, list[dict[str, Any]]] = spec.get("structs", {})
    objects_spec: list[dict[str, Any]] = spec.get("objects", [])
    call_cfg: dict[str, Any] = spec["call"]

    if "code_bytes" in x86_cfg and x86_cfg["code_bytes"] is not None:
        code_bytes = bytes(x86_cfg["code_bytes"])
    elif "code_hex" in x86_cfg:
        code_bytes = bytes.fromhex(str(x86_cfg["code_hex"]).replace(" ", ""))
    else:
        raise ValueError("x86_baseline must provide 'code_hex' or 'code_bytes'")

    base_va = int(x86_cfg.get("base_va", 0x00401000))
    code_region_base = base_va & ~0xFFF
    code_region_size = max(0x10000, _align_up((base_va - code_region_base) + len(code_bytes) + 0x1000, 0x1000))
    sentinel_va = code_region_base + code_region_size - 0x100

    stack_base = int(x86_cfg.get("stack_base_va", 0x01000000))
    stack_size = 0x10000
    initial_esp = stack_base + stack_size - 0x1000

    heap_base = int(x86_cfg.get("heap_base_va", 0x02000000))
    max_instructions = int(x86_cfg.get("max_instructions", 100000))

    # Precompute 32-bit struct layouts
    layouts_32: dict[str, tuple[int, int, list[dict[str, Any]]]] = {
        sname: _compute_struct_layout_32(fields)
        for sname, fields in structs_spec.items()
    }

    # Assign 32-bit guest heap addresses (page-spaced so each object has a clean unique address)
    obj_addrs: dict[str, int] = {}
    addr_to_id: dict[int, str] = {}
    obj_sizes: dict[str, int] = {}
    cursor = heap_base

    for obj in objects_spec:
        oid = obj["id"]
        if oid in obj_addrs:
            raise ValueError(f"Duplicate object id: {oid!r}")
        if "struct" in obj:
            sname = obj["struct"]
            total_size, _, _ = layouts_32[sname]
            alloc_size = total_size
        elif "array_type" in obj:
            etype = obj["array_type"]
            esize = 4 if etype == "ptr" else SCALAR_TYPES[etype][0]
            alloc_size = max(1, len(obj.get("values", [])) * esize)
        elif "vtable" in obj:
            alloc_size = max(4, len(obj.get("entries", [])) * 4)
        else:
            raise ValueError(f"Object {oid!r} must specify 'struct', 'array_type', or 'vtable'")
        obj_addrs[oid] = cursor
        addr_to_id[cursor] = oid
        obj_sizes[oid] = alloc_size
        cursor += _align_up(max(alloc_size, 0x1000), 0x1000)

    heap_size = max(0x10000, _align_up(cursor - heap_base + 0x1000, 0x1000))

    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(code_region_base, code_region_size)
    uc.mem_map(stack_base, stack_size)
    uc.mem_map(heap_base, heap_size)

    # Write code and sentinel HLT
    uc.mem_write(base_va, code_bytes)
    uc.mem_write(sentinel_va, b"\xF4")

    # Populate 32-bit guest objects in Unicorn memory
    for obj in objects_spec:
        oid = obj["id"]
        addr = obj_addrs[oid]
        if "struct" in obj:
            sname = obj["struct"]
            total_size, _, fields = layouts_32[sname]
            buf = bytearray(total_size)
            field_vals = obj.get("fields", {})
            for f in fields:
                fname = f["name"]
                ftype = f["type"]
                foff = f["offset"]
                val = field_vals.get(fname, None if ftype in ("ptr", "vtable") else 0)
                if ftype in ("ptr", "vtable"):
                    ref_id = _resolve_ref_name(val)
                    ptr_va = 0 if ref_id is None else obj_addrs[ref_id]
                    struct.pack_into("<I", buf, foff, ptr_va)
                else:
                    _, _, fmt, _ = SCALAR_TYPES[ftype]
                    struct.pack_into(fmt, buf, foff, val)
            uc.mem_write(addr, bytes(buf))
        elif "array_type" in obj:
            etype = obj["array_type"]
            vals = obj.get("values", [])
            buf = bytearray()
            for v in vals:
                if etype == "ptr":
                    ref_id = _resolve_ref_name(v)
                    ptr_va = 0 if ref_id is None else obj_addrs[ref_id]
                    buf.extend(struct.pack("<I", ptr_va))
                else:
                    _, _, fmt, _ = SCALAR_TYPES[etype]
                    buf.extend(struct.pack(fmt, v))
            uc.mem_write(addr, bytes(buf))
        elif "vtable" in obj:
            entries = obj.get("entries", [])
            buf = bytearray()
            for entry in entries:
                if isinstance(entry, str) and entry.startswith("@"):
                    buf.extend(struct.pack("<I", obj_addrs[entry[1:]]))
                else:
                    buf.extend(struct.pack("<I", int(entry) & 0xFFFFFFFF))
            uc.mem_write(addr, bytes(buf))

    # Marshal arguments according to calling convention
    conv = str(call_cfg.get("calling_convention", "cdecl")).lower()
    raw_args: list[int] = []
    for arg in call_cfg.get("args", []):
        if "ref" in arg:
            ref_id = arg["ref"]
            raw_args.append(0 if ref_id is None else obj_addrs[ref_id])
        elif "u32" in arg:
            raw_args.append(int(arg["u32"]) & 0xFFFFFFFF)
        elif "i32" in arg:
            raw_args.append(int(arg["i32"]) & 0xFFFFFFFF)
        else:
            raise ValueError(f"Unsupported call arg spec: {arg!r}")

    esp = initial_esp
    stack_args = list(raw_args)
    if conv == "thiscall" and stack_args:
        uc.reg_write(UC_X86_REG_ECX, stack_args.pop(0))
    elif conv == "fastcall":
        if stack_args:
            uc.reg_write(UC_X86_REG_ECX, stack_args.pop(0))
        if stack_args:
            uc.reg_write(UC_X86_REG_EDX, stack_args.pop(0))
    elif conv not in ("cdecl", "stdcall"):
        raise ValueError(f"Unsupported calling convention: {conv!r}")

    # Push stack arguments right-to-left, then sentinel return address
    for val in reversed(stack_args):
        esp -= 4
        uc.mem_write(esp, struct.pack("<I", val))
    esp -= 4
    uc.mem_write(esp, struct.pack("<I", sentinel_va))
    uc.reg_write(UC_X86_REG_ESP, esp)

    insn_count = 0

    def _count_insn(_uc: Any, _addr: int, _size: int, _user_data: Any) -> None:
        nonlocal insn_count
        insn_count += 1

    from unicorn import UC_HOOK_CODE

    uc.hook_add(UC_HOOK_CODE, _count_insn)
    uc.emu_start(base_va, sentinel_va, count=max_instructions)

    final_eip = uc.reg_read(UC_X86_REG_EIP)
    if final_eip != sentinel_va:
        raise RuntimeError(
            f"x86 Unicorn baseline did not return cleanly to sentinel 0x{sentinel_va:08X} "
            f"(stopped at EIP=0x{final_eip:08X} after {insn_count} instructions)"
        )

    # Decode return value
    ret_type = str(call_cfg.get("return_type", "u32"))
    eax = uc.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
    edx = uc.reg_read(UC_X86_REG_EDX) & 0xFFFFFFFF
    if ret_type == "void":
        ret_val: Any = None
    elif ret_type == "u32":
        ret_val = eax
    elif ret_type == "i32":
        ret_val = struct.unpack("<i", struct.pack("<I", eax))[0]
    elif ret_type == "u64":
        ret_val = (edx << 32) | eax
    elif ret_type == "i64":
        ret_val = struct.unpack("<q", struct.pack("<Q", (edx << 32) | eax))[0]
    elif ret_type == "ptr":
        if eax == 0:
            ret_val = None
        elif eax in addr_to_id:
            ret_val = f"@{addr_to_id[eax]}"
        else:
            ret_val = f"@unknown:0x{eax:08X}"
    else:
        raise ValueError(f"Unsupported return_type: {ret_type!r}")

    # Read back post-execution object state (symbolic pointer equality + exact scalar fields)
    objects_after: dict[str, Any] = {}
    for obj in objects_spec:
        oid = obj["id"]
        addr = obj_addrs[oid]
        if "struct" in obj:
            sname = obj["struct"]
            total_size, _, fields = layouts_32[sname]
            raw = bytes(uc.mem_read(addr, total_size))
            fstate: dict[str, Any] = {}
            for f in fields:
                fname = f["name"]
                ftype = f["type"]
                foff = f["offset"]
                if ftype in ("ptr", "vtable"):
                    ptr_va = struct.unpack_from("<I", raw, foff)[0]
                    if ptr_va == 0:
                        fstate[fname] = None
                    elif ptr_va in addr_to_id:
                        fstate[fname] = f"@{addr_to_id[ptr_va]}"
                    else:
                        fstate[fname] = f"@unknown:0x{ptr_va:08X}"
                else:
                    _, _, fmt, _ = SCALAR_TYPES[ftype]
                    fstate[fname] = struct.unpack_from(fmt, raw, foff)[0]
            objects_after[oid] = fstate
        elif "array_type" in obj:
            etype = obj["array_type"]
            count = len(obj.get("values", []))
            esize = 4 if etype == "ptr" else SCALAR_TYPES[etype][0]
            raw = bytes(uc.mem_read(addr, count * esize))
            arr_vals: list[Any] = []
            for idx in range(count):
                if etype == "ptr":
                    ptr_va = struct.unpack_from("<I", raw, idx * 4)[0]
                    if ptr_va == 0:
                        arr_vals.append(None)
                    elif ptr_va in addr_to_id:
                        arr_vals.append(f"@{addr_to_id[ptr_va]}")
                    else:
                        arr_vals.append(f"@unknown:0x{ptr_va:08X}")
                else:
                    _, _, fmt, _ = SCALAR_TYPES[etype]
                    arr_vals.append(struct.unpack_from(fmt, raw, idx * esize)[0])
            objects_after[oid] = arr_vals
        elif "vtable" in obj:
            count = len(obj.get("entries", []))
            raw = bytes(uc.mem_read(addr, count * 4))
            vt_vals = [struct.unpack_from("<I", raw, idx * 4)[0] for idx in range(count)]
            objects_after[oid] = vt_vals

    checksum = _canonical_state_checksum(ret_val, objects_after)
    return {
        "arch": "x86-32-unicorn",
        "base_va": f"0x{base_va:08X}",
        "instructions_executed": insn_count,
        "return_value": ret_val,
        "objects": objects_after,
        "state_checksum": checksum,
        "heap_allocations": [
            {"id": oid, "address": f"0x{obj_addrs[oid]:08X}", "size": obj_sizes[oid]}
            for oid in obj_addrs
        ],
    }


def _cpp_field_type(field: dict[str, Any]) -> str:
    ftype = field["type"]
    if ftype == "ptr":
        target = field.get("target", "void")
        if target in SCALAR_TYPES:
            return f"{SCALAR_TYPES[target][3]}*"
        return f"{target}*"
    if ftype == "vtable":
        return "std::uint32_t*"
    if ftype in SCALAR_TYPES:
        return SCALAR_TYPES[ftype][3]
    raise ValueError(f"Unsupported C++ field type: {ftype!r}")


def _cpp_literal(ftype: str, val: Any) -> str:
    if ftype == "u8":
        return f"static_cast<std::uint8_t>({int(val)}U)"
    if ftype == "i8":
        return f"static_cast<std::int8_t>({int(val)})"
    if ftype == "u16":
        return f"static_cast<std::uint16_t>({int(val)}U)"
    if ftype == "i16":
        return f"static_cast<std::int16_t>({int(val)})"
    if ftype == "u32":
        return f"static_cast<std::uint32_t>({int(val)}ULL)"
    if ftype == "i32":
        return f"static_cast<std::int32_t>({int(val)}LL)"
    if ftype == "u64":
        return f"static_cast<std::uint64_t>({int(val)}ULL)"
    if ftype == "i64":
        return f"static_cast<std::int64_t>({int(val)}LL)"
    if ftype == "f32":
        return f"static_cast<float>({float(val)!r})"
    if ftype == "f64":
        return f"static_cast<double>({float(val)!r})"
    raise ValueError(f"Unsupported scalar literal type: {ftype!r}")


def _cpp_print_scalar(ftype: str, expr: str) -> str:
    if ftype in ("u8", "u16", "u32", "u64"):
        return f'std::printf("%llu", static_cast<unsigned long long>({expr}));'
    if ftype in ("i8", "i16", "i32", "i64"):
        return f'std::printf("%lld", static_cast<long long>({expr}));'
    if ftype in ("f32", "f64"):
        return f'std::printf("%.9g", static_cast<double>({expr}));'
    raise ValueError(f"Unsupported scalar print type: {ftype!r}")


def generate_native64_harness_cpp(spec: dict[str, Any]) -> str:
    """Generate a standalone Win64 C++20 MEM_TOP_DOWN >4 GB torture harness source file."""
    structs_spec: dict[str, list[dict[str, Any]]] = spec.get("structs", {})
    objects_spec: list[dict[str, Any]] = spec.get("objects", [])
    call_cfg: dict[str, Any] = spec["call"]
    native64_cfg: dict[str, Any] = spec["native64_cpp"]

    lines: list[str] = [
        "// Auto-generated by Win2Win above4gb_torture_gate.py",
        "// True native64 MEM_TOP_DOWN >4 GB allocator harness (zero 32-bit guest-VA bridge).",
        "#define WIN32_LEAN_AND_MEAN",
        "#define NOMINMAX",
        "#include <windows.h>",
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <cstdlib>",
        "#include <cstring>",
        "#include <vector>",
        "",
        "static_assert(sizeof(void*) == 8, \"Win2Win above4gb torture gate requires 64-bit pointers\");",
        "static_assert(sizeof(std::uintptr_t) == 8, \"Win2Win above4gb torture gate requires 64-bit uintptr_t\");",
        "",
        "namespace w2w_above4gb {",
        "",
        "constexpr std::uintptr_t kAbove4GbThreshold = 0x100000000ULL;",
        "constexpr unsigned int kBelow4GbExitCode = 0xE0004004U;",
        "",
        "struct AllocRecord {",
        "    const char* id;",
        "    std::uintptr_t addr;",
        "    std::size_t size;",
        "    bool above_4gb;",
        "};",
        "",
        "static std::vector<AllocRecord> g_allocs;",
        "static std::vector<void*> g_discarded_regions;",
        "",
        "// Ensure the low-32-bit truncated shadow address is unmapped (MEM_FREE) so that",
        "// any silent 32-bit pointer truncation deterministically faults with 0xC0000005.",
        "static bool is_truncated_shadow_unmapped(std::uintptr_t addr) {",
        "    const std::uintptr_t low32 = static_cast<std::uintptr_t>(static_cast<std::uint32_t>(addr));",
        "    if (low32 < 0x10000ULL) {",
        "        return true;",
        "    }",
        "    MEMORY_BASIC_INFORMATION mbi{};",
        "    if (VirtualQuery(reinterpret_cast<LPCVOID>(low32), &mbi, sizeof(mbi)) == 0) {",
        "        return true;",
        "    }",
        "    return mbi.State == MEM_FREE;",
        "}",
        "",
        "static void* alloc_above_4gb(const char* id, std::size_t size_bytes) {",
        "    const std::size_t alloc_size = size_bytes == 0 ? 4096U : size_bytes;",
        "    void* chosen = nullptr;",
        "    // Primary path: VirtualAlloc with MEM_TOP_DOWN (allocates at top of 64-bit user VA space).",
        "    for (int attempt = 0; attempt < 32; ++attempt) {",
        "        void* p = VirtualAlloc(",
        "            nullptr,",
        "            alloc_size,",
        "            MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,",
        "            PAGE_READWRITE",
        "        );",
        "        if (!p) {",
        "            break;",
        "        }",
        "        const std::uintptr_t a = reinterpret_cast<std::uintptr_t>(p);",
        "        if (a >= kAbove4GbThreshold && is_truncated_shadow_unmapped(a)) {",
        "            chosen = p;",
        "            break;",
        "        }",
        "        g_discarded_regions.push_back(p);",
        "    }",
        "    // Explicit high-VA fallback probe above 8 GB if needed.",
        "    if (!chosen) {",
        "        for (std::uintptr_t probe = 0x0000000200000000ULL;",
        "             probe < 0x0000004000000000ULL;",
        "             probe += 0x00010000ULL) {",
        "            void* p = VirtualAlloc(",
        "                reinterpret_cast<LPVOID>(probe),",
        "                alloc_size,",
        "                MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,",
        "                PAGE_READWRITE",
        "            );",
        "            if (p) {",
        "                const std::uintptr_t a = reinterpret_cast<std::uintptr_t>(p);",
        "                if (a >= kAbove4GbThreshold && is_truncated_shadow_unmapped(a)) {",
        "                    chosen = p;",
        "                    break;",
        "                }",
        "                g_discarded_regions.push_back(p);",
        "            }",
        "        }",
        "    }",
        "    if (!chosen) {",
        "        std::fprintf(stderr, \"WIN2WIN_BELOW_4GB_VIOLATION id=%s reason=alloc_failed\\n\", id);",
        "        std::fflush(stderr);",
        "        ExitProcess(kBelow4GbExitCode);",
        "    }",
        "    const std::uintptr_t final_addr = reinterpret_cast<std::uintptr_t>(chosen);",
        "    if (final_addr < kAbove4GbThreshold) {",
        "        std::fprintf(stderr, \"WIN2WIN_BELOW_4GB_VIOLATION id=%s addr=0x%016llX\\n\",",
        "                     id, static_cast<unsigned long long>(final_addr));",
        "        std::fflush(stderr);",
        "        ExitProcess(kBelow4GbExitCode);",
        "    }",
        "    std::memset(chosen, 0, alloc_size);",
        "    g_allocs.push_back(AllocRecord{id, final_addr, alloc_size, final_addr >= kAbove4GbThreshold});",
        "    return chosen;",
        "}",
        "",
        "static void print_symbolic_ptr(const void* ptr) {",
        "    if (ptr == nullptr) {",
        "        std::printf(\"null\");",
        "        return;",
        "    }",
        "    const std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(ptr);",
        "    for (const auto& rec : g_allocs) {",
        "        if (rec.addr == addr) {",
        "            std::printf(\"\\\"@%s\\\"\", rec.id);",
        "            return;",
        "        }",
        "    }",
        "    std::printf(\"\\\"@unknown:0x%016llX\\\"\", static_cast<unsigned long long>(addr));",
        "}",
        "",
        "} // namespace w2w_above4gb",
        "",
    ]

    extra_headers = native64_cfg.get("extra_headers", "")
    if extra_headers:
        lines.append(extra_headers)
        lines.append("")

    # Forward declarations & struct definitions (true native64 layout — NO 32-bit packing!)
    if native64_cfg.get("auto_emit_structs", True) and structs_spec:
        for sname in structs_spec:
            lines.append(f"struct {sname};")
        lines.append("")
        for sname, fields in structs_spec.items():
            lines.append(f"struct {sname} {{")
            for f in fields:
                lines.append(f"    {_cpp_field_type(f)} {f['name']};")
            lines.append("};")
            lines.append("")

    # User / widened native64 target C++ code
    lines.append("// --- Widened native64 target implementation ---")
    lines.append(native64_cfg["code"])
    lines.append("// --- End target implementation ---")
    lines.append("")

    # Main entry point
    lines.extend([
        "int main() {",
        "    // Suppress Windows Error Reporting modal dialogs on intentional crash tests.",
        "    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);",
        "    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);",
        "",
    ])

    # Step 1: Allocate EVERY object above 4 GB via MEM_TOP_DOWN
    for obj in objects_spec:
        oid = obj["id"]
        if "struct" in obj:
            sname = obj["struct"]
            lines.append(
                f'    auto* obj_{oid} = reinterpret_cast<{sname}*>('
                f'w2w_above4gb::alloc_above_4gb("{oid}", sizeof({sname})));'
            )
        elif "array_type" in obj:
            etype = obj["array_type"]
            count = max(1, len(obj.get("values", [])))
            ctype = "void*" if etype == "ptr" else SCALAR_TYPES[etype][3]
            lines.append(
                f'    auto* obj_{oid} = reinterpret_cast<{ctype}*>('
                f'w2w_above4gb::alloc_above_4gb("{oid}", sizeof({ctype}) * {count}U));'
            )
        elif "vtable" in obj:
            count = max(1, len(obj.get("entries", [])))
            lines.append(
                f'    auto* obj_{oid} = reinterpret_cast<std::uint32_t*>('
                f'w2w_above4gb::alloc_above_4gb("{oid}", sizeof(std::uint32_t) * {count}U));'
            )

    lines.append("")

    # Step 2: Populate fields (using true 64-bit pointers between >4 GB objects)
    for obj in objects_spec:
        oid = obj["id"]
        if "struct" in obj:
            sname = obj["struct"]
            fields = structs_spec[sname]
            field_vals = obj.get("fields", {})
            for f in fields:
                fname = f["name"]
                ftype = f["type"]
                val = field_vals.get(fname, None if ftype in ("ptr", "vtable") else 0)
                if ftype in ("ptr", "vtable"):
                    ref_id = _resolve_ref_name(val)
                    if ref_id is None:
                        lines.append(f"    obj_{oid}->{fname} = nullptr;")
                    else:
                        lines.append(
                            f"    obj_{oid}->{fname} = reinterpret_cast<{_cpp_field_type(f)}>(obj_{ref_id});"
                        )
                else:
                    lines.append(f"    obj_{oid}->{fname} = {_cpp_literal(ftype, val)};")
        elif "array_type" in obj:
            etype = obj["array_type"]
            for idx, v in enumerate(obj.get("values", [])):
                if etype == "ptr":
                    ref_id = _resolve_ref_name(v)
                    rhs = "nullptr" if ref_id is None else f"reinterpret_cast<void*>(obj_{ref_id})"
                    lines.append(f"    obj_{oid}[{idx}] = {rhs};")
                else:
                    lines.append(f"    obj_{oid}[{idx}] = {_cpp_literal(etype, v)};")
        elif "vtable" in obj:
            for idx, entry in enumerate(obj.get("entries", [])):
                lines.append(f"    obj_{oid}[{idx}] = static_cast<std::uint32_t>({int(entry) & 0xFFFFFFFF}ULL);")

    lines.append("")

    # Step 3: Invoke widened native64 target function
    entry_symbol = call_cfg["entry_symbol"]
    ret_type = str(call_cfg.get("return_type", "u32"))
    call_args_cpp: list[str] = []
    for arg in call_cfg.get("args", []):
        if "ref" in arg:
            ref_id = arg["ref"]
            call_args_cpp.append("nullptr" if ref_id is None else f"obj_{ref_id}")
        elif "u32" in arg:
            call_args_cpp.append(f"static_cast<std::uint32_t>({int(arg['u32'])}ULL)")
        elif "i32" in arg:
            call_args_cpp.append(f"static_cast<std::int32_t>({int(arg['i32'])}LL)")
        else:
            raise ValueError(f"Unsupported call arg spec: {arg!r}")

    arg_list = ", ".join(call_args_cpp)
    if ret_type == "void":
        lines.append(f"    {entry_symbol}({arg_list});")
    else:
        lines.append(f"    const auto w2w_ret = {entry_symbol}({arg_list});")

    lines.append("")

    # Step 4: Emit structured JSON telemetry to stdout
    lines.extend([
        "    std::uintptr_t min_addr = ~static_cast<std::uintptr_t>(0);",
        "    std::uintptr_t max_addr = 0;",
        "    bool all_above_4gb = !w2w_above4gb::g_allocs.empty();",
        "    for (const auto& rec : w2w_above4gb::g_allocs) {",
        "        if (rec.addr < min_addr) min_addr = rec.addr;",
        "        if (rec.addr > max_addr) max_addr = rec.addr;",
        "        if (!rec.above_4gb || rec.addr < w2w_above4gb::kAbove4GbThreshold) all_above_4gb = false;",
        "    }",
        "    if (w2w_above4gb::g_allocs.empty()) {",
        "        min_addr = 0;",
        "    }",
        "    std::printf(\"{\");",
        "    std::printf(\"\\\"ptr_size\\\":%zu,\", sizeof(void*));",
        "    std::printf(\"\\\"all_allocations_above_4gb\\\":%s,\", all_above_4gb ? \"true\" : \"false\");",
        "    std::printf(\"\\\"allocation_count\\\":%zu,\", w2w_above4gb::g_allocs.size());",
        "    std::printf(\"\\\"min_allocated_address\\\":%llu,\", static_cast<unsigned long long>(min_addr));",
        "    std::printf(\"\\\"max_allocated_address\\\":%llu,\", static_cast<unsigned long long>(max_addr));",
        "    std::printf(\"\\\"allocations\\\":[\");",
        "    for (std::size_t i = 0; i < w2w_above4gb::g_allocs.size(); ++i) {",
        "        const auto& rec = w2w_above4gb::g_allocs[i];",
        "        if (i > 0) std::printf(\",\");",
        "        std::printf(\"{\\\"id\\\":\\\"%s\\\",\\\"address\\\":%llu,\\\"size\\\":%zu,\\\"above_4gb\\\":%s}\",",
        "                    rec.id, static_cast<unsigned long long>(rec.addr), rec.size,",
        "                    rec.above_4gb ? \"true\" : \"false\");",
        "    }",
        "    std::printf(\"],\");",
        "    std::printf(\"\\\"return_value\\\":\");",
    ])

    if ret_type == "void":
        lines.append('    std::printf("null");')
    elif ret_type == "ptr":
        lines.append("    w2w_above4gb::print_symbolic_ptr(w2w_ret);")
    else:
        lines.append(f"    {_cpp_print_scalar(ret_type, 'w2w_ret')}")

    lines.append('    std::printf(",\\\"objects\\\":{");')
    for obj_idx, obj in enumerate(objects_spec):
        oid = obj["id"]
        if obj_idx > 0:
            lines.append('    std::printf(",");')
        lines.append(f'    std::printf("\\\"{oid}\\\":");')
        if "struct" in obj:
            sname = obj["struct"]
            fields = structs_spec[sname]
            lines.append('    std::printf("{");')
            for f_idx, f in enumerate(fields):
                fname = f["name"]
                ftype = f["type"]
                if f_idx > 0:
                    lines.append('    std::printf(",");')
                lines.append(f'    std::printf("\\\"{fname}\\\":");')
                if ftype in ("ptr", "vtable"):
                    lines.append(f"    w2w_above4gb::print_symbolic_ptr(obj_{oid}->{fname});")
                else:
                    lines.append(f"    {_cpp_print_scalar(ftype, f'obj_{oid}->{fname}')}")
            lines.append('    std::printf("}");')
        elif "array_type" in obj:
            etype = obj["array_type"]
            count = len(obj.get("values", []))
            lines.append('    std::printf("[");')
            for idx in range(count):
                if idx > 0:
                    lines.append('    std::printf(",");')
                if etype == "ptr":
                    lines.append(f"    w2w_above4gb::print_symbolic_ptr(obj_{oid}[{idx}]);")
                else:
                    lines.append(f"    {_cpp_print_scalar(etype, f'obj_{oid}[{idx}]')}")
            lines.append('    std::printf("]");')
        elif "vtable" in obj:
            count = len(obj.get("entries", []))
            lines.append('    std::printf("[");')
            for idx in range(count):
                if idx > 0:
                    lines.append('    std::printf(",");')
                lines.append(f"    {_cpp_print_scalar('u32', f'obj_{oid}[{idx}]')}")
            lines.append('    std::printf("]");')

    lines.extend([
        '    std::printf("}}\\n");',
        "    std::fflush(stdout);",
        "    if (!all_above_4gb) {",
        "        return static_cast<int>(w2w_above4gb::kBelow4GbExitCode);",
        "    }",
        "    return 0;",
        "}",
        "",
    ])
    return "\n".join(lines)


def compile_native64_harness(
    cpp_source: str,
    out_dir: Path,
    exe_name: str = "above4gb_torture_harness.exe",
) -> dict[str, Any]:
    """Compile the generated C++20 harness with MSVC x64 (`/W4 /WX /O2 /std:c++20 /MACHINE:X64 /HIGHENTROPYVA /DYNAMICBASE`)."""
    vcvars64 = find_vcvars64()
    if vcvars64 is None:
        raise RuntimeError("Could not locate MSVC vcvars64.bat on this machine")

    out_dir.mkdir(parents=True, exist_ok=True)
    cpp_path = out_dir / "above4gb_torture_harness.cpp"
    exe_path = out_dir / exe_name
    obj_path = out_dir / "above4gb_torture_harness.obj"
    build_bat = out_dir / "build_above4gb_harness.bat"

    cpp_path.write_text(cpp_source, encoding="utf-8")

    compiler_flags = ["/nologo", "/W4", "/WX", "/O2", "/std:c++20", "/EHsc"]
    linker_flags = ["/MACHINE:X64", "/HIGHENTROPYVA", "/DYNAMICBASE", "/SUBSYSTEM:CONSOLE"]

    bat_content = "\r\n".join([
        "@echo off",
        f'call "{vcvars64}" >nul',
        "if errorlevel 1 exit /b %errorlevel%",
        (
            f'cl.exe {" ".join(compiler_flags)} '
            f'/Fo"{obj_path}" /Fe"{exe_path}" "{cpp_path}" '
            f'/link {" ".join(linker_flags)}'
        ),
        "exit /b %errorlevel%",
        "",
    ])
    build_bat.write_text(bat_content, encoding="utf-8")

    t0 = time.perf_counter()
    proc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_bat)],
        cwd=out_dir,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    compile_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if proc.returncode != 0 or not exe_path.is_file():
        raise RuntimeError(
            f"MSVC x64 compilation failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )

    pe_info = verify_pe32_plus_x64(exe_path)
    return {
        "compiler": "msvc-x64",
        "vcvars64": str(vcvars64),
        "compiler_flags": compiler_flags,
        "linker_flags": linker_flags,
        "cpp_path": str(cpp_path),
        "exe_path": str(exe_path),
        "compile_ms": compile_ms,
        "pe_verification": pe_info,
    }


def _diff_semantic_states(
    baseline_ret: Any,
    baseline_objects: dict[str, Any],
    actual_ret: Any,
    actual_objects: dict[str, Any],
) -> list[dict[str, Any]]:
    """Compute exact field-by-field diffs between x86 baseline and native64 execution."""
    diffs: list[dict[str, Any]] = []
    if baseline_ret != actual_ret:
        diffs.append({
            "location": "return_value",
            "x86_baseline": baseline_ret,
            "native64_actual": actual_ret,
        })
    all_oids = sorted(set(baseline_objects.keys()) | set(actual_objects.keys()))
    for oid in all_oids:
        b_obj = baseline_objects.get(oid)
        a_obj = actual_objects.get(oid)
        if b_obj == a_obj:
            continue
        if isinstance(b_obj, dict) and isinstance(a_obj, dict):
            all_fields = sorted(set(b_obj.keys()) | set(a_obj.keys()))
            for fname in all_fields:
                if b_obj.get(fname) != a_obj.get(fname):
                    diffs.append({
                        "location": f"{oid}.{fname}",
                        "x86_baseline": b_obj.get(fname),
                        "native64_actual": a_obj.get(fname),
                    })
        else:
            diffs.append({
                "location": oid,
                "x86_baseline": b_obj,
                "native64_actual": a_obj,
            })
    return diffs


def verify_x86_vs_native64_parity(
    spec: dict[str, Any],
    out_dir: str | Path,
    launches: int = 10,
    report_out: str | Path | None = None,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Run full x86 Unicorn vs. >4 GB MEM_TOP_DOWN Win64 differential torture verification."""
    if launches < 1:
        raise ValueError(f"launches must be >= 1, got {launches}")

    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    case_name = str(spec.get("name", "unnamed_above4gb_case"))

    # 1. Run x86 Unicorn baseline (original 32-bit x86 machine code on 32-bit guest structs)
    x86_baseline = run_x86_unicorn_baseline(spec)

    # 2. Generate and compile standalone Win64 MEM_TOP_DOWN >4 GB harness
    cpp_source = generate_native64_harness_cpp(spec)
    compile_info = compile_native64_harness(cpp_source, out_path)
    exe_path = Path(compile_info["exe_path"])

    # 3. Execute N fresh Win64 launches and verify determinism, >4 GB addresses, and semantic parity
    runs: list[dict[str, Any]] = []
    parity_diffs: list[dict[str, Any]] = []
    observed_checksums: set[str] = set()
    all_min_addrs: list[int] = []
    all_max_addrs: list[int] = []
    launches_passed = 0
    access_violation_detected = False
    below_4gb_violation_detected = False
    failure_category: str | None = None
    failure_reason: str | None = None

    for idx in range(launches):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(exe_path)],
            cwd=out_path,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rc_u32 = _normalize_exit_code(proc.returncode)
        rc_hex = f"0x{rc_u32:08X}"

        is_av = rc_u32 == EXCEPTION_ACCESS_VIOLATION
        is_below_4gb_rc = (
            rc_u32 == BELOW_4GB_EXIT_CODE
            or "WIN2WIN_BELOW_4GB_VIOLATION" in proc.stderr
        )

        if is_av:
            access_violation_detected = True
            if failure_category is None:
                failure_category = "pointer_truncation_access_violation"
                failure_reason = (
                    f"Launch {idx + 1}/{launches} crashed with STATUS_ACCESS_VIOLATION "
                    f"({rc_hex}) — deterministic 32-bit pointer truncation caught!"
                )
            runs.append({
                "launch_index": idx,
                "passed": False,
                "exit_code": rc_u32,
                "exit_code_hex": rc_hex,
                "access_violation": True,
                "below_4gb_violation": False,
                "duration_ms": duration_ms,
                "stderr": proc.stderr.strip(),
            })
            continue

        if is_below_4gb_rc:
            below_4gb_violation_detected = True
            if failure_category is None:
                failure_category = "below_4gb_allocation_violation"
                failure_reason = (
                    f"Launch {idx + 1}/{launches} reported allocation below 4 GB ({rc_hex}): "
                    f"{proc.stderr.strip()}"
                )
            runs.append({
                "launch_index": idx,
                "passed": False,
                "exit_code": rc_u32,
                "exit_code_hex": rc_hex,
                "access_violation": False,
                "below_4gb_violation": True,
                "duration_ms": duration_ms,
                "stderr": proc.stderr.strip(),
            })
            continue

        if rc_u32 != 0:
            if failure_category is None:
                failure_category = "runtime_crash"
                failure_reason = (
                    f"Launch {idx + 1}/{launches} exited with non-zero code {rc_hex}: "
                    f"{proc.stderr.strip()}"
                )
            runs.append({
                "launch_index": idx,
                "passed": False,
                "exit_code": rc_u32,
                "exit_code_hex": rc_hex,
                "access_violation": False,
                "below_4gb_violation": False,
                "duration_ms": duration_ms,
                "stderr": proc.stderr.strip(),
            })
            continue

        try:
            payload = json.loads(proc.stdout.strip())
        except json.JSONDecodeError as exc:
            if failure_category is None:
                failure_category = "harness_protocol_error"
                failure_reason = f"Launch {idx + 1}/{launches} produced invalid JSON stdout: {exc}"
            runs.append({
                "launch_index": idx,
                "passed": False,
                "exit_code": rc_u32,
                "exit_code_hex": rc_hex,
                "access_violation": False,
                "below_4gb_violation": False,
                "duration_ms": duration_ms,
                "stdout": proc.stdout.strip(),
            })
            continue

        ptr_size = int(payload.get("ptr_size", 0))
        run_all_above_4gb = bool(payload.get("all_allocations_above_4gb", False))
        run_min_addr = int(payload.get("min_allocated_address", 0))
        run_max_addr = int(payload.get("max_allocated_address", 0))
        allocs = payload.get("allocations", [])

        # Double-check every single allocation address in Python as well
        for rec in allocs:
            if int(rec.get("address", 0)) < ABOVE_4GB_THRESHOLD:
                run_all_above_4gb = False

        if not run_all_above_4gb or (allocs and run_min_addr < ABOVE_4GB_THRESHOLD):
            below_4gb_violation_detected = True
            if failure_category is None:
                failure_category = "below_4gb_allocation_violation"
                failure_reason = (
                    f"Launch {idx + 1}/{launches} had allocation below 4 GB: "
                    f"min_allocated_address=0x{run_min_addr:016X}"
                )

        if allocs:
            all_min_addrs.append(run_min_addr)
            all_max_addrs.append(run_max_addr)

        actual_ret = payload.get("return_value")
        actual_objects = payload.get("objects", {})
        run_checksum = _canonical_state_checksum(actual_ret, actual_objects)
        observed_checksums.add(run_checksum)

        diffs = _diff_semantic_states(
            x86_baseline["return_value"],
            x86_baseline["objects"],
            actual_ret,
            actual_objects,
        )
        matches_baseline = len(diffs) == 0 and run_checksum == x86_baseline["state_checksum"]
        if not matches_baseline and not parity_diffs:
            parity_diffs = diffs
            if failure_category is None:
                failure_category = "semantic_parity_mismatch"
                failure_reason = (
                    f"Launch {idx + 1}/{launches} diverged from x86 Unicorn baseline "
                    f"({len(diffs)} field/return diff(s))"
                )

        run_ok = (
            ptr_size == 8
            and run_all_above_4gb
            and (not allocs or run_min_addr >= ABOVE_4GB_THRESHOLD)
            and matches_baseline
        )
        if run_ok:
            launches_passed += 1

        runs.append({
            "launch_index": idx,
            "passed": run_ok,
            "exit_code": rc_u32,
            "exit_code_hex": rc_hex,
            "access_violation": False,
            "below_4gb_violation": not run_all_above_4gb,
            "ptr_size": ptr_size,
            "allocation_count": len(allocs),
            "all_allocations_above_4gb": run_all_above_4gb,
            "min_allocated_address": run_min_addr,
            "min_allocated_address_hex": f"0x{run_min_addr:016X}",
            "max_allocated_address": run_max_addr,
            "max_allocated_address_hex": f"0x{run_max_addr:016X}",
            "return_value": actual_ret,
            "state_checksum": run_checksum,
            "matches_x86_baseline": matches_baseline,
            "duration_ms": duration_ms,
        })

    min_allocated_address = min(all_min_addrs) if all_min_addrs else 0
    max_allocated_address = max(all_max_addrs) if all_max_addrs else 0
    all_allocations_above_4gb = (
        launches_passed == launches
        and not below_4gb_violation_detected
        and bool(all_min_addrs)
        and min_allocated_address >= ABOVE_4GB_THRESHOLD
    )
    deterministic = (
        launches_passed == launches
        and len(observed_checksums) == 1
    )
    semantic_parity = (
        deterministic
        and not parity_diffs
        and next(iter(observed_checksums), None) == x86_baseline["state_checksum"]
    )
    if not deterministic and failure_category is None:
        failure_category = "nondeterministic_execution"
        failure_reason = f"Observed {len(observed_checksums)} distinct state checksums across {launches} launches"

    passed = (
        launches_passed == launches
        and deterministic
        and semantic_parity
        and all_allocations_above_4gb
        and not access_violation_detected
        and not below_4gb_violation_detected
    )

    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "name": case_name,
        "passed": passed,
        "launches_requested": launches,
        "launches_passed": launches_passed,
        "deterministic": deterministic,
        "semantic_parity": semantic_parity,
        "all_allocations_above_4gb": all_allocations_above_4gb,
        "above_4gb_threshold": ABOVE_4GB_THRESHOLD,
        "min_allocated_address": min_allocated_address,
        "min_allocated_address_hex": f"0x{min_allocated_address:016X}",
        "max_allocated_address": max_allocated_address,
        "max_allocated_address_hex": f"0x{max_allocated_address:016X}",
        "access_violation_detected": access_violation_detected,
        "below_4gb_violation_detected": below_4gb_violation_detected,
        "failure_category": failure_category,
        "failure_reason": failure_reason,
        "pe_verification": compile_info["pe_verification"],
        "compile_info": {
            "compiler": compile_info["compiler"],
            "compiler_flags": compile_info["compiler_flags"],
            "linker_flags": compile_info["linker_flags"],
            "cpp_path": compile_info["cpp_path"],
            "exe_path": compile_info["exe_path"],
            "compile_ms": compile_info["compile_ms"],
        },
        "x86_baseline": x86_baseline,
        "parity_diffs": parity_diffs,
        "native64_runs": runs,
    }

    if report_out is not None:
        rp = Path(report_out).resolve()
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


def run_above4gb_torture_gate(
    spec: dict[str, Any] | str | Path,
    out_dir: str | Path,
    launches: int = 10,
    report_out: str | Path | None = None,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Entry point accepting either a spec dict or a JSON spec file path."""
    if isinstance(spec, (str, Path)):
        spec_path = Path(spec).resolve()
        spec_dict = json.loads(spec_path.read_text(encoding="utf-8"))
    elif isinstance(spec, dict):
        spec_dict = spec
    else:
        raise TypeError(f"spec must be a dict, str, or Path, got {type(spec).__name__}")

    return verify_x86_vs_native64_parity(
        spec=spec_dict,
        out_dir=out_dir,
        launches=launches,
        report_out=report_out,
        timeout_seconds=timeout_seconds,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="above4gb_torture_gate.py",
        description=(
            "Win2Win >4 GB MEM_TOP_DOWN native64 guest-heap torture gate: "
            "proves 10/10 fresh-launch determinism and bit-exact semantic parity "
            "between original 32-bit x86 Unicorn execution and true native64 C++ "
            "with all allocations above 0x1'0000'0000."
        ),
    )
    parser.add_argument(
        "--spec",
        required=True,
        type=Path,
        help="Path to the JSON torture test specification.",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Directory where the generated Win64 C++ harness and executable are built.",
    )
    parser.add_argument(
        "--launches",
        type=int,
        default=10,
        help="Number of fresh Win64 process launches for determinism verification (default: 10).",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional path to write the win2win.above4gb-torture.v1 JSON report.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Per-launch timeout in seconds (default: 30).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    report = run_above4gb_torture_gate(
        spec=args.spec,
        out_dir=args.out_dir,
        launches=args.launches,
        report_out=args.report_out,
        timeout_seconds=args.timeout,
    )
    summary = (
        f"[above4gb-torture-gate] name={report['name']} passed={report['passed']} "
        f"launches={report['launches_passed']}/{report['launches_requested']} "
        f"above_4gb={report['all_allocations_above_4gb']} "
        f"min_addr={report['min_allocated_address_hex']} "
        f"parity={report['semantic_parity']}"
    )
    if not report["passed"] and report.get("failure_reason"):
        summary += f" failure={report['failure_category']} ({report['failure_reason']})"
    print(summary)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
