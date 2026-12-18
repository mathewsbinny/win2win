#!/usr/bin/env python3
"""PE32 .rdata/.data/.bss Image-Section & CRT Static-Initializer Boot Bridge.

Parses a target PE32 binary using `safe_pe_parser.py` into a clean-room
`win2win.pe-image-layout.v1` JSON metadata descriptor (zero copyrighted PE
bytes embedded) and emits a self-contained C++20 header
(`win2win_pe_image_bridge.hpp`) that:

  1. Loads the target PE32 binary from disk at runtime (DMCA clean-room).
  2. Verifies the file's SHA-256 digest fail-closed before mapping any bytes.
  3. Maps `.rdata`, `.data`, and `.bss` (and any uninitialized tails) into a
     contiguous Win32/Win64 VirtualAlloc arena at exact guest RVA offsets.
  4. Applies `PAGE_READONLY` to read-only sections (`.rdata`) via
     `VirtualProtect`.
  5. Provides O(1) bounds-checked `guest_va_to_host_ptr` and
     `guest_read_u8/u16/u32` / `guest_write_u8/u16/u32` safe for both Win32
     and Win64 (>4 GB high-entropy arenas).
  6. Walks configured CRT static initializer tables (`__xi_a..__xi_z` and
     `__xc_a..__xc_z`) in exact VA order and dispatches registered native
     initializers.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Sequence

SRC_RECON_DIR = Path(__file__).resolve().parent
if str(SRC_RECON_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_RECON_DIR))

from safe_pe_parser import (  # noqa: E402
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    PE32_MAGIC,
    SafePE,
    SafePEError,
    SectionHeader,
)

SCHEMA_VERSION = "win2win.pe-image-layout.v1"

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000

_DATA_SECTION_ROLES = {
    ".rdata": "rdata",
    ".data": "data",
    ".bss": "bss",
}


@dataclass(frozen=True)
class CrtTableRange:
    """Inclusive-exclusive virtual address range `[start_va, end_va)` for a CRT table."""

    table_kind: str  # "xi" or "xc"
    start_va: int
    end_va: int
    start_rva: int
    end_rva: int

    @property
    def slot_count(self) -> int:
        return (self.end_va - self.start_va) // 4


@dataclass(frozen=True)
class MappedSectionDescriptor:
    """Clean-room structural metadata for a single PE section (zero payload bytes)."""

    name: str
    role: str  # "rdata", "data", "bss", "code", "other_ro", "other_rw"
    map_into_bridge: bool
    virtual_address: int
    virtual_size: int
    virtual_span: int
    va_start: int
    va_end: int
    pointer_to_raw_data: int
    size_of_raw_data: int
    raw_copy_size: int
    zero_fill_size: int
    characteristics: int
    readable: bool
    writable: bool
    executable: bool
    protection: str  # "PAGE_READONLY", "PAGE_READWRITE", "UNMAPPED"


@dataclass(frozen=True)
class PEImageLayoutDescriptor:
    """Clean-room PE32 image layout descriptor (`win2win.pe-image-layout.v1`)."""

    schema: str
    pe_filename: str
    pe_sha256: str
    pe_file_size: int
    machine: int
    magic: int
    image_base: int
    size_of_image: int
    size_of_headers: int
    section_alignment: int
    file_alignment: int
    address_of_entry_point: int
    entry_point_va: int
    sections: tuple[MappedSectionDescriptor, ...]
    xi_ranges: tuple[CrtTableRange, ...]
    xc_ranges: tuple[CrtTableRange, ...]


def _parse_int_addr(token: str) -> int:
    text = token.strip()
    if not text:
        raise ValueError("Empty address token")
    return int(text, 0)


def parse_crt_range_spec(
    spec: str,
    *,
    table_kind: str,
    image_base: int,
    size_of_image: int,
) -> CrtTableRange:
    """Parse a CRT table range string (`START:END`, `START..END`, or `START-END`)."""
    parts = re.split(r"(?:\.\.|:|-|,)", spec.strip(), maxsplit=1)
    if len(parts) != 2:
        raise ValueError(
            f"Invalid {table_kind} range {spec!r}; expected START:END or START..END"
        )
    start_va = _parse_int_addr(parts[0])
    end_va = _parse_int_addr(parts[1])
    if start_va < image_base or end_va < start_va:
        raise ValueError(
            f"Invalid {table_kind} range [0x{start_va:08X}, 0x{end_va:08X}) "
            f"for ImageBase 0x{image_base:08X}"
        )
    start_rva = start_va - image_base
    end_rva = end_va - image_base
    if end_rva > size_of_image:
        raise ValueError(
            f"{table_kind} range [0x{start_va:08X}, 0x{end_va:08X}) exceeds "
            f"SizeOfImage 0x{size_of_image:X}"
        )
    if (end_va - start_va) % 4 != 0:
        raise ValueError(
            f"{table_kind} range byte length {end_va - start_va} is not 4-byte aligned"
        )
    return CrtTableRange(
        table_kind=table_kind,
        start_va=start_va,
        end_va=end_va,
        start_rva=start_rva,
        end_rva=end_rva,
    )


def _classify_section(sec: SectionHeader) -> tuple[str, bool, str]:
    """Return `(role, map_into_bridge, protection)` for a PE section."""
    lower_name = sec.name.lower()
    readable = bool(sec.characteristics & IMAGE_SCN_MEM_READ)
    writable = bool(sec.characteristics & IMAGE_SCN_MEM_WRITE)
    executable = bool(sec.characteristics & IMAGE_SCN_MEM_EXECUTE)
    is_code = executable or bool(sec.characteristics & IMAGE_SCN_CNT_CODE)
    is_uninit = bool(sec.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA)

    if lower_name in _DATA_SECTION_ROLES:
        role = _DATA_SECTION_ROLES[lower_name]
        if role == "rdata":
            return role, True, "PAGE_READONLY"
        return role, True, "PAGE_READWRITE"

    if is_code:
        return "code", False, "UNMAPPED"

    # Non-code data sections (e.g. .sdata, .tls, custom data sections)
    if is_uninit and not sec.size_of_raw_data:
        return "bss", True, "PAGE_READWRITE"
    if readable and not writable and lower_name not in (".rsrc", ".reloc", ".pdata"):
        return "other_ro", True, "PAGE_READONLY"
    if readable and writable and lower_name not in (".rsrc", ".reloc"):
        return "other_rw", True, "PAGE_READWRITE"

    return "other_unmapped", False, "UNMAPPED"


def extract_pe_image_layout(
    pe_path: str | Path,
    *,
    xi_range_specs: Sequence[str] = (),
    xc_range_specs: Sequence[str] = (),
) -> PEImageLayoutDescriptor:
    """Parse a PE32 binary with `SafePE` and produce a clean-room layout descriptor."""
    path = Path(pe_path)
    pe = SafePE.from_file(path)
    if pe.is_pe32_plus or pe.magic != PE32_MAGIC:
        raise SafePEError(
            f"Expected PE32 (magic 0x10B), got magic 0x{pe.magic:04X} in {path}"
        )

    sha256_hex = hashlib.sha256(path.read_bytes()).hexdigest()

    mapped_sections: list[MappedSectionDescriptor] = []
    for sec in pe.sections:
        span = sec.virtual_span
        role, map_into_bridge, protection = _classify_section(sec)
        raw_copy = min(sec.size_of_raw_data, span) if (map_into_bridge and sec.size_of_raw_data > 0) else 0
        zero_fill = max(0, span - raw_copy) if map_into_bridge else 0
        mapped_sections.append(
            MappedSectionDescriptor(
                name=sec.name,
                role=role,
                map_into_bridge=map_into_bridge,
                virtual_address=sec.virtual_address,
                virtual_size=sec.virtual_size,
                virtual_span=span,
                va_start=pe.image_base + sec.virtual_address,
                va_end=pe.image_base + sec.virtual_address + span,
                pointer_to_raw_data=sec.pointer_to_raw_data,
                size_of_raw_data=sec.size_of_raw_data,
                raw_copy_size=raw_copy,
                zero_fill_size=zero_fill,
                characteristics=sec.characteristics,
                readable=bool(sec.characteristics & IMAGE_SCN_MEM_READ),
                writable=bool(sec.characteristics & IMAGE_SCN_MEM_WRITE),
                executable=bool(sec.characteristics & IMAGE_SCN_MEM_EXECUTE),
                protection=protection,
            )
        )

    xi_ranges = tuple(
        parse_crt_range_spec(
            spec,
            table_kind="xi",
            image_base=pe.image_base,
            size_of_image=pe.size_of_image,
        )
        for spec in xi_range_specs
    )
    xc_ranges = tuple(
        parse_crt_range_spec(
            spec,
            table_kind="xc",
            image_base=pe.image_base,
            size_of_image=pe.size_of_image,
        )
        for spec in xc_range_specs
    )

    return PEImageLayoutDescriptor(
        schema=SCHEMA_VERSION,
        pe_filename=path.name,
        pe_sha256=sha256_hex,
        pe_file_size=pe.file_size,
        machine=pe.machine,
        magic=pe.magic,
        image_base=pe.image_base,
        size_of_image=pe.size_of_image,
        size_of_headers=pe.size_of_headers,
        section_alignment=pe.section_alignment,
        file_alignment=pe.file_alignment,
        address_of_entry_point=pe.address_of_entry_point,
        entry_point_va=pe.image_base + pe.address_of_entry_point,
        sections=tuple(mapped_sections),
        xi_ranges=xi_ranges,
        xc_ranges=xc_ranges,
    )


def layout_to_json_dict(layout: PEImageLayoutDescriptor) -> dict[str, object]:
    """Serialize a `PEImageLayoutDescriptor` into a clean JSON-ready dictionary."""
    sec_list = []
    for s in layout.sections:
        entry = asdict(s)
        entry["virtual_address_hex"] = f"0x{s.virtual_address:08X}"
        entry["va_start_hex"] = f"0x{s.va_start:08X}"
        entry["va_end_hex"] = f"0x{s.va_end:08X}"
        entry["characteristics_hex"] = f"0x{s.characteristics:08X}"
        sec_list.append(entry)

    def _fmt_range(r: CrtTableRange) -> dict[str, object]:
        return {
            "table_kind": r.table_kind,
            "start_va": r.start_va,
            "end_va": r.end_va,
            "start_va_hex": f"0x{r.start_va:08X}",
            "end_va_hex": f"0x{r.end_va:08X}",
            "start_rva": r.start_rva,
            "end_rva": r.end_rva,
            "slot_count": r.slot_count,
        }

    rdata_total = sum(s.virtual_span for s in layout.sections if s.role == "rdata")
    data_total = sum(s.virtual_span for s in layout.sections if s.role == "data")
    bss_total = sum(s.virtual_span for s in layout.sections if s.role == "bss")
    implicit_bss_total = sum(
        s.zero_fill_size for s in layout.sections if s.role == "data" and s.zero_fill_size > 0
    )

    return {
        "schema": layout.schema,
        "clean_room_notice": "Structural PE32 metadata only; zero target binary payload bytes.",
        "pe_filename": layout.pe_filename,
        "pe_sha256": layout.pe_sha256,
        "pe_file_size": layout.pe_file_size,
        "machine": layout.machine,
        "machine_hex": f"0x{layout.machine:04X}",
        "magic": layout.magic,
        "magic_hex": f"0x{layout.magic:04X}",
        "image_base": layout.image_base,
        "image_base_hex": f"0x{layout.image_base:08X}",
        "size_of_image": layout.size_of_image,
        "size_of_image_hex": f"0x{layout.size_of_image:08X}",
        "size_of_headers": layout.size_of_headers,
        "section_alignment": layout.section_alignment,
        "file_alignment": layout.file_alignment,
        "address_of_entry_point": layout.address_of_entry_point,
        "address_of_entry_point_hex": f"0x{layout.address_of_entry_point:08X}",
        "entry_point_va": layout.entry_point_va,
        "entry_point_va_hex": f"0x{layout.entry_point_va:08X}",
        "summary": {
            "total_sections": len(layout.sections),
            "mapped_sections": sum(1 for s in layout.sections if s.map_into_bridge),
            "rdata_virtual_bytes": rdata_total,
            "data_virtual_bytes": data_total,
            "bss_virtual_bytes": bss_total,
            "data_uninitialized_tail_bytes": implicit_bss_total,
            "xi_range_count": len(layout.xi_ranges),
            "xc_range_count": len(layout.xc_ranges),
        },
        "sections": sec_list,
        "crt_initializers": {
            "xi_ranges": [_fmt_range(r) for r in layout.xi_ranges],
            "xc_ranges": [_fmt_range(r) for r in layout.xc_ranges],
        },
    }


def _c_escape_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def emit_cpp_header(layout: PEImageLayoutDescriptor) -> str:
    """Emit a self-contained, DMCA-clean-room C++20 `win2win_pe_image_bridge.hpp`."""
    mapped = [s for s in layout.sections if s.map_into_bridge]

    sec_rows: list[str] = []
    for s in mapped:
        readonly_flag = "true" if s.protection == "PAGE_READONLY" else "false"
        sec_rows.append(
            f'    {{ "{_c_escape_str(s.name)}", "{_c_escape_str(s.role)}", '
            f"0x{s.virtual_address:08X}u, 0x{s.virtual_span:08X}u, "
            f"0x{s.pointer_to_raw_data:08X}u, 0x{s.raw_copy_size:08X}u, "
            f"0x{s.zero_fill_size:08X}u, {readonly_flag} }},"
        )
    if not sec_rows:
        sec_rows.append('    { "", "none", 0u, 0u, 0u, 0u, 0u, false },')

    xi_rows = [
        f"    {{ 0x{r.start_va:08X}u, 0x{r.end_va:08X}u }}," for r in layout.xi_ranges
    ]
    if not xi_rows:
        xi_rows.append("    { 0u, 0u },")

    xc_rows = [
        f"    {{ 0x{r.start_va:08X}u, 0x{r.end_va:08X}u }}," for r in layout.xc_ranges
    ]
    if not xc_rows:
        xc_rows.append("    { 0u, 0u },")

    sec_block = "\n".join(sec_rows)
    xi_block = "\n".join(xi_rows)
    xc_block = "\n".join(xc_rows)

    return f"""// Generated by Win2Win pe_image_bridge.py ({SCHEMA_VERSION}).
// DMCA Clean-Room Notice: Zero target PE payload bytes are embedded in this header.
// Target image sections are loaded from disk at runtime after fail-closed SHA-256 verification.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace win2win::pe_bridge {{

enum class BridgeError : std::uint32_t {{
    Ok = 0,
    FileOpenFailed = 1,
    FileSizeMismatch = 2,
    FileReadFailed = 3,
    Sha256Mismatch = 4,
    VirtualAllocFailed = 5,
    SectionBoundsInvalid = 6,
    VirtualProtectFailed = 7,
    NotLoaded = 8,
    CrtInitializerMissing = 9,
    CrtCInitializerFailed = 10,
}};

struct MappedSectionSpec {{
    const char* name;
    const char* role;
    std::uint32_t virtual_address;
    std::uint32_t virtual_span;
    std::uint32_t pointer_to_raw_data;
    std::uint32_t raw_copy_size;
    std::uint32_t zero_fill_size;
    bool read_only;
}};

struct CrtTableRangeSpec {{
    std::uint32_t start_va;
    std::uint32_t end_va;
}};

struct CrtInitSummary {{
    std::uint32_t xi_dispatched = 0;
    std::uint32_t xc_dispatched = 0;
    std::uint32_t skipped_null_slots = 0;
    std::uint32_t unregistered_slots = 0;
    std::int32_t first_xi_error = 0;
    std::uint32_t failed_va = 0;
}};

struct LoadOptions {{
    bool prefer_fixed_image_base = true;
    bool top_down_allocation = false;
    bool verify_sha256 = true;
}};

inline constexpr std::uint32_t kImageBase = 0x{layout.image_base:08X}u;
inline constexpr std::uint32_t kSizeOfImage = 0x{layout.size_of_image:08X}u;
inline constexpr std::uint32_t kSectionAlignment = 0x{layout.section_alignment:08X}u;
inline constexpr std::uint32_t kAddressOfEntryPoint = 0x{layout.address_of_entry_point:08X}u;
inline constexpr std::uint32_t kEntryPointVa = 0x{layout.entry_point_va:08X}u;
inline constexpr std::uint64_t kExpectedPeFileSize = {layout.pe_file_size}ull;
inline constexpr char kExpectedPeFilename[] = "{_c_escape_str(layout.pe_filename)}";
inline constexpr char kExpectedPeSha256[] = "{layout.pe_sha256}";

inline constexpr std::size_t kMappedSectionCount = {len(mapped)}u;
inline constexpr MappedSectionSpec kMappedSections[] = {{
{sec_block}
}};

inline constexpr std::size_t kCrtXiRangeCount = {len(layout.xi_ranges)}u;
inline constexpr CrtTableRangeSpec kCrtXiRanges[] = {{
{xi_block}
}};

inline constexpr std::size_t kCrtXcRangeCount = {len(layout.xc_ranges)}u;
inline constexpr CrtTableRangeSpec kCrtXcRanges[] = {{
{xc_block}
}};

using CrtCInitFn = std::int32_t(__cdecl*)(void);
using CrtCppInitFn = void(__cdecl*)(void);

namespace detail {{

class Sha256 {{
public:
    Sha256() noexcept {{ reset(); }}

    void reset() noexcept {{
        state_[0] = 0x6a09e667u;
        state_[1] = 0xbb67ae85u;
        state_[2] = 0x3c6ef372u;
        state_[3] = 0xa54ff53au;
        state_[4] = 0x510e527fu;
        state_[5] = 0x9b05688cu;
        state_[6] = 0x1f83d9abu;
        state_[7] = 0x5be0cd19u;
        bit_count_ = 0;
        buf_len_ = 0;
    }}

    void update(const std::uint8_t* data, std::size_t len) noexcept {{
        for (std::size_t i = 0; i < len; ++i) {{
            buf_[buf_len_++] = data[i];
            if (buf_len_ == 64u) {{
                transform(buf_.data());
                bit_count_ += 512ull;
                buf_len_ = 0;
            }}
        }}
    }}

    std::string final_hex() noexcept {{
        const std::uint64_t total_bits = bit_count_ + static_cast<std::uint64_t>(buf_len_) * 8ull;
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56u) {{
            while (buf_len_ < 64u) {{
                buf_[buf_len_++] = 0u;
            }}
            transform(buf_.data());
            buf_len_ = 0;
        }}
        while (buf_len_ < 56u) {{
            buf_[buf_len_++] = 0u;
        }}
        for (int shift = 56; shift >= 0; shift -= 8) {{
            buf_[buf_len_++] = static_cast<std::uint8_t>((total_bits >> shift) & 0xFFu);
        }}
        transform(buf_.data());

        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(64u);
        for (std::uint32_t word : state_) {{
            for (int shift = 28; shift >= 0; shift -= 4) {{
                out.push_back(kHex[(word >> shift) & 0xFu]);
            }}
        }}
        return out;
    }}

private:
    static constexpr std::uint32_t rotr(std::uint32_t x, std::uint32_t n) noexcept {{
        return (x >> n) | (x << (32u - n));
    }}

    void transform(const std::uint8_t block[64]) noexcept {{
        static constexpr std::uint32_t kK[64] = {{
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        }};

        std::uint32_t w[64];
        for (std::size_t i = 0; i < 16u; ++i) {{
            w[i] = (static_cast<std::uint32_t>(block[i * 4u]) << 24u) |
                   (static_cast<std::uint32_t>(block[i * 4u + 1u]) << 16u) |
                   (static_cast<std::uint32_t>(block[i * 4u + 2u]) << 8u) |
                   static_cast<std::uint32_t>(block[i * 4u + 3u]);
        }}
        for (std::size_t i = 16u; i < 64u; ++i) {{
            const std::uint32_t s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
            const std::uint32_t s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }}

        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];

        for (std::size_t i = 0; i < 64u; ++i) {{
            const std::uint32_t s1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + s1 + ch + kK[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }}

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }}

    std::uint32_t state_[8] = {{}};
    std::uint64_t bit_count_ = 0;
    std::array<std::uint8_t, 64> buf_ = {{}};
    std::size_t buf_len_ = 0;
}};

inline std::string compute_sha256_hex(const std::vector<std::uint8_t>& bytes) {{
    Sha256 hasher;
    if (!bytes.empty()) {{
        hasher.update(bytes.data(), bytes.size());
    }}
    return hasher.final_hex();
}}

inline bool constant_time_equals(const std::string& a, const char* b, std::size_t b_len) noexcept {{
    if (a.size() != b_len) {{
        return false;
    }}
    std::uint8_t diff = 0u;
    for (std::size_t i = 0; i < b_len; ++i) {{
        diff |= static_cast<std::uint8_t>(a[i]) ^ static_cast<std::uint8_t>(b[i]);
    }}
    return diff == 0u;
}}

}}  // namespace detail

class PeImageBridge {{
public:
    PeImageBridge() = default;
    ~PeImageBridge() noexcept {{ unload(); }}

    PeImageBridge(const PeImageBridge&) = delete;
    PeImageBridge& operator=(const PeImageBridge&) = delete;

    BridgeError load_from_file(const char* pe_path, const LoadOptions& options = LoadOptions{{}}) {{
        unload();
        if (pe_path == nullptr || pe_path[0] == '\\0') {{
            return BridgeError::FileOpenFailed;
        }}

        std::ifstream file(pe_path, std::ios::binary | std::ios::ate);
        if (!file.is_open()) {{
            return BridgeError::FileOpenFailed;
        }}
        const std::streamoff end_pos = file.tellg();
        if (end_pos <= 0) {{
            return BridgeError::FileReadFailed;
        }}
        const std::uint64_t file_size = static_cast<std::uint64_t>(end_pos);
        if (options.verify_sha256 && file_size != kExpectedPeFileSize) {{
            return BridgeError::FileSizeMismatch;
        }}

        std::vector<std::uint8_t> raw_bytes(static_cast<std::size_t>(file_size));
        file.seekg(0, std::ios::beg);
        if (!file.read(reinterpret_cast<char*>(raw_bytes.data()), static_cast<std::streamsize>(file_size))) {{
            return BridgeError::FileReadFailed;
        }}
        return load_from_buffer(raw_bytes, options);
    }}

    BridgeError load_from_buffer(
        const std::vector<std::uint8_t>& raw_bytes,
        const LoadOptions& options = LoadOptions{{}}) {{
        unload();

        if (options.verify_sha256) {{
            if (static_cast<std::uint64_t>(raw_bytes.size()) != kExpectedPeFileSize) {{
                return BridgeError::FileSizeMismatch;
            }}
            const std::string actual_sha = detail::compute_sha256_hex(raw_bytes);
            if (!detail::constant_time_equals(actual_sha, kExpectedPeSha256, 64u)) {{
                return BridgeError::Sha256Mismatch;
            }}
        }}

        // Validate every mapped section fits cleanly in both raw file and virtual image.
        for (std::size_t i = 0; i < kMappedSectionCount; ++i) {{
            const MappedSectionSpec& sec = kMappedSections[i];
            const std::uint64_t v_end =
                static_cast<std::uint64_t>(sec.virtual_address) + static_cast<std::uint64_t>(sec.virtual_span);
            if (v_end > static_cast<std::uint64_t>(kSizeOfImage)) {{
                return BridgeError::SectionBoundsInvalid;
            }}
            if (sec.raw_copy_size > 0u) {{
                const std::uint64_t r_end = static_cast<std::uint64_t>(sec.pointer_to_raw_data) +
                                            static_cast<std::uint64_t>(sec.raw_copy_size);
                if (r_end > static_cast<std::uint64_t>(raw_bytes.size())) {{
                    return BridgeError::SectionBoundsInvalid;
                }}
            }}
        }}

        DWORD alloc_flags = MEM_RESERVE | MEM_COMMIT;
        if (options.top_down_allocation) {{
            alloc_flags |= MEM_TOP_DOWN;
        }}

        void* base_ptr = nullptr;
        if (options.prefer_fixed_image_base && !options.top_down_allocation) {{
            void* preferred = reinterpret_cast<void*>(static_cast<std::uintptr_t>(kImageBase));
            base_ptr = ::VirtualAlloc(preferred, static_cast<SIZE_T>(kSizeOfImage), alloc_flags, PAGE_READWRITE);
        }}
        if (base_ptr == nullptr) {{
            base_ptr = ::VirtualAlloc(nullptr, static_cast<SIZE_T>(kSizeOfImage), alloc_flags, PAGE_READWRITE);
        }}
        if (base_ptr == nullptr) {{
            return BridgeError::VirtualAllocFailed;
        }}

        arena_base_ = static_cast<std::uint8_t*>(base_ptr);
        arena_size_ = static_cast<std::size_t>(kSizeOfImage);

        // Copy initialized section payloads and explicitly zero uninitialized tails / .bss.
        for (std::size_t i = 0; i < kMappedSectionCount; ++i) {{
            const MappedSectionSpec& sec = kMappedSections[i];
            std::uint8_t* dst = arena_base_ + static_cast<std::size_t>(sec.virtual_address);
            if (sec.raw_copy_size > 0u) {{
                std::memcpy(
                    dst,
                    raw_bytes.data() + static_cast<std::size_t>(sec.pointer_to_raw_data),
                    static_cast<std::size_t>(sec.raw_copy_size));
            }}
            if (sec.zero_fill_size > 0u) {{
                std::memset(
                    dst + static_cast<std::size_t>(sec.raw_copy_size),
                    0,
                    static_cast<std::size_t>(sec.zero_fill_size));
            }}
        }}

        // Apply PAGE_READONLY to read-only sections (.rdata, etc.) via VirtualProtect.
        for (std::size_t i = 0; i < kMappedSectionCount; ++i) {{
            const MappedSectionSpec& sec = kMappedSections[i];
            if (!sec.read_only || sec.virtual_span == 0u) {{
                continue;
            }}
            DWORD old_protect = 0;
            void* sec_ptr = arena_base_ + static_cast<std::size_t>(sec.virtual_address);
            if (!::VirtualProtect(sec_ptr, static_cast<SIZE_T>(sec.virtual_span), PAGE_READONLY, &old_protect)) {{
                unload();
                return BridgeError::VirtualProtectFailed;
            }}
        }}

        loaded_ = true;
        return BridgeError::Ok;
    }}

    void unload() noexcept {{
        if (arena_base_ != nullptr) {{
            ::VirtualFree(arena_base_, 0, MEM_RELEASE);
            arena_base_ = nullptr;
            arena_size_ = 0;
        }}
        loaded_ = false;
    }}

    bool is_loaded() const noexcept {{ return loaded_; }}
    std::uint8_t* arena_base() const noexcept {{ return arena_base_; }}
    std::size_t arena_size() const noexcept {{ return arena_size_; }}

    void* guest_va_to_host_ptr(std::uint32_t va, std::size_t access_size = 1u) const noexcept {{
        if (!loaded_ || arena_base_ == nullptr || va < kImageBase) {{
            return nullptr;
        }}
        const std::uint64_t rva = static_cast<std::uint64_t>(va) - static_cast<std::uint64_t>(kImageBase);
        if (rva > static_cast<std::uint64_t>(arena_size_) ||
            access_size > static_cast<std::size_t>(arena_size_ - static_cast<std::size_t>(rva))) {{
            return nullptr;
        }}
        return arena_base_ + static_cast<std::size_t>(rva);
    }}

    const void* guest_va_to_const_host_ptr(std::uint32_t va, std::size_t access_size = 1u) const noexcept {{
        return guest_va_to_host_ptr(va, access_size);
    }}

    bool is_va_writable(std::uint32_t va, std::size_t access_size = 1u) const noexcept {{
        if (!loaded_ || va < kImageBase) {{
            return false;
        }}
        const std::uint64_t rva = static_cast<std::uint64_t>(va) - static_cast<std::uint64_t>(kImageBase);
        if (rva > static_cast<std::uint64_t>(arena_size_) ||
            access_size > static_cast<std::size_t>(arena_size_ - static_cast<std::size_t>(rva))) {{
            return false;
        }}
        const std::uint64_t rva_end = rva + static_cast<std::uint64_t>(access_size);
        for (std::size_t i = 0; i < kMappedSectionCount; ++i) {{
            const MappedSectionSpec& sec = kMappedSections[i];
            const std::uint64_t s_start = sec.virtual_address;
            const std::uint64_t s_end = s_start + sec.virtual_span;
            if (rva < s_end && rva_end > s_start && sec.read_only) {{
                return false;
            }}
        }}
        return true;
    }}

    bool guest_read_u8(std::uint32_t va, std::uint8_t& out) const noexcept {{
        const void* ptr = guest_va_to_const_host_ptr(va, sizeof(std::uint8_t));
        if (ptr == nullptr) {{
            return false;
        }}
        std::memcpy(&out, ptr, sizeof(std::uint8_t));
        return true;
    }}

    bool guest_read_u16(std::uint32_t va, std::uint16_t& out) const noexcept {{
        const void* ptr = guest_va_to_const_host_ptr(va, sizeof(std::uint16_t));
        if (ptr == nullptr) {{
            return false;
        }}
        std::memcpy(&out, ptr, sizeof(std::uint16_t));
        return true;
    }}

    bool guest_read_u32(std::uint32_t va, std::uint32_t& out) const noexcept {{
        const void* ptr = guest_va_to_const_host_ptr(va, sizeof(std::uint32_t));
        if (ptr == nullptr) {{
            return false;
        }}
        std::memcpy(&out, ptr, sizeof(std::uint32_t));
        return true;
    }}

    bool guest_write_u8(std::uint32_t va, std::uint8_t value) noexcept {{
        if (!is_va_writable(va, sizeof(std::uint8_t))) {{
            return false;
        }}
        void* ptr = guest_va_to_host_ptr(va, sizeof(std::uint8_t));
        if (ptr == nullptr) {{
            return false;
        }}
        std::memcpy(ptr, &value, sizeof(std::uint8_t));
        return true;
    }}

    bool guest_write_u16(std::uint32_t va, std::uint16_t value) noexcept {{
        if (!is_va_writable(va, sizeof(std::uint16_t))) {{
            return false;
        }}
        void* ptr = guest_va_to_host_ptr(va, sizeof(std::uint16_t));
        if (ptr == nullptr) {{
            return false;
        }}
        std::memcpy(ptr, &value, sizeof(std::uint16_t));
        return true;
    }}

    bool guest_write_u32(std::uint32_t va, std::uint32_t value) noexcept {{
        if (!is_va_writable(va, sizeof(std::uint32_t))) {{
            return false;
        }}
        void* ptr = guest_va_to_host_ptr(va, sizeof(std::uint32_t));
        if (ptr == nullptr) {{
            return false;
        }}
        std::memcpy(ptr, &value, sizeof(std::uint32_t));
        return true;
    }}

    void register_crt_c_initializer(std::uint32_t guest_va, CrtCInitFn fn) {{
        xi_registry_[guest_va] = fn;
    }}

    void register_crt_cpp_initializer(std::uint32_t guest_va, CrtCppInitFn fn) {{
        xc_registry_[guest_va] = fn;
    }}

    BridgeError run_crt_initializers(
        CrtInitSummary* summary_out = nullptr,
        bool strict_missing = true) const {{
        CrtInitSummary summary;
        if (!loaded_) {{
            if (summary_out != nullptr) {{
                *summary_out = summary;
            }}
            return BridgeError::NotLoaded;
        }}

        // Phase 1: C initializers (__xi_a..__xi_z) in exact ascending VA order.
        for (std::size_t r = 0; r < kCrtXiRangeCount; ++r) {{
            const CrtTableRangeSpec& range = kCrtXiRanges[r];
            for (std::uint32_t slot_va = range.start_va; slot_va < range.end_va; slot_va += 4u) {{
                std::uint32_t target_va = 0u;
                if (!guest_read_u32(slot_va, target_va)) {{
                    summary.failed_va = slot_va;
                    if (summary_out != nullptr) {{
                        *summary_out = summary;
                    }}
                    return BridgeError::SectionBoundsInvalid;
                }}
                if (target_va == 0u) {{
                    ++summary.skipped_null_slots;
                    continue;
                }}
                const auto it = xi_registry_.find(target_va);
                if (it == xi_registry_.end() || it->second == nullptr) {{
                    ++summary.unregistered_slots;
                    if (strict_missing) {{
                        summary.failed_va = target_va;
                        if (summary_out != nullptr) {{
                            *summary_out = summary;
                        }}
                        return BridgeError::CrtInitializerMissing;
                    }}
                    continue;
                }}
                const std::int32_t rc = it->second();
                ++summary.xi_dispatched;
                if (rc != 0) {{
                    summary.first_xi_error = rc;
                    summary.failed_va = target_va;
                    if (summary_out != nullptr) {{
                        *summary_out = summary;
                    }}
                    return BridgeError::CrtCInitializerFailed;
                }}
            }}
        }}

        // Phase 2: C++ initializers (__xc_a..__xc_z) in exact ascending VA order.
        for (std::size_t r = 0; r < kCrtXcRangeCount; ++r) {{
            const CrtTableRangeSpec& range = kCrtXcRanges[r];
            for (std::uint32_t slot_va = range.start_va; slot_va < range.end_va; slot_va += 4u) {{
                std::uint32_t target_va = 0u;
                if (!guest_read_u32(slot_va, target_va)) {{
                    summary.failed_va = slot_va;
                    if (summary_out != nullptr) {{
                        *summary_out = summary;
                    }}
                    return BridgeError::SectionBoundsInvalid;
                }}
                if (target_va == 0u) {{
                    ++summary.skipped_null_slots;
                    continue;
                }}
                const auto it = xc_registry_.find(target_va);
                if (it == xc_registry_.end() || it->second == nullptr) {{
                    ++summary.unregistered_slots;
                    if (strict_missing) {{
                        summary.failed_va = target_va;
                        if (summary_out != nullptr) {{
                            *summary_out = summary;
                        }}
                        return BridgeError::CrtInitializerMissing;
                    }}
                    continue;
                }}
                it->second();
                ++summary.xc_dispatched;
            }}
        }}

        if (summary_out != nullptr) {{
            *summary_out = summary;
        }}
        return BridgeError::Ok;
    }}

private:
    std::uint8_t* arena_base_ = nullptr;
    std::size_t arena_size_ = 0;
    bool loaded_ = false;
    std::unordered_map<std::uint32_t, CrtCInitFn> xi_registry_;
    std::unordered_map<std::uint32_t, CrtCppInitFn> xc_registry_;
}};

}}  // namespace win2win::pe_bridge
"""


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Parse a PE32 binary into a clean-room win2win.pe-image-layout.v1 "
            "JSON descriptor and optionally emit win2win_pe_image_bridge.hpp."
        )
    )
    parser.add_argument(
        "--pe",
        required=True,
        help="Path to the target PE32 executable.",
    )
    parser.add_argument(
        "--out",
        help="Output path for the win2win.pe-image-layout.v1 JSON metadata descriptor.",
    )
    parser.add_argument(
        "--emit-header",
        help="Optional output path for the generated C++20 win2win_pe_image_bridge.hpp header.",
    )
    parser.add_argument(
        "--xi-range",
        action="append",
        default=[],
        help="CRT C initializer table VA range (START:END or START..END), repeatable.",
    )
    parser.add_argument(
        "--xc-range",
        action="append",
        default=[],
        help="CRT C++ initializer table VA range (START:END or START..END), repeatable.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    layout = extract_pe_image_layout(
        args.pe,
        xi_range_specs=args.xi_range,
        xc_range_specs=args.xc_range,
    )
    payload = layout_to_json_dict(layout)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(payload, indent=2))

    if args.emit_header:
        header_path = Path(args.emit_header)
        header_path.parent.mkdir(parents=True, exist_ok=True)
        header_path.write_text(emit_cpp_header(layout), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
