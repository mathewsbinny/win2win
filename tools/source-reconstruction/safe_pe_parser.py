"""Hardened pure-Python PE32 / PE32+ / Import / Export / MSVC RTTI parser.

Designed to safely parse untrusted, corrupt, or adversarially crafted PE files
without native C parser dependencies, infinite loops, OOMs, or integer overflows.
All structural or safety violations raise ``SafePEError``.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import struct
import sys
import time
from typing import Any

# Strict defensive limits (defaults)
MAX_FILE_SIZE = 512 * 1024 * 1024  # 512 MiB
MAX_SECTIONS = 96
MAX_IMPORTS = 65536
MAX_IMPORT_DLLS = 4096
MAX_EXPORTS = 65536
MAX_RTTI_DEPTH = 32
MAX_RTTI_LOCATORS = 65536
MAX_RTTI_BASE_CLASSES = 64
MAX_STRING_LEN = 4096

PE32_MAGIC = 0x10B
PE32PLUS_MAGIC = 0x20B

IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1

IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040

MAX_U32 = 0xFFFFFFFF
MAX_U64 = 0xFFFFFFFFFFFFFFFF

REPORT_SCHEMA = "win2win.safe-pe-summary.v1"


class SafePEError(ValueError):
    """Raised whenever an untrusted PE binary violates format or safety bounds."""


@dataclass(frozen=True)
class SafePELimits:
    max_file_size: int = MAX_FILE_SIZE
    max_sections: int = MAX_SECTIONS
    max_imports: int = MAX_IMPORTS
    max_import_dlls: int = MAX_IMPORT_DLLS
    max_exports: int = MAX_EXPORTS
    max_rtti_depth: int = MAX_RTTI_DEPTH
    max_rtti_locators: int = MAX_RTTI_LOCATORS
    max_rtti_base_classes: int = MAX_RTTI_BASE_CLASSES
    max_string_len: int = MAX_STRING_LEN


@dataclass(frozen=True)
class DataDirectory:
    index: int
    rva: int
    size: int


@dataclass(frozen=True)
class SectionHeader:
    name: str
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int

    @property
    def virtual_span(self) -> int:
        return self.virtual_size if self.virtual_size > 0 else self.size_of_raw_data


@dataclass(frozen=True)
class ImportSymbol:
    name: str | None
    ordinal: int | None
    hint: int | None
    thunk_rva: int


@dataclass(frozen=True)
class ImportDescriptor:
    dll_name: str
    original_first_thunk: int
    first_thunk: int
    symbols: tuple[ImportSymbol, ...]


@dataclass(frozen=True)
class ExportSymbol:
    ordinal: int
    name: str | None
    rva: int
    forwarder: str | None = None


@dataclass(frozen=True)
class ExportTable:
    dll_name: str
    ordinal_base: int
    num_functions: int
    num_names: int
    symbols: tuple[ExportSymbol, ...]


@dataclass(frozen=True)
class RTTIBaseClass:
    type_name: str
    type_descriptor_rva: int
    num_contained_bases: int
    mdisp: int
    pdisp: int
    vdisp: int
    attributes: int


@dataclass(frozen=True)
class RTTICompleteObjectLocator:
    rva: int
    signature: int
    offset: int
    cd_offset: int
    type_descriptor_rva: int
    class_descriptor_rva: int
    type_name: str
    hierarchy_attributes: int
    base_classes: tuple[RTTIBaseClass, ...] = field(default_factory=tuple)


class SafePE:
    """Hardened pure-Python PE32 / PE32+ image parser."""

    def __init__(
        self,
        data: bytes | bytearray | memoryview,
        *,
        limits: SafePELimits | None = None,
        source_path: str | None = None,
    ) -> None:
        self.limits = limits or SafePELimits()
        self.source_path = source_path

        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise SafePEError("PE input must be bytes-like")

        buf = bytes(data) if not isinstance(data, bytes) else data
        file_len = len(buf)
        if file_len == 0:
            raise SafePEError("Empty file")
        if file_len > self.limits.max_file_size:
            raise SafePEError(
                f"File size {file_len} exceeds MAX_FILE_SIZE ({self.limits.max_file_size})"
            )
        if file_len < 0x40:
            raise SafePEError(f"Truncated DOS header: {file_len} bytes < 64")

        self._data: bytes = buf
        self.file_size: int = file_len

        # 1. Validate DOS header & e_lfanew
        if buf[0:2] != b"MZ":
            raise SafePEError(f"Invalid DOS signature: {buf[0:2]!r} (expected b'MZ')")

        (e_lfanew,) = struct.unpack_from("<i", buf, 0x3C)
        if e_lfanew < 0x40:
            raise SafePEError(f"Invalid e_lfanew: {e_lfanew} (must be >= 0x40)")
        if e_lfanew + 24 > file_len:
            raise SafePEError(
                f"Out-of-bounds e_lfanew: 0x{e_lfanew:x} + 24 > file_size 0x{file_len:x}"
            )
        self.e_lfanew: int = e_lfanew

        # 2. Validate PE signature
        if buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise SafePEError(
                f"Invalid PE signature at 0x{e_lfanew:x}: {buf[e_lfanew : e_lfanew + 4]!r}"
            )

        # 3. Parse COFF File Header (20 bytes)
        (
            self.machine,
            self.number_of_sections,
            self.time_date_stamp,
            self.pointer_to_symbol_table,
            self.number_of_symbols,
            self.size_of_optional_header,
            self.characteristics,
        ) = struct.unpack_from("<HHIIIHH", buf, e_lfanew + 4)

        if self.number_of_sections > self.limits.max_sections:
            raise SafePEError(
                f"NumberOfSections {self.number_of_sections} exceeds MAX_SECTIONS ({self.limits.max_sections})"
            )

        opt_offset = e_lfanew + 24
        opt_end = opt_offset + self.size_of_optional_header
        if self.size_of_optional_header < 2 or opt_end > file_len:
            raise SafePEError(
                f"Invalid SizeOfOptionalHeader: {self.size_of_optional_header} "
                f"(opt_end=0x{opt_end:x}, file_size=0x{file_len:x})"
            )

        # 4. Parse Optional Header (PE32 or PE32+)
        (magic,) = struct.unpack_from("<H", buf, opt_offset)
        if magic == PE32_MAGIC:
            self.is_pe32_plus = False
            min_opt_size = 96
        elif magic == PE32PLUS_MAGIC:
            self.is_pe32_plus = True
            min_opt_size = 112
        else:
            raise SafePEError(
                f"Unsupported Optional Header magic: 0x{magic:04x} (expected 0x10b or 0x20b)"
            )

        if self.size_of_optional_header < min_opt_size:
            raise SafePEError(
                f"Truncated Optional Header: {self.size_of_optional_header} < {min_opt_size}"
            )
        self.magic: int = magic

        if not self.is_pe32_plus:
            (
                self.address_of_entry_point,
                self.base_of_code,
                self.base_of_data,
                self.image_base,
                self.section_alignment,
                self.file_alignment,
            ) = struct.unpack_from("<IIIIII", buf, opt_offset + 16)
            (
                self.size_of_image,
                self.size_of_headers,
                self.checksum,
                self.subsystem,
                self.dll_characteristics,
            ) = struct.unpack_from("<IIIHH", buf, opt_offset + 56)
            (self.number_of_rva_and_sizes,) = struct.unpack_from("<I", buf, opt_offset + 92)
            dd_offset = opt_offset + 96
        else:
            (
                self.address_of_entry_point,
                self.base_of_code,
                self.image_base,
                self.section_alignment,
                self.file_alignment,
            ) = struct.unpack_from("<IIQII", buf, opt_offset + 16)
            self.base_of_data = 0
            (
                self.size_of_image,
                self.size_of_headers,
                self.checksum,
                self.subsystem,
                self.dll_characteristics,
            ) = struct.unpack_from("<IIIHH", buf, opt_offset + 56)
            (self.number_of_rva_and_sizes,) = struct.unpack_from("<I", buf, opt_offset + 108)
            dd_offset = opt_offset + 112

        if self.number_of_rva_and_sizes > 64:
            raise SafePEError(
                f"Excessive NumberOfRvaAndSizes: {self.number_of_rva_and_sizes}"
            )
        dd_table_end = dd_offset + self.number_of_rva_and_sizes * 8
        if dd_table_end > opt_end:
            raise SafePEError(
                f"DataDirectory table exceeds Optional Header bounds "
                f"(end=0x{dd_table_end:x} > opt_end=0x{opt_end:x})"
            )

        dirs: list[DataDirectory] = []
        for idx in range(min(self.number_of_rva_and_sizes, 16)):
            rva, size = struct.unpack_from("<II", buf, dd_offset + idx * 8)
            if rva + size > MAX_U32:
                raise SafePEError(
                    f"DataDirectory[{idx}] RVA+Size integer overflow: 0x{rva:x} + 0x{size:x}"
                )
            dirs.append(DataDirectory(index=idx, rva=rva, size=size))
        self.data_directories: tuple[DataDirectory, ...] = tuple(dirs)

        # 5. Parse & validate Section Table
        sec_table_offset = opt_end
        sec_table_end = sec_table_offset + self.number_of_sections * 40
        if sec_table_end > file_len:
            raise SafePEError(
                f"Section table exceeds file bounds: 0x{sec_table_end:x} > 0x{file_len:x}"
            )

        sections: list[SectionHeader] = []
        for idx in range(self.number_of_sections):
            off = sec_table_offset + idx * 40
            raw_name, vsize, vaddr, raw_size, raw_ptr, _preloc, _plinenum, _nreloc, _nlinenum, chars = (
                struct.unpack_from("<8sIIIIIIHHI", buf, off)
            )
            name = raw_name.split(b"\x00", 1)[0].decode("latin-1")

            # Integer-overflow checks on virtual and raw extents
            if vaddr + vsize > MAX_U32:
                raise SafePEError(
                    f"Section {name!r} VirtualAddress+VirtualSize overflow: "
                    f"0x{vaddr:x} + 0x{vsize:x}"
                )
            span = vsize if vsize > 0 else raw_size
            if vaddr + span > MAX_U32:
                raise SafePEError(
                    f"Section {name!r} virtual span overflow: 0x{vaddr:x} + 0x{span:x}"
                )
            if raw_ptr + raw_size > MAX_U32:
                raise SafePEError(
                    f"Section {name!r} PointerToRawData+SizeOfRawData overflow: "
                    f"0x{raw_ptr:x} + 0x{raw_size:x}"
                )
            if raw_size > 0 and (raw_ptr + raw_size > file_len):
                raise SafePEError(
                    f"Section {name!r} raw data exceeds file size: "
                    f"0x{raw_ptr:x} + 0x{raw_size:x} > 0x{file_len:x}"
                )

            sections.append(
                SectionHeader(
                    name=name,
                    virtual_size=vsize,
                    virtual_address=vaddr,
                    size_of_raw_data=raw_size,
                    pointer_to_raw_data=raw_ptr,
                    characteristics=chars,
                )
            )

        # 6. Overlapping virtual-range detection
        non_empty = [
            (s.virtual_address, s.virtual_address + s.virtual_span, s.name)
            for s in sections
            if s.virtual_span > 0
        ]
        non_empty.sort(key=lambda item: (item[0], item[1]))
        for i in range(1, len(non_empty)):
            prev_start, prev_end, prev_name = non_empty[i - 1]
            curr_start, curr_end, curr_name = non_empty[i]
            if curr_start < prev_end:
                raise SafePEError(
                    f"Overlapping section virtual ranges: {prev_name!r} "
                    f"[0x{prev_start:x}, 0x{prev_end:x}) overlaps {curr_name!r} "
                    f"[0x{curr_start:x}, 0x{curr_end:x})"
                )

        self.sections: tuple[SectionHeader, ...] = tuple(sections)

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        limits: SafePELimits | None = None,
    ) -> SafePE:
        lim = limits or SafePELimits()
        p = Path(path)
        if not p.is_file():
            raise SafePEError(f"PE file does not exist: {p}")
        size = p.stat().st_size
        if size == 0:
            raise SafePEError(f"Empty file: {p}")
        if size > lim.max_file_size:
            raise SafePEError(
                f"File size {size} exceeds MAX_FILE_SIZE ({lim.max_file_size}): {p}"
            )
        return cls(p.read_bytes(), limits=lim, source_path=str(p))

    def data_directory(self, index: int) -> DataDirectory | None:
        if 0 <= index < len(self.data_directories):
            return self.data_directories[index]
        return None

    def rva_to_offset(self, rva: int) -> int | None:
        """Safely translate an RVA to a file offset, or return None if unmapped."""
        if rva < 0 or rva > MAX_U32:
            return None
        for sec in self.sections:
            span = sec.virtual_span
            if span == 0:
                continue
            if sec.virtual_address <= rva < sec.virtual_address + span:
                delta = rva - sec.virtual_address
                if sec.size_of_raw_data == 0 or delta >= sec.size_of_raw_data:
                    return None
                off = sec.pointer_to_raw_data + delta
                if 0 <= off < self.file_size:
                    return off
                return None
        if rva < self.size_of_headers and rva < self.file_size:
            return rva
        return None

    def va_to_rva(self, va: int) -> int | None:
        """Safely translate an image VA to an RVA."""
        if va < self.image_base:
            return None
        rva = va - self.image_base
        if rva > MAX_U32:
            return None
        return rva

    def va_to_offset(self, va: int) -> int | None:
        rva = self.va_to_rva(va)
        if rva is None:
            return None
        return self.rva_to_offset(rva)

    def read_bytes_at_offset(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.file_size:
            raise SafePEError(
                f"Out-of-bounds read at offset 0x{offset:x} (size={size}, file_size=0x{self.file_size:x})"
            )
        return self._data[offset : offset + size]

    def read_bytes_at_rva(self, rva: int, size: int) -> bytes:
        if size < 0:
            raise SafePEError(f"Negative read size: {size}")
        if rva < 0 or rva + size > MAX_U32:
            raise SafePEError(f"RVA read overflow: 0x{rva:x} + {size}")
        off = self.rva_to_offset(rva)
        if off is None or off + size > self.file_size:
            raise SafePEError(f"Unmapped or truncated RVA read: 0x{rva:x} (size={size})")
        return self._data[off : off + size]

    def read_u32_rva(self, rva: int) -> int:
        raw = self.read_bytes_at_rva(rva, 4)
        return struct.unpack("<I", raw)[0]

    def read_cstr(self, offset: int, *, max_len: int | None = None) -> str:
        """Safely read a NUL-terminated C string at file offset with length cap."""
        limit = self.limits.max_string_len if max_len is None else max_len
        if offset < 0 or offset >= self.file_size:
            raise SafePEError(f"C-string offset out of bounds: 0x{offset:x}")
        end_limit = min(self.file_size, offset + limit + 1)
        nul_pos = self._data.find(b"\x00", offset, end_limit)
        if nul_pos == -1:
            raise SafePEError(
                f"Unterminated or overlong C-string at offset 0x{offset:x} (limit={limit})"
            )
        return self._data[offset:nul_pos].decode("latin-1")

    def read_cstr_rva(self, rva: int, *, max_len: int | None = None) -> str:
        off = self.rva_to_offset(rva)
        if off is None:
            raise SafePEError(f"Unmapped C-string RVA: 0x{rva:x}")
        return self.read_cstr(off, max_len=max_len)

    # ------------------------------------------------------------------
    # Import Table
    # ------------------------------------------------------------------
    def parse_imports(self) -> list[ImportDescriptor]:
        dd = self.data_directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
        if dd is None or dd.rva == 0:
            return []

        desc_rva = dd.rva
        visited_desc_rvas: set[int] = set()
        descriptors: list[ImportDescriptor] = []
        total_symbols = 0

        thunk_size = 8 if self.is_pe32_plus else 4
        thunk_fmt = "<Q" if self.is_pe32_plus else "<I"
        ordinal_flag = 1 << 63 if self.is_pe32_plus else 1 << 31

        for _ in range(self.limits.max_import_dlls + 1):
            if desc_rva in visited_desc_rvas:
                raise SafePEError(f"Cyclic import descriptor at RVA 0x{desc_rva:x}")
            visited_desc_rvas.add(desc_rva)

            raw_desc = self.read_bytes_at_rva(desc_rva, 20)
            oft, _ts, _fwd, name_rva, ft = struct.unpack("<IIIII", raw_desc)
            if oft == 0 and _ts == 0 and _fwd == 0 and name_rva == 0 and ft == 0:
                break

            if len(descriptors) >= self.limits.max_import_dlls:
                raise SafePEError(
                    f"Import DLL count exceeds MAX_IMPORT_DLLS ({self.limits.max_import_dlls})"
                )

            dll_name = self.read_cstr_rva(name_rva)
            thunk_rva = oft if oft != 0 else ft
            symbols: list[ImportSymbol] = []

            if thunk_rva != 0:
                visited_thunks: set[int] = set()
                cur_rva = thunk_rva
                while True:
                    if cur_rva in visited_thunks:
                        raise SafePEError(f"Cyclic import thunk chain at RVA 0x{cur_rva:x}")
                    visited_thunks.add(cur_rva)

                    (thunk_val,) = struct.unpack(thunk_fmt, self.read_bytes_at_rva(cur_rva, thunk_size))
                    if thunk_val == 0:
                        break

                    total_symbols += 1
                    if total_symbols > self.limits.max_imports:
                        raise SafePEError(
                            f"Total imported symbols exceed MAX_IMPORTS ({self.limits.max_imports})"
                        )

                    if thunk_val & ordinal_flag:
                        symbols.append(
                            ImportSymbol(
                                name=None,
                                ordinal=int(thunk_val & 0xFFFF),
                                hint=None,
                                thunk_rva=cur_rva,
                            )
                        )
                    else:
                        if thunk_val > MAX_U32:
                            raise SafePEError(
                                f"Import-by-name RVA overflow: 0x{thunk_val:x}"
                            )
                        ibn_rva = int(thunk_val)
                        (hint,) = struct.unpack("<H", self.read_bytes_at_rva(ibn_rva, 2))
                        sym_name = self.read_cstr_rva(ibn_rva + 2)
                        symbols.append(
                            ImportSymbol(
                                name=sym_name,
                                ordinal=None,
                                hint=hint,
                                thunk_rva=cur_rva,
                            )
                        )

                    cur_rva += thunk_size
                    if cur_rva > MAX_U32:
                        raise SafePEError("Import thunk RVA wrapped 32-bit address space")

            descriptors.append(
                ImportDescriptor(
                    dll_name=dll_name,
                    original_first_thunk=oft,
                    first_thunk=ft,
                    symbols=tuple(symbols),
                )
            )
            desc_rva += 20
            if desc_rva > MAX_U32:
                raise SafePEError("Import descriptor RVA wrapped 32-bit address space")

        return descriptors

    # ------------------------------------------------------------------
    # Export Table
    # ------------------------------------------------------------------
    def parse_exports(self) -> ExportTable | None:
        dd = self.data_directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
        if dd is None or dd.rva == 0:
            return None

        raw_dir = self.read_bytes_at_rva(dd.rva, 40)
        (
            _chars,
            _ts,
            _maj,
            _min,
            name_rva,
            ordinal_base,
            num_functions,
            num_names,
            addr_funcs_rva,
            addr_names_rva,
            addr_ords_rva,
        ) = struct.unpack("<IIHHIIIIIII", raw_dir)

        if num_functions > self.limits.max_exports:
            raise SafePEError(
                f"Export NumberOfFunctions {num_functions} exceeds MAX_EXPORTS ({self.limits.max_exports})"
            )
        if num_names > self.limits.max_exports:
            raise SafePEError(
                f"Export NumberOfNames {num_names} exceeds MAX_EXPORTS ({self.limits.max_exports})"
            )

        dll_name = self.read_cstr_rva(name_rva) if name_rva != 0 else ""

        func_rvas: list[int] = []
        if num_functions > 0:
            raw_funcs = self.read_bytes_at_rva(addr_funcs_rva, num_functions * 4)
            func_rvas = list(struct.unpack(f"<{num_functions}I", raw_funcs))

        idx_to_name: dict[int, str] = {}
        if num_names > 0:
            raw_name_rvas = self.read_bytes_at_rva(addr_names_rva, num_names * 4)
            raw_ords = self.read_bytes_at_rva(addr_ords_rva, num_names * 2)
            name_rvas = struct.unpack(f"<{num_names}I", raw_name_rvas)
            ordinals = struct.unpack(f"<{num_names}H", raw_ords)
            for n_rva, ord_idx in zip(name_rvas, ordinals):
                if ord_idx >= num_functions:
                    raise SafePEError(
                        f"Export ordinal index {ord_idx} out of range (num_functions={num_functions})"
                    )
                idx_to_name[ord_idx] = self.read_cstr_rva(n_rva)

        exp_start = dd.rva
        exp_end = dd.rva + dd.size
        symbols: list[ExportSymbol] = []
        for idx, f_rva in enumerate(func_rvas):
            if f_rva == 0 and idx not in idx_to_name:
                continue
            forwarder: str | None = None
            if dd.size > 0 and exp_start <= f_rva < exp_end:
                forwarder = self.read_cstr_rva(f_rva)
            symbols.append(
                ExportSymbol(
                    ordinal=ordinal_base + idx,
                    name=idx_to_name.get(idx),
                    rva=f_rva,
                    forwarder=forwarder,
                )
            )

        return ExportTable(
            dll_name=dll_name,
            ordinal_base=ordinal_base,
            num_functions=num_functions,
            num_names=num_names,
            symbols=tuple(symbols),
        )

    # ------------------------------------------------------------------
    # MSVC RTTI Parser (PE32 absolute VAs & PE32+ image-relative RVAs)
    # ------------------------------------------------------------------
    def _rtti_ptr_to_rva(self, ptr_val: int, *, is_rva_encoded: bool) -> int | None:
        if ptr_val == 0:
            return None
        if is_rva_encoded:
            return ptr_val if self.rva_to_offset(ptr_val) is not None else None
        rva = self.va_to_rva(ptr_val)
        if rva is None or self.rva_to_offset(rva) is None:
            return None
        return rva

    def _read_type_descriptor_name(self, td_rva: int) -> str:
        name_offset_in_td = 16 if self.is_pe32_plus else 8
        return self.read_cstr_rva(td_rva + name_offset_in_td)

    def _walk_class_hierarchy(
        self,
        chd_rva: int,
        *,
        is_rva_encoded: bool,
        visited_chds: frozenset[int],
        depth: int,
        visit_budget: list[int],
    ) -> tuple[int, list[RTTIBaseClass]]:
        if depth > self.limits.max_rtti_depth:
            raise SafePEError(
                f"RTTI hierarchy depth exceeded MAX_RTTI_DEPTH ({self.limits.max_rtti_depth})"
            )
        if chd_rva in visited_chds:
            raise SafePEError(
                f"Cyclic RTTI ClassHierarchyDescriptor detected at RVA 0x{chd_rva:x}"
            )
        visit_budget[0] -= 1
        if visit_budget[0] < 0:
            raise SafePEError("RTTI hierarchy traversal budget exceeded")

        raw_chd = self.read_bytes_at_rva(chd_rva, 16)
        _sig, attrs, num_bases, bca_ptr = struct.unpack("<IIII", raw_chd)
        if num_bases > self.limits.max_rtti_base_classes:
            raise SafePEError(
                f"RTTI numBaseClasses {num_bases} exceeds cap ({self.limits.max_rtti_base_classes})"
            )

        if num_bases == 0:
            return attrs, []

        bca_rva = self._rtti_ptr_to_rva(bca_ptr, is_rva_encoded=is_rva_encoded)
        if bca_rva is None:
            raise SafePEError(
                f"Invalid RTTI BaseClassArray pointer 0x{bca_ptr:x} in CHD 0x{chd_rva:x}"
            )

        raw_bca = self.read_bytes_at_rva(bca_rva, num_bases * 4)
        bcd_ptrs = struct.unpack(f"<{num_bases}I", raw_bca)

        bases: list[RTTIBaseClass] = []
        visited_bcds: set[int] = set()
        next_stack = visited_chds | {chd_rva}
        for bcd_ptr in bcd_ptrs:
            bcd_rva = self._rtti_ptr_to_rva(bcd_ptr, is_rva_encoded=is_rva_encoded)
            if bcd_rva is None:
                raise SafePEError(
                    f"Invalid RTTI BaseClassDescriptor pointer 0x{bcd_ptr:x}"
                )
            if bcd_rva in visited_bcds:
                raise SafePEError(
                    f"Cyclic/duplicate RTTI BaseClassDescriptor at RVA 0x{bcd_rva:x}"
                )
            visited_bcds.add(bcd_rva)

            raw_bcd = self.read_bytes_at_rva(bcd_rva, 24)
            td_ptr, num_contained, mdisp, pdisp, vdisp, bcd_attrs = struct.unpack(
                "<IIiiiI", raw_bcd
            )
            td_rva = self._rtti_ptr_to_rva(td_ptr, is_rva_encoded=is_rva_encoded)
            if td_rva is None:
                raise SafePEError(
                    f"Invalid TypeDescriptor pointer 0x{td_ptr:x} in BCD 0x{bcd_rva:x}"
                )
            td_name = self._read_type_descriptor_name(td_rva)

            # MSVC BCD_HASPCHD (0x40) indicates a 7th dword (pClassDescriptor) is present
            if bcd_attrs & 0x40:
                sub_chd_ptr = self.read_u32_rva(bcd_rva + 24)
                if sub_chd_ptr != 0:
                    sub_chd_rva = self._rtti_ptr_to_rva(
                        sub_chd_ptr, is_rva_encoded=is_rva_encoded
                    )
                    if sub_chd_rva is None:
                        raise SafePEError(
                            f"Invalid nested ClassHierarchyDescriptor pointer 0x{sub_chd_ptr:x}"
                        )
                    if sub_chd_rva != chd_rva:
                        self._walk_class_hierarchy(
                            sub_chd_rva,
                            is_rva_encoded=is_rva_encoded,
                            visited_chds=next_stack,
                            depth=depth + 1,
                            visit_budget=visit_budget,
                        )

            bases.append(
                RTTIBaseClass(
                    type_name=td_name,
                    type_descriptor_rva=td_rva,
                    num_contained_bases=num_contained,
                    mdisp=mdisp,
                    pdisp=pdisp,
                    vdisp=vdisp,
                    attributes=bcd_attrs,
                )
            )

        return attrs, bases

    def parse_rtti_locator(self, rva: int) -> RTTICompleteObjectLocator:
        """Strictly parse a single MSVC RTTICompleteObjectLocator at ``rva``.

        Raises ``SafePEError`` on invalid pointers, cycles, depth overflow,
        or unterminated type names.
        """
        is_rva_encoded = self.is_pe32_plus
        loc_size = 24 if is_rva_encoded else 20
        raw_loc = self.read_bytes_at_rva(rva, loc_size)

        if is_rva_encoded:
            sig, offset, cd_offset, td_ptr, chd_ptr, self_rva = struct.unpack("<IIIIII", raw_loc)
            if sig != 1:
                raise SafePEError(f"Invalid PE32+ RTTI locator signature {sig} at RVA 0x{rva:x}")
            if self_rva != rva:
                raise SafePEError(
                    f"PE32+ RTTI locator pSelf mismatch: 0x{self_rva:x} != 0x{rva:x}"
                )
        else:
            sig, offset, cd_offset, td_ptr, chd_ptr = struct.unpack("<IIIII", raw_loc)
            if sig != 0:
                raise SafePEError(f"Invalid PE32 RTTI locator signature {sig} at RVA 0x{rva:x}")

        td_rva = self._rtti_ptr_to_rva(td_ptr, is_rva_encoded=is_rva_encoded)
        if td_rva is None:
            raise SafePEError(
                f"Invalid TypeDescriptor pointer 0x{td_ptr:x} in RTTI locator 0x{rva:x}"
            )
        chd_rva = self._rtti_ptr_to_rva(chd_ptr, is_rva_encoded=is_rva_encoded)
        if chd_rva is None:
            raise SafePEError(
                f"Invalid ClassHierarchyDescriptor pointer 0x{chd_ptr:x} in RTTI locator 0x{rva:x}"
            )

        type_name = self._read_type_descriptor_name(td_rva)
        chd_attrs, bases = self._walk_class_hierarchy(
            chd_rva,
            is_rva_encoded=is_rva_encoded,
            visited_chds=frozenset(),
            depth=0,
            visit_budget=[256],
        )

        return RTTICompleteObjectLocator(
            rva=rva,
            signature=sig,
            offset=offset,
            cd_offset=cd_offset,
            type_descriptor_rva=td_rva,
            class_descriptor_rva=chd_rva,
            type_name=type_name,
            hierarchy_attributes=chd_attrs,
            base_classes=tuple(bases),
        )

    def scan_rtti(self) -> list[RTTICompleteObjectLocator]:
        """Discover all valid MSVC RTTICompleteObjectLocator records safely.

        Scans data sections for MSVC ``.?A`` TypeDescriptor names, then finds
        read-only CompleteObjectLocator structures referencing them, using the
        strict cycle-safe walker on each candidate.
        """
        td_header_size = 16 if self.is_pe32_plus else 8
        is_rva_encoded = self.is_pe32_plus
        expected_sig = 1 if is_rva_encoded else 0

        # Step 1: Collect candidate TypeDescriptor reference keys (VA for PE32, RVA for PE32+)
        td_ref_to_rva: dict[int, int] = {}
        for sec in self.sections:
            if sec.size_of_raw_data == 0:
                continue
            sec_start = sec.pointer_to_raw_data
            sec_end = sec_start + sec.size_of_raw_data
            pos = sec_start
            while True:
                hit = self._data.find(b".?A", pos, sec_end)
                if hit == -1:
                    break
                pos = hit + 3
                td_file_off = hit - td_header_size
                if td_file_off < sec_start:
                    continue
                delta = td_file_off - sec_start
                if delta % 4 != 0:
                    continue
                td_rva = sec.virtual_address + delta
                # Quick sanity check that string terminates within MAX_STRING_LEN
                try:
                    name = self.read_cstr(hit, max_len=self.limits.max_string_len)
                except SafePEError:
                    continue
                if not name.endswith("@@"):
                    continue
                ref_key = td_rva if is_rva_encoded else (self.image_base + td_rva)
                if ref_key <= MAX_U32:
                    td_ref_to_rva[ref_key] = td_rva

        if not td_ref_to_rva:
            return []

        # Step 2: Scan initialized readable sections for CompleteObjectLocator candidates
        locators: list[RTTICompleteObjectLocator] = []
        seen_locator_rvas: set[int] = set()
        loc_size = 24 if is_rva_encoded else 20
        td_ref_set = set(td_ref_to_rva.keys())

        for sec in self.sections:
            if sec.size_of_raw_data < loc_size:
                continue
            # Prefer initialized data / readable sections (skip purely executable .text if not data)
            if not (sec.characteristics & IMAGE_SCN_MEM_READ):
                continue
            if sec.characteristics & IMAGE_SCN_MEM_WRITE:
                # CompleteObjectLocators live in read-only data (.rdata)
                continue

            sec_start = sec.pointer_to_raw_data
            usable_len = (sec.size_of_raw_data // 4) * 4
            if usable_len < loc_size:
                continue

            words = memoryview(self._data)[sec_start : sec_start + usable_len].cast("I")
            n_words = len(words)
            max_loc_words = n_words - (loc_size // 4)
            # pTypeDescriptor is at word index +3 inside RTTICompleteObjectLocator
            for i in range(3, max_loc_words + 4):
                w = words[i]
                if w not in td_ref_set:
                    continue
                loc_word = i - 3
                if words[loc_word] != expected_sig:
                    continue
                # Reasonable offset / cdOffset sanity check (< 16 MB)
                if words[loc_word + 1] > 0x01000000 or words[loc_word + 2] > 0x01000000:
                    continue
                loc_rva = sec.virtual_address + loc_word * 4
                if loc_rva in seen_locator_rvas:
                    continue
                if is_rva_encoded and words[loc_word + 5] != loc_rva:
                    continue
                try:
                    loc = self.parse_rtti_locator(loc_rva)
                except SafePEError:
                    continue
                seen_locator_rvas.add(loc_rva)
                locators.append(loc)
                if len(locators) >= self.limits.max_rtti_locators:
                    return locators

        return locators

    def summary(self, *, include_rtti: bool = True) -> dict[str, Any]:
        imports = self.parse_imports()
        exports = self.parse_exports()
        rtti = self.scan_rtti() if include_rtti else []
        return {
            "schema": REPORT_SCHEMA,
            "source_path": self.source_path,
            "file_size": self.file_size,
            "format": "PE32+" if self.is_pe32_plus else "PE32",
            "machine": f"0x{self.machine:04x}",
            "image_base": f"0x{self.image_base:x}",
            "entry_point_rva": f"0x{self.address_of_entry_point:x}",
            "section_count": len(self.sections),
            "sections": [
                {
                    "name": s.name,
                    "virtual_address": f"0x{s.virtual_address:x}",
                    "virtual_size": s.virtual_size,
                    "raw_ptr": f"0x{s.pointer_to_raw_data:x}",
                    "raw_size": s.size_of_raw_data,
                }
                for s in self.sections
            ],
            "import_dll_count": len(imports),
            "import_symbol_count": sum(len(d.symbols) for d in imports),
            "export_symbol_count": len(exports.symbols) if exports else 0,
            "rtti_locator_count": len(rtti),
            "rtti_unique_types": len({r.type_name for r in rtti}),
        }


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Hardened pure-Python PE32 / PE32+ / Import / Export / MSVC RTTI parser"
    )
    p.add_argument("pe_path", type=Path, help="Path to PE executable or DLL")
    p.add_argument("--no-rtti", action="store_true", help="Skip MSVC RTTI scan")
    p.add_argument("--json-out", type=Path, default=None, help="Optional JSON output file")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    t0 = time.perf_counter()
    try:
        pe = SafePE.from_file(args.pe_path)
        report = pe.summary(include_rtti=not args.no_rtti)
    except SafePEError as exc:
        err = {"schema": REPORT_SCHEMA, "ok": False, "error": str(exc)}
        print(json.dumps(err, indent=2))
        return 2

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    report["ok"] = True
    report["elapsed_ms"] = elapsed_ms

    text = json.dumps(report, indent=2)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
