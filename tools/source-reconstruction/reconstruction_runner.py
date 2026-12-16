"""Shared x86 emulation, Win32 fixture build, and receipt helpers for reconstruction."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pefile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, Uc
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from compare_bytes import link_symbols
from export_call_chain import read_relocations
from export_leaf import read_code

HERE = Path(__file__).resolve().parent
GRAPH_FILES = (
    "edges.u32le",
    "graph-manifest.json",
    "ingress-provenance.u32le",
    "ingress.u32le",
    "pcs.u32le",
    "switches.u32le",
)
REG_MAP = {
    "eax": UC_X86_REG_EAX,
    "ebx": UC_X86_REG_EBX,
    "ecx": UC_X86_REG_ECX,
    "edx": UC_X86_REG_EDX,
    "esi": UC_X86_REG_ESI,
    "edi": UC_X86_REG_EDI,
    "ebp": UC_X86_REG_EBP,
    "esp": UC_X86_REG_ESP,
    "eip": UC_X86_REG_EIP,
    "eflags": UC_X86_REG_EFLAGS,
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def report(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def relocations(pe: pefile.PE, bounds: list[tuple[int, int]] | tuple[tuple[int, int], ...]) -> list[dict]:
    base = pe.OPTIONAL_HEADER.ImageBase
    return [
        {"va": rva + base, "type": kind}
        for rva, kind in read_relocations(pe)
        if any(begin <= rva + base < end for begin, end in bounds)
    ]


def resolve_iat(pe: pefile.PE) -> dict[int, str]:
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    table: dict[int, str] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
        dll = entry.dll.decode("ascii", errors="replace")
        for imp in entry.imports:
            name = imp.name.decode("ascii", errors="replace") if imp.name else f"#{imp.ordinal}"
            table[imp.address] = f"{dll}!{name}"
    return table


def verify_graph_pins(graph_dir: Path, pins: dict[str, str]) -> None:
    require(set(pins) == set(GRAPH_FILES), "expected all six graph pins")
    for name, expected in pins.items():
        actual = digest((graph_dir / name).read_bytes())
        require(actual == expected, f"graph pin changed: {name}")


def run_python(script: str | Path, *args: object, timeout: int = 120) -> None:
    script_path = Path(script)
    if not script_path.is_absolute():
        script_path = HERE / script_path
    subprocess.run(
        [sys.executable, "-B", str(script_path), *(str(a) for a in args)],
        check=True,
        timeout=timeout,
    )


def build_win32_fixture(
    sources: list[Path] | tuple[Path, ...],
    exe: Path,
    *,
    entry_symbol: str | None = "fixture_start",
    deterministic: bool = True,
    extra_args: tuple[str, ...] = (),
) -> None:
    cmd: list[object] = [*sources, "--out", exe, "--map"]
    if deterministic:
        cmd.append("--deterministic")
    if entry_symbol is not None:
        cmd.extend(("--entry-symbol", entry_symbol))
    cmd.extend(extra_args)
    run_python("build_win32.py", *cmd)


def copy_files(src_dir: Path, dst_dir: Path, names: tuple[str, ...] | list[str]) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copyfile(src_dir / name, dst_dir / name)


def linked_body(
    executable: Path,
    pe: pefile.PE,
    symbol_name: str,
    *,
    entry_symbol: str = "_fixture_start",
) -> tuple[int, bytes, dict[str, int]]:
    symbols = link_symbols(executable.with_suffix(".map"))
    aep = pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    require(
        symbols.get(entry_symbol) == aep,
        f"fixture does not use expected PE entry point {entry_symbol}",
    )
    require(symbol_name in symbols, f"missing linked symbol {symbol_name}")
    entry = symbols[symbol_name]
    end = min(address for address in symbols.values() if address > entry)
    body = read_code(pe, entry, end - entry, exact=True).rstrip(b"\xcc")
    return entry, body, symbols


def write_whole_pe_report(
    out_path: Path,
    original_image: bytes,
    fixture_image: bytes,
    *,
    scope: str = "BFBC2 image and authored startup fixture",
    extra: dict | None = None,
) -> None:
    payload = {
        "original_sha256": digest(original_image),
        "fixture_sha256": digest(fixture_image),
        "exact": original_image == fixture_image,
        "scope": scope,
    }
    if extra:
        payload.update(extra)
    report(out_path, payload)


def run_native_u32_launches(
    exe: Path,
    expected_scenarios: list[list[int]],
    *,
    launches: int = 10,
    timeout: int = 15,
) -> tuple[list[list[list[int]]], int | None]:
    width = len(expected_scenarios[0])
    byte_width = width * 4
    expected_bytes = byte_width * len(expected_scenarios)
    observations: list[list[list[int]]] = []
    for _ in range(launches):
        raw = subprocess.check_output([str(exe)], timeout=timeout)
        require(
            len(raw) == expected_bytes,
            f"native fixture emitted {len(raw)} bytes, expected {expected_bytes}",
        )
        observations.append(
            [
                list(struct.unpack(f"<{width}I", raw[i : i + byte_width]))
                for i in range(0, len(raw), byte_width)
            ]
        )
    wrong = next(
        (idx for idx, sample in enumerate(observations) if sample != expected_scenarios),
        None,
    )
    return observations, wrong


class X86Emulator:
    """Bounded 32-bit Unicorn x86 emulator with page-aligned memory management."""

    def __init__(self) -> None:
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self._mapped: set[int] = set()

    def ensure_mapped(self, address: int, size: int) -> None:
        if size <= 0:
            return
        start = address & -4096
        end = ((address + size - 1) & -4096) + 4096
        for page in range(start, end, 4096):
            if page not in self._mapped:
                self.uc.mem_map(page, 4096)
                self._mapped.add(page)

    def install(self, address: int, data: bytes) -> None:
        raw = bytes(data)
        self.ensure_mapped(address, len(raw))
        self.uc.mem_write(address, raw)

    def install_code(self, pe: pefile.PE, address: int, size: int) -> bytes:
        raw = read_code(pe, address, size, exact=True)
        self.install(address, raw)
        return raw

    def read_bytes(self, address: int, size: int) -> bytes:
        return bytes(self.uc.mem_read(address, size))

    def read_u8(self, address: int) -> int:
        return self.uc.mem_read(address, 1)[0]

    def read_u32(self, address: int, count: int = 1):
        values = struct.unpack(f"<{count}I", self.uc.mem_read(address, count * 4))
        return values[0] if count == 1 else values

    def write_u32(self, address: int, value: int) -> None:
        self.install(address, struct.pack("<I", value & 0xFFFFFFFF))

    def write_int(self, address: int, value: int, width: int = 4) -> None:
        self.install(address, (value & ((1 << (width * 8)) - 1)).to_bytes(width, "little"))

    def reg(self, name: str) -> int:
        return self.uc.reg_read(REG_MAP[name])

    def set_reg(self, name: str, value: int) -> None:
        self.uc.reg_write(REG_MAP[name], value & 0xFFFFFFFF)

    def install_stub(self, stub_va: int, iat_va: int | None = None, stdcall_bytes: int = 0) -> None:
        code = b"\xc3" if stdcall_bytes == 0 else struct.pack("<BH", 0xC2, stdcall_bytes)
        self.install(stub_va, code)
        if iat_va is not None:
            self.write_u32(iat_va, stub_va)

    def add_code_hook(self, callback):
        return self.uc.hook_add(UC_HOOK_CODE, callback)

    def call(
        self,
        entry: int,
        stack: int,
        sentinel: int,
        *,
        args: tuple[int, ...] = (),
        ecx: int | None = None,
        count: int = 1024,
        expected_cleanup: int = 4,
    ) -> int:
        self.ensure_mapped(stack - 256, 512)
        self.write_u32(stack, sentinel)
        for index, arg in enumerate(args):
            self.write_u32(stack + 4 * (index + 1), arg)
        self.set_reg("esp", stack)
        if ecx is not None:
            self.set_reg("ecx", ecx)
        self.uc.emu_start(entry, sentinel, count=count)
        exit_pc = self.reg("eip")
        if exit_pc != sentinel or self.reg("esp") != stack + expected_cleanup:
            raise ValueError(
                f"{entry:#x}: exited at {exit_pc:#x} with esp={self.reg('esp'):#x} "
                f"(expected {sentinel:#x}, esp={stack + expected_cleanup:#x})"
            )
        return self.reg("eax")
