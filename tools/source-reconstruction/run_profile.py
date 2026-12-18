"""Data-driven reconstruction profile runner for Win32 behavioral verification.

Consumes a declarative `win2win.reconstruction-profile.v1` JSON profile plus
recovered C++ source files, verifies PE pins/imports/slots, emulates the
original x86 code across all scenarios, builds the native Win32 fixture, and
checks N fresh native launches against the original x86 observations.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys

import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_ESP

from compare_bytes import compare, link_symbols
from export_leaf import read_code
from reconstruction_runner import (
    X86Emulator,
    build_win32_fixture,
    digest,
    linked_body,
    relocations,
    report,
    require,
    resolve_iat,
    run_native_u32_launches,
    verify_graph_pins,
    write_whole_pe_report,
)

SCHEMA = "win2win.reconstruction-profile.v1"
STACK_TOP = 0x31003F00
RETURN_SENTINEL = 0x20001000
STUB_BASE = 0x20000000


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def verify_pe_bindings(pe: pefile.PE, profile: dict, graph_dir: Path | None) -> dict[str, bytes]:
    if graph_dir is not None and profile.get("graph_pins"):
        verify_graph_pins(graph_dir, profile["graph_pins"])

    base = pe.OPTIONAL_HEADER.ImageBase
    for slot in profile.get("ordered_slots", ()):
        slot_va = parse_int(slot["slot_va"])
        expected_target = parse_int(slot["target_va"])
        actual = struct.unpack("<I", pe.get_data(slot_va - base, 4))[0]
        require(
            actual == expected_target,
            f"slot {slot_va:#x} points to {actual:#x}, expected {expected_target:#x}",
        )

    if profile.get("imports"):
        iat = resolve_iat(pe)
        for name, spec in profile["imports"].items():
            iat_va = parse_int(spec["iat_va"])
            expected_sym = spec["symbol"]
            actual_sym = iat.get(iat_va)
            require(
                actual_sym == expected_sym,
                f"import {name} at {iat_va:#x} is {actual_sym!r}, expected {expected_sym!r}",
            )

    region_bytes: dict[str, bytes] = {}
    for name, spec in profile.get("regions", {}).items():
        start = parse_int(spec["start"])
        end = parse_int(spec["end"])
        raw = read_code(pe, start, end - start, exact=True)
        if "sha256" in spec:
            require(digest(raw) == spec["sha256"], f"region {name} bytes changed")
        region_bytes[name] = raw
    return region_bytes


def emulate_scenario(pe: pefile.PE, profile: dict, scenario: dict) -> list[int]:
    emu = X86Emulator()
    for spec in profile.get("regions", {}).values():
        start = parse_int(spec["start"])
        end = parse_int(spec["end"])
        emu.install_code(pe, start, end - start)

    base = pe.OPTIONAL_HEADER.ImageBase
    for spec in profile.get("data_regions", {}).values():
        start = parse_int(spec["start"])
        end = parse_int(spec["end"])
        emu.install(start, pe.get_data(start - base, end - start))

    globals_map: dict[str, tuple[int, int]] = {}
    for name, spec in profile.get("globals", {}).items():
        va = parse_int(spec["va"])
        width = int(spec.get("width", 4))
        default_val = parse_int(spec.get("initial", 0))
        val = parse_int(scenario.get("globals", {}).get(name, default_val))
        emu.write_int(va, val, width)
        globals_map[name] = (va, width)

    buffers_map: dict[str, tuple[int, int]] = {}
    for name, spec in profile.get("buffers", {}).items():
        va = parse_int(spec["va"])
        size = parse_int(spec["size"])
        fill = int(spec.get("fill", 0)) & 0xFF
        emu.install(va, bytes([fill]) * size)
        buffers_map[name] = (va, size)
    for patch in scenario.get("memory_writes", ()):
        va = parse_int(patch["va"])
        width = int(patch.get("width", 4))
        emu.write_int(va, parse_int(patch["value"]), width)

    trace: list[int] = []
    pending_cleanups: list[int] = []
    call_counts: dict[str, int] = {}
    stub_actions: dict[int, tuple[str, dict]] = {}

    next_stub = STUB_BASE
    for name, spec in profile.get("stubs", {}).items():
        stdcall = int(spec.get("stdcall_bytes", 0))
        code_hex = spec.get("code_hex")
        if "address" in spec:
            stub_va = parse_int(spec["address"])
            if code_hex:
                emu.install(stub_va, bytes.fromhex(code_hex))
            else:
                emu.install_stub(stub_va, None, stdcall)
        else:
            iat_va = parse_int(profile["imports"][spec["import"]]["iat_va"])
            stub_va = next_stub
            next_stub += 16
            if code_hex:
                emu.install(stub_va, bytes.fromhex(code_hex))
                emu.write_u32(iat_va, stub_va)
            else:
                emu.install_stub(stub_va, iat_va, stdcall)
        call_counts[name] = 0
        stub_actions[stub_va] = (name, spec)

    rdtsc_spec = scenario.get("rdtsc", profile.get("rdtsc"))
    rdtsc_sites: set[int] = set()
    rdtsc_values: list[int] = []
    rdtsc_index = 0
    if rdtsc_spec:
        for site_raw in rdtsc_spec.get("sites", ()):
            site = parse_int(site_raw)
            require(emu.read_bytes(site, 2) == b"\x0f\x31", f"expected rdtsc at {site:#x}")
            rdtsc_sites.add(site)
        rdtsc_values = [parse_int(v) for v in rdtsc_spec.get("values", (0,))]

    scenario_stubs = scenario.get("stubs", {})

    def hook(machine, address, _size, _context):
        nonlocal rdtsc_index
        if address in rdtsc_sites:
            val = rdtsc_values[rdtsc_index] if rdtsc_index < len(rdtsc_values) else rdtsc_values[-1]
            rdtsc_index += 1
            machine.reg_write(UC_X86_REG_EAX, val & 0xFFFFFFFF)
            machine.reg_write(UC_X86_REG_EDX, (val >> 32) & 0xFFFFFFFF)
            machine.reg_write(UC_X86_REG_EIP, address + 2)
            return
        entry = stub_actions.get(address)
        if entry is None:
            return
        name, spec = entry
        idx = call_counts[name]
        call_counts[name] = idx + 1
        args_base = machine.reg_read(UC_X86_REG_ESP) + 4
        override = scenario_stubs.get(name, {})

        if "event_id" in spec:
            trace.append(parse_int(spec["event_id"]))
        for arg_index in spec.get("trace_args", ()):
            trace.append(emu.read_u32(args_base + 4 * int(arg_index)))

        if "register_cleanup_arg" in spec:
            cleanup_va = emu.read_u32(args_base + 4 * int(spec["register_cleanup_arg"]))
            pending_cleanups.append(cleanup_va)

        out_writes = override.get("out_u32", spec.get("out_u32"))
        if out_writes is not None:
            arg_idx = int(out_writes["arg_index"])
            out_ptr = emu.read_u32(args_base + 4 * arg_idx)
            values = out_writes["values"]
            val = parse_int(values[idx] if idx < len(values) else values[-1])
            emu.write_u32(out_ptr, val)

        out_writes64 = override.get("out_u64", spec.get("out_u64"))
        if out_writes64 is not None:
            arg_idx = int(out_writes64["arg_index"])
            out_ptr = emu.read_u32(args_base + 4 * arg_idx)
            values = out_writes64["values"]
            val = parse_int(values[idx] if idx < len(values) else values[-1])
            emu.install(out_ptr, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

        out_bytes = override.get("out_bytes", spec.get("out_bytes"))
        if out_bytes is not None:
            arg_idx = int(out_bytes["arg_index"])
            out_ptr = emu.read_u32(args_base + 4 * arg_idx)
            blobs = out_bytes["values"]
            blob_hex = blobs[idx] if idx < len(blobs) else blobs[-1]
            emu.install(out_ptr, bytes.fromhex(blob_hex))

        if spec.get("preserve_eax"):
            return
        if "returns" in override:
            seq = override["returns"]
            ret_val = parse_int(seq[idx] if idx < len(seq) else seq[-1])
        elif "return" in override:
            ret_val = parse_int(override["return"])
        elif "returns" in spec:
            seq = spec["returns"]
            ret_val = parse_int(seq[idx] if idx < len(seq) else seq[-1])
        else:
            ret_val = parse_int(spec.get("return", 0))
        machine.reg_write(UC_X86_REG_EAX, ret_val & 0xFFFFFFFF)

    emu.add_code_hook(hook)
    emu.install(STACK_TOP & -4096, bytes(4096))

    call_returns: list[int] = []
    for call_spec in scenario.get("calls", profile.get("calls", ())):
        entry = parse_int(call_spec["entry"])
        args = tuple(parse_int(a) for a in call_spec.get("args", ()))
        ecx = parse_int(call_spec["ecx"]) if "ecx" in call_spec else None
        cleanup = int(call_spec.get("expected_cleanup", 4))
        budget = int(call_spec.get("count", 4096))
        ret = emu.call(
            entry,
            STACK_TOP,
            RETURN_SENTINEL,
            args=args,
            ecx=ecx,
            count=budget,
            expected_cleanup=cleanup,
        )
        call_returns.append(ret)

    if scenario.get("run_registered_cleanups", profile.get("run_registered_cleanups", False)):
        for cleanup_va in reversed(pending_cleanups):
            emu.call(
                cleanup_va,
                STACK_TOP,
                RETURN_SENTINEL,
                count=int(profile.get("cleanup_budget", 4096)),
                expected_cleanup=4,
            )

    scalars: list[int] = []
    for item in profile["extract"]:
        kind = item["kind"]
        if kind == "global":
            va, width = globals_map[item["name"]]
            scalars.append(emu.read_u8(va) if width == 1 else emu.read_u32(va))
        elif kind == "buffer_u32":
            va, _ = buffers_map[item["name"]]
            offset = parse_int(item.get("offset", 0))
            count = int(item.get("count", 1))
            vals = emu.read_u32(va + offset, count)
            scalars.extend((vals,) if count == 1 else vals)
        elif kind == "call_count":
            scalars.append(call_counts[item["name"]])
        elif kind == "call_return":
            scalars.append(call_returns[int(item["index"])])
        elif kind == "cleanup_count":
            scalars.append(len(pending_cleanups))
        elif kind == "trace_padded":
            max_len = int(item["max_len"])
            require(len(trace) <= max_len, f"trace length {len(trace)} exceeds max_len {max_len}")
            scalars.append(len(trace))
            scalars.extend(trace)
            scalars.extend([0] * (max_len - len(trace)))
        else:
            raise ValueError(f"unsupported extract kind: {kind}")
    return scalars


def _merge_hook_ranges(addresses: set[int], gap: int = 16) -> list[tuple[int, int]]:
    """Merge sorted hook addresses within `gap` bytes into inclusive `(lo, hi)` ranges."""
    if not addresses:
        return []
    ordered = sorted(addresses)
    ranges: list[tuple[int, int]] = []
    lo = hi = ordered[0]
    for addr in ordered[1:]:
        if addr - hi <= gap:
            hi = addr
        else:
            ranges.append((lo, hi))
            lo = hi = addr
    ranges.append((lo, hi))
    return ranges


class UnicornSnapshotPool:
    """Reusable Unicorn emulator with lazy 4KB dirty-page snapshotting and context restore.

    Maps static PE code/rodata/data/buffer/stub regions ONCE for a profile, tracks
    all writable 4KB pages modified during each scenario via `UC_HOOK_MEM_WRITE`
    plus tracked Python-side writes, and restores ONLY dirty pages + clean CPU/SSE/FPU
    context between scenarios for bit-exact parity with fresh-`Uc` emulation.
    """

    def __init__(self, pe: pefile.PE, profile: dict) -> None:
        self.profile = profile
        self.emu = X86Emulator()
        self._initial_ctx = self.emu.uc.context_save()

        base = pe.OPTIONAL_HEADER.ImageBase

        # Collect all baseline (address, data) writes first so we can coalesce
        # contiguous 4KB pages into minimal `mem_map` spans (avoids O(N^2) RAM-block
        # overhead in Unicorn when a profile has hundreds of regions/stubs).
        baseline_writes: list[tuple[int, bytes]] = []
        pages_needed: set[int] = set()

        def _stage(addr: int, data: bytes | bytearray) -> None:
            raw = bytes(data)
            if not raw:
                return
            baseline_writes.append((addr, raw))
            s = addr & ~0xFFF
            e = ((addr + len(raw) - 1) & ~0xFFF) + 4096
            for p in range(s, e, 4096):
                pages_needed.add(p)

        for spec in profile.get("regions", {}).values():
            start = parse_int(spec["start"])
            end = parse_int(spec["end"])
            _stage(start, read_code(pe, start, end - start, exact=True))

        for spec in profile.get("data_regions", {}).values():
            start = parse_int(spec["start"])
            end = parse_int(spec["end"])
            _stage(start, pe.get_data(start - base, end - start))

        self.globals_map: dict[str, tuple[int, int, int]] = {}
        for name, spec in profile.get("globals", {}).items():
            va = parse_int(spec["va"])
            width = int(spec.get("width", 4))
            default_val = parse_int(spec.get("initial", 0))
            _stage(va, (default_val & ((1 << (width * 8)) - 1)).to_bytes(width, "little"))
            self.globals_map[name] = (va, width, default_val)

        self.buffers_map: dict[str, tuple[int, int]] = {}
        for name, spec in profile.get("buffers", {}).items():
            va = parse_int(spec["va"])
            size = parse_int(spec["size"])
            fill = int(spec.get("fill", 0)) & 0xFF
            _stage(va, bytes([fill]) * size)
            self.buffers_map[name] = (va, size)

        self.stub_names: list[str] = []
        self.stub_actions: dict[int, tuple[str, dict]] = {}
        next_stub = STUB_BASE
        for name, spec in profile.get("stubs", {}).items():
            stdcall = int(spec.get("stdcall_bytes", 0))
            code_hex = spec.get("code_hex")
            stub_bytes = (
                bytes.fromhex(code_hex)
                if code_hex
                else (b"\xc3" if stdcall == 0 else struct.pack("<BH", 0xC2, stdcall))
            )
            if "address" in spec:
                stub_va = parse_int(spec["address"])
                _stage(stub_va, stub_bytes)
            else:
                iat_va = parse_int(profile["imports"][spec["import"]]["iat_va"])
                stub_va = next_stub
                next_stub += 16
                _stage(stub_va, stub_bytes)
                _stage(iat_va, struct.pack("<I", stub_va & 0xFFFFFFFF))
            self.stub_names.append(name)
            self.stub_actions[stub_va] = (name, spec)

        stack_page = STACK_TOP & -4096
        _stage(stack_page, bytes(4096))
        for p in range((STACK_TOP - 256) & ~0xFFF, (((STACK_TOP + 255) & ~0xFFF) + 4096), 4096):
            pages_needed.add(p)

        # Map coalesced contiguous spans once
        if pages_needed:
            ordered_pages = sorted(pages_needed)
            span_lo = ordered_pages[0]
            span_hi = span_lo + 4096
            for p in ordered_pages[1:]:
                if p == span_hi:
                    span_hi += 4096
                else:
                    self.emu.uc.mem_map(span_lo, span_hi - span_lo)
                    span_lo = p
                    span_hi = p + 4096
            self.emu.uc.mem_map(span_lo, span_hi - span_lo)
            self.emu._mapped.update(ordered_pages)

        for addr, data in baseline_writes:
            self.emu.uc.mem_write(addr, data)

        self._baseline_mapped: frozenset[int] = frozenset(self.emu._mapped)
        self._baseline_pages: dict[int, bytes] = {}
        self._dirty_pages: set[int] = set()
        self._ephemeral_pages: set[int] = set()

        self.stats: dict[str, int] = {
            "scenarios_run": 0,
            "total_dirty_pages_restored": 0,
            "total_ephemeral_pages_unmapped": 0,
            "baseline_pages_cached": 0,
        }

        self._mem_write_hook = self.emu.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_mem_write)

    def _on_mem_write(self, uc, _access: int, address: int, size: int, _value: int, _user_data) -> None:
        first_page = address & ~0xFFF
        last_page = (address + (size if size > 0 else 1) - 1) & ~0xFFF
        p = first_page
        while p <= last_page:
            if p not in self._dirty_pages:
                if p in self._baseline_mapped and p not in self._baseline_pages:
                    self._baseline_pages[p] = bytes(uc.mem_read(p, 4096))
                self._dirty_pages.add(p)
            p += 4096

    def _ensure_mapped_tracked(self, address: int, size: int) -> None:
        if size <= 0:
            return
        start = address & -4096
        end = ((address + size - 1) & -4096) + 4096
        for page in range(start, end, 4096):
            if page not in self.emu._mapped:
                self.emu.uc.mem_map(page, 4096)
                self.emu._mapped.add(page)
                self._ephemeral_pages.add(page)

    def _mark_dirty_range(self, address: int, size: int) -> None:
        if size <= 0:
            return
        first_page = address & ~0xFFF
        last_page = (address + size - 1) & ~0xFFF
        p = first_page
        while p <= last_page:
            if p in self._baseline_mapped:
                if p not in self._baseline_pages:
                    self._baseline_pages[p] = bytes(self.emu.uc.mem_read(p, 4096))
                self._dirty_pages.add(p)
            p += 4096

    def _write_bytes(self, address: int, data: bytes) -> None:
        raw = bytes(data)
        self._ensure_mapped_tracked(address, len(raw))
        self._mark_dirty_range(address, len(raw))
        self.emu.uc.mem_write(address, raw)

    def _write_u32(self, address: int, value: int) -> None:
        self._write_bytes(address, struct.pack("<I", value & 0xFFFFFFFF))

    def _write_int(self, address: int, value: int, width: int = 4) -> None:
        self._write_bytes(address, (value & ((1 << (width * 8)) - 1)).to_bytes(width, "little"))

    def _call(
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
        self._ensure_mapped_tracked(stack - 256, 512)
        self._write_u32(stack, sentinel)
        for index, arg in enumerate(args):
            self._write_u32(stack + 4 * (index + 1), arg)
        self.emu.set_reg("esp", stack)
        if ecx is not None:
            self.emu.set_reg("ecx", ecx)
        self.emu.uc.emu_start(entry, sentinel, count=count)
        exit_pc = self.emu.reg("eip")
        if exit_pc != sentinel or self.emu.reg("esp") != stack + expected_cleanup:
            raise ValueError(
                f"{entry:#x}: exited at {exit_pc:#x} with esp={self.emu.reg('esp'):#x} "
                f"(expected {sentinel:#x}, esp={stack + expected_cleanup:#x})"
            )
        return self.emu.reg("eax")

    def reset(self) -> None:
        """Restore only dirty 4KB baseline pages, unmap ephemeral pages, and reset CPU state."""
        uc = self.emu.uc
        restored = 0
        for page in self._dirty_pages:
            baseline = self._baseline_pages.get(page)
            if baseline is not None:
                uc.mem_write(page, baseline)
                restored += 1
        unmapped = 0
        for page in self._ephemeral_pages:
            uc.mem_unmap(page, 4096)
            self.emu._mapped.discard(page)
            unmapped += 1
        self._dirty_pages.clear()
        self._ephemeral_pages.clear()
        uc.context_restore(self._initial_ctx)
        self.stats["total_dirty_pages_restored"] += restored
        self.stats["total_ephemeral_pages_unmapped"] += unmapped
        self.stats["baseline_pages_cached"] = len(self._baseline_pages)

    def emulate_scenario(self, scenario: dict) -> list[int]:
        profile = self.profile
        emu = self.emu

        # Apply scenario-specific global overrides
        scenario_globals = scenario.get("globals", {})
        for name, raw_val in scenario_globals.items():
            va, width, default_val = self.globals_map[name]
            val = parse_int(raw_val)
            if val != default_val:
                self._write_int(va, val, width)

        for patch in scenario.get("memory_writes", ()):
            va = parse_int(patch["va"])
            width = int(patch.get("width", 4))
            self._write_int(va, parse_int(patch["value"]), width)

        trace: list[int] = []
        pending_cleanups: list[int] = []
        call_counts: dict[str, int] = {name: 0 for name in self.stub_names}
        stub_actions = self.stub_actions

        rdtsc_spec = scenario.get("rdtsc", profile.get("rdtsc"))
        rdtsc_sites: set[int] = set()
        rdtsc_values: list[int] = []
        rdtsc_index = 0
        if rdtsc_spec:
            for site_raw in rdtsc_spec.get("sites", ()):
                site = parse_int(site_raw)
                require(emu.read_bytes(site, 2) == b"\x0f\x31", f"expected rdtsc at {site:#x}")
                rdtsc_sites.add(site)
            rdtsc_values = [parse_int(v) for v in rdtsc_spec.get("values", (0,))]

        scenario_stubs = scenario.get("stubs", {})

        def hook(machine, address, _size, _context):
            nonlocal rdtsc_index
            if address in rdtsc_sites:
                val = rdtsc_values[rdtsc_index] if rdtsc_index < len(rdtsc_values) else rdtsc_values[-1]
                rdtsc_index += 1
                machine.reg_write(UC_X86_REG_EAX, val & 0xFFFFFFFF)
                machine.reg_write(UC_X86_REG_EDX, (val >> 32) & 0xFFFFFFFF)
                machine.reg_write(UC_X86_REG_EIP, address + 2)
                return
            entry = stub_actions.get(address)
            if entry is None:
                return
            name, spec = entry
            idx = call_counts[name]
            call_counts[name] = idx + 1
            args_base = machine.reg_read(UC_X86_REG_ESP) + 4
            override = scenario_stubs.get(name, {})

            if "event_id" in spec:
                trace.append(parse_int(spec["event_id"]))
            for arg_index in spec.get("trace_args", ()):
                trace.append(emu.read_u32(args_base + 4 * int(arg_index)))

            if "register_cleanup_arg" in spec:
                cleanup_va = emu.read_u32(args_base + 4 * int(spec["register_cleanup_arg"]))
                pending_cleanups.append(cleanup_va)

            out_writes = override.get("out_u32", spec.get("out_u32"))
            if out_writes is not None:
                arg_idx = int(out_writes["arg_index"])
                out_ptr = emu.read_u32(args_base + 4 * arg_idx)
                values = out_writes["values"]
                val = parse_int(values[idx] if idx < len(values) else values[-1])
                self._write_u32(out_ptr, val)

            out_writes64 = override.get("out_u64", spec.get("out_u64"))
            if out_writes64 is not None:
                arg_idx = int(out_writes64["arg_index"])
                out_ptr = emu.read_u32(args_base + 4 * arg_idx)
                values = out_writes64["values"]
                val = parse_int(values[idx] if idx < len(values) else values[-1])
                self._write_bytes(out_ptr, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

            out_bytes = override.get("out_bytes", spec.get("out_bytes"))
            if out_bytes is not None:
                arg_idx = int(out_bytes["arg_index"])
                out_ptr = emu.read_u32(args_base + 4 * arg_idx)
                blobs = out_bytes["values"]
                blob_hex = blobs[idx] if idx < len(blobs) else blobs[-1]
                self._write_bytes(out_ptr, bytes.fromhex(blob_hex))

            if spec.get("preserve_eax"):
                return
            if "returns" in override:
                seq = override["returns"]
                ret_val = parse_int(seq[idx] if idx < len(seq) else seq[-1])
            elif "return" in override:
                ret_val = parse_int(override["return"])
            elif "returns" in spec:
                seq = spec["returns"]
                ret_val = parse_int(seq[idx] if idx < len(seq) else seq[-1])
            else:
                ret_val = parse_int(spec.get("return", 0))
            machine.reg_write(UC_X86_REG_EAX, ret_val & 0xFFFFFFFF)

        hook_handles: list[int] = []
        hook_addrs = rdtsc_sites | set(stub_actions.keys())
        if hook_addrs:
            merged = _merge_hook_ranges(hook_addrs, gap=16)
            if len(merged) <= 64:
                for lo, hi in merged:
                    hook_handles.append(emu.uc.hook_add(UC_HOOK_CODE, hook, begin=lo, end=hi))
            else:
                hook_handles.append(emu.uc.hook_add(UC_HOOK_CODE, hook, begin=merged[0][0], end=merged[-1][1]))

        try:
            call_returns: list[int] = []
            for call_spec in scenario.get("calls", profile.get("calls", ())):
                entry = parse_int(call_spec["entry"])
                args = tuple(parse_int(a) for a in call_spec.get("args", ()))
                ecx = parse_int(call_spec["ecx"]) if "ecx" in call_spec else None
                cleanup = int(call_spec.get("expected_cleanup", 4))
                budget = int(call_spec.get("count", 4096))
                ret = self._call(
                    entry,
                    STACK_TOP,
                    RETURN_SENTINEL,
                    args=args,
                    ecx=ecx,
                    count=budget,
                    expected_cleanup=cleanup,
                )
                call_returns.append(ret)

            if scenario.get("run_registered_cleanups", profile.get("run_registered_cleanups", False)):
                for cleanup_va in reversed(pending_cleanups):
                    self._call(
                        cleanup_va,
                        STACK_TOP,
                        RETURN_SENTINEL,
                        count=int(profile.get("cleanup_budget", 4096)),
                        expected_cleanup=4,
                    )

            scalars: list[int] = []
            for item in profile["extract"]:
                kind = item["kind"]
                if kind == "global":
                    va, width, _ = self.globals_map[item["name"]]
                    scalars.append(emu.read_u8(va) if width == 1 else emu.read_u32(va))
                elif kind == "buffer_u32":
                    va, _ = self.buffers_map[item["name"]]
                    offset = parse_int(item.get("offset", 0))
                    count = int(item.get("count", 1))
                    vals = emu.read_u32(va + offset, count)
                    scalars.extend((vals,) if count == 1 else vals)
                elif kind == "call_count":
                    scalars.append(call_counts[item["name"]])
                elif kind == "call_return":
                    scalars.append(call_returns[int(item["index"])])
                elif kind == "cleanup_count":
                    scalars.append(len(pending_cleanups))
                elif kind == "trace_padded":
                    max_len = int(item["max_len"])
                    require(len(trace) <= max_len, f"trace length {len(trace)} exceeds max_len {max_len}")
                    scalars.append(len(trace))
                    scalars.extend(trace)
                    scalars.extend([0] * (max_len - len(trace)))
                else:
                    raise ValueError(f"unsupported extract kind: {kind}")
            self.stats["scenarios_run"] += 1
            return scalars
        finally:
            for handle in hook_handles:
                emu.uc.hook_del(handle)
            self.reset()


def emulate_profile(
    pe: pefile.PE,
    profile: dict,
    *,
    use_snapshot_pool: bool = True,
) -> list[list[int]]:
    """Emulate all scenarios in a profile, using `UnicornSnapshotPool` by default."""
    scenarios = profile["scenarios"]
    if not use_snapshot_pool:
        return [emulate_scenario(pe, profile, sc) for sc in scenarios]
    pool = UnicornSnapshotPool(pe, profile)
    return [pool.emulate_scenario(sc) for sc in scenarios]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--graph", type=Path)
    parser.add_argument("--launches", type=int, default=10)
    parser.add_argument("--emulate-only", action="store_true")
    parser.add_argument(
        "--no-snapshot-pool",
        action="store_true",
        help="Disable Unicorn dirty-page snapshot pooling (fresh Uc per scenario)",
    )
    args = parser.parse_args()

    profile_path = args.profile.resolve()
    profile_dir = profile_path.parent
    profile = json.loads(profile_path.read_bytes())
    require(profile.get("schema") == SCHEMA, f"expected schema {SCHEMA}")

    original_image = args.image.read_bytes()
    original_sha = digest(original_image)
    require(
        profile["image_sha256"] == original_sha,
        f"image SHA-256 mismatch: expected {profile['image_sha256']}, got {original_sha}",
    )

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    with pefile.PE(data=original_image, fast_load=True) as original:
        region_bytes = verify_pe_bindings(original, profile, args.graph)
        expected = emulate_profile(
            original,
            profile,
            use_snapshot_pool=not args.no_snapshot_pool,
        )

    if args.emulate_only:
        report(
            out / "emulation.json",
            {
                "schema": SCHEMA,
                "profile": profile["name"],
                "image_sha256": original_sha,
                "scenarios": expected,
            },
        )
        print(f"{profile['name']}: emulated {len(expected)} scenarios cleanly.")
        return

    exe = out / "fixture" / "fixture.exe"
    sources = [profile_dir / rel for rel in profile["build"]["sources"]]
    entry_symbol = profile["build"].get("entry_symbol", "fixture_start")
    build_win32_fixture(sources, exe, entry_symbol=entry_symbol, deterministic=True)

    fixture_image = exe.read_bytes()
    write_whole_pe_report(
        out / "whole-pe.json",
        original_image,
        fixture_image,
        scope=f"{profile['name']} profile fixture",
    )

    observations, wrong = run_native_u32_launches(exe, expected, launches=args.launches)
    report(
        out / "behavior.json",
        {
            "profile": profile["name"],
            "original": expected,
            "rebuilt": observations[wrong if wrong is not None else 0],
            "first_divergent_launch": wrong,
            "native_launches": len(observations),
            "scenario_count": len(expected),
            "all_matched": wrong is None,
        },
    )

    body_comparisons = []
    reloc_comparisons = {}
    with pefile.PE(data=original_image, fast_load=True) as original, pefile.PE(
        data=fixture_image, fast_load=True
    ) as rebuilt:
        entry_sym_map = "_" + entry_symbol if not entry_symbol.startswith("_") else entry_symbol
        for check in profile.get("linked_checks", ()):
            sym_va, rebuilt_body, _ = linked_body(
                exe, rebuilt, check["symbol"], entry_symbol=entry_sym_map
            )
            orig_region = profile["regions"][check["region"]]
            orig_start = parse_int(orig_region["start"])
            orig_end = parse_int(orig_region["end"])
            orig_body = region_bytes[check["region"]]
            body_comparisons.append(
                compare(orig_body, rebuilt_body, orig_start, sym_va, check["region"])
            )
            reloc_comparisons[check["region"]] = {
                "original": relocations(original, [(orig_start, orig_end)]),
                "rebuilt": relocations(rebuilt, [(sym_va, sym_va + len(rebuilt_body))]),
            }

    report(out / "bytes.json", body_comparisons)
    report(out / "relocations.json", reloc_comparisons)
    report(
        out / "profile-report.json",
        {
            "schema": "win2win.reconstruction-profile-report.v1",
            "profile": profile["name"],
            "profile_sha256": digest(profile_path.read_bytes()),
            "image_sha256": original_sha,
            "fixture_sha256": digest(fixture_image),
            "ordered_slots": profile.get("ordered_slots", []),
            "scenario_count": len(expected),
            "native_launches": len(observations),
            "behavior_matches": wrong is None,
        },
    )
    if wrong is not None:
        raise ValueError(
            f"{profile['name']}: behavior first diverged on native launch {wrong + 1}"
        )
    print(
        f"{profile['name']}: matched {len(expected)} scenarios across "
        f"{len(observations)} fresh native Win32 launches."
    )


if __name__ == "__main__":
    main()
