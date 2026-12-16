"""Whole-function Unicorn differential tester for Win2Win.

Runs real x86 functions from a PE32 image side-by-side in Unicorn (QEMU x86
oracle) and a Win2Win lifted executable (--diff-function batch mode) on
identical randomized inputs, comparing GPRs, defined EFLAGS, XMM0..XMM7, and
dirty stack/scratch memory bytes bit-for-bit on return. Explicitly traced
stubs can also be compared by call order and input arguments.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
from typing import Any

try:
    from unicorn import (Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE,
                         UC_PROT_EXEC, UC_HOOK_MEM_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_READ_INVALID,
                         UC_HOOK_MEM_WRITE_INVALID, UC_HOOK_MEM_FETCH_INVALID,
                         UC_MEM_FETCH_PROT, UC_MEM_FETCH_UNMAPPED, UC_MEM_READ_PROT, UC_MEM_READ_UNMAPPED)
    from unicorn import x86_const as x86
except ImportError:
    Uc = None  # type: ignore[assignment]
    x86 = None  # type: ignore[assignment]

SENTINEL = 0xDEADF00D
STACK_BASE = 0x28000000
STACK_SIZE = 0x10000
STACK_INIT_ESP = STACK_BASE + 0x8000
SCRATCH_BASE = 0x29000000
SCRATCH_SIZE = 0x1000
SCRATCH_DUMP_LEN = 0x1000
GENERATED_ARENA_POLICY = 'win2win.diff-generated-arenas.v1'
GENERATED_ARENA_DIRECTIVE = 'generated-arenas-v1'
STACK_DUMP_BEFORE = 256
STACK_DUMP_AFTER = 256
STATUS_FLAGS_MASK = 0x8D5  # CF|PF|AF|ZF|SF|OF

GPR_NAMES = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
# Address, EAX result, words popped, and optional stack words to observe.
StubSpec = tuple[int, int, int] | tuple[int, int, int, int]
STUB_CALL_FIELDS = ('target', 'return_address', 'esp', 'ecx', 'edx', 'args')


def parse_stub(text: str) -> StubSpec:
    try:
        address, spec = text.split('=', 1)
        result, *counts = spec.split(':')
        if len(counts) > 2:
            raise ValueError
        fields = int(address, 0), int(result, 0)
        if any(not 0 <= word <= 0xffffffff for word in fields):
            raise ValueError
        words = [int(count, 0) for count in counts]
        if any(not 0 <= count <= 64 for count in words):
            raise ValueError
        if len(words) == 2:
            return (*fields, words[0], words[1])
        return (*fields, words[0] if words else 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            'expected ADDRESS=RETURN[:POP_WORDS[:CAPTURE_WORDS]] with word counts from 0 to 64') from exc


def parse_pe32_mapped(path: Path, rebase_to: int | None = None) -> tuple[int, int, bytes, list[int]]:
    """Return (image_base, image_size, mapped_bytes, page_prots) for a PE32 image.

    `page_prots` holds exact per-4KiB-page Unicorn R/W/X protection masks matching
    Win2Win's PE loader (combining permissions for sections sharing a page).
    """
    data = path.read_bytes()
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    num_sec = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_sz = struct.unpack_from('<H', data, pe_off + 20)[0]
    opt_off = pe_off + 24
    image_base = struct.unpack_from('<I', data, opt_off + 28)[0]
    image_size = struct.unpack_from('<I', data, opt_off + 56)[0]
    headers_size = struct.unpack_from('<I', data, opt_off + 60)[0]
    aligned_size = (image_size + 0xFFF) & ~0xFFF
    mapped = bytearray(aligned_size)
    mapped[:min(headers_size, len(data), len(mapped))] = data[:min(headers_size, len(data), len(mapped))]
    page_count = aligned_size // 0x1000
    page_prots = [0] * page_count
    prot_r = UC_PROT_READ if Uc is not None else 1
    prot_w = UC_PROT_WRITE if Uc is not None else 2
    prot_x = UC_PROT_EXEC if Uc is not None else 4
    for p in range(0, min(headers_size, aligned_size), 0x1000):
        page_prots[p // 0x1000] |= prot_r
    sec_off = opt_off + opt_sz
    for i in range(num_sec):
        o = sec_off + i * 40
        vsz, rva, rsz, roff = struct.unpack_from('<IIII', data, o + 8)
        chars = struct.unpack_from('<I', data, o + 36)[0]
        copy_len = min(rsz, len(data) - roff, len(mapped) - rva)
        if copy_len > 0:
            mapped[rva:rva + copy_len] = data[roff:roff + copy_len]
        span = max(vsz, rsz)
        if span > 0:
            access = (prot_r if (chars & 0x40000000) else 0) | \
                     (prot_w if (chars & 0x80000000) else 0) | \
                     (prot_x if (chars & 0x20000000) else 0)
            p_lo = rva // 0x1000
            p_hi = min(page_count - 1, (rva + span - 1) // 0x1000)
            for p in range(p_lo, p_hi + 1):
                page_prots[p] |= access

    target_base = rebase_to if rebase_to is not None else image_base
    if target_base != image_base:
        delta = (target_base - image_base) & 0xFFFFFFFF
        reloc_rva, reloc_sz = struct.unpack_from('<II', data, opt_off + 96 + 5 * 8)
        cursor = reloc_rva
        end = reloc_rva + reloc_sz
        while cursor + 8 <= end and cursor + 8 <= len(mapped):
            page_rva, blk_sz = struct.unpack_from('<II', mapped, cursor)
            if blk_sz < 8 or cursor + blk_sz > end:
                break
            for pos in range(cursor + 8, cursor + blk_sz, 2):
                entry = struct.unpack_from('<H', mapped, pos)[0]
                if (entry >> 12) == 3:
                    slot = page_rva + (entry & 0xFFF)
                    if slot + 4 <= len(mapped):
                        val = struct.unpack_from('<I', mapped, slot)[0]
                        struct.pack_into('<I', mapped, slot, (val + delta) & 0xFFFFFFFF)
            cursor += blk_sz
    return target_base, len(mapped), bytes(mapped), page_prots


EDGE_INTS = (0, 1, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x0000FFFF, 0x00010000, 0xDEADBEEF)
EDGE_FLOATS_F32 = (
    0x00000000,  # +0.0
    0x80000000,  # -0.0
    0x3F800000,  # +1.0
    0xBF800000,  # -1.0
    0x7F800000,  # +inf
    0xFF800000,  # -inf
    0x7FC00000,  # +qNaN
    0xFFC00000,  # -qNaN
    0x00000001,  # min subnormal
    0x7F7FFFFF,  # FLT_MAX
    0xFF7FFFFF,  # -FLT_MAX
)


def build_vector(rng: random.Random, entry: int, budget: int, pointer_mode: bool,
                 edge_mode: bool = False) -> dict[str, Any]:
    """Generate one deterministic randomized or edge-case input vector."""
    if edge_mode:
        regs = [rng.choice(EDGE_INTS) for _ in range(8)]
    else:
        regs = [rng.getrandbits(32) for _ in range(8)]
    regs[4] = STACK_INIT_ESP  # esp
    regs[5] = STACK_INIT_ESP + 0x100  # ebp
    if pointer_mode:
        # Point ecx/esi/edi to distinct scratch buffers so __thiscall / struct helpers run cleanly
        regs[1] = SCRATCH_BASE + 0x000  # ecx (this)
        regs[6] = SCRATCH_BASE + 0x100  # esi
        regs[7] = SCRATCH_BASE + 0x200  # edi
    flags = 0x202 | (rng.getrandbits(12) & STATUS_FLAGS_MASK)
    mxcsr = 0x1F80
    if edge_mode:
        xmms = [
            struct.pack('<4I', *(rng.choice(EDGE_FLOATS_F32) for _ in range(4)))
            for _ in range(8)
        ]
    else:
        xmms = [rng.randbytes(16) for _ in range(8)]

    # Build stack window [STACK_INIT_ESP - STACK_DUMP_BEFORE .. STACK_INIT_ESP + STACK_DUMP_AFTER]
    stack_buf = bytearray(rng.randbytes(STACK_DUMP_BEFORE + STACK_DUMP_AFTER))
    # Place return sentinel at [esp]
    struct.pack_into('<I', stack_buf, STACK_DUMP_BEFORE, SENTINEL)
    if pointer_mode:
        # Seed arg0..arg3 with valid scratch pointers or small ints
        struct.pack_into('<I', stack_buf, STACK_DUMP_BEFORE + 4, SCRATCH_BASE + 0x200)
        struct.pack_into('<I', stack_buf, STACK_DUMP_BEFORE + 8, SCRATCH_BASE + 0x300)
        struct.pack_into('<I', stack_buf, STACK_DUMP_BEFORE + 12, rng.randint(0, 16))
        struct.pack_into('<I', stack_buf, STACK_DUMP_BEFORE + 16, rng.randint(0, 16))
    elif edge_mode:
        # Populate stack args with adversarial edge floats/ints for x87/SSE/math functions
        for arg_i in range(6):
            pool = EDGE_FLOATS_F32 if (arg_i % 2 == 0) else EDGE_INTS
            struct.pack_into('<I', stack_buf, STACK_DUMP_BEFORE + 4 + arg_i * 4, rng.choice(pool))
    if edge_mode:
        sbuf = bytearray(SCRATCH_DUMP_LEN)
        for off in range(0, SCRATCH_DUMP_LEN, 4):
            pool = EDGE_FLOATS_F32 if ((off // 4) % 2 == 0) else EDGE_INTS
            struct.pack_into('<I', sbuf, off, rng.choice(pool))
        scratch_buf = bytes(sbuf)
    else:
        scratch_buf = rng.randbytes(SCRATCH_DUMP_LEN)

    return {
        'entry': entry,
        'sentinel': SENTINEL,
        'budget': budget,
        'regs': regs,
        'flags': flags,
        'mxcsr': mxcsr,
        'xmm': xmms,
        'mem': [
            (STACK_INIT_ESP - STACK_DUMP_BEFORE, bytes(stack_buf)),
            (SCRATCH_BASE, scratch_buf),
        ],
        'dumps': [
            (STACK_INIT_ESP - STACK_DUMP_BEFORE, STACK_DUMP_BEFORE + STACK_DUMP_AFTER),
            (SCRATCH_BASE, SCRATCH_DUMP_LEN),
        ],
    }


class UnicornOracle:
    """Reusable Unicorn x86-32 oracle with mapped PE image(s) + scratch arenas."""

    def __init__(self, images: list[tuple[int, int, bytes, list[int]]], *,
                 track_memory_faults: bool = False, normalize_generated_arenas: bool = False) -> None:
        if Uc is None:
            raise RuntimeError('unicorn package is not installed; run: pip install unicorn')
        self.mu = Uc(UC_ARCH_X86, UC_MODE_32)
        self.images = images
        self._dirty_image_pages: set[tuple[int, int]] = set()
        self._image_ranges: list[tuple[int, int, int]] = []
        for idx, (base, size, mapped, page_prots) in enumerate(images):
            self.mu.mem_map(base, size, UC_PROT_ALL)
            self.mu.mem_write(base, mapped)
            # Apply real per-page R/W/X PE section permissions (grouped into contiguous runs)
            run_start = 0
            while run_start < len(page_prots):
                prot = page_prots[run_start]
                run_end = run_start + 1
                while run_end < len(page_prots) and page_prots[run_end] == prot:
                    run_end += 1
                self.mu.mem_protect(base + run_start * 0x1000, (run_end - run_start) * 0x1000, prot)
                run_start = run_end
            self._image_ranges.append((idx, base, base + size))
        self.mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.mem_map(SCRATCH_BASE, SCRATCH_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self._arena_resets = ()
        if normalize_generated_arenas:
            self._arena_resets = ((STACK_BASE, bytes(STACK_SIZE)), (SCRATCH_BASE, bytes(SCRATCH_SIZE)))

        def _on_mem_write(_uc: Any, _access: int, address: int, size: int, _value: int, _user: Any) -> None:
            lo_page = address & ~0xFFF
            hi_page = (address + max(size, 1) - 1) & ~0xFFF
            for idx, lo, hi in self._image_ranges:
                if lo <= address < hi:
                    p = lo_page
                    while p <= hi_page and p < hi:
                        self._dirty_image_pages.add((idx, p))
                        p += 0x1000
                    break

        self._active_stubs: dict[int, StubSpec] = {}
        self._stub_calls: list[dict[str, Any]] = []
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_mem_write)
        self._memory_fault: dict[str, Any] = {}
        if track_memory_faults:
            self.mu.hook_add(UC_HOOK_MEM_READ_INVALID | UC_HOOK_MEM_WRITE_INVALID |
                             UC_HOOK_MEM_FETCH_INVALID, self._on_memory_fault)

        def _on_code(uc: Any, address: int, _size: int, _user: Any) -> None:
            stub = self._active_stubs.get(address)
            if stub is None:
                return
            _, ret_val, pop_words, *capture = stub
            esp = int(uc.reg_read(x86.UC_X86_REG_ESP)) & 0xFFFFFFFF
            ret_addr = struct.unpack('<I', uc.mem_read(esp, 4))[0]
            if capture:
                words = [
                    struct.unpack('<I', uc.mem_read((esp + 4 + 4*i) & 0xffffffff, 4))[0]
                    for i in range(capture[0])
                ]
                self._stub_calls.append({
                    'target': address, 'return_address': ret_addr, 'esp': esp,
                    'ecx': int(uc.reg_read(x86.UC_X86_REG_ECX)) & 0xffffffff,
                    'edx': int(uc.reg_read(x86.UC_X86_REG_EDX)) & 0xffffffff,
                    'args': words,
                })
            uc.reg_write(x86.UC_X86_REG_EAX, ret_val & 0xFFFFFFFF)
            uc.reg_write(x86.UC_X86_REG_ESP, (esp + 4 + pop_words * 4) & 0xFFFFFFFF)
            uc.reg_write(x86.UC_X86_REG_EIP, ret_addr)

        self.mu.hook_add(UC_HOOK_CODE, _on_code)
        self._gpr_ids = (
            x86.UC_X86_REG_EAX, x86.UC_X86_REG_ECX, x86.UC_X86_REG_EDX, x86.UC_X86_REG_EBX,
            x86.UC_X86_REG_ESP, x86.UC_X86_REG_EBP, x86.UC_X86_REG_ESI, x86.UC_X86_REG_EDI,
        )
        self._xmm_ids = (
            x86.UC_X86_REG_XMM0, x86.UC_X86_REG_XMM1, x86.UC_X86_REG_XMM2, x86.UC_X86_REG_XMM3,
            x86.UC_X86_REG_XMM4, x86.UC_X86_REG_XMM5, x86.UC_X86_REG_XMM6, x86.UC_X86_REG_XMM7,
        )
        self._fp_ids = (
            x86.UC_X86_REG_FP0, x86.UC_X86_REG_FP1, x86.UC_X86_REG_FP2, x86.UC_X86_REG_FP3,
            x86.UC_X86_REG_FP4, x86.UC_X86_REG_FP5, x86.UC_X86_REG_FP6, x86.UC_X86_REG_FP7,
        )

    def _on_memory_fault(self, _uc: Any, access: int, address: int, _size: int,
                         _value: int, _user: Any) -> bool:
        if not self._memory_fault:
            if access in (UC_MEM_FETCH_PROT, UC_MEM_FETCH_UNMAPPED):
                fault_access = 'execute'
            elif access in (UC_MEM_READ_PROT, UC_MEM_READ_UNMAPPED):
                fault_access = 'read'
            else:
                fault_access = 'write'
            self._memory_fault = {
                'fault_kind': 'memory',
                'fault_address': address,
                'fault_access': fault_access,
            }
        return False

    def _restore_dirty_image_pages(self) -> None:
        if not self._dirty_image_pages:
            return
        for idx, page_va in self._dirty_image_pages:
            base, _size, mapped, _prots = self.images[idx]
            off = page_va - base
            self.mu.mem_write(page_va, mapped[off:off + 0x1000])
        self._dirty_image_pages.clear()

    def run_vector(self, vec: dict[str, Any]) -> dict[str, Any]:
        mu = self.mu
        self._restore_dirty_image_pages()
        self._memory_fault = {}
        self._active_stubs = {stub[0]: stub for stub in vec.get('stubs', [])}
        self._stub_calls = []
        for addr, zeroes in self._arena_resets:
            mu.mem_write(addr, zeroes)
        # Overlay the explicitly initialized bytes after any arena reset.
        for addr, raw in vec['mem']:
            mu.mem_write(addr, raw)
        for reg_id, val in zip(self._gpr_ids, vec['regs']):
            mu.reg_write(reg_id, val)
        mu.reg_write(x86.UC_X86_REG_EFLAGS, vec['flags'])
        mu.reg_write(x86.UC_X86_REG_MXCSR, vec['mxcsr'])
        mu.reg_write(x86.UC_X86_REG_FPCW, 0x037F)
        mu.reg_write(x86.UC_X86_REG_FPSW, 0)
        mu.reg_write(x86.UC_X86_REG_FPTAG, 0xFFFF)
        for fp_id in self._fp_ids:
            mu.reg_write(fp_id, (0, 0))
        for xmm_id, raw in zip(self._xmm_ids, vec['xmm']):
            mu.reg_write(xmm_id, int.from_bytes(raw, 'little'))

        try:
            mu.emu_start(vec['entry'], vec['sentinel'], count=vec['budget'])
        except UcError as exc:
            eip = mu.reg_read(x86.UC_X86_REG_EIP)
            self._restore_dirty_image_pages()
            return {'ok': False, 'error': str(exc), 'eip': eip,
                    'stub_calls': self._stub_calls, **self._memory_fault}

        eip = mu.reg_read(x86.UC_X86_REG_EIP)
        if eip != vec['sentinel']:
            self._restore_dirty_image_pages()
            return {'ok': False, 'error': 'did not reach return sentinel', 'eip': eip}

        regs = [int(mu.reg_read(rid)) & 0xFFFFFFFF for rid in self._gpr_ids]
        flags = int(mu.reg_read(x86.UC_X86_REG_EFLAGS)) & 0xFFFFFFFF
        mxcsr = int(mu.reg_read(x86.UC_X86_REG_MXCSR)) & 0xFFFFFFFF
        fpsw = int(mu.reg_read(x86.UC_X86_REG_FPSW)) & 0xFFFF
        fptag = int(mu.reg_read(x86.UC_X86_REG_FPTAG)) & 0xFFFF
        top = (fpsw >> 11) & 7
        st_regs: list[str] = []
        for logical in range(8):
            phys = (top + logical) & 7
            tag = (fptag >> (phys * 2)) & 3
            if tag == 3:
                st_regs.append('')
            else:
                val = mu.reg_read(self._fp_ids[phys])
                if isinstance(val, tuple):
                    mant, exp = val
                    st_regs.append(struct.pack('<QH', mant & 0xFFFFFFFFFFFFFFFF, exp & 0xFFFF).hex())
                else:
                    st_regs.append(int(val).to_bytes(10, 'little').hex())
        xmms = [int(mu.reg_read(xid)).to_bytes(16, 'little').hex() for xid in self._xmm_ids]
        dumps = [
            {'address': addr, 'hex': bytes(mu.mem_read(addr, length)).hex()}
            for addr, length in vec['dumps']
        ]
        self._restore_dirty_image_pages()
        return {
            'ok': True,
            'eip': eip,
            'regs': regs,
            'flags': flags,
            'mxcsr': mxcsr,
            'fsw': fpsw,
            'st': st_regs,
            'xmm': xmms,
            'dumps': dumps,
            'stub_calls': self._stub_calls,
        }


def write_diff_spec(path: Path, vectors: list[dict[str, Any]], *, normalize_generated_arenas: bool = False) -> None:
    lines = [GENERATED_ARENA_DIRECTIVE] if normalize_generated_arenas else []
    for idx, vec in enumerate(vectors):
        if idx:
            lines.append('---')
        lines.append(f"entry 0x{vec['entry']:08x}")
        lines.append(f"sentinel 0x{vec['sentinel']:08x}")
        lines.append(f"budget {vec['budget']}")
        reg_str = ' '.join(f'0x{v:08x}' for v in vec['regs'])
        lines.append(f"regs {reg_str} 0x{vec['flags']:08x} 0x{vec['mxcsr']:08x}")
        for i, raw in enumerate(vec['xmm']):
            lines.append(f'xmm{i} {raw.hex()}')
        for addr, raw in vec['mem']:
            lines.append(f'mem 0x{addr:08x} {raw.hex()}')
        for addr, length in vec['dumps']:
            lines.append(f'dump 0x{addr:08x} {length}')
        for va, ret_val, *counts in vec.get('stubs', []):
            lines.append(f'stub 0x{va:08x} 0x{ret_val:08x} ' + ' '.join(map(str, counts)))
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def compare_states(uc_res: dict[str, Any], w2w_res: dict[str, Any]) -> list[str]:
    diffs: list[str] = []
    if not w2w_res.get('ok'):
        diffs.append(f"win2win fault: {w2w_res.get('fault_kind')} {w2w_res.get('error')}")
        return diffs
    for field, expected in (('regs', len(GPR_NAMES)), ('xmm', 8), ('st', 8),
                            ('dumps', len(uc_res['dumps']))):
        if field == 'st' and field not in uc_res:
            continue
        returned = w2w_res.get(field)
        if not isinstance(returned, list) or len(returned) != expected:
            actual = len(returned) if isinstance(returned, list) else 'missing or invalid'
            diffs.append(f'{field}: expected {expected} values, runner returned {actual}')
    if diffs:
        return diffs
    if uc_res['eip'] != w2w_res['eip']:
        diffs.append(f"eip: uc=0x{uc_res['eip']:08x} w2w=0x{w2w_res['eip']:08x}")
    for name, uv, wv in zip(GPR_NAMES, uc_res['regs'], w2w_res['regs']):
        if uv != wv:
            diffs.append(f'{name}: uc=0x{uv:08x} w2w=0x{wv:08x}')
    defined = int(w2w_res.get('defined_flags', STATUS_FLAGS_MASK)) & STATUS_FLAGS_MASK
    if (uc_res['flags'] & defined) != (w2w_res['flags'] & defined):
        diffs.append(
            f"eflags(mask=0x{defined:x}): uc=0x{uc_res['flags'] & defined:03x} "
            f"w2w=0x{w2w_res['flags'] & defined:03x}"
        )
    for idx, (ux, wx) in enumerate(zip(uc_res['xmm'], w2w_res['xmm'])):
        if ux != wx:
            diffs.append(f'xmm{idx}: uc={ux} w2w={wx}')
    if 'st' in uc_res and 'st' in w2w_res:
        for idx, (us, ws) in enumerate(zip(uc_res['st'], w2w_res['st'])):
            if us and us != ws:
                diffs.append(f'st{idx}: uc={us} w2w={ws}')
    for ud, wd in zip(uc_res['dumps'], w2w_res['dumps']):
        if not isinstance(wd, dict):
            diffs.append(f"mem@0x{ud['address']:08x}: invalid runner dump")
            continue
        if ud['address'] != wd.get('address'):
            diffs.append(f"dump address: uc=0x{ud['address']:08x} w2w={wd.get('address')!r}")
            continue
        if ud['hex'] != wd.get('hex'):
            ub = bytes.fromhex(ud['hex'])
            try:
                wb = bytes.fromhex(wd.get('hex', ''))
            except (TypeError, ValueError):
                diffs.append(f"mem@0x{ud['address']:08x}: invalid runner bytes")
                continue
            if len(ub) != len(wb):
                diffs.append(f"mem@0x{ud['address']:08x}: uc length={len(ub)} w2w length={len(wb)}")
                continue
            if ub == wb:
                continue
            first = next(i for i, (a, b) in enumerate(zip(ub, wb)) if a != b)
            diffs.append(
                f"mem@0x{ud['address'] + first:08x}: "
                f"uc=0x{ub[first]:02x} w2w=0x{wb[first]:02x}"
            )
    return diffs


# Compare MXCSR controls and sticky flags, plus x87 exceptions, stack fault
# and TOP. Per-instruction x87 condition bits require a defined-bit trace.
FP_STATUS_MASKS = {'mxcsr': 0xffff, 'fsw': 0x387f}


def compare_fp_status(oracle: dict[str, Any], runner: dict[str, Any]) -> list[dict[str, Any]]:
    """Record raw and masked status differences for two returning executions."""
    observations = []
    for field, mask in FP_STATUS_MASKS.items():
        expected, actual = oracle.get(field), runner.get(field)
        if any(type(value) is not int or not 0 <= value <= 0xffffffff
               for value in (expected, actual)):
            state = 'unavailable'
        elif (expected ^ actual) & mask:
            state = 'different'
        else:
            continue
        observations.append({'field': field, 'state': state, 'mask': mask,
                             'unicorn': expected, 'win2win': actual})
    return observations


def compare_stub_calls(oracle: dict[str, Any], runner: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    expected, actual = oracle.get('stub_calls'), runner.get('stub_calls')

    def valid_word(value: Any) -> bool:
        return type(value) is int and 0 <= value <= 0xffffffff

    def valid_trace(trace: Any) -> bool:
        return isinstance(trace, list) and all(
            isinstance(call, dict) and all(valid_word(call.get(field)) for field in STUB_CALL_FIELDS[:-1])
            and isinstance(call.get('args'), list) and all(valid_word(arg) for arg in call['args'])
            for call in trace
        )

    if not valid_trace(expected) or not valid_trace(actual):
        return 'unavailable', {'reason': 'missing or malformed stub trace'}
    for index, (reference, observed) in enumerate(zip(expected, actual)):
        for field in STUB_CALL_FIELDS:
            if reference[field] != observed[field]:
                return 'different', {'call_index': index, 'field': field,
                                    'unicorn': reference[field], 'win2win': observed[field]}
    if len(expected) != len(actual):
        return 'different', {'call_index': min(len(expected), len(actual)), 'field': 'count',
                            'unicorn': len(expected), 'win2win': len(actual)}
    return 'matched', None


def compare_memory_fault(uc_res: dict[str, Any], w2w_res: dict[str, Any]) -> list[str]:
    if w2w_res.get('ok') is not False:
        return [f"expected a Win2Win fault, got ok={w2w_res.get('ok')!r}"]
    return [f'{field}: uc={uc_res[field]!r} w2w={w2w_res.get(field)!r}'
            for field in ('fault_kind', 'fault_access', 'fault_address', 'eip')
            if uc_res[field] != w2w_res.get(field)]


def discover_direct_callees(mapped_images: list[tuple[int, int, bytes, list[int]]],
                            entry: int, window: int = 0x200) -> list[tuple[int, int, int]]:
    """Scan a function's initial bytes for direct x86 CALL rel32 (0xE8) targets inside mapped code."""
    for base, size, mapped, prots in mapped_images:
        if not (base <= entry < base + size):
            continue
        off0 = entry - base
        end = min(size - 5, off0 + window)
        found: list[int] = []
        seen: set[int] = {entry}
        for pos in range(off0, end):
            if mapped[pos] != 0xE8:
                continue
            rel = struct.unpack_from('<i', mapped, pos + 1)[0]
            target = (base + pos + 5 + rel) & 0xFFFFFFFF
            if target in seen:
                continue
            if base <= target < base + size:
                page_idx = (target - base) // 0x1000
                if page_idx < len(prots) and (prots[page_idx] & UC_PROT_EXEC):
                    seen.add(target)
                    found.append(target)
                    if len(found) >= 8:
                        break
        return [(va, (va ^ 0x13572468) & 0xFFFFFFFF, 0) for va in found]
    return []


VECTOR_OUTCOMES = (
    'return_matched', 'return_failed', 'memory_fault_matched', 'memory_fault_failed',
    'oracle_skipped', 'untranslated', 'runner_missing', 'deferred',
)


def file_digest(path: Path) -> str:
    content = sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            content.update(chunk)
    return content.hexdigest()


def optional_comparison_failed(report: dict[str, Any]) -> bool:
    return any(report[kind]['totals']['different'] or report[kind]['totals']['unavailable']
               for kind in ('arithmetic_status', 'stub_calls') if kind in report)


def record_coverage(report: dict[str, Any], provenance: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    vectors = dict.fromkeys(VECTOR_OUTCOMES, 0)
    dispositions = dict.fromkeys(('matched', 'failed', 'incomplete', 'deferred'), 0)
    requested = 0
    for row in rows:
        outcomes = row['vector_outcomes']
        if sum(outcomes.values()) != row['vectors_requested']:
            raise RuntimeError(f"differential vector accounting mismatch for request {row['request_index']}")
        requested += row['vectors_requested']
        for name, count in outcomes.items():
            vectors[name] += count
        matched = outcomes['return_matched'] + outcomes['memory_fault_matched']
        if outcomes['return_failed'] or outcomes['memory_fault_failed']:
            disposition = 'failed'
        elif outcomes['deferred']:
            disposition = 'deferred'
        elif matched and matched == row['vectors_requested']:
            disposition = 'matched'
        else:
            disposition = 'incomplete'
        row['disposition'] = disposition
        dispositions[disposition] += 1
    status = 'incomplete'
    if dispositions['failed'] or 'runner_error' in provenance or optional_comparison_failed(report):
        status = 'failed'
    elif rows and dispositions['matched'] == len(rows):
        status = 'complete'
    report['coverage'] = {
        'status': status,
        'requested_functions': len(rows), 'unique_entries': len({row['entry'] for row in rows}),
        'requested_vectors': requested, 'function_dispositions': dispositions,
        'vector_outcomes': vectors, 'requests': rows,
    }
    report['provenance'] = provenance
    return report


def run_differential_test(
    image: Path,
    runner: Path,
    functions: list[int],
    modules: list[tuple[Path, int | None]] | None = None,
    vectors_per_fn: int = 3,
    seed: int = 1337,
    budget: int = 50000,
    max_verified_functions: int | None = None,
    stubs: list[StubSpec] | None = None,
    auto_stub_callees: bool = False,
    compare_memory_faults: bool = False,
    fallback_interpreter: bool = False,
    compare_arithmetic_status: bool = False,
    require_complete: bool = False,
    normalize_generated_arenas: bool = False,
) -> dict[str, Any]:
    rng = random.Random(seed)
    requested_vectors = max(0, vectors_per_fn)
    coverage_rows = [
        {'request_index': i, 'entry': f'0x{entry:08x}', 'vectors_requested': requested_vectors,
         'vector_outcomes': dict.fromkeys(VECTOR_OUTCOMES, 0) | {'deferred': requested_vectors}}
        for i, entry in enumerate(functions)
    ]
    input_files = [(image, file_digest(image)), (runner, file_digest(runner))]
    request = {
        'image_sha256': input_files[0][1], 'runner_sha256': input_files[1][1], 'modules': [],
        'functions': functions, 'vectors_per_function': vectors_per_fn, 'seed': seed, 'budget': budget,
        'max_verified_functions': max_verified_functions, 'stubs': stubs or [],
        'auto_stub_callees': auto_stub_callees, 'fallback_interpreter': fallback_interpreter,
        'compare_memory_faults': compare_memory_faults, 'compare_arithmetic_status': compare_arithmetic_status,
    }
    if normalize_generated_arenas:
        request['generated_arena_policy'] = GENERATED_ARENA_POLICY
    mapped_images: list[tuple[int, int, bytes, list[int]]] = []
    base, size, mapped, prots = parse_pe32_mapped(image)
    request['image_base'] = base
    mapped_images.append((base, size, mapped, prots))
    module_paths: list[Path] = []
    for mod_path, mod_base in (modules or []):
        mod_sha = file_digest(mod_path)
        input_files.append((mod_path, mod_sha))
        mb, ms, mm, mp = parse_pe32_mapped(mod_path, rebase_to=mod_base)
        request['modules'].append({'name': mod_path.name, 'sha256': mod_sha,
                                   'requested_base': mod_base, 'effective_base': mb})
        mapped_images.append((mb, ms, mm, mp))
        module_paths.append(mod_path)

    provenance = {'request': request,
                  'request_sha256': sha256(json.dumps(request, separators=(',', ':'), sort_keys=True).encode()).hexdigest()}
    oracle = UnicornOracle(mapped_images, track_memory_faults=compare_memory_faults,
                           normalize_generated_arenas=normalize_generated_arenas)
    runnable_requests: list[tuple[dict[str, Any], int]] = []
    runnable_vectors: list[dict[str, Any]] = []
    uc_results: list[dict[str, Any]] = []
    skipped_functions = 0
    admitted_functions = 0
    returning_functions = 0
    function_results: dict[int, dict[str, Any]] = {}
    fault_totals: dict[str, Any] = {'matched': 0, 'failed': 0, 'untranslated': 0}
    fault_failures: list[dict[str, Any]] = []
    status_totals = {'matched': 0, 'different': 0, 'unavailable': 0}
    status_observations: list[dict[str, Any]] = []
    trace_stubs = any(len(stub) == 4 for stub in stubs or ())
    explicit_targets = {stub[0] for stub in stubs or ()}
    stub_totals = {'matched': 0, 'different': 0, 'unavailable': 0, 'matched_calls': 0}
    stub_observations: list[dict[str, Any]] = []

    for fn, coverage in zip(functions, coverage_rows):
        if max_verified_functions is not None and admitted_functions >= max_verified_functions:
            break
        outcomes = coverage['vector_outcomes']
        outcomes['deferred'] = 0
        fn_vecs: list[dict[str, Any]] = []
        fn_uc: list[dict[str, Any]] = []
        auto_stubs: list[tuple[int, int, int]] | None = None
        for vi in range(vectors_per_fn):
            vec = build_vector(rng, fn, budget, pointer_mode=(vi % 2 == 0), edge_mode=(vi % 3 == 2))
            if stubs:
                vec['stubs'] = list(stubs)
            ures = oracle.run_vector(vec)
            if not ures['ok'] and auto_stub_callees:
                if auto_stubs is None:
                    auto_stubs = [stub for stub in discover_direct_callees(mapped_images, fn)
                                  if stub[0] not in explicit_targets]
                if auto_stubs:
                    vec['stubs'] = list(stubs or []) + auto_stubs
                    ures = oracle.run_vector(vec)
            if ures['ok'] or (compare_memory_faults and 'fault_access' in ures):
                fn_vecs.append(vec)
                fn_uc.append(ures)
                runnable_requests.append((coverage, vi))
            else:
                coverage.setdefault('gaps', []).append({
                    'vector_index': vi, 'outcome': 'oracle_skipped',
                    'reason': ures.get('error', 'oracle did not produce a comparable result'),
                    'stop_pc': ures.get('eip'),
                })
        function = function_results.setdefault(fn, {
            'entry': f'0x{fn:08x}', 'passed': 0, 'failed': 0,
            'untranslated': 0, 'oracle_skipped': 0,
        })
        function['oracle_skipped'] += vectors_per_fn - len(fn_vecs)
        outcomes['oracle_skipped'] = requested_vectors - len(fn_vecs)
        if compare_memory_faults:
            function.setdefault('memory_faults', dict.fromkeys(fault_totals, 0))
        if fallback_interpreter:
            function.setdefault('fallback_dispatch', {'attempted_vectors': 0, 'retired_instructions': 0})
        if compare_arithmetic_status:
            function.setdefault('arithmetic_status', dict.fromkeys(status_totals, 0))
        if trace_stubs:
            function.setdefault('stub_calls', dict.fromkeys(stub_totals, 0))
        if fn_vecs:
            admitted_functions += 1
            returning_functions += any(result['ok'] for result in fn_uc)
            runnable_vectors.extend(fn_vecs)
            uc_results.extend(fn_uc)
        else:
            skipped_functions += 1

    report = {
        'schema': 'win2win.unicorn-diff.v1',
        'functions_tested': returning_functions,
        'functions_skipped': skipped_functions,
        'functions_matched': 0,
        'function_results': list(function_results.values()),
        'vectors_tested': 0,
        'vectors_untranslated': 0,
        'passed': 0,
        'failed': 0,
        'failures': [],
    }
    if compare_memory_faults:
        report['memory_faults'] = fault_totals
        fault_totals['failures'] = fault_failures
    if fallback_interpreter:
        report['fallback_dispatch'] = {'attempted_vectors': 0, 'retired_instructions': 0}
    if compare_arithmetic_status:
        report['arithmetic_status'] = {
            'totals': status_totals,
            'masks': FP_STATUS_MASKS,
            'observations': status_observations,
        }
    if trace_stubs:
        report['stub_calls'] = {'totals': stub_totals, 'observations': stub_observations}
    try:
        w2w_cases = []
        if runnable_vectors:
            with tempfile.TemporaryDirectory() as tmp:
                spec_path = Path(tmp) / 'batch.spec'
                out_path = Path(tmp) / 'batch.json'
                write_diff_spec(spec_path, runnable_vectors, normalize_generated_arenas=normalize_generated_arenas)
                provenance['runner_spec_sha256'] = file_digest(spec_path)
                cmd = [str(runner), str(image)]
                for mp in module_paths:
                    cmd.extend(['--module', str(mp)])
                if fallback_interpreter:
                    cmd.append('--fallback-interpreter')
                cmd.extend(['--diff-function', str(spec_path), str(out_path)])
                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if proc.returncode != 0 or not out_path.is_file():
                    raise RuntimeError(f'Win2Win diff runner failed (rc={proc.returncode}): {proc.stderr.strip()}')
                raw = out_path.read_bytes()
                provenance['runner_receipt_sha256'] = sha256(raw).hexdigest()
                runner_report = json.loads(raw.decode('utf-8'))
                if normalize_generated_arenas and runner_report.get('generated_arena_policy') != GENERATED_ARENA_POLICY:
                    raise RuntimeError('Win2Win diff runner did not acknowledge the generated arena reset policy')
                w2w_cases = runner_report['cases']
        if len(w2w_cases) != len(uc_results):
            raise RuntimeError(f'case count mismatch: uc={len(uc_results)} w2w={len(w2w_cases)}')
        if any(file_digest(path) != expected for path, expected in input_files):
            raise RuntimeError('differential image, runner, or module input changed during verification')
        for idx, (vec, result) in enumerate(zip(runnable_vectors, w2w_cases)):
            if result.get('entry') != vec['entry']:
                raise RuntimeError(
                    f"runner case {idx} entry mismatch: expected 0x{vec['entry']:08x}, got {result.get('entry')!r}")
            if require_complete and type(result.get('ok')) is not bool:
                raise RuntimeError(f'runner case {idx} has missing or invalid completion status')
            if require_complete and result['ok']:
                for field in ('eip', 'flags'):
                    if type(result.get(field)) is not int:
                        raise RuntimeError(f'runner case {idx} has missing or invalid {field}')
                if 'defined_flags' in result and type(result['defined_flags']) is not int:
                    raise RuntimeError(f'runner case {idx} has invalid defined_flags')
                if isinstance(result.get('regs'), list) and any(type(reg) is not int for reg in result['regs']):
                    raise RuntimeError(f'runner case {idx} has invalid register values')
            if fallback_interpreter:
                attempts = result.get('fallback_attempts')
                retired = result.get('fallback_interpreted_instructions')
                if not isinstance(attempts, int) or not isinstance(retired, int) or not 0 <= retired <= attempts:
                    raise RuntimeError(f'runner case {idx} has missing or invalid fallback dispatch counts')
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError) as error:
        if not (require_complete or normalize_generated_arenas):
            raise
        # A partial positional receipt cannot prove which requests returned
        # results, particularly when several vectors share an entry address.
        provenance['runner_error'] = str(error)
        for coverage, vector_index in runnable_requests:
            coverage['vector_outcomes']['runner_missing'] += 1
            coverage.setdefault('gaps', []).append({'vector_index': vector_index, 'outcome': 'runner_missing'})
        return record_coverage(report, provenance, coverage_rows)

    passed = 0
    failures: list[dict[str, Any]] = []
    untranslated_skipped = 0
    for idx, (vec, ures, wres, request) in enumerate(zip(runnable_vectors, uc_results, w2w_cases, runnable_requests)):
        coverage, vector_index = request
        outcomes = coverage['vector_outcomes']
        function = function_results[vec['entry']]
        if fallback_interpreter:
            for totals in (report['fallback_dispatch'], function['fallback_dispatch']):
                totals['attempted_vectors'] += wres['fallback_attempts'] > 0
                totals['retired_instructions'] += wres['fallback_interpreted_instructions']
        untranslated = not wres.get('ok') and wres.get('fault_kind') == 'untranslated'
        if untranslated:
            coverage.setdefault('gaps', []).append({
                'vector_index': vector_index, 'outcome': 'untranslated',
                'reason': wres.get('error'), 'stop_pc': wres.get('eip'),
            })
        fault_diffs = compare_memory_fault(ures, wres) if not ures['ok'] and not untranslated else []
        if trace_stubs:
            same_boundary = ures['ok'] == wres.get('ok') and ures['eip'] == wres.get('eip')
            if untranslated or not same_boundary or fault_diffs:
                state, observation = 'unavailable', {'reason': 'executions ended at different boundaries'}
            else:
                state, observation = compare_stub_calls(ures, wres)
            for totals in (stub_totals, function['stub_calls']):
                totals[state] += 1
                if state == 'matched':
                    totals['matched_calls'] += len(ures['stub_calls'])
            if observation and len(stub_observations) < 50:
                stub_observations.append({'case_index': idx, 'entry': function['entry'], 'state': state,
                                          **observation})
        if not ures['ok']:
            if untranslated:
                disposition = 'untranslated'
            else:
                disposition = 'failed' if fault_diffs else 'matched'
                if fault_diffs and len(fault_failures) < 50:
                    fault_failures.append({
                        'case_index': idx,
                        'entry': function['entry'],
                        'executed_instructions': wres.get('executed_instructions', 0),
                        'diffs': fault_diffs,
                    })
            fault_totals[disposition] += 1
            function['memory_faults'][disposition] += 1
            outcomes['untranslated' if untranslated else f'memory_fault_{disposition}'] += 1
            continue
        if untranslated:
            untranslated_skipped += 1
            function['untranslated'] += 1
            outcomes['untranslated'] += 1
            continue
        if compare_arithmetic_status and wres.get('ok'):
            observations = compare_fp_status(ures, wres)
            if not observations:
                state = 'matched'
            elif any(item['state'] == 'different' for item in observations):
                state = 'different'
            else:
                state = 'unavailable'
            status_totals[state] += 1
            function['arithmetic_status'][state] += 1
            if observations and len(status_observations) < 50:
                status_observations.append({'case_index': idx, 'entry': function['entry'],
                                            'observations': observations})
        diffs = compare_states(ures, wres)
        if not diffs:
            passed += 1
            function['passed'] += 1
            outcomes['return_matched'] += 1
        else:
            function['failed'] += 1
            outcomes['return_failed'] += 1
            failures.append({
                'case_index': idx,
                'entry': f"0x{vec['entry']:08x}",
                'executed_instructions': wres.get('executed_instructions', 0),
                'diffs': diffs,
            })

    # Returning-vector matches are independent of memory-fault outcomes.
    matched = sum(1 for item in function_results.values()
                  if item['passed'] and not (item['failed'] or item['untranslated']))
    report.update({
        'functions_matched': matched,
        'vectors_tested': passed + len(failures),
        'vectors_untranslated': untranslated_skipped,
        'passed': passed,
        'failed': len(failures),
        'failures': failures[:50],
    })
    return record_coverage(report, provenance, coverage_rows)


def result_exit(report: dict[str, Any], require_complete: bool) -> int:
    if (report['failed'] or report.get('memory_faults', {}).get('failed')
            or optional_comparison_failed(report)
            or 'runner_error' in report['provenance']):
        return 1
    return 3 if require_complete and report['coverage']['status'] != 'complete' else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True, help='Original PE32 executable')
    parser.add_argument('--runner', type=Path, required=True, help='Built Win2Win recompiled_program executable')
    parser.add_argument('--module', action='append', default=[], help='Helper DLL path (optionally path@0xBASE)')
    parser.add_argument('--func', action='append', default=[], help='Function VA (hex/int) to test')
    parser.add_argument('--profile', type=Path, help='Optional profile.json to sample candidate functions from')
    parser.add_argument('--max-functions', type=int, default=100, help='Maximum runnable functions to test')
    parser.add_argument('--vectors', type=int, default=3, help='Randomized input vectors per function')
    parser.add_argument('--seed', type=int, default=1337, help='PRNG seed')
    parser.add_argument('--budget', type=int, default=50000, help='Instruction budget per vector')
    parser.add_argument('--stub', action='append', default=[], type=parse_stub,
                        help='Model a callee as ADDRESS=RETURN[:POP_WORDS[:CAPTURE_WORDS]]; '
                             'capture enables an ordered call comparison')
    parser.add_argument('--auto-stub-callees', action='store_true',
                        help='Automatically stub direct CALL rel32 callees on non-leaf functions')
    parser.add_argument('--fallback-interpreter', action='store_true',
                        help='Allow the Win2Win fallback interpreter and report its dispatch separately')
    parser.add_argument('--compare-memory-faults', action='store_true',
                        help='Compare first unmapped/protected read, write, or execute faults separately from return state')
    parser.add_argument('--compare-arithmetic-status', action='store_true',
                        help='Compare MXCSR and x87 status on returning vectors in a separate report')
    parser.add_argument('--normalize-generated-arenas', action='store_true',
                        help='Reset the same generated stack and scratch pages in both engines before each vector')
    parser.add_argument('--require-complete', action='store_true',
                        help='Exit 3 if any requested work was deferred, skipped, or untranslated without a mismatch')
    parser.add_argument('--report', type=Path, help='Optional JSON report output path')
    args = parser.parse_args()
    if args.require_complete and (args.vectors < 1 or args.budget < 1 or args.max_functions < 0):
        parser.error('--require-complete requires positive vectors and budget and a nonnegative cap')

    modules: list[tuple[Path, int | None]] = []
    manifest = args.runner.parent.parent / 'generated' / 'manifest.json'
    mod_bases: dict[str, int] = {}
    if manifest.is_file():
        mdata = json.loads(manifest.read_text(encoding='utf-8'))
        for row in mdata.get('modules', []):
            mod_bases[row['name'].lower()] = int(row['fixed_image_base'])
    for raw in args.module:
        if '@' in raw:
            p_str, b_str = raw.rsplit('@', 1)
            modules.append((Path(p_str), int(b_str, 0)))
        else:
            p = Path(raw)
            modules.append((p, mod_bases.get(p.name.lower())))

    funcs = [int(f, 0) for f in args.func]
    if args.profile:
        prof = json.loads(args.profile.read_text(encoding='utf-8'))
        rng = random.Random(args.seed)
        seeds = [int(s) for s in prof.get('seeds', [])]
        rng.shuffle(seeds)
        funcs.extend(seeds)
    if not funcs:
        raise SystemExit('supply --func 0xVA and/or --profile profile.json')

    report = run_differential_test(
        image=args.image.resolve(strict=True),
        runner=args.runner.resolve(strict=True),
        functions=funcs,
        modules=modules,
        vectors_per_fn=args.vectors,
        seed=args.seed,
        budget=args.budget,
        max_verified_functions=args.max_functions,
        stubs=args.stub,
        auto_stub_callees=args.auto_stub_callees,
        compare_memory_faults=args.compare_memory_faults,
        fallback_interpreter=args.fallback_interpreter,
        compare_arithmetic_status=args.compare_arithmetic_status,
        require_complete=args.require_complete,
        normalize_generated_arenas=args.normalize_generated_arenas,
    )
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    vector_kind = 'oracle-returning' if args.compare_memory_faults else 'oracle-runnable'
    print(
        f"unicorn-diff: {report['passed']}/{report['vectors_tested']} vectors passed "
        f"across {report['functions_tested']} functions "
        f"({report['functions_matched']} matched every {vector_kind} vector) "
        f"(failed={report['failed']}, skipped_non_leaf={report['functions_skipped']}, "
        f"untranslated={report.get('vectors_untranslated', 0)})"
    )
    for fail in report['failures'][:10]:
        print(f"  MISMATCH {fail['entry']} (case {fail['case_index']}): {'; '.join(fail['diffs'])}")
    if args.fallback_interpreter:
        fallback = report['fallback_dispatch']
        print(f"fallback dispatch: attempted_vectors={fallback['attempted_vectors']}, "
              f"retired_instructions={fallback['retired_instructions']}")
    fault_failures = 0
    if args.compare_memory_faults:
        faults = report['memory_faults']
        fault_failures = faults['failed']
        print(f"memory-fault diff: matched={faults['matched']}, failed={fault_failures}, "
              f"untranslated={faults['untranslated']}")
        for fail in faults['failures'][:10]:
            print(f"  MISMATCH {fail['entry']} (case {fail['case_index']}): {'; '.join(fail['diffs'])}")
    if args.compare_arithmetic_status:
        status = report['arithmetic_status']
        totals = status['totals']
        print(f"arithmetic-status diff: matched={totals['matched']}, different={totals['different']}, "
              f"unavailable={totals['unavailable']}")
        for vector in status['observations'][:10]:
            for item in vector['observations']:
                print(f"  STATUS {vector['entry']} (case {vector['case_index']}): {item['field']} "
                      f"{item['state']}, uc={item['unicorn']!r}, w2w={item['win2win']!r}")
    if 'stub_calls' in report:
        calls = report['stub_calls']
        totals = calls['totals']
        print(f"stub-call diff: matched={totals['matched']}, different={totals['different']}, "
              f"unavailable={totals['unavailable']}, matched_calls={totals['matched_calls']}")
        for vector in calls['observations'][:10]:
            print(f"  STUB {vector['entry']} (case {vector['case_index']}): {vector}")
    if args.require_complete:
        coverage = report['coverage']
        print(f"differential coverage: {coverage['status']} "
              f"({coverage['requested_functions']} function requests, {coverage['requested_vectors']} vectors)")
    if 'runner_error' in report['provenance']:
        print(f"  RUNNER {report['provenance']['runner_error']}")
    return result_exit(report, args.require_complete)


if __name__ == '__main__':
    raise SystemExit(main())
