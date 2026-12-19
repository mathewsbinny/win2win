"""Basic-Block General CFG Lifter for Win32 PE32/i386 images.

Replaces O(2^N) path-enumeration with an O(N) basic-block CFG lifter:
  1. Disassembles each candidate x86-32 function once into a CFG of BasicBlocks
     (`BasicBlock`, `CFGFunction`, `SwitchInfo`).
  2. Lifts each basic block once (`lift_cfg_to_cpp`) into clean, warning-free
     C++20 with explicit guest register state, a real 4 KiB local stack frame
     (`frame[4096]` mapped to `[0x31003000..0x31004000)`), SSE/SSE2 registers,
     x87 FPU stack, explicit flags (`cf`, `zf`, `sf`, `of`, `pf`), jump-table
     `switch` dispatch, loop iteration guards, and `ops->call_fn` / `ops->read_*`
     / `ops->write_*` callbacks.
  3. Supports multi-core `--census` with `--exclude-profiles-dir` and
     `--exclude-vas-json`, and `--emit-profile` sharding (`--offset`, `--limit`)
     emitting `win2win.reconstruction-profile.v1` profiles compatible with
     `run_profile.py`, `classify_widths.py` (0 unknown fields), and MSVC
     `/W4 /WX /O2 /EHsc /std:c++20` (0 warnings).
"""

from __future__ import annotations

import argparse
import bisect
from collections import Counter
import concurrent.futures
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AH,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BH,
    X86_REG_BL,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CH,
    X86_REG_CL,
    X86_REG_CX,
    X86_REG_DH,
    X86_REG_DI,
    X86_REG_DL,
    X86_REG_DX,
    X86_REG_EAX,
    X86_REG_EBP,
    X86_REG_EBX,
    X86_REG_ECX,
    X86_REG_EDI,
    X86_REG_EDX,
    X86_REG_ES,
    X86_REG_ESI,
    X86_REG_ESP,
    X86_REG_FS,
    X86_REG_INVALID,
    X86_REG_SI,
    X86_REG_ST0,
    X86_REG_ST1,
    X86_REG_ST2,
    X86_REG_ST3,
    X86_REG_ST4,
    X86_REG_ST5,
    X86_REG_ST6,
    X86_REG_ST7,
    X86_REG_XMM0,
    X86_REG_XMM1,
    X86_REG_XMM2,
    X86_REG_XMM3,
    X86_REG_XMM4,
    X86_REG_XMM5,
    X86_REG_XMM6,
    X86_REG_XMM7,
)
import pefile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from reconstruction_runner import X86Emulator, resolve_iat  # noqa: E402

CENSUS_SCHEMA = "win2win.cfg-census.v1"
PROFILE_SCHEMA = "win2win.reconstruction-profile.v1"

# Limits for O(N) CFG lifting
MAX_FUNC_BYTES = 1048576
MAX_FUNC_INSNS = 262144
MAX_FUNC_BLOCKS = 65536
MAX_FUNC_ARGS = 32
MAX_STEP_BUDGET = 65536
MAX_EMU_INSNS = 262144
MAX_STRUCTURED_NESTING = 56
MAX_LAZY_PE_PAGES = 16
MAX_DYNAMIC_INDIRECT_STUBS = 32
RDTSC_CONST_VAL = 0x000000010000002A

LTCG_GPR_ORDER: tuple[str, ...] = ("eax", "edx", "ebx", "esi", "edi")
LTCG_XMM_ORDER: tuple[str, ...] = tuple(f"xmm{i}" for i in range(8))
LTCG_STACK_SLOT_BASE = 4 * (MAX_FUNC_ARGS + 1)

# Virtual memory layout shared identically between Unicorn (`profile.json`) and C++ (`fixture_entry.cpp`)
STACK_FRAME_BASE_VA = 0x30FF4000
STACK_FRAME_SIZE = 0x10000
STACK_TOP_VA = 0x31003F00
RETURN_SENTINEL_VA = 0x20001000

CALL_LOG_IDX_VA = 0x30100000
CALL_LOG_VA = 0x30110000
CALL_LOG_SIZE = 0x80000  # 131,072 u32 words

OBJ_MUT_BASE_VA = 0x30400000
OBJ_MUT_STRIDE = 0x400  # 1024 bytes per function
OBJ_MUT_THIS_OFFSET = 0x100  # allows [-0x100 .. +0x2FC]
OBJ_MUT_TAIL_PAD = 0x40000  # 256 KiB tail padding for large engine structs ([ecx + 0x300..0x3FFFF])

AUX_MEM_VA = 0x30800000
AUX_MEM_SIZE = 0x4000  # 16 KiB
AUX_PTR_VA = AUX_MEM_VA + 0x100  # allows [-0x100 .. +0x3EFC]

# Acyclic 2-level pointer-seeded pool (used on fallback for functions that dereference
# pointer fields in `this`, `args`, or globals without a null check):
#   obj_mut_ptr / aux_mem_ptr (fill 0x40 -> 0x40404040, 16-byte aligned)
#     -> ptr_pool_l1 [0x40400000..0x40410000) (fill 0x60 -> 0x60606060, 16-byte aligned)
#       -> ptr_pool_l2 [0x60600000..0x60610000) (fill 0x00 -> 0x00000000, terminates loops)
OBJ_MUT_PTR_BASE_VA = 0x32000000
AUX_MEM_PTR_VA = 0x33000000
PTR_POOL_L1_VA = 0x40400000
PTR_POOL_L1_SIZE = 0x10000
PTR_POOL_L1_FILL = 0x40
PTR_POOL_L1_PTR = 0x40404040
PTR_POOL_L2_VA = 0x60600000
PTR_POOL_L2_SIZE = 0x10000
PTR_POOL_L2_FILL = 0x60
PTR_POOL_L2_PTR = 0x60606060

CALLEE_RET_BUF_VA = 0x51000000
CALLEE_RET_BUF_SIZE = 0x40000  # 256 KiB scratch backing for callee return pointers (0x51000011 + idx*0x137)
IAT_RET_BUF_VA = 0x52000000
IAT_RET_BUF_SIZE = 0x10000  # 64 KiB scratch backing for IAT return pointers (0x52000011 + idx*0x137)
INDIRECT_RET_BUF_VA = 0x53000000
INDIRECT_RET_BUF_SIZE = 0x10000  # 64 KiB scratch backing for dynamic indirect-call return pointers (0x53000011 + idx*0x137)

TRAMP_BASE_VA = 0x20010000
TRAMP_STRIDE = 0x60

# Register maps
REG32_MAP: dict[int, str] = {
    X86_REG_EAX: "eax",
    X86_REG_ECX: "ecx",
    X86_REG_EDX: "edx",
    X86_REG_EBX: "ebx",
    X86_REG_ESI: "esi",
    X86_REG_EDI: "edi",
    X86_REG_EBP: "ebp",
    X86_REG_ESP: "esp",
}

REG16_MAP: dict[int, str] = {
    X86_REG_AX: "eax",
    X86_REG_CX: "ecx",
    X86_REG_DX: "edx",
    X86_REG_BX: "ebx",
    X86_REG_SI: "esi",
    X86_REG_DI: "edi",
    X86_REG_BP: "ebp",
}

REG8L_MAP: dict[int, str] = {
    X86_REG_AL: "eax",
    X86_REG_CL: "ecx",
    X86_REG_DL: "edx",
    X86_REG_BL: "ebx",
}

REG8H_MAP: dict[int, str] = {
    X86_REG_AH: "eax",
    X86_REG_CH: "ecx",
    X86_REG_DH: "edx",
    X86_REG_BH: "ebx",
}

XMM_MAP: dict[int, int] = {
    X86_REG_XMM0: 0,
    X86_REG_XMM1: 1,
    X86_REG_XMM2: 2,
    X86_REG_XMM3: 3,
    X86_REG_XMM4: 4,
    X86_REG_XMM5: 5,
    X86_REG_XMM6: 6,
    X86_REG_XMM7: 7,
}

ST_MAP: dict[int, int] = {
    X86_REG_ST0: 0,
    X86_REG_ST1: 1,
    X86_REG_ST2: 2,
    X86_REG_ST3: 3,
    X86_REG_ST4: 4,
    X86_REG_ST5: 5,
    X86_REG_ST6: 6,
    X86_REG_ST7: 7,
}

JCC_COND: dict[str, str] = {
    "je": "st.zf",
    "jz": "st.zf",
    "jne": "!st.zf",
    "jnz": "!st.zf",
    "jb": "st.cf",
    "jnae": "st.cf",
    "jc": "st.cf",
    "jae": "!st.cf",
    "jnb": "!st.cf",
    "jnc": "!st.cf",
    "jbe": "(st.cf || st.zf)",
    "jna": "(st.cf || st.zf)",
    "ja": "(!st.cf && !st.zf)",
    "jnbe": "(!st.cf && !st.zf)",
    "jl": "(st.sf != st.of)",
    "jnge": "(st.sf != st.of)",
    "jge": "(st.sf == st.of)",
    "jnl": "(st.sf == st.of)",
    "jle": "(st.zf || (st.sf != st.of))",
    "jng": "(st.zf || (st.sf != st.of))",
    "jg": "(!st.zf && (st.sf == st.of))",
    "jnle": "(!st.zf && (st.sf == st.of))",
    "js": "st.sf",
    "jns": "!st.sf",
    "jo": "st.of",
    "jno": "!st.of",
    "jp": "st.pf",
    "jpe": "st.pf",
    "jnp": "!st.pf",
    "jpo": "!st.pf",
}

SETCC_COND: dict[str, str] = {f"set{k[1:]}": v for k, v in JCC_COND.items()}
CMOVCC_COND: dict[str, str] = {f"cmov{k[1:]}": v for k, v in JCC_COND.items()}
FCMOVCC_COND: dict[str, str] = {
    "fcmovb": "st.cf",
    "fcmove": "st.zf",
    "fcmovbe": "(st.cf || st.zf)",
    "fcmovu": "st.pf",
    "fcmovnb": "!st.cf",
    "fcmovne": "!st.zf",
    "fcmovnbe": "(!st.cf && !st.zf)",
    "fcmovnu": "!st.pf",
}

SUPPORTED_MNEMONICS: frozenset[str] = frozenset(
    {
        # Control flow
        "jmp", "call", "ret", "retn", "nop", "fnop", "jecxz", "loop", "loope", "loopne",
        *JCC_COND.keys(),
        *SETCC_COND.keys(),
        *CMOVCC_COND.keys(),
        *FCMOVCC_COND.keys(),
        # Data movement & stack
        "mov", "movzx", "movsx", "lea", "xchg", "bswap", "push", "pop", "leave",
        "pushal", "pushad", "popal", "popad", "pushfd", "popfd",
        "cdq", "cwde", "cbw", "cwd", "sahf", "lahf", "xlatb", "salc",
        "clc", "stc", "cmc", "cld", "std", "rdtsc",
        "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw",
        "wait", "fwait", "pause", "lfence", "mfence", "sfence",
        # Integer ALU & LOCK atomics
        "add", "adc", "sub", "sbb", "inc", "dec", "neg", "not",
        "and", "or", "xor", "test", "cmp",
        "imul", "mul", "idiv", "div",
        "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd",
        "bt", "bts", "btr", "btc", "bsf", "bsr", "xadd", "cmpxchg",
        "lock xadd", "lock cmpxchg", "lock inc", "lock dec",
        "lock add", "lock sub", "lock and", "lock or", "lock xor",
        "lock xchg", "lock neg", "lock not", "lock bts", "lock btr", "lock btc",
        # String ops
        "movsb", "movsw", "movsd", "stosb", "stosw", "stosd",
        "rep movsb", "rep movsw", "rep movsd", "rep stosb", "rep stosw", "rep stosd",
        "lodsb", "lodsw", "lodsd", "rep lodsb", "rep lodsw", "rep lodsd",
        "cmpsb", "cmpsw", "repe cmpsb", "repe cmpsw", "repe cmpsd",
        "repne cmpsb", "repne cmpsw", "repne cmpsd",
        "scasb", "scasw", "scasd",
        "repe scasb", "repe scasw", "repe scasd",
        "repne scasb", "repne scasw", "repne scasd",
        # SSE / SSE2 scalar & packed
        "movss", "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss",
        "rcpss", "rsqrtss", "comiss", "ucomiss", "cmpss",
        "cmpeqss", "cmpltss", "cmpless", "cmpunordss", "cmpneqss", "cmpnltss", "cmpnless", "cmpordss",
        "cvtsi2ss", "cvttss2si", "cvtss2si", "cvtss2sd", "cvtsd2ss",
        "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd",
        "comisd", "ucomisd", "cmpsd",
        "cmpeqsd", "cmpltsd", "cmplesd", "cmpunordsd", "cmpneqsd", "cmpnltsd", "cmpnlesd", "cmpordsd",
        "cvtsi2sd", "cvttsd2si", "cvtsd2si",
        "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu",
        "movd", "movq", "movlps", "movhps", "movlpd", "movhpd",
        "xorps", "xorpd", "pxor", "andps", "andpd", "pand",
        "andnps", "andnpd", "pandn", "orps", "orpd", "por",
        "addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps", "rcpps", "rsqrtps",
        "cmpps", "cmpeqps", "cmpltps", "cmpleps", "cmpunordps", "cmpneqps", "cmpnltps", "cmpnleps", "cmpordps",
        "shufps", "pshufd", "pshufhw", "pshuflw", "unpcklps", "unpckhps", "movlhps", "movhlps",
        "addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd",
        "cmppd", "cmpeqpd", "cmpltpd", "cmplepd", "cmpunordpd", "cmpneqpd", "cmpnltpd", "cmpnlepd", "cmpordpd",
        "shufpd", "unpcklpd", "unpckhpd", "movmskpd",
        "paddd", "psubd", "paddw", "psubw", "paddb", "psubb", "paddq", "psubq",
        "pcmpeqd", "pcmpeqw", "pcmpeqb", "pcmpgtd", "pcmpgtw", "pcmpgtb",
        "pslld", "psrld", "psrad", "psllw", "psrlw", "psraw", "psllq", "psrlq", "pslldq", "psrldq",
        "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
        "punpcklwd", "punpckhwd", "punpcklbw", "punpckhbw",
        "packssdw", "packuswb", "packsswb",
        "pmullw", "pmulhw", "pmuludq", "pmaddwd", "pmovmskb",
        "cvtps2pd", "cvtpd2ps", "cvtdq2ps", "cvttps2dq", "cvtps2dq",
        "cvtdq2pd", "cvtpd2dq", "cvttpd2dq", "movmskps",
        # x87 FPU
        "fld", "fst", "fstp", "fild", "fist", "fistp", "fisttp",
        "fldz", "fld1", "fldpi", "fldln2", "fldlg2", "fldl2e", "fldl2t",
        "fchs", "fabs", "fsqrt", "fxch", "ftst", "frndint",
        "fadd", "faddp", "fiadd", "fsub", "fsubp", "fsubr", "fsubrp", "fisub", "fisubr",
        "fmul", "fmulp", "fimul", "fdiv", "fdivp", "fdivr", "fdivrp", "fidiv", "fidivr",
        "fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp",
        "fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi",
        "fnstsw", "fstsw", "fnstcw", "fstcw", "fldcw", "fclex", "fnclex",
    }
)


PACKED_SSE_MNEMONICS: frozenset[str] = frozenset(
    {
        "addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps", "rcpps", "rsqrtps",
        "cmpps", "cmpeqps", "cmpltps", "cmpleps", "cmpunordps", "cmpneqps", "cmpnltps", "cmpnleps", "cmpordps",
        "shufps", "pshufd", "pshufhw", "pshuflw", "unpcklps", "unpckhps", "movlhps", "movhlps", "movmskps",
        "addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd",
        "cmppd", "cmpeqpd", "cmpltpd", "cmplepd", "cmpunordpd", "cmpneqpd", "cmpnltpd", "cmpnlepd", "cmpordpd",
        "shufpd", "unpcklpd", "unpckhpd", "movmskpd",
        "paddd", "psubd", "paddw", "psubw", "paddb", "psubb", "paddq", "psubq",
        "pcmpeqd", "pcmpeqw", "pcmpeqb", "pcmpgtd", "pcmpgtw", "pcmpgtb",
        "pslld", "psrld", "psrad", "psllw", "psrlw", "psraw", "psllq", "psrlq", "pslldq", "psrldq",
        "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
        "punpcklwd", "punpckhwd", "punpcklbw", "punpckhbw",
        "packssdw", "packuswb", "packsswb",
        "pmullw", "pmulhw", "pmuludq", "pmaddwd", "pmovmskb",
        "pxor", "pand", "por", "pandn",
        "cvtps2pd", "cvtpd2ps", "cvtdq2ps", "cvttps2dq", "cvtps2dq",
        "cvtdq2pd", "cvtpd2dq", "cvttpd2dq",
    }
)


def u32(val: int) -> int:
    return val & 0xFFFFFFFF


def s32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def parse_int(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def to_camel(name: str) -> str:
    return "".join(part.capitalize() for part in re.split(r"[^A-Za-z0-9]+", name) if part)


# ---------------------------------------------------------------------------
# Modular CFG IR Data Structures (designed for Wave 29A dominator structuring)
# ---------------------------------------------------------------------------


@dataclass
class SwitchInfo:
    index_reg: str
    table_va: int
    cases: list[tuple[int, int]]  # (case_index, target_va)
    default_va: int | None = None


@dataclass
class DecodedInsn:
    va: int
    size: int
    mnemonic: str
    op_str: str
    prefix: tuple[int, ...]
    operands: list[dict[str, Any]]
    raw_bytes: bytes


@dataclass
class BasicBlock:
    va: int
    end_va: int
    insns: list[DecodedInsn] = field(default_factory=list)
    succs: list[int] = field(default_factory=list)
    switch_info: SwitchInfo | None = None
    has_back_edge: bool = False


@dataclass
class CFGFunction:
    va: int
    end_va: int
    size: int
    sha256: str
    blocks: dict[int, BasicBlock] = field(default_factory=dict)
    block_order: list[int] = field(default_factory=list)
    calling_conv: str = "cdecl"
    ret_imm: int = 0
    arg_count: int = 0
    uses_ecx_in: bool = False
    uses_edx_in: bool = False
    live_in_gprs: list[str] = field(default_factory=list)
    live_in_xmms: list[str] = field(default_factory=list)
    ptr_gprs: set[str] = field(default_factory=set)
    direct_callees: set[int] = field(default_factory=set)
    iat_callees: set[int] = field(default_factory=set)
    indirect_calls: int = 0
    rdata_reads: set[int] = field(default_factory=set)
    global_vas: set[int] = field(default_factory=set)
    ptr_args: set[int] = field(default_factory=set)
    has_loops: bool = False
    has_switches: bool = False
    has_sse: bool = False
    has_packed_sse: bool = False
    packed_sse_ops: set[str] = field(default_factory=set)
    has_x87: bool = False
    has_local_frame: bool = False
    has_seh: bool = False
    has_self_recursion: bool = False
    use_ptr_seed: bool = False
    mutates_ptr_pool: bool = False
    lazy_pe_pages: dict[int, bool] = field(default_factory=dict)  # page_va -> force_writable
    dynamic_indirect_callees: set[int] = field(default_factory=set)
    rdtsc_sites: set[int] = field(default_factory=set)
    family: str = "cfg_general"
    reject_reason: str = ""

    @property
    def emittable(self) -> bool:
        return not self.reject_reason and bool(self.blocks)


# ---------------------------------------------------------------------------
# PE Helpers & Exclusion Loading
# ---------------------------------------------------------------------------


@dataclass
class PEImageView:
    image_path: Path
    image_sha256: str
    image_base: int
    text_va: int
    text_end: int
    text_data: bytes
    rdata_ranges: list[tuple[int, int, bytes]]
    writable_ranges: list[tuple[int, int]]
    readable_ranges: list[tuple[int, int]]
    iat_map: dict[int, str]
    pe_sections: list[tuple[int, int, int, bytes, bool]] = field(default_factory=list)

    def lookup_pe_page(self, page_va: int) -> tuple[int, int, bytes, bool] | None:
        """Look up a 4 KiB-aligned non-NULL PE-image page.

        Returns ``(page_va, raw_hi, raw_bytes, is_writable)`` where ``raw_hi`` is the
        exclusive end of file-backed PE bytes on this page (``raw_hi == page_va`` for
        pure zero-filled ``.bss``), or ``None`` if outside all PE sections.
        """
        if page_va < 0x10000 or (page_va & 0xFFF) != 0:
            return None
        for s_va, s_raw_end, s_virt_end, s_data, is_writable in self.pe_sections:
            if s_va <= page_va < s_virt_end:
                page_end = min(page_va + 4096, s_virt_end)
                if page_va < s_raw_end:
                    raw_hi = min(page_end, s_raw_end)
                    off = page_va - s_va
                    raw_bytes = s_data[off : off + (raw_hi - page_va)]
                    return (page_va, raw_hi, raw_bytes, is_writable)
                return (page_va, page_va, b"", True)
        return None

    def read_bytes(self, va: int, size: int) -> bytes | None:
        if self.text_va <= va and va + size <= self.text_end:
            off = va - self.text_va
            return self.text_data[off : off + size]
        for start, end, data in self.rdata_ranges:
            if start <= va and va + size <= end:
                off = va - start
                return data[off : off + size]
        return None

    def read_u32(self, va: int) -> int | None:
        raw = self.read_bytes(va, 4)
        if raw is None or len(raw) < 4:
            return None
        return struct.unpack("<I", raw)[0]

    def is_in_ranges(self, va: int, ranges: list[tuple[int, int]]) -> bool:
        for lo, hi in ranges:
            if lo <= va < hi:
                return True
        return False

    def is_rdata(self, va: int) -> bool:
        for lo, hi, _ in self.rdata_ranges:
            if lo <= va < hi:
                return True
        return False

    def is_writable(self, va: int) -> bool:
        return self.is_in_ranges(va, self.writable_ranges)


def load_pe_view(pe_path: Path) -> PEImageView:
    raw_pe = pe_path.read_bytes()
    sha = hashlib.sha256(raw_pe).hexdigest()
    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        iat_map = resolve_iat(pe)
        text_sec = None
        rdata_ranges: list[tuple[int, int, bytes]] = []
        writable_ranges: list[tuple[int, int]] = []
        readable_ranges: list[tuple[int, int]] = []
        pe_sections: list[tuple[int, int, int, bytes, bool]] = []
        for sec in pe.sections:
            sname = sec.Name.rstrip(b"\x00")
            s_va = base + sec.VirtualAddress
            s_data = sec.get_data()
            s_raw_end = s_va + len(s_data)
            s_end = s_va + max(sec.Misc_VirtualSize, len(s_data))
            is_writable = bool(sec.Characteristics & 0x80000000)
            pe_sections.append((s_va, s_raw_end, s_end, s_data, is_writable))
            if sname == b".text":
                text_sec = sec
            if is_writable:  # WRITE
                writable_ranges.append((s_va, s_end))
            elif sec.Characteristics & 0x40000000:  # READ-only
                rdata_ranges.append((s_va, s_raw_end, s_data))
            if sec.Characteristics & 0x40000000:
                readable_ranges.append((s_va, s_end))
        if text_sec is None:
            raise ValueError(f"no .text section found in {pe_path}")
        t_va = base + text_sec.VirtualAddress
        t_data = text_sec.get_data()
        return PEImageView(
            image_path=pe_path,
            image_sha256=sha,
            image_base=base,
            text_va=t_va,
            text_end=t_va + len(t_data),
            text_data=t_data,
            rdata_ranges=rdata_ranges,
            writable_ranges=writable_ranges,
            readable_ranges=readable_ranges,
            iat_map=iat_map,
            pe_sections=pe_sections,
        )


def _merge_ranges(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not ranges:
        return [], []
    ordered = sorted(ranges)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi:
            merged[-1] = (p_lo, max(p_hi, hi))
        else:
            merged.append((lo, hi))
    return [r[0] for r in merged], [r[1] for r in merged]


def _va_in_merged_ranges(va: int, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, va) - 1
    return idx >= 0 and va < ends[idx]


def _range_overlaps_merged(lo: int, hi: int, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, lo) - 1
    if idx >= 0 and ends[idx] > lo:
        return True
    nxt = idx + 1
    if nxt < len(starts) and starts[nxt] < hi:
        return True
    return False


def load_excluded_from_profiles_dir(profiles_dir: Path) -> tuple[set[int], list[tuple[int, int]]]:
    vas: set[int] = set()
    ranges: list[tuple[int, int]] = []
    if not profiles_dir.is_dir():
        return vas, ranges
    for pjson in sorted(profiles_dir.glob("*/profile.json")):
        try:
            data = json.loads(pjson.read_bytes())
        except Exception:
            continue
        for reg in data.get("regions", {}).values():
            start = reg.get("start")
            end = reg.get("end")
            if start is not None:
                s = parse_int(start)
                vas.add(s)
                if end is not None:
                    e = parse_int(end)
                    if e > s:
                        ranges.append((s, e))
    return vas, ranges


def load_excluded_vas_json(json_path: Path) -> set[int]:
    """Stream-extract excluded VAs from a census JSON or VA list JSON (fast even for 400+ MB files)."""
    vas: set[int] = set()
    va_re = re.compile(r'"va"\s*:\s*"(0x[0-9a-fA-F]+)"')
    hex_re = re.compile(r'"(0x[0-9a-fA-F]+)"')
    size_bytes = json_path.stat().st_size
    if size_bytes < 8_000_000:
        data = json.loads(json_path.read_bytes())
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and "va" in item:
                    if item.get("family", "") != "other":
                        vas.add(parse_int(item["va"]))
                else:
                    vas.add(parse_int(item))
            return vas
        if isinstance(data, dict):
            if "functions" in data and isinstance(data["functions"], list):
                for fn in data["functions"]:
                    if isinstance(fn, dict) and "va" in fn:
                        if fn.get("family", "") != "other":
                            vas.add(parse_int(fn["va"]))
            if "vas" in data and isinstance(data["vas"], list):
                for v in data["vas"]:
                    vas.add(parse_int(v))
            if "quarantined_vas" in data and isinstance(data["quarantined_vas"], list):
                for v in data["quarantined_vas"]:
                    vas.add(parse_int(v))
            return vas
    # Large file streaming mode (e.g., 412 MB wave28_census.json)
    with json_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if '"va":' in line:
                m = va_re.search(line)
                if m:
                    vas.add(int(m.group(1), 16))
    if not vas:
        with json_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                for m in hex_re.finditer(line):
                    vas.add(int(m.group(1), 16))
    return vas


def load_callee_sigs(json_path: Path) -> dict[int, int]:
    """Load `win2win.callee-signatures.v1` JSON into `{va: stack_cleanup_bytes}`."""
    data = json.loads(json_path.read_bytes())
    raw_sigs = data.get("signatures", data) if isinstance(data, dict) else {}
    out: dict[int, int] = {}
    if isinstance(raw_sigs, dict):
        for k, v in raw_sigs.items():
            try:
                va = parse_int(k)
            except Exception:
                continue
            sb: int | None = None
            if isinstance(v, dict):
                raw_sb = v.get("stack_cleanup_bytes")
                if raw_sb is not None:
                    sb = int(raw_sb)
            elif isinstance(v, int):
                sb = v
            if sb is not None and 0 <= sb <= 64 and (sb % 4 == 0):
                out[va] = sb
    return out


# ---------------------------------------------------------------------------
# Candidate Discovery
# ---------------------------------------------------------------------------


def _is_plausible_entry(tdata: bytes, tstart: int, va: int) -> bool:
    off = va - tstart
    if off < 0 or off >= len(tdata):
        return False
    b0 = tdata[off]
    if b0 in (0xCC, 0x90, 0x00, 0xC3):
        return False
    if off == 0:
        return True
    prev = tdata[off - 1]
    if prev in (0xCC, 0x90, 0xC3):
        return True
    if off >= 3 and tdata[off - 3] == 0xC2:
        return True
    # Standard prologues
    if b0 in (0x55, 0x56, 0x57, 0x53, 0x51, 0x83, 0x81, 0x8B, 0xA1, 0x6A, 0x68, 0xB8, 0x33, 0xD9, 0xF3):
        return True
    return False


def discover_candidates(view: PEImageView, scan_mode: str = "full") -> tuple[list[int], dict[str, int]]:
    tstart = view.text_va
    tend = view.text_end
    tdata = view.text_data

    # 1. Direct call rel32 (0xE8)
    call_targets: set[int] = set()
    pos = 0
    tlen = len(tdata)
    while True:
        idx = tdata.find(b"\xe8", pos)
        if idx < 0 or idx + 5 > tlen:
            break
        rel = struct.unpack_from("<i", tdata, idx + 1)[0]
        target = tstart + idx + 5 + rel
        if tstart <= target < tend and tdata[target - tstart] not in (0xCC, 0x90, 0x00):
            call_targets.add(target)
        pos = idx + 1

    counts: dict[str, int] = {"call_rel32": len(call_targets)}
    all_targets = set(call_targets)

    if scan_mode in ("vtables", "full"):
        # 2. .rdata / .data 4-byte aligned pointers into .text
        ptr_targets: set[int] = set()
        for _, _, rdata in view.rdata_ranges:
            for off in range(0, len(rdata) - 3, 4):
                va = struct.unpack_from("<I", rdata, off)[0]
                if tstart <= va < tend and _is_plausible_entry(tdata, tstart, va):
                    ptr_targets.add(va)
        counts["rdata_ptrs"] = len(ptr_targets)
        all_targets |= ptr_targets

    if scan_mode == "full":
        # 3. 16-byte aligned entries after 0xCC / 0x90 padding
        pad_targets: set[int] = set()
        for off in range(16, tlen, 16):
            if tdata[off] in (0xCC, 0x90, 0x00):
                continue
            p1 = tdata[off - 1]
            p2 = tdata[off - 2]
            if (p1 == 0xCC and (p2 in (0xCC, 0xC3, 0x90) or (off >= 4 and tdata[off - 4] == 0xC2 and p2 == 0x00))) or (
                p1 == 0x90 and (p2 in (0x90, 0xC3) or (off >= 4 and tdata[off - 4] == 0xC2 and p2 == 0x00))
            ):
                pad_targets.add(tstart + off)
        counts["aligned_prologues"] = len(pad_targets)
        all_targets |= pad_targets

    return sorted(all_targets), counts


# ---------------------------------------------------------------------------
# Callee stdcall_bytes Detection
# ---------------------------------------------------------------------------


def detect_callee_stdcall_bytes(
    view: PEImageView,
    callee_va: int,
    md: Cs,
    callee_sigs: dict[int, int] | None = None,
) -> int | None:
    """Inspect `callee_va` in `.text` (or verified `callee_sigs`) for its `ret imm16` stack cleanup bytes."""
    if callee_sigs is not None and callee_va in callee_sigs:
        return callee_sigs[callee_va]
    visited: set[int] = set()
    va = callee_va
    # Follow up to 4 jmp rel32 thunks
    for _ in range(4):
        if callee_sigs is not None and va in callee_sigs:
            return callee_sigs[va]
        if va in visited or not (view.text_va <= va < view.text_end):
            return None
        visited.add(va)
        raw = view.read_bytes(va, 5)
        if raw and raw[0] == 0xE9 and len(raw) == 5:
            rel = struct.unpack_from("<i", raw, 1)[0]
            va = u32(va + 5 + rel)
            continue
        break

    # Linear scan up to 512 bytes for ret / ret imm16 (avoiding __chkstk-like non-standard prologues)
    off = va - view.text_va
    chunk = view.text_data[off : min(len(view.text_data), off + 512)]
    ret_imms: set[int] = set()
    for ins in md.disasm(chunk, va):
        mn = ins.mnemonic
        if mn in ("ret", "retn"):
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                ret_imms.add(int(ins.operands[0].imm))
            else:
                ret_imms.add(0)
            if len(ret_imms) > 1:
                return None
            # Stop at first ret if followed by padding
            nxt_off = (ins.address + ins.size) - view.text_va
            if nxt_off < len(view.text_data) and view.text_data[nxt_off] in (0xCC, 0x90):
                break
        elif mn == "int3":
            break
    if len(ret_imms) == 1:
        val = next(iter(ret_imms))
        if 0 <= val <= 64 and (val % 4 == 0):
            return val
    return None


# ---------------------------------------------------------------------------
# O(N) Basic-Block CFG Builder
# ---------------------------------------------------------------------------


def _serialize_insn(ins: Any) -> DecodedInsn:
    ops: list[dict[str, Any]] = []
    for op in ins.operands:
        d: dict[str, Any] = {"type": op.type, "size": op.size}
        if op.type == X86_OP_REG:
            d["reg"] = op.reg
        elif op.type == X86_OP_IMM:
            d["imm"] = int(op.imm)
        elif op.type == X86_OP_MEM:
            d["seg"] = op.mem.segment
            d["base"] = op.mem.base
            d["index"] = op.mem.index
            d["scale"] = op.mem.scale
            d["disp"] = int(op.mem.disp)
        ops.append(d)
    return DecodedInsn(
        va=ins.address,
        size=ins.size,
        mnemonic=ins.mnemonic,
        op_str=ins.op_str,
        prefix=tuple(ins.prefix),
        operands=ops,
        raw_bytes=bytes(ins.bytes),
    )


def _try_extract_switch_table(
    view: PEImageView,
    entry_va: int,
    max_end_va: int,
    block_insns: list[DecodedInsn],
    jmp_ins: DecodedInsn,
) -> SwitchInfo | None:
    """Detect `jmp dword ptr [reg*4 + table_va]` with optional preceding `cmp reg, N`."""
    if len(jmp_ins.operands) != 1 or jmp_ins.operands[0]["type"] != X86_OP_MEM:
        return None
    mem = jmp_ins.operands[0]
    if mem["seg"] != X86_REG_INVALID or mem["base"] != X86_REG_INVALID:
        return None
    if mem["scale"] != 4 or mem["index"] not in REG32_MAP:
        return None
    table_va = u32(mem["disp"])
    if not (view.is_rdata(table_va) or (view.text_va <= table_va < view.text_end)):
        return None
    idx_reg = REG32_MAP[mem["index"]]

    # Try to find upper bound from a preceding `cmp idx_reg, N` in recent instructions
    max_cases = 4096
    for prev in reversed(block_insns[-8:]):
        if prev.mnemonic == "cmp" and len(prev.operands) == 2:
            o0, o1 = prev.operands
            if o0["type"] == X86_OP_REG and REG32_MAP.get(o0["reg"]) == idx_reg and o1["type"] == X86_OP_IMM:
                bound = int(o1["imm"])
                if 1 <= bound <= 4095:
                    max_cases = bound + 1
                    break

    cases: list[tuple[int, int]] = []
    for i in range(max_cases):
        t = view.read_u32(table_va + 4 * i)
        if t is None or not (entry_va <= t < max_end_va):
            break
        cases.append((i, t))
    if len(cases) < 2:
        return None
    return SwitchInfo(index_reg=idx_reg, table_va=table_va, cases=cases)


_STRING_ES_MNEMONICS: frozenset[str] = frozenset(
    {
        "movsb", "movsw", "movsd", "rep movsb", "rep movsw", "rep movsd",
        "stosb", "stosw", "stosd", "rep stosb", "rep stosw", "rep stosd",
        "cmpsb", "cmpsw", "cmpsd", "repe cmpsb", "repe cmpsw", "repe cmpsd",
        "repne cmpsb", "repne cmpsw", "repne cmpsd",
        "scasb", "scasw", "scasd", "repe scasb", "repe scasw", "repe scasd",
        "repne scasb", "repne scasw", "repne scasd",
    }
)


def _is_string_es_mem(mn: str, op: dict[str, Any]) -> bool:
    """Return True for implicit `es:[edi]` memory operand on flat-32 string instructions."""
    return (
        mn in _STRING_ES_MNEMONICS
        and op["type"] == X86_OP_MEM
        and op["seg"] == X86_REG_ES
        and op["base"] == X86_REG_EDI
        and op["index"] == X86_REG_INVALID
        and op["disp"] == 0
    )


def _has_xmm_op(ops: list[dict[str, Any]]) -> bool:
    return any(op["type"] == X86_OP_REG and op["reg"] in XMM_MAP for op in ops)


def _is_fs_seh_mem(op: dict[str, Any]) -> bool:
    """Return True for standard MSVC x86 SEH/TEB `fs:[disp]` direct memory accesses."""
    return (
        op["type"] == X86_OP_MEM
        and op["seg"] == X86_REG_FS
        and op["base"] == X86_REG_INVALID
        and op["index"] == X86_REG_INVALID
        and 0 <= op["disp"] <= 60
    )


def build_cfg_function(
    view: PEImageView,
    entry_va: int,
    md: Cs,
    *,
    allow_indirect_calls: bool = True,
    allow_self_recursion: bool = True,
    allow_seh: bool = True,
    allow_ltcg_regs: bool = True,
    callee_sigs: dict[int, int] | None = None,
    max_func_bytes: int = MAX_FUNC_BYTES,
    max_insns: int = MAX_FUNC_INSNS,
    max_blocks: int = MAX_FUNC_BLOCKS,
) -> CFGFunction:
    """Disassemble a single function once into an O(N) BasicBlock CFG."""
    func = CFGFunction(va=entry_va, end_va=entry_va, size=0, sha256="")
    if not (view.text_va <= entry_va < view.text_end):
        func.reject_reason = "out_of_text"
        return func

    max_end = min(view.text_end, entry_va + max_func_bytes)

    # Phase 1: Worklist reachability disassembly
    decoded_by_va: dict[int, DecodedInsn] = {}
    leaders: set[int] = {entry_va}
    worklist: list[int] = [entry_va]
    seen_starts: set[int] = set()
    switch_by_jmp_va: dict[int, SwitchInfo] = {}
    recent_insns: dict[int, list[DecodedInsn]] = {}

    while worklist:
        cur_va = worklist.pop()
        if cur_va in seen_starts:
            continue
        if not (entry_va <= cur_va < max_end):
            func.reject_reason = "branch_out_of_bounds"
            return func
        seen_starts.add(cur_va)
        cur_seq: list[DecodedInsn] = []

        va = cur_va
        while entry_va <= va < max_end:
            if va in decoded_by_va:
                break
            if len(decoded_by_va) >= max_insns:
                func.reject_reason = "too_many_insns"
                return func
            off = va - view.text_va
            chunk = view.text_data[off : min(len(view.text_data), off + 16)]
            ins_iter = md.disasm(chunk, va, count=1)
            ins = next(ins_iter, None)
            if ins is None:
                func.reject_reason = "decode_error"
                return func
            di = _serialize_insn(ins)
            mn = di.mnemonic

            # Reject unsupported / privileged / segment-override instructions
            if mn not in SUPPORTED_MNEMONICS:
                func.reject_reason = f"unsupported_insn:{mn}"
                return func
            for op in di.operands:
                if op["type"] == X86_OP_MEM and op["seg"] != X86_REG_INVALID:
                    if allow_seh and _is_fs_seh_mem(op):
                        func.has_seh = True
                    elif _is_string_es_mem(mn, op):
                        pass
                    else:
                        func.reject_reason = "segment_override"
                        return func
                if op["type"] == X86_OP_REG:
                    r = op["reg"]
                    if (
                        r not in REG32_MAP
                        and r not in REG16_MAP
                        and r not in REG8L_MAP
                        and r not in REG8H_MAP
                        and r not in XMM_MAP
                        and r not in ST_MAP
                    ):
                        func.reject_reason = f"unsupported_reg:{r}"
                        return func

            decoded_by_va[va] = di
            cur_seq.append(di)
            recent_insns[va] = cur_seq[-8:]
            next_va = va + di.size

            # Track feature flags
            if any(op["type"] == X86_OP_REG and op["reg"] in XMM_MAP for op in di.operands):
                func.has_sse = True
            if mn in PACKED_SSE_MNEMONICS:
                func.has_packed_sse = True
                func.packed_sse_ops.add(mn)
            if mn.startswith("f") and mn not in ("fnop", "fwait"):
                func.has_x87 = True
            if mn == "rdtsc":
                func.rdtsc_sites.add(va)

            # Control flow handling
            if mn in ("ret", "retn"):
                imm = int(di.operands[0]["imm"]) if (di.operands and di.operands[0]["type"] == X86_OP_IMM) else 0
                if imm > 64 or (imm % 4 != 0):
                    func.reject_reason = "invalid_ret_imm"
                    return func
                if func.ret_imm == 0:
                    func.ret_imm = imm
                elif func.ret_imm != imm:
                    func.reject_reason = "inconsistent_ret_imm"
                    return func
                break

            if mn == "jmp":
                op0 = di.operands[0]
                if op0["type"] == X86_OP_IMM:
                    tgt = u32(op0["imm"])
                    if entry_va <= tgt < max_end:
                        leaders.add(tgt)
                        worklist.append(tgt)
                    elif view.text_va <= tgt < view.text_end:
                        # Tail call to external function
                        func.direct_callees.add(tgt)
                    else:
                        func.reject_reason = "jmp_out_of_text"
                        return func
                elif op0["type"] == X86_OP_MEM:
                    sw = _try_extract_switch_table(view, entry_va, max_end, cur_seq, di)
                    if sw is not None:
                        switch_by_jmp_va[va] = sw
                        func.has_switches = True
                        func.rdata_reads.add(sw.table_va)
                        for _, case_va in sw.cases:
                            leaders.add(case_va)
                            worklist.append(case_va)
                    elif (
                        op0["base"] == X86_REG_INVALID
                        and op0["index"] == X86_REG_INVALID
                        and u32(op0["disp"]) in view.iat_map
                    ):
                        # IAT tail jump
                        func.iat_callees.add(u32(op0["disp"]))
                    else:
                        func.reject_reason = "unsupported_indirect_jmp"
                        return func
                else:
                    func.reject_reason = "unsupported_indirect_jmp"
                    return func
                break

            if mn in JCC_COND or mn in ("jecxz", "loop", "loope", "loopne"):
                tgt = u32(di.operands[0]["imm"])
                if not (entry_va <= tgt < max_end):
                    func.reject_reason = "jcc_out_of_bounds"
                    return func
                leaders.add(tgt)
                leaders.add(next_va)
                worklist.append(tgt)
                worklist.append(next_va)
                break

            if mn == "call":
                op0 = di.operands[0]
                if op0["type"] == X86_OP_IMM:
                    tgt = u32(op0["imm"])
                    if tgt == entry_va:
                        if allow_self_recursion:
                            func.has_self_recursion = True
                        else:
                            func.reject_reason = "direct_self_recursion"
                            return func
                    elif not (view.text_va <= tgt < view.text_end):
                        func.reject_reason = "call_out_of_text"
                        return func
                    else:
                        func.direct_callees.add(tgt)
                elif op0["type"] == X86_OP_MEM and op0["base"] == X86_REG_INVALID and op0["index"] == X86_REG_INVALID:
                    iat_va = u32(op0["disp"])
                    if iat_va in view.iat_map:
                        func.iat_callees.add(iat_va)
                    elif allow_indirect_calls and (view.is_writable(iat_va) or view.is_rdata(iat_va)):
                        func.indirect_calls += 1
                        if view.is_rdata(iat_va):
                            func.rdata_reads.add(iat_va)
                        else:
                            func.global_vas.add(iat_va)
                    else:
                        func.reject_reason = "indirect_mem_call_non_iat"
                        return func
                elif allow_indirect_calls:
                    func.indirect_calls += 1
                else:
                    func.reject_reason = "indirect_call"
                    return func
                va = next_va
                continue

            va = next_va

    if not decoded_by_va:
        func.reject_reason = "empty_cfg"
        return func

    # Check function span & continuity
    min_va = min(decoded_by_va)
    max_ins_va = max(decoded_by_va)
    end_va = max_ins_va + decoded_by_va[max_ins_va].size
    if min_va != entry_va or (end_va - entry_va) > max_func_bytes:
        func.reject_reason = "span_exceeded"
        return func

    func.end_va = end_va
    func.size = end_va - entry_va
    raw_region = view.text_data[entry_va - view.text_va : end_va - view.text_va]
    func.sha256 = hashlib.sha256(raw_region).hexdigest()

    # Phase 2: Partition decoded instructions into BasicBlocks at leaders
    sorted_vas = sorted(decoded_by_va)
    valid_leaders = sorted(v for v in leaders if v in decoded_by_va)
    if len(valid_leaders) > max_blocks:
        func.reject_reason = "too_many_blocks"
        return func
    leader_set = set(valid_leaders)

    for b_va in valid_leaders:
        bb = BasicBlock(va=b_va, end_va=b_va)
        va = b_va
        while va in decoded_by_va:
            if va != b_va and va in leader_set:
                # Fallthrough into next basic block
                bb.succs.append(va)
                break
            di = decoded_by_va[va]
            bb.insns.append(di)
            next_va = va + di.size
            bb.end_va = next_va
            mn = di.mnemonic
            if mn in ("ret", "retn"):
                break
            if mn == "jmp":
                if va in switch_by_jmp_va:
                    sw = switch_by_jmp_va[va]
                    bb.switch_info = sw
                    for _, cva in sw.cases:
                        if cva not in bb.succs:
                            bb.succs.append(cva)
                elif di.operands[0]["type"] == X86_OP_IMM:
                    tgt = u32(di.operands[0]["imm"])
                    if tgt in leader_set:
                        bb.succs.append(tgt)
                break
            if mn in JCC_COND or mn in ("jecxz", "loop", "loope", "loopne"):
                tgt = u32(di.operands[0]["imm"])
                if tgt in leader_set:
                    bb.succs.append(tgt)
                if next_va in leader_set:
                    bb.succs.append(next_va)
                break
            va = next_va
        func.blocks[b_va] = bb

    func.block_order = valid_leaders

    # Phase 3: Detect back-edges (loops), memory refs, arg count, and register liveness
    for b_va in func.block_order:
        bb = func.blocks[b_va]
        for s_va in bb.succs:
            if s_va <= b_va:
                func.has_loops = True
                if s_va in func.blocks:
                    func.blocks[s_va].has_back_edge = True

    # Analyze memory references, local frame usage, stack args, and incoming register liveness
    uses_ebp_frame = False
    if func.blocks[entry_va].insns:
        first2 = func.blocks[entry_va].insns[:3]
        for i in range(len(first2) - 1):
            if (
                first2[i].mnemonic == "push"
                and first2[i].operands[0].get("reg") == X86_REG_EBP
                and first2[i + 1].mnemonic == "mov"
                and first2[i + 1].operands[0].get("reg") == X86_REG_EBP
                and first2[i + 1].operands[1].get("reg") == X86_REG_ESP
            ):
                uses_ebp_frame = True
                func.has_local_frame = True

    max_arg_idx = -1
    if func.ret_imm > 0:
        max_arg_idx = max(max_arg_idx, (func.ret_imm // 4) - 1)

    for b_va in func.block_order:
        bb = func.blocks[b_va]
        for di in bb.insns:
            mn = di.mnemonic
            # Check memory operands for direct addresses (.rdata / globals) and local frame
            for oi, op in enumerate(di.operands):
                if op["type"] == X86_OP_MEM:
                    base_r = op["base"]
                    idx_r = op["index"]
                    disp = op["disp"]
                    if base_r == X86_REG_EBP and disp < 0:
                        func.has_local_frame = True
                    if base_r == X86_REG_ESP and disp < 0:
                        func.has_local_frame = True
                    if mn == "lea" and base_r in (X86_REG_EBP, X86_REG_ESP):
                        func.has_local_frame = True
                    # Stack argument detection
                    if uses_ebp_frame and base_r == X86_REG_EBP and idx_r == X86_REG_INVALID and disp >= 8:
                        aidx = (disp - 8) // 4
                        if 0 <= aidx < MAX_FUNC_ARGS:
                            max_arg_idx = max(max_arg_idx, aidx)
                    elif not uses_ebp_frame and base_r == X86_REG_ESP and idx_r == X86_REG_INVALID and disp >= 4:
                        # Rough upper bound for esp-relative arg reads
                        aidx = (disp - 4) // 4
                        if 0 <= aidx < MAX_FUNC_ARGS:
                            max_arg_idx = max(max_arg_idx, aidx)
                    # Direct absolute address
                    if base_r == X86_REG_INVALID and idx_r == X86_REG_INVALID and mn != "lea":
                        if _is_fs_seh_mem(op):
                            continue
                        addr = u32(disp)
                        if addr in view.iat_map:
                            func.iat_callees.add(addr)
                        elif view.is_rdata(addr):
                            func.rdata_reads.add(addr)
                        elif view.is_writable(addr):
                            span_bytes = max(4, int(op.get("size", 4) or 4))
                            for off_b in range(0, span_bytes, 4):
                                if view.is_writable(addr + off_b):
                                    func.global_vas.add(addr + off_b)
                        else:
                            func.reject_reason = f"unknown_abs_mem:{addr:#x}"
                            return func
                    elif base_r == X86_REG_INVALID and idx_r != X86_REG_INVALID and mn != "lea":
                        # Indexed global or rdata table
                        addr = u32(disp)
                        if view.is_rdata(addr):
                            func.rdata_reads.add(addr)
                        elif view.is_writable(addr):
                            span_bytes = max(4, int(op.get("size", 4) or 4))
                            for off_b in range(0, span_bytes, 4):
                                if view.is_writable(addr + off_b):
                                    func.global_vas.add(addr + off_b)

    # Compute exact CFG-wide backward liveness (live-in at entry_va) over GPRs & XMMs
    entry_live_in = _compute_entry_live_in(func)

    if not allow_ltcg_regs:
        if "eax" in entry_live_in:
            func.reject_reason = "live_in_eax"
            return func
        if any(r in entry_live_in for r in ("ebx", "esi", "edi")):
            func.reject_reason = "live_in_callee_saved"
            return func
        if any(r.startswith("xmm") for r in entry_live_in):
            func.reject_reason = "live_in_xmm"
            return func
        if "edx" in entry_live_in:
            func.reject_reason = "live_in_edx"
            return func

    func.uses_ecx_in = "ecx" in entry_live_in
    func.uses_edx_in = "edx" in entry_live_in
    func.live_in_gprs = [r for r in LTCG_GPR_ORDER if r in entry_live_in]
    func.live_in_xmms = [x for x in LTCG_XMM_ORDER if x in entry_live_in]

    # Statically detect pointer-like live-in GPRs (used as a memory base operand)
    if func.live_in_gprs:
        live_gpr_set = set(func.live_in_gprs)
        for b_va in func.block_order:
            for di in func.blocks[b_va].insns:
                if di.mnemonic == "lea":
                    continue
                for op in di.operands:
                    if op["type"] == X86_OP_MEM and op["base"] in REG32_MAP:
                        br = REG32_MAP[op["base"]]
                        if br in live_gpr_set:
                            func.ptr_gprs.add(br)

    func.arg_count = min(MAX_FUNC_ARGS, max(0, max_arg_idx + 1))
    if func.live_in_gprs or func.live_in_xmms:
        func.calling_conv = "ltcg"
    elif func.uses_ecx_in:
        func.calling_conv = "thiscall"
    elif func.ret_imm > 0:
        func.calling_conv = "stdcall"
    else:
        func.calling_conv = "cdecl"

    # Reject if any direct callee has unknown stdcall_bytes
    for cva in func.direct_callees:
        sb = detect_callee_stdcall_bytes(view, cva, md, callee_sigs=callee_sigs)
        if sb is None:
            func.reject_reason = f"unknown_callee_stdcall:{cva:#x}"
            return func

    # Classify descriptive family tag
    if func.has_switches:
        func.family = "cfg_switch"
    elif func.has_loops:
        func.family = "cfg_loop"
    elif func.has_sse or func.has_x87:
        func.family = "cfg_fp"
    elif len(func.blocks) >= 4:
        func.family = "cfg_branch"
    elif func.has_local_frame:
        func.family = "cfg_frame"
    else:
        func.family = "cfg_linear"

    return func


def _reg_to_gpr32(reg: int) -> str | None:
    if reg in REG32_MAP:
        return REG32_MAP[reg]
    if reg in REG16_MAP:
        return REG16_MAP[reg]
    if reg in REG8L_MAP:
        return REG8L_MAP[reg]
    if reg in REG8H_MAP:
        return REG8H_MAP[reg]
    return None


_XMM_PURE_DST_MNEMONICS: frozenset[str] = frozenset(
    {
        "movss", "movsd", "movaps", "movups", "movapd", "movupd",
        "movdqa", "movdqu", "movd", "movq",
        "cvtsi2ss", "cvtsi2sd", "cvtss2sd", "cvtsd2ss",
        "cvtps2pd", "cvtpd2ps", "cvtdq2ps", "cvttps2dq", "cvtps2dq",
        "cvtdq2pd", "cvtpd2dq", "cvttpd2dq",
        "pshufd", "pshufhw", "pshuflw",
        "sqrtss", "sqrtsd", "sqrtps", "sqrtpd", "rcpss", "rsqrtss", "rcpps", "rsqrtps",
    }
)


def _insn_gpr_rw(di: DecodedInsn) -> tuple[set[str], set[str]]:
    """Return (reads, full_writes) of GPRs and XMMs for CFG backward liveness."""
    reads: set[str] = set()
    writes: set[str] = set()
    mn = di.mnemonic[5:] if di.mnemonic.startswith("lock ") else di.mnemonic

    # Special case: xor reg, reg or sub reg, reg -> pure write (zero idiom)
    if mn in ("xor", "sub") and len(di.operands) == 2:
        o0, o1 = di.operands
        if o0["type"] == X86_OP_REG and o1["type"] == X86_OP_REG and o0["reg"] == o1["reg"]:
            if o0["reg"] in REG32_MAP:
                writes.add(REG32_MAP[o0["reg"]])
                return reads, writes

    # Special case: xorps/xorpd/pxor/pcmpeqd/pcmpeqw/pcmpeqb xmm, xmm -> pure write (zero/ones idiom)
    if mn in ("xorps", "xorpd", "pxor", "pcmpeqd", "pcmpeqw", "pcmpeqb") and len(di.operands) == 2:
        o0, o1 = di.operands
        if (
            o0["type"] == X86_OP_REG
            and o1["type"] == X86_OP_REG
            and o0["reg"] == o1["reg"]
            and o0["reg"] in XMM_MAP
        ):
            writes.add(f"xmm{XMM_MAP[o0['reg']]}")
            return reads, writes

    # Memory operand base/index are always reads
    for op in di.operands:
        if op["type"] == X86_OP_MEM:
            if op["base"] in REG32_MAP:
                reads.add(REG32_MAP[op["base"]])
            if op["index"] in REG32_MAP:
                reads.add(REG32_MAP[op["index"]])

    # XMM operand reads/writes
    for oi, op in enumerate(di.operands):
        if op["type"] == X86_OP_REG and op["reg"] in XMM_MAP:
            xname = f"xmm{XMM_MAP[op['reg']]}"
            if oi == 0 and mn in _XMM_PURE_DST_MNEMONICS:
                writes.add(xname)
            else:
                reads.add(xname)

    if mn in ("mov", "movzx", "movsx", "lea", "cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si", "movmskps", "movmskpd", "pmovmskb", "bsf", "bsr"):
        if len(di.operands) == 2:
            dst, src = di.operands
            if src["type"] == X86_OP_REG:
                g = _reg_to_gpr32(src["reg"])
                if g:
                    reads.add(g)
            if dst["type"] == X86_OP_REG:
                if dst["reg"] in REG32_MAP:
                    writes.add(REG32_MAP[dst["reg"]])
                else:
                    g = _reg_to_gpr32(dst["reg"])
                    if g:
                        reads.add(g)
    elif mn == "movd" and len(di.operands) == 2:
        dst, src = di.operands
        if src["type"] == X86_OP_REG:
            g = _reg_to_gpr32(src["reg"])
            if g:
                reads.add(g)
        if dst["type"] == X86_OP_REG and dst["reg"] in REG32_MAP:
            writes.add(REG32_MAP[dst["reg"]])
    elif mn == "imul" and len(di.operands) == 3:
        dst, src, _ = di.operands
        if src["type"] == X86_OP_REG:
            g = _reg_to_gpr32(src["reg"])
            if g:
                reads.add(g)
        if dst["type"] == X86_OP_REG and dst["reg"] in REG32_MAP:
            writes.add(REG32_MAP[dst["reg"]])
    elif mn == "call":
        # Indirect call via register reads that register
        if di.operands and di.operands[0]["type"] == X86_OP_REG:
            g = _reg_to_gpr32(di.operands[0]["reg"])
            if g:
                reads.add(g)
        # Conservatively assume call might read ecx (thiscall), clobbers eax/ecx/edx
        reads.add("ecx")
        writes.update(("eax", "ecx", "edx"))
    elif mn == "push":
        if di.operands and di.operands[0]["type"] == X86_OP_REG:
            g = _reg_to_gpr32(di.operands[0]["reg"])
            if g and g not in ("ebx", "esi", "edi", "ebp"):
                reads.add(g)
    elif mn == "pop":
        if di.operands and di.operands[0]["type"] == X86_OP_REG and di.operands[0]["reg"] in REG32_MAP:
            writes.add(REG32_MAP[di.operands[0]["reg"]])
    elif mn in ("cdq",):
        reads.add("eax")
        writes.add("edx")
    elif mn in ("cwde", "cbw", "cwd", "sahf", "lahf"):
        reads.add("eax")
    elif mn in ("mul", "imul") and len(di.operands) == 1:
        reads.add("eax")
        if di.operands[0]["type"] == X86_OP_REG:
            g = _reg_to_gpr32(di.operands[0]["reg"])
            if g:
                reads.add(g)
        writes.update(("eax", "edx"))
    elif mn in ("div", "idiv"):
        reads.update(("eax", "edx"))
        if di.operands and di.operands[0]["type"] == X86_OP_REG:
            g = _reg_to_gpr32(di.operands[0]["reg"])
            if g:
                reads.add(g)
        writes.update(("eax", "edx"))
    elif mn in ("movsb", "movsw") or (mn == "movsd" and not _has_xmm_op(di.operands)):
        reads.update(("esi", "edi"))
        writes.update(("esi", "edi"))
    elif mn in ("rep movsb", "rep movsw", "rep movsd"):
        reads.update(("ecx", "esi", "edi"))
        writes.update(("ecx", "esi", "edi"))
    elif mn in ("stosb", "stosw", "stosd"):
        reads.update(("eax", "edi"))
        writes.add("edi")
    elif mn in ("rep stosb", "rep stosw", "rep stosd"):
        reads.update(("eax", "ecx", "edi"))
        writes.update(("ecx", "edi"))
    elif mn in ("lodsb", "lodsw", "lodsd"):
        reads.add("esi")
        writes.add("esi")
        if mn == "lodsd":
            writes.add("eax")
        else:
            reads.add("eax")
    elif mn in ("rep lodsb", "rep lodsw", "rep lodsd"):
        reads.update(("eax", "ecx", "esi"))
        writes.update(("ecx", "esi"))
    elif mn in ("cmpsb", "cmpsw") or (mn == "cmpsd" and not _has_xmm_op(di.operands)):
        reads.update(("esi", "edi"))
        writes.update(("esi", "edi"))
    elif mn in ("repe cmpsb", "repe cmpsw", "repe cmpsd", "repne cmpsb", "repne cmpsw", "repne cmpsd"):
        reads.update(("ecx", "esi", "edi"))
        writes.update(("ecx", "esi", "edi"))
    elif mn in ("scasb", "scasw", "scasd"):
        reads.update(("eax", "edi"))
        writes.add("edi")
    elif mn in ("repe scasb", "repe scasw", "repe scasd", "repne scasb", "repne scasw", "repne scasd"):
        reads.update(("eax", "ecx", "edi"))
        writes.update(("ecx", "edi"))
    elif mn == "rdtsc":
        writes.update(("eax", "edx"))
    elif mn == "xlatb":
        reads.update(("eax", "ebx"))
    elif mn == "salc":
        reads.add("eax")
    elif mn in ("pushal", "pushad"):
        reads.update(("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi"))
    elif mn in ("popal", "popad"):
        writes.update(("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi"))
    elif mn in ("jecxz", "loop", "loope", "loopne"):
        reads.add("ecx")
    else:
        if mn == "cmpxchg":
            reads.add("eax")
        for op in di.operands:
            if op["type"] == X86_OP_REG:
                g = _reg_to_gpr32(op["reg"])
                if g:
                    reads.add(g)

    return reads, writes


def _compute_entry_live_in(func: CFGFunction) -> set[str]:
    """Compute exact backward dataflow live-in registers at `func.va` across all CFG blocks."""
    tracked = {"eax", "ecx", "edx", "ebx", "esi", "edi", *(f"xmm{i}" for i in range(8))}
    bb_use: dict[int, set[str]] = {}
    bb_def: dict[int, set[str]] = {}
    for b_va in func.block_order:
        use_s: set[str] = set()
        def_s: set[str] = set()
        for di in func.blocks[b_va].insns:
            r_reads, r_writes = _insn_gpr_rw(di)
            for r in r_reads:
                if r in tracked and r not in def_s:
                    use_s.add(r)
            for r in r_writes:
                if r in tracked:
                    def_s.add(r)
        bb_use[b_va] = use_s
        bb_def[b_va] = def_s

    live_in: dict[int, set[str]] = {b_va: set() for b_va in func.block_order}
    changed = True
    while changed:
        changed = False
        for b_va in reversed(func.block_order):
            live_out: set[str] = set()
            for s_va in func.blocks[b_va].succs:
                if s_va in live_in:
                    live_out |= live_in[s_va]
            new_in = bb_use[b_va] | (live_out - bb_def[b_va])
            if new_in != live_in[b_va]:
                live_in[b_va] = new_in
                changed = True
    return live_in.get(func.va, set())


# ---------------------------------------------------------------------------
# O(N) Basic-Block C++ Lifter (`lift_cfg_to_cpp`)
# ---------------------------------------------------------------------------


def _cpp_runtime_preamble(ops_type: str) -> str:
    """Emit the zero-warning, zero-CRT C++20 guest CPU state & ALU/SSE/x87 helpers."""
    return f"""namespace {{

constexpr std::uint32_t kFrameBaseVa = {STACK_FRAME_BASE_VA:#010x}u;
constexpr std::uint32_t kFrameSize = {STACK_FRAME_SIZE:#x}u;
constexpr std::uint32_t kStackTopVa = {STACK_TOP_VA:#010x}u;
constexpr std::uint32_t kRetSentinelVa = {RETURN_SENTINEL_VA:#010x}u;
constexpr std::uint32_t kStepBudgetMax = {MAX_STEP_BUDGET}u;

struct XmmVal {{
    std::uint32_t u32[4];
}};

struct CfgCpuState {{
    std::uint32_t eax;
    std::uint32_t ecx;
    std::uint32_t edx;
    std::uint32_t ebx;
    std::uint32_t esi;
    std::uint32_t edi;
    std::uint32_t ebp;
    std::uint32_t esp;
    bool cf;
    bool zf;
    bool sf;
    bool of;
    bool pf;
    bool df;
    std::uint32_t step_budget;
    std::uint32_t seh_chain;
    XmmVal xmm[8];
    double fpu_st[8];
    int fpu_top;
    std::uint16_t fpu_sw;
    std::uint16_t fpu_cw;
}};

[[maybe_unused]] inline void init_cpu_state(CfgCpuState& st, std::uint32_t ecx_val) {{
    st.eax = 0u;
    st.ecx = ecx_val;
    st.edx = 0u;
    st.ebx = 0u;
    st.esi = 0u;
    st.edi = 0u;
    st.ebp = 0u;
    st.esp = kStackTopVa;
    st.cf = false;
    st.zf = false;
    st.sf = false;
    st.of = false;
    st.pf = false;
    st.df = false;
    st.step_budget = 0u;
    st.seh_chain = 0u;
    for (int i = 0; i < 8; ++i) {{
        st.xmm[i].u32[0] = 0u;
        st.xmm[i].u32[1] = 0u;
        st.xmm[i].u32[2] = 0u;
        st.xmm[i].u32[3] = 0u;
        st.fpu_st[i] = 0.0;
    }}
    st.fpu_top = 0;
    st.fpu_sw = 0u;
    st.fpu_cw = 0x027Fu;
}}

[[maybe_unused]] inline bool parity8(std::uint8_t v) {{
    v ^= static_cast<std::uint8_t>(v >> 4);
    v ^= static_cast<std::uint8_t>(v >> 2);
    v ^= static_cast<std::uint8_t>(v >> 1);
    return (v & 1u) == 0u;
}}

[[maybe_unused]] inline float u32_to_f32(std::uint32_t u) {{
    union {{ std::uint32_t i; float f; }} cvt;
    cvt.i = u;
    return cvt.f;
}}

[[maybe_unused]] inline std::uint32_t f32_to_u32(float f) {{
    union {{ std::uint32_t i; float f; }} cvt;
    cvt.f = f;
    return cvt.i;
}}

[[maybe_unused]] inline double u64_to_f64(std::uint64_t u) {{
    union {{ std::uint64_t i; double d; }} cvt;
    cvt.i = u;
    return cvt.d;
}}

[[maybe_unused]] inline std::uint64_t f64_to_u64(double d) {{
    union {{ std::uint64_t i; double d; }} cvt;
    cvt.d = d;
    return cvt.i;
}}

[[maybe_unused]] inline float hw_sqrtf(float x) {{
    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x)));
}}

[[maybe_unused]] inline double hw_sqrtd(double x) {{
    return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(x)));
}}

[[maybe_unused]] inline std::int32_t hw_round_f32_to_i32(float x) {{
    return _mm_cvtss_si32(_mm_set_ss(x));
}}

[[maybe_unused]] inline std::int32_t hw_round_f64_to_i32(double x) {{
    return _mm_cvtsd_si32(_mm_set_sd(x));
}}

[[maybe_unused]] inline std::int32_t hw_trunc_f32_to_i32(float x) {{
    return _mm_cvttss_si32(_mm_set_ss(x));
}}

[[maybe_unused]] inline std::int32_t hw_trunc_f64_to_i32(double x) {{
    return _mm_cvttsd_si32(_mm_set_sd(x));
}}

[[maybe_unused]] inline double i64_to_f64(std::int64_t v) {{
    std::int32_t hi = static_cast<std::int32_t>(static_cast<std::uint64_t>(v) >> 32);
    std::int32_t lo_s = static_cast<std::int32_t>(static_cast<std::uint64_t>(v) & 0xFFFFFFFFu);
    double lo_d = static_cast<double>(lo_s) + ((lo_s < 0) ? 4294967296.0 : 0.0);
    return static_cast<double>(hi) * 4294967296.0 + lo_d;
}}

[[maybe_unused]] inline double xmm_get_f64(const XmmVal& x) {{
    std::uint64_t u = static_cast<std::uint64_t>(x.u32[0]) | (static_cast<std::uint64_t>(x.u32[1]) << 32);
    return u64_to_f64(u);
}}

[[maybe_unused]] inline void xmm_set_f64(XmmVal& x, double d) {{
    std::uint64_t u = f64_to_u64(d);
    x.u32[0] = static_cast<std::uint32_t>(u & 0xFFFFFFFFu);
    x.u32[1] = static_cast<std::uint32_t>(u >> 32);
}}

[[maybe_unused]] inline __m128i xmm_load_si128(const XmmVal& x) {{
    return _mm_set_epi32(
        static_cast<int>(x.u32[3]),
        static_cast<int>(x.u32[2]),
        static_cast<int>(x.u32[1]),
        static_cast<int>(x.u32[0]));
}}

[[maybe_unused]] inline void xmm_store_si128(XmmVal& x, __m128i v) {{
    x.u32[0] = static_cast<std::uint32_t>(_mm_cvtsi128_si32(v));
    x.u32[1] = static_cast<std::uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 4)));
    x.u32[2] = static_cast<std::uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 8)));
    x.u32[3] = static_cast<std::uint32_t>(_mm_cvtsi128_si32(_mm_srli_si128(v, 12)));
}}

[[maybe_unused]] inline __m128 xmm_load_ps(const XmmVal& x) {{
    return _mm_castsi128_ps(xmm_load_si128(x));
}}

[[maybe_unused]] inline void xmm_store_ps(XmmVal& x, __m128 v) {{
    xmm_store_si128(x, _mm_castps_si128(v));
}}

[[maybe_unused]] inline __m128d xmm_load_pd(const XmmVal& x) {{
    return _mm_castsi128_pd(xmm_load_si128(x));
}}

[[maybe_unused]] inline void xmm_store_pd(XmmVal& x, __m128d v) {{
    xmm_store_si128(x, _mm_castpd_si128(v));
}}

[[maybe_unused]] inline __m128 xmm_rcp_ps(__m128 v) {{
    return _mm_div_ps(_mm_set1_ps(1.0f), v);
}}

[[maybe_unused]] inline __m128 xmm_rsqrt_ps(__m128 v) {{
    return _mm_div_ps(_mm_set1_ps(1.0f), _mm_sqrt_ps(v));
}}

[[maybe_unused]] inline std::uint8_t mem_r8(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    (void)st;
    return ops->read_u8(addr);
}}

[[maybe_unused]] inline std::uint16_t mem_r16(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    (void)st;
    return ops->read_u16(addr);
}}

[[maybe_unused]] inline std::uint32_t mem_r32(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    (void)st;
    return ops->read_u32(addr);
}}

[[maybe_unused]] inline std::uint64_t mem_r64(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    std::uint64_t lo = mem_r32(st, ops, addr);
    std::uint64_t hi = mem_r32(st, ops, addr + 4u);
    return lo | (hi << 32);
}}

[[maybe_unused]] inline void mem_w8(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr, std::uint8_t val) {{
    (void)st;
    ops->write_u8(addr, val);
}}

[[maybe_unused]] inline void mem_w16(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr, std::uint16_t val) {{
    (void)st;
    ops->write_u16(addr, val);
}}

[[maybe_unused]] inline void mem_w32(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr, std::uint32_t val) {{
    (void)st;
    ops->write_u32(addr, val);
}}

[[maybe_unused]] inline void mem_w64(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr, std::uint64_t val) {{
    mem_w32(st, ops, addr, static_cast<std::uint32_t>(val & 0xFFFFFFFFu));
    mem_w32(st, ops, addr + 4u, static_cast<std::uint32_t>(val >> 32));
}}

[[maybe_unused]] inline __m128i mem_r128_si128(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    std::uint32_t w0 = mem_r32(st, ops, addr);
    std::uint32_t w1 = mem_r32(st, ops, addr + 4u);
    std::uint32_t w2 = mem_r32(st, ops, addr + 8u);
    std::uint32_t w3 = mem_r32(st, ops, addr + 12u);
    return _mm_set_epi32(
        static_cast<int>(w3),
        static_cast<int>(w2),
        static_cast<int>(w1),
        static_cast<int>(w0));
}}

[[maybe_unused]] inline __m128 mem_r128_ps(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    return _mm_castsi128_ps(mem_r128_si128(st, ops, addr));
}}

[[maybe_unused]] inline __m128d mem_r128_pd(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    return _mm_castsi128_pd(mem_r128_si128(st, ops, addr));
}}

[[maybe_unused]] inline __m128i mem_r64_si128(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    std::uint32_t w0 = mem_r32(st, ops, addr);
    std::uint32_t w1 = mem_r32(st, ops, addr + 4u);
    return _mm_set_epi32(0, 0, static_cast<int>(w1), static_cast<int>(w0));
}}

[[maybe_unused]] inline __m128 mem_r64_ps(CfgCpuState& st, const {ops_type}* ops, std::uint32_t addr) {{
    return _mm_castsi128_ps(mem_r64_si128(st, ops, addr));
}}

[[maybe_unused]] inline void push32(CfgCpuState& st, const {ops_type}* ops, std::uint32_t val) {{
    st.esp -= 4u;
    mem_w32(st, ops, st.esp, val);
}}

[[maybe_unused]] inline std::uint32_t pop32(CfgCpuState& st, const {ops_type}* ops) {{
    std::uint32_t v = mem_r32(st, ops, st.esp);
    st.esp += 4u;
    return v;
}}

[[maybe_unused]] inline void set_flags_logic(CfgCpuState& st, std::uint32_t res, std::uint32_t bits) {{
    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    std::uint32_t sign = 1u << (bits - 1u);
    res &= mask;
    st.cf = false;
    st.of = false;
    st.zf = (res == 0u);
    st.sf = ((res & sign) != 0u);
    st.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));
}}

[[maybe_unused]] inline std::uint32_t alu_add(CfgCpuState& st, std::uint32_t a, std::uint32_t b, std::uint32_t bits, bool with_cf = false) {{
    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    std::uint32_t sign = 1u << (bits - 1u);
    std::uint64_t ua = a & mask;
    std::uint64_t ub = b & mask;
    std::uint64_t c = (with_cf && st.cf) ? 1ull : 0ull;
    std::uint64_t sum = ua + ub + c;
    std::uint32_t res = static_cast<std::uint32_t>(sum) & mask;
    st.cf = (sum > mask);
    st.zf = (res == 0u);
    st.sf = ((res & sign) != 0u);
    st.of = (((~(static_cast<std::uint32_t>(ua) ^ static_cast<std::uint32_t>(ub))) & (static_cast<std::uint32_t>(ua) ^ res) & sign) != 0u);
    st.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));
    return res;
}}

[[maybe_unused]] inline std::uint32_t alu_sub(CfgCpuState& st, std::uint32_t a, std::uint32_t b, std::uint32_t bits, bool with_cf = false) {{
    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    std::uint32_t sign = 1u << (bits - 1u);
    std::uint64_t ua = a & mask;
    std::uint64_t ub = b & mask;
    std::uint64_t c = (with_cf && st.cf) ? 1ull : 0ull;
    std::uint64_t diff = ua - ub - c;
    std::uint32_t res = static_cast<std::uint32_t>(diff) & mask;
    st.cf = (ua < ub + c);
    st.zf = (res == 0u);
    st.sf = ((res & sign) != 0u);
    st.of = (((static_cast<std::uint32_t>(ua) ^ static_cast<std::uint32_t>(ub)) & (static_cast<std::uint32_t>(ua) ^ res) & sign) != 0u);
    st.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));
    return res;
}}

[[maybe_unused]] inline std::uint32_t alu_inc(CfgCpuState& st, std::uint32_t a, std::uint32_t bits) {{
    bool saved_cf = st.cf;
    std::uint32_t res = alu_add(st, a, 1u, bits, false);
    st.cf = saved_cf;
    return res;
}}

[[maybe_unused]] inline std::uint32_t alu_dec(CfgCpuState& st, std::uint32_t a, std::uint32_t bits) {{
    bool saved_cf = st.cf;
    std::uint32_t res = alu_sub(st, a, 1u, bits, false);
    st.cf = saved_cf;
    return res;
}}

[[maybe_unused]] inline std::uint32_t alu_shl(CfgCpuState& st, std::uint32_t a, std::uint32_t cnt, std::uint32_t bits) {{
    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    std::uint32_t sign = 1u << (bits - 1u);
    cnt &= 31u;
    a &= mask;
    if (cnt == 0u) return a;
    std::uint32_t res = (cnt >= bits) ? 0u : ((a << cnt) & mask);
    st.cf = (cnt <= bits) ? (((a >> (bits - cnt)) & 1u) != 0u) : false;
    st.zf = (res == 0u);
    st.sf = ((res & sign) != 0u);
    if (cnt == 1u) st.of = ((((res & sign) != 0u) != st.cf));
    st.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));
    return res;
}}

[[maybe_unused]] inline std::uint32_t alu_shr(CfgCpuState& st, std::uint32_t a, std::uint32_t cnt, std::uint32_t bits) {{
    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    std::uint32_t sign = 1u << (bits - 1u);
    cnt &= 31u;
    a &= mask;
    if (cnt == 0u) return a;
    std::uint32_t res = (cnt >= bits) ? 0u : (a >> cnt);
    st.cf = (cnt <= bits) ? (((a >> (cnt - 1u)) & 1u) != 0u) : false;
    st.zf = (res == 0u);
    st.sf = ((res & sign) != 0u);
    if (cnt == 1u) st.of = ((a & sign) != 0u);
    st.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));
    return res;
}}

[[maybe_unused]] inline std::uint32_t alu_sar(CfgCpuState& st, std::uint32_t a, std::uint32_t cnt, std::uint32_t bits) {{
    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    std::uint32_t sign = 1u << (bits - 1u);
    cnt &= 31u;
    a &= mask;
    if (cnt == 0u) return a;
    std::int32_t sa = static_cast<std::int32_t>(a << (32u - bits)) >> (32u - bits);
    std::uint32_t res = static_cast<std::uint32_t>(sa >> ((cnt >= 31u) ? 31u : cnt)) & mask;
    st.cf = (cnt <= bits) ? (((a >> (cnt - 1u)) & 1u) != 0u) : ((a & sign) != 0u);
    st.zf = (res == 0u);
    st.sf = ((res & sign) != 0u);
    if (cnt == 1u) st.of = false;
    st.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));
    return res;
}}

[[maybe_unused]] inline void set_flags_fcom(CfgCpuState& st, double a, double b) {{
    st.of = false;
    st.sf = false;
    if ((a != a) || (b != b)) {{
        st.zf = true;
        st.cf = true;
        st.pf = true;
    }} else if (a == b) {{
        st.zf = true;
        st.cf = false;
        st.pf = false;
    }} else if (a < b) {{
        st.zf = false;
        st.cf = true;
        st.pf = false;
    }} else {{
        st.zf = false;
        st.cf = false;
        st.pf = false;
    }}
}}

[[maybe_unused]] inline void fpu_push(CfgCpuState& st, double v) {{
    st.fpu_top = (st.fpu_top - 1) & 7;
    st.fpu_st[st.fpu_top] = v;
}}

[[maybe_unused]] inline double fpu_pop(CfgCpuState& st) {{
    double v = st.fpu_st[st.fpu_top];
    st.fpu_top = (st.fpu_top + 1) & 7;
    return v;
}}

[[maybe_unused]] inline double& fpu_reg(CfgCpuState& st, int idx) {{
    return st.fpu_st[(st.fpu_top + idx) & 7];
}}

[[maybe_unused]] inline void set_df(CfgCpuState& st, bool val) {{
    st.df = val;
}}

}} // namespace
"""


def _fmt_u32(val: int) -> str:
    return f"{u32(val):#010x}u"


def _emit_mem_addr(op: dict[str, Any]) -> str:
    parts: list[str] = []
    if op["base"] in REG32_MAP:
        parts.append(f"st.{REG32_MAP[op['base']]}")
    if op["index"] in REG32_MAP:
        idx_expr = f"st.{REG32_MAP[op['index']]}"
        if op["scale"] > 1:
            idx_expr = f"({idx_expr} * {op['scale']}u)"
        parts.append(idx_expr)
    disp = op["disp"]
    if disp != 0 or not parts:
        if disp < 0:
            if parts:
                return f"({' + '.join(parts)} - {u32(-disp):#x}u)"
            return _fmt_u32(disp)
        parts.append(f"{u32(disp):#x}u")
    return "(" + " + ".join(parts) + ")" if len(parts) > 1 else parts[0]


def _emit_read_op(op: dict[str, Any], force_bits: int | None = None) -> str:
    otype = op["type"]
    bits = force_bits or (op["size"] * 8)
    if otype == X86_OP_IMM:
        mask = 0xFFFFFFFF if bits >= 32 else ((1 << bits) - 1)
        return f"{(int(op['imm']) & mask):#x}u"
    if otype == X86_OP_REG:
        r = op["reg"]
        if r in REG32_MAP:
            return f"st.{REG32_MAP[r]}"
        if r in REG16_MAP:
            return f"(st.{REG16_MAP[r]} & 0xFFFFu)"
        if r in REG8L_MAP:
            return f"(st.{REG8L_MAP[r]} & 0xFFu)"
        if r in REG8H_MAP:
            return f"((st.{REG8H_MAP[r]} >> 8) & 0xFFu)"
        if r in XMM_MAP:
            return f"st.xmm[{XMM_MAP[r]}].u32[0]"
        return "0u"
    if otype == X86_OP_MEM:
        addr = _emit_mem_addr(op)
        if bits == 8:
            return f"static_cast<std::uint32_t>(mem_r8(st, ops, {addr}))"
        if bits == 16:
            return f"static_cast<std::uint32_t>(mem_r16(st, ops, {addr}))"
        return f"mem_r32(st, ops, {addr})"
    return "0u"


def _emit_write_op(op: dict[str, Any], val_expr: str, force_bits: int | None = None) -> str:
    otype = op["type"]
    bits = force_bits or (op["size"] * 8)
    if otype == X86_OP_REG:
        r = op["reg"]
        if r in REG32_MAP:
            return f"st.{REG32_MAP[r]} = ({val_expr});"
        if r in REG16_MAP:
            p = REG16_MAP[r]
            return f"st.{p} = (st.{p} & 0xFFFF0000u) | (({val_expr}) & 0xFFFFu);"
        if r in REG8L_MAP:
            p = REG8L_MAP[r]
            return f"st.{p} = (st.{p} & 0xFFFFFF00u) | (({val_expr}) & 0xFFu);"
        if r in REG8H_MAP:
            p = REG8H_MAP[r]
            return f"st.{p} = (st.{p} & 0xFFFF00FFu) | ((({val_expr}) & 0xFFu) << 8);"
    if otype == X86_OP_MEM:
        addr = _emit_mem_addr(op)
        if bits == 8:
            return f"mem_w8(st, ops, {addr}, static_cast<std::uint8_t>(({val_expr}) & 0xFFu));"
        if bits == 16:
            return f"mem_w16(st, ops, {addr}, static_cast<std::uint16_t>(({val_expr}) & 0xFFFFu));"
        return f"mem_w32(st, ops, {addr}, ({val_expr}));"
    return "/* unhandled write */;"


def _emit_read_f32(op: dict[str, Any]) -> str:
    if op["type"] == X86_OP_REG and op["reg"] in XMM_MAP:
        return f"u32_to_f32(st.xmm[{XMM_MAP[op['reg']]}].u32[0])"
    if op["type"] == X86_OP_MEM:
        return f"u32_to_f32(mem_r32(st, ops, {_emit_mem_addr(op)}))"
    return "0.0f"


def _emit_read_f64(op: dict[str, Any]) -> str:
    if op["type"] == X86_OP_REG and op["reg"] in XMM_MAP:
        return f"xmm_get_f64(st.xmm[{XMM_MAP[op['reg']]}])"
    if op["type"] == X86_OP_MEM:
        return f"u64_to_f64(mem_r64(st, ops, {_emit_mem_addr(op)}))"
    return "0.0"


def _lift_single_insn(
    di: DecodedInsn,
    func: CFGFunction,
    callee_stdcall_map: dict[int, int],
    iat_tramp_map: dict[int, tuple[int, int]],
    used_labels: set[int],
    lines: list[str],
    ind: str,
    *,
    self_impl_name: str | None = None,
    emit_simd_intrinsics: bool = True,
) -> None:
    mn = di.mnemonic[5:] if di.mnemonic.startswith("lock ") else di.mnemonic
    ops = di.operands

    if mn in (
        "nop", "fnop", "fclex", "fnclex", "fldcw",
        "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw",
        "wait", "fwait", "pause", "lfence", "mfence", "sfence",
    ):
        return

    # --- Control Flow ---
    if mn in ("ret", "retn"):
        imm = int(ops[0]["imm"]) if (ops and ops[0]["type"] == X86_OP_IMM) else 0
        lines.append(f"{ind}st.esp += {4 + imm}u;")
        lines.append(f"{ind}goto L_exit;")
        return

    if mn == "jmp":
        if ops[0]["type"] == X86_OP_IMM:
            tgt = u32(ops[0]["imm"])
            if tgt in func.blocks:
                used_labels.add(tgt)
                lines.append(f"{ind}goto L_{tgt:08x};")
            else:
                # Tail call to direct external callee
                lines.append(
                    f"{ind}st.eax = ops->call_fn({_fmt_u32(tgt)}, st.ecx, "
                    f"mem_r32(st, ops, st.esp + 4u), mem_r32(st, ops, st.esp + 8u), "
                    f"mem_r32(st, ops, st.esp + 12u), mem_r32(st, ops, st.esp + 16u));"
                )
                lines.append(f"{ind}goto L_exit;")
        elif ops[0]["type"] == X86_OP_MEM:
            addr = u32(ops[0]["disp"])
            if addr in iat_tramp_map:
                t_va, _ = iat_tramp_map[addr]
                lines.append(
                    f"{ind}st.eax = ops->call_fn({_fmt_u32(t_va)}, st.ecx, "
                    f"mem_r32(st, ops, st.esp + 4u), mem_r32(st, ops, st.esp + 8u), "
                    f"mem_r32(st, ops, st.esp + 12u), mem_r32(st, ops, st.esp + 16u));"
                )
                lines.append(f"{ind}goto L_exit;")
        return

    if mn in JCC_COND:
        tgt = u32(ops[0]["imm"])
        used_labels.add(tgt)
        lines.append(f"{ind}if ({JCC_COND[mn]}) goto L_{tgt:08x};")
        return

    if mn == "jecxz":
        tgt = u32(ops[0]["imm"])
        used_labels.add(tgt)
        lines.append(f"{ind}if (st.ecx == 0u) goto L_{tgt:08x};")
        return

    if mn in ("loop", "loope", "loopne"):
        tgt = u32(ops[0]["imm"])
        used_labels.add(tgt)
        lines.append(f"{ind}--st.ecx;")
        if mn == "loop":
            lines.append(f"{ind}if (st.ecx != 0u) goto L_{tgt:08x};")
        elif mn == "loope":
            lines.append(f"{ind}if (st.ecx != 0u && st.zf) goto L_{tgt:08x};")
        else:
            lines.append(f"{ind}if (st.ecx != 0u && !st.zf) goto L_{tgt:08x};")
        return

    if mn == "call":
        if ops[0]["type"] == X86_OP_IMM:
            tgt = u32(ops[0]["imm"])
            if tgt == func.va and self_impl_name is not None:
                next_va = u32(di.va + di.size)
                lines.append(f"{ind}push32(st, ops, {_fmt_u32(next_va)});")
                lines.append(f"{ind}{self_impl_name}(st, ops, depth + 1u);")
            else:
                sb = callee_stdcall_map.get(tgt, 0)
                lines.append(
                    f"{ind}st.eax = ops->call_fn({_fmt_u32(tgt)}, st.ecx, "
                    f"mem_r32(st, ops, st.esp), mem_r32(st, ops, st.esp + 4u), "
                    f"mem_r32(st, ops, st.esp + 8u), mem_r32(st, ops, st.esp + 12u));"
                )
                lines.append(f"{ind}st.edx = 0u;")
                if sb:
                    lines.append(f"{ind}st.esp += {sb}u;")
        elif (
            ops[0]["type"] == X86_OP_MEM
            and ops[0]["base"] == X86_REG_INVALID
            and ops[0]["index"] == X86_REG_INVALID
            and u32(ops[0]["disp"]) in iat_tramp_map
        ):
            iat_va = u32(ops[0]["disp"])
            t_va, sb = iat_tramp_map[iat_va]
            lines.append(
                f"{ind}st.eax = ops->call_fn({_fmt_u32(t_va)}, st.ecx, "
                f"mem_r32(st, ops, st.esp), mem_r32(st, ops, st.esp + 4u), "
                f"mem_r32(st, ops, st.esp + 8u), mem_r32(st, ops, st.esp + 12u));"
            )
            lines.append(f"{ind}st.edx = 0u;")
            if sb:
                lines.append(f"{ind}st.esp += {sb}u;")
        else:
            tgt_expr = _emit_read_op(ops[0], 32)
            lines.append(
                f"{ind}st.eax = ops->call_fn({tgt_expr}, st.ecx, "
                f"mem_r32(st, ops, st.esp), mem_r32(st, ops, st.esp + 4u), "
                f"mem_r32(st, ops, st.esp + 8u), mem_r32(st, ops, st.esp + 12u));"
            )
            lines.append(f"{ind}st.edx = 0u;")
        return

    # --- Data Movement ---
    if mn == "mov":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{_emit_write_op(ops[0], _emit_read_op(ops[1], bits), bits)}")
        return

    if mn == "movzx":
        src_bits = ops[1]["size"] * 8
        dst_bits = ops[0]["size"] * 8
        lines.append(f"{ind}{_emit_write_op(ops[0], _emit_read_op(ops[1], src_bits), dst_bits)}")
        return

    if mn == "movsx":
        src_bits = ops[1]["size"] * 8
        dst_bits = ops[0]["size"] * 8
        src_e = _emit_read_op(ops[1], src_bits)
        if src_bits == 8:
            val_e = f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int8_t>({src_e})))"
        else:
            val_e = f"static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>({src_e})))"
        lines.append(f"{ind}{_emit_write_op(ops[0], val_e, dst_bits)}")
        return

    if mn == "lea":
        lines.append(f"{ind}{_emit_write_op(ops[0], _emit_mem_addr(ops[1]), 32)}")
        return

    if mn == "push":
        lines.append(f"{ind}push32(st, ops, {_emit_read_op(ops[0], 32)});")
        return

    if mn == "pop":
        lines.append(f"{ind}{_emit_write_op(ops[0], 'pop32(st, ops)', 32)}")
        return

    if mn == "leave":
        lines.append(f"{ind}st.esp = st.ebp;")
        lines.append(f"{ind}st.ebp = pop32(st, ops);")
        return

    if mn == "xchg":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{{ std::uint32_t t_ = {_emit_read_op(ops[0], bits)}; {_emit_write_op(ops[0], _emit_read_op(ops[1], bits), bits)} {_emit_write_op(ops[1], 't_', bits)} }}")
        return

    if mn == "bswap":
        r = REG32_MAP[ops[0]["reg"]]
        lines.append(f"{ind}st.{r} = ((st.{r} & 0xFFu) << 24) | ((st.{r} & 0xFF00u) << 8) | ((st.{r} >> 8) & 0xFF00u) | ((st.{r} >> 24) & 0xFFu);")
        return

    if mn == "cdq":
        lines.append(f"{ind}st.edx = (st.eax & 0x80000000u) ? 0xFFFFFFFFu : 0u;")
        return

    if mn == "cwde":
        lines.append(f"{ind}st.eax = static_cast<std::uint32_t>(static_cast<std::int32_t>(static_cast<std::int16_t>(st.eax & 0xFFFFu)));")
        return

    if mn == "cbw":
        lines.append(f"{ind}st.eax = (st.eax & 0xFFFF0000u) | (static_cast<std::uint32_t>(static_cast<std::int16_t>(static_cast<std::int8_t>(st.eax & 0xFFu))) & 0xFFFFu);")
        return

    if mn == "cwd":
        lines.append(f"{ind}st.edx = (st.edx & 0xFFFF0000u) | ((st.eax & 0x8000u) ? 0xFFFFu : 0u);")
        return

    if mn == "sahf":
        lines.append(f"{ind}{{ std::uint32_t ah_ = (st.eax >> 8) & 0xFFu; st.cf = (ah_ & 1u) != 0u; st.pf = (ah_ & 4u) != 0u; st.zf = (ah_ & 0x40u) != 0u; st.sf = (ah_ & 0x80u) != 0u; }}")
        return

    if mn == "lahf":
        lines.append(f"{ind}{{ std::uint32_t ah_ = 2u | (st.cf ? 1u : 0u) | (st.pf ? 4u : 0u) | (st.zf ? 0x40u : 0u) | (st.sf ? 0x80u : 0u); st.eax = (st.eax & 0xFFFF00FFu) | (ah_ << 8); }}")
        return

    if mn == "clc":
        lines.append(f"{ind}st.cf = false;")
        return

    if mn == "stc":
        lines.append(f"{ind}st.cf = true;")
        return

    if mn == "cmc":
        lines.append(f"{ind}st.cf = !st.cf;")
        return

    if mn == "cld":
        lines.append(f"{ind}set_df(st, false);")
        return

    if mn == "std":
        lines.append(f"{ind}set_df(st, true);")
        return

    if mn == "salc":
        lines.append(f"{ind}st.eax = (st.eax & 0xFFFFFF00u) | (st.cf ? 0xFFu : 0u);")
        return

    if mn == "xlatb":
        lines.append(f"{ind}st.eax = (st.eax & 0xFFFFFF00u) | static_cast<std::uint32_t>(mem_r8(st, ops, st.ebx + (st.eax & 0xFFu)));")
        return

    if mn in ("pushal", "pushad"):
        lines.append(f"{ind}{{ std::uint32_t esp0_ = st.esp; push32(st, ops, st.eax); push32(st, ops, st.ecx); push32(st, ops, st.edx); push32(st, ops, st.ebx); push32(st, ops, esp0_); push32(st, ops, st.ebp); push32(st, ops, st.esi); push32(st, ops, st.edi); }}")
        return

    if mn in ("popal", "popad"):
        lines.append(f"{ind}{{ st.edi = pop32(st, ops); st.esi = pop32(st, ops); st.ebp = pop32(st, ops); (void)pop32(st, ops); st.ebx = pop32(st, ops); st.edx = pop32(st, ops); st.ecx = pop32(st, ops); st.eax = pop32(st, ops); }}")
        return

    if mn == "pushfd":
        lines.append(f"{ind}push32(st, ops, 0x202u | (st.cf ? 1u : 0u) | (st.pf ? 4u : 0u) | (st.zf ? 0x40u : 0u) | (st.sf ? 0x80u : 0u) | (st.df ? 0x400u : 0u) | (st.of ? 0x800u : 0u));")
        return

    if mn == "popfd":
        lines.append(f"{ind}{{ std::uint32_t fl_ = pop32(st, ops); st.cf = (fl_ & 1u) != 0u; st.pf = (fl_ & 4u) != 0u; st.zf = (fl_ & 0x40u) != 0u; st.sf = (fl_ & 0x80u) != 0u; st.df = (fl_ & 0x400u) != 0u; st.of = (fl_ & 0x800u) != 0u; }}")
        return

    if mn == "rdtsc":
        lines.append(f"{ind}st.eax = {u32(RDTSC_CONST_VAL):#010x}u;")
        lines.append(f"{ind}st.edx = {u32(RDTSC_CONST_VAL >> 32):#010x}u;")
        return

    if mn in SETCC_COND:
        lines.append(f"{ind}{_emit_write_op(ops[0], f'({SETCC_COND[mn]} ? 1u : 0u)', 8)}")
        return

    if mn in CMOVCC_COND:
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}if ({CMOVCC_COND[mn]}) {{ {_emit_write_op(ops[0], _emit_read_op(ops[1], bits), bits)} }}")
        return

    # --- Integer ALU ---
    if mn in ("add", "adc", "sub", "sbb"):
        bits = ops[0]["size"] * 8
        fn = "alu_add" if mn in ("add", "adc") else "alu_sub"
        wc = "true" if mn in ("adc", "sbb") else "false"
        lines.append(f"{ind}{_emit_write_op(ops[0], f'{fn}(st, {_emit_read_op(ops[0], bits)}, {_emit_read_op(ops[1], bits)}, {bits}u, {wc})', bits)}")
        return

    if mn == "cmp":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}(void)alu_sub(st, {_emit_read_op(ops[0], bits)}, {_emit_read_op(ops[1], bits)}, {bits}u, false);")
        return

    if mn == "test":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}set_flags_logic(st, ({_emit_read_op(ops[0], bits)}) & ({_emit_read_op(ops[1], bits)}), {bits}u);")
        return

    if mn in ("and", "or", "xor"):
        bits = ops[0]["size"] * 8
        c_op = {"and": "&", "or": "|", "xor": "^"}[mn]
        lines.append(f"{ind}{{ std::uint32_t r_ = ({_emit_read_op(ops[0], bits)}) {c_op} ({_emit_read_op(ops[1], bits)}); set_flags_logic(st, r_, {bits}u); {_emit_write_op(ops[0], 'r_', bits)} }}")
        return

    if mn == "inc":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{_emit_write_op(ops[0], f'alu_inc(st, {_emit_read_op(ops[0], bits)}, {bits}u)', bits)}")
        return

    if mn == "dec":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{_emit_write_op(ops[0], f'alu_dec(st, {_emit_read_op(ops[0], bits)}, {bits}u)', bits)}")
        return

    if mn == "neg":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{_emit_write_op(ops[0], f'alu_sub(st, 0u, {_emit_read_op(ops[0], bits)}, {bits}u, false)', bits)}")
        return

    if mn == "not":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{_emit_write_op(ops[0], f'(~({_emit_read_op(ops[0], bits)}))', bits)}")
        return

    if mn == "xadd":
        bits = ops[0]["size"] * 8
        lines.append(f"{ind}{{ std::uint32_t d_ = {_emit_read_op(ops[0], bits)}; std::uint32_t s_ = {_emit_read_op(ops[1], bits)}; std::uint32_t r_ = alu_add(st, d_, s_, {bits}u, false); {_emit_write_op(ops[0], 'r_', bits)} {_emit_write_op(ops[1], 'd_', bits)} }}")
        return

    if mn == "cmpxchg":
        bits = ops[0]["size"] * 8
        mask = "0xFFFFFFFFu" if bits == 32 else f"{(1 << bits) - 1:#x}u"
        lines.append(f"{ind}{{ std::uint32_t d_ = {_emit_read_op(ops[0], bits)}; std::uint32_t a_ = st.eax & {mask}; (void)alu_sub(st, a_, d_, {bits}u, false); if (a_ == d_) {{ {_emit_write_op(ops[0], _emit_read_op(ops[1], bits), bits)} }} else {{ st.eax = (st.eax & ~{mask}) | (d_ & {mask}); }} }}")
        return

    if mn in ("shl", "sal", "shr", "sar"):
        bits = ops[0]["size"] * 8
        fn = "alu_shl" if mn in ("shl", "sal") else f"alu_{mn}"
        cnt_e = _emit_read_op(ops[1], 8) if len(ops) > 1 else "1u"
        lines.append(f"{ind}{_emit_write_op(ops[0], f'{fn}(st, {_emit_read_op(ops[0], bits)}, {cnt_e}, {bits}u)', bits)}")
        return

    if mn in ("rol", "ror"):
        bits = ops[0]["size"] * 8
        cnt_e = _emit_read_op(ops[1], 8) if len(ops) > 1 else "1u"
        if mn == "rol":
            lines.append(f"{ind}{{ std::uint32_t c_ = ({cnt_e}) & {bits - 1}u; std::uint32_t v_ = {_emit_read_op(ops[0], bits)}; if (c_ != 0u) {{ v_ = (v_ << c_) | (v_ >> ({bits}u - c_)); st.cf = (v_ & 1u) != 0u; }} {_emit_write_op(ops[0], 'v_', bits)} }}")
        else:
            lines.append(f"{ind}{{ std::uint32_t c_ = ({cnt_e}) & {bits - 1}u; std::uint32_t v_ = {_emit_read_op(ops[0], bits)}; if (c_ != 0u) {{ v_ = (v_ >> c_) | (v_ << ({bits}u - c_)); st.cf = ((v_ >> {bits - 1}u) & 1u) != 0u; }} {_emit_write_op(ops[0], 'v_', bits)} }}")
        return

    if mn in ("rcl", "rcr"):
        bits = ops[0]["size"] * 8
        mask = "0xFFFFFFFFull" if bits == 32 else f"{(1 << bits) - 1:#x}ull"
        ext_mask = f"{(1 << (bits + 1)) - 1:#x}ull"
        cnt_e = _emit_read_op(ops[1], 8) if len(ops) > 1 else "1u"
        if mn == "rcl":
            lines.append(
                f"{ind}{{ std::uint32_t raw_c_ = ({cnt_e}) & 31u; std::uint32_t c_ = raw_c_ % {bits + 1}u; "
                f"if (c_ != 0u) {{ std::uint64_t ext_ = (static_cast<std::uint64_t>({_emit_read_op(ops[0], bits)}) & {mask}) | (st.cf ? (1ull << {bits}u) : 0ull); "
                f"std::uint64_t rot_ = ((ext_ << c_) | (ext_ >> ({bits + 1}u - c_))) & {ext_mask}; "
                f"std::uint32_t r_ = static_cast<std::uint32_t>(rot_ & {mask}); "
                f"st.cf = ((rot_ >> {bits}u) & 1ull) != 0ull; "
                f"if (raw_c_ == 1u) st.of = ((((r_ >> {bits - 1}u) & 1u) != 0u) != st.cf); "
                f"{_emit_write_op(ops[0], 'r_', bits)} }} }}"
            )
        else:
            lines.append(
                f"{ind}{{ std::uint32_t raw_c_ = ({cnt_e}) & 31u; std::uint32_t c_ = raw_c_ % {bits + 1}u; "
                f"if (c_ != 0u) {{ std::uint64_t ext_ = (static_cast<std::uint64_t>({_emit_read_op(ops[0], bits)}) & {mask}) | (st.cf ? (1ull << {bits}u) : 0ull); "
                f"std::uint64_t rot_ = ((ext_ >> c_) | (ext_ << ({bits + 1}u - c_))) & {ext_mask}; "
                f"std::uint32_t r_ = static_cast<std::uint32_t>(rot_ & {mask}); "
                f"st.cf = ((rot_ >> {bits}u) & 1ull) != 0ull; "
                f"if (raw_c_ == 1u) st.of = ((((r_ >> {bits - 1}u) ^ (r_ >> {bits - 2}u)) & 1u) != 0u); "
                f"{_emit_write_op(ops[0], 'r_', bits)} }} }}"
            )
        return

    if mn in ("shld", "shrd"):
        bits = ops[0]["size"] * 8
        mask = "0xFFFFFFFFu" if bits == 32 else f"{(1 << bits) - 1:#x}u"
        sign_bit = f"0x{1 << (bits - 1):x}u"
        cnt_e = _emit_read_op(ops[2], 8)
        if mn == "shld":
            lines.append(
                f"{ind}{{ std::uint32_t c_ = ({cnt_e}) & 31u; if (c_ != 0u && c_ <= {bits}u) {{ "
                f"std::uint64_t hi_ = {_emit_read_op(ops[0], bits)} & {mask}; "
                f"std::uint64_t lo_ = {_emit_read_op(ops[1], bits)} & {mask}; "
                f"std::uint32_t r_ = static_cast<std::uint32_t>(((hi_ << {bits}u) | lo_) >> ({bits}u - c_)) & {mask}; "
                f"bool cf_ = ((hi_ >> ({bits}u - c_)) & 1ull) != 0ull; "
                f"set_flags_logic(st, r_, {bits}u); st.cf = cf_; "
                f"if (c_ == 1u) st.of = (((r_ ^ static_cast<std::uint32_t>(hi_)) & {sign_bit}) != 0u); "
                f"{_emit_write_op(ops[0], 'r_', bits)} }} }}"
            )
        else:
            lines.append(
                f"{ind}{{ std::uint32_t c_ = ({cnt_e}) & 31u; if (c_ != 0u && c_ <= {bits}u) {{ "
                f"std::uint64_t lo_ = {_emit_read_op(ops[0], bits)} & {mask}; "
                f"std::uint64_t hi_ = {_emit_read_op(ops[1], bits)} & {mask}; "
                f"std::uint32_t r_ = static_cast<std::uint32_t>(((hi_ << {bits}u) | lo_) >> c_) & {mask}; "
                f"bool cf_ = ((lo_ >> (c_ - 1u)) & 1ull) != 0ull; "
                f"set_flags_logic(st, r_, {bits}u); st.cf = cf_; "
                f"if (c_ == 1u) st.of = (((r_ ^ static_cast<std::uint32_t>(lo_)) & {sign_bit}) != 0u); "
                f"{_emit_write_op(ops[0], 'r_', bits)} }} }}"
            )
        return

    if mn in ("bt", "bts", "btr", "btc"):
        bits = ops[0]["size"] * 8
        if ops[0]["type"] == X86_OP_MEM and ops[1]["type"] == X86_OP_REG:
            rf = "mem_r16" if bits == 16 else "mem_r32"
            wf = "mem_w16" if bits == 16 else "mem_w32"
            cast_t = "std::uint16_t" if bits == 16 else "std::uint32_t"
            bi_expr = (
                f"static_cast<std::int32_t>(static_cast<std::int16_t>({_emit_read_op(ops[1], 16)}))"
                if bits == 16
                else f"static_cast<std::int32_t>({_emit_read_op(ops[1], 32)})"
            )
            lines.append(
                f"{ind}{{ std::int32_t bi_ = {bi_expr}; "
                f"std::int32_t woff_ = (bi_ >= 0) ? (bi_ / {bits}) : -((-bi_ + {bits - 1}) / {bits}); "
                f"std::uint32_t b_ = static_cast<std::uint32_t>(bi_ - woff_ * {bits}); "
                f"std::uint32_t addr_ = ({_emit_mem_addr(ops[0])}) + static_cast<std::uint32_t>(woff_) * {bits // 8}u; "
                f"std::uint32_t v_ = static_cast<std::uint32_t>({rf}(st, ops, addr_)); st.cf = ((v_ >> b_) & 1u) != 0u;"
            )
            if mn == "bts":
                lines.append(f"{ind}  {wf}(st, ops, addr_, static_cast<{cast_t}>(v_ | (1u << b_)));")
            elif mn == "btr":
                lines.append(f"{ind}  {wf}(st, ops, addr_, static_cast<{cast_t}>(v_ & ~(1u << b_)));")
            elif mn == "btc":
                lines.append(f"{ind}  {wf}(st, ops, addr_, static_cast<{cast_t}>(v_ ^ (1u << b_)));")
            lines.append(f"{ind}}}")
        else:
            lines.append(f"{ind}{{ std::uint32_t b_ = ({_emit_read_op(ops[1], bits)}) & {bits - 1}u; std::uint32_t v_ = {_emit_read_op(ops[0], bits)}; st.cf = ((v_ >> b_) & 1u) != 0u;")
            if mn == "bts":
                lines.append(f"{ind}  {_emit_write_op(ops[0], 'v_ | (1u << b_)', bits)}")
            elif mn == "btr":
                lines.append(f"{ind}  {_emit_write_op(ops[0], 'v_ & ~(1u << b_)', bits)}")
            elif mn == "btc":
                lines.append(f"{ind}  {_emit_write_op(ops[0], 'v_ ^ (1u << b_)', bits)}")
            lines.append(f"{ind}}}")
        return

    if mn in ("bsf", "bsr"):
        bits = ops[0]["size"] * 8
        mask = "0xFFFFFFFFu" if bits == 32 else f"{(1 << bits) - 1:#x}u"
        lines.append(f"{ind}{{ std::uint32_t v_ = {_emit_read_op(ops[1], bits)} & {mask}; st.zf = (v_ == 0u); if (v_ != 0u) {{ std::uint32_t idx_ = {'0u' if mn == 'bsf' else f'{bits - 1}u'};")
        if mn == "bsf":
            lines.append(f"{ind}  while ((v_ & (1u << idx_)) == 0u) ++idx_;")
        else:
            lines.append(f"{ind}  while ((v_ & (1u << idx_)) == 0u) --idx_;")
        lines.append(f"{ind}  {_emit_write_op(ops[0], 'idx_', bits)} }} }}")
        return

    if mn == "imul":
        if len(ops) == 1:
            lines.append(f"{ind}{{ std::int64_t p_ = static_cast<std::int64_t>(static_cast<std::int32_t>(st.eax)) * static_cast<std::int64_t>(static_cast<std::int32_t>({_emit_read_op(ops[0], 32)})); st.eax = static_cast<std::uint32_t>(p_); st.edx = static_cast<std::uint32_t>(static_cast<std::uint64_t>(p_) >> 32); bool ov_ = (p_ != static_cast<std::int64_t>(static_cast<std::int32_t>(st.eax))); st.cf = ov_; st.of = ov_; }}")
        elif len(ops) == 2:
            lines.append(f"{ind}{{ std::int64_t p_ = static_cast<std::int64_t>(static_cast<std::int32_t>({_emit_read_op(ops[0], 32)})) * static_cast<std::int64_t>(static_cast<std::int32_t>({_emit_read_op(ops[1], 32)})); std::uint32_t r_ = static_cast<std::uint32_t>(p_); bool ov_ = (p_ != static_cast<std::int64_t>(static_cast<std::int32_t>(r_))); st.cf = ov_; st.of = ov_; {_emit_write_op(ops[0], 'r_', 32)} }}")
        elif len(ops) == 3:
            lines.append(f"{ind}{{ std::int64_t p_ = static_cast<std::int64_t>(static_cast<std::int32_t>({_emit_read_op(ops[1], 32)})) * static_cast<std::int64_t>(static_cast<std::int32_t>({_emit_read_op(ops[2], 32)})); std::uint32_t r_ = static_cast<std::uint32_t>(p_); bool ov_ = (p_ != static_cast<std::int64_t>(static_cast<std::int32_t>(r_))); st.cf = ov_; st.of = ov_; {_emit_write_op(ops[0], 'r_', 32)} }}")
        return

    if mn == "mul":
        lines.append(f"{ind}{{ std::uint64_t p_ = static_cast<std::uint64_t>(st.eax) * static_cast<std::uint64_t>({_emit_read_op(ops[0], 32)}); st.eax = static_cast<std::uint32_t>(p_); st.edx = static_cast<std::uint32_t>(p_ >> 32); st.cf = (st.edx != 0u); st.of = st.cf; }}")
        return

    if mn == "div":
        lines.append(f"{ind}{{ std::uint32_t d_ = {_emit_read_op(ops[0], 32)}; if (d_ != 0u) {{ std::uint64_t num_ = (static_cast<std::uint64_t>(st.edx) << 32) | st.eax; st.eax = static_cast<std::uint32_t>(num_ / d_); st.edx = static_cast<std::uint32_t>(num_ % d_); }} }}")
        return

    if mn == "idiv":
        lines.append(f"{ind}{{ std::int32_t d_ = static_cast<std::int32_t>({_emit_read_op(ops[0], 32)}); if (d_ != 0) {{ std::int64_t num_ = static_cast<std::int64_t>((static_cast<std::uint64_t>(st.edx) << 32) | st.eax); st.eax = static_cast<std::uint32_t>(num_ / d_); st.edx = static_cast<std::uint32_t>(num_ % d_); }} }}")
        return

    # --- String ops (movs/stos/lods/cmps/scas respecting DF flag) ---
    if mn in ("rep movsd", "rep movsb", "rep movsw"):
        w = {"rep movsb": 1, "rep movsw": 2, "rep movsd": 4}[mn]
        rf = {1: "mem_r8", 2: "mem_r16", 4: "mem_r32"}[w]
        wf = {1: "mem_w8", 2: "mem_w16", 4: "mem_w32"}[w]
        lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; while (st.ecx != 0u && ++st.step_budget <= kStepBudgetMax) {{ {wf}(st, ops, st.edi, {rf}(st, ops, st.esi)); st.esi += step_; st.edi += step_; --st.ecx; }} }}")
        return

    if mn in ("rep stosd", "rep stosb", "rep stosw"):
        w = {"rep stosb": 1, "rep stosw": 2, "rep stosd": 4}[mn]
        wf = {1: "mem_w8", 2: "mem_w16", 4: "mem_w32"}[w]
        val_e = {1: "static_cast<std::uint8_t>(st.eax & 0xFFu)", 2: "static_cast<std::uint16_t>(st.eax & 0xFFFFu)", 4: "st.eax"}[w]
        lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; while (st.ecx != 0u && ++st.step_budget <= kStepBudgetMax) {{ {wf}(st, ops, st.edi, {val_e}); st.edi += step_; --st.ecx; }} }}")
        return

    if mn in ("movsb", "movsw") or (mn == "movsd" and not _has_xmm_op(ops)):
        w = {"movsb": 1, "movsw": 2, "movsd": 4}[mn]
        rf = {1: "mem_r8", 2: "mem_r16", 4: "mem_r32"}[w]
        wf = {1: "mem_w8", 2: "mem_w16", 4: "mem_w32"}[w]
        lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; {wf}(st, ops, st.edi, {rf}(st, ops, st.esi)); st.esi += step_; st.edi += step_; }}")
        return

    if mn in ("stosb", "stosw", "stosd"):
        w = {"stosb": 1, "stosw": 2, "stosd": 4}[mn]
        wf = {1: "mem_w8", 2: "mem_w16", 4: "mem_w32"}[w]
        val_e = {1: "static_cast<std::uint8_t>(st.eax & 0xFFu)", 2: "static_cast<std::uint16_t>(st.eax & 0xFFFFu)", 4: "st.eax"}[w]
        lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; {wf}(st, ops, st.edi, {val_e}); st.edi += step_; }}")
        return

    if mn in ("lodsb", "lodsw", "lodsd", "rep lodsb", "rep lodsw", "rep lodsd"):
        is_rep = mn.startswith("rep ")
        base_s = mn[4:] if is_rep else mn
        w = {"lodsb": 1, "lodsw": 2, "lodsd": 4}[base_s]
        rf = {1: "mem_r8", 2: "mem_r16", 4: "mem_r32"}[w]
        assign_e = {
            1: f"st.eax = (st.eax & 0xFFFFFF00u) | static_cast<std::uint32_t>({rf}(st, ops, st.esi));",
            2: f"st.eax = (st.eax & 0xFFFF0000u) | static_cast<std::uint32_t>({rf}(st, ops, st.esi));",
            4: f"st.eax = {rf}(st, ops, st.esi);",
        }[w]
        if is_rep:
            lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; while (st.ecx != 0u && ++st.step_budget <= kStepBudgetMax) {{ {assign_e} st.esi += step_; --st.ecx; }} }}")
        else:
            lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; {assign_e} st.esi += step_; }}")
        return

    if mn in ("cmpsb", "cmpsw") or (mn == "cmpsd" and not _has_xmm_op(ops)) or mn in (
        "repe cmpsb", "repe cmpsw", "repe cmpsd", "repne cmpsb", "repne cmpsw", "repne cmpsd"
    ):
        is_repe = mn.startswith("repe ")
        is_repne = mn.startswith("repne ")
        base_s = mn.split()[-1]
        w = {"cmpsb": 1, "cmpsw": 2, "cmpsd": 4}[base_s]
        bits = w * 8
        rf = {1: "mem_r8", 2: "mem_r16", 4: "mem_r32"}[w]
        cmp_body = f"(void)alu_sub(st, static_cast<std::uint32_t>({rf}(st, ops, st.esi)), static_cast<std::uint32_t>({rf}(st, ops, st.edi)), {bits}u, false); st.esi += step_; st.edi += step_;"
        if is_repe or is_repne:
            brk = "if (!st.zf) break;" if is_repe else "if (st.zf) break;"
            lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; while (st.ecx != 0u && ++st.step_budget <= kStepBudgetMax) {{ {cmp_body} --st.ecx; {brk} }} }}")
        else:
            lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; {cmp_body} }}")
        return

    if mn in (
        "scasb", "scasw", "scasd",
        "repe scasb", "repe scasw", "repe scasd",
        "repne scasb", "repne scasw", "repne scasd",
    ):
        is_repe = mn.startswith("repe ")
        is_repne = mn.startswith("repne ")
        base_s = mn.split()[-1]
        w = {"scasb": 1, "scasw": 2, "scasd": 4}[base_s]
        bits = w * 8
        rf = {1: "mem_r8", 2: "mem_r16", 4: "mem_r32"}[w]
        mask = {1: "0xFFu", 2: "0xFFFFu", 4: "0xFFFFFFFFu"}[w]
        cmp_body = f"(void)alu_sub(st, st.eax & {mask}, static_cast<std::uint32_t>({rf}(st, ops, st.edi)), {bits}u, false); st.edi += step_;"
        if is_repe or is_repne:
            brk = "if (!st.zf) break;" if is_repe else "if (st.zf) break;"
            lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; while (st.ecx != 0u && ++st.step_budget <= kStepBudgetMax) {{ {cmp_body} --st.ecx; {brk} }} }}")
        else:
            lines.append(f"{ind}{{ std::uint32_t step_ = st.df ? {u32(-w):#x}u : {w}u; {cmp_body} }}")
        return

    # --- SSE / SSE2 ---
    if mn == "movss":
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in XMM_MAP:
            d = XMM_MAP[ops[0]["reg"]]
            if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
                s = XMM_MAP[ops[1]["reg"]]
                lines.append(f"{ind}st.xmm[{d}].u32[0] = st.xmm[{s}].u32[0];")
            else:
                lines.append(f"{ind}st.xmm[{d}].u32[0] = mem_r32(st, ops, {_emit_mem_addr(ops[1])}); st.xmm[{d}].u32[1] = 0u; st.xmm[{d}].u32[2] = 0u; st.xmm[{d}].u32[3] = 0u;")
        elif ops[0]["type"] == X86_OP_MEM and ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}mem_w32(st, ops, {_emit_mem_addr(ops[0])}, st.xmm[{s}].u32[0]);")
        return

    if mn == "movsd" and len(ops) == 2:
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in XMM_MAP:
            d = XMM_MAP[ops[0]["reg"]]
            if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
                s = XMM_MAP[ops[1]["reg"]]
                lines.append(f"{ind}st.xmm[{d}].u32[0] = st.xmm[{s}].u32[0]; st.xmm[{d}].u32[1] = st.xmm[{s}].u32[1];")
            else:
                lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[1])}; st.xmm[{d}].u32[0] = mem_r32(st, ops, a_); st.xmm[{d}].u32[1] = mem_r32(st, ops, a_ + 4u); st.xmm[{d}].u32[2] = 0u; st.xmm[{d}].u32[3] = 0u; }}")
        elif ops[0]["type"] == X86_OP_MEM and ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[0])}; mem_w32(st, ops, a_, st.xmm[{s}].u32[0]); mem_w32(st, ops, a_ + 4u, st.xmm[{s}].u32[1]); }}")
        return

    if mn in ("addss", "subss", "mulss", "divss"):
        d = XMM_MAP[ops[0]["reg"]]
        c_op = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/"}[mn]
        lines.append(f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(u32_to_f32(st.xmm[{d}].u32[0]) {c_op} {_emit_read_f32(ops[1])});")
        return

    if mn in ("minss", "maxss"):
        d = XMM_MAP[ops[0]["reg"]]
        cmp_op = "<" if mn == "minss" else ">"
        lines.append(f"{ind}{{ float a_ = u32_to_f32(st.xmm[{d}].u32[0]); float b_ = {_emit_read_f32(ops[1])}; st.xmm[{d}].u32[0] = f32_to_u32((a_ {cmp_op} b_) ? a_ : b_); }}")
        return

    if mn == "sqrtss":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(hw_sqrtf({_emit_read_f32(ops[1])}));")
        return

    if mn == "rcpss":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(1.0f / {_emit_read_f32(ops[1])});")
        return

    if mn == "rsqrtss":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(1.0f / hw_sqrtf({_emit_read_f32(ops[1])}));")
        return

    if mn in ("comiss", "ucomiss"):
        lines.append(f"{ind}set_flags_fcom(st, static_cast<double>({_emit_read_f32(ops[0])}), static_cast<double>({_emit_read_f32(ops[1])}));")
        return

    if mn == "cvtsi2ss":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(static_cast<float>(static_cast<std::int32_t>({_emit_read_op(ops[1], 32)})));")
        return

    if mn in ("cvttss2si", "cvtss2si"):
        if mn == "cvttss2si":
            lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(_mm_cvttss_si32(_mm_set_ss({_emit_read_f32(ops[1])})))', 32)}")
        else:
            lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(hw_round_f32_to_i32({_emit_read_f32(ops[1])}))', 32)}")
        return

    if mn == "cvtss2sd":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_set_f64(st.xmm[{d}], static_cast<double>({_emit_read_f32(ops[1])}));")
        return

    if mn == "cvtsd2ss":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(static_cast<float>({_emit_read_f64(ops[1])}));")
        return

    if mn in ("addsd", "subsd", "mulsd", "divsd"):
        d = XMM_MAP[ops[0]["reg"]]
        c_op = {"addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/"}[mn]
        lines.append(f"{ind}xmm_set_f64(st.xmm[{d}], xmm_get_f64(st.xmm[{d}]) {c_op} {_emit_read_f64(ops[1])});")
        return

    if mn in ("minsd", "maxsd"):
        d = XMM_MAP[ops[0]["reg"]]
        cmp_op = "<" if mn == "minsd" else ">"
        lines.append(f"{ind}{{ double a_ = xmm_get_f64(st.xmm[{d}]); double b_ = {_emit_read_f64(ops[1])}; xmm_set_f64(st.xmm[{d}], (a_ {cmp_op} b_) ? a_ : b_); }}")
        return

    if mn == "sqrtsd":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_set_f64(st.xmm[{d}], hw_sqrtd({_emit_read_f64(ops[1])}));")
        return

    if mn in ("comisd", "ucomisd"):
        lines.append(f"{ind}set_flags_fcom(st, {_emit_read_f64(ops[0])}, {_emit_read_f64(ops[1])});")
        return

    if mn == "cvtsi2sd":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_set_f64(st.xmm[{d}], static_cast<double>(static_cast<std::int32_t>({_emit_read_op(ops[1], 32)})));")
        return

    if mn in ("cvttsd2si", "cvtsd2si"):
        if mn == "cvttsd2si":
            lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(_mm_cvttsd_si32(_mm_set_sd({_emit_read_f64(ops[1])})))', 32)}")
        else:
            lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(hw_round_f64_to_i32({_emit_read_f64(ops[1])}))', 32)}")
        return

    if mn in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu"):
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in XMM_MAP:
            d = XMM_MAP[ops[0]["reg"]]
            if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
                s = XMM_MAP[ops[1]["reg"]]
                lines.append(f"{ind}st.xmm[{d}] = st.xmm[{s}];")
            else:
                lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[1])}; for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[{d}].u32[i_] = mem_r32(st, ops, a_ + i_ * 4u); }}")
        elif ops[0]["type"] == X86_OP_MEM and ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[0])}; for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) mem_w32(st, ops, a_ + i_ * 4u, st.xmm[{s}].u32[i_]); }}")
        return

    if mn == "movd":
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in XMM_MAP:
            d = XMM_MAP[ops[0]["reg"]]
            lines.append(f"{ind}st.xmm[{d}].u32[0] = {_emit_read_op(ops[1], 32)}; st.xmm[{d}].u32[1] = 0u; st.xmm[{d}].u32[2] = 0u; st.xmm[{d}].u32[3] = 0u;")
        elif ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}{_emit_write_op(ops[0], f'st.xmm[{s}].u32[0]', 32)}")
        return

    if mn == "movq":
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in XMM_MAP:
            d = XMM_MAP[ops[0]["reg"]]
            if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
                s = XMM_MAP[ops[1]["reg"]]
                lines.append(f"{ind}st.xmm[{d}].u32[0] = st.xmm[{s}].u32[0]; st.xmm[{d}].u32[1] = st.xmm[{s}].u32[1]; st.xmm[{d}].u32[2] = 0u; st.xmm[{d}].u32[3] = 0u;")
            else:
                lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[1])}; st.xmm[{d}].u32[0] = mem_r32(st, ops, a_); st.xmm[{d}].u32[1] = mem_r32(st, ops, a_ + 4u); st.xmm[{d}].u32[2] = 0u; st.xmm[{d}].u32[3] = 0u; }}")
        elif ops[0]["type"] == X86_OP_MEM and ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[0])}; mem_w32(st, ops, a_, st.xmm[{s}].u32[0]); mem_w32(st, ops, a_ + 4u, st.xmm[{s}].u32[1]); }}")
        return

    def _src_ps(op: dict[str, Any]) -> str:
        if op["type"] == X86_OP_REG and op["reg"] in XMM_MAP:
            return f"xmm_load_ps(st.xmm[{XMM_MAP[op['reg']]}])"
        return f"mem_r128_ps(st, ops, {_emit_mem_addr(op)})"

    def _src_pd(op: dict[str, Any]) -> str:
        if op["type"] == X86_OP_REG and op["reg"] in XMM_MAP:
            return f"xmm_load_pd(st.xmm[{XMM_MAP[op['reg']]}])"
        return f"mem_r128_pd(st, ops, {_emit_mem_addr(op)})"

    def _src_si128(op: dict[str, Any]) -> str:
        if op["type"] == X86_OP_REG and op["reg"] in XMM_MAP:
            return f"xmm_load_si128(st.xmm[{XMM_MAP[op['reg']]}])"
        return f"mem_r128_si128(st, ops, {_emit_mem_addr(op)})"

    if mn in ("xorps", "xorpd", "pxor", "andps", "andpd", "pand", "orps", "orpd", "por", "andnps", "andnpd", "pandn"):
        d = XMM_MAP[ops[0]["reg"]]
        is_self_zero = (
            mn in ("xorps", "xorpd")
            and ops[1]["type"] == X86_OP_REG
            and ops[1]["reg"] in XMM_MAP
            and XMM_MAP[ops[1]["reg"]] == d
        )
        if emit_simd_intrinsics and not (is_self_zero and not func.has_packed_sse):
            if mn in ("xorps", "andps", "orps", "andnps"):
                intr = {"xorps": "_mm_xor_ps", "andps": "_mm_and_ps", "orps": "_mm_or_ps", "andnps": "_mm_andnot_ps"}[mn]
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], {intr}(xmm_load_ps(st.xmm[{d}]), {_src_ps(ops[1])}));")
            elif mn in ("xorpd", "andpd", "orpd", "andnpd"):
                intr = {"xorpd": "_mm_xor_pd", "andpd": "_mm_and_pd", "orpd": "_mm_or_pd", "andnpd": "_mm_andnot_pd"}[mn]
                lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], {intr}(xmm_load_pd(st.xmm[{d}]), {_src_pd(ops[1])}));")
            else:
                intr = {"pxor": "_mm_xor_si128", "pand": "_mm_and_si128", "por": "_mm_or_si128", "pandn": "_mm_andnot_si128"}[mn]
                lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], {intr}(xmm_load_si128(st.xmm[{d}]), {_src_si128(ops[1])}));")
            return
        if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            src_i = f"st.xmm[{s}].u32[i_]"
        else:
            src_i = f"mem_r32(st, ops, ({_emit_mem_addr(ops[1])}) + i_ * 4u)"
        if mn in ("xorps", "xorpd", "pxor"):
            expr = f"st.xmm[{d}].u32[i_] ^ {src_i}"
        elif mn in ("andps", "andpd", "pand"):
            expr = f"st.xmm[{d}].u32[i_] & {src_i}"
        elif mn in ("orps", "orpd", "por"):
            expr = f"st.xmm[{d}].u32[i_] | {src_i}"
        else:
            expr = f"(~st.xmm[{d}].u32[i_]) & {src_i}"
        lines.append(f"{ind}for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[{d}].u32[i_] = {expr};")
        return

    if mn in ("addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps", "rcpps", "rsqrtps"):
        d = XMM_MAP[ops[0]["reg"]]
        if emit_simd_intrinsics:
            if mn == "sqrtps":
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], _mm_sqrt_ps({_src_ps(ops[1])}));")
            elif mn == "rcpps":
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], xmm_rcp_ps({_src_ps(ops[1])}));")
            elif mn == "rsqrtps":
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], xmm_rsqrt_ps({_src_ps(ops[1])}));")
            else:
                intr = {
                    "addps": "_mm_add_ps",
                    "subps": "_mm_sub_ps",
                    "mulps": "_mm_mul_ps",
                    "divps": "_mm_div_ps",
                    "minps": "_mm_min_ps",
                    "maxps": "_mm_max_ps",
                }[mn]
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], {intr}(xmm_load_ps(st.xmm[{d}]), {_src_ps(ops[1])}));")
            return
        if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            b_i = f"u32_to_f32(st.xmm[{s}].u32[i_])"
        else:
            b_i = f"u32_to_f32(mem_r32(st, ops, ({_emit_mem_addr(ops[1])}) + i_ * 4u))"
        if mn == "sqrtps":
            lines.append(f"{ind}for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[{d}].u32[i_] = f32_to_u32(hw_sqrtf({b_i}));")
        elif mn == "rcpps":
            lines.append(f"{ind}for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[{d}].u32[i_] = f32_to_u32(1.0f / {b_i});")
        elif mn == "rsqrtps":
            lines.append(f"{ind}for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[{d}].u32[i_] = f32_to_u32(1.0f / hw_sqrtf({b_i}));")
        elif mn in ("minps", "maxps"):
            cop = "<" if mn == "minps" else ">"
            lines.append(f"{ind}for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) {{ float a_ = u32_to_f32(st.xmm[{d}].u32[i_]); float b_ = {b_i}; st.xmm[{d}].u32[i_] = f32_to_u32((a_ {cop} b_) ? a_ : b_); }}")
        else:
            cop = {"addps": "+", "subps": "-", "mulps": "*", "divps": "/"}[mn]
            lines.append(f"{ind}for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[{d}].u32[i_] = f32_to_u32(u32_to_f32(st.xmm[{d}].u32[i_]) {cop} {b_i});")
        return

    _CMP_PS_MAP = {
        "cmpeqps": "_mm_cmpeq_ps",
        "cmpltps": "_mm_cmplt_ps",
        "cmpleps": "_mm_cmple_ps",
        "cmpunordps": "_mm_cmpunord_ps",
        "cmpneqps": "_mm_cmpneq_ps",
        "cmpnltps": "_mm_cmpnlt_ps",
        "cmpnleps": "_mm_cmpnle_ps",
        "cmpordps": "_mm_cmpord_ps",
    }
    _CMP_SS_MAP = {
        "cmpeqss": "_mm_cmpeq_ss",
        "cmpltss": "_mm_cmplt_ss",
        "cmpless": "_mm_cmple_ss",
        "cmpunordss": "_mm_cmpunord_ss",
        "cmpneqss": "_mm_cmpneq_ss",
        "cmpnltss": "_mm_cmpnlt_ss",
        "cmpnless": "_mm_cmpnle_ss",
        "cmpordss": "_mm_cmpord_ss",
    }
    _CMP_PD_MAP = {
        "cmpeqpd": "_mm_cmpeq_pd",
        "cmpltpd": "_mm_cmplt_pd",
        "cmplepd": "_mm_cmple_pd",
        "cmpunordpd": "_mm_cmpunord_pd",
        "cmpneqpd": "_mm_cmpneq_pd",
        "cmpnltpd": "_mm_cmpnlt_pd",
        "cmpnlepd": "_mm_cmpnle_pd",
        "cmpordpd": "_mm_cmpord_pd",
    }
    _CMP_SD_MAP = {
        "cmpeqsd": "_mm_cmpeq_sd",
        "cmpltsd": "_mm_cmplt_sd",
        "cmplesd": "_mm_cmple_sd",
        "cmpunordsd": "_mm_cmpunord_sd",
        "cmpneqsd": "_mm_cmpneq_sd",
        "cmpnltsd": "_mm_cmpnlt_sd",
        "cmpnlesd": "_mm_cmpnle_sd",
        "cmpordsd": "_mm_cmpord_sd",
    }
    _CMP_IMM_ORDER = ("eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord")

    if mn in _CMP_PS_MAP or mn == "cmpps":
        d = XMM_MAP[ops[0]["reg"]]
        if mn == "cmpps":
            pred = int(ops[2]["imm"]) & 7
            intr = f"_mm_cmp{_CMP_IMM_ORDER[pred]}_ps"
        else:
            intr = _CMP_PS_MAP[mn]
        lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], {intr}(xmm_load_ps(st.xmm[{d}]), {_src_ps(ops[1])}));")
        return

    if mn in _CMP_SS_MAP or mn == "cmpss":
        d = XMM_MAP[ops[0]["reg"]]
        if mn == "cmpss":
            pred = int(ops[2]["imm"]) & 7
            intr = f"_mm_cmp{_CMP_IMM_ORDER[pred]}_ss"
        else:
            intr = _CMP_SS_MAP[mn]
        lines.append(
            f"{ind}st.xmm[{d}].u32[0] = f32_to_u32(_mm_cvtss_f32("
            f"{intr}(_mm_set_ss(u32_to_f32(st.xmm[{d}].u32[0])), _mm_set_ss({_emit_read_f32(ops[1])}))));"
        )
        return

    if mn in _CMP_PD_MAP or mn == "cmppd":
        d = XMM_MAP[ops[0]["reg"]]
        if mn == "cmppd":
            pred = int(ops[2]["imm"]) & 7
            intr = f"_mm_cmp{_CMP_IMM_ORDER[pred]}_pd"
        else:
            intr = _CMP_PD_MAP[mn]
        lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], {intr}(xmm_load_pd(st.xmm[{d}]), {_src_pd(ops[1])}));")
        return

    if mn in _CMP_SD_MAP or mn == "cmpsd":
        d = XMM_MAP[ops[0]["reg"]]
        if mn == "cmpsd":
            pred = int(ops[2]["imm"]) & 7
            intr = f"_mm_cmp{_CMP_IMM_ORDER[pred]}_sd"
        else:
            intr = _CMP_SD_MAP[mn]
        lines.append(
            f"{ind}xmm_set_f64(st.xmm[{d}], _mm_cvtsd_f64("
            f"{intr}(_mm_set_sd(xmm_get_f64(st.xmm[{d}])), _mm_set_sd({_emit_read_f64(ops[1])}))));"
        )
        return

    if mn in ("addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd"):
        d = XMM_MAP[ops[0]["reg"]]
        if mn == "sqrtpd":
            lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], _mm_sqrt_pd({_src_pd(ops[1])}));")
        else:
            intr = {
                "addpd": "_mm_add_pd",
                "subpd": "_mm_sub_pd",
                "mulpd": "_mm_mul_pd",
                "divpd": "_mm_div_pd",
                "minpd": "_mm_min_pd",
                "maxpd": "_mm_max_pd",
            }[mn]
            lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], {intr}(xmm_load_pd(st.xmm[{d}]), {_src_pd(ops[1])}));")
        return

    if mn == "shufps":
        d = XMM_MAP[ops[0]["reg"]]
        imm = int(ops[2]["imm"]) & 0xFF
        if emit_simd_intrinsics:
            lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], _mm_shuffle_ps(xmm_load_ps(st.xmm[{d}]), {_src_ps(ops[1])}, {imm}));")
            return
        if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}{{ XmmVal a_ = st.xmm[{d}]; XmmVal b_ = st.xmm[{s}]; st.xmm[{d}].u32[0] = a_.u32[{(imm) & 3}u]; st.xmm[{d}].u32[1] = a_.u32[{(imm >> 2) & 3}u]; st.xmm[{d}].u32[2] = b_.u32[{(imm >> 4) & 3}u]; st.xmm[{d}].u32[3] = b_.u32[{(imm >> 6) & 3}u]; }}")
        else:
            lines.append(f"{ind}{{ XmmVal a_ = st.xmm[{d}]; std::uint32_t addr_ = {_emit_mem_addr(ops[1])}; st.xmm[{d}].u32[0] = a_.u32[{(imm) & 3}u]; st.xmm[{d}].u32[1] = a_.u32[{(imm >> 2) & 3}u]; st.xmm[{d}].u32[2] = mem_r32(st, ops, addr_ + {((imm >> 4) & 3) * 4}u); st.xmm[{d}].u32[3] = mem_r32(st, ops, addr_ + {((imm >> 6) & 3) * 4}u); }}")
        return

    if mn == "shufpd":
        d = XMM_MAP[ops[0]["reg"]]
        imm = int(ops[2]["imm"]) & 3
        lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], _mm_shuffle_pd(xmm_load_pd(st.xmm[{d}]), {_src_pd(ops[1])}, {imm}));")
        return

    if mn in ("pshufd", "pshufhw", "pshuflw"):
        d = XMM_MAP[ops[0]["reg"]]
        imm = int(ops[2]["imm"]) & 0xFF
        if emit_simd_intrinsics or mn != "pshufd":
            intr = {"pshufd": "_mm_shuffle_epi32", "pshufhw": "_mm_shufflehi_epi16", "pshuflw": "_mm_shufflelo_epi16"}[mn]
            lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], {intr}({_src_si128(ops[1])}, {imm}));")
            return
        if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lines.append(f"{ind}{{ XmmVal b_ = st.xmm[{s}]; st.xmm[{d}].u32[0] = b_.u32[{(imm) & 3}u]; st.xmm[{d}].u32[1] = b_.u32[{(imm >> 2) & 3}u]; st.xmm[{d}].u32[2] = b_.u32[{(imm >> 4) & 3}u]; st.xmm[{d}].u32[3] = b_.u32[{(imm >> 6) & 3}u]; }}")
        else:
            lines.append(f"{ind}{{ std::uint32_t addr_ = {_emit_mem_addr(ops[1])}; XmmVal b_{{mem_r32(st, ops, addr_), mem_r32(st, ops, addr_ + 4u), mem_r32(st, ops, addr_ + 8u), mem_r32(st, ops, addr_ + 12u)}}; st.xmm[{d}].u32[0] = b_.u32[{(imm) & 3}u]; st.xmm[{d}].u32[1] = b_.u32[{(imm >> 2) & 3}u]; st.xmm[{d}].u32[2] = b_.u32[{(imm >> 4) & 3}u]; st.xmm[{d}].u32[3] = b_.u32[{(imm >> 6) & 3}u]; }}")
        return

    if mn == "movmskps":
        s = XMM_MAP[ops[1]["reg"]]
        if emit_simd_intrinsics:
            lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(_mm_movemask_ps(xmm_load_ps(st.xmm[{s}])))', 32)}")
        else:
            lines.append(f"{ind}{{ std::uint32_t m_ = 0u; for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) {{ if (st.xmm[{s}].u32[i_] & 0x80000000u) m_ |= (1u << i_); }} {_emit_write_op(ops[0], 'm_', 32)} }}")
        return

    if mn == "movmskpd":
        s = XMM_MAP[ops[1]["reg"]]
        lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(_mm_movemask_pd(xmm_load_pd(st.xmm[{s}])))', 32)}")
        return

    if mn == "pmovmskb":
        s = XMM_MAP[ops[1]["reg"]]
        lines.append(f"{ind}{_emit_write_op(ops[0], f'static_cast<std::uint32_t>(_mm_movemask_epi8(xmm_load_si128(st.xmm[{s}])))', 32)}")
        return

    if mn in ("movlps", "movhps", "movlpd", "movhpd", "movlhps", "movhlps", "unpcklps", "unpckhps", "unpcklpd", "unpckhpd"):
        if mn == "movlhps":
            d, s = XMM_MAP[ops[0]["reg"]], XMM_MAP[ops[1]["reg"]]
            if emit_simd_intrinsics:
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], _mm_movelh_ps(xmm_load_ps(st.xmm[{d}]), xmm_load_ps(st.xmm[{s}])));")
            else:
                lines.append(f"{ind}st.xmm[{d}].u32[2] = st.xmm[{s}].u32[0]; st.xmm[{d}].u32[3] = st.xmm[{s}].u32[1];")
        elif mn == "movhlps":
            d, s = XMM_MAP[ops[0]["reg"]], XMM_MAP[ops[1]["reg"]]
            if emit_simd_intrinsics:
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], _mm_movehl_ps(xmm_load_ps(st.xmm[{d}]), xmm_load_ps(st.xmm[{s}])));")
            else:
                lines.append(f"{ind}st.xmm[{d}].u32[0] = st.xmm[{s}].u32[2]; st.xmm[{d}].u32[1] = st.xmm[{s}].u32[3];")
        elif mn in ("unpcklps", "unpckhps"):
            d = XMM_MAP[ops[0]["reg"]]
            if emit_simd_intrinsics:
                intr = "_mm_unpacklo_ps" if mn == "unpcklps" else "_mm_unpackhi_ps"
                lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], {intr}(xmm_load_ps(st.xmm[{d}]), {_src_ps(ops[1])}));")
            else:
                off = 0 if mn == "unpcklps" else 2
                if ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
                    s = XMM_MAP[ops[1]["reg"]]
                    lines.append(f"{ind}{{ XmmVal a_ = st.xmm[{d}]; XmmVal b_ = st.xmm[{s}]; st.xmm[{d}].u32[0] = a_.u32[{off}u]; st.xmm[{d}].u32[1] = b_.u32[{off}u]; st.xmm[{d}].u32[2] = a_.u32[{off + 1}u]; st.xmm[{d}].u32[3] = b_.u32[{off + 1}u]; }}")
                else:
                    lines.append(f"{ind}{{ XmmVal a_ = st.xmm[{d}]; std::uint32_t addr_ = {_emit_mem_addr(ops[1])}; st.xmm[{d}].u32[0] = a_.u32[{off}u]; st.xmm[{d}].u32[1] = mem_r32(st, ops, addr_ + {off * 4}u); st.xmm[{d}].u32[2] = a_.u32[{off + 1}u]; st.xmm[{d}].u32[3] = mem_r32(st, ops, addr_ + {(off + 1) * 4}u); }}")
        elif mn in ("unpcklpd", "unpckhpd"):
            d = XMM_MAP[ops[0]["reg"]]
            intr = "_mm_unpacklo_pd" if mn == "unpcklpd" else "_mm_unpackhi_pd"
            lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], {intr}(xmm_load_pd(st.xmm[{d}]), {_src_pd(ops[1])}));")
        elif ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in XMM_MAP:
            d = XMM_MAP[ops[0]["reg"]]
            lo = 0 if mn in ("movlps", "movlpd") else 2
            lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[1])}; st.xmm[{d}].u32[{lo}u] = mem_r32(st, ops, a_); st.xmm[{d}].u32[{lo + 1}u] = mem_r32(st, ops, a_ + 4u); }}")
        elif ops[0]["type"] == X86_OP_MEM and ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP:
            s = XMM_MAP[ops[1]["reg"]]
            lo = 0 if mn in ("movlps", "movlpd") else 2
            lines.append(f"{ind}{{ std::uint32_t a_ = {_emit_mem_addr(ops[0])}; mem_w32(st, ops, a_, st.xmm[{s}].u32[{lo}u]); mem_w32(st, ops, a_ + 4u, st.xmm[{s}].u32[{lo + 1}u]); }}")
        return

    _PACKED_INT_BINOPS = {
        "paddd": "_mm_add_epi32",
        "psubd": "_mm_sub_epi32",
        "paddw": "_mm_add_epi16",
        "psubw": "_mm_sub_epi16",
        "paddb": "_mm_add_epi8",
        "psubb": "_mm_sub_epi8",
        "paddq": "_mm_add_epi64",
        "psubq": "_mm_sub_epi64",
        "pcmpeqd": "_mm_cmpeq_epi32",
        "pcmpeqw": "_mm_cmpeq_epi16",
        "pcmpeqb": "_mm_cmpeq_epi8",
        "pcmpgtd": "_mm_cmpgt_epi32",
        "pcmpgtw": "_mm_cmpgt_epi16",
        "pcmpgtb": "_mm_cmpgt_epi8",
        "punpckldq": "_mm_unpacklo_epi32",
        "punpckhdq": "_mm_unpackhi_epi32",
        "punpcklqdq": "_mm_unpacklo_epi64",
        "punpckhqdq": "_mm_unpackhi_epi64",
        "punpcklwd": "_mm_unpacklo_epi16",
        "punpckhwd": "_mm_unpackhi_epi16",
        "punpcklbw": "_mm_unpacklo_epi8",
        "punpckhbw": "_mm_unpackhi_epi8",
        "packssdw": "_mm_packs_epi32",
        "packuswb": "_mm_packus_epi16",
        "packsswb": "_mm_packs_epi16",
        "pmullw": "_mm_mullo_epi16",
        "pmulhw": "_mm_mulhi_epi16",
        "pmuludq": "_mm_mul_epu32",
        "pmaddwd": "_mm_madd_epi16",
    }
    if mn in _PACKED_INT_BINOPS:
        d = XMM_MAP[ops[0]["reg"]]
        intr = _PACKED_INT_BINOPS[mn]
        lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], {intr}(xmm_load_si128(st.xmm[{d}]), {_src_si128(ops[1])}));")
        return

    _PACKED_SHIFT_OPS = {
        "pslld": ("_mm_slli_epi32", "_mm_sll_epi32"),
        "psrld": ("_mm_srli_epi32", "_mm_srl_epi32"),
        "psrad": ("_mm_srai_epi32", "_mm_sra_epi32"),
        "psllw": ("_mm_slli_epi16", "_mm_sll_epi16"),
        "psrlw": ("_mm_srli_epi16", "_mm_srl_epi16"),
        "psraw": ("_mm_srai_epi16", "_mm_sra_epi16"),
        "psllq": ("_mm_slli_epi64", "_mm_sll_epi64"),
        "psrlq": ("_mm_srli_epi64", "_mm_srl_epi64"),
    }
    if mn in _PACKED_SHIFT_OPS:
        d = XMM_MAP[ops[0]["reg"]]
        imm_intr, var_intr = _PACKED_SHIFT_OPS[mn]
        if ops[1]["type"] == X86_OP_IMM:
            cnt = int(ops[1]["imm"]) & 0xFF
            lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], {imm_intr}(xmm_load_si128(st.xmm[{d}]), {cnt}));")
        else:
            lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], {var_intr}(xmm_load_si128(st.xmm[{d}]), {_src_si128(ops[1])}));")
        return

    if mn in ("pslldq", "psrldq"):
        d = XMM_MAP[ops[0]["reg"]]
        cnt = int(ops[1]["imm"]) & 0xFF
        if cnt > 15:
            lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], _mm_setzero_si128());")
        else:
            intr = "_mm_slli_si128" if mn == "pslldq" else "_mm_srli_si128"
            lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], {intr}(xmm_load_si128(st.xmm[{d}]), {cnt}));")
        return

    if mn == "cvtps2pd":
        d = XMM_MAP[ops[0]["reg"]]
        src_e = f"xmm_load_ps(st.xmm[{XMM_MAP[ops[1]['reg']]}])" if (ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP) else f"mem_r64_ps(st, ops, {_emit_mem_addr(ops[1])})"
        lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], _mm_cvtps_pd({src_e}));")
        return

    if mn == "cvtpd2ps":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], _mm_cvtpd_ps({_src_pd(ops[1])}));")
        return

    if mn == "cvtdq2ps":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_store_ps(st.xmm[{d}], _mm_cvtepi32_ps({_src_si128(ops[1])}));")
        return

    if mn == "cvttps2dq":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], _mm_cvttps_epi32({_src_ps(ops[1])}));")
        return

    if mn == "cvtps2dq":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], _mm_cvtps_epi32({_src_ps(ops[1])}));")
        return

    if mn == "cvtdq2pd":
        d = XMM_MAP[ops[0]["reg"]]
        src_e = f"xmm_load_si128(st.xmm[{XMM_MAP[ops[1]['reg']]}])" if (ops[1]["type"] == X86_OP_REG and ops[1]["reg"] in XMM_MAP) else f"mem_r64_si128(st, ops, {_emit_mem_addr(ops[1])})"
        lines.append(f"{ind}xmm_store_pd(st.xmm[{d}], _mm_cvtepi32_pd({src_e}));")
        return

    if mn == "cvtpd2dq":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], _mm_cvtpd_epi32({_src_pd(ops[1])}));")
        return

    if mn == "cvttpd2dq":
        d = XMM_MAP[ops[0]["reg"]]
        lines.append(f"{ind}xmm_store_si128(st.xmm[{d}], _mm_cvttpd_epi32({_src_pd(ops[1])}));")
        return

    # --- x87 FPU ---
    if mn == "fldz":
        lines.append(f"{ind}fpu_push(st, 0.0);")
        return
    if mn == "fld1":
        lines.append(f"{ind}fpu_push(st, 1.0);")
        return
    if mn == "fldpi":
        lines.append(f"{ind}fpu_push(st, 3.14159265358979323846);")
        return
    if mn == "fldln2":
        lines.append(f"{ind}fpu_push(st, 0.69314718055994530942);")
        return
    if mn == "fldlg2":
        lines.append(f"{ind}fpu_push(st, 0.30102999566398119521);")
        return
    if mn == "fldl2e":
        lines.append(f"{ind}fpu_push(st, 1.44269504088896340736);")
        return
    if mn == "fldl2t":
        lines.append(f"{ind}fpu_push(st, 3.32192809488736234787);")
        return
    if mn == "ftst":
        lines.append(f"{ind}{{ double a_ = fpu_reg(st, 0); st.fpu_sw = 0u; if (a_ != a_) st.fpu_sw = 0x4500u; else if (a_ == 0.0) st.fpu_sw = 0x4000u; else if (a_ < 0.0) st.fpu_sw = 0x0100u; }}")
        return
    if mn == "frndint":
        lines.append(f"{ind}fpu_reg(st, 0) = static_cast<double>(hw_round_f64_to_i32(fpu_reg(st, 0)));")
        return
    if mn in FCMOVCC_COND:
        idx = ST_MAP[ops[1]["reg"]] if len(ops) >= 2 else (ST_MAP[ops[0]["reg"]] if ops else 1)
        lines.append(f"{ind}if ({FCMOVCC_COND[mn]}) {{ fpu_reg(st, 0) = fpu_reg(st, {idx}); }}")
        return
    if mn == "fchs":
        lines.append(f"{ind}fpu_reg(st, 0) = -fpu_reg(st, 0);")
        return
    if mn == "fabs":
        lines.append(f"{ind}{{ double v_ = fpu_reg(st, 0); fpu_reg(st, 0) = (v_ < 0.0) ? -v_ : v_; }}")
        return
    if mn == "fsqrt":
        lines.append(f"{ind}fpu_reg(st, 0) = hw_sqrtd(fpu_reg(st, 0));")
        return
    if mn == "fxch":
        idx = ST_MAP.get(ops[-1]["reg"], 1) if ops else 1
        lines.append(f"{ind}{{ double t_ = fpu_reg(st, 0); fpu_reg(st, 0) = fpu_reg(st, {idx}); fpu_reg(st, {idx}) = t_; }}")
        return
    if mn == "fld":
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in ST_MAP:
            lines.append(f"{ind}fpu_push(st, fpu_reg(st, {ST_MAP[ops[0]['reg']]}));")
        elif ops[0]["size"] == 4:
            lines.append(f"{ind}fpu_push(st, static_cast<double>(u32_to_f32(mem_r32(st, ops, {_emit_mem_addr(ops[0])}))));")
        else:
            lines.append(f"{ind}fpu_push(st, u64_to_f64(mem_r64(st, ops, {_emit_mem_addr(ops[0])})));")
        return
    if mn == "fild":
        sz = ops[0]["size"]
        if sz == 2:
            lines.append(f"{ind}fpu_push(st, static_cast<double>(static_cast<std::int16_t>(mem_r16(st, ops, {_emit_mem_addr(ops[0])}))));")
        elif sz == 4:
            lines.append(f"{ind}fpu_push(st, static_cast<double>(static_cast<std::int32_t>(mem_r32(st, ops, {_emit_mem_addr(ops[0])}))));")
        else:
            lines.append(f"{ind}fpu_push(st, i64_to_f64(static_cast<std::int64_t>(mem_r64(st, ops, {_emit_mem_addr(ops[0])}))));")
        return
    if mn in ("fst", "fstp"):
        pop_tail = " (void)fpu_pop(st);" if mn == "fstp" else ""
        if ops[0]["type"] == X86_OP_REG and ops[0]["reg"] in ST_MAP:
            lines.append(f"{ind}{{ fpu_reg(st, {ST_MAP[ops[0]['reg']]}) = fpu_reg(st, 0);{pop_tail} }}")
        elif ops[0]["size"] == 4:
            lines.append(f"{ind}{{ mem_w32(st, ops, {_emit_mem_addr(ops[0])}, f32_to_u32(static_cast<float>(fpu_reg(st, 0))));{pop_tail} }}")
        else:
            lines.append(f"{ind}{{ mem_w64(st, ops, {_emit_mem_addr(ops[0])}, f64_to_u64(fpu_reg(st, 0)));{pop_tail} }}")
        return
    if mn in ("fist", "fistp", "fisttp"):
        pop_tail = " (void)fpu_pop(st);" if mn in ("fistp", "fisttp") else ""
        conv = "static_cast<std::int64_t>(_mm_cvttsd_si32(_mm_set_sd(fpu_reg(st, 0))))" if mn == "fisttp" else "static_cast<std::int64_t>(hw_round_f64_to_i32(fpu_reg(st, 0)))"
        sz = ops[0]["size"]
        if sz == 2:
            lines.append(f"{ind}{{ mem_w16(st, ops, {_emit_mem_addr(ops[0])}, static_cast<std::uint16_t>({conv}));{pop_tail} }}")
        elif sz == 4:
            lines.append(f"{ind}{{ mem_w32(st, ops, {_emit_mem_addr(ops[0])}, static_cast<std::uint32_t>({conv}));{pop_tail} }}")
        else:
            lines.append(f"{ind}{{ mem_w64(st, ops, {_emit_mem_addr(ops[0])}, static_cast<std::uint64_t>({conv}));{pop_tail} }}")
        return
    if mn in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp"):
        pop = mn.endswith("p")
        base_mn = mn[:-1] if pop else mn
        rev = base_mn.endswith("r")
        op_char = {"fadd": "+", "fsub": "-", "fsubr": "-", "fmul": "*", "fdiv": "/", "fdivr": "/"}[base_mn]
        if not ops:
            a_e, b_e = ("fpu_reg(st, 0)", "fpu_reg(st, 1)") if rev else ("fpu_reg(st, 1)", "fpu_reg(st, 0)")
            lines.append(f"{ind}{{ fpu_reg(st, 1) = ({a_e}) {op_char} ({b_e}); (void)fpu_pop(st); }}")
        elif len(ops) == 1:
            if ops[0]["type"] == X86_OP_REG:
                idx = ST_MAP[ops[0]["reg"]]
                a_e, b_e = (f"fpu_reg(st, {idx})", "fpu_reg(st, 0)") if rev else ("fpu_reg(st, 0)", f"fpu_reg(st, {idx})")
                if pop:
                    lines.append(f"{ind}{{ fpu_reg(st, {idx}) = ({b_e}) {op_char} ({a_e}); (void)fpu_pop(st); }}")
                else:
                    lines.append(f"{ind}fpu_reg(st, 0) = ({a_e}) {op_char} ({b_e});")
            else:
                m_e = (
                    f"static_cast<double>(u32_to_f32(mem_r32(st, ops, {_emit_mem_addr(ops[0])})))"
                    if ops[0]["size"] == 4
                    else f"u64_to_f64(mem_r64(st, ops, {_emit_mem_addr(ops[0])}))"
                )
                a_e, b_e = (m_e, "fpu_reg(st, 0)") if rev else ("fpu_reg(st, 0)", m_e)
                lines.append(f"{ind}fpu_reg(st, 0) = ({a_e}) {op_char} ({b_e});")
        elif len(ops) == 2:
            d_idx = ST_MAP[ops[0]["reg"]]
            s_idx = ST_MAP[ops[1]["reg"]]
            a_e, b_e = (f"fpu_reg(st, {s_idx})", f"fpu_reg(st, {d_idx})") if rev else (f"fpu_reg(st, {d_idx})", f"fpu_reg(st, {s_idx})")
            pop_tail = " (void)fpu_pop(st);" if pop else ""
            lines.append(f"{ind}{{ fpu_reg(st, {d_idx}) = ({a_e}) {op_char} ({b_e});{pop_tail} }}")
        return
    if mn in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"):
        rev = mn.endswith("r")
        op_char = {"fiadd": "+", "fisub": "-", "fisubr": "-", "fimul": "*", "fidiv": "/", "fidivr": "/"}[mn]
        m_e = (
            f"static_cast<double>(static_cast<std::int16_t>(mem_r16(st, ops, {_emit_mem_addr(ops[0])})))"
            if ops[0]["size"] == 2
            else f"static_cast<double>(static_cast<std::int32_t>(mem_r32(st, ops, {_emit_mem_addr(ops[0])})))"
        )
        a_e, b_e = (m_e, "fpu_reg(st, 0)") if rev else ("fpu_reg(st, 0)", m_e)
        lines.append(f"{ind}fpu_reg(st, 0) = ({a_e}) {op_char} ({b_e});")
        return
    if mn in ("fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"):
        idx = ST_MAP[ops[1]["reg"]] if len(ops) >= 2 else (ST_MAP[ops[0]["reg"]] if ops else 1)
        pop_tail = " (void)fpu_pop(st);" if (mn.endswith("p") or mn in ("fcompi", "fucompi")) else ""
        lines.append(f"{ind}{{ set_flags_fcom(st, fpu_reg(st, 0), fpu_reg(st, {idx}));{pop_tail} }}")
        return
    if mn in ("fcom", "fcomp", "fcompp", "fucom", "fucomp", "fucompp"):
        if not ops:
            rhs = "fpu_reg(st, 1)"
        elif ops[0]["type"] == X86_OP_REG:
            rhs = f"fpu_reg(st, {ST_MAP[ops[0]['reg']]})"
        elif ops[0]["size"] == 4:
            rhs = f"static_cast<double>(u32_to_f32(mem_r32(st, ops, {_emit_mem_addr(ops[0])})))"
        else:
            rhs = f"u64_to_f64(mem_r64(st, ops, {_emit_mem_addr(ops[0])}))"
        pops = 2 if mn.endswith("pp") else (1 if mn.endswith("p") else 0)
        pop_code = "".join(" (void)fpu_pop(st);" for _ in range(pops))
        lines.append(f"{ind}{{ double a_ = fpu_reg(st, 0); double b_ = {rhs}; st.fpu_sw = 0u; if ((a_ != a_) || (b_ != b_)) st.fpu_sw = 0x4500u; else if (a_ == b_) st.fpu_sw = 0x4000u; else if (a_ < b_) st.fpu_sw = 0x0100u;{pop_code} }}")
        return
    if mn in ("fnstsw", "fstsw"):
        lines.append(f"{ind}{_emit_write_op(ops[0], 'st.fpu_sw', 16)}")
        return
    if mn in ("fnstcw", "fstcw"):
        lines.append(f"{ind}{_emit_write_op(ops[0], 'st.fpu_cw', 16)}")
        return


# ---------------------------------------------------------------------------
# Lengauer-Tarjan Dominator Tree, Post-Dominators & Natural Loop Detection
# ---------------------------------------------------------------------------


def compute_dominators(entry: int, succs: dict[int, list[int]]) -> dict[int, int]:
    """Compute immediate dominators via the Lengauer-Tarjan algorithm in O((V + E) log V).

    Returns ``idom`` mapping each reachable node ``v`` to its immediate dominator
    (with ``idom[entry] == entry``). Unreachable nodes are omitted.
    """
    # Step 1: Iterative DFS preorder numbering (1..n)
    dfn: dict[int, int] = {}
    vertex: list[int] = [0]  # 1-indexed
    parent: list[int] = [0]
    stack: list[tuple[int, int]] = [(entry, 0)]
    while stack:
        node, p_num = stack.pop()
        if node in dfn:
            continue
        num = len(vertex)
        dfn[node] = num
        vertex.append(node)
        parent.append(p_num)
        # Push in reverse order so DFS visits successors in natural order
        for s in reversed(succs.get(node, ())):
            if s not in dfn:
                stack.append((s, num))

    n = len(vertex) - 1
    if n == 0:
        return {}
    if n == 1:
        return {entry: entry}

    # Build predecessor lists on reachable DFS numbers (1..n)
    pred: list[list[int]] = [[] for _ in range(n + 1)]
    for u_num in range(1, n + 1):
        u = vertex[u_num]
        for v in succs.get(u, ()):
            v_num = dfn.get(v)
            if v_num is not None:
                pred[v_num].append(u_num)

    semi: list[int] = list(range(n + 1))
    ancestor: list[int] = [0] * (n + 1)
    label: list[int] = list(range(n + 1))
    idom_num: list[int] = [0] * (n + 1)
    bucket: list[list[int]] = [[] for _ in range(n + 1)]

    def compress(v: int) -> None:
        path: list[int] = []
        cur = v
        while ancestor[ancestor[cur]] != 0:
            path.append(cur)
            cur = ancestor[cur]
        for node in reversed(path):
            anc = ancestor[node]
            if semi[label[anc]] < semi[label[node]]:
                label[node] = label[anc]
            ancestor[node] = ancestor[anc]

    def eval_node(v: int) -> int:
        if ancestor[v] == 0:
            return v
        compress(v)
        return label[v]

    # Steps 2 & 3: Compute semidominators and implicit immediate dominators
    for w in range(n, 1, -1):
        for v in pred[w]:
            u = eval_node(v)
            if semi[u] < semi[w]:
                semi[w] = semi[u]
        bucket[semi[w]].append(w)
        p = parent[w]
        ancestor[w] = p  # link(p, w)
        while bucket[p]:
            v = bucket[p].pop()
            u = eval_node(v)
            idom_num[v] = u if semi[u] < semi[v] else p

    # Step 4: Explicitly define immediate dominators in preorder
    for w in range(2, n + 1):
        if idom_num[w] != semi[w]:
            idom_num[w] = idom_num[idom_num[w]]
    idom_num[1] = 1

    return {vertex[i]: vertex[idom_num[i]] for i in range(1, n + 1)}


def dominates(dom: int, node: int, idom: dict[int, int]) -> bool:
    """Return True iff ``dom`` dominates ``node`` according to ``idom``."""
    if dom not in idom or node not in idom:
        return False
    cur = node
    while True:
        if cur == dom:
            return True
        nxt = idom[cur]
        if nxt == cur:
            return False
        cur = nxt


def compute_post_dominators(
    exits: list[int] | set[int],
    succs: dict[int, list[int]],
) -> dict[int, int | None]:
    """Compute immediate post-dominators using Lengauer-Tarjan on the reversed CFG.

    A synthetic virtual exit node is connected to all ``exits`` (or all sink
    nodes if ``exits`` is empty). Returns ``ipdom`` mapping each reverse-reachable
    node to its immediate post-dominator, or ``None`` if its immediate
    post-dominator is the virtual exit (i.e. it is an exit or diverges to
    distinct exits without a common merge block).
    """
    all_nodes: set[int] = set(succs.keys())
    for sl in succs.values():
        all_nodes.update(sl)
    if not all_nodes:
        return {}

    exit_list = list(exits) if exits else [u for u in all_nodes if not succs.get(u)]
    if not exit_list:
        return {}

    # Choose a virtual exit integer guaranteed not to collide with any node ID
    virtual_exit = min(all_nodes) - 1
    if virtual_exit >= 0:
        virtual_exit = -1

    rev_succs: dict[int, list[int]] = {n: [] for n in all_nodes}
    rev_succs[virtual_exit] = list(dict.fromkeys(exit_list))
    for u, sl in succs.items():
        for v in sl:
            rev_succs.setdefault(v, []).append(u)

    rev_idom = compute_dominators(virtual_exit, rev_succs)
    ipdom: dict[int, int | None] = {}
    for node, pd in rev_idom.items():
        if node == virtual_exit:
            continue
        ipdom[node] = None if pd == virtual_exit else pd
    return ipdom


def detect_natural_loops(
    entry: int,
    succs: dict[int, list[int]],
    idom: dict[int, int],
) -> dict[int, set[int]]:
    """Detect all single-entry natural loops via dominator back-edges ``u -> h``.

    For each back-edge ``(u, h)`` where ``h`` dominates ``u``, collects all nodes
    that can reach ``u`` without passing through ``h``. Loops sharing the same
    header ``h`` are merged. Returns ``{header: set_of_loop_nodes}``.
    """
    if entry not in idom:
        return {}

    # Build predecessor map on reachable nodes
    preds: dict[int, list[int]] = {n: [] for n in idom}
    for u in idom:
        for v in succs.get(u, ()):
            if v in idom:
                preds[v].append(u)

    loops: dict[int, set[int]] = {}
    for u in idom:
        for h in succs.get(u, ()):
            if h in idom and dominates(h, u, idom):
                body = loops.setdefault(h, {h})
                if u not in body:
                    body.add(u)
                    work = [u]
                    while work:
                        m = work.pop()
                        for p in preds.get(m, ()):
                            if p not in body:
                                body.add(p)
                                work.append(p)
    return loops


def _cond_for_branch(di: DecodedInsn) -> tuple[str | None, str]:
    """Return ``(pre_stmt_or_None, cond_expr)`` for a conditional branch instruction."""
    mn = di.mnemonic
    if mn in JCC_COND:
        return None, JCC_COND[mn]
    if mn == "jecxz":
        return None, "(st.ecx == 0u)"
    if mn == "loop":
        return "--st.ecx;", "(st.ecx != 0u)"
    if mn == "loope":
        return "--st.ecx;", "(st.ecx != 0u && st.zf)"
    if mn == "loopne":
        return "--st.ecx;", "(st.ecx != 0u && !st.zf)"
    raise ValueError(f"not a conditional branch: {mn}")


def _negate_cond(cond: str) -> str:
    if cond.startswith("!") and not cond.startswith("!="):
        inner = cond[1:]
        if inner.isidentifier() or inner.replace(".", "").isidentifier():
            return inner
    return f"!({cond})"


def _emit_flat_cfg_body(
    func: CFGFunction,
    callee_stdcall_map: dict[int, int],
    iat_tramp_map: dict[int, tuple[int, int]],
    *,
    self_impl_name: str | None = None,
    void_return: bool = False,
    emit_simd_intrinsics: bool = True,
) -> list[str]:
    """Emit original flat basic-block C++ body (used when ``structured=False``)."""
    body_blocks: list[tuple[int, bool, list[str]]] = []
    used_labels: set[int] = set()

    for b_va in func.block_order:
        bb = func.blocks[b_va]
        blines: list[str] = []
        if bb.has_back_edge:
            blines.append("    if (++st.step_budget > kStepBudgetMax) goto L_exit;")
        for ins_idx, di in enumerate(bb.insns):
            if bb.switch_info is not None and ins_idx == len(bb.insns) - 1:
                sw = bb.switch_info
                blines.append(f"    switch (st.{sw.index_reg}) {{")
                for case_idx, tgt_va in sw.cases:
                    used_labels.add(tgt_va)
                    blines.append(f"        case {case_idx}u: goto L_{tgt_va:08x};")
                blines.append("        default: goto L_exit;")
                blines.append("    }")
            else:
                _lift_single_insn(
                    di,
                    func,
                    callee_stdcall_map,
                    iat_tramp_map,
                    used_labels,
                    blines,
                    "    ",
                    self_impl_name=self_impl_name,
                    emit_simd_intrinsics=emit_simd_intrinsics,
                )
        body_blocks.append((b_va, bb.has_back_edge, blines))

    out: list[str] = []
    for b_va, _, blines in body_blocks:
        if b_va in used_labels:
            out.append(f"L_{b_va:08x}:")
        out.extend(blines)
    out.append("L_exit:")
    out.append("    return;" if void_return else "    return st.eax;")
    return out


def _emit_structured_cfg_body(
    func: CFGFunction,
    callee_stdcall_map: dict[int, int],
    iat_tramp_map: dict[int, tuple[int, int]],
    *,
    self_impl_name: str | None = None,
    void_return: bool = False,
    emit_simd_intrinsics: bool = True,
) -> list[str]:
    """Emit structured C++20 (`if`/`else`, `while`, `switch`) via Lengauer-Tarjan analysis.

    Guarantees O(V + E) single-emission of every basic block (no code duplication),
    preserves exact `kStepBudgetMax` loop-guard semantics, and falls back to `goto L_...;`
    only for irreducible edges or cross-region jumps.
    """
    ret_stmt = "return;" if void_return else "return st.eax;"
    succs: dict[int, list[int]] = {va: list(bb.succs) for va, bb in func.blocks.items()}
    exits: list[int] = [va for va, bb in func.blocks.items() if not bb.succs]
    idom = compute_dominators(func.va, succs)
    ipdom = compute_post_dominators(exits, succs)
    loops = detect_natural_loops(func.va, succs, idom)

    # Precompute predecessor counts on reachable blocks for switch case inlining
    pred_count: dict[int, int] = {va: 0 for va in idom}
    for u in idom:
        for v in succs.get(u, ()):
            if v in pred_count:
                pred_count[v] += 1

    # Choose a primary exit target for each natural loop
    loop_primary_exit: dict[int, int | None] = {}
    for h, body in loops.items():
        exit_counts: Counter[int] = Counter()
        for b in body:
            for s in succs.get(b, ()):
                if s not in body:
                    exit_counts[s] += 1
        if not exit_counts:
            loop_primary_exit[h] = None
        else:
            # Prefer ipdom[h] if it is an exit target; otherwise highest-frequency then lowest VA
            pd = ipdom.get(h)
            if pd is not None and pd in exit_counts:
                loop_primary_exit[h] = pd
            else:
                loop_primary_exit[h] = sorted(exit_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    # Tokens: either str (C++ line) or tuple ("__LABEL__", va, ind)
    tokens: list[str | tuple[str, int, str]] = []
    emitted: set[int] = set()
    used_labels: set[int] = set()

    def _in_active_loop(va: int, loop_body: set[int] | None) -> bool:
        return loop_body is None or va in loop_body

    def _is_simple_return_block(va: int) -> bool:
        bb = func.blocks.get(va)
        return bb is not None and not bb.succs and va not in loops

    def _emit_block_non_terminator(bb: BasicBlock, ind: str, skip_last: bool, is_loop_hdr: bool) -> None:
        if bb.has_back_edge and not is_loop_hdr:
            tokens.append(f"{ind}if (++st.step_budget > kStepBudgetMax) {ret_stmt}")
        end_idx = len(bb.insns) - 1 if skip_last else len(bb.insns)
        for di in bb.insns[:end_idx]:
            tmp_lines: list[str] = []
            _lift_single_insn(
                di,
                func,
                callee_stdcall_map,
                iat_tramp_map,
                used_labels,
                tmp_lines,
                ind,
                self_impl_name=self_impl_name,
                emit_simd_intrinsics=emit_simd_intrinsics,
            )
            for ln in tmp_lines:
                if ln.strip() == "goto L_exit;":
                    tokens.append(f"{ind}{ret_stmt}")
                else:
                    tokens.append(ln)

    def _emit_edge(
        target: int,
        stop_va: int | None,
        loop_header: int | None,
        loop_body: set[int] | None,
        loop_exit: int | None,
        switch_break: int | None,
        ind: str,
        depth: int = 0,
    ) -> bool:
        """Emit transfer to ``target``. Returns True iff control falls through to ``stop_va``."""
        if target == stop_va:
            return True
        if switch_break is not None and target == switch_break:
            tokens.append(f"{ind}break;")
            return False
        if loop_header is not None and target == loop_header:
            tokens.append(f"{ind}continue;")
            return False
        if loop_exit is not None and target == loop_exit:
            tokens.append(f"{ind}break;")
            return False
        if depth < MAX_STRUCTURED_NESTING and target not in emitted and _in_active_loop(target, loop_body):
            return _emit_region(target, stop_va, loop_header, loop_body, loop_exit, switch_break, ind, depth=depth)
        used_labels.add(target)
        tokens.append(f"{ind}goto L_{target:08x};")
        return False

    def _emit_region(
        start_va: int,
        stop_va: int | None,
        loop_header: int | None,
        loop_body: set[int] | None,
        loop_exit: int | None,
        switch_break: int | None,
        ind: str,
        depth: int = 0,
    ) -> bool:
        """Emit structured code from ``start_va`` up to ``stop_va``.

        Returns True iff control can fall through to ``stop_va`` (the caller's continuation).
        """
        cur_va: int | None = start_va
        while cur_va is not None:
            if cur_va == stop_va:
                return True
            if switch_break is not None and cur_va == switch_break:
                tokens.append(f"{ind}break;")
                return False
            if loop_header is not None and cur_va == loop_header:
                tokens.append(f"{ind}continue;")
                return False
            if loop_exit is not None and cur_va == loop_exit:
                tokens.append(f"{ind}break;")
                return False
            if cur_va in emitted or not _in_active_loop(cur_va, loop_body):
                used_labels.add(cur_va)
                tokens.append(f"{ind}goto L_{cur_va:08x};")
                return False

            # Natural loop header (not already the active loop)
            if cur_va in loops and cur_va != loop_header:
                if depth >= MAX_STRUCTURED_NESTING:
                    used_labels.add(cur_va)
                    tokens.append(f"{ind}goto L_{cur_va:08x};")
                    return False
                h = cur_va
                my_body = loops[h]
                my_exit = loop_primary_exit[h]
                tokens.append(("__LABEL__", h, ind))
                tokens.append(f"{ind}while (++st.step_budget <= kStepBudgetMax) {{")
                # Emit the loop body starting at header `h` (with `h` as active loop_header)
                _emit_loop_header_block(h, my_body, my_exit, ind + "    ", depth=depth + 1)
                tokens.append(f"{ind}}}")
                if my_exit is None:
                    tokens.append(f"{ind}{ret_stmt}")
                    return False
                tokens.append(f"{ind}if (st.step_budget > kStepBudgetMax) {ret_stmt}")
                cur_va = my_exit
                continue

            # Regular basic block
            emitted.add(cur_va)
            tokens.append(("__LABEL__", cur_va, ind))
            nxt_va, falls = _emit_single_block(
                cur_va,
                stop_va=stop_va,
                loop_header=loop_header,
                loop_body=loop_body,
                loop_exit=loop_exit,
                switch_break=switch_break,
                ind=ind,
                is_loop_hdr=False,
                depth=depth,
            )
            if not falls:
                return False
            cur_va = nxt_va
        return False

    def _emit_loop_header_block(
        h: int,
        my_body: set[int],
        my_exit: int | None,
        ind: str,
        depth: int = 0,
    ) -> None:
        emitted.add(h)
        nxt_va, falls = _emit_single_block(
            h,
            stop_va=h,
            loop_header=h,
            loop_body=my_body,
            loop_exit=my_exit,
            switch_break=None,
            ind=ind,
            is_loop_hdr=True,
            depth=depth,
        )
        if falls and nxt_va is not None and nxt_va != h:
            _emit_region(nxt_va, stop_va=h, loop_header=h, loop_body=my_body, loop_exit=my_exit, switch_break=None, ind=ind, depth=depth)

    def _emit_single_block(
        b_va: int,
        *,
        stop_va: int | None,
        loop_header: int | None,
        loop_body: set[int] | None,
        loop_exit: int | None,
        switch_break: int | None,
        ind: str,
        is_loop_hdr: bool,
        depth: int = 0,
    ) -> tuple[int | None, bool]:
        """Emit one basic block ``b_va``.

        Returns ``(next_va_or_None, continue_loop)``. If ``continue_loop`` is True and
        ``next_va`` is None, control fell through to ``stop_va`` (so caller should return True).
        """
        bb = func.blocks[b_va]
        last = bb.insns[-1]
        mn = last.mnemonic

        # 1. Switch jump table
        if bb.switch_info is not None:
            _emit_block_non_terminator(bb, ind, skip_last=True, is_loop_hdr=is_loop_hdr)
            sw = bb.switch_info
            merge = ipdom.get(b_va)
            if merge == b_va or (merge is not None and not _in_active_loop(merge, loop_body)):
                merge = None
            has_merge = merge is not None and merge != stop_va and merge not in emitted
            sw_stop = merge if has_merge else stop_va
            # Group case indices by target VA (preserving order)
            cases_by_tgt: dict[int, list[int]] = {}
            for c_idx, tgt_va in sw.cases:
                cases_by_tgt.setdefault(tgt_va, []).append(c_idx)
            tokens.append(f"{ind}switch (st.{sw.index_reg}) {{")
            for tgt_va, c_indices in cases_by_tgt.items():
                for c_idx in c_indices[:-1]:
                    tokens.append(f"{ind}    case {c_idx}u:")
                last_c = c_indices[-1]
                # Inline single-predecessor dominated case body if safe
                can_inline = (
                    depth + 2 < MAX_STRUCTURED_NESTING
                    and tgt_va != sw_stop
                    and tgt_va not in emitted
                    and _in_active_loop(tgt_va, loop_body)
                    and pred_count.get(tgt_va, 0) == 1
                    and dominates(b_va, tgt_va, idom)
                    and tgt_va != loop_header
                    and tgt_va != loop_exit
                )
                if can_inline:
                    tokens.append(f"{ind}    case {last_c}u: {{")
                    # Inside switch, `break;` exits the switch (not any enclosing loop)
                    case_falls = _emit_region(
                        tgt_va,
                        stop_va=sw_stop,
                        loop_header=loop_header,
                        loop_body=loop_body,
                        loop_exit=None,
                        switch_break=sw_stop,
                        ind=ind + "        ",
                        depth=depth + 2,
                    )
                    if case_falls:
                        tokens.append(f"{ind}        break;")
                    tokens.append(f"{ind}    }}")
                elif tgt_va == sw_stop and sw_stop is not None:
                    tokens.append(f"{ind}    case {last_c}u: break;")
                elif loop_header is not None and tgt_va == loop_header:
                    tokens.append(f"{ind}    case {last_c}u: continue;")
                else:
                    used_labels.add(tgt_va)
                    tokens.append(f"{ind}    case {last_c}u: goto L_{tgt_va:08x};")
            tokens.append(f"{ind}    default: {ret_stmt}")
            tokens.append(f"{ind}}}")
            if has_merge:
                return merge, True
            return None, (sw_stop is not None and any(t == sw_stop for _, t in sw.cases))

        # 2. Return / external tail-call
        if not bb.succs:
            _emit_block_non_terminator(bb, ind, skip_last=False, is_loop_hdr=is_loop_hdr)
            return None, False

        # 3. Unconditional internal jmp
        if mn == "jmp":
            _emit_block_non_terminator(bb, ind, skip_last=True, is_loop_hdr=is_loop_hdr)
            tgt = bb.succs[0]
            return tgt, True

        # 4. Conditional branch (jcc / jecxz / loop*)
        if mn in JCC_COND or mn in ("jecxz", "loop", "loope", "loopne"):
            _emit_block_non_terminator(bb, ind, skip_last=True, is_loop_hdr=is_loop_hdr)
            pre_stmt, cond = _cond_for_branch(last)
            if pre_stmt is not None:
                tokens.append(f"{ind}{pre_stmt}")
            taken = u32(last.operands[0]["imm"])
            fall = last.va + last.size

            # Degenerate self-branch (taken == fall)
            if taken == fall:
                return taken, True

            # Loop exit / continue fast paths (avoids deep nesting inside loops)
            if loop_exit is not None and taken == loop_exit:
                tokens.append(f"{ind}if ({cond}) break;")
                return fall, True
            if loop_exit is not None and fall == loop_exit:
                tokens.append(f"{ind}if ({_negate_cond(cond)}) break;")
                return taken, True
            if loop_header is not None and taken == loop_header:
                tokens.append(f"{ind}if ({cond}) continue;")
                return fall, True
            if loop_header is not None and fall == loop_header:
                tokens.append(f"{ind}if ({_negate_cond(cond)}) continue;")
                return taken, True

            # Switch break fast paths
            if switch_break is not None and taken == switch_break:
                tokens.append(f"{ind}if ({cond}) break;")
                return fall, True
            if switch_break is not None and fall == switch_break:
                tokens.append(f"{ind}if ({_negate_cond(cond)}) break;")
                return taken, True

            # Compute structured merge block via immediate post-dominator
            merge = ipdom.get(b_va)
            if merge == b_va or (merge is not None and not _in_active_loop(merge, loop_body)):
                merge = None
            if merge is not None and merge in emitted and merge != stop_va:
                merge = None

            arm_stop = merge if merge is not None else stop_va

            # If-then (one arm IS arm_stop — check BEFORE early-return flattening so merge blocks stay shared!)
            if taken == arm_stop:
                tokens.append(f"{ind}if ({_negate_cond(cond)}) {{")
                _emit_edge(fall, arm_stop, loop_header, loop_body, loop_exit, switch_break, ind + "    ", depth=depth + 1)
                tokens.append(f"{ind}}}")
                if merge is not None and merge != stop_va:
                    return merge, True
                return stop_va, True

            if fall == arm_stop:
                tokens.append(f"{ind}if ({cond}) {{")
                _emit_edge(taken, arm_stop, loop_header, loop_body, loop_exit, switch_break, ind + "    ", depth=depth + 1)
                tokens.append(f"{ind}}}")
                if merge is not None and merge != stop_va:
                    return merge, True
                return stop_va, True

            # Early-return flattening: if one arm is a leaf return block (not the merge block),
            # emit `if (...) { ret }` and continue sequentially with the other arm
            if _is_simple_return_block(taken) and taken not in emitted and taken != stop_va and not _is_simple_return_block(fall):
                tokens.append(f"{ind}if ({cond}) {{")
                _emit_edge(taken, stop_va, loop_header, loop_body, loop_exit, switch_break, ind + "    ", depth=depth + 1)
                tokens.append(f"{ind}}}")
                return fall, True
            if _is_simple_return_block(fall) and fall not in emitted and fall != stop_va and not _is_simple_return_block(taken):
                tokens.append(f"{ind}if ({_negate_cond(cond)}) {{")
                _emit_edge(fall, stop_va, loop_header, loop_body, loop_exit, switch_break, ind + "    ", depth=depth + 1)
                tokens.append(f"{ind}}}")
                return taken, True

            # Full if / else diamond or diverging branch
            tokens.append(f"{ind}if ({cond}) {{")
            t_falls = _emit_edge(taken, arm_stop, loop_header, loop_body, loop_exit, switch_break, ind + "    ", depth=depth + 1)
            tokens.append(f"{ind}}} else {{")
            f_falls = _emit_edge(fall, arm_stop, loop_header, loop_body, loop_exit, switch_break, ind + "    ", depth=depth + 1)
            tokens.append(f"{ind}}}")
            if merge is not None and merge != stop_va:
                return merge, True
            return (stop_va, True) if (t_falls or f_falls) else (None, False)

        # 5. Direct fallthrough to next basic block
        _emit_block_non_terminator(bb, ind, skip_last=False, is_loop_hdr=is_loop_hdr)
        return bb.succs[0], True

    # Emit main entry region
    entry_falls = _emit_region(func.va, stop_va=None, loop_header=None, loop_body=None, loop_exit=None, switch_break=None, ind="    ")

    # Emit any deferred blocks that were targeted by `goto` (e.g., irreducible or multi-exit targets)
    deferred_falls = False
    while True:
        pending = [v for v in func.block_order if v not in emitted and v in used_labels]
        if not pending:
            break
        for v in pending:
            if v not in emitted:
                if _emit_region(v, stop_va=None, loop_header=None, loop_body=None, loop_exit=None, switch_break=None, ind="    "):
                    deferred_falls = True

    # Materialize labels (only for `used_labels`, ensuring a valid statement follows any label before `}`)
    out: list[str] = []
    n_tok = len(tokens)
    for idx, tok in enumerate(tokens):
        if isinstance(tok, tuple):
            _, va, lbl_ind = tok
            if va in used_labels:
                out.append(f"L_{va:08x}:")
                # Check if next non-dropped token is `}` (illegal in C++20 without a statement)
                next_real: str | None = None
                for j in range(idx + 1, n_tok):
                    nt = tokens[j]
                    if isinstance(nt, tuple):
                        if nt[1] in used_labels:
                            next_real = f"L_{nt[1]:08x}:"
                            break
                    else:
                        next_real = nt.strip()
                        break
                if next_real is None or next_real.startswith("}"):
                    out.append(f"{lbl_ind}(void)0;")
        else:
            out.append(tok)

    if entry_falls or deferred_falls or not out:
        out.append(f"    {ret_stmt}")
    return out


def lift_cfg_to_cpp(
    func: CFGFunction,
    fn_name: str,
    ops_type: str,
    callee_stdcall_map: dict[int, int],
    iat_tramp_map: dict[int, tuple[int, int]],
    *,
    structured: bool = True,
    emit_simd_intrinsics: bool = True,
) -> tuple[str, str]:
    """Lift a `CFGFunction` once (O(N) in basic blocks) to C++ declaration and definition.

    When ``structured=True`` (default), uses Lengauer-Tarjan dominator/post-dominator
    trees and natural loop detection to emit clean structured ``if``/``else``, ``while``,
    and ``switch`` control flow with safe ``goto`` fallback only for irreducible edges.
    """
    params = ["std::uint32_t this_va"]
    for i in range(func.arg_count):
        params.append(f"std::uint32_t arg{i}")
    for reg in func.live_in_gprs:
        params.append(f"std::uint32_t in_{reg}")
    for xreg in func.live_in_xmms:
        params.append(f"std::uint32_t in_{xreg}")
    params.append(f"const {ops_type}* ops")
    sig = f"std::uint32_t __cdecl {fn_name}({', '.join(params)})"

    lines: list[str] = [
        f"{sig} {{",
        "    CfgCpuState st;",
        "    init_cpu_state(st, this_va);",
    ]
    for reg in func.live_in_gprs:
        lines.append(f"    (void)in_{reg};")
        lines.append(f"    st.{reg} = in_{reg};")
    for xreg in func.live_in_xmms:
        xidx = int(xreg[3:])
        lines.append(f"    (void)in_{xreg};")
        lines.append(f"    st.xmm[{xidx}].u32[0] = in_{xreg};")
    lines.append("    mem_w32(st, ops, kStackTopVa, kRetSentinelVa);")
    for i in range(func.arg_count):
        lines.append(f"    mem_w32(st, ops, kStackTopVa + {4 * (i + 1)}u, arg{i});")
    for i in range(func.arg_count, MAX_FUNC_ARGS):
        lines.append(f"    mem_w32(st, ops, kStackTopVa + {4 * (i + 1)}u, 0u);")
    lines.append("    (void)ops;")

    if func.has_self_recursion:
        impl_name = f"{fn_name}_impl"
        impl_lines: list[str] = [
            f"static void {impl_name}(CfgCpuState& st, const {ops_type}* ops, std::uint32_t depth) {{",
            "    if (depth >= 8u) {",
            f"        st.esp += {4 + func.ret_imm}u;",
            "        st.eax = 0u;",
            "        return;",
            "    }",
            "    (void)ops;",
        ]
        if structured:
            impl_lines.extend(
                _emit_structured_cfg_body(
                    func,
                    callee_stdcall_map,
                    iat_tramp_map,
                    self_impl_name=impl_name,
                    void_return=True,
                    emit_simd_intrinsics=emit_simd_intrinsics,
                )
            )
        else:
            impl_lines.extend(
                _emit_flat_cfg_body(
                    func,
                    callee_stdcall_map,
                    iat_tramp_map,
                    self_impl_name=impl_name,
                    void_return=True,
                    emit_simd_intrinsics=emit_simd_intrinsics,
                )
            )
        impl_lines.append("}")
        lines.append("    (void)st.esp;")
        lines.append(f"    {impl_name}(st, ops, 0u);")
        lines.append("    return st.eax;")
        lines.append("}")
        if func.has_x87:
            impl_body = (
                "// win2win: uses_x87_precision=true\n"
                "#if defined(_MSC_VER)\n"
                "#pragma float_control(precise, on, push)\n"
                "#endif\n"
                + "\n".join(impl_lines)
                + "\n#if defined(_MSC_VER)\n"
                "#pragma float_control(pop)\n"
                "#endif"
            )
            fn_body = (
                "// win2win: uses_x87_precision=true\n"
                "#if defined(_MSC_VER)\n"
                "#pragma float_control(precise, on, push)\n"
                "#endif\n"
                + "\n".join(lines)
                + "\n#if defined(_MSC_VER)\n"
                "#pragma float_control(pop)\n"
                "#endif"
            )
            return f"{sig};", impl_body + "\n\n" + fn_body
        return f"{sig};", "\n".join(impl_lines) + "\n\n" + "\n".join(lines)

    if structured:
        lines.extend(
            _emit_structured_cfg_body(
                func,
                callee_stdcall_map,
                iat_tramp_map,
                emit_simd_intrinsics=emit_simd_intrinsics,
            )
        )
    else:
        lines.extend(
            _emit_flat_cfg_body(
                func,
                callee_stdcall_map,
                iat_tramp_map,
                emit_simd_intrinsics=emit_simd_intrinsics,
            )
        )

    lines.append("}")
    body_text = "\n".join(lines)
    if func.has_x87:
        body_text = (
            "// win2win: uses_x87_precision=true\n"
            "#if defined(_MSC_VER)\n"
            "#pragma float_control(precise, on, push)\n"
            "#endif\n"
            + body_text
            + "\n#if defined(_MSC_VER)\n"
            "#pragma float_control(pop)\n"
            "#endif"
        )
    return f"{sig};", body_text


# ---------------------------------------------------------------------------
# Multi-Core Census Driver
# ---------------------------------------------------------------------------

_WORKER_VIEW: PEImageView | None = None
_WORKER_MD: Cs | None = None
_WORKER_CALLEE_SIGS: dict[int, int] | None = None
_WORKER_ALLOW_INDIRECT: bool = True
_WORKER_ALLOW_SELF_REC: bool = True
_WORKER_ALLOW_SEH: bool = True
_WORKER_ALLOW_LTCG_REGS: bool = True
_WORKER_MAX_FUNC_BYTES: int = MAX_FUNC_BYTES
_WORKER_MAX_INSNS: int = MAX_FUNC_INSNS
_WORKER_MAX_BLOCKS: int = MAX_FUNC_BLOCKS


def _init_worker(
    pe_path_str: str,
    callee_sigs_path_str: str | None = None,
    allow_indirect_calls: bool = True,
    allow_self_recursion: bool = True,
    allow_seh: bool = True,
    allow_ltcg_regs: bool = True,
    max_func_bytes: int = MAX_FUNC_BYTES,
    max_insns: int = MAX_FUNC_INSNS,
    max_blocks: int = MAX_FUNC_BLOCKS,
) -> None:
    global _WORKER_VIEW, _WORKER_MD, _WORKER_CALLEE_SIGS
    global _WORKER_ALLOW_INDIRECT, _WORKER_ALLOW_SELF_REC, _WORKER_ALLOW_SEH, _WORKER_ALLOW_LTCG_REGS
    global _WORKER_MAX_FUNC_BYTES, _WORKER_MAX_INSNS, _WORKER_MAX_BLOCKS
    _WORKER_VIEW = load_pe_view(Path(pe_path_str))
    _WORKER_MD = Cs(CS_ARCH_X86, CS_MODE_32)
    _WORKER_MD.detail = True
    _WORKER_CALLEE_SIGS = load_callee_sigs(Path(callee_sigs_path_str)) if callee_sigs_path_str else None
    _WORKER_ALLOW_INDIRECT = allow_indirect_calls
    _WORKER_ALLOW_SELF_REC = allow_self_recursion
    _WORKER_ALLOW_SEH = allow_seh
    _WORKER_ALLOW_LTCG_REGS = allow_ltcg_regs
    _WORKER_MAX_FUNC_BYTES = max_func_bytes
    _WORKER_MAX_INSNS = max_insns
    _WORKER_MAX_BLOCKS = max_blocks


def _worker_analyze_chunk(vas: list[int]) -> list[dict[str, Any]]:
    assert _WORKER_VIEW is not None and _WORKER_MD is not None
    out: list[dict[str, Any]] = []
    for va in vas:
        f = build_cfg_function(
            _WORKER_VIEW,
            va,
            _WORKER_MD,
            allow_indirect_calls=_WORKER_ALLOW_INDIRECT,
            allow_self_recursion=_WORKER_ALLOW_SELF_REC,
            allow_seh=_WORKER_ALLOW_SEH,
            allow_ltcg_regs=_WORKER_ALLOW_LTCG_REGS,
            callee_sigs=_WORKER_CALLEE_SIGS,
            max_func_bytes=_WORKER_MAX_FUNC_BYTES,
            max_insns=_WORKER_MAX_INSNS,
            max_blocks=_WORKER_MAX_BLOCKS,
        )
        if f.emittable:
            out.append(
                {
                    "va": f"{f.va:#010x}",
                    "end": f"{f.end_va:#010x}",
                    "size": f.size,
                    "sha256": f.sha256,
                    "family": f.family,
                    "blocks": len(f.blocks),
                    "calling_conv": f.calling_conv,
                    "ret_imm": f.ret_imm,
                    "arg_count": f.arg_count,
                    "live_in_gprs": f.live_in_gprs,
                    "live_in_xmms": f.live_in_xmms,
                    "has_loops": f.has_loops,
                    "has_switches": f.has_switches,
                    "has_sse": f.has_sse,
                    "has_packed_sse": f.has_packed_sse,
                    "packed_sse_ops": sorted(f.packed_sse_ops),
                    "has_x87": f.has_x87,
                    "uses_x87_precision": f.has_x87,
                    "has_local_frame": f.has_local_frame,
                    "has_seh": f.has_seh,
                    "has_self_recursion": f.has_self_recursion,
                    "indirect_calls": f.indirect_calls,
                    "direct_callees": len(f.direct_callees),
                    "iat_callees": len(f.iat_callees),
                }
            )
        else:
            out.append({"va": f"{va:#010x}", "reject": f.reject_reason})
    return out


def scan_cfg_functions(
    pe_path: Path,
    *,
    exclude_profiles_dir: Path | None = None,
    exclude_vas_json: list[Path] | None = None,
    scan_mode: str = "full",
    workers: int = 1,
    callee_sigs_path: Path | None = None,
    callee_sigs: dict[int, int] | None = None,
    allow_indirect_calls: bool = True,
    allow_self_recursion: bool = True,
    allow_seh: bool = True,
    allow_ltcg_regs: bool = True,
    candidate_vas: list[int] | None = None,
    max_func_bytes: int = MAX_FUNC_BYTES,
    max_insns: int = MAX_FUNC_INSNS,
    max_blocks: int = MAX_FUNC_BLOCKS,
) -> dict[str, Any]:
    view = load_pe_view(pe_path)
    if candidate_vas is not None:
        candidates = sorted(set(candidate_vas))
        src_counts = {"explicit_candidates": len(candidates)}
    else:
        candidates, src_counts = discover_candidates(view, scan_mode=scan_mode)

    if callee_sigs is None and callee_sigs_path is not None:
        callee_sigs = load_callee_sigs(callee_sigs_path)

    ex_vas: set[int] = set()
    ex_ranges: list[tuple[int, int]] = []
    if exclude_profiles_dir is not None:
        p_vas, p_ranges = load_excluded_from_profiles_dir(exclude_profiles_dir)
        ex_vas |= p_vas
        ex_ranges.extend(p_ranges)
    for jp in exclude_vas_json or ():
        ex_vas |= load_excluded_vas_json(jp)

    ex_starts, ex_ends = _merge_ranges(ex_ranges)
    remaining = [
        va for va in candidates
        if va not in ex_vas and not _va_in_merged_ranges(va, ex_starts, ex_ends)
    ]

    emittable: list[dict[str, Any]] = []
    reject_counts: Counter[str] = Counter()
    family_counts: Counter[str] = Counter()

    if workers > 1 and len(remaining) >= 256 and (callee_sigs is None or callee_sigs_path is not None):
        chunk_size = max(64, len(remaining) // (workers * 4))
        chunks = [remaining[i : i + chunk_size] for i in range(0, len(remaining), chunk_size)]
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=(
                str(pe_path),
                str(callee_sigs_path) if callee_sigs_path is not None else None,
                allow_indirect_calls,
                allow_self_recursion,
                allow_seh,
                allow_ltcg_regs,
                max_func_bytes,
                max_insns,
                max_blocks,
            ),
        ) as pool:
            for batch in pool.map(_worker_analyze_chunk, chunks):
                for item in batch:
                    if "reject" in item:
                        reject_counts[item["reject"].split(":")[0]] += 1
                    else:
                        emittable.append(item)
                        family_counts[item["family"]] += 1
    else:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        for va in remaining:
            f = build_cfg_function(
                view,
                va,
                md,
                allow_indirect_calls=allow_indirect_calls,
                allow_self_recursion=allow_self_recursion,
                allow_seh=allow_seh,
                allow_ltcg_regs=allow_ltcg_regs,
                callee_sigs=callee_sigs,
                max_func_bytes=max_func_bytes,
                max_insns=max_insns,
                max_blocks=max_blocks,
            )
            if f.emittable:
                emittable.append(
                    {
                        "va": f"{f.va:#010x}",
                        "end": f"{f.end_va:#010x}",
                        "size": f.size,
                        "sha256": f.sha256,
                        "family": f.family,
                        "blocks": len(f.blocks),
                        "calling_conv": f.calling_conv,
                        "ret_imm": f.ret_imm,
                        "arg_count": f.arg_count,
                        "live_in_gprs": f.live_in_gprs,
                        "live_in_xmms": f.live_in_xmms,
                        "has_loops": f.has_loops,
                        "has_switches": f.has_switches,
                        "has_sse": f.has_sse,
                        "has_packed_sse": f.has_packed_sse,
                        "packed_sse_ops": sorted(f.packed_sse_ops),
                        "has_x87": f.has_x87,
                        "uses_x87_precision": f.has_x87,
                        "has_local_frame": f.has_local_frame,
                        "has_seh": f.has_seh,
                        "has_self_recursion": f.has_self_recursion,
                        "indirect_calls": f.indirect_calls,
                        "direct_callees": len(f.direct_callees),
                        "iat_callees": len(f.iat_callees),
                    }
                )
                family_counts[f.family] += 1
            else:
                reject_counts[f.reject_reason.split(":")[0]] += 1

    emittable.sort(key=lambda d: parse_int(d["va"]))
    ltcg_count = sum(1 for d in emittable if d.get("calling_conv") == "ltcg")
    return {
        "schema": CENSUS_SCHEMA,
        "image": pe_path.name,
        "image_sha256": view.image_sha256,
        "scan_mode": scan_mode,
        "candidate_source_counts": src_counts,
        "total_candidates": len(candidates),
        "excluded_count": len(candidates) - len(remaining),
        "remaining_candidates": len(remaining),
        "emittable_functions": len(emittable),
        "ltcg_functions": ltcg_count,
        "family_counts": dict(family_counts.most_common()),
        "top_reject_reasons": dict(reject_counts.most_common(20)),
        "functions": emittable,
    }


# ---------------------------------------------------------------------------
# Unicorn Trampolines & Pre-Validation + Declarative Profile Emission
# ---------------------------------------------------------------------------


def _build_jmp_rel32(from_va: int, to_va: int) -> bytes:
    return b"\xe9" + struct.pack("<i", s32(to_va - (from_va + 5)))


def _infer_callee_argc(funcs: list[CFGFunction], callee_stdcall_map: dict[int, int]) -> dict[int, int]:
    """Infer safe stack argument count (0..4) to log for each direct callee."""
    argc_map: dict[int, int] = {}
    for cva, sb in callee_stdcall_map.items():
        if sb > 0:
            argc_map[cva] = min(4, sb // 4)
        else:
            # For cdecl callees, check minimum `add esp, N` immediately following `call cva`
            seen_cleanups: list[int] = []
            for f in funcs:
                for bva in f.block_order:
                    insns = f.blocks[bva].insns
                    for idx, di in enumerate(insns):
                        if (
                            di.mnemonic == "call"
                            and di.operands
                            and di.operands[0]["type"] == X86_OP_IMM
                            and u32(di.operands[0]["imm"]) == cva
                        ):
                            n_args = 0
                            if idx + 1 < len(insns):
                                nxt = insns[idx + 1]
                                if (
                                    nxt.mnemonic == "add"
                                    and len(nxt.operands) == 2
                                    and nxt.operands[0]["type"] == X86_OP_REG
                                    and nxt.operands[0]["reg"] == X86_REG_ESP
                                    and nxt.operands[1]["type"] == X86_OP_IMM
                                ):
                                    imm = int(nxt.operands[1]["imm"])
                                    if 4 <= imm <= 16 and (imm % 4 == 0):
                                        n_args = imm // 4
                            seen_cleanups.append(n_args)
            argc_map[cva] = min(seen_cleanups) if seen_cleanups else 0
    return argc_map


def _build_callee_trampoline(callee_va: int, ret_val: int, stdcall_bytes: int, argc: int = 0) -> bytes:
    """Assemble x86-32 stub logging (callee_va, ecx, arg0..arg_{argc-1}) into CALL_LOG_VA and returning ret_val."""
    argc = max(0, min(4, argc))
    code = bytearray()
    # mov eax, dword ptr [CALL_LOG_IDX_VA]
    code += b"\xa1" + struct.pack("<I", CALL_LOG_IDX_VA)
    # mov edx, callee_va
    code += b"\xba" + struct.pack("<I", u32(callee_va))
    # mov dword ptr [eax*4 + CALL_LOG_VA], edx
    code += b"\x89\x14\x85" + struct.pack("<I", CALL_LOG_VA)
    # mov dword ptr [eax*4 + CALL_LOG_VA + 4], ecx
    code += b"\x89\x0c\x85" + struct.pack("<I", CALL_LOG_VA + 4)
    # arg0..arg_{argc-1} from [esp+4 ..]
    for i in range(argc):
        code += bytes([0x8B, 0x54, 0x24, 4 + 4 * i])
        code += b"\x89\x14\x85" + struct.pack("<I", CALL_LOG_VA + 8 + 4 * i)
    # add eax, (2 + argc)
    code += bytes([0x83, 0xC0, 2 + argc])
    # mov dword ptr [CALL_LOG_IDX_VA], eax
    code += b"\xa3" + struct.pack("<I", CALL_LOG_IDX_VA)
    # mov eax, ret_val; xor edx, edx
    code += b"\xb8" + struct.pack("<I", u32(ret_val))
    code += b"\x31\xd2"
    if stdcall_bytes == 0:
        code += b"\xc3"
    else:
        code += b"\xc2" + struct.pack("<H", stdcall_bytes)
    return bytes(code)


def _coalesce_rdata_slices(view: PEImageView, rdata_vas: set[int]) -> list[tuple[int, int]]:
    """Expand each `.rdata` address to a small safe window (256 bytes) and coalesce overlaps."""
    if not rdata_vas:
        return []
    raw_ranges: list[tuple[int, int]] = []
    for va in sorted(rdata_vas):
        for s_lo, s_hi, _ in view.rdata_ranges:
            if s_lo <= va < s_hi:
                lo = max(s_lo, va & ~0xF)
                hi = min(s_hi, lo + 0x100)
                raw_ranges.append((lo, hi))
                break
    if not raw_ranges:
        return []
    raw_ranges.sort()
    merged: list[tuple[int, int]] = [raw_ranges[0]]
    for lo, hi in raw_ranges[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi + 0x100:
            merged[-1] = (p_lo, max(p_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


_GPR_ENC_MAP: dict[str, int] = {
    "eax": 0,
    "ecx": 1,
    "edx": 2,
    "ebx": 3,
    "esp": 4,
    "ebp": 5,
    "esi": 6,
    "edi": 7,
}


def _build_ltcg_entry_trampoline(
    func_va: int,
    live_in_gprs: list[str],
    live_in_xmms: list[str],
    tramp_va: int,
) -> bytes:
    """Assemble x86-32 entry stub loading LTCG live-in GPRs & scalar XMMs from stack slots past MAX_FUNC_ARGS, then jumping to `func_va`."""
    code = bytearray()
    for slot_idx, reg in enumerate(live_in_gprs):
        off = LTCG_STACK_SLOT_BASE + 4 * slot_idx
        modrm = 0x84 | (_GPR_ENC_MAP[reg] << 3)
        # mov r32, dword ptr [esp + disp32]
        code += bytes([0x8B, modrm, 0x24]) + struct.pack("<I", off)
    base_xmm_slot = len(live_in_gprs)
    for x_idx, xreg in enumerate(live_in_xmms):
        xnum = int(xreg[3:])
        off = LTCG_STACK_SLOT_BASE + 4 * (base_xmm_slot + x_idx)
        modrm = 0x84 | (xnum << 3)
        # movss xmmN, dword ptr [esp + disp32] (zeros bits [127:32])
        code += bytes([0xF3, 0x0F, 0x10, modrm, 0x24]) + struct.pack("<I", off)
    jmp_from = tramp_va + len(code)
    code += b"\xe9" + struct.pack("<i", s32(func_va - (jmp_from + 5)))
    return bytes(code)


def _scenario_ltcg_regs_for_func(
    func: CFGFunction, sc_idx: int, func_idx: int = 0
) -> tuple[dict[str, int], dict[str, int]]:
    gpr_vals: dict[str, int] = {}
    this_root = OBJ_MUT_PTR_BASE_VA if func.use_ptr_seed else OBJ_MUT_BASE_VA
    this_va = this_root + func_idx * OBJ_MUT_STRIDE + OBJ_MUT_THIS_OFFSET
    for g_idx, reg in enumerate(func.live_in_gprs):
        if reg in func.ptr_gprs:
            gpr_vals[reg] = u32(this_va + 0x80 + g_idx * 0x40)
        elif sc_idx == 0:
            gpr_vals[reg] = 0
        elif sc_idx == 1:
            gpr_vals[reg] = g_idx + 1
        else:
            gpr_vals[reg] = (g_idx + 2) * 3

    xmm_vals: dict[str, int] = {}
    for x_idx, xreg in enumerate(func.live_in_xmms):
        if sc_idx == 0:
            fval = 0.0
        elif sc_idx == 1:
            fval = 1.0 + x_idx * 0.5
        else:
            fval = -2.25 - x_idx * 0.75
        xmm_vals[xreg] = struct.unpack("<I", struct.pack("<f", fval))[0]
    return gpr_vals, xmm_vals


def _scenario_args_for_func(func: CFGFunction, sc_idx: int, func_idx: int = 0) -> list[int]:
    vals: list[int] = []
    aux_root = AUX_MEM_PTR_VA if func.use_ptr_seed else AUX_MEM_VA
    aux_base = aux_root + func_idx * OBJ_MUT_STRIDE + 0x40
    for i in range(func.arg_count):
        if i in func.ptr_args:
            vals.append(aux_base + i * 0x60 + sc_idx * 0x10)
        elif sc_idx == 0:
            vals.append(0)
        elif sc_idx == 1:
            vals.append(i + 1)
        else:
            vals.append((i + 2) * 3)
    # Pad to MAX_FUNC_ARGS with 0 so Unicorn's emu.call overwrites leftover stack slots cleanly
    return vals + [0] * (MAX_FUNC_ARGS - len(vals))


def _scenario_call_args_for_func(func: CFGFunction, sc_idx: int, func_idx: int = 0) -> list[int]:
    """Return stack args for Unicorn `emu.call` (appending LTCG live-in slots past MAX_FUNC_ARGS when needed)."""
    base = _scenario_args_for_func(func, sc_idx, func_idx)
    if not func.live_in_gprs and not func.live_in_xmms:
        return base
    gpr_vals, xmm_vals = _scenario_ltcg_regs_for_func(func, sc_idx, func_idx)
    extra = [gpr_vals[r] for r in func.live_in_gprs] + [xmm_vals[x] for x in func.live_in_xmms]
    return base + extra


def _partition_lazy_pe_pages(
    view: PEImageView,
    lazy_pages: dict[int, bool],
) -> tuple[list[tuple[int, int]], list[tuple[int, int, bytes]]]:
    """Partition discovered 4 KiB PE pages into read-only slices and writable pages.

    Returns ``(ro_slices, rw_pages)`` where:
      - ``ro_slices`` is a sorted list of ``(page_va, raw_hi)`` read-only file-backed PE slices.
      - ``rw_pages`` is a sorted list of ``(page_va, raw_hi, raw_bytes)`` writable 4 KiB pages
        (``raw_hi == page_va`` and ``raw_bytes == b""`` for pure zero-filled ``.bss``).
    """
    ro_slices: list[tuple[int, int]] = []
    rw_pages: list[tuple[int, int, bytes]] = []
    for page_va in sorted(lazy_pages):
        info = view.lookup_pe_page(page_va)
        if info is None:
            continue
        p_va, raw_hi, raw_bytes, sec_writable = info
        is_rw = bool(sec_writable or lazy_pages[page_va] or raw_hi <= p_va)
        if is_rw:
            if raw_hi > p_va and any(raw_bytes):
                rw_pages.append((p_va, raw_hi, raw_bytes))
            else:
                rw_pages.append((p_va, p_va, b""))
        else:
            ro_slices.append((p_va, raw_hi))
    return ro_slices, rw_pages


def _merge_ro_slices(
    base_slices: list[tuple[int, int]],
    extra_ro_slices: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Combine base `.rdata` slices with lazy read-only PE slices without overlapping spans."""
    if not extra_ro_slices:
        return list(base_slices)
    combined = sorted(set(base_slices) | set(extra_ro_slices))
    merged: list[tuple[int, int]] = [combined[0]]
    for lo, hi in combined[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi:
            merged[-1] = (p_lo, max(p_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _is_safe_dynamic_indirect_target(func: CFGFunction, target_va: int) -> bool:
    """Return True if `target_va` is a safe unmapped indirect-call VA to auto-stub."""
    if target_va < 0x10000 or target_va >= 0xFF000000:
        return False
    if target_va == RETURN_SENTINEL_VA:
        return False
    if func.va <= target_va < func.end_va:
        return False
    # Reject harness-reserved virtual address ranges (including pointer-pool / ret-buf band)
    if 0x20000000 <= target_va < 0x21000000:
        return False
    if 0x30000000 <= target_va < 0x34000000:
        return False
    if 0x40000000 <= target_va < 0x70000000:
        return False
    return True


def _prevalidate_func_unicorn(
    pe: pefile.PE,
    view: PEImageView,
    func: CFGFunction,
    callee_stdcall_map: dict[int, int],
    rdata_slices: list[tuple[int, int]],
    *,
    allow_lazy_pages: bool = True,
    allow_dynamic_indirect: bool = True,
) -> bool:
    """Fast Unicorn dry-run across 3 scenarios to confirm clean termination & zero unmapped faults.

    If a function faults with ``UC_ERR_READ_UNMAPPED`` / ``UC_ERR_WRITE_UNMAPPED`` on a
    non-NULL PE-image address, or ``UC_ERR_FETCH_UNMAPPED`` on an indirect call target,
    runs a bounded ``UC_HOOK_MEM_UNMAPPED`` probe to discover & map lazy PE pages
    (``func.lazy_pe_pages``) and dynamically auto-stub indirect call / vtable targets
    (``func.dynamic_indirect_callees``), then re-verifies cleanly without the hook.
    """
    from unicorn import (
        UC_ERR_FETCH_UNMAPPED,
        UC_ERR_READ_UNMAPPED,
        UC_ERR_WRITE_UNMAPPED,
        UC_HOOK_CODE,
        UC_HOOK_MEM_UNMAPPED,
        UC_MEM_FETCH_UNMAPPED,
        UC_MEM_READ_UNMAPPED,
        UC_MEM_WRITE_UNMAPPED,
        UC_PROT_READ,
        UC_PROT_WRITE,
        UcError,
    )
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_ESP

    preval_count = min(MAX_EMU_INSNS, 32768)

    def _fast_install(emu_obj: X86Emulator, addr: int, data: bytes, perms: int | None = None) -> None:
        if not data:
            return
        start = addr & ~0xFFF
        end = ((addr + len(data) - 1) & ~0xFFF) + 4096
        if not any(p in emu_obj._mapped for p in range(start, end, 4096)):
            if perms is None:
                emu_obj.uc.mem_map(start, end - start)
            else:
                emu_obj.uc.mem_map(start, end - start, perms)
            emu_obj._mapped.update(range(start, end, 4096))
            emu_obj.uc.mem_write(addr, data)
        else:
            emu_obj.install(addr, data)

    def _run_three_scenarios(
        lazy_map: dict[int, bool],
        dyn_indirect_list: list[int],
        probe_out: dict[int, bool] | None = None,
        probe_indirect_out: list[int] | None = None,
    ) -> tuple[bool, int]:
        """Run all 3 scenarios; returns ``(ok, uc_errno)``."""
        for sc_idx in range(3):
            emu = X86Emulator()
            emu.install_code(pe, func.va, func.size)
            for lo, hi in rdata_slices:
                raw = view.read_bytes(lo, hi - lo)
                if raw:
                    emu.install(lo, raw)
            for p_va in sorted(lazy_map):
                info = view.lookup_pe_page(p_va)
                if info is None:
                    continue
                _, raw_hi, raw_bytes, _ = info
                if p_va not in emu._mapped:
                    emu.uc.mem_map(p_va, 4096)
                    emu._mapped.add(p_va)
                if raw_hi > p_va and raw_bytes:
                    emu.uc.mem_write(p_va, raw_bytes)
            g_init = PTR_POOL_L1_PTR if func.use_ptr_seed else 0
            for gva in func.global_vas:
                emu.write_u32(gva, g_init)
            _fast_install(emu, CALL_LOG_IDX_VA, bytes(4))
            _fast_install(emu, CALL_LOG_VA, bytes(0x2000))
            obj_sz = OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD
            _fast_install(emu, OBJ_MUT_BASE_VA, bytes(obj_sz))
            _fast_install(emu, AUX_MEM_VA, bytes(AUX_MEM_SIZE))
            if func.use_ptr_seed:
                rw_perms = UC_PROT_READ | UC_PROT_WRITE
                _fast_install(emu, OBJ_MUT_PTR_BASE_VA, bytes([PTR_POOL_L1_FILL]) * obj_sz, perms=rw_perms)
                _fast_install(emu, AUX_MEM_PTR_VA, bytes([PTR_POOL_L1_FILL]) * AUX_MEM_SIZE, perms=rw_perms)
                _fast_install(emu, PTR_POOL_L1_VA, bytes([PTR_POOL_L2_FILL]) * PTR_POOL_L1_SIZE, perms=rw_perms)
                _fast_install(emu, PTR_POOL_L2_VA, bytes(PTR_POOL_L2_SIZE), perms=rw_perms)
            _fast_install(emu, STACK_FRAME_BASE_VA, bytes(STACK_FRAME_SIZE))
            _fast_install(emu, CALLEE_RET_BUF_VA, bytes(CALLEE_RET_BUF_SIZE))
            _fast_install(emu, IAT_RET_BUF_VA, bytes(IAT_RET_BUF_SIZE))
            if dyn_indirect_list or probe_indirect_out is not None:
                _fast_install(emu, INDIRECT_RET_BUF_VA, bytes(INDIRECT_RET_BUF_SIZE))
            if func.has_seh:
                _fast_install(emu, 0, bytes(64))

            # Install stubs for direct callees, IAT callees, and known dynamic indirect callees
            tramp_va = TRAMP_BASE_VA
            for idx, cva in enumerate(sorted(func.direct_callees)):
                sb = callee_stdcall_map.get(cva, 0)
                ret_val = u32(0x51000011 + idx * 0x137)
                emu.install(cva, _build_jmp_rel32(cva, tramp_va))
                emu.install(tramp_va, _build_callee_trampoline(cva, ret_val, sb))
                tramp_va += TRAMP_STRIDE
            for idx, iva in enumerate(sorted(func.iat_callees)):
                ret_val = u32(0x52000011 + idx * 0x137)
                emu.write_u32(iva, tramp_va)
                emu.install(tramp_va, _build_callee_trampoline(tramp_va, ret_val, 0))
                tramp_va += TRAMP_STRIDE
            for idx, dca in enumerate(dyn_indirect_list):
                ret_val = u32(INDIRECT_RET_BUF_VA + 0x11 + idx * 0x137)
                emu.install(dca, _build_jmp_rel32(dca, tramp_va))
                emu.install(tramp_va, _build_callee_trampoline(dca, ret_val, 0, 0))
                tramp_va += TRAMP_STRIDE

            entry_va = func.va
            if func.live_in_gprs or func.live_in_xmms:
                ltcg_stub = _build_ltcg_entry_trampoline(func.va, func.live_in_gprs, func.live_in_xmms, tramp_va)
                emu.install(tramp_va, ltcg_stub)
                entry_va = tramp_va
                tramp_va += max(TRAMP_STRIDE, (len(ltcg_stub) + 15) & ~15)

            if probe_out is not None or probe_indirect_out is not None:
                dyn_state = [tramp_va, len(dyn_indirect_list)]
                dyn_stub_set: set[int] = set(dyn_indirect_list)
                dyn_stub_pages: set[int] = set()

                def _register_dyn_indirect(
                    uc: Any,
                    address: int,
                    _emu: X86Emulator = emu,
                    _ind_probe: list[int] | None = probe_indirect_out,
                    _dstate: list[int] = dyn_state,
                    _stub_set: set[int] = dyn_stub_set,
                    _stub_pages: set[int] = dyn_stub_pages,
                ) -> int | None:
                    if _ind_probe is None or func.indirect_calls <= 0:
                        return None
                    if not _is_safe_dynamic_indirect_target(func, address):
                        return None
                    if len(_ind_probe) >= MAX_DYNAMIC_INDIRECT_STUBS:
                        return None
                    if any(abs(address - prev) < 5 for prev in _stub_set):
                        return None
                    # Confirm this unmapped fetch came from an indirect `call` inside `func`
                    try:
                        esp_now = uc.reg_read(UC_X86_REG_ESP)
                        ret_va = _emu.read_u32(esp_now)
                    except Exception:
                        return None
                    if not (func.va <= ret_va < func.end_va):
                        return None
                    t_va = _dstate[0]
                    idx_d = _dstate[1]
                    _dstate[0] = t_va + TRAMP_STRIDE
                    _dstate[1] = idx_d + 1
                    ret_val = u32(INDIRECT_RET_BUF_VA + 0x11 + idx_d * 0x137)
                    first_p = address & ~0xFFF
                    last_p = (address + 4) & ~0xFFF
                    for p in range(first_p, last_p + 1, 4096):
                        if p not in _emu._mapped:
                            _emu.uc.mem_map(p, 4096)
                            _emu._mapped.add(p)
                            _stub_pages.add(p)
                            _emu.uc.hook_add(UC_HOOK_CODE, _on_stub_page_code, begin=p, end=p + 4095)
                    _emu.uc.mem_write(address, _build_jmp_rel32(address, t_va))
                    _emu.install(t_va, _build_callee_trampoline(address, ret_val, 0, 0))
                    _stub_set.add(address)
                    _ind_probe.append(address)
                    return t_va

                def _on_stub_page_code(
                    uc: Any,
                    address: int,
                    _size: int,
                    _user: Any,
                    _stub_set: set[int] = dyn_stub_set,
                ) -> None:
                    if address in _stub_set:
                        return
                    t_va = _register_dyn_indirect(uc, address)
                    if t_va is not None:
                        uc.reg_write(UC_X86_REG_EIP, t_va)

                def _on_unmapped(
                    uc: Any,
                    access: int,
                    address: int,
                    size: int,
                    _value: int,
                    _user: Any,
                    _emu: X86Emulator = emu,
                    _probe: dict[int, bool] | None = probe_out,
                    _ind_probe: list[int] | None = probe_indirect_out,
                ) -> bool:
                    if access in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED) and _probe is not None:
                        is_write = access == UC_MEM_WRITE_UNMAPPED
                        first_p = address & ~0xFFF
                        last_p = (address + (size if size > 0 else 1) - 1) & ~0xFFF
                        for p in range(first_p, last_p + 1, 4096):
                            if p in _emu._mapped:
                                continue
                            if len(_probe) >= MAX_LAZY_PE_PAGES:
                                return False
                            info = view.lookup_pe_page(p)
                            if info is None:
                                return False
                            _, raw_hi, raw_bytes, _ = info
                            _emu.uc.mem_map(p, 4096)
                            _emu._mapped.add(p)
                            if raw_hi > p and raw_bytes:
                                _emu.uc.mem_write(p, raw_bytes)
                            _probe[p] = bool(_probe.get(p, False) or is_write)
                        return True
                    if access == UC_MEM_FETCH_UNMAPPED and _ind_probe is not None:
                        return _register_dyn_indirect(uc, address) is not None
                    return False

                emu.uc.hook_add(UC_HOOK_MEM_UNMAPPED, _on_unmapped)

            depth_exceeded = False
            if func.has_self_recursion or func.rdtsc_sites:
                active_frames: list[int] = []
                rdtsc_set = func.rdtsc_sites

                def _code_hook(uc: Any, address: int, _size: int, _user: Any) -> None:
                    nonlocal depth_exceeded
                    if rdtsc_set and address in rdtsc_set:
                        uc.reg_write(UC_X86_REG_EAX, u32(RDTSC_CONST_VAL))
                        uc.reg_write(UC_X86_REG_EDX, u32(RDTSC_CONST_VAL >> 32))
                        uc.reg_write(UC_X86_REG_EIP, address + 2)
                        return
                    if func.has_self_recursion:
                        esp_now = uc.reg_read(UC_X86_REG_ESP)
                        while active_frames and esp_now > active_frames[-1]:
                            active_frames.pop()
                        if address == func.va:
                            active_frames.append(esp_now)
                            if len(active_frames) > 8:
                                depth_exceeded = True
                                uc.emu_stop()

                emu.add_code_hook(_code_hook)

            args = tuple(_scenario_call_args_for_func(func, sc_idx))
            this_root = OBJ_MUT_PTR_BASE_VA if func.use_ptr_seed else OBJ_MUT_BASE_VA
            this_va = this_root + OBJ_MUT_THIS_OFFSET
            try:
                emu.call(
                    entry_va,
                    STACK_TOP_VA,
                    RETURN_SENTINEL_VA,
                    args=args,
                    ecx=this_va,
                    count=preval_count,
                    expected_cleanup=4 + func.ret_imm,
                )
            except UcError as exc:
                return False, int(exc.errno)
            except Exception:
                return False, -1
            # Reject functions that hit step budget, recursion guard, or overflow call log
            if depth_exceeded:
                return False, -1
            if emu.read_u32(CALL_LOG_IDX_VA) > 2048:
                return False, -1
            if probe_out is None and probe_indirect_out is None and func.use_ptr_seed and not func.mutates_ptr_pool:
                l1_now = emu.read_bytes(PTR_POOL_L1_VA, PTR_POOL_L1_SIZE)
                if l1_now != bytes([PTR_POOL_L2_FILL]) * PTR_POOL_L1_SIZE:
                    func.mutates_ptr_pool = True
        return True, 0

    func.lazy_pe_pages = {}
    func.dynamic_indirect_callees = set()
    ok, err = _run_three_scenarios({}, [])
    if ok:
        return True
    want_lazy = allow_lazy_pages and err in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED, UC_ERR_FETCH_UNMAPPED)
    want_ind = allow_dynamic_indirect and func.indirect_calls > 0 and err in (
        UC_ERR_FETCH_UNMAPPED,
        UC_ERR_READ_UNMAPPED,
        UC_ERR_WRITE_UNMAPPED,
    )
    if not (want_lazy or want_ind):
        return False

    discovered_lazy: dict[int, bool] = {}
    discovered_indirect: list[int] = []
    probe_ok, _ = _run_three_scenarios(
        discovered_lazy,
        discovered_indirect,
        probe_out=discovered_lazy if allow_lazy_pages else None,
        probe_indirect_out=discovered_indirect if (allow_dynamic_indirect and func.indirect_calls > 0) else None,
    )
    if not probe_ok or (not discovered_lazy and not discovered_indirect):
        return False
    # Clean non-hooked re-verification with discovered PE pages & indirect stubs pre-installed
    sorted_ind = sorted(set(discovered_indirect))
    verify_ok, _ = _run_three_scenarios(discovered_lazy, sorted_ind, probe_out=None, probe_indirect_out=None)
    if not verify_ok:
        return False
    func.lazy_pe_pages = dict(discovered_lazy)
    func.dynamic_indirect_callees = set(sorted_ind)
    return True


def emit_cfg_profile(
    pe_path: Path,
    profile_name: str,
    out_dir: Path,
    *,
    census_data: dict[str, Any] | None = None,
    exclude_profiles_dir: Path | None = None,
    exclude_vas_json: list[Path] | None = None,
    offset: int = 0,
    limit: int = 500,
    scan_mode: str = "full",
    workers: int = 1,
    callee_sigs_path: Path | None = None,
    callee_sigs: dict[int, int] | None = None,
    allow_indirect_calls: bool = True,
    allow_self_recursion: bool = True,
    allow_seh: bool = True,
    allow_ltcg_regs: bool = True,
    emit_simd_intrinsics: bool = True,
    filter_packed_sse: bool = False,
    max_func_bytes: int = MAX_FUNC_BYTES,
    max_insns: int = MAX_FUNC_INSNS,
    max_blocks: int = MAX_FUNC_BLOCKS,
) -> dict[str, Any]:
    """Emit `<name>.hpp`, `<name>.cpp`, `fixture_entry.cpp`, and `profile.json`."""
    view = load_pe_view(pe_path)
    if callee_sigs is None and callee_sigs_path is not None:
        callee_sigs = load_callee_sigs(callee_sigs_path)
    if census_data is None:
        census_data = scan_cfg_functions(
            pe_path,
            exclude_profiles_dir=exclude_profiles_dir,
            exclude_vas_json=exclude_vas_json,
            scan_mode=scan_mode,
            workers=workers,
            callee_sigs_path=callee_sigs_path,
            callee_sigs=callee_sigs,
            allow_indirect_calls=allow_indirect_calls,
            allow_self_recursion=allow_self_recursion,
            allow_seh=allow_seh,
            allow_ltcg_regs=allow_ltcg_regs,
            max_func_bytes=max_func_bytes,
            max_insns=max_insns,
            max_blocks=max_blocks,
        )

    all_entries = census_data.get("functions", [])
    if filter_packed_sse:
        all_entries = [e for e in all_entries if e.get("has_packed_sse")]
    ex_vas: set[int] = set()
    ex_ranges: list[tuple[int, int]] = []
    if exclude_profiles_dir is not None:
        p_vas, p_ranges = load_excluded_from_profiles_dir(exclude_profiles_dir)
        ex_vas |= p_vas
        ex_ranges.extend(p_ranges)
    for jp in exclude_vas_json or ():
        ex_vas |= load_excluded_vas_json(jp)
    ex_starts, ex_ends = _merge_ranges(ex_ranges)

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    selected_funcs: list[CFGFunction] = []
    selected_vas: set[int] = set()
    selected_ranges: list[tuple[int, int]] = []
    used_callees: set[int] = set()
    callee_stdcall_map: dict[int, int] = {}

    raw_pe = pe_path.read_bytes()
    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        # Walk from `offset` until we collect `limit` clean, non-overlapping, Unicorn-validated functions
        idx = offset
        while idx < len(all_entries) and len(selected_funcs) < limit:
            entry = all_entries[idx]
            idx += 1
            va = parse_int(entry["va"])
            if va in selected_vas or va in used_callees or va in ex_vas:
                continue
            if _va_in_merged_ranges(va, ex_starts, ex_ends):
                continue
            func = build_cfg_function(
                view,
                va,
                md,
                allow_indirect_calls=allow_indirect_calls,
                allow_self_recursion=allow_self_recursion,
                allow_seh=allow_seh,
                allow_ltcg_regs=allow_ltcg_regs,
                callee_sigs=callee_sigs,
                max_func_bytes=max_func_bytes,
                max_insns=max_insns,
                max_blocks=max_blocks,
            )
            if not func.emittable:
                continue
            if _range_overlaps_merged(func.va, func.end_va, ex_starts, ex_ends):
                continue
            # Ensure no overlap with already-selected regions or their callees
            if any(not (func.end_va <= lo or func.va >= hi) for lo, hi in selected_ranges):
                continue
            if any(cva in selected_vas or any(lo <= cva < hi for lo, hi in selected_ranges) for cva in func.direct_callees):
                continue
            if any(func.va <= cva < func.end_va for cva in used_callees):
                continue

            # Resolve callee stdcall bytes
            local_stdcalls: dict[int, int] = {}
            ok = True
            for cva in func.direct_callees:
                sb = callee_stdcall_map.get(cva)
                if sb is None:
                    sb = detect_callee_stdcall_bytes(view, cva, md, callee_sigs=callee_sigs)
                if sb is None:
                    ok = False
                    break
                local_stdcalls[cva] = sb
            if not ok:
                continue

            local_rdata = _coalesce_rdata_slices(view, func.rdata_reads)
            orig_ptr_args = set(func.ptr_args)
            orig_ptr_gprs = set(func.ptr_gprs)
            all_gpr_set = set(func.live_in_gprs)
            preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
            if not preval_ok and func.arg_count > 0:
                func.ptr_args = set(range(func.arg_count))
                preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
            if not preval_ok and all_gpr_set != orig_ptr_gprs:
                func.ptr_args = set(orig_ptr_args)
                func.ptr_gprs = set(all_gpr_set)
                preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
                if not preval_ok and func.arg_count > 0:
                    func.ptr_args = set(range(func.arg_count))
                    preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
            if not preval_ok:
                func.ptr_args = set(orig_ptr_args)
                func.ptr_gprs = set(orig_ptr_gprs)
                func.use_ptr_seed = True
                preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
                if not preval_ok and func.arg_count > 0:
                    func.ptr_args = set(range(func.arg_count))
                    preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
                if not preval_ok and all_gpr_set != orig_ptr_gprs:
                    func.ptr_gprs = set(all_gpr_set)
                    preval_ok = _prevalidate_func_unicorn(pe, view, func, local_stdcalls, local_rdata)
            if not preval_ok:
                continue
            # Ensure discovered dynamic indirect callees do not collide with already-selected code
            if any(
                dca in selected_vas or any(lo <= dca < hi for lo, hi in selected_ranges)
                for dca in func.dynamic_indirect_callees
            ):
                continue

            callee_stdcall_map.update(local_stdcalls)
            selected_funcs.append(func)
            selected_vas.add(func.va)
            selected_ranges.append((func.va, func.end_va))
            used_callees |= func.direct_callees | func.dynamic_indirect_callees

    if not selected_funcs:
        raise RuntimeError(f"no Unicorn-validated CFG functions found starting at offset {offset}")

    # Run functions that mutate shared ptr_pool_l1 last so they cannot poison earlier
    # pointer-seeded readers in the combined shard execution.
    selected_funcs.sort(key=lambda f: 1 if f.mutates_ptr_pool else 0)

    # Combined-shard Unicorn validation: drop any function that faults due to cross-call
    # global/register interaction in the combined scenario run.
    def _fast_install_buf(emu_obj: X86Emulator, addr: int, data: bytes) -> None:
        if not data:
            return
        start = addr & ~0xFFF
        end = ((addr + len(data) - 1) & ~0xFFF) + 4096
        if not any(p in emu_obj._mapped for p in range(start, end, 4096)):
            emu_obj.uc.mem_map(start, end - start)
            emu_obj._mapped.update(range(start, end, 4096))
            emu_obj.uc.mem_write(addr, data)
        else:
            emu_obj.install(addr, data)

    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        while selected_funcs:
            all_dc = sorted({c for f in selected_funcs for c in f.direct_callees})
            all_ic = sorted({i for f in selected_funcs for i in f.iat_callees})
            all_dyn = sorted({c for f in selected_funcs for c in f.dynamic_indirect_callees} - set(all_dc))
            all_rdtsc = {s for f in selected_funcs for s in f.rdtsc_sites}
            all_gl = sorted({g for f in selected_funcs for g in f.global_vas})
            any_ps = any(f.use_ptr_seed for f in selected_funcs)
            ps_globals = (
                {g for f in selected_funcs if f.use_ptr_seed for g in f.global_vas}
                - {g for f in selected_funcs if not f.use_ptr_seed for g in f.global_vas}
            )
            merged_lazy: dict[int, bool] = {}
            for f in selected_funcs:
                for lp, fw in f.lazy_pe_pages.items():
                    merged_lazy[lp] = bool(merged_lazy.get(lp, False) or fw)
            val_lazy_ro, val_lazy_rw = _partition_lazy_pe_pages(view, merged_lazy)
            rd_sl = _merge_ro_slices(
                _coalesce_rdata_slices(view, {r for f in selected_funcs for r in f.rdata_reads}),
                val_lazy_ro,
            )
            val_argc_map = _infer_callee_argc(selected_funcs, callee_stdcall_map)
            val_obj_bytes = len(selected_funcs) * OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD
            val_aux_bytes = max(AUX_MEM_SIZE, (len(selected_funcs) + 4) * OBJ_MUT_STRIDE)
            bad_indices: set[int] = set()
            for sc_idx in range(3):
                emu = X86Emulator()
                for f in selected_funcs:
                    emu.install_code(pe, f.va, f.size)
                for lo, hi in rd_sl:
                    raw = view.read_bytes(lo, hi - lo)
                    if raw:
                        emu.install(lo, raw)
                for p_va, raw_hi, raw_bytes in val_lazy_rw:
                    if p_va not in emu._mapped:
                        emu.uc.mem_map(p_va, 4096)
                        emu._mapped.add(p_va)
                    if raw_hi > p_va and raw_bytes:
                        emu.uc.mem_write(p_va, raw_bytes)
                for gva in all_gl:
                    emu.write_u32(gva, PTR_POOL_L1_PTR if gva in ps_globals else 0)
                _fast_install_buf(emu, CALL_LOG_IDX_VA, bytes(4))
                _fast_install_buf(emu, CALL_LOG_VA, bytes(CALL_LOG_SIZE))
                _fast_install_buf(emu, OBJ_MUT_BASE_VA, bytes(val_obj_bytes))
                _fast_install_buf(emu, AUX_MEM_VA, bytes(val_aux_bytes))
                if any_ps:
                    _fast_install_buf(emu, OBJ_MUT_PTR_BASE_VA, bytes([PTR_POOL_L1_FILL]) * val_obj_bytes)
                    _fast_install_buf(emu, AUX_MEM_PTR_VA, bytes([PTR_POOL_L1_FILL]) * val_aux_bytes)
                    _fast_install_buf(emu, PTR_POOL_L1_VA, bytes([PTR_POOL_L2_FILL]) * PTR_POOL_L1_SIZE)
                    _fast_install_buf(emu, PTR_POOL_L2_VA, bytes(PTR_POOL_L2_SIZE))
                _fast_install_buf(emu, STACK_FRAME_BASE_VA, bytes(STACK_FRAME_SIZE))
                _fast_install_buf(emu, CALLEE_RET_BUF_VA, bytes(CALLEE_RET_BUF_SIZE))
                _fast_install_buf(emu, IAT_RET_BUF_VA, bytes(IAT_RET_BUF_SIZE))
                if all_dyn:
                    _fast_install_buf(emu, INDIRECT_RET_BUF_VA, bytes(INDIRECT_RET_BUF_SIZE))
                if any(f.has_seh for f in selected_funcs):
                    _fast_install_buf(emu, 0, bytes(64))
                if all_rdtsc:
                    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_EIP

                    def _val_rdtsc_hook(uc: Any, address: int, _size: int, _user: Any, _rs: set[int] = all_rdtsc) -> None:
                        if address in _rs:
                            uc.reg_write(UC_X86_REG_EAX, u32(RDTSC_CONST_VAL))
                            uc.reg_write(UC_X86_REG_EDX, u32(RDTSC_CONST_VAL >> 32))
                            uc.reg_write(UC_X86_REG_EIP, address + 2)

                    emu.add_code_hook(_val_rdtsc_hook)
                nt = TRAMP_BASE_VA
                for i, cva in enumerate(all_dc):
                    emu.install(cva, _build_jmp_rel32(cva, nt))
                    emu.install(
                        nt,
                        _build_callee_trampoline(
                            cva,
                            u32(0x51000011 + i * 0x137),
                            callee_stdcall_map[cva],
                            val_argc_map.get(cva, 0),
                        ),
                    )
                    nt += TRAMP_STRIDE
                for i, iva in enumerate(all_ic):
                    emu.write_u32(iva, nt)
                    emu.install(nt, _build_callee_trampoline(nt, u32(0x52000011 + i * 0x137), 0))
                    nt += TRAMP_STRIDE
                for i, dca in enumerate(all_dyn):
                    emu.install(dca, _build_jmp_rel32(dca, nt))
                    emu.install(nt, _build_callee_trampoline(dca, u32(INDIRECT_RET_BUF_VA + 0x11 + i * 0x137), 0, 0))
                    nt += TRAMP_STRIDE
                val_ltcg_entry: dict[int, int] = {}
                for f in selected_funcs:
                    if f.live_in_gprs or f.live_in_xmms:
                        lcode = _build_ltcg_entry_trampoline(f.va, f.live_in_gprs, f.live_in_xmms, nt)
                        emu.install(nt, lcode)
                        val_ltcg_entry[f.va] = nt
                        nt += max(TRAMP_STRIDE, (len(lcode) + 15) & ~15)
                for f_idx, f in enumerate(selected_funcs):
                    if f_idx in bad_indices:
                        continue
                    this_root = OBJ_MUT_PTR_BASE_VA if f.use_ptr_seed else OBJ_MUT_BASE_VA
                    this_va = this_root + f_idx * OBJ_MUT_STRIDE + OBJ_MUT_THIS_OFFSET
                    try:
                        emu.set_reg("eax", 0x13572468)
                        emu.call(
                            val_ltcg_entry.get(f.va, f.va),
                            STACK_TOP_VA,
                            RETURN_SENTINEL_VA,
                            args=tuple(_scenario_call_args_for_func(f, sc_idx, f_idx)),
                            ecx=this_va,
                            count=MAX_EMU_INSNS,
                            expected_cleanup=4 + f.ret_imm,
                        )
                    except Exception:
                        bad_indices.add(f_idx)
            if not bad_indices:
                break
            selected_funcs = [f for i, f in enumerate(selected_funcs) if i not in bad_indices]

    if not selected_funcs:
        raise RuntimeError(f"no functions remained after combined-shard Unicorn validation at offset {offset}")

    out_dir.mkdir(parents=True, exist_ok=True)
    camel = to_camel(profile_name)
    ops_type = f"{camel}Ops"

    # Collect unified resources across selected functions
    all_direct_callees = sorted({c for f in selected_funcs for c in f.direct_callees})
    all_iat_callees = sorted({i for f in selected_funcs for i in f.iat_callees})
    all_dynamic_callees = sorted({c for f in selected_funcs for c in f.dynamic_indirect_callees} - set(all_direct_callees))
    all_rdtsc_sites = sorted({s for f in selected_funcs for s in f.rdtsc_sites})
    all_globals = sorted({g for f in selected_funcs for g in f.global_vas})
    all_rdata_vas = {r for f in selected_funcs for r in f.rdata_reads}
    all_lazy_pages: dict[int, bool] = {}
    for f in selected_funcs:
        for lp, fw in f.lazy_pe_pages.items():
            all_lazy_pages[lp] = bool(all_lazy_pages.get(lp, False) or fw)
    lazy_ro_slices, lazy_rw_pages = _partition_lazy_pe_pages(view, all_lazy_pages)
    rdata_slices = _merge_ro_slices(_coalesce_rdata_slices(view, all_rdata_vas), lazy_ro_slices)

    # Assign deterministic trampoline VAs & return values
    callee_argc_map = _infer_callee_argc(selected_funcs, callee_stdcall_map)
    callee_ret_map: dict[int, int] = {}
    callee_tramp_va: dict[int, int] = {}
    iat_tramp_map: dict[int, tuple[int, int]] = {}  # iat_va -> (tramp_va, stdcall_bytes)
    iat_ret_map: dict[int, int] = {}
    dynamic_ret_map: dict[int, int] = {}
    dynamic_tramp_va: dict[int, int] = {}

    next_tramp = TRAMP_BASE_VA
    for i, cva in enumerate(all_direct_callees):
        callee_ret_map[cva] = u32(0x51000011 + i * 0x137)
        callee_tramp_va[cva] = next_tramp
        next_tramp += TRAMP_STRIDE
    for i, iva in enumerate(all_iat_callees):
        iat_tramp_map[iva] = (next_tramp, 0)
        iat_ret_map[next_tramp] = u32(0x52000011 + i * 0x137)
        next_tramp += TRAMP_STRIDE
    for i, dca in enumerate(all_dynamic_callees):
        dynamic_ret_map[dca] = u32(INDIRECT_RET_BUF_VA + 0x11 + i * 0x137)
        dynamic_tramp_va[dca] = next_tramp
        next_tramp += TRAMP_STRIDE

    # 1. Lift all functions to C++ header & source
    decls: list[str] = []
    helper_defs: list[str] = []
    defs: list[str] = []
    fn_names: list[str] = []
    for func in selected_funcs:
        fn_name = f"recovered_{profile_name}_{func.family}_{func.va:08x}"
        fn_names.append(fn_name)
        decl, defn = lift_cfg_to_cpp(
            func,
            fn_name,
            ops_type,
            callee_stdcall_map,
            iat_tramp_map,
            emit_simd_intrinsics=emit_simd_intrinsics,
        )
        decls.append(decl)
        if f"static void {fn_name}_impl(" in defn:
            split_pos = defn.find("\n\n// win2win: uses_x87_precision=true\n")
            if split_pos == -1:
                split_pos = defn.find(f"\n\nstd::uint32_t __cdecl {fn_name}(")
            if split_pos != -1:
                helper_defs.append(defn[:split_pos])
                defs.append(defn[split_pos + 2 :])
            else:
                defs.append(defn)
        else:
            defs.append(defn)

    hpp_text = "\n".join(
        [
            "#pragma once",
            "",
            "#include <cstddef>",
            "#include <cstdint>",
            "",
            "namespace win2win::recovered {",
            "",
            f"struct {ops_type} {{",
            "    std::uint32_t(__cdecl* call_fn)(",
            "        std::uint32_t callee_va,",
            "        std::uint32_t ecx_va,",
            "        std::uint32_t arg0,",
            "        std::uint32_t arg1,",
            "        std::uint32_t arg2,",
            "        std::uint32_t arg3);",
            "    std::uint8_t(__cdecl* read_u8)(std::uint32_t addr);",
            "    std::uint16_t(__cdecl* read_u16)(std::uint32_t addr);",
            "    std::uint32_t(__cdecl* read_u32)(std::uint32_t addr);",
            "    void(__cdecl* write_u8)(std::uint32_t addr, std::uint8_t val);",
            "    void(__cdecl* write_u16)(std::uint32_t addr, std::uint16_t val);",
            "    void(__cdecl* write_u32)(std::uint32_t addr, std::uint32_t val);",
            "};",
            "",
            'extern "C" {',
            *decls,
            "}",
            "",
            "} // namespace win2win::recovered",
            "",
        ]
    )
    (out_dir / f"{profile_name}.hpp").write_text(hpp_text, encoding="utf-8")

    preamble = _cpp_runtime_preamble(ops_type)
    if helper_defs:
        preamble = preamble.replace(
            "} // namespace\n",
            "\n".join(helper_defs) + "\n\n} // namespace\n",
            1,
        )

    cpp_text = "\n".join(
        [
            f'#include "{profile_name}.hpp"',
            "",
            "#include <cstdint>",
            "#include <xmmintrin.h>",
            "#include <emmintrin.h>",
            "",
            "namespace win2win::recovered {",
            "",
            preamble,
            "",
            'extern "C" {',
            "",
            "\n\n".join(defs),
            "",
            "} // extern \"C\"",
            "",
            "} // namespace win2win::recovered",
            "",
        ]
    )
    (out_dir / f"{profile_name}.cpp").write_text(cpp_text, encoding="utf-8")

    # 2. Build profile.json & determine exact call_log length + mutated words via Unicorn
    obj_mut_total_bytes = len(selected_funcs) * OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD
    aux_mem_total_bytes = max(AUX_MEM_SIZE, (len(selected_funcs) + 4) * OBJ_MUT_STRIDE)
    any_ptr_seed = any(f.use_ptr_seed for f in selected_funcs)
    ptr_seeded_globals = (
        {g for f in selected_funcs if f.use_ptr_seed for g in f.global_vas}
        - {g for f in selected_funcs if not f.use_ptr_seed for g in f.global_vas}
    )
    regions: dict[str, Any] = {}
    for func in selected_funcs:
        rname = f"cfg_{func.family}_{func.va:08x}"
        regions[rname] = {
            "start": f"{func.va:#010x}",
            "end": f"{func.end_va:#010x}",
            "sha256": func.sha256,
            "uses_x87_precision": bool(func.has_x87),
        }

    data_regions: dict[str, Any] = {}
    for i, (lo, hi) in enumerate(rdata_slices):
        data_regions[f"rdata_{i}"] = {"start": f"{lo:#010x}", "end": f"{hi:#010x}"}
    lazy_bss_pages: list[int] = []
    lazy_data_idx = 0
    for p_va, raw_hi, raw_bytes in lazy_rw_pages:
        if raw_hi > p_va and raw_bytes:
            data_regions[f"lazy_data_{lazy_data_idx}"] = {"start": f"{p_va:#010x}", "end": f"{raw_hi:#010x}"}
            lazy_data_idx += 1
        else:
            lazy_bss_pages.append(p_va)

    globals_dict: dict[str, Any] = {
        f"g_{gva:08x}": {
            "va": f"{gva:#010x}",
            "width": 4,
            "initial": PTR_POOL_L1_PTR if gva in ptr_seeded_globals else 0,
        }
        for gva in all_globals
    }

    any_has_seh = any(f.has_seh for f in selected_funcs)
    buffers_dict: dict[str, Any] = {
        "call_log_idx": {"va": f"{CALL_LOG_IDX_VA:#010x}", "size": 4, "fill": 0},
        "call_log": {"va": f"{CALL_LOG_VA:#010x}", "size": CALL_LOG_SIZE, "fill": 0},
        "obj_mut": {"va": f"{OBJ_MUT_BASE_VA:#010x}", "size": obj_mut_total_bytes, "fill": 0},
        "aux_mem": {"va": f"{AUX_MEM_VA:#010x}", "size": aux_mem_total_bytes, "fill": 0},
        "stack_frame": {"va": f"{STACK_FRAME_BASE_VA:#010x}", "size": STACK_FRAME_SIZE, "fill": 0},
        "callee_ret_buf": {"va": f"{CALLEE_RET_BUF_VA:#010x}", "size": CALLEE_RET_BUF_SIZE, "fill": 0},
        "iat_ret_buf": {"va": f"{IAT_RET_BUF_VA:#010x}", "size": IAT_RET_BUF_SIZE, "fill": 0},
    }
    for b_idx, p_va in enumerate(lazy_bss_pages):
        buffers_dict[f"lazy_bss_{b_idx}"] = {"va": f"{p_va:#010x}", "size": 4096, "fill": 0}
    if any_ptr_seed:
        buffers_dict["obj_mut_ptr"] = {"va": f"{OBJ_MUT_PTR_BASE_VA:#010x}", "size": obj_mut_total_bytes, "fill": PTR_POOL_L1_FILL}
        buffers_dict["aux_mem_ptr"] = {"va": f"{AUX_MEM_PTR_VA:#010x}", "size": aux_mem_total_bytes, "fill": PTR_POOL_L1_FILL}
        buffers_dict["ptr_pool_l1"] = {"va": f"{PTR_POOL_L1_VA:#010x}", "size": PTR_POOL_L1_SIZE, "fill": PTR_POOL_L2_FILL}
        buffers_dict["ptr_pool_l2"] = {"va": f"{PTR_POOL_L2_VA:#010x}", "size": PTR_POOL_L2_SIZE, "fill": 0}
    if any_has_seh:
        buffers_dict["fs_teb"] = {"va": "0x00000000", "size": 64, "fill": 0}
    if all_dynamic_callees:
        buffers_dict["indirect_ret_buf"] = {"va": f"{INDIRECT_RET_BUF_VA:#010x}", "size": INDIRECT_RET_BUF_SIZE, "fill": 0}

    stubs_dict: dict[str, Any] = {}
    for cva in all_direct_callees:
        t_va = callee_tramp_va[cva]
        sb = callee_stdcall_map[cva]
        argc = callee_argc_map.get(cva, 0)
        stubs_dict[f"jmp_{cva:08x}"] = {
            "address": f"{cva:#010x}",
            "code_hex": _build_jmp_rel32(cva, t_va).hex(),
        }
        stubs_dict[f"tramp_{cva:08x}"] = {
            "address": f"{t_va:#010x}",
            "code_hex": _build_callee_trampoline(cva, callee_ret_map[cva], sb, argc).hex(),
        }
    for iva in all_iat_callees:
        t_va, sb = iat_tramp_map[iva]
        stubs_dict[f"iat_tramp_{iva:08x}"] = {
            "address": f"{t_va:#010x}",
            "code_hex": _build_callee_trampoline(t_va, iat_ret_map[t_va], sb, 0).hex(),
        }
    for dca in all_dynamic_callees:
        t_va = dynamic_tramp_va[dca]
        stubs_dict[f"ind_jmp_{dca:08x}"] = {
            "address": f"{dca:#010x}",
            "code_hex": _build_jmp_rel32(dca, t_va).hex(),
        }
        stubs_dict[f"ind_tramp_{dca:08x}"] = {
            "address": f"{t_va:#010x}",
            "code_hex": _build_callee_trampoline(dca, dynamic_ret_map[dca], 0, 0).hex(),
        }
    ltcg_entry_va: dict[int, int] = {}
    for func in selected_funcs:
        if func.live_in_gprs or func.live_in_xmms:
            lcode = _build_ltcg_entry_trampoline(func.va, func.live_in_gprs, func.live_in_xmms, next_tramp)
            stubs_dict[f"ltcg_entry_{func.va:08x}"] = {
                "address": f"{next_tramp:#010x}",
                "code_hex": lcode.hex(),
                "preserve_eax": True,
            }
            ltcg_entry_va[func.va] = next_tramp
            next_tramp += max(TRAMP_STRIDE, (len(lcode) + 15) & ~15)

    lazy_bss_set = set(lazy_bss_pages)
    scenarios: list[dict[str, Any]] = []
    for sc_idx in range(3):
        mem_writes: list[dict[str, Any]] = []
        for iva in all_iat_callees:
            t_va, _ = iat_tramp_map[iva]
            mem_writes.append({"va": f"{iva:#010x}", "width": 4, "value": f"{t_va:#010x}"})
        # Preserve non-zero ptr-seeded globals that reside on a zero-filled lazy_bss buffer page
        # (since run_profile.py applies `buffers` after `globals`, and `memory_writes` after `buffers`).
        for gva in sorted(ptr_seeded_globals):
            if (gva & ~0xFFF) in lazy_bss_set:
                mem_writes.append({"va": f"{gva:#010x}", "width": 4, "value": f"{PTR_POOL_L1_PTR:#010x}"})
        calls: list[dict[str, Any]] = []
        for f_idx, func in enumerate(selected_funcs):
            this_root = OBJ_MUT_PTR_BASE_VA if func.use_ptr_seed else OBJ_MUT_BASE_VA
            this_va = this_root + f_idx * OBJ_MUT_STRIDE + OBJ_MUT_THIS_OFFSET
            args = _scenario_call_args_for_func(func, sc_idx, f_idx)
            calls.append(
                {
                    "entry": f"{ltcg_entry_va.get(func.va, func.va):#010x}",
                    "ecx": f"{this_va:#010x}",
                    "args": [f"{a:#x}" for a in args],
                    "expected_cleanup": 4 + func.ret_imm,
                    "count": MAX_EMU_INSNS,
                }
            )
        scenarios.append(
            {
                "name": f"scenario_{sc_idx}",
                "memory_writes": mem_writes,
                "calls": calls,
            }
        )

    # Probe max call_log_idx, modified obj_mut words, and which functions write eax on all scenarios
    max_call_log_words = 0
    touched_obj_offsets: set[int] = set()
    touched_obj_ptr_offsets: set[int] = set()
    func_writes_eax: list[bool] = [True] * len(selected_funcs)
    with pefile.PE(data=raw_pe, fast_load=True) as pe:
        for sc in scenarios:
            emu = X86Emulator()
            for func in selected_funcs:
                emu.install_code(pe, func.va, func.size)
            for lo, hi in rdata_slices:
                raw = view.read_bytes(lo, hi - lo)
                if raw:
                    emu.install(lo, raw)
            for p_va, raw_hi, raw_bytes in lazy_rw_pages:
                if raw_hi > p_va and raw_bytes:
                    emu.install(p_va, raw_bytes)
            for gva in all_globals:
                emu.write_u32(gva, PTR_POOL_L1_PTR if gva in ptr_seeded_globals else 0)
            for bspec in buffers_dict.values():
                fill_b = int(bspec.get("fill", 0)) & 0xFF
                emu.install(parse_int(bspec["va"]), bytes([fill_b]) * parse_int(bspec["size"]))
            for sspec in stubs_dict.values():
                emu.install(parse_int(sspec["address"]), bytes.fromhex(sspec["code_hex"]))
            for mw in sc["memory_writes"]:
                emu.write_u32(parse_int(mw["va"]), parse_int(mw["value"]))
            emu.install(STACK_FRAME_BASE_VA, bytes(STACK_FRAME_SIZE))
            if all_rdtsc_sites:
                from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_EIP

                rdtsc_probe_set = set(all_rdtsc_sites)

                def _probe_rdtsc_hook(uc: Any, address: int, _size: int, _user: Any, _rs: set[int] = rdtsc_probe_set) -> None:
                    if address in _rs:
                        uc.reg_write(UC_X86_REG_EAX, u32(RDTSC_CONST_VAL))
                        uc.reg_write(UC_X86_REG_EDX, u32(RDTSC_CONST_VAL >> 32))
                        uc.reg_write(UC_X86_REG_EIP, address + 2)

                emu.add_code_hook(_probe_rdtsc_hook)
            for f_i, cs in enumerate(sc["calls"]):
                sentinel_eax = 0x13572468
                emu.set_reg("eax", sentinel_eax)
                ret_v = emu.call(
                    parse_int(cs["entry"]),
                    STACK_TOP_VA,
                    RETURN_SENTINEL_VA,
                    args=tuple(parse_int(a) for a in cs["args"]),
                    ecx=parse_int(cs["ecx"]),
                    count=int(cs["count"]),
                    expected_cleanup=int(cs["expected_cleanup"]),
                )
                if "eax" not in selected_funcs[f_i].live_in_gprs and (ret_v & 0xFFFF0000) == (sentinel_eax & 0xFFFF0000):
                    func_writes_eax[f_i] = False
            log_n = emu.read_u32(CALL_LOG_IDX_VA)
            if log_n > max_call_log_words:
                max_call_log_words = log_n
            obj_bytes = emu.read_bytes(OBJ_MUT_BASE_VA, obj_mut_total_bytes)
            for off in range(0, obj_mut_total_bytes, 4):
                if obj_bytes[off : off + 4] != b"\x00\x00\x00\x00":
                    touched_obj_offsets.add(off)
            if any_ptr_seed:
                ptr_fill_word = bytes([PTR_POOL_L1_FILL]) * 4
                obj_ptr_bytes = emu.read_bytes(OBJ_MUT_PTR_BASE_VA, obj_mut_total_bytes)
                for off in range(0, obj_mut_total_bytes, 4):
                    if obj_ptr_bytes[off : off + 4] != ptr_fill_word:
                        touched_obj_ptr_offsets.add(off)

    extract: list[dict[str, Any]] = []
    for i in range(len(selected_funcs)):
        if func_writes_eax[i]:
            extract.append({"kind": "call_return", "index": i})
    extract.append({"kind": "buffer_u32", "name": "call_log_idx", "offset": 0, "count": 1})
    if max_call_log_words > 0:
        extract.append({"kind": "buffer_u32", "name": "call_log", "offset": 0, "count": max_call_log_words})
    sorted_obj_offs = sorted(touched_obj_offsets)
    for off in sorted_obj_offs:
        extract.append({"kind": "buffer_u32", "name": "obj_mut", "offset": off, "count": 1})
    sorted_obj_ptr_offs = sorted(touched_obj_ptr_offsets)
    for off in sorted_obj_ptr_offs:
        extract.append({"kind": "buffer_u32", "name": "obj_mut_ptr", "offset": off, "count": 1})
    for gva in all_globals:
        extract.append({"kind": "global", "name": f"g_{gva:08x}"})

    profile_obj = {
        "schema": PROFILE_SCHEMA,
        "name": profile_name,
        "image_sha256": view.image_sha256,
        "simd_intrinsics": bool(emit_simd_intrinsics),
        "x87_precision_guard_count": sum(1 for f in selected_funcs if f.has_x87),
        "regions": regions,
        "data_regions": data_regions,
        "globals": globals_dict,
        "buffers": buffers_dict,
        "stubs": stubs_dict,
        "scenarios": scenarios,
        "extract": extract,
        "build": {
            "sources": [f"{profile_name}.cpp", "fixture_entry.cpp"],
            "entry_symbol": "fixture_start",
        },
    }
    if all_rdtsc_sites:
        profile_obj["rdtsc"] = {
            "sites": [f"{s:#010x}" for s in all_rdtsc_sites],
            "values": [f"{RDTSC_CONST_VAL:#018x}"],
        }
    (out_dir / "profile.json").write_text(json.dumps(profile_obj, indent=2) + "\n", encoding="utf-8")

    # 3. Emit fixture_entry.cpp
    fixture_cpp = _emit_fixture_entry_cpp(
        profile_name=profile_name,
        ops_type=ops_type,
        selected_funcs=selected_funcs,
        fn_names=fn_names,
        func_writes_eax=func_writes_eax,
        view=view,
        rdata_slices=rdata_slices,
        lazy_rw_pages=lazy_rw_pages,
        all_globals=all_globals,
        callee_ret_map=callee_ret_map,
        callee_argc_map=callee_argc_map,
        iat_ret_map=iat_ret_map,
        iat_tramp_map=iat_tramp_map,
        dynamic_ret_map=dynamic_ret_map,
        max_call_log_words=max_call_log_words,
        sorted_obj_offs=sorted_obj_offs,
        sorted_obj_ptr_offs=sorted_obj_ptr_offs,
        ptr_seeded_globals=ptr_seeded_globals,
        has_seh=any_has_seh,
        has_ptr_seed=any_ptr_seed,
    )
    (out_dir / "fixture_entry.cpp").write_text(fixture_cpp, encoding="utf-8")

    return {
        "profile": profile_name,
        "out_dir": str(out_dir),
        "emitted_functions": len(selected_funcs),
        "next_offset": idx,
        "direct_callees": len(all_direct_callees),
        "iat_callees": len(all_iat_callees),
        "dynamic_indirect_callees": len(all_dynamic_callees),
        "rdtsc_sites": len(all_rdtsc_sites),
        "rdata_slices": len(rdata_slices),
        "lazy_pe_pages": len(all_lazy_pages),
        "lazy_ro_pages": len(lazy_ro_slices),
        "lazy_rw_pages": len(lazy_rw_pages),
        "globals": len(all_globals),
        "max_call_log_words": max_call_log_words,
        "touched_obj_words": len(sorted_obj_offs),
        "simd_intrinsics": bool(emit_simd_intrinsics),
        "packed_sse_functions": sum(1 for f in selected_funcs if f.has_packed_sse),
        "x87_precision_guard_count": sum(1 for f in selected_funcs if f.has_x87),
        "vas": [f"{f.va:#010x}" for f in selected_funcs],
    }


def _emit_fixture_entry_cpp(
    *,
    profile_name: str,
    ops_type: str,
    selected_funcs: list[CFGFunction],
    fn_names: list[str],
    func_writes_eax: list[bool],
    view: PEImageView,
    rdata_slices: list[tuple[int, int]],
    lazy_rw_pages: list[tuple[int, int, bytes]] | None = None,
    all_globals: list[int],
    callee_ret_map: dict[int, int],
    callee_argc_map: dict[int, int],
    iat_ret_map: dict[int, int],
    iat_tramp_map: dict[int, tuple[int, int]] | None = None,
    dynamic_ret_map: dict[int, int] | None = None,
    max_call_log_words: int,
    sorted_obj_offs: list[int],
    sorted_obj_ptr_offs: list[int] | None = None,
    ptr_seeded_globals: set[int] | None = None,
    has_seh: bool = False,
    has_ptr_seed: bool = False,
) -> str:
    obj_mut_total_bytes = len(selected_funcs) * OBJ_MUT_STRIDE + OBJ_MUT_TAIL_PAD
    aux_mem_total_bytes = max(AUX_MEM_SIZE, (len(selected_funcs) + 4) * OBJ_MUT_STRIDE)
    obj_ptr_offs = sorted_obj_ptr_offs or []
    ps_globals = ptr_seeded_globals or set()
    rw_pages = lazy_rw_pages or []
    dyn_rets = dynamic_ret_map or {}
    has_indirect_stubs = bool(dyn_rets)
    iat_slots: list[tuple[int, int]] = sorted((iva, t_va) for iva, (t_va, _) in (iat_tramp_map or {}).items())
    ret_count = sum(1 for w in func_writes_eax if w)
    record_len = ret_count + 1 + max_call_log_words + len(sorted_obj_offs) + len(obj_ptr_offs) + len(all_globals)

    ret_entries: list[tuple[int, int, int]] = sorted(
        [(cva, rval, callee_argc_map.get(cva, 0)) for cva, rval in callee_ret_map.items()]
        + [(tva, rval, 0) for tva, rval in iat_ret_map.items()]
        + [(dca, rval, 0) for dca, rval in dyn_rets.items()]
    )

    lines: list[str] = [
        "#include <windows.h>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstring>",
        "",
        f'#include "{profile_name}.hpp"',
        "",
        "namespace {",
        "",
        f"using win2win::recovered::{ops_type};",
        "",
        "struct CalleeRetEntry {",
        "    std::uint32_t callee_va;",
        "    std::uint32_t ret_val;",
        "    std::uint32_t argc;",
        "};",
        "",
    ]

    if ret_entries:
        lines.append("constexpr CalleeRetEntry kCalleeRets[] = {")
        for cva, rval, argc in ret_entries:
            lines.append(f"    {{ {cva:#010x}u, {rval:#010x}u, {argc}u }},")
        lines.append("};")
    else:
        lines.append("constexpr CalleeRetEntry kCalleeRets[] = { { 0u, 0u, 0u } };")
    lines.append("")

    # Embed .rdata slices
    for i, (lo, hi) in enumerate(rdata_slices):
        raw = view.read_bytes(lo, hi - lo) or b""
        lines.append(f"constexpr std::uint8_t kRdata{i}[{len(raw)}u] = {{")
        for off in range(0, len(raw), 16):
            chunk = raw[off : off + 16]
            lines.append("    " + ", ".join(f"0x{b:02x}u" for b in chunk) + ",")
        lines.append("};")
    lines.append("")

    lines.append("struct RdataSlice { std::uint32_t va; std::uint32_t size; const std::uint8_t* data; };")
    if rdata_slices:
        lines.append("constexpr RdataSlice kRdataSlices[] = {")
        for i, (lo, hi) in enumerate(rdata_slices):
            lines.append(f"    {{ {lo:#010x}u, {hi - lo}u, kRdata{i} }},")
        lines.append("};")
    else:
        lines.append("constexpr RdataSlice kRdataSlices[] = { { 0u, 0u, nullptr } };")
    lines.append("")

    # Globals table
    lines.append(f"constexpr std::size_t kGlobalCount = {len(all_globals)}u;")
    if all_globals:
        lines.append("constexpr std::uint32_t kGlobalVas[] = {")
        for gva in all_globals:
            lines.append(f"    {gva:#010x}u,")
        lines.append("};")
    else:
        lines.append("constexpr std::uint32_t kGlobalVas[] = { 0u };")
    lines.append("")

    if iat_slots:
        lines.append("struct IatSlotEntry { std::uint32_t iat_va; std::uint32_t tramp_va; };")
        lines.append(f"constexpr std::size_t kIatSlotCount = {len(iat_slots)}u;")
        lines.append("constexpr IatSlotEntry kIatSlots[] = {")
        for iva, t_va in iat_slots:
            lines.append(f"    {{ {iva:#010x}u, {t_va:#010x}u }},")
        lines.append("};")
        lines.append("")

    # Lazy writable PE pages (.data / .bss discovered via UC_HOOK_MEM_UNMAPPED)
    if rw_pages:
        for i, (p_va, raw_hi, raw_bytes) in enumerate(rw_pages):
            if raw_hi > p_va and raw_bytes:
                lines.append(f"constexpr std::uint8_t kLazyDataInit{i}[{len(raw_bytes)}u] = {{")
                for off in range(0, len(raw_bytes), 16):
                    chunk = raw_bytes[off : off + 16]
                    lines.append("    " + ", ".join(f"0x{b:02x}u" for b in chunk) + ",")
                lines.append("};")
        lines.append(f"constexpr std::size_t kLazyRwCount = {len(rw_pages)}u;")
        lines.append("constexpr std::uint32_t kLazyRwVas[] = {")
        for p_va, _, _ in rw_pages:
            lines.append(f"    {p_va:#010x}u,")
        lines.append("};")
        lines.append("")

    # Harness state
    lines.extend(
        [
            "struct HarnessState {",
            "    std::uint32_t call_log_idx;",
            f"    std::uint32_t call_log[{max(1, max_call_log_words + 16)}u];",
            f"    std::uint8_t obj_mut[{max(4, obj_mut_total_bytes)}u];",
            f"    std::uint8_t aux_mem[{aux_mem_total_bytes}u];",
            *(
                (
                    f"    std::uint8_t obj_mut_ptr[{max(4, obj_mut_total_bytes)}u];",
                    f"    std::uint8_t aux_mem_ptr[{aux_mem_total_bytes}u];",
                    f"    std::uint8_t ptr_pool_l1[{PTR_POOL_L1_SIZE}u];",
                    f"    std::uint8_t ptr_pool_l2[{PTR_POOL_L2_SIZE}u];",
                )
                if has_ptr_seed
                else ()
            ),
            f"    std::uint8_t stack_frame[{STACK_FRAME_SIZE}u];",
            f"    std::uint8_t callee_ret_buf[{CALLEE_RET_BUF_SIZE}u];",
            f"    std::uint8_t iat_ret_buf[{IAT_RET_BUF_SIZE}u];",
            *((f"    std::uint8_t indirect_ret_buf[{INDIRECT_RET_BUF_SIZE}u];",) if has_indirect_stubs else ()),
            *(("    std::uint8_t fs_teb[64u];",) if has_seh else ()),
            *((f"    std::uint8_t lazy_rw_mem[{len(rw_pages) * 4096}u];",) if rw_pages else ()),
            f"    std::uint32_t globals[{max(1, len(all_globals))}u];",
            "};",
            "",
            "HarnessState g_state{};",
            f"std::uint32_t g_record[{max(1, record_len)}u];",
            "",
            "std::uint32_t lookup_callee_ret(std::uint32_t callee_va, std::uint32_t* out_argc) {",
            f"    for (std::size_t i = 0u; i < {len(ret_entries)}u; ++i) {{",
            "        if (kCalleeRets[i].callee_va == callee_va) {",
            "            *out_argc = kCalleeRets[i].argc;",
            "            return kCalleeRets[i].ret_val;",
            "        }",
            "    }",
            "    *out_argc = 0u;",
            "    return 0u;",
            "}",
            "",
            "std::uint32_t __cdecl cb_call_fn(",
            "    std::uint32_t callee_va,",
            "    std::uint32_t ecx_va,",
            "    std::uint32_t arg0,",
            "    std::uint32_t arg1,",
            "    std::uint32_t arg2,",
            "    std::uint32_t arg3) {",
            "    std::uint32_t argc = 0u;",
            "    std::uint32_t rv = lookup_callee_ret(callee_va, &argc);",
            f"    if (g_state.call_log_idx + 2u + argc <= {max(1, max_call_log_words + 16)}u) {{",
            "        std::uint32_t idx = g_state.call_log_idx;",
            "        g_state.call_log[idx + 0u] = callee_va;",
            "        g_state.call_log[idx + 1u] = ecx_va;",
            "        if (argc > 0u) g_state.call_log[idx + 2u] = arg0;",
            "        if (argc > 1u) g_state.call_log[idx + 3u] = arg1;",
            "        if (argc > 2u) g_state.call_log[idx + 4u] = arg2;",
            "        if (argc > 3u) g_state.call_log[idx + 5u] = arg3;",
            "        g_state.call_log_idx = idx + 2u + argc;",
            "    }",
            "    return rv;",
            "}",
            "",
            "std::uint8_t __cdecl cb_read_u8(std::uint32_t addr) {",
            *(
                (
                    "    if (addr < 64u) {",
                    "        return g_state.fs_teb[addr];",
                    "    }",
                )
                if has_seh
                else ()
            ),
            f"    if (addr >= {STACK_FRAME_BASE_VA:#010x}u && addr < {STACK_FRAME_BASE_VA + STACK_FRAME_SIZE:#010x}u) {{",
            f"        return g_state.stack_frame[addr - {STACK_FRAME_BASE_VA:#010x}u];",
            "    }",
            f"    if (addr >= {OBJ_MUT_BASE_VA:#010x}u && addr < {OBJ_MUT_BASE_VA + obj_mut_total_bytes:#010x}u) {{",
            f"        return g_state.obj_mut[addr - {OBJ_MUT_BASE_VA:#010x}u];",
            "    }",
            f"    if (addr >= {AUX_MEM_VA:#010x}u && addr < {AUX_MEM_VA + aux_mem_total_bytes:#010x}u) {{",
            f"        return g_state.aux_mem[addr - {AUX_MEM_VA:#010x}u];",
            "    }",
            *(
                (
                    f"    if (addr >= {OBJ_MUT_PTR_BASE_VA:#010x}u && addr < {OBJ_MUT_PTR_BASE_VA + obj_mut_total_bytes:#010x}u) {{",
                    f"        return g_state.obj_mut_ptr[addr - {OBJ_MUT_PTR_BASE_VA:#010x}u];",
                    "    }",
                    f"    if (addr >= {AUX_MEM_PTR_VA:#010x}u && addr < {AUX_MEM_PTR_VA + aux_mem_total_bytes:#010x}u) {{",
                    f"        return g_state.aux_mem_ptr[addr - {AUX_MEM_PTR_VA:#010x}u];",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L1_VA:#010x}u && addr < {PTR_POOL_L1_VA + PTR_POOL_L1_SIZE:#010x}u) {{",
                    f"        return g_state.ptr_pool_l1[addr - {PTR_POOL_L1_VA:#010x}u];",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L2_VA:#010x}u && addr < {PTR_POOL_L2_VA + PTR_POOL_L2_SIZE:#010x}u) {{",
                    f"        return g_state.ptr_pool_l2[addr - {PTR_POOL_L2_VA:#010x}u];",
                    "    }",
                )
                if has_ptr_seed
                else ()
            ),
            f"    if (addr >= {CALLEE_RET_BUF_VA:#010x}u && addr < {CALLEE_RET_BUF_VA + CALLEE_RET_BUF_SIZE:#010x}u) {{",
            f"        return g_state.callee_ret_buf[addr - {CALLEE_RET_BUF_VA:#010x}u];",
            "    }",
            f"    if (addr >= {IAT_RET_BUF_VA:#010x}u && addr < {IAT_RET_BUF_VA + IAT_RET_BUF_SIZE:#010x}u) {{",
            f"        return g_state.iat_ret_buf[addr - {IAT_RET_BUF_VA:#010x}u];",
            "    }",
            *(
                (
                    f"    if (addr >= {INDIRECT_RET_BUF_VA:#010x}u && addr < {INDIRECT_RET_BUF_VA + INDIRECT_RET_BUF_SIZE:#010x}u) {{",
                    f"        return g_state.indirect_ret_buf[addr - {INDIRECT_RET_BUF_VA:#010x}u];",
                    "    }",
                )
                if has_indirect_stubs
                else ()
            ),
            "    for (std::size_t i = 0u; i < kGlobalCount; ++i) {",
            "        if (addr >= kGlobalVas[i] && addr < kGlobalVas[i] + 4u) {",
            "            std::uint32_t shift = (addr - kGlobalVas[i]) * 8u;",
            "            return static_cast<std::uint8_t>((g_state.globals[i] >> shift) & 0xFFu);",
            "        }",
            "    }",
            *(
                (
                    "    for (std::size_t i = 0u; i < kLazyRwCount; ++i) {",
                    "        if (addr >= kLazyRwVas[i] && addr < kLazyRwVas[i] + 4096u) {",
                    "            return g_state.lazy_rw_mem[i * 4096u + (addr - kLazyRwVas[i])];",
                    "        }",
                    "    }",
                )
                if rw_pages
                else ()
            ),
            *(
                (
                    "    for (std::size_t i = 0u; i < kIatSlotCount; ++i) {",
                    "        if (addr >= kIatSlots[i].iat_va && addr < kIatSlots[i].iat_va + 4u) {",
                    "            std::uint32_t shift = (addr - kIatSlots[i].iat_va) * 8u;",
                    "            return static_cast<std::uint8_t>((kIatSlots[i].tramp_va >> shift) & 0xFFu);",
                    "        }",
                    "    }",
                )
                if iat_slots
                else ()
            ),
            f"    for (std::size_t i = 0u; i < {len(rdata_slices)}u; ++i) {{",
            "        if (addr >= kRdataSlices[i].va && addr < kRdataSlices[i].va + kRdataSlices[i].size) {",
            "            return kRdataSlices[i].data[addr - kRdataSlices[i].va];",
            "        }",
            "    }",
            "    return 0u;",
            "}",
            "",
            "std::uint16_t __cdecl cb_read_u16(std::uint32_t addr) {",
            "    std::uint16_t lo = cb_read_u8(addr);",
            "    std::uint16_t hi = cb_read_u8(addr + 1u);",
            "    return static_cast<std::uint16_t>(lo | (hi << 8));",
            "}",
            "",
            "std::uint32_t __cdecl cb_read_u32(std::uint32_t addr) {",
            *(
                (
                    "    if (addr <= 60u) {",
                    "        std::uint32_t v = 0u;",
                    "        std::memcpy(&v, &g_state.fs_teb[addr], 4u);",
                    "        return v;",
                    "    }",
                )
                if has_seh
                else ()
            ),
            f"    if (addr >= {STACK_FRAME_BASE_VA:#010x}u && addr <= {STACK_FRAME_BASE_VA + STACK_FRAME_SIZE - 4:#010x}u) {{",
            "        std::uint32_t v = 0u;",
            f"        std::memcpy(&v, &g_state.stack_frame[addr - {STACK_FRAME_BASE_VA:#010x}u], 4u);",
            "        return v;",
            "    }",
            f"    if (addr >= {OBJ_MUT_BASE_VA:#010x}u && addr <= {OBJ_MUT_BASE_VA + obj_mut_total_bytes - 4:#010x}u) {{",
            "        std::uint32_t v = 0u;",
            f"        std::memcpy(&v, &g_state.obj_mut[addr - {OBJ_MUT_BASE_VA:#010x}u], 4u);",
            "        return v;",
            "    }",
            f"    if (addr >= {AUX_MEM_VA:#010x}u && addr <= {AUX_MEM_VA + aux_mem_total_bytes - 4:#010x}u) {{",
            "        std::uint32_t v = 0u;",
            f"        std::memcpy(&v, &g_state.aux_mem[addr - {AUX_MEM_VA:#010x}u], 4u);",
            "        return v;",
            "    }",
            *(
                (
                    f"    if (addr >= {OBJ_MUT_PTR_BASE_VA:#010x}u && addr <= {OBJ_MUT_PTR_BASE_VA + obj_mut_total_bytes - 4:#010x}u) {{",
                    "        std::uint32_t v = 0u;",
                    f"        std::memcpy(&v, &g_state.obj_mut_ptr[addr - {OBJ_MUT_PTR_BASE_VA:#010x}u], 4u);",
                    "        return v;",
                    "    }",
                    f"    if (addr >= {AUX_MEM_PTR_VA:#010x}u && addr <= {AUX_MEM_PTR_VA + aux_mem_total_bytes - 4:#010x}u) {{",
                    "        std::uint32_t v = 0u;",
                    f"        std::memcpy(&v, &g_state.aux_mem_ptr[addr - {AUX_MEM_PTR_VA:#010x}u], 4u);",
                    "        return v;",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L1_VA:#010x}u && addr <= {PTR_POOL_L1_VA + PTR_POOL_L1_SIZE - 4:#010x}u) {{",
                    "        std::uint32_t v = 0u;",
                    f"        std::memcpy(&v, &g_state.ptr_pool_l1[addr - {PTR_POOL_L1_VA:#010x}u], 4u);",
                    "        return v;",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L2_VA:#010x}u && addr <= {PTR_POOL_L2_VA + PTR_POOL_L2_SIZE - 4:#010x}u) {{",
                    "        std::uint32_t v = 0u;",
                    f"        std::memcpy(&v, &g_state.ptr_pool_l2[addr - {PTR_POOL_L2_VA:#010x}u], 4u);",
                    "        return v;",
                    "    }",
                )
                if has_ptr_seed
                else ()
            ),
            f"    if (addr >= {CALLEE_RET_BUF_VA:#010x}u && addr <= {CALLEE_RET_BUF_VA + CALLEE_RET_BUF_SIZE - 4:#010x}u) {{",
            "        std::uint32_t v = 0u;",
            f"        std::memcpy(&v, &g_state.callee_ret_buf[addr - {CALLEE_RET_BUF_VA:#010x}u], 4u);",
            "        return v;",
            "    }",
            f"    if (addr >= {IAT_RET_BUF_VA:#010x}u && addr <= {IAT_RET_BUF_VA + IAT_RET_BUF_SIZE - 4:#010x}u) {{",
            "        std::uint32_t v = 0u;",
            f"        std::memcpy(&v, &g_state.iat_ret_buf[addr - {IAT_RET_BUF_VA:#010x}u], 4u);",
            "        return v;",
            "    }",
            *(
                (
                    f"    if (addr >= {INDIRECT_RET_BUF_VA:#010x}u && addr <= {INDIRECT_RET_BUF_VA + INDIRECT_RET_BUF_SIZE - 4:#010x}u) {{",
                    "        std::uint32_t v = 0u;",
                    f"        std::memcpy(&v, &g_state.indirect_ret_buf[addr - {INDIRECT_RET_BUF_VA:#010x}u], 4u);",
                    "        return v;",
                    "    }",
                )
                if has_indirect_stubs
                else ()
            ),
            "    std::uint32_t b0 = cb_read_u8(addr);",
            "    std::uint32_t b1 = cb_read_u8(addr + 1u);",
            "    std::uint32_t b2 = cb_read_u8(addr + 2u);",
            "    std::uint32_t b3 = cb_read_u8(addr + 3u);",
            "    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);",
            "}",
            "",
            "void __cdecl cb_write_u8(std::uint32_t addr, std::uint8_t val) {",
            *(
                (
                    "    if (addr < 64u) {",
                    "        g_state.fs_teb[addr] = val;",
                    "        return;",
                    "    }",
                )
                if has_seh
                else ()
            ),
            f"    if (addr >= {STACK_FRAME_BASE_VA:#010x}u && addr < {STACK_FRAME_BASE_VA + STACK_FRAME_SIZE:#010x}u) {{",
            f"        g_state.stack_frame[addr - {STACK_FRAME_BASE_VA:#010x}u] = val;",
            "        return;",
            "    }",
            f"    if (addr >= {OBJ_MUT_BASE_VA:#010x}u && addr < {OBJ_MUT_BASE_VA + obj_mut_total_bytes:#010x}u) {{",
            f"        g_state.obj_mut[addr - {OBJ_MUT_BASE_VA:#010x}u] = val;",
            "        return;",
            "    }",
            f"    if (addr >= {AUX_MEM_VA:#010x}u && addr < {AUX_MEM_VA + aux_mem_total_bytes:#010x}u) {{",
            f"        g_state.aux_mem[addr - {AUX_MEM_VA:#010x}u] = val;",
            "        return;",
            "    }",
            *(
                (
                    f"    if (addr >= {OBJ_MUT_PTR_BASE_VA:#010x}u && addr < {OBJ_MUT_PTR_BASE_VA + obj_mut_total_bytes:#010x}u) {{",
                    f"        g_state.obj_mut_ptr[addr - {OBJ_MUT_PTR_BASE_VA:#010x}u] = val;",
                    "        return;",
                    "    }",
                    f"    if (addr >= {AUX_MEM_PTR_VA:#010x}u && addr < {AUX_MEM_PTR_VA + aux_mem_total_bytes:#010x}u) {{",
                    f"        g_state.aux_mem_ptr[addr - {AUX_MEM_PTR_VA:#010x}u] = val;",
                    "        return;",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L1_VA:#010x}u && addr < {PTR_POOL_L1_VA + PTR_POOL_L1_SIZE:#010x}u) {{",
                    f"        g_state.ptr_pool_l1[addr - {PTR_POOL_L1_VA:#010x}u] = val;",
                    "        return;",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L2_VA:#010x}u && addr < {PTR_POOL_L2_VA + PTR_POOL_L2_SIZE:#010x}u) {{",
                    f"        g_state.ptr_pool_l2[addr - {PTR_POOL_L2_VA:#010x}u] = val;",
                    "        return;",
                    "    }",
                )
                if has_ptr_seed
                else ()
            ),
            f"    if (addr >= {CALLEE_RET_BUF_VA:#010x}u && addr < {CALLEE_RET_BUF_VA + CALLEE_RET_BUF_SIZE:#010x}u) {{",
            f"        g_state.callee_ret_buf[addr - {CALLEE_RET_BUF_VA:#010x}u] = val;",
            "        return;",
            "    }",
            f"    if (addr >= {IAT_RET_BUF_VA:#010x}u && addr < {IAT_RET_BUF_VA + IAT_RET_BUF_SIZE:#010x}u) {{",
            f"        g_state.iat_ret_buf[addr - {IAT_RET_BUF_VA:#010x}u] = val;",
            "        return;",
            "    }",
            *(
                (
                    f"    if (addr >= {INDIRECT_RET_BUF_VA:#010x}u && addr < {INDIRECT_RET_BUF_VA + INDIRECT_RET_BUF_SIZE:#010x}u) {{",
                    f"        g_state.indirect_ret_buf[addr - {INDIRECT_RET_BUF_VA:#010x}u] = val;",
                    "        return;",
                    "    }",
                )
                if has_indirect_stubs
                else ()
            ),
            "    {",
            "        bool hit_global = false;",
            "        for (std::size_t i = 0u; i < kGlobalCount; ++i) {",
            "            if (addr >= kGlobalVas[i] && addr < kGlobalVas[i] + 4u) {",
            "                std::uint32_t shift = (addr - kGlobalVas[i]) * 8u;",
            "                g_state.globals[i] = (g_state.globals[i] & ~(0xFFu << shift)) | (static_cast<std::uint32_t>(val) << shift);",
            "                hit_global = true;",
            "            }",
            "        }",
            "        if (hit_global) return;",
            "    }",
            *(
                (
                    "    for (std::size_t i = 0u; i < kLazyRwCount; ++i) {",
                    "        if (addr >= kLazyRwVas[i] && addr < kLazyRwVas[i] + 4096u) {",
                    "            g_state.lazy_rw_mem[i * 4096u + (addr - kLazyRwVas[i])] = val;",
                    "            return;",
                    "        }",
                    "    }",
                )
                if rw_pages
                else ()
            ),
            "}",
            "",
            "void __cdecl cb_write_u16(std::uint32_t addr, std::uint16_t val) {",
            "    cb_write_u8(addr, static_cast<std::uint8_t>(val & 0xFFu));",
            "    cb_write_u8(addr + 1u, static_cast<std::uint8_t>((val >> 8) & 0xFFu));",
            "}",
            "",
            "void __cdecl cb_write_u32(std::uint32_t addr, std::uint32_t val) {",
            *(
                (
                    "    if (addr <= 60u) {",
                    "        std::memcpy(&g_state.fs_teb[addr], &val, 4u);",
                    "        return;",
                    "    }",
                )
                if has_seh
                else ()
            ),
            f"    if (addr >= {STACK_FRAME_BASE_VA:#010x}u && addr <= {STACK_FRAME_BASE_VA + STACK_FRAME_SIZE - 4:#010x}u) {{",
            f"        std::memcpy(&g_state.stack_frame[addr - {STACK_FRAME_BASE_VA:#010x}u], &val, 4u);",
            "        return;",
            "    }",
            f"    if (addr >= {OBJ_MUT_BASE_VA:#010x}u && addr <= {OBJ_MUT_BASE_VA + obj_mut_total_bytes - 4:#010x}u) {{",
            f"        std::memcpy(&g_state.obj_mut[addr - {OBJ_MUT_BASE_VA:#010x}u], &val, 4u);",
            "        return;",
            "    }",
            f"    if (addr >= {AUX_MEM_VA:#010x}u && addr <= {AUX_MEM_VA + aux_mem_total_bytes - 4:#010x}u) {{",
            f"        std::memcpy(&g_state.aux_mem[addr - {AUX_MEM_VA:#010x}u], &val, 4u);",
            "        return;",
            "    }",
            *(
                (
                    f"    if (addr >= {OBJ_MUT_PTR_BASE_VA:#010x}u && addr <= {OBJ_MUT_PTR_BASE_VA + obj_mut_total_bytes - 4:#010x}u) {{",
                    f"        std::memcpy(&g_state.obj_mut_ptr[addr - {OBJ_MUT_PTR_BASE_VA:#010x}u], &val, 4u);",
                    "        return;",
                    "    }",
                    f"    if (addr >= {AUX_MEM_PTR_VA:#010x}u && addr <= {AUX_MEM_PTR_VA + aux_mem_total_bytes - 4:#010x}u) {{",
                    f"        std::memcpy(&g_state.aux_mem_ptr[addr - {AUX_MEM_PTR_VA:#010x}u], &val, 4u);",
                    "        return;",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L1_VA:#010x}u && addr <= {PTR_POOL_L1_VA + PTR_POOL_L1_SIZE - 4:#010x}u) {{",
                    f"        std::memcpy(&g_state.ptr_pool_l1[addr - {PTR_POOL_L1_VA:#010x}u], &val, 4u);",
                    "        return;",
                    "    }",
                    f"    if (addr >= {PTR_POOL_L2_VA:#010x}u && addr <= {PTR_POOL_L2_VA + PTR_POOL_L2_SIZE - 4:#010x}u) {{",
                    f"        std::memcpy(&g_state.ptr_pool_l2[addr - {PTR_POOL_L2_VA:#010x}u], &val, 4u);",
                    "        return;",
                    "    }",
                )
                if has_ptr_seed
                else ()
            ),
            f"    if (addr >= {CALLEE_RET_BUF_VA:#010x}u && addr <= {CALLEE_RET_BUF_VA + CALLEE_RET_BUF_SIZE - 4:#010x}u) {{",
            f"        std::memcpy(&g_state.callee_ret_buf[addr - {CALLEE_RET_BUF_VA:#010x}u], &val, 4u);",
            "        return;",
            "    }",
            f"    if (addr >= {IAT_RET_BUF_VA:#010x}u && addr <= {IAT_RET_BUF_VA + IAT_RET_BUF_SIZE - 4:#010x}u) {{",
            f"        std::memcpy(&g_state.iat_ret_buf[addr - {IAT_RET_BUF_VA:#010x}u], &val, 4u);",
            "        return;",
            "    }",
            *(
                (
                    f"    if (addr >= {INDIRECT_RET_BUF_VA:#010x}u && addr <= {INDIRECT_RET_BUF_VA + INDIRECT_RET_BUF_SIZE - 4:#010x}u) {{",
                    f"        std::memcpy(&g_state.indirect_ret_buf[addr - {INDIRECT_RET_BUF_VA:#010x}u], &val, 4u);",
                    "        return;",
                    "    }",
                )
                if has_indirect_stubs
                else ()
            ),
            "    cb_write_u8(addr, static_cast<std::uint8_t>(val & 0xFFu));",
            "    cb_write_u8(addr + 1u, static_cast<std::uint8_t>((val >> 8) & 0xFFu));",
            "    cb_write_u8(addr + 2u, static_cast<std::uint8_t>((val >> 16) & 0xFFu));",
            "    cb_write_u8(addr + 3u, static_cast<std::uint8_t>((val >> 24) & 0xFFu));",
            "}",
            "",
            f"const {ops_type} kOps = {{",
            "    cb_call_fn,",
            "    cb_read_u8,",
            "    cb_read_u16,",
            "    cb_read_u32,",
            "    cb_write_u8,",
            "    cb_write_u16,",
            "    cb_write_u32,",
            "};",
            "",
            "void emit_u32_buffer(HANDLE out, const std::uint32_t* buf, std::size_t count) {",
            "    const std::uint8_t* ptr = reinterpret_cast<const std::uint8_t*>(buf);",
            "    std::size_t remaining = count * sizeof(std::uint32_t);",
            "    while (remaining > 0u) {",
            "        DWORD written = 0u;",
            "        DWORD chunk = (remaining > 0x10000u) ? 0x10000u : static_cast<DWORD>(remaining);",
            "        WriteFile(out, ptr, chunk, &written, nullptr);",
            "        if (written == 0u) break;",
            "        ptr += written;",
            "        remaining -= written;",
            "    }",
            "}",
            "",
            "void zero_mem(void* dst, std::size_t n) {",
            "    volatile std::uint8_t* p = static_cast<volatile std::uint8_t*>(dst);",
            "    for (std::size_t i = 0u; i < n; ++i) p[i] = 0u;",
            "}",
            *(
                (
                    "",
                    "void copy_mem(void* dst, const void* src, std::size_t n) {",
                    "    volatile std::uint8_t* d = static_cast<volatile std::uint8_t*>(dst);",
                    "    const std::uint8_t* s = static_cast<const std::uint8_t*>(src);",
                    "    for (std::size_t i = 0u; i < n; ++i) d[i] = s[i];",
                    "}",
                )
                if any(raw_hi > p_va and raw_bytes for p_va, raw_hi, raw_bytes in rw_pages)
                else ()
            ),
            *(
                (
                    "",
                    "void fill_mem(void* dst, std::uint8_t val, std::size_t n) {",
                    "    volatile std::uint8_t* p = static_cast<volatile std::uint8_t*>(dst);",
                    "    for (std::size_t i = 0u; i < n; ++i) p[i] = val;",
                    "}",
                )
                if has_ptr_seed
                else ()
            ),
            "",
            "void run_scenario(HANDLE out, int sc) {",
            "    (void)sc;",
            "    zero_mem(&g_state, sizeof(g_state));",
            *(
                tuple(
                    f"    copy_mem(&g_state.lazy_rw_mem[{i * 4096}u], kLazyDataInit{i}, {len(raw_bytes)}u);"
                    for i, (p_va, raw_hi, raw_bytes) in enumerate(rw_pages)
                    if raw_hi > p_va and raw_bytes
                )
            ),
            *(
                (
                    f"    fill_mem(g_state.obj_mut_ptr, {PTR_POOL_L1_FILL:#04x}u, sizeof(g_state.obj_mut_ptr));",
                    f"    fill_mem(g_state.aux_mem_ptr, {PTR_POOL_L1_FILL:#04x}u, sizeof(g_state.aux_mem_ptr));",
                    f"    fill_mem(g_state.ptr_pool_l1, {PTR_POOL_L2_FILL:#04x}u, sizeof(g_state.ptr_pool_l1));",
                )
                if has_ptr_seed
                else ()
            ),
            *(
                tuple(
                    f"    g_state.globals[{g_idx}u] = {PTR_POOL_L1_PTR:#010x}u;"
                    for g_idx, gva in enumerate(all_globals)
                    if gva in ps_globals
                )
            ),
            "    std::size_t out_idx = 0u;",
        ]
    )

    for f_idx, (func, fn_name, writes_eax) in enumerate(zip(selected_funcs, fn_names, func_writes_eax)):
        this_root = OBJ_MUT_PTR_BASE_VA if func.use_ptr_seed else OBJ_MUT_BASE_VA
        this_va = this_root + f_idx * OBJ_MUT_STRIDE + OBJ_MUT_THIS_OFFSET
        arg_exprs = [f"{this_va:#010x}u"]
        sc0_args = _scenario_args_for_func(func, 0, f_idx)
        sc1_args = _scenario_args_for_func(func, 1, f_idx)
        sc2_args = _scenario_args_for_func(func, 2, f_idx)
        for a_i in range(func.arg_count):
            a0 = sc0_args[a_i]
            a1 = sc1_args[a_i]
            a2 = sc2_args[a_i]
            arg_exprs.append(f"(sc == 0 ? {a0:#x}u : (sc == 1 ? {a1:#x}u : {a2:#x}u))")
        if func.live_in_gprs or func.live_in_xmms:
            gpr0, xmm0 = _scenario_ltcg_regs_for_func(func, 0, f_idx)
            gpr1, xmm1 = _scenario_ltcg_regs_for_func(func, 1, f_idx)
            gpr2, xmm2 = _scenario_ltcg_regs_for_func(func, 2, f_idx)
            for reg in func.live_in_gprs:
                v0, v1, v2 = gpr0[reg], gpr1[reg], gpr2[reg]
                if v0 == v1 == v2:
                    arg_exprs.append(f"{v0:#010x}u")
                else:
                    arg_exprs.append(f"(sc == 0 ? {v0:#x}u : (sc == 1 ? {v1:#x}u : {v2:#x}u))")
            for xreg in func.live_in_xmms:
                x0, x1, x2 = xmm0[xreg], xmm1[xreg], xmm2[xreg]
                arg_exprs.append(f"(sc == 0 ? {x0:#x}u : (sc == 1 ? {x1:#x}u : {x2:#x}u))")
        arg_exprs.append("&kOps")
        if writes_eax:
            lines.append(f"    g_record[out_idx++] = win2win::recovered::{fn_name}({', '.join(arg_exprs)});")
        else:
            lines.append(f"    (void)win2win::recovered::{fn_name}({', '.join(arg_exprs)});")

    lines.append("    g_record[out_idx++] = g_state.call_log_idx;")
    if max_call_log_words > 0:
        lines.append(f"    for (std::size_t i = 0u; i < {max_call_log_words}u; ++i) g_record[out_idx++] = g_state.call_log[i];")
    for off in sorted_obj_offs:
        lines.append(f"    {{ std::uint32_t v_ = 0u; std::memcpy(&v_, &g_state.obj_mut[{off}u], 4u); g_record[out_idx++] = v_; }}")
    for off in obj_ptr_offs:
        lines.append(f"    {{ std::uint32_t v_ = 0u; std::memcpy(&v_, &g_state.obj_mut_ptr[{off}u], 4u); g_record[out_idx++] = v_; }}")
    for g_idx in range(len(all_globals)):
        lines.append(f"    g_record[out_idx++] = g_state.globals[{g_idx}u];")

    lines.extend(
        [
            "    emit_u32_buffer(out, g_record, out_idx);",
            "}",
            "",
            "} // namespace",
            "",
            'extern "C" void __cdecl fixture_start() {',
            "    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);",
            "    for (int sc = 0; sc < 3; ++sc) {",
            "        run_scenario(out, sc);",
            "    }",
            "    ExitProcess(0u);",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", required=True, type=Path, help="Path to Win32 PE32/i386 executable")
    parser.add_argument("--census", action="store_true", help="Run CFG census on PE candidates")
    parser.add_argument("--census-json", type=Path, default=None, help="Load existing census JSON instead of rescanning")
    parser.add_argument("--save-census", type=Path, default=None, help="Save census JSON to path")
    parser.add_argument("--exclude-profiles-dir", type=Path, default=None, help="Exclude all profile.json regions in dir")
    parser.add_argument("--exclude-vas-json", type=Path, action="append", default=[], help="Exclude VAs listed in JSON")
    parser.add_argument("--scan-mode", choices=("calls", "vtables", "full"), default="full")
    parser.add_argument("--workers", type=int, default=max(1, min(8, os.cpu_count() or 4)))
    parser.add_argument("--emit-profile", type=str, default=None, help="Emit declarative profile with this name")
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory for emitted profile")
    parser.add_argument("--offset", type=int, default=0, help="Start offset into emittable census list")
    parser.add_argument("--limit", type=int, default=500, help="Maximum functions to emit in this shard")
    parser.add_argument("--callee-sigs", type=Path, default=None, help="Path to win2win.callee-signatures.v1 JSON")
    parser.add_argument("--no-indirect-calls", action="store_true", help="Disable indirect call lifting")
    parser.add_argument("--no-self-recursion", action="store_true", help="Disable bounded self-recursion lifting")
    parser.add_argument("--no-seh", action="store_true", help="Disable fs:[0] SEH4 prologue/epilogue lifting")
    parser.add_argument("--no-ltcg-regs", action="store_true", help="Disable LTCG live-in GPR/XMM parameter lifting")
    parser.add_argument(
        "--emit-simd-intrinsics",
        action="store_true",
        default=True,
        help="Emit portable <xmmintrin.h>/<emmintrin.h> SIMD intrinsics for packed SSE/SSE2 ops (default: enabled)",
    )
    parser.add_argument(
        "--no-simd-intrinsics",
        action="store_true",
        help="Emit scalar lane-loop fallback instead of <xmmintrin.h>/<emmintrin.h> SIMD intrinsics",
    )
    parser.add_argument(
        "--filter-packed-sse",
        action="store_true",
        help="Emit only functions containing packed SSE/SSE2 vector instructions",
    )
    parser.add_argument(
        "--max-func-bytes",
        type=int,
        default=MAX_FUNC_BYTES,
        help=f"Maximum function span in bytes (default: {MAX_FUNC_BYTES})",
    )
    parser.add_argument(
        "--max-insns",
        type=int,
        default=MAX_FUNC_INSNS,
        help=f"Maximum decoded instructions per function (default: {MAX_FUNC_INSNS})",
    )
    parser.add_argument(
        "--max-blocks",
        type=int,
        default=MAX_FUNC_BLOCKS,
        help=f"Maximum basic blocks per function (default: {MAX_FUNC_BLOCKS})",
    )
    args = parser.parse_args(argv)

    allow_indirect_calls = not args.no_indirect_calls
    allow_self_recursion = not args.no_self_recursion
    allow_seh = not args.no_seh
    allow_ltcg_regs = not args.no_ltcg_regs
    emit_simd_intrinsics = bool(args.emit_simd_intrinsics and not args.no_simd_intrinsics)

    census_data: dict[str, Any] | None = None
    if args.census_json is not None:
        census_data = json.loads(args.census_json.read_bytes())

    if args.census or (args.emit_profile and census_data is None):
        census_data = scan_cfg_functions(
            args.pe,
            exclude_profiles_dir=args.exclude_profiles_dir,
            exclude_vas_json=args.exclude_vas_json,
            scan_mode=args.scan_mode,
            workers=args.workers,
            callee_sigs_path=args.callee_sigs,
            allow_indirect_calls=allow_indirect_calls,
            allow_self_recursion=allow_self_recursion,
            allow_seh=allow_seh,
            allow_ltcg_regs=allow_ltcg_regs,
            max_func_bytes=args.max_func_bytes,
            max_insns=args.max_insns,
            max_blocks=args.max_blocks,
        )
        if args.save_census is not None:
            args.save_census.parent.mkdir(parents=True, exist_ok=True)
            args.save_census.write_text(json.dumps(census_data, indent=2) + "\n", encoding="utf-8")
        if args.census and not args.emit_profile:
            summary = {k: v for k, v in census_data.items() if k != "functions"}
            print(json.dumps(summary, indent=2))
            return 0

    if args.emit_profile:
        if args.out_dir is None:
            parser.error("--out-dir is required with --emit-profile")
        result = emit_cfg_profile(
            args.pe,
            args.emit_profile,
            args.out_dir,
            census_data=census_data,
            exclude_profiles_dir=args.exclude_profiles_dir,
            exclude_vas_json=args.exclude_vas_json,
            offset=args.offset,
            limit=args.limit,
            scan_mode=args.scan_mode,
            workers=args.workers,
            callee_sigs_path=args.callee_sigs,
            allow_indirect_calls=allow_indirect_calls,
            allow_self_recursion=allow_self_recursion,
            allow_seh=allow_seh,
            allow_ltcg_regs=allow_ltcg_regs,
            emit_simd_intrinsics=emit_simd_intrinsics,
            filter_packed_sse=args.filter_packed_sse,
            max_func_bytes=args.max_func_bytes,
            max_insns=args.max_insns,
            max_blocks=args.max_blocks,
        )
        print(json.dumps(result, indent=2))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
