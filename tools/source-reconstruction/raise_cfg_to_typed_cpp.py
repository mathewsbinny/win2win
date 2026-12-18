"""SSA-Raising / De-Lifting Pass for Win2Win CFG-recovered C++ functions.

Schema: ``win2win.ssa-raise-report.v1``

Transforms ``CfgCpuState { eax, ecx, ..., esp, cf, zf, ..., frame[4096] }``
functions emitted by ``bulk_cfg_recovery.py`` into clean, readable,
maintainable, Phase-2-x64-widenable typed C++20 while preserving 100% 1:1
bit-exact behavioral parity:

1. **Stack-Frame Slot Promotion** (``frame[4096]`` -> typed C++ locals & direct
   parameter references ``arg0``..``argN``) via forward CFG symbolic tracking of
   ``esp``/``ebp``.
2. **CFG-Exact Backward Liveness & Dead-State Elimination** over ``cf``, ``zf``,
   ``sf``, ``of``, ``pf``, general-purpose registers, and promoted stack slots;
   eliminates dead flag computations, dead register stores, and dead callee-save
   push/pop pairs.
3. **Cmp/Test + Jcc Fusion & ALU Lowering** replacing ``alu_add``/``alu_sub``/
   ``alu_shl``/``alu_shr``/``alu_sar``/``set_flags_logic`` with idiomatic C++20
   arithmetic and comparisons (``a + b``, ``if (arg0 <= 0x8u) goto ...``).
4. **Register-to-Local / Parameter Promotion & Copy Propagation** eliminating
   ``CfgCpuState st{};`` completely for all raisable functions.
5. **Graceful Hybrid Fallback**: functions with escaping ``&st.frame`` pointers,
   dynamic stack indexing, or x87 FPU / vector XMM state retain ``CfgCpuState``
   ONLY for themselves (still applying dead-flag elimination!) while every
   raisable function emits clean ``CfgCpuState``-free C++20.
"""

from __future__ import annotations

import argparse
import concurrent.futures
from dataclasses import dataclass, field
import glob
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from typing import Any

REPORT_SCHEMA = "win2win.ssa-raise-report.v1"
BATCH_REPORT_SCHEMA = "win2win.ssa-raise-batch-report.v1"

K_FRAME_BASE_VA = 0x31003000
K_FRAME_SIZE = 0x1000
K_STACK_TOP_VA = 0x31003F00
K_RET_SENTINEL_VA = 0x20001000

GP_REGS: tuple[str, ...] = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp", "esp")
GP_REG_SET: frozenset[str] = frozenset(GP_REGS)
FLAGS: tuple[str, ...] = ("cf", "zf", "sf", "of", "pf")
FLAG_SET: frozenset[str] = frozenset(FLAGS)

_FUNC_START_RE = re.compile(
    r"^(std::uint32_t\s+__cdecl\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\))\s*\{\s*$"
)
_LABEL_RE = re.compile(r"^(L_[A-Za-z0-9_]+):\s*$")
_GOTO_RE = re.compile(r"^goto\s+(L_[A-Za-z0-9_]+);\s*$")
_IF_GOTO_RE = re.compile(r"^if\s*\((.+)\)\s*goto\s+(L_[A-Za-z0-9_]+);\s*$")
_IF_CMOV_RE = re.compile(r"^if\s*\((.+)\)\s*\{\s*(.+)\s*\}\s*$")
_STEP_BUDGET_RE = re.compile(
    r"^if\s*\(\+\+st\.step_budget\s*>\s*kStepBudgetMax\)\s*goto\s+(L_[A-Za-z0-9_]+);\s*$"
)
_RETURN_RE = re.compile(r"^return\s+(.+);\s*$")
_SWITCH_START_RE = re.compile(r"^switch\s*\((.+)\)\s*\{\s*$")
_CASE_GOTO_RE = re.compile(r"^(case\s+[^:]+|default):\s*goto\s+(L_[A-Za-z0-9_]+);\s*$")
_VA_IN_NAME_RE = re.compile(r"_([0-9a-fA-F]{8})$")
_HEX_OR_DEC_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)u?$")
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_ST_REG_RE = re.compile(r"\bst\.(eax|ecx|edx|ebx|esi|edi|ebp|esp)\b")
_ST_FLAG_RE = re.compile(r"\bst\.(cf|zf|sf|of|pf)\b")
_ST_XMM_RE = re.compile(r"\bst\.xmm\[(\d+)\]\.u32\[(\d+)\]")
_LOCAL_VAR_RE = re.compile(
    r"\b(eax|ecx|edx|ebx|esi|edi|ebp|esp|cf|zf|sf|of|pf|"
    r"local_[0-9a-fA-F_]+|flt_[0-9a-fA-F_]+|slot_[a-z0-9_]+|xmm\d+|arg\d+|this_va)\b"
)


# ---------------------------------------------------------------------------
# Helpers for balanced C++ expression parsing
# ---------------------------------------------------------------------------


def parse_u32_literal(token: str) -> int | None:
    s = token.strip()
    if s.startswith("(") and s.endswith(")"):
        s = strip_outer_parens(s)
    if not _HEX_OR_DEC_RE.match(s):
        return None
    if s.endswith("u"):
        s = s[:-1]
    try:
        return int(s, 0) & 0xFFFFFFFF
    except ValueError:
        return None


def find_matching_paren(text: str, open_idx: int) -> int:
    """Return index of matching ')' for '(' at open_idx, or -1."""
    depth = 0
    in_str = False
    in_chr = False
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if esc:
            esc = False
            continue
        if in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if in_chr:
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "'":
            in_chr = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top_level_args(text: str) -> list[str]:
    """Split a comma-separated C++ argument list at top-level depth."""
    args: list[str] = []
    cur: list[str] = []
    paren = 0
    bracket = 0
    brace = 0
    angle = 0
    in_str = False
    in_chr = False
    esc = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if esc:
            cur.append(ch)
            esc = False
            i += 1
            continue
        if in_str:
            cur.append(ch)
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if in_chr:
            cur.append(ch)
            if ch == "\\":
                esc = True
            elif ch == "'":
                in_chr = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "'":
            in_chr = True
            cur.append(ch)
        elif ch == "(":
            paren += 1
            cur.append(ch)
        elif ch == ")":
            paren -= 1
            cur.append(ch)
        elif ch == "[":
            bracket += 1
            cur.append(ch)
        elif ch == "]":
            bracket -= 1
            cur.append(ch)
        elif ch == "{":
            brace += 1
            cur.append(ch)
        elif ch == "}":
            brace -= 1
            cur.append(ch)
        elif ch == "<" and i + 1 < n and text[i + 1] not in ("<", "=", " "):
            # Heuristic for C++ template angle brackets like static_cast<std::uint32_t>
            if re.search(r"(?:static_cast|reinterpret_cast|const_cast|bit_cast)$", "".join(cur).strip()):
                angle += 1
            cur.append(ch)
        elif ch == ">" and angle > 0:
            angle -= 1
            cur.append(ch)
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0 and angle == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


def strip_outer_parens(expr: str) -> str:
    """Strip redundant balanced outer parentheses from an expression."""
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        if find_matching_paren(s, 0) == len(s) - 1:
            s = s[1:-1].strip()
        else:
            break
    return s


def parse_call_expr(expr: str, func_name: str) -> list[str] | None:
    """If expr (after stripping outer parens) is ``func_name(a, b, ...)``, return args."""
    s = strip_outer_parens(expr)
    prefix = func_name + "("
    if not s.startswith(prefix):
        return None
    end_idx = find_matching_paren(s, len(func_name))
    if end_idx != len(s) - 1:
        return None
    inner = s[len(prefix) : end_idx]
    return split_top_level_args(inner)


def replace_call_exprs(text: str, func_name: str, replacer) -> str:
    """Replace all calls ``func_name(args...)`` in text using replacer(args) -> str | None."""
    pattern = re.compile(rf"\b{re.escape(func_name)}\(")
    out: list[str] = []
    pos = 0
    while True:
        m = pattern.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        open_idx = m.end() - 1
        close_idx = find_matching_paren(text, open_idx)
        if close_idx < 0:
            out.append(text[pos:])
            break
        inner = text[open_idx + 1 : close_idx]
        # Recursively process inner first so nested calls are transformed bottom-up
        inner_proc = replace_call_exprs(inner, func_name, replacer)
        args = split_top_level_args(inner_proc)
        replacement = replacer(args)
        out.append(text[pos : m.start()])
        if replacement is not None:
            out.append(replacement)
        else:
            out.append(f"{func_name}({inner_proc})")
        pos = close_idx + 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Metadata loaders (--callee-sigs, --struct-hints, --symbol-names)
# ---------------------------------------------------------------------------


def _norm_va(raw: Any) -> str | None:
    if isinstance(raw, int):
        return f"0x{raw:08x}"
    if isinstance(raw, str):
        s = raw.strip().rstrip("uU")
        try:
            return f"0x{int(s, 0):08x}"
        except ValueError:
            return None
    return None


def load_callee_sigs(path: Path | None) -> dict[str, dict[str, Any]]:
    if path is None:
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    sigs = doc.get("signatures", doc) if isinstance(doc, dict) else {}
    out: dict[str, dict[str, Any]] = {}
    if isinstance(sigs, dict):
        for k, v in sigs.items():
            va = _norm_va(k)
            if va and isinstance(v, dict):
                out[va] = v
    return out


def load_struct_hints(path: Path | None) -> dict[str, dict[int, str]]:
    """Load optional struct field offset hints.

    Accepts either:
      - ``{"offsets": {"0x4": "field_name" | {"name": "field_name"}}}`` (global)
      - ``{"0x00401140": {"0x4": "field_name"}}`` (per-function VA)
    """
    if path is None:
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[int, str]] = {}
    if not isinstance(doc, dict):
        return out
    for key, val in doc.items():
        if key == "schema" or not isinstance(val, dict):
            continue
        scope = "global" if key in ("offsets", "global", "default") else (_norm_va(key) or key)
        omap: dict[int, str] = {}
        for off_raw, field_info in val.items():
            try:
                off = int(str(off_raw), 0)
            except ValueError:
                continue
            if isinstance(field_info, str):
                omap[off] = field_info
            elif isinstance(field_info, dict) and isinstance(field_info.get("name"), str):
                omap[off] = field_info["name"]
        if omap:
            out[scope] = omap
    return out


def load_symbol_names(path: Path | None) -> dict[str, str]:
    """Load optional VA -> symbol name mapping."""
    if path is None:
        return {}
    doc = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    if isinstance(doc, dict):
        src = doc.get("symbols", doc)
        if isinstance(src, dict):
            for k, v in src.items():
                va = _norm_va(k)
                if va:
                    if isinstance(v, str):
                        out[va] = v
                    elif isinstance(v, dict) and isinstance(v.get("name"), str):
                        out[va] = v["name"]
    return out


# ---------------------------------------------------------------------------
# Parsed Function & Statement Representation
# ---------------------------------------------------------------------------


@dataclass
class ParsedFunction:
    signature: str
    name: str
    va_hex: str | None
    params: list[tuple[str, str]]  # (type, name)
    body_lines: list[str]
    raw_line_count: int


@dataclass
class FunctionStats:
    name: str
    va: str | None
    raised: bool
    fallback_reason: str | None = None
    dead_flag_stmts_eliminated: int = 0
    dead_reg_stmts_eliminated: int = 0
    alu_calls_lowered: int = 0
    cmp_jcc_fused: int = 0
    stack_slots_promoted: int = 0
    copies_propagated: int = 0
    lines_before: int = 0
    lines_after: int = 0
    callee_annotations: int = 0
    struct_annotations: int = 0
    symbol_name: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "va": self.va,
            "raised": self.raised,
            "fallback_reason": self.fallback_reason,
            "dead_flag_stmts_eliminated": self.dead_flag_stmts_eliminated,
            "dead_reg_stmts_eliminated": self.dead_reg_stmts_eliminated,
            "alu_calls_lowered": self.alu_calls_lowered,
            "cmp_jcc_fused": self.cmp_jcc_fused,
            "stack_slots_promoted": self.stack_slots_promoted,
            "copies_propagated": self.copies_propagated,
            "lines_before": self.lines_before,
            "lines_after": self.lines_after,
            "callee_annotations": self.callee_annotations,
            "struct_annotations": self.struct_annotations,
            "symbol_name": self.symbol_name,
        }


def parse_cpp_file(src: str) -> tuple[str, list[ParsedFunction], str, str]:
    """Parse a bulk_cfg_recovery.py .cpp file into (preamble, functions, epilogue, ops_type)."""
    lines = src.splitlines()
    extern_idx = -1
    for i, line in enumerate(lines):
        if line.strip() == 'extern "C" {':
            extern_idx = i
            break
    if extern_idx < 0:
        raise ValueError('Could not find `extern "C" {` block in CFG .cpp file')

    preamble = "\n".join(lines[: extern_idx + 1])
    functions: list[ParsedFunction] = []
    ops_type = "EngineBulkCfg0Ops"

    i = extern_idx + 1
    n = len(lines)
    epilogue_start = n
    while i < n:
        line = lines[i]
        m = _FUNC_START_RE.match(line)
        if m:
            sig = m.group(1)
            name = m.group(2)
            params_raw = m.group(3)
            params: list[tuple[str, str]] = []
            for p in split_top_level_args(params_raw):
                p = p.strip()
                if not p:
                    continue
                pm = re.match(r"^(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)$", p)
                if pm:
                    ptype, pname = pm.group(1).strip(), pm.group(2).strip()
                    params.append((ptype, pname))
                    om = re.match(r"^const\s+([A-Za-z_][A-Za-z0-9_]*)\*$", ptype)
                    if om:
                        ops_type = om.group(1)
            va_m = _VA_IN_NAME_RE.search(name)
            va_hex = f"0x{va_m.group(1).lower()}" if va_m else None
            start_i = i
            i += 1
            body: list[str] = []
            while i < n and lines[i] != "}":
                body.append(lines[i])
                i += 1
            raw_count = (i - start_i) + 1
            functions.append(
                ParsedFunction(
                    signature=sig,
                    name=name,
                    va_hex=va_hex,
                    params=params,
                    body_lines=body,
                    raw_line_count=raw_count,
                )
            )
            i += 1
            continue
        if line.strip().startswith("}"):
            epilogue_start = i
            break
        i += 1

    epilogue = "\n".join(lines[epilogue_start:])
    return preamble, functions, epilogue, ops_type


# ---------------------------------------------------------------------------
# Basic Block & CFG Construction
# ---------------------------------------------------------------------------


@dataclass
class BasicBlock:
    bid: int
    label: str | None
    stmts: list[str]
    succs: list[int] = field(default_factory=list)


def _has_structured_cf(lines: list[str]) -> bool:
    for line in lines:
        s = line.strip()
        if (
            s.startswith("while (")
            or s.startswith("} else")
            or s == "else {"
            or s == "break;"
            or s == "continue;"
            or (s.startswith("if (") and s.endswith("{") and not _IF_CMOV_RE.match(s))
            or re.match(r"^(?:case\s+[^:]+|default):\s*\{$", s)
        ):
            return True
    return False


def group_switch_lines(lines: list[str]) -> list[str]:
    """Collapse flat-goto ``switch (...) { case N: goto L; ... }`` into one statement.

    For structured-CFG functions (multi-line ``case N: { ... }`` or ``while (...)``),
    keeps each statement on its own line so inner statements are raised normally.
    """
    if _has_structured_cf(lines):
        return [l.strip() for l in lines if l.strip()]

    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if _SWITCH_START_RE.match(s):
            parts = [s]
            i += 1
            while i < n:
                sub = lines[i].strip()
                parts.append(sub)
                i += 1
                if sub == "}":
                    break
            out.append("\n".join(parts))
        else:
            out.append(s)
            i += 1
    return out


def build_cfg(stmts: list[str]) -> list[BasicBlock]:
    """Partition a flat list of logical statements into basic blocks with CFG edges.

    Handles both flat ``goto``/label CFGs and structured ``if``/``else``/``while``/``switch`` CFGs.
    """
    if _has_structured_cf(stmts):
        return _build_structured_cfg(stmts)

    blocks: list[BasicBlock] = []
    cur_label: str | None = None
    cur_stmts: list[str] = []

    def flush() -> None:
        nonlocal cur_label, cur_stmts
        if cur_label is not None or cur_stmts:
            blocks.append(BasicBlock(bid=len(blocks), label=cur_label, stmts=cur_stmts))
            cur_label = None
            cur_stmts = []

    for s in stmts:
        lm = _LABEL_RE.match(s)
        if lm:
            flush()
            cur_label = lm.group(1)
            continue
        cur_stmts.append(s)
        if (
            _GOTO_RE.match(s)
            or _IF_GOTO_RE.match(s)
            or _STEP_BUDGET_RE.match(s)
            or _RETURN_RE.match(s)
            or s.startswith("switch (")
        ):
            flush()
    flush()

    label_to_bid: dict[str, int] = {}
    for b in blocks:
        if b.label is not None:
            label_to_bid[b.label] = b.bid

    for idx, b in enumerate(blocks):
        if not b.stmts:
            if idx + 1 < len(blocks):
                b.succs.append(idx + 1)
            continue
        last = b.stmts[-1]
        gm = _GOTO_RE.match(last)
        if gm:
            t = label_to_bid.get(gm.group(1))
            if t is not None:
                b.succs.append(t)
            continue
        if _RETURN_RE.match(last):
            continue
        im = _IF_GOTO_RE.match(last) or _STEP_BUDGET_RE.match(last)
        if im:
            lbl = im.group(2) if _IF_GOTO_RE.match(last) else im.group(1)
            t = label_to_bid.get(lbl)
            if t is not None:
                b.succs.append(t)
            if idx + 1 < len(blocks):
                b.succs.append(idx + 1)
            continue
        if last.startswith("switch ("):
            seen: set[int] = set()
            for sub in last.splitlines()[1:-1]:
                cm = _CASE_GOTO_RE.match(sub.strip())
                if cm:
                    t = label_to_bid.get(cm.group(2))
                    if t is not None and t not in seen:
                        seen.add(t)
                        b.succs.append(t)
            continue
        if idx + 1 < len(blocks):
            b.succs.append(idx + 1)

    return blocks


def _build_structured_cfg(stmts: list[str]) -> list[BasicBlock]:
    """Build a sound per-statement CFG for structured ``while``/``if``/``else``/``switch`` code."""
    n = len(stmts)
    blocks: list[BasicBlock] = []
    label_to_bid: dict[str, int] = {}
    for idx, s in enumerate(stmts):
        lm = _LABEL_RE.match(s)
        if lm:
            blocks.append(BasicBlock(bid=idx, label=lm.group(1), stmts=[]))
            label_to_bid[lm.group(1)] = idx
        else:
            blocks.append(BasicBlock(bid=idx, label=None, stmts=[s]))

    # Match braces `{` -> `}` to identify while-loop headers, if/else blocks, switch blocks
    stack: list[tuple[str, int]] = []  # (kind, open_idx)
    close_to_open: dict[int, tuple[str, int]] = {}
    open_to_close: dict[int, int] = {}
    switch_cases: dict[int, list[int]] = {}
    enclosing_loop: dict[int, int] = {}
    enclosing_break_target: dict[int, int] = {}

    for idx, s in enumerate(stmts):
        # Record active loop/switch for break/continue
        for kind, oidx in reversed(stack):
            if kind == "while":
                enclosing_loop[idx] = oidx
                break
        for kind, oidx in reversed(stack):
            if kind in ("while", "switch"):
                enclosing_break_target[idx] = oidx
                break

        if s.startswith("} else"):
            if stack:
                prev_kind, prev_open = stack.pop()
                close_to_open[idx] = (prev_kind, prev_open)
                open_to_close[prev_open] = idx
            stack.append(("else", idx))
            continue

        if s == "}":
            if stack:
                kind, oidx = stack.pop()
                close_to_open[idx] = (kind, oidx)
                open_to_close[oidx] = idx
            continue

        if s.startswith("while (") and s.endswith("{"):
            stack.append(("while", idx))
        elif s.startswith("switch (") and s.endswith("{"):
            stack.append(("switch", idx))
            switch_cases[idx] = []
        elif s.startswith("if (") and s.endswith("{") and not _IF_CMOV_RE.match(s):
            stack.append(("if", idx))
        elif re.match(r"^(?:case\s+[^:]+|default):\s*\{$", s):
            for kind, oidx in reversed(stack):
                if kind == "switch":
                    switch_cases[oidx].append(idx)
                    break
            stack.append(("case", idx))
        elif re.match(r"^(?:case\s+[^:]+|default):", s):
            for kind, oidx in reversed(stack):
                if kind == "switch":
                    switch_cases[oidx].append(idx)
                    break

    def add_edge(u: int, v: int) -> None:
        if 0 <= v < n and v not in blocks[u].succs:
            blocks[u].succs.append(v)

    for idx, s in enumerate(stmts):
        if _RETURN_RE.match(s) or re.match(r"^if\s*\(.+\)\s*return\s+", s):
            if s.startswith("if ("):
                add_edge(idx, idx + 1)
            continue
        gm = _GOTO_RE.match(s)
        if gm:
            t = label_to_bid.get(gm.group(1))
            if t is not None:
                add_edge(idx, t)
            continue
        im = _IF_GOTO_RE.match(s) or _STEP_BUDGET_RE.match(s)
        if im:
            lbl = im.group(2) if _IF_GOTO_RE.match(s) else im.group(1)
            t = label_to_bid.get(lbl)
            if t is not None:
                add_edge(idx, t)
            add_edge(idx, idx + 1)
            continue
        if s == "break;" or re.match(r"^if\s*\(.+\)\s*break;$", s):
            owner = enclosing_break_target.get(idx)
            if owner is not None and owner in open_to_close:
                add_edge(idx, open_to_close[owner] + 1)
            if s.startswith("if ("):
                add_edge(idx, idx + 1)
            continue
        if s == "continue;" or re.match(r"^if\s*\(.+\)\s*continue;$", s):
            owner = enclosing_loop.get(idx)
            if owner is not None:
                add_edge(idx, owner)
            if s.startswith("if ("):
                add_edge(idx, idx + 1)
            continue
        if s.startswith("while (") and s.endswith("{"):
            add_edge(idx, idx + 1)
            if idx in open_to_close:
                add_edge(idx, open_to_close[idx] + 1)
            continue
        if s.startswith("if (") and s.endswith("{") and not _IF_CMOV_RE.match(s):
            add_edge(idx, idx + 1)
            if idx in open_to_close:
                c = open_to_close[idx]
                if stmts[c].startswith("} else"):
                    add_edge(idx, c + 1)
                else:
                    add_edge(idx, c + 1)
            continue
        if s.startswith("} else"):
            # End of `if` branch jumps past `else` block
            if idx in open_to_close:
                add_edge(idx, open_to_close[idx] + 1)
            continue
        if s.startswith("switch (") and s.endswith("{"):
            for cid in switch_cases.get(idx, ()):
                add_edge(idx, cid)
            if idx in open_to_close:
                add_edge(idx, open_to_close[idx] + 1)
            continue
        if s == "}":
            info = close_to_open.get(idx)
            if info and info[0] == "while":
                add_edge(idx, info[1])  # Loop back-edge!
            add_edge(idx, idx + 1)
            continue
        add_edge(idx, idx + 1)

    return blocks


# ---------------------------------------------------------------------------
# Stack-Frame Analysis & Raising Eligibility
# ---------------------------------------------------------------------------


def _eval_stack_addr_expr(
    expr: str, esp_delta: int | None, ebp_delta: int | None
) -> tuple[bool, int | None]:
    """Check if ``expr`` references ``st.esp`` or ``st.ebp`` or ``kStackTopVa``.

    Returns ``(is_stack_ref, const_offset_from_kStackTopVa)``.
    If ``is_stack_ref`` is True and ``const_offset`` is None, the stack address
    is dynamic / non-constant.
    """
    s = strip_outer_parens(expr)
    if s == "kStackTopVa":
        return True, 0
    m = re.match(r"^kStackTopVa\s*([+-])\s*(.+)$", s)
    if m:
        val = parse_u32_literal(m.group(2))
        if val is not None:
            return True, val if m.group(1) == "+" else -val
        return True, None

    has_esp = bool(re.search(r"\bst\.esp\b", s))
    has_ebp = bool(re.search(r"\bst\.ebp\b", s))
    if not has_esp and not has_ebp:
        return False, None
    if has_esp and has_ebp:
        return True, None

    reg_name = "st.esp" if has_esp else "st.ebp"
    base_delta = esp_delta if has_esp else ebp_delta
    if base_delta is None:
        return True, None

    if s == reg_name:
        return True, base_delta

    m = re.match(rf"^{re.escape(reg_name)}\s*([+-])\s*(.+)$", s)
    if m:
        off = parse_u32_literal(m.group(2))
        if off is not None:
            # Handle 32-bit unsigned wraparound for negative offsets like + 0xfffffffcu
            if m.group(1) == "+":
                signed_off = off if off < 0x80000000 else off - 0x100000000
                return True, base_delta + signed_off
            return True, base_delta - off
    return True, None


@dataclass
class StackAnalysis:
    eligible: bool
    fallback_reason: str | None = None
    # Maps (stmt_index) -> (esp_delta_before, ebp_delta_before)
    stmt_deltas: dict[int, tuple[int | None, int | None]] = field(default_factory=dict)
    # Set of promoted stack offsets (relative to kStackTopVa) and their byte width
    slot_widths: dict[int, int] = field(default_factory=dict)
    # Direct constant st.frame[CONST] accesses -> byte width
    direct_frame_slots: dict[int, int] = field(default_factory=dict)
    # Whether any scalar xmm[k].u32[0] is used (simple scalar promotion)
    scalar_xmm_regs: set[int] = field(default_factory=set)
    # Whether lightweight X87Stack fpu{} is used
    uses_x87: bool = False
    # Stack offsets that are written after prologue
    written_slots: set[int] = field(default_factory=set)
    # Stack offsets used exclusively with u32_to_f32 / f32_to_u32
    float_slots: set[int] = field(default_factory=set)


def _check_raw_frame_usage(stmts: list[str]) -> tuple[str | None, dict[int, int]]:
    """Detect escaping ``&st.frame`` / dynamic ``st.frame[i]`` vs constant ``st.frame[C]``."""
    direct_slots: dict[int, int] = {}
    for s in stmts:
        if "st.frame" not in s:
            continue
        # Escaping address of st.frame or pointer arithmetic on st.frame
        if (
            "&st.frame" in s
            or "reinterpret_cast" in s
            or re.search(r"\bst\.frame\s*[+,)]", s)
            or re.search(r"=\s*st\.frame\b", s)
        ):
            return "raw_frame_escape", {}
        # Check every st.frame[...] index is a compile-time constant
        for m in re.finditer(r"\bst\.frame\[([^\]]+)\]", s):
            idx_val = parse_u32_literal(m.group(1))
            if idx_val is None:
                return "dynamic_frame_index", {}
            direct_slots[idx_val] = 1
    return None, direct_slots


def _check_xmm_and_fpu(stmts: list[str]) -> tuple[str | None, set[int], bool]:
    """Check if FPU or non-scalar XMM prevents CfgCpuState removal.

    Allows:
      - Lightweight x87 FPU stack ops (``fpu_push``, ``fpu_pop``, ``fpu_reg``, ``st.fpu_cw``)
        raised to a local ``X87Stack fpu{};`` helper.
      - Scalar SSE ``xmm0..xmm7`` float locals (``float xmmK = 0.0f;``) when only scalar
        ``u32[0]`` / ``movss`` / ``xorps``-zeroing ops are used (no packed 128-bit lanes).
    """
    scalar_xmms: set[int] = set()
    uses_x87 = False
    _ALLOWED_FPU_TOKS = {"fpu_push", "fpu_pop", "fpu_reg", "st.fpu_cw"}
    for s in stmts:
        if "fpu_" in s or "st.fpu_" in s:
            toks = re.findall(r"(?:st\.)?fpu_[A-Za-z0-9_]+", s)
            if not toks or any(t not in _ALLOWED_FPU_TOKS for t in toks):
                return "fpu_state", set(), False
            uses_x87 = True
        if "XmmVal" in s or "xmm_get_f64" in s or "xmm_set_f64" in s:
            return "vector_xmm_state", set(), False
        if "st.xmm" in s:
            # Allow simple movss-style scalar load:
            # st.xmm[K].u32[0] = <expr>; st.xmm[K].u32[1] = 0u; st.xmm[K].u32[2] = 0u; st.xmm[K].u32[3] = 0u;
            m_load = re.match(
                r"^st\.xmm\[(\d+)\]\.u32\[0\]\s*=\s*(.+?);\s*"
                r"st\.xmm\[\1\]\.u32\[1\]\s*=\s*0u;\s*"
                r"st\.xmm\[\1\]\.u32\[2\]\s*=\s*0u;\s*"
                r"st\.xmm\[\1\]\.u32\[3\]\s*=\s*0u;\s*$",
                s,
            )
            if m_load:
                scalar_xmms.add(int(m_load.group(1)))
                continue
            # Allow xorps zeroing:
            # for (std::uint32_t i_ = 0u; i_ < 4u; ++i_) st.xmm[K].u32[i_] = st.xmm[K].u32[i_] ^ st.xmm[K].u32[i_];
            m_zero = re.match(
                r"^for\s*\(std::uint32_t\s+i_\s*=\s*0u;\s*i_\s*<\s*4u;\s*\+\+i_\)\s*"
                r"st\.xmm\[(\d+)\]\.u32\[i_\]\s*=\s*st\.xmm\[\1\]\.u32\[i_\]\s*\^\s*st\.xmm\[\1\]\.u32\[i_\];$",
                s,
            )
            if m_zero:
                scalar_xmms.add(int(m_zero.group(1)))
                continue
            # Reject whole-register copy `st.xmm[A] = st.xmm[B]` or packed lanes u32[1..3] / u32[i_]
            if re.search(r"st\.xmm\[\d+\](?!\.u32\[0\])", s):
                return "vector_xmm_state", set(), False
            for xm in _ST_XMM_RE.finditer(s):
                if xm.group(2) != "0":
                    return "vector_xmm_state", set(), False
                scalar_xmms.add(int(xm.group(1)))
    return None, scalar_xmms, uses_x87


def analyze_stack_and_eligibility(
    stmts: list[str], param_names: list[str]
) -> StackAnalysis:
    """Run forward CFG stack-pointer tracking and check full-raising eligibility."""
    frame_err, direct_frame = _check_raw_frame_usage(stmts)
    if frame_err:
        return StackAnalysis(eligible=False, fallback_reason=frame_err)

    fp_err, scalar_xmms, uses_x87 = _check_xmm_and_fpu(stmts)
    if fp_err:
        return StackAnalysis(eligible=False, fallback_reason=fp_err)

    blocks = build_cfg(stmts)
    # Build map from (bid, local_idx) -> global stmt index (matching flat stmts excluding labels)
    # Better: map each basic block to its statement indices in `stmts`.
    block_stmt_indices: list[list[int]] = []
    stmt_cursor = 0
    for b in blocks:
        if b.label is not None:
            while stmt_cursor < len(stmts) and not _LABEL_RE.match(stmts[stmt_cursor]):
                stmt_cursor += 1
            stmt_cursor += 1  # skip label
        idxs: list[int] = []
        for _ in b.stmts:
            idxs.append(stmt_cursor)
            stmt_cursor += 1
        block_stmt_indices.append(idxs)

    # Forward dataflow for (esp_delta, ebp_delta)
    _UNVISITED = object()
    in_state: dict[int, tuple[int | None, int | None]] = {}
    if blocks:
        in_state[0] = (0, None)
    worklist: list[int] = [0] if blocks else []

    stmt_deltas: dict[int, tuple[int | None, int | None]] = {}
    slot_widths: dict[int, int] = {}
    written_slots: set[int] = set()
    float_slots: set[int] = set()
    non_float_slots: set[int] = set()

    # Record initial arg slots
    arg_count = sum(1 for p in param_names if re.match(r"^arg\d+$", p))
    slot_widths[0] = 4
    for a in range(arg_count):
        slot_widths[4 * (a + 1)] = 4

    def record_slot(off: int, width: int, is_write: bool, is_float: bool = False) -> str | None:
        # Support mixed-width accesses on the same stack slot offset (e.g. 32-bit arg/local
        # read or written at 8/16-bit width) by widening storage to max(existing_w, width)
        # and applying explicit masking on sub-width accesses.
        if off in slot_widths:
            existing_w = slot_widths[off]
            if existing_w != width:
                if existing_w not in (1, 2, 4, 8) or width not in (1, 2, 4, 8):
                    return "mixed_width_stack_slot"
                new_w = max(existing_w, width)
                if new_w > existing_w:
                    for other_off, other_w in slot_widths.items():
                        if other_off != off and not (
                            off + new_w <= other_off or other_off + other_w <= off
                        ):
                            return "overlapping_stack_slot"
                slot_widths[off] = new_w
                non_float_slots.add(off)
                is_float = False
        else:
            for existing_off, existing_w in slot_widths.items():
                if not (off + width <= existing_off or existing_off + existing_w <= off):
                    return "overlapping_stack_slot"
            slot_widths[off] = width
        if is_write:
            written_slots.add(off)
        if is_float:
            float_slots.add(off)
        else:
            non_float_slots.add(off)
        return None

    def step_stmt(
        s: str, esp_d: int | None, ebp_d: int | None
    ) -> tuple[int | None, int | None, str | None]:
        # Ignore prologue boilerplate
        if (
            s.startswith("CfgCpuState ")
            or s.startswith("init_cpu_state(")
            or s == "(void)ops;"
            or _LABEL_RE.match(s)
            or _GOTO_RE.match(s)
            or _RETURN_RE.match(s)
            or _STEP_BUDGET_RE.match(s)
        ):
            return esp_d, ebp_d, None

        # Prologue stack arg writes: mem_w32(st, ops, kStackTopVa ..., ...)
        if re.match(r"^mem_w32\(st,\s*ops,\s*kStackTopVa(?:\s*\+\s*\d+u)?,\s*(?:kRetSentinelVa|arg\d+)\);$", s):
            return esp_d, ebp_d, None

        # push32(st, ops, val)
        p_args = parse_call_expr(s.rstrip(";"), "push32")
        if p_args is not None and len(p_args) == 3:
            val_expr = p_args[2]
            # Check if esp is being pushed (stack address escape)
            if re.search(r"\bst\.esp\b", val_expr):
                return None, None, "esp_escape"
            if esp_d is None:
                return None, None, "dynamic_esp"
            new_esp = esp_d - 4
            err = record_slot(new_esp, 4, is_write=True)
            if err:
                return None, None, err
            return new_esp, ebp_d, None

        # st.<reg> = (pop32(st, ops));
        m_pop = re.match(r"^st\.(eax|ecx|edx|ebx|esi|edi|ebp|esp)\s*=\s*\(?pop32\(st,\s*ops\)\)?;$", s)
        if m_pop:
            if esp_d is None:
                return None, None, "dynamic_esp"
            err = record_slot(esp_d, 4, is_write=False)
            if err:
                return None, None, err
            dest = m_pop.group(1)
            new_esp = esp_d + 4
            if dest == "esp":
                return None, None, "dynamic_esp"
            if dest == "ebp":
                return new_esp, None, None
            return new_esp, ebp_d, None

        # st.esp += C; / st.esp -= C;
        m_esp_adj = re.match(r"^st\.esp\s*([+-])=\s*([^;]+);$", s)
        if m_esp_adj:
            val = parse_u32_literal(m_esp_adj.group(2))
            if val is None or esp_d is None:
                return None, None, "dynamic_esp"
            delta = val if m_esp_adj.group(1) == "+" else -val
            return esp_d + delta, ebp_d, None

        # st.esp = (alu_sub/alu_add(st, st.esp, C, 32u, false));
        m_esp_assign = re.match(r"^st\.esp\s*=\s*(.+);$", s)
        if m_esp_assign:
            rhs = strip_outer_parens(m_esp_assign.group(1))
            if rhs == "st.ebp":
                return ebp_d, ebp_d, None
            for fn, sign in (("alu_add", 1), ("alu_sub", -1)):
                a = parse_call_expr(rhs, fn)
                if a is not None and len(a) == 5 and strip_outer_parens(a[1]) == "st.esp" and a[4] == "false":
                    c = parse_u32_literal(a[2])
                    if c is not None and esp_d is not None:
                        return esp_d + sign * c, ebp_d, None
            return None, None, "dynamic_esp"

        # Stack alignment: { std::uint32_t r_ = (st.esp) & (0xfffffff0u); set_flags_logic(st, r_, 32u); st.esp = (r_); }
        m_esp_align = re.match(
            r"^\{\s*std::uint32_t\s+r_\s*=\s*\(st\.esp\)\s*&\s*\(([^)]+)\);\s*set_flags_logic\([^)]+\);\s*st\.esp\s*=\s*\(r_\);\s*\}$",
            s,
        )
        if m_esp_align:
            mask = parse_u32_literal(m_esp_align.group(1))
            if mask is not None and esp_d is not None:
                aligned_va = (K_STACK_TOP_VA + esp_d) & mask
                return aligned_va - K_STACK_TOP_VA, ebp_d, None
            return None, None, "dynamic_esp"

        # st.ebp = (st.esp);
        if re.match(r"^st\.ebp\s*=\s*\(?st\.esp\)?;$", s):
            return esp_d, esp_d, None

        # Check all mem_r* and mem_w* calls inside the statement
        mem_err: str | None = None
        for width, fn_prefix in ((1, "mem_r8"), (2, "mem_r16"), (4, "mem_r32"), (8, "mem_r64")):
            def _check_r(args, w=width):
                nonlocal mem_err
                if len(args) == 3:
                    is_stk, off = _eval_stack_addr_expr(args[2], esp_d, ebp_d)
                    if is_stk:
                        if off is None:
                            mem_err = "dynamic_stack_slot"
                        else:
                            is_flt = "u32_to_f32(" in s and w == 4
                            e = record_slot(off, w, is_write=False, is_float=is_flt)
                            if e:
                                mem_err = e
                return None
            replace_call_exprs(s, fn_prefix, _check_r)
            if mem_err:
                return None, None, mem_err

        for width, fn_prefix in ((1, "mem_w8"), (2, "mem_w16"), (4, "mem_w32"), (8, "mem_w64")):
            def _check_w(args, w=width):
                nonlocal mem_err
                if len(args) == 4:
                    is_stk, off = _eval_stack_addr_expr(args[2], esp_d, ebp_d)
                    if is_stk:
                        if off is None:
                            mem_err = "dynamic_stack_slot"
                        else:
                            is_flt = "f32_to_u32(" in args[3] and w == 4
                            e = record_slot(off, w, is_write=True, is_float=is_flt)
                            if e:
                                mem_err = e
                return None
            replace_call_exprs(s, fn_prefix, _check_w)
            if mem_err:
                return None, None, mem_err

        # Check if st.esp or st.ebp escapes into another register (e.g., lea eax, [esp + 4])
        # Strip out mem_r*/mem_w* address arguments first to see if st.esp still appears!
        stripped = s
        for fn_prefix in ("mem_r8", "mem_r16", "mem_r32", "mem_r64"):
            stripped = replace_call_exprs(
                stripped, fn_prefix, lambda a: "MEMR" if len(a) == 3 else None
            )
        for fn_prefix in ("mem_w8", "mem_w16", "mem_w32", "mem_w64"):
            stripped = replace_call_exprs(
                stripped,
                fn_prefix,
                lambda a: f"MEMW({a[3]})" if len(a) == 4 else None,
            )
        if re.search(r"\bst\.esp\b", stripped):
            return None, None, "esp_escape"
        # If ebp is assigned from something other than st.esp, it's a general-purpose reg (ebp_d = None)
        if re.match(r"^st\.ebp\s*=", s):
            return esp_d, None, None
        # If ebp is used as a value while ebp_d is tracked (e.g. lea eax, [ebp - 4]), escape!
        if ebp_d is not None and re.search(r"\bst\.ebp\b", stripped):
            return None, None, "ebp_escape"

        return esp_d, ebp_d, None

    while worklist:
        bid = worklist.pop(0)
        b = blocks[bid]
        esp_d, ebp_d = in_state[bid]
        for local_i, s in enumerate(b.stmts):
            gidx = block_stmt_indices[bid][local_i]
            stmt_deltas[gidx] = (esp_d, ebp_d)
            esp_d, ebp_d, err = step_stmt(s, esp_d, ebp_d)
            if err:
                return StackAnalysis(eligible=False, fallback_reason=err)
        out_st = (esp_d, ebp_d)
        for succ in b.succs:
            if succ not in in_state:
                in_state[succ] = out_st
                worklist.append(succ)
            else:
                prev_esp, prev_ebp = in_state[succ]
                if prev_esp != esp_d or prev_ebp != ebp_d:
                    # Only fail if succ (or a reachable block) actually uses esp/ebp
                    # Conservatively check if succ is L_exit (just `return st.eax;`)
                    sb = blocks[succ]
                    if len(sb.stmts) == 1 and _RETURN_RE.match(sb.stmts[0]):
                        continue
                    return StackAnalysis(eligible=False, fallback_reason="dynamic_esp_merge")

    pure_float_slots = float_slots - non_float_slots
    return StackAnalysis(
        eligible=True,
        stmt_deltas=stmt_deltas,
        slot_widths=slot_widths,
        direct_frame_slots=direct_frame,
        scalar_xmm_regs=scalar_xmms,
        uses_x87=uses_x87,
        written_slots=written_slots,
        float_slots=pure_float_slots,
    )


# ---------------------------------------------------------------------------
# Slot Naming & Promotion Rewriting
# ---------------------------------------------------------------------------


def slot_var_name(off: int, arg_count: int, written_slots: set[int], float_slots: set[int]) -> str:
    if off > 0 and off % 4 == 0:
        arg_idx = (off // 4) - 1
        if 0 <= arg_idx < arg_count:
            if off in written_slots:
                return f"slot_arg{arg_idx}"
            return f"arg{arg_idx}"
    if off == 0:
        return "slot_ret" if 0 in written_slots else "kRetSentinelVa"
    prefix = "flt" if off in float_slots else "local"
    if off < 0:
        return f"{prefix}_{-off:02x}"
    return f"{prefix}_p{off:02x}"


def promote_stack_and_mem(
    stmts: list[str],
    analysis: StackAnalysis,
    param_names: list[str],
    callee_sigs: dict[str, dict[str, Any]],
    struct_hints: dict[str, dict[int, str]],
    func_va: str | None,
    stats: FunctionStats,
) -> tuple[list[str], dict[str, str]]:
    """Rewrite a raisable function's statements to eliminate st.frame, st.esp, and CfgCpuState.

    Returns ``(new_stmts, promoted_slot_decls)`` where ``promoted_slot_decls`` maps
    variable name -> C++ type (e.g. ``"std::uint32_t"`` or ``"float"``).
    """
    arg_count = sum(1 for p in param_names if re.match(r"^arg\d+$", p))
    slot_decls: dict[str, str] = {}
    promoted_offsets_seen: set[int] = set()

    def ensure_slot_decl(off: int) -> str:
        name = slot_var_name(off, arg_count, analysis.written_slots, analysis.float_slots)
        if name.startswith(("local_", "flt_", "slot_")):
            promoted_offsets_seen.add(off)
            if off in analysis.float_slots:
                slot_decls[name] = "float"
            else:
                w = analysis.slot_widths.get(off, 4)
                slot_decls[name] = {
                    1: "std::uint8_t",
                    2: "std::uint16_t",
                    4: "std::uint32_t",
                    8: "std::uint64_t",
                }.get(w, "std::uint32_t")
        return name

    # Direct constant st.frame[C] -> local_frame_XX
    for off in analysis.direct_frame_slots:
        vname = f"local_frame_{off:02x}"
        slot_decls[vname] = "std::uint8_t"
        promoted_offsets_seen.add(0x10000 + off)

    # Struct hints for this function
    func_hints = dict(struct_hints.get("global", {}))
    if func_va and func_va in struct_hints:
        func_hints.update(struct_hints[func_va])

    def rewrite_mem_reads(expr: str, esp_d: int | None, ebp_d: int | None) -> str:
        res = expr
        for width, fn, ops_fn in (
            (1, "mem_r8", "ops->read_u8"),
            (2, "mem_r16", "ops->read_u16"),
            (4, "mem_r32", "ops->read_u32"),
            (8, "mem_r64", "read_u64"),
        ):
            def _rep_r(args, _w=width, _fn=fn, _ops_fn=ops_fn):
                if len(args) != 3:
                    return None
                addr = strip_outer_parens(args[2])
                is_stk, off = _eval_stack_addr_expr(addr, esp_d, ebp_d)
                if is_stk and off is not None:
                    vname = ensure_slot_decl(off)
                    slot_w = analysis.slot_widths.get(off, _w)
                    if slot_decls.get(vname) == "float" and _w == 4:
                        return f"f32_to_u32({vname})"
                    if _w < slot_w:
                        if _w == 1:
                            return f"static_cast<std::uint8_t>({vname} & 0xFFu)"
                        if _w == 2:
                            return f"static_cast<std::uint16_t>({vname} & 0xFFFFu)"
                        if _w == 4:
                            return f"static_cast<std::uint32_t>({vname} & 0xFFFFFFFFu)"
                    return vname
                # Non-stack guest memory read
                if _fn == "mem_r64":
                    return f"read_u64(ops, {addr})"
                return f"{_ops_fn}({addr})"
            res = replace_call_exprs(res, fn, _rep_r)
        return res

    def rewrite_mem_writes(stmt: str, esp_d: int | None, ebp_d: int | None) -> str:
        res = stmt
        for width, fn, ops_fn in (
            (1, "mem_w8", "ops->write_u8"),
            (2, "mem_w16", "ops->write_u16"),
            (4, "mem_w32", "ops->write_u32"),
            (8, "mem_w64", "write_u64"),
        ):
            def _rep_w(args, _w=width, _fn=fn, _ops_fn=ops_fn):
                if len(args) != 4:
                    return None
                addr = strip_outer_parens(args[2])
                val = strip_outer_parens(args[3])
                is_stk, off = _eval_stack_addr_expr(addr, esp_d, ebp_d)
                if is_stk and off is not None:
                    vname = ensure_slot_decl(off)
                    slot_w = analysis.slot_widths.get(off, _w)
                    if slot_decls.get(vname) == "float" and _w == 4:
                        f_args = parse_call_expr(val, "f32_to_u32")
                        if f_args and len(f_args) == 1:
                            return f"{vname} = {strip_outer_parens(f_args[0])}"
                        return f"{vname} = u32_to_f32({val})"
                    if _w < slot_w:
                        if slot_w == 4 and _w == 1:
                            return f"{vname} = ({vname} & 0xFFFFFF00u) | (static_cast<std::uint32_t>({val}) & 0xFFu)"
                        if slot_w == 4 and _w == 2:
                            return f"{vname} = ({vname} & 0xFFFF0000u) | (static_cast<std::uint32_t>({val}) & 0xFFFFu)"
                        if slot_w == 2 and _w == 1:
                            return f"{vname} = static_cast<std::uint16_t>(({vname} & 0xFF00u) | (static_cast<std::uint32_t>({val}) & 0xFFu))"
                        if slot_w == 8 and _w == 1:
                            return f"{vname} = ({vname} & 0xFFFFFFFFFFFFFF00ull) | (static_cast<std::uint64_t>({val}) & 0xFFull)"
                        if slot_w == 8 and _w == 2:
                            return f"{vname} = ({vname} & 0xFFFFFFFFFFFF0000ull) | (static_cast<std::uint64_t>({val}) & 0xFFFFull)"
                        if slot_w == 8 and _w == 4:
                            return f"{vname} = ({vname} & 0xFFFFFFFF00000000ull) | (static_cast<std::uint64_t>({val}) & 0xFFFFFFFFull)"
                    return f"{vname} = {val}"
                if _fn == "mem_w64":
                    return f"write_u64(ops, {addr}, {val})"
                return f"{_ops_fn}({addr}, {val})"
            res = replace_call_exprs(res, fn, _rep_w)
        return res

    new_stmts: list[str] = []
    # Emit initializations for written arg slots if any
    for a in range(arg_count):
        off = 4 * (a + 1)
        if off in analysis.written_slots:
            vname = ensure_slot_decl(off)
            if off in analysis.float_slots:
                new_stmts.append(f"{vname} = u32_to_f32(arg{a});")
            else:
                new_stmts.append(f"{vname} = arg{a};")
    if 0 in analysis.written_slots:
        vname = ensure_slot_decl(0)
        new_stmts.append(f"{vname} = kRetSentinelVa;")

    for idx, s in enumerate(stmts):
        # Drop CfgCpuState prologue boilerplate
        if (
            s.startswith("CfgCpuState ")
            or s.startswith("init_cpu_state(")
            or s == "(void)ops;"
            or re.match(
                r"^mem_w32\(st,\s*ops,\s*kStackTopVa(?:\s*\+\s*\d+u)?,\s*(?:kRetSentinelVa|arg\d+)\);$",
                s,
            )
        ):
            continue

        esp_d, ebp_d = analysis.stmt_deltas.get(idx, (0, None))

        # Drop pure stack-pointer adjustments (st.esp += C, st.esp = alu_sub/add(st, st.esp, ...), st.ebp = st.esp, st.esp = st.ebp, stack align)
        if (
            re.match(r"^st\.esp\s*[+-]=\s*[^;]+;$", s)
            or re.match(r"^st\.esp\s*=\s*\(?st\.ebp\)?;$", s)
            or re.match(r"^st\.ebp\s*=\s*\(?st\.esp\)?;$", s)
            or re.match(
                r"^st\.esp\s*=\s*\(?alu_(?:add|sub)\(st,\s*st\.esp,\s*[^,]+,\s*32u,\s*false\)\)?;$",
                s,
            )
            or re.match(
                r"^\{\s*std::uint32_t\s+r_\s*=\s*\(st\.esp\)\s*&\s*\([^)]+\);\s*set_flags_logic\([^)]+\);\s*st\.esp\s*=\s*\(r_\);\s*\}$",
                s,
            )
        ):
            stats.dead_reg_stmts_eliminated += 1
            continue

        # push32(st, ops, val) -> local_XX = val;
        p_args = parse_call_expr(s.rstrip(";"), "push32")
        if p_args is not None and len(p_args) == 3 and esp_d is not None:
            new_off = esp_d - 4
            vname = ensure_slot_decl(new_off)
            val = rewrite_mem_reads(strip_outer_parens(p_args[2]), esp_d, ebp_d)
            s_out = f"{vname} = {val};"
            s_out = _strip_st_prefix(s_out)
            new_stmts.append(s_out)
            continue

        # st.<reg> = (pop32(st, ops)); -> reg = local_XX;
        m_pop = re.match(r"^st\.(eax|ecx|edx|ebx|esi|edi|ebp|esp)\s*=\s*\(?pop32\(st,\s*ops\)\)?;$", s)
        if m_pop and esp_d is not None:
            dest = m_pop.group(1)
            vname = ensure_slot_decl(esp_d)
            new_stmts.append(f"{dest} = {vname};")
            continue

        # Simple scalar xmm load: st.xmm[K].u32[0] = <expr>; st.xmm[K].u32[1..3] = 0u;
        m_xload = re.match(
            r"^st\.xmm\[(\d+)\]\.u32\[0\]\s*=\s*(.+?);\s*"
            r"st\.xmm\[\1\]\.u32\[1\]\s*=\s*0u;\s*"
            r"st\.xmm\[\1\]\.u32\[2\]\s*=\s*0u;\s*"
            r"st\.xmm\[\1\]\.u32\[3\]\s*=\s*0u;\s*$",
            s,
        )
        if m_xload:
            k = m_xload.group(1)
            rhs = rewrite_mem_reads(m_xload.group(2), esp_d, ebp_d)
            rhs = _simplify_float_casts(_strip_st_prefix(rhs))
            new_stmts.append(f"xmm{k} = {_to_float_expr(rhs)};")
            continue

        # Simple scalar xmm xorps zeroing
        m_xzero = re.match(
            r"^for\s*\(std::uint32_t\s+i_\s*=\s*0u;\s*i_\s*<\s*4u;\s*\+\+i_\)\s*"
            r"st\.xmm\[(\d+)\]\.u32\[i_\]\s*=\s*st\.xmm\[\1\]\.u32\[i_\]\s*\^\s*st\.xmm\[\1\]\.u32\[i_\];$",
            s,
        )
        if m_xzero:
            new_stmts.append(f"xmm{m_xzero.group(1)} = 0.0f;")
            continue

        # Direct scalar xmm assignment: st.xmm[K].u32[0] = <expr>;
        m_xassign = re.match(r"^st\.xmm\[(\d+)\]\.u32\[0\]\s*=\s*(.+);$", s)
        if m_xassign:
            k = m_xassign.group(1)
            rhs = rewrite_mem_reads(m_xassign.group(2), esp_d, ebp_d)
            rhs = _simplify_float_casts(_strip_st_prefix(rhs))
            new_stmts.append(f"xmm{k} = {_to_float_expr(rhs)};")
            continue

        # Step budget guard
        m_sb = _STEP_BUDGET_RE.match(s)
        if m_sb:
            new_stmts.append(f"if (++step_budget > kStepBudgetMax) goto {m_sb.group(1)};")
            continue

        # Direct st.frame[CONST] -> local_frame_XX
        s_cur = re.sub(
            r"\bst\.frame\[([^\]]+)\]",
            lambda m: f"local_frame_{parse_u32_literal(m.group(1)):02x}"
            if parse_u32_literal(m.group(1)) is not None
            else m.group(0),
            s,
        )

        # Rewrite mem_r* and mem_w*
        s_cur = rewrite_mem_reads(s_cur, esp_d, ebp_d)
        s_cur = rewrite_mem_writes(s_cur, esp_d, ebp_d)

        # Replace st.xmm[K].u32[0] -> f32_to_u32(xmmK), fpu_* -> x87_*, st.<reg> -> <reg>, st.<flag> -> <flag>
        s_cur = _strip_st_prefix(s_cur)

        # Simplify u32_to_f32(f32_to_u32(flt_XX / xmmK)) -> flt_XX / xmmK
        s_cur = _simplify_float_casts(s_cur)

        # Optional callee signature annotation
        if callee_sigs and "ops->call_fn(" in s_cur:
            m_call = re.search(r"ops->call_fn\((0x[0-9a-fA-F]+)u?", s_cur)
            if m_call:
                cva = _norm_va(m_call.group(1))
                if cva and cva in callee_sigs:
                    sig = callee_sigs[cva]
                    cname = sig.get("name", cva)
                    cc = sig.get("calling_convention", "unknown")
                    pcount = sig.get("param_count", "?")
                    s_cur = f"{s_cur} /* callee: {cname} ({cc}, params={pcount}) */"
                    stats.callee_annotations += 1

        # Optional struct field hint annotation
        if func_hints and ("ops->read_" in s_cur or "ops->write_" in s_cur):
            m_off = re.search(r"\b(?:ecx|this_va)\s*\+\s*(0x[0-9a-fA-F]+u?|\d+u?)\b", s_cur)
            if m_off:
                off_val = parse_u32_literal(m_off.group(1))
                if off_val is not None and off_val in func_hints:
                    s_cur = f"{s_cur} /* this->{func_hints[off_val]} */"
                    stats.struct_annotations += 1

        new_stmts.append(s_cur)

    stats.stack_slots_promoted = len(promoted_offsets_seen)
    return new_stmts, slot_decls


def _simplify_float_casts(text: str) -> str:
    return re.sub(
        r"\bu32_to_f32\(f32_to_u32\((flt_[0-9a-fA-F_]+|xmm\d+)\)\)",
        r"\1",
        text,
    )


def _to_float_expr(u32_expr: str) -> str:
    s = strip_outer_parens(u32_expr)
    f_args = parse_call_expr(s, "f32_to_u32")
    if f_args and len(f_args) == 1:
        return strip_outer_parens(f_args[0])
    if s in ("0u", "0x0u"):
        return "0.0f"
    return f"u32_to_f32({s})"


def _strip_st_prefix(text: str) -> str:
    text = re.sub(r"\bst\.xmm\[(\d+)\]\.u32\[0\]", r"f32_to_u32(xmm\1)", text)
    text = text.replace("fpu_push(st,", "x87_push(fpu,")
    text = text.replace("fpu_pop(st)", "x87_pop(fpu)")
    text = text.replace("fpu_reg(st,", "x87_reg(fpu,")
    text = re.sub(r"\bst\.fpu_cw\b", "fpu.cw", text)
    text = re.sub(r"\bst\.step_budget\b", "step_budget", text)
    text = _ST_REG_RE.sub(r"\1", text)
    text = _ST_FLAG_RE.sub(r"\1", text)
    return text


# ---------------------------------------------------------------------------
# Backward Liveness Analysis & Dead-State Elimination
# ---------------------------------------------------------------------------


def _extract_vars(expr: str, raised_mode: bool) -> set[str]:
    """Extract all tracked state variables referenced in ``expr``."""
    # Ignore trailing comments
    code = expr.split("/*", 1)[0]
    if raised_mode:
        return set(_LOCAL_VAR_RE.findall(code))
    vs: set[str] = set()
    vs.update(_ST_REG_RE.findall(code))
    vs.update(_ST_FLAG_RE.findall(code))
    return vs


def _has_side_effects(stmt: str) -> bool:
    code = stmt.split("/*", 1)[0].strip()
    if any(
        tok in code
        for tok in (
            "ops->write_",
            "write_u64(",
            "ops->call_fn(",
            "mem_w",
            "push32(",
            "pop32(",
            "fpu_",
            "x87_",
            "fpu.",
            "step_budget",
        )
    ):
        return True
    if (
        _LABEL_RE.match(code)
        or _GOTO_RE.match(code)
        or _IF_GOTO_RE.match(code)
        or _RETURN_RE.match(code)
        or code.startswith("switch (")
    ):
        return True
    return False


def _stmt_use_def(stmt: str, raised_mode: bool) -> tuple[set[str], set[str], bool]:
    """Return ``(uses, defs, is_pure_flag_stmt)`` for a single statement."""
    code = stmt.split("/*", 1)[0].strip()
    if _LABEL_RE.match(code) or _GOTO_RE.match(code) or code.startswith("CfgCpuState "):
        return set(), set(), False
    if code.startswith("init_cpu_state("):
        return set(), set(GP_REGS) | set(FLAGS), False

    rm = _RETURN_RE.match(code)
    if rm:
        return _extract_vars(rm.group(1), raised_mode), set(), False

    im = _IF_GOTO_RE.match(code)
    if im:
        return _extract_vars(im.group(1), raised_mode), set(), False

    if code.startswith("switch ("):
        m_sw = _SWITCH_START_RE.match(code.splitlines()[0])
        if m_sw:
            return _extract_vars(m_sw.group(1), raised_mode), set(), False
        return set(), set(), False

    # Pure flag-setting: (void)alu_sub(st, a, b, bits, with_cf);
    if code.startswith("(void)alu_"):
        inner = code[len("(void)") :].rstrip(";").strip()
        uses = _extract_vars(inner, raised_mode)
        if inner.endswith(", true)"):
            uses.add("cf")
        return uses, set(FLAGS), True

    # Pure flag-setting: set_flags_logic(st, expr, bits); or set_flags_fcom(st, a, b);
    if code.startswith("set_flags_logic(") or code.startswith("set_flags_fcom("):
        uses = _extract_vars(code, raised_mode)
        return uses, set(FLAGS), True

    # Logic block: { std::uint32_t r_ = <expr>; set_flags_logic(st, r_, bits); <dest> = ...; }
    m_logic = re.match(
        r"^\{\s*std::uint32_t\s+r_\s*=\s*(.+?);\s*set_flags_logic\([^,]+,\s*r_,\s*(\d+)u?\);\s*(.+?)\s*\}$",
        code,
    )
    if m_logic:
        rhs = m_logic.group(1)
        tail = m_logic.group(3).strip()
        uses = _extract_vars(rhs, raised_mode)
        defs = set(FLAGS)
        # Check if tail is register/local assignment
        m_assign = re.match(r"^(?:st\.)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$", tail)
        if m_assign:
            dest = m_assign.group(1)
            dest_rhs = m_assign.group(2)
            # If dest_rhs reads dest (e.g. partial 8-bit/16-bit write `(eax & 0xFFFFFF00u) | ...`), dest is also used!
            if re.search(rf"\b{re.escape(dest)}\b", dest_rhs):
                uses.add(dest)
            defs.add(dest)
        else:
            # Memory write in tail
            uses |= _extract_vars(tail, raised_mode)
        return uses, defs, False

    # Conditional move: if (cond) { dest = expr; }
    m_cmov = _IF_CMOV_RE.match(code)
    if m_cmov:
        cond, body = m_cmov.group(1), m_cmov.group(2)
        uses = _extract_vars(cond, raised_mode) | _extract_vars(body, raised_mode)
        # Conditional def does NOT kill previous value!
        return uses, set(), False

    # imul / mul block:
    #   2/3-op imul: { std::int64_t p_ = ...; ... cf = ov_; of = ov_; dest = (r_); }
    #   1-op imul/mul: { std::int64_t/uint64_t p_ = ...; eax = ...; edx = ...; cf = ...; of = ...; }
    if code.startswith("{ std::int64_t p_") or code.startswith("{ std::uint64_t p_"):
        uses = _extract_vars(code, raised_mode)
        m_dest = re.search(r";\s*(?:st\.)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(r_\);\s*\}$", code)
        defs = {"cf", "of"}
        if m_dest:
            defs.add(m_dest.group(1))
        elif re.search(r"\b(?:st\.)?eax\s*=", code) and re.search(r"\b(?:st\.)?edx\s*=", code):
            defs.update(("eax", "edx"))
        return uses, defs, False

    # div block: { std::uint32_t d_ = ...; if (d_ != 0u) { ... eax = ...; edx = ...; } }
    if code.startswith("{ std::uint32_t d_"):
        uses = _extract_vars(code, raised_mode)
        # Conditional on d_ != 0u, so don't kill eax/edx
        return uses, set(), False

    # lahf block: { std::uint32_t ah_ = ...; eax = (eax & 0xFFFF00FFu) | (ah_ << 8); }
    if code.startswith("{ std::uint32_t ah_"):
        uses = _extract_vars(code, raised_mode)
        return uses, {"eax"}, False

    # Direct assignment: [st.]<var> = <rhs>;
    m_assign = re.match(r"^(?:st\.)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$", code)
    if m_assign:
        lhs = m_assign.group(1)
        rhs = m_assign.group(2)
        uses = _extract_vars(rhs, raised_mode)
        if "push32(" in rhs or "pop32(" in rhs:
            uses.add("esp")
        defs = {lhs}
        if "alu_inc(" in rhs or "alu_dec(" in rhs:
            # inc/dec preserve cf!
            defs |= {"zf", "sf", "of", "pf"}
        elif "alu_add(" in rhs or "alu_sub(" in rhs:
            if rhs.rstrip(")").endswith(", true"):
                uses.add("cf")
            defs |= set(FLAGS)
        elif "alu_shl(" in rhs or "alu_shr(" in rhs or "alu_sar(" in rhs:
            # Shifts with cnt == 0 preserve flags, and cnt != 1 preserves of;
            # conservatively do not kill flags unless cnt is known non-zero 1.
            uses |= set(FLAGS)
            defs |= set(FLAGS)
        return uses, defs, False

    # Compound assignment: [st.]<var> += <rhs>;
    m_comp = re.match(r"^(?:st\.)?([A-Za-z_][A-Za-z0-9_]*)\s*[+\-]=\s*(.+);$", code)
    if m_comp:
        lhs = m_comp.group(1)
        rhs = m_comp.group(2)
        uses = _extract_vars(rhs, raised_mode) | {lhs}
        return uses, {lhs}, False

    # Default: conservatively treat all referenced vars as uses, no defs
    uses = _extract_vars(code, raised_mode)
    if "push32(" in code or "pop32(" in code:
        uses.add("esp")
    return uses, set(), False


def compute_liveness(
    stmts: list[str], raised_mode: bool
) -> tuple[list[BasicBlock], list[list[set[str]]]]:
    """Compute backward liveness ``live_after[bid][stmt_idx]`` for every statement."""
    blocks = build_cfg(stmts)
    n = len(blocks)
    live_in: list[set[str]] = [set() for _ in range(n)]
    live_out: list[set[str]] = [set() for _ in range(n)]

    # Precompute use/def for every stmt
    block_ud: list[list[tuple[set[str], set[str]]]] = []
    for b in blocks:
        ud_list = []
        for s in b.stmts:
            u, d, _ = _stmt_use_def(s, raised_mode)
            ud_list.append((u, d))
        block_ud.append(ud_list)

    changed = True
    while changed:
        changed = False
        for bid in range(n - 1, -1, -1):
            new_out: set[str] = set()
            for succ in blocks[bid].succs:
                new_out |= live_in[succ]
            cur = set(new_out)
            for u, d in reversed(block_ud[bid]):
                cur = (cur - d) | u
            if new_out != live_out[bid] or cur != live_in[bid]:
                live_out[bid] = new_out
                live_in[bid] = cur
                changed = True

    live_after: list[list[set[str]]] = []
    for bid in range(n):
        b = blocks[bid]
        la: list[set[str]] = [set() for _ in range(len(b.stmts))]
        cur = set(live_out[bid])
        for i in range(len(b.stmts) - 1, -1, -1):
            la[i] = set(cur)
            u, d = block_ud[bid][i]
            cur = (cur - d) | u
        live_after.append(la)

    return blocks, live_after


def _lower_alu_no_flags(rhs: str, raised_mode: bool = True) -> str | None:
    """Lower an ``alu_*`` call to plain C++ arithmetic when flags are dead."""
    s = strip_outer_parens(rhs)
    cf_expr = "cf" if raised_mode else "st.cf"

    for fn, op in (("alu_add", "+"), ("alu_sub", "-")):
        args = parse_call_expr(s, fn)
        if args is not None and len(args) == 5:
            a = strip_outer_parens(args[1])
            b = strip_outer_parens(args[2])
            bits = parse_u32_literal(args[3])
            with_cf = args[4].strip() == "true"
            if bits not in (8, 16, 32):
                return None
            if with_cf:
                expr = f"({a} {op} {b} {op} ({cf_expr} ? 1u : 0u))"
            else:
                expr = f"({a} {op} {b})"
            if bits == 8:
                return f"({expr} & 0xFFu)"
            if bits == 16:
                return f"({expr} & 0xFFFFu)"
            return strip_outer_parens(expr)

    for fn, op in (("alu_inc", "+"), ("alu_dec", "-")):
        args = parse_call_expr(s, fn)
        if args is not None and len(args) == 3:
            a = strip_outer_parens(args[1])
            bits = parse_u32_literal(args[2])
            if bits == 32:
                return f"{a} {op} 1u"
            if bits == 8:
                return f"(({a} {op} 1u) & 0xFFu)"
            if bits == 16:
                return f"(({a} {op} 1u) & 0xFFFFu)"

    for fn, helper in (("alu_shl", "shl32"), ("alu_shr", "shr32"), ("alu_sar", "sar32")):
        args = parse_call_expr(s, fn)
        if args is not None and len(args) == 4:
            a = strip_outer_parens(args[1])
            cnt = strip_outer_parens(args[2])
            bits = parse_u32_literal(args[3])
            if bits != 32:
                return None
            cnt_lit = parse_u32_literal(cnt)
            if cnt_lit is not None:
                c = cnt_lit & 31
                if c == 0:
                    return a
                if fn == "alu_shl":
                    return f"({a} << {cnt})"
                if fn == "alu_shr":
                    return f"({a} >> {cnt})"
                return f"sar32({a}, {cnt})"
            return f"{helper}({a}, {cnt})"

    return None


def eliminate_dead_state(
    stmts: list[str], raised_mode: bool, stats: FunctionStats
) -> list[str]:
    """Run iterative CFG-exact backward liveness & dead-state elimination to fixed point."""
    cur_stmts = list(stmts)
    for _ in range(12):
        blocks, live_after = compute_liveness(cur_stmts, raised_mode)
        new_stmts: list[str] = []
        changed = False

        for bid, b in enumerate(blocks):
            if b.label is not None:
                new_stmts.append(f"{b.label}:")
            for i, s in enumerate(b.stmts):
                la = live_after[bid][i]
                flags_live = bool(la & FLAG_SET)
                code, *comment_parts = s.split("/*", 1)
                code = code.strip()
                comment = f" /*{comment_parts[0]}" if comment_parts else ""

                # 1. Pure flag-setting statements
                _, _, is_pure_flag = _stmt_use_def(code, raised_mode)
                if is_pure_flag and not flags_live:
                    stats.dead_flag_stmts_eliminated += 1
                    changed = True
                    continue

                # 2. Logic block: { std::uint32_t r_ = <expr>; set_flags_logic(..., r_, bits); <tail> }
                m_logic = re.match(
                    r"^\{\s*std::uint32_t\s+r_\s*=\s*(.+?);\s*set_flags_logic\([^,]+,\s*r_,\s*(\d+)u?\);\s*(.+?)\s*\}$",
                    code,
                )
                if m_logic and not flags_live:
                    rhs = m_logic.group(1).strip()
                    tail = m_logic.group(3).strip()
                    # Simplify (x) ^ (x) -> 0u
                    m_xor_self = re.match(r"^\(([^()]+)\)\s*\^\s*\(\1\)$", rhs)
                    if m_xor_self:
                        simp_rhs = "0u"
                    else:
                        simp_rhs = rhs
                    m_tail_reg = re.match(
                        r"^((?:st\.)?[A-Za-z_][A-Za-z0-9_]*)\s*=\s*\(r_\);$", tail
                    )
                    if m_tail_reg:
                        dest_full = m_tail_reg.group(1)
                        dest_var = dest_full[3:] if dest_full.startswith("st.") else dest_full
                        if dest_var not in la and not _has_side_effects(simp_rhs):
                            stats.dead_flag_stmts_eliminated += 1
                            stats.dead_reg_stmts_eliminated += 1
                            changed = True
                            continue
                        new_stmts.append(f"{dest_full} = {strip_outer_parens(simp_rhs)};{comment}")
                        stats.dead_flag_stmts_eliminated += 1
                        changed = True
                        continue
                    # Partial register write or memory write with r_
                    m_tail_partial = re.match(
                        r"^((?:st\.)?[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$", tail
                    )
                    if m_tail_partial:
                        dest_full = m_tail_partial.group(1)
                        dest_var = dest_full[3:] if dest_full.startswith("st.") else dest_full
                        if dest_var not in la and not _has_side_effects(simp_rhs):
                            stats.dead_flag_stmts_eliminated += 1
                            stats.dead_reg_stmts_eliminated += 1
                            changed = True
                            continue
                    # Drop set_flags_logic inside the block
                    new_stmts.append(
                        f"{{ std::uint32_t r_ = {simp_rhs}; {tail} }}{comment}"
                    )
                    stats.dead_flag_stmts_eliminated += 1
                    changed = True
                    continue

                # 3. Direct assignment: [st.]dest = rhs;
                m_assign = re.match(r"^((?:st\.)?([A-Za-z_][A-Za-z0-9_]*))\s*=\s*(.+);$", code)
                if m_assign:
                    dest_full = m_assign.group(1)
                    dest_var = m_assign.group(2)
                    rhs = m_assign.group(3).strip()
                    has_alu = any(
                        tok in rhs
                        for tok in (
                            "alu_add(",
                            "alu_sub(",
                            "alu_inc(",
                            "alu_dec(",
                            "alu_shl(",
                            "alu_shr(",
                            "alu_sar(",
                        )
                    )
                    if has_alu and not flags_live:
                        if dest_var not in la and not _has_side_effects(rhs):
                            stats.dead_flag_stmts_eliminated += 1
                            stats.dead_reg_stmts_eliminated += 1
                            changed = True
                            continue
                        lowered = _lower_alu_no_flags(rhs, raised_mode=raised_mode)
                        if lowered is not None:
                            new_stmts.append(f"{dest_full} = {lowered};{comment}")
                            stats.alu_calls_lowered += 1
                            stats.dead_flag_stmts_eliminated += 1
                            changed = True
                            continue
                    if not has_alu and dest_var not in la and not _has_side_effects(rhs):
                        stats.dead_reg_stmts_eliminated += 1
                        changed = True
                        continue

                # 4. Compound assignment: [st.]dest += rhs; (when dest is dead)
                m_comp = re.match(r"^((?:st\.)?([A-Za-z_][A-Za-z0-9_]*))\s*[+\-]=\s*(.+);$", code)
                if m_comp:
                    dest_var = m_comp.group(2)
                    rhs = m_comp.group(3).strip()
                    if dest_var not in la and not _has_side_effects(rhs):
                        stats.dead_reg_stmts_eliminated += 1
                        changed = True
                        continue

                # 5. imul block when flags are dead
                if code.startswith("{ std::int64_t p_") and not flags_live:
                    m_imul = re.match(
                        r"^\{\s*std::int64_t\s+p_\s*=\s*(.+?);\s*std::uint32_t\s+r_\s*=\s*static_cast<std::uint32_t>\(p_\);.*?((?:st\.)?([A-Za-z_][A-Za-z0-9_]*))\s*=\s*\(r_\);\s*\}$",
                        code,
                    )
                    if m_imul:
                        dest_full = m_imul.group(2)
                        dest_var = m_imul.group(3)
                        if dest_var not in la:
                            stats.dead_flag_stmts_eliminated += 1
                            stats.dead_reg_stmts_eliminated += 1
                            changed = True
                            continue
                        new_stmts.append(
                            f"{dest_full} = static_cast<std::uint32_t>({m_imul.group(1)});{comment}"
                        )
                        stats.dead_flag_stmts_eliminated += 1
                        changed = True
                        continue

                new_stmts.append(s)

        cur_stmts = new_stmts
        if not changed:
            break

    return cur_stmts


# ---------------------------------------------------------------------------
# Cmp / Test + Jcc Fusion & Local Flag Lowering (for Raised Functions)
# ---------------------------------------------------------------------------


def _fuse_cmp_condition(a: str, b: str, bits: int, cond: str) -> str | None:
    """Fuse ``(void)alu_sub(st, a, b, bits, false)`` + ``if (cond)`` into clean C++."""
    c = strip_outer_parens(cond)
    if bits == 8:
        ua, ub = f"static_cast<std::uint8_t>({a})", f"static_cast<std::uint8_t>({b})"
        sa, sb = f"static_cast<std::int8_t>({a})", f"static_cast<std::int8_t>({b})"
    elif bits == 16:
        ua, ub = f"static_cast<std::uint16_t>({a})", f"static_cast<std::uint16_t>({b})"
        sa, sb = f"static_cast<std::int16_t>({a})", f"static_cast<std::int16_t>({b})"
    elif bits == 32:
        ua, ub = a, b
        sa, sb = f"static_cast<std::int32_t>({a})", f"static_cast<std::int32_t>({b})"
    else:
        return None

    mapping = {
        "zf": f"{ua} == {ub}",
        "!zf": f"{ua} != {ub}",
        "cf": f"{ua} < {ub}",
        "!cf": f"{ua} >= {ub}",
        "cf || zf": f"{ua} <= {ub}",
        "!cf && !zf": f"{ua} > {ub}",
        "sf != of": f"{sa} < {sb}",
        "sf == of": f"{sa} >= {sb}",
        "zf || (sf != of)": f"{sa} <= {sb}",
        "!zf && (sf == of)": f"{sa} > {sb}",
    }
    return mapping.get(c)


def _fuse_test_condition(expr: str, bits: int, cond: str) -> str | None:
    """Fuse ``set_flags_logic(st, expr, bits)`` + ``if (cond)`` into clean C++."""
    c = strip_outer_parens(cond)
    e = strip_outer_parens(expr)
    # Simplify (X) & (X) -> X
    m_self = re.match(r"^\((.+)\)\s*&\s*\(\1\)$", e)
    if m_self:
        val = strip_outer_parens(m_self.group(1))
    else:
        val = e

    if bits == 8:
        uval = f"static_cast<std::uint8_t>({val})"
        sval = f"static_cast<std::int8_t>({val})"
    elif bits == 16:
        uval = f"static_cast<std::uint16_t>({val})"
        sval = f"static_cast<std::int16_t>({val})"
    elif bits == 32:
        uval = val
        sval = f"static_cast<std::int32_t>({val})"
    else:
        return None

    if c == "zf":
        return f"({uval}) == 0u" if " " in uval else f"{uval} == 0u"
    if c == "!zf":
        return f"({uval}) != 0u" if " " in uval else f"{uval} != 0u"
    if c == "sf":
        return f"{sval} < 0"
    if c == "!sf":
        return f"{sval} >= 0"
    if c == "zf || (sf != of)":
        return f"{sval} <= 0"
    if c == "!zf && (sf == of)":
        return f"{sval} > 0"
    return None


def fuse_cmp_jcc(stmts: list[str], stats: FunctionStats) -> list[str]:
    """Fuse ``cmp``/``test`` + ``if (flag) goto L;`` when flags are dead after the branch."""
    blocks, live_after = compute_liveness(stmts, raised_mode=True)
    new_stmts: list[str] = []

    for bid, b in enumerate(blocks):
        if b.label is not None:
            new_stmts.append(f"{b.label}:")
        n = len(b.stmts)
        skip: set[int] = set()
        rewrites: dict[int, str] = {}

        for i in range(n):
            if i in skip:
                continue
            s = b.stmts[i]
            code = s.split("/*", 1)[0].strip()

            # Check if statement i is a pure cmp or test
            cmp_args = None
            test_args = None
            if code.startswith("(void)alu_sub("):
                a = parse_call_expr(code[len("(void)") :].rstrip(";"), "alu_sub")
                if a is not None and len(a) == 5 and a[4].strip() == "false":
                    bits = parse_u32_literal(a[3])
                    if bits in (8, 16, 32):
                        cmp_args = (strip_outer_parens(a[1]), strip_outer_parens(a[2]), bits)
            elif code.startswith("set_flags_logic("):
                a = parse_call_expr(code.rstrip(";"), "set_flags_logic")
                if a is not None and len(a) == 3:
                    bits = parse_u32_literal(a[2])
                    if bits in (8, 16, 32):
                        test_args = (strip_outer_parens(a[1]), bits)

            if cmp_args is None and test_args is None:
                continue

            # Look ahead within the same basic block for a flag-reading `if (...) goto L;`
            # provided no intervening stmt modifies flags or any operand var (or memory if operand reads memory)
            op_text = (cmp_args[0] + " " + cmp_args[1]) if cmp_args else test_args[0]
            op_vars = _extract_vars(op_text, raised_mode=True)
            op_reads_mem = "ops->read_" in op_text or "read_u64(" in op_text

            for j in range(i + 1, n):
                sj = b.stmts[j].split("/*", 1)[0].strip()
                im = _IF_GOTO_RE.match(sj)
                if im:
                    # Only fuse if flags are dead AFTER statement j!
                    if not (live_after[bid][j] & FLAG_SET):
                        cond_str = im.group(1)
                        lbl = im.group(2)
                        if cmp_args is not None:
                            fused = _fuse_cmp_condition(cmp_args[0], cmp_args[1], cmp_args[2], cond_str)
                        else:
                            fused = _fuse_test_condition(test_args[0], test_args[1], cond_str)
                        if fused is not None:
                            skip.add(i)
                            rewrites[j] = f"if ({fused}) goto {lbl};"
                            stats.cmp_jcc_fused += 1
                            stats.dead_flag_stmts_eliminated += 1
                    break
                # Check if intervening stmt sj clobbers flags or op_vars or memory
                u_j, d_j, _ = _stmt_use_def(sj, raised_mode=True)
                if (d_j & FLAG_SET) or (d_j & op_vars) or (u_j & FLAG_SET):
                    break
                if op_reads_mem and ("ops->write_" in sj or "write_u64(" in sj or "ops->call_fn(" in sj):
                    break

        for i in range(n):
            if i in skip:
                continue
            new_stmts.append(rewrites.get(i, b.stmts[i]))

    return new_stmts


def rewrite_remaining_flag_calls_for_raised(stmts: list[str]) -> tuple[list[str], bool]:
    """Replace any surviving ``alu_*(st, ...)`` / ``set_flags_*(st, ...)`` in raised functions
    with ``CfgCpuState``-free ``CpuFlags fl{};`` helpers.

    Returns ``(new_stmts, uses_cpu_flags)``.
    """
    uses_fl = False
    out: list[str] = []

    flag_fns = (
        ("set_flags_logic", "fl_set_logic"),
        ("set_flags_fcom", "fl_set_fcom"),
        ("alu_add", "fl_add"),
        ("alu_sub", "fl_sub"),
        ("alu_inc", "fl_inc"),
        ("alu_dec", "fl_dec"),
        ("alu_shl", "fl_shl"),
        ("alu_shr", "fl_shr"),
        ("alu_sar", "fl_sar"),
    )

    for s in stmts:
        cur = s
        for old_fn, new_fn in flag_fns:
            if f"{old_fn}(st," in cur:
                cur = cur.replace(f"{old_fn}(st,", f"{new_fn}(fl,")
                uses_fl = True
        # Check if bare flag names cf/zf/sf/of/pf appear in code (outside comments)
        code, *comment_parts = cur.split("/*", 1)
        if re.search(r"\b(cf|zf|sf|of|pf)\b", code):
            uses_fl = True
            code = re.sub(r"\b(cf|zf|sf|of|pf)\b", r"fl.\1", code)
            cur = f"{code}/*{comment_parts[0]}" if comment_parts else code
        out.append(cur)

    return out, uses_fl


# ---------------------------------------------------------------------------
# Copy Propagation & Control-Flow Cleanup (for Raised Functions)
# ---------------------------------------------------------------------------


def _is_simple_atom(expr: str) -> bool:
    """True if expr is a single identifier or numeric literal (safe to duplicate)."""
    s = strip_outer_parens(expr)
    return bool(re.match(r"^(?:[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F]+u?|\d+u?)$", s))


def propagate_copies_and_cleanup(
    stmts: list[str], param_names: list[str], stats: FunctionStats
) -> list[str]:
    """Propagate initial register values, trivial copies, and collapse ``goto L_exit;``."""
    # Step 0: Collapse `goto L_exit;` -> `return <exit_ret_expr>;` first so entry-block
    # propagation can fold `eax = this_va; return eax;` -> `return this_va;`!
    exit_ret_expr: str | None = None
    for idx, s in enumerate(stmts):
        if s.strip() == "L_exit:" and idx + 1 < len(stmts):
            rm = _RETURN_RE.match(stmts[idx + 1].strip())
            if rm and idx + 2 == len(stmts):
                exit_ret_expr = rm.group(1).strip()
            break

    cur: list[str] = []
    if exit_ret_expr is not None:
        for s in stmts:
            if s.strip() == "goto L_exit;":
                cur.append(f"return {exit_ret_expr};")
            else:
                cur.append(s)
    else:
        cur = list(stmts)

    # Step 1: Propagate known entry-block initial values (ecx = this_va, eax/edx/ebx/esi/edi/ebp = 0u)
    # and trivial atom copies before the first label!
    init_vals: dict[str, str] = {
        "eax": "0u",
        "ecx": "this_va",
        "edx": "0u",
        "ebx": "0u",
        "esi": "0u",
        "edi": "0u",
        "ebp": "0u",
    }
    out1: list[str] = []
    in_entry = True
    for s in cur:
        code, *cparts = s.split("/*", 1)
        code = code.strip()
        comment = f" /*{cparts[0]}" if cparts else ""
        if _LABEL_RE.match(code) or code.startswith(("while (", "} else", "else {", "switch (", "case ", "default:")) or (code.startswith("if (") and code.endswith("{") and not _IF_CMOV_RE.match(code)):
            in_entry = False
            out1.append(s)
            continue
        if in_entry and init_vals:
            m_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$", code)
            if m_assign:
                lhs, rhs = m_assign.group(1), m_assign.group(2)
                new_rhs = _subst_vars(rhs, init_vals)
                if new_rhs != rhs:
                    stats.copies_propagated += 1
                init_vals.pop(lhs, None)
                for k in list(init_vals):
                    if re.search(rf"\b{re.escape(lhs)}\b", init_vals[k]):
                        init_vals.pop(k, None)
                if _is_simple_atom(new_rhs) and new_rhs != lhs and lhs not in param_names:
                    init_vals[lhs] = strip_outer_parens(new_rhs)
                out1.append(f"{lhs} = {strip_outer_parens(new_rhs)};{comment}")
                continue
            if not code.startswith(("switch (", "{")):
                new_code = _subst_vars(code, init_vals)
                if new_code != code:
                    stats.copies_propagated += 1
                code = new_code
            _, defs, _ = _stmt_use_def(code, raised_mode=True)
            # Also invalidate any variable assigned inside compound blocks (imul/mul/div/cmov/lahf)
            assigned = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:[+\-*/&|^]?=)(?!=)", code))
            for d in defs | assigned:
                init_vals.pop(d, None)
                for k in list(init_vals):
                    if re.search(rf"\b{re.escape(d)}\b", init_vals[k]):
                        init_vals.pop(k, None)
            out1.append(f"{code}{comment}")
            if _GOTO_RE.match(code) or _RETURN_RE.match(code) or code.startswith("switch ("):
                in_entry = False
            continue
        out1.append(s)

    # Step 2: Re-run dead-state elimination because propagating `ecx -> this_va` or `eax = this_va`
    # may have made copies dead!
    out3 = eliminate_dead_state(out1, raised_mode=True, stats=stats)

    # Step 4: Collapse `tmp = <expr>; return tmp;` -> `return <expr>;`
    out4: list[str] = []
    i = 0
    while i < len(out3):
        if i + 1 < len(out3):
            c1 = out3[i].split("/*", 1)[0].strip()
            c2 = out3[i + 1].split("/*", 1)[0].strip()
            m1 = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$", c1)
            m2 = _RETURN_RE.match(c2)
            if m1 and m2 and m1.group(1) == m2.group(1).strip():
                comment1 = f" /*{out3[i].split('/*', 1)[1]}" if "/*" in out3[i] else ""
                out4.append(f"return {strip_outer_parens(m1.group(2))};{comment1}")
                stats.copies_propagated += 1
                i += 2
                continue
        out4.append(out3[i])
        i += 1

    # Step 5: Remove unreachable trailing `L_exit: return ...;` if L_exit is unreferenced
    # and the immediately preceding statement is an unconditional `return` or `goto`.
    ref_labels: set[str] = set()
    for s in out4:
        for m in re.finditer(r"\bgoto\s+(L_[A-Za-z0-9_]+)\s*;", s):
            ref_labels.add(m.group(1))

    out5: list[str] = []
    i = 0
    while i < len(out4):
        lm = _LABEL_RE.match(out4[i].strip())
        if lm:
            lbl = lm.group(1)
            if lbl not in ref_labels:
                # If unreachable (previous stmt is return/goto) and next is `return ...;` at end of func, drop both
                if (
                    lbl == "L_exit"
                    and out5
                    and (_RETURN_RE.match(out5[-1].split("/*", 1)[0].strip()) or _GOTO_RE.match(out5[-1].strip()))
                    and i + 2 == len(out4)
                    and _RETURN_RE.match(out4[i + 1].strip())
                ):
                    break
                # Otherwise just drop the unused label
                i += 1
                continue
        out5.append(out4[i])
        i += 1

    return out5


def _subst_vars(expr: str, mapping: dict[str, str]) -> str:
    if not mapping:
        return expr
    # Avoid replacing inside comments or member access (.foo or ->foo)
    def _rep(m: re.Match[str]) -> str:
        start = m.start()
        if start > 0 and expr[start - 1] in (".", ">"):
            return m.group(0)
        word = m.group(0)
        return mapping.get(word, word)
    return _IDENT_RE.sub(_rep, expr)


# ---------------------------------------------------------------------------
# Function Raising Entry Point
# ---------------------------------------------------------------------------


def _find_fallback_uninit_stack_reads(stmts: list[str]) -> tuple[set[int], set[int]]:
    """Approximate ``(uninit_neg_reads, written_neg_slots)`` for a fallback function.

    Used only for shared-``ops``-stack translation units (where ``CfgCpuState`` has
    no isolated ``frame[kFrameSize]`` array and fallback functions share
    ``g_state.stack_frame`` across calls) so that any raised function immediately
    preceding a fallback function that reads an uninitialized negative stack slot
    preserves exact shared-stack parity with Unicorn.
    """
    blocks = build_cfg(stmts)
    if not blocks:
        return set(), set()

    in_esp: dict[int, int | None] = {0: 0}
    in_ebp: dict[int, int | None] = {0: None}
    worklist: list[int] = [0]
    written_any: set[int] = set()
    read_before_write: set[int] = set()

    # Single-pass topological/BFS approximation tracking per-block definite writes
    in_written: dict[int, set[int]] = {0: set()}

    while worklist:
        bid = worklist.pop(0)
        b = blocks[bid]
        esp_d = in_esp[bid]
        ebp_d = in_ebp[bid]
        cur_written = set(in_written[bid])

        for s in b.stmts:
            if (
                s.startswith("CfgCpuState ")
                or s.startswith("init_cpu_state(")
                or s == "(void)ops;"
                or "kStackTopVa" in s
            ):
                continue
            p_args = parse_call_expr(s.rstrip(";"), "push32")
            if p_args is not None and len(p_args) == 3:
                if esp_d is not None:
                    esp_d -= 4
                    cur_written.add(esp_d)
                    written_any.add(esp_d)
                continue
            m_pop = re.match(
                r"^st\.(eax|ecx|edx|ebx|esi|edi|ebp|esp)\s*=\s*\(?pop32\(st,\s*ops\)\)?;$",
                s,
            )
            if m_pop:
                if esp_d is not None:
                    if esp_d < 0 and esp_d not in cur_written:
                        read_before_write.add(esp_d)
                    esp_d += 4
                if m_pop.group(1) == "ebp":
                    ebp_d = None
                elif m_pop.group(1) == "esp":
                    esp_d = None
                continue
            m_adj = re.match(r"^st\.esp\s*([+-])=\s*([^;]+);$", s)
            if m_adj:
                val = parse_u32_literal(m_adj.group(2))
                if val is not None and esp_d is not None:
                    esp_d += val if m_adj.group(1) == "+" else -val
                else:
                    esp_d = None
                continue
            m_as = re.match(r"^st\.esp\s*=\s*(.+);$", s)
            if m_as:
                rhs = strip_outer_parens(m_as.group(1))
                if rhs == "st.ebp":
                    esp_d = ebp_d
                else:
                    updated = False
                    for fn_n, sgn in (("alu_add", 1), ("alu_sub", -1)):
                        a = parse_call_expr(rhs, fn_n)
                        if a is not None and len(a) == 5 and strip_outer_parens(a[1]) == "st.esp":
                            c = parse_u32_literal(a[2])
                            if c is not None and esp_d is not None:
                                esp_d += sgn * c
                                updated = True
                                break
                    if not updated:
                        esp_d = None
                continue
            if re.match(r"^st\.ebp\s*=\s*\(?st\.esp\)?;$", s):
                ebp_d = esp_d
                continue
            if re.match(r"^st\.ebp\s*=", s):
                ebp_d = None

            if esp_d is not None or ebp_d is not None:
                for fn_p in ("mem_r8", "mem_r16", "mem_r32", "mem_r64"):
                    def _cr(args):
                        if len(args) == 3:
                            is_s, off = _eval_stack_addr_expr(args[2], esp_d, ebp_d)
                            if is_s and off is not None and off < 0 and off not in cur_written:
                                read_before_write.add(off)
                        return None
                    replace_call_exprs(s, fn_p, _cr)
                for fn_p in ("mem_w8", "mem_w16", "mem_w32", "mem_w64"):
                    def _cw(args):
                        if len(args) == 4:
                            is_s, off = _eval_stack_addr_expr(args[2], esp_d, ebp_d)
                            if is_s and off is not None:
                                cur_written.add(off)
                                written_any.add(off)
                        return None
                    replace_call_exprs(s, fn_p, _cw)

        for succ in b.succs:
            if succ not in in_esp:
                in_esp[succ] = esp_d
                in_ebp[succ] = ebp_d
                in_written[succ] = set(cur_written)
                worklist.append(succ)
            else:
                # Intersect definite writes at join points
                new_w = in_written[succ] & cur_written
                if new_w != in_written[succ]:
                    in_written[succ] = new_w
                    worklist.append(succ)

    return read_before_write, written_any


def raise_function(
    fn: ParsedFunction,
    callee_sigs: dict[str, dict[str, Any]],
    struct_hints: dict[str, dict[int, str]],
    symbol_names: dict[str, str],
    force_fallback_reason: str | None = None,
) -> tuple[str, FunctionStats, bool, bool]:
    """Transform a single CFG function.

    Returns ``(emitted_cpp_text, stats, uses_cpu_flags_helper, uses_x87_stack_helper)``.
    """
    stats = FunctionStats(
        name=fn.name,
        va=fn.va_hex,
        raised=False,
        lines_before=fn.raw_line_count,
        symbol_name=symbol_names.get(fn.va_hex) if fn.va_hex else None,
    )
    param_names = [p[1] for p in fn.params]
    stmts = group_switch_lines(fn.body_lines)

    if force_fallback_reason is not None:
        analysis = StackAnalysis(eligible=False, fallback_reason=force_fallback_reason)
    else:
        analysis = analyze_stack_and_eligibility(stmts, param_names)

    if not analysis.eligible:
        # Graceful hybrid fallback: keep CfgCpuState, but STILL apply dead-flag elimination!
        stats.raised = False
        stats.fallback_reason = analysis.fallback_reason
        opt_stmts = eliminate_dead_state(stmts, raised_mode=False, stats=stats)
        rendered = _format_function(
            fn=fn,
            stmts=opt_stmts,
            decls=[],
            unused_params=[],
            symbol_name=stats.symbol_name,
            raised=False,
            fallback_reason=stats.fallback_reason,
        )
        stats.lines_after = len(rendered.splitlines())
        return rendered, stats, False, False

    # Full SSA-Raising path (NO CfgCpuState!)
    stats.raised = True
    promoted_stmts, slot_decls = promote_stack_and_mem(
        stmts=stmts,
        analysis=analysis,
        param_names=param_names,
        callee_sigs=callee_sigs,
        struct_hints=struct_hints,
        func_va=fn.va_hex,
        stats=stats,
    )
    live_stmts = eliminate_dead_state(promoted_stmts, raised_mode=True, stats=stats)
    fused_stmts = fuse_cmp_jcc(live_stmts, stats=stats)
    clean_stmts = propagate_copies_and_cleanup(fused_stmts, param_names, stats=stats)
    final_stmts, uses_fl = rewrite_remaining_flag_calls_for_raised(clean_stmts)

    # Determine which local variables and parameters are actually referenced in final_stmts
    all_code = "\n".join(s.split("/*", 1)[0] for s in final_stmts)
    used_idents = set(_IDENT_RE.findall(all_code))
    uses_x87 = ("x87_" in all_code) or ("fpu." in all_code)

    decls: list[str] = []
    if uses_fl:
        decls.append("CpuFlags fl{};")
    if uses_x87:
        decls.append("X87Stack fpu; init_x87_stack(fpu);")
    if "step_budget" in used_idents:
        decls.append("std::uint32_t step_budget = 0u;")

    # GP registers used as locals
    for reg in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"):
        if reg in used_idents:
            init = "this_va" if reg == "ecx" else "0u"
            decls.append(f"std::uint32_t {reg} = {init};")

    # Scalar XMM float locals
    for k in sorted(analysis.scalar_xmm_regs):
        xname = f"xmm{k}"
        if xname in used_idents:
            decls.append(f"float {xname} = 0.0f;")

    # Promoted stack slots
    for vname in sorted(slot_decls):
        if vname in used_idents:
            vtype = slot_decls[vname]
            init = "0.0f" if vtype == "float" else "0u"
            decls.append(f"{vtype} {vname} = {init};")

    # Unused parameters (for MSVC /W4 /WX C4100)
    # Note: this_va might be referenced in `std::uint32_t ecx = this_va;` inside decls!
    decl_idents = set(_IDENT_RE.findall("\n".join(decls)))
    all_used = used_idents | decl_idents
    unused_params = [pname for _, pname in fn.params if pname not in all_used]

    rendered = _format_function(
        fn=fn,
        stmts=final_stmts,
        decls=decls,
        unused_params=unused_params,
        symbol_name=stats.symbol_name,
        raised=True,
        fallback_reason=None,
    )
    stats.lines_after = len(rendered.splitlines())
    return rendered, stats, uses_fl, uses_x87


def _format_function(
    fn: ParsedFunction,
    stmts: list[str],
    decls: list[str],
    unused_params: list[str],
    symbol_name: str | None,
    raised: bool,
    fallback_reason: str | None,
) -> str:
    lines: list[str] = []
    if symbol_name:
        lines.append(f"// @symbol {symbol_name}")
    if not raised and fallback_reason:
        lines.append(f"// @cfg-fallback {fallback_reason}")
    lines.append(f"{fn.signature} {{")
    for p in unused_params:
        lines.append(f"    (void){p};")
    for d in decls:
        lines.append(f"    {d}")
    for s in stmts:
        if _LABEL_RE.match(s.strip()):
            lines.append(s.strip())
        elif s.startswith("switch (") and "\n" in s:
            sw_lines = s.splitlines()
            lines.append(f"    {sw_lines[0]}")
            for sub in sw_lines[1:-1]:
                lines.append(f"        {sub}")
            lines.append(f"    {sw_lines[-1]}")
        else:
            lines.append(f"    {s}")
    lines.append("}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Lightweight CfgCpuState-Free Runtime Helpers
# ---------------------------------------------------------------------------


def build_raised_helpers(
    ops_type: str, include_cpu_flags: bool, include_x87_stack: bool = False
) -> str:
    """Emit minimal [[maybe_unused]] CfgCpuState-free helpers for raised functions."""
    parts = [
        f"[[maybe_unused]] inline std::uint64_t read_u64(const {ops_type}* ops, std::uint32_t addr) {{",
        "    std::uint64_t lo = ops->read_u32(addr);",
        "    std::uint64_t hi = ops->read_u32(addr + 4u);",
        "    return lo | (hi << 32);",
        "}",
        "",
        f"[[maybe_unused]] inline void write_u64(const {ops_type}* ops, std::uint32_t addr, std::uint64_t val) {{",
        "    ops->write_u32(addr, static_cast<std::uint32_t>(val & 0xFFFFFFFFu));",
        "    ops->write_u32(addr + 4u, static_cast<std::uint32_t>(val >> 32));",
        "}",
        "",
        "[[maybe_unused]] inline std::uint32_t shl32(std::uint32_t a, std::uint32_t cnt) {",
        "    cnt &= 31u;",
        "    return (cnt == 0u) ? a : (a << cnt);",
        "}",
        "",
        "[[maybe_unused]] inline std::uint32_t shr32(std::uint32_t a, std::uint32_t cnt) {",
        "    cnt &= 31u;",
        "    return (cnt == 0u) ? a : (a >> cnt);",
        "}",
        "",
        "[[maybe_unused]] inline std::uint32_t sar32(std::uint32_t a, std::uint32_t cnt) {",
        "    cnt &= 31u;",
        "    return (cnt == 0u) ? a : static_cast<std::uint32_t>(static_cast<std::int32_t>(a) >> cnt);",
        "}",
    ]
    if include_cpu_flags:
        parts.extend(
            [
                "",
                "struct CpuFlags {",
                "    bool cf = false;",
                "    bool zf = false;",
                "    bool sf = false;",
                "    bool of = false;",
                "    bool pf = false;",
                "};",
                "",
                "[[maybe_unused]] inline void fl_set_logic(CpuFlags& fl, std::uint32_t res, std::uint32_t bits) {",
                "    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);",
                "    std::uint32_t sign = 1u << (bits - 1u);",
                "    res &= mask;",
                "    fl.cf = false;",
                "    fl.of = false;",
                "    fl.zf = (res == 0u);",
                "    fl.sf = ((res & sign) != 0u);",
                "    fl.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_add(CpuFlags& fl, std::uint32_t a, std::uint32_t b, std::uint32_t bits, bool with_cf = false) {",
                "    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);",
                "    std::uint32_t sign = 1u << (bits - 1u);",
                "    std::uint64_t ua = a & mask;",
                "    std::uint64_t ub = b & mask;",
                "    std::uint64_t c = (with_cf && fl.cf) ? 1ull : 0ull;",
                "    std::uint64_t sum = ua + ub + c;",
                "    std::uint32_t res = static_cast<std::uint32_t>(sum) & mask;",
                "    fl.cf = (sum > mask);",
                "    fl.zf = (res == 0u);",
                "    fl.sf = ((res & sign) != 0u);",
                "    fl.of = (((~(static_cast<std::uint32_t>(ua) ^ static_cast<std::uint32_t>(ub))) & (static_cast<std::uint32_t>(ua) ^ res) & sign) != 0u);",
                "    fl.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_sub(CpuFlags& fl, std::uint32_t a, std::uint32_t b, std::uint32_t bits, bool with_cf = false) {",
                "    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);",
                "    std::uint32_t sign = 1u << (bits - 1u);",
                "    std::uint64_t ua = a & mask;",
                "    std::uint64_t ub = b & mask;",
                "    std::uint64_t c = (with_cf && fl.cf) ? 1ull : 0ull;",
                "    std::uint64_t diff = ua - ub - c;",
                "    std::uint32_t res = static_cast<std::uint32_t>(diff) & mask;",
                "    fl.cf = (ua < ub + c);",
                "    fl.zf = (res == 0u);",
                "    fl.sf = ((res & sign) != 0u);",
                "    fl.of = (((static_cast<std::uint32_t>(ua) ^ static_cast<std::uint32_t>(ub)) & (static_cast<std::uint32_t>(ua) ^ res) & sign) != 0u);",
                "    fl.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_inc(CpuFlags& fl, std::uint32_t a, std::uint32_t bits) {",
                "    bool saved_cf = fl.cf;",
                "    std::uint32_t res = fl_add(fl, a, 1u, bits, false);",
                "    fl.cf = saved_cf;",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_dec(CpuFlags& fl, std::uint32_t a, std::uint32_t bits) {",
                "    bool saved_cf = fl.cf;",
                "    std::uint32_t res = fl_sub(fl, a, 1u, bits, false);",
                "    fl.cf = saved_cf;",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_shl(CpuFlags& fl, std::uint32_t a, std::uint32_t cnt, std::uint32_t bits) {",
                "    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);",
                "    std::uint32_t sign = 1u << (bits - 1u);",
                "    cnt &= 31u;",
                "    a &= mask;",
                "    if (cnt == 0u) return a;",
                "    std::uint32_t res = (cnt >= bits) ? 0u : ((a << cnt) & mask);",
                "    fl.cf = (cnt <= bits) ? (((a >> (bits - cnt)) & 1u) != 0u) : false;",
                "    fl.zf = (res == 0u);",
                "    fl.sf = ((res & sign) != 0u);",
                "    if (cnt == 1u) fl.of = ((((res & sign) != 0u) != fl.cf));",
                "    fl.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_shr(CpuFlags& fl, std::uint32_t a, std::uint32_t cnt, std::uint32_t bits) {",
                "    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);",
                "    std::uint32_t sign = 1u << (bits - 1u);",
                "    cnt &= 31u;",
                "    a &= mask;",
                "    if (cnt == 0u) return a;",
                "    std::uint32_t res = (cnt >= bits) ? 0u : (a >> cnt);",
                "    fl.cf = (cnt <= bits) ? (((a >> (cnt - 1u)) & 1u) != 0u) : false;",
                "    fl.zf = (res == 0u);",
                "    fl.sf = ((res & sign) != 0u);",
                "    if (cnt == 1u) fl.of = ((a & sign) != 0u);",
                "    fl.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline std::uint32_t fl_sar(CpuFlags& fl, std::uint32_t a, std::uint32_t cnt, std::uint32_t bits) {",
                "    std::uint32_t mask = (bits == 32u) ? 0xFFFFFFFFu : ((1u << bits) - 1u);",
                "    std::uint32_t sign = 1u << (bits - 1u);",
                "    cnt &= 31u;",
                "    a &= mask;",
                "    if (cnt == 0u) return a;",
                "    std::int32_t sa = static_cast<std::int32_t>(a << (32u - bits)) >> (32u - bits);",
                "    std::uint32_t res = static_cast<std::uint32_t>(sa >> ((cnt >= 31u) ? 31u : cnt)) & mask;",
                "    fl.cf = (cnt <= bits) ? (((a >> (cnt - 1u)) & 1u) != 0u) : ((a & sign) != 0u);",
                "    fl.zf = (res == 0u);",
                "    fl.sf = ((res & sign) != 0u);",
                "    if (cnt == 1u) fl.of = false;",
                "    fl.pf = parity8(static_cast<std::uint8_t>(res & 0xFFu));",
                "    return res;",
                "}",
                "",
                "[[maybe_unused]] inline void fl_set_fcom(CpuFlags& fl, double a, double b) {",
                "    fl.of = false;",
                "    fl.sf = false;",
                "    if ((a != a) || (b != b)) { fl.zf = true; fl.cf = true; fl.pf = true; }",
                "    else if (a == b) { fl.zf = true; fl.cf = false; fl.pf = false; }",
                "    else if (a < b) { fl.zf = false; fl.cf = true; fl.pf = false; }",
                "    else { fl.zf = false; fl.cf = false; fl.pf = false; }",
                "}",
            ]
        )
    if include_x87_stack:
        parts.extend(
            [
                "",
                "struct X87Stack {",
                "    double st[8];",
                "    int top;",
                "    std::uint16_t cw;",
                "};",
                "",
                "[[maybe_unused]] inline void init_x87_stack(X87Stack& fpu) {",
                "    volatile double* p = fpu.st;",
                "    for (int i = 0; i < 8; ++i) {",
                "        p[i] = 0.0;",
                "    }",
                "    fpu.top = 0;",
                "    fpu.cw = 0x027Fu;",
                "}",
                "",
                "[[maybe_unused]] inline void x87_push(X87Stack& fpu, double v) {",
                "    fpu.top = (fpu.top - 1) & 7;",
                "    fpu.st[fpu.top] = v;",
                "}",
                "",
                "[[maybe_unused]] inline double x87_pop(X87Stack& fpu) {",
                "    double v = fpu.st[fpu.top];",
                "    fpu.top = (fpu.top + 1) & 7;",
                "    return v;",
                "}",
                "",
                "[[maybe_unused]] inline double& x87_reg(X87Stack& fpu, int idx) {",
                "    return fpu.st[(fpu.top + idx) & 7];",
                "}",
            ]
        )
    return "\n".join(parts)


def build_minimal_preamble(
    original_preamble: str,
    ops_type: str,
    include_cpu_flags: bool,
    include_x87_stack: bool = False,
) -> str:
    """When ZERO functions need CfgCpuState fallback, emit a clean CfgCpuState-free preamble."""
    # Extract #include lines and namespace opening
    includes = [l for l in original_preamble.splitlines() if l.strip().startswith("#include")]
    has_emmintrin = any("<emmintrin.h>" in l for l in includes)
    lines = list(includes)
    lines.extend(
        [
            "",
            "namespace win2win::recovered {",
            "",
            "namespace {",
            "",
            "[[maybe_unused]] constexpr std::uint32_t kRetSentinelVa = 0x20001000u;",
            "[[maybe_unused]] constexpr std::uint32_t kStepBudgetMax = 4096u;",
            "",
            "[[maybe_unused]] inline bool parity8(std::uint8_t v) {",
            "    v ^= static_cast<std::uint8_t>(v >> 4);",
            "    v ^= static_cast<std::uint8_t>(v >> 2);",
            "    v ^= static_cast<std::uint8_t>(v >> 1);",
            "    return (v & 1u) == 0u;",
            "}",
            "",
            "[[maybe_unused]] inline float u32_to_f32(std::uint32_t u) {",
            "    union { std::uint32_t i; float f; } cvt;",
            "    cvt.i = u;",
            "    return cvt.f;",
            "}",
            "",
            "[[maybe_unused]] inline std::uint32_t f32_to_u32(float f) {",
            "    union { std::uint32_t i; float f; } cvt;",
            "    cvt.f = f;",
            "    return cvt.i;",
            "}",
            "",
            "[[maybe_unused]] inline double u64_to_f64(std::uint64_t u) {",
            "    union { std::uint64_t i; double d; } cvt;",
            "    cvt.i = u;",
            "    return cvt.d;",
            "}",
            "",
            "[[maybe_unused]] inline std::uint64_t f64_to_u64(double d) {",
            "    union { std::uint64_t i; double d; } cvt;",
            "    cvt.d = d;",
            "    return cvt.i;",
            "}",
        ]
    )
    if has_emmintrin:
        lines.extend(
            [
                "",
                "[[maybe_unused]] inline float hw_sqrtf(float x) {",
                "    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x)));",
                "}",
                "",
                "[[maybe_unused]] inline double hw_sqrtd(double x) {",
                "    return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(x)));",
                "}",
                "",
                "[[maybe_unused]] inline std::int32_t hw_round_f32_to_i32(float x) {",
                "    return _mm_cvtss_si32(_mm_set_ss(x));",
                "}",
                "",
                "[[maybe_unused]] inline std::int32_t hw_round_f64_to_i32(double x) {",
                "    return _mm_cvtsd_si32(_mm_set_sd(x));",
                "}",
            ]
        )
    lines.extend(
        [
            "",
            build_raised_helpers(ops_type, include_cpu_flags, include_x87_stack),
            "",
            "} // namespace",
            "",
            'extern "C" {',
        ]
    )
    return "\n".join(lines)


def inject_helpers_into_preamble(
    original_preamble: str,
    ops_type: str,
    include_cpu_flags: bool,
    include_x87_stack: bool = False,
) -> str:
    """When some functions keep CfgCpuState fallback, inject raised helpers before `} // namespace`."""
    marker = "} // namespace"
    idx = original_preamble.rfind(marker)
    helpers = build_raised_helpers(ops_type, include_cpu_flags, include_x87_stack)
    if idx < 0:
        return original_preamble + "\n" + helpers
    return original_preamble[:idx] + "\n" + helpers + "\n\n" + original_preamble[idx:]


# ---------------------------------------------------------------------------
# Profile-Level Pipeline
# ---------------------------------------------------------------------------


def raise_cpp_source(
    src: str,
    callee_sigs: dict[str, dict[str, Any]] | None = None,
    struct_hints: dict[str, dict[int, str]] | None = None,
    symbol_names: dict[str, str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Raise an entire CFG ``.cpp`` source string and return ``(raised_cpp, report_dict)``."""
    callee_sigs = callee_sigs or {}
    struct_hints = struct_hints or {}
    symbol_names = symbol_names or {}

    preamble, functions, epilogue, ops_type = parse_cpp_file(src)
    rendered_funcs: list[str] = []
    func_stats: list[FunctionStats] = []
    any_fallback = False
    any_uses_fl = False
    any_uses_x87 = False

    # In shared-ops-stack shards (where CfgCpuState has no isolated `frame[kFrameSize]`),
    # fallback functions share `g_state.stack_frame` across sequential calls. If a fallback
    # function reads an uninitialized negative stack slot, keep the exact preceding writer(s)
    # for those offsets on `g_state.stack_frame` so Unicorn parity remains 100% bit-exact.
    forced_fallbacks: set[int] = set()
    shared_ops_stack = "frame[kFrameSize]" not in preamble
    if shared_ops_stack and functions:
        pre_stmts = [group_switch_lines(fn.body_lines) for fn in functions]
        pre_analyses = [
            analyze_stack_and_eligibility(st_list, [p[1] for p in fn.params])
            for fn, st_list in zip(functions, pre_stmts)
        ]
        fb_written_cache: dict[int, set[int]] = {}
        for j, an in enumerate(pre_analyses):
            if an.eligible:
                continue
            uninit_reads, fb_w = _find_fallback_uninit_stack_reads(pre_stmts[j])
            fb_written_cache[j] = fb_w
            if not uninit_reads:
                continue
            remaining = set(uninit_reads)
            for i in range(j - 1, -1, -1):
                if not remaining:
                    break
                an_i = pre_analyses[i]
                if not an_i.eligible:
                    w_i = fb_written_cache.get(i)
                    if w_i is None:
                        _, w_i = _find_fallback_uninit_stack_reads(pre_stmts[i])
                        fb_written_cache[i] = w_i
                    remaining -= w_i
                else:
                    hit = an_i.written_slots & remaining
                    if hit:
                        forced_fallbacks.add(i)
                        remaining -= hit

    for idx, fn in enumerate(functions):
        force_reason = "shared_stack_uninit_barrier" if idx in forced_fallbacks else None
        code, st, uses_fl, uses_x87 = raise_function(
            fn,
            callee_sigs,
            struct_hints,
            symbol_names,
            force_fallback_reason=force_reason,
        )
        rendered_funcs.append(code)
        func_stats.append(st)
        if not st.raised:
            any_fallback = True
        if uses_fl:
            any_uses_fl = True
        if uses_x87:
            any_uses_x87 = True

    if any_fallback:
        final_preamble = inject_helpers_into_preamble(
            preamble, ops_type, any_uses_fl, any_uses_x87
        )
    else:
        final_preamble = build_minimal_preamble(
            preamble, ops_type, any_uses_fl, any_uses_x87
        )

    raised_cpp = final_preamble + "\n\n" + "\n\n".join(rendered_funcs) + "\n\n" + epilogue + "\n"

    total = len(func_stats)
    raised_count = sum(1 for f in func_stats if f.raised)
    fallback_count = total - raised_count
    fallback_reasons: dict[str, int] = {}
    for f in func_stats:
        if not f.raised and f.fallback_reason:
            fallback_reasons[f.fallback_reason] = fallback_reasons.get(f.fallback_reason, 0) + 1

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "total_functions": total,
        "raised_functions": raised_count,
        "fallback_functions": fallback_count,
        "raised_pct": round((100.0 * raised_count / total), 2) if total else 0.0,
        "cfg_cpu_state_eliminated_completely": not any_fallback,
        "fallback_reasons": fallback_reasons,
        "dead_flag_stmts_eliminated": sum(f.dead_flag_stmts_eliminated for f in func_stats),
        "dead_reg_stmts_eliminated": sum(f.dead_reg_stmts_eliminated for f in func_stats),
        "alu_calls_lowered": sum(f.alu_calls_lowered for f in func_stats),
        "cmp_jcc_fused": sum(f.cmp_jcc_fused for f in func_stats),
        "stack_slots_promoted": sum(f.stack_slots_promoted for f in func_stats),
        "copies_propagated": sum(f.copies_propagated for f in func_stats),
        "lines_before": len(src.splitlines()),
        "lines_after": len(raised_cpp.splitlines()),
        "func_lines_before": sum(f.lines_before for f in func_stats),
        "func_lines_after": sum(f.lines_after for f in func_stats),
        "functions": [f.to_dict() for f in func_stats],
    }
    return raised_cpp, report


def _find_profile_cpp(profile_dir: Path) -> Path:
    profile_json = profile_dir / "profile.json"
    if profile_json.exists():
        doc = json.loads(profile_json.read_text(encoding="utf-8"))
        for src_rel in doc.get("sources", ()):
            p = profile_dir / src_rel
            if p.suffix == ".cpp" and p.name != "fixture_entry.cpp" and p.exists():
                return p
        name = doc.get("name")
        if name and (profile_dir / f"{name}.cpp").exists():
            return profile_dir / f"{name}.cpp"
    for p in sorted(profile_dir.glob("*.cpp")):
        if p.name != "fixture_entry.cpp":
            return p
    raise FileNotFoundError(f"No CFG .cpp source found in {profile_dir}")


def raise_profile_dir(
    profile_dir: Path,
    out_dir: Path,
    callee_sigs_path: Path | None = None,
    struct_hints_path: Path | None = None,
    symbol_names_path: Path | None = None,
    report_out: Path | None = None,
) -> dict[str, Any]:
    """Raise a CFG profile directory into ``out_dir`` and write ``ssa_raise_report.json``."""
    profile_dir = profile_dir.resolve()
    out_dir = out_dir.resolve()
    cpp_path = _find_profile_cpp(profile_dir)

    if out_dir != profile_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        for item in profile_dir.iterdir():
            if item.is_file():
                shutil.copy2(item, out_dir / item.name)

    callee_sigs = load_callee_sigs(callee_sigs_path)
    struct_hints = load_struct_hints(struct_hints_path)
    symbol_names = load_symbol_names(symbol_names_path)

    src_text = cpp_path.read_text(encoding="utf-8")
    raised_cpp, report = raise_cpp_source(
        src_text,
        callee_sigs=callee_sigs,
        struct_hints=struct_hints,
        symbol_names=symbol_names,
    )
    out_cpp = out_dir / cpp_path.name
    out_cpp.write_text(raised_cpp, encoding="utf-8")

    report["profile_dir"] = str(profile_dir)
    report["out_dir"] = str(out_dir)
    report["source_file"] = cpp_path.name

    rep_path = report_out.resolve() if report_out is not None else (out_dir / "ssa_raise_report.json")
    rep_path.parent.mkdir(parents=True, exist_ok=True)
    rep_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _natural_sort_key(path: Path) -> list[int | str]:
    parts = re.split(r"(\d+)", path.name)
    return [int(p) if p.isdigit() else p.lower() for p in parts]


def _raise_one_shard_worker(
    args_tuple: tuple[str, str, str | None, str | None, str | None],
) -> dict[str, Any]:
    prof_s, out_s, cs_s, sh_s, sn_s = args_tuple
    return raise_profile_dir(
        profile_dir=Path(prof_s),
        out_dir=Path(out_s),
        callee_sigs_path=Path(cs_s) if cs_s else None,
        struct_hints_path=Path(sh_s) if sh_s else None,
        symbol_names_path=Path(sn_s) if sn_s else None,
    )


def raise_profiles_batch(
    profile_dirs: list[Path],
    out_root: Path | None = None,
    in_place: bool = False,
    workers: int | None = None,
    callee_sigs_path: Path | None = None,
    struct_hints_path: Path | None = None,
    symbol_names_path: Path | None = None,
    report_out: Path | None = None,
) -> dict[str, Any]:
    """Raise multiple CFG profile directories in parallel and return a batch report.

    Schema: ``win2win.ssa-raise-batch-report.v1``.
    """
    t0 = time.monotonic()
    sorted_dirs = sorted((p.resolve() for p in profile_dirs if p.is_dir()), key=_natural_sort_key)
    if not sorted_dirs:
        raise FileNotFoundError("No profile directories matched for batch raising")
    if not in_place and out_root is None:
        raise ValueError("Either out_root or in_place=True must be specified for batch raising")

    tasks: list[tuple[str, str, str | None, str | None, str | None]] = []
    cs_s = str(callee_sigs_path.resolve()) if callee_sigs_path else None
    sh_s = str(struct_hints_path.resolve()) if struct_hints_path else None
    sn_s = str(symbol_names_path.resolve()) if symbol_names_path else None
    for pdir in sorted_dirs:
        target = pdir if in_place else (out_root.resolve() / pdir.name)
        tasks.append((str(pdir), str(target), cs_s, sh_s, sn_s))

    max_workers = workers if workers and workers > 0 else min(8, os.cpu_count() or 4, len(tasks))
    reports: list[dict[str, Any]] = []
    if max_workers <= 1 or len(tasks) == 1:
        for t in tasks:
            reports.append(_raise_one_shard_worker(t))
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=max_workers) as pool:
            reports = list(pool.map(_raise_one_shard_worker, tasks))

    total_funcs = sum(r["total_functions"] for r in reports)
    raised_funcs = sum(r["raised_functions"] for r in reports)
    fallback_funcs = sum(r["fallback_functions"] for r in reports)
    agg_reasons: dict[str, int] = {}
    for r in reports:
        for k, v in r.get("fallback_reasons", {}).items():
            agg_reasons[k] = agg_reasons.get(k, 0) + int(v)

    lines_before = sum(r["lines_before"] for r in reports)
    lines_after = sum(r["lines_after"] for r in reports)
    func_lines_before = sum(r["func_lines_before"] for r in reports)
    func_lines_after = sum(r["func_lines_after"] for r in reports)
    loc_reduction_pct = (
        round(100.0 * (lines_before - lines_after) / lines_before, 2) if lines_before else 0.0
    )
    func_loc_reduction_pct = (
        round(100.0 * (func_lines_before - func_lines_after) / func_lines_before, 2)
        if func_lines_before
        else 0.0
    )

    shard_summaries = [
        {
            "name": Path(r["profile_dir"]).name,
            "profile_dir": r["profile_dir"],
            "out_dir": r["out_dir"],
            "source_file": r["source_file"],
            "total_functions": r["total_functions"],
            "raised_functions": r["raised_functions"],
            "fallback_functions": r["fallback_functions"],
            "raised_pct": r["raised_pct"],
            "cfg_cpu_state_eliminated_completely": r["cfg_cpu_state_eliminated_completely"],
            "fallback_reasons": r["fallback_reasons"],
            "lines_before": r["lines_before"],
            "lines_after": r["lines_after"],
            "func_lines_before": r["func_lines_before"],
            "func_lines_after": r["func_lines_after"],
        }
        for r in reports
    ]

    batch_report: dict[str, Any] = {
        "schema": BATCH_REPORT_SCHEMA,
        "shards_total": len(reports),
        "shards_100pct_raised": sum(
            1 for r in reports if r["cfg_cpu_state_eliminated_completely"]
        ),
        "total_functions": total_funcs,
        "raised_functions": raised_funcs,
        "fallback_functions": fallback_funcs,
        "raised_pct": round((100.0 * raised_funcs / total_funcs), 2) if total_funcs else 0.0,
        "fallback_reasons": dict(sorted(agg_reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "dead_flag_stmts_eliminated": sum(r["dead_flag_stmts_eliminated"] for r in reports),
        "dead_reg_stmts_eliminated": sum(r["dead_reg_stmts_eliminated"] for r in reports),
        "alu_calls_lowered": sum(r["alu_calls_lowered"] for r in reports),
        "cmp_jcc_fused": sum(r["cmp_jcc_fused"] for r in reports),
        "stack_slots_promoted": sum(r["stack_slots_promoted"] for r in reports),
        "copies_propagated": sum(r["copies_propagated"] for r in reports),
        "lines_before": lines_before,
        "lines_after": lines_after,
        "loc_reduction_pct": loc_reduction_pct,
        "func_lines_before": func_lines_before,
        "func_lines_after": func_lines_after,
        "func_loc_reduction_pct": func_loc_reduction_pct,
        "elapsed_seconds": round(time.monotonic() - t0, 2),
        "shards": shard_summaries,
    }

    if report_out is not None:
        rep_path = report_out.resolve()
    elif out_root is not None:
        rep_path = out_root.resolve() / "ssa_raise_batch_report.json"
    else:
        rep_path = None
    if rep_path is not None:
        rep_path.parent.mkdir(parents=True, exist_ok=True)
        rep_path.write_text(json.dumps(batch_report, indent=2), encoding="utf-8")
    return batch_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SSA-Raising / De-Lifting Pass for Win2Win CFG-recovered C++ profiles."
    )
    parser.add_argument("--profile-dir", type=Path, default=None, help="Input CFG profile directory")
    parser.add_argument(
        "--profiles-glob",
        "--batch-glob",
        dest="profiles_glob",
        type=str,
        default=None,
        help="Glob pattern matching multiple CFG profile directories for parallel batch raising",
    )
    parser.add_argument(
        "--out-dir",
        "--out-root",
        dest="out_dir",
        type=Path,
        default=None,
        help="Output directory (or root directory in --profiles-glob batch mode; never mutates input)",
    )
    parser.add_argument("--in-place", action="store_true", help="Allow mutating input profile dir(s) in place")
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Parallel worker processes for --profiles-glob batch mode",
    )
    parser.add_argument("--callee-sigs", type=Path, default=None, help="Optional win2win.callee-signatures.v1 JSON")
    parser.add_argument("--struct-hints", type=Path, default=None, help="Optional struct field offset hints JSON")
    parser.add_argument("--symbol-names", type=Path, default=None, help="Optional VA -> symbol names JSON")
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional output path for ssa-raise-report.v1 or ssa-raise-batch-report.v1 JSON",
    )
    args = parser.parse_args(argv)

    if bool(args.profile_dir) == bool(args.profiles_glob):
        parser.error("Specify exactly one of --profile-dir or --profiles-glob / --batch-glob.")
    if args.out_dir is None and not args.in_place:
        parser.error("Either --out-dir <dir> or --in-place must be specified.")

    if args.profiles_glob:
        matched = [Path(p) for p in glob.glob(args.profiles_glob) if Path(p).is_dir()]
        batch_report = raise_profiles_batch(
            profile_dirs=matched,
            out_root=args.out_dir,
            in_place=args.in_place,
            workers=args.workers,
            callee_sigs_path=args.callee_sigs,
            struct_hints_path=args.struct_hints,
            symbol_names_path=args.symbol_names,
            report_out=args.report_out,
        )
        print(
            f"[raise_cfg_to_typed_cpp] batch {batch_report['shards_total']} shards | "
            f"raised {batch_report['raised_functions']}/{batch_report['total_functions']} "
            f"({batch_report['raised_pct']}%) | lines={batch_report['lines_before']}->{batch_report['lines_after']} "
            f"(-{batch_report['loc_reduction_pct']}%) | {batch_report['elapsed_seconds']}s"
        )
        return 0

    target_dir = args.profile_dir if args.in_place else args.out_dir
    report = raise_profile_dir(
        profile_dir=args.profile_dir,
        out_dir=target_dir,
        callee_sigs_path=args.callee_sigs,
        struct_hints_path=args.struct_hints,
        symbol_names_path=args.symbol_names,
        report_out=args.report_out,
    )
    print(
        f"[raise_cfg_to_typed_cpp] raised {report['raised_functions']}/{report['total_functions']} "
        f"({report['raised_pct']}%) | dead_flags={report['dead_flag_stmts_eliminated']} "
        f"dead_regs={report['dead_reg_stmts_eliminated']} alu_lowered={report['alu_calls_lowered']} "
        f"cmp_fused={report['cmp_jcc_fused']} slots={report['stack_slots_promoted']} "
        f"lines={report['lines_before']}->{report['lines_after']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
