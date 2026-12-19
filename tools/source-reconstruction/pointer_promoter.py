"""Pointer vs. Integer Dataflow Promotion Engine for Win2Win C++20 sources.

Schema: ``win2win.pointer-promotion.v1``

Clean-room intra- and inter-procedural fixed-point dataflow analyzer over
recovered / SSA-raised Win2Win C++20 functions (`uint32_t this_va`,
`uint32_t arg0..N`, local `uint32_t` variables, and struct fields accessed via
`ops->read_u8/u16/u32/f32/read_u64(base + off)` and
`ops->write_u*(base + off, val)`).

Lattice (monotone, finite height 4):
  UNKNOWN < SCALAR < POINTER < GUEST32_REQUIRED

Classifications:
  - ``pointer``: proven dereferenced as base address, loaded from a vtable slot
    ``[base + 0]`` or vtable entry ``[vtable + off]``, returned and dereferenced
    by a caller, or derived from a proven pointer via ``ptr +/- const_offset``.
  - ``scalar``: plain 32-bit integer arithmetic/bit-ops/counts/hashes/flags
    never dereferenced or linked to a pointer.
  - ``guest32_required``: fail-closed classification for constructs unsafe for
    automatic 64-bit widening (bit-tagged pointers masked with ``& 0x3`` /
    ``| 1`` / ``& ~3u`` then dereferenced, XOR-linked pointers,
    pointer-to-int32 narrowing arithmetic/casts, pointer+pointer, or
    non-constant stride addressing).

Functions containing any ``guest32_required`` value are tagged
``mode_eligibility = "guest32_only"`` (preserving 32-bit types intact for
hybrid routing); all other functions are tagged ``mode_eligibility = "native64"``
with eligible ``pointer`` parameters, locals, and return values promoted to
``std::uintptr_t`` (or a caller-selected pointer type).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any

REPORT_SCHEMA = "win2win.pointer-promotion.v1"

# Lattice states
UNKNOWN = "unknown"
SCALAR = "scalar"
POINTER = "pointer"
GUEST32_REQUIRED = "guest32_required"

_LATTICE_RANK: dict[str, int] = {
    UNKNOWN: 0,
    SCALAR: 1,
    POINTER: 2,
    GUEST32_REQUIRED: 3,
}

# 32-bit integer types eligible for pointer promotion
PROMOTABLE_UINT32_TYPES: frozenset[str] = frozenset(
    {
        "uint32_t",
        "std::uint32_t",
        "unsigned int",
        "unsigned long",
        "DWORD",
        "ULONG",
        "UINT",
    }
)

NARROW_32_INT_TYPES: frozenset[str] = frozenset(
    {
        "int32_t",
        "std::int32_t",
        "uint32_t",
        "std::uint32_t",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "short",
        "unsigned short",
        "int16_t",
        "std::int16_t",
        "uint16_t",
        "std::uint16_t",
        "int8_t",
        "std::int8_t",
        "uint8_t",
        "std::uint8_t",
        "DWORD",
        "LONG",
        "ULONG",
        "INT",
        "UINT",
    }
)

ALL_SCALAR_DECL_TYPES: frozenset[str] = (
    NARROW_32_INT_TYPES
    | frozenset(
        {
            "bool",
            "char",
            "signed char",
            "unsigned char",
            "float",
            "double",
            "int64_t",
            "std::int64_t",
            "uint64_t",
            "std::uint64_t",
            "uintptr_t",
            "std::uintptr_t",
            "intptr_t",
            "std::intptr_t",
            "size_t",
            "std::size_t",
            "ptrdiff_t",
            "std::ptrdiff_t",
        }
    )
)

# Memory read/write helper names
READ_32_OPS: frozenset[str] = frozenset(
    {"read_u32", "read_i32", "read_ptr", "mem_r32"}
)
READ_SCALAR_ONLY_OPS: frozenset[str] = frozenset(
    {
        "read_u8",
        "read_u16",
        "read_u64",
        "read_i8",
        "read_i16",
        "read_i64",
        "read_f32",
        "read_f64",
        "mem_r8",
        "mem_r16",
        "mem_r64",
    }
)
READ_ALL_OPS: frozenset[str] = READ_32_OPS | READ_SCALAR_ONLY_OPS

WRITE_32_OPS: frozenset[str] = frozenset(
    {"write_u32", "write_i32", "write_ptr", "mem_w32"}
)
WRITE_SCALAR_ONLY_OPS: frozenset[str] = frozenset(
    {
        "write_u8",
        "write_u16",
        "write_u64",
        "write_i8",
        "write_i16",
        "write_i64",
        "write_f32",
        "write_f64",
        "mem_w8",
        "mem_w16",
        "mem_w64",
    }
)
WRITE_ALL_OPS: frozenset[str] = WRITE_32_OPS | WRITE_SCALAR_ONLY_OPS

BITWISE_OPS: frozenset[str] = frozenset({"&", "|", "^", "<<", ">>", "~"})
UNSAFE_PTR_ARITH_OPS: frozenset[str] = frozenset({"*", "/", "%"})

CPP_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "default",
        "break",
        "continue",
        "return",
        "goto",
        "struct",
        "class",
        "union",
        "enum",
        "namespace",
        "extern",
        "typedef",
        "using",
        "template",
        "typename",
        "public",
        "private",
        "protected",
        "sizeof",
        "alignof",
        "decltype",
        "static_assert",
        "nullptr",
        "true",
        "false",
    }
)


def _normalize_type(raw: str) -> str:
    s = re.sub(r"\s+", " ", raw.strip())
    s = re.sub(r"\s*\*\s*", "*", s)
    s = re.sub(r"\s*&\s*", "&", s)
    return s


def _is_promotable_u32(raw_type: str) -> bool:
    norm = _normalize_type(raw_type)
    # Strip leading const/volatile
    norm = re.sub(r"^(?:const|volatile)\s+", "", norm)
    return norm in PROMOTABLE_UINT32_TYPES


def _is_narrow_32_int(raw_type: str) -> bool:
    norm = _normalize_type(raw_type)
    norm = re.sub(r"^(?:const|volatile)\s+", "", norm)
    return norm in NARROW_32_INT_TYPES


def _is_native_pointer_type(raw_type: str) -> bool:
    norm = _normalize_type(raw_type)
    return "*" in norm or norm in ("uintptr_t", "std::uintptr_t")


def lattice_join(a: str, b: str) -> str:
    return a if _LATTICE_RANK[a] >= _LATTICE_RANK[b] else b


# ---------------------------------------------------------------------------
# Comment-preserving masker (same length as input for exact span tracking)
# ---------------------------------------------------------------------------


def _mask_comments_and_strings(source: str) -> str:
    """Replace comments with spaces (preserving newlines) and string contents with spaces."""
    out = list(source)
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if source[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    continue
                if source[i] == quote:
                    i += 1
                    break
                if source[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Expression AST & Recursive-Descent Parser
# ---------------------------------------------------------------------------


@dataclass
class Expr:
    pass


@dataclass
class IntLit(Expr):
    value: int
    raw: str


@dataclass
class Ident(Expr):
    name: str


@dataclass
class Member(Expr):
    base: Expr
    op: str  # "." or "->"
    field: str


@dataclass
class Call(Expr):
    callee: Expr
    args: list[Expr]


@dataclass
class Cast(Expr):
    target_type: str
    expr: Expr
    style: str  # "cpp" or "c"


@dataclass
class Unary(Expr):
    op: str
    expr: Expr


@dataclass
class Binary(Expr):
    op: str
    left: Expr
    right: Expr


@dataclass
class Ternary(Expr):
    cond: Expr
    then_expr: Expr
    else_expr: Expr


@dataclass
class Subscript(Expr):
    base: Expr
    index: Expr


_TOKEN_RE = re.compile(
    r"""
    (?P<HEX>0[xX][0-9a-fA-F]+[uUlL]*)
    |(?P<FLOAT>\d+\.\d*(?:[eE][+-]?\d+)?[fFlL]?)
    |(?P<DEC>\d+[uUlL]*)
    |(?P<SCOPE>::)
    |(?P<ARROW>->)
    |(?P<OP3><<=|>>=)
    |(?P<OP2><<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|\+\+|--)
    |(?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<PUNCT>[+\-*/%&|^~!<>=?:.,;()\[\]{}])
    |(?P<WS>\s+)
    """,
    re.VERBOSE,
)


@dataclass
class _Tok:
    kind: str
    val: str


def _tokenize_expr(text: str) -> list[_Tok]:
    toks: list[_Tok] = []
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        if kind == "WS" or kind is None:
            continue
        toks.append(_Tok(kind, m.group()))
    return toks


class _ExprParser:
    def __init__(self, tokens: list[_Tok]) -> None:
        self.toks = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> _Tok | None:
        idx = self.pos + offset
        return self.toks[idx] if 0 <= idx < len(self.toks) else None

    def consume(self, expected: str | None = None) -> _Tok:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected EOF in expression")
        if expected is not None and tok.val != expected:
            raise ValueError(f"Expected {expected!r}, got {tok.val!r}")
        self.pos += 1
        return tok

    def match(self, *vals: str) -> _Tok | None:
        tok = self.peek()
        if tok is not None and tok.val in vals:
            self.pos += 1
            return tok
        return None

    def parse(self) -> Expr:
        return self.parse_assign()

    def parse_assign(self) -> Expr:
        left = self.parse_ternary()
        tok = self.peek()
        if tok is not None and tok.val in (
            "=",
            "+=",
            "-=",
            "*=",
            "/=",
            "%=",
            "&=",
            "|=",
            "^=",
            "<<=",
            ">>=",
        ):
            op = self.consume().val
            right = self.parse_assign()
            return Binary(op, left, right)
        return left

    def parse_ternary(self) -> Expr:
        cond = self.parse_lor()
        if self.match("?"):
            t_expr = self.parse_assign()
            if self.match(":"):
                f_expr = self.parse_ternary()
                return Ternary(cond, t_expr, f_expr)
        return cond

    def parse_lor(self) -> Expr:
        left = self.parse_land()
        while self.match("||"):
            right = self.parse_land()
            left = Binary("||", left, right)
        return left

    def parse_land(self) -> Expr:
        left = self.parse_bitor()
        while self.match("&&"):
            right = self.parse_bitor()
            left = Binary("&&", left, right)
        return left

    def parse_bitor(self) -> Expr:
        left = self.parse_bitxor()
        while self.match("|"):
            right = self.parse_bitxor()
            left = Binary("|", left, right)
        return left

    def parse_bitxor(self) -> Expr:
        left = self.parse_bitand()
        while self.match("^"):
            right = self.parse_bitand()
            left = Binary("^", left, right)
        return left

    def parse_bitand(self) -> Expr:
        left = self.parse_eq()
        while self.match("&"):
            right = self.parse_eq()
            left = Binary("&", left, right)
        return left

    def parse_eq(self) -> Expr:
        left = self.parse_rel()
        while True:
            tok = self.match("==", "!=")
            if not tok:
                break
            right = self.parse_rel()
            left = Binary(tok.val, left, right)
        return left

    def parse_rel(self) -> Expr:
        left = self.parse_shift()
        while True:
            tok = self.match("<", "<=", ">", ">=")
            if not tok:
                break
            right = self.parse_shift()
            left = Binary(tok.val, left, right)
        return left

    def parse_shift(self) -> Expr:
        left = self.parse_add()
        while True:
            tok = self.match("<<", ">>")
            if not tok:
                break
            right = self.parse_add()
            left = Binary(tok.val, left, right)
        return left

    def parse_add(self) -> Expr:
        left = self.parse_mul()
        while True:
            tok = self.match("+", "-")
            if not tok:
                break
            right = self.parse_mul()
            left = Binary(tok.val, left, right)
        return left

    def parse_mul(self) -> Expr:
        left = self.parse_unary()
        while True:
            tok = self.match("*", "/", "%")
            if not tok:
                break
            right = self.parse_unary()
            left = Binary(tok.val, left, right)
        return left

    def _try_parse_c_cast(self) -> Cast | None:
        """Attempt to parse a C-style cast `(Type)expr`."""
        saved = self.pos
        if not self.match("("):
            return None
        type_parts: list[str] = []
        while True:
            tok = self.peek()
            if tok is None:
                self.pos = saved
                return None
            if tok.val == ")":
                break
            if tok.kind in ("IDENT", "SCOPE") or tok.val in ("*", "&"):
                type_parts.append(self.consume().val)
            else:
                self.pos = saved
                return None
        if not type_parts or not self.match(")"):
            self.pos = saved
            return None
        # Reconstruct type string
        type_str = ""
        for p in type_parts:
            if p in ("::", "*", "&") or type_str.endswith("::") or not type_str:
                type_str += p
            else:
                type_str += " " + p
        norm = _normalize_type(type_str)
        base_no_qual = re.sub(r"^(?:const|volatile)\s+", "", norm).rstrip("*&").strip()
        is_known_type = (
            base_no_qual == "void"
            or base_no_qual in ALL_SCALAR_DECL_TYPES
            or "*" in norm
            or norm.startswith("std::")
        )
        # Must be followed by a unary/primary start (not binary op / ')' / ';')
        nxt = self.peek()
        if (
            not is_known_type
            or nxt is None
            or nxt.val in (")", ";", ",", "+", "-", "*", "/", "%", "&", "|", "^", "==", "!=", "<", ">", "<=", ">=")
            and nxt.val not in ("-", "+", "~", "!", "*", "&", "(")
        ):
            self.pos = saved
            return None
        try:
            operand = self.parse_unary()
        except ValueError:
            self.pos = saved
            return None
        return Cast(target_type=norm, expr=operand, style="c")

    def parse_unary(self) -> Expr:
        tok = self.peek()
        if tok is None:
            return IntLit(0, "0")
        if tok.val == "(":
            c_cast = self._try_parse_c_cast()
            if c_cast is not None:
                return c_cast
        if tok.val in ("+", "-", "~", "!", "*", "&", "++", "--"):
            op = self.consume().val
            return Unary(op, self.parse_unary())
        if tok.val in ("static_cast", "reinterpret_cast", "const_cast", "bit_cast"):
            self.consume()
            target_type = ""
            if self.match("<"):
                depth = 1
                parts: list[str] = []
                while depth > 0 and self.peek() is not None:
                    t = self.consume()
                    if t.val == "<":
                        depth += 1
                    elif t.val == ">":
                        depth -= 1
                        if depth == 0:
                            break
                    parts.append(t.val)
                for p in parts:
                    if p in ("::", "*", "&") or target_type.endswith("::") or not target_type:
                        target_type += p
                    else:
                        target_type += " " + p
            if self.match("("):
                inner = self.parse_assign()
                self.match(")")
                return Cast(target_type=_normalize_type(target_type), expr=inner, style="cpp")
        return self.parse_postfix()

    def parse_postfix(self) -> Expr:
        expr = self.parse_primary()
        while True:
            tok = self.peek()
            if tok is None:
                break
            if tok.val in (".", "->"):
                op = self.consume().val
                fld = self.peek()
                if fld is not None and fld.kind == "IDENT":
                    self.consume()
                    expr = Member(expr, op, fld.val)
                else:
                    break
            elif tok.val == "(":
                self.consume()
                args: list[Expr] = []
                if not self.match(")"):
                    while self.peek() is not None:
                        args.append(self.parse_assign())
                        if self.match(","):
                            continue
                        self.match(")")
                        break
                expr = Call(expr, args)
            elif tok.val == "[":
                self.consume()
                idx = self.parse_assign()
                self.match("]")
                expr = Subscript(expr, idx)
            elif tok.val in ("++", "--"):
                op = self.consume().val
                expr = Unary(f"post{op}", expr)
            else:
                break
        return expr

    def parse_primary(self) -> Expr:
        tok = self.peek()
        if tok is None:
            return IntLit(0, "0")
        if tok.kind in ("HEX", "DEC"):
            self.consume()
            raw = tok.val
            cleaned = raw.rstrip("uUlL")
            try:
                val = int(cleaned, 0)
            except ValueError:
                val = 0
            return IntLit(val, raw)
        if tok.kind == "FLOAT":
            self.consume()
            return IntLit(0, tok.val)
        if tok.kind == "IDENT":
            name = self.consume().val
            while self.match("::"):
                nxt = self.peek()
                if nxt is not None and nxt.kind == "IDENT":
                    name += "::" + self.consume().val
                else:
                    break
            if name == "nullptr":
                return IntLit(0, "nullptr")
            if name in ("true", "false"):
                return IntLit(1 if name == "true" else 0, name)
            return Ident(name)
        if tok.val == "(":
            self.consume()
            inner = self.parse_assign()
            self.match(")")
            return inner
        # Fallback: skip unknown token
        self.consume()
        return IntLit(0, tok.val)


def parse_expression(text: str) -> Expr:
    toks = _tokenize_expr(text)
    if not toks:
        return IntLit(0, "0")
    try:
        return _ExprParser(toks).parse()
    except ValueError:
        return IntLit(0, text.strip())


# ---------------------------------------------------------------------------
# Parsed Function & Statement Structures
# ---------------------------------------------------------------------------


@dataclass
class Span:
    start: int
    end: int


@dataclass
class ParamInfo:
    name: str
    original_type: str
    type_span: Span
    classification: str = UNKNOWN
    reasons: set[str] = field(default_factory=set)
    is_vtable: bool = False


@dataclass
class LocalInfo:
    name: str
    original_type: str
    type_span: Span
    classification: str = UNKNOWN
    reasons: set[str] = field(default_factory=set)
    is_vtable: bool = False


@dataclass
class Stmt:
    kind: str  # "decl", "assign", "return", "expr"
    target_var: str | None = None
    target_type: str | None = None
    op: str = "="
    expr: Expr | None = None


@dataclass
class FunctionIR:
    name: str
    source_file: str
    func_start: int
    body_start: int
    body_end: int
    return_type: str
    return_type_span: Span
    params: list[ParamInfo] = field(default_factory=list)
    locals: dict[str, LocalInfo] = field(default_factory=dict)
    stmts: list[Stmt] = field(default_factory=list)
    return_classification: str = UNKNOWN
    return_reasons: set[str] = field(default_factory=set)
    guest32_reasons: set[str] = field(default_factory=set)
    callees: set[str] = field(default_factory=set)

    def get_var_info(self, name: str) -> ParamInfo | LocalInfo | None:
        for p in self.params:
            if p.name == name:
                return p
        return self.locals.get(name)

    def all_vars(self) -> list[ParamInfo | LocalInfo]:
        return list(self.params) + list(self.locals.values())


# ---------------------------------------------------------------------------
# Function & Statement Extractor
# ---------------------------------------------------------------------------

_FUNC_HEADER_RE = re.compile(
    r"(?:^|(?<=[;{}\n]))[ \t]*"
    r"(?:(?:static|inline|constexpr|virtual|extern\s+\"C\"|\[\[[^\]]+\]\])\s+)*"
    r"(?P<ret>(?:const\s+)?(?:std::)?[A-Za-z_][A-Za-z0-9_:]*(?:\s*\*+)?)\s+"
    r"(?:(?:__cdecl|__stdcall|__thiscall|__fastcall)\s+)?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>[^;{}]*)\)\s*"
    r"(?:const\s*)?(?:noexcept\s*)?\{",
    re.MULTILINE,
)

_DECL_STMT_RE = re.compile(
    r"^(?:const\s+|volatile\s+)*"
    r"(?P<type>(?:unsigned\s+|signed\s+)?(?:std::)?[A-Za-z_][A-Za-z0-9_:]*(?:\s*\*+)?)\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?:=\s*(?P<init>.+))?$"
)


def _find_matching_brace(masked: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_params(params_str: str, base_offset: int) -> list[ParamInfo]:
    params: list[ParamInfo] = []
    if not params_str.strip() or params_str.strip() == "void":
        return params
    # Split on top-level commas
    depth = 0
    start = 0
    chunks: list[tuple[int, int]] = []
    for i, ch in enumerate(params_str):
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        elif ch == "," and depth == 0:
            chunks.append((start, i))
            start = i + 1
    chunks.append((start, len(params_str)))

    for c_start, c_end in chunks:
        chunk = params_str[c_start:c_end]
        # Strip default argument if any
        eq_idx = chunk.find("=")
        if eq_idx != -1:
            chunk = chunk[:eq_idx]
        m = re.match(
            r"^\s*(?P<type>(?:const\s+|volatile\s+)*(?:unsigned\s+|signed\s+)?(?:std::)?[A-Za-z_][A-Za-z0-9_:<>]*(?:\s*[\*&]+)?)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*$",
            chunk,
        )
        if not m:
            continue
        t_start = base_offset + c_start + m.start("type")
        t_end = base_offset + c_start + m.end("type")
        orig_type = _normalize_type(m.group("type"))
        name = m.group("name")
        init_cls = UNKNOWN
        if _is_native_pointer_type(orig_type):
            init_cls = POINTER
        params.append(
            ParamInfo(
                name=name,
                original_type=orig_type,
                type_span=Span(t_start, t_end),
                classification=init_cls,
            )
        )
    return params


def _extract_statements_and_locals(
    body_masked: str, body_offset: int
) -> tuple[dict[str, LocalInfo], list[Stmt]]:
    """Extract local declarations and statements from a masked function body."""
    locals_map: dict[str, LocalInfo] = {}
    stmts: list[Stmt] = []

    # Split body into top-level / nested semicolon-terminated chunks, also
    # inspecting condition expressions inside `if (...)`, `while (...)`, `for (...)`.
    n = len(body_masked)
    i = 0
    stmt_start = 0

    def process_chunk(chunk_start: int, chunk_end: int) -> None:
        raw = body_masked[chunk_start:chunk_end]
        # Strip leading labels like `L_00401000:`
        lead_trim = 0
        while True:
            lm = re.match(r"^(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*:(?!:)|case\s+[^:]+:|default\s*:))", raw[lead_trim:])
            if not lm:
                break
            lead_trim += lm.end()
        s = raw[lead_trim:].strip()
        if not s:
            return
        # Strip leading `else`
        if re.match(r"^else\b", s):
            s = re.sub(r"^else\s*", "", s).strip()
            if not s:
                return
        # Skip pure control jumps
        if re.match(r"^(?:goto|break|continue)\b", s):
            return
        # Return statement
        if re.match(r"^return\b", s):
            rest = s[len("return") :].strip()
            expr = parse_expression(rest) if rest else None
            stmts.append(Stmt(kind="return", expr=expr))
            return
        # Local variable declaration
        dm = _DECL_STMT_RE.match(s)
        if dm:
            cand_type = _normalize_type(dm.group("type"))
            cand_name = dm.group("name")
            base_t = re.sub(r"^(?:const|volatile)\s+", "", cand_type).rstrip("*&").strip()
            if (
                base_t not in CPP_KEYWORDS
                and cand_name not in CPP_KEYWORDS
                and (
                    base_t in ALL_SCALAR_DECL_TYPES
                    or "*" in cand_type
                    or cand_type.startswith("std::")
                )
            ):
                # Compute exact span of type in original source
                s_offset_in_raw = raw.find(s, lead_trim)
                abs_s = body_offset + chunk_start + s_offset_in_raw
                t_span = Span(abs_s + dm.start("type"), abs_s + dm.end("type"))
                if cand_name not in locals_map:
                    init_cls = POINTER if _is_native_pointer_type(cand_type) else UNKNOWN
                    locals_map[cand_name] = LocalInfo(
                        name=cand_name,
                        original_type=cand_type,
                        type_span=t_span,
                        classification=init_cls,
                    )
                init_str = dm.group("init")
                init_expr = parse_expression(init_str) if init_str is not None else None
                stmts.append(
                    Stmt(
                        kind="decl",
                        target_var=cand_name,
                        target_type=cand_type,
                        expr=init_expr,
                    )
                )
                return
        # General expression / assignment statement
        expr = parse_expression(s)
        if isinstance(expr, Binary) and expr.op in (
            "=",
            "+=",
            "-=",
            "*=",
            "/=",
            "%=",
            "&=",
            "|=",
            "^=",
            "<<=",
            ">>=",
        ):
            if isinstance(expr.left, Ident):
                stmts.append(
                    Stmt(
                        kind="assign",
                        target_var=expr.left.name,
                        op=expr.op,
                        expr=expr.right,
                    )
                )
                return
        stmts.append(Stmt(kind="expr", expr=expr))

    # Walk through body, handling braces and `if (...)` / `while (...)` / `for (...)` headers
    while i < n:
        ch = body_masked[i]
        if ch == ";":
            process_chunk(stmt_start, i)
            i += 1
            stmt_start = i
            continue
        if ch in ("{", "}"):
            if stmt_start < i:
                header = body_masked[stmt_start:i].strip()
                # Check if header has `if (cond)` / `while (cond)` / `switch (cond)`
                hm = re.match(r"^(?:else\s+)?(?:if|while|switch)\s*\((.+)\)\s*$", header, re.DOTALL)
                if hm:
                    stmts.append(Stmt(kind="expr", expr=parse_expression(hm.group(1))))
                elif header.startswith("for") and "(" in header:
                    # Extract for-loop init/cond/step
                    p_open = header.find("(")
                    p_close = header.rfind(")")
                    if p_close > p_open:
                        for_inner = header[p_open + 1 : p_close]
                        parts = for_inner.split(";")
                        for part in parts:
                            if part.strip():
                                stmts.append(Stmt(kind="expr", expr=parse_expression(part)))
            i += 1
            stmt_start = i
            continue
        # Handle single-statement `if (cond) stmt;` without braces
        if ch == "(":
            prefix = body_masked[stmt_start:i].strip()
            if re.match(r"^(?:else\s+)?(?:if|while)$", prefix):
                # Find matching ')'
                depth = 0
                j = i
                while j < n:
                    if body_masked[j] == "(":
                        depth += 1
                    elif body_masked[j] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if j < n:
                    cond_str = body_masked[i + 1 : j]
                    stmts.append(Stmt(kind="expr", expr=parse_expression(cond_str)))
                    i = j + 1
                    stmt_start = i
                    continue
        i += 1

    return locals_map, stmts


def parse_functions(source: str, source_file: str = "<memory>") -> list[FunctionIR]:
    masked = _mask_comments_and_strings(source)
    funcs: list[FunctionIR] = []
    pos = 0
    while pos < len(masked):
        m = _FUNC_HEADER_RE.search(masked, pos)
        if not m:
            break
        ret_raw = _normalize_type(m.group("ret"))
        name = m.group("name")
        if ret_raw in CPP_KEYWORDS or name in CPP_KEYWORDS:
            pos = m.end()
            continue
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(masked, open_brace)
        if close_brace == -1:
            pos = m.end()
            continue

        params = _split_params(m.group("params"), m.start("params"))
        body_masked = masked[open_brace + 1 : close_brace]
        locals_map, stmts = _extract_statements_and_locals(body_masked, open_brace + 1)

        ret_init = UNKNOWN
        if ret_raw == "void":
            ret_init = "void"
        elif _is_native_pointer_type(ret_raw):
            ret_init = POINTER

        funcs.append(
            FunctionIR(
                name=name,
                source_file=source_file,
                func_start=m.start(),
                body_start=open_brace + 1,
                body_end=close_brace,
                return_type=ret_raw,
                return_type_span=Span(m.start("ret"), m.end("ret")),
                params=params,
                locals=locals_map,
                stmts=stmts,
                return_classification=ret_init,
            )
        )
        pos = close_brace + 1
    return funcs


# ---------------------------------------------------------------------------
# Dataflow Analyzer (Intra- + Inter-Procedural Fixed Point)
# ---------------------------------------------------------------------------


@dataclass
class FieldState:
    classification: str = UNKNOWN
    reasons: set[str] = field(default_factory=set)


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        if x not in self.parent:
            self.parent[x] = x
            return x
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> str:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return ra
        # Deterministic canonical representative (lexicographically smaller)
        if ra < rb:
            self.parent[rb] = ra
            return ra
        self.parent[ra] = rb
        return rb


class PointerPromotionAnalyzer:
    """Fixed-point intra- and inter-procedural pointer vs. integer analyzer."""

    def __init__(self, funcs: list[FunctionIR]) -> None:
        self.funcs: dict[str, FunctionIR] = {f.name: f for f in funcs}
        self.func_order: list[str] = [f.name for f in funcs]
        self.uf = _UnionFind()
        self.fields: dict[tuple[str, int], FieldState] = {}
        self.changed = False

    def _struct_id(self, func_name: str, var_name: str) -> str:
        return self.uf.find(f"{func_name}::{var_name}")

    def _unify_structs(self, fn1: str, var1: str, fn2: str, var2: str) -> None:
        old1 = self._struct_id(fn1, var1)
        old2 = self._struct_id(fn2, var2)
        if old1 == old2:
            return
        new_root = self.uf.union(old1, old2)
        other = old2 if new_root == old1 else old1
        # Merge any existing field states from `other` into `new_root`
        to_move = [(k, v) for k, v in list(self.fields.items()) if k[0] == other]
        for (_, off), fstate in to_move:
            del self.fields[(other, off)]
            self._join_field(new_root, off, fstate.classification, *fstate.reasons)

    def _join_var(
        self, fn: FunctionIR, var_name: str, cls: str, *reasons: str
    ) -> None:
        if cls == UNKNOWN:
            return
        info = fn.get_var_info(var_name)
        if info is None:
            return
        joined = lattice_join(info.classification, cls)
        if joined != info.classification:
            info.classification = joined
            self.changed = True
        for r in reasons:
            if r and r not in info.reasons:
                info.reasons.add(r)
                self.changed = True
        if joined == GUEST32_REQUIRED:
            for r in reasons:
                if r:
                    fn.guest32_reasons.add(r)

    def _mark_vtable(self, fn: FunctionIR, var_name: str) -> None:
        info = fn.get_var_info(var_name)
        if info is not None and not info.is_vtable:
            info.is_vtable = True
            self.changed = True

    def _join_return(self, fn: FunctionIR, cls: str, *reasons: str) -> None:
        if cls == UNKNOWN or fn.return_classification == "void":
            return
        joined = lattice_join(fn.return_classification, cls)
        if joined != fn.return_classification:
            fn.return_classification = joined
            self.changed = True
        for r in reasons:
            if r and r not in fn.return_reasons:
                fn.return_reasons.add(r)
                self.changed = True
        if joined == GUEST32_REQUIRED:
            for r in reasons:
                if r:
                    fn.guest32_reasons.add(r)

    def _touch_field(self, struct_id: str, offset: int) -> None:
        key = (struct_id, offset)
        if key not in self.fields:
            self.fields[key] = FieldState()

    def _join_field(
        self, struct_id: str, offset: int, cls: str, *reasons: str
    ) -> None:
        if cls == UNKNOWN:
            return
        key = (struct_id, offset)
        fs = self.fields.get(key)
        if fs is None:
            fs = FieldState()
            self.fields[key] = fs
        joined = lattice_join(fs.classification, cls)
        if joined != fs.classification:
            fs.classification = joined
            self.changed = True
        for r in reasons:
            if r and r not in fs.reasons:
                fs.reasons.add(r)
                self.changed = True

    def _get_field_class(self, struct_id: str, offset: int) -> str:
        fs = self.fields.get((struct_id, offset))
        return fs.classification if fs is not None else UNKNOWN

    # --- Helpers for address & expression decomposition ---

    def _collect_idents(self, expr: Expr) -> list[str]:
        out: list[str] = []
        if isinstance(expr, Ident):
            out.append(expr.name)
        elif isinstance(expr, Unary):
            out.extend(self._collect_idents(expr.expr))
        elif isinstance(expr, Binary):
            out.extend(self._collect_idents(expr.left))
            out.extend(self._collect_idents(expr.right))
        elif isinstance(expr, Cast):
            out.extend(self._collect_idents(expr.expr))
        elif isinstance(expr, Ternary):
            out.extend(self._collect_idents(expr.cond))
            out.extend(self._collect_idents(expr.then_expr))
            out.extend(self._collect_idents(expr.else_expr))
        elif isinstance(expr, Subscript):
            out.extend(self._collect_idents(expr.base))
            out.extend(self._collect_idents(expr.index))
        return out

    def _eval_const_int(self, expr: Expr) -> int | None:
        if isinstance(expr, IntLit):
            return expr.value
        if isinstance(expr, Unary):
            v = self._eval_const_int(expr.expr)
            if v is None:
                return None
            if expr.op == "-":
                return -v
            if expr.op == "+":
                return v
            if expr.op == "~":
                return ~v
            return None
        if isinstance(expr, Binary):
            lv = self._eval_const_int(expr.left)
            rv = self._eval_const_int(expr.right)
            if lv is None or rv is None:
                return None
            if expr.op == "+":
                return lv + rv
            if expr.op == "-":
                return lv - rv
            if expr.op == "*":
                return lv * rv
            if expr.op == "<<":
                return lv << rv
            if expr.op == ">>":
                return lv >> rv
        if isinstance(expr, Cast):
            return self._eval_const_int(expr.expr)
        return None

    def _decompose_base_offset(
        self, expr: Expr
    ) -> tuple[str | None, int | None, str | None]:
        """Decompose an address expression into `(base_var, const_offset, unsafe_reason)`.

        Returns `(base_var, offset, None)` for clean `base +/- const_offset`,
        or `(base_var, None, reason)` if an unsafe construct (bit-tag mask,
        XOR, non-constant stride) is detected inside the address expression.
        """
        if isinstance(expr, Ident):
            return (expr.name, 0, None)
        if isinstance(expr, IntLit):
            return (None, expr.value, None)
        if isinstance(expr, Cast):
            # Cast inside an address expression
            inner_b, inner_o, inner_u = self._decompose_base_offset(expr.expr)
            if inner_u is not None:
                return (inner_b, None, inner_u)
            if _is_narrow_32_int(expr.target_type) and inner_b is not None:
                return (inner_b, inner_o, "pointer_to_int32_narrowing")
            return (inner_b, inner_o, None)
        if isinstance(expr, Binary):
            if expr.op in ("+", "-"):
                sign = 1 if expr.op == "+" else -1
                r_const = self._eval_const_int(expr.right)
                l_const = self._eval_const_int(expr.left)
                if r_const is not None:
                    lb, lo, lu = self._decompose_base_offset(expr.left)
                    if lu is not None:
                        return (lb, None, lu)
                    if lb is not None and lo is not None:
                        return (lb, lo + sign * r_const, None)
                if l_const is not None and expr.op == "+":
                    rb, ro, ru = self._decompose_base_offset(expr.right)
                    if ru is not None:
                        return (rb, None, ru)
                    if rb is not None and ro is not None:
                        return (rb, ro + l_const, None)
                # Check for scaled index: `base + (idx * stride)`
                if isinstance(expr.right, Binary) and expr.right.op == "*":
                    lb, _, lu = self._decompose_base_offset(expr.left)
                    if lu is not None:
                        return (lb, None, lu)
                    s1 = self._eval_const_int(expr.right.left)
                    s2 = self._eval_const_int(expr.right.right)
                    if s1 is None and s2 is None:
                        return (lb, None, "non_constant_stride_addressing")
                    return (lb, None, None)
                if isinstance(expr.right, Cast) and isinstance(expr.right.expr, Binary) and expr.right.expr.op == "*":
                    lb, _, lu = self._decompose_base_offset(expr.left)
                    s1 = self._eval_const_int(expr.right.expr.left)
                    s2 = self._eval_const_int(expr.right.expr.right)
                    if s1 is None and s2 is None:
                        return (lb, None, "non_constant_stride_cast")
                    return (lb, None, None)
                # General `base + dynamic_offset`
                lb, _, lu = self._decompose_base_offset(expr.left)
                if lu is not None:
                    return (lb, None, lu)
                return (lb, None, None)
            if expr.op in BITWISE_OPS:
                ids = self._collect_idents(expr)
                first_id = ids[0] if ids else None
                reason = "xor_linked_pointer" if expr.op == "^" else "bit_tagged_pointer"
                return (first_id, None, reason)
            if expr.op in UNSAFE_PTR_ARITH_OPS:
                ids = self._collect_idents(expr)
                return (ids[0] if ids else None, None, "non_constant_stride_addressing")
        return (None, None, None)

    def _classify_mem_call(
        self, call: Call
    ) -> tuple[str, str, Expr, Expr | None] | None:
        """Recognize memory read/write calls.

        Returns `(direction, op_name, addr_expr, val_expr_or_none)` or `None`.
        """
        op_name: str | None = None
        if isinstance(call.callee, Member) and call.callee.op in ("->", "."):
            op_name = call.callee.field
        elif isinstance(call.callee, Ident):
            op_name = call.callee.name

        if op_name is None:
            return None

        if op_name in READ_ALL_OPS:
            if not call.args:
                return None
            # `mem_r32(st, ops, addr)` or `ops->read_u32(addr)` or `read_u32(ops, addr)`
            addr_expr = call.args[-1]
            return ("read", op_name, addr_expr, None)

        if op_name in WRITE_ALL_OPS:
            if len(call.args) < 2:
                return None
            addr_expr = call.args[-2]
            val_expr = call.args[-1]
            return ("write", op_name, addr_expr, val_expr)

        return None

    def _enforce_deref_addr(self, fn: FunctionIR, addr_expr: Expr) -> tuple[str | None, int | None, bool]:
        """Enforce that `addr_expr` is used as a dereferenced base address.

        Returns `(base_var, const_offset, is_unsafe)`.
        """
        # First, if addr_expr is a direct call result `callee(...) + off`, propagate return_class = POINTER
        if isinstance(addr_expr, Call):
            self._enforce_expr_as_pointer(fn, addr_expr, "dereferenced_call_result")
            return (None, 0, False)
        if isinstance(addr_expr, Binary) and addr_expr.op in ("+", "-"):
            if isinstance(addr_expr.left, Call) and self._eval_const_int(addr_expr.right) is not None:
                self._enforce_expr_as_pointer(fn, addr_expr.left, "dereferenced_call_result")
                return (None, self._eval_const_int(addr_expr.right), False)

        base_var, const_off, unsafe_reason = self._decompose_base_offset(addr_expr)
        if unsafe_reason is not None:
            fn.guest32_reasons.add(unsafe_reason)
            for ident in self._collect_idents(addr_expr):
                self._join_var(fn, ident, GUEST32_REQUIRED, unsafe_reason)
            return (base_var, const_off, True)

        if base_var is not None:
            self._join_var(fn, base_var, POINTER, "dereferenced_as_base")
            # Check if base_var is already GUEST32_REQUIRED
            info = fn.get_var_info(base_var)
            if info is not None and info.classification == GUEST32_REQUIRED:
                return (base_var, const_off, True)
        return (base_var, const_off, False)

    def _enforce_expr_as_pointer(self, fn: FunctionIR, expr: Expr, reason: str) -> None:
        """Backward constraint: `expr` MUST be a pointer (or fail-closed to guest32_required)."""
        if isinstance(expr, Ident):
            self._join_var(fn, expr.name, POINTER, reason)
            return
        if isinstance(expr, IntLit):
            return
        if isinstance(expr, Cast):
            if _is_narrow_32_int(expr.target_type):
                fn.guest32_reasons.add("pointer_to_int32_narrowing")
                for ident in self._collect_idents(expr.expr):
                    self._join_var(fn, ident, GUEST32_REQUIRED, "pointer_to_int32_narrowing")
            else:
                self._enforce_expr_as_pointer(fn, expr.expr, reason)
            return
        if isinstance(expr, Binary):
            if expr.op in ("+", "-"):
                if self._eval_const_int(expr.right) is not None:
                    self._enforce_expr_as_pointer(fn, expr.left, reason)
                    return
                if self._eval_const_int(expr.left) is not None and expr.op == "+":
                    self._enforce_expr_as_pointer(fn, expr.right, reason)
                    return
                # Non-constant arithmetic used as pointer -> check for non-constant stride
                if isinstance(expr.right, Binary) and expr.right.op == "*":
                    s1 = self._eval_const_int(expr.right.left)
                    s2 = self._eval_const_int(expr.right.right)
                    if s1 is None and s2 is None:
                        fn.guest32_reasons.add("non_constant_stride_addressing")
                        for ident in self._collect_idents(expr):
                            self._join_var(fn, ident, GUEST32_REQUIRED, "non_constant_stride_addressing")
                        return
                self._enforce_expr_as_pointer(fn, expr.left, reason)
                return
            if expr.op in BITWISE_OPS:
                u_reason = "xor_linked_pointer" if expr.op == "^" else "bit_tagged_pointer"
                fn.guest32_reasons.add(u_reason)
                for ident in self._collect_idents(expr):
                    self._join_var(fn, ident, GUEST32_REQUIRED, u_reason)
                return
            if expr.op in UNSAFE_PTR_ARITH_OPS:
                fn.guest32_reasons.add("invalid_pointer_arithmetic")
                for ident in self._collect_idents(expr):
                    self._join_var(fn, ident, GUEST32_REQUIRED, "invalid_pointer_arithmetic")
                return
        if isinstance(expr, Call):
            mem = self._classify_mem_call(expr)
            if mem is not None:
                direction, op_name, addr_expr, _ = mem
                if direction == "read":
                    base_var, const_off, is_unsafe = self._enforce_deref_addr(fn, addr_expr)
                    if not is_unsafe and base_var is not None and const_off is not None and op_name in READ_32_OPS:
                        sid = self._struct_id(fn.name, base_var)
                        self._join_field(sid, const_off, POINTER, "loaded_into_pointer")
                return
            if isinstance(expr.callee, Ident) and expr.callee.name in self.funcs:
                callee = self.funcs[expr.callee.name]
                self._join_return(callee, POINTER, reason)

    def _eval_expr(self, fn: FunctionIR, expr: Expr) -> tuple[str, set[str]]:
        """Forward evaluation of `expr`, returning `(classification, reasons)`."""
        if isinstance(expr, IntLit):
            return (UNKNOWN, set())

        if isinstance(expr, Ident):
            info = fn.get_var_info(expr.name)
            if info is not None:
                return (info.classification, set(info.reasons))
            return (UNKNOWN, set())

        if isinstance(expr, Unary):
            sub_cls, sub_reasons = self._eval_expr(fn, expr.expr)
            if expr.op == "~":
                if sub_cls in (POINTER, GUEST32_REQUIRED):
                    fn.guest32_reasons.add("bit_tagged_pointer")
                    for ident in self._collect_idents(expr.expr):
                        self._join_var(fn, ident, GUEST32_REQUIRED, "bit_tagged_pointer")
                    return (GUEST32_REQUIRED, {"bit_tagged_pointer"})
                return (SCALAR, {"bitwise_scalar"})
            if expr.op == "-":
                if sub_cls in (POINTER, GUEST32_REQUIRED):
                    fn.guest32_reasons.add("invalid_pointer_arithmetic")
                    for ident in self._collect_idents(expr.expr):
                        self._join_var(fn, ident, GUEST32_REQUIRED, "invalid_pointer_arithmetic")
                    return (GUEST32_REQUIRED, {"invalid_pointer_arithmetic"})
                return (SCALAR, {"integer_arithmetic"})
            if expr.op == "!":
                return (SCALAR, {"boolean_op"})
            return (sub_cls, sub_reasons)

        if isinstance(expr, Cast):
            sub_cls, sub_reasons = self._eval_expr(fn, expr.expr)
            if _is_native_pointer_type(expr.target_type):
                return (POINTER, sub_reasons | {"pointer_cast"})
            if _is_narrow_32_int(expr.target_type):
                # Narrowing a pointer or a pointer-difference to 32-bit int!
                if sub_cls in (POINTER, GUEST32_REQUIRED):
                    fn.guest32_reasons.add("pointer_to_int32_narrowing")
                    return (GUEST32_REQUIRED, {"pointer_to_int32_narrowing"})
                if isinstance(expr.expr, Binary) and expr.expr.op == "-":
                    lc, _ = self._eval_expr(fn, expr.expr.left)
                    rc, _ = self._eval_expr(fn, expr.expr.right)
                    if lc == POINTER or rc == POINTER:
                        fn.guest32_reasons.add("pointer_diff_narrowing_int32")
                        return (GUEST32_REQUIRED, {"pointer_diff_narrowing_int32"})
                return (SCALAR, {"scalar_cast"})
            return (sub_cls, sub_reasons)

        if isinstance(expr, Binary):
            lc, lr = self._eval_expr(fn, expr.left)
            rc, rr = self._eval_expr(fn, expr.right)

            if lc == GUEST32_REQUIRED or rc == GUEST32_REQUIRED:
                reasons = (lr | rr) & fn.guest32_reasons or (lr | rr) or {"propagated_guest32"}
                return (GUEST32_REQUIRED, reasons)

            if expr.op in ("==", "!=", "<", "<=", ">", ">=", "&&", "||"):
                return (SCALAR, {"comparison"})

            if expr.op == "+":
                if lc == POINTER and rc == POINTER:
                    fn.guest32_reasons.add("pointer_plus_pointer")
                    for ident in self._collect_idents(expr):
                        self._join_var(fn, ident, GUEST32_REQUIRED, "pointer_plus_pointer")
                    return (GUEST32_REQUIRED, {"pointer_plus_pointer"})
                if lc == POINTER and self._eval_const_int(expr.right) is not None:
                    return (POINTER, {"pointer_const_offset"})
                if rc == POINTER and self._eval_const_int(expr.left) is not None:
                    return (POINTER, {"pointer_const_offset"})
                if lc == POINTER or rc == POINTER:
                    # Check for non-constant stride on the non-pointer side
                    other = expr.right if lc == POINTER else expr.left
                    if isinstance(other, Binary) and other.op == "*":
                        if self._eval_const_int(other.left) is None and self._eval_const_int(other.right) is None:
                            fn.guest32_reasons.add("non_constant_stride_addressing")
                            for ident in self._collect_idents(expr):
                                self._join_var(fn, ident, GUEST32_REQUIRED, "non_constant_stride_addressing")
                            return (GUEST32_REQUIRED, {"non_constant_stride_addressing"})
                    return (POINTER, {"pointer_offset"})
                return (SCALAR, {"integer_arithmetic"})

            if expr.op == "-":
                if lc == POINTER and rc == POINTER:
                    # Pointer difference: unsafe if narrowed to 32-bit int
                    return (SCALAR, {"pointer_difference"})
                if lc == POINTER and self._eval_const_int(expr.right) is not None:
                    return (POINTER, {"pointer_const_offset"})
                if lc == POINTER:
                    return (POINTER, {"pointer_offset"})
                return (SCALAR, {"integer_arithmetic"})

            if expr.op in BITWISE_OPS:
                if lc == POINTER or rc == POINTER:
                    u_reason = "xor_linked_pointer" if expr.op == "^" else "bit_tagged_pointer"
                    fn.guest32_reasons.add(u_reason)
                    for ident in self._collect_idents(expr):
                        info = fn.get_var_info(ident)
                        if info is not None and info.classification == POINTER:
                            self._join_var(fn, ident, GUEST32_REQUIRED, u_reason)
                    return (GUEST32_REQUIRED, {u_reason})
                return (SCALAR, {"bitwise_scalar"})

            if expr.op in UNSAFE_PTR_ARITH_OPS:
                if lc == POINTER or rc == POINTER:
                    fn.guest32_reasons.add("invalid_pointer_arithmetic")
                    for ident in self._collect_idents(expr):
                        self._join_var(fn, ident, GUEST32_REQUIRED, "invalid_pointer_arithmetic")
                    return (GUEST32_REQUIRED, {"invalid_pointer_arithmetic"})
                return (SCALAR, {"integer_arithmetic"})

            return (SCALAR, {"binary_op"})

        if isinstance(expr, Ternary):
            self._eval_expr(fn, expr.cond)
            tc, tr = self._eval_expr(fn, expr.then_expr)
            fc, fr = self._eval_expr(fn, expr.else_expr)
            return (lattice_join(tc, fc), tr | fr)

        if isinstance(expr, Subscript):
            bc, br = self._eval_expr(fn, expr.base)
            self._eval_expr(fn, expr.index)
            if isinstance(expr.base, Ident):
                self._join_var(fn, expr.base.name, POINTER, "subscript_base")
            return (UNKNOWN, set())

        if isinstance(expr, Call):
            return self._eval_call(fn, expr)

        if isinstance(expr, Member):
            self._eval_expr(fn, expr.base)
            return (UNKNOWN, set())

        return (UNKNOWN, set())

    def _eval_call(self, fn: FunctionIR, call: Call) -> tuple[str, set[str]]:
        # 1. Memory read/write ops
        mem = self._classify_mem_call(call)
        if mem is not None:
            direction, op_name, addr_expr, val_expr = mem
            base_var, const_off, is_unsafe = self._enforce_deref_addr(fn, addr_expr)
            # Also evaluate addr_expr to catch inner calls/expressions
            self._eval_expr(fn, addr_expr)

            if direction == "read":
                if is_unsafe:
                    return (GUEST32_REQUIRED, set(fn.guest32_reasons) or {"unsafe_deref"})
                if op_name in READ_SCALAR_ONLY_OPS:
                    if base_var is not None and const_off is not None:
                        sid = self._struct_id(fn.name, base_var)
                        self._join_field(sid, const_off, SCALAR, f"{op_name}_scalar")
                    return (SCALAR, {f"{op_name}_scalar"})
                # 32-bit read
                if base_var is not None and const_off is not None:
                    sid = self._struct_id(fn.name, base_var)
                    self._touch_field(sid, const_off)
                    base_info = fn.get_var_info(base_var)
                    # Vtable entry load: reading from a proven vtable pointer
                    if base_info is not None and base_info.is_vtable and const_off % 4 == 0:
                        self._join_field(sid, const_off, POINTER, "vtable_entry_load")
                        return (POINTER, {"vtable_entry_load"})
                    fcls = self._get_field_class(sid, const_off)
                    if fcls != UNKNOWN:
                        return (fcls, {f"loaded_from_{fcls}_field"})
                return (UNKNOWN, set())

            if direction == "write" and val_expr is not None:
                vcls, vreasons = self._eval_expr(fn, val_expr)
                if base_var is not None and const_off is not None and not is_unsafe:
                    sid = self._struct_id(fn.name, base_var)
                    self._touch_field(sid, const_off)
                    if op_name in WRITE_32_OPS:
                        if vcls != UNKNOWN:
                            self._join_field(sid, const_off, vcls, f"written_from_{vcls}")
                        fcls = self._get_field_class(sid, const_off)
                        if fcls == POINTER and not isinstance(val_expr, IntLit):
                            self._enforce_expr_as_pointer(fn, val_expr, "written_to_pointer_field")
                        elif fcls == GUEST32_REQUIRED and not isinstance(val_expr, IntLit):
                            for ident in self._collect_idents(val_expr):
                                self._join_var(fn, ident, GUEST32_REQUIRED, "written_to_guest32_field")
                    else:
                        self._join_field(sid, const_off, SCALAR, f"{op_name}_scalar")
                return (UNKNOWN, set())

        # 2. Direct call to another analyzed function
        if isinstance(call.callee, Ident) and call.callee.name in self.funcs:
            callee = self.funcs[call.callee.name]
            fn.callees.add(callee.name)
            for idx, arg_expr in enumerate(call.args):
                acls, areasons = self._eval_expr(fn, arg_expr)
                if idx >= len(callee.params):
                    continue
                param = callee.params[idx]
                # Unify struct identities when passing a variable directly
                if isinstance(arg_expr, Ident) and fn.get_var_info(arg_expr.name) is not None:
                    self._unify_structs(fn.name, arg_expr.name, callee.name, param.name)
                # Caller -> Callee
                if acls in (POINTER, GUEST32_REQUIRED):
                    self._join_var(
                        callee,
                        param.name,
                        acls,
                        f"propagated_from_caller:{fn.name}",
                    )
                # Callee -> Caller
                if param.classification == POINTER:
                    self._enforce_expr_as_pointer(
                        fn, arg_expr, f"passed_to_pointer_param:{callee.name}.{param.name}"
                    )
                elif param.classification == GUEST32_REQUIRED:
                    fn.guest32_reasons.add(f"passed_to_guest32_param:{callee.name}.{param.name}")
                    for ident in self._collect_idents(arg_expr):
                        self._join_var(
                            fn,
                            ident,
                            GUEST32_REQUIRED,
                            f"passed_to_guest32_param:{callee.name}.{param.name}",
                        )
            # Callee return -> Caller
            if callee.return_classification in (POINTER, GUEST32_REQUIRED):
                return (
                    callee.return_classification,
                    {f"returned_from_callee:{callee.name}"},
                )
            return (UNKNOWN, set())

        # 3. Unknown / external call: evaluate arguments for side effects
        for arg_expr in call.args:
            self._eval_expr(fn, arg_expr)
        return (UNKNOWN, set())

    def _process_stmt(self, fn: FunctionIR, stmt: Stmt) -> None:
        if stmt.kind in ("decl", "assign") and stmt.target_var is not None:
            tvar = stmt.target_var
            tinfo = fn.get_var_info(tvar)
            if stmt.expr is None:
                return

            # Compound assignment `x += e`, `x &= e`, etc.
            if stmt.kind == "assign" and stmt.op != "=":
                base_op = stmt.op[:-1]
                synthetic = Binary(base_op, Ident(tvar), stmt.expr)
                rcls, rreasons = self._eval_expr(fn, synthetic)
                if rcls != UNKNOWN:
                    self._join_var(fn, tvar, rcls, *rreasons)
                return

            rcls, rreasons = self._eval_expr(fn, stmt.expr)

            # Check for implicit narrowing of pointer difference into 32-bit int
            if (
                "pointer_difference" in rreasons
                and tinfo is not None
                and _is_narrow_32_int(tinfo.original_type)
            ):
                fn.guest32_reasons.add("pointer_diff_narrowing_int32")
                self._join_var(fn, tvar, GUEST32_REQUIRED, "pointer_diff_narrowing_int32")
                return

            # Forward propagation: RHS -> LHS
            if rcls != UNKNOWN:
                self._join_var(fn, tvar, rcls, *rreasons)

            # Check if RHS is a load from `[base + 0]` (potential vtable load)
            if isinstance(stmt.expr, Call):
                mem = self._classify_mem_call(stmt.expr)
                if mem is not None and mem[0] == "read" and mem[1] in READ_32_OPS:
                    base_var, const_off, is_unsafe = self._decompose_base_offset(mem[2])
                    if (
                        not is_unsafe
                        and base_var is not None
                        and const_off == 0
                        and tinfo is not None
                        and (
                            tinfo.classification == POINTER
                            or "vtable" in tvar.lower()
                            or "vtbl" in tvar.lower()
                        )
                    ):
                        self._mark_vtable(fn, tvar)
                        self._join_var(fn, tvar, POINTER, "vtable_slot_load")
                        sid = self._struct_id(fn.name, base_var)
                        self._join_field(sid, 0, POINTER, "vtable_slot")

            # Backward propagation: LHS -> RHS
            if tinfo is not None:
                if tinfo.classification == POINTER:
                    self._enforce_expr_as_pointer(fn, stmt.expr, "assigned_to_pointer")
                elif tinfo.classification == GUEST32_REQUIRED:
                    # Propagate guest32 taint back to field if loaded from one
                    if isinstance(stmt.expr, Call):
                        mem = self._classify_mem_call(stmt.expr)
                        if mem is not None and mem[0] == "read" and mem[1] in READ_32_OPS:
                            base_var, const_off, _ = self._decompose_base_offset(mem[2])
                            if base_var is not None and const_off is not None:
                                sid = self._struct_id(fn.name, base_var)
                                self._join_field(sid, const_off, GUEST32_REQUIRED, "loaded_into_guest32")
            return

        if stmt.kind == "return" and stmt.expr is not None:
            rcls, rreasons = self._eval_expr(fn, stmt.expr)
            if (
                "pointer_difference" in rreasons
                and _is_narrow_32_int(fn.return_type)
            ):
                fn.guest32_reasons.add("pointer_diff_narrowing_int32")
                self._join_return(fn, GUEST32_REQUIRED, "pointer_diff_narrowing_int32")
                return
            if rcls != UNKNOWN:
                self._join_return(fn, rcls, *rreasons)
            if fn.return_classification == POINTER:
                self._enforce_expr_as_pointer(fn, stmt.expr, "returned_as_pointer")
            return

        if stmt.kind == "expr" and stmt.expr is not None:
            self._eval_expr(fn, stmt.expr)

    def run(self, max_iterations: int = 64) -> tuple[int, bool]:
        iterations = 0
        converged = False
        for _ in range(max_iterations):
            iterations += 1
            self.changed = False
            for fname in self.func_order:
                fn = self.funcs[fname]
                for stmt in fn.stmts:
                    self._process_stmt(fn, stmt)
            if not self.changed:
                converged = True
                break

        # Finalize UNKNOWN -> SCALAR
        for fname in self.func_order:
            fn = self.funcs[fname]
            for v in fn.all_vars():
                if v.classification == UNKNOWN:
                    v.classification = SCALAR
            if fn.return_classification == UNKNOWN:
                fn.return_classification = SCALAR
        for fs in self.fields.values():
            if fs.classification == UNKNOWN:
                fs.classification = SCALAR

        return iterations, converged

    def build_report(
        self,
        iterations: int,
        converged: bool,
        pointer_type: str = "std::uintptr_t",
    ) -> dict[str, Any]:
        func_entries: list[dict[str, Any]] = []
        native64_count = 0
        guest32_count = 0
        total_params = ptr_params = scalar_params = g32_params = 0
        total_locals = ptr_locals = scalar_locals = g32_locals = 0

        for fname in self.func_order:
            fn = self.funcs[fname]
            has_guest32 = (
                bool(fn.guest32_reasons)
                or fn.return_classification == GUEST32_REQUIRED
                or any(v.classification == GUEST32_REQUIRED for v in fn.all_vars())
            )
            mode_elig = "guest32_only" if has_guest32 else "native64"
            if mode_elig == "native64":
                native64_count += 1
            else:
                guest32_count += 1

            promoted_ret = fn.return_type
            if (
                mode_elig == "native64"
                and fn.return_classification == POINTER
                and _is_promotable_u32(fn.return_type)
            ):
                promoted_ret = pointer_type

            param_dicts: list[dict[str, Any]] = []
            for p in fn.params:
                total_params += 1
                if p.classification == POINTER:
                    ptr_params += 1
                elif p.classification == GUEST32_REQUIRED:
                    g32_params += 1
                else:
                    scalar_params += 1
                prom_t = p.original_type
                if (
                    mode_elig == "native64"
                    and p.classification == POINTER
                    and _is_promotable_u32(p.original_type)
                ):
                    prom_t = pointer_type
                param_dicts.append(
                    {
                        "name": p.name,
                        "original_type": p.original_type,
                        "classification": p.classification,
                        "promoted_type": prom_t,
                        "reasons": sorted(p.reasons),
                    }
                )

            local_dicts: list[dict[str, Any]] = []
            for loc in fn.locals.values():
                total_locals += 1
                if loc.classification == POINTER:
                    ptr_locals += 1
                elif loc.classification == GUEST32_REQUIRED:
                    g32_locals += 1
                else:
                    scalar_locals += 1
                prom_t = loc.original_type
                if (
                    mode_elig == "native64"
                    and loc.classification == POINTER
                    and _is_promotable_u32(loc.original_type)
                ):
                    prom_t = pointer_type
                local_dicts.append(
                    {
                        "name": loc.name,
                        "original_type": loc.original_type,
                        "classification": loc.classification,
                        "promoted_type": prom_t,
                        "reasons": sorted(loc.reasons),
                    }
                )

            func_entries.append(
                {
                    "name": fn.name,
                    "source_file": fn.source_file,
                    "mode_eligibility": mode_elig,
                    "return_type": fn.return_type,
                    "return_classification": fn.return_classification,
                    "promoted_return_type": promoted_ret,
                    "return_reasons": sorted(fn.return_reasons),
                    "parameters": param_dicts,
                    "locals": local_dicts,
                    "callees": sorted(fn.callees),
                    "guest32_reasons": sorted(fn.guest32_reasons),
                }
            )

        field_entries: list[dict[str, Any]] = []
        ptr_fields = scalar_fields = g32_fields = 0
        for (sid, off), fs in sorted(self.fields.items()):
            if fs.classification == POINTER:
                ptr_fields += 1
            elif fs.classification == GUEST32_REQUIRED:
                g32_fields += 1
            else:
                scalar_fields += 1
            field_entries.append(
                {
                    "struct_id": sid,
                    "offset": off,
                    "offset_hex": hex(off),
                    "classification": fs.classification,
                    "reasons": sorted(fs.reasons),
                }
            )

        return {
            "schema": REPORT_SCHEMA,
            "iterations": iterations,
            "converged": converged,
            "summary": {
                "total_functions": len(func_entries),
                "native64_functions": native64_count,
                "guest32_only_functions": guest32_count,
                "total_parameters": total_params,
                "pointer_parameters": ptr_params,
                "scalar_parameters": scalar_params,
                "guest32_required_parameters": g32_params,
                "total_locals": total_locals,
                "pointer_locals": ptr_locals,
                "scalar_locals": scalar_locals,
                "guest32_required_locals": g32_locals,
                "total_fields": len(field_entries),
                "pointer_fields": ptr_fields,
                "scalar_fields": scalar_fields,
                "guest32_required_fields": g32_fields,
            },
            "functions": func_entries,
            "struct_fields": field_entries,
        }


# ---------------------------------------------------------------------------
# Code Emission
# ---------------------------------------------------------------------------


def _emit_promoted_source(
    source: str,
    funcs: list[FunctionIR],
    pointer_type: str = "std::uintptr_t",
) -> str:
    """Apply surgical span-based promotions and mode_eligibility annotations."""
    # Collect (start, end, replacement) edits; non-overlapping.
    edits: list[tuple[int, int, str]] = []

    for fn in funcs:
        has_guest32 = (
            bool(fn.guest32_reasons)
            or fn.return_classification == GUEST32_REQUIRED
            or any(v.classification == GUEST32_REQUIRED for v in fn.all_vars())
        )
        mode_elig = "guest32_only" if has_guest32 else "native64"

        # Insert mode_eligibility comment right before the function
        line_start = source.rfind("\n", 0, fn.func_start) + 1
        indent = ""
        k = line_start
        while k < len(source) and source[k] in (" ", "\t"):
            indent += source[k]
            k += 1
        if has_guest32:
            reasons_str = ", ".join(sorted(fn.guest32_reasons)) if fn.guest32_reasons else "guest32_required"
            tag = f"{indent}// win2win: mode_eligibility=guest32_only ({reasons_str})\n"
        else:
            tag = f"{indent}// win2win: mode_eligibility=native64\n"
        edits.append((line_start, line_start, tag))

        if mode_elig != "native64":
            # Fail-closed: do not widen types in guest32_only functions
            continue

        # Promote return type if eligible
        if fn.return_classification == POINTER and _is_promotable_u32(fn.return_type):
            edits.append((fn.return_type_span.start, fn.return_type_span.end, pointer_type))

        # Promote parameters
        for p in fn.params:
            if p.classification == POINTER and _is_promotable_u32(p.original_type):
                edits.append((p.type_span.start, p.type_span.end, pointer_type))

        # Promote locals
        for loc in fn.locals.values():
            if loc.classification == POINTER and _is_promotable_u32(loc.original_type):
                edits.append((loc.type_span.start, loc.type_span.end, pointer_type))

    # Apply edits from right to left so offsets stay valid
    edits.sort(key=lambda e: (e[0], e[1]), reverse=True)
    out = source
    for start, end, repl in edits:
        out = out[:start] + repl + out[end:]
    return out


# ---------------------------------------------------------------------------
# Public Python API
# ---------------------------------------------------------------------------


def analyze_cpp_source(
    source: str,
    *,
    source_name: str = "<memory>",
    pointer_type: str = "std::uintptr_t",
) -> dict[str, Any]:
    """Analyze a single C++20 source string and return a `win2win.pointer-promotion.v1` report."""
    funcs = parse_functions(source, source_file=source_name)
    analyzer = PointerPromotionAnalyzer(funcs)
    iterations, converged = analyzer.run()
    return analyzer.build_report(iterations, converged, pointer_type=pointer_type)


def promote_cpp_source(
    source: str,
    *,
    source_name: str = "<memory>",
    pointer_type: str = "std::uintptr_t",
) -> tuple[str, dict[str, Any]]:
    """Analyze and emit promoted C++20 source alongside its `win2win.pointer-promotion.v1` report."""
    funcs = parse_functions(source, source_file=source_name)
    analyzer = PointerPromotionAnalyzer(funcs)
    iterations, converged = analyzer.run()
    report = analyzer.build_report(iterations, converged, pointer_type=pointer_type)
    promoted = _emit_promoted_source(source, funcs, pointer_type=pointer_type)
    return promoted, report


def _discover_cpp_files(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    exts = {".cpp", ".cc", ".cxx", ".hpp", ".h"}
    return sorted(
        p for p in input_path.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )


def analyze_directory(
    input_dir: Path | str,
    *,
    out_dir: Path | str | None = None,
    report_out: Path | str | None = None,
    pointer_type: str = "std::uintptr_t",
) -> dict[str, Any]:
    """Analyze all C++ files in a file or directory jointly (inter-procedural across files)."""
    in_path = Path(input_dir)
    files = _discover_cpp_files(in_path)
    sources: dict[Path, str] = {}
    funcs_by_file: dict[Path, list[FunctionIR]] = {}
    all_funcs: list[FunctionIR] = []

    for fp in files:
        text = fp.read_text(encoding="utf-8")
        sources[fp] = text
        rel = fp.name if in_path.is_file() else str(fp.relative_to(in_path)).replace("\\", "/")
        parsed = parse_functions(text, source_file=rel)
        funcs_by_file[fp] = parsed
        all_funcs.extend(parsed)

    analyzer = PointerPromotionAnalyzer(all_funcs)
    iterations, converged = analyzer.run()
    report = analyzer.build_report(iterations, converged, pointer_type=pointer_type)

    if out_dir is not None:
        out_root = Path(out_dir)
        out_root.mkdir(parents=True, exist_ok=True)
        for fp in files:
            rel = Path(fp.name) if in_path.is_file() else fp.relative_to(in_path)
            dest = out_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            promoted = _emit_promoted_source(
                sources[fp], funcs_by_file[fp], pointer_type=pointer_type
            )
            dest.write_text(promoted, encoding="utf-8")

    if report_out is not None:
        rp = Path(report_out)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pointer_promoter.py",
        description=(
            "Win2Win Pointer vs. Integer Dataflow Promotion Engine "
            f"(schema: {REPORT_SCHEMA})"
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Input C++ source file or directory of recovered/raised C++20 files.",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional output directory for promoted C++20 sources.",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help=f"Optional output path for the {REPORT_SCHEMA} JSON report.",
    )
    parser.add_argument(
        "--pointer-type",
        default="std::uintptr_t",
        help="Target C++ type for promoted pointers (default: std::uintptr_t).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = analyze_directory(
        args.input,
        out_dir=args.out_dir,
        report_out=args.report_out,
        pointer_type=args.pointer_type,
    )
    if args.report_out is None:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
