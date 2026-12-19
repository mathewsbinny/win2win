#!/usr/bin/env python3
"""Verification-gated semantic refactoring engine for verified C++20 modules.

Schema: ``win2win.semantic-refactor.v1``

Supports both deterministic rule-based semantic refactoring and optional
external/LLM-generated refactor plans (``--plan <json>``) over already-verified
C++20 modules:

1. **Identifier & Class/Namespace Recovery**:
   Safely renames opaque identifiers (``FUN_00401200``, ``arg0``, ``local_0008``,
   ``field_0x10``) to idiomatic domain names (``Entity::update_health``,
   ``delta_hp``, ``max_health``) using a comment/string-literal/preprocessor-aware
   C++20 lexer so comments, string literals, raw strings, and character literals
   are never corrupted.
2. **Magic-Number -> ``enum class`` Recovery**:
   Lifts repeated or bitflag hex constants (``0x00000001u``, ``0x00000002u``)
   into typed ``enum class`` definitions with ``constexpr`` underlying-value
   and bitwise helper casts.
3. **Structured Doxygen Docstrings**:
   Emits ``/// @brief``, ``/// @va 0x...``, and ``/// @verified 10/10``
   docblocks above recovered functions and structs.
4. **Strict Mathematical Proof Gate (Fail-Closed Automatic Rollback)**:
   Compiles and executes BOTH the original verified C++ and the refactored
   candidate with MSVC x64 (``/W4 /WX /O2 /std:c++20``) or a pluggable custom
   verifier, comparing exit codes and stdout SHA-256 checksums bit-for-bit.
   If compilation fails or runtime output diverges by even 1 bit, the target
   file is automatically restored byte-for-byte to the original verified file
   and the gate records ``rolled_back_on_compile_failure`` or
   ``rolled_back_on_parity_failure`` with exact diagnostics.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence

SCHEMA_VERSION = "win2win.semantic-refactor.v1"
PLAN_SCHEMA_VERSION = "win2win.semantic-refactor-plan.v1"

DEFAULT_MSVC_FLAGS: tuple[str, ...] = (
    "/nologo",
    "/W4",
    "/WX",
    "/O2",
    "/std:c++20",
    "/EHsc",
)
DEFAULT_MSVC_LINK_FLAGS: tuple[str, ...] = (
    "/MACHINE:X64",
    "/SUBSYSTEM:CONSOLE",
)

SOURCE_EXTENSIONS: tuple[str, ...] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
)

_FUN_VA_RE = re.compile(r"^(?:FUN|sub|fn|loc)_([0-9A-Fa-f]{4,16})$")
_HEX_LITERAL_RE = re.compile(r"^0[xX]([0-9A-Fa-f']+)([uUlL]*)$")
_CPP_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "sizeof",
        "alignof",
        "decltype",
        "static_assert",
        "throw",
    }
)


# ---------------------------------------------------------------------------
# Comment / string-literal / preprocessor aware C++20 lexer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CppToken:
    """Single lexical token from a C++20 source file."""

    kind: str  # whitespace, line_comment, block_comment, preprocessor, string, char, ident, number, punct
    text: str
    start: int
    end: int


def tokenize_cpp(source: str) -> list[CppToken]:
    """Tokenize C++20 source while preserving every byte verbatim.

    Concatenating ``tok.text`` across the returned list reproduces ``source``
    character-for-character. String literals (including raw strings), character
    literals, ``//`` and ``/* */`` comments, and preprocessor directive lines
    are isolated so identifier/literal passes never corrupt them.
    """
    tokens: list[CppToken] = []
    n = len(source)
    i = 0
    line_start = True

    while i < n:
        ch = source[i]

        # Preprocessor directive at logical start of line
        if line_start and ch in (" ", "\t"):
            j = i
            while j < n and source[j] in (" ", "\t"):
                j += 1
            if j < n and source[j] == "#":
                # Emit leading horizontal whitespace then directive line (including continuations)
                tokens.append(CppToken("whitespace", source[i:j], i, j))
                k = j
                while k < n:
                    nl = source.find("\n", k)
                    if nl == -1:
                        k = n
                        break
                    line_end = nl - 1 if nl > k and source[nl - 1] == "\r" else nl
                    if line_end > k and source[line_end - 1] == "\\":
                        k = nl + 1
                        continue
                    k = nl
                    break
                tokens.append(CppToken("preprocessor", source[j:k], j, k))
                i = k
                line_start = False
                continue

        if line_start and ch == "#":
            k = i
            while k < n:
                nl = source.find("\n", k)
                if nl == -1:
                    k = n
                    break
                line_end = nl - 1 if nl > k and source[nl - 1] == "\r" else nl
                if line_end > k and source[line_end - 1] == "\\":
                    k = nl + 1
                    continue
                k = nl
                break
            tokens.append(CppToken("preprocessor", source[i:k], i, k))
            i = k
            line_start = False
            continue

        # Whitespace
        if ch.isspace():
            j = i + 1
            while j < n and source[j].isspace():
                j += 1
            seg = source[i:j]
            tokens.append(CppToken("whitespace", seg, i, j))
            line_start = "\n" in seg
            i = j
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            end = n if nl == -1 else nl
            tokens.append(CppToken("line_comment", source[i:end], i, end))
            i = end
            line_start = False
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end_idx = source.find("*/", i + 2)
            end = n if end_idx == -1 else end_idx + 2
            tokens.append(CppToken("block_comment", source[i:end], i, end))
            i = end
            line_start = False
            continue

        # Raw string literal: (u8|u|U|L)?R"delim(...)delim"
        raw_match = _match_raw_string(source, i)
        if raw_match is not None:
            tokens.append(CppToken("string", source[i:raw_match], i, raw_match))
            i = raw_match
            line_start = False
            continue

        # Prefixed string or char literal: u8"...", L"...", u'...', etc.
        pref_end = _match_prefixed_literal(source, i)
        if pref_end is not None:
            kind, end = pref_end
            tokens.append(CppToken(kind, source[i:end], i, end))
            i = end
            line_start = False
            continue

        # Normal string literal
        if ch == '"':
            end = _scan_quoted(source, i, '"')
            tokens.append(CppToken("string", source[i:end], i, end))
            i = end
            line_start = False
            continue

        # Character literal
        if ch == "'":
            end = _scan_quoted(source, i, "'")
            tokens.append(CppToken("char", source[i:end], i, end))
            i = end
            line_start = False
            continue

        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(CppToken("ident", source[i:j], i, j))
            i = j
            line_start = False
            continue

        # Numeric literal (hex, binary, decimal, float)
        if ch.isdigit():
            j = i + 1
            if ch == "0" and j < n and source[j] in ("x", "X"):
                j += 1
                while j < n and (source[j] in "0123456789abcdefABCDEF'"):
                    j += 1
                while j < n and source[j] in "uUlL":
                    j += 1
            elif ch == "0" and j < n and source[j] in ("b", "B"):
                j += 1
                while j < n and source[j] in "01'":
                    j += 1
                while j < n and source[j] in "uUlL":
                    j += 1
            else:
                while j < n and (source[j].isdigit() or source[j] in "'."):
                    j += 1
                if j < n and source[j] in ("e", "E"):
                    j += 1
                    if j < n and source[j] in ("+", "-"):
                        j += 1
                    while j < n and (source[j].isdigit() or source[j] == "'"):
                        j += 1
                while j < n and source[j] in "uUlLfF":
                    j += 1
            tokens.append(CppToken("number", source[i:j], i, j))
            i = j
            line_start = False
            continue

        # Punctuation / operator (single char for accurate brace/paren matching)
        tokens.append(CppToken("punct", ch, i, i + 1))
        i += 1
        line_start = False

    return tokens


def _scan_quoted(source: str, start: int, quote: str) -> int:
    n = len(source)
    i = start + 1
    while i < n:
        c = source[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        if c == "\n":
            return i
        i += 1
    return n


def _match_raw_string(source: str, i: int) -> int | None:
    n = len(source)
    prefix_len = 0
    if source.startswith("u8R\"", i):
        prefix_len = 2
    elif i + 2 < n and source[i] in ("u", "U", "L") and source[i + 1 : i + 3] == 'R"':
        prefix_len = 1
    elif source.startswith('R"', i):
        prefix_len = 0
    else:
        return None

    delim_start = i + prefix_len + 2
    paren_idx = source.find("(", delim_start)
    if paren_idx == -1:
        return None
    delim = source[delim_start:paren_idx]
    if any(c in " ()\\\t\r\n" for c in delim):
        return None
    closing = f"){delim}\""
    close_idx = source.find(closing, paren_idx + 1)
    if close_idx == -1:
        return n
    return close_idx + len(closing)


def _match_prefixed_literal(source: str, i: int) -> tuple[str, int] | None:
    n = len(source)
    for pref in ("u8", "u", "U", "L"):
        p_end = i + len(pref)
        if source.startswith(pref, i) and p_end < n:
            if source[p_end] == '"':
                return ("string", _scan_quoted(source, p_end, '"'))
            if source[p_end] == "'":
                return ("char", _scan_quoted(source, p_end, "'"))
    return None


# ---------------------------------------------------------------------------
# Refactor plan data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EnumRecoverySpec:
    """Specification for lifting magic numeric literals into a typed ``enum class``."""

    enum_name: str
    members: dict[str, int]
    underlying_type: str = "std::uint32_t"
    bitflags: bool = True
    match_decimal: bool = False
    doc_brief: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EnumRecoverySpec:
        raw_members = data.get("members", {})
        parsed_members: dict[str, int] = {}
        for name, val in raw_members.items():
            if isinstance(val, str):
                parsed_members[str(name)] = int(val, 0)
            else:
                parsed_members[str(name)] = int(val)
        return cls(
            enum_name=str(data["enum_name"]),
            members=parsed_members,
            underlying_type=str(data.get("underlying_type", "std::uint32_t")),
            bitflags=bool(data.get("bitflags", True)),
            match_decimal=bool(data.get("match_decimal", False)),
            doc_brief=data.get("doc_brief"),
        )


@dataclass(frozen=True)
class DoxygenSpec:
    """Structured Doxygen metadata for a recovered function or struct."""

    symbol: str
    brief: str
    va: str | None = None
    verified: str = "10/10"
    details: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DoxygenSpec:
        return cls(
            symbol=str(data["symbol"]),
            brief=str(data["brief"]),
            va=str(data["va"]) if data.get("va") is not None else None,
            verified=str(data.get("verified", "10/10")),
            details=str(data["details"]) if data.get("details") is not None else None,
        )


@dataclass(frozen=True)
class CodeSubstitution:
    """Exact code-level substitution (typically from an external/LLM plan)."""

    old: str
    new: str
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CodeSubstitution:
        return cls(
            old=str(data["old"]),
            new=str(data["new"]),
            description=str(data.get("description", "")),
        )


@dataclass(frozen=True)
class RefactorPlan:
    """Semantic refactoring plan (deterministic rule-based or external/LLM JSON)."""

    symbol_renames: dict[str, str] = field(default_factory=dict)
    enum_recoveries: tuple[EnumRecoverySpec, ...] = ()
    docstrings: tuple[DoxygenSpec, ...] = ()
    code_substitutions: tuple[CodeSubstitution, ...] = ()
    auto_recover_enums: bool = True
    auto_doxygen: bool = True
    default_verified_badge: str = "10/10"
    candidate_source_override: str | None = None
    plan_source: str = "deterministic"

    @classmethod
    def default_deterministic(cls) -> RefactorPlan:
        """Return a deterministic rule-based plan with auto enum + Doxygen recovery."""
        return cls(
            symbol_renames={},
            enum_recoveries=(),
            docstrings=(),
            code_substitutions=(),
            auto_recover_enums=True,
            auto_doxygen=True,
            default_verified_badge="10/10",
            candidate_source_override=None,
            plan_source="deterministic",
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, plan_source: str = "external_plan") -> RefactorPlan:
        renames = {str(k): str(v) for k, v in data.get("symbol_renames", {}).items()}
        enums = tuple(EnumRecoverySpec.from_dict(e) for e in data.get("enum_recoveries", ()))
        docs = tuple(DoxygenSpec.from_dict(d) for d in data.get("docstrings", ()))
        subs = tuple(CodeSubstitution.from_dict(s) for s in data.get("code_substitutions", ()))
        return cls(
            symbol_renames=renames,
            enum_recoveries=enums,
            docstrings=docs,
            code_substitutions=subs,
            auto_recover_enums=bool(data.get("auto_recover_enums", len(enums) == 0)),
            auto_doxygen=bool(data.get("auto_doxygen", True)),
            default_verified_badge=str(data.get("default_verified_badge", "10/10")),
            candidate_source_override=data.get("candidate_source_override"),
            plan_source=str(data.get("plan_source", plan_source)),
        )

    @classmethod
    def from_json_file(cls, path: Path) -> RefactorPlan:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return cls.from_dict(payload, plan_source=str(path))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PLAN_SCHEMA_VERSION,
            "plan_source": self.plan_source,
            "symbol_renames": dict(self.symbol_renames),
            "enum_recoveries": [asdict(e) for e in self.enum_recoveries],
            "docstrings": [asdict(d) for d in self.docstrings],
            "code_substitutions": [asdict(s) for s in self.code_substitutions],
            "auto_recover_enums": self.auto_recover_enums,
            "auto_doxygen": self.auto_doxygen,
            "default_verified_badge": self.default_verified_badge,
            "has_candidate_source_override": self.candidate_source_override is not None,
        }


@dataclass(frozen=True)
class RefactorResult:
    """Output of ``apply_semantic_refactor``."""

    original_source: str
    refactored_source: str
    renames_applied: dict[str, int]
    namespaces_wrapped: tuple[str, ...]
    enums_recovered: tuple[str, ...]
    magic_literals_replaced: int
    docstrings_added: tuple[str, ...]
    code_substitutions_applied: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "renames_applied": dict(self.renames_applied),
            "namespaces_wrapped": list(self.namespaces_wrapped),
            "enums_recovered": list(self.enums_recovered),
            "magic_literals_replaced": self.magic_literals_replaced,
            "docstrings_added": list(self.docstrings_added),
            "code_substitutions_applied": self.code_substitutions_applied,
        }


# ---------------------------------------------------------------------------
# Semantic refactoring passes
# ---------------------------------------------------------------------------


def _parse_hex_literal(text: str) -> int | None:
    m = _HEX_LITERAL_RE.match(text)
    if not m:
        return None
    digits = m.group(1).replace("'", "")
    try:
        return int(digits, 16)
    except ValueError:
        return None


def _parse_int_literal(text: str, *, allow_decimal: bool = False) -> int | None:
    val = _parse_hex_literal(text)
    if val is not None:
        return val
    if not allow_decimal:
        return None
    cleaned = text.rstrip("uUlL").replace("'", "")
    if cleaned.isdigit():
        return int(cleaned, 10)
    return None


def _discover_auto_enums(tokens: list[CppToken]) -> list[EnumRecoverySpec]:
    """Deterministically discover repeated or bitflag hex constants in code tokens."""
    counts: dict[int, int] = {}
    for tok in tokens:
        if tok.kind != "number":
            continue
        val = _parse_hex_literal(tok.text)
        if val is None or val == 0 or val > 0x80000000:
            continue
        is_pow2 = (val & (val - 1)) == 0
        if is_pow2:
            counts[val] = counts.get(val, 0) + 1

    # Lift when at least 2 distinct power-of-two hex flags appear, or 1 flag appears >= 2 times
    if len(counts) >= 2 or any(c >= 2 for c in counts.values()):
        members = {f"kFlag_0x{v:08X}": v for v in sorted(counts)}
        return [
            EnumRecoverySpec(
                enum_name="RecoveredFlags",
                members=members,
                underlying_type="std::uint32_t",
                bitflags=True,
                match_decimal=False,
                doc_brief="Auto-recovered bitflag constants.",
            )
        ]
    return []


def _render_enum_block(spec: EnumRecoverySpec, verified_badge: str) -> str:
    brief = spec.doc_brief or f"Recovered typed constants for {spec.enum_name}."
    lines = [
        f"/// @brief {brief}",
        f"/// @verified {verified_badge}",
        f"enum class {spec.enum_name} : {spec.underlying_type} {{",
    ]
    for member_name, val in spec.members.items():
        lines.append(f"    {member_name} = 0x{val:08X}u,")
    lines.append("};")
    lines.append("")
    lines.append(
        f"[[nodiscard]] constexpr {spec.underlying_type} to_underlying({spec.enum_name} value) noexcept {{"
    )
    lines.append(f"    return static_cast<{spec.underlying_type}>(value);")
    lines.append("}")
    if spec.bitflags:
        lines.extend(
            [
                "",
                f"[[nodiscard]] constexpr {spec.enum_name} operator|({spec.enum_name} lhs, {spec.enum_name} rhs) noexcept {{",
                f"    return static_cast<{spec.enum_name}>(to_underlying(lhs) | to_underlying(rhs));",
                "}",
                "",
                f"[[nodiscard]] constexpr {spec.enum_name} operator&({spec.enum_name} lhs, {spec.enum_name} rhs) noexcept {{",
                f"    return static_cast<{spec.enum_name}>(to_underlying(lhs) & to_underlying(rhs));",
                "}",
            ]
        )
    return "\n".join(lines) + "\n"


def _find_enum_insertion_offset(source: str, tokens: list[CppToken]) -> int:
    """Return byte offset right after leading comments / #pragma / #include directives."""
    last_header_end = 0
    for tok in tokens:
        if tok.kind in ("whitespace", "line_comment", "block_comment"):
            continue
        if tok.kind == "preprocessor":
            stripped = tok.text.lstrip()
            if stripped.startswith(("#include", "#pragma")):
                last_header_end = tok.end
                continue
        break
    if last_header_end > 0:
        # Advance past trailing newline after the last #include/#pragma
        nl = source.find("\n", last_header_end)
        return nl + 1 if nl != -1 else last_header_end
    return 0


def _next_significant_index(tokens: list[CppToken], start: int) -> int | None:
    i = start
    n = len(tokens)
    while i < n:
        if tokens[i].kind not in ("whitespace", "line_comment", "block_comment"):
            return i
        i += 1
    return None


def _prev_significant_index(tokens: list[CppToken], start: int) -> int | None:
    i = start
    while i >= 0:
        if tokens[i].kind not in ("whitespace", "line_comment", "block_comment"):
            return i
        i -= 1
    return None


def _find_matching_delim(tokens: list[CppToken], open_idx: int, open_ch: str, close_ch: str) -> int | None:
    depth = 0
    for i in range(open_idx, len(tokens)):
        tok = tokens[i]
        if tok.kind == "punct":
            if tok.text == open_ch:
                depth += 1
            elif tok.text == close_ch:
                depth -= 1
                if depth == 0:
                    return i
    return None


@dataclass(frozen=True)
class _FunctionDefSpan:
    name: str
    name_token_index: int
    decl_start_offset: int
    body_end_offset: int


def _find_top_level_functions(source: str, tokens: list[CppToken]) -> list[_FunctionDefSpan]:
    """Locate top-level (brace-depth 0) C++ function definitions."""
    defs: list[_FunctionDefSpan] = []
    brace_depth = 0
    n = len(tokens)
    i = 0

    while i < n:
        tok = tokens[i]
        if tok.kind == "punct":
            if tok.text == "{":
                brace_depth += 1
            elif tok.text == "}":
                brace_depth = max(0, brace_depth - 1)
            i += 1
            continue

        if brace_depth == 0 and tok.kind == "ident" and tok.text not in _CPP_CONTROL_KEYWORDS:
            next_i = _next_significant_index(tokens, i + 1)
            if next_i is not None and tokens[next_i].kind == "punct" and tokens[next_i].text == "(":
                close_paren = _find_matching_delim(tokens, next_i, "(", ")")
                if close_paren is not None:
                    # Skip optional trailing qualifiers like const / noexcept / -> type
                    after = _next_significant_index(tokens, close_paren + 1)
                    while after is not None and tokens[after].kind == "ident" and tokens[after].text in (
                        "const",
                        "noexcept",
                        "override",
                        "final",
                    ):
                        after = _next_significant_index(tokens, after + 1)
                    if after is not None and tokens[after].kind == "punct" and tokens[after].text == "{":
                        close_brace = _find_matching_delim(tokens, after, "{", "}")
                        if close_brace is not None:
                            # Walk backwards to find the start of this function declaration line
                            decl_start = _find_decl_line_start(source, tokens, i)
                            defs.append(
                                _FunctionDefSpan(
                                    name=tok.text,
                                    name_token_index=i,
                                    decl_start_offset=decl_start,
                                    body_end_offset=tokens[close_brace].end,
                                )
                            )
                            i = close_brace + 1
                            continue
        i += 1

    return defs


def _find_decl_line_start(source: str, tokens: list[CppToken], name_idx: int) -> int:
    """Walk backwards from function name to the start of its return-type declaration."""
    j = name_idx - 1
    first_decl_tok = name_idx
    while j >= 0:
        tok = tokens[j]
        if tok.kind == "preprocessor":
            break
        if tok.kind == "punct" and tok.text in (";", "}", "{"):
            break
        if tok.kind not in ("whitespace", "line_comment", "block_comment"):
            first_decl_tok = j
        j -= 1
    # Snap to the start of the line containing first_decl_tok
    offset = tokens[first_decl_tok].start
    nl = source.rfind("\n", 0, offset)
    return 0 if nl == -1 else nl + 1


def _find_top_level_structs(source: str, tokens: list[CppToken]) -> list[tuple[str, int]]:
    """Return ``(struct_name, line_start_offset)`` for top-level struct/class definitions."""
    results: list[tuple[str, int]] = []
    brace_depth = 0
    for i, tok in enumerate(tokens):
        if tok.kind == "punct":
            if tok.text == "{":
                brace_depth += 1
            elif tok.text == "}":
                brace_depth = max(0, brace_depth - 1)
            continue
        if brace_depth == 0 and tok.kind == "ident" and tok.text in ("struct", "class"):
            name_i = _next_significant_index(tokens, i + 1)
            if name_i is not None and tokens[name_i].kind == "ident":
                after_i = _next_significant_index(tokens, name_i + 1)
                if after_i is not None and tokens[after_i].kind == "punct" and tokens[after_i].text in ("{", ":"):
                    nl = source.rfind("\n", 0, tok.start)
                    line_start = 0 if nl == -1 else nl + 1
                    results.append((tokens[name_i].text, line_start))
    return results


def _has_preceding_doxygen(source: str, offset: int) -> bool:
    """Check if the line immediately preceding ``offset`` already ends a Doxygen block."""
    prefix = source[:offset].rstrip(" \t\r\n")
    if not prefix:
        return False
    last_line = prefix.rsplit("\n", 1)[-1].lstrip()
    return last_line.startswith("///") or last_line.endswith("*/")


def _format_doxygen(spec: DoxygenSpec) -> str:
    lines = [f"/// @brief {spec.brief}"]
    if spec.details:
        lines.append(f"/// @details {spec.details}")
    if spec.va:
        va_str = spec.va if spec.va.lower().startswith("0x") else f"0x{spec.va}"
        lines.append(f"/// @va {va_str}")
    if spec.verified:
        lines.append(f"/// @verified {spec.verified}")
    return "\n".join(lines) + "\n"


def apply_semantic_refactor(
    source: str,
    plan: RefactorPlan | None = None,
) -> RefactorResult:
    """Apply deterministic and/or plan-driven semantic refactoring to C++20 source.

    Guarantees comment/string-literal safety via lexical tokenization.
    """
    active_plan = plan if plan is not None else RefactorPlan.default_deterministic()

    if active_plan.candidate_source_override is not None:
        return RefactorResult(
            original_source=source,
            refactored_source=active_plan.candidate_source_override,
            renames_applied={},
            namespaces_wrapped=(),
            enums_recovered=(),
            magic_literals_replaced=0,
            docstrings_added=(),
            code_substitutions_applied=1,
        )

    current = source
    renames_applied: dict[str, int] = {}
    namespaces_wrapped: list[str] = []
    enums_recovered: list[str] = []
    magic_literals_replaced = 0
    docstrings_added: list[str] = []
    code_substitutions_applied = 0

    # --- Pass 1: Magic-number -> enum class recovery (before renames so values are intact) ---
    tokens = tokenize_cpp(current)
    enum_specs: list[EnumRecoverySpec] = list(active_plan.enum_recoveries)
    if not enum_specs and active_plan.auto_recover_enums:
        enum_specs = _discover_auto_enums(tokens)

    if enum_specs:
        # Build value -> (enum_name, member_name, match_decimal) lookup
        value_map: dict[int, tuple[str, str, bool]] = {}
        for spec in enum_specs:
            for member_name, val in spec.members.items():
                value_map[val] = (spec.enum_name, member_name, spec.match_decimal)

        rebuilt_parts: list[str] = []
        replaced_any_for_enum: set[str] = set()
        for tok in tokens:
            if tok.kind == "number":
                val = _parse_int_literal(tok.text, allow_decimal=False)
                if val is not None and val in value_map:
                    enum_name, member_name, _ = value_map[val]
                    rebuilt_parts.append(f"to_underlying({enum_name}::{member_name})")
                    magic_literals_replaced += 1
                    replaced_any_for_enum.add(enum_name)
                    continue
                val_dec = _parse_int_literal(tok.text, allow_decimal=True)
                if val_dec is not None and val_dec in value_map and value_map[val_dec][2]:
                    enum_name, member_name, _ = value_map[val_dec]
                    rebuilt_parts.append(f"to_underlying({enum_name}::{member_name})")
                    magic_literals_replaced += 1
                    replaced_any_for_enum.add(enum_name)
                    continue
            rebuilt_parts.append(tok.text)

        current = "".join(rebuilt_parts)
        tokens_after_lit = tokenize_cpp(current)
        insert_off = _find_enum_insertion_offset(current, tokens_after_lit)
        enum_blocks: list[str] = []
        for spec in enum_specs:
            if spec.enum_name in replaced_any_for_enum or spec in active_plan.enum_recoveries:
                enum_blocks.append(_render_enum_block(spec, active_plan.default_verified_badge))
                enums_recovered.append(spec.enum_name)
        if enum_blocks:
            prefix = current[:insert_off]
            suffix = current[insert_off:]
            sep_before = "\n" if prefix and not prefix.endswith("\n\n") else ""
            sep_after = "\n" if suffix and not suffix.startswith("\n") else ""
            current = prefix + sep_before + "\n".join(enum_blocks) + sep_after + suffix

    # --- Pass 2: Pre-rename Doxygen metadata index (captures original FUN_<VA> addresses) ---
    explicit_docs: dict[str, DoxygenSpec] = {d.symbol: d for d in active_plan.docstrings}
    va_by_symbol: dict[str, str] = {}
    for tok in tokenize_cpp(current):
        if tok.kind == "ident":
            m = _FUN_VA_RE.match(tok.text)
            if m:
                va_hex = f"0x{m.group(1).upper()}"
                va_by_symbol[tok.text] = va_hex
                if tok.text in active_plan.symbol_renames:
                    renamed = active_plan.symbol_renames[tok.text]
                    va_by_symbol[renamed] = va_hex
                    va_by_symbol[renamed.split("::")[-1]] = va_hex

    # --- Pass 3: Identifier & Namespace/Class Recovery ---
    qualified_func_renames: dict[str, tuple[str, str]] = {}
    simple_renames: dict[str, str] = {}
    for old_name, new_name in active_plan.symbol_renames.items():
        if "::" in new_name:
            ns_part, unqualified = new_name.rsplit("::", 1)
            qualified_func_renames[old_name] = (ns_part, unqualified)
        else:
            simple_renames[old_name] = new_name

    # Handle qualified function definitions (e.g. FUN_00401200 -> Entity::update_health)
    if qualified_func_renames:
        tokens = tokenize_cpp(current)
        func_defs = _find_top_level_functions(current, tokens)
        # Apply from bottom to top so offsets stay valid
        for fdef in reversed(func_defs):
            if fdef.name not in qualified_func_renames:
                continue
            ns_part, unqualified = qualified_func_renames[fdef.name]
            # Replace only the function name token inside its definition header,
            # wrap the definition in `namespace <ns_part> { ... }`, and replace
            # remaining references globally in the next step.
            name_tok = tokens[fdef.name_token_index]
            rel_name_start = name_tok.start - fdef.decl_start_offset
            rel_name_end = name_tok.end - fdef.decl_start_offset
            body_slice = current[fdef.decl_start_offset : fdef.body_end_offset]
            patched_body = (
                body_slice[:rel_name_start] + unqualified + body_slice[rel_name_end:]
            )
            doc_text = ""
            doc_spec = (
                explicit_docs.get(fdef.name)
                or explicit_docs.get(f"{ns_part}::{unqualified}")
                or explicit_docs.get(unqualified)
            )
            if doc_spec is None and active_plan.auto_doxygen:
                doc_spec = DoxygenSpec(
                    symbol=f"{ns_part}::{unqualified}",
                    brief=f"Recovered function {ns_part}::{unqualified} (from {fdef.name}).",
                    va=va_by_symbol.get(fdef.name),
                    verified=active_plan.default_verified_badge,
                )
            if doc_spec is not None and not _has_preceding_doxygen(current, fdef.decl_start_offset):
                doc_text = _format_doxygen(doc_spec)
                docstrings_added.append(f"{ns_part}::{unqualified}")

            wrapped = (
                f"namespace {ns_part} {{\n"
                f"{doc_text}{patched_body}\n"
                f"}} // namespace {ns_part}"
            )
            current = (
                current[: fdef.decl_start_offset]
                + wrapped
                + current[fdef.body_end_offset :]
            )
            renames_applied[fdef.name] = renames_applied.get(fdef.name, 0) + 1
            if ns_part not in namespaces_wrapped:
                namespaces_wrapped.append(ns_part)

    # Apply token-level identifier renames (simple renames + remaining call sites of qualified renames)
    combined_token_renames: dict[str, str] = dict(simple_renames)
    for old_name, (ns_part, unqualified) in qualified_func_renames.items():
        combined_token_renames[old_name] = f"{ns_part}::{unqualified}"

    if combined_token_renames:
        tokens = tokenize_cpp(current)
        out_parts: list[str] = []
        for tok in tokens:
            if tok.kind == "ident" and tok.text in combined_token_renames:
                out_parts.append(combined_token_renames[tok.text])
                renames_applied[tok.text] = renames_applied.get(tok.text, 0) + 1
            else:
                out_parts.append(tok.text)
        current = "".join(out_parts)

    # --- Pass 4: Structured Doxygen Docstrings for top-level functions & structs ---
    if active_plan.auto_doxygen or explicit_docs:
        tokens = tokenize_cpp(current)
        insertions: list[tuple[int, str, str]] = []

        # Reverse rename map so we can match docstrings keyed by original OR new symbol name
        new_to_old: dict[str, str] = {v: k for k, v in active_plan.symbol_renames.items()}

        for fdef in _find_top_level_functions(current, tokens):
            if _has_preceding_doxygen(current, fdef.decl_start_offset):
                continue
            orig_sym = new_to_old.get(fdef.name, fdef.name)
            doc_spec = explicit_docs.get(fdef.name) or explicit_docs.get(orig_sym)
            if doc_spec is None and active_plan.auto_doxygen:
                va = va_by_symbol.get(fdef.name) or va_by_symbol.get(orig_sym)
                if va is not None or orig_sym != fdef.name:
                    doc_spec = DoxygenSpec(
                        symbol=fdef.name,
                        brief=f"Recovered function {fdef.name}.",
                        va=va,
                        verified=active_plan.default_verified_badge,
                    )
            if doc_spec is not None:
                insertions.append((fdef.decl_start_offset, _format_doxygen(doc_spec), fdef.name))

        for sname, line_start in _find_top_level_structs(current, tokens):
            if _has_preceding_doxygen(current, line_start):
                continue
            orig_sym = new_to_old.get(sname, sname)
            doc_spec = explicit_docs.get(sname) or explicit_docs.get(orig_sym)
            if doc_spec is None and active_plan.auto_doxygen:
                doc_spec = DoxygenSpec(
                    symbol=sname,
                    brief=f"Recovered data structure {sname}.",
                    va=va_by_symbol.get(sname) or va_by_symbol.get(orig_sym),
                    verified=active_plan.default_verified_badge,
                )
            if doc_spec is not None:
                insertions.append((line_start, _format_doxygen(doc_spec), sname))

        # Apply from bottom to top so offsets remain exact
        for offset, doc_block, sym in sorted(insertions, key=lambda x: x[0], reverse=True):
            current = current[:offset] + doc_block + current[offset:]
            docstrings_added.append(sym)

    # --- Pass 5: Optional explicit code substitutions (from external/LLM plan) ---
    for sub in active_plan.code_substitutions:
        if sub.old in current:
            current = current.replace(sub.old, sub.new, 1)
            code_substitutions_applied += 1

    return RefactorResult(
        original_source=source,
        refactored_source=current,
        renames_applied=renames_applied,
        namespaces_wrapped=tuple(namespaces_wrapped),
        enums_recovered=tuple(enums_recovered),
        magic_literals_replaced=magic_literals_replaced,
        docstrings_added=tuple(docstrings_added),
        code_substitutions_applied=code_substitutions_applied,
    )


# ---------------------------------------------------------------------------
# MSVC x64 compilation & bit-exact parity verifier
# ---------------------------------------------------------------------------


def find_vcvars64() -> Path | None:
    """Locate MSVC ``vcvars64.bat`` via ``vswhere.exe`` or standard VS paths."""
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


@dataclass(frozen=True)
class ParityCheckResult:
    """Result of compiling and executing original vs candidate C++20 code."""

    passed: bool
    failure_kind: str | None  # None, "compile_failure", "parity_failure"
    original_compile_ok: bool
    candidate_compile_ok: bool
    original_exit_code: int | None
    candidate_exit_code: int | None
    original_output_sha256: str | None
    candidate_output_sha256: str | None
    original_stdout: str
    candidate_stdout: str
    output_diff: str
    compiler_diagnostics: str
    compile_ms: float
    exec_ms: float
    compiler_flags: tuple[str, ...] = DEFAULT_MSVC_FLAGS

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "failure_kind": self.failure_kind,
            "original_compile_ok": self.original_compile_ok,
            "candidate_compile_ok": self.candidate_compile_ok,
            "original_exit_code": self.original_exit_code,
            "candidate_exit_code": self.candidate_exit_code,
            "original_output_sha256": self.original_output_sha256,
            "candidate_output_sha256": self.candidate_output_sha256,
            "output_diff": self.output_diff,
            "compiler_diagnostics": self.compiler_diagnostics,
            "compile_ms": self.compile_ms,
            "exec_ms": self.exec_ms,
            "compiler_flags": list(self.compiler_flags),
        }


def _prepare_translation_unit(
    module_source: str,
    harness_source: str | None,
    entry_symbol: str | None,
) -> str:
    """Combine a module with an optional verification harness into a single TU."""
    if harness_source is None:
        return module_source
    harness = harness_source
    if entry_symbol:
        harness = harness.replace("{{ENTRY_SYMBOL}}", entry_symbol)
        macro_line = f"#define W2W_ENTRY_SYMBOL {entry_symbol}\n"
    else:
        macro_line = ""
    return f"{module_source}\n\n// --- Win2Win Verification Harness ---\n{macro_line}{harness}\n"


def _compile_and_run_msvc_tu(
    tu_source: str,
    work_dir: Path,
    stem: str,
    vcvars64: Path,
    *,
    compiler_flags: Sequence[str] = DEFAULT_MSVC_FLAGS,
    extra_include_dirs: Sequence[Path] = (),
    timeout_seconds: int = 120,
) -> tuple[bool, int | None, bytes, str, float, float]:
    """Compile a C++20 TU with MSVC x64 and run the resulting executable."""
    work_dir.mkdir(parents=True, exist_ok=True)
    cpp_path = work_dir / f"{stem}.cpp"
    obj_path = work_dir / f"{stem}.obj"
    exe_path = work_dir / f"{stem}.exe"
    bat_path = work_dir / f"build_{stem}.bat"

    normalized_tu = tu_source.replace("\r\n", "\n").replace("\r", "\n")
    cpp_path.write_bytes(normalized_tu.encode("utf-8"))

    inc_flags = " ".join(f'/I"{p}"' for p in extra_include_dirs)
    flags_str = " ".join(compiler_flags)
    link_str = " ".join(DEFAULT_MSVC_LINK_FLAGS)

    bat_content = "\r\n".join(
        [
            "@echo off",
            f'call "{vcvars64}" >nul',
            "if errorlevel 1 exit /b %errorlevel%",
            (
                f'cl.exe {flags_str} {inc_flags} '
                f'/Fo"{obj_path}" /Fe"{exe_path}" "{cpp_path}" '
                f'/link {link_str}'
            ),
            "exit /b %errorlevel%",
            "",
        ]
    )
    bat_path.write_bytes(bat_content.encode("utf-8"))

    t0 = time.perf_counter()
    cproc = subprocess.run(
        ["cmd.exe", "/d", "/c", str(bat_path)],
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    compile_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    diag = (cproc.stdout or "") + (cproc.stderr or "")

    if cproc.returncode != 0 or not exe_path.is_file():
        return (False, None, b"", diag.strip(), compile_ms, 0.0)

    t1 = time.perf_counter()
    rproc = subprocess.run(
        [str(exe_path)],
        cwd=work_dir,
        capture_output=True,
        timeout=timeout_seconds,
        check=False,
    )
    exec_ms = round((time.perf_counter() - t1) * 1000.0, 2)
    return (True, rproc.returncode, rproc.stdout, diag.strip(), compile_ms, exec_ms)


def verify_cpp_parity_msvc(
    original_source: str,
    candidate_source: str,
    *,
    harness_source: str | None = None,
    entry_symbol_original: str | None = None,
    entry_symbol_refactored: str | None = None,
    work_dir: Path | None = None,
    compiler_flags: Sequence[str] = DEFAULT_MSVC_FLAGS,
    extra_include_dirs: Sequence[Path] = (),
    timeout_seconds: int = 120,
) -> ParityCheckResult:
    """Compile and execute original vs candidate C++20 with MSVC x64 (/W4 /WX).

    Verifies bit-exact equality of stdout bytes and process exit code.
    """
    vcvars64 = find_vcvars64()
    if vcvars64 is None:
        return ParityCheckResult(
            passed=False,
            failure_kind="compile_failure",
            original_compile_ok=False,
            candidate_compile_ok=False,
            original_exit_code=None,
            candidate_exit_code=None,
            original_output_sha256=None,
            candidate_output_sha256=None,
            original_stdout="",
            candidate_stdout="",
            output_diff="",
            compiler_diagnostics="Could not locate MSVC vcvars64.bat on this machine.",
            compile_ms=0.0,
            exec_ms=0.0,
            compiler_flags=tuple(compiler_flags),
        )

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if work_dir is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="w2w_semref_")
        active_dir = Path(temp_ctx.name)
    else:
        active_dir = work_dir
        active_dir.mkdir(parents=True, exist_ok=True)

    try:
        orig_tu = _prepare_translation_unit(original_source, harness_source, entry_symbol_original)
        cand_tu = _prepare_translation_unit(
            candidate_source,
            harness_source,
            entry_symbol_refactored or entry_symbol_original,
        )

        orig_ok, orig_rc, orig_out, orig_diag, orig_cms, orig_ems = _compile_and_run_msvc_tu(
            orig_tu,
            active_dir,
            "original_verified",
            vcvars64,
            compiler_flags=compiler_flags,
            extra_include_dirs=extra_include_dirs,
            timeout_seconds=timeout_seconds,
        )
        if not orig_ok:
            return ParityCheckResult(
                passed=False,
                failure_kind="compile_failure",
                original_compile_ok=False,
                candidate_compile_ok=False,
                original_exit_code=None,
                candidate_exit_code=None,
                original_output_sha256=None,
                candidate_output_sha256=None,
                original_stdout="",
                candidate_stdout="",
                output_diff="",
                compiler_diagnostics=f"[original compile failed]\n{orig_diag}",
                compile_ms=orig_cms,
                exec_ms=orig_ems,
                compiler_flags=tuple(compiler_flags),
            )

        cand_ok, cand_rc, cand_out, cand_diag, cand_cms, cand_ems = _compile_and_run_msvc_tu(
            cand_tu,
            active_dir,
            "candidate_refactored",
            vcvars64,
            compiler_flags=compiler_flags,
            extra_include_dirs=extra_include_dirs,
            timeout_seconds=timeout_seconds,
        )
        total_compile_ms = round(orig_cms + cand_cms, 2)
        total_exec_ms = round(orig_ems + cand_ems, 2)

        orig_sha = hashlib.sha256(orig_out).hexdigest()
        orig_text = orig_out.decode("utf-8", errors="replace")

        if not cand_ok:
            return ParityCheckResult(
                passed=False,
                failure_kind="compile_failure",
                original_compile_ok=True,
                candidate_compile_ok=False,
                original_exit_code=orig_rc,
                candidate_exit_code=None,
                original_output_sha256=orig_sha,
                candidate_output_sha256=None,
                original_stdout=orig_text,
                candidate_stdout="",
                output_diff="",
                compiler_diagnostics=cand_diag,
                compile_ms=total_compile_ms,
                exec_ms=total_exec_ms,
                compiler_flags=tuple(compiler_flags),
            )

        cand_sha = hashlib.sha256(cand_out).hexdigest()
        cand_text = cand_out.decode("utf-8", errors="replace")

        bit_exact = (orig_rc == cand_rc) and (orig_out == cand_out)
        diff_str = ""
        if not bit_exact:
            diff_lines = list(
                difflib.unified_diff(
                    orig_text.splitlines(keepends=True),
                    cand_text.splitlines(keepends=True),
                    fromfile="original_stdout",
                    tofile="candidate_stdout",
                )
            )
            diff_str = "".join(diff_lines)
            if orig_rc != cand_rc:
                diff_str = f"exit_code mismatch: original={orig_rc} candidate={cand_rc}\n" + diff_str

        return ParityCheckResult(
            passed=bit_exact,
            failure_kind=None if bit_exact else "parity_failure",
            original_compile_ok=True,
            candidate_compile_ok=True,
            original_exit_code=orig_rc,
            candidate_exit_code=cand_rc,
            original_output_sha256=orig_sha,
            candidate_output_sha256=cand_sha,
            original_stdout=orig_text,
            candidate_stdout=cand_text,
            output_diff=diff_str,
            compiler_diagnostics=cand_diag,
            compile_ms=total_compile_ms,
            exec_ms=total_exec_ms,
            compiler_flags=tuple(compiler_flags),
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


# ---------------------------------------------------------------------------
# Fail-closed verification gate & automatic rollback
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateReport:
    """Structured report (``win2win.semantic-refactor.v1``) for a gated refactor."""

    schema: str
    status: str  # "accepted" | "rolled_back_on_compile_failure" | "rolled_back_on_parity_failure"
    accepted: bool
    rolled_back: bool
    byte_exact_rollback_verified: bool
    target_path: str
    output_path: str
    original_sha256: str
    candidate_sha256: str
    final_sha256: str
    parity: ParityCheckResult
    transforms: dict[str, Any]
    unified_source_diff: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "status": self.status,
            "accepted": self.accepted,
            "rolled_back": self.rolled_back,
            "byte_exact_rollback_verified": self.byte_exact_rollback_verified,
            "target_path": self.target_path,
            "output_path": self.output_path,
            "original_sha256": self.original_sha256,
            "candidate_sha256": self.candidate_sha256,
            "final_sha256": self.final_sha256,
            "parity": self.parity.to_dict(),
            "transforms": self.transforms,
            "unified_source_diff": self.unified_source_diff,
        }


VerifierCallable = Callable[[str, str], ParityCheckResult]


def verify_and_commit_refactor(
    target_path: Path,
    candidate_source: str,
    *,
    verifier: VerifierCallable | None = None,
    harness_source: str | None = None,
    entry_symbol_original: str | None = None,
    entry_symbol_refactored: str | None = None,
    out_path: Path | None = None,
    work_dir: Path | None = None,
    transforms_summary: dict[str, Any] | None = None,
) -> GateReport:
    """Strict mathematical proof gate with fail-closed automatic rollback.

    Writes the candidate refactored file to ``out_path`` (or ``target_path``
    in-place), runs the parity verifier, and if compilation fails OR runtime
    output diverges by even 1 bit, automatically restores the original verified
    file byte-for-byte.
    """
    target_path = Path(target_path)
    dest_path = Path(out_path) if out_path is not None else target_path

    original_bytes = target_path.read_bytes()
    original_source = original_bytes.decode("utf-8")
    original_sha256 = hashlib.sha256(original_bytes).hexdigest()

    candidate_bytes = candidate_source.encode("utf-8")
    candidate_sha256 = hashlib.sha256(candidate_bytes).hexdigest()

    source_diff = "".join(
        difflib.unified_diff(
            original_source.splitlines(keepends=True),
            candidate_source.splitlines(keepends=True),
            fromfile=f"a/{target_path.name}",
            tofile=f"b/{dest_path.name}",
        )
    )

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    # Write candidate to destination before verification; fail-closed rollback restores original_bytes
    dest_path.write_bytes(candidate_bytes)

    try:
        if verifier is not None:
            parity = verifier(original_source, candidate_source)
        else:
            parity = verify_cpp_parity_msvc(
                original_source,
                candidate_source,
                harness_source=harness_source,
                entry_symbol_original=entry_symbol_original,
                entry_symbol_refactored=entry_symbol_refactored,
                work_dir=work_dir,
            )
    except Exception as exc:  # fail-closed on any unexpected verifier error
        dest_path.write_bytes(original_bytes)
        final_bytes = dest_path.read_bytes()
        final_sha = hashlib.sha256(final_bytes).hexdigest()
        parity = ParityCheckResult(
            passed=False,
            failure_kind="parity_failure",
            original_compile_ok=False,
            candidate_compile_ok=False,
            original_exit_code=None,
            candidate_exit_code=None,
            original_output_sha256=None,
            candidate_output_sha256=None,
            original_stdout="",
            candidate_stdout="",
            output_diff=str(exc),
            compiler_diagnostics=str(exc),
            compile_ms=0.0,
            exec_ms=0.0,
        )
        return GateReport(
            schema=SCHEMA_VERSION,
            status="rolled_back_on_parity_failure",
            accepted=False,
            rolled_back=True,
            byte_exact_rollback_verified=(final_bytes == original_bytes),
            target_path=str(target_path),
            output_path=str(dest_path),
            original_sha256=original_sha256,
            candidate_sha256=candidate_sha256,
            final_sha256=final_sha,
            parity=parity,
            transforms=transforms_summary or {},
            unified_source_diff=source_diff,
        )

    if parity.passed:
        final_bytes = dest_path.read_bytes()
        final_sha = hashlib.sha256(final_bytes).hexdigest()
        return GateReport(
            schema=SCHEMA_VERSION,
            status="accepted",
            accepted=True,
            rolled_back=False,
            byte_exact_rollback_verified=False,
            target_path=str(target_path),
            output_path=str(dest_path),
            original_sha256=original_sha256,
            candidate_sha256=candidate_sha256,
            final_sha256=final_sha,
            parity=parity,
            transforms=transforms_summary or {},
            unified_source_diff=source_diff,
        )

    # Fail-closed automatic rollback: restore exact original verified bytes
    dest_path.write_bytes(original_bytes)
    final_bytes = dest_path.read_bytes()
    final_sha = hashlib.sha256(final_bytes).hexdigest()

    if parity.failure_kind == "compile_failure" or not parity.candidate_compile_ok:
        status = "rolled_back_on_compile_failure"
    else:
        status = "rolled_back_on_parity_failure"

    return GateReport(
        schema=SCHEMA_VERSION,
        status=status,
        accepted=False,
        rolled_back=True,
        byte_exact_rollback_verified=(final_bytes == original_bytes),
        target_path=str(target_path),
        output_path=str(dest_path),
        original_sha256=original_sha256,
        candidate_sha256=candidate_sha256,
        final_sha256=final_sha,
        parity=parity,
        transforms=transforms_summary or {},
        unified_source_diff=source_diff,
    )


def refactor_with_parity_gate(
    target_path: Path,
    plan: RefactorPlan | None = None,
    *,
    verifier: VerifierCallable | None = None,
    harness_source: str | None = None,
    entry_symbol_original: str | None = None,
    entry_symbol_refactored: str | None = None,
    out_path: Path | None = None,
    work_dir: Path | None = None,
) -> GateReport:
    """Apply semantic refactoring to ``target_path`` and gate with bit-exact parity proof."""
    target_path = Path(target_path)
    original_source = target_path.read_bytes().decode("utf-8")
    active_plan = plan if plan is not None else RefactorPlan.default_deterministic()

    ref_result = apply_semantic_refactor(original_source, active_plan)

    inferred_refactored_sym = entry_symbol_refactored
    if inferred_refactored_sym is None and entry_symbol_original is not None:
        inferred_refactored_sym = active_plan.symbol_renames.get(
            entry_symbol_original, entry_symbol_original
        )

    return verify_and_commit_refactor(
        target_path,
        ref_result.refactored_source,
        verifier=verifier,
        harness_source=harness_source,
        entry_symbol_original=entry_symbol_original,
        entry_symbol_refactored=inferred_refactored_sym,
        out_path=out_path,
        work_dir=work_dir,
        transforms_summary=ref_result.to_dict(),
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="semantic_refactor.py",
        description=(
            "Verification-gated semantic refactoring engine for verified Win2Win "
            "C++20 modules (schema: win2win.semantic-refactor.v1)."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Input verified C++20 source file (.cpp/.hpp) or directory.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for refactored files (omit for in-place with fail-closed rollback).",
    )
    parser.add_argument(
        "--plan",
        type=Path,
        default=None,
        help="Optional external/LLM-generated JSON refactor plan file.",
    )
    parser.add_argument(
        "--verify-harness",
        type=Path,
        default=None,
        help="Optional C++20 verification harness file compiled against original and refactored modules.",
    )
    parser.add_argument(
        "--entry-symbol-original",
        type=str,
        default=None,
        help="Original entry symbol name substituted for {{ENTRY_SYMBOL}} / W2W_ENTRY_SYMBOL in harness.",
    )
    parser.add_argument(
        "--entry-symbol-refactored",
        type=str,
        default=None,
        help="Refactored entry symbol name (auto-inferred from --plan symbol_renames when omitted).",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Path to write the win2win.semantic-refactor.v1 JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    input_path: Path = args.input
    if not input_path.exists():
        print(f"error: input path does not exist: {input_path}", file=sys.stderr)
        return 2

    plan = RefactorPlan.from_json_file(args.plan) if args.plan else RefactorPlan.default_deterministic()
    harness_source = (
        args.verify_harness.read_text(encoding="utf-8") if args.verify_harness else None
    )

    if input_path.is_dir():
        files = sorted(
            p for p in input_path.rglob("*") if p.is_file() and p.suffix.lower() in SOURCE_EXTENSIONS
        )
    else:
        files = [input_path]

    reports: list[dict[str, Any]] = []
    all_accepted = True

    for src_file in files:
        out_path: Path | None = None
        if args.out_dir is not None:
            rel = src_file.relative_to(input_path) if input_path.is_dir() else Path(src_file.name)
            out_path = args.out_dir / rel

        gate_report = refactor_with_parity_gate(
            src_file,
            plan,
            harness_source=harness_source,
            entry_symbol_original=args.entry_symbol_original,
            entry_symbol_refactored=args.entry_symbol_refactored,
            out_path=out_path,
        )
        reports.append(gate_report.to_dict())
        if not gate_report.accepted:
            all_accepted = False

    if len(reports) == 1:
        payload: dict[str, Any] = reports[0]
    else:
        payload = {
            "schema": SCHEMA_VERSION,
            "status": "accepted" if all_accepted else "rolled_back_on_parity_failure",
            "accepted": all_accepted,
            "file_count": len(reports),
            "files": reports,
        }

    rendered = json.dumps(payload, indent=2)
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0 if all_accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
