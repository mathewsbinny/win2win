#!/usr/bin/env python3
"""Opt-in security hardening and legacy C/C++ modernization pass for Win2Win.

Schema: ``win2win.security-modernize.v1``

MANDATORY INVARIANT — STRICTLY OPT-IN:
    With NO opt-in flags set (the default ``ModernizationConfig()``), strict
    1:1 original behavioral parity is preserved:
      - 0 source mutations (byte-identical output)
      - 0 mitigation compiler or linker flags added

Opt-in modernization domains:
  1. ``--harden`` (+ optional ``--asan``):
       - Emits MSVC/Clang hardening compiler & linker flags:
         ``/guard:cf`` (Control Flow Guard), ``/CETCOMPAT`` (Intel CET Shadow
         Stack), ``/HIGHENTROPYVA``, ``/DYNAMICBASE``, ``/NXCOMPAT`` (DEP),
         ``/GS`` (Buffer Security Check), plus optional ``/fsanitize=address``.
       - Rewrites unsafe CRT calls (``strcpy``, ``strcat``, ``sprintf``,
         ``vsprintf``, ``gets``, unchecked ``alloca``/``_alloca``) into
         bounded safe wrappers (``win2win::modern::safe_strcpy``,
         ``win2win::modern::safe_snprintf``, ``win2win::modern::BoundedStackAlloc``,
         etc.) while skipping comments and string/character literals cleanly.
  2. ``--modernize-y2038``:
       - Rewrites 32-bit time types and CRT APIs to 64-bit Y2038-safe
         equivalents (``__time32_t`` -> ``__time64_t``, ``_time32`` -> ``_time64``,
         ``_localtime32`` -> ``_localtime64``, ``_gmtime32`` -> ``_gmtime64``,
         ``_mktime32`` -> ``_mktime64``, ``_ctime32`` -> ``_ctime64``,
         ``_difftime32`` -> ``_difftime64``, ``struct __timeb32`` -> ``struct __timeb64``).
  3. ``--modernize-large-files``:
       - Rewrites 32-bit file offset APIs for >4 GiB file support
         (``fseek`` -> ``_fseeki64``, ``ftell`` -> ``_ftelli64``,
         ``_stat32`` -> ``_stat64``, ``struct _stat32`` -> ``struct __stat64``,
         ``SetFilePointer`` -> ``win2win::modern::set_file_pointer_ex``,
         ``GetFileSize`` -> ``win2win::modern::get_file_size_ex``).
  4. ``--modernize-unicode``:
       - Upgrades legacy ANSI ``*A`` / ``MAX_PATH`` Win32 path APIs
         (``CreateFileA``, ``GetFileAttributesA``, ``DeleteFileA``, ``MoveFileA``,
         ``FindFirstFileA``, ``LoadLibraryA``, ``CreateDirectoryA``,
         ``GetModuleFileNameA``) to UTF-8 -> UTF-16 ``\\\\?\\`` long-path
         wrappers (``win2win::modern::create_file_utf8``, etc.).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any, Sequence

SCHEMA_VERSION = "win2win.security-modernize.v1"

DEFAULT_SOURCE_EXTENSIONS: tuple[str, ...] = (
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
)

RUNTIME_HEADER_NAME = "win2win_modern_runtime.hpp"

# PE OptionalHeader.DllCharacteristics bit masks
IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 20
IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT = 0x0001

REQUIRED_PE_HARDENING_BITS: tuple[tuple[str, int], ...] = (
    ("HIGH_ENTROPY_VA", IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
    ("DYNAMIC_BASE", IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
    ("NX_COMPAT", IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
    ("GUARD_CF", IMAGE_DLLCHARACTERISTICS_GUARD_CF),
)


@dataclass(frozen=True)
class ModernizationConfig:
    """Strictly opt-in configuration for Win2Win security & API modernization.

    Every option defaults to ``False`` so default execution preserves strict
    1:1 original behavioral parity with 0 source mutations and 0 extra flags.
    """

    harden: bool = False
    asan: bool = False
    modernize_y2038: bool = False
    modernize_large_files: bool = False
    modernize_unicode: bool = False
    audit_only: bool = False

    @classmethod
    def all_enabled(
        cls,
        *,
        asan: bool = False,
        audit_only: bool = False,
    ) -> ModernizationConfig:
        """Return a config with all 4 modernization passes enabled."""
        return cls(
            harden=True,
            asan=asan,
            modernize_y2038=True,
            modernize_large_files=True,
            modernize_unicode=True,
            audit_only=audit_only,
        )

    @property
    def strict_1to1_default(self) -> bool:
        """True when no modernization or hardening flags are enabled."""
        return not any(
            (
                self.harden,
                self.asan,
                self.modernize_y2038,
                self.modernize_large_files,
                self.modernize_unicode,
            )
        )

    @property
    def any_source_pass_enabled(self) -> bool:
        """True when at least one source-rewriting pass is enabled."""
        return any(
            (
                self.harden,
                self.modernize_y2038,
                self.modernize_large_files,
                self.modernize_unicode,
            )
        )

    def active_passes(self) -> list[str]:
        """Return the ordered list of enabled modernization pass names."""
        passes: list[str] = []
        if self.harden:
            passes.append("harden")
        if self.asan:
            passes.append("asan")
        if self.modernize_y2038:
            passes.append("modernize_y2038")
        if self.modernize_large_files:
            passes.append("modernize_large_files")
        if self.modernize_unicode:
            passes.append("modernize_unicode")
        return passes

    def to_dict(self) -> dict[str, Any]:
        return {
            "harden": self.harden,
            "asan": self.asan,
            "modernize_y2038": self.modernize_y2038,
            "modernize_large_files": self.modernize_large_files,
            "modernize_unicode": self.modernize_unicode,
            "audit_only": self.audit_only,
            "strict_1to1_default": self.strict_1to1_default,
            "active_passes": self.active_passes(),
        }


def get_hardening_compiler_flags(
    config: ModernizationConfig | None = None,
    *,
    toolchain: str = "msvc",
) -> list[str]:
    """Return opt-in hardening compiler flags for ``msvc``/``clang-cl`` or ``clang``/``gcc``.

    Returns an empty list when neither ``harden`` nor ``asan`` is enabled.
    """
    cfg = config if config is not None else ModernizationConfig()
    tc = toolchain.lower().strip()
    flags: list[str] = []

    if tc in ("msvc", "clang-cl"):
        if cfg.harden:
            flags.extend(["/guard:cf", "/GS"])
        if cfg.asan:
            flags.append("/fsanitize=address")
        return flags

    if tc in ("clang", "gcc"):
        if cfg.harden:
            flags.extend(
                [
                    "-fstack-protector-strong",
                    "-D_FORTIFY_SOURCE=2",
                    "-fcf-protection=full",
                ]
            )
        if cfg.asan:
            flags.append("-fsanitize=address")
        return flags

    raise ValueError(f"Unsupported toolchain: {toolchain!r}")


def get_hardening_linker_flags(
    config: ModernizationConfig | None = None,
    *,
    toolchain: str = "msvc",
) -> list[str]:
    """Return opt-in hardening linker flags for ``msvc``/``clang-cl`` or ``clang``/``gcc``.

    Returns an empty list when neither ``harden`` nor ``asan`` is enabled.
    """
    cfg = config if config is not None else ModernizationConfig()
    tc = toolchain.lower().strip()
    flags: list[str] = []

    if tc in ("msvc", "clang-cl"):
        if cfg.harden:
            flags.extend(
                [
                    "/guard:cf",
                    "/CETCOMPAT",
                    "/HIGHENTROPYVA",
                    "/DYNAMICBASE",
                    "/NXCOMPAT",
                ]
            )
        return flags

    if tc in ("clang", "gcc"):
        if cfg.harden:
            flags.extend(
                [
                    "-Wl,-z,relro,-z,now",
                    "-Wl,-z,noexecstack",
                ]
            )
        if cfg.asan:
            flags.append("-fsanitize=address")
        return flags

    raise ValueError(f"Unsupported toolchain: {toolchain!r}")


# ---------------------------------------------------------------------------
# Rewrite rule tables
# ---------------------------------------------------------------------------

# Pass 1 (--harden): unsafe CRT calls -> bounded win2win::modern wrappers
HARDEN_CALL_RULES: dict[str, tuple[str, str]] = {
    "strcpy": (
        "win2win::modern::safe_strcpy",
        "Replace unbounded strcpy with bounded win2win::modern::safe_strcpy",
    ),
    "strcat": (
        "win2win::modern::safe_strcat",
        "Replace unbounded strcat with bounded win2win::modern::safe_strcat",
    ),
    "sprintf": (
        "win2win::modern::safe_snprintf",
        "Replace unbounded sprintf with bounded win2win::modern::safe_snprintf",
    ),
    "vsprintf": (
        "win2win::modern::safe_vsnprintf",
        "Replace unbounded vsprintf with bounded win2win::modern::safe_vsnprintf",
    ),
    "gets": (
        "win2win::modern::safe_gets",
        "Replace unsafe gets with bounded win2win::modern::safe_gets",
    ),
    "alloca": (
        "win2win::modern::BoundedStackAlloc",
        "Replace unchecked alloca with bounded win2win::modern::BoundedStackAlloc",
    ),
    "_alloca": (
        "win2win::modern::BoundedStackAlloc",
        "Replace unchecked _alloca with bounded win2win::modern::BoundedStackAlloc",
    ),
}

# Pass 2 (--modernize-y2038): 32-bit time types & CRT APIs -> 64-bit equivalents
Y2038_TYPE_RULES: dict[str, tuple[str, str]] = {
    "__time32_t": (
        "__time64_t",
        "Widen 32-bit __time32_t to Y2038-safe __time64_t",
    ),
    "__timeb32": (
        "__timeb64",
        "Widen 32-bit struct __timeb32 to Y2038-safe struct __timeb64",
    ),
}

Y2038_CALL_RULES: dict[str, tuple[str, str]] = {
    "_time32": ("_time64", "Upgrade 32-bit _time32 to Y2038-safe _time64"),
    "_localtime32": (
        "_localtime64",
        "Upgrade 32-bit _localtime32 to Y2038-safe _localtime64",
    ),
    "_localtime32_s": (
        "_localtime64_s",
        "Upgrade 32-bit _localtime32_s to Y2038-safe _localtime64_s",
    ),
    "_gmtime32": (
        "_gmtime64",
        "Upgrade 32-bit _gmtime32 to Y2038-safe _gmtime64",
    ),
    "_gmtime32_s": (
        "_gmtime64_s",
        "Upgrade 32-bit _gmtime32_s to Y2038-safe _gmtime64_s",
    ),
    "_mktime32": (
        "_mktime64",
        "Upgrade 32-bit _mktime32 to Y2038-safe _mktime64",
    ),
    "_ctime32": (
        "_ctime64",
        "Upgrade 32-bit _ctime32 to Y2038-safe _ctime64",
    ),
    "_ctime32_s": (
        "_ctime64_s",
        "Upgrade 32-bit _ctime32_s to Y2038-safe _ctime64_s",
    ),
    "_difftime32": (
        "_difftime64",
        "Upgrade 32-bit _difftime32 to Y2038-safe _difftime64",
    ),
    "_ftime32": (
        "_ftime64",
        "Upgrade 32-bit _ftime32 to Y2038-safe _ftime64",
    ),
    "_ftime32_s": (
        "_ftime64_s",
        "Upgrade 32-bit _ftime32_s to Y2038-safe _ftime64_s",
    ),
}

# Pass 3 (--modernize-large-files): 32-bit file offset APIs -> 64-bit >4 GiB APIs
LARGE_FILE_CALL_RULES: dict[str, tuple[str, str]] = {
    "fseek": ("_fseeki64", "Upgrade 32-bit fseek to 64-bit _fseeki64 (>4 GiB support)"),
    "ftell": ("_ftelli64", "Upgrade 32-bit ftell to 64-bit _ftelli64 (>4 GiB support)"),
    "_stat32": ("_stat64", "Upgrade 32-bit _stat32 to 64-bit _stat64 (>4 GiB support)"),
    "SetFilePointer": (
        "win2win::modern::set_file_pointer_ex",
        "Upgrade 32-bit SetFilePointer to 64-bit SetFilePointerEx helper",
    ),
    "GetFileSize": (
        "win2win::modern::get_file_size_ex",
        "Upgrade 32-bit GetFileSize to 64-bit GetFileSizeEx helper",
    ),
}

# Pass 4 (--modernize-unicode): legacy ANSI *A / MAX_PATH APIs -> UTF-8 long-path wrappers
UNICODE_CALL_RULES: dict[str, tuple[str, str]] = {
    "CreateFileA": (
        "win2win::modern::create_file_utf8",
        "Upgrade ANSI CreateFileA to UTF-8 -> UTF-16 long-path CreateFileW wrapper",
    ),
    "GetFileAttributesA": (
        "win2win::modern::get_file_attributes_utf8",
        "Upgrade ANSI GetFileAttributesA to UTF-8 -> UTF-16 long-path GetFileAttributesW wrapper",
    ),
    "DeleteFileA": (
        "win2win::modern::delete_file_utf8",
        "Upgrade ANSI DeleteFileA to UTF-8 -> UTF-16 long-path DeleteFileW wrapper",
    ),
    "MoveFileA": (
        "win2win::modern::move_file_utf8",
        "Upgrade ANSI MoveFileA to UTF-8 -> UTF-16 long-path MoveFileW wrapper",
    ),
    "FindFirstFileA": (
        "win2win::modern::find_first_file_utf8",
        "Upgrade ANSI FindFirstFileA to UTF-8 -> UTF-16 long-path FindFirstFileW wrapper",
    ),
    "LoadLibraryA": (
        "win2win::modern::load_library_utf8",
        "Upgrade ANSI LoadLibraryA to UTF-8 -> UTF-16 long-path LoadLibraryW wrapper",
    ),
    "CreateDirectoryA": (
        "win2win::modern::create_directory_utf8",
        "Upgrade ANSI CreateDirectoryA to UTF-8 -> UTF-16 long-path CreateDirectoryW wrapper",
    ),
    "GetModuleFileNameA": (
        "win2win::modern::get_module_file_name_utf8",
        "Upgrade ANSI GetModuleFileNameA to UTF-8 -> UTF-16 long-path GetModuleFileNameW wrapper",
    ),
}


# ---------------------------------------------------------------------------
# Comment & string-literal aware C/C++ lexer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Token:
    kind: str  # "ident", "punct", "comment", "string", "char", "ws", "other", "pp_include"
    text: str
    start: int
    end: int
    line: int
    col: int


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _tokenize_cpp(source: str) -> list[_Token]:
    """Tokenize C/C++ source while accurately isolating comments, string literals,
    raw string literals, character literals, and ``#include`` directives."""
    tokens: list[_Token] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    def advance(new_i: int) -> None:
        nonlocal i, line, col
        segment = source[i:new_i]
        nl_count = segment.count("\n")
        if nl_count:
            line += nl_count
            col = len(segment) - segment.rfind("\n")
        else:
            col += new_i - i
        i = new_i

    while i < n:
        ch = source[i]
        tok_start = i
        tok_line = line
        tok_col = col

        # Whitespace
        if ch.isspace():
            j = i + 1
            while j < n and source[j].isspace():
                j += 1
            advance(j)
            tokens.append(_Token("ws", source[tok_start:j], tok_start, j, tok_line, tok_col))
            continue

        # Preprocessor #include line (preserve untouched)
        if ch == "#" and (tok_col == 1 or source[source.rfind("\n", 0, i) + 1 : i].strip() == ""):
            k = i + 1
            while k < n and source[k] in (" ", "\t"):
                k += 1
            if source.startswith("include", k) and (
                k + 7 >= n or not _is_ident_part(source[k + 7])
            ):
                j = source.find("\n", k)
                if j == -1:
                    j = n
                advance(j)
                tokens.append(
                    _Token("pp_include", source[tok_start:j], tok_start, j, tok_line, tok_col)
                )
                continue

        # Single-line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = i + 2
            while j < n and source[j] != "\n":
                # Handle line-spliced single-line comments (trailing \)
                if source[j] == "\\" and j + 1 < n and source[j + 1] == "\n":
                    j += 2
                    continue
                if (
                    source[j] == "\\"
                    and j + 2 < n
                    and source[j + 1] == "\r"
                    and source[j + 2] == "\n"
                ):
                    j += 3
                    continue
                j += 1
            advance(j)
            tokens.append(
                _Token("comment", source[tok_start:j], tok_start, j, tok_line, tok_col)
            )
            continue

        # Multi-line block comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end_idx = source.find("*/", i + 2)
            j = n if end_idx == -1 else end_idx + 2
            advance(j)
            tokens.append(
                _Token("comment", source[tok_start:j], tok_start, j, tok_line, tok_col)
            )
            continue

        # Prefixed raw string literal: R"delim(...)delim", u8R"...", LR"...", uR"...", UR"..."
        raw_prefix_len = 0
        for pfx in ("u8R\"", "LR\"", "uR\"", "UR\"", "R\""):
            if source.startswith(pfx, i):
                raw_prefix_len = len(pfx)
                break
        if raw_prefix_len:
            delim_start = i + raw_prefix_len
            paren_pos = source.find("(", delim_start)
            if paren_pos != -1 and paren_pos - delim_start <= 16:
                delim = source[delim_start:paren_pos]
                if not any(c.isspace() or c in ("\\", "(", ")") for c in delim):
                    close_seq = f"){delim}\""
                    close_pos = source.find(close_seq, paren_pos + 1)
                    j = n if close_pos == -1 else close_pos + len(close_seq)
                    advance(j)
                    tokens.append(
                        _Token("string", source[tok_start:j], tok_start, j, tok_line, tok_col)
                    )
                    continue

        # Prefixed normal string literal: u8"...", L"...", u"...", U"..."
        str_prefix_len = 0
        for pfx in ("u8\"", "L\"", "u\"", "U\"", "\""):
            if source.startswith(pfx, i):
                str_prefix_len = len(pfx)
                break
        if str_prefix_len:
            j = i + str_prefix_len
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == "\"":
                    j += 1
                    break
                j += 1
            j = min(j, n)
            advance(j)
            tokens.append(
                _Token("string", source[tok_start:j], tok_start, j, tok_line, tok_col)
            )
            continue

        # Prefixed character literal: u8'...', L'...', u'...', U'...', '...'
        chr_prefix_len = 0
        for pfx in ("u8'", "L'", "u'", "U'", "'"):
            if source.startswith(pfx, i):
                chr_prefix_len = len(pfx)
                break
        if chr_prefix_len:
            j = i + chr_prefix_len
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == "'":
                    j += 1
                    break
                j += 1
            j = min(j, n)
            advance(j)
            tokens.append(
                _Token("char", source[tok_start:j], tok_start, j, tok_line, tok_col)
            )
            continue

        # Identifier
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_part(source[j]):
                j += 1
            advance(j)
            tokens.append(
                _Token("ident", source[tok_start:j], tok_start, j, tok_line, tok_col)
            )
            continue

        # Two-char punctuation needed for context awareness (::, ->)
        if source.startswith("::", i) or source.startswith("->", i):
            j = i + 2
            advance(j)
            tokens.append(
                _Token("punct", source[tok_start:j], tok_start, j, tok_line, tok_col)
            )
            continue

        # Single-char punctuation / other
        j = i + 1
        kind = "punct" if ch in "().,;{}[]<>=+-*/%&|^!~?:\\" else "other"
        advance(j)
        tokens.append(_Token(kind, ch, tok_start, j, tok_line, tok_col))

    return tokens


def _prev_sig_index(tokens: list[_Token], idx: int) -> int | None:
    j = idx - 1
    while j >= 0:
        if tokens[j].kind not in ("ws", "comment"):
            return j
        j -= 1
    return None


def _next_sig_index(tokens: list[_Token], idx: int) -> int | None:
    j = idx + 1
    n = len(tokens)
    while j < n:
        if tokens[j].kind not in ("ws", "comment"):
            return j
        j += 1
    return None


def _is_func_definition_or_decl(tokens: list[_Token], idx: int, open_paren_idx: int) -> bool:
    """Return True if ``ident(...)`` at ``idx`` looks like a function/method
    declaration or definition rather than a call expression."""
    prev_idx = _prev_sig_index(tokens, idx)
    if prev_idx is not None and tokens[prev_idx].text in ("void", "virtual", "inline", "extern"):
        return True

    # Walk matching parentheses to inspect the token immediately after `)`
    depth = 0
    j = open_paren_idx
    n = len(tokens)
    close_idx: int | None = None
    while j < n:
        t = tokens[j].text
        if t == "(":
            depth += 1
        elif t == ")":
            depth -= 1
            if depth == 0:
                close_idx = j
                break
        j += 1
    if close_idx is None:
        return False

    after_idx = _next_sig_index(tokens, close_idx)
    if after_idx is not None and tokens[after_idx].text in (
        "{",
        "const",
        "noexcept",
        "override",
        "final",
    ):
        return True
    return False


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _plan_replacements(
    source: str,
    *,
    enable_harden: bool,
    enable_y2038: bool,
    enable_large_files: bool,
    enable_unicode: bool,
) -> tuple[list[tuple[int, int, str]], list[dict[str, Any]], dict[str, int]]:
    """Scan C/C++ source and return non-overlapping byte-span replacements and findings."""
    tokens = _tokenize_cpp(source)
    replacements: list[tuple[int, int, str]] = []
    findings: list[dict[str, Any]] = []
    counts_by_pass: dict[str, int] = {
        "harden": 0,
        "modernize_y2038": 0,
        "modernize_large_files": 0,
        "modernize_unicode": 0,
    }

    for idx, tok in enumerate(tokens):
        if tok.kind != "ident":
            continue

        name = tok.text
        prev_idx = _prev_sig_index(tokens, idx)
        next_idx = _next_sig_index(tokens, idx)

        # Skip member accesses (obj.foo / ptr->foo)
        if prev_idx is not None and tokens[prev_idx].text in (".", "->"):
            continue

        # Check namespace qualifier before identifier
        span_start = tok.start
        if prev_idx is not None and tokens[prev_idx].text == "::":
            ns_idx = _prev_sig_index(tokens, prev_idx)
            if ns_idx is not None and tokens[ns_idx].kind == "ident":
                ns_name = tokens[ns_idx].text
                if ns_name == "std":
                    # Consume `std::` when rewriting into `win2win::modern::...` or CRT `_time64`
                    span_start = tokens[ns_idx].start
                else:
                    # User or win2win::modern:: qualified symbol — do not rewrite
                    continue
            else:
                # Global `::foo(...)` — consume leading `::` cleanly
                span_start = tokens[prev_idx].start

        is_call = (
            next_idx is not None
            and tokens[next_idx].text == "("
            and not _is_func_definition_or_decl(tokens, idx, next_idx)
        )
        prev_is_struct = prev_idx is not None and tokens[prev_idx].text == "struct"

        matched_pass: str | None = None
        replacement: str | None = None
        reason: str | None = None

        # Pass 1: --harden (unsafe CRT calls)
        if enable_harden and is_call and name in HARDEN_CALL_RULES:
            matched_pass = "harden"
            replacement, reason = HARDEN_CALL_RULES[name]

        # Pass 2: --modernize-y2038
        elif enable_y2038 and name in Y2038_TYPE_RULES:
            matched_pass = "modernize_y2038"
            replacement, reason = Y2038_TYPE_RULES[name]
        elif enable_y2038 and is_call and name in Y2038_CALL_RULES:
            matched_pass = "modernize_y2038"
            replacement, reason = Y2038_CALL_RULES[name]

        # Pass 3: --modernize-large-files
        elif enable_large_files and name == "_stat32" and prev_is_struct:
            matched_pass = "modernize_large_files"
            replacement = "__stat64"
            reason = "Upgrade struct _stat32 to 64-bit struct __stat64 (>4 GiB support)"
        elif enable_large_files and is_call and name in LARGE_FILE_CALL_RULES:
            matched_pass = "modernize_large_files"
            replacement, reason = LARGE_FILE_CALL_RULES[name]

        # Pass 4: --modernize-unicode
        elif enable_unicode and is_call and name in UNICODE_CALL_RULES:
            matched_pass = "modernize_unicode"
            replacement, reason = UNICODE_CALL_RULES[name]

        if matched_pass is None or replacement is None or reason is None:
            continue

        original_text = source[span_start : tok.end]
        replacements.append((span_start, tok.end, replacement))
        counts_by_pass[matched_pass] += 1
        findings.append(
            {
                "pass": matched_pass,
                "line": tok.line,
                "column": tok.col,
                "original": original_text,
                "replacement": replacement,
                "reason": reason,
            }
        )

    return replacements, findings, counts_by_pass


def _apply_replacements(source: str, replacements: list[tuple[int, int, str]]) -> str:
    if not replacements:
        return source
    out_parts: list[str] = []
    cursor = 0
    for start, end, rep in replacements:
        out_parts.append(source[cursor:start])
        out_parts.append(rep)
        cursor = end
    out_parts.append(source[cursor:])
    return "".join(out_parts)


# ---------------------------------------------------------------------------
# Public API: audit & modernize
# ---------------------------------------------------------------------------


def audit_cpp_source(
    source: str,
    config: ModernizationConfig | None = None,
    *,
    filename: str = "<memory>",
) -> dict[str, Any]:
    """Scan C/C++ source for modernization & hardening opportunities without mutating it.

    When ``config`` is ``None`` or has no specific domain passes enabled, all 4
    modernization domains are audited. When specific domain flags are set on
    ``config``, only those domains are audited.
    """
    if config is None or not config.any_source_pass_enabled:
        enable_harden = True
        enable_y2038 = True
        enable_large_files = True
        enable_unicode = True
    else:
        enable_harden = config.harden
        enable_y2038 = config.modernize_y2038
        enable_large_files = config.modernize_large_files
        enable_unicode = config.modernize_unicode

    _, findings, counts_by_pass = _plan_replacements(
        source,
        enable_harden=enable_harden,
        enable_y2038=enable_y2038,
        enable_large_files=enable_large_files,
        enable_unicode=enable_unicode,
    )
    return {
        "schema": SCHEMA_VERSION,
        "filename": filename,
        "audit_only": True,
        "finding_count": len(findings),
        "counts_by_pass": counts_by_pass,
        "findings": findings,
        "source_sha256": _sha256_text(source),
    }


def modernize_cpp_source(
    source: str,
    config: ModernizationConfig | None = None,
    *,
    filename: str = "<memory>",
) -> dict[str, Any]:
    """Apply strictly opt-in security & API modernization passes to C/C++ source.

    With default ``ModernizationConfig()`` (no flags set), performs **0 source
    mutations** and returns ``modernized_source == source`` (byte-identical).
    """
    cfg = config if config is not None else ModernizationConfig()
    before_sha = _sha256_text(source)

    # Strictly opt-in default: 0 mutations when no passes are enabled and not auditing.
    if not cfg.any_source_pass_enabled and not cfg.audit_only:
        return {
            "schema": SCHEMA_VERSION,
            "filename": filename,
            "strict_1to1_default": cfg.strict_1to1_default,
            "audit_only": False,
            "active_passes": cfg.active_passes(),
            "modified": False,
            "mutation_count": 0,
            "finding_count": 0,
            "counts_by_pass": {
                "harden": 0,
                "modernize_y2038": 0,
                "modernize_large_files": 0,
                "modernize_unicode": 0,
            },
            "findings": [],
            "runtime_header_required": False,
            "source_sha256_before": before_sha,
            "source_sha256_after": before_sha,
            "modernized_source": source,
        }

    # Audit-only mode: report findings without modifying source.
    if cfg.audit_only:
        audit_res = audit_cpp_source(source, cfg, filename=filename)
        return {
            "schema": SCHEMA_VERSION,
            "filename": filename,
            "strict_1to1_default": cfg.strict_1to1_default,
            "audit_only": True,
            "active_passes": cfg.active_passes(),
            "modified": False,
            "mutation_count": 0,
            "finding_count": audit_res["finding_count"],
            "counts_by_pass": audit_res["counts_by_pass"],
            "findings": audit_res["findings"],
            "runtime_header_required": False,
            "source_sha256_before": before_sha,
            "source_sha256_after": before_sha,
            "modernized_source": source,
        }

    replacements, findings, counts_by_pass = _plan_replacements(
        source,
        enable_harden=cfg.harden,
        enable_y2038=cfg.modernize_y2038,
        enable_large_files=cfg.modernize_large_files,
        enable_unicode=cfg.modernize_unicode,
    )

    modernized = _apply_replacements(source, replacements)
    needs_runtime = any(rep.startswith("win2win::modern::") for _, _, rep in replacements)
    include_directive = f'#include "{RUNTIME_HEADER_NAME}"'
    if needs_runtime and include_directive not in modernized:
        modernized = f"{include_directive}\n{modernized}"

    after_sha = _sha256_text(modernized)
    return {
        "schema": SCHEMA_VERSION,
        "filename": filename,
        "strict_1to1_default": cfg.strict_1to1_default,
        "audit_only": False,
        "active_passes": cfg.active_passes(),
        "modified": modernized != source,
        "mutation_count": len(replacements),
        "finding_count": len(findings),
        "counts_by_pass": counts_by_pass,
        "findings": findings,
        "runtime_header_required": needs_runtime,
        "source_sha256_before": before_sha,
        "source_sha256_after": after_sha,
        "modernized_source": modernized,
    }


def render_modern_runtime_header() -> str:
    """Return the header-only C++17 runtime helper header for modernized wrappers."""
    return r"""#pragma once
// Win2Win opt-in security & API modernization runtime helpers.
// Emitted only when opt-in modernization passes rewrite unsafe/legacy APIs.

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <memory>
#include <string>
#include <type_traits>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace win2win::modern {

inline constexpr std::size_t kDefaultBoundedBufferBytes = 4096;
inline constexpr std::size_t kMaxBoundedStackAllocBytes = 65536;

template <std::size_t N>
inline char* safe_strcpy(char (&dst)[N], const char* src) noexcept {
    static_assert(N > 0, "Destination buffer must be non-empty");
    if (!src) {
        dst[0] = '\0';
        return dst;
    }
    std::size_t len = std::strlen(src);
    if (len >= N) {
        len = N - 1;
    }
    std::memcpy(dst, src, len);
    dst[len] = '\0';
    return dst;
}

template <typename Ptr, std::enable_if_t<std::is_same_v<Ptr, char*>, int> = 0>
inline char* safe_strcpy(Ptr dst, const char* src, std::size_t cap = kDefaultBoundedBufferBytes) noexcept {
    if (!dst || cap == 0) {
        return dst;
    }
    if (!src) {
        dst[0] = '\0';
        return dst;
    }
    std::size_t len = std::strlen(src);
    if (len >= cap) {
        len = cap - 1;
    }
    std::memcpy(dst, src, len);
    dst[len] = '\0';
    return dst;
}

template <std::size_t N>
inline char* safe_strcat(char (&dst)[N], const char* src) noexcept {
    static_assert(N > 0, "Destination buffer must be non-empty");
    if (!src) {
        return dst;
    }
    std::size_t cur = std::strlen(dst);
    if (cur >= N - 1) {
        dst[N - 1] = '\0';
        return dst;
    }
    std::size_t avail = (N - 1) - cur;
    std::size_t add = std::strlen(src);
    if (add > avail) {
        add = avail;
    }
    std::memcpy(dst + cur, src, add);
    dst[cur + add] = '\0';
    return dst;
}

template <typename Ptr, std::enable_if_t<std::is_same_v<Ptr, char*>, int> = 0>
inline char* safe_strcat(Ptr dst, const char* src, std::size_t cap = kDefaultBoundedBufferBytes) noexcept {
    if (!dst || !src || cap == 0) {
        return dst;
    }
    std::size_t cur = std::strlen(dst);
    if (cur >= cap - 1) {
        dst[cap - 1] = '\0';
        return dst;
    }
    std::size_t avail = (cap - 1) - cur;
    std::size_t add = std::strlen(src);
    if (add > avail) {
        add = avail;
    }
    std::memcpy(dst + cur, src, add);
    dst[cur + add] = '\0';
    return dst;
}

template <std::size_t N>
inline int safe_snprintf(char (&dst)[N], const char* fmt, ...) noexcept {
    static_assert(N > 0, "Destination buffer must be non-empty");
    va_list args;
    va_start(args, fmt);
    int written = std::vsnprintf(dst, N, fmt, args);
    va_end(args);
    dst[N - 1] = '\0';
    return written;
}

template <typename Ptr, std::enable_if_t<std::is_same_v<Ptr, char*>, int> = 0>
inline int safe_snprintf(Ptr dst, const char* fmt, ...) noexcept {
    if (!dst || !fmt) {
        return -1;
    }
    va_list args;
    va_start(args, fmt);
    int written = std::vsnprintf(dst, kDefaultBoundedBufferBytes, fmt, args);
    va_end(args);
    return written;
}

template <std::size_t N>
inline int safe_vsnprintf(char (&dst)[N], const char* fmt, va_list args) noexcept {
    static_assert(N > 0, "Destination buffer must be non-empty");
    int written = std::vsnprintf(dst, N, fmt, args);
    dst[N - 1] = '\0';
    return written;
}

template <typename Ptr, std::enable_if_t<std::is_same_v<Ptr, char*>, int> = 0>
inline int safe_vsnprintf(Ptr dst, const char* fmt, va_list args) noexcept {
    if (!dst || !fmt) {
        return -1;
    }
    return std::vsnprintf(dst, kDefaultBoundedBufferBytes, fmt, args);
}

template <std::size_t N>
inline char* safe_gets(char (&dst)[N]) noexcept {
    static_assert(N > 0, "Destination buffer must be non-empty");
    char* res = std::fgets(dst, static_cast<int>(N), stdin);
    if (!res) {
        return nullptr;
    }
    std::size_t len = std::strlen(dst);
    if (len > 0 && dst[len - 1] == '\n') {
        dst[len - 1] = '\0';
    }
    return dst;
}

template <typename Ptr, std::enable_if_t<std::is_same_v<Ptr, char*>, int> = 0>
inline char* safe_gets(Ptr dst, std::size_t cap = kDefaultBoundedBufferBytes) noexcept {
    if (!dst || cap == 0) {
        return nullptr;
    }
    char* res = std::fgets(dst, static_cast<int>(cap), stdin);
    if (!res) {
        return nullptr;
    }
    std::size_t len = std::strlen(dst);
    if (len > 0 && dst[len - 1] == '\n') {
        dst[len - 1] = '\0';
    }
    return dst;
}

class BoundedStackAlloc {
public:
    explicit BoundedStackAlloc(std::size_t bytes) noexcept : size_(bytes) {
        if (bytes == 0 || bytes > kMaxBoundedStackAllocBytes) {
            return;
        }
        storage_ = std::make_unique<std::uint8_t[]>(bytes);
    }

    void* data() noexcept { return storage_.get(); }
    const void* data() const noexcept { return storage_.get(); }
    std::size_t size() const noexcept { return storage_ ? size_ : 0; }
    operator void*() noexcept { return storage_.get(); }
    explicit operator bool() const noexcept { return static_cast<bool>(storage_); }

private:
    std::size_t size_ = 0;
    std::unique_ptr<std::uint8_t[]> storage_;
};

#ifdef _WIN32
inline std::wstring utf8_to_wide_long_path(const char* utf8_path) {
    if (!utf8_path || !*utf8_path) {
        return {};
    }
    int needed = ::MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, nullptr, 0);
    if (needed <= 1) {
        return {};
    }
    std::wstring wide(static_cast<std::size_t>(needed - 1), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, wide.data(), needed);

    const bool has_extended_prefix =
        wide.size() >= 4 && wide[0] == L'\\' && wide[1] == L'\\' &&
        (wide[2] == L'?' || wide[2] == L'.') && wide[3] == L'\\';
    const bool is_drive_abs =
        wide.size() >= 3 && wide[1] == L':' && (wide[2] == L'\\' || wide[2] == L'/');

    if (!has_extended_prefix && is_drive_abs && wide.size() >= MAX_PATH) {
        for (wchar_t& ch : wide) {
            if (ch == L'/') {
                ch = L'\\';
            }
        }
        wide.insert(0, L"\\\\?\\");
    }
    return wide;
}

inline DWORD set_file_pointer_ex(
    HANDLE hFile,
    LONG lDistanceToMove,
    PLONG lpDistanceToMoveHigh,
    DWORD dwMoveMethod
) noexcept {
    LARGE_INTEGER dist{};
    if (lpDistanceToMoveHigh != nullptr) {
        dist.LowPart = static_cast<DWORD>(lDistanceToMove);
        dist.HighPart = *lpDistanceToMoveHigh;
    } else {
        dist.QuadPart = static_cast<LONGLONG>(lDistanceToMove);
    }
    LARGE_INTEGER new_pos{};
    if (!::SetFilePointerEx(hFile, dist, &new_pos, dwMoveMethod)) {
        return INVALID_SET_FILE_POINTER;
    }
    if (lpDistanceToMoveHigh != nullptr) {
        *lpDistanceToMoveHigh = new_pos.HighPart;
    }
    return new_pos.LowPart;
}

inline DWORD get_file_size_ex(HANDLE hFile, LPDWORD lpFileSizeHigh) noexcept {
    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(hFile, &size)) {
        return INVALID_FILE_SIZE;
    }
    if (lpFileSizeHigh != nullptr) {
        *lpFileSizeHigh = static_cast<DWORD>(size.HighPart);
    }
    return size.LowPart;
}

inline HANDLE create_file_utf8(
    const char* lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
) {
    std::wstring wide = utf8_to_wide_long_path(lpFileName);
    return ::CreateFileW(
        wide.c_str(),
        dwDesiredAccess,
        dwShareMode,
        lpSecurityAttributes,
        dwCreationDisposition,
        dwFlagsAndAttributes,
        hTemplateFile
    );
}

inline DWORD get_file_attributes_utf8(const char* lpFileName) {
    std::wstring wide = utf8_to_wide_long_path(lpFileName);
    return ::GetFileAttributesW(wide.c_str());
}

inline BOOL delete_file_utf8(const char* lpFileName) {
    std::wstring wide = utf8_to_wide_long_path(lpFileName);
    return ::DeleteFileW(wide.c_str());
}

inline BOOL move_file_utf8(const char* lpExistingFileName, const char* lpNewFileName) {
    std::wstring src = utf8_to_wide_long_path(lpExistingFileName);
    std::wstring dst = utf8_to_wide_long_path(lpNewFileName);
    return ::MoveFileW(src.c_str(), dst.c_str());
}

inline HANDLE find_first_file_utf8(const char* lpFileName, LPWIN32_FIND_DATAW lpFindFileData) {
    std::wstring wide = utf8_to_wide_long_path(lpFileName);
    return ::FindFirstFileW(wide.c_str(), lpFindFileData);
}

inline HMODULE load_library_utf8(const char* lpLibFileName) {
    std::wstring wide = utf8_to_wide_long_path(lpLibFileName);
    return ::LoadLibraryW(wide.c_str());
}

inline BOOL create_directory_utf8(const char* lpPathName, LPSECURITY_ATTRIBUTES lpSecurityAttributes) {
    std::wstring wide = utf8_to_wide_long_path(lpPathName);
    return ::CreateDirectoryW(wide.c_str(), lpSecurityAttributes);
}

inline DWORD get_module_file_name_utf8(HMODULE hModule, char* lpFilename, DWORD nSize) {
    if (!lpFilename || nSize == 0) {
        return 0;
    }
    std::wstring wide(32768, L'\0');
    DWORD wlen = ::GetModuleFileNameW(hModule, wide.data(), static_cast<DWORD>(wide.size()));
    if (wlen == 0) {
        lpFilename[0] = '\0';
        return 0;
    }
    int bytes = ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wlen), lpFilename, static_cast<int>(nSize - 1), nullptr, nullptr
    );
    if (bytes <= 0) {
        lpFilename[0] = '\0';
        return 0;
    }
    lpFilename[bytes] = '\0';
    return static_cast<DWORD>(bytes);
}
#endif

} // namespace win2win::modern
"""


def modernize_directory(
    input_dir: str | Path,
    out_dir: str | Path | None = None,
    config: ModernizationConfig | None = None,
    *,
    extensions: Sequence[str] = DEFAULT_SOURCE_EXTENSIONS,
) -> dict[str, Any]:
    """Audit or modernize a C/C++ source file or directory tree.

    When ``config`` is default (no flags set), writes byte-identical copies if
    ``out_dir`` is given, performs 0 source mutations, and emits 0 hardening
    compiler/linker flags.
    """
    cfg = config if config is not None else ModernizationConfig()
    in_path = Path(input_dir)
    if not in_path.exists():
        raise FileNotFoundError(f"Input path does not exist: {in_path}")

    ext_set = {e.lower() for e in extensions}
    if in_path.is_file():
        root_dir = in_path.parent
        source_files = [in_path]
    else:
        root_dir = in_path
        source_files = sorted(
            p for p in in_path.rglob("*") if p.is_file() and p.suffix.lower() in ext_set
        )

    out_path = Path(out_dir) if out_dir is not None else None
    if out_path is not None and not cfg.audit_only:
        out_path.mkdir(parents=True, exist_ok=True)

    file_reports: list[dict[str, Any]] = []
    totals_by_pass: dict[str, int] = {
        "harden": 0,
        "modernize_y2038": 0,
        "modernize_large_files": 0,
        "modernize_unicode": 0,
    }
    total_findings = 0
    total_mutations = 0
    files_modified = 0
    any_runtime_header = False

    for src_file in source_files:
        rel = src_file.relative_to(root_dir)
        raw_bytes = src_file.read_bytes()
        text = raw_bytes.decode("utf-8")

        res = modernize_cpp_source(text, cfg, filename=str(rel).replace("\\", "/"))

        for pass_name, count in res["counts_by_pass"].items():
            totals_by_pass[pass_name] += count
        total_findings += res["finding_count"]
        total_mutations += res["mutation_count"]
        if res["modified"]:
            files_modified += 1
        if res["runtime_header_required"]:
            any_runtime_header = True

        if out_path is not None and not cfg.audit_only:
            dest_file = out_path / rel
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            if not res["modified"]:
                # Preserve exact original bytes (including CRLF/LF) when unmodified.
                dest_file.write_bytes(raw_bytes)
            else:
                dest_file.write_text(res["modernized_source"], encoding="utf-8", newline="")

        file_reports.append(
            {
                "path": str(rel).replace("\\", "/"),
                "modified": res["modified"],
                "mutation_count": res["mutation_count"],
                "finding_count": res["finding_count"],
                "counts_by_pass": res["counts_by_pass"],
                "runtime_header_required": res["runtime_header_required"],
                "source_sha256_before": res["source_sha256_before"],
                "source_sha256_after": res["source_sha256_after"],
                "findings": res["findings"],
            }
        )

    runtime_header_emitted = False
    if out_path is not None and not cfg.audit_only and any_runtime_header:
        (out_path / RUNTIME_HEADER_NAME).write_text(
            render_modern_runtime_header(), encoding="utf-8", newline="\n"
        )
        runtime_header_emitted = True

    return {
        "schema": SCHEMA_VERSION,
        "input_path": str(in_path),
        "out_dir": str(out_path) if out_path is not None else None,
        "strict_1to1_default": cfg.strict_1to1_default,
        "audit_only": cfg.audit_only,
        "config": cfg.to_dict(),
        "compiler_flags_msvc": get_hardening_compiler_flags(cfg, toolchain="msvc"),
        "linker_flags_msvc": get_hardening_linker_flags(cfg, toolchain="msvc"),
        "compiler_flags_posix": get_hardening_compiler_flags(cfg, toolchain="clang"),
        "linker_flags_posix": get_hardening_linker_flags(cfg, toolchain="clang"),
        "files_scanned": len(source_files),
        "files_modified": files_modified,
        "total_findings": total_findings,
        "total_mutations": total_mutations,
        "counts_by_pass": totals_by_pass,
        "runtime_header_emitted": runtime_header_emitted,
        "files": file_reports,
    }


# ---------------------------------------------------------------------------
# PE hardening bit verification (pure Python)
# ---------------------------------------------------------------------------


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    """Convert a PE RVA to a raw file offset using section headers."""
    for virt_addr, virt_size, raw_size, raw_ptr in sections:
        span = max(virt_size, raw_size)
        if virt_addr <= rva < virt_addr + span:
            return raw_ptr + (rva - virt_addr)
    return None


def verify_pe_hardening_bits(pe_path: str | Path) -> dict[str, Any]:
    """Inspect a PE32/PE32+ binary's ``DllCharacteristics`` and Debug Directory
    extended characteristics for hardening mitigations.

    Checks:
      - ``HIGH_ENTROPY_VA`` (``0x0020``)
      - ``DYNAMIC_BASE``    (``0x0040``)
      - ``NX_COMPAT``       (``0x0100``)
      - ``GUARD_CF``        (``0x4000``)
      - ``CET_COMPAT``      (Debug Directory ``EX_DLLCHARACTERISTICS & 0x0001``)
    """
    path = Path(pe_path)
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE/MZ file: {path}")

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature at offset 0x{pe_offset:X}: {path}")

    coff_off = pe_offset + 4
    machine, num_sections, _, _, _, opt_header_size, _ = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_header_size < 72 or opt_off + opt_header_size > len(data):
        raise ValueError(f"Truncated PE Optional Header in {path}")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:
        is_pe64 = True
        data_dir_off = opt_off + 112
        num_rva_off = opt_off + 108
    elif magic == 0x10B:
        is_pe64 = False
        data_dir_off = opt_off + 96
        num_rva_off = opt_off + 92
    else:
        raise ValueError(f"Unknown PE Optional Header magic 0x{magic:04X} in {path}")

    dll_characteristics = struct.unpack_from("<H", data, opt_off + 70)[0]

    # Parse section table to resolve Debug Directory for CET_COMPAT detection
    sec_table_off = opt_off + opt_header_size
    sections: list[tuple[int, int, int, int]] = []
    for s_idx in range(num_sections):
        entry_off = sec_table_off + s_idx * 40
        if entry_off + 40 > len(data):
            break
        virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, entry_off + 8
        )
        sections.append((virt_addr, virt_size, raw_size, raw_ptr))

    cet_compat = False
    ex_dll_characteristics = 0
    if num_rva_off + 4 <= opt_off + opt_header_size:
        num_rva_and_sizes = struct.unpack_from("<I", data, num_rva_off)[0]
        # Debug directory is DataDirectory index 6
        if num_rva_and_sizes > 6 and data_dir_off + 7 * 8 <= opt_off + opt_header_size:
            dbg_rva, dbg_size = struct.unpack_from("<II", data, data_dir_off + 6 * 8)
            if dbg_rva and dbg_size >= 28:
                dbg_file_off = _rva_to_offset(dbg_rva, sections)
                if dbg_file_off is not None:
                    entry_count = dbg_size // 28
                    for d_idx in range(entry_count):
                        e_off = dbg_file_off + d_idx * 28
                        if e_off + 28 > len(data):
                            break
                        _, _, _, _, dbg_type, size_of_data, _, ptr_raw = struct.unpack_from(
                            "<IIHHIIII", data, e_off
                        )
                        if (
                            dbg_type == IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
                            and size_of_data >= 4
                            and ptr_raw + 4 <= len(data)
                        ):
                            ex_dll_characteristics = struct.unpack_from("<I", data, ptr_raw)[0]
                            cet_compat = bool(
                                ex_dll_characteristics & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT
                            )
                            break

    bits: dict[str, bool] = {}
    missing_bits: list[str] = []
    for name, mask in REQUIRED_PE_HARDENING_BITS:
        is_set = bool(dll_characteristics & mask)
        bits[name] = is_set
        if not is_set:
            missing_bits.append(name)

    return {
        "schema": SCHEMA_VERSION,
        "path": str(path),
        "is_pe": True,
        "is_pe64": is_pe64,
        "machine": machine,
        "machine_hex": f"0x{machine:04X}",
        "dll_characteristics": dll_characteristics,
        "dll_characteristics_hex": f"0x{dll_characteristics:04X}",
        "bits": bits,
        "cet_compat": cet_compat,
        "ex_dll_characteristics": ex_dll_characteristics,
        "all_required_hardening_bits_set": len(missing_bits) == 0,
        "missing_bits": missing_bits,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security_modernizer.py",
        description=(
            "Strictly opt-in security hardening & legacy C/C++ modernization pass "
            "(schema win2win.security-modernize.v1). With no flags set, strict 1:1 "
            "original behavioral parity is preserved (0 mutations, 0 extra flags)."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Input C/C++ source file or directory to scan/modernize.",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for modernized sources (omitted or ignored under --audit-only).",
    )
    parser.add_argument(
        "--harden",
        action="store_true",
        help="Opt-in: emit /guard:cf /CETCOMPAT /HIGHENTROPYVA /DYNAMICBASE /NXCOMPAT /GS and rewrite unsafe CRT calls.",
    )
    parser.add_argument(
        "--asan",
        action="store_true",
        help="Opt-in: add AddressSanitizer (/fsanitize=address) compiler flag.",
    )
    parser.add_argument(
        "--modernize-y2038",
        action="store_true",
        help="Opt-in: rewrite 32-bit time types and CRT APIs to 64-bit Y2038-safe equivalents.",
    )
    parser.add_argument(
        "--modernize-large-files",
        action="store_true",
        help="Opt-in: rewrite 32-bit file offset APIs to 64-bit >4 GiB equivalents.",
    )
    parser.add_argument(
        "--modernize-unicode",
        action="store_true",
        help="Opt-in: upgrade legacy ANSI *A Win32 path APIs to UTF-8 -> UTF-16 long-path wrappers.",
    )
    parser.add_argument(
        "--modernize-all",
        action="store_true",
        help="Opt-in: enable --harden, --modernize-y2038, --modernize-large-files, and --modernize-unicode.",
    )
    parser.add_argument(
        "--audit-only",
        action="store_true",
        help="Scan and report findings without writing modified source files.",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path to write the win2win.security-modernize.v1 JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    config = ModernizationConfig(
        harden=bool(args.harden or args.modernize_all),
        asan=bool(args.asan),
        modernize_y2038=bool(args.modernize_y2038 or args.modernize_all),
        modernize_large_files=bool(args.modernize_large_files or args.modernize_all),
        modernize_unicode=bool(args.modernize_unicode or args.modernize_all),
        audit_only=bool(args.audit_only),
    )

    report = modernize_directory(
        input_dir=args.input,
        out_dir=args.out_dir,
        config=config,
    )

    if args.report_out:
        report_path = Path(args.report_out)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        json.dumps(
            {
                "schema": report["schema"],
                "strict_1to1_default": report["strict_1to1_default"],
                "audit_only": report["audit_only"],
                "active_passes": report["config"]["active_passes"],
                "files_scanned": report["files_scanned"],
                "files_modified": report["files_modified"],
                "total_findings": report["total_findings"],
                "total_mutations": report["total_mutations"],
                "counts_by_pass": report["counts_by_pass"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
