"""x87-to-SSE2 Floating-Point Drift Detector for Win2Win.

2000-2010 x86 code often relies on legacy 80-bit x87 intermediate precision,
whereas native x64 uses 64-bit SSE2 (24-bit float32 / 53-bit float64). In
physics engines (Havok) or lockstep multiplayer, a 1-ULP rounding difference
can cause desyncs.

This tool provides:
  1. Static x87 sensitivity scanner for reconstructed C++ profiles (`.cpp`/`.hpp`)
     and raw x86 disassembly (`.asm`/`.s`/`.disasm`), scoring each function as
     `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` and recommending targeted
     preservation (`sse2_safe`, `promote_intermediate_f64`, or
     `keep_extended_precision`).
  2. Exact IEEE-754 float32 and float64 ULP distance calculators
     (`ulp_distance_f32`, `ulp_distance_f64`).
  3. Differential ULP drift oracle:
     - Deterministic software 80-bit-equivalent (`decimal.Decimal`) vs IEEE-754
       `float32`/`float64` simulator on canonical FP-sensitive and SSE2-safe
       workloads.
     - Real native MSVC x86 `/arch:IA32 /fp:precise` (80-bit x87) vs MSVC x64
       SSE2 differential probe (when MSVC is available).
  4. Structured JSON reporting (`win2win.fp-drift-report.v1`).
"""

from __future__ import annotations

import argparse
import decimal
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = SCRIPT_DIR / "profiles"

REPORT_SCHEMA = "win2win.fp-drift-report.v1"

SENSITIVITY_ORDER: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SENSITIVITY_RANK: dict[str, int] = {lvl: idx for idx, lvl in enumerate(SENSITIVITY_ORDER)}

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664


# ---------------------------------------------------------------------------
# Exact IEEE-754 ULP Distance Math
# ---------------------------------------------------------------------------


def _to_f32(value: float) -> float:
    """Round a Python float to IEEE-754 binary32."""
    if math.isnan(value):
        return float("nan")
    if math.isinf(value):
        return value
    try:
        return struct.unpack("<f", struct.pack("<f", value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def f32_to_bits(value: float) -> int:
    """Return the exact 32-bit IEEE-754 binary32 representation as uint32."""
    v = _to_f32(value)
    return struct.unpack("<I", struct.pack("<f", v))[0]


def bits_to_f32(bits: int) -> float:
    """Convert a 32-bit IEEE-754 uint32 bit pattern to a Python float."""
    return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]


def f64_to_bits(value: float) -> int:
    """Return the exact 64-bit IEEE-754 binary64 representation as uint64."""
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def bits_to_f64(bits: int) -> float:
    """Convert a 64-bit IEEE-754 uint64 bit pattern to a Python float."""
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]


def ulp_distance_f32(a: float, b: float) -> int | None:
    """Compute exact IEEE-754 float32 ULP distance between `a` and `b`.

    Edge cases:
      - `+0.0` and `-0.0` have ULP distance `0`.
      - `(+inf, +inf)` and `(-inf, -inf)` have ULP distance `0`.
      - Any `NaN`, opposite-sign infinities, or finite-vs-infinite returns `None`.
      - Crossing zero (e.g. negative subnormal to positive subnormal) counts
        each representable float32 step cleanly without double-counting zero.
    """
    fa = _to_f32(a)
    fb = _to_f32(b)
    if math.isnan(fa) or math.isnan(fb):
        return None
    if math.isinf(fa) or math.isinf(fb):
        if math.isinf(fa) and math.isinf(fb) and math.copysign(1.0, fa) == math.copysign(1.0, fb):
            return 0
        return None

    bits_a = struct.unpack("<I", struct.pack("<f", fa))[0]
    bits_b = struct.unpack("<I", struct.pack("<f", fb))[0]

    ord_a = -(bits_a & 0x7FFFFFFF) if (bits_a & 0x80000000) else bits_a
    ord_b = -(bits_b & 0x7FFFFFFF) if (bits_b & 0x80000000) else bits_b
    return abs(ord_a - ord_b)


def ulp_distance_f64(a: float, b: float) -> int | None:
    """Compute exact IEEE-754 float64 ULP distance between `a` and `b`.

    Edge cases follow the same semantics as `ulp_distance_f32`.
    """
    if math.isnan(a) or math.isnan(b):
        return None
    if math.isinf(a) or math.isinf(b):
        if math.isinf(a) and math.isinf(b) and math.copysign(1.0, a) == math.copysign(1.0, b):
            return 0
        return None

    bits_a = struct.unpack("<Q", struct.pack("<d", a))[0]
    bits_b = struct.unpack("<Q", struct.pack("<d", b))[0]

    ord_a = -(bits_a & 0x7FFFFFFFFFFFFFFF) if (bits_a & 0x8000000000000000) else bits_a
    ord_b = -(bits_b & 0x7FFFFFFFFFFFFFFF) if (bits_b & 0x8000000000000000) else bits_b
    return abs(ord_a - ord_b)


# ---------------------------------------------------------------------------
# Static x87 Sensitivity Scanner (C++ and Raw x86 Disassembly)
# ---------------------------------------------------------------------------

_X87_TRANSCENDENTAL_MNEMONICS = frozenset({
    "fsin", "fcos", "fsincos", "fptan", "fpatan",
    "fyl2x", "fyl2xp1", "f2xm1", "fprem", "fprem1",
})

_X87_DIV_SQRT_MNEMONICS = frozenset({
    "fdiv", "fdivp", "fdivr", "fdivrp", "fidiv", "fidivr", "fsqrt",
})

_X87_ARITH_MNEMONICS = frozenset({
    "fadd", "faddp", "fiadd",
    "fsub", "fsubp", "fsubr", "fsubrp", "fisub", "fisubr",
    "fmul", "fmulp", "fimul",
    "fabs", "fchs", "frndint", "fscale",
})

_X87_LOAD_STORE_MNEMONICS = frozenset({
    "fld", "fild", "fbld", "fld1", "fldz", "fldpi", "fldl2t", "fldl2e",
    "fldlg2", "fldln2",
    "fst", "fstp", "fist", "fistp", "fisttp", "fbstp", "fxch",
})

_X87_SPILL_MNEMONICS = frozenset({
    "fst", "fstp", "fist", "fistp", "fisttp", "fbstp",
})

_X87_CTRL_CMP_MNEMONICS = frozenset({
    "fldcw", "fstcw", "fnstcw", "fldenv", "fstenv", "fnstenv",
    "fcom", "fcomp", "fcompp", "fcomi", "fcomip",
    "fucom", "fucomp", "fucompp", "fucomi", "fucomip",
    "ftst", "fxam",
})

_X87_ALL_MNEMONICS = (
    _X87_TRANSCENDENTAL_MNEMONICS
    | _X87_DIV_SQRT_MNEMONICS
    | _X87_ARITH_MNEMONICS
    | _X87_LOAD_STORE_MNEMONICS
    | _X87_CTRL_CMP_MNEMONICS
)

_SSE_FP_MNEMONICS = frozenset({
    "movss", "movsd", "movaps", "movups", "movapd", "movupd",
    "addss", "addsd", "addps", "addpd",
    "subss", "subsd", "subps", "subpd",
    "mulss", "mulsd", "mulps", "mulpd",
    "divss", "divsd", "divps", "divpd",
    "sqrtss", "sqrtsd", "sqrtps", "sqrtpd",
    "rsqrtss", "rsqrtps", "rcpss", "rcpps",
    "maxss", "maxsd", "maxps", "maxpd",
    "minss", "minsd", "minps", "minpd",
    "ucomiss", "ucomisd", "comiss", "comisd",
    "cvtss2sd", "cvtsd2ss", "cvtsi2ss", "cvtsi2sd",
    "cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si",
    "xorps", "xorpd", "andps", "andpd", "orps", "orpd",
    "shufps", "shufpd", "unpcklps", "unpckhps",
})

_CPP_TRANSCENDENTAL_RE = re.compile(
    r"\b(?:std::)?(?:sin|cos|tan|asin|acos|atan|atan2|sinh|cosh|tanh|"
    r"log|log2|log10|log1p|exp|exp2|expm1|pow|fmod|remainder|"
    r"sinf|cosf|tanf|asinf|acosf|atanf|atan2f|logf|log2f|log10f|expf|powf|fmodf)\s*\("
)
_CPP_SQRT_RE = re.compile(r"\b(?:std::sqrt|sqrtf|sqrt)\s*\(")
_CPP_FPU_ST_RE = re.compile(r"\bfpu_st\b|\bfpu_top\b")
_CPP_STATIC_CAST_DOUBLE_RE = re.compile(r"static_cast\s*<\s*double\s*>|\(\s*double\s*\)")
_CPP_LONG_DOUBLE_OR_CTRL_RE = re.compile(
    r"\blong\s+double\b|\b_control87\b|\b_controlfp\b|\b_PC_64\b|\b_MCW_PC\b"
)
_CPP_SSE_INTRINSIC_RE = re.compile(r"\b_mm(?:256)?_[a-z0-9_]+\b|\b__m128(?:d|i)?\b|\bsse_sqrt_scalar\b")
_CPP_FP_TYPE_RE = re.compile(r"\b(?:float|double)\b|u32_to_f32|f32_to_u32|u64_to_f64|f64_to_u64")
_CPP_FP_LITERAL_RE = re.compile(r"(?<![A-Za-z0-9_])\d+\.\d+[fFlL]?(?![A-Za-z0-9_])")
_CPP_INLINE_ASM_X87_RE = re.compile(
    r"\b(?:" + "|".join(sorted(_X87_ALL_MNEMONICS)) + r")\b"
)
_CPP_INLINE_ASM_X87_TRANS_RE = re.compile(
    r"\b(?:" + "|".join(sorted(_X87_TRANSCENDENTAL_MNEMONICS)) + r")\b"
)
_CPP_VA_COMMENT_RE = re.compile(r"//\s*(0x[0-9A-Fa-f]+(?:\.\.0x[0-9A-Fa-f]+)?)")

_CPP_NON_FUNC_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "namespace", "struct", "class",
    "union", "enum", "else", "do", "try", "return", "sizeof", "alignof",
    "static_assert",
})


def _strip_cpp_comments_and_strings(source: str) -> str:
    """Strip C/C++ comments and string literals while preserving line breaks."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
        elif ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == quote:
                    break
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def extract_cpp_functions(source: str) -> list[dict[str, Any]]:
    """Extract function definitions from a C++ source string."""
    cleaned = _strip_cpp_comments_and_strings(source)
    orig_lines = source.splitlines()
    functions: list[dict[str, Any]] = []

    i = 0
    n = len(cleaned)
    brace_depth = 0
    namespace_depths: list[int] = []

    while i < n:
        ch = cleaned[i]
        if ch == "{":
            # Determine what precedes this '{' back to the previous ';', '{', or '}'
            j = i - 1
            while j >= 0 and cleaned[j] not in ";{}":
                j -= 1
            header = cleaned[j + 1 : i].strip()
            # Drop preprocessor lines from header
            header_lines = [ln for ln in header.splitlines() if not ln.lstrip().startswith("#")]
            header_clean = " ".join(ln.strip() for ln in header_lines if ln.strip())

            is_namespace = bool(re.match(r"^namespace\b", header_clean))
            is_type_decl = bool(re.match(r"^(?:typedef\s+)?(?:struct|class|union|enum)\b", header_clean))
            is_extern_c = bool(re.match(r'^extern\s*(?:"C"\s*)?$', header_clean))

            if is_namespace or is_extern_c:
                brace_depth += 1
                namespace_depths.append(brace_depth)
                i += 1
                continue

            in_top_or_ns = brace_depth == 0 or (namespace_depths and brace_depth == namespace_depths[-1])

            if in_top_or_ns and not is_type_decl and "(" in header_clean and ")" in header_clean:
                # Extract function name before the parameter list '('
                # Strip trailing qualifiers like const, noexcept, override
                # Find the matching '(' for the parameter list ending near the end of header_clean
                paren_end = header_clean.rfind(")")
                paren_depth = 0
                paren_start = -1
                for k in range(paren_end, -1, -1):
                    if header_clean[k] == ")":
                        paren_depth += 1
                    elif header_clean[k] == "(":
                        paren_depth -= 1
                        if paren_depth == 0:
                            paren_start = k
                            break
                if paren_start > 0:
                    before_params = header_clean[:paren_start].strip()
                    name_match = re.search(r"([~A-Za-z_][A-Za-z0-9_:]*)\s*$", before_params)
                    func_name = name_match.group(1) if name_match else ""
                    short_name = func_name.split("::")[-1]
                    if (
                        short_name
                        and short_name not in _CPP_NON_FUNC_KEYWORDS
                        and "=" not in before_params
                    ):
                        # Find matching closing '}'
                        body_start = i
                        depth = 1
                        k = i + 1
                        while k < n and depth > 0:
                            if cleaned[k] == "{":
                                depth += 1
                            elif cleaned[k] == "}":
                                depth -= 1
                            k += 1
                        body_end = k
                        start_line = cleaned.count("\n", 0, j + 1) + 1
                        end_line = cleaned.count("\n", 0, body_end) + 1
                        # Check up to 3 lines above for VA comment
                        va_hint: str | None = None
                        for ln_idx in range(max(0, start_line - 4), min(len(orig_lines), start_line + 1)):
                            m_va = _CPP_VA_COMMENT_RE.search(orig_lines[ln_idx])
                            if m_va:
                                va_hint = m_va.group(1)
                        functions.append({
                            "name": func_name,
                            "signature": header_clean,
                            "body": cleaned[body_start:body_end],
                            "raw_body": source[body_start:body_end],
                            "start_line": start_line,
                            "end_line": end_line,
                            "va_hint": va_hint,
                        })
                        i = body_end
                        continue

            brace_depth += 1
            i += 1
        elif ch == "}":
            if namespace_depths and brace_depth == namespace_depths[-1]:
                namespace_depths.pop()
            brace_depth = max(0, brace_depth - 1)
            i += 1
        else:
            i += 1

    return functions


def _count_chained_fp_statements(body: str, signature: str) -> tuple[int, int, int]:
    """Return (chained_fp_stmts, cancellation_stmts, fp_div_count) for a C++ body."""
    has_fp_context = bool(
        _CPP_FP_TYPE_RE.search(signature)
        or _CPP_FP_TYPE_RE.search(body)
        or _CPP_FP_LITERAL_RE.search(body)
        or _CPP_FPU_ST_RE.search(body)
    )
    if not has_fp_context:
        return 0, 0, 0

    # Heuristic: identify statements performing floating-point arithmetic.
    # Ignore pure integer bitwise/index lines (like ops->write_u32(va + idx * 4u)).
    int_only_line_re = re.compile(
        r"\b(?:uint8_t|uint16_t|uint32_t|uint64_t|int8_t|int16_t|int32_t|int64_t|size_t)\b|"
        r"(?:<<|>>|\^|\b0x[0-9A-Fa-f]+u?\b|\b\d+u\b)"
    )
    mul_sub_re = re.compile(r"\*[^;\n]+-[^;\n]+\*|\*[^;\n]+-\s*[A-Za-z_(]|-\s*\([^;\n]*\*")
    fp_arith_op_re = re.compile(r"(?<![<>=!+\-*/])(?:\*|/(?![/*])|\+(?!\+)|-(?![->]))(?!=)")

    chained_count = 0
    cancel_count = 0
    div_count = 0

    for stmt in re.split(r"[;{}]", body):
        s = stmt.strip()
        if not s or _CPP_SSE_INTRINSIC_RE.search(s):
            continue
        # Skip obvious pure-integer pointer/bitfield statements unless FP tokens are present
        stmt_has_fp = bool(
            _CPP_FP_TYPE_RE.search(s)
            or _CPP_FP_LITERAL_RE.search(s)
            or _CPP_FPU_ST_RE.search(s)
            or re.search(r"->(?:x|y|z|w|m\d+|v\d+)\b|\.(?:x|y|z|w)\b", s)
        )
        if not stmt_has_fp and int_only_line_re.search(s):
            continue
        if not stmt_has_fp and not _CPP_FP_TYPE_RE.search(signature):
            continue

        # Remove unary signs like -0.0f or -> before counting binary ops
        s_clean = re.sub(r"->", " ", s)
        ops = fp_arith_op_re.findall(s_clean)
        if "/" in ops:
            div_count += ops.count("/")
        if len(ops) >= 2:
            chained_count += 1
            if mul_sub_re.search(s_clean):
                cancel_count += 1

    return chained_count, cancel_count, div_count


def score_cpp_function(func: dict[str, Any], source_path: str = "<memory>") -> dict[str, Any]:
    """Compute x87 intermediate-precision sensitivity score for a C++ function."""
    sig = func.get("signature", "")
    body = func.get("body", "")
    raw_body = func.get("raw_body", body)
    combined = sig + "\n" + body

    fpu_st_ops = len(_CPP_FPU_ST_RE.findall(body))
    static_cast_double = len(_CPP_STATIC_CAST_DOUBLE_RE.findall(body))
    ext_ctrl_hits = len(_CPP_LONG_DOUBLE_OR_CTRL_RE.findall(combined))
    trans_hits = len(_CPP_TRANSCENDENTAL_RE.findall(body))
    sqrt_hits = len(_CPP_SQRT_RE.findall(body))
    sse_hits = len(_CPP_SSE_INTRINSIC_RE.findall(body))
    has_inline_asm = bool(re.search(r"\b(?:__asm|asm)\b", body))
    asm_x87_hits = len(_CPP_INLINE_ASM_X87_RE.findall(raw_body)) if has_inline_asm else 0
    asm_x87_trans_hits = len(_CPP_INLINE_ASM_X87_TRANS_RE.findall(raw_body)) if has_inline_asm else 0
    chained_fp_stmts, cancel_stmts, fp_div_count = _count_chained_fp_statements(body, sig)
    has_fp_types = bool(_CPP_FP_TYPE_RE.search(combined) or _CPP_FP_LITERAL_RE.search(body))

    score = 0
    signals: list[str] = []

    if ext_ctrl_hits:
        score += 75
        signals.append(f"extended_precision_control_or_long_double({ext_ctrl_hits})")
    if asm_x87_trans_hits:
        score += 75
        signals.append(f"inline_asm_x87_transcendental({asm_x87_trans_hits})")
    elif asm_x87_hits:
        score += min(65, 25 + asm_x87_hits * 8)
        signals.append(f"inline_asm_x87_ops({asm_x87_hits})")
    if fpu_st_ops:
        score += min(65, 35 + fpu_st_ops * 5)
        signals.append(f"lifted_x87_fpu_st_stack({fpu_st_ops})")
    if trans_hits:
        score += min(70, 45 + (trans_hits - 1) * 15)
        signals.append(f"transcendental_math({trans_hits})")
    if static_cast_double:
        score += min(30, 15 + (static_cast_double - 1) * 5)
        signals.append(f"double_promotion_cast({static_cast_double})")
    if chained_fp_stmts:
        score += min(35, 12 + chained_fp_stmts * 5)
        signals.append(f"chained_fp_arithmetic({chained_fp_stmts})")
    if cancel_stmts:
        score += min(25, 10 + cancel_stmts * 5)
        signals.append(f"mul_sub_cancellation_pattern({cancel_stmts})")
    if fp_div_count:
        score += min(25, 15 + (fp_div_count - 1) * 5)
        signals.append(f"fp_division({fp_div_count})")
    if sqrt_hits:
        score += min(20, 12 + (sqrt_hits - 1) * 5)
        signals.append(f"scalar_sqrt({sqrt_hits})")

    # Pure SSE2 intrinsic usage without x87 / scalar chained FP lowers risk
    if sse_hits:
        signals.append(f"sse2_intrinsics({sse_hits})")
        if not (fpu_st_ops or ext_ctrl_hits or asm_x87_hits or trans_hits or chained_fp_stmts or static_cast_double):
            score = 0

    if not has_fp_types and not (fpu_st_ops or asm_x87_hits or ext_ctrl_hits):
        score = 0
        signals = ["integer_only"]

    score = min(100, score)

    if score >= 70:
        sensitivity = "CRITICAL"
    elif score >= 40:
        sensitivity = "HIGH"
    elif score >= 15:
        sensitivity = "MEDIUM"
    else:
        sensitivity = "LOW"

    if sensitivity == "CRITICAL" or ext_ctrl_hits or asm_x87_trans_hits or fpu_st_ops >= 4 or trans_hits >= 2:
        recommendation = "keep_extended_precision"
    elif sensitivity in ("HIGH", "MEDIUM"):
        if fpu_st_ops > 0 or asm_x87_hits > 0 or trans_hits > 0:
            recommendation = "keep_extended_precision"
        else:
            recommendation = "promote_intermediate_f64"
    else:
        recommendation = "sse2_safe"

    return {
        "name": func["name"],
        "source_type": "cpp",
        "source_file": source_path,
        "start_line": func.get("start_line"),
        "end_line": func.get("end_line"),
        "va_hint": func.get("va_hint"),
        "score": score,
        "sensitivity": sensitivity,
        "recommendation": recommendation,
        "signals": signals,
        "metrics": {
            "fpu_st_ops": fpu_st_ops,
            "static_cast_double": static_cast_double,
            "chained_fp_stmts": chained_fp_stmts,
            "cancellation_stmts": cancel_stmts,
            "fp_div_count": fp_div_count,
            "transcendental_calls": trans_hits,
            "sqrt_calls": sqrt_hits,
            "sse2_intrinsics": sse_hits,
            "inline_asm_x87_ops": asm_x87_hits,
        },
    }


def scan_cpp_source(source: str, source_path: str = "<memory>") -> list[dict[str, Any]]:
    """Scan a C++ source string and return per-function sensitivity reports."""
    funcs = extract_cpp_functions(source)
    return [score_cpp_function(fn, source_path=source_path) for fn in funcs]


def scan_cpp_file(path: Path) -> list[dict[str, Any]]:
    """Scan a C++ file on disk and return per-function sensitivity reports."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_cpp_source(text, source_path=str(path))


# --- Raw x86 Disassembly Scanner ---

_ASM_LABEL_RE = re.compile(
    r"^(?:[0-9A-Fa-f]+\s+<([^>]+)>:|([A-Za-z_@?.][A-Za-z0-9_@?.$]*)\s*:|"
    r"([A-Za-z_@?.][A-Za-z0-9_@?.$]*)\s+PROC\b)",
    re.IGNORECASE,
)
_ASM_ADDR_PREFIX_RE = re.compile(
    r"^\s*(?:0x[0-9A-Fa-f]+:?\s+|[0-9A-Fa-f]+:\s+|[0-9][0-9A-Fa-f]{3,}\s+)"
    r"(?:(?:[0-9A-Fa-f]{2}\s+)+)?"
)
_ASM_MNEM_RE = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9]*)\b")


def _split_asm_functions(asm_text: str) -> list[dict[str, Any]]:
    """Split raw x86 disassembly into per-function instruction lists."""
    functions: list[dict[str, Any]] = []
    current_name: str | None = None
    current_start = 1
    current_lines: list[tuple[int, str]] = []

    def _flush(end_line: int) -> None:
        nonlocal current_name, current_lines
        if current_lines:
            functions.append({
                "name": current_name or "<anonymous_asm>",
                "start_line": current_start,
                "end_line": end_line,
                "lines": current_lines,
            })
            current_lines = []

    for lineno, raw_line in enumerate(asm_text.splitlines(), start=1):
        # Strip ; or # comments
        line = re.split(r"[;#]", raw_line, maxsplit=1)[0].strip()
        if not line:
            continue
        m_lbl = _ASM_LABEL_RE.match(line)
        if m_lbl:
            lbl = m_lbl.group(1) or m_lbl.group(2) or m_lbl.group(3)
            # Ignore local branch labels like .LBB0_1 or loc_401020
            if lbl and not lbl.startswith(".") and not lbl.lower().startswith("loc_"):
                _flush(lineno - 1)
                current_name = lbl
                current_start = lineno
                continue
        if re.match(r"^[A-Za-z_@?.][A-Za-z0-9_@?.$]*\s+ENDP\b", line, re.IGNORECASE):
            _flush(lineno)
            current_name = None
            continue
        current_lines.append((lineno, line))

    _flush(len(asm_text.splitlines()))
    return functions


def scan_asm_text(asm_text: str, source_path: str = "<memory_asm>") -> list[dict[str, Any]]:
    """Scan raw x86 disassembly text and score each function for x87 sensitivity."""
    funcs = _split_asm_functions(asm_text)
    results: list[dict[str, Any]] = []

    for fn in funcs:
        x87_load_store = 0
        x87_arith = 0
        x87_div_sqrt = 0
        x87_trans = 0
        x87_ctrl = 0
        sse_fp = 0
        cur_unspilled_chain = 0
        max_unspilled_chain = 0

        for _, line in fn["lines"]:
            stripped = _ASM_ADDR_PREFIX_RE.sub("", line, count=1)
            m = _ASM_MNEM_RE.match(stripped)
            if not m:
                continue
            mnem = m.group(1).lower()
            if mnem in _X87_TRANSCENDENTAL_MNEMONICS:
                x87_trans += 1
                cur_unspilled_chain += 1
                max_unspilled_chain = max(max_unspilled_chain, cur_unspilled_chain)
            elif mnem in _X87_DIV_SQRT_MNEMONICS:
                x87_div_sqrt += 1
                cur_unspilled_chain += 1
                max_unspilled_chain = max(max_unspilled_chain, cur_unspilled_chain)
            elif mnem in _X87_ARITH_MNEMONICS:
                x87_arith += 1
                cur_unspilled_chain += 1
                max_unspilled_chain = max(max_unspilled_chain, cur_unspilled_chain)
            elif mnem in _X87_SPILL_MNEMONICS:
                x87_load_store += 1
                cur_unspilled_chain = 0
            elif mnem in _X87_LOAD_STORE_MNEMONICS:
                x87_load_store += 1
            elif mnem in _X87_CTRL_CMP_MNEMONICS:
                x87_ctrl += 1
            elif mnem in _SSE_FP_MNEMONICS:
                sse_fp += 1

        total_x87 = x87_load_store + x87_arith + x87_div_sqrt + x87_trans + x87_ctrl
        score = 0
        signals: list[str] = []

        if total_x87 == 0:
            signals.append("sse2_only" if sse_fp > 0 else "integer_only")
        else:
            if x87_trans:
                score += min(85, 70 + (x87_trans - 1) * 10)
                signals.append(f"x87_transcendentals({x87_trans})")
            if x87_div_sqrt:
                score += min(45, 25 + (x87_div_sqrt - 1) * 10)
                signals.append(f"x87_div_sqrt({x87_div_sqrt})")
            if x87_arith:
                score += min(40, 12 + x87_arith * 6)
                signals.append(f"x87_arithmetic({x87_arith})")
            if max_unspilled_chain >= 2:
                score += min(35, max_unspilled_chain * 8)
                signals.append(f"unspilled_x87_chain(max={max_unspilled_chain})")
            if x87_ctrl:
                score += min(25, 10 * x87_ctrl)
                signals.append(f"x87_ctrl_or_cmp({x87_ctrl})")
            if x87_load_store:
                score += min(10, x87_load_store * 2)
                signals.append(f"x87_load_store({x87_load_store})")
            if sse_fp:
                signals.append(f"mixed_sse2_fp({sse_fp})")

        score = min(100, score)
        if score >= 70:
            sensitivity = "CRITICAL"
        elif score >= 40:
            sensitivity = "HIGH"
        elif score >= 15:
            sensitivity = "MEDIUM"
        else:
            sensitivity = "LOW"

        if sensitivity == "CRITICAL" or x87_trans > 0 or max_unspilled_chain >= 4 or (x87_div_sqrt > 0 and x87_arith >= 2):
            recommendation = "keep_extended_precision"
        elif sensitivity in ("HIGH", "MEDIUM"):
            recommendation = "promote_intermediate_f64"
        else:
            recommendation = "sse2_safe"

        results.append({
            "name": fn["name"],
            "source_type": "x86_asm",
            "source_file": source_path,
            "start_line": fn["start_line"],
            "end_line": fn["end_line"],
            "va_hint": None,
            "score": score,
            "sensitivity": sensitivity,
            "recommendation": recommendation,
            "signals": signals,
            "metrics": {
                "x87_total_ops": total_x87,
                "x87_arith_ops": x87_arith,
                "x87_div_sqrt_ops": x87_div_sqrt,
                "x87_transcendental_ops": x87_trans,
                "x87_load_store_ops": x87_load_store,
                "x87_ctrl_cmp_ops": x87_ctrl,
                "max_unspilled_x87_chain": max_unspilled_chain,
                "sse2_fp_ops": sse_fp,
            },
        })

    return results


def scan_asm_file(path: Path) -> list[dict[str, Any]]:
    """Scan a raw x86 disassembly file on disk."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_asm_text(text, source_path=str(path))


def resolve_profile_cpp_files(profile_name: str, profiles_dir: Path = PROFILES_DIR) -> list[Path]:
    """Resolve reconstructed `.cpp` files for a named Win2Win profile."""
    prof_dir = profiles_dir / profile_name
    if not prof_dir.is_dir():
        raise FileNotFoundError(f"Profile directory not found: {prof_dir}")
    primary = prof_dir / f"{profile_name}.cpp"
    if primary.is_file():
        return [primary]
    cpps = sorted(
        p for p in prof_dir.glob("*.cpp")
        if p.name.lower() != "fixture_entry.cpp"
    )
    if not cpps:
        raise FileNotFoundError(f"No reconstructed .cpp files found in {prof_dir}")
    return cpps


# ---------------------------------------------------------------------------
# Differential ULP Drift Oracle: Software 80-bit-Equivalent vs SSE2
# ---------------------------------------------------------------------------


def _dec_from_f32(val: float) -> decimal.Decimal:
    """Exact Decimal representation of an IEEE-754 float32 value."""
    return decimal.Decimal.from_float(_to_f32(val))


def _f32_mul(a: float, b: float) -> float:
    return _to_f32(_to_f32(a) * _to_f32(b))


def _f32_add(a: float, b: float) -> float:
    return _to_f32(_to_f32(a) + _to_f32(b))


def _f32_sub(a: float, b: float) -> float:
    return _to_f32(_to_f32(a) - _to_f32(b))


def _f32_div(a: float, b: float) -> float:
    return _to_f32(_to_f32(a) / _to_f32(b))


def _workload_catastrophic_cancellation() -> tuple[float, float]:
    """(a * b) - (c * d) where near-equal products cancel in float32."""
    # Exact float32 inputs chosen so a*b and c*d agree in their top ~20 bits.
    a = _to_f32(10000.125)
    b = _to_f32(10000.375)
    c = _to_f32(10000.25)
    d = _to_f32(10000.25)

    # SSE2 float32: rounds each product to 24-bit float32 before subtracting.
    sse2_val = _f32_sub(_f32_mul(a, b), _f32_mul(c, d))

    # 80-bit x87 equivalent (Decimal prec=21, ~64-bit significand):
    with decimal.localcontext() as ctx:
        ctx.prec = 21
        ctx.rounding = decimal.ROUND_HALF_EVEN
        ext_res = (_dec_from_f32(a) * _dec_from_f32(b)) - (_dec_from_f32(c) * _dec_from_f32(d))
        x87_val = _to_f32(float(ext_res))

    return x87_val, sse2_val


def _workload_havok_iterative_dot_cross() -> tuple[float, float]:
    """Havok-style iterative 3D cross/dot product accumulation chain."""
    vecs = [
        (_to_f32(1.0001221), _to_f32(2.0003662), _to_f32(3.0006104)),
        (_to_f32(1.0002441), _to_f32(2.0007324), _to_f32(3.0012207)),
        (_to_f32(0.33333334), _to_f32(0.6666667), _to_f32(0.99999994)),
    ]

    # SSE2 float32 path (each mul/sub/add rounded to float32)
    acc_sse = _to_f32(0.0)
    v0, v1, v2 = vecs
    for step in range(1, 9):
        s = _to_f32(1.0 + step * 0.0009765625)
        ax, ay, az = _f32_mul(v0[0], s), _f32_mul(v0[1], s), _f32_mul(v0[2], s)
        bx, by, bz = v1
        cx = _f32_sub(_f32_mul(ay, bz), _f32_mul(az, by))
        cy = _f32_sub(_f32_mul(az, bx), _f32_mul(ax, bz))
        cz = _f32_sub(_f32_mul(ax, by), _f32_mul(ay, bx))
        dot = _f32_add(_f32_add(_f32_mul(cx, v2[0]), _f32_mul(cy, v2[1])), _f32_mul(cz, v2[2]))
        acc_sse = _f32_add(acc_sse, dot)

    # 80-bit x87-equivalent path (intermediates stay in 80-bit ST(0))
    with decimal.localcontext() as ctx:
        ctx.prec = 21
        ctx.rounding = decimal.ROUND_HALF_EVEN
        acc_ext = decimal.Decimal(0)
        dv0 = tuple(_dec_from_f32(x) for x in v0)
        dv1 = tuple(_dec_from_f32(x) for x in v1)
        dv2 = tuple(_dec_from_f32(x) for x in v2)
        for step in range(1, 9):
            ds = _dec_from_f32(1.0 + step * 0.0009765625)
            ax, ay, az = dv0[0] * ds, dv0[1] * ds, dv0[2] * ds
            bx, by, bz = dv1
            cx = ay * bz - az * by
            cy = az * bx - ax * bz
            cz = ax * by - ay * bx
            dot = cx * dv2[0] + cy * dv2[1] + cz * dv2[2]
            acc_ext = acc_ext + dot
        acc_x87 = _to_f32(float(acc_ext))

    return acc_x87, acc_sse


def _workload_harmonic_accumulation() -> tuple[float, float]:
    """Harmonic series sum_{k=1..512} (1 / k) in x87 accumulator vs SSE2 float32."""
    acc_sse = _to_f32(0.0)
    for k in range(1, 513):
        acc_sse = _f32_add(acc_sse, _f32_div(1.0, float(k)))

    with decimal.localcontext() as ctx:
        ctx.prec = 21
        ctx.rounding = decimal.ROUND_HALF_EVEN
        one = decimal.Decimal(1)
        acc_ext = decimal.Decimal(0)
        for k in range(1, 513):
            acc_ext += one / decimal.Decimal(k)
        acc_x87 = _to_f32(float(acc_ext))

    return acc_x87, acc_sse


def _workload_sse2_exact_affine() -> tuple[float, float]:
    """Exact dyadic affine transform: 2.0*x + 0.5*y - 0.25*z -> 0 ULP drift."""
    x = _to_f32(3.5)
    y = _to_f32(5.25)
    z = _to_f32(7.0)
    sse2_val = _f32_sub(_f32_add(_f32_mul(2.0, x), _f32_mul(0.5, y)), _f32_mul(0.25, z))

    with decimal.localcontext() as ctx:
        ctx.prec = 21
        ctx.rounding = decimal.ROUND_HALF_EVEN
        ext_res = (
            _dec_from_f32(2.0) * _dec_from_f32(x)
            + _dec_from_f32(0.5) * _dec_from_f32(y)
            - _dec_from_f32(0.25) * _dec_from_f32(z)
        )
        x87_val = _to_f32(float(ext_res))

    return x87_val, sse2_val


def _workload_sse2_exact_select_clamp() -> tuple[float, float]:
    """Exact compare/select/clamp on float32 -> 0 ULP drift."""
    samples = [_to_f32(-4.5), _to_f32(0.25), _to_f32(12.75)]
    lo, hi = _to_f32(0.0), _to_f32(8.0)

    sse_acc = _to_f32(0.0)
    for v in samples:
        clamped = lo if v < lo else (hi if v > hi else v)
        sse_acc = _f32_add(sse_acc, clamped)

    with decimal.localcontext() as ctx:
        ctx.prec = 21
        ctx.rounding = decimal.ROUND_HALF_EVEN
        dlo, dhi = _dec_from_f32(lo), _dec_from_f32(hi)
        ext_acc = decimal.Decimal(0)
        for v in samples:
            dv = _dec_from_f32(v)
            clamped = dlo if dv < dlo else (dhi if dv > dhi else dv)
            ext_acc += clamped
        x87_acc = _to_f32(float(ext_acc))

    return x87_acc, sse_acc


SOFTWARE_WORKLOADS: list[dict[str, Any]] = [
    {
        "name": "catastrophic_cancellation_f32",
        "category": "fp_sensitive_kernel",
        "precision": "float32",
        "description": "Catastrophic cancellation (a * b) - (c * d) on near-equal products",
        "fn": _workload_catastrophic_cancellation,
    },
    {
        "name": "havok_iterative_dot_cross_f32",
        "category": "fp_sensitive_kernel",
        "precision": "float32",
        "description": "Havok-style iterative 3D cross/dot product accumulation chain",
        "fn": _workload_havok_iterative_dot_cross,
    },
    {
        "name": "harmonic_accumulation_f32",
        "category": "fp_sensitive_kernel",
        "precision": "float32",
        "description": "Harmonic accumulation sum_{k=1..512} (1/k) in x87 ST(0) vs SSE2 float32",
        "fn": _workload_harmonic_accumulation,
    },
    {
        "name": "sse2_exact_affine_f32",
        "category": "sse2_safe_kernel",
        "precision": "float32",
        "description": "Exact dyadic affine transform (2*x + 0.5*y - 0.25*z)",
        "fn": _workload_sse2_exact_affine,
    },
    {
        "name": "sse2_exact_select_clamp_f32",
        "category": "sse2_safe_kernel",
        "precision": "float32",
        "description": "Exact compare/select/clamp on dyadic float32 inputs",
        "fn": _workload_sse2_exact_select_clamp,
    },
]


def evaluate_differential_sample(
    name: str,
    x87_value: float,
    sse2_value: float,
    *,
    precision: str = "float32",
    max_ulp: int = 0,
    description: str = "",
    category: str = "custom",
) -> dict[str, Any]:
    """Evaluate a single x87 vs SSE2 result pair and compute exact ULP drift."""
    if precision == "float64":
        ulp = ulp_distance_f64(x87_value, sse2_value)
        x87_hex = f"0x{f64_to_bits(x87_value):016X}"
        sse2_hex = f"0x{f64_to_bits(sse2_value):016X}"
    else:
        ulp = ulp_distance_f32(x87_value, sse2_value)
        x87_hex = f"0x{f32_to_bits(x87_value):08X}"
        sse2_hex = f"0x{f32_to_bits(sse2_value):08X}"

    exceeded = (ulp is None) or (ulp > max_ulp)
    status = "FP_SENSITIVE" if exceeded else "SSE2_SAFE"
    if not exceeded:
        recommendation = "sse2_safe"
    elif ulp is None or ulp >= 16:
        recommendation = "keep_extended_precision"
    else:
        recommendation = "promote_intermediate_f64"

    return {
        "name": name,
        "category": category,
        "precision": precision,
        "description": description,
        "x87_value": x87_value,
        "sse2_value": sse2_value,
        "x87_hex": x87_hex,
        "sse2_hex": sse2_hex,
        "ulp_drift": ulp,
        "max_ulp_threshold": max_ulp,
        "exceeded_threshold": exceeded,
        "status": status,
        "recommendation": recommendation,
    }


def run_software_differential_oracle(max_ulp: int = 0) -> dict[str, Any]:
    """Run the deterministic 80-bit-equivalent Decimal vs SSE2 differential oracle."""
    workloads: list[dict[str, Any]] = []
    max_drift = 0
    flagged: list[str] = []

    for spec in SOFTWARE_WORKLOADS:
        x87_val, sse2_val = spec["fn"]()
        entry = evaluate_differential_sample(
            spec["name"],
            x87_val,
            sse2_val,
            precision=spec["precision"],
            max_ulp=max_ulp,
            description=spec["description"],
            category=spec["category"],
        )
        workloads.append(entry)
        if entry["ulp_drift"] is not None:
            max_drift = max(max_drift, entry["ulp_drift"])
        if entry["exceeded_threshold"]:
            flagged.append(entry["name"])

    return {
        "available": True,
        "method": "decimal_80bit_equivalent_vs_ieee754",
        "workloads": workloads,
        "max_ulp_drift": max_drift,
        "flagged_workloads": flagged,
    }


# ---------------------------------------------------------------------------
# Differential ULP Drift Oracle: Real Native MSVC x86 x87 vs x64 SSE2 Probe
# ---------------------------------------------------------------------------

_MSVC_PROBE_CPP = r"""
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <float.h>

static uint32_t f32_bits(float v) {
    uint32_t u = 0;
    std::memcpy(&u, &v, sizeof(u));
    return u;
}

static uint64_t f64_bits(double v) {
    uint64_t u = 0;
    std::memcpy(&u, &v, sizeof(u));
    return u;
}

// Force compiler-opaque inputs so constant folding cannot hide hardware FP behavior.
static volatile float g_cancel_a = 10000.125f;
static volatile float g_cancel_b = 10000.375f;
static volatile float g_cancel_c = 10000.25f;
static volatile float g_cancel_d = 10000.25f;

static volatile int g_harmonic_n = 512;

static volatile float g_v0[3] = { 1.0001221f, 2.0003662f, 3.0006104f };
static volatile float g_v1[3] = { 1.0002441f, 2.0007324f, 3.0012207f };
static volatile float g_v2[3] = { 0.33333334f, 0.6666667f, 0.99999994f };

static volatile float g_aff_x = 3.5f;
static volatile float g_aff_y = 5.25f;
static volatile float g_aff_z = 7.0f;

static volatile float g_clamp_vals[3] = { -4.5f, 0.25f, 12.75f };

// On x86 (/arch:IA32 /fp:precise), MSVC evaluates chained float expressions in
// x87 ST(0)..ST(7) at 64-bit significand (when _PC_64 is enabled).
// On x64 (/fp:precise), MSVC evaluates float expressions in SSE2 xmm (24-bit).
#pragma float_control(precise, on)
static __declspec(noinline) float kernel_catastrophic_cancellation() {
    float a = g_cancel_a;
    float b = g_cancel_b;
    float c = g_cancel_c;
    float d = g_cancel_d;
    return (a * b) - (c * d);
}

static __declspec(noinline) float kernel_havok_iterative_dot_cross() {
    float acc = 0.0f;
    float v0x = g_v0[0], v0y = g_v0[1], v0z = g_v0[2];
    float v1x = g_v1[0], v1y = g_v1[1], v1z = g_v1[2];
    float v2x = g_v2[0], v2y = g_v2[1], v2z = g_v2[2];
    for (int step = 1; step <= 8; ++step) {
        float s = 1.0f + static_cast<float>(step) * 0.0009765625f;
        float ax = v0x * s;
        float ay = v0y * s;
        float az = v0z * s;
        float dot = ((ay * v1z - az * v1y) * v2x)
                  + ((az * v1x - ax * v1z) * v2y)
                  + ((ax * v1y - ay * v1x) * v2z);
        acc = acc + dot;
    }
    return acc;
}

static __declspec(noinline) float kernel_harmonic_accumulation() {
    int n = g_harmonic_n;
    float acc = 0.0f;
    for (int k = 1; k <= n; ++k) {
        acc = acc + (1.0f / static_cast<float>(k));
    }
    return acc;
}

static __declspec(noinline) float kernel_sse2_exact_affine() {
    float x = g_aff_x;
    float y = g_aff_y;
    float z = g_aff_z;
    return (2.0f * x + 0.5f * y) - 0.25f * z;
}

static __declspec(noinline) float kernel_sse2_exact_select_clamp() {
    float acc = 0.0f;
    for (int i = 0; i < 3; ++i) {
        float v = g_clamp_vals[i];
        float c = (v < 0.0f) ? 0.0f : ((v > 8.0f) ? 8.0f : v);
        acc = acc + c;
    }
    return acc;
}

int main() {
#if defined(_M_IX86)
    // Enable full 80-bit (64-bit significand) x87 hardware precision.
    _control87(_PC_64, _MCW_PC);
    const char* arch = "x86_x87";
#elif defined(_M_X64)
    const char* arch = "x64_sse2";
#else
    const char* arch = "unknown";
#endif

    float r_cancel = kernel_catastrophic_cancellation();
    float r_havok = kernel_havok_iterative_dot_cross();
    float r_harm = kernel_harmonic_accumulation();
    float r_affine = kernel_sse2_exact_affine();
    float r_clamp = kernel_sse2_exact_select_clamp();

    std::printf("ARCH=%s\n", arch);
    std::printf("catastrophic_cancellation_f32=0x%08X\n", f32_bits(r_cancel));
    std::printf("havok_iterative_dot_cross_f32=0x%08X\n", f32_bits(r_havok));
    std::printf("harmonic_accumulation_f32=0x%08X\n", f32_bits(r_harm));
    std::printf("sse2_exact_affine_f32=0x%08X\n", f32_bits(r_affine));
    std::printf("sse2_exact_select_clamp_f32=0x%08X\n", f32_bits(r_clamp));
    return 0;
}
"""


def find_vcvars(arch: str) -> Path | None:
    """Locate MSVC vcvars32.bat ('x86') or vcvars64.bat ('x64') on Windows."""
    bat_name = "vcvars32.bat" if arch == "x86" else "vcvars64.bat"
    candidates: list[Path] = []
    for root in (
        Path(r"C:\Program Files\Microsoft Visual Studio"),
        Path(r"C:\Program Files (x86)\Microsoft Visual Studio"),
    ):
        if not root.is_dir():
            continue
        for year in ("18", "2022", "2019", "2017"):
            for edition in ("Community", "Professional", "Enterprise", "BuildTools", "Preview"):
                cand = root / year / edition / "VC" / "Auxiliary" / "Build" / bat_name
                candidates.append(cand)
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def msvc_dual_arch_available() -> bool:
    """Return True if both MSVC x86 (vcvars32.bat) and x64 (vcvars64.bat) exist."""
    return find_vcvars("x86") is not None and find_vcvars("x64") is not None


def _read_pe_machine(exe_path: Path) -> int:
    data = exe_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Not a valid PE binary: {exe_path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Missing PE signature in {exe_path}")
    return struct.unpack_from("<H", data, pe_off + 4)[0]


def _compile_and_run_msvc_probe(
    vcvars_bat: Path,
    cpp_path: Path,
    exe_path: Path,
    extra_cl_flags: list[str],
    work_dir: Path,
) -> dict[str, int]:
    flags_str = " ".join(extra_cl_flags)
    build_bat = work_dir / "build_probe.bat"
    build_bat.write_text(
        "@echo off\r\n"
        f'call "{vcvars_bat}" >nul\r\n'
        "if errorlevel 1 exit /b %errorlevel%\r\n"
        f'cl.exe /nologo /O2 /fp:precise /EHsc {flags_str} "{cpp_path}" /Fe:"{exe_path}"\r\n'
        "exit /b %errorlevel%\r\n",
        encoding="utf-8",
    )
    build = subprocess.run(
        ["cmd.exe", "/d", "/c", str(build_bat)],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode != 0 or not exe_path.is_file():
        raise RuntimeError(
            f"MSVC build failed ({exe_path.name}): rc={build.returncode}\n"
            f"stdout={build.stdout}\nstderr={build.stderr}"
        )

    run = subprocess.run(
        [str(exe_path)],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if run.returncode != 0:
        raise RuntimeError(
            f"Probe execution failed ({exe_path.name}): rc={run.returncode}\n"
            f"stdout={run.stdout}\nstderr={run.stderr}"
        )

    parsed: dict[str, int] = {}
    for line in run.stdout.splitlines():
        line = line.strip()
        if "=" not in line or line.startswith("ARCH="):
            continue
        k, v = line.split("=", 1)
        parsed[k.strip()] = int(v.strip(), 16)
    return parsed


def run_msvc_differential_probe(max_ulp: int = 0) -> dict[str, Any]:
    """Compile and run real MSVC x86 (/arch:IA32 /fp:precise) vs x64 SSE2 probe."""
    vcvars32 = find_vcvars("x86")
    vcvars64 = find_vcvars("x64")
    if vcvars32 is None or vcvars64 is None:
        return {
            "available": False,
            "skipped_reason": "MSVC vcvars32.bat and/or vcvars64.bat not found",
            "workloads": [],
            "max_ulp_drift": 0,
            "flagged_workloads": [],
        }

    with tempfile.TemporaryDirectory(prefix="win2win_fp_drift_msvc_") as tmp:
        tmp_dir = Path(tmp)
        cpp_path = tmp_dir / "fp_probe.cpp"
        cpp_path.write_text(_MSVC_PROBE_CPP, encoding="utf-8")

        x86_dir = tmp_dir / "x86"
        x64_dir = tmp_dir / "x64"
        x86_dir.mkdir()
        x64_dir.mkdir()

        x86_exe = x86_dir / "fp_probe_x86.exe"
        x64_exe = x64_dir / "fp_probe_x64.exe"

        x86_bits = _compile_and_run_msvc_probe(
            vcvars32, cpp_path, x86_exe, ["/arch:IA32"], x86_dir
        )
        x64_bits = _compile_and_run_msvc_probe(
            vcvars64, cpp_path, x64_exe, [], x64_dir
        )

        x86_machine = _read_pe_machine(x86_exe)
        x64_machine = _read_pe_machine(x64_exe)
        if x86_machine != IMAGE_FILE_MACHINE_I386:
            raise RuntimeError(f"Expected x86 PE machine 0x014C, got 0x{x86_machine:04X}")
        if x64_machine != IMAGE_FILE_MACHINE_AMD64:
            raise RuntimeError(f"Expected x64 PE machine 0x8664, got 0x{x64_machine:04X}")

    meta_by_name = {w["name"]: w for w in SOFTWARE_WORKLOADS}
    workloads: list[dict[str, Any]] = []
    max_drift = 0
    flagged: list[str] = []

    for name in (
        "catastrophic_cancellation_f32",
        "havok_iterative_dot_cross_f32",
        "harmonic_accumulation_f32",
        "sse2_exact_affine_f32",
        "sse2_exact_select_clamp_f32",
    ):
        x87_val = bits_to_f32(x86_bits[name])
        sse2_val = bits_to_f32(x64_bits[name])
        meta = meta_by_name.get(name, {})
        entry = evaluate_differential_sample(
            name,
            x87_val,
            sse2_val,
            precision="float32",
            max_ulp=max_ulp,
            description=meta.get("description", ""),
            category=meta.get("category", "msvc_probe"),
        )
        workloads.append(entry)
        if entry["ulp_drift"] is not None:
            max_drift = max(max_drift, entry["ulp_drift"])
        if entry["exceeded_threshold"]:
            flagged.append(entry["name"])

    return {
        "available": True,
        "skipped_reason": None,
        "x86_flags": "/O2 /arch:IA32 /fp:precise",
        "x64_flags": "/O2 /fp:precise",
        "x86_pe_machine": f"0x{x86_machine:04X}",
        "x64_pe_machine": f"0x{x64_machine:04X}",
        "workloads": workloads,
        "max_ulp_drift": max_drift,
        "flagged_workloads": flagged,
    }


# ---------------------------------------------------------------------------
# Report Assembly & CLI
# ---------------------------------------------------------------------------


def build_drift_report(
    *,
    static_functions: list[dict[str, Any]] | None = None,
    files_scanned: list[str] | None = None,
    software_oracle: dict[str, Any] | None = None,
    msvc_oracle: dict[str, Any] | None = None,
    max_ulp: int = 0,
) -> dict[str, Any]:
    """Assemble a `win2win.fp-drift-report.v1` JSON report."""
    funcs = list(static_functions or [])
    # Sort functions by descending sensitivity score, then name
    funcs.sort(key=lambda f: (-f["score"], f["name"]))

    sens_counts = {lvl: 0 for lvl in SENSITIVITY_ORDER}
    rec_counts = {
        "sse2_safe": 0,
        "promote_intermediate_f64": 0,
        "keep_extended_precision": 0,
    }
    flagged_funcs: list[dict[str, Any]] = []

    for fn in funcs:
        sens = fn["sensitivity"]
        rec = fn["recommendation"]
        sens_counts[sens] = sens_counts.get(sens, 0) + 1
        rec_counts[rec] = rec_counts.get(rec, 0) + 1
        if sens in ("MEDIUM", "HIGH", "CRITICAL"):
            flagged_funcs.append({
                "name": fn["name"],
                "source_file": fn["source_file"],
                "sensitivity": sens,
                "score": fn["score"],
                "recommendation": rec,
                "signals": fn["signals"],
            })

    diff_max_ulp = 0
    diff_flagged_count = 0
    if software_oracle and software_oracle.get("available"):
        diff_max_ulp = max(diff_max_ulp, int(software_oracle.get("max_ulp_drift", 0)))
        diff_flagged_count += len(software_oracle.get("flagged_workloads", []))
    if msvc_oracle and msvc_oracle.get("available"):
        diff_max_ulp = max(diff_max_ulp, int(msvc_oracle.get("max_ulp_drift", 0)))
        diff_flagged_count += len(msvc_oracle.get("flagged_workloads", []))

    has_drift = (
        diff_flagged_count > 0
        or sens_counts["CRITICAL"] > 0
        or sens_counts["HIGH"] > 0
    )

    return {
        "schema": REPORT_SCHEMA,
        "max_ulp_threshold": max_ulp,
        "static_scan": {
            "files_scanned": list(files_scanned or []),
            "function_count": len(funcs),
            "sensitivity_counts": sens_counts,
            "recommendation_counts": rec_counts,
            "flagged_functions": flagged_funcs,
            "functions": funcs,
        },
        "differential_oracle": {
            "software_extended_vs_sse2": software_oracle,
            "msvc_x86_x87_vs_x64_sse2": msvc_oracle,
        },
        "summary": {
            "total_functions_scanned": len(funcs),
            "fp_sensitive_function_count": len(flagged_funcs),
            "critical_function_count": sens_counts["CRITICAL"],
            "high_function_count": sens_counts["HIGH"],
            "medium_function_count": sens_counts["MEDIUM"],
            "low_function_count": sens_counts["LOW"],
            "differential_max_ulp_drift": diff_max_ulp,
            "differential_flagged_count": diff_flagged_count,
            "overall_status": "FP_DRIFT_DETECTED" if has_drift else "SSE2_SAFE",
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Win2Win x87-to-SSE2 Floating-Point Drift Detector"
    )
    parser.add_argument(
        "--profile",
        "--profiles",
        dest="profiles",
        nargs="+",
        default=[],
        help="Named Win2Win profiles under tools/source-reconstruction/profiles/ to scan.",
    )
    parser.add_argument(
        "--cpp",
        nargs="+",
        default=[],
        help="C++ source files to scan for x87 sensitivity.",
    )
    parser.add_argument(
        "--asm",
        nargs="+",
        default=[],
        help="Raw x86 disassembly files to scan for x87 sensitivity.",
    )
    parser.add_argument(
        "--run-differential",
        action="store_true",
        help="Run the software 80-bit-equivalent vs IEEE-754 SSE2 differential oracle.",
    )
    parser.add_argument(
        "--run-msvc-probe",
        action="store_true",
        help="Run the real native MSVC x86 (/arch:IA32 /fp:precise) vs x64 SSE2 probe.",
    )
    parser.add_argument(
        "--max-ulp",
        type=int,
        default=0,
        help="Maximum allowed ULP drift before flagging FP_SENSITIVE (default: 0).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Write win2win.fp-drift-report.v1 JSON report to this path.",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit with code 1 if differential drift exceeds --max-ulp or CRITICAL functions are found.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress console summary output.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    files_scanned: list[str] = []
    static_functions: list[dict[str, Any]] = []

    for prof in args.profiles:
        for cpp_path in resolve_profile_cpp_files(prof):
            files_scanned.append(str(cpp_path))
            static_functions.extend(scan_cpp_file(cpp_path))

    for cpp_str in args.cpp:
        cpp_path = Path(cpp_str)
        files_scanned.append(str(cpp_path))
        static_functions.extend(scan_cpp_file(cpp_path))

    for asm_str in args.asm:
        asm_path = Path(asm_str)
        files_scanned.append(str(asm_path))
        static_functions.extend(scan_asm_file(asm_path))

    # If no static targets were provided and neither oracle flag was set, default to software oracle.
    run_sw = args.run_differential or (not files_scanned and not args.run_msvc_probe)
    software_oracle = run_software_differential_oracle(max_ulp=args.max_ulp) if run_sw else None
    msvc_oracle = run_msvc_differential_probe(max_ulp=args.max_ulp) if args.run_msvc_probe else None

    report = build_drift_report(
        static_functions=static_functions,
        files_scanned=files_scanned,
        software_oracle=software_oracle,
        msvc_oracle=msvc_oracle,
        max_ulp=args.max_ulp,
    )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if not args.quiet:
        s = report["summary"]
        print(
            f"[fp_drift_detector] schema={report['schema']} status={s['overall_status']} "
            f"funcs={s['total_functions_scanned']} "
            f"(CRIT={s['critical_function_count']} HIGH={s['high_function_count']} "
            f"MED={s['medium_function_count']} LOW={s['low_function_count']}) "
            f"diff_max_ulp={s['differential_max_ulp_drift']} "
            f"diff_flagged={s['differential_flagged_count']}"
        )

    if args.fail_on_drift:
        s = report["summary"]
        if s["differential_flagged_count"] > 0 or s["critical_function_count"] > 0:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
