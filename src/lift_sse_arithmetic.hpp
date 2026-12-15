#pragma once

#include "lift_operands.hpp"

namespace wr::lift_sse_arithmetic {

using Source = std::variant<unsigned, x86_operands::EffectiveAddress>;

struct Operands {
    unsigned destination;
    Source source;
};

enum class IntegerKind {
    bit_xor, bit_and, bit_and_not, bit_or,
    add_bytes, add_words, add_dwords, add_qwords,
    subtract_bytes, subtract_words, subtract_dwords, subtract_qwords,
    multiply_words, multiply_add_words,
};

struct PackedInteger {
    IntegerKind kind;
    Operands operands;
};

struct UnpackSingles {
    bool high;
    Operands operands;
};

struct ShuffleSingles {
    Operands operands;
    std::uint32_t control;
};

enum class FloatKind { add, subtract, multiply, divide, minimum, maximum };
enum class Shape { packed_single, scalar_single, packed_double, scalar_double };

struct NativeEncoding {
    unsigned prefix;
    unsigned opcode;
    unsigned modrm;
};

struct FloatArithmetic {
    FloatKind kind;
    Shape shape;
    Operands operands;
    // Packed ADD/MUL may select different NaN payloads if the host compiler
    // commutes the operands. Preserve the exact guest encoding for that case.
    std::optional<NativeEncoding> overlapping_nan_fallback;
};

using Operation = std::variant<PackedInteger, UnpackSingles, ShuffleSingles, FloatArithmetic>;

unsigned mandatory_prefix(const Instruction& instruction);
NativeEncoding native_encoding(const Instruction& instruction);
std::string native_name(const NativeEncoding& encoding);

std::optional<Operation> lower(const Instruction& instruction);
bool needs_full_cpu(const Operation& operation);
bool omit_generated_native_declaration(const Operation& operation);
std::string render(const Operation& operation);

} // namespace wr::lift_sse_arithmetic
