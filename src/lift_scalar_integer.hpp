#pragma once

#include "lift_operands.hpp"

namespace wr::lift_scalar_integer {

enum class ImplicitArithmeticKind { multiply, divide };

struct ImplicitArithmetic {
    ImplicitArithmeticKind kind;
    lift_operands::ScalarOperand source;
    unsigned width;
    bool signed_arithmetic;
};

struct TruncatedMultiply {
    lift_operands::Destination destination;
    lift_operands::ScalarOperand left;
    lift_operands::ScalarOperand right;
    unsigned width;
};

enum class ExchangeKind { exchange, add, compare };

struct Exchange {
    ExchangeKind kind;
    lift_operands::Destination destination;
    lift_operands::Destination source;
    unsigned width;
    bool atomic;
};

struct CompareExchange64 {
    x86_operands::EffectiveAddress address;
};

struct Complement {
    lift_operands::Destination destination;
    unsigned width;
    bool atomic;
};

using Operation = std::variant<ImplicitArithmetic, TruncatedMultiply, Exchange, CompareExchange64, Complement>;

struct Lowering {
    Operation operation;
    bool needs_full_cpu{};
    bool may_fault{};
    bool memory_guard{};
};

std::optional<Lowering> lower(const Instruction& instruction);
std::string render(const Lowering& lowering);
std::optional<std::string> render_deferred_multiply(const Lowering& lowering);
std::optional<std::string> render_deferred_division(const Lowering& lowering);

} // namespace wr::lift_scalar_integer
