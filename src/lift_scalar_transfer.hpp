#pragma once

#include "lift_operands.hpp"

namespace wr::lift_scalar_transfer {

struct Move {
    lift_operands::ScalarOperand source;
    lift_operands::Destination destination;
    unsigned sign_extend_width;
};

struct LoadAddress {
    x86_operands::EffectiveAddress address;
    lift_operands::Destination destination;
};

struct Push {
    lift_operands::ScalarOperand source;
    unsigned width;
};

enum class PopTarget { reg, memory, stack_relative_memory };
struct Pop {
    lift_operands::Destination destination;
    unsigned width;
    PopTarget target;
};

enum class Condition : unsigned {
    overflow, not_overflow, below, not_below, equal, not_equal,
    below_or_equal, above, sign, not_sign, parity, not_parity,
    less, greater_or_equal, less_or_equal, greater,
};

struct ConditionalSet {
    Condition condition;
    lift_operands::Destination destination;
};

struct ConditionalMove {
    Condition condition;
    lift_operands::ScalarOperand source;
    lift_operands::Destination destination;
};

using Transfer = std::variant<Move, LoadAddress, Push, Pop, ConditionalSet, ConditionalMove>;

std::optional<Transfer> lower(const Instruction& instruction);
std::string render(const Transfer& transfer);
std::optional<std::string> render_deferred_stack(const Transfer& transfer);

} // namespace wr::lift_scalar_transfer
