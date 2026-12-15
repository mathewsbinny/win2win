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

using Transfer = std::variant<Move, LoadAddress, Push, Pop>;

std::optional<Transfer> lower(const Instruction& instruction);
std::string render(const Transfer& transfer);

} // namespace wr::lift_scalar_transfer
