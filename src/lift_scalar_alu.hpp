#pragma once

#include "lift_operands.hpp"

namespace wr::lift_scalar_alu {

enum class Operation { add, adc, sub, sbb, compare, bit_and, bit_or, bit_xor, test, negate, increment, decrement };
enum class Flags { update, omit, after_store };

struct AluInstruction {
    Operation operation;
    Flags flags;
    unsigned width;
    bool atomic;
    std::optional<lift_operands::ScalarOperand> left;
    std::optional<lift_operands::ScalarOperand> right;
    std::optional<lift_operands::Destination> destination;
};

AluInstruction lower(const Instruction& instruction, bool skip_flags);
std::string render(const AluInstruction& instruction);
std::optional<std::string> render_deferred_read(const AluInstruction& instruction);

} // namespace wr::lift_scalar_alu
