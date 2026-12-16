#pragma once

#include "lift_operands.hpp"

namespace wr::lift_control_transfer {

struct Jump {
    lift_operands::ScalarOperand target;
};
struct Call {
    lift_operands::ScalarOperand target;
    Address return_address;
};
struct Return {
    std::optional<std::uint32_t> stack_adjustment;
};
using Transfer = std::variant<Jump, Call, Return>;

Transfer lower(const Instruction& instruction);
std::string render(const Transfer& transfer);
std::optional<std::string> render_deferred(const Transfer& transfer);

} // namespace wr::lift_control_transfer
