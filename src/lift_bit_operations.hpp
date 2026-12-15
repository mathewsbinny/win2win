#pragma once

#include "lift_operands.hpp"

namespace wr::lift_bit_operations {

// The ordinals match the wr::shift and wr::bit_op runtime helpers.
enum class ShiftKind { left, right, arithmetic_right, rotate_left, rotate_right, carry_left, carry_right };
enum class BitKind { test, set, reset, complement };

struct Shift {
    ShiftKind kind;
    lift_operands::Destination destination;
    lift_operands::ScalarOperand count;
};
struct DoubleShift {
    bool right;
    lift_operands::Destination destination;
    lift_operands::ScalarOperand source;
    lift_operands::ScalarOperand count;
};
struct Scan {
    bool reverse;
    lift_operands::Destination destination;
    lift_operands::ScalarOperand source;
};
struct BitTest {
    BitKind kind;
    lift_operands::Destination operand;
    lift_operands::ScalarOperand index;
    bool locked;
};
struct ByteSwap {
    lift_operands::Destination destination;
};

using Operation = std::variant<Shift, DoubleShift, Scan, BitTest, ByteSwap>;

std::optional<Operation> lower(const Instruction& instruction);
bool count_may_fault(const Operation& operation);
std::string render(const Operation& operation);

} // namespace wr::lift_bit_operations
