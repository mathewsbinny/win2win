#pragma once

#include "lift_bit_operations.hpp"
#include "lift_scalar_alu.hpp"
#include "lift_scalar_transfer.hpp"
#include "lift_control_transfer.hpp"
#include "lift_x87.hpp"
#include "lift_sse_move.hpp"
#include "lift_sse_arithmetic.hpp"
#include "lift_sse_direct.hpp"
#include "lift_simd_native.hpp"
#include "lift_scalar_integer.hpp"
#include "lift_scalar_misc.hpp"

namespace wr::lift_instruction {

enum class BranchPredicate {
    overflow, no_overflow, below, not_below, zero, nonzero, below_or_equal, above,
    sign, no_sign, parity, no_parity, less, greater_or_equal, less_or_equal, greater,
    cx_zero, ecx_zero, count_nonzero, count_nonzero_and_equal, count_nonzero_and_not_equal,
};
struct BranchCondition {
    BranchPredicate predicate;
    unsigned decrement_width{};
};
enum class StringKind { move, store, load, compare, scan };
enum class StringRepeat { none, rep_or_repe, repne };
enum class StringSegment { default_segment, fs, gs };
struct StringOperation {
    StringKind kind;
    unsigned operand_width;
    unsigned address_width;
    StringRepeat repeat;
    StringSegment segment;
};

struct LoweredInstruction {
    std::optional<BranchCondition> branch;
    std::optional<StringOperation> string_operation;
    std::optional<lift_scalar_alu::AluInstruction> scalar_alu;
    std::optional<lift_scalar_transfer::Transfer> scalar_transfer;
    std::optional<lift_control_transfer::Transfer> control_transfer;
    std::optional<lift_bit_operations::Operation> bit_operation;
    std::optional<lift_x87::Operation> x87;
    std::optional<lift_sse_move::Operation> sse_move;
    std::optional<lift_sse_arithmetic::Operation> sse_arithmetic;
    std::optional<lift_sse_direct::Operation> sse_direct;
    std::optional<lift_simd_native::Operation> simd_native;
    std::optional<lift_scalar_integer::Lowering> scalar_integer;
    std::optional<lift_scalar_misc::Lowering> scalar_misc;
    bool needs_full_cpu{};
    bool may_fault{};
    bool uses_fast_x87{};
};

LoweredInstruction lower(const Instruction& instruction, bool skip_flags = false,
                         bool fast_x87 = false);

std::optional<LoweredInstruction> try_lower(const Instruction& instruction,
                                            bool skip_flags = false,
                                            bool fast_x87 = false,
                                            std::string* reason = nullptr);

bool can_lower(const Instruction& instruction);

} // namespace wr::lift_instruction
