#pragma once

#include "win2win/core.hpp"

namespace wr::lift_instruction { struct BranchCondition; }

namespace wr::lift_llvm_registers {

std::optional<std::string> emit(std::string_view symbol,std::span<const Instruction* const> instructions);

// The caller proves both paths overwrite the comparison flags within the slice.
std::optional<std::string> emit_branch(std::string_view symbol,const Instruction& compare,
                                       const lift_instruction::BranchCondition& branch,
                                       std::span<const Instruction* const> taken,
                                       std::span<const Instruction* const> fallthrough);

// Returns a status before the caller advances the guest instruction pointer.
struct MemoryMoveEmission {
    std::string ir;
    std::string bridged_cpp;
    bool narrow{};
};
std::optional<MemoryMoveEmission> emit_memory_move(std::string_view symbol,const Instruction& instruction);

struct MemoryRunEmission {
    std::string ir;
    std::size_t instruction_count{};
    std::size_t memory_count{};
};

// The generated function returns zero on success or a one-based fault index.
std::optional<MemoryRunEmission> emit_memory_run(std::string_view symbol,
                                                std::span<const Instruction* const> instructions);

} // namespace wr::lift_llvm_registers
