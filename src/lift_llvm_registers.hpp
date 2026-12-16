#pragma once

#include "win2win/core.hpp"

namespace wr::lift_instruction { struct BranchCondition; }

namespace wr::lift_llvm_registers {

struct Emission {
    std::string ir;
    bool uses_xmm{};
};
struct RegisterRunEmission : Emission {
    std::size_t instruction_count{};
};
std::optional<RegisterRunEmission> emit_register_prefix(std::string_view symbol,
                                                        std::span<const Instruction* const> instructions);

// The caller proves both paths overwrite the comparison flags within the slice.
std::optional<Emission> emit_branch(std::string_view symbol,const Instruction& compare,
                                       const lift_instruction::BranchCondition& branch,
                                       std::span<const Instruction* const> taken,
                                       std::span<const Instruction* const> fallthrough);

// Returns a status before the caller advances the guest instruction pointer.
struct MemoryMoveEmission : Emission {
    bool narrow{};
    bool packed_sse{};
    bool unaligned_sse{};
};
std::optional<MemoryMoveEmission> emit_memory_move(std::string_view symbol,const Instruction& instruction);

struct TerminalBranchTest {
    std::uint32_t mask;
    bool branch_when_set;
    bool xor_overflow_into_sign{};
};
std::optional<TerminalBranchTest> terminal_branch_test(const lift_instruction::BranchCondition& condition) noexcept;

enum class MemoryRunExit { sequential, near_return, conditional, direct_call };

struct MemoryRunEmission : Emission {
    std::size_t instruction_count{};
    std::size_t memory_count{};
    std::size_t scalar_memory_alu_count{};
    std::size_t scalar_memory_alu_writes{};
    std::size_t stack_count{};
    bool uses_narrow_alu_load{};
    bool fallthrough_uses_address{};
    MemoryRunExit exit{};
};

// The generated function returns zero on success or a one-based fault index.
std::optional<MemoryRunEmission> emit_memory_run(std::string_view symbol,
                                                std::span<const Instruction* const> instructions,
                                                std::size_t fallthrough_at);

} // namespace wr::lift_llvm_registers
