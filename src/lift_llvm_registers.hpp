#pragma once

#include "win2win/core.hpp"
#include <compare>

namespace wr::lift_instruction {
struct BranchCondition;
struct LoweredInstruction;
}

namespace wr::lift_llvm_registers {

enum class ReturnType { none, i32 };
enum class PointerSlot { regs, memory, flags, defined, next_eip, xmm };

struct PointerParameter {
    PointerSlot slot{};
    unsigned alignment{};
    bool noalias{}, nonnull{};
    auto operator<=>(const PointerParameter&) const = default;
};

struct Signature {
    ReturnType result{};
    std::array<PointerParameter,6> parameters{};
    std::size_t parameter_count{};
    auto operator<=>(const Signature&) const = default;
};

struct FlagBitsHelper {
    unsigned width;
    bool compare;
    auto operator<=>(const FlagBitsHelper&) const = default;
};

struct SharedFlagBody {
    FlagBitsHelper helper;
    std::string body;
};

struct Definition {
    std::string symbol;
    Signature signature;
    // Keep the original body as the key for exact aliases.
    std::string body;
    std::optional<SharedFlagBody> shared_flags{};
};

struct Emission {
    Definition definition;
    bool uses_xmm{};
};

std::string render_module(std::span<const Definition> definitions, bool exact_aliases,
                          std::size_t& alias_count);
struct RegisterRunEmission : Emission {
    std::size_t instruction_count{};
};
std::optional<RegisterRunEmission> emit_register_prefix(std::string_view symbol,
                                                        std::span<const Instruction* const> instructions);

struct RegisterBranchEmission : Emission {
    bool taken_when_zero{};
    bool cpp_head{};
};

bool is_register_branch_producer(const lift_instruction::LoweredInstruction& instruction) noexcept;

// The caller retains the branch targets and the original single-step entry cases.
// With a C++ head, the caller runs instruction zero under the same group guard.
std::optional<RegisterBranchEmission> emit_register_branch(std::string_view symbol,
    std::span<const Instruction* const> instructions,const lift_instruction::BranchCondition& branch,
    bool share_flags,bool exact_aliases,bool allow_cpp_head);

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

std::string_view render_standalone_call() noexcept;

enum class MemoryRunExit { sequential, near_return, conditional, direct_call, direct_jump };

struct MemoryRunEmission : Emission {
    std::size_t instruction_count{};
    std::size_t memory_count{};
    std::size_t scalar_memory_alu_count{};
    std::size_t scalar_memory_alu_writes{};
    std::size_t stack_count{};
    bool uses_narrow_alu_load{};
    bool fallthrough_uses_address{};
    MemoryRunExit exit{};
    // One-based index shared by every fault exit, when there is only one.
    std::optional<std::size_t> single_fault_ordinal;
    std::size_t packed_sse_count{};
    std::size_t unaligned_sse_count{};
};

// The generated function returns zero on success or a one-based fault index.
std::optional<MemoryRunEmission> emit_memory_run(std::string_view symbol,
                                                std::span<const Instruction* const> instructions,
                                                std::size_t fallthrough_at,bool allow_packed,
                                                bool allow_standalone_alu_read=true);

} // namespace wr::lift_llvm_registers
