#pragma once

#include "win2win/core.hpp"
#include "x86_operands.hpp"
#include <variant>

namespace wr::lift_operands {

enum class AddressUse { memory_access, effective_address };

struct MemoryOperand {
    x86_operands::EffectiveAddress address;
    unsigned width;
};
using ScalarOperand = std::variant<x86_operands::Register, std::uint32_t, MemoryOperand>;
using Destination = std::variant<x86_operands::Register, MemoryOperand>;

x86_operands::EffectiveAddress lower_address(const Instruction& instruction,
                                             const ZydisDecodedOperand& operand);
ScalarOperand lower_read(const Instruction& instruction, const ZydisDecodedOperand& operand);
Destination lower_write(const Instruction& instruction, const ZydisDecodedOperand& operand);
std::string render_read(const ScalarOperand& operand);
inline constexpr auto defer_memory_failure=")){run.llvm_memory_fault_pending=true;return;}";
std::string render_deferred_read(const ScalarOperand& operand,std::string_view variable);
std::string render_write(const Destination& operand, const std::string& value,
                         const std::string& state = "s");
std::string render_address(const x86_operands::EffectiveAddress& address,
                           AddressUse use = AddressUse::memory_access, const std::string& state = "s");


inline std::string number(std::uint32_t value) { return hex(value) + "u"; }
std::string address(const Instruction& instruction, const ZydisDecodedOperand& operand,
                    AddressUse use = AddressUse::memory_access, const std::string& state = "s");
std::string read(const Instruction& instruction, const ZydisDecodedOperand& operand);
std::string write(const Instruction& instruction, const ZydisDecodedOperand& operand,
                  const std::string& value, const std::string& state = "s");

} // namespace wr::lift_operands
