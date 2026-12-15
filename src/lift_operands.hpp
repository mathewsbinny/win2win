#pragma once

#include "win2win/core.hpp"

namespace wr::lift_operands {

enum class AddressUse { memory_access, effective_address };

inline std::string number(std::uint32_t value) { return hex(value) + "u"; }
std::string address(const Instruction& instruction, const ZydisDecodedOperand& operand,
                    AddressUse use = AddressUse::memory_access, const std::string& state = "s");
std::string read(const Instruction& instruction, const ZydisDecodedOperand& operand);
std::string write(const Instruction& instruction, const ZydisDecodedOperand& operand,
                  const std::string& value, const std::string& state = "s");

} // namespace wr::lift_operands
