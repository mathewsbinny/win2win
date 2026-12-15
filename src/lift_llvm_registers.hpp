#pragma once

#include "win2win/core.hpp"

namespace wr::lift_llvm_registers {

std::optional<std::string> emit(std::string_view symbol,std::span<const Instruction* const> instructions);

} // namespace wr::lift_llvm_registers
