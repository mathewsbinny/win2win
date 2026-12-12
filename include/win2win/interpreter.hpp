#pragma once
#include "win2win/compiled.hpp"
namespace wr {
// Decodes and executes a single x86-32 guest instruction at s.eip using Zydis
// and the same Cpu/Memory/ALU/SSE helpers as statically lifted code.
// Returns true if the instruction was executed; false if unsupported.
bool interpret_one(Cpu& s, Memory& m, std::uint64_t& budget,bool prepaid=false);
}
