#pragma once

#include "lift_operands.hpp"

namespace wr::lift_sse_move {

enum class Kind { packed, packed_aligned, scalar_single, scalar_double };

struct RegisterMove {
    unsigned destination;
    unsigned source;
};
struct MemoryLoad {
    unsigned destination;
    x86_operands::EffectiveAddress source;
};
struct MemoryStore {
    x86_operands::EffectiveAddress destination;
    unsigned source;
};
struct Operation {
    Kind kind;
    std::variant<RegisterMove, MemoryLoad, MemoryStore> operands;
};

std::optional<Operation> lower(const Instruction& instruction);
std::string render(const Operation& operation);
const char* packed_memory_bridge(Kind kind,bool load);
std::optional<std::string> render_deferred_packed(const Operation& operation);

} // namespace wr::lift_sse_move
