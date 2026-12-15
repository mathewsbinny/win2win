#pragma once

#include "lift_operands.hpp"

namespace wr::lift_scalar_misc {

enum class Implicit {
    nop, prefetch, pause, load_fence, memory_fence, store_fence, cpu_id, read_timestamp,
    cbw, cwde, cwd, cdq, lahf, sahf, clear_direction, set_direction, clear_carry, set_carry,
    complement_carry, push_flags16, push_flags32, pop_flags16, pop_flags32, push_all, pop_all,
    leave,
};

enum class Trap { breakpoint, fast_fail, privileged_port_io };

enum class Selector { es, cs, ss, ds, fs, gs };

struct SelectorStore {
    lift_operands::Destination destination;
    Selector selector;
};

struct SaveFloatingState {
    x86_operands::EffectiveAddress address;
};

struct UpdateCrc {
    x86_operands::Register accumulator;
    lift_operands::ScalarOperand source;
    unsigned width;
};

enum class TableSegment { flat, fs, gs };

struct TranslateByte {
    bool short_address;
    TableSegment segment;
};

using Operation = std::variant<Implicit, Trap, SelectorStore, SaveFloatingState,
                               UpdateCrc, TranslateByte>;

struct Lowering {
    Operation operation;
    bool needs_full_cpu{};
    bool may_fault{};
    bool memory_guard{};
};

std::optional<Lowering> lower(const Instruction& instruction);
std::string render(const Lowering& lowering);

} // namespace wr::lift_scalar_misc
