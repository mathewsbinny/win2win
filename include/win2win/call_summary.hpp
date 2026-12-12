#pragma once
#include "win2win/core.hpp"

namespace wr {
struct CalleeFieldWrite {
    Address instruction{};
    ZydisRegister entry_base{ZYDIS_REGISTER_NONE};
    std::int32_t displacement{};
    std::optional<std::uint32_t> literal;
};

struct CalleeSummary {
    std::set<ZydisRegister> modified;
    std::optional<std::uint32_t> returned_literal;
    std::optional<Address> returned_absolute_slot;
    Address return_definition{};
    unsigned stack_pop_bytes{}, instructions{};
    std::vector<CalleeFieldWrite> field_writes;
};

// Summarize a bounded straight-line callee on successful near return.
std::optional<CalleeSummary> summarize_direct_callee(const Graph& graph,Address entry,unsigned limit=32);
}
