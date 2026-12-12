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

struct ThreadLocalReadSummary {
    Address index_storage{}, index_load{}, import_call{};
};

// Recognize a near wrapper returning the value of kernel32!TlsGetValue.
std::optional<ThreadLocalReadSummary> summarize_thread_local_read(const Image& image,
                                                                 const Graph& graph,Address entry);

struct LiteralReturnSummary {
    std::uint32_t value{};
    std::set<Address> definitions, return_sites;
};

// Uses the sorted edges of a completed graph. Reports the value on normal
// returns only, without claiming memory or register preservation.
std::optional<LiteralReturnSummary> summarize_literal_return(const Graph& graph,Address entry);
}
