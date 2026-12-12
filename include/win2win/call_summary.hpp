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

// Bounded register effects on admitted normal-return paths. A local stack
// proof can refine a written register to preserved when all returns restore it.
class CalleeRegisterAnalysis {
public:
    CalleeRegisterAnalysis(const Image& image,const Graph& graph);
    const std::set<ZydisRegister>* modified_registers(Address entry);
    // The callee's stack writes stay below its own entry ESP on all paths.
    std::optional<unsigned> frame_local_stack_pop(Address entry);

private:
    struct FrameEffects {
        std::set<ZydisRegister> modified;
        unsigned pop_bytes{};
        bool writes_outside_frame{};
    };

    const std::set<ZydisRegister>* modified_registers(Address entry,unsigned depth);
    const FrameEffects* frame_effects(Address entry,unsigned depth);
    std::optional<FrameEffects> analyze_frame(Address entry,unsigned depth);
    std::optional<std::set<ZydisRegister>> analyze(Address entry,unsigned depth);
    bool edge_exists(Address from,std::optional<Address> to,std::string_view kind) const;

    const Image& image_;
    const Graph& graph_;
    std::vector<const Edge*> outgoing_;
    std::map<std::pair<Address,unsigned>,std::optional<std::set<ZydisRegister>>> summaries_;
    std::map<std::pair<Address,unsigned>,std::optional<FrameEffects>> frames_;
};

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
