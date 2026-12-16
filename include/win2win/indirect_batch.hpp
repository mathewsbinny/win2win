#pragma once
#include "win2win/core.hpp"

namespace wr {
using BatchInstruction=InstructionBoundary;

struct BatchEdge {
    Address from{};
    std::optional<Address> to;
    unsigned kind{},detail{};
    auto operator<=>(const BatchEdge&) const = default;
};

struct BatchLedger {
    std::vector<BatchInstruction> instructions;
    std::vector<BatchEdge> edges;
    std::set<Address> roots,open,resolved;
    std::set<std::pair<Address,Address>> switch_pairs;
    std::vector<std::string> diagnostics;
    bool budget_exhausted{};
};

using BatchStrings=std::map<std::string,unsigned>;
BatchLedger capture_indirect_ledger(const Graph& graph,BatchStrings& strings);

struct BatchVerification {
    bool accepted{};
    std::string report;
};

BatchVerification verify_indirect_batch(const BatchLedger& before,const Graph& trial,
                                       BatchStrings& strings,const std::set<Address>& protected_pcs,
                                       const std::set<Address>& requested_roots,std::string_view input_sha256,
                                       const std::set<Address>& excluded_prologues={},bool preserve_layout=false,
                                       bool audit_flag_branches=false,std::string_view baseline_graph_sha256={});
}
