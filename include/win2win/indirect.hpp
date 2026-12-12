#pragma once
#include "win2win/core.hpp"

namespace wr {
struct IndirectObservation {
    Address target{};
    std::string trace_sha256, trace;
    std::uint64_t sequence{};
};

std::string indirect_report(const Image& image,const Graph& graph,const std::set<Address>& sites,
                            const std::multimap<Address,IndirectObservation>& observations,bool summary=false,bool prove_literals=false,bool deep=false);
}
