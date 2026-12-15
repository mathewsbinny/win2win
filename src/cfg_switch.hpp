#pragma once

#include "win2win/core.hpp"

namespace wr::cfg_seed_analysis { class BaselineLayout; }

namespace wr::cfg_switch {

using IncomingEdges = std::map<Address, std::vector<std::size_t>>;

struct Recovery {
    JumpTable table;
    std::string detail;
    bool in_code{};
};

std::optional<Recovery> recover(const Image& image, const Decoder& decoder, const Graph& graph,
                                const IncomingEdges& incoming, Address pc, bool speculative,
                                const std::set<Address>& loader_slots,
                                const cfg_seed_analysis::BaselineLayout& layout);

void discard_switch_data(const Image& image, Graph& graph, const std::set<Address>& speculative,
                         std::set<Address>& leaders, const cfg_seed_analysis::BaselineLayout& layout);

} // namespace wr::cfg_switch
