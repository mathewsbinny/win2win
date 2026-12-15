#pragma once
#include "win2win/core.hpp"

namespace wr {
struct GraphExportDiscovery {
    std::size_t budget;
    bool image_roots, object_tables, data_tables, rtti, prologues;
};

void export_graph(const Graph& graph, std::span<const CoverageImage> images,
                  const std::set<Address>& seeds, const GraphExportDiscovery& discovery,
                  const std::filesystem::path& directory);
}
