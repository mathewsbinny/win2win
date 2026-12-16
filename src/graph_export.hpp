#pragma once
#include "win2win/core.hpp"

namespace wr {
inline constexpr std::array<std::string_view,6> graph_export_files{
    "pcs.u32le", "edges.u32le", "switches.u32le", "ingress.u32le",
    "ingress-provenance.u32le", "graph-manifest.json",
};

struct GraphExportDiscovery {
    std::size_t budget;
    bool image_roots, object_tables, data_tables, rtti, prologues;
};

void export_graph(const Graph& graph, std::span<const CoverageImage> images,
                  const std::set<Address>& seeds, const GraphExportDiscovery& discovery,
                  const std::filesystem::path& directory);
std::string require_graph_match(const Graph& graph, std::span<const CoverageImage> images,
                         const std::set<Address>& seeds, const GraphExportDiscovery& discovery,
                         const std::filesystem::path& directory);
}
