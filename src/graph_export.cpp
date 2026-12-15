#include "graph_export.hpp"
#include "win2win/hash.hpp"
#include <algorithm>
#include <bit>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace wr {
namespace {
// These IDs are part of the archived binary format. Append future
// control-flow kinds without changing any of the existing IDs.
constexpr std::array<std::string_view,23> edge_labels{
    "fallthrough", "branch_taken", "branch_not_taken", "call_continuation", "call_direct", "jump_direct",
    "call_import", "jump_import", "call_delay_import", "jump_delay_import", "call_register_constant",
    "jump_register_constant", "call_readonly_pointer", "jump_readonly_pointer", "call_object_method",
    "jump_object_method", "jump_table_static", "jump_table_incode", "return", "stop", "call_indirect",
    "jump_indirect", "register_static",
};
using EdgeRecord = std::array<std::uint32_t,3>;
static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(EdgeRecord) == 3 * sizeof(std::uint32_t));

template<class Record>
void write_records(const std::filesystem::path& path, const std::vector<Record>& records) {
    std::ofstream output(path, std::ios::binary);
    if (!output) throw std::runtime_error("cannot create graph stream: " + path.string());
    if (!records.empty()) {
        output.write(reinterpret_cast<const char*>(records.data()),
                     static_cast<std::streamsize>(records.size() * sizeof(Record)));
    }
    output.close();
    if (!output) throw std::runtime_error("cannot finish graph stream: " + path.string());
}

template<class Record>
std::string digest_records(std::span<const Record> records) {
    return sha256({reinterpret_cast<const std::uint8_t*>(records.data()), records.size_bytes()});
}

void sort_unique(std::vector<EdgeRecord>& records) {
    std::sort(records.begin(), records.end());
    records.erase(std::unique(records.begin(), records.end()), records.end());
}
}

void export_graph(const Graph& graph, std::span<const CoverageImage> images,
                  const std::set<Address>& seeds, const GraphExportDiscovery& discovery,
                  const std::filesystem::path& directory) {
    if (graph.budget_exhausted) throw std::runtime_error("graph export exceeded the instruction budget");
    for (const auto seed : seeds) {
        if (!graph.instructions.contains(seed))
            throw std::runtime_error("graph export did not admit explicit seed " + hex(seed));
    }
    if (std::ranges::any_of(images, [](const auto& image) { return !image.scanned; }))
        throw std::runtime_error("graph export could not scan one of the requested images");
    if (!std::filesystem::create_directories(directory))
        throw std::runtime_error("graph export requires a new output directory");

    std::vector<Address> pcs;
    pcs.reserve(graph.instructions.size());
    for (const auto& entry : graph.instructions) pcs.push_back(entry.first);

    std::set<Address> ingress(graph.roots);
    ingress.insert(graph.function_candidates.begin(), graph.function_candidates.end());
    struct IngressSource {
        Address target, source;
        std::string_view kind;
    };
    std::vector<IngressSource> ingress_sources;
    for (const auto root : graph.roots)
        ingress_sources.push_back({root, 0, seeds.contains(root) ? "explicit_seed" : "image_root"});
    for (const auto candidate : graph.function_candidates)
        ingress_sources.push_back({candidate, 0, "function_candidate"});
    std::vector<EdgeRecord> edges, switches;
    edges.reserve(graph.edges.size());
    std::map<std::string_view,std::size_t> excluded;
    for (const auto& edge : graph.edges) {
        const auto kind = std::ranges::find(edge_labels, edge.kind);
        if (kind == edge_labels.end() || !graph.instructions.contains(edge.from)) {
            ++excluded[edge.kind];
            if (edge.to) {
                ingress.insert(*edge.to);
                ingress_sources.push_back({*edge.to, edge.from, edge.kind});
            }
            continue;
        }
        edges.push_back({edge.from, edge.to.value_or(0),
                         static_cast<std::uint32_t>(kind - edge_labels.begin())});
    }
    for (const auto& table : graph.recovered_tables)
        for (const auto target : table.targets) switches.push_back({table.branch, target, 0});
    sort_unique(edges);
    sort_unique(switches);
    write_records(directory / "pcs.u32le", pcs);
    write_records(directory / "edges.u32le", edges);
    write_records(directory / "switches.u32le", switches);
    const std::vector<Address> ingress_records(ingress.begin(), ingress.end());
    write_records(directory / "ingress.u32le", ingress_records);
    const auto ingress_hash = digest_records(std::span<const Address>(ingress_records));

    std::map<std::string_view,std::uint32_t> source_kinds;
    for (const auto& source : ingress_sources) source_kinds.try_emplace(source.kind);
    std::uint32_t next_kind = 0;
    for (auto& [kind, id] : source_kinds) id = next_kind++;
    std::vector<EdgeRecord> provenance;
    provenance.reserve(ingress_sources.size());
    for (const auto& source : ingress_sources)
        provenance.push_back({source.target, source.source, source_kinds.at(source.kind)});
    sort_unique(provenance);
    write_records(directory / "ingress-provenance.u32le", provenance);
    const auto provenance_hash = digest_records(std::span<const EdgeRecord>(provenance));

    std::ostringstream manifest;
    manifest << std::boolalpha
             << R"({"schema":"win2win.graph-export.v1","discovery":{"entry":)" << graph.entry
             << R"(,"budget":)" << discovery.budget << R"(,"image_roots":)" << discovery.image_roots
             << R"(,"object_tables":)" << discovery.object_tables << R"(,"data_tables":)" << discovery.data_tables
             << R"(,"rtti":)" << discovery.rtti << R"(,"prologues":)" << discovery.prologues << R"(,"seeds":[)";
    bool first = true;
    for (const auto seed : seeds) {
        if (!first) manifest << ',';
        first = false;
        manifest << seed;
    }
    manifest << R"(]},"images":[)";
    first = true;
    for (const auto& image : images) {
        if (!first) manifest << ',';
        first = false;
        manifest << R"({"name":)" << quote(image.name) << R"(,"sha256":)" << quote(image.sha256)
                 << R"(,"base":)" << image.base << R"(,"size":)" << image.size << '}';
    }
    manifest << R"(],"records":{"pcs.u32le":)" << pcs.size() << R"(,"edges.u32le":)" << edges.size()
             << R"(,"switches.u32le":)" << switches.size() << R"(},"excluded_edges":{)";
    first = true;
    for (const auto& [kind, count] : excluded) {
        if (!first) manifest << ',';
        first = false;
        manifest << quote(std::string(kind)) << ':' << count;
    }
    manifest << R"(},"ingress":{"records":)" << ingress_records.size()
             << R"(,"sha256":)" << quote(ingress_hash)
             << R"(},"ingress_provenance":{"records":)" << provenance.size()
             << R"(,"sha256":)" << quote(provenance_hash) << R"(,"kinds":[)";
    first = true;
    for (const auto& [kind, id] : source_kinds) {
        if (!first) manifest << ',';
        first = false;
        manifest << quote(std::string(kind));
    }
    manifest << R"(]},"diagnostics":[)";
    first = true;
    for (const auto& diagnostic : graph.diagnostics) {
        if (!first) manifest << ',';
        first = false;
        manifest << quote(diagnostic);
    }
    manifest << "]}\n";
    // A manifest indicates that all binary streams were written.
    write_file(directory / "graph-manifest.json", manifest.str());
}
}
