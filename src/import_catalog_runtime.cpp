#include "win2win/process.hpp"

namespace wr {
namespace {

const Process& registry() {
    static const Process process([](Cpu&, Memory&, std::uint64_t&) { return false; });
    return process;
}

} // namespace

BridgeImport bridge_import(const std::string& dll, const std::string& name) {
    const auto& process = registry();
    return {process.import_support(dll, name), process.import_stack_signature(dll, name)};
}

bool has_bridge_com_registration(std::string_view requested) {
    return registry().has_com_registration(requested);
}

} // namespace wr
