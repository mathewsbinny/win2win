#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace wr {

enum class ImportSupport { missing, function, data };

struct ImportStackSignature {
    unsigned argument_slots;
    bool caller_cleans_stack;
    bool operator==(const ImportStackSignature&) const = default;
};

struct BridgeImport {
    ImportSupport support = ImportSupport::missing;
    std::optional<ImportStackSignature> signature;
};

BridgeImport bridge_import(const std::string& dll, const std::string& name);
bool has_bridge_com_registration(std::string_view requested);

} // namespace wr
