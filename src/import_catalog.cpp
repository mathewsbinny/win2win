#include "win2win/import_catalog.hpp"

#include <algorithm>
#include <cctype>
#include <functional>

namespace wr {
namespace {

struct Entry {
    std::string_view key;
    BridgeImport metadata;
};

constexpr Entry entries[] = {
#include "import_catalog_entries.inc"
};

static_assert(std::ranges::adjacent_find(entries, std::greater_equal{}, &Entry::key) == std::end(entries),
              "Import catalog keys must be unique and sorted");

} // namespace

BridgeImport bridge_import(const std::string& dll, const std::string& name) {
    auto key = dll;
    for (auto& ch : key) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    key += '!';
    key += name;
    const auto entry = std::ranges::lower_bound(entries, key, {}, &Entry::key);
    return entry != std::end(entries) && entry->key == key ? entry->metadata : BridgeImport{};
}

bool has_bridge_com_registration(std::string_view requested) {
    const bool method = requested.find("::") != std::string_view::npos;
    return std::ranges::any_of(entries, [&](const Entry& entry) {
        if (entry.metadata.support != ImportSupport::function) return false;
        const auto symbol = entry.key.substr(entry.key.find('!') + 1);
        if (method) return symbol == requested;
        const auto separator = symbol.find("::");
        return separator != std::string_view::npos && symbol.substr(0, separator) == requested;
    });
}

} // namespace wr
