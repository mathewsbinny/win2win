#pragma once

#include "win2win/core.hpp"

namespace wr::cfg_callbacks {

struct CallbackImport {
    enum class Kind { initializer, user_apc, thread_start, wave_callback, winsock_completion, invalid_parameter, winhttp_status, crt_sort, directsound_enum, dbghelp_enum, purecall, crt_signal, fls_cleanup, vectored_handler };
    const Import* symbol;
    Kind kind;
    unsigned argument{};
};

std::map<Address, CallbackImport> callback_imports(const Image& image);
const CallbackImport* called_callback_import(const Graph& graph, const Instruction& call,
                                             const std::map<Address, CallbackImport>& imports,
                                             const std::set<Address>& nonlocal_entries);
std::optional<Address> stack_callback_target(const Image& image, const Graph& graph, Address pc,
                                             unsigned argument, const std::set<Address>& nonlocal_entries,
                                             bool require_executable = true);
std::set<Address> initializer_targets(const Image& image, const Graph& graph, Address pc,
                                      const std::set<Address>& nonlocal_entries);

namespace forwarded {

struct Site {
    Address invocation, store;
    bool member{true};
    auto operator<=>(const Site&) const = default;
};

std::set<Site> trace(const Graph& graph, Address entry, unsigned argument);
std::map<unsigned, Address> arguments(const Image& image, const Graph& graph, Address call,
                                     const std::set<Address>& entries);

} // namespace forwarded
} // namespace wr::cfg_callbacks
