#pragma once
#include <cstdint>
#include <filesystem>

namespace wr {
class Process;

// Applies the Win32 ANSI pathname and virtual data-root policy.
std::filesystem::path resolve_ansi_guest_path(Process& process, std::uint32_t address);
}
