#pragma once

#include <cstddef>
#include <cstdint>

namespace wr {

class Process;

void install_heap_apis(Process& process);
std::uint32_t allocate_fixed_legacy_block(Process& process, std::size_t size);

} // namespace wr
