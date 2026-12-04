#pragma once

#include <cstdint>

namespace wr {
class Process;

std::uint32_t allocate_stream_hglobal(Process& process);
std::uint32_t resize_stream_hglobal(Process& process, std::uint32_t handle, std::uint32_t size);
void release_stream_hglobal(Process& process, std::uint32_t handle);
}
