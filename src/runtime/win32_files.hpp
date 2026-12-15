#pragma once

#include <cstdint>
#include <cstdio>

namespace wr {
class Process;
std::uint32_t host_stream_type(std::FILE* file);
void install_file_path_apis(Process& process);
void install_file_api_modes(Process& process);
}
