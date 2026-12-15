#pragma once

#include "win2win/process.hpp"
#include <cstdio>
#include <string>

namespace wr::detail {

std::FILE* crt_stream(Process& process, U32 token);
void crt_sync_stream_record(Process& process, U32 token, std::FILE* file);
U32 crt_get_stream_byte(Process& process, std::FILE* file);
#ifdef _WIN32
std::uint64_t vc80_scan_decimal(Process& process, const std::string& token, bool wide);
#endif

} // namespace wr::detail
