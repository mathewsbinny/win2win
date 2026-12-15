#pragma once

#include "win2win/process.hpp"
#include <cstdio>

namespace wr::detail {

inline constexpr U32 crt_file_record_size = 32;

std::FILE* crt_stream(Process& process, U32 token);
void crt_sync_stream_record(Process& process, U32 token, std::FILE* file);
U32 crt_get_stream_byte(Process& process, std::FILE* file);

} // namespace wr::detail
