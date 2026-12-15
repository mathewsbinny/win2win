#pragma once

#include "win2win/process.hpp"
#include <ctime>

namespace wr {

void install_crt_apis(Process& p);
void install_crt_time_apis(Process& p);
#ifdef _WIN32
std::int64_t crt_normalize_file_time(Process& process, std::tm& date);
#endif
U32 crt_invalid_parameter(Process& process, U32 error);
void crt_stream_error(Process& process, int error);

}
