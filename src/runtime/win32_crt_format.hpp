#pragma once

#ifdef _WIN32
#include <cstdint>
#include <string>
#endif

namespace wr {

class Process;

namespace detail {

void install_crt_sprintf(Process& p, const char* crt_dll);
void install_crt_print_buffers(Process& p, const char* crt_dll);
void install_crt_print_streams(Process& p, const char* crt_dll);

#ifdef _WIN32
void install_crt_float_parsers(Process& p, const char* crt_dll);
void install_crt_decimal_converters(Process& p, const char* crt_dll);
std::uint64_t vc80_scan_decimal(Process& process, const std::string& token, bool wide);
#endif

} // namespace detail
} // namespace wr
