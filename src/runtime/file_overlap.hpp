#pragma once
#include "win2win/win32_state.hpp"

namespace wr {
class Process;
void poll_file_io(Process& process);
void retire_file_io(Process& process,const std::shared_ptr<std::FILE>& stream);
U32 submit_file_io(Process& process,const Win32State::File& file,std::uintptr_t native,bool write);
U32 get_overlapped_result(Process& process);
}
