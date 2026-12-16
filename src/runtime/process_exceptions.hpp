#pragma once

#include "win2win/process.hpp"

namespace wr {
void install_vectored_exception_apis(Process& process);
void install_guest_exception_apis(Process& process, const char* crt_dll);
bool try_dispatch_guest_fault(Process& process, const GuestFault& fault, U32 fault_pc,
                                 Process::ThreadSettings& thread, bool callback_retry=false);
}
