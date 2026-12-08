#pragma once

#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"

namespace wr {

void release_timer_periods(Win32State& state);
void install_thread_process_apis(Process& p);

}
