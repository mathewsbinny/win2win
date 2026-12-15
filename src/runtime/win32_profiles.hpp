#pragma once

namespace wr {
class Process;
#ifdef _WIN32
void install_win32_profiles(Process& process);
#endif
}
