#pragma once

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <xinput.h>
#include <string>

namespace wr {
class Process;

struct XInputHost {
    decltype(&::XInputGetState) get_state{};
    decltype(&::XInputSetState) set_state{};
    decltype(&::XInputGetCapabilities) get_capabilities{};
};

void install_xinput_host(Process& process, const std::string& library, XInputHost host);
}
#endif
