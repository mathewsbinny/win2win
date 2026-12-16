#include "startup_guard.hpp"

extern "C" __declspec(noinline) Win2WinStartupGuardResult __cdecl recovered_startup_guard(
    STARTUPINFOA* startup_info, Win2WinStartupInfoCall invoke) {
    Win2WinStartupGuardResult result{false, 255};
    __try {
        invoke(startup_info);
        result = {true, 0};
    } __except (1) {
    }
    return result;
}
