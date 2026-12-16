#include "startup_guard.hpp"
#include <cstddef>

#pragma comment(lib, "vcruntime.lib")
#pragma comment(lib, "ucrt.lib")

extern "C" void __cdecl __security_init_cookie();

namespace {

unsigned scenario;

void WINAPI startup_info_probe(LPSTARTUPINFOA info) {
    if (scenario == 1) {
        RaiseException(0xe1170251, 0, 0, nullptr);
    }
    info->cb = sizeof(*info);
    if (scenario == 2) {
        RaiseException(0xe1170252, 0, 0, nullptr);
    }
    info->dwFlags = 0x10203040;
}

struct Observation {
    DWORD continued;
    DWORD exit_code;
    unsigned char bytes[sizeof(STARTUPINFOA)];
};

static_assert(sizeof(Observation) == 76);
static_assert(offsetof(STARTUPINFOA, dwFlags) == 44);

}

extern "C" void __cdecl fixture_start() {
    __security_init_cookie();
    Observation observations[3]{};
    for (scenario = 0; scenario < 3; ++scenario) {
        STARTUPINFOA startup_info;
        auto* bytes = reinterpret_cast<unsigned char*>(&startup_info);
        for (unsigned index = 0; index < sizeof(startup_info); ++index) {
            bytes[index] = 0xa5;
        }
        const auto result = recovered_startup_guard(&startup_info, startup_info_probe);
        auto& observation = observations[scenario];
        observation.continued = result.continue_startup;
        observation.exit_code = result.exit_code;
        for (unsigned index = 0; index < sizeof(startup_info); ++index) {
            observation.bytes[index] = bytes[index];
        }
    }
    STARTUPINFOA actual{};
    const auto real = recovered_startup_guard(&actual);
    if (!real.continue_startup || real.exit_code || actual.cb != sizeof(actual)) {
        ExitProcess(91);
    }
    DWORD written = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), observations, sizeof(observations), &written, nullptr)
        || written != sizeof(observations)) {
        ExitProcess(92);
    }
    ExitProcess(0);
}
