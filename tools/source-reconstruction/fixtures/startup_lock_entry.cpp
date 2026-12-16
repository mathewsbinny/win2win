#include "startup_lock.hpp"

#pragma comment(lib, "vcruntime.lib")
#pragma comment(lib, "ucrt.lib")

extern "C" void __cdecl __security_init_cookie();

namespace {

struct Case {
    LONG lock;
    LONG state;
    unsigned retries;
    int c_result;
};

struct Observation {
    DWORD continued;
    DWORD exit_code;
    DWORD ownership;
    DWORD state;
    DWORD already_initialized;
    DWORD trace_count;
    DWORD trace[8];
};

constexpr Case cases[] = {
    {0, 0, 0, 0}, {1, 2, 0, 0}, {2, 0, 2, 0}, {0, 0, 0, 9},
    {0, 1, 0, 0}, {1, 1, 0, 0}, {0, 2, 0, 0}, {1, 0, 0, 0},
};

Win2WinStartupGlobals globals;
Observation observations[_countof(cases)];
Observation* current;
unsigned retries;
int c_result;

void append(DWORD event) {
    if (current->trace_count == _countof(current->trace)) {
        ExitProcess(97);
    }
    current->trace[current->trace_count++] = event;
}

int __cdecl run_c() {
    if (globals.state != 1 || globals.lock == 0) {
        ExitProcess(94);
    }
    append(1);
    return c_result;
}

void __cdecl run_cpp() {
    if (globals.state != 1 || globals.lock == 0) {
        ExitProcess(94);
    }
    append(2);
}

void __cdecl report_fatal(unsigned code) {
    append(0x10000u + code);
}

void WINAPI delay(DWORD milliseconds) {
    append(0x20000u + milliseconds);
    if (retries == 0) {
        ExitProcess(95);
    }
    if (--retries == 0) {
        InterlockedExchange(&globals.lock, 0);
    }
}

void WINAPI fail_guard(LPSTARTUPINFOA) {
    RaiseException(0xe1170253, 0, 0, nullptr);
}

}

extern "C" void __cdecl fixture_start() {
    __security_init_cookie();
    const LONG owner = recovered_startup_owner();
    if (owner == 0) {
        ExitProcess(93);
    }
    const LONG foreign = owner ^ 4;
    const Win2WinInitializers dependencies{run_c, run_cpp, report_fatal, delay};
    STARTUPINFOA startup{};
    const auto failed_guard = recovered_startup_begin(&startup, &globals, &dependencies, fail_guard);
    if (failed_guard.continue_startup || failed_guard.exit_code != 255 || globals.lock || globals.state) {
        ExitProcess(96);
    }
    for (unsigned index = 0; index < _countof(cases); ++index) {
        const Case test = cases[index];
        globals.lock = test.lock == 1 ? owner : (test.lock == 2 ? foreign : 0);
        globals.state = test.state;
        globals.already_initialized = 0;
        retries = test.retries;
        c_result = test.c_result;
        current = &observations[index];
        const auto result = recovered_startup_begin(&startup, &globals, &dependencies);
        if (startup.cb != sizeof(startup)) {
            ExitProcess(93);
        }
        current->continued = result.continue_startup;
        current->exit_code = result.exit_code;
        current->ownership = globals.lock == owner ? 1 : (globals.lock == foreign ? 2 : 0);
        current->state = globals.state;
        current->already_initialized = globals.already_initialized;
    }
    DWORD written = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), observations, sizeof(observations), &written, nullptr)
        || written != sizeof(observations)) {
        ExitProcess(92);
    }
    ExitProcess(0);
}
