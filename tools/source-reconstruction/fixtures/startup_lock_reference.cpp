#include "startup_lock.hpp"

extern "C" __declspec(noinline) Win2WinStartupGuardResult __cdecl recovered_startup_lock(
    Win2WinStartupGlobals* globals, LONG owner, const Win2WinInitializers* initializers) {
    LONG observed;
    do {
        observed = InterlockedCompareExchange(&globals->lock, owner, 0);
        if (!observed || observed == owner) {
            break;
        }
        initializers->delay(1000);
    } while (true);

    switch (globals->state) {
    case 0:
        globals->state = 1;
        if (initializers->run_c()) {
            return {false, 255};
        }
        break;
    case 1:
        initializers->report_fatal(31);
        break;
    default:
        globals->already_initialized = 1;
        break;
    }
    if (globals->state == 1) {
        initializers->run_cpp();
        globals->state = 2;
    }
    if (!observed) {
        InterlockedExchange(&globals->lock, 0);
    }
    return {true, 0};
}
