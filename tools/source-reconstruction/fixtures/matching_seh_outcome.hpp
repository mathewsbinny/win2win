#pragma once
#include <windows.h>

struct Win2WinSehOutcome {
    DWORD code;
    unsigned finally_calls;
    bool returned;
};

extern "C" void __cdecl fixture_observe(bool fail, Win2WinSehOutcome* outcome);
