#include <windows.h>

extern "C" unsigned startup_value;
unsigned startup_value = 17;

extern "C" __declspec(naked) void NTAPI startup_first(PVOID, DWORD, PVOID) {
    __asm {
        cmp dword ptr [esp+8], 1
        jne short finished
        mov dword ptr [startup_value], 333h
    finished:
        ret 12
    }
}

extern "C" __declspec(naked) void NTAPI startup_callback(PVOID, DWORD, PVOID) {
    __asm {
        cmp dword ptr [esp+8], 1
        jne short finished
        mov dword ptr [startup_value], 2a4b6c8dh
    finished:
        ret 12
    }
}

#pragma section(".CRT$XLB", long, read)
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_fixture_tls_callbacks")
extern "C" {
__declspec(allocate(".CRT$XLB")) extern PIMAGE_TLS_CALLBACK const fixture_tls_callbacks[] = {
    startup_first,
    startup_callback,
};
}

extern "C" __declspec(naked) unsigned __cdecl observe_startup() {
    __asm {
        mov eax, dword ptr [startup_value]
        ret
    }
}

int main() {
    ::ExitProcess(observe_startup());
}
