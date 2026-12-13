#include <windows.h>

extern "C" __declspec(naked) unsigned __cdecl import_entry() {
    __asm {
        call GetACP
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl unsupported_import() {
    __asm {
        call GetCurrentProcessId
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl import_tail() {
    __asm {
        jmp GetOEMCP
    }
}

int main(int argc, char**) {
    ::ExitProcess(argc > 1 ? import_tail() : import_entry());
}
