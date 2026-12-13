#include <windows.h>

extern "C" {
unsigned shared_value = 0x12345678;
const unsigned* const relocated_pointer = &shared_value;
}

extern "C" __declspec(naked) unsigned __cdecl read_pointer_value() {
    __asm {
        mov eax, dword ptr [relocated_pointer]
        mov eax, dword ptr [eax]
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl store_global_value() {
    __asm {
        mov eax, 10203040h
        mov dword ptr [shared_value], eax
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl store_then_read() {
    __asm {
        call store_global_value
        call read_pointer_value
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl expose_address() {
    __asm {
        mov eax, dword ptr [relocated_pointer]
        ret
    }
}

int main(int argc, char**) {
    ::ExitProcess(argc > 1 ? store_then_read() : read_pointer_value());
}
