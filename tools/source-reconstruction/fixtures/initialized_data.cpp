#include <windows.h>

extern "C" const unsigned fixed_data = 0x01234567;
extern "C" {
unsigned writable_data = 0x12345678;
const unsigned* const pointer_data = &fixed_data;
}

extern "C" __declspec(naked) unsigned __cdecl read_fixed_data() {
    __asm {
        mov eax, dword ptr [fixed_data]
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl read_writable_data() {
    __asm {
        mov eax, dword ptr [writable_data]
        ret
    }
}

extern "C" __declspec(naked) unsigned __cdecl read_pointer_data() {
    __asm {
        mov eax, dword ptr [pointer_data]
        ret
    }
}

int main() {
    ::ExitProcess(read_fixed_data());
}
