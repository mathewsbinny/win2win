#include <cstdint>

extern "C" {
unsigned char checkpoint_first[12];
unsigned char checkpoint_cached[3];
unsigned char checkpoint_refill[8];
std::uint32_t checkpoint_result;
}

extern "C" __declspec(naked) std::uint32_t __stdcall checkpoint_read(void*, std::uint32_t) {
    __asm {
        int 3
        ret 8
    }
}

extern "C" __declspec(naked) void* __stdcall checkpoint_allocate(std::uint32_t) {
    __asm {
        int 3
        ret 4
    }
}

extern "C" __declspec(naked) void __cdecl checkpoint_boundary() {
    __asm ret
}

extern "C" __declspec(naked) void __cdecl checkpoint_entry() {
    __asm {
        mov ecx, 150000
        xor eax, eax
    warm_loop:
        add eax, ecx
        dec ecx
        jnz warm_loop
        movd xmm0, eax
        push 16
        call checkpoint_allocate
        mov esi, eax
        mov dword ptr [esi], 0xdec0de01
        push 12
        push offset checkpoint_first
        call checkpoint_read
        mov ebx, eax
        call checkpoint_boundary
        push 3
        push offset checkpoint_cached
        call checkpoint_read
        add ebx, eax
        push 8
        push offset checkpoint_refill
        call checkpoint_read
        add ebx, eax
        push 8
        call checkpoint_allocate
        mov edi, eax
        mov edx, [esi]
        mov [edi], edx
        movd ecx, xmm0
        xor ecx, ebx
        mov checkpoint_result, ecx
        ret
    }
}
