#include <windows.h>

__declspec(thread) unsigned thread_seed = 3;
extern "C" {
unsigned process_seed = 1;
unsigned stored_value = 9;
unsigned* stored_pointer = &stored_value;
}

extern "C" __declspec(naked) void NTAPI initialize(PVOID, DWORD, PVOID) {
    __asm {
        cmp dword ptr [esp+8], 1
        jne short done
        mov dword ptr [process_seed], 7
    done:
        ret 12
    }
}

#pragma section(".CRT$XLB", long, read)
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_fixture_callbacks")
extern "C" {
__declspec(allocate(".CRT$XLB")) extern const PIMAGE_TLS_CALLBACK fixture_callbacks[] = {initialize};
}

extern "C" __declspec(noinline) unsigned read_tls() {
    return thread_seed++;
}

extern "C" __declspec(naked) unsigned read_pointer() {
    __asm {
        mov eax, dword ptr [stored_pointer]
        mov eax, dword ptr [eax]
        ret
    }
}

extern "C" __declspec(naked) unsigned read_process() {
    __asm {
        mov eax, dword ptr [process_seed]
        ret
    }
}

extern "C" __declspec(naked) unsigned __stdcall write_scalar(unsigned value) {
    __asm {
        mov eax, dword ptr [esp+4]
        mov dword ptr [stored_value], eax
        ret 4
    }
}

extern "C" __declspec(naked) unsigned __cdecl choose(unsigned value) {
    __asm {
        mov eax, dword ptr [esp+4]
        test eax, eax
        jnz short nonzero
        mov eax, 29
        ret
    nonzero:
        add eax, 4
        ret
    }
}

extern "C" __declspec(naked) unsigned __stdcall combine(unsigned left, unsigned right) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 4
        push ebx
        push esi
        push edi
        mov ebx, dword ptr [ebp+8]
        mov dword ptr [ebp-4], ebx
        mov esi, dword ptr [ebp+12]
        call read_process
        mov edi, eax
        not edi
        not edi
        mov eax, dword ptr [ebp-4]
        sub eax, esi
        add eax, edi
        sub eax, 7
        pop edi
        pop esi
        pop ebx
        leave
        ret 8
    }
}

extern "C" __declspec(naked) unsigned read_system_state() {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 16
        lea eax, [ebp-8]
        push eax
        call GetSystemTimeAsFileTime
        lea eax, [ebp-16]
        push eax
        call QueryPerformanceCounter
        test eax, eax
        jz short bad_state
        mov eax, dword ptr [ebp-16]
        or eax, dword ptr [ebp-12]
        jz short bad_state
        mov eax, dword ptr [ebp-4]
        test eax, eax
        jz short bad_state
        call GetCurrentProcessId
        test eax, eax
        jz short bad_state
        call GetCurrentThreadId
        test eax, eax
        jz short bad_state
        call GetTickCount
        mov eax, 1
        leave
        ret
    bad_state:
        xor eax, eax
        leave
        ret
    }
}

#pragma code_seg(push, ".text$W2WA")
extern "C" __declspec(naked) void fixture_tail() {
    __asm {
        call GetACP
        test eax, eax
        jz short failed
        call read_system_state
        test eax, eax
        jz short failed
        call read_process
        cmp eax, 7
        jne short failed
        call read_tls
        cmp eax, 3
        jne short failed
        call read_tls
        cmp eax, 4
        jne short failed
        push 0
        call choose
        add esp, 4
        cmp eax, 29
        jne short failed
        push 17
        call write_scalar
        call read_pointer
        push eax
        push 49
        call combine
        push eax
        call choose
        add esp, 4
        push eax
        call ExitProcess
    failed:
        push 101
        call ExitProcess
    }
}
#pragma code_seg(pop)

#pragma code_seg(push, ".text$W2WZ")
extern "C" __declspec(naked) void fixture_start() {
    __asm {
        call GetACP
        jmp fixture_tail
    }
}
#pragma code_seg(pop)
