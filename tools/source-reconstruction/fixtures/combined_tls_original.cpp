#include <windows.h>

__declspec(thread) unsigned initialized_tls = 0x12340020u;
extern "C" {
unsigned process_state = 17;
unsigned attach_count = 0;
unsigned detach_count = 0;
}

extern "C" __declspec(naked) void NTAPI on_process_attach(PVOID, DWORD, PVOID) {
    __asm {
        cmp dword ptr [esp+8], 1
        jne short done
        mov dword ptr [process_state], 1f2e3d4ch
    done:
        ret 12
    }
}

extern "C" __declspec(naked) void NTAPI on_thread_attach(PVOID, DWORD, PVOID) {
    __asm {
        cmp dword ptr [esp+8], 2
        jne short done
        lock inc dword ptr [attach_count]
    done:
        ret 12
    }
}

extern "C" __declspec(naked) void NTAPI on_thread_detach(PVOID, DWORD, PVOID) {
    __asm {
        cmp dword ptr [esp+8], 3
        jne short done
        lock inc dword ptr [detach_count]
    done:
        ret 12
    }
}

#pragma section(".CRT$XLB", long, read)
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_combined_tls_callbacks")
extern "C" {
__declspec(allocate(".CRT$XLB")) extern PIMAGE_TLS_CALLBACK const combined_tls_callbacks[] = {
    on_process_attach,
    on_thread_attach,
    on_thread_detach,
};
}

extern "C" __declspec(noinline) unsigned recovered_entry() {
    return initialized_tls++;
}

extern "C" __declspec(naked) unsigned recovered_process_state() {
    __asm {
        mov eax, dword ptr [process_state]
        ret
    }
}

extern "C" __declspec(naked) unsigned recovered_attach_count() {
    __asm {
        mov eax, dword ptr [attach_count]
        ret
    }
}

extern "C" __declspec(naked) unsigned recovered_detach_count() {
    __asm {
        mov eax, dword ptr [detach_count]
        ret
    }
}
