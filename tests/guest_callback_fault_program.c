#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static volatile DWORD* page;
static DWORD record[32], used;
static DWORD mode;

static void observe(DWORD value) {
    record[used++] = value;
}

__declspec(naked) DWORD __cdecl read_word(const volatile DWORD* address) {
    __asm {
        mov eax, dword ptr [esp+4]
        mov eax, dword ptr [eax]
        ret
    }
}

__declspec(naked) void __cdecl write_word(volatile DWORD* address, DWORD value) {
    __asm {
        mov eax, dword ptr [esp+4]
        mov ecx, dword ptr [esp+8]
        mov dword ptr [eax], ecx
        ret
    }
}

LONG CALLBACK repair_fault(EXCEPTION_POINTERS* pointers) {
    EXCEPTION_RECORD* exception = pointers->ExceptionRecord;
    CONTEXT* context = pointers->ContextRecord;
    DWORD old;
    if (exception->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        exception->NumberParameters != 2 ||
        exception->ExceptionInformation[0] != mode ||
        exception->ExceptionInformation[1] != (ULONG_PTR)page)
        return EXCEPTION_CONTINUE_SEARCH;
    observe(exception->ExceptionCode);
    observe((DWORD)exception->ExceptionInformation[0]);
    observe((ULONG_PTR)exception->ExceptionAddress == context->Eip);
    observe(context->Eip - (mode ? (ULONG_PTR)write_word : (ULONG_PTR)read_word));
    if (!VirtualProtect((void*)page, 4096, PAGE_READWRITE, &old)) ExitProcess(3);
    observe(old);
    return EXCEPTION_CONTINUE_EXECUTION;
}

void CALLBACK exercise_callback(ULONG_PTR selected) {
    observe(0xc0 + (DWORD)selected);
    if (selected) {
        write_word(page, 0xaabbccdd);
        observe(*page);
    } else {
        observe(read_word(page));
    }
    observe(0xd0 + (DWORD)selected);
}

void __cdecl probe(void) {
    HANDLE output;
    PVOID handler;
    DWORD old, written;
    page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    handler = AddVectoredExceptionHandler(1, repair_fault);
    if (!page || !handler) ExitProcess(2);
    *page = 0x11223344;
    for (mode = 0; mode < 2; ++mode) {
        if (!VirtualProtect((void*)page, 4096, PAGE_NOACCESS, &old) ||
            !QueueUserAPC(exercise_callback, GetCurrentThread(), mode)) ExitProcess(4);
        observe(SleepEx(0, TRUE));
    }
    if (!RemoveVectoredExceptionHandler(handler) || !VirtualFree((void*)page, 0, MEM_RELEASE)) ExitProcess(5);
    output = CreateFileA("record.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (output == INVALID_HANDLE_VALUE ||
        !WriteFile(output, record, used * sizeof(record[0]), &written, NULL) ||
        written != used * sizeof(record[0])) ExitProcess(6);
    CloseHandle(output);
    ExitProcess(0);
}
