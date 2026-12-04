#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <process.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

static HANDLE gate;
static unsigned worker_id;
static volatile unsigned mode, value;
static DWORD outcomes[33];
static unsigned index;
static unsigned invalid_count;

static void __cdecl invalid_handler(const wchar_t *expression, const wchar_t *function,
                                    const wchar_t *file, unsigned line, uintptr_t reserved) {
    (void)expression; (void)function; (void)file; (void)line; (void)reserved;
    ++invalid_count;
}

static void __cdecl basic(void *parameter) {
    if (WaitForSingleObject(gate, INFINITE) != WAIT_OBJECT_0) ExitProcess(20);
    value = (unsigned)parameter;
    if (mode == 1) _endthread();
    if (mode == 2) _endthreadex(51);
}

static unsigned __stdcall extended(void *parameter) {
    if (GetCurrentThreadId() != worker_id || *_errno() != 0) ExitProcess(21);
    if (mode == 1) _endthread();
    if (mode == 2) _endthreadex(53);
    return (unsigned)parameter;
}

void probe(void) {
    gate = CreateEventA(0, 0, 0, 0);
    if (!gate) ExitProcess(1);
    HANDLE own_process = GetCurrentProcess();
    for (mode = 0; mode < 3; ++mode) {
        HANDLE thread = (HANDLE)_beginthread(basic, 0, (void *)42);
        HANDLE alias;
        if (thread == INVALID_HANDLE_VALUE ||
            !DuplicateHandle(own_process, thread, own_process, &alias, 0, 0, DUPLICATE_SAME_ACCESS) ||
            !SetEvent(gate) || WaitForSingleObject(alias, INFINITE) != WAIT_OBJECT_0) ExitProcess(2);
        DWORD exit_code;
        if (!GetExitCodeThread(alias, &exit_code) || !CloseHandle(alias)) ExitProcess(3);
        outcomes[index++] = value;
        outcomes[index++] = exit_code;
        SetLastError(0);
        outcomes[index++] = CloseHandle(thread);
        outcomes[index++] = GetLastError();
    }
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), 0, TRUE};
    for (mode = 0; mode < 3; ++mode) {
        *_errno() = 61;
        worker_id = 0;
        HANDLE thread = (HANDLE)_beginthreadex(&attributes, 65536, extended, (void *)43,
                                                CREATE_SUSPENDED | STACK_SIZE_PARAM_IS_A_RESERVATION,
                                                &worker_id);
        if (!thread || !worker_id) ExitProcess(4);
        DWORD flags, exit_code;
        if (!GetHandleInformation(thread, &flags)) ExitProcess(5);
        outcomes[index++] = flags & HANDLE_FLAG_INHERIT;
        outcomes[index++] = WaitForSingleObject(thread, 0);
        outcomes[index++] = ResumeThread(thread);
        if (WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ||
            !GetExitCodeThread(thread, &exit_code) || !CloseHandle(thread)) ExitProcess(6);
        outcomes[index++] = exit_code;
        outcomes[index++] = *_errno();
    }
    _set_invalid_parameter_handler(invalid_handler);
    *_errno() = 61;
    SetLastError(73);
    outcomes[index++] = (DWORD)_beginthread(NULL, 0, 0);
    outcomes[index++] = *_errno();
    outcomes[index++] = GetLastError();
    outcomes[index++] = (DWORD)_beginthreadex(NULL, 0, NULL, NULL, 0, NULL);
    outcomes[index++] = *_errno();
    outcomes[index++] = invalid_count;
    _set_invalid_parameter_handler(NULL);
    if (!CloseHandle(gate)) ExitProcess(7);

    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, outcomes, sizeof(outcomes), &written, 0) ||
        written != sizeof(outcomes) || !CloseHandle(file)) ExitProcess(8);
    ExitProcess(0);
}
