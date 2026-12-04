#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <errno.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

struct Sample { unsigned __int64 result; LONG end; LONG error; };
static struct Sample results[33];
static unsigned index;
#define RECORD(expression, position) do { \
    *errno_slot = 19; \
    results[index].result = (unsigned __int64)(expression); \
    results[index].end = (position); \
    results[index++].error = *errno_slot; \
} while (0)
#define PARSE(function, string, radix) do { \
    const char *input = string; \
    end = 0; \
    RECORD(function(input, &end, radix), end ? (LONG)(end - input) : -1); \
} while (0)

static ULONG_PTR worker_errno_slot;
static unsigned worker_initial_errno, worker_final_errno;

static DWORD WINAPI parse_worker(void *unused) {
    (void)unused;
    int *slot = _errno();
    worker_errno_slot = (ULONG_PTR)slot;
    worker_initial_errno = *slot;
    (void)strtoul("4294967296", 0, 10);
    worker_final_errno = *slot;
    return 0;
}

void probe(void) {
    int *errno_slot = _errno();
    char *end;
    const int initial_errno = *errno_slot;
    RECORD(initial_errno, -1);
    RECORD(atoi(" \t-2147483649x"), -1);
    RECORD(atoi("2147483648!"), -1);
    RECORD(atoi("4294967297"), -1);
    RECORD(atol("999999999999999999999999999999!"), -1);
    RECORD(_atoi64("9223372036854775808"), -1);
    RECORD(_atoi64("-9223372036854775809"), -1);
    RECORD(_atoi64("18446744073709551617"), -1);
    RECORD(atoi("+ 9"), -1);
    PARSE(strtol, "-2147483649q", 10);
    PARSE(strtol, "+2147483648x", 10);
    PARSE(strtol, "-0X80000000X", 0);
    PARSE(strtol, "  -0x?", 0);
    PARSE(strtol, "0x", 16);
    PARSE(strtol, "0xg", 36);
    PARSE(strtol, "  +?", 0);
    PARSE(strtol, "\v \t0b10", 0);
    PARSE(strtol, "\x85" "2", 10);
    PARSE(strtoul, "4294967295", 10);
    PARSE(strtoul, "4294967296zzz", 10);
    PARSE(strtoul, "-4294967296?", 10);
    PARSE(strtoul, "-1z", 10);
    PARSE(_strtoui64, "18446744073709551615", 10);
    PARSE(_strtoui64, "18446744073709551616.", 10);
    PARSE(_strtoui64, "-18446744073709551616!", 10);
    PARSE(_strtoui64, "-18446744073709551615?", 10);
    PARSE(_strtoi64, "-0x8000000000000000/", 0);
    PARSE(_strtoi64, "-9223372036854775809/", 10);
    PARSE(_strtoi64, "+9223372036854775808/", 10);
    PARSE(strtoul, "019", 0);
    PARSE(strtol, "Z!", 36);

    char *pages = VirtualAlloc(0, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old_protection;
    if (!pages || !VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_protection)) ExitProcess(2);
    pages[4094] = '3';
    pages[4095] = 0;
    PARSE(strtol, pages + 4094, 10);
    if (!VirtualFree(pages, 0, MEM_RELEASE)) ExitProcess(3);

    *errno_slot = 57;
    HANDLE thread = CreateThread(0, 0, parse_worker, 0, 0, 0);
    if (!thread || WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ||
        !CloseHandle(thread) || !worker_errno_slot || worker_errno_slot == (ULONG_PTR)errno_slot ||
        _errno() != errno_slot || *errno_slot != 57) ExitProcess(4);
    results[index++] = (struct Sample){worker_initial_errno, -1, worker_final_errno};

    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, results, sizeof(results), &written, 0) ||
        written != sizeof(results) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
