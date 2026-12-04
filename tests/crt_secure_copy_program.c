#define memcpy_s ucrt_memcpy_s
#define memmove_s ucrt_memmove_s
#define strcpy_s ucrt_strcpy_s
#define strcat_s ucrt_strcat_s
#define strncpy_s ucrt_strncpy_s
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#undef memcpy_s
#undef memmove_s
#undef strcpy_s
#undef strcat_s
#undef strncpy_s

int __cdecl memcpy_s(void *, size_t, const void *, size_t);
int __cdecl memmove_s(void *, size_t, const void *, size_t);
int __cdecl strcpy_s(char *, size_t, const char *);
int __cdecl strcat_s(char *, size_t, const char *);
int __cdecl strncpy_s(char *, size_t, const char *, size_t);

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

struct Sample {
    LONG result, error, calls, callback_errno;
    DWORD low, high;
};
static struct Sample results[25];
static unsigned index, calls, bad_args;
static int callback_errno;
static DWORD buffer[2];

static void __cdecl handle_invalid(const wchar_t *expression, const wchar_t *function,
                                   const wchar_t *file, unsigned line, uintptr_t reserved) {
    callback_errno = *_errno();
    ++calls;
    if (expression || function || file || line || reserved) ++bad_args;
}

#define RECORD(expression) do { \
    buffer[0] = 0x78787878; buffer[1] = 0x78787878; \
    *error_slot = 19; calls = 0; callback_errno = -1; \
    results[index].result = (expression); \
    results[index].error = *error_slot; \
    results[index].calls = calls; results[index].callback_errno = callback_errno; \
    results[index].low = buffer[0]; results[index++].high = buffer[1]; \
} while (0)

void probe(void) {
    int *error_slot = _errno();
    char *dest = (char *)buffer;
    if (_set_invalid_parameter_handler(handle_invalid)) ExitProcess(1);
    RECORD(memcpy_s(dest, 8, "a\0b", 3));
    RECORD(memcpy_s(dest, 3, "abcdef", 4));
    RECORD(memcpy_s(dest, 4, 0, 2));
    RECORD(memcpy_s(0, 4, "a", 1));
    RECORD(memcpy_s(0, 0, 0, 0));
    RECORD((buffer[0] = 0x64636261, memmove_s(dest + 1, 7, dest, 4)));
    RECORD(memmove_s(dest, 3, "abcdef", 4));
    RECORD(memmove_s(dest, 4, 0, 2));
    RECORD(memmove_s(0, 0, 0, 0));
    RECORD(strcpy_s(dest, 8, "abc"));
    RECORD(strcpy_s(dest, 3, "abc"));
    RECORD(strcpy_s(dest, 8, 0));
    RECORD(strcpy_s(dest, 0, "abc"));
    RECORD((buffer[0] = 0x78780061, strcat_s(dest, 8, "bc")));
    RECORD((buffer[0] = 0x78780061, strcat_s(dest, 3, "bc")));
    RECORD(strcat_s(dest, 8, "b"));
    RECORD((buffer[0] = 0x78780061, strcat_s(dest, 8, 0)));
    RECORD(strncpy_s(dest, 8, "abcdef", 3));
    RECORD(strncpy_s(dest, 4, "abcdef", _TRUNCATE));
    RECORD(strncpy_s(dest, 4, "abc", _TRUNCATE));
    RECORD(strncpy_s(dest, 3, "abcdef", 6));
    RECORD(strncpy_s(dest, 8, 0, 0));
    RECORD(strncpy_s(0, 0, 0, 0));
    RECORD(strncpy_s(dest, 8, 0, 1));
    const char *invalid = "123";
    char *end = 0;
    RECORD(strtol(invalid, &end, 1));
    if (end != invalid) ExitProcess(4);
    if (_set_invalid_parameter_handler(0) != handle_invalid || bad_args) ExitProcess(2);
    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, results, sizeof(results), &written, 0) ||
        written != sizeof(results) || !CloseHandle(file)) ExitProcess(3);
    ExitProcess(0);
}
