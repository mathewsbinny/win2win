#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <malloc.h>
#include <stdlib.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

static unsigned calls, callback_error;
static DWORD record[65];
static unsigned result;

static void __cdecl invalid(const wchar_t *expression, const wchar_t *function,
                            const wchar_t *file, unsigned line, uintptr_t reserved) {
    (void)expression; (void)function; (void)file; (void)line; (void)reserved;
    ++calls;
    callback_error = *_errno();
}

#define RESET() do { *error = 73; calls = 0; callback_error = 0; } while (0)
#define RESULT(pointer, extra) do { \
    record[result++] = (pointer) != 0; \
    record[result++] = *error; \
    record[result++] = calls; \
    record[result++] = callback_error; \
    record[result++] = (extra); \
} while (0)

void probe(void) {
    int *error = _errno();
    _set_invalid_parameter_handler(invalid);
    unsigned char *p, *q;
    RESET();
    p = _aligned_malloc(0, 16);
    RESULT(p, (UINT_PTR)p & 15u);
    _aligned_free(p);
    RESET();
    p = _aligned_malloc(17, 0);
    RESULT(p, (UINT_PTR)p & 3u);
    _aligned_free(p);
    RESET();
    p = _aligned_malloc(17, 3);
    RESULT(p, 0);
    _aligned_free(p);
    RESET();
    p = _aligned_offset_malloc(17, 64, 17);
    RESULT(p, 0);
    _aligned_free(p);
    RESET();
    p = _aligned_offset_malloc(17, 64, 3);
    if (!p) ExitProcess(1);
    p[0] = 17; p[16] = 45;
    q = _aligned_offset_realloc(p, 73, 256, 7);
    RESULT(q, q ? (((UINT_PTR)q + 7u) & 255u) + q[0] + q[16] : p[16]);
    _aligned_free(q ? q : p);
    RESET();
    p = _aligned_malloc(19, 16);
    if (!p) ExitProcess(2);
    p[0] = 98; p[18] = 77;
    q = _aligned_realloc(p, 100, 3);
    RESULT(q, q ? q[0] : p[18]);
    _aligned_free(q ? q : p);
    RESET();
    p = _aligned_malloc(19, 16);
    if (!p) ExitProcess(3);
    q = _aligned_realloc(p, 0, 3);
    RESULT(q, 0);
    if (q) _aligned_free(q);
    RESET();
    p = _aligned_offset_realloc(0, 0, 16, 0);
    RESULT(p, 0);
    _aligned_free(p);
    RESET();
    p = _aligned_offset_malloc(16, 64, 3);
    if (!p) ExitProcess(4);
    p[0] = 42; p[15] = 5;
    q = _aligned_offset_realloc(p, 48, 64, 3);
    if (!q) ExitProcess(5);
    RESULT(q, (((UINT_PTR)q + 3) & 63) + q[0] + q[15]);
    _aligned_free(q);
    _aligned_free(0);
    RESET();
    p = _aligned_offset_malloc(8193, 65536, 13);
    q = _aligned_malloc(8193, 65536);
    if (!p || !q || p == q || ((UINT_PTR)q & 65535u)) ExitProcess(7);
    p[8192] = 42; q[8192] = 84;
    RESULT(p, (((UINT_PTR)p + 13) & 65535u) + p[8192] + q[8192]);
    _aligned_free(p);
    _aligned_free(q);
    RESET();
    p = _aligned_recalloc(0, 4, 8, 32);
    if (!p || _aligned_msize(p, 32, 0) != 32 || p[0] || p[31]) ExitProcess(8);
    p[0] = 55; p[12] = 17;
    q = _aligned_recalloc(p, 1, 8, 32);
    if (!q || _aligned_msize(q, 32, 0) != 8) ExitProcess(9);
    p = _aligned_recalloc(q, 1, 20, 32);
    if (!p || p[12] || _aligned_msize(p, 32, 0) != 20) ExitProcess(10);
    RESULT(p, p[0]);
    _aligned_free(p);
    RESET();
    p = _aligned_offset_recalloc(0, 3, 13, 64, 5);
    if (!p || _aligned_msize(p, 64, 5) != 39 || p[38]) ExitProcess(11);
    p[0] = 71;
    q = _aligned_offset_recalloc(p, 4, 41, 64, 5);
    if (!q || _aligned_msize(q, 64, 5) != 164 || q[163]) ExitProcess(12);
    RESULT(q, (((UINT_PTR)q + 5) & 63u) + q[0]);
    _aligned_free(q);
    RESET();
    const size_t invalid_size = _aligned_msize(0, 16, 0);
    RESULT(0, invalid_size);
    _set_invalid_parameter_handler(0);
    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, record, sizeof(record), &written, 0) ||
        written != sizeof(record) || !CloseHandle(file)) ExitProcess(6);
    ExitProcess(0);
}
