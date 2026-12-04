#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static unsigned char rows[][3] = {{9,90,91},{2,20,21},{5,50,51},{2,22,23},{8,80,81}};
static int nested_values[] = {9,-2,3};
static unsigned outer_calls, bad_pointers, invalid_calls;
static DWORD output[17];
static struct Large { int key; unsigned char payload[1026]; } large[2];

static int __cdecl nested_compare(const void *a, const void *b) {
    const int x = *(const int*)a, y = *(const int*)b;
    return x < y ? -99 : x > y ? 72 : 0;
}

static int __cdecl compare(const void *a, const void *b) {
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    if (!outer_calls++) qsort(nested_values, 3, sizeof(int), nested_compare);
    const uintptr_t base = (uintptr_t)rows;
    const uintptr_t x_offset = (uintptr_t)x - base, y_offset = (uintptr_t)y - base;
    if (x_offset >= sizeof(rows) || x_offset % 3 ||
        y_offset >= sizeof(rows) || y_offset % 3) ++bad_pointers;
    return (int)*x - (int)*y;
}

// Keep the comparator in an explicit outgoing stack argument. A caller
// that may alias the outgoing slot does not provide a static proof.
static __declspec(noinline) void sort_rows(void) {
    qsort(rows, 5, 3, compare);
}

static void __cdecl invalid(const wchar_t *expr, const wchar_t *function,
                            const wchar_t *file, unsigned line, uintptr_t reserved) {
    (void)expr; (void)function; (void)file; (void)line; (void)reserved;
    ++invalid_calls;
}

#define SAMPLE(slot, expression) do { *error = 77; invalid_calls = 0; expression; \
    output[slot] = (invalid_calls << 16) | (unsigned)*error; } while (0)

void __cdecl probe(void) {
    HANDLE file;
    DWORD written;
    int *error = _errno();
    unsigned i;
    _set_invalid_parameter_handler(invalid);
    *error = 77;
    sort_rows();
    output[0] = (outer_calls > 0) && (bad_pointers == 0);
    output[1] = *error;
    for (i = 0; i < 5; ++i) output[2+i] = rows[i][0];
    // The order of equal keys is unspecified, but each full record must survive.
    output[7] = (rows[0][1]+rows[1][1] == 42) && (rows[0][2]+rows[1][2] == 44);
    output[8] = rows[2][1]==50 && rows[2][2]==51 && rows[3][1]==80 &&
        rows[3][2]==81 && rows[4][1]==90 && rows[4][2]==91;
    output[9] = nested_values[0]==-2 && nested_values[1]==3 && nested_values[2]==9;
    SAMPLE(10, qsort(NULL, 0, 3, compare));
    SAMPLE(11, qsort(rows, 1, 3, compare));
    SAMPLE(12, qsort(rows, 0, 0, compare));
    SAMPLE(13, qsort(NULL, 1, 3, compare));
    SAMPLE(14, qsort(rows, 2, 0, compare));
    SAMPLE(15, qsort(rows, 0, 3, NULL));
    large[0].key = 3; large[0].payload[0] = 13; large[0].payload[1025] = 23;
    large[1].key = -1; large[1].payload[0] = 19; large[1].payload[1025] = 29;
    qsort(large, 2, sizeof(large[0]), nested_compare);
    output[16] = large[0].key == -1 && large[0].payload[0] == 19 && large[0].payload[1025] == 29 &&
        large[1].key == 3 && large[1].payload[0] == 13 && large[1].payload[1025] == 23;
    file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, output, sizeof(output), &written, 0)
        || written != sizeof(output)) ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
