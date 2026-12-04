
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

double __cdecl ceil(double);
double __cdecl floor(double);
double __cdecl modf(double, double *);
int __cdecl rand(void);
void __cdecl srand(unsigned);

int _fltused;
static const unsigned __int64 inputs[] = {
    0x3ff4000000000000ULL, 0xbff4000000000000ULL,
    0x3fd0000000000000ULL, 0xbfd0000000000000ULL,
    0x4000000000000000ULL, 0x8000000000000000ULL,
    0x7ff0000000000000ULL, 0xfff0000000000000ULL,
    0x7ff8000000001234ULL, 0x7ff0000000001234ULL,
    1, 0x8000000000000001ULL, 0x4340000000000000ULL,
};
static struct Record {
    unsigned __int64 result, integer;
    unsigned short status, reserved;
    int error;
} records[3 * ARRAYSIZE(inputs)];
static int sequence[10];

static DWORD WINAPI worker(void *unused) {
    (void)unused;
    sequence[6] = rand();
    srand(0);
    sequence[7] = rand();
    sequence[8] = rand();
    return 0;
}

#define ROUND(fn, input, record) do { \
    const unsigned __int64 *operand = (input); \
    struct Record *destination = (record); \
    *_errno() = 73; \
    __asm { fnclex } \
    __asm { mov edx, operand } \
    __asm { push dword ptr [edx+4] } \
    __asm { push dword ptr [edx] } \
    __asm { call fn } \
    __asm { add esp, 8 } \
    __asm { mov edx, destination } \
    __asm { fnstsw ax } \
    __asm { and ax, 383fh } \
    __asm { mov word ptr [edx+16], ax } \
    __asm { fstp qword ptr [edx] } \
    destination->error = *_errno(); \
} while (0)

static void split(const unsigned __int64 *input, struct Record *record) {
    *_errno() = 73;
    __asm {
        fnclex
        mov edx, record
        add edx, 8
        push edx
        mov edx, input
        push dword ptr [edx+4]
        push dword ptr [edx]
        call modf
        add esp, 12
        mov edx, record
        fnstsw ax
        and ax, 383fh
        mov word ptr [edx+16], ax
        fstp qword ptr [edx]
    }
    record->error = *_errno();
}

void probe(void) {
    for (unsigned i = 0; i < ARRAYSIZE(inputs); ++i) {
        ROUND(ceil, inputs+i, records+i);
        ROUND(floor, inputs+i, records+ARRAYSIZE(inputs)+i);
        split(inputs+i, records+2*ARRAYSIZE(inputs)+i);
    }

    sequence[0] = rand();
    sequence[1] = rand();
    srand(1);
    sequence[2] = rand();
    srand(0xffffffffu);
    sequence[3] = rand();
    sequence[4] = rand();
    srand(2);
    sequence[5] = rand();
    HANDLE thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    if (!thread || WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 || !CloseHandle(thread))
        ExitProcess(2);
    sequence[9] = rand();

    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE ||
        !WriteFile(file, records, sizeof(records), &written, NULL) || written != sizeof(records) ||
        !WriteFile(file, sequence, sizeof(sequence), &written, NULL) || written != sizeof(sequence) ||
        !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
