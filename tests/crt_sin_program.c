#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

void __cdecl _CIsin(void);
static const unsigned __int64 input[] = {
    0, 0x8000000000000000ULL, 0x3fe0000000000000ULL, 0x3ff0000000000000ULL,
    0x4415af1d78b58c40ULL, 0x7ff0000000000000ULL, 0x7ff8000000001234ULL, 1,
};
static struct Result { double value; unsigned short top_and_invalid; unsigned short reserved; int error; double sentinel; } values[8];

void probe(void) {
    for (unsigned i=0; i < 8; ++i) {
        const unsigned __int64 *operand = &input[i];
        struct Result *destination = &values[i];
        *_errno() = 73;
        __asm {
            fnclex
            fld1
            mov eax, operand
            fld qword ptr [eax]
            call _CIsin
            mov edx, destination
            fnstsw ax
            and ax, 3801h
            mov word ptr [edx+8], ax
            fstp qword ptr [edx]
            fstp qword ptr [edx+16]
        }
        destination->error = *_errno();
    }
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,values,sizeof(values),&written,0) ||
       written!=sizeof(values) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
