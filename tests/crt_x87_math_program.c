#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

void __cdecl _CIacos(void);
void __cdecl _CIasin(void);
void __cdecl _CIatan(void);
void __cdecl _CIatan2(void);
void __cdecl _CIcos(void);
void __cdecl _CIexp(void);
void __cdecl _CIfmod(void);
void __cdecl _CIlog(void);
void __cdecl _CIlog10(void);
void __cdecl _CIpow(void);
void __cdecl _CIsqrt(void);
void __cdecl _CItan(void);

int _fltused;
static const unsigned __int64 infinity = 0x7ff0000000000000ULL;
static const unsigned __int64 quiet_nan = 0x7ff8000000001234ULL;
static const unsigned __int64 neg_zero = 0x8000000000000000ULL;
static struct Result { double value; unsigned short status; unsigned short reserved; int error; double sentinel; } values[51];
static unsigned index;

#define PREPARE() \
    struct Result *destination = &values[index++]; \
    *_errno() = 73; \
    __asm { fnclex } \
    __asm { fld1 }
#define SAVE() \
    __asm { mov edx, destination } \
    __asm { fnstsw ax } \
    __asm { and ax, 383fh } \
    __asm { mov word ptr [edx+8], ax } \
    __asm { fstp qword ptr [edx] } \
    __asm { fstp qword ptr [edx+16] } \
    destination->error = *_errno()
#define UNARY(fn, input) do { \
    const double argument = (input); \
    PREPARE(); \
    __asm { fld qword ptr argument } \
    __asm { call fn } \
    SAVE(); \
} while (0)
#define BINARY(fn, first, second) do { \
    const double left = (first), right = (second); \
    PREPARE(); \
    __asm { fld qword ptr left } \
    __asm { fld qword ptr right } \
    __asm { call fn } \
    SAVE(); \
} while (0)
#define FP(bits) (*(const double *)&bits)

void probe(void) {
    UNARY(_CIacos, .5);
    UNARY(_CIacos, 2.0);
    UNARY(_CIasin, .5);
    UNARY(_CIasin, -2.0);
    UNARY(_CIatan, 1.0);
    UNARY(_CIatan, FP(infinity));
    UNARY(_CIatan, FP(quiet_nan));
    BINARY(_CIatan2, 1.0, 2.0);
    BINARY(_CIatan2, FP(neg_zero), -1.0);
    BINARY(_CIatan2, 0.0, 0.0);
    UNARY(_CIcos, .5);
    UNARY(_CIcos, FP(infinity));
    UNARY(_CIexp, 1.0);
    UNARY(_CIexp, 1000.0);
    UNARY(_CIexp, -1000.0);
    UNARY(_CIexp, FP(quiet_nan));
    BINARY(_CIfmod, 7.0, 4.0);
    BINARY(_CIfmod, 1.0, 0.0);
    BINARY(_CIfmod, FP(infinity), 1.0);
    BINARY(_CIfmod, 1.0, FP(infinity));
    UNARY(_CIlog, 2.0);
    UNARY(_CIlog, 0.0);
    UNARY(_CIlog, -1.0);
    UNARY(_CIlog, FP(infinity));
    UNARY(_CIlog10, 100.0);
    UNARY(_CIlog10, 0.0);
    UNARY(_CIlog10, -1.0);
    BINARY(_CIpow, 2.0, 3.0);
    BINARY(_CIpow, -2.0, 3.0);
    BINARY(_CIpow, -2.0, .5);
    BINARY(_CIpow, 0.0, -1.0);
    BINARY(_CIpow, 2.0, 1024.0);
    BINARY(_CIpow, FP(quiet_nan), 0.0);
    BINARY(_CIpow, 0.0, 0.0);
    UNARY(_CIsqrt, 4.0);
    UNARY(_CIsqrt, -1.0);
    UNARY(_CIsqrt, FP(infinity));
    UNARY(_CItan, .5);
    UNARY(_CIexp, FP(infinity));
    UNARY(_CIexp, -FP(infinity));
    UNARY(_CIexp, -720);
    UNARY(_CIsqrt, FP(quiet_nan));
    BINARY(_CIatan2, FP(quiet_nan), 1.0);
    BINARY(_CIatan2, 1.0, FP(infinity));
    BINARY(_CIfmod, FP(quiet_nan), 1.0);
    UNARY(_CIlog, FP(quiet_nan));
    UNARY(_CItan, FP(infinity));
    BINARY(_CIpow, 2.0, FP(infinity));
    BINARY(_CIpow, FP(infinity), -1.0);
    BINARY(_CIpow, 2.0, -1200.0);
    UNARY(_CIasin, FP(infinity));
    HANDLE out=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    DWORD written;
    if(out==INVALID_HANDLE_VALUE || !WriteFile(out,values,sizeof(values),&written,0) ||
       written!=sizeof(values) || !CloseHandle(out)) ExitProcess(1);
    ExitProcess(0);
}
