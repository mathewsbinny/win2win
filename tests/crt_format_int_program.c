#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <errno.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")
static struct Sample { int value, error, calls, callback_error; DWORD low, high; } samples[12];
static int calls, callback_error;
static DWORD buffer[2];
static unsigned index;
static void __cdecl invalid(const wchar_t *a,const wchar_t *b,const wchar_t *c,unsigned d,uintptr_t e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    ++calls; callback_error = *_errno();
}
#define RECORD(expression) do { \
    *_errno() = 73; calls = 0; callback_error = 0; \
    buffer[0] = 0x78787878; buffer[1] = 0x78787878; \
    samples[index].value = (expression); samples[index].error = *_errno(); \
    samples[index].calls = calls; samples[index].callback_error = callback_error; \
    samples[index].low = buffer[0]; samples[index++].high = buffer[1]; \
} while(0)
static int same_narrow(const char *actual, const char *expected) {
    while (*actual && *actual == *expected) { ++actual; ++expected; }
    return *actual == *expected;
}
static int same_wide(const wchar_t *actual, const char *expected) {
    while (*actual && *actual == (unsigned char)*expected) { ++actual; ++expected; }
    return *actual == (unsigned char)*expected;
}

static int complete_family(void) {
    char bytes[70];
    wchar_t wide[70];
    const unsigned __int64 all = ~(unsigned __int64)0;
    const __int64 minimum = -9223372036854775807LL - 1;
    if (_itow(35, wide, 36) != wide || !same_wide(wide, "z")) return 2;
    if (_ltoa(-2147483647L-1, bytes, 10) != bytes || !same_narrow(bytes, "-2147483648")) return 3;
    if (_ltoa_s(-1, bytes, 70, 16) || !same_narrow(bytes, "ffffffff")) return 4;
    if (_ltow(-7, wide, 10) != wide || !same_wide(wide, "-7")) return 5;
    if (_ltow_s(-2, wide, 70, 16) || !same_wide(wide, "fffffffe")) return 6;
    if (_ultoa(0xffffffffUL, bytes, 10) != bytes || !same_narrow(bytes, "4294967295")) return 7;
    if (_ultoa_s(255, bytes, 70, 16) || !same_narrow(bytes, "ff")) return 8;
    if (_ultow(36, wide, 36) != wide || !same_wide(wide, "10")) return 9;
    if (_ultow_s(0xffffffffUL, wide, 70, 10) || !same_wide(wide, "4294967295")) return 10;
    if (_i64toa(minimum, bytes, 10) != bytes || !same_narrow(bytes, "-9223372036854775808")) return 11;
    if (_i64toa_s(-1, bytes, 70, 16) || !same_narrow(bytes, "ffffffffffffffff")) return 12;
    if (_i64tow(-4294967296LL, wide, 10) != wide || !same_wide(wide, "-4294967296")) return 13;
    if (_i64tow_s(minimum, wide, 70, 10) || !same_wide(wide, "-9223372036854775808")) return 14;
    if (_ui64toa(all, bytes, 10) != bytes || !same_narrow(bytes, "18446744073709551615")) return 15;
    if (_ui64toa_s(0x100000000ULL, bytes, 70, 16) || !same_narrow(bytes, "100000000")) return 16;
    if (_ui64tow(all, wide, 16) != wide || !same_wide(wide, "ffffffffffffffff")) return 17;
    if (_ui64tow_s(all, wide, 70, 10) || !same_wide(wide, "18446744073709551615")) return 18;
    return 0;
}
void probe(void) {
    _set_invalid_parameter_handler(invalid);
    char *p = (char *)buffer; wchar_t *w = (wchar_t *)buffer;
    RECORD(_itoa(-17,p,10) == p);
    RECORD(_itoa(35,p,36) == p);
    RECORD(_itoa_s(-1,p,5,16));
    RECORD(_itoa_s(-1,p,0,10));
    RECORD(_itoa_s(17,p,2,10));
    RECORD(_itoa_s(-17,p,3,10));
    RECORD(_itoa_s(17,p,8,37));
    RECORD(_itoa_s(17,0,8,10));
    RECORD(_itow_s(-1,w,4,16));
    RECORD(_itow_s(-19,w,4,10));
    RECORD(_itow_s(17,w,2,10));
    RECORD(_itow_s(17,w,4,1));
    const int result = complete_family();
    if (result) ExitProcess(result);
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,samples,sizeof(samples),&written,0) ||
       written!=sizeof(samples) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
