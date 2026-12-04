#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define _snprintf ucrt_snprintf
#define _snprintf_s ucrt_snprintf_s
#define _vsnprintf ucrt_vsnprintf
#define _vsnprintf_s ucrt_vsnprintf_s
#define sprintf_s ucrt_sprintf_s
#define vsprintf_s ucrt_vsprintf_s
#define vsprintf ucrt_vsprintf
#define printf ucrt_printf
#define fprintf ucrt_fprintf
#define vprintf ucrt_vprintf
#define vfprintf ucrt_vfprintf
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>
#undef _snprintf
#undef _snprintf_s
#undef _vsnprintf
#undef _vsnprintf_s
#undef sprintf_s
#undef vsprintf
#undef vsprintf_s
#undef printf
#undef fprintf
#undef vprintf
#undef vfprintf
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

int __cdecl _snprintf(char*,size_t,const char*,...);
int __cdecl _snprintf_s(char*,size_t,size_t,const char*,...);
int __cdecl _vsnprintf(char*,size_t,const char*,va_list);
int __cdecl _vsnprintf_s(char*,size_t,size_t,const char*,va_list);
int __cdecl sprintf_s(char*,size_t,const char*,...);
int __cdecl vsprintf(char*,const char*,va_list);
int __cdecl vsprintf_s(char*,size_t,const char*,va_list);
int __cdecl printf(const char*,...);
int __cdecl fprintf(FILE*,const char*,...);
int __cdecl vprintf(const char*,va_list);
int __cdecl vfprintf(FILE*,const char*,va_list);
unsigned char *__cdecl __iob_func(void);

int _fltused;
static struct Sample { int result, error, calls, callback_errno; DWORD low, high; } samples[23];
static unsigned sample;
static int callbacks, callback_errno;
static DWORD buffer[2];
static void __cdecl invalid(const wchar_t *a,const wchar_t *b,const wchar_t *c,unsigned d,uintptr_t e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    ++callbacks; callback_errno = *_errno();
}
#define CHECK(call) do { \
    buffer[0]=0x78787878; buffer[1]=0x78787878; \
    *_errno()=73; callbacks=0; callback_errno=0; \
    samples[sample].result=call; samples[sample].error=*_errno(); \
    samples[sample].calls=callbacks; samples[sample].callback_errno=callback_errno; \
    samples[sample].low=buffer[0]; samples[sample++].high=buffer[1]; \
} while (0)

static int buffer_with_list(int mode, char *out, size_t size, size_t count, const char *format, ...) {
    va_list args;
    va_start(args,format);
    int result;
    switch(mode) {
        case 0: result=vsprintf(out,format,args); break;
        case 1: result=_vsnprintf(out,size,format,args); break;
        case 2: result=vsprintf_s(out,size,format,args); break;
        default: result=_vsnprintf_s(out,size,count,format,args); break;
    }
    va_end(args);
    return result;
}

static int standard_with_list(const char *format, ...) {
    va_list args;
    va_start(args,format);
    const int result=vprintf(format,args);
    va_end(args);
    return result;
}

static int stream_with_list(FILE *stream,const char *format, ...) {
    va_list args;
    va_start(args,format);
    const int result=vfprintf(stream,format,args);
    va_end(args);
    return result;
}
void probe(void) {
    _set_invalid_parameter_handler(invalid);
    char *out = (char *)buffer;
    CHECK(_snprintf(out, 3, "%s", "abcdef"));
    CHECK(_snprintf(out, 3, "%s", "abc"));
    CHECK(_snprintf(out, 4, "%s", "abc"));
    CHECK(_snprintf(out, 0, "%s", "abc"));
    CHECK(_snprintf(NULL, 0, "%s", "abc"));
    CHECK(sprintf_s(out, 3, "%s", "abcdef"));
    CHECK(sprintf_s(out, 3, "%s", "abc"));
    CHECK(sprintf_s(out, 3, "%s", "ab"));
    CHECK(_snprintf_s(out, 4, 2, "%s", "abc"));
    CHECK(_snprintf_s(out, 4, 4, "%s", "abcdef"));
    CHECK(_snprintf_s(out, 4, _TRUNCATE, "%s", "abcdef"));
    CHECK(_snprintf_s(out, 4, 0, "%s", "abc"));
    CHECK(_snprintf_s(NULL, 0, 0, "%s", "abc"));
    CHECK(_snprintf_s(out, 4, 8, "%s", "abc"));
    CHECK(sprintf_s(out, 0, "%s", "abc"));
    CHECK(buffer_with_list(0,out,8,0,"%s:%d","v",-3));
    CHECK(buffer_with_list(1,out,3,0,"%s", "abcdef"));
    CHECK(buffer_with_list(2,out,8,0,"%I64X",0x100000001ULL));
    CHECK(buffer_with_list(3,out,4,_TRUNCATE,"%s","abcdef"));
    CHECK(buffer_with_list(3,out,4,2,"%s","abcdef"));
    CHECK(sprintf_s(out,8,"%s",(char *)0));
    CHECK(buffer_with_list(0,out,8,0,"%d%c",15,0));
    CHECK(buffer_with_list(2,out,8,0,"%*.*f",5,1,1.25));

    FILE *stream=(FILE *)(__iob_func()+32);
    if(freopen("formatted.bin","wb",stream)!=stream)ExitProcess(2);
    if(printf("%s:%d|","x",-5)!=5 || standard_with_list("[%I64u]",4294967297ULL)!=12 ||
       fprintf(stream,"#%04x",10)!=5 || stream_with_list(stream,":%c:",'Z')!=3 ||
       fclose(stream))ExitProcess(3);
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,samples,sizeof(samples),&written,0) ||
       written!=sizeof(samples) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
