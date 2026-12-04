#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define _snwprintf ucrt_snwprintf
#define _snwprintf_s ucrt_snwprintf_s
#define _vsnwprintf ucrt_vsnwprintf
#define _vsnwprintf_s ucrt_vsnwprintf_s
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>
#undef _snwprintf
#undef _snwprintf_s
#undef _vsnwprintf
#undef _vsnwprintf_s
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")
int __cdecl _snwprintf(wchar_t*,size_t,const wchar_t*,...);
int __cdecl _snwprintf_s(wchar_t*,size_t,size_t,const wchar_t*,...);
int __cdecl _vsnwprintf(wchar_t*,size_t,const wchar_t*,va_list);
int __cdecl _vsnwprintf_s(wchar_t*,size_t,size_t,const wchar_t*,va_list);

static struct Result { int result, error, callbacks; wchar_t data[40]; } records[16];
static int callbacks;
static unsigned index;
int _fltused;
static void __cdecl invalid(const wchar_t *a,const wchar_t *b,const wchar_t *c,unsigned d,uintptr_t e) {
    (void)a; (void)b; (void)c; (void)d; (void)e;
    ++callbacks;
}
static int format_list(int secure,wchar_t *out,size_t size,size_t count,const wchar_t *format,...) {
    va_list args;
    va_start(args,format);
    const int result=secure?_vsnwprintf_s(out,size,count,format,args):_vsnwprintf(out,size,format,args);
    va_end(args);
    return result;
}
#define RECORD(expr) do { \
    struct Result *record=&records[index++]; \
    wchar_t *out=record->data; \
    for(unsigned i=0;i<40;++i) out[i]=L'~'; \
    *_errno()=73; callbacks=0; \
    record->result=(expr); record->error=*_errno(); record->callbacks=callbacks; \
} while(0)

void probe(void) {
    _set_invalid_parameter_handler(invalid);
    RECORD(format_list(0,out,40,0,L"\x03a9:%s|%S|%c%hc",L"\x20ac","ansi",0x03a9,'A'));
    RECORD(format_list(0,out,40,0,L"%hs|%ls|%ws","n",L"\x00e9",L"\x03a9"));
    RECORD(format_list(0,out,40,0,L"%S|%C","\x80\xe9",0x80));
    RECORD(format_list(0,out,40,0,L"[%*.*s] %.1f",6,2,L"\x03a9\x20acX",1.25));
    RECORD(format_list(0,out,40,0,L"%I64X:%p",0x100000099ULL,(void*)0x123456));
    RECORD(format_list(0,out,40,0,L"%s|%S",(wchar_t*)0,(char*)0));
    RECORD(format_list(0,out,3,0,L"%s",L"abc"));
    RECORD(format_list(0,out,3,0,L"%s",L"abcdef"));
    RECORD(format_list(0,out,4,0,L"%s",L"abc"));
    RECORD(format_list(0,0,0,0,L"%s",L"abc"));
    RECORD(_snwprintf(out,4,L"%s",L"a\x03a9"));
    RECORD(_snwprintf_s(out,4,2,L"%s",L"abcdef"));
    RECORD(format_list(1,out,4,_TRUNCATE,L"%s",L"abcdef"));
    RECORD(format_list(1,out,4,4,L"%s",L"abcdef"));
    RECORD(format_list(0,out,40,0,L"%.1s",L"\xd83d\xde00"));
    RECORD(format_list(0,out,40,0,L"%c%s",0,L"X"));
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,records,sizeof(records),&written,0) ||
       written!=sizeof(records) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
