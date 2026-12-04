#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static DWORD record[96], used;
static LONG disposition;
static DWORD target;
static DWORD cookie_checks;
static void observe(DWORD value){record[used++]=value;}

unsigned int __security_cookie=0x72a1346d;
void __fastcall __security_check_cookie(unsigned int cookie) {
    if(cookie!=__security_cookie)ExitProcess(81);
    ++cookie_checks;
}


typedef void (__fastcall *CookieCheck)(unsigned);
__declspec(dllimport) int __cdecl _except_handler4_common(unsigned* cookie, CookieCheck check,
     EXCEPTION_RECORD* exception, void* frame, CONTEXT* context, void* dispatcher);
int __cdecl _except_handler4(EXCEPTION_RECORD* exception,void* frame,CONTEXT* context,void* dispatcher) {
    return _except_handler4_common(&__security_cookie,__security_check_cookie,exception,frame,context,dispatcher);
}
static LONG inspect(EXCEPTION_POINTERS* pointers,DWORD marker) {
    EXCEPTION_RECORD* exception=pointers->ExceptionRecord;
    CONTEXT* context=pointers->ContextRecord;
    observe(marker);
    observe(exception->ExceptionCode);
    observe(exception->ExceptionFlags);
    observe(exception->ExceptionRecord==NULL);
    observe(exception->NumberParameters);
    observe(exception->NumberParameters?exception->ExceptionInformation[0]:0);
    observe((context->ContextFlags&CONTEXT_FULL)==CONTEXT_FULL);
    observe(context->Eip && context->Esp && context->Ebp && context->SegFs);
    observe((ULONG_PTR)exception->ExceptionAddress==context->Eip);
    if(disposition==0 || target!=marker)return EXCEPTION_CONTINUE_SEARCH;
    return disposition;
}


static __declspec(noinline) void mark_buffer(volatile char* buffer,DWORD size,char marker) {
    for (DWORD index=0;index<size;++index)buffer[index]=marker;
}
static __declspec(noinline) void inner(void) {
    volatile char guard[32];
    static const ULONG_PTR args[]={0xF6};
    mark_buffer(guard,sizeof(guard),0x34);
    __try {
        __try {
            RaiseException(0xE1234567,0,1,args);
            observe(0xa1);
        } __finally {
            observe(AbnormalTermination()?0xf2:0xf1);
        }
    } __except(inspect(GetExceptionInformation(),(DWORD)guard[0])) {
        observe(0xc1);
        observe(GetExceptionCode());
    }
    observe(0xa2);
}

static __declspec(noinline) void outer(void) {
    volatile char guard[24];
    mark_buffer(guard,sizeof(guard),0x43);
    __try {
        inner();
        observe(0xa3);
    } __except(inspect(GetExceptionInformation(),(DWORD)guard[0])) {
        observe(0xc2);
        observe(GetExceptionCode());
    }
    observe(0xa4);
}

void __cdecl probe(void) {
    HANDLE file;
    DWORD written;
    target=0x43;
    disposition=EXCEPTION_CONTINUE_EXECUTION;
    outer();
    observe(0xe1);
    disposition=EXCEPTION_EXECUTE_HANDLER;
    target=0x34;
    outer();
    observe(0xe2);
    target=0x43;
    outer();
    observe(0xe3);
    observe(cookie_checks);
    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,record,used*sizeof(record[0]),&written,NULL) ||
       written!=used*sizeof(record[0]))ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
