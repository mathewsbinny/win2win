#define WIN32_LEAN_AND_MEAN
#include <windows.h>
unsigned long __readfsdword(unsigned long);
#pragma intrinsic(__readfsdword)

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static DWORD record[48], used;
static volatile DWORD reached;
static BOOL scope_checks;

unsigned int __security_cookie=0x72a1346d;
void __fastcall __security_check_cookie(unsigned int cookie) {
    if(cookie!=__security_cookie)ExitProcess(10);
}

typedef void (__fastcall *CookieCheck)(unsigned);
__declspec(dllimport) int __cdecl _except_handler4_common(unsigned*,CookieCheck,EXCEPTION_RECORD*,void*,CONTEXT*,void*);
__declspec(dllimport) int __cdecl _resetstkoflw(void);

int __cdecl _except_handler4(EXCEPTION_RECORD* exception,void* frame,CONTEXT* context,void* dispatcher) {
    return _except_handler4_common(&__security_cookie,__security_check_cookie,exception,frame,context,dispatcher);
}

static void observe(DWORD value) {
    record[used++]=value;
}

static BOOL guard_present(void) {
    char stack;
    MEMORY_BASIC_INFORMATION information;
    DWORD next, end;
    if(!VirtualQuery(&stack,&information,sizeof(information)))ExitProcess(11);
    next=(DWORD)(ULONG_PTR)information.AllocationBase;
    end=__readfsdword(4);
    while(next<end) {
        if(!VirtualQuery((void*)(ULONG_PTR)next,&information,sizeof(information)))ExitProcess(12);
        if(information.Protect&PAGE_GUARD)return TRUE;
        if(!information.RegionSize)ExitProcess(13);
        next=(DWORD)(ULONG_PTR)information.BaseAddress+information.RegionSize;
    }
    return FALSE;
}

static __declspec(noinline) DWORD descend(DWORD depth) {
    volatile BYTE page[1024];
    page[0]=(BYTE)depth;
    page[1023]=(BYTE)(depth+1);
    ++reached;
    if(depth<8192)return descend(depth+1)+page[0]+page[1023];
    return page[0];
}

static LONG inspect(EXCEPTION_POINTERS *pointers) {
    EXCEPTION_RECORD* exception=pointers->ExceptionRecord;
    CONTEXT* context=pointers->ContextRecord;
    if(exception->ExceptionCode!=EXCEPTION_STACK_OVERFLOW)return EXCEPTION_CONTINUE_SEARCH;
    observe(exception->ExceptionCode);
    observe(exception->ExceptionFlags);
    observe(exception->NumberParameters);
    observe(exception->NumberParameters>0?exception->ExceptionInformation[0]:0);
    observe(exception->NumberParameters>1 && exception->ExceptionInformation[1]!=0);
    observe((ULONG_PTR)exception->ExceptionAddress==context->Eip);
    observe((context->ContextFlags&CONTEXT_FULL)==CONTEXT_FULL);
    // The same PE runs on both sides. This offset identifies the exact
    // faulting instruction without comparing host-specific stack addresses.
    observe(context->Eip-(DWORD)(ULONG_PTR)descend);
    if(scope_checks)observe(_resetstkoflw()==0);
    return EXCEPTION_EXECUTE_HANDLER;
}

static __declspec(noinline) void overflow(void) {
    reached=0;
    __try {
        (void)descend(0);
        ExitProcess(14);
    } __except(inspect(GetExceptionInformation())) {
        observe(GetExceptionCode());
        observe(reached>0);
        observe(guard_present());
        observe(_resetstkoflw()!=0);
        observe(guard_present());
    }
}

static DWORD WINAPI record_overflows(void* unused) {
    (void)unused;
    observe(guard_present());
    overflow();
    overflow();
    return 0;
}

void __cdecl probe(void) {
    HANDLE file;
    DWORD count;
    file=CreateFileA("scope.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    scope_checks=file!=INVALID_HANDLE_VALUE;
    if(scope_checks)CloseHandle(file);
    file=CreateFileA("worker.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(file==INVALID_HANDLE_VALUE) {
        record_overflows(NULL);
    } else {
        HANDLE worker;
        CloseHandle(file);
        worker=CreateThread(NULL,0,record_overflows,NULL,0,NULL);
        if(!worker || WaitForSingleObject(worker,INFINITE)!=WAIT_OBJECT_0)ExitProcess(16);
        CloseHandle(worker);
    }
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,record,used*sizeof(record[0]),&count,0) ||
       count!=used*sizeof(record[0]))ExitProcess(15);
    CloseHandle(file);
    ExitProcess(0);
}
