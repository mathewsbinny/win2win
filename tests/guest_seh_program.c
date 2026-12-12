#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static DWORD record[64], used;
static DWORD mode;
static DWORD main_thread_id;
static DWORD inner_context[10];

static BOOL same_context(const CONTEXT* context,BOOL save) {
    DWORD registers[]={context->Eax,context->Ecx,context->Edx,context->Ebx,
        context->Esp,context->Ebp,context->Esi,context->Edi,context->Eip,context->EFlags};
    unsigned i;
    BOOL identical=TRUE;
    for(i=0;i<sizeof(registers)/sizeof(registers[0]);++i) {
        if(save)inner_context[i]=registers[i];
        else if(inner_context[i]!=registers[i])identical=FALSE;
    }
    return identical;
}
static void observe(DWORD value){record[used++]=value;}

static LONG filter(EXCEPTION_POINTERS* pointers,DWORD marker) {
    EXCEPTION_RECORD* exception=pointers->ExceptionRecord;
    CONTEXT* context=pointers->ContextRecord;
    observe(marker);
    observe(exception->ExceptionCode);
    observe(exception->ExceptionFlags);
    observe(exception->ExceptionRecord==NULL);
    observe(exception->NumberParameters);
    observe(exception->NumberParameters?exception->ExceptionInformation[0]:0);
    observe(exception->NumberParameters?exception->ExceptionInformation[exception->NumberParameters-1]:0);
    observe((context->ContextFlags&CONTEXT_FULL)==CONTEXT_FULL);
    observe(context->Eip && context->Esp && context->Ebp && context->SegFs);
    observe((ULONG_PTR)exception->ExceptionAddress==context->Eip);
    if(mode==2)return EXCEPTION_EXECUTE_HANDLER;
    if(mode==3)context->Eip^=1;
    if(exception->ExceptionCode==0xe1234567 && !mode) {
        const BOOL inner=marker==0x1234;
        observe(same_context(context,inner));
        if(inner)return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

static __declspec(noinline) void inner(void) {
    volatile DWORD marker=0x1234;
    static const ULONG_PTR args[]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    __try {
        __try {
            RaiseException(0xf1234567,mode==1?EXCEPTION_NONCONTINUABLE:2,16,args);
            observe(0xa1);
            RaiseException(0xe1112223,0,4,NULL);
            observe(0xa2);
        } __finally {
            observe(AbnormalTermination()?0xf2:0xf1);
        }
    } __except(filter(GetExceptionInformation(),marker)) {
        observe(0xc1);
        observe(GetExceptionCode());
    }
}

static DWORD WINAPI worker(void* argument) {
    static const ULONG_PTR value[]={0x77};
    __try {
        RaiseException(0xe2223334,0,1,value);
        observe(0xd0);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        observe(0xd1);
        observe(GetExceptionCode());
        observe(GetCurrentThreadId()!=main_thread_id);
    }
    return argument==(void*)0x55?73:99;
}

void __cdecl probe(void) {
    volatile DWORD outer_marker=0x4321;
    DWORD written;
    HANDLE file;
    if(GetFileAttributesA("noncontinuable")!=INVALID_FILE_ATTRIBUTES)mode=1;
    if(GetFileAttributesA("execute-handler")!=INVALID_FILE_ATTRIBUTES)mode=2;
    if(GetFileAttributesA("modified-context")!=INVALID_FILE_ATTRIBUTES)mode=3;
    __try {
        inner();
        observe(0xa3);
    } __except(filter(GetExceptionInformation(),outer_marker)) {
        observe(0xc2);
        observe(GetExceptionCode());
    }
    main_thread_id=GetCurrentThreadId();
    {
        DWORD thread_id=0,status=0;
        HANDLE thread=CreateThread(NULL,0,worker,(void*)0x55,0,&thread_id);
        if(!thread || WaitForSingleObject(thread,INFINITE)!=WAIT_OBJECT_0 ||
           !GetExitCodeThread(thread,&status) || !CloseHandle(thread))ExitProcess(8);
        observe(status);
    }
    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,record,used*sizeof(record[0]),&written,NULL) ||
       written!=used*sizeof(record[0]))ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
