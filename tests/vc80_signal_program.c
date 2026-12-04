#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

typedef void (__cdecl *Handler)(int);
typedef Handler (__cdecl *Signal)(int, Handler);
typedef int (__cdecl *Filter)(DWORD, EXCEPTION_POINTERS *);
typedef void (__cdecl *InvalidHandler)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, DWORD);

#define DISPOSITION(value) ((Handler)(DWORD)(value))
#define SIG_DFL DISPOSITION(0)
#define SIG_IGN DISPOSITION(1)
#define SIG_GET DISPOSITION(2)
#define SIG_ERR DISPOSITION(-1)
#define SIG_DIE DISPOSITION(5)
#define SEGV 11
#define ILL 4
#define FPE 8

static Signal set_signal;
static Filter filter;
static int * (__cdecl *get_fpecode)(void);
static EXCEPTION_POINTERS ** (__cdecl *get_context)(void);
static EXCEPTION_RECORD data;
static CONTEXT cpu;
static EXCEPTION_POINTERS context={&data,&cpu}, sentinel;
static DWORD record[160], n;
static volatile DWORD invoked, argument, subcode, saw_context, invalid_calls;
static const DWORD fpe_status[]={
    0xc000008d,0xc000008e,0xc000008f,0xc0000090,0xc0000091,0xc0000092,0xc0000093,
};

__declspec(dllexport) void __cdecl on_invalid(const wchar_t *expression, const wchar_t *function,
        const wchar_t *file, unsigned line, DWORD reserved) {
    if(!expression && !function && !file && !line && !reserved)++invalid_calls;
}

__declspec(dllexport) void __cdecl on_signal(int code) {
    EXCEPTION_POINTERS *active=*get_context();
    ++invoked;
    argument=(DWORD)code;
    saw_context=active==&context && active->ExceptionRecord==&data && active->ContextRecord==&cpu;
}

__declspec(dllexport) void __cdecl on_float(int code,int reason) {
    on_signal(code);
    subcode=(DWORD)reason;
    if(*get_fpecode()!=reason)ExitProcess(99);
}

__declspec(dllexport) DWORD WINAPI worker(void *unused) {
    (void)unused;
    if(set_signal(15,SIG_GET)!=SIG_IGN || set_signal(6,SIG_GET)!=SIG_IGN ||
       set_signal(ILL,SIG_GET)!=SIG_DFL || set_signal(SEGV,SIG_GET)!=SIG_DFL ||
       set_signal(FPE,SIG_GET)!=SIG_DFL || *get_context()!=NULL) return 31;
    if(set_signal(ILL,SIG_IGN)!=SIG_DFL || filter(0xc000001d,0)!=-1) return 32;
    if(set_signal(15,SIG_DFL)!=SIG_IGN) return 33;
    return 34;
}

static FARPROC get(HMODULE module,const char *name) {
    FARPROC value=GetProcAddress(module,name);
    if(!value)ExitProcess(90);
    return value;
}

static int run_filter(DWORD code) {
    data.ExceptionCode=code;
    return filter(code,&context);
}

void __cdecl probe(void) {
    HMODULE runtime=LoadLibraryA("msvcr80.dll");
    int * (__cdecl *get_errno)(void);
    int *old_errno;
    HANDLE file, thread;
    DWORD written, thread_status;
    unsigned i;
    if(!runtime)ExitProcess(91);
    set_signal=(Signal)get(runtime,"signal");
    filter=(Filter)get(runtime,"_XcptFilter");
    get_fpecode=(int * (__cdecl *)(void))get(runtime,"__fpecode");
    get_context=(EXCEPTION_POINTERS ** (__cdecl *)(void))get(runtime,"__pxcptinfoptrs");
    get_errno=(int * (__cdecl *)(void))get(runtime,"_errno");
    old_errno=get_errno();
    ((InvalidHandler (__cdecl *)(InvalidHandler))get(runtime,"_set_invalid_parameter_handler"))(on_invalid);

    record[n++]=*get_fpecode();
    record[n++]=*get_context()==NULL;
    record[n++]=filter(0xc0000005,0);
    record[n++]=filter(0xe06d7363,0);
    record[n++]=filter(0xc0000094,0);
    record[n++]=filter(0xc000008c,0);
    record[n++]=set_signal(SEGV,SIG_GET)==SIG_DFL;
    record[n++]=set_signal(SEGV,SIG_IGN)==SIG_DFL;
    record[n++]=set_signal(SEGV,SIG_GET)==SIG_IGN;
    record[n++]=filter(0xc0000005,0);
    record[n++]=filter(0xc0000005,0);
    record[n++]=set_signal(SEGV,on_signal)==SIG_IGN;
    *get_context()=&sentinel;
    record[n++]=run_filter(0xc0000005);
    record[n++]=invoked;
    record[n++]=argument;
    record[n++]=saw_context;
    record[n++]=*get_context()==&sentinel;
    record[n++]=filter(0xc0000005,0);
    record[n++]=set_signal(SEGV,SIG_DIE)==SIG_DFL;
    record[n++]=filter(0xc0000005,0);
    record[n++]=filter(0xc0000005,0);
    record[n++]=set_signal(ILL,on_signal)==SIG_DFL;
    record[n++]=run_filter(0xc0000096);
    record[n++]=set_signal(ILL,SIG_GET)==on_signal;
    record[n++]=run_filter(0xc000001d);
    record[n++]=set_signal(ILL,SIG_GET)==SIG_DFL;
    record[n++]=filter(0xc0000096,0);
    record[n++]=invoked;
    record[n++]=argument;
    record[n++]=saw_context;

    *get_fpecode()=631;
    for(i=0;i<sizeof(fpe_status)/sizeof(fpe_status[0]);++i) {
        record[n++]=set_signal(FPE,(Handler)on_float)==SIG_DFL;
        record[n++]=run_filter(fpe_status[i]);
        record[n++]=argument;
        record[n++]=subcode;
        record[n++]=saw_context;
        record[n++]=*get_fpecode()==631 && *get_context()==&sentinel;
        record[n++]=filter(0xc000008d,0);
    }
    record[n++]=invoked;
    record[n++]=set_signal(FPE,SIG_IGN)==SIG_DFL;
    record[n++]=filter(0xc0000091,0);
    record[n++]=filter(0xc000008e,0);
    record[n++]=set_signal(FPE,SIG_DFL)==SIG_IGN;
    record[n++]=filter(0xc000008e,0);
    record[n++]=set_signal(15,SIG_IGN)==SIG_DFL;
    record[n++]=set_signal(22,SIG_IGN)==SIG_DFL;
    record[n++]=set_signal(6,SIG_GET)==SIG_IGN;
    record[n++]=set_signal(ILL,on_signal)==SIG_DFL;
    thread=CreateThread(0,0,worker,0,0,0);
    if(!thread || WaitForSingleObject(thread,1000)!=WAIT_OBJECT_0 ||
       !GetExitCodeThread(thread,&thread_status))ExitProcess(92);
    CloseHandle(thread);
    record[n++]=thread_status;
    record[n++]=set_signal(15,SIG_GET)==SIG_DFL;
    record[n++]=set_signal(ILL,SIG_GET)==on_signal;
    record[n++]=set_signal(22,SIG_DFL)==SIG_IGN;

    *old_errno=123;
    record[n++]=set_signal(1,SIG_DFL)==SIG_ERR;
    record[n++]=*old_errno;
    record[n++]=invalid_calls;
    record[n++]=set_signal(99,SIG_DFL)==SIG_ERR;
    record[n++]=*old_errno;
    record[n++]=invalid_calls;
    record[n++]=set_signal(SEGV,DISPOSITION(3))==SIG_ERR;
    record[n++]=invalid_calls;
    record[n++]=set_signal(FPE,DISPOSITION(4))==SIG_ERR;
    record[n++]=invalid_calls;


    record[n++]=set_signal(2,SIG_IGN)==SIG_DFL;
    record[n++]=set_signal(2,SIG_GET)==SIG_IGN;
    record[n++]=set_signal(2,SIG_DFL)==SIG_IGN;
    record[n++]=set_signal(21,on_signal)==SIG_DFL;
    record[n++]=set_signal(21,SIG_GET)==on_signal;
    record[n++]=set_signal(21,SIG_DFL)==on_signal;
    record[n++]=set_signal(FPE,SIG_DIE)==SIG_DFL;
    record[n++]=filter(0xc0000092,0);
    record[n++]=filter(0xc0000092,0);
    record[n++]=filter(0xc0000093,0);
    record[n++]=set_signal(FPE,SIG_DFL)==SIG_DIE;
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,record,n*sizeof(DWORD),&written,0))
        ExitProcess(97);
    CloseHandle(file);
    ExitProcess(0);
}
