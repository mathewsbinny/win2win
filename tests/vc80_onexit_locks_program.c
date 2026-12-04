#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
typedef int (__cdecl *Callback)(void);
typedef Callback (__cdecl *DllOnExit)(Callback, Callback **, Callback **);
typedef void (__cdecl *CrtLock)(int);
static CrtLock lock, unlock;
static HANDLE waiting, acquired, independent;
static volatile DWORD callbacks;
static DWORD record[31], n;

__declspec(dllexport) int __cdecl first_callback(void){callbacks=callbacks*10+1;return 1;}
__declspec(dllexport) int __cdecl second_callback(void){callbacks=callbacks*10+2;return 2;}
__declspec(dllexport) int __cdecl third_callback(void){callbacks=callbacks*10+3;return 3;}

__declspec(dllexport) DWORD WINAPI worker(void *unused) {
    (void)unused;
    lock(10);
    SetEvent(independent);
    unlock(10);
    SetEvent(waiting);
    lock(9);
    SetEvent(acquired);
    unlock(9);
    return 27;
}



static DllOnExit register_callback;
static Callback *dll_begin, *dll_end;

__declspec(dllexport) DWORD WINAPI dll_worker(void *unused) {
    (void)unused;
    SetEvent(waiting);
    if(register_callback(second_callback,&dll_begin,&dll_end)!=second_callback)return 98;
    SetEvent(acquired);
    return 28;
}

/* The VC80 debugger hook leaves EAX and cdecl stack cleanup to its caller. */
static __declspec(naked) DWORD call_hook(CrtLock hook,int reason) {
    __asm mov ecx,[esp+4]
    __asm push dword ptr [esp+8]
    __asm mov eax,12345678h
    __asm call ecx
    __asm add esp,4
    __asm ret
}
static FARPROC get(HMODULE module,const char *name) {
    FARPROC value=GetProcAddress(module,name);
    if(!value)ExitProcess(90);
    return value;
}

void __cdecl probe(void) {
    HMODULE runtime;
    CrtLock debugger_hook;
    void * (__cdecl *allocate)(DWORD);
    void (__cdecl *release)(void*);
    Callback *begin=0, *end=0;
    HANDLE thread,file;
    DWORD status,written;
    runtime=LoadLibraryA("msvcr80.dll");
    if(!runtime)ExitProcess(91);
    register_callback=(DllOnExit)get(runtime,"__dllonexit");
    allocate=(void * (__cdecl*)(DWORD))get(runtime,"malloc");
    release=(void (__cdecl*)(void*))get(runtime,"free");
    lock=(CrtLock)get(runtime,"_lock");
    unlock=(CrtLock)get(runtime,"_unlock");
    debugger_hook=(CrtLock)get(runtime,"_crt_debugger_hook");

    begin=(Callback*)allocate(4);
    if(!begin)ExitProcess(92);
    end=begin;
    record[n++]=register_callback(first_callback,&begin,&end)==first_callback;
    record[n++]=(DWORD)(end-begin);
    record[n++]=begin[0]==first_callback;
    record[n++]=register_callback(second_callback,&begin,&end)==second_callback;
    record[n++]=(DWORD)(end-begin);
    record[n++]=begin[0]==first_callback && begin[1]==second_callback;
    record[n++]=register_callback(NULL,&begin,&end)==NULL;
    record[n++]=(DWORD)(end-begin);
    record[n++]=begin[2]==NULL;
    record[n++]=register_callback(third_callback,&begin,&end)==third_callback;
    record[n++]=(DWORD)(end-begin);
    record[n++]=callbacks;
    while(end!=begin) {
        Callback entry=*--end;
        if(entry)entry();
    }
    record[n++]=callbacks;
    release(begin);

    waiting=CreateEventA(0,TRUE,FALSE,0);
    acquired=CreateEventA(0,TRUE,FALSE,0);
    independent=CreateEventA(0,TRUE,FALSE,0);
    if(!waiting || !acquired || !independent)ExitProcess(93);
    lock(9);
    lock(9);
    thread=CreateThread(0,0,worker,0,0,0);
    if(!thread)ExitProcess(94);
    record[n++]=WaitForSingleObject(independent,1000);
    record[n++]=WaitForSingleObject(waiting,1000);
    record[n++]=WaitForSingleObject(acquired,20);
    unlock(9);
    record[n++]=WaitForSingleObject(acquired,20);
    unlock(9);
    record[n++]=WaitForSingleObject(acquired,1000);
    if(WaitForSingleObject(thread,1000)!=WAIT_OBJECT_0 || !GetExitCodeThread(thread,&status))ExitProcess(95);
    record[n++]=status;
    CloseHandle(thread);

    dll_begin=(Callback*)allocate(4);
    if(!dll_begin)ExitProcess(99);
    dll_end=dll_begin;
    ResetEvent(waiting);
    ResetEvent(acquired);
    lock(8);
    record[n++]=register_callback(first_callback,&dll_begin,&dll_end)==first_callback;
    thread=CreateThread(0,0,dll_worker,0,0,0);
    if(!thread)ExitProcess(100);
    record[n++]=WaitForSingleObject(waiting,1000);
    record[n++]=WaitForSingleObject(acquired,20);
    record[n++]=(DWORD)(dll_end-dll_begin);
    unlock(8);
    record[n++]=WaitForSingleObject(acquired,1000);
    if(WaitForSingleObject(thread,1000)!=WAIT_OBJECT_0 || !GetExitCodeThread(thread,&status))ExitProcess(101);
    record[n++]=status;
    record[n++]=(DWORD)(dll_end-dll_begin);
    record[n++]=dll_begin[0]==first_callback && dll_begin[1]==second_callback;
    release(dll_begin);
    CloseHandle(thread);
    lock(35);
    unlock(35);
    CloseHandle(waiting);
    CloseHandle(acquired);
    CloseHandle(independent);

    SetLastError(81);
    record[n++]=call_hook(debugger_hook,0)==0x12345678;
    record[n++]=call_hook(debugger_hook,1)==0x12345678;
    record[n++]=call_hook(debugger_hook,-1)==0x12345678;
    record[n++]=GetLastError();
    if(n!=sizeof(record)/sizeof(record[0]))ExitProcess(96);
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,record,sizeof(record),&written,0))
        ExitProcess(97);
    CloseHandle(file);
    ExitProcess(0);
}
