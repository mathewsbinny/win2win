#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static DWORD values[40], used;
__declspec(noinline) static void record(DWORD value) {values[used++]=value;}

struct Marker {
    DWORD value;
    Marker(DWORD value): value(value) {}
    ~Marker() {record(value);}
};

__declspec(noinline) static void inner(DWORD mode) {
    Marker first(0x11);
    Marker second(0x12);
    if (mode==1) throw 47;
    throw 62u;
}


#define RECORD_FRAME_STATE() do { \
    __asm { mov eax, dword ptr [ebp-4] } \
    __asm { mov last_state, eax } \
    record(last_state); \
} while (0)
static DWORD last_state;
__declspec(noinline) static void outer(DWORD mode) {
    try {
        Marker block(0x13);
        inner(mode);
        record(99);
    } catch (int value) {
        record(0x21);
        RECORD_FRAME_STATE();
        record(value);
    } catch (...) {
        record(0x22);
        RECORD_FRAME_STATE();
    }
    record(0x23);
    RECORD_FRAME_STATE();
}


extern "C" {
    FARPROC vc80_throw;
    FARPROC vc80_frame;
    FARPROC vc80_free;
}
extern "C" void __cdecl free(void* p) {
    if(!vc80_free)ExitProcess(96);
    ((void (__cdecl *)(void*))vc80_free)(p);
}
extern "C" void __cdecl probe() {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    HMODULE runtime=LoadLibraryA("msvcr80.dll");
    if(!runtime)ExitProcess(94);
    vc80_throw=GetProcAddress(runtime,"_CxxThrowException");
    vc80_frame=GetProcAddress(runtime,"__CxxFrameHandler3");
    vc80_free=GetProcAddress(runtime,"free");
    if(!vc80_throw || !vc80_frame)ExitProcess(95);
    outer(1);
    outer(2);
    DWORD written;
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if (file==INVALID_HANDLE_VALUE || !WriteFile(file,values,used*sizeof(DWORD),&written,NULL))
        ExitProcess(98);
    CloseHandle(file);
    ExitProcess(0);
}
