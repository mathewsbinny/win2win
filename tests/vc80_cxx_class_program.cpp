#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

extern "C" {
    FARPROC vc80_throw;
    FARPROC vc80_frame;
    FARPROC vc80_free;
    const void* thrown_object;
}
extern "C" void __cdecl free(void* address) {
    if (!vc80_free) ExitProcess(96);
    ((void (__cdecl *)(void*))vc80_free)(address);
}

static DWORD records[48], used;
static __declspec(noinline) void observe(DWORD value) {
    records[used++]=value;
}

struct Tracked {
    DWORD id;
    __declspec(noinline) Tracked(DWORD value): id(value) { observe(0x100+id); }
    __declspec(noinline) Tracked(const Tracked& original): id(original.id+1) { observe(0x200+id); }
    __declspec(noinline) ~Tracked() { observe(0x300+id); }
};

struct Left {
    DWORD left;
};

struct Right {
    DWORD right;
};

struct Derived : Left, Right {
    __declspec(noinline) Derived(DWORD value) {
        left=0xB0;
        right=value;
        observe(0x500+right);
    }
    __declspec(noinline) Derived(const Derived& original) {
        left=original.left;
        right=original.right+1;
        observe(0x600+right);
    }
    __declspec(noinline) ~Derived() { observe(0x700+right); }
};

static __declspec(noinline) void throw_named(DWORD value) {
    Tracked named(value);
    throw named;
}

static __declspec(noinline) void catch_value() {
    try {
        throw_named(7);
    } catch (Tracked value) {
        observe(0x400+value.id);
        observe(&value!=thrown_object);
    }
    observe(0x50);
}

static __declspec(noinline) void catch_reference() {
    try {
        throw_named(12);
    } catch (const Tracked& value) {
        observe(0x400+value.id);
        observe(&value==thrown_object);
    }
    observe(0x51);
}

static __declspec(noinline) void throw_base() {
    Derived named(0x20);
    throw named;
}

static __declspec(noinline) void catch_base() {
    try {
        throw_base();
    } catch (const Right& value) {
        observe(0x800+value.right);
        observe((DWORD)&value-(DWORD)thrown_object);
    }
    observe(0x52);
}

extern "C" void __cdecl probe() {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    HMODULE runtime=LoadLibraryA("msvcr80.dll");
    if(!runtime)ExitProcess(94);
    vc80_throw=GetProcAddress(runtime,"_CxxThrowException");
    vc80_frame=GetProcAddress(runtime,"__CxxFrameHandler3");
    vc80_free=GetProcAddress(runtime,"free");
    if(!vc80_throw || !vc80_frame || !vc80_free)ExitProcess(95);

    catch_value();
    catch_reference();
    catch_base();
    DWORD written;
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if (file==INVALID_HANDLE_VALUE || !WriteFile(file,records,used*sizeof(DWORD),&written,NULL))
        ExitProcess(98);
    CloseHandle(file);
    ExitProcess(0);
}
