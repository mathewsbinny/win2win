#define _IMAGEHLP_SOURCE_
#include <windows.h>
#include <dbghelp.h>

typedef struct Enumeration {
    ULONG base;
    DWORD size, calls, matches;
    BOOL stop;
} Enumeration;

static Enumeration legacy, wide, early;
static DWORD observations[64], used;

static void expect(int ok,DWORD step) {
    if(!ok)ExitProcess(step);
}

static void push(DWORD value) {
    observations[used++]=value;
}

static BOOL CALLBACK enumerate_legacy(PCSTR name,ULONG base,ULONG size,void *opaque) {
    Enumeration *record=opaque;
    ++record->calls;
    if(base==record->base && name && *name && size) {
        ++record->matches;
        record->size=size;
    }
    return !record->stop;
}

static BOOL CALLBACK enumerate_wide(PCSTR name,DWORD64 base,ULONG size,void *opaque) {
    if(base>0xffffffffULL)return FALSE;
    return enumerate_legacy(name,(ULONG)base,size,opaque);
}

__declspec(noinline) static DWORD frame_function(DWORD arg) {
    volatile DWORD local[3];
    local[0]=arg;
#ifdef ALTERNATE_FIXTURE
    local[1]=arg+2;
#else
    local[1]=arg+1;
#endif
    local[2]=local[0]+local[1];
    return local[2];
}

void WINAPI probe(void) {
    HANDLE self=GetCurrentProcess();
    DWORD base=(DWORD)(ULONG_PTR)GetModuleHandleA(0), bytes;
    DWORD64 pc=(DWORD64)(ULONG_PTR)frame_function+1;
    DWORD64 sample;
    FPO_DATA *frame, *second;
    BOOL success;
    HANDLE output;

    legacy.base=wide.base=early.base=base;
    early.stop=TRUE;
    SetLastError(0x1234);
    success=EnumerateLoadedModules(self,enumerate_legacy,&legacy);
    push(success);push(GetLastError());push(legacy.matches);push(legacy.size);
    expect(success && legacy.matches==1,10);
    success=EnumerateLoadedModules64(self,enumerate_wide,&wide);
    push(success);push(wide.matches);push(wide.size);
    expect(success && wide.matches==1 && wide.size==legacy.size,11);
    success=EnumerateLoadedModules(self,enumerate_legacy,&early);
    push(success);push(early.calls);
    expect(success && early.calls==1,12);

    SetLastError(0x1234);
    sample=SymGetModuleBase64(self,pc);
    push(sample==0);push(GetLastError());
    SetLastError(0x1234);
    frame=SymFunctionTableAccess64(self,pc);
    push(frame==0);push(GetLastError());

    SetLastError(0x1234);
    success=SymInitialize(self,".",FALSE);
    push(success);push(GetLastError());
    expect(success,13);
    SetLastError(0x1234);
    sample=SymGetModuleBase64(self,pc);
    push(sample==0);push(GetLastError());
    success=SymInitialize(self,".",TRUE);
    push(success);push(GetLastError());
    expect(!success,14);
    success=SymCleanup(self);
    push(success);push(GetLastError());
    success=SymCleanup(self);
    push(success);push(GetLastError());
    success=SymInitialize(self,".",TRUE);
    push(success);push(GetLastError());
    expect(success,15);

    SetLastError(0x1357);
    sample=SymGetModuleBase64(self,pc);
    push(sample==base);push(GetLastError());
    SetLastError(0x1357);
    sample=SymGetModuleBase64(self,pc|0x100000000ULL);
    push(sample==0);push(GetLastError());
    frame=SymFunctionTableAccess64(self,pc|0x100000000ULL);
    push(frame==0);push(GetLastError());

    output=CreateFileA("scope.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(output!=INVALID_HANDLE_VALUE) {
        CloseHandle(output);
        expect(legacy.calls==1 && wide.calls==1,30);
        legacy.calls=0;
        expect(!EnumerateLoadedModules(GetCurrentThread(),enumerate_legacy,&legacy) &&
               GetLastError()==ERROR_INVALID_HANDLE && !legacy.calls,31);
        expect(!SymGetModuleBase64(self,(DWORD64)(ULONG_PTR)GetModuleHandleA("kernel32.dll")),32);
        expect(!SymFunctionTableAccess64(self,pc) && GetLastError()==ERROR_INVALID_ADDRESS,33);
        expect(SymCleanup(self),34);
        ExitProcess(0);
    }

    SetLastError(0x1357);
    frame=SymFunctionTableAccess64(self,pc);
    push(frame!=0);push(GetLastError());
    expect(frame!=0,16);
    push(frame->ulOffStart);push(frame->cbProcSize);
    push(frame->cdwLocals);push(frame->cdwParams);
    push(frame->cbProlog);push(frame->cbRegs);push(frame->cbFrame);
    expect(frame->ulOffStart==(DWORD)(pc-base-1) && frame_function(16)==33,17);
    second=SymFunctionTableAccess64(self,pc+1);
    expect(second!=0,18);
    push(second->ulOffStart==frame->ulOffStart);
    expect(SymCleanup(self),19);

    output=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(output!=INVALID_HANDLE_VALUE,20);
    expect(WriteFile(output,observations,used*sizeof(DWORD),&bytes,0),21);
    CloseHandle(output);
    ExitProcess(0);
}
