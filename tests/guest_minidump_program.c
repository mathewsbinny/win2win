#include <windows.h>
#include <dbghelp.h>

static DWORD facts[5];
static const char sentinel[]="KEEP";

static void expect(int ok,DWORD code) {
    if(!ok)ExitProcess(code);
}

void WINAPI probe(void) {
    HANDLE marker,file;
    HANDLE process=GetCurrentProcess();
    const DWORD pid=GetCurrentProcessId();
    const DWORD base=(DWORD)(ULONG_PTR)GetModuleHandleA(0);
    const IMAGE_DOS_HEADER *dos=(const void*)(ULONG_PTR)base;
    const IMAGE_NT_HEADERS32 *pe=(const void*)(ULONG_PTR)(base+dos->e_lfanew);
    volatile DWORD stack_marker[4];
    DWORD written;
    stack_marker[0]=0x153ba965;
    stack_marker[1]=0x54445631;
    stack_marker[2]=0xf9eab3c4;
    stack_marker[3]=0x7dc929de;

    marker=CreateFileA("readonly.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(marker!=INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        expect(!MiniDumpWriteDump(process,pid,GetStdHandle(STD_OUTPUT_HANDLE),MiniDumpNormal,0,0,0) &&
               GetLastError()==HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED),30);
        ExitProcess(0);
    }
    file=CreateFileA("capture.dmp",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(file!=INVALID_HANDLE_VALUE,10);
    marker=CreateFileA("scope.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(marker!=INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        expect(WriteFile(file,sentinel,4,&written,0) && written==4,31);
        expect(!MiniDumpWriteDump(process,pid,file,MiniDumpWithFullMemory,0,0,0) &&
               GetLastError()==HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED),32);
        expect(!MiniDumpWriteDump(process,pid+1,file,MiniDumpNormal,0,0,0) &&
               GetLastError()==HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER),33);
        expect(!MiniDumpWriteDump(GetCurrentThread(),pid,file,MiniDumpNormal,0,0,0) &&
               GetLastError()==HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE),34);
        expect(!MiniDumpWriteDump(process,pid,file,MiniDumpNormal,(void*)1,0,0) &&
               GetLastError()==HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED),35);
        expect(GetFileSize(file,0)==4,36);
        CloseHandle(file);
        ExitProcess(0);
    }

    expect(MiniDumpWriteDump(process,pid,file,MiniDumpNormal,0,0,0),11);
    expect(CloseHandle(file),12);
    facts[0]=base;
    facts[1]=pe->OptionalHeader.SizeOfImage;
    facts[2]=GetCurrentThreadId();
    facts[3]=pid;
    facts[4]=(DWORD)(ULONG_PTR)stack_marker;
    expect(stack_marker[0]==0x153ba965,13);
    file=CreateFileA("facts.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(file!=INVALID_HANDLE_VALUE,14);
    expect(WriteFile(file,facts,sizeof(facts),&written,0) && written==sizeof(facts),15);
    expect(CloseHandle(file),16);
    ExitProcess(0);
}
