#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
__declspec(dllimport) extern const DWORD _FInf;
__declspec(dllimport) extern const DWORD _FSnan;
__declspec(dllimport) unsigned short __cdecl wctype(const char *);
static const char * const names[]={
    "alnum","alpha","blank","cntrl","digit","graph","lower","print",
    "punct","space","upper","xdigit","wide","ALPHA","","alpha "
};
static DWORD results[sizeof(names)/sizeof(names[0])+4];

void __cdecl probe(void) {
    HANDLE file;
    DWORD count;
    unsigned i;
    results[0]=_FInf;
    results[1]=_FSnan;
    results[2]=(uintptr_t)&_FInf!=(uintptr_t)&_FSnan;
    SetLastError(0x7821);
    for(i=0;i<sizeof(names)/sizeof(names[0]);++i)results[3+i]=wctype(names[i]);
    results[3+i]=GetLastError();
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,results,sizeof(results),&count,0) ||
       count!=sizeof(results)) ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
