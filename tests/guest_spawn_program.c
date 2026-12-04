#include <windows.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

__declspec(dllimport) int __cdecl _spawnv(int,const char*,const char* const*);

static const char* const argument_vector[]={"alias.exe","plain","alpha beta","\"quoted two\"","","x\\y",0};
static DWORD record[8];

static void expect(int ok,DWORD code) {
    if(!ok)ExitProcess(code);
}

void __cdecl probe(void) {
    HANDLE marker,file;
    DWORD bytes;
    marker=CreateFileA("unconfigured.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(marker!=INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        *_errno()=0;
        expect(_spawnv(0,"child.exe",argument_vector)==-1 && *_errno()==2,30);
        ExitProcess(0);
    }
    marker=CreateFileA("mismatched.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(marker!=INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        *_errno()=0;
        expect(_spawnv(0,"child.exe",argument_vector)==-1 && *_errno()==8,33);
        ExitProcess(0);
    }
    marker=CreateFileA("readonly.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(marker!=INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        expect(_spawnv(0,"child.exe",argument_vector)==31,34);
        ExitProcess(0);
    }

    *_errno()=91;
    record[0]=(DWORD)_spawnv(0,"child.exe",argument_vector);
    record[1]=(DWORD)*_errno();
    *_errno()=91;
    record[2]=(DWORD)_spawnv(0,"missing.exe",argument_vector);
    record[3]=(DWORD)*_errno();
    file=CreateFileA("scope.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(file!=INVALID_HANDLE_VALUE) {
        CloseHandle(file);
        expect(_spawnv(1,"child.exe",argument_vector)==-1 && *_errno()==22,31);
        expect(_spawnv(0,"../child.exe",argument_vector)==-1 && *_errno()==2,32);
    }
    file=CreateFileA("parent-results.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(file!=INVALID_HANDLE_VALUE,11);
    expect(WriteFile(file,record,4*sizeof(DWORD),&bytes,0) && bytes==4*sizeof(DWORD),12);
    CloseHandle(file);
    ExitProcess(0);
}
