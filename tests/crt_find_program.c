
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdlib.h>
#include <io.h>
#include <errno.h>
#include <string.h>
#include <stddef.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

typedef char check_layout[(sizeof(struct _finddata32_t)==280 && offsetof(struct _finddata32_t,name)==20)?1:-1];
static struct Row { int status, error, callbacks; struct _finddata32_t data; } rows[40];
static unsigned used;
static int callbacks;
static struct _finddata32_t current;
static const FILETIME early = {0xecb70000,0x019db03e};
static const FILETIME normal = {0x3ed94080,0x01d6dfd1};
static const FILETIME late = {0x94b50000,0x01ec9a90};
static const FILETIME wrapped = {0xd53e8000,0x01e9fd1e};

static void __cdecl invalid(const wchar_t* a,const wchar_t* b,const wchar_t* c,unsigned d,uintptr_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;++callbacks;
}
static void reset(void) {
    memset(&current,0xa5,sizeof(current));
    *_errno()=73;
    callbacks=0;
}
static void record(int status,int ignore_times) {
    struct Row* row=&rows[used++];
    row->status=status;
    row->error=*_errno();
    row->callbacks=callbacks;
    row->data=current;
    if(ignore_times) row->data.time_create=row->data.time_access=row->data.time_write=0;
}
static void make_file(const wchar_t* name,const char* ansi,DWORD size,const FILETIME* time,DWORD attributes) {
    SetFileAttributesA(ansi,FILE_ATTRIBUTE_NORMAL);
    HANDLE file=CreateFileW(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    static const char contents[]="abcdef";
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,contents,size,&written,NULL) || written!=size ||
       !SetFileTime(file,time,time,time) || !CloseHandle(file) ||
       !SetFileAttributesA(ansi,attributes))ExitProcess(10);
}
static void forget_file(const wchar_t* name,const char* ansi) {
    if(!SetFileAttributesA(ansi,FILE_ATTRIBUTE_NORMAL) || !DeleteFileW(name))ExitProcess(11);
}
void probe(void) {
    _set_invalid_parameter_handler(invalid);
    if(!CreateDirectoryA("search",NULL) && GetLastError()!=ERROR_ALREADY_EXISTS)ExitProcess(12);
    if(!CreateDirectoryA("search\\sub",NULL) && GetLastError()!=ERROR_ALREADY_EXISTS)ExitProcess(13);
    make_file(L"search\\beta.dat","search\\beta.dat",2,&normal,FILE_ATTRIBUTE_HIDDEN);
    make_file(L"search\\Alpha.DAT","search\\Alpha.DAT",4,&early,FILE_ATTRIBUTE_READONLY|FILE_ATTRIBUTE_ARCHIVE);
    make_file(L"search\\Caf\x00e9.dat","search\\Caf\xe9.dat",6,&late,FILE_ATTRIBUTE_NORMAL);
    make_file(L"search\\ignored.txt","search\\ignored.txt",3,&normal,FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    make_file(L"search\\wrapped.dat","search\\wrapped.dat",1,&wrapped,FILE_ATTRIBUTE_NORMAL);

    reset();
    intptr_t handle=_findfirst32("search\\*.dat",&current);
    record(handle==-1?-1:0,0);
    if(handle==-1)ExitProcess(14);
    reset();
    record(_findnext32(handle,NULL),0);
    for(unsigned i=0;i<5;++i) {
        reset();
        record(_findnext32(handle,&current),0);
    }
    reset();record(_findclose(handle),0);
    reset();record(_findnext32(-1,&current),0);
    reset();record(_findclose(-1),0);
    reset();record(_findfirst32(NULL,&current)==-1?-1:0,0);
    reset();record(_findfirst32("search\\*.dat",NULL)==-1?-1:0,0);
    reset();record(_findfirst32("",&current)==-1?-1:0,0);
    reset();record(_findfirst32("search\\*.missing",&current)==-1?-1:0,0);
    reset();record(_findfirst32("absent\\*.dat",&current)==-1?-1:0,0);
    reset();record(_findfirst32("search\\",&current)==-1?-1:0,0);
    static char too_long[300];
    memset(too_long,'x',sizeof(too_long)-1);
    reset();record(_findfirst32(too_long,&current)==-1?-1:0,0);

    reset();handle=_findfirst32("search\\sub",&current);record(handle==-1?-1:0,1);
    if(handle==-1 || _findclose(handle))ExitProcess(15);

    reset();handle=_findfirst32("search\\*.txt",&current);record(handle==-1?-1:0,0);
    if(handle==-1 || _findclose(handle))ExitProcess(16);

    reset();handle=_findfirst32("search\\wrapped.dat",&current);record(handle==-1?-1:0,0);
    if(handle==-1 || _findclose(handle))ExitProcess(19);

    forget_file(L"search\\beta.dat","search\\beta.dat");
    forget_file(L"search\\Alpha.DAT","search\\Alpha.DAT");
    forget_file(L"search\\Caf\x00e9.dat","search\\Caf\xe9.dat");
    forget_file(L"search\\ignored.txt","search\\ignored.txt");
    forget_file(L"search\\wrapped.dat","search\\wrapped.dat");
    if(!RemoveDirectoryA("search\\sub") || !RemoveDirectoryA("search"))ExitProcess(17);
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,rows,used*sizeof(rows[0]),&written,NULL) ||
       written!=used*sizeof(rows[0]) || !CloseHandle(file))ExitProcess(18);
    ExitProcess(0);
}
