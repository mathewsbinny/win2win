#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

typedef char stat_layout[(sizeof(struct _stat32)==36 && offsetof(struct _stat32,st_rdev)==16 &&
                          offsetof(struct _stat32,st_size)==20 && offsetof(struct _stat32,st_ctime)==32)?1:-1];
static struct Row { int status, error, callbacks; unsigned char data[36]; } rows[24];
static struct _stat32 current;
static unsigned used;
static int callbacks;
static const FILETIME early = {0xecb70000,0x019db03e};
static const FILETIME normal = {0x3ed94080,0x01d6dfd1};
static const FILETIME late = {0x94b50000,0x01ec9a90};
static const FILETIME documented_limit = {0xb5e62980,0x01e9fd03};
static const FILETIME signed_limit = {0xd4a5e980,0x01e9fd1e};
static const FILETIME overflow = {0xd53e8000,0x01e9fd1e};

static void __cdecl invalid(const wchar_t* a,const wchar_t* b,const wchar_t* c,unsigned d,uintptr_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;++callbacks;
}
static void reset(void) {
    memset(&current,0xa5,sizeof(current));
    *_errno()=73;
    callbacks=0;
}
static void record(int result) {
    struct Row* row=&rows[used++];
    row->status=result;
    row->error=*_errno();
    row->callbacks=callbacks;
    memcpy(row->data,&current,sizeof(current));
}
static void make_file(const wchar_t* name,const FILETIME* time,DWORD size) {
    HANDLE file=CreateFileW(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    static const char contents[]="abcdef";
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,contents,size,&written,NULL) || written!=size ||
       !SetFileTime(file,time,time,time) || !CloseHandle(file))ExitProcess(10);
}

void probe(void) {
    _set_invalid_parameter_handler(invalid);
    if(!CreateDirectoryA("stat-test",NULL) && GetLastError()!=ERROR_ALREADY_EXISTS)ExitProcess(11);
    SetFileAttributesA("stat-test\\run.ExE",FILE_ATTRIBUTE_NORMAL);
    make_file(L"stat-test\\run.ExE",&normal,5);
    make_file(L"stat-test\\early.txt",&early,4);
    make_file(L"stat-test\\late.txt",&late,3);
    make_file(L"stat-test\\\x03a9.bin",&normal,6);
    make_file(L"stat-test\\Caf\x00e9.txt",&normal,2);
    if(!SetFileAttributesA("stat-test\\run.ExE",FILE_ATTRIBUTE_READONLY))ExitProcess(12);

    reset();record(_stat32("stat-test\\run.ExE",&current));
    reset();record(_wstat32(L"stat-test\\run.ExE",&current));
    reset();record(_stat32("stat-test/early.txt",&current));
    reset();record(_wstat32(L"stat-test\\late.txt",&current));
    reset();record(_wstat32(L"stat-test\\\x03a9.bin",&current));
    reset();record(_stat32("stat-test\\Caf\xe9.txt",&current));
    reset();record(_stat32("stat-test",&current));
    reset();record(_wstat32(L"stat-test\\",&current));
    reset();record(_stat32("stat-test\\*.txt",&current));
    reset();record(_wstat32(L"stat-test\\missing.bin",&current));
    reset();record(_stat32("",&current));
    reset();record(_wstat32(NULL,&current));
    reset();record(_stat32("stat-test\\run.ExE",NULL));
    reset();record(_wstat32(L"stat-test\\run.ExE\\",&current));
    make_file(L"stat-test\\date.dat",&documented_limit,1);
    reset();record(_stat32("stat-test\\date.dat",&current));
    make_file(L"stat-test\\date.dat",&signed_limit,1);
    reset();record(_stat32("stat-test\\date.dat",&current));
    make_file(L"stat-test\\date.dat",&overflow,1);
    reset();record(_wstat32(L"stat-test\\date.dat",&current));
    reset();record(_stat32("C:\\",&current));
    reset();record(_stat32("C:/",&current));
    reset();record(_wstat32(L"C:",&current));
    reset();record(_wstat32(L"\\",&current));
    reset();record(_wstat32(L"C:\\.\\",&current));

    if(!SetFileAttributesA("stat-test\\run.ExE",FILE_ATTRIBUTE_NORMAL) ||
       !DeleteFileW(L"stat-test\\run.ExE") || !DeleteFileW(L"stat-test\\early.txt") ||
       !DeleteFileW(L"stat-test\\late.txt") || !DeleteFileW(L"stat-test\\\x03a9.bin") ||
       !DeleteFileW(L"stat-test\\Caf\x00e9.txt") || !DeleteFileW(L"stat-test\\date.dat") ||
       !RemoveDirectoryA("stat-test"))ExitProcess(13);
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    DWORD written;
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,rows,used*sizeof(rows[0]),&written,NULL) ||
       written!=used*sizeof(rows[0]) || !CloseHandle(file))ExitProcess(14);
    ExitProcess(0);
}
