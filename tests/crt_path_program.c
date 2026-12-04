
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

int __cdecl _access(const char*,int);
int __cdecl _waccess(const wchar_t*,int);
int __cdecl _chmod(const char*,int);
int __cdecl _mkdir(const char*);
int __cdecl _unlink(const char*);
int __cdecl _wunlink(const wchar_t*);
int __cdecl remove(const char*);
int __cdecl _wremove(const wchar_t*);
int __cdecl rename(const char*,const char*);
int __cdecl _wrename(const wchar_t*,const wchar_t*);
char* __cdecl _getcwd(char*,int);
char* __cdecl _fullpath(char*,const char*,size_t);
void __cdecl free(void*);

static unsigned index, invalid_calls;
static char cwd[MAX_PATH], path[MAX_PATH+80], short_buffer[8];
static struct Result { int result, error; unsigned invalid; } values[64];

static void __cdecl on_invalid(const wchar_t *expression,const wchar_t *function,
                               const wchar_t *file,unsigned line,uintptr_t reserved) {
    (void)expression;
    (void)function;
    (void)file;
    (void)line;
    (void)reserved;
    ++invalid_calls;
}

#define RECORD(call) do { \
    *_errno()=73; \
    invalid_calls=0; \
    int result=(int)(call); \
    values[index].result=result; \
    values[index].error=*_errno(); \
    values[index].invalid=invalid_calls; \
    ++index; \
} while(0)

static int equal(const char *lhs,const char *rhs) {
    while(*lhs && *lhs==*rhs) { ++lhs; ++rhs; }
    return *lhs==*rhs;
}

static int attached(const char *result,const char *suffix) {
    const char *from=cwd;
    if(!result)return 0;
    while(*from && *from==*result) { ++from; ++result; }
    return !*from && equal(result,suffix);
}

static void create(const char *name) {
    HANDLE file=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE || !CloseHandle(file))ExitProcess(2);
}

void probe(void) {
    _set_invalid_parameter_handler(on_invalid);
    if(!GetCurrentDirectoryA(sizeof(cwd),cwd))ExitProcess(3);
    RECORD(_getcwd(path,sizeof(path))==path && equal(path,cwd));
    short_buffer[0]=126;
    RECORD((_getcwd(short_buffer,sizeof(short_buffer))==NULL)*100+short_buffer[0]);
    char *allocated;
    RECORD(attached(allocated=_getcwd(NULL,0),""));
    free(allocated);
    RECORD(attached(allocated=_getcwd(NULL,-1),""));
    free(allocated);
    RECORD(_getcwd(path,0)==NULL);
    RECORD(_getcwd(path,-1)==NULL);
    RECORD(_fullpath(path,NULL,sizeof(path))==path && equal(path,cwd));
    RECORD(_fullpath(path,"",sizeof(path))==path && equal(path,cwd));
    RECORD(attached(_fullpath(path,"dir\\..\\not_created.dat",sizeof(path)),"\\not_created.dat"));
    RECORD(attached(allocated=_fullpath(NULL,"not_created.dat",0),"\\not_created.dat"));
    free(allocated);
    short_buffer[0]='~';
    RECORD((_fullpath(short_buffer,"leaf",sizeof(short_buffer))==NULL)*100+short_buffer[0]);
    short_buffer[0]='~';
    RECORD((_fullpath(short_buffer,"leaf",0)==NULL)*100+short_buffer[0]);

    RECORD(_mkdir("fixture"));
    RECORD(_mkdir("fixture"));
    RECORD(_mkdir("fixture\\missing\\sibling"));
    create("fixture\\file.dat");
    RECORD(_access("fixture\\file.dat",0));
    RECORD(_access("fixture\\file.dat",6));
    RECORD(_access("fixture\\file.dat",1));
    RECORD(_access("fixture\\file.dat",8));
    RECORD(_access("fixture\\file.dat",-1));
    RECORD(_waccess(L"fixture\\not_found.dat",0));
    RECORD(_access("",0));
    RECORD(_waccess(NULL,0));
    RECORD(_chmod("fixture\\file.dat",0400));
    RECORD(_access("fixture\\file.dat",2));
    RECORD(_waccess(L"fixture\\file.dat",4));
    RECORD(_waccess(L"fixture",6));
    RECORD(_unlink("fixture\\file.dat"));
    RECORD(_chmod("fixture\\file.dat",0600));
    RECORD(_chmod("fixture\\file.dat",01777));
    RECORD(_access("fixture\\file.dat",2));
    RECORD(_chmod("missing.dat",0600));
    RECORD(_chmod(NULL,0600));
    RECORD(rename("fixture\\file.dat","fixture\\moved.dat"));
    RECORD(_waccess(L"fixture\\moved.dat",0));
    create("fixture\\file.dat");
    RECORD(_wrename(L"fixture\\file.dat",L"fixture\\moved.dat"));
    RECORD(_wunlink(L"fixture\\moved.dat"));
    RECORD(_wunlink(L"fixture\\moved.dat"));
    RECORD(_wrename(L"fixture\\file.dat",L"fixture\\moved.dat"));
    RECORD(_wremove(L"fixture\\moved.dat"));
    RECORD(remove("fixture\\missing.dat"));
    RECORD(_unlink("fixture"));
    RECORD(_wremove(L"fixture"));
    create("fixture\\file.dat");
    HANDLE open=CreateFileA("fixture\\file.dat",GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
    if(open==INVALID_HANDLE_VALUE)ExitProcess(4);
    RECORD(_unlink("fixture\\file.dat"));
    RECORD(rename("fixture\\file.dat","fixture\\moved.dat"));
    if(!CloseHandle(open))ExitProcess(5);
    RECORD(remove("fixture\\file.dat"));
    RECORD(_access("fixture\\file.dat",0));
    RECORD(_mkdir(NULL));
    RECORD(_unlink(NULL));
    RECORD(_wremove(NULL));
    RECORD(rename(NULL, "fixture\\moved.dat"));
    RECORD(_wrename(L"fixture\\file.dat", NULL));
    if(!RemoveDirectoryA("fixture"))ExitProcess(6);

    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written;
    const DWORD bytes=index*sizeof(values[0]);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,values,bytes,&written,NULL) ||
       written!=bytes || !CloseHandle(file))ExitProcess(1);
    ExitProcess(0);
}
