
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <io.h>
#include <errno.h>
#include <sys/stat.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

static int rows[64][3];
static unsigned used, callbacks;
static void __cdecl invalid(const wchar_t* a,const wchar_t* b,const wchar_t* c,unsigned d,uintptr_t e) {
    (void)a;(void)b;(void)c;(void)d;(void)e;++callbacks;
}
#define RECORD(x) do { *_errno()=73;callbacks=0;rows[used][0]=(int)(x);rows[used][1]=*_errno();rows[used++][2]=callbacks;} while(0)
#define REQUIRE(x,code) do { if(!(x))ExitProcess(code); } while(0)

static void verify_write_disabled(void) {
    int fd=_open("input.txt",_O_RDONLY);
    REQUIRE(fd==3 && !_close(fd),10);
    REQUIRE(_open("input.txt",_O_WRONLY)==-1 && *_errno()==EACCES,11);
    REQUIRE(_wopen(L"deny-new.txt",_O_RDONLY|_O_CREAT,_S_IREAD)==-1 && *_errno()==EACCES,12);
    REQUIRE(_open("input.txt",_O_RDONLY|_O_TEMPORARY)==-1 && *_errno()==EACCES,13);
    REQUIRE(GetFileAttributesA("deny-new.txt")==INVALID_FILE_ATTRIBUTES,14);
    REQUIRE(GetFileAttributesA("input.txt")!=INVALID_FILE_ATTRIBUTES,15);
    ExitProcess(0);
}

void probe(void) {
    _set_invalid_parameter_handler(invalid);
    if(GetFileAttributesA("deny-mode")!=INVALID_FILE_ATTRIBUTES)verify_write_disabled();
    int fd, other;
    FILE *stream;
    HANDLE h=CreateFileA("input.txt",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    REQUIRE(h!=INVALID_HANDLE_VALUE && CloseHandle(h),1);
    h=CreateFileW(L"wide-\x03a9.txt",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    REQUIRE(h!=INVALID_HANDLE_VALUE && CloseHandle(h),2);
    RECORD(fd=_open("input.txt",_O_RDONLY));
    RECORD(other=_wopen(L"wide-\x03a9.txt",_O_RDONLY|_O_NOINHERIT));
    RECORD(_close(fd));
    RECORD(_close(fd));
    RECORD(_close(other));
    RECORD(_close(-1));
    RECORD(_close(100000));
    RECORD(_open(NULL,_O_RDONLY));
    RECORD(_open("",_O_RDONLY));
    RECORD(_open("missing.txt",_O_RDONLY));
    RECORD(_open("input.txt",3));
    RECORD(other=_open("input.txt",_O_BINARY|_O_TEXT));
    REQUIRE(other>=0 && !_close(other),3);
    RECORD(other=_open("input.txt",_O_RDONLY|0x1000000));
    REQUIRE(other>=0 && !_close(other),4);
    RECORD(_open("input.txt",_O_CREAT|_O_EXCL|_O_WRONLY,_S_IREAD|_S_IWRITE));
    if(GetFileAttributesA("mode.txt")!=INVALID_FILE_ATTRIBUTES)
        REQUIRE(SetFileAttributesA("mode.txt",FILE_ATTRIBUTE_NORMAL) && DeleteFileA("mode.txt"),21);
    RECORD(other=_open("mode.txt",_O_CREAT|_O_WRONLY,1));
    REQUIRE(other>=0 && !_close(other),5);
    if(GetFileAttributesA("mode0.txt")!=INVALID_FILE_ATTRIBUTES)
        REQUIRE(SetFileAttributesA("mode0.txt",FILE_ATTRIBUTE_NORMAL) && DeleteFileA("mode0.txt"),22);
    RECORD(other=_open("mode0.txt",_O_CREAT|_O_RDONLY,0));
    REQUIRE(other>=0 && !_close(other),6);
    RECORD(_open("input.txt",_O_RDONLY|_O_TRUNC));
    RECORD(other=_open("input.txt",_O_RDONLY|_O_APPEND));
    REQUIRE(other>=0 && !_close(other),7);

    stream=fopen("input.txt","rb");
    REQUIRE(stream,8);
    RECORD(((int*)stream)[4]); /* VC80's PE32 FILE._file. */
    RECORD(other=_open("input.txt",_O_RDONLY));
    RECORD(_close(other));
    RECORD(fclose(stream));

    stream=fopen("buffered.txt","wb");
    REQUIRE(stream && fwrite("abc",1,3,stream)==3,9);
    RECORD(fd=((int*)stream)[4]);
    RECORD(_close(fd));
    RECORD(((int*)stream)[4]);
    h=CreateFileA("buffered.txt",GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    REQUIRE(h!=INVALID_HANDLE_VALUE,16);
    RECORD(GetFileSize(h,NULL)); /* _close did not flush stdio. */
    REQUIRE(CloseHandle(h),17);

    stream=fopen("input.txt","rb");
    REQUIRE(stream,23);
    RECORD(fd=((int*)stream)[4]);
    RECORD(_close(fd));
    RECORD(((int*)stream)[4]);
    RECORD(fclose(stream));

    h=CreateFileA("input.txt",GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    REQUIRE(h!=INVALID_HANDLE_VALUE,18);
    RECORD(_open("input.txt",_O_WRONLY));
    REQUIRE(CloseHandle(h),19);

    RECORD(fd=_open("temp.txt",_O_CREAT|_O_RDWR|_O_TEMPORARY,_S_IREAD|_S_IWRITE));
    RECORD(_close(fd));
    RECORD(GetFileAttributesA("temp.txt")==INVALID_FILE_ATTRIBUTES);

    RECORD(_close(0));
    RECORD(other=_open("input.txt",_O_RDONLY));
    RECORD(_close(other));

    HANDLE out=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    DWORD written;
    REQUIRE(out!=INVALID_HANDLE_VALUE && WriteFile(out,rows,used*12,&written,NULL) &&
            written==used*12 && CloseHandle(out),20);
    ExitProcess(0);
}
