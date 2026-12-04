#include <windows.h>
#include <stdio.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static DWORD record[64],used;
static char spec[1024]="COMSPEC=";
static char capture[16];
static const char input[]={'1','\n','2','\r','\n','3',0x1a,'4'};

static void observe(DWORD value) {record[used++]=value;}
static void expect(int ok,DWORD code) {if(!ok)ExitProcess(code);}

void __cdecl probe(void) {
    const char *const modes[]={"rb","rt","r"};
    HANDLE file, marker;
    DWORD i,j,length,bytes,count;
    FILE *pipe;
    marker=CreateFileA("translated.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(marker==INVALID_HANDLE_VALUE) {
        length=GetCurrentDirectoryA(960,spec+8);
        expect(length && length<950,10);
        for(i=0;i<sizeof("\\command.exe");++i)spec[8+length+i]="\\command.exe"[i];
        expect(_putenv(spec)==0 && getenv("COMSPEC")!=0,11);
    } else {
        CloseHandle(marker);
        expect(_putenv("COMSPEC=C:\\Win2Win\\unregistered.exe")==0,20);
        marker=CreateFileA("unregistered.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
        if(marker!=INVALID_HANDLE_VALUE) {
            CloseHandle(marker);
            expect(_popen("rem guest-read","r")==0 && *_errno()==2,21);
            ExitProcess(0);
        }
        marker=CreateFileA("timeout.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
        if(marker!=INVALID_HANDLE_VALUE) {
            CloseHandle(marker);
            pipe=_popen("rem guest-wait","rb");
            expect(pipe!=0,22);
            expect(fread(capture,1,sizeof(capture),pipe)==0 && feof(pipe)!=0,23);
            expect(_pclose(pipe)==-1 && *_errno()==11,24);
            ExitProcess(0);
        }
        expect(_popen("rem guest-read","z")==0 && *_errno()==22,25);
        expect(_pclose(0)==-1 && *_errno()==22,26);
    }
    for(i=0;i<3;++i) {
        *_errno()=19;
        pipe=_popen("rem guest-read \"marker value\"",modes[i]);
        expect(pipe!=0,12+i);
        observe(*_errno());
        count=(DWORD)fread(capture,1,sizeof(capture),pipe);
        observe(count);
        for(j=0;j<count;++j)observe((BYTE)capture[j]);
        observe(feof(pipe)!=0);
        observe(ferror(pipe)!=0);
        observe((DWORD)_pclose(pipe));
    }
    pipe=_popen("rem guest-write","wt");
    expect(pipe!=0,16);
    observe((DWORD)fwrite(input,1,sizeof(input),pipe));
    observe((DWORD)_pclose(pipe));

    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(file!=INVALID_HANDLE_VALUE,17);
    expect(WriteFile(file,record,used*sizeof(DWORD),&bytes,0) && bytes==used*sizeof(DWORD),18);
    CloseHandle(file);
    ExitProcess(0);
}
