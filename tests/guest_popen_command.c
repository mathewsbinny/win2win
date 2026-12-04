#include <windows.h>

static const char output[]={'a','\r','\n','b',0x1a,'z'};

static BOOL has(const char* line,const char* token) {
    for(;*line;++line) {
        const char *p=line,*s=token;
        while(*s && *p==*s){++p;++s;}
        if(!*s)return TRUE;
    }
    return FALSE;
}

void __cdecl probe(void) {
    const char *line=GetCommandLineA();
    DWORD bytes;
    if(has(line,"guest-wait")) {
        for(unsigned i=0;i<10;++i)Sleep(500);
        ExitProcess(34);
    }
    if(has(line,"guest-write")) {
        BYTE data[32];
        DWORD amount;
        HANDLE file=CreateFileA("received.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
        if(file==INVALID_HANDLE_VALUE)ExitProcess(30);
        while(ReadFile(GetStdHandle(STD_INPUT_HANDLE),data,sizeof(data),&amount,0) && amount) {
            if(!WriteFile(file,data,amount,&bytes,0) || bytes!=amount)ExitProcess(31);
        }
        CloseHandle(file);
        ExitProcess(0x1020304);
    }
    if(!has(line,"guest-read") || !has(line," /c "))ExitProcess(32);
    {
        const char* tail=line;
        DWORD length=0;
        HANDLE proof=CreateFileA("command-tail.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
        while(*tail && !(tail[0]==' ' && tail[1]=='/' && tail[2]=='c' && tail[3]==' '))++tail;
        if(proof!=INVALID_HANDLE_VALUE) {
            while(tail[length])++length;
            if(!WriteFile(proof,tail,length,&bytes,0) || bytes!=length)ExitProcess(35);
            CloseHandle(proof);
        }
    }
    if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),output,sizeof(output),&bytes,0) || bytes!=sizeof(output))
        ExitProcess(33);
    ExitProcess(0x12345678);
}
