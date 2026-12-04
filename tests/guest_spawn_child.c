#include <windows.h>

void __cdecl probe(void) {
    const char *line=GetCommandLineA();
    DWORD length=0,bytes;
    HANDLE file=CreateFileA("child-command.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    if(file==INVALID_HANDLE_VALUE)ExitProcess(31);
    while(line[length])++length;
    if(!WriteFile(file,line,length,&bytes,0) || bytes!=length)ExitProcess(32);
    CloseHandle(file);
    ExitProcess(0x12345678);
}
