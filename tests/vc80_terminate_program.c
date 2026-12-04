#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
typedef void (__cdecl *Handler)(void);
typedef Handler (__cdecl *SetHandler)(Handler);
static void mark(char c){
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),&c,1,&written,0);
}
__declspec(dllexport) void __cdecl returns_handler(void){mark('r');}
__declspec(dllexport) void __cdecl exits_handler(void){mark('x');ExitProcess(42);}
void __cdecl probe(void){
    HMODULE module;
    Handler terminate;
    SetHandler set;
    const char *command=GetCommandLineA();
    char mode=0;
    while(*command){if(*command++=='~' && *command){mode=*command;break;}}
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    module=LoadLibraryA("msvcr80.dll");
    if(!module)ExitProcess(20);
    set=(SetHandler)GetProcAddress(module,"?set_terminate@@YAP6AXXZP6AXXZ@Z");
    terminate=(Handler)GetProcAddress(module,"?terminate@@YAXXZ");
    if(!set || !terminate)ExitProcess(21);
    if(mode=='r') {
        if(set(returns_handler)!=NULL)ExitProcess(22);
    } else if(mode=='x') {
        if(set(returns_handler)!=NULL || set(exits_handler)!=returns_handler)ExitProcess(23);
    } else if(mode=='c') {
        if(set(returns_handler)!=NULL || set(NULL)!=returns_handler)ExitProcess(24);
    }
    if(command[1]=='!') {
        void (__cdecl *set_app_type)(int)=(void (__cdecl *)(int))GetProcAddress(module,"__set_app_type");
        unsigned (__cdecl *set_abort)(unsigned,unsigned)=
            (unsigned (__cdecl *)(unsigned,unsigned))GetProcAddress(module,"_set_abort_behavior");
        if(set_app_type)set_app_type(1);
        if(set_abort)set_abort(0,2);
    }
    mark('a');
    terminate();
    mark('b');
    ExitProcess(25);
}
