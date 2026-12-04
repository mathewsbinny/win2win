#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

typedef void (__cdecl *Handler)(void);
typedef int (__cdecl *OnExit)(void);
__declspec(dllimport) Handler __cdecl _set_purecall_handler(Handler);
__declspec(dllimport) int __cdecl _purecall(void);
__declspec(dllimport) void __cdecl _amsg_exit(int);
__declspec(dllimport) void __cdecl __set_app_type(int);
__declspec(dllimport) OnExit __cdecl _onexit(OnExit);

static void emit(char c) {
    DWORD count;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &c, 1, &count, NULL);
}
static void __cdecl first(void) { emit('x'); }
static void __cdecl last(void) { emit('h'); }
static int __cdecl cleanup(void) { emit('c'); return 0; }

static __declspec(noinline) void install_first_handler(void) {
    if(_set_purecall_handler(first) != NULL) ExitProcess(10);
}
static __declspec(noinline) void install_last_handler(void) {
    if(_set_purecall_handler(last) != first) ExitProcess(11);
}

void __cdecl probe(void) {
    SetErrorMode(SEM_NOGPFAULTERRORBOX|SEM_FAILCRITICALERRORS);
    __set_app_type(1);
    install_first_handler();
    install_last_handler();
    if(_onexit(cleanup) != cleanup) ExitProcess(12);
    {
        HANDLE input=CreateFileA("code.bin",GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);
        if(input!=INVALID_HANDLE_VALUE) {
            DWORD width, code;
            if(!ReadFile(input,&code,sizeof(code),&width,NULL) || width!=sizeof(code)) ExitProcess(17);
            CloseHandle(input);
            _amsg_exit((int)code);
            ExitProcess(18);
        }
    }
    if(GetFileAttributesA("amsg") != INVALID_FILE_ATTRIBUTES) {
        _amsg_exit(16);
        ExitProcess(13);
    }
    if(GetFileAttributesA("no-handler") != INVALID_FILE_ATTRIBUTES) {
        if(_set_purecall_handler(NULL)!=last) ExitProcess(14);
    }
    if(GetFileAttributesA("other-amsg") != INVALID_FILE_ATTRIBUTES) {
        _amsg_exit(56);
        ExitProcess(15);
    }
    _purecall();
    ExitProcess(16);
}
