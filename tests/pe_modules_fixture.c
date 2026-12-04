#define WIN32_LEAN_AND_MEAN
#include <windows.h>

int fixture_bias=7;
static int *volatile bias_pointer=&fixture_bias;
static DWORD attach_state;

BOOL WINAPI fixture_entry(HINSTANCE self,DWORD why,LPVOID reserved) {
    if(why==DLL_PROCESS_ATTACH) {
        if(!self || !reserved)return FALSE;
        attach_state=100;
        *bias_pointer+=5;
    }
    if(why==DLL_PROCESS_DETACH) {
        DWORD length=0;
        const HANDLE file=CreateFileA("detach.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
        const DWORD observed[3]={attach_state,(DWORD)*bias_pointer,reserved!=NULL};
        if(file!=INVALID_HANDLE_VALUE) {
            WriteFile(file,observed,sizeof(observed),&length,NULL);
            CloseHandle(file);
        }
    }
    return TRUE;
}

int WINAPI fixture_add(int first,int second) {
    return first+second+*bias_pointer+attach_state+(GetCurrentThreadId()!=0);
}

int WINAPI fixture_tail_alias(int first,int second) {
    return first-second;
}

int WINAPI fixture_dormant(int value) {
    return value;
}

void WINAPI fixture_terminate(void) {
    ExitProcess(0);
}

int WINAPI fixture_ordinal(int value) {
    return value*3+*bias_pointer;
}
