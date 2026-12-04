#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static DWORD attach_mode;
int late_value=7;
static int *volatile data=&late_value;

BOOL WINAPI helper_entry(HINSTANCE instance,DWORD notification,LPVOID reserved) {
    if(notification==DLL_PROCESS_ATTACH) {
        if(!instance)return FALSE;
        attach_mode=reserved?2000:1000;
        *data+=3;
    } else if(notification==DLL_PROCESS_DETACH) {
        DWORD written;
        const HANDLE out=CreateFileA("forward-detach.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
        if(out!=INVALID_HANDLE_VALUE) {
            WriteFile(out,&attach_mode,sizeof(attach_mode),&written,NULL);
            CloseHandle(out);
        }
    }
    return TRUE;
}

int WINAPI late_calc(int a,int b) { return a+b+*data+attach_mode; }
int WINAPI late_multiply(int a) { return a*2+*data; }
