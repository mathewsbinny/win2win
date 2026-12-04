#define WIN32_LEAN_AND_MEAN
#include <windows.h>

__declspec(dllimport) DWORD WINAPI alpha_state(DWORD);
__declspec(dllimport) DWORD WINAPI bravo_state(DWORD);

static DWORD result[12];
DWORD WINAPI fixture_thread(void *argument) {
    return GetCurrentThreadId() && argument==(void *)89?27:99;
}

void probe(void) {
    result[0]=alpha_state(0);
    result[1]=bravo_state(0);
    result[2]=alpha_state(3);
    DWORD thread_id=0;
    const HANDLE thread=CreateThread(NULL,0,fixture_thread,(void *)89,0,&thread_id);
    if(!thread) ExitProcess(1);
    result[3]=thread_id!=0;
    result[4]=WaitForSingleObject(thread,INFINITE);
    DWORD status=0;
    if(!GetExitCodeThread(thread,&status))ExitProcess(2);
    result[5]=status;
    result[6]=alpha_state(1);
    result[7]=alpha_state(2);
    result[8]=bravo_state(1);
    result[9]=bravo_state(2);
    SetLastError(0x1234);
    result[10]=DisableThreadLibraryCalls(NULL);
    result[11]=GetLastError();
    CloseHandle(thread);
    const HANDLE out=CreateFileA("thread-notify.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    DWORD written;
    if(out==INVALID_HANDLE_VALUE || !WriteFile(out,result,sizeof(result),&written,NULL) ||
       written!=sizeof(result) || !CloseHandle(out))ExitProcess(3);
    ExitProcess(0);
}
