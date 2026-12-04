
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static HANDLE ready, sleeper;
static DWORD alertable_mode;
static volatile DWORD sleeper_id, apc_value, apc_thread_matches;
static volatile DWORD peer_progress, queue_result, seen_at_return, drain_result, peer_seen;
static DWORD records[20];

VOID CALLBACK fixture_apc(ULONG_PTR value) {
    apc_thread_matches=GetCurrentThreadId()==sleeper_id;
    apc_value=(DWORD)value;
}

DWORD WINAPI fixture_sleeper(LPVOID ignored) {
    DWORD status;
    (void)ignored;
    sleeper_id=GetCurrentThreadId();
    if(!SetEvent(ready))return 999u;
    status=SleepEx(300,alertable_mode);
    seen_at_return=apc_value;
    peer_seen=peer_progress;
    drain_result=SleepEx(0,TRUE);
    return status;
}

DWORD WINAPI fixture_peer(LPVOID ignored) {
    (void)ignored;
    if(WaitForSingleObject(ready,1000)!=WAIT_OBJECT_0)return 1;
    Sleep(25);
    peer_progress=1;
    queue_result=QueueUserAPC(fixture_apc,sleeper,7);
    return 0;
}

static void scenario(DWORD alertable,DWORD* out) {
    HANDLE peer;
    alertable_mode=alertable;
    sleeper_id=apc_value=apc_thread_matches=peer_progress=queue_result=seen_at_return=drain_result=peer_seen=0;
    ready=CreateEventA(NULL,TRUE,FALSE,NULL);
    if(!ready)ExitProcess(21);
    sleeper=CreateThread(NULL,0,fixture_sleeper,NULL,0,NULL);
    if(!sleeper)ExitProcess(22);
    peer=CreateThread(NULL,0,fixture_peer,NULL,0,NULL);
    if(!peer)ExitProcess(23);
    out[0]=WaitForSingleObject(sleeper,2000);
    out[1]=WaitForSingleObject(peer,2000);
    if(!GetExitCodeThread(sleeper,&out[2]))ExitProcess(24);
    out[3]=peer_seen;
    out[4]=seen_at_return;
    out[5]=drain_result;
    out[6]=apc_value;
    out[7]=apc_thread_matches;
    out[8]=queue_result;
    if(!GetExitCodeThread(peer,&out[9]))ExitProcess(25);
    CloseHandle(peer);
    CloseHandle(sleeper);
    CloseHandle(ready);
}

void probe(void) {
    HANDLE file;
    DWORD written;
    scenario(TRUE,records);
    scenario(FALSE,records+10);
    file=CreateFileA("sleep-records.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,sizeof(records),&written,NULL) ||
       written!=sizeof(records) || !CloseHandle(file))ExitProcess(26);
    ExitProcess(0);
}
