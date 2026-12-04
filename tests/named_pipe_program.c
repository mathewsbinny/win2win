#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static char pipe_name[]="\\\\.\\pipe\\Win2Win-NamedPipe-00000000";
static wchar_t wide_name[sizeof(pipe_name)];
static const char hex[]="0123456789abcdef";
static const char payload[]="abc";
static DWORD output[48], record_index;
static HANDLE worker_release;

static void record(DWORD value) { output[record_index++]=value; }
static void outcome(BOOL ok) { record(ok?0:GetLastError()); }

static DWORD WINAPI client_worker(void* unused) {
    DWORD done;
    const HANDLE client=CreateFileW(wide_name,GENERIC_WRITE,0,0,OPEN_EXISTING,0,0);
    (void)unused;
    if(client==INVALID_HANDLE_VALUE)return 1;
    if(!WriteFile(client,payload,3,&done,0) || done!=3)return 2;
    if(WaitForSingleObject(worker_release,1000)!=WAIT_OBJECT_0)return 4;
    if(!CloseHandle(client))return 3;
    return 43;
}

void __cdecl probe(void) {
    HANDLE external=CreateFileA("external-case",GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(external!=INVALID_HANDLE_VALUE) {
        char host_only[128];
        DWORD length;
        if(!ReadFile(external,host_only,sizeof(host_only)-1,&length,0) || !length)ExitProcess(22);
        host_only[length]='\0';
        CloseHandle(external);
        const HANDLE forbidden=CreateFileA(host_only,GENERIC_READ,0,0,OPEN_EXISTING,0,0);
        if(forbidden!=INVALID_HANDLE_VALUE) {CloseHandle(forbidden);ExitProcess(20);}
        ExitProcess(GetLastError()==ERROR_FILE_NOT_FOUND?0:21);
    }

    const DWORD pid=GetCurrentProcessId();
    for(unsigned i=0;i<8;++i)pipe_name[sizeof(pipe_name)-2-i]=hex[(pid>>(i*4))&15];
    for(unsigned i=0;i<sizeof(pipe_name);++i)wide_name[i]=(wchar_t)pipe_name[i];
    wide_name[9]=L'w'; // Pipe names are case insensitive.

    HANDLE server,client,alias,file,worker;
    SECURITY_ATTRIBUTES inherit={sizeof(inherit),0,TRUE};
    DWORD done,flags,available,left,code;
    char data[8];
    client=CreateFileW(wide_name,GENERIC_READ,0,0,OPEN_EXISTING,0,0);
    outcome(client!=INVALID_HANDLE_VALUE);
    server=CreateNamedPipeA(pipe_name,PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_NOWAIT|PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE,1,4096,4096,0,&inherit);
    if(server==INVALID_HANDLE_VALUE)ExitProcess(1);
    record(GetFileType(server));
    if(!GetHandleInformation(server,&flags))ExitProcess(2);
    record(flags);
    outcome(ConnectNamedPipe(server,0));
    client=CreateFileW(wide_name,GENERIC_READ|GENERIC_WRITE,0,0,OPEN_EXISTING,0,0);
    if(client==INVALID_HANDLE_VALUE)ExitProcess(3);
    outcome(ConnectNamedPipe(server,0));
    record(GetFileType(client));
    outcome(ConnectNamedPipe(client,0)); // A real pipe client is not a server.
    done=99;
    outcome(ReadFile(server,data,sizeof(data),&done,0));
    record(done);
    outcome(WriteFile(client,payload,3,&done,0));
    record(done);
    outcome(PeekNamedPipe(server,data,2,&done,&available,&left));
    record(done);record(available);record(left);record((unsigned char)data[0]);
    outcome(ReadFile(server,data,2,&done,0));
    record(done);record((unsigned char)data[1]);
    outcome(ReadFile(server,data,sizeof(data),&done,0));
    record(done);record((unsigned char)data[0]);

    if(!DuplicateHandle(GetCurrentProcess(),server,GetCurrentProcess(),&alias,0,FALSE,
                        DUPLICATE_SAME_ACCESS))ExitProcess(4);
    outcome(CloseHandle(server));
    outcome(WriteFile(alias,payload,3,&done,0));
    outcome(ReadFile(client,data,sizeof(data),&done,0));
    record(done);record((unsigned char)data[2]);
    outcome(CloseHandle(client));
    outcome(ConnectNamedPipe(alias,0));
    outcome(CloseHandle(alias));
    client=CreateFileA(pipe_name,GENERIC_READ,0,0,OPEN_EXISTING,0,0);
    outcome(client!=INVALID_HANDLE_VALUE);

    // A guest worker opens the client after the primary thread starts connecting.
    server=CreateNamedPipeA(pipe_name,PIPE_ACCESS_INBOUND,PIPE_TYPE_BYTE|PIPE_WAIT,1,4096,4096,0,0);
    if(server==INVALID_HANDLE_VALUE)ExitProcess(5);
    worker_release=CreateEventA(0,FALSE,FALSE,0);
    if(!worker_release)ExitProcess(9);
    outcome(ConnectNamedPipe(worker_release,0));
    worker=CreateThread(0,0,client_worker,0,0,0);
    if(!worker)ExitProcess(6);
    const BOOL connected=ConnectNamedPipe(server,0);
    record(connected || GetLastError()==ERROR_PIPE_CONNECTED);
    outcome(ReadFile(server,data,sizeof(data),&done,0));
    record(done);record((unsigned char)data[0]);
    outcome(SetEvent(worker_release));
    record(WaitForSingleObject(worker,1000));
    if(!GetExitCodeThread(worker,&code))ExitProcess(7);
    record(code);
    outcome(CloseHandle(worker));
    outcome(CloseHandle(worker_release));
    outcome(CloseHandle(server));

    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE)ExitProcess(8);
    outcome(ConnectNamedPipe(file,0));
    if(!WriteFile(file,output,record_index*4,&done,0) ||
       done!=record_index*4)ExitProcess(8);
    CloseHandle(file);
    ExitProcess(0);
}
