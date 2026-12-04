#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>

static WSAEVENT handles[2];
static WSADATA startup;
static volatile ULONG_PTR apc_seen;
static DWORD loopback;

void CALLBACK record_apc(ULONG_PTR argument) { apc_seen=argument; }

static UINT check(void) {
    handles[0]=WSACreateEvent();
    handles[1]=WSACreateEvent();
    if(handles[0]==WSA_INVALID_EVENT || handles[1]==WSA_INVALID_EVENT)return 10;
    if(WSAWaitForMultipleEvents(2,handles,FALSE,0,FALSE)!=WSA_WAIT_TIMEOUT)return 11;
    if(!WSASetEvent(handles[1]))return 12;
    if(WSAWaitForMultipleEvents(2,handles,FALSE,0,FALSE)!=WSA_WAIT_EVENT_0+1 ||
       WSAWaitForMultipleEvents(2,handles,FALSE,0,FALSE)!=WSA_WAIT_EVENT_0+1)return 13;
    if(!SetEvent(handles[0]) || WSAWaitForMultipleEvents(2,handles,TRUE,0,FALSE)!=WSA_WAIT_EVENT_0)
        return 14;
    if(!WSAResetEvent(handles[0]) || !ResetEvent(handles[1]))return 15;
    if(!QueueUserAPC(record_apc,GetCurrentThread(),0x71bc8723))return 16;
    if(WSAWaitForMultipleEvents(2,handles,FALSE,200,TRUE)!=WSA_WAIT_IO_COMPLETION || apc_seen!=0x71bc8723)
        return 17;
    if(!WSACloseEvent(handles[0]) || !CloseHandle(handles[1]))return 18;
    if(WSASetEvent(0) || WSAGetLastError()!=WSA_INVALID_HANDLE)return 19;

    if(gethostbyname("localhost") || WSAGetLastError()!=WSANOTINITIALISED)return 20;
    if(WSAStartup(MAKEWORD(2,2),&startup))return 21;
    struct hostent* host=gethostbyname("localhost");
    if(!host || !host->h_name || !host->h_name[0] || !host->h_aliases ||
       host->h_addrtype!=AF_INET || host->h_length!=4 || !host->h_addr_list ||
       !host->h_addr_list[0])return 22;
    loopback=htonl(INADDR_LOOPBACK);
    unsigned index=0;
    while(index<64 && host->h_addr_list[index] && *(DWORD*)host->h_addr_list[index]!=loopback)++index;
    if(index==64 || !host->h_addr_list[index])return 23;
    struct hostent* reverse=gethostbyaddr((const char*)&loopback,4,AF_INET);
    if(!reverse || !reverse->h_name || !reverse->h_name[0] ||
       !reverse->h_addr_list || !reverse->h_addr_list[0] || reverse->h_length!=4 ||
       *(DWORD*)reverse->h_addr_list[0]!=loopback)return 24;
    struct protoent* protocol=getprotobyname("udp");
    if(!protocol || protocol->p_proto!=IPPROTO_UDP || !protocol->p_name || !protocol->p_name[0] ||
       !protocol->p_aliases)return 25;
    protocol=getprotobyname("tcp");
    if(!protocol || protocol->p_proto!=IPPROTO_TCP)return 26;
    if(getprotobyname("Win2Win-fixture-unknown-protocol") || WSAGetLastError()!=WSANO_DATA)return 27;
    if(WSACleanup())return 28;
    return 0;
}
void probe(void) { ExitProcess(check()); }
