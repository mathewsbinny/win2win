#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>

static WSADATA startup;
static struct sockaddr_in local, peer;
static WSAOVERLAPPED receive_op,short_op,ioctl_op,callback_op,cancel_op;
static char first[2], second[8];
static WSABUF buffers[2];
static const char message[] = "slice";
static volatile DWORD callback_status, callback_bytes, callback_flags, callback_calls;
static volatile LPWSAOVERLAPPED callback_pointer;

void CALLBACK completed(DWORD error,DWORD received,LPWSAOVERLAPPED operation,DWORD flags) {
    callback_status=error;
    callback_bytes=received;
    callback_flags=flags;
    callback_pointer=operation;
    ++callback_calls;
}

static int check(void) {
    if(WSAStartup(MAKEWORD(2,2),&startup))return 10;
    SOCKET receiver=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    SOCKET sender=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(receiver==INVALID_SOCKET || sender==INVALID_SOCKET)return 11;
    local.sin_family=AF_INET;
    local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(bind(receiver,(struct sockaddr*)&local,sizeof local))return 12;
    int address_size=sizeof local;
    if(getsockname(receiver,(struct sockaddr*)&local,&address_size) || !local.sin_port)return 13;
    WSAEVENT event=WSACreateEvent();
    if(event==WSA_INVALID_EVENT)return 14;
    receive_op.hEvent=event;
    short_op.hEvent=event;
    ioctl_op.hEvent=event;
    cancel_op.hEvent=event;
    buffers[0].buf=first;
    buffers[0].len=sizeof first;
    buffers[1].buf=second;
    buffers[1].len=sizeof second;
    second[4]=0x71;

    DWORD received=0,flags=0;
    address_size=sizeof peer;
    if(WSARecvFrom(receiver,buffers,2,NULL,&flags,(struct sockaddr*)&peer,&address_size,&receive_op,NULL)!=SOCKET_ERROR ||
       WSAGetLastError()!=WSA_IO_PENDING || receive_op.Internal!=0x103)return 15;
    if(WSAGetOverlappedResult(receiver,&receive_op,&received,FALSE,&flags) ||
       WSAGetLastError()!=WSA_IO_INCOMPLETE)return 16;
    if(sendto(sender,message,sizeof message,0,(struct sockaddr*)&local,sizeof local)!=sizeof message)return 17;
    if(WSAWaitForMultipleEvents(1,&event,FALSE,700,FALSE)!=WSA_WAIT_EVENT_0)return 18;
    if(!WSAGetOverlappedResult(receiver,&receive_op,&received,FALSE,&flags) ||
       received!=sizeof message || receive_op.InternalHigh!=sizeof message || flags ||
       first[0]!='s' || first[1]!='l' || second[0]!='i' || second[2]!='e' || second[3] ||
       second[4]!=0x71 || address_size!=sizeof peer || peer.sin_addr.s_addr!=local.sin_addr.s_addr)return 19;

    if(!WSAResetEvent(event))return 40;
    buffers[1].len=0;
    address_size=sizeof peer;
    flags=0;
    if(WSARecvFrom(receiver,buffers,2,NULL,&flags,(struct sockaddr*)&peer,&address_size,&short_op,NULL)!=SOCKET_ERROR ||
       WSAGetLastError()!=WSA_IO_PENDING)return 41;
    if(sendto(sender,message,sizeof message,0,(struct sockaddr*)&local,sizeof local)!=sizeof message)return 42;
    if(WSAWaitForMultipleEvents(1,&event,FALSE,700,FALSE)!=WSA_WAIT_EVENT_0)return 43;
    flags=0x6712;
    received=0;
    if(WSAGetOverlappedResult(receiver,&short_op,&received,FALSE,&flags) || WSAGetLastError()!=WSAEMSGSIZE ||
       received!=2 || flags!=0x6712 || short_op.Internal!=0x80000005u || short_op.InternalHigh!=2 ||
       first[0]!='s' || first[1]!='l' || second[4]!=0x71)return 44;
    buffers[1].len=sizeof second;
    flags=0;

    if(!WSAResetEvent(event))return 20;
    DWORD available=0,out_length=0;
    if(WSAIoctl(receiver,FIONREAD,NULL,0,&available,sizeof available,&out_length,&ioctl_op,NULL) &&
       WSAGetLastError()!=WSA_IO_PENDING)return 21;
    if(WSAWaitForMultipleEvents(1,&event,FALSE,700,FALSE)!=WSA_WAIT_EVENT_0 ||
       !WSAGetOverlappedResult(receiver,&ioctl_op,&received,FALSE,&flags) ||
       received || out_length!=4 || available!=0)return 22;
    if(sendto(sender,message,sizeof message,0,(struct sockaddr*)&local,sizeof local)!=sizeof message)return 23;
    available=0;
    if(WSAIoctl(receiver,FIONREAD,NULL,0,&available,sizeof available,&out_length,NULL,NULL) ||
       available!=sizeof message || out_length!=4)return 24;
    if(WSARecv(receiver,buffers,2,&received,&flags,NULL,NULL) || received!=sizeof message)return 25;

    if(WSARecv(receiver,buffers,2,NULL,&flags,&callback_op,completed)!=SOCKET_ERROR ||
       WSAGetLastError()!=WSA_IO_PENDING || callback_calls)return 26;
    if(sendto(sender,message,sizeof message,0,(struct sockaddr*)&local,sizeof local)!=sizeof message)return 27;
    if(SleepEx(700,TRUE)!=WAIT_IO_COMPLETION || callback_calls!=1 || callback_status ||
       callback_bytes!=sizeof message || callback_flags || callback_pointer!=&callback_op || first[0]!='s')return 28;

    if(!WSAResetEvent(event))return 29;
    if(WSARecv(receiver,buffers,2,NULL,&flags,&cancel_op,NULL)!=SOCKET_ERROR ||
       WSAGetLastError()!=WSA_IO_PENDING)return 30;
    if(closesocket(receiver) || WSAWaitForMultipleEvents(1,&event,FALSE,700,FALSE)!=WSA_WAIT_EVENT_0)return 31;
    if(cancel_op.Internal!=0xc0000120u || cancel_op.InternalHigh)return 32;
    if(!WSACloseEvent(event) || closesocket(sender) || WSACleanup())return 33;
    return 0;
}

void probe(void) { ExitProcess(check()); }
