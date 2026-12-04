#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>

#define SOCKET_NOTICE (WM_APP+11)
#define NEW_NOTICE (WM_APP+12)
static WSADATA startup;
static WNDCLASSEXA window_class;
static MSG message;
static struct sockaddr_in address;
static volatile SOCKET seen_socket;
static volatile LPARAM seen_payload;
static volatile UINT seen_message;

LRESULT CALLBACK socket_window(HWND window,UINT type,WPARAM first,LPARAM second) {
    if(type==SOCKET_NOTICE || type==NEW_NOTICE) {
        seen_socket=(SOCKET)first;
        seen_payload=second;
        seen_message=type;
        return 0;
    }
    return DefWindowProcA(window,type,first,second);
}

static int next_event(HWND window) {
    if(GetMessageA(&message,window,SOCKET_NOTICE,NEW_NOTICE)<=0)return 0;
    seen_message=0;
    DispatchMessageA(&message);
    return seen_message==message.message && seen_socket==(SOCKET)message.wParam &&
        seen_payload==message.lParam;
}

static int expect(HWND window,SOCKET socket,UINT type,int event,int error) {
    return next_event(window) && seen_socket==socket && seen_message==type &&
        WSAGETSELECTEVENT(seen_payload)==event && WSAGETSELECTERROR(seen_payload)==error;
}

static UINT tcp(HWND window) {
    SOCKET listener=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    SOCKET client=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(listener==INVALID_SOCKET || client==INVALID_SOCKET)return 10;
    address.sin_port=0;
    if(bind(listener,(const struct sockaddr*)&address,sizeof address) || listen(listener,2))return 11;
    int bytes=sizeof address;
    if(getsockname(listener,(struct sockaddr*)&address,&bytes))return 12;
    if(WSAAsyncSelect(listener,window,SOCKET_NOTICE,FD_ACCEPT|FD_READ|FD_CLOSE) ||
       WSAAsyncSelect(client,window,SOCKET_NOTICE,FD_CONNECT|FD_WRITE))return 13;
    u_long blocking=0;
    if(ioctlsocket(client,FIONBIO,&blocking)!=SOCKET_ERROR || WSAGetLastError()!=WSAEINVAL)return 14;
    if(connect(client,(const struct sockaddr*)&address,sizeof address) &&
       WSAGetLastError()!=WSAEWOULDBLOCK)return 15;
    unsigned events=0;
    for(unsigned i=0;i<3;++i) {
        if(!next_event(window) || seen_message!=SOCKET_NOTICE || WSAGETSELECTERROR(seen_payload))return 16;
        const int event=WSAGETSELECTEVENT(seen_payload);
        if(seen_socket==client && event==FD_CONNECT && !(events&1))events|=1;
        else if(seen_socket==client && event==FD_WRITE && (events&1) && !(events&2))events|=2;
        else if(seen_socket==listener && event==FD_ACCEPT && !(events&4))events|=4;
        else return 17;
    }
    if(events!=7)return 18;
    SOCKET accepted=accept(listener,NULL,NULL);
    if(accepted==INVALID_SOCKET || accepted==listener || accepted==client)return 19;
    if(send(client,"AB",2,0)!=2 || !expect(window,accepted,SOCKET_NOTICE,FD_READ,0))return 20;
    char data=0;
    if(recv(accepted,&data,1,0)!=1 || data!='A')return 21;
    if(!expect(window,accepted,SOCKET_NOTICE,FD_READ,0) ||
       recv(accepted,&data,1,0)!=1 || data!='B')return 22;
    if(shutdown(client,SD_SEND) || !expect(window,accepted,SOCKET_NOTICE,FD_CLOSE,0) ||
       recv(accepted,&data,1,0)!=0)return 23;
    if(closesocket(accepted) || closesocket(client) || closesocket(listener))return 24;
    return 0;
}

static UINT udp(HWND window) {
    SOCKET input=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    SOCKET output=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(input==INVALID_SOCKET || output==INVALID_SOCKET)return 30;
    address.sin_port=0;
    int bytes=sizeof address;
    if(bind(input,(const struct sockaddr*)&address,sizeof address) ||
       getsockname(input,(struct sockaddr*)&address,&bytes))return 31;
    if(WSAAsyncSelect(input,window,SOCKET_NOTICE,FD_READ) ||
       WSAAsyncSelect(input,window,NEW_NOTICE,FD_READ))return 32;
    if(sendto(output,"U",1,0,(const struct sockaddr*)&address,sizeof address)!=1 ||
       !expect(window,input,NEW_NOTICE,FD_READ,0))return 33;
    char data=0;
    if(recvfrom(input,&data,1,0,NULL,NULL)!=1 || data!='U')return 34;
    if(WSAAsyncSelect(input,window,0,0))return 35;
    u_long blocking=0;
    if(ioctlsocket(input,FIONBIO,&blocking))return 36;
    if(sendto(output,"V",1,0,(const struct sockaddr*)&address,sizeof address)!=1 ||
       recvfrom(input,&data,1,0,NULL,NULL)!=1 || data!='V')return 37;
    Sleep(20);
    if(PeekMessageA(&message,window,SOCKET_NOTICE,NEW_NOTICE,PM_REMOVE))return 38;
    if(closesocket(input) || closesocket(output))return 39;
    return 0;
}

static UINT refused(HWND window) {
    SOCKET reserved=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    SOCKET client=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(reserved==INVALID_SOCKET || client==INVALID_SOCKET)return 40;
    address.sin_port=0;
    int length=sizeof address;
    if(bind(reserved,(const struct sockaddr*)&address,sizeof address) ||
       getsockname(reserved,(struct sockaddr*)&address,&length) ||
       WSAAsyncSelect(client,window,SOCKET_NOTICE,FD_CONNECT))return 41;
    if(connect(client,(const struct sockaddr*)&address,sizeof address)==0)return 42;
    if(WSAGetLastError()==WSAEWOULDBLOCK) {
        if(!expect(window,client,SOCKET_NOTICE,FD_CONNECT,WSAECONNREFUSED))return 43;
    } else if(WSAGetLastError()!=WSAECONNREFUSED)return 44;
    if(closesocket(client) || closesocket(reserved))return 45;
    return 0;
}

static UINT check(void) {
    if(WSAStartup(MAKEWORD(2,2),&startup))return 1;
    window_class.cbSize=sizeof window_class;
    window_class.hInstance=GetModuleHandleA(NULL);
    window_class.lpfnWndProc=socket_window;
    window_class.lpszClassName="Win2WinSocketWindowFixture";
    if(!RegisterClassExA(&window_class))return 2;
    HWND window=CreateWindowExA(0,window_class.lpszClassName,"Win2Win Winsock notifications",
        WS_OVERLAPPEDWINDOW,0,0,80,80,NULL,NULL,window_class.hInstance,NULL);
    if(!window)return 3;
    address.sin_family=AF_INET;
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    const UINT stream=tcp(window);
    if(stream)return stream;
    const UINT datagram=udp(window);
    if(datagram)return datagram;
    const UINT failure=refused(window);
    if(failure)return failure;
    if(!DestroyWindow(window) || WSACleanup())return 4;
    return 0;
}

void probe(void) { ExitProcess(check()); }
