#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

static struct { WSADATA info; DWORD canary; } startup;
static struct sockaddr_in local, peer, udp_local;
static struct sockaddr_in6 ipv6_local, ipv6_peer;
static fd_set read_set, write_set;
static struct timeval ready = {0,500000}, immediate = {0,0};
static char hostname[256], data[32];
static const char tcp_message[] = "tcp";
static const char udp_message[] = "udp";

static int check(void) {
    if(socket(AF_INET,SOCK_STREAM,IPPROTO_TCP)!=INVALID_SOCKET || WSAGetLastError()!=WSANOTINITIALISED) return 10;
    startup.canary=0x152acdef;
    if(sizeof(WSADATA)!=400 || WSAStartup(MAKEWORD(2,2),&startup.info) ||
       startup.info.wVersion!=MAKEWORD(2,2) || !startup.info.szDescription[0] ||
       startup.canary!=0x152acdef) return 11;
    if(WSAStartup(MAKEWORD(2,0),&startup.info) || WSACleanup()) return 12;
    if(ntohs(htons(57123))!=57123 || ntohl(htonl(0x23f8b621))!=0x23f8b621) return 13;
    HMODULE winsock=GetModuleHandleA("ws2_32.dll");
    typedef u_short (WSAAPI *PortSwap)(u_short);
    PortSwap named=(PortSwap)GetProcAddress(winsock,"htons");
    PortSwap ordinal=(PortSwap)GetProcAddress(winsock,MAKEINTRESOURCEA(9));
    if(!named || !ordinal || named(0x3142)!=0x4231 || ordinal(0x3142)!=0x4231)return 49;
    if(gethostname(hostname,sizeof hostname) || !hostname[0]) return 14;
    local.sin_family=AF_INET;
    local.sin_addr.s_addr=inet_addr("127.0.0.1");
    if(local.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)) return 15;
    const char* ip=inet_ntoa(local.sin_addr);
    if(!ip || ip[0]!='1' || ip[7]!='.' || ip[8]!='1' || ip[9]) return 16;

    SOCKET server=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    SOCKET client=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(server==INVALID_SOCKET || client==INVALID_SOCKET) return 17;
    if(bind(server,(struct sockaddr*)&local,sizeof local) || listen(server,2)) return 18;
    int length=sizeof local;
    if(getsockname(server,(struct sockaddr*)&local,&length) || length!=sizeof local || !local.sin_port) return 19;
    u_long mode=1;
    if(ioctlsocket(client,FIONBIO,&mode)) return 20;
    if(connect(client,(struct sockaddr*)&local,sizeof local) && WSAGetLastError()!=WSAEWOULDBLOCK) return 21;
    FD_ZERO(&write_set);FD_SET(client,&write_set);
    if(select(0,NULL,&write_set,NULL,&ready)!=1 || !FD_ISSET(client,&write_set)) return 22;
    length=sizeof peer;
    SOCKET accepted=accept(server,(struct sockaddr*)&peer,&length);
    if(accepted==INVALID_SOCKET || length!=sizeof peer || peer.sin_family!=AF_INET) return 23;
    length=sizeof peer;
    if(getpeername(client,(struct sockaddr*)&peer,&length) || peer.sin_port!=local.sin_port) return 24;
    if(recv(client,data,sizeof data,0)!=SOCKET_ERROR || WSAGetLastError()!=WSAEWOULDBLOCK) return 25;
    if(send(client,tcp_message,sizeof tcp_message,0)!=sizeof tcp_message) return 26;
    FD_ZERO(&read_set);FD_SET(accepted,&read_set);
    if(select(0,&read_set,NULL,NULL,&ready)!=1 || !FD_ISSET(accepted,&read_set)) return 27;
    u_long available=0;
    if(ioctlsocket(accepted,FIONREAD,&available) || available!=sizeof tcp_message) return 28;
    if(recv(accepted,data,sizeof data,0)!=sizeof tcp_message || data[0]!='t' || data[2]!='p' || data[3]) return 29;
    if(shutdown(client,SD_SEND) || recv(accepted,data,sizeof data,0)!=0) return 30;
    if(closesocket(accepted) || closesocket(client) || closesocket(server)) return 31;

    SOCKET input=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    SOCKET output=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(input==INVALID_SOCKET || output==INVALID_SOCKET) return 32;
    udp_local.sin_family=AF_INET;
    udp_local.sin_addr.s_addr=inet_addr("127.0.0.1");
    if(bind(input,(struct sockaddr*)&udp_local,sizeof udp_local)) return 33;
    length=sizeof udp_local;
    if(getsockname(input,(struct sockaddr*)&udp_local,&length) || !udp_local.sin_port) return 34;
    const DWORD timeout=35;
    if(setsockopt(input,SOL_SOCKET,SO_RCVTIMEO,(const char*)&timeout,sizeof timeout)) return 35;
    DWORD actual=0;
    length=sizeof actual;
    if(getsockopt(input,SOL_SOCKET,SO_RCVTIMEO,(char*)&actual,&length) ||
       actual!=timeout || length!=sizeof actual) return 36;
    FD_ZERO(&read_set);FD_SET(input,&read_set);
    if(select(0,&read_set,NULL,NULL,&immediate) || read_set.fd_count) return 37;
    if(recv(input,data,sizeof data,0)!=SOCKET_ERROR || WSAGetLastError()!=WSAETIMEDOUT) return 38;
    if(sendto(output,udp_message,sizeof udp_message,0,(struct sockaddr*)&udp_local,sizeof udp_local)!=sizeof udp_message) return 39;
    length=sizeof peer;
    if(recvfrom(input,data,sizeof data,0,(struct sockaddr*)&peer,&length)!=sizeof udp_message ||
       data[0]!='u' || data[2]!='p' || data[3] || length!=sizeof peer ||
       peer.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)) return 40;
    if(closesocket(input) || closesocket(output)) return 41;
    SOCKET ipv6_input=socket(AF_INET6,SOCK_DGRAM,IPPROTO_UDP);
    if(ipv6_input!=INVALID_SOCKET) {
        SOCKET ipv6_output=socket(AF_INET6,SOCK_DGRAM,IPPROTO_UDP);
        if(ipv6_output==INVALID_SOCKET)return 43;
        ipv6_local.sin6_family=AF_INET6;
        ipv6_local.sin6_addr.u.Byte[15]=1;
        if(bind(ipv6_input,(struct sockaddr*)&ipv6_local,sizeof ipv6_local))return 44;
        length=sizeof ipv6_local;
        if(getsockname(ipv6_input,(struct sockaddr*)&ipv6_local,&length) ||
           length!=sizeof ipv6_local || !ipv6_local.sin6_port)return 45;
        if(sendto(ipv6_output,udp_message,sizeof udp_message,0,(struct sockaddr*)&ipv6_local,
                  sizeof ipv6_local)!=sizeof udp_message)return 46;
        length=sizeof ipv6_peer;
        if(recvfrom(ipv6_input,data,sizeof data,0,(struct sockaddr*)&ipv6_peer,&length)!=sizeof udp_message ||
           length!=sizeof ipv6_peer || ipv6_peer.sin6_family!=AF_INET6 ||
           ipv6_peer.sin6_addr.u.Byte[15]!=1)return 47;
        if(closesocket(ipv6_input) || closesocket(ipv6_output))return 48;
    }
    if(WSACleanup()) return 42;
    return 0;
}

void probe(void) { ExitProcess(check()); }
