#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <mswsock.h>
#endif
#include "win2win/winsock.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include <bit>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <list>

namespace wr {
#ifdef _WIN32
namespace {

constexpr U32 guest_invalid_socket=0xffffffffu;
constexpr U32 max_io_bytes=16u*1024u*1024u;
using Clock=std::chrono::steady_clock;
using SocketOwner=std::shared_ptr<struct Socket>;

int signed32(U32 value) {return std::bit_cast<std::int32_t>(value);}

bool offline_mode() {
    const char* v=std::getenv("WIN2WIN_OFFLINE");
    return v && v[0] && v[0]!='0';
}

bool is_loopback_sockaddr(const sockaddr* sa,int len) {
    if(!sa || len<int(sizeof(ADDRESS_FAMILY)))return false;
    if(sa->sa_family==AF_INET && len>=int(sizeof(sockaddr_in))) {
        const auto* in=reinterpret_cast<const sockaddr_in*>(sa);
        return (ntohl(in->sin_addr.s_addr)>>24)==127u;
    }
    if(sa->sa_family==AF_INET6 && len>=int(sizeof(sockaddr_in6))) {
        const auto* in6=reinterpret_cast<const sockaddr_in6*>(sa);
        return IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr)!=0;
    }
    return false;
}

struct Socket {
    SOCKET native=INVALID_SOCKET;
    bool nonblocking{};
    U32 receive_timeout{},send_timeout{};
    ~Socket(){if(native!=INVALID_SOCKET)::closesocket(native);}
};

struct Address {
    sockaddr_storage bytes{};
    int length{};
    sockaddr* ptr(){return reinterpret_cast<sockaddr*>(&bytes);}
};

class SocketOutput {
public:
    SocketOutput(Process& process,U32 address,U32 size_pointer)
        :p(process),address_(address),size_pointer_(size_pointer) {}

    bool validate() {
        if(!address_)return true;
        if(!size_pointer_)return false;
        p.memory.check(size_pointer_,4,Memory::Read|Memory::Write);
        const auto capacity=signed32(p.memory.load(size_pointer_,32));
        if(capacity<0)return false;
        size_=std::min<int>(capacity,sizeof(sockaddr_storage));
        p.memory.check(address_,std::size_t(size_),Memory::Write);
        return true;
    }
    sockaddr* ptr() {return address_?native_.ptr():nullptr;}
    int* length() {
        native_.length=size_;
        return address_?&native_.length:nullptr;
    }
    void publish() {
        if(!address_)return;
        if(native_.length<0 || native_.length>size_)return;
        const auto* bytes=reinterpret_cast<const std::uint8_t*>(&native_.bytes);
        p.memory.copy_in(address_,std::span(bytes,std::size_t(native_.length)));
        p.memory.store(size_pointer_,U32(native_.length),32);
    }
private:
    Process& p;
    U32 address_,size_pointer_;
    int size_{};
    Address native_;
};

struct SocketSet {
    U32 address{};
    std::vector<std::pair<U32,SocketOwner>> entries;
    fd_set native{};

    fd_set* refresh() {
        if(!address)return nullptr;
        native.fd_count=u_int(entries.size());
        for(std::size_t i=0;i<entries.size();++i)native.fd_array[i]=entries[i].second->native;
        return &native;
    }
    void publish(Process& p) {
        if(!address)return;
        U32 written=0;
        for(const auto& [token,owner]:entries) {
            if(!FD_ISSET(owner->native,&native))continue;
            p.memory.store(address+4+written*4,token,32);
            ++written;
        }
        p.memory.store(address,written,32);
    }
};

bool socket_option(int level,int option) {
    if(level==SOL_SOCKET) {
        switch(option) {
        case SO_BROADCAST:case SO_REUSEADDR:case SO_EXCLUSIVEADDRUSE:case SO_KEEPALIVE:
        case SO_RCVBUF:case SO_SNDBUF:case SO_RCVTIMEO:case SO_SNDTIMEO:
        case SO_ERROR:case SO_TYPE:case SO_LINGER:case SO_DONTLINGER:case SO_OOBINLINE:
        case SO_ACCEPTCONN:case SO_MAX_MSG_SIZE:return true;
        default:return false;
        }
    }
    if(level==IPPROTO_IP) {
        switch(option) {
        case IP_TTL:case IP_TOS:case IP_MULTICAST_TTL:case IP_MULTICAST_IF:
        case IP_MULTICAST_LOOP:case IP_ADD_MEMBERSHIP:case IP_DROP_MEMBERSHIP:return true;
        default:return false;
        }
    }
    if(level==IPPROTO_IPV6) {
        switch(option) {
        case IPV6_V6ONLY:case IPV6_UNICAST_HOPS:case IPV6_MULTICAST_HOPS:
        case IPV6_MULTICAST_IF:case IPV6_MULTICAST_LOOP:case IPV6_JOIN_GROUP:case IPV6_LEAVE_GROUP:return true;
        default:return false;
        }
    }
    return level==IPPROTO_TCP && option==TCP_NODELAY;
}

constexpr std::size_t lookup_capacity=64u*1024u;

class LookupResult {
public:
    LookupResult(U32 base,std::size_t size):base_(base),bytes_(size) {}

    void put_word(std::size_t offset,U32 word,std::size_t count=4) {
        for(std::size_t i=0;i<count;++i)bytes_.at(offset+i)=std::uint8_t(word>>(i*8));
    }

    U32 text(const char* value) {
        if(!value)return 0;
        return append(std::span(reinterpret_cast<const std::uint8_t*>(value),std::strlen(value)+1));
    }

    U32 list(char* const* values,std::size_t length=0) {
        if(!values)return 0;
        std::vector<U32> guest;
        for(std::size_t i=0;values[i];++i) {
            if(i>=512)throw std::length_error("Winsock lookup list is too large");
            if(length) {
                const auto* start=reinterpret_cast<const std::uint8_t*>(values[i]);
                guest.push_back(append(std::span(start,length)));
            } else {
                guest.push_back(text(values[i]));
            }
        }
        guest.push_back(0);
        const auto padding=(4-(bytes_.size()%4))%4;
        const std::array<std::uint8_t,3> zero{};
        append(std::span(zero).first(padding));
        const auto start=bytes_.size();
        const auto total=guest.size()*4;
        if(total>lookup_capacity-start)throw std::length_error("Winsock lookup exceeds guest storage");
        bytes_.resize(start+total);
        for(std::size_t i=0;i<guest.size();++i)put_word(start+i*4,guest[i]);
        return base_+U32(start);
    }

    U32 publish(Process& p) const {
        p.memory.copy_in(base_,bytes_);
        return base_;
    }

private:
    U32 base_;
    std::vector<std::uint8_t> bytes_;

    U32 append(std::span<const std::uint8_t> bytes) {
        const auto start=bytes_.size();
        if(bytes.size()>lookup_capacity-start)throw std::length_error("Winsock lookup exceeds guest storage");
        bytes_.insert(bytes_.end(),bytes.begin(),bytes.end());
        return base_+U32(start);
    }
};

struct LookupStorage {U32 host{},protocol{},service{};};


constexpr U32 overlapped_size=20;
constexpr U32 pending_status=0x103;
constexpr U32 cancelled_status=0xc0000120;
constexpr U32 buffer_overflow_status=0x80000005;
constexpr U32 unsuccessful_status=0xc0000001;
constexpr U32 max_pending_operations=128;

struct AsyncSelection {
    U32 window{},message{};
};

struct NativeEventCloser {
    void operator()(void* event) const {::CloseHandle(event);}
};
constexpr std::size_t max_queued_receive_bytes=64u*1024u*1024u;

struct Overlapped {
    U32 address{},socket{},thread{},callback{};
    std::shared_ptr<Win32State::Event> event;
};

struct Completion {
    U32 socket{},bytes{},flags{},error{};
};

struct Receive {
    Receive(Process& p,U32 address,U32 address_size):peer(p,address,address_size) {}
    SocketOutput peer;
    SocketOwner socket;
    Overlapped overlap;
    std::vector<std::pair<U32,U32>> buffers;
    std::vector<WSABUF> native;
    std::vector<char> payload;
    DWORD input_flags{},flags{},length{};
    U32 failure{};
    bool datagram{};

    bool attempt() {
        length=0;
        flags=input_flags;
        if(socket->native==INVALID_SOCKET) {failure=WSA_OPERATION_ABORTED;return true;}
        const auto result=datagram?
            ::WSARecvFrom(socket->native,native.data(),DWORD(native.size()),&length,&flags,
                peer.ptr(),peer.length(),nullptr,nullptr):
            ::WSARecv(socket->native,native.data(),DWORD(native.size()),&length,&flags,nullptr,nullptr);
        failure=result==SOCKET_ERROR?U32(::WSAGetLastError()):0;
        return failure!=WSAEWOULDBLOCK;
    }
    bool has_data() const {return !failure || failure==WSAEMSGSIZE;}
    void publish(Process& p) {
        std::size_t offset=0,remaining=length;
        for(const auto& [address,capacity]:buffers) {
            const auto written=std::min<std::size_t>(remaining,capacity);
            if(written)p.memory.copy_in(address,
                std::span(reinterpret_cast<const std::uint8_t*>(payload.data())+offset,written));
            offset+=capacity;
            remaining-=written;
        }
        peer.publish();
    }
};


class Winsock final:public WinsockBackend {
public:
    explicit Winsock(Process& process):p(process) {}
    ~Winsock() override {
        sockets.clear();
        while(startups) {::WSACleanup();--startups;}
    }
    void install();
    void poll(bool force) override;
    bool has_pending_io() const override {return !receive_queue.empty() || !selections.empty();}

private:
    Process& p;
    U32 startups{};
    std::map<U32,SocketOwner> sockets;
    std::map<U32,U32> inet_strings;
    std::map<U32,LookupStorage> lookups;
    std::list<std::unique_ptr<Receive>> receive_queue;
    std::map<U32,U32> pending_receives;
    std::size_t queued_bytes{};
    Clock::time_point next_io_poll{};
    std::unique_ptr<void,NativeEventCloser> notification_event;
    std::map<U32,AsyncSelection> selections;
    std::map<U32,Completion> completions;

    bool read_overlap(Overlapped& spec,U32 socket_token,U32 address,U32 callback);
    void mark_pending(const Overlapped& spec);
    void complete(const Overlapped& spec,U32 count,U32 flags,U32 failure);
    void cancel_receives(U32 token);
    void poll_socket_notifications();
    U32 set_nonblocking(U32 token,Socket& socket,bool enabled);

    U32 arg(unsigned index){return p.argument(index);}
    U32 error(int code){p.set_error(U32(code));return guest_invalid_socket;}
    U32 result(int value){return value==SOCKET_ERROR?error(::WSAGetLastError()):U32(value);}
    bool started(){
        if(startups)return true;
        error(WSANOTINITIALISED);
        return false;
    }
    SocketOwner socket(U32 token) {
        if(!started())return {};
        const auto found=sockets.find(token);
        if(found!=sockets.end())return found->second;
        error(WSAENOTSOCK);
        return {};
    }
    U32 save_socket(SOCKET native) {
        if(native==INVALID_SOCKET)return error(::WSAGetLastError());
        Socket owned;
        owned.native=native;
        u_long enabled=1;
        if(::ioctlsocket(native,FIONBIO,&enabled)==SOCKET_ERROR)return error(::WSAGetLastError());
        auto entry=std::make_shared<Socket>();
        entry->native=std::exchange(owned.native,INVALID_SOCKET);
        const auto token=p.state().next_handle;
        sockets.emplace(token,std::move(entry));
        p.state().next_handle+=16;
        return token;
    }

    std::optional<Address> read_address(U32 address,int length) {
        if(!address || length<int(sizeof(ADDRESS_FAMILY)) || length>int(sizeof(sockaddr_storage)))return {};
        Address value;
        value.length=length;
        p.memory.copy_out(address,std::span(reinterpret_cast<std::uint8_t*>(&value.bytes),std::size_t(length)));
        return value;
    }
    Clock::time_point deadline(U32 requested=0) const {
        const auto maximum=p.options.wait_budget_ms;
        return Clock::now()+std::chrono::milliseconds(requested?std::min(requested,maximum):maximum);
    }
    bool yield_until(Clock::time_point end) {
        p.poll_async_io(true);
        const auto now=Clock::now();
        if(now>=end || p.exited())return false;
        if(!p.schedule_guest_worker())
            std::this_thread::sleep_until(std::min(end,now+std::chrono::milliseconds(1)));
        return true;
    }
    template<class Operation>
    auto blocking(Socket& s,U32 timeout,Operation operation) {
        using Result=decltype(operation(s.native));
        constexpr auto failure=Result(-1);
        const auto end=deadline(timeout);
        for(;;) {
            if(s.native==INVALID_SOCKET) {
                p.set_error(WSAENOTSOCK);
                return failure;
            }
            const auto value=operation(s.native);
            if(value!=failure)return value;
            const auto code=::WSAGetLastError();
            if(s.nonblocking || code!=WSAEWOULDBLOCK) {
                p.set_error(U32(code));
                return failure;
            }
            if(!yield_until(end)) {
                p.set_error(WSAETIMEDOUT);
                return failure;
            }
        }
    }

    U32 startup();
    U32 cleanup();
    U32 create();
    U32 close();
    U32 accept_socket();
    U32 connect_socket();
    U32 bind_socket();
    U32 inquire_address(bool peer);
    U32 option(bool set);
    U32 ioctl();
    U32 transfer(bool sending,bool datagram);
    U32 socket_select();
    U32 inet_string();
    U32 hostname();
    U32 host_lookup(bool reverse);
    U32 protocol_lookup();
    U32 service_lookup();
    U32 scatter_receive(bool datagram);
    U32 overlapped_result();
    U32 extended_ioctl();
    U32 async_select();
};

U32 Winsock::startup() {
    constexpr U32 guest_size=400;
    const auto pointer=arg(1);
    if(!pointer)return WSAEFAULT;
    p.memory.check(pointer,guest_size,Memory::Write);
    WSADATA native{};
    const auto status=::WSAStartup(WORD(arg(0)),&native);
    if(status)return U32(status);
    ++startups;
    std::array<std::uint8_t,guest_size> guest{};
    const auto put_word=[&](U32 offset,WORD value) {
        guest[offset]=std::uint8_t(value);
        guest[offset+1]=std::uint8_t(value>>8u);
    };
    put_word(0,native.wVersion);
    put_word(2,native.wHighVersion);
    static_assert(sizeof native.szDescription==257 && sizeof native.szSystemStatus==129);
    std::memcpy(guest.data()+4,native.szDescription,sizeof native.szDescription);
    std::memcpy(guest.data()+261,native.szSystemStatus,sizeof native.szSystemStatus);
    put_word(390,native.iMaxSockets);
    put_word(392,native.iMaxUdpDg);
    p.memory.copy_in(pointer,guest);
    return 0;
}

U32 Winsock::cleanup() {
    if(!started())return guest_invalid_socket;
    if(startups==1) {
        for(auto& [token,s]:sockets) {
            ::closesocket(s->native);
            s->native=INVALID_SOCKET;
            cancel_receives(token);
        }
        sockets.clear();
        selections.clear();
        notification_event.reset();
    }
    const auto status=::WSACleanup();
    if(!status)--startups;
    return result(status);
}

U32 Winsock::create() {
    if(!started())return guest_invalid_socket;
    const auto family=signed32(arg(0));
    if(family!=AF_INET && family!=AF_INET6 && family!=AF_UNSPEC)return error(WSAEAFNOSUPPORT);
    return save_socket(::socket(family,signed32(arg(1)),signed32(arg(2))));
}

U32 Winsock::close() {
    const auto token=arg(0);
    const auto s=socket(token);
    if(!s)return guest_invalid_socket;
    const auto status=::closesocket(s->native);
    if(status==SOCKET_ERROR)return error(::WSAGetLastError());
    s->native=INVALID_SOCKET;
    sockets.erase(token);
    selections.erase(token);
    cancel_receives(token);
    return 0;
}

U32 Winsock::accept_socket() {
    const auto listener=arg(0);
    const auto s=socket(listener);
    if(!s)return guest_invalid_socket;
    SocketOutput address(p,arg(1),arg(2));
    if(!address.validate())return error(WSAEFAULT);
    const auto native=blocking(*s,s->receive_timeout,[&](SOCKET value){
        return ::accept(value,address.ptr(),address.length());
    });
    if(native==INVALID_SOCKET)return guest_invalid_socket;
    const auto token=save_socket(native);
    if(token==guest_invalid_socket)return token;
    sockets.at(token)->nonblocking=s->nonblocking;
    sockets.at(token)->receive_timeout=s->receive_timeout;
    sockets.at(token)->send_timeout=s->send_timeout;
    // Accepted sockets inherit the native event registration and its mask.
    if(const auto found=selections.find(listener);found!=selections.end())
        selections.emplace(token,found->second);
    address.publish();
    return token;
}

U32 Winsock::connect_socket() {
    const auto s=socket(arg(0));
    if(!s)return guest_invalid_socket;
    auto address=read_address(arg(1),signed32(arg(2)));
    if(!address)return error(WSAEFAULT);
    if(offline_mode() && !is_loopback_sockaddr(address->ptr(),address->length))
        return error(WSAENETUNREACH);
    const auto status=::connect(s->native,address->ptr(),address->length);
    if(!status)return 0;
    const auto code=::WSAGetLastError();
    if(s->nonblocking || code!=WSAEWOULDBLOCK)return error(code);
    const auto end=deadline(s->send_timeout);
    do {
        if(s->native==INVALID_SOCKET)return error(WSAENOTSOCK);
        fd_set written{},failed{};
        FD_SET(s->native,&written);FD_SET(s->native,&failed);
        timeval immediate{};
        const auto count=::select(0,nullptr,&written,&failed,&immediate);
        if(count==SOCKET_ERROR)return error(::WSAGetLastError());
        if(count) {
            int pending_error=0,length=sizeof pending_error;
            if(::getsockopt(s->native,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&pending_error),&length))
                return error(::WSAGetLastError());
            return pending_error?error(pending_error):0;
        }
    } while(yield_until(end));
    return error(WSAETIMEDOUT);
}

U32 Winsock::bind_socket() {
    const auto s=socket(arg(0));
    if(!s)return guest_invalid_socket;
    auto address=read_address(arg(1),signed32(arg(2)));
    if(!address)return error(WSAEFAULT);
    return result(::bind(s->native,address->ptr(),address->length));
}

U32 Winsock::inquire_address(bool peer) {
    const auto s=socket(arg(0));
    if(!s)return guest_invalid_socket;
    SocketOutput address(p,arg(1),arg(2));
    if(!address.validate() || !address.ptr())return error(WSAEFAULT);
    const auto status=peer?::getpeername(s->native,address.ptr(),address.length()):
        ::getsockname(s->native,address.ptr(),address.length());
    if(!status)address.publish();
    return result(status);
}

U32 Winsock::option(bool set) {
    const auto s=socket(arg(0));
    if(!s)return guest_invalid_socket;
    const auto level=signed32(arg(1)),name=signed32(arg(2));
    if(!socket_option(level,name))return error(WSAENOPROTOOPT);
    const auto buffer=arg(3),length_arg=arg(4);
    if(!buffer || (!set && !length_arg))return error(WSAEFAULT);
    if(!set)p.memory.check(length_arg,4,Memory::Read|Memory::Write);
    auto length=signed32(set?length_arg:p.memory.load(length_arg,32));
    std::array<char,256> value{};
    if(length<0 || std::size_t(length)>value.size())return error(WSAEFAULT);
    auto bytes=std::span(reinterpret_cast<std::uint8_t*>(value.data()),std::size_t(length));
    if(set) {
        p.memory.copy_out(buffer,bytes);
        const auto status=::setsockopt(s->native,level,name,value.data(),length);
        if(!status && level==SOL_SOCKET && length>=4) {
            DWORD time=0;
            std::memcpy(&time,value.data(),sizeof time);
            if(name==SO_RCVTIMEO)s->receive_timeout=time;
            if(name==SO_SNDTIMEO)s->send_timeout=time;
        }
        return result(status);
    }
    p.memory.check(buffer,std::size_t(length),Memory::Write);
    const auto status=::getsockopt(s->native,level,name,value.data(),&length);
    if(!status && length>=0 && std::size_t(length)<=bytes.size()) {
        p.memory.copy_in(buffer,bytes.first(std::size_t(length)));
        p.memory.store(length_arg,U32(length),32);
    }
    return result(status);
}

U32 Winsock::set_nonblocking(U32 token,Socket& socket,bool enabled) {
    if(!enabled && selections.contains(token))return error(WSAEINVAL);
    socket.nonblocking=enabled;
    return 0;
}

U32 Winsock::ioctl() {
    const auto token=arg(0);
    const auto s=socket(token);
    if(!s)return guest_invalid_socket;
    const auto command=arg(1),pointer=arg(2);
    if(!pointer)return error(WSAEFAULT);
    if(command==U32(FIONBIO))return set_nonblocking(token,*s,p.memory.load(pointer,32)!=0);
    if(command!=U32(FIONREAD) && command!=U32(SIOCATMARK))return error(WSAEINVAL);
    p.memory.check(pointer,4,Memory::Write);
    u_long output=0;
    const auto status=::ioctlsocket(s->native,signed32(command),&output);
    if(!status)p.memory.store(pointer,U32(output),32);
    return result(status);
}

U32 Winsock::transfer(bool sending,bool datagram) {
    const auto s=socket(arg(0));
    if(!s)return guest_invalid_socket;
    const auto pointer=arg(1),count=arg(2);
    const auto flags=signed32(arg(3));
    if(signed32(count)<0)return error(WSAEINVAL);
    if(count>max_io_bytes)return error(WSAENOBUFS);
    if(count && !pointer)return error(WSAEFAULT);
    std::vector<char> bytes(std::max(1u,count));
    auto guest=std::span(reinterpret_cast<std::uint8_t*>(bytes.data()),count);
    if(sending) {
        p.memory.copy_out(pointer,guest);
        std::optional<Address> peer;
        if(datagram && arg(4)) {
            peer=read_address(arg(4),signed32(arg(5)));
            if(!peer)return error(WSAEFAULT);
        }
        return U32(blocking(*s,s->send_timeout,[&](SOCKET native) {
            if(datagram && peer && offline_mode() && !is_loopback_sockaddr(peer->ptr(),peer->length)) {
                ::WSASetLastError(WSAENETUNREACH);
                return SOCKET_ERROR;
            }
            if(datagram)return ::sendto(native,bytes.data(),int(count),flags,peer?peer->ptr():nullptr,peer?peer->length:0);
            return ::send(native,bytes.data(),int(count),flags);
        }));
    }
    p.memory.check(pointer,count,Memory::Write);
    SocketOutput peer(p,datagram?arg(4):0,datagram?arg(5):0);
    if(!peer.validate())return error(WSAEFAULT);
    const auto received=blocking(*s,s->receive_timeout,[&](SOCKET native) {
        if(datagram)return ::recvfrom(native,bytes.data(),int(count),flags,peer.ptr(),peer.length());
        return ::recv(native,bytes.data(),int(count),flags);
    });
    if(received>=0) {
        p.memory.copy_in(pointer,guest.first(std::size_t(received)));
        peer.publish();
    }
    return U32(received);
}

U32 Winsock::socket_select() {
    if(!started())return guest_invalid_socket;
    std::array<SocketSet,3> sets{};
    bool any=false;
    for(std::size_t i=0;i<sets.size();++i) {
        auto& set=sets[i];
        set.address=arg(unsigned(i+1));
        if(!set.address)continue;
        const auto count=p.memory.load(set.address,32);
        if(count>FD_SETSIZE)return error(WSAEINVAL);
        p.memory.check(set.address,4+count*4,Memory::Read|Memory::Write);
        for(U32 n=0;n<count;++n) {
            const auto token=p.memory.load(set.address+4+n*4,32);
            auto entry=socket(token);
            if(!entry)return guest_invalid_socket;
            set.entries.emplace_back(token,std::move(entry));
            any=true;
        }
    }
    if(!any)return error(WSAEINVAL);
    const auto pointer=arg(4);
    const auto limit=std::chrono::milliseconds(p.options.wait_budget_ms);
    auto timeout=std::chrono::duration_cast<std::chrono::microseconds>(limit);
    bool bounded=true;
    if(pointer) {
        p.memory.check(pointer,8,Memory::Read);
        const auto sec=signed32(p.memory.load(pointer,32)),usec=signed32(p.memory.load(pointer+4,32));
        if(sec<0 || usec<0 || usec>=1000000)return error(WSAEINVAL);
        const auto requested=std::chrono::seconds(sec)+std::chrono::microseconds(usec);
        bounded=requested>timeout;
        timeout=std::min(timeout,requested);
    }
    const auto end=Clock::now()+timeout;
    for(;;) {
        for(const auto& set:sets)
            for(const auto& [token,s]:set.entries) {
                (void)token;
                if(s->native==INVALID_SOCKET)return error(WSAENOTSOCK);
            }
        timeval immediate{};
        const auto status=::select(0,sets[0].refresh(),sets[1].refresh(),sets[2].refresh(),&immediate);
        if(status==SOCKET_ERROR)return error(::WSAGetLastError());
        if(status) {
            for(auto& set:sets)set.publish(p);
            return U32(status);
        }
        if(!yield_until(end)) {
            if(bounded)return error(WSAETIMEDOUT);
            for(auto& set:sets)set.publish(p);
            return 0;
        }
    }
}

U32 Winsock::inet_string() {
    if(!started())return 0;
    in_addr value{};
    value.s_addr=arg(0);
    char buffer[INET_ADDRSTRLEN]{};
    const auto text=::inet_ntoa(value);
    if(!text){p.set_error(::WSAGetLastError());return 0;}
    const auto bytes=std::strlen(text)+1;
    std::memcpy(buffer,text,bytes);
    auto& pointer=inet_strings[p.current_guest_thread_id()];
    if(!pointer)pointer=p.allocate_bytes(sizeof buffer);
    p.memory.copy_in(pointer,std::span(reinterpret_cast<const std::uint8_t*>(buffer),bytes));
    return pointer;
}

U32 Winsock::hostname() {
    if(!started())return guest_invalid_socket;
    const auto pointer=arg(0),count=arg(1);
    if(!pointer || !count || signed32(count)<0)return error(WSAEFAULT);
    const auto limit=std::min(256u,count);
    std::array<char,256> buffer{};
    const auto status=::gethostname(buffer.data(),int(limit));
    if(!status) {
        const auto bytes=std::strlen(buffer.data())+1;
        p.memory.copy_in(pointer,std::span(reinterpret_cast<const std::uint8_t*>(buffer.data()),bytes));
    }
    return result(status);
}

U32 Winsock::host_lookup(bool reverse) {
    if(!started())return 0;
    const auto pointer=arg(0);
    hostent* result=nullptr;
    if(reverse) {
        const auto length=signed32(arg(1)),family=signed32(arg(2));
        if(!pointer || length<=0 || length>128) {p.set_error(WSAEFAULT);return 0;}
        std::array<char,128> address{};
        const auto bytes=std::span(reinterpret_cast<std::uint8_t*>(address.data()),std::size_t(length));
        p.memory.copy_out(pointer,bytes);
        result=::gethostbyaddr(address.data(),length,family);
    } else {
        const auto name=pointer?p.read_string(pointer):std::string{};
        if(offline_mode() && !name.empty() && name!="localhost" && name!="127.0.0.1" && name!="::1") {
            p.set_error(WSAHOST_NOT_FOUND);
            return 0;
        }
        result=::gethostbyname(pointer?name.c_str():nullptr);
    }
    if(!result) {p.set_error(::WSAGetLastError());return 0;}
    if(result->h_length<=0 || result->h_length>128) {p.set_error(WSANO_RECOVERY);return 0;}

    auto& base=lookups[p.current_guest_thread_id()].host;
    if(!base)base=p.allocate_bytes(lookup_capacity);
    try {
        // PE32 HOSTENT contains three 32-bit pointers and two 16-bit fields.
        LookupResult guest(base,16);
        guest.put_word(0,guest.text(result->h_name));
        guest.put_word(4,guest.list(result->h_aliases));
        guest.put_word(8,U32(result->h_addrtype),2);
        guest.put_word(10,U32(result->h_length),2);
        guest.put_word(12,guest.list(result->h_addr_list,std::size_t(result->h_length)));
        return guest.publish(p);
    } catch(const std::length_error&) {p.set_error(WSAENOBUFS);return 0;}
}

U32 Winsock::protocol_lookup() {
    if(!started())return 0;
    const auto pointer=arg(0);
    if(!pointer) {p.set_error(WSAEFAULT);return 0;}
    const auto name=p.read_string(pointer);
    const auto* result=::getprotobyname(name.c_str());
    if(!result) {p.set_error(::WSAGetLastError());return 0;}
    auto& base=lookups[p.current_guest_thread_id()].protocol;
    if(!base)base=p.allocate_bytes(lookup_capacity);
    try {
        LookupResult guest(base,12);
        guest.put_word(0,guest.text(result->p_name));
        guest.put_word(4,guest.list(result->p_aliases));
        guest.put_word(8,U32(result->p_proto),2);
        return guest.publish(p);
    } catch(const std::length_error&) {p.set_error(WSAENOBUFS);return 0;}
}

U32 Winsock::service_lookup() {
    if(!started())return 0;
    const auto pointer=arg(0),protocol=arg(1);
    if(!pointer) {p.set_error(WSAEFAULT);return 0;}
    const auto name=p.read_string(pointer);
    const auto protocol_name=protocol?p.read_string(protocol):std::string{};
    const auto* result=::getservbyname(name.c_str(),protocol?protocol_name.c_str():nullptr);
    if(!result) {p.set_error(::WSAGetLastError());return 0;}
    auto& base=lookups[p.current_guest_thread_id()].service;
    if(!base)base=p.allocate_bytes(lookup_capacity);
    try {
        // PE32 SERVENT stores a 16-bit network-order port at offset 8.
        LookupResult guest(base,16);
        guest.put_word(0,guest.text(result->s_name));
        guest.put_word(4,guest.list(result->s_aliases));
        guest.put_word(8,U32(u_short(result->s_port)),2);
        guest.put_word(12,guest.text(result->s_proto));
        return guest.publish(p);
    } catch(const std::length_error&) {p.set_error(WSAENOBUFS);return 0;}
}


bool Winsock::read_overlap(Overlapped& spec,U32 socket_token,U32 address,U32 callback) {
    if(!address)return callback==0;
    p.memory.check(address,overlapped_size,Memory::Read|Memory::Write);
    if(pending_receives.contains(address))return false;
    spec.address=address;
    spec.socket=socket_token;
    spec.thread=p.current_guest_thread_id();
    spec.callback=callback;
    if(callback) {
        p.memory.check(callback,1,Memory::Execute);
    } else {
        const auto event_token=p.memory.load(address+16,32);
        if(event_token) {
            const auto& events=p.state().events;
            const auto found=events.find(event_token&~1u);
            if(found==events.end() || !(found->second.access&EVENT_MODIFY_STATE))return false;
            spec.event=found->second.object;
        }
    }
    return true;
}

void Winsock::mark_pending(const Overlapped& spec) {
    completions.erase(spec.address);
    p.memory.store(spec.address,pending_status,32);
    p.memory.store(spec.address+4,0,32);
    if(spec.event)::ResetEvent(reinterpret_cast<HANDLE>(spec.event->native));
}

void Winsock::complete(const Overlapped& spec,U32 count,U32 flags,U32 failure) {
    if(!spec.address)return;
    const auto status=failure==0?0:failure==WSA_OPERATION_ABORTED?cancelled_status:
        failure==WSAEMSGSIZE?buffer_overflow_status:unsuccessful_status;
    p.memory.check(spec.address,8,Memory::Write);
    p.memory.store(spec.address,status,32);
    p.memory.store(spec.address+4,count,32);
    completions.insert_or_assign(spec.address,Completion{spec.socket,count,flags,failure});
    if(spec.callback) {
        const std::array<U32,4> args{failure,count,spec.address,flags};
        p.queue_guest_apc(spec.thread,spec.callback,args);
    }
    if(spec.event)::SetEvent(reinterpret_cast<HANDLE>(spec.event->native));
}

void Winsock::cancel_receives(U32 token) {
    for(auto it=receive_queue.begin();it!=receive_queue.end();) {
        auto& receive=**it;
        if(receive.overlap.socket!=token){++it;continue;}
        complete(receive.overlap,0,0,WSA_OPERATION_ABORTED);
        queued_bytes-=receive.payload.size();
        pending_receives.erase(receive.overlap.address);
        it=receive_queue.erase(it);
    }
    std::erase_if(completions,[token](const auto& entry){return entry.second.socket==token;});
}

void Winsock::poll(bool force) {
    if(!has_pending_io())return;
    const auto now=Clock::now();
    if(!force && now<next_io_poll)return;
    next_io_poll=now+std::chrono::milliseconds(1);
    poll_socket_notifications();
    if(receive_queue.empty())return;
    std::set<U32> blocked;
    for(auto it=receive_queue.begin();it!=receive_queue.end();) {
        auto& receive=**it;
        const auto token=receive.overlap.socket;
        if(blocked.contains(token)){++it;continue;}
        if(!receive.attempt()) {
            blocked.insert(token);
            ++it;
            continue;
        }
        if(receive.has_data())receive.publish(p);
        complete(receive.overlap,receive.length,receive.flags,receive.failure);
        queued_bytes-=receive.payload.size();
        pending_receives.erase(receive.overlap.address);
        it=receive_queue.erase(it);
    }
}

U32 Winsock::scatter_receive(bool datagram) {
    const auto token=arg(0);
    const auto s=socket(token);
    if(!s)return guest_invalid_socket;
    const auto buffers=arg(1),buffer_count=arg(2),received=arg(3),flags=arg(4);
    const auto overlapped=arg(datagram?7:5),callback=arg(datagram?8:6);
    if(!buffers || !flags || (!received && !overlapped))return error(WSAEFAULT);
    if(!buffer_count || buffer_count>64)return error(WSAEINVAL);
    if(!overlapped && callback)return error(WSAEINVAL);
    p.memory.check(flags,4,Memory::Read|Memory::Write);
    if(received)p.memory.check(received,4,Memory::Write);
    p.memory.check(buffers,buffer_count*8,Memory::Read);

    auto request=std::make_unique<Receive>(p,datagram?arg(5):0,datagram?arg(6):0);
    request->socket=s;
    request->datagram=datagram;
    request->input_flags=p.memory.load(flags,32);
    if(!request->peer.validate())return error(WSAEFAULT);
    if(!read_overlap(request->overlap,token,overlapped,callback))return error(WSAEINVAL);
    std::size_t total=0;
    for(U32 i=0;i<buffer_count;++i) {
        const auto length=p.memory.load(buffers+i*8,32),address=p.memory.load(buffers+i*8+4,32);
        if(length>max_io_bytes-total)return error(WSAENOBUFS);
        if(length && !address)return error(WSAEFAULT);
        p.memory.check(address,length,Memory::Write);
        request->buffers.emplace_back(address,length);
        total+=length;
    }
    request->payload.resize(std::max<std::size_t>(total,1));
    std::size_t offset=0;
    for(const auto& [address,length]:request->buffers) {
        (void)address;
        request->native.push_back({length,request->payload.data()+offset});
        offset+=length;
    }
    const auto behind_pending=[&] {
        return std::any_of(receive_queue.begin(),receive_queue.end(),[token](const auto& entry) {
            return entry->overlap.socket==token;
        });
    };
    bool done=!behind_pending() && request->attempt();
    if(!done && overlapped) {
        if(receive_queue.size()>=max_pending_operations ||
           request->payload.size()>max_queued_receive_bytes-queued_bytes)return error(WSAENOBUFS);
        const auto [entry,inserted]=pending_receives.emplace(overlapped,token);
        if(!inserted)return error(WSAEINVAL);
        try {
            receive_queue.push_back(std::move(request));
        } catch(...) {
            pending_receives.erase(entry);
            throw;
        }
        queued_bytes+=receive_queue.back()->payload.size();
        mark_pending(receive_queue.back()->overlap);
        return error(WSA_IO_PENDING);
    }
    if(!done) {
        if(s->nonblocking)return error(WSAEWOULDBLOCK);
        const auto end=deadline(s->receive_timeout);
        while(!done && yield_until(end))done=!behind_pending() && request->attempt();
        if(!done)return error(WSAETIMEDOUT);
    }
    if(!request->has_data())return error(int(request->failure));
    request->publish(p);
    if(overlapped && request->failure==WSAEMSGSIZE) {
        // Windows reports overlapped datagram truncation through completion,
        // even when the native nonblocking receive already copied the prefix.
        complete(request->overlap,request->length,request->flags,request->failure);
        return error(WSA_IO_PENDING);
    }
    if(received)p.memory.store(received,request->length,32);
    p.memory.store(flags,request->flags,32);
    complete(request->overlap,request->length,request->flags,0);
    return request->failure?error(int(request->failure)):0;
}

U32 Winsock::overlapped_result() {
    const auto token=arg(0),address=arg(1),length=arg(2),wait=arg(3),flags=arg(4);
    if(!socket(token))return 0;
    if(!address || !length || !flags){p.set_error(WSAEFAULT);return 0;}
    p.memory.check(length,4,Memory::Write);
    p.memory.check(flags,4,Memory::Write);
    poll(true);
    const auto end=deadline();
    for(;;) {
        const auto pending=pending_receives.find(address);
        if(pending==pending_receives.end())break;
        if(pending->second!=token){p.set_error(WSAEINVAL);return 0;}
        if(!wait){p.set_error(WSA_IO_INCOMPLETE);return 0;}
        if(!yield_until(end) && pending_receives.contains(address)) {
            p.set_error(WSAETIMEDOUT);return 0;
        }
    }
    const auto completed=completions.find(address);
    if(completed==completions.end() || completed->second.socket!=token) {
        p.set_error(WSAEINVAL);
        return 0;
    }
    const auto& result=completed->second;
    if(result.error) {
        if(result.error==WSAEMSGSIZE)p.memory.store(length,result.bytes,32);
        p.set_error(result.error);
        return 0;
    }
    p.memory.store(length,result.bytes,32);
    p.memory.store(flags,result.flags,32);
    return 1;
}

U32 Winsock::extended_ioctl() {
    const auto token=arg(0),command=arg(1),input=arg(2),input_size=arg(3);
    const auto output=arg(4),output_size=arg(5),length=arg(6);
    const auto overlapped=arg(7),callback=arg(8);
    const auto s=socket(token);
    if(!s)return guest_invalid_socket;
    if(!length && !overlapped)return error(WSAEFAULT);
    if(length)p.memory.check(length,4,Memory::Write);
    Overlapped spec;
    if(!read_overlap(spec,token,overlapped,callback))return error(WSAEINVAL);

    DWORD count=0,output_value=0;
    if(command==U32(FIONBIO)) {
        if(!input || input_size<4)return error(WSAEFAULT);
        if(const auto status=set_nonblocking(token,*s,p.memory.load(input,32)!=0);status)return status;
    } else if(command==U32(FIONREAD) || command==U32(SIOCATMARK)) {
        if(!output || output_size<4)return error(WSAEFAULT);
        p.memory.check(output,4,Memory::Write);
        u_long value=0;
        if(::ioctlsocket(s->native,signed32(command),&value))return error(::WSAGetLastError());
        output_value=value;
        count=4;
    } else if(command==SIO_UDP_CONNRESET || command==SIO_UDP_NETRESET) {
        if(!input || input_size<4)return error(WSAEFAULT);
        BOOL enabled=p.memory.load(input,32)!=0;
        if(::WSAIoctl(s->native,command,&enabled,sizeof enabled,nullptr,0,&count,nullptr,nullptr))
            return error(::WSAGetLastError());
    } else {
        return error(WSAEOPNOTSUPP);
    }
    if(count && output)p.memory.store(output,output_value,32);
    if(length)p.memory.store(length,count,32);
    // These synchronous controls report their output length in lpcbBytesReturned.
    complete(spec,0,0,0);
    return 0;
}


U32 Winsock::async_select() {
    const auto token=arg(0),window=arg(1),message=arg(2);
    const auto events=signed32(arg(3));
    const auto s=socket(token);
    if(!s)return guest_invalid_socket;
    if(events && (!p.gui()->owned_native_window(window) || message<WM_USER || message>0xffff))
        return error(WSAEINVAL);
    poll_socket_notifications();
    if(events && !notification_event) {
        notification_event.reset(::CreateEventW(nullptr,TRUE,FALSE,nullptr));
        if(!notification_event)return error(WSAENOBUFS);
    }
    if(::WSAEventSelect(s->native,events?notification_event.get():nullptr,events)==SOCKET_ERROR)
        return error(::WSAGetLastError());
    s->nonblocking=true;
    if(events)selections.insert_or_assign(token,AsyncSelection{window,message});
    else selections.erase(token);
    return 0;
}

void Winsock::poll_socket_notifications() {
    if(selections.empty() || ::WaitForSingleObject(notification_event.get(),0)!=WAIT_OBJECT_0)return;

    // Reset the shared wake hint before reading any socket's event record.
    // An event arriving after the reset can wake the next poll. Reading one
    // socket's record must never clear the hint for another socket.
    ::ResetEvent(notification_event.get());
    constexpr std::array<int,FD_MAX_EVENTS> order{
        FD_CONNECT_BIT,FD_ACCEPT_BIT,FD_READ_BIT,FD_OOB_BIT,FD_WRITE_BIT,
        FD_CLOSE_BIT,FD_QOS_BIT,FD_GROUP_QOS_BIT,FD_ROUTING_INTERFACE_CHANGE_BIT,FD_ADDRESS_LIST_CHANGE_BIT
    };
    for(auto it=selections.begin();it!=selections.end();) {
        const auto& [token,selection]=*it;
        const auto native=sockets.at(token)->native;
        const auto window=reinterpret_cast<HWND>(p.gui()->owned_native_window(selection.window));
        if(!window) {
            ::WSAEventSelect(native,nullptr,0);
            it=selections.erase(it);
            continue;
        }
        WSANETWORKEVENTS ready{};
        if(::WSAEnumNetworkEvents(native,nullptr,&ready)==0) {
            for(const auto bit:order) {
                const auto event=1u<<bit;
                if((ready.lNetworkEvents&long(event))==0)continue;
                ::PostMessageA(window,selection.message,token,LPARAM(WSAMAKESELECTREPLY(event,ready.iErrorCode[bit])));
            }
        }
        ++it;
    }
}

void Winsock::install() {
    const auto add=[&](const char* name,unsigned ordinal,unsigned count,
                       std::function<U32(Process&)> function,unsigned legacy_ordinal=0) {
        const auto install=[&](const char* module,unsigned export_ordinal) {
            p.register_api(module,name,count,function);
            if(export_ordinal)
                p.register_api(module,"#"+std::to_string(export_ordinal),count,function);
        };
        install("ws2_32.dll",ordinal);
        // The classic Winsock exports already carry ordinals above. The
        // Winsock 2-only helpers below stay on the WS2_32 surface.
        if(ordinal)install("wsock32.dll",legacy_ordinal?legacy_ordinal:ordinal);
    };
    const auto member=[&](const char* name,unsigned ordinal,unsigned count,
                          U32(Winsock::*function)(),unsigned legacy_ordinal=0) {
        add(name,ordinal,count,[this,function](Process&){return (this->*function)();},legacy_ordinal);
    };
    member("accept",1,3,&Winsock::accept_socket);
    member("bind",2,3,&Winsock::bind_socket);
    member("closesocket",3,1,&Winsock::close);
    member("connect",4,3,&Winsock::connect_socket);
    add("getpeername",5,3,[this](Process&){return inquire_address(true);});
    add("getsockname",6,3,[this](Process&){return inquire_address(false);});
    add("getsockopt",7,5,[this](Process&){return option(false);});
    add("htonl",8,1,[this](Process&){return ::htonl(arg(0));});
    add("htons",9,1,[this](Process&){return U32(::htons(u_short(arg(0))));});
    member("ioctlsocket",10,3,&Winsock::ioctl,12);
    add("inet_addr",11,1,[this](Process&){
        const auto pointer=arg(0);
        if(!pointer)return U32(INADDR_NONE);
        return U32(::inet_addr(p.read_string(pointer).c_str()));
    },10);
    member("inet_ntoa",12,1,&Winsock::inet_string,11);
    add("listen",13,2,[this](Process&){
        const auto s=socket(arg(0));
        return s?result(::listen(s->native,signed32(arg(1)))):guest_invalid_socket;
    });
    add("ntohl",14,1,[this](Process&){return ::ntohl(arg(0));});
    add("ntohs",15,1,[this](Process&){return U32(::ntohs(u_short(arg(0))));});
    add("recv",16,4,[this](Process&){return transfer(false,false);});
    add("recvfrom",17,6,[this](Process&){return transfer(false,true);});
    member("select",18,5,&Winsock::socket_select);
    add("send",19,4,[this](Process&){return transfer(true,false);});
    add("sendto",20,6,[this](Process&){return transfer(true,true);});
    add("setsockopt",21,5,[this](Process&){return option(true);});
    add("shutdown",22,2,[this](Process&){
        const auto s=socket(arg(0));
        return s?result(::shutdown(s->native,signed32(arg(1)))):guest_invalid_socket;
    });
    member("socket",23,3,&Winsock::create);
    add("gethostbyaddr",51,3,[this](Process&){return host_lookup(true);});
    add("gethostbyname",52,1,[this](Process&){return host_lookup(false);});
    member("getprotobyname",53,1,&Winsock::protocol_lookup);
    member("getservbyname",55,2,&Winsock::service_lookup);
    member("gethostname",57,2,&Winsock::hostname);
    member("WSAAsyncSelect",101,4,&Winsock::async_select);
    add("WSAGetLastError",111,0,[this](Process&){
        return p.cpu.fs_valid?p.memory.load(p.cpu.fs_base+0x34,32):p.last_error;
    });
    add("WSASetLastError",112,1,[this](Process&){p.set_error(arg(0));return 0u;});
    member("WSAStartup",115,2,&Winsock::startup);
    member("WSACleanup",116,0,&Winsock::cleanup);
    add("WSARecv",0,7,[this](Process&){return scatter_receive(false);});
    add("WSARecvFrom",0,9,[this](Process&){return scatter_receive(true);});
    member("WSAGetOverlappedResult",0,5,&Winsock::overlapped_result);
    member("WSAIoctl",0,9,&Winsock::extended_ioctl);
    add("__WSAFDIsSet",151,2,[this](Process&){
        const auto token=arg(0),set=arg(1),count=p.memory.load(set,32);
        if(count>FD_SETSIZE)return 0u;
        p.memory.check(set,4+count*4,Memory::Read);
        for(U32 i=0;i<count;++i)if(p.memory.load(set+4+i*4,32)==token)return 1u;
        return 0u;
    });
}

}

std::unique_ptr<WinsockBackend> install_winsock(Process& p) {
    auto backend=std::make_unique<Winsock>(p);
    backend->install();
    return backend;
}
#else
std::unique_ptr<WinsockBackend> install_winsock(Process&) {return {};}
#endif
}
