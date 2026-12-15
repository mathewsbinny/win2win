#include "ole_stream.hpp"
#include "win2win/process.hpp"

#include <limits>
#include <utility>

namespace wr::ole_detail {
namespace {
constexpr U32 com_not_initialized_apartment = 0x800401f0u;
constexpr U32 com_wrong_apartment = 0x8001010eu;
constexpr U32 com_proxy_disconnected = 0x80010108u;
constexpr U32 com_owner_exited = 0x80010012u;
constexpr U32 com_invalid_marshal_data = 0x8001011du;

struct Apartment {
    U32 thread, epoch;
    bool sta;
};

Apartment current_com_apartment(Process& process) {
    const auto& settings=*process.guest_thread_settings(current_thread);
    return {process.current_guest_thread_id(),settings.com_initialization_count?settings.com_epoch:0,
            settings.com_apartment_threaded};
}

bool same_com_apartment(Apartment a,Apartment b) {
    if(!a.epoch || !b.epoch)return false;
    return a.thread==b.thread?a.epoch==b.epoch:(!a.sta && !b.sta);
}

bool live_com_apartment(Process& process,Apartment apartment) {
    const auto* settings=process.guest_thread_settings_by_id(apartment.thread);
    return settings && settings->com_initialization_count && settings->com_epoch==apartment.epoch;
}

}

class ApartmentStreams : public std::enable_shared_from_this<ApartmentStreams> {
    struct Packet {
        U32 source;
        Apartment owner;
    };
    struct Proxy {
        U32 source, refs;
        Apartment owner, client;
    };
    struct StreamMethod { const char* name; unsigned arguments; };
    static constexpr std::array methods{
        StreamMethod{"QueryInterface",3}, StreamMethod{"AddRef",1}, StreamMethod{"Release",1},
        StreamMethod{"Read",4}, StreamMethod{"Write",4}, StreamMethod{"Seek",5},
        StreamMethod{"SetSize",3}, StreamMethod{"CopyTo",6}, StreamMethod{"Commit",2},
        StreamMethod{"Revert",1}, StreamMethod{"LockRegion",6}, StreamMethod{"UnlockRegion",6},
        StreamMethod{"Stat",3}, StreamMethod{"Clone",2},
    };

    std::shared_ptr<GlobalStreams> streams_;
    std::map<U32,Packet> packets_;
    std::map<U32,Proxy> proxies_;
    U32 stream_vtable_{}, security_vtable_{};

    void drop_packet(Process& process,U32 packet) {
        const auto found=packets_.find(packet);
        if(found==packets_.end())return;
        const auto source=found->second.source;
        packets_.erase(found);
        if(source)streams_->release_token(process,source);
    }

    Proxy* find_proxy(U32 this_pointer,bool security) {
        const auto found=proxies_.find(security?this_pointer-4:this_pointer);
        return found==proxies_.end()?nullptr:&found->second;
    }

    U32 check_client(Process& process,const Proxy& proxy) const {
        const auto client=current_com_apartment(process);
        if(!client.epoch)return com_not_initialized_apartment;
        return same_com_apartment(client,proxy.client)?0:com_wrong_apartment;
    }

    U32 proxy_result(Process& process,Packet packet,Apartment client,U32 output) {
        for(auto& [token,proxy]:proxies_) {
            if(proxy.source!=packet.source || proxy.owner.thread!=packet.owner.thread ||
               proxy.owner.epoch!=packet.owner.epoch || !same_com_apartment(client,proxy.client))
                continue;
            if(proxy.refs==std::numeric_limits<U32>::max())return out_of_memory;
            ++proxy.refs;
            process.memory.store(output,token,32);
            streams_->release_token(process,packet.source);
            return 0;
        }
        if(proxies_.size()>=4096)return out_of_memory;
        U32 token{};
        try {token=process.allocate_bytes(8);}
        catch(const std::runtime_error&){return out_of_memory;}
        try {
            process.memory.store(token,stream_vtable_,32);
            process.memory.store(token+4,security_vtable_,32);
            proxies_.emplace(token,Proxy{packet.source,1,packet.owner,client});
        } catch(...) {
            process.memory.release(token);
            throw;
        }
        process.memory.store(output,token,32);
        return 0;
    }

    U32 query(Process& process,bool security) {
        const auto self=process.argument(0),iid=process.argument(1),output=process.argument(2);
        if(!output)return com_invalid_pointer;
        process.memory.store(output,0,32);
        auto* proxy=find_proxy(self,security);
        if(!iid || !proxy)return com_invalid_pointer;
        if(const auto status=check_client(process,*proxy))return status;
        const auto target=read_com_guid(process,iid);
        if(target!=iid_client_security && !stream_supports_interface(target))return stream_no_interface;
        if(proxy->refs==std::numeric_limits<U32>::max())return out_of_memory;
        ++proxy->refs;
        const auto base=security?self-4:self;
        process.memory.store(output,target==iid_client_security?base+4:base,32);
        return 0;
    }

    U32 add_ref(Process& process,bool security) {
        auto* proxy=find_proxy(process.argument(0),security);
        if(!proxy)return 0;
        if(proxy->refs<std::numeric_limits<U32>::max())++proxy->refs;
        return proxy->refs;
    }

    U32 release(Process& process,bool security) {
        const auto self=process.argument(0), token=security?self-4:self;
        const auto proxy=proxies_.find(token);
        if(proxy==proxies_.end())return 0;
        if(--proxy->second.refs)return proxy->second.refs;
        const auto source=proxy->second.source;
        proxies_.erase(proxy);
        process.memory.release(token);
        if(source)streams_->release_token(process,source);
        return 0;
    }

    U32 server_status(Process& process,const Proxy& proxy) const {
        if(!process.guest_thread_settings_by_id(proxy.owner.thread))return com_owner_exited;
        return proxy.source && live_com_apartment(process,proxy.owner)?0:com_proxy_disconnected;
    }

    U32 query_blanket(Process& process) {
        const auto self=process.argument(0);
        const auto* proxy=find_proxy(self,true);
        if(!proxy || process.argument(1)!=self-4)return invalid_argument;
        if(const auto status=check_client(process,*proxy))return status;
        if(const auto status=server_status(process,*proxy))return status;
        constexpr std::array defaults{10u,0u,0u,6u,2u,0u,0u};
        for(unsigned i=0;i<defaults.size();++i)
            if(const auto output=process.argument(i+2))process.memory.check(output,4,Memory::Write);
        for(unsigned i=0;i<defaults.size();++i)
            if(const auto output=process.argument(i+2))process.memory.store(output,defaults[i],32);
        return 0;
    }

    U32 set_blanket(Process& process) {
        const auto self=process.argument(0);
        const auto* proxy=find_proxy(self,true);
        if(!proxy || process.argument(1)!=self-4)return invalid_argument;
        if(const auto status=check_client(process,*proxy))return status;
        if(const auto status=server_status(process,*proxy))return status;

        constexpr U32 use_default=0xffffffffu;
        const auto authn=process.argument(2),authz=process.argument(3),principal=process.argument(4);
        if((authn!=0 && authn!=10 && authn!=use_default) || (authz && authz!=use_default) ||
           (principal && principal!=use_default) || process.argument(5)>6 || process.argument(6)>4 ||
           (process.argument(7) && process.argument(7)!=use_default) ||
           (process.argument(8) && process.argument(8)!=0x800u))
            return invalid_argument;

        // These calls cannot negotiate a credential across an in-process apartment boundary.
        return 0;
    }

    U32 forward_stream(Process& process,unsigned rule) {
        const auto self=process.argument(0);
        const auto found=proxies_.find(self);
        if(found==proxies_.end())return com_invalid_pointer;
        const auto proxy=found->second;
        if(const auto status=check_client(process,proxy))return status;
        if(const auto status=server_status(process,proxy))return status;
        const auto table=process.memory.load(proxy.source,32);
        const auto method=process.memory.load(table+rule*4,32);
        std::array<U32,6> arguments{};
        arguments[0]=proxy.source;
        const auto count=methods[rule].arguments;
        for(unsigned i=1;i<count;++i)arguments[i]=process.argument(i);
        const auto transport=shared_from_this();
        return process.invoke_guest_apartment(proxy.owner.thread,proxy.owner.epoch,
            [transport,proxy,method,arguments,count,rule](Process& owner) {
                const auto result=owner.callback(method,std::span(arguments).first(count));
                if(rule!=13 || result!=0 || owner.exited())return result;
                const auto output=arguments[1];
                const auto cloned=owner.memory.load(output,32);
                owner.memory.store(output,0,32);
                const auto status=transport->proxy_result(owner,Packet{cloned,proxy.owner},proxy.client,output);
                if(status)transport->streams_->release_token(owner,cloned);
                return status;
            });
    }

public:
    explicit ApartmentStreams(std::shared_ptr<GlobalStreams> streams):streams_(std::move(streams)){}

    U32 marshal(Process& process) {
        const auto iid=process.argument(0),source=process.argument(1),output=process.argument(2);
        if(!output)return com_invalid_pointer;
        process.memory.store(output,0,32);
        const auto owner=current_com_apartment(process);
        if(!owner.epoch)return com_not_initialized_apartment;
        if(!iid || !source)return invalid_argument;
        if(!stream_supports_interface(read_com_guid(process,iid)) || !streams_->owns(source) || packets_.contains(source))
            return stream_no_interface;
        if(packets_.size()>=4096)return out_of_memory;
        if(!streams_->retain(source))return out_of_memory;

        const auto callback=[transport=weak_from_this()](Process& guest,U32 token) {
            if(const auto active=transport.lock())active->drop_packet(guest,token);
        };
        U32 packet{};
        try {
            packet=streams_->create_packet(process,callback);
            if(packet)packets_.emplace(packet,Packet{source,owner});
        } catch(...) {
            if(packet)streams_->release_token(process,packet);
            streams_->release_token(process,source);
            throw;
        }
        if(!packet) {
            streams_->release_token(process,source);
            return out_of_memory;
        }
        process.memory.store(output,packet,32);
        return 0;
    }

    U32 unmarshal(Process& process) {
        const auto stream=process.argument(0),iid=process.argument(1),output=process.argument(2);
        if(output)process.memory.store(output,0,32);
        const auto found=packets_.find(stream);
        if(found==packets_.end()) {
            if(streams_->owns(stream))streams_->release_token(process,stream);
            return com_invalid_marshal_data;
        }
        const auto packet=found->second;
        packets_.erase(found);
        streams_->release_token(process,stream);

        const auto client=current_com_apartment(process);
        const auto result=[&] {
            if(!output || !iid)return com_invalid_pointer;
            if(!client.epoch)return com_not_initialized_apartment;
            if(!packet.source || !live_com_apartment(process,packet.owner))return com_proxy_disconnected;
            if(!stream_supports_interface(read_com_guid(process,iid)))return stream_no_interface;
            if(same_com_apartment(client,packet.owner)) {
                process.memory.store(output,packet.source,32);
                return 0u;
            }
            return proxy_result(process,packet,client,output);
        }();
        if(result && packet.source)streams_->release_token(process,packet.source);
        return result;
    }

    U32 release_marshal_data(Process& process) {
        const auto stream=process.argument(0);
        const auto found=packets_.find(stream);
        if(found==packets_.end())return com_invalid_marshal_data;
        const auto current=current_com_apartment(process);
        if(!current.epoch)return com_not_initialized_apartment;
        if(!same_com_apartment(current,found->second.owner))return com_wrong_apartment;
        drop_packet(process,stream);
        return 0;
    }

    void finish_apartment(Process& process) {
        const auto owner=process.current_guest_thread_id();
        for(auto& [token,packet]:packets_) {
            (void)token;
            if(packet.owner.thread==owner && packet.source)
                streams_->release_token(process,std::exchange(packet.source,0));
        }
        for(auto& [token,proxy]:proxies_) {
            (void)token;
            if(proxy.owner.thread==owner && proxy.source)
                streams_->release_token(process,std::exchange(proxy.source,0));
        }
    }

    void install(Process& process) {
        const auto self=shared_from_this();
        const auto api=[&](const std::string& name,unsigned count,auto operation) {
            process.register_api("ole32.dll",name,count,[self,operation](Process& guest) {
                return operation(*self,guest);
            });
        };
        const auto reference=[&](const char* name,unsigned count,auto operation) {
            api(std::string("ApartmentStream::")+name,count,[operation](auto& table,auto& guest) {
                return (table.*operation)(guest,false);
            });
            api(std::string("ApartmentSecurity::")+name,count,[operation](auto& table,auto& guest) {
                return (table.*operation)(guest,true);
            });
        };
        reference("QueryInterface",3,&ApartmentStreams::query);
        reference("AddRef",1,&ApartmentStreams::add_ref);
        reference("Release",1,&ApartmentStreams::release);
        for(unsigned i=3;i<methods.size();++i)
            api(std::string("ApartmentStream::")+methods[i].name,methods[i].arguments,
                [i](auto& table,auto& guest){return table.forward_stream(guest,i);});
        api("ApartmentSecurity::QueryBlanket",9,[](auto& table,auto& guest){return table.query_blanket(guest);});
        api("ApartmentSecurity::SetBlanket",9,[](auto& table,auto& guest){return table.set_blanket(guest);});
        api("ApartmentSecurity::CopyProxy",3,[](auto&,auto& guest){
            if(const auto output=guest.argument(2))guest.memory.store(output,0,32);
            return stream_not_implemented;
        });
        stream_vtable_=process.allocate_bytes(methods.size()*4);
        for(unsigned i=0;i<methods.size();++i)
            process.memory.store(stream_vtable_+i*4,process.resolve("ole32.dll",std::string("ApartmentStream::")+methods[i].name),32);
        constexpr std::array names{"QueryInterface","AddRef","Release","QueryBlanket","SetBlanket","CopyProxy"};
        security_vtable_=process.allocate_bytes(names.size()*4);
        for(unsigned i=0;i<names.size();++i)
            process.memory.store(security_vtable_+i*4,process.resolve("ole32.dll",std::string("ApartmentSecurity::")+names[i]),32);
        api("CoMarshalInterThreadInterfaceInStream",3,[](auto& table,auto& guest){return table.marshal(guest);});
        api("CoGetInterfaceAndReleaseStream",3,[](auto& table,auto& guest){return table.unmarshal(guest);});
        api("CoReleaseMarshalData",1,[](auto& table,auto& guest){return table.release_marshal_data(guest);});
    }
};

std::shared_ptr<ApartmentStreams> install_apartment_streams(Process& process,const std::shared_ptr<GlobalStreams>& streams) {
    auto transport=std::make_shared<ApartmentStreams>(streams);
    transport->install(process);
    return transport;
}

void finish_apartment(Process& process,ApartmentStreams& streams) {
    streams.finish_apartment(process);
}

} // namespace wr::ole_detail
