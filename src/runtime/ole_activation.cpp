#include "ole_stream.hpp"
#include "win2win/process.hpp"

#include <limits>
#include <utility>

namespace wr::ole_detail {
namespace {
constexpr U32 com_class_not_registered=0x80040154u;
constexpr U32 com_not_initialized=0x800401f0u;
constexpr U32 com_no_aggregation=0x80040110u;
constexpr U32 com_wrong_thread=0x8001010eu;
constexpr U32 com_inproc_server=0x1u;
constexpr U32 com_context_mask=0x17u;
constexpr ComGuid clsid_global_table{0x23,0x03,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46};
constexpr ComGuid iid_global_table{
    0x46,0x01,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46,
};

}

class GlobalInterfaceTable {
    struct Registration {U32 stream,owner;};
    std::shared_ptr<GlobalStreams> streams_;
    std::map<U32,Registration> entries_;
    U32 token_{};
    U32 references_{};
    U32 next_cookie_{1};

    bool is_live(Process& process) const {
        return references_ && process.argument(0)==token_;
    }

    static bool initialized(Process& process) {
        return process.guest_thread_settings(current_thread)->com_initialization_count!=0;
    }

    static bool supports(const ComGuid& iid) {
        return iid==iid_unknown || iid==iid_global_table;
    }

    U32 interface_result(Process& process,U32 iid,U32 output) {
        if(!iid)return invalid_argument;
        if(!supports(read_com_guid(process,iid)))return stream_no_interface;
        if(references_==std::numeric_limits<U32>::max())return out_of_memory;
        if(!token_) {
            constexpr std::array names{"QueryInterface","AddRef","Release","RegisterInterfaceInGlobal",
                                       "RevokeInterfaceFromGlobal","GetInterfaceFromGlobal"};
            std::array<U32,names.size()> methods{};
            for(std::size_t i=0;i<names.size();++i)
                methods[i]=process.resolve("ole32.dll",std::string("GlobalInterfaceTable::")+names[i]);

            const auto token=process.allocate_bytes((names.size()+1)*sizeof(U32));
            process.memory.store(token,token+4,32);
            for(U32 i=0;i<methods.size();++i)process.memory.store(token+4+i*4,methods[i],32);
            token_=token;
        }
        ++references_;
        process.memory.store(output,token_,32);
        return 0;
    }

public:
    explicit GlobalInterfaceTable(std::shared_ptr<GlobalStreams> streams):streams_(std::move(streams)){}

    U32 activate(Process& process) {
        const auto clsid=process.argument(0),outer=process.argument(1),context=process.argument(2);
        const auto iid=process.argument(3),output=process.argument(4);
        if(!output)return com_invalid_pointer;
        process.memory.store(output,0,32);
        if(!initialized(process))return com_not_initialized;
        if(!clsid || !iid || (context&~com_context_mask))return invalid_argument;
        if(!(context&com_inproc_server) || read_com_guid(process,clsid)!=clsid_global_table)
            return com_class_not_registered;
        if(outer)return com_no_aggregation;
        return interface_result(process,iid,output);
    }

    U32 query(Process& process) {
        const auto output=process.argument(2);
        if(!output)return com_invalid_pointer;
        process.memory.store(output,0,32);
        if(!is_live(process))return invalid_argument;
        return interface_result(process,process.argument(1),output);
    }

    U32 add_ref(Process& process) {
        if(!is_live(process))return 0;
        if(references_<std::numeric_limits<U32>::max())++references_;
        return references_;
    }

    U32 release(Process& process) {
        return is_live(process)?--references_:0u;
    }

    U32 register_interface(Process& process) {
        const auto stream=process.argument(1),iid=process.argument(2),output=process.argument(3);
        if(!is_live(process) || !stream || !iid || !output)return invalid_argument;
        if(!initialized(process))return com_not_initialized;
        process.memory.check(iid,16,Memory::Read);
        process.memory.check(output,4,Memory::Write);
        if(!stream_supports_interface(read_com_guid(process,iid)))return stream_no_interface;
        if(entries_.size()>=4096 || !next_cookie_)return out_of_memory;
        const auto entry=entries_.emplace(next_cookie_,Registration{stream,process.current_guest_thread_id()});
        if(!streams_->retain(stream)) {
            entries_.erase(entry.first);
            return stream_no_interface;
        }
        process.memory.store(output,next_cookie_++,32);
        return 0;
    }

    U32 get_interface(Process& process) {
        const auto cookie=process.argument(1),iid=process.argument(2),output=process.argument(3);
        if(!output)return invalid_argument;
        process.memory.store(output,0,32);
        if(!is_live(process) || !iid)return invalid_argument;
        if(!initialized(process))return com_not_initialized;
        const auto entry=entries_.find(cookie);
        if(entry==entries_.end())return invalid_argument;
        if(entry->second.owner!=process.current_guest_thread_id())return com_wrong_thread;
        if(!stream_supports_interface(read_com_guid(process,iid)))return stream_no_interface;
        if(!streams_->retain(entry->second.stream))return invalid_argument;
        process.memory.store(output,entry->second.stream,32);
        return 0;
    }

    U32 revoke_interface(Process& process) {
        if(!is_live(process))return invalid_argument;
        if(!initialized(process))return com_not_initialized;
        const auto entry=entries_.find(process.argument(1));
        if(entry==entries_.end())return invalid_argument;
        streams_->release_token(process,entry->second.stream);
        entries_.erase(entry);
        return 0;
    }

    void finish_apartment(Process& process) {
        const auto owner=process.current_guest_thread_id();
        for(auto entry=entries_.begin();entry!=entries_.end();) {
            if(entry->second.owner==owner) {
                streams_->release_token(process,entry->second.stream);
                entry=entries_.erase(entry);
            } else ++entry;
        }
    }
};

std::shared_ptr<GlobalInterfaceTable> install_com_activation(Process& process,
                                                            const std::shared_ptr<GlobalStreams>& streams) {
    const auto table=std::make_shared<GlobalInterfaceTable>(streams);
    const auto method=[&](const char* name,unsigned count,auto operation) {
        process.register_api("ole32.dll",std::string("GlobalInterfaceTable::")+name,count,
                             [table,operation](auto& guest){return ((*table).*operation)(guest);});
    };
    method("QueryInterface",3,&GlobalInterfaceTable::query);
    method("AddRef",1,&GlobalInterfaceTable::add_ref);
    method("Release",1,&GlobalInterfaceTable::release);
    method("RegisterInterfaceInGlobal",4,&GlobalInterfaceTable::register_interface);
    method("RevokeInterfaceFromGlobal",2,&GlobalInterfaceTable::revoke_interface);
    method("GetInterfaceFromGlobal",4,&GlobalInterfaceTable::get_interface);
    process.register_api("ole32.dll","CoCreateInstance",5,[table](auto& guest){return table->activate(guest);});
    return table;
}

void finish_apartment(Process& process,GlobalInterfaceTable& table) {
    table.finish_apartment(process);
}

} // namespace wr::ole_detail
