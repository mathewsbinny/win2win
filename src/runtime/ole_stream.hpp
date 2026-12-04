namespace {
constexpr U32 stream_no_interface=0x80004002u;
constexpr U32 stream_not_implemented=0x80004001u;
constexpr U32 stream_invalid_function=0x80030001u;
constexpr U32 stream_invalid_pointer=0x80030009u;
constexpr U32 stream_seek_error=0x80030019u;
constexpr U32 stream_reverted=0x80030102u;
constexpr U32 stream_maximum_size=512u*1024*1024;
using ComGuid=std::array<std::uint8_t,16>;
constexpr ComGuid iid_unknown{0,0,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46};
constexpr ComGuid iid_stream{0x0c,0,0,0,0,0,0,0,0xc0,0,0,0,0,0,0,0x46};
constexpr ComGuid iid_sequential{
    0x30,0x3a,0x73,0x0c,0x1c,0x2a,0xce,0x11,0xad,0xe5,0,0xaa,0,0x44,0x77,0x3d,
};

ComGuid read_com_guid(Process& process,U32 address) {
    ComGuid value{};
    process.memory.copy_out(address,value);
    return value;
}

bool stream_supports_interface(const ComGuid& iid) {
    return iid==iid_unknown || iid==iid_stream || iid==iid_sequential;
}

class GlobalStreams {
    struct Backing {
        U32 handle{},size{};
        bool delete_on_release{};
    };
    struct Stream {
        std::shared_ptr<Backing> backing;
        U32 position{};
        U32 references{1};
        std::function<void(Process&,U32)> final_release;
    };
    std::map<U32,Stream> streams_;
    U32 vtable_{};

    Stream* find(U32 token) {
        auto entry=streams_.find(token);
        return entry==streams_.end()?nullptr:&entry->second;
    }

    U32 make_stream(Process& process,const std::shared_ptr<Backing>& backing,U32 position,
                    std::function<void(Process&,U32)> final_release={}) {
        if(!vtable_) {
            constexpr std::array names{
                "QueryInterface","AddRef","Release","Read","Write","Seek","SetSize",
                "CopyTo","Commit","Revert","LockRegion","UnlockRegion","Stat","Clone",
            };
            vtable_=process.allocate_bytes(names.size()*sizeof(U32));
            for(U32 index=0;index<names.size();++index) {
                const auto method=std::string("HGlobalStream::")+names[index];
                process.memory.store(vtable_+index*4,process.resolve("ole32.dll",method),32);
            }
        }
        const auto token=process.allocate_bytes(sizeof(U32));
        try {
            process.memory.store(token,vtable_,32);
            streams_.emplace(token,Stream{backing,position,1,std::move(final_release)});
        } catch(...) {
            process.memory.release(token);
            throw;
        }
        return token;
    }

    static Win32State::LegacyBlock* block(Process& process,const Backing& backing) {
        auto& blocks=process.state().legacy_blocks;
        const auto entry=blocks.find(backing.handle);
        if(entry==blocks.end() || !entry->second.global || entry->second.size<backing.size)
            return nullptr;
        return &entry->second;
    }

    static U32 resize(Process& process,Backing& backing,U32 size) {
        const auto* current=block(process,backing);
        if(!current)return stream_reverted;
        if(size==backing.size)return 0;
        if(size>stream_maximum_size || current->locks)return out_of_memory;
        const auto handle=resize_stream_hglobal(process,backing.handle,std::max(1u,size));
        if(!handle)return out_of_memory;
        backing.handle=handle;
        backing.size=size;
        return 0;
    }

public:
    bool owns(U32 token) const { return streams_.contains(token); }

    U32 create_packet(Process& process,std::function<void(Process&,U32)> final_release) {
        const auto handle=allocate_stream_hglobal(process);
        if(!handle)return 0;
        try {
            return make_stream(process,std::make_shared<Backing>(Backing{handle,0,true}),0,
                               std::move(final_release));
        } catch(...) {
            release_stream_hglobal(process,handle);
            throw;
        }
    }

    U32 create(Process& process) {
        auto handle=process.argument(0);
        const auto delete_on_release=process.argument(1)!=0;
        const auto output=process.argument(2);
        if(!output)return invalid_argument;
        process.memory.store(output,0,32);
        const bool new_handle=!handle;
        if(new_handle)handle=allocate_stream_hglobal(process);
        if(!handle)return out_of_memory;

        const auto* allocation=block(process,Backing{handle,0,false});
        if(!allocation || allocation->clipboard_owned)return invalid_argument;
        try {
            const auto backing=std::make_shared<Backing>(Backing{
                handle,allocation->size,delete_on_release,
            });
            process.memory.store(output,make_stream(process,backing,0),32);
        } catch(const std::bad_alloc&) {
            if(new_handle)release_stream_hglobal(process,handle);
            return out_of_memory;
        } catch(const std::runtime_error&) {
            if(new_handle)release_stream_hglobal(process,handle);
            throw;
        }
        return 0;
    }

    U32 get_hglobal(Process& process) {
        const auto stream=find(process.argument(0));
        const auto output=process.argument(1);
        if(!output)return invalid_argument;
        process.memory.store(output,0,32);
        if(!stream)return invalid_argument;
        if(!block(process,*stream->backing))return stream_reverted;
        process.memory.store(output,stream->backing->handle,32);
        return 0;
    }

    U32 query(Process& process) {
        const auto self=process.argument(0),iid=process.argument(1),output=process.argument(2);
        if(!output)return stream_invalid_pointer;
        process.memory.store(output,0,32);
        auto* stream=find(self);
        if(!stream || !iid)return stream_invalid_pointer;
        if(!stream_supports_interface(read_com_guid(process,iid)))return stream_no_interface;
        ++stream->references;
        process.memory.store(output,self,32);
        return 0;
    }

    U32 add_ref(Process& process) {
        return retain(process.argument(0));
    }

    U32 retain(U32 token) {
        auto* stream=find(token);
        return stream?++stream->references:0;
    }

    U32 release(Process& process) {
        return release_token(process,process.argument(0));
    }

    U32 release_token(Process& process,U32 token) {
        auto* stream=find(token);
        if(!stream)return 0;
        if(--stream->references)return stream->references;
        if(stream->backing.use_count()==1 && stream->backing->delete_on_release)
            release_stream_hglobal(process,stream->backing->handle);
        const auto final_release=std::move(stream->final_release);
        streams_.erase(token);
        process.memory.release(token);
        if(final_release)final_release(process,token);
        return 0;
    }

    U32 read(Process& process) {
        auto* stream=find(process.argument(0));
        const auto destination=process.argument(1),requested=process.argument(2),output=process.argument(3);
        if(output)process.memory.store(output,0,32);
        if(!stream)return stream_invalid_pointer;
        const auto* allocation=block(process,*stream->backing);
        if(!allocation)return stream_reverted;
        const auto available=stream->backing->size-std::min(stream->position,stream->backing->size);
        const auto count=std::min(available,requested);
        if(!count)return 0;
        if(!destination)return stream_invalid_pointer;
        process.memory.move_bytes(destination,allocation->pointer+stream->position,count);
        stream->position+=count;
        if(output)process.memory.store(output,count,32);
        return 0;
    }

    U32 write(Process& process) {
        auto* stream=find(process.argument(0));
        const auto source=process.argument(1),count=process.argument(2),output=process.argument(3);
        if(output)process.memory.store(output,0,32);
        if(!stream)return stream_invalid_pointer;
        const auto* allocation=block(process,*stream->backing);
        if(!allocation)return stream_reverted;
        if(!count)return 0;
        if(!source)return stream_invalid_pointer;
        const auto end=std::uint64_t(stream->position)+count;
        if(end>stream_maximum_size)return out_of_memory;
        process.memory.check(source,count,Memory::Read);
        const bool alias=allocation->pointer && source>=allocation->pointer &&
            std::uint64_t(source-allocation->pointer)+count<=allocation->size;
        const auto offset=source-allocation->pointer;
        if(end>stream->backing->size) {
            if(const auto status=resize(process,*stream->backing,U32(end)))return status;
            allocation=block(process,*stream->backing);
        }
        process.memory.move_bytes(allocation->pointer+stream->position,
                                  alias?allocation->pointer+offset:source,count);
        stream->position=U32(end);
        if(output)process.memory.store(output,count,32);
        return 0;
    }

    U32 seek(Process& process) {
        auto* stream=find(process.argument(0));
        if(!stream)return stream_invalid_pointer;
        const auto origin=process.argument(3),output=process.argument(4);
        if(output)process.memory.check(output,8,Memory::Write);
        // The native HGLOBAL implementation uses the signed low DWORD only.
        const auto displacement=std::bit_cast<std::int32_t>(process.argument(1));
        const auto base=origin==1?stream->position:origin==2?stream->backing->size:0u;
        const auto position=std::int64_t(base)+displacement;
        const bool valid=origin<=2 && position>=0 && position<=std::numeric_limits<U32>::max();
        if(valid)stream->position=U32(position);
        if(output) {
            process.memory.store(output,stream->position,32);
            process.memory.store(output+4,0,32);
        }
        return valid?0:stream_seek_error;
    }

    U32 set_size(Process& process) {
        auto* stream=find(process.argument(0));
        return stream?resize(process,*stream->backing,process.argument(1)):stream_invalid_pointer;
    }

    U32 stat(Process& process) {
        auto* stream=find(process.argument(0));
        const auto output=process.argument(1);
        if(!output || !stream)return invalid_argument;
        if(!block(process,*stream->backing))return stream_reverted;
        std::array<U32,18> stat{};
        stat[1]=2; // STGTY_STREAM
        stat[2]=stream->backing->size;
        process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(stat.data()),72));
        return 0;
    }

    U32 clone(Process& process) {
        auto* stream=find(process.argument(0));
        const auto output=process.argument(1);
        if(!output || !stream)return invalid_argument;
        process.memory.store(output,0,32);
        if(!block(process,*stream->backing))return stream_reverted;
        process.memory.store(output,make_stream(process,stream->backing,stream->position),32);
        return 0;
    }
};

std::shared_ptr<GlobalStreams> install_global_streams(Process& process) {
    const auto streams=std::make_shared<GlobalStreams>();
    const auto method=[&](const char* name,unsigned arguments,auto operation) {
        process.register_api("ole32.dll",std::string("HGlobalStream::")+name,arguments,
                             [streams,operation](auto& q){return ((*streams).*operation)(q);});
    };
    method("QueryInterface",3,&GlobalStreams::query);
    method("AddRef",1,&GlobalStreams::add_ref);
    method("Release",1,&GlobalStreams::release);
    method("Read",4,&GlobalStreams::read);
    method("Write",4,&GlobalStreams::write);
    method("Seek",5,&GlobalStreams::seek);
    method("SetSize",3,&GlobalStreams::set_size);
    method("Stat",3,&GlobalStreams::stat);
    method("Clone",2,&GlobalStreams::clone);
    process.register_api("ole32.dll","HGlobalStream::CopyTo",6,[](auto&){return stream_not_implemented;});
    process.register_api("ole32.dll","HGlobalStream::Commit",2,[](auto&){return 0u;});
    process.register_api("ole32.dll","HGlobalStream::Revert",1,[](auto&){return 0u;});
    process.register_api("ole32.dll","HGlobalStream::LockRegion",6,[](auto&){return stream_invalid_function;});
    process.register_api("ole32.dll","HGlobalStream::UnlockRegion",6,[](auto&){return stream_invalid_function;});
    process.register_api("ole32.dll","CreateStreamOnHGlobal",3,[streams](auto& q){return streams->create(q);});
    process.register_api("ole32.dll","GetHGlobalFromStream",2,[streams](auto& q){return streams->get_hglobal(q);});
    return streams;
}
}
