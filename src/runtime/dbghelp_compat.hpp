namespace {
constexpr U32 dbghelp_invalid_handle=6, dbghelp_no_memory=8, dbghelp_unsupported=50;
constexpr U32 dbghelp_invalid_parameter=87, dbghelp_invalid_address=487;

struct GuestFpoRecord {
    std::array<std::uint8_t,16> bytes;
    U32 start{}, size{};
};

struct PdbIdentity {
    std::array<std::uint8_t,16> signature;
    U32 age;
};

U32 debug_u32(std::span<const std::uint8_t> bytes,std::size_t offset) {
    return U32(bytes[offset])|(U32(bytes[offset+1])<<8)|(U32(bytes[offset+2])<<16)|(U32(bytes[offset+3])<<24);
}

U32 debug_u16(std::span<const std::uint8_t> bytes,std::size_t offset) {
    return U32(bytes[offset])|(U32(bytes[offset+1])<<8);
}

std::optional<PdbIdentity> pdb_identity(const Image& image) {
    constexpr U32 entry_bytes=28, codeview=2, rsds=0x53445352u;
    const auto debug=image.directories[6];
    if(!debug.rva || debug.size<entry_bytes || debug.size>256*entry_bytes ||
       debug.rva>=image.size || debug.size>image.size-debug.rva)return {};
    const auto offset=image.offset(image.base+debug.rva,debug.size);
    if(!offset)return {};
    const std::span<const std::uint8_t> bytes(image.bytes);
    const auto directories=bytes.subspan(*offset,debug.size);
    for(U32 off=0;off+entry_bytes<=debug.size;off+=entry_bytes) {
        if(debug_u32(directories,off+12)!=codeview || debug_u32(directories,off+16)<24)continue;
        const auto raw=debug_u32(directories,off+24);
        if(raw>bytes.size() || bytes.size()-raw<24 || debug_u32(bytes,raw)!=rsds)continue;
        PdbIdentity id{};
        std::copy_n(bytes.begin()+raw+4,16,id.signature.begin());
        id.age=debug_u32(bytes,raw+20);
        return id;
    }
    return {};
}

class PdbStreams {
    std::span<const std::uint8_t> bytes_;
    U32 block_size_{};
    std::vector<std::uint8_t> directory_;

    std::vector<std::uint8_t> read_blocks(std::span<const std::uint8_t> indices,U32 length) const {
        const auto count=(std::size_t(length)+block_size_-1)/block_size_;
        if(length>bytes_.size() || count>indices.size()/4)return {};
        std::vector<std::uint8_t> result(length);
        for(std::size_t i=0;i<count;++i) {
            const auto offset=std::uint64_t(debug_u32(indices,i*4))*block_size_;
            const auto used=std::min<std::size_t>(result.size()-i*block_size_,block_size_);
            if(offset>bytes_.size() || used>bytes_.size()-offset)return {};
            std::copy_n(bytes_.begin()+std::size_t(offset),used,result.begin()+i*block_size_);
        }
        return result;
    }

public:
    explicit PdbStreams(std::span<const std::uint8_t> bytes):bytes_(bytes) {
        constexpr std::string_view magic("Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0\0",32);
        if(bytes.size()<56 || std::memcmp(bytes.data(),magic.data(),magic.size())!=0)return;
        block_size_=debug_u32(bytes,32);
        if(block_size_<512 || block_size_>4096 || !std::has_single_bit(block_size_))return;
        const auto total=debug_u32(bytes,40),length=debug_u32(bytes,44),map=debug_u32(bytes,52);
        const auto index=std::uint64_t(map)*block_size_;
        if(std::uint64_t(total)*block_size_!=bytes.size() || length>block_size_*block_size_/4 ||
           index>bytes.size() || block_size_>bytes.size()-index)return;
        directory_=read_blocks(bytes.subspan(std::size_t(index),block_size_),length);
    }

    std::vector<std::uint8_t> stream(U32 which) const {
        const std::span<const std::uint8_t> directory(directory_);
        if(directory.size()<4 || which==0xffff)return {};
        const auto count=debug_u32(directory,0);
        if(which>=count || count>65536 || count>(directory.size()-4)/4)return {};
        std::size_t page_offset=4+std::size_t(count)*4;
        for(U32 i=0;i<=which;++i) {
            const auto length=debug_u32(directory,4+i*4);
            if(length==0xffffffffu)continue;
            const auto pages=(std::size_t(length)+block_size_-1)/block_size_;
            if(page_offset>directory.size() || pages>(directory.size()-page_offset)/4)return {};
            if(i==which)return read_blocks(directory.subspan(page_offset,pages*4),length);
            page_offset+=pages*4;
        }
        return {};
    }
};

std::optional<GuestFpoRecord> pdb_fpo(std::span<const std::uint8_t> bytes,
                                      const PdbIdentity& id,U32 rva,U32 image_size) {
    const PdbStreams pdb(bytes);
    const auto information=pdb.stream(1);
    if(information.size()<28 || debug_u32(information,0)!=20000404 || debug_u32(information,8)!=id.age ||
       !std::equal(id.signature.begin(),id.signature.end(),information.begin()+12))return {};
    const auto dbi=pdb.stream(3);
    if(dbi.size()<64 || debug_u32(dbi,0)!=0xffffffffu || debug_u32(dbi,4)!=19990903 ||
       debug_u32(dbi,8)!=id.age || debug_u16(dbi,58)!=0x14c)return {};
    std::uint64_t header=64;
    for(const auto offset:{24,28,32,36,40,52})header+=debug_u32(dbi,offset);
    const auto header_size=debug_u32(dbi,48);
    if(header>dbi.size() || header_size>dbi.size()-header || header_size<10)return {};
    const auto debug=std::span(dbi).subspan(std::size_t(header),header_size);
    if(debug_u16(debug,6)!=0xffff || debug_u16(debug,8)!=0xffff)return {}; // Address remapping.

    const auto contains=[&](U32 start,U32 size) {
        return size && start<image_size && size<=image_size-start && rva>=start && rva-start<size;
    };
    const auto legacy=pdb.stream(debug_u16(debug,0));
    if(legacy.size()%16==0) {
        for(std::size_t off=0;off<legacy.size();off+=16) {
            const auto start=debug_u32(legacy,off),size=debug_u32(legacy,off+4);
            if(!contains(start,size))continue;
            GuestFpoRecord record{{},start,size};
            std::copy_n(legacy.begin()+off,record.bytes.size(),record.bytes.begin());
            return record;
        }
    }
    if(debug.size()<20)return {};
    const auto frames=pdb.stream(debug_u16(debug,18));
    if(frames.size()%32)return {};
    for(std::size_t off=0;off<frames.size();off+=32) {
        const auto start=debug_u32(frames,off),size=debug_u32(frames,off+4);
        if(!contains(start,size))continue;
        const auto locals=debug_u32(frames,off+8),params=debug_u32(frames,off+12),max_stack=debug_u32(frames,off+16);
        const auto prologue=debug_u16(frames,off+24),saved=debug_u16(frames,off+26),flags=debug_u32(frames,off+28);
        // Convert only simple compiler records with no saved registers, dynamic
        // stack, or exception handling. Complex frame programs need evaluation.
        if((locals%4) || (params%4) || params/4>0xffff || prologue>0xff || prologue>size ||
           saved || max_stack || flags!=4)continue;
        GuestFpoRecord record{{},start,size};
        const std::array<U32,4> packed{start,size,locals/4,params/4|(prologue<<16)};
        for(std::size_t i=0;i<record.bytes.size();++i)
            record.bytes[i]=std::uint8_t(packed[i/4]>>((i%4)*8));
        return record;
    }
    return {};
}

std::optional<GuestFpoRecord> load_local_fpo(const Process& process,U32 address) {
    const auto& image=process.source_image();
    const auto identity=pdb_identity(image);
    if(!identity)return {};
    auto name=std::filesystem::path(process.options.image_name).filename();
    if(name.empty())return {};
    name.replace_extension(".pdb");
    std::error_code error;
    const auto path=std::filesystem::canonical(process.options.data_root/name,error);
    if(error || path.parent_path()!=process.options.data_root ||
       !std::filesystem::is_regular_file(path,error) || error)return {};
    const auto size=std::filesystem::file_size(path,error);
    if(error || !size || size>64ull*1024*1024)return {};
    std::ifstream file(path,std::ios::binary);
    std::vector<std::uint8_t> bytes(std::size_t(size),0);
    if(!file.read(reinterpret_cast<char*>(bytes.data()),std::streamsize(bytes.size())))return {};
    return pdb_fpo(bytes,*identity,address-image.base,image.size);
}

class GuestDbgHelp {
    struct FpoAllocation {U32 size,address;};
    struct SymbolSession {
        std::vector<GuestModuleRecord> images;
        std::map<U32,FpoAllocation> frames;
    };
    std::map<U32,SymbolSession> sessions_;

    static U32 fail(Process& process,U32 error) {
        process.set_error(error);
        return 0;
    }

    static bool readable_process(Process& process) {
        return require_process_access(process,process.argument(0),process_query|process_vm_read);
    }

    static std::vector<GuestModuleRecord> mapped_images(Process& process) {
        auto modules=process.snapshot_modules();
        std::erase_if(modules,[](const auto& module){return !module.base || !module.size;});
        return modules;
    }

    static U32 find_base(Process& process,const SymbolSession& session) {
        const auto low=process.argument(1),high=process.argument(2);
        if(high)return 0;
        for(const auto& image:session.images)
            if(low>=image.base && low-image.base<image.size)return image.base;
        return 0;
    }

public:
    U32 enumerate(Process& process,bool wide_address) {
        if(!readable_process(process))return 0;
        const auto callback=process.argument(1),context=process.argument(2);
        if(!callback)return fail(process,dbghelp_invalid_parameter);
        for(const auto& module:mapped_images(process)) {
            const auto text=process.allocate_bytes(module.name.size()+1);
            try {
                process.memory.copy_in(text,std::span(reinterpret_cast<const std::uint8_t*>(module.name.c_str()),
                                                     module.name.size()+1));
                const std::array<U32,5> args{ text,module.base,0,module.size,context };
                const std::array<U32,4> legacy_args{ text,module.base,module.size,context };
                const auto more=process.callback(callback,wide_address?std::span<const U32>(args):
                                                                        std::span<const U32>(legacy_args));
                process.memory.release(text);
                if(!more || process.exited())break;
            } catch(...) {
                process.memory.release(text);
                throw;
            }
        }
        return 1;
    }

    U32 initialize(Process& process) {
        if(!readable_process(process))return 0;
        const auto handle=process.argument(0),search=process.argument(1);
        if(sessions_.contains(handle))return fail(process,dbghelp_invalid_parameter);
        if(search) {
            const auto local=process.read_string(search,32768);
            if(!local.empty() && local!=".")return fail(process,dbghelp_unsupported);
        }
        if(sessions_.size()>=256)return fail(process,dbghelp_no_memory);
        auto& session=sessions_[handle];
        if(process.argument(2))session.images=mapped_images(process);
        process.set_error(0);
        return 1;
    }

    U32 cleanup(Process& process) {
        if(!readable_process(process))return 0;
        const auto found=sessions_.find(process.argument(0));
        if(found==sessions_.end())return fail(process,dbghelp_invalid_handle);
        for(const auto& [offset,allocation]:found->second.frames) {
            (void)offset;
            process.memory.release(allocation.address);
        }
        sessions_.erase(found);
        process.set_error(0);
        return 1;
    }

    U32 module_base(Process& process) {
        process.cpu.r[EDX]=0;
        if(!readable_process(process))return 0;
        const auto found=sessions_.find(process.argument(0));
        if(found==sessions_.end())return fail(process,dbghelp_invalid_handle);
        process.set_error(0);
        return find_base(process,found->second);
    }

    U32 function_entry(Process& process) {
        if(!readable_process(process))return 0;
        const auto found=sessions_.find(process.argument(0));
        if(found==sessions_.end())return fail(process,dbghelp_invalid_handle);
        auto& session=found->second;
        const auto base=find_base(process,session),address=process.argument(1);
        if(!base || base!=process.image_base)return fail(process,dbghelp_invalid_address);
        const auto rva=address-base;
        if(auto next=session.frames.upper_bound(rva);next!=session.frames.begin()) {
            const auto cached=std::prev(next);
            if(rva-cached->first<cached->second.size) {
                process.set_error(0);
                return cached->second.address;
            }
        }
        if(session.frames.size()>=4096)return fail(process,dbghelp_no_memory);
        const auto frame=load_local_fpo(process,address);
        if(!frame)return fail(process,dbghelp_invalid_address);
        const auto output=process.allocate_bytes(frame->bytes.size());
        try {
            process.memory.copy_in(output,frame->bytes);
            process.memory.protect(output,Memory::PAGE,Memory::Read);
            session.frames.emplace(frame->start,FpoAllocation{frame->size,output});
        } catch(...) {
            process.memory.release(output);
            throw;
        }
        process.set_error(0);
        return output;
    }
};

void install_dbghelp(Process& process) {
    const auto dbghelp=std::make_shared<GuestDbgHelp>();
    process.register_api("dbghelp.dll","EnumerateLoadedModules",3,[dbghelp](auto& guest){return dbghelp->enumerate(guest,false);});
    process.register_api("dbghelp.dll","EnumerateLoadedModules64",3,[dbghelp](auto& guest){return dbghelp->enumerate(guest,true);});
    process.register_api("dbghelp.dll","SymInitialize",3,[dbghelp](auto& guest){return dbghelp->initialize(guest);});
    process.register_api("dbghelp.dll","SymCleanup",1,[dbghelp](auto& guest){return dbghelp->cleanup(guest);});
    process.register_api("dbghelp.dll","SymGetModuleBase64",3,[dbghelp](auto& guest){return dbghelp->module_base(guest);},false,true);
    process.register_api("dbghelp.dll","SymFunctionTableAccess64",3,[dbghelp](auto& guest){return dbghelp->function_entry(guest);});
}
}
