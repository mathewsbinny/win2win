#include "dbghelp.hpp"
#include "guest_context.hpp"
#include "win32_common.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif

namespace wr {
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
}

namespace {
constexpr U32 dump_signature=0x504d444du, dump_version=0xa793u, dump_header_size=32, dump_directory_size=12;
constexpr U32 dump_thread_list=3, dump_module_list=4, dump_memory_list=5,
    dump_system_info=7, dump_misc_info=15;
constexpr U32 dump_thread_size=48, dump_module_size=108, dump_stack_limit=1024*1024;

class GuestDump {
    static constexpr U32 stream_count=5;
    std::vector<std::uint8_t> bytes_;
    U32 streams_{};

public:
    GuestDump():bytes_(dump_header_size+stream_count*dump_directory_size) {
        word(0,dump_signature);
        word(4,dump_version);
        word(8,stream_count);
        word(12,dump_header_size);
    }

    void word(U32 offset,U32 value) {
        for(U32 i=0;i<4;++i)bytes_.at(offset+i)=std::uint8_t(value>>(i*8));
    }

    U32 allocate(U32 size) {
        const U32 offset=(U32(bytes_.size())+3u)&~3u;
        bytes_.resize(offset+size);
        return offset;
    }

    U32 stream(U32 type,U32 size) {
        const auto offset=allocate(size);
        const auto entry=dump_header_size+streams_++*dump_directory_size;
        word(entry,type);
        word(entry+4,size);
        word(entry+8,offset);
        return offset;
    }

    std::span<std::uint8_t> data(U32 offset,U32 size) {
        return std::span(bytes_).subspan(offset,size);
    }

    std::span<const std::uint8_t> bytes() const {return bytes_;}

    U32 string(std::u16string_view text) {
        const U32 length=U32(text.size()*2);
        const auto offset=allocate(4+length+2);
        word(offset,length);
        for(U32 i=0;i<text.size();++i) {
            bytes_[offset+4+i*2]=std::uint8_t(text[i]);
            bytes_[offset+5+i*2]=std::uint8_t(text[i]>>8);
        }
        return offset;
    }
};

U32 write_guest_minidump(Process& process) {
    const auto fail=[&](U32 error){
        process.set_error(error&0x80000000u?error:0x80070000u|(error&0xffffu));
        return 0u;
    };
    if(!require_process_access(process,arg(process,0),process_vm_read|process_query))
        return fail(process.last_error);
    if(arg(process,1)!=guest_process_id)return fail(87);
    if(!process.options.allow_file_write)return fail(5);
    if(arg(process,3) || arg(process,4) || arg(process,5) || arg(process,6) ||
       process.has_live_guest_workers())return fail(50);
    const auto& files=process.state().files;
    const auto handle=files.find(arg(process,2));
    if(handle==files.end())return fail(6);
    const auto& file=handle->second;
    if(!file.write)return fail(5);
    if(!file.owned || file.type!=1 || file.path.empty() || file.pipe || file.overlapped)return fail(50);
    if(!process.cpu.fs_valid || !process.image_base)return fail(87);

    GuestDump dump;
    try {
        auto& memory=process.memory;
        const auto stack=guest_context::read_stack_bounds(process.cpu,memory);
        const auto api_stack=process.cpu.r[ESP];
        constexpr U32 api_frame_size=32;
        if(!stack.includes(api_stack,api_frame_size))return fail(487);
        const auto caller_stack=api_stack+api_frame_size;
        const auto stack_length=stack.upper-caller_stack;
        if(!stack_length || stack_length>dump_stack_limit)return fail(50);
        auto saved=guest_context::integer_context(process.cpu);
        saved[46]=memory.load(api_stack,32);
        saved[49]=caller_stack;
        memory.check(saved[46],1,Memory::Execute);

        const auto system=dump.stream(dump_system_info,56);
        // PROCESSOR_ARCHITECTURE_INTEL and a single virtual CPU.
        dump.word(system+4,guest_version[7]<<24|0x00010000u);
        dump.word(system+8,guest_version[1]);
        dump.word(system+12,guest_version[0]);
        dump.word(system+16,guest_version[2]);
        dump.word(system+20,guest_version[3]);
        const auto misc=dump.stream(dump_misc_info,24);
        dump.word(misc,24);
        dump.word(misc+4,1); // MINIDUMP_MISC1_PROCESS_ID
        dump.word(misc+8,guest_process_id);

        auto modules=process.snapshot_modules();
        std::erase_if(modules,[](const auto& module){return !module.base || !module.size;});
        if(modules.empty() || modules.size()>128)return fail(50);
        const auto list=dump.stream(dump_module_list,4+U32(modules.size())*dump_module_size);
        dump.word(list,U32(modules.size()));
        U32 index=0;
        for(const auto& module:modules) {
            const auto at=list+4+index++*dump_module_size;
            dump.word(at,module.base);
            dump.word(at+8,module.size);
            const auto name=dump.string(guest_ansi_to_wide("C:\\Win2Win\\"+module.name));
            dump.word(at+20,name);
            if(module.base!=process.image_base)continue;
            const auto& image=process.source_image();
            const auto pe_header=debug_u32(image.bytes,0x3c);
            dump.word(at+12,debug_u32(image.bytes,pe_header+88));
            dump.word(at+16,debug_u32(image.bytes,pe_header+8));
            const auto identity=pdb_identity(image);
            if(identity) {
                auto pdb=std::filesystem::path(module.name).filename();
                pdb.replace_extension(".pdb");
                const auto basename=pdb.string();
                const auto length=24+U32(basename.size())+1;
                const auto cv=dump.allocate(length);
                dump.word(cv,0x53445352u);
                std::copy(identity->signature.begin(),identity->signature.end(),dump.data(cv+4,16).begin());
                dump.word(cv+20,identity->age);
                std::copy(basename.begin(),basename.end(),dump.data(cv+24,length-24).begin());
                dump.word(at+76,length);
                dump.word(at+80,cv);
            }
        }
        const auto thread_list=dump.stream(dump_thread_list,4+dump_thread_size);
        const auto thread=thread_list+4;
        dump.word(thread_list,1);
        dump.word(thread,process.current_guest_thread_id());
        dump.word(thread+8,0x20); // NORMAL_PRIORITY_CLASS
        dump.word(thread+12,8);
        dump.word(thread+16,process.cpu.fs_base);
        const auto context=dump.allocate(guest_context::context_size);
        const auto stack_data=dump.allocate(stack_length);
        const auto raw_context=guest_context::bytes(saved);
        std::copy(raw_context.begin(),raw_context.end(),dump.data(context,guest_context::context_size).begin());
        memory.copy_out(caller_stack,dump.data(stack_data,stack_length));
        dump.word(thread+24,caller_stack);
        dump.word(thread+32,stack_length);
        dump.word(thread+36,stack_data);
        dump.word(thread+40,guest_context::context_size);
        dump.word(thread+44,context);
        const auto ranges=dump.stream(dump_memory_list,20);
        dump.word(ranges,1);
        dump.word(ranges+4,caller_stack);
        dump.word(ranges+12,stack_length);
        dump.word(ranges+16,stack_data);
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::memory)throw;
        return fail(487);
    }
    const auto bytes=dump.bytes();
#ifdef _WIN32
    const auto native=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(file.stream.get())));
    if(::GetFileType(native)!=FILE_TYPE_DISK)return fail(50);
    LARGE_INTEGER beginning{};
    DWORD written{};
    if(!::SetFilePointerEx(native,beginning,nullptr,FILE_BEGIN) ||
       !::WriteFile(native,bytes.data(),DWORD(bytes.size()),&written,nullptr))return fail(::GetLastError());
    if(written!=bytes.size())return fail(29);
    if(!::SetEndOfFile(native))return fail(::GetLastError());
#else
    auto* stream=file.stream.get();
    if(std::fseek(stream,0,SEEK_SET)!=0 ||
       std::fwrite(bytes.data(),1,bytes.size(),stream)!=bytes.size() ||
       std::fflush(stream)!=0 || ::ftruncate(::fileno(stream),static_cast<off_t>(bytes.size()))!=0)
        return fail(file_error(errno));
#endif
    process.set_error(0);
    return 1;
}
}

namespace {
constexpr U32 stackframe32_size=0x108, stackframe_pc=0, stackframe_return=0x10,
    stackframe_frame=0x20, stackframe_stack=0x30, stackframe_function=0x50, stackframe_params=0x58,
    stackframe_far=0x78, stackframe_virtual=0x7c;
constexpr U32 flat_address=3, machine_i386=0x14c;
constexpr U32 context32_size=0x2cc, context_i386_control=0x00010001, context_bp=0xb4,
    context_pc=0xb8, context_sp=0xc4;

U32 guest_stackwalk(Process& process) {
    const auto fail=[&](U32 error){process.set_error(error);return 0u;};
    if(!require_process_access(process,arg(process,1),process_query|process_vm_read))return 0;
    if(arg(process,2)!=guest_thread_handle)return fail(dbghelp_invalid_handle);
    if(arg(process,0)!=machine_i386 || arg(process,5) || arg(process,6) || arg(process,7) || arg(process,8))
        return fail(dbghelp_unsupported);
    const auto output=arg(process,3),context=arg(process,4);
    if(!output || !process.cpu.fs_valid)return fail(dbghelp_invalid_parameter);

    auto& memory=process.memory;
    try {
        memory.check(output,stackframe32_size,Memory::Read|Memory::Write);
        if(context) {
            memory.check(context,context32_size,Memory::Read|Memory::Write);
            if((memory.load(context,32)&context_i386_control)!=context_i386_control)
                return fail(dbghelp_invalid_parameter);
        }
        const auto low=memory.load(process.cpu.fs_base+8,32),high=memory.load(process.cpu.fs_base+4,32);
        const auto in_stack=[&](U32 at,U32 bytes) {
            return low<high && at>=low && at<=high && bytes<=high-at;
        };
        const auto valid_address=[&](U32 offset) {
            return memory.load(output+offset+4,32)==0 && memory.load(output+offset+12,32)==flat_address;
        };
        if(!valid_address(stackframe_pc) || !valid_address(stackframe_frame) || !valid_address(stackframe_stack))
            return fail(dbghelp_unsupported);
        auto pc=memory.load(output+stackframe_pc,32),frame=memory.load(output+stackframe_frame,32);
        auto stack=memory.load(output+stackframe_stack,32);
        const bool first=memory.load(output+stackframe_virtual,32)==0;
        if(!pc || frame%4 || !in_stack(frame,24) || !in_stack(stack,4) || stack>frame)
            return fail(dbghelp_invalid_address);
        if(!first) {
            const auto caller=memory.load(frame,32);
            const auto return_address=memory.load(frame+4,32);
            if(!return_address)return fail(0);
            if(caller<=frame || caller%4 || !in_stack(caller,24))return fail(dbghelp_invalid_address);
            pc=return_address;
            stack=frame+8;
            frame=caller;
        }
        memory.check(pc,1,Memory::Execute);
        const auto return_address=memory.load(frame+4,32);
        std::array<U32,4> parameters{};
        for(U32 i=0;i<parameters.size();++i)parameters[i]=memory.load(frame+8+i*4,32);

        const auto write_address=[&](U32 offset,U32 address) {
            memory.store(output+offset,address,32);
            memory.store(output+offset+4,0,32);
            memory.store(output+offset+8,0,32);
            memory.store(output+offset+12,flat_address,32);
        };
        write_address(stackframe_pc,pc);
        write_address(stackframe_return,return_address);
        write_address(stackframe_frame,frame);
        write_address(stackframe_stack,stack);
        memory.store(output+stackframe_function,0,32);
        memory.store(output+stackframe_far,0,32);
        memory.store(output+stackframe_virtual,1,32);
        for(U32 i=0;i<parameters.size();++i) {
            memory.store(output+stackframe_params+i*8,parameters[i],32);
            memory.store(output+stackframe_params+i*8+4,(parameters[i]&0x80000000u)?0xffffffffu:0u,32);
        }
        if(context && !first) {
            memory.store(context+context_pc,pc,32);
            memory.store(context+context_bp,frame,32);
            memory.store(context+context_sp,stack,32);
        }
        process.set_error(dbghelp_invalid_address); // No function table entry for a conventional frame.
        return 1;
    } catch(const GuestFault& fault) {
        if(fault.kind!=FaultKind::memory)throw;
        return fail(dbghelp_invalid_address);
    }
}
}

void install_dbghelp_apis(Process& process) {
    const auto dbghelp=std::make_shared<GuestDbgHelp>();
    process.register_api("dbghelp.dll","EnumerateLoadedModules",3,[dbghelp](auto& guest){return dbghelp->enumerate(guest,false);});
    process.register_api("dbghelp.dll","EnumerateLoadedModules64",3,[dbghelp](auto& guest){return dbghelp->enumerate(guest,true);});
    process.register_api("dbghelp.dll","SymInitialize",3,[dbghelp](auto& guest){return dbghelp->initialize(guest);});
    process.register_api("dbghelp.dll","SymCleanup",1,[dbghelp](auto& guest){return dbghelp->cleanup(guest);});
    process.register_api("dbghelp.dll","SymGetModuleBase64",3,[dbghelp](auto& guest){return dbghelp->module_base(guest);},false,true);
    process.register_api("dbghelp.dll","SymFunctionTableAccess64",3,[dbghelp](auto& guest){return dbghelp->function_entry(guest);});
    process.register_api("dbghelp.dll","MiniDumpWriteDump",7,write_guest_minidump);
    process.register_api("dbghelp.dll","StackWalk64",9,guest_stackwalk);
}
}
