#include "win2win/process.hpp"
#include "win2win/hotspots.hpp"
#include "win2win/interpreter.hpp"
#include "file_overlap.hpp"
#include "diagnostics.hpp"
#include "win2win/hash.hpp"
#include "win2win/win32_state.hpp"
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif
#include <cctype>
#include <cstdlib>
#include <charconv>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <thread>
#include <syncstream>
namespace wr {
namespace {
std::string canonical(std::string s) {for(auto& c:s)c=char(std::tolower(static_cast<unsigned char>(c)));return s;}
std::string module_key(const std::string& dll) {
    auto key=canonical(dll);
    const auto path=key.find_last_of("/\\");
    if(path!=std::string::npos)key.erase(0,path+1);
    if(!key.empty() && key.find('.')==std::string::npos)key+=".dll";
    return key;
}
std::string quote_wide(std::u16string_view text) {
    std::ostringstream out;
    out<<'"';
    for(const auto ch:text) {
        if(ch==u'\\' || ch==u'"')out<<'\\'<<char(ch);
        else if(ch>=32 && ch<127)out<<char(ch);
        else out<<"\\u"<<std::hex<<std::setw(4)<<std::setfill('0')<<unsigned(ch);
    }
    out<<'"';
    return out.str();
}

void write_transfer(std::ostream& out,const Process::Transfer& transfer) {
    out<<"{\"sequence\":"<<transfer.sequence<<",\"pc\":"<<transfer.pc
        <<",\"return\":"<<transfer.return_address<<",\"thread_id\":"<<transfer.thread_id
        <<",\"callback_depth\":"<<transfer.callback_depth<<",\"api\":"<<quote(transfer.api)
        <<",\"arguments\":[";
    for(std::size_t index=0;index<transfer.arguments.size();++index) {
        if(index)out<<',';
        out<<transfer.arguments[index];
    }
    out<<"],\"detail\":"<<(transfer.wide_detail?quote_wide(*transfer.wide_detail):quote(transfer.detail))
       <<",\"completed\":"<<(transfer.completed?"true":"false");
    if(transfer.completed)
        out<<",\"result\":"<<transfer.result<<",\"last_error\":"<<transfer.last_error;
    if(transfer.result_high)out<<",\"result_high\":"<<*transfer.result_high;
    out<<'}';
}

U32 page_size(U32 size) {
    const auto n=(std::uint64_t(size)+4095)&~4095ull;
    if(!size || n>512ull*1024*1024)throw std::runtime_error("invalid guest allocation size");return U32(n);
}
unsigned protection(U32 value) {
    switch(value){case 0x01:return 0;case 0x02:return Memory::Read;case 0x04:return Memory::Read|Memory::Write;
    case 0x10:return Memory::Execute;case 0x20:return Memory::Execute|Memory::Read;case 0x40:return Memory::Execute|Memory::Read|Memory::Write;
    default:throw std::runtime_error("unsupported page protection (guard/copy-on-write/cache modifiers not implemented)");}
}
U32 native_protection(unsigned value){switch(value){case 0:return 1;case 1:return 2;case 2:case 3:return 4;case 4:return 0x10;case 5:return 0x20;case 6:case 7:return 0x40;default:throw std::runtime_error("invalid guest protection state");}}
const char* fault_name(FaultKind kind) {
    switch(kind) {
    case FaultKind::memory:return "memory";
    case FaultKind::divide:return "divide";
    case FaultKind::unsupported:return "unsupported";
    case FaultKind::untranslated:return "untranslated";
    case FaultKind::budget:return "budget";
    case FaultKind::breakpoint:return "breakpoint";
    case FaultKind::floating:return "floating";
    case FaultKind::fast_fail:return "fast-fail";
    case FaultKind::privileged_instruction:return "privileged-instruction";
    }
    return "unknown";
}
constexpr U32 PROCESS_RETURN=0xffffffe0,CALLBACK_RETURN=0xffffffd0,WORKER_RETURN=0xffffffc0;
constexpr U32 stack_emergency=3*Memory::PAGE;
constexpr std::size_t indirect_site_record_limit=4096;
}
void install_registry(Process& p);
void install_winsock_events(Process& p);
void install_winhttp(Process& p);
void install_iphelper(Process& p);
void install_netbios(Process& p);
void install_xinput(Process& p);
void install_d3dx9_math(Process& p);
void install_d3d_reflect(Process& p);
void install_d3dx_textures(Process& p);
void install_d3dx11_compile(Process& p);
void install_directinput8(Process& p);
void install_directsound(Process& p);
void install_ole(Process& p);
void install_common_controls(Process& p);
void dispatch_guest_stack_overflow(Process&,const GuestFault&);

struct Process::Worker {
    struct PendingWait {
        std::function<std::optional<U32>()> poll;
        std::uint64_t sequence{};
        U32 stack{},return_address{};
    };
    Cpu context;
    ThreadSettings settings;
    U32 id{},suspensions{},last_error{};
    U32 start_address{},creator_thread{};
    std::optional<U32> exit_code, previous_pc;
    std::optional<PendingWait> wait;
    std::vector<U32> regions;
    std::map<U32,U32> tls;
    unsigned callback_depth{};
    std::size_t aliases{};
    bool running{},attached{},finished{},handle_open{true};
    bool crt_basic{},close_crt_handle{};
    std::atomic<U32> suspensions_atomic{0};
    std::atomic<bool> exit_requested{false};
    std::thread host_thread;
};

Process::Process(StepFunction step,ProcessOptions opts,HotBlockFunction hot_step,std::span<const U32> hot_entries,PageSliceFunction slice_step):
    win32_(std::make_unique<Win32State>()),step_(step),hot_step_(opts.run_hot_blocks?hot_step:nullptr),
    slice_step_(slice_step),hot_entries_(hot_entries),options(std::move(opts)),budget(options.instruction_budget) {
    if(!step_)throw std::runtime_error("missing compiled dispatch function");
    if(!budget)throw std::runtime_error("instruction budget must be nonzero");
    if(!options.wait_budget_ms || options.wait_budget_ms==std::numeric_limits<U32>::max())
        throw std::runtime_error("wait budget must be between 1 and 4294967294 milliseconds");
    if(!options.guest_processor_count || options.guest_processor_count>32)
        throw std::runtime_error("guest processor count must be between 1 and 32");
    set_guest_process_affinity_mask(guest_system_affinity_mask());
    options.data_root=std::filesystem::canonical(options.data_root);
    if(options.multithreaded) {
        hot_step_=nullptr;
        memory.set_single_threaded(false);
        memory.set_multithreaded(true);
        mt_budget_.store(budget,std::memory_order_relaxed);
    } else {
        memory.set_single_threaded(true);
    }
    if(!options.profile_root.empty()) {
        std::filesystem::create_directories(options.profile_root);
        options.profile_root=std::filesystem::canonical(options.profile_root);
    }
    next_progress_=options.progress_every;
    pending_first_hits_=options.first_hit_addresses;
    first_hits_.reserve(pending_first_hits_.size());
    (void)memory.enable_flat_arena();
    install_win32(*this);
    gui_=install_gui(*this);
    directdraw_=install_directdraw(*this);
    direct3d9_=install_direct3d9(*this);
    install_registry(*this);
    wave_audio_=install_wave_audio(*this);
    winsock_=install_winsock(*this);
    install_winsock_events(*this);
    install_winhttp(*this);
    install_iphelper(*this);
    install_netbios(*this);
    install_xinput(*this);
    install_d3dx9_math(*this);
    install_d3d_reflect(*this);
    install_d3dx_textures(*this);
    install_d3dx11_compile(*this);
    install_directinput8(*this);
    install_directsound(*this);
    install_ole(*this);
    install_common_controls(*this);
}
Process::~Process(){stop_and_join_workers();finish_diagnostics();wave_audio_.reset();if(direct3d9_)direct3d9_->shutdown();if(directdraw_)directdraw_->shutdown();if(gui_)gui_->shutdown();}
const Image& Process::source_image() const {if(!source_image_)throw std::runtime_error("no loaded source image");return *source_image_;}
Win32State& Process::state(){return *win32_;}
void Process::poll_async_io(bool force) {
    if(winsock_)winsock_->poll(force);
    if(wave_audio_)wave_audio_->poll();
    if(!win32_->pending_file_io.empty())poll_file_io(*this);
}

bool Process::has_pending_io() const {
    return !win32_->pending_file_io.empty() || (wave_audio_ && wave_audio_->has_notifications()) ||
        (winsock_ && winsock_->has_pending_io());
}
void Process::initialize_thread_context(Cpu& context,ThreadSettings& settings,U32 stack,U32 size,U32 teb,U32 thread_id) {
    const auto reserve=size>=stack_emergency+3*Memory::PAGE?stack_emergency:0u;
    const auto guard=stack+reserve;
    memory.protect(stack,reserve+Memory::PAGE,0);
    settings.stack_guard=reserve?guard:0;
    settings.affinity_mask=state().process_affinity_mask;
    context.fs_base=teb;context.fs_valid=true;
    context.thread_id=thread_id;
    context.callback_depth=0;
    context.trace_indirect=options.diagnostics_ms!=0 || !options.indirect_trace_sites.empty();
    context.lifted_observer_context=this;
    context.lifted_observer=[](void* owner,Cpu& guest,LiftedTransfer kind,U32 location,U32 continuation) {
        static_cast<Process*>(owner)->observe_lifted_transfer(guest,kind,location,continuation);
    };
    context.segment_selectors={0x2b,0x23,0x2b,0x2b,0x53,0x2b};
    context.gs_valid=true;
    memory.store(teb,0xffffffffu,32);
    memory.store(teb+4,stack+size,32);
    memory.store(teb+8,guard+U32(Memory::PAGE),32);
    memory.store(teb+0x18,teb,32);
    memory.store(teb+0x20,1,32);
    memory.store(teb+0x24,thread_id,32);
    context.r[ESP]=stack+size-16;
}

void Process::load(const Image& image,std::span<const LiftedImage> lifted) {
    if(loaded_)throw std::runtime_error("process already has an image");
    const auto map_image=[&](const Image& module) {
        if(module.base%4096 || module.size%4096)
            throw std::runtime_error("runtime requires page-aligned image base and size");
        if(module.directories[14].rva)throw std::runtime_error("managed PE runtime not supported");
        memory.map(module.base,module.size,0);
        memory.initialize(module.base,module.mapped());
        std::vector<unsigned> permissions(module.size/4096,0);
        for(std::uint64_t p=0;p<module.headers_size;p+=4096)permissions.at(std::size_t(p/4096))|=Memory::Read;
        for(const auto& section:module.sections)if(section.span()) {
            const unsigned access=((section.characteristics&0x40000000u)?Memory::Read:0u)|
                ((section.characteristics&0x80000000u)?Memory::Write:0u)|
                ((section.characteristics&0x20000000u)?Memory::Execute:0u);
            for(std::uint64_t p=section.rva/4096;p<=(std::uint64_t(section.rva)+section.span()-1)/4096;++p)
                permissions.at(std::size_t(p))|=access;
        }
        for(std::size_t n=0;n<permissions.size();++n)memory.protect(module.base+U32(n*4096),4096,permissions[n]);
    };
    map_image(image);
    for(const auto& item:lifted) {
        const auto& module=item.image;
        if(!module.dll)
            throw std::runtime_error("invalid statically linked PE32 DLL");
        map_image(module);
        const auto key=module_key(item.name);
        const auto entrypoint=module.entry!=module.base?module.entry:0;
        if(!modules_.emplace(key,Module{module.base,1,true,module.size,entrypoint,false,{},true,
                                       module.tls?module.tls->callbacks:0,bool(module.tls)}).second)
            throw std::runtime_error("duplicate statically linked DLL: "+key);
        for(const auto& [name,target]:module.export_symbols) {
            (void)target;
            lifted_exports_.emplace(key+'!'+name,resolve_lifted_export(lifted,key,name));
        }
    }
    image_base=image.base;image_size=image.size;entry=image.entry;input_sha256=sha256(image.bytes);
    if(options.diagnostics_ms)diagnostics_=std::make_unique<ProcessDiagnostics>(options.diagnostics_ms,input_sha256);
    if(!options.stack_size || options.stack_base%4096 || options.stack_size%4096 || std::uint64_t(options.stack_base)+options.stack_size>0x100000000ull)throw std::runtime_error("invalid guest stack");
    memory.map(options.stack_base,options.stack_size,Memory::Read|Memory::Write);
    if(options.teb%4096)throw std::runtime_error("TEB must be page aligned");
    memory.map(options.teb,4096,Memory::Read|Memory::Write);
    // The Win32 guest uses the x86 WoW64 user-mode selectors and flat data segments.
    initialize_thread_context(cpu,main_thread_settings_,options.stack_base,options.stack_size,options.teb,1);
    const auto add_static_tls=[&](const Image& module) {
        if(!module.tls)return;
        if(module.tls->raw_end<module.tls->raw_start || std::uint64_t(module.tls->raw_end-module.tls->raw_start)+module.tls->zero_fill>16ull*1024*1024)
            throw std::runtime_error("invalid or oversized static PE TLS allocation");
        U32 index=0;while(index<1088 && state().tls_used.contains(index))++index;
        if(index==1088)throw std::runtime_error("static PE TLS index space exhausted");
        const auto template_size=std::size_t(module.tls->raw_end-module.tls->raw_start);
        const auto allocation_size=template_size+module.tls->zero_fill;
        const auto block=allocate_bytes(std::max<std::size_t>(allocation_size,1));
        StaticTls item{module.base,index,module.tls->callbacks,std::vector<std::uint8_t>(allocation_size)};
        if(template_size)memory.copy_out(module.tls->raw_start,std::span(item.initial).first(template_size));
        if(allocation_size)memory.copy_in(block,item.initial);
        memory.store(module.tls->index,index,32);
        state().tls_used.insert(index);state().tls[index]=block;
        static_tls_.push_back(std::move(item));
    };
    cpu.eip=entry;push(cpu,memory,PROCESS_RETURN);
    const auto bind=[&](const Image& module_image,std::vector<std::string>& dependencies,
                        const std::string& self) {
        for(const auto& item:module_image.imports) {
            const auto key=module_key(item.dll);
            module(key,true);
            const std::string name=item.ordinal?"#"+std::to_string(*item.ordinal):item.name;
            if(modules_.at(key).image_size) {
                const auto exported=lifted_exports_.find(key+'!'+name);
                if(exported==lifted_exports_.end())
                    throw std::runtime_error("missing statically linked export: "+key+'!'+name);
                for(auto dependency=exported->second.modules.rbegin();dependency!=exported->second.modules.rend();++dependency) {
                    if(*dependency!=self && std::find(dependencies.begin(),dependencies.end(),*dependency)==dependencies.end())
                        dependencies.push_back(*dependency);
                }
            }
            const auto thunk=resolve(key,name,true);
            const std::array<std::uint8_t,4> bytes{std::uint8_t(thunk),std::uint8_t(thunk>>8),
                                                 std::uint8_t(thunk>>16),std::uint8_t(thunk>>24)};
            memory.initialize(item.iat,bytes);
        }
    };
    const auto track_bindings=[&](const Image& source,const std::string& importer) {
        const auto track=[&](const Import& item,bool delay) {
            const auto dll=module_key(item.dll);
            const auto symbol=item.ordinal?"#"+std::to_string(*item.ordinal):item.name;
            const auto found=lifted_exports_.find(dll+'!'+symbol);
            if(found==lifted_exports_.end() || !found->second.target.executable)return;
            lifted_iat_evidence_.emplace(item.iat,LiftedIatEvidence{
                importer,dll,symbol,found->second.target.address,delay});
        };
        for(const auto& item:source.imports)track(item,false);
        for(const auto& item:source.delay_imports)track(item.symbol,true);
    };
    track_bindings(image,{});
    for(const auto& item:lifted)track_bindings(item.image,item.name);
    bind(image,initial_lifted_modules_,{});
    for(const auto& item:lifted)bind(item.image,modules_.at(item.name).dependencies,item.name);
    add_static_tls(image);
    for(const auto& item:lifted)if(item.image.tls) {
        if(std::find(initial_lifted_modules_.begin(),initial_lifted_modules_.end(),item.name)==initial_lifted_modules_.end())
            throw std::runtime_error("delay-loaded helper static TLS is unsupported: "+item.name);
        add_static_tls(item.image);
    }
    if(!static_tls_.empty()) {
        const auto vector=allocate_bytes(1088u*4u);
        for(const auto& item:static_tls_)memory.store(vector+item.slot*4,state().tls.at(item.slot),32);
        memory.store(options.teb+0x2c,vector,32);
    }
    source_image_=std::make_unique<Image>(image);
    large_address_aware_=false;
    if(image.bytes.size()>=0x40u) {
        const U32 pe_off=U32(image.bytes[0x3c])|(U32(image.bytes[0x3d])<<8)|
                         (U32(image.bytes[0x3e])<<16)|(U32(image.bytes[0x3f])<<24);
        if(pe_off+24u<=image.bytes.size()) {
            const std::uint16_t ch=std::uint16_t(image.bytes[pe_off+22])|(std::uint16_t(image.bytes[pe_off+23])<<8);
            large_address_aware_=(ch&0x0020u)!=0;
        }
    }
    loaded_=true;set_error(0);
    init_fast_apis();
    // Apply pluggable opt-in native hot-spot overrides (default OFF unless enabled via CLI/env).
    HotspotRegistry{}.apply(*this,image,lifted);
}

void Process::save_snapshot(const std::filesystem::path& path) {
    if(!loaded_)throw std::runtime_error("cannot snapshot an unloaded process");
    if(has_live_guest_workers())throw std::runtime_error("cannot snapshot while guest worker threads are running");
    std::ofstream out(path,std::ios::binary|std::ios::trunc);
    if(!out)throw std::runtime_error("cannot open process snapshot for writing: "+path.string());
    auto write_pod=[&](const auto& v){out.write(reinterpret_cast<const char*>(&v),sizeof(v));};
    constexpr char magic[8]={'W','2','W','P','R','O','C','3'};
    out.write(magic,8);
    write_pod(cpu.r);
    write_pod(cpu.eip);
    write_pod(cpu.flags);
    write_pod(cpu.defined_flags);
    write_pod(cpu.fs_base);
    const std::uint8_t fs_v=cpu.fs_valid?1u:0u;
    write_pod(fs_v);
    write_pod(cpu.fp.bytes);
    write_pod(cpu.segment_selectors);
    write_pod(last_error);
    write_pod(executed_instructions);
    write_pod(fallback_interpreted_instructions_.load(std::memory_order_relaxed));
    write_pod(api_calls);
    const auto tls_state=static_cast<std::uint32_t>(tls_callback_state_);
    write_pod(tls_state);
    auto& w=state();
    const auto write_u32_map=[&](const std::map<U32,U32>& m) {
        const std::uint32_t n=std::uint32_t(m.size());write_pod(n);
        for(const auto& [k,v]:m){write_pod(k);write_pod(v);}
    };
    const auto write_u32_set=[&](const std::set<U32>& s) {
        const std::uint32_t n=std::uint32_t(s.size());write_pod(n);
        for(const auto v:s)write_pod(v);
    };
    write_u32_map(w.tls);
    write_u32_set(w.tls_used);
    write_u32_set(w.virtual_reservations);
    {
        const std::uint32_t nh=std::uint32_t(w.heaps.size());write_pod(nh);
        for(const auto& [h,heap]:w.heaps) {
            write_pod(h);write_pod(heap.maximum);write_u32_map(heap.blocks);
            const std::uint32_t nb=std::uint32_t(heap.block_buckets.size());write_pod(nb);
            for(const auto& [ptr,b]:heap.block_buckets){write_pod(ptr);write_pod(b);}
            for(const auto& fl:heap.free_lists) {
                const std::uint32_t nfl=std::uint32_t(fl.size());write_pod(nfl);
                for(const auto ptr:fl)write_pod(ptr);
            }
            const std::uint32_t ns=std::uint32_t(heap.slabs.size());write_pod(ns);
            for(const auto s:heap.slabs)write_pod(s);
        }
    }
    {
        const std::uint32_t na=std::uint32_t(w.crt_aligned_blocks.size());write_pod(na);
        for(const auto& [k,b]:w.crt_aligned_blocks){write_pod(k);write_pod(b.base);write_pod(b.size);}
    }
    {
        const std::uint32_t no=std::uint32_t(w.crt_onexit.size());write_pod(no);
        for(const auto v:w.crt_onexit)write_pod(v);
    }
    write_pod(w.next_heap);write_pod(w.next_handle);write_pod(w.process_heap);write_pod(w.crt_heap);
    write_pod(w.command_line);write_pod(w.wide_command_line);write_pod(w.crt_fmode);write_pod(w.crt_commode);
    write_pod(w.crt_matherr);write_pod(w.crt_app_type);write_pod(w.crt_thread_locale);
    write_pod(w.unhandled_exception_filter);write_pod(w.crt_lock_base);write_pod(w.crt_iob);
    write_pod(w.crt_invalid_parameter_handler);write_pod(w.crt_purecall_handler);
    {
        std::vector<std::tuple<U32,std::string,std::uint8_t,std::uint8_t,std::uint8_t,U32,U32,std::int64_t>> open_files;
        for(const auto& [fh,f]:w.files) {
            if(!f.owned || !f.stream || f.pipe || f.path.empty())continue;
            std::int64_t pos=0;
            if(f.read_cache && f.read_cache->pos_valid) {
                pos=std::int64_t(f.read_cache->logical_pos);
            } else {
#ifdef _WIN32
                pos=_ftelli64(f.stream.get());
#else
                pos=std::ftell(f.stream.get());
#endif
            }
            const auto u8=f.path.u8string();
            open_files.emplace_back(fh,std::string(reinterpret_cast<const char*>(u8.data()),u8.size()),
                std::uint8_t(f.read?1:0),std::uint8_t(f.write?1:0),std::uint8_t(f.overlapped?1:0),
                f.type,f.share,pos>=0?pos:0);
        }
        const std::uint32_t nf=std::uint32_t(open_files.size());write_pod(nf);
        for(const auto& [fh,ps,rd,wr_b,ov,tp,sh,pos]:open_files) {
            write_pod(fh);
            const std::uint32_t plen=std::uint32_t(ps.size());write_pod(plen);
            if(plen)out.write(ps.data(),plen);
            write_pod(rd);write_pod(wr_b);write_pod(ov);write_pod(tp);write_pod(sh);write_pod(pos);
        }
    }
    memory.save_snapshot(out);
    if(!out)throw std::runtime_error("failed writing process snapshot: "+path.string());
}

void Process::load_snapshot(const std::filesystem::path& path) {
    if(!loaded_)throw std::runtime_error("cannot restore snapshot into an unloaded process");
    std::ifstream in(path,std::ios::binary);
    if(!in)throw std::runtime_error("cannot open process snapshot for reading: "+path.string());
    auto read_pod=[&](auto& v){in.read(reinterpret_cast<char*>(&v),sizeof(v));};
    char magic[8]{};
    in.read(magic,8);
    const bool v1=(std::memcmp(magic,"W2WPROC1",8)==0);
    const bool v2=(std::memcmp(magic,"W2WPROC2",8)==0);
    const bool v3=(std::memcmp(magic,"W2WPROC3",8)==0);
    if(!in || (!v1 && !v2 && !v3))throw std::runtime_error("invalid Win2Win process snapshot header");
    read_pod(cpu.r);
    read_pod(cpu.eip);
    read_pod(cpu.flags);
    read_pod(cpu.defined_flags);
    read_pod(cpu.fs_base);
    std::uint8_t fs_v=0;
    read_pod(fs_v);
    cpu.fs_valid=fs_v!=0;
    read_pod(cpu.fp.bytes);
    read_pod(cpu.segment_selectors);
    read_pod(last_error);
    read_pod(executed_instructions);
    mt_executed_instructions_.store(executed_instructions,std::memory_order_relaxed);
    std::uint64_t fallback=0;
    if(v3)read_pod(fallback);
    fallback_interpreted_instructions_.store(fallback,std::memory_order_relaxed);
    read_pod(api_calls);
    std::uint32_t tls_state=0;
    read_pod(tls_state);
    tls_callback_state_=static_cast<TlsCallbackState>(tls_state);
    auto& w=state();
    const auto read_u32_map=[&](std::map<U32,U32>& m) {
        m.clear();
        std::uint32_t n=0;read_pod(n);
        for(std::uint32_t i=0;i<n;++i){U32 k=0,v=0;read_pod(k);read_pod(v);m[k]=v;}
    };
    const auto read_u32_set=[&](std::set<U32>& s) {
        s.clear();
        std::uint32_t n=0;read_pod(n);
        for(std::uint32_t i=0;i<n;++i){U32 v=0;read_pod(v);s.insert(v);}
    };
    read_u32_map(w.tls);
    read_u32_set(w.tls_used);
    read_u32_set(w.virtual_reservations);
    {
        w.heaps.clear();
        std::uint32_t nh=0;read_pod(nh);
        for(std::uint32_t i=0;i<nh;++i) {
            U32 h=0,mx=0;read_pod(h);read_pod(mx);
            Win32State::Heap heap{};heap.maximum=mx;
            read_u32_map(heap.blocks);
            if(v2 || v3) {
                std::uint32_t nb=0;read_pod(nb);
                for(std::uint32_t j=0;j<nb;++j){U32 ptr=0;std::uint8_t b=0;read_pod(ptr);read_pod(b);heap.block_buckets[ptr]=b;}
                for(auto& fl:heap.free_lists) {
                    std::uint32_t nfl=0;read_pod(nfl);
                    fl.resize(nfl);
                    for(std::uint32_t j=0;j<nfl;++j)read_pod(fl[j]);
                }
                std::uint32_t ns=0;read_pod(ns);
                heap.slabs.resize(ns);
                for(std::uint32_t j=0;j<ns;++j)read_pod(heap.slabs[j]);
            }
            w.heaps.emplace(h,std::move(heap));
        }
    }
    {
        w.crt_aligned_blocks.clear();
        std::uint32_t na=0;read_pod(na);
        for(std::uint32_t i=0;i<na;++i) {
            U32 k=0,b=0,sz=0;read_pod(k);read_pod(b);read_pod(sz);
            w.crt_aligned_blocks[k]={b,sz};
        }
    }
    {
        w.crt_onexit.clear();
        std::uint32_t no=0;read_pod(no);
        w.crt_onexit.resize(no);
        for(std::uint32_t i=0;i<no;++i)read_pod(w.crt_onexit[i]);
    }
    read_pod(w.next_heap);read_pod(w.next_handle);read_pod(w.process_heap);read_pod(w.crt_heap);
    read_pod(w.command_line);read_pod(w.wide_command_line);read_pod(w.crt_fmode);read_pod(w.crt_commode);
    read_pod(w.crt_matherr);read_pod(w.crt_app_type);read_pod(w.crt_thread_locale);
    read_pod(w.unhandled_exception_filter);read_pod(w.crt_lock_base);read_pod(w.crt_iob);
    read_pod(w.crt_invalid_parameter_handler);read_pod(w.crt_purecall_handler);
    {
        w.files.clear();
        std::uint32_t nf=0;read_pod(nf);
        for(std::uint32_t i=0;i<nf;++i) {
            U32 fh=0,plen=0,tp=1,sh=7;std::uint8_t rd=0,wr_b=0,ov=0;std::int64_t pos=0;
            read_pod(fh);read_pod(plen);
            std::string ps(plen,'\0');
            if(plen)in.read(ps.data(),plen);
            read_pod(rd);read_pod(wr_b);read_pod(ov);read_pod(tp);read_pod(sh);read_pod(pos);
            if(!in)throw std::runtime_error("truncated Win2Win process snapshot file entry");
            const auto fpath=std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(ps.data()),ps.size()));
            const char* mode=(rd && wr_b)?"r+b":(wr_b?"r+b":"rb");
#ifdef _WIN32
            std::FILE* raw=_wfopen(fpath.c_str(),(rd && wr_b)?L"r+b":(wr_b?L"r+b":L"rb"));
#else
            std::FILE* raw=std::fopen(fpath.c_str(),mode);
#endif
            (void)mode;
            if(raw) {
#ifdef _WIN32
                _fseeki64(raw,pos,SEEK_SET);
#else
                std::fseek(raw,long(pos),SEEK_SET);
#endif
                Win32State::File f{};
                f.stream=std::shared_ptr<std::FILE>(raw,&std::fclose);
                f.owned=true;f.read=rd!=0;f.write=wr_b!=0;f.overlapped=ov!=0;f.type=tp;f.share=sh;f.path=fpath;
                w.files.emplace(fh,std::move(f));
            }
        }
    }
    if(!in)throw std::runtime_error("truncated Win2Win process snapshot");
    memory.load_snapshot(in);
    main_slot_.context=cpu;
    main_slot_.last_error=last_error;
    main_slot_.tls=w.tls;
}
void Process::init_fast_apis() {
    auto find_thunk=[&](const char* dll,const char* name)->U32 {
        const auto key=module_key(dll)+"!"+name;
        const auto it=api_names_.find(key);
        return it!=api_names_.end()?it->second:0u;
    };
    auto find_crt=[&](const char* name)->U32 {
        for(const char* dll:{"msvcr80.dll","msvcrt.dll","msvcr90.dll","msvcr100.dll","msvcr110.dll","msvcr120.dll"}) {
            if(const U32 t=find_thunk(dll,name))return t;
        }
        return 0u;
    };
    fast_apis_.memcpy_fn=find_crt("memcpy");
    fast_apis_.memmove_fn=find_crt("memmove");
    fast_apis_.memset_fn=find_crt("memset");
    fast_apis_.get_current_thread_id=find_thunk("kernel32.dll","GetCurrentThreadId");
    fast_apis_.get_tick_count=find_thunk("kernel32.dll","GetTickCount");
    fast_apis_.qpc=find_thunk("kernel32.dll","QueryPerformanceCounter");
    fast_apis_.tls_get=find_thunk("kernel32.dll","TlsGetValue");
    fast_apis_.tls_set=find_thunk("kernel32.dll","TlsSetValue");
    fast_apis_.cs_enter=find_thunk("kernel32.dll","EnterCriticalSection");
    fast_apis_.cs_try_enter=find_thunk("kernel32.dll","TryEnterCriticalSection");
    fast_apis_.cs_leave=find_thunk("kernel32.dll","LeaveCriticalSection");
    fast_apis_.rtl_cs_enter=find_thunk("ntdll.dll","RtlEnterCriticalSection");
    fast_apis_.rtl_cs_try_enter=find_thunk("ntdll.dll","RtlTryEnterCriticalSection");
    fast_apis_.rtl_cs_leave=find_thunk("ntdll.dll","RtlLeaveCriticalSection");
    fast_apis_.interlocked_inc=find_thunk("kernel32.dll","InterlockedIncrement");
    fast_apis_.interlocked_dec=find_thunk("kernel32.dll","InterlockedDecrement");
    fast_apis_.interlocked_xchg=find_thunk("kernel32.dll","InterlockedExchange");
    fast_apis_.interlocked_xadd=find_thunk("kernel32.dll","InterlockedExchangeAdd");
    fast_apis_.interlocked_cmpxchg=find_thunk("kernel32.dll","InterlockedCompareExchange");
    fast_apis_.read_file=find_thunk("kernel32.dll","ReadFile");
    fast_apis_.set_file_pointer=find_thunk("kernel32.dll","SetFilePointer");
    fast_apis_.set_file_pointer_ex=find_thunk("kernel32.dll","SetFilePointerEx");
}
Process::FastCS* Process::get_fast_cs(U32 addr) {
    {
        std::shared_lock sl(fast_cs_mu_);
        if(const auto it=fast_cs_map_.find(addr); it!=fast_cs_map_.end())return it->second.get();
    }
    std::unique_lock ul(fast_cs_mu_);
    auto& slot=fast_cs_map_[addr];
    if(!slot)slot=std::make_unique<FastCS>();
    return slot.get();
}
bool Process::fast_cs_try_enter(U32 addr,U32 thread_id) {
    auto* cs=get_fast_cs(addr);
    if(cs->owner.load(std::memory_order_relaxed)==thread_id) {
        ++cs->depth;
        return true;
    }
    U32 expected=0u;
    if(!cs->owner.compare_exchange_strong(expected,thread_id,std::memory_order_seq_cst,std::memory_order_relaxed))
        return false;
    cs->depth=1u;
    return true;
}
bool Process::fast_cs_enter(U32 addr,U32 thread_id) {
    if(fast_cs_try_enter(addr,thread_id))return true;
    auto* cs=get_fast_cs(addr);
    cs->waiters.fetch_add(1u,std::memory_order_seq_cst);
    for(;;) {
        if(mt_exited_.load(std::memory_order_acquire)) {
            cs->waiters.fetch_sub(1u,std::memory_order_seq_cst);
            return false;
        }
        U32 expected=0u;
        if(cs->owner.compare_exchange_weak(expected,thread_id,std::memory_order_seq_cst,std::memory_order_seq_cst))break;
        cs->owner.wait(expected,std::memory_order_relaxed);
    }
    cs->waiters.fetch_sub(1u,std::memory_order_seq_cst);
    cs->depth=1u;
    return true;
}
bool Process::fast_cs_leave(U32 addr,U32 thread_id) {
    (void)thread_id;
    auto* cs=get_fast_cs(addr);
    if(cs->owner.load(std::memory_order_relaxed)==0u || cs->depth==0u)return false;
    if(--cs->depth==0u) {
        cs->owner.store(0u,std::memory_order_seq_cst);
        if(cs->waiters.load(std::memory_order_seq_cst)!=0u)cs->owner.notify_one();
        notify_sync();
    }
    return true;
}
bool Process::try_fast_mt_api(Cpu& ctx,U32 eip,U32 thread_id,std::map<U32,U32>& tls,U32& last_err) {
    if(!options.play_mode || options.crash_context || diagnostics_ || !options.trace_apis.empty())return false;
    auto arg=[&](unsigned i)->U32 { return memory.load(ctx.r[ESP]+4u+i*4u,32); };
    if(eip==fast_apis_.tls_get) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 slot=arg(0);
        if(slot>=1088u)return false;
        last_err=0u;
        if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,0u,32);
        const auto it=tls.find(slot);
        ctx.r[EAX]=(it!=tls.end())?it->second:0u;
        ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.tls_set) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 slot=arg(0);
        if(slot>=1088u)return false;
        tls[slot]=arg(1);
        ctx.r[EAX]=1u; ctx.r[ESP]+=12u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.cs_enter || eip==fast_apis_.rtl_cs_enter ||
       eip==fast_apis_.cs_try_enter || eip==fast_apis_.rtl_cs_try_enter) {
        const U32 addr=arg(0);
        if(!addr || !memory.flat_range_writable(addr,24u))return false;
        const bool try_only=(eip==fast_apis_.cs_try_enter || eip==fast_apis_.rtl_cs_try_enter);
        const bool ok=try_only?fast_cs_try_enter(addr,thread_id):fast_cs_enter(addr,thread_id);
        if(!ok && !try_only)return false;
        const U32 ret=memory.load(ctx.r[ESP],32);
        ctx.r[EAX]=try_only?(ok?1u:0u):0u; ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.cs_leave || eip==fast_apis_.rtl_cs_leave) {
        const U32 addr=arg(0);
        if(!addr || !memory.flat_range_writable(addr,24u))return false;
        if(!fast_cs_leave(addr,thread_id))return false;
        const U32 ret=memory.load(ctx.r[ESP],32);
        ctx.r[EAX]=0u; ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.get_current_thread_id) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        ctx.r[EAX]=thread_id; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.get_tick_count) {
        const U32 ret=memory.load(ctx.r[ESP],32);
#ifdef _WIN32
        ctx.r[EAX]=U32(::GetTickCount());
#else
        const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        ctx.r[EAX]=U32(ms);
#endif
        ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.qpc) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 out=arg(0);
        if(!out)return false;
        std::uint64_t ticks=0;
#ifdef _WIN32
        LARGE_INTEGER li{};
        ::QueryPerformanceCounter(&li);
        ticks=std::uint64_t(li.QuadPart);
#else
        ticks=std::uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
#endif
        memory.store(out,U32(ticks),32);
        memory.store(out+4u,U32(ticks>>32),32);
        ctx.r[EAX]=1u; ctx.r[ESP]+=8u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.memcpy_fn || eip==fast_apis_.memmove_fn) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 dst=arg(0), src=arg(1), n=arg(2);
        if(n>0) {
            if(n>64u*1024u*1024u)return false;
            auto* base=memory.flat_base();
            if(base && memory.flat_range_writable(dst,n) && memory.flat_range_readable(src,n)) {
                if(eip==fast_apis_.memmove_fn)std::memmove(base+dst,base+src,n);
                else std::memcpy(base+dst,base+src,n);
                ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
            }
            return false;
        }
        ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.memset_fn) {
        const U32 ret=memory.load(ctx.r[ESP],32);
        const U32 dst=arg(0), val=arg(1), n=arg(2);
        if(n>0) {
            if(n>64u*1024u*1024u)return false;
            auto* base=memory.flat_base();
            if(base && memory.flat_range_writable(dst,n)) {
                std::memset(base+dst,int(val&0xffu),n);
                ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
            }
            return false;
        }
        ctx.r[EAX]=dst; ctx.r[ESP]+=4u; ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.interlocked_inc || eip==fast_apis_.interlocked_dec ||
       eip==fast_apis_.interlocked_xchg || eip==fast_apis_.interlocked_xadd ||
       eip==fast_apis_.interlocked_cmpxchg) {
        const U32 ptr=arg(0);
        auto* base=memory.flat_base();
        if(!base || (ptr&3u)!=0 || !memory.flat_range_writable(ptr,4u))return false;
        std::atomic_ref<U32> cell(*reinterpret_cast<U32*>(base+ptr));
        const U32 ret=memory.load(ctx.r[ESP],32);
        if(eip==fast_apis_.interlocked_inc) {
            ctx.r[EAX]=cell.fetch_add(1u,std::memory_order_seq_cst)+1u; ctx.r[ESP]+=8u;
        } else if(eip==fast_apis_.interlocked_dec) {
            ctx.r[EAX]=cell.fetch_sub(1u,std::memory_order_seq_cst)-1u; ctx.r[ESP]+=8u;
        } else if(eip==fast_apis_.interlocked_xchg) {
            ctx.r[EAX]=cell.exchange(arg(1),std::memory_order_seq_cst); ctx.r[ESP]+=12u;
        } else if(eip==fast_apis_.interlocked_xadd) {
            ctx.r[EAX]=cell.fetch_add(arg(1),std::memory_order_seq_cst); ctx.r[ESP]+=12u;
        } else {
            U32 expected=arg(2);
            const U32 exch=arg(1);
            cell.compare_exchange_strong(expected,exch,std::memory_order_seq_cst);
            ctx.r[EAX]=expected; ctx.r[ESP]+=16u;
        }
        ctx.eip=ret; return true;
    }
    if(eip==fast_apis_.read_file && win32_) {
        const U32 handle=arg(0), pointer=arg(1), size=arg(2), transferred=arg(3), overlap=arg(4);
        if(overlap || !transferred || size>64u*1024u*1024u)return false;
        auto* base=memory.flat_base();
        if(!base || !memory.flat_range_writable(transferred,4u) ||
           (size>0u && !memory.flat_range_writable(pointer,size)))return false;
        std::shared_ptr<std::FILE> stream;
        std::shared_ptr<Win32State::File::ReadCache> rcache;
        {
            std::shared_lock sl(win32_->files_mu);
            const auto it=win32_->files.find(handle);
            if(it==win32_->files.end())return false;
            const auto& f=it->second;
            if(f.pipe || f.overlapped || !f.read || !f.stream)return false;
            stream=f.stream;
            rcache=f.read_cache;
        }
        const U32 ret=memory.load(ctx.r[ESP],32);
        U32 done=0;
        bool ok=false;
        if(rcache) {
            std::lock_guard clk(rcache->mu);
            constexpr std::size_t kReadAhead=262144u; // 256 KiB in 64-bit host RAM
            if(!rcache->pos_valid) {
#ifdef _WIN32
                LARGE_INTEGER z{}, cur{};
                const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                if(::SetFilePointerEx(h,z,&cur,FILE_CURRENT)) {
                    rcache->logical_pos=std::uint64_t(cur.QuadPart);
                    rcache->pos_valid=true;
                }
#else
                const off_t cur=::lseek(fileno(stream.get()),0,SEEK_CUR);
                if(cur>=0){rcache->logical_pos=std::uint64_t(cur);rcache->pos_valid=true;}
#endif
            }
            if(size==0u) {
                ok=true; done=0u;
            } else if(rcache->pos_valid && size<=131072u) {
                if(rcache->buf_len>0 && rcache->logical_pos>=rcache->buf_off &&
                   rcache->logical_pos+size<=rcache->buf_off+rcache->buf_len) {
                    std::memcpy(base+pointer,rcache->buf.data()+(rcache->logical_pos-rcache->buf_off),size);
                    rcache->logical_pos+=size;
                    done=size; ok=true;
                } else {
                    if(rcache->buf.size()<kReadAhead)rcache->buf.resize(kReadAhead);
                    std::size_t got=0;
#ifdef _WIN32
                    const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                    LARGE_INTEGER li{}; li.QuadPart=std::int64_t(rcache->logical_pos);
                    DWORD count=0;
                    if(::SetFilePointerEx(h,li,nullptr,FILE_BEGIN) &&
                       ::ReadFile(h,rcache->buf.data(),DWORD(kReadAhead),&count,nullptr)!=FALSE) {
                        got=count; ok=true;
                    } else {
                        last_err=::GetLastError();
                        if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                    }
#else
                    if(::lseek(fileno(stream.get()),off_t(rcache->logical_pos),SEEK_SET)>=0) {
                        ssize_t count=0;
                        do{count=::read(fileno(stream.get()),rcache->buf.data(),kReadAhead);}while(count<0 && errno==EINTR);
                        if(count>=0){got=std::size_t(count);ok=true;}
                    }
#endif
                    if(ok) {
                        rcache->buf_off=rcache->logical_pos;
                        rcache->buf_len=got;
                        const std::size_t take=std::min<std::size_t>(size,got);
                        if(take)std::memcpy(base+pointer,rcache->buf.data(),take);
                        rcache->logical_pos+=take;
                        done=U32(take);
                    }
                }
            } else {
                // Large bulk read (>128 KiB): sync OS position and read directly into guest flat_base.
#ifdef _WIN32
                const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                if(rcache->pos_valid) {
                    LARGE_INTEGER li{}; li.QuadPart=std::int64_t(rcache->logical_pos);
                    ::SetFilePointerEx(h,li,nullptr,FILE_BEGIN);
                }
                DWORD count=0;
                ok=(::ReadFile(h,base+pointer,size,&count,nullptr)!=FALSE);
                done=count;
                if(ok && rcache->pos_valid)rcache->logical_pos+=done;
                else if(!ok) {
                    last_err=::GetLastError();
                    if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                }
#else
                if(rcache->pos_valid)::lseek(fileno(stream.get()),off_t(rcache->logical_pos),SEEK_SET);
                ssize_t count=0;
                do{count=::read(fileno(stream.get()),base+pointer,size);}while(count<0 && errno==EINTR);
                ok=(count>=0);
                if(ok){done=U32(count);if(rcache->pos_valid)rcache->logical_pos+=done;}
#endif
            }
            memory.store(transferred,done,32);
            ctx.r[EAX]=ok?1u:0u; ctx.r[ESP]+=24u; ctx.eip=ret; return true;
        }
#ifdef _WIN32
        DWORD count=0;
        const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
        ok=(::ReadFile(h,size?(base+pointer):nullptr,size,&count,nullptr)!=FALSE);
        done=count;
        if(!ok) {
            last_err=::GetLastError();
            if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
        }
#else
        ssize_t count=0;
        do{count=::read(fileno(stream.get()),size?(base+pointer):nullptr,size);}while(count<0 && errno==EINTR);
        ok=(count>=0);
        if(ok)done=U32(count);
#endif
        memory.store(transferred,done,32);
        ctx.r[EAX]=ok?1u:0u; ctx.r[ESP]+=24u; ctx.eip=ret; return true;
    }
    if((eip==fast_apis_.set_file_pointer || eip==fast_apis_.set_file_pointer_ex) && win32_) {
        const U32 handle=arg(0);
        std::shared_ptr<std::FILE> stream;
        std::shared_ptr<Win32State::File::ReadCache> rcache;
        {
            std::shared_lock sl(win32_->files_mu);
            const auto it=win32_->files.find(handle);
            if(it==win32_->files.end())return false;
            const auto& f=it->second;
            if(f.pipe || !f.stream)return false;
            stream=f.stream;
            rcache=f.read_cache;
        }
        const bool ex=(eip==fast_apis_.set_file_pointer_ex);
        const U32 method=ex?arg(4):arg(3);
        if(method>2u)return false;
        std::int64_t distance=0;
        const U32 high_or_out=ex?arg(3):arg(2);
        if(ex) {
            if(high_or_out && !memory.flat_range_writable(high_or_out,8u))return false;
            distance=std::bit_cast<std::int64_t>((std::uint64_t(arg(2))<<32)|arg(1));
        } else {
            if(high_or_out) {
                if(!memory.flat_range_writable(high_or_out,4u))return false;
                distance=std::bit_cast<std::int64_t>((std::uint64_t(memory.load(high_or_out,32))<<32)|arg(1));
            } else {
                distance=std::bit_cast<std::int32_t>(arg(1));
            }
        }
        const U32 ret=memory.load(ctx.r[ESP],32);
        std::uint64_t pos=0;
        bool ok=false;
        if(rcache) {
            std::lock_guard clk(rcache->mu);
            if(method==0u && distance>=0) {
                rcache->logical_pos=std::uint64_t(distance);
                rcache->pos_valid=true;
                pos=rcache->logical_pos;
                ok=true;
            } else if(method==1u && rcache->pos_valid &&
                      (distance>=0 || std::uint64_t(-distance)<=rcache->logical_pos)) {
                rcache->logical_pos=std::uint64_t(std::int64_t(rcache->logical_pos)+distance);
                pos=rcache->logical_pos;
                ok=true;
            } else {
#ifdef _WIN32
                LARGE_INTEGER li{}, out_li{};
                li.QuadPart=distance;
                const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
                ok=(::SetFilePointerEx(h,li,&out_li,method)!=FALSE);
                if(ok){pos=std::uint64_t(out_li.QuadPart);rcache->logical_pos=pos;rcache->pos_valid=true;}
                else {
                    last_err=::GetLastError();
                    if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
                }
#else
                const int whence=(method==0u)?SEEK_SET:(method==1u?SEEK_CUR:SEEK_END);
                const off_t res=::lseek(fileno(stream.get()),off_t(distance),whence);
                ok=(res>=0);
                if(ok){pos=std::uint64_t(res);rcache->logical_pos=pos;rcache->pos_valid=true;}
#endif
            }
        } else {
#ifdef _WIN32
            LARGE_INTEGER li{}, out_li{};
            li.QuadPart=distance;
            const HANDLE h=reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream.get())));
            ok=(::SetFilePointerEx(h,li,&out_li,method)!=FALSE);
            if(ok)pos=std::uint64_t(out_li.QuadPart);
            else {
                last_err=::GetLastError();
                if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,last_err,32);
            }
#else
            const int whence=(method==0u)?SEEK_SET:(method==1u?SEEK_CUR:SEEK_END);
            const off_t res=::lseek(fileno(stream.get()),off_t(distance),whence);
            ok=(res>=0);
            if(ok)pos=std::uint64_t(res);
#endif
        }
        if(ex) {
            if(ok && high_or_out) {
                memory.store(high_or_out,U32(pos),32);
                memory.store(high_or_out+4u,U32(pos>>32),32);
            }
            ctx.r[EAX]=ok?1u:0u; ctx.r[ESP]+=24u; ctx.eip=ret; return true;
        } else {
            if(!ok) { ctx.r[EAX]=0xffffffffu; ctx.r[ESP]+=20u; ctx.eip=ret; return true; }
            if(high_or_out)memory.store(high_or_out,U32(pos>>32),32);
            if(U32(pos)==0xffffffffu) {
                last_err=0u;
                if(ctx.fs_valid)memory.store(ctx.fs_base+0x34u,0u,32);
            }
            ctx.r[EAX]=U32(pos); ctx.r[ESP]+=20u; ctx.eip=ret; return true;
        }
    }
    return false;
}
void Process::register_guest_hook(U32 guest_va,GuestHookFunction fn) {
    if(!fn)throw std::runtime_error("invalid guest hook registration");
    std::lock_guard g(observer_mutex_);
    guest_hooks_[guest_va]=std::move(fn);
    has_guest_hooks_.store(true,std::memory_order_release);
}
bool Process::unregister_guest_hook(U32 guest_va) {
    std::lock_guard g(observer_mutex_);
    const bool removed=guest_hooks_.erase(guest_va)!=0;
    if(guest_hooks_.empty())has_guest_hooks_.store(false,std::memory_order_release);
    return removed;
}
bool Process::has_guest_hook(U32 guest_va) const {
    if(!has_guest_hooks_.load(std::memory_order_acquire))return false;
    std::lock_guard g(observer_mutex_);
    return guest_hooks_.contains(guest_va);
}
bool Process::guest_hook_on_page(U32 pc) const {
    if(!has_guest_hooks_.load(std::memory_order_acquire))return false;
    std::lock_guard g(observer_mutex_);
    const auto it=guest_hooks_.lower_bound(pc&~4095u);
    return it!=guest_hooks_.end() && (it->first>>12)==(pc>>12);
}
void Process::return_from_guest_hook(U32 eax_value,unsigned stdcall_stack_args) {
    if(stdcall_stack_args>64)throw std::runtime_error("too many guest hook stack arguments");
    const auto ret=memory.load(cpu.r[ESP],32);
    cpu.r[EAX]=eax_value;
    cpu.r[ESP]+=4u+stdcall_stack_args*4u;
    cpu.eip=ret;
}
bool Process::dispatch_guest_hook() {
    if(!has_guest_hooks_.load(std::memory_order_acquire))return false;
    GuestHookFunction fn;
    {
        std::lock_guard g(observer_mutex_);
        const auto found=guest_hooks_.find(cpu.eip);
        if(found==guest_hooks_.end())return false;
        fn=found->second;
    }
    return fn(*this);
}
void Process::register_api(const std::string& dll,const std::string& name,unsigned arguments,std::function<U32(Process&)> fn,bool caller_cleans_stack,bool result_in_edx) {
    if(arguments>64 || !fn)throw std::runtime_error("invalid API registration");
    const auto key=canonical(dll)+"!"+name;
    if(api_names_.contains(key) || data_names_.contains(key))throw std::runtime_error("duplicate export registration: "+key);
    if(next_thunk_>=0xf1000000)throw std::runtime_error("thunk space exhausted");
    const auto at=next_thunk_;next_thunk_+=16;api_names_[key]=at;apis_.emplace(at,Api{canonical(dll),name,arguments,caller_cleans_stack,std::move(fn),0,0,result_in_edx});
}
U32 Process::register_data(const std::string& dll,const std::string& name,std::span<const std::uint8_t> initial) {
    const auto key=canonical(dll)+"!"+name;
    if(api_names_.contains(key) || data_names_.contains(key))throw std::runtime_error("duplicate export registration: "+key);
    const auto at=allocate_bytes(std::max<std::size_t>(initial.size(),1));
    if(!initial.empty())memory.copy_in(at,initial);
    data_names_[key]=at;return at;
}
Process::ImportSupport Process::import_support(const std::string& dll, const std::string& name) const {
    const auto key = canonical(dll) + "!" + name;
    if(const auto target=lifted_exports_.find(key);target!=lifted_exports_.end())
        return target->second.target.executable?ImportSupport::function:ImportSupport::data;
    if (data_names_.contains(key)) return ImportSupport::data;
    const auto found = api_names_.find(key);
    if (found != api_names_.end() && apis_.at(found->second).function) return ImportSupport::function;
    return ImportSupport::missing;
}
std::optional<Process::ImportStackSignature> Process::import_stack_signature(
    const std::string& dll,const std::string& name) const {
    const auto found=api_names_.find(canonical(dll)+"!"+name);
    if(found==api_names_.end())return {};
    const auto& api=apis_.at(found->second);
    if(!api.function)return {};
    return ImportStackSignature{api.arguments,api.caller_cleans_stack};
}
bool Process::has_com_registration(std::string_view requested) const {
    const bool method=requested.find("::")!=std::string_view::npos;
    return std::any_of(apis_.begin(),apis_.end(),[&](const auto& registration) {
        const auto& api=registration.second;
        if(!api.function)return false;
        if(method)return api.name==requested;
        const auto separator=api.name.find("::");
        return separator!=std::string::npos && std::string_view(api.name).substr(0,separator)==requested;
    });
}
U32 Process::resolve(const std::string& dll,const std::string& name,bool allow_unimplemented) {
    const auto key=canonical(dll)+"!"+name;
    if(const auto target=lifted_exports_.find(key);target!=lifted_exports_.end())return target->second.target.address;
    if(auto data=data_names_.find(key);data!=data_names_.end())return data->second;
    auto found=api_names_.find(key);
    if(found!=api_names_.end())return found->second;
    if(!allow_unimplemented){set_error(127);return 0;}
    if(next_thunk_>=0xf1000000)throw std::runtime_error("thunk space exhausted");
    const auto at=next_thunk_;next_thunk_+=16;api_names_[key]=at;apis_.emplace(at,Api{canonical(dll),name,0,false,{}});return at;
}
U32 Process::lookup_export(ExportLookup lookup, const std::string& dll, const std::string& name,
                           bool host_available) {
    U32 target = 0;
    auto result = LookupResult::host_unavailable;
    if (host_available) {
        const auto support = import_support(dll, name);
        if (support == ImportSupport::function ||
            (lookup == ExportLookup::win32 && support == ImportSupport::data)) {
            const auto forwarded=lifted_exports_.find(module_key(dll)+'!'+name);
            bool ready=true;
            if(forwarded!=lifted_exports_.end()) {
                for(const auto& dependency:forwarded->second.modules) {
                    if(!activate_module(dependency,false)) {ready=false;break;}
                }
            }
            if(ready) {
                target=resolve(dll,name);
                result=LookupResult::resolved;
            } else {
                set_error(1114); // ERROR_DLL_INIT_FAILED
                result=LookupResult::missing_bridge;
            }
        } else {
            set_error(127);
            result = LookupResult::missing_bridge;
        }
    }
    constexpr std::size_t max_entries = 256;
    auto key = std::tuple{canonical(dll), name, lookup, result};
    if (const auto record = dynamic_lookups_.find(key); record != dynamic_lookups_.end()) {
        ++record->second;
    } else if (dynamic_lookups_.size() < max_entries) {
        dynamic_lookups_.emplace(std::move(key), 1);
    } else {
        ++omitted_dynamic_lookups_;
    }
    return target;
}

U32 Process::module(const std::string& dll,bool create) {
    if(dll.empty())return image_base;
    const auto key=module_key(dll);
    if(loaded_ && key==module_key(options.image_name))return image_base;
    if(auto it=modules_.find(key);it!=modules_.end()) {
        if(create || it->second.visible)return it->second.handle;
        set_error(126);
        return 0;
    }
    if(!create || key.empty()){set_error(126);return 0;}
    if(next_module_>=0xf0000000u){set_error(8);return 0;}
    const auto value=next_module_;
    modules_.emplace(key,Module{value});
    next_module_+=0x10000;
    return value;
}
U32 Process::retain_module(Module& module,bool pin) {
    if(pin)module.pinned=true;
    if(!module.pinned) {
        if(module.references==std::numeric_limits<U32>::max()){set_error(8);return 0;}
        ++module.references;
    }
    return module.handle;
}
U32 Process::load_library(const std::string& dll) {
    const auto key=module_key(dll);
    if(const auto loaded=modules_.find(key);loaded!=modules_.end()) {
        if(!activate_module(key,false)){set_error(1114);return 0;}
        return retain_module(loaded->second,false);
    }
    const auto prefix=key+'!';
    const auto function=api_names_.lower_bound(prefix);
    const auto data=data_names_.lower_bound(prefix);
    if(!key.empty() && ((function!=api_names_.end() && function->first.starts_with(prefix)) ||
                        (data!=data_names_.end() && data->first.starts_with(prefix))))
        return module(key,true);
    set_error(126);
    return 0;
}
bool Process::free_library(U32 handle) {
    if(loaded_ && handle==image_base)return true;
    const auto found=std::find_if(modules_.begin(),modules_.end(),[&](const auto& pair){return pair.second.visible && pair.second.handle==handle;});
    if(found==modules_.end()){set_error(handle?193u:126u);return false;}
    auto& module=found->second;
    if(!module.pinned && --module.references==0)modules_.erase(found);
    return true;
}
bool Process::disable_module_thread_notifications(U32 handle) {
    const auto found=std::find_if(modules_.begin(),modules_.end(),[&](const auto& item) {
        return item.second.visible && item.second.image_size && item.second.handle==handle;
    });
    if(found==modules_.end()) {
        set_error(126); // ERROR_MOD_NOT_FOUND
        return false;
    }
    if(found->second.static_tls) {
        set_error(87); // Static TLS requires loader thread notifications.
        return false;
    }
    found->second.thread_notifications=false;
    return true;
}
U32 Process::module_handle_ex(const std::string& name,std::optional<U32> address,bool unchanged,bool pin) {
    std::string key;
    if(address) {
        const auto at=*address;
        if(loaded_ && at>=image_base && at-image_base<image_size)return image_base;
        for(const auto& [name,module]:modules_) {
            if(module.visible && module.image_size && at>=module.handle && at-module.handle<module.image_size)
                return unchanged?module.handle:retain_module(modules_.at(name),pin);
        }
        const auto next=apis_.upper_bound(at);
        if(next!=apis_.begin()) {
            const auto thunk=std::prev(next);
            if(at-thunk->first<16)key=thunk->second.dll;
        }
        if(key.empty())for(const auto& [symbol,location]:data_names_) {
            if(at==location){key=symbol.substr(0,symbol.find('!'));break;}
        }
        if(key.empty())key=module_name(at);
    } else {
        key=module_key(name);
        if(loaded_ && (name.empty() || key==module_key(options.image_name)))return image_base;
    }
    const auto found=modules_.find(key);
    if(found==modules_.end() || !found->second.visible){set_error(126);return 0;}
    return unchanged?found->second.handle:retain_module(found->second,pin);
}
std::string Process::module_name(U32 handle) const {for(const auto& [name,value]:modules_)if(value.visible && value.handle==handle)return name;return {};}
std::vector<GuestModuleRecord> Process::snapshot_modules() const {
    std::vector<GuestModuleRecord> snapshot;
    snapshot.reserve(modules_.size()+1);
    if(loaded_)snapshot.push_back({image_base,image_base,image_size,options.image_name});
    for(const auto& [name,module]:modules_)
        if(module.visible)snapshot.push_back({module.handle,module.image_size?module.handle:0,module.image_size,name});
    std::sort(snapshot.begin()+(loaded_?1:0),snapshot.end(),
        [](const auto& left,const auto& right){return left.handle<right.handle;});
    return snapshot;
}

U32 Process::argument(unsigned index) {
    const auto at=std::uint64_t(cpu.r[ESP])+4+std::uint64_t(index)*4;
    if(at+4>0x100000000ull)throw GuestFault(FaultKind::memory,cpu.r[ESP],"API argument stack wraps");return memory.load(U32(at),32);
}
void Process::redirect_api_return(U32 pc,U32 stack) {
    if(api_continuation_)throw std::logic_error("guest API return already redirected");
    api_continuation_=ApiContinuation{pc,stack};
}

bool Process::dispatch_api() {
    if(options.crash_context && !options.multithreaded)crash_guest_context_=capture_guest_context();
    if(exited_)return true;
    if(cpu.eip<0xf0000000u || cpu.eip>=next_thunk_) {
        if((executed_instructions&511u)==0 && has_pending_io()) {
            poll_async_io();
            if(exited_)return true;
        }
        return false;
    }
    if(has_pending_io()) {
        poll_async_io();
        if(exited_)return true;
    }
    const auto it=apis_.find(cpu.eip);
    if(it==apis_.end())return false;
    auto& api=it->second;
    if(!snapshot_saved_ && !options.save_snapshot_path.empty() && !options.snapshot_before_api.empty()) {
        const auto& target=options.snapshot_before_api;
        bool matched=(api.name==target);
        if(!matched) {
            const auto bang=target.find('!');
            if(bang!=std::string::npos) {
                matched=(canonical(target.substr(0,bang))==api.dll && target.substr(bang+1)==api.name);
            }
        }
        if(matched) {
            save_snapshot(options.save_snapshot_path);
            snapshot_saved_=true;
            if(options.snapshot_only){exit(0,false);return true;}
        }
    }
    if(options.play_mode && !options.crash_context && !diagnostics_ && options.trace_apis.empty() && api.function) {
        const auto return_address=memory.load(cpu.r[ESP],32);
        memory.check(cpu.r[ESP],(api.arguments+1)*4,Memory::Read);
        const auto stack=cpu.r[ESP];
        const auto value=api.function(*this);
        ++api_calls;
        if(!exited_) {
            if(api_continuation_) {
                const auto cont=*api_continuation_;
                api_continuation_.reset();
                cpu.r[EAX]=value; cpu.r[ESP]=cont.stack; cpu.eip=cont.pc;
            } else {
                cpu.r[EAX]=value;
                cpu.r[ESP]=stack+(api.caller_cleans_stack?4u:(api.arguments+1u)*4u);
                cpu.eip=return_address;
            }
        }
        return true;
    }
    std::uint64_t sequence{};
    try {
        ++api.attempted;
        const auto return_address=memory.load(cpu.r[ESP],32);
        std::vector<U32> arguments;for(unsigned n=0;n<api.arguments;++n)arguments.push_back(argument(n));
        const bool traced=options.trace_apis.contains(api.name);
        std::string detail;
        std::optional<std::u16string> wide_detail;
        const bool standard_name=api.name=="CreateFileA" || api.name=="FindFirstFileA" ||
            api.name=="CreateDirectoryA" || api.name=="CreateMutexA" || api.name=="LoadLibraryA" ||
            api.name=="LoadLibraryExA";
        const bool trace_name=traced && (standard_name || api.name=="CreateFileW" || api.name=="FindFirstFileW" ||
            api.name=="CreateDirectoryW" || api.name=="CreateMutexW" || api.name=="LoadLibraryW" ||
            api.name=="LoadLibraryExW" || api.name=="GetFileAttributesA" || api.name=="GetFileAttributesW" ||
            api.name=="GetFileAttributesExA" || api.name=="GetFileAttributesExW");
        if(!arguments.empty() && (standard_name || trace_name)) {
            try {
                const auto pointer=api.name.starts_with("CreateMutex")?arguments.at(2):arguments[0];
                if(pointer && api.name.ends_with('W'))wide_detail=read_wstring(pointer,1024);
                else if(pointer)detail=read_string(pointer,1024);
            } catch(const std::exception&) { detail="<unreadable bounded guest name>"; }
        }
        sequence=++next_transfer_sequence_;
        recent_transfers.push_back({sequence,cpu.eip,return_address,current_guest_thread_id(),
            state().callback_depth,api.dll+"!"+api.name,std::move(arguments),std::move(detail)});
        recent_transfers.back().wide_detail=std::move(wide_detail);
        if(traced) {
            constexpr std::size_t trace_limit=16384;
            if(traced_transfers_.size()<trace_limit)traced_transfers_.emplace(sequence,recent_transfers.back());
            else ++omitted_traced_transfers_;
        }
        if(recent_transfers.size()>32)recent_transfers.pop_front();
        if(diagnostics_) {
            const auto& transfer=recent_transfers.back();
            const bool waiter=api.name.starts_with("WaitFor") || api.name=="Sleep" || api.name=="SleepEx" ||
                api.name=="QueueUserAPC" || api.name=="CoWaitForMultipleHandles" ||
                api.name=="EnterCriticalSection" || api.name=="RtlEnterCriticalSection";
            diagnostics_->progress(cpu.eip,transfer.thread_id,executed_instructions,api_calls+1,live_workers_);
            diagnostics_->api_begin(sequence,return_address,transfer.thread_id,transfer.api,transfer.arguments,traced || waiter);
        }
        if(!api.function)throw GuestFault(FaultKind::unsupported,cpu.eip,"unimplemented Win32 import "+api.dll+"!"+api.name);
        memory.check(cpu.r[ESP],(api.arguments+1)*4,Memory::Read);
        const auto stack=cpu.r[ESP];++api_calls;
        U32 value;
        try { value=api.function(*this); }
        catch(const SehResume&) { finish_api(api,sequence,stack,return_address,0);throw; }
        const auto continuation=std::exchange(api_continuation_,std::nullopt);
        if(current_worker_ && !state().callback_depth) {
            auto& worker=*workers_.at(current_worker_);
            if(worker.wait) {
                if(continuation)throw std::logic_error("parked guest API redirected its return");
                worker.wait->sequence=sequence;
                worker.wait->stack=stack;
                worker.wait->return_address=return_address;
                if(diagnostics_)diagnostics_->api_park(sequence);
                return true;
            }
        }
        finish_api(api,sequence,stack,return_address,value,continuation);
    } catch(GuestFault& fault) {
        record_fault(fault,&api,sequence);
        throw;
    }
    return true;
}

Process::CrashGuestContext Process::capture_guest_context() {
    CrashGuestContext snapshot;
    snapshot.pc=cpu.eip;
    if(!cpu.fs_valid)return snapshot;
    // A corrupt or omitted frame pointer only shortens this best-effort walk.
    try {
        const auto low=memory.load(cpu.fs_base+8,32),high=memory.load(cpu.fs_base+4,32);
        auto frame=cpu.r[EBP];
        while(snapshot.count<snapshot.returns.size() && !(frame&3u) && frame>=low &&
              frame>=cpu.r[ESP] && frame<=high && high-frame>=8u) {
            const auto next=memory.load(frame,32),target=memory.load(frame+4,32);
            memory.check(target,1,Memory::Execute);
            snapshot.returns[snapshot.count++]=target;
            if(next<=frame)break;
            frame=next;
        }
    } catch(const GuestFault&) { /* Keep frames already established. */ }
    return snapshot;
}
void Process::record_fault(GuestFault& fault,const Api* api,std::uint64_t sequence) {
    const auto thread=current_guest_thread_id();
    if(!fault.thread_id) {
        fault.thread_id=thread;
        fault.guest_pc=cpu.eip;
        fault.callback_depth=win32_->callback_depth;
        if(options.crash_context) {
            const auto snapshot=capture_guest_context();
            fault.guest_frame_count=snapshot.count;
            fault.guest_return_addresses=snapshot.returns;
        }
    }
    if(api && fault.thread_id==thread && fault.active_api.empty()) {
        fault.active_api=api->dll+"!"+api->name;
        fault.transfer_sequence=sequence;
    }
}

void Process::observe_lifted_transfer(Cpu& context,LiftedTransfer kind,U32 location,U32 continuation) {
    if(kind==LiftedTransfer::indirect_call || kind==LiftedTransfer::indirect_jump) {
        const bool watched=options.indirect_trace_sites.contains(location);
        if(!watched && !diagnostics_)return;
        std::unique_lock obs_lock(observer_mutex_,std::defer_lock);
        if(options.multithreaded)obs_lock.lock();
        const auto thread=context.thread_id;
        if(diagnostics_)diagnostics_->indirect(kind==LiftedTransfer::indirect_call,location,continuation,thread);
        if(watched) {
            const auto key=std::tuple{thread,location,continuation,kind};
            if(indirect_site_hits_.size()==indirect_site_record_limit) {
                // Repeats of retained keys are still deduplicated at capacity.
                if(!indirect_site_keys_.contains(key))++omitted_indirect_site_observations_;
            } else if(indirect_site_keys_.insert(key).second) {
                const U32 start_addr=options.multithreaded?(thread==1u?source_image_->entry:0u):
                    (current_worker_?workers_.at(current_worker_)->start_address:source_image_->entry);
                const U32 creator_id=options.multithreaded?0u:
                    (current_worker_?workers_.at(current_worker_)->creator_thread:0u);
                const auto insns=options.multithreaded?mt_executed_instructions_.load(std::memory_order_relaxed):executed_instructions;
                indirect_site_hits_.push_back({thread,location,continuation,start_addr,creator_id,kind,insns+1});
            }
        }
        return;
    }
    std::unique_lock obs_lock(observer_mutex_,std::defer_lock);
    if(options.multithreaded)obs_lock.lock();
    if(kind==LiftedTransfer::entry) {
        if(std::exchange(context.attributed_lifted_entry,0)!=location)
            ++unattributed_lifted_entries_[location];
        return;
    }

    const auto callback=std::pair{context.thread_id,context.callback_depth};
    if(kind==LiftedTransfer::returned) {
        const auto returns=lifted_returns_.find(callback);
        if(returns==lifted_returns_.end())return;
        auto& frames=returns->second;
        // A matching return also unwinds any unmatched deeper frames.
        const auto frame=frames.find(location);
        if(frame!=frames.end() && frame->second.continuation==context.eip)
            ++lifted_iat_evidence_.at(frame->second.slot).returns;
        frames.erase(frames.begin(),frames.upper_bound(location));
        if(frames.empty())lifted_returns_.erase(returns);
        return;
    }

    const auto binding=lifted_iat_evidence_.find(location);
    if(binding==lifted_iat_evidence_.end() || binding->second.target!=context.eip)return;
    context.attributed_lifted_entry=context.eip;
    if(kind==LiftedTransfer::call)++binding->second.calls;
    else ++binding->second.jumps;
    if(!continuation)return;
    auto& frames=lifted_returns_[callback];
    constexpr std::size_t frame_limit=1024;
    const auto stack=context.r[ESP];
    if(frames.size()<frame_limit || frames.contains(stack))
        frames.insert_or_assign(stack,LiftedReturn{location,continuation});
    else
        ++omitted_lifted_return_tracking_;
}

void Process::discard_lifted_returns() {
    std::unique_lock obs_lock(observer_mutex_,std::defer_lock);
    if(options.multithreaded)obs_lock.lock();
    if(!lifted_returns_.empty())
        lifted_returns_.erase({current_guest_thread_id(),state().callback_depth});
}

void Process::finish_api(Api& api,std::uint64_t sequence,U32 stack,U32 return_address,U32 value,
                         std::optional<ApiContinuation> continuation) {
    poll_async_io();
    if(cpu.r[ESP]!=stack)throw GuestFault(FaultKind::unsupported,cpu.eip,"host API corrupted guest stack state");
    ++api.completed;
    if(diagnostics_)diagnostics_->api_end(sequence,value);
    const auto complete=[&](Transfer& transfer) {
        transfer.completed=true;
        transfer.result=value;
        if(api.result_in_edx)transfer.result_high=cpu.r[EDX];
        transfer.last_error=last_error;
        if(cpu.fs_valid) {
            // Diagnostics must not fault if the guest changed its TEB mapping.
            try { transfer.last_error=memory.load(cpu.fs_base+0x34,32); }
            catch(const GuestFault&) {}
        }
    };
    for(auto& transfer:recent_transfers) {
        if(transfer.sequence!=sequence)continue;
        complete(transfer);
        break;
    }
    if(!traced_transfers_.empty()) {
        const auto found=traced_transfers_.find(sequence);
        if(found!=traced_transfers_.end())complete(found->second);
    }
    cpu.r[EAX]=value;
    if(continuation) {
        cpu.r[ESP]=continuation->stack;
        cpu.eip=continuation->pc;
    } else {
        cpu.r[ESP]+=4+(api.caller_cleans_stack?0:api.arguments*4);
        cpu.eip=return_address;
    }
}
void Process::write_first_hit(std::ostream& out,const FirstHit& event) {
    out<<"{\"schema\":\"win2win.first-hit.v1\",\"guest_pc\":"<<event.pc
       <<",\"thread_id\":"<<event.thread<<",\"next_guest_pc\":"<<event.next_pc
       <<",\"native_instructions\":"<<event.instruction<<'}';
}

unsigned Process::step_guest(std::optional<U32>& previous_pc,const char* failure,
                             std::optional<U32> callback_entry,bool allow_hot_block,unsigned max_steps) {
    if(options.crash_context && !options.multithreaded)crash_guest_context_=capture_guest_context();
    const auto pc=cpu.eip;
    HotBlockRun hot{};
    PageSliceRun slice{};
    const auto record_hot=[&] {
        if(!hot.completed)return;
        previous_pc=hot.last_pc;
        ++hot_block_runs_;
        hot_block_instructions_+=hot.completed;
        executed_instructions+=hot.completed-1;
        record_guest_instruction(hot.last_pc);
    };
    const auto record_slice=[&] {
        if(!slice.completed)return;
        previous_pc=slice.last_pc;
        executed_instructions+=slice.completed-1;
        record_guest_instruction(slice.last_pc);
    };
    try {
        if(allow_hot_block && hot_step_ &&
           !has_guest_hooks_.load(std::memory_order_relaxed) &&
           std::binary_search(hot_entries_.begin(),hot_entries_.end(),pc) &&
           !has_runnable_guest_worker() &&
           !has_pending_io() && !(wave_audio_ && wave_audio_->has_pending_buffers())) {
            const auto watch=pending_first_hits_.lower_bound(pc);
            hot.stop_before=watch==pending_first_hits_.end()?0:*watch;
            hot.limit=next_progress_?unsigned(std::min<std::uint64_t>(16,next_progress_-executed_instructions)):16;
            if(hot.limit>1 && hot.stop_before!=pc) {
                hot_step_(cpu,memory,budget,hot);
                if(hot.completed) {
                    record_hot();
                    return hot.completed;
                }
            }
        }
        unsigned slice_limit=1u;
        if(max_steps>1u && slice_step_ && !hot_step_) {
            slice_limit=max_steps;
            if(!pending_first_hits_.empty()) {
                const auto it=pending_first_hits_.lower_bound(pc&~4095u);
                if(it!=pending_first_hits_.end() && (*it>>12)==(pc>>12))slice_limit=1u;
            }
            if(slice_limit>1u && guest_hook_on_page(pc))slice_limit=1u;
            if(slice_limit>1u && next_progress_)
                slice_limit=unsigned(std::min<std::uint64_t>(slice_limit,next_progress_-executed_instructions));
            if(slice_limit>1u && diagnostics_)
                slice_limit=std::min(slice_limit,unsigned(4096u-(executed_instructions&4095u)));
            if(slice_limit>1u && has_pending_io())
                slice_limit=std::min(slice_limit,unsigned(512u-(executed_instructions&511u)));
        }
        if(slice_limit>1u) {
            slice.limit=slice_limit;
            slice.allow_cross_page=!has_guest_hooks_.load(std::memory_order_relaxed) && pending_first_hits_.empty();
            slice_step_(cpu,memory,budget,slice);
            if(!slice.completed) {
                if(try_fallback_interpret(cpu,pc,budget,true)) {
                    previous_pc=pc;
                    record_guest_instruction(pc);
                    return 1u;
                }
                GuestFault fault(FaultKind::untranslated,pc,failure);
                fault.previous_guest_pc=previous_pc;
                fault.callback_entry=callback_entry;
                throw fault;
            }
            record_slice();
            return slice.completed;
        }
        if(!step_(cpu,memory,budget)) {
            if(try_fallback_interpret(cpu,pc,budget,true)) {
                previous_pc=pc;
                record_guest_instruction(pc);
                return 1u;
            }
            GuestFault fault(FaultKind::untranslated,pc,failure);
            fault.previous_guest_pc=previous_pc;
            fault.callback_entry=callback_entry;
            throw fault;
        }
    } catch(GuestFault& fault) {
        record_hot();
        record_slice();
        const auto fault_pc=(hot.completed || slice.completed)?cpu.eip:pc;
        auto& thread=*guest_thread_settings(0xfffffffeu);
        const auto guard=thread.stack_guard,sp=cpu.r[ESP];
        const auto access=fault.memory_access;
        if(fault.kind!=FaultKind::memory || !guard || thread.stack_guard_consumed ||
           state().callback_depth || thread.seh_dispatch_active || !cpu.fs_valid ||
           !(access&(Memory::Read|Memory::Write)) || (access&Memory::Execute) ||
           fault.address<guard || fault.address-guard>=Memory::PAGE ||
           sp<guard || sp-guard>=2*Memory::PAGE) {
            if(options.crash_context)record_fault(fault);
            throw;
        }
        const auto emergency=guard-U32(stack_emergency-Memory::PAGE);
        memory.protect(emergency,stack_emergency,Memory::Read|Memory::Write);
        memory.store(cpu.fs_base+8,emergency,32);
        thread.stack_guard_consumed=true;
        cpu.eip=fault_pc;
        dispatch_guest_stack_overflow(*this,fault);
        previous_pc.reset();
        return 1u;
    }
    previous_pc=pc;
    record_guest_instruction(pc);
    return 1u;
}

void Process::record_guest_instruction(U32 pc) {
    ++executed_instructions;
    if(diagnostics_ && (executed_instructions&4095)==0)
        diagnostics_->progress(pc,current_guest_thread_id(),executed_instructions,api_calls,live_workers_);
    if(!pending_first_hits_.empty() && pending_first_hits_.erase(pc)) {
        first_hits_.push_back({pc,current_guest_thread_id(),cpu.eip,executed_instructions});
        std::ostringstream event;
        write_first_hit(event,first_hits_.back());
        if(diagnostics_)diagnostics_->phase(pc,current_guest_thread_id(),executed_instructions,api_calls,live_workers_);
        std::osyncstream(std::clog)<<event.str()<<'\n'<<std::flush_emit;
    }
    if(executed_instructions==next_progress_) {
        std::ostringstream progress;
        progress<<"{\"schema\":\"win2win.progress.v1\",\"native_instructions\":"<<executed_instructions
                <<",\"thread_id\":"<<current_guest_thread_id()<<",\"guest_pc\":"<<pc
                <<",\"api_calls\":"<<api_calls<<",\"budget_left\":"<<budget<<"}\n";
        std::osyncstream(std::clog)<<progress.str()<<std::flush_emit;
        next_progress_+=options.progress_every;
    }
}

U32 Process::callback(U32 address,std::span<const U32> args,bool stdcall,
                      std::optional<U32> frame_ebp,std::optional<SehSetup> seh) {
    if(args.size()>64)throw std::runtime_error("too many callback arguments");
    if(state().callback_depth>=64) {
        GuestFault fault(FaultKind::budget,address,"guest callback nesting limit");
        fault.callback_depth=state().callback_depth;
        throw fault;
    }
    const auto saved=cpu;
    auto& callback_stack=guest_thread_settings(0xfffffffeu)->callback_stack;
    const auto entry_stack=saved.r[ESP]-U32((args.size()+1)*4);
    const auto previous_stack=std::exchange(callback_stack,entry_stack);
    const auto leave_callback=[&] {
        discard_lifted_returns();
        callback_stack=previous_stack;
        --state().callback_depth;
        cpu.callback_depth=state().callback_depth;
    };
    ++state().callback_depth;
    cpu.callback_depth=state().callback_depth;
    cpu.attributed_lifted_entry=0;
    try {
        memory.check(entry_stack,(args.size()+1)*4,Memory::Write);
        for(auto it=args.rbegin();it!=args.rend();++it)push(cpu,memory,*it);push(cpu,memory,CALLBACK_RETURN);cpu.eip=address;
        if(frame_ebp)cpu.r[EBP]=*frame_ebp;
        if(seh) {
            cpu.r[EAX]=seh->eax;
            cpu.r[ECX]=seh->ecx;
            if(frame_ebp) for(auto reg : {EBX,EDX,ESI,EDI}) cpu.r[reg]=0;
        }
        std::optional<U32> previous_pc;
        while(cpu.eip!=CALLBACK_RETURN && !exited_) {
            if(options.multithreaded) {
                if(cpu.eip>=0xf0000000u && cpu.eip<next_thunk_) {
                    (void)mt_checkout_budget(1u,cpu.eip);
                    if(dispatch_api()){previous_pc.reset();continue;}
                }
                if(has_guest_hooks_.load(std::memory_order_acquire) && has_guest_hook(cpu.eip)) {
                    const U32 hook_pc=cpu.eip;
                    if(dispatch_guest_hook()) {
                        (void)mt_checkout_budget(1u,hook_pc);
                        mt_record_slice(hook_pc,cpu.thread_id,1u);
                        previous_pc.reset();
                        continue;
                    }
                }
                const U32 owner=current_worker_;
                const U32 quantum=options.worker_quantum?options.worker_quantum:1024u;
                std::uint64_t local_budget=mt_checkout_budget(std::max<U32>(quantum,4u*1024u*1024u),cpu.eip);
                const U32 start_pc=cpu.eip;
                const U32 tid=cpu.thread_id;
                PageSliceRun slice{};
                slice.limit=guest_hook_on_page(start_pc)?1u:unsigned(std::min<std::uint64_t>(local_budget,quantum));
                swap_active_slot(owner);
                Cpu& slot_cpu=owner?workers_.at(owner)->context:main_slot_.context;
                api_mutex_.unlock();
                std::exception_ptr step_err;
                bool translated=true;
                try {
                    if(slice_step_) {
                        slice.first_instruction_prepaid=false;
                        slice_step_(slot_cpu,memory,local_budget,slice);
                        translated=slice.completed!=0;
                    } else {
                        const U32 before=slot_cpu.eip;
                        tick(local_budget,before);
                        translated=step_(slot_cpu,memory,local_budget);
                        if(translated){slice.completed=1;slice.last_pc=before;}
                        else ++local_budget;
                    }
                } catch(...) {
                    step_err=std::current_exception();
                }
                api_mutex_.lock();
                swap_active_slot(owner);
                current_worker_=owner;
                mt_return_budget(local_budget);
                if(slice.completed) {
                    previous_pc=slice.last_pc;
                    mt_record_slice(slice.last_pc,tid,slice.completed);
                }
                if(step_err) {
                    if(options.fallback_interpreter) {
                        try { std::rethrow_exception(step_err); }
                        catch(const GuestFault& gf) {
                            if(gf.kind==FaultKind::unsupported &&
                               std::string_view(gf.what()).find("cannot translate")!=std::string_view::npos) {
                                const U32 fb_pc=cpu.eip;
                                std::uint64_t fb_budget=0;
                                const bool ok=try_fallback_interpret(cpu,fb_pc,fb_budget,true);
                                if(ok) {
                                    previous_pc=fb_pc;
                                    mt_record_slice(fb_pc,tid,1u);
                                    continue;
                                }
                            }
                        } catch(...) {}
                    }
                    std::rethrow_exception(step_err);
                }
                if(!translated) {
                    if(options.fallback_interpreter) {
                        auto fb_budget=options.no_budget?1000ull:mt_checkout_budget(1u,start_pc);
                        const bool ok=try_fallback_interpret(cpu,start_pc,fb_budget);
                        if(!options.no_budget)mt_return_budget(fb_budget);
                        if(ok) {
                            previous_pc=start_pc;
                            mt_record_slice(start_pc,tid,1u);
                            continue;
                        }
                    }
                    GuestFault fault(FaultKind::untranslated,start_pc,"untranslated callback instruction");
                    fault.previous_guest_pc=previous_pc;
                    fault.callback_entry=address;
                    throw fault;
                }
            } else {
                tick(budget,cpu.eip);
                if(dispatch_api())previous_pc.reset();
                else if(has_guest_hooks_.load(std::memory_order_relaxed) && dispatch_guest_hook()) {
                    previous_pc.reset();
                    ++executed_instructions;
                } else step_guest(previous_pc,"untranslated callback instruction",address);
            }
        }
        if(!exited_ && cpu.r[ESP]!=saved.r[ESP]-(stdcall?0u:U32(args.size()*4)))throw GuestFault(FaultKind::unsupported,cpu.eip,"callback ABI stack cleanup mismatch");
        if(!exited_ && !(frame_ebp && seh))for(auto r:{EBX,ESI,EDI,EBP}) {
            const auto expected=r==EBP && frame_ebp?*frame_ebp:saved.r[r];
            if(cpu.r[r]!=expected)throw GuestFault(FaultKind::unsupported,cpu.eip,"callback did not preserve a nonvolatile register");
        }
        const auto result=cpu.r[EAX];auto fp=cpu.fp;cpu=saved;cpu.fp=fp;
        leave_callback();
        return result;
    }catch(const SehResume&){
        auto fp=cpu.fp;cpu=saved;cpu.fp=fp;
        leave_callback();
        throw;
    }catch(GuestFault& fault){
        record_fault(fault);
        leave_callback();
        throw;
    }catch(...){
        leave_callback();
        throw;
    }
}
void Process::run_tls_callbacks(U32 reason) {
    const auto& tls=source_image().tls;
    if(!tls || !tls->callbacks)return;
    run_tls_callbacks(image_base,tls->callbacks,reason);
}

void Process::run_tls_callbacks(U32 module,U32 callbacks,U32 reason) {
    if(!callbacks)return;
    const std::array<U32,3> arguments{module,reason,0};
    for(std::size_t index=0;index<tls_callback_limit;++index) {
        const auto slot=std::uint64_t(callbacks)+index*4;
        if(slot+4>0x100000000ull)throw GuestFault(FaultKind::memory,callbacks,"TLS callback table wraps");
        const auto target=memory.load(U32(slot),32);
        if(!target)return;
        memory.check(target,1,Memory::Execute);
        callback(target,arguments);
        if(exited_)return;
    }
    throw GuestFault(FaultKind::unsupported,callbacks,"unterminated guest TLS callback table");
}

void Process::run_module_tls_callbacks(const Module& module,U32 reason) {
    run_tls_callbacks(module.handle,module.tls_callbacks,reason);
}

bool Process::activate_module(const std::string& name,bool static_load) {
    auto& module=modules_.at(name);
    if(exited_)return false;
    if(module.visible)return true;
    const auto retain=attached_lifted_modules_.size();
    module.visible=true;
    for(const auto& dependency:module.dependencies) {
        if(!activate_module(dependency,static_load)) {
            module.visible=false;
            detach_modules(retain,0);
            return false;
        }
    }
    run_module_tls_callbacks(module,1);
    if(exited_) {
        module.visible=false;
        detach_modules(retain,0);
        return false;
    }
    if(module.entry) {
        const std::array<U32,3> attach{module.handle,1,static_load?1u:0u};
        if(!callback(module.entry,attach) || exited_) {
            if(!exited_) {
                run_module_tls_callbacks(module,0);
                const std::array<U32,3> detach{module.handle,0,0};
                if(!exited_)callback(module.entry,detach);
            }
            module.visible=false;
            detach_modules(retain,0);
            return false;
        }
    }
    attached_lifted_modules_.push_back(name);
    return true;
}

void Process::detach_modules(std::size_t retain,U32 reserved) {
    while(attached_lifted_modules_.size()>retain && !exited_) {
        auto name=std::move(attached_lifted_modules_.back());
        attached_lifted_modules_.pop_back();
        auto& module=modules_.at(name);
        run_module_tls_callbacks(module,0);
        if(exited_)return;
        if(module.entry) {
            const std::array<U32,3> detach{module.handle,0,reserved};
            callback(module.entry,detach);
        }
        module.visible=false;
    }
}

void Process::run_module_callbacks(U32 reason) {
    if(reason==1) {
        for(const auto& name:initial_lifted_modules_) {
            if(!activate_module(name,true)) {
                detach_modules(0,0);
                if(!exited_)throw std::runtime_error("lifted DLL process attach failed");
                return;
            }
        }
        return;
    }
    if(reason==0) {
        detach_modules(0,1);
        return;
    }
    const auto notify=[&](std::size_t index) {
        const auto& module=modules_.at(attached_lifted_modules_.at(index));
        if(module.thread_notifications) {
            const std::array<U32,3> args{module.handle,reason,0};
            run_module_tls_callbacks(module,reason);
            if(!exited_ && module.entry)callback(module.entry,args);
        }
    };
    if(reason==2) {
        const auto count=attached_lifted_modules_.size();
        for(std::size_t i=0;i<count && !exited_;++i)notify(i);
    } else {
        for(auto i=attached_lifted_modules_.size();i && !exited_;)notify(--i);
    }
}



std::optional<U32> Process::worker_token(U32 handle) const {
    if(handle==0xfffffffeu)return current_worker_;
    if(const auto alias=worker_aliases_.find(handle);alias!=worker_aliases_.end())
        return alias->second;
    if(const auto found=workers_.find(handle);found!=workers_.end() && found->second->handle_open)
        return handle;
    return {};
}

Process::Worker* Process::open_worker(U32 handle) {
    const auto token=worker_token(handle);
    return token && *token?workers_.at(*token).get():nullptr;
}

std::optional<bool> Process::guest_thread_signaled(U32 handle) {
    const auto token=worker_token(handle);
    if(!token)return {};
    return *token?workers_.at(*token)->finished:exited_;
}

U32 Process::create_guest_thread(U32 address,U32 argument,U32 stack_size,bool suspended,U32 id_output,bool crt_basic) {
    if(id_output)memory.check(id_output,4,Memory::Write);
    auto worker=std::make_unique<Worker>();
    worker->id=next_thread_id_;
    if(!options.indirect_trace_sites.empty()) {
        worker->start_address=address;
        worker->creator_thread=current_guest_thread_id();
    }
    worker->crt_basic=crt_basic;
    worker->suspensions=suspended?1u:0u;
    worker->suspensions_atomic.store(worker->suspensions,std::memory_order_release);
    worker->regions.reserve(4);
    const auto allocate=[&](std::size_t size) {
        const auto base=allocate_bytes(size);
        worker->regions.push_back(base);
        return base;
    };
    const auto handle=state().next_handle;
    try {
        const auto size=page_size(std::max(stack_size?stack_size:options.stack_size,8192u));
        const auto stack=allocate(size);
        const auto teb=allocate(4096);
        initialize_thread_context(worker->context,worker->settings,stack,size,teb,worker->id);
        if(!static_tls_.empty()) {
            const auto vector=allocate(1088u*4u);
            for(const auto& item:static_tls_) {
                const auto block=allocate(std::max<std::size_t>(item.initial.size(),1));
                if(!item.initial.empty())memory.copy_in(block,item.initial);
                memory.store(vector+item.slot*4,block,32);
                worker->tls.emplace(item.slot,block);
            }
            memory.store(teb+0x2c,vector,32);
        }
        worker->context.eip=address;
        push(worker->context,memory,argument);
        push(worker->context,memory,WORKER_RETURN);
        // Establish the map slot before moving ownership of allocations.
        workers_.try_emplace(handle).first->second=std::move(worker);
    }catch(const std::exception&) {
        for(const auto base:worker->regions)memory.release(base);
        set_error(8);
        return 0;
    }
    if(id_output)memory.store(id_output,next_thread_id_,32);
    ++next_thread_id_;
    state().next_handle+=16;
    ++live_workers_;
    mt_live_workers_.fetch_add(1,std::memory_order_acq_rel);
    if(options.multithreaded && tls_callback_state_!=TlsCallbackState::pending) {
        auto* spawned=workers_.at(handle).get();
        spawned->running=true;
        spawned->host_thread=std::thread([this,handle,spawned]{worker_thread_main(handle,*spawned);});
    }
    return handle;
}

U32 Process::current_guest_thread_id() const {
    return current_worker_?workers_.at(current_worker_)->id:1u;
}

bool Process::queue_guest_apc_for_handle(U32 handle,U32 callback,std::span<const U32> arguments) {
    const auto token=worker_token(handle);
    return token && queue_guest_apc(*token?workers_.at(*token)->id:1u,callback,arguments);
}

bool Process::queue_guest_apc(U32 thread,U32 callback,std::span<const U32> arguments) {
    Win32State::UserApc apc{};
    if(arguments.size()>apc.arguments.size())return false;
    if(thread!=1 && std::none_of(workers_.begin(),workers_.end(),[&](const auto& entry) {
        return entry.second->id==thread && !entry.second->finished;
    }))return false;
    apc.callback=callback;
    apc.count=unsigned(arguments.size());
    std::copy(arguments.begin(),arguments.end(),apc.arguments.begin());
    state().user_apcs[thread].push_back(apc);
    notify_sync();
    return true;
}

U32 Process::guest_system_affinity_mask() const {
    return std::numeric_limits<U32>::max()>>(32-options.guest_processor_count);
}

void Process::set_guest_process_affinity_mask(U32 mask) {
    state().process_affinity_mask=mask;
    main_thread_settings_.affinity_mask=mask;
    for(auto& [handle,worker]:workers_)worker->settings.affinity_mask=mask;
}

Process::ThreadSettings* Process::guest_thread_settings(U32 handle) {
    const auto token=worker_token(handle);
    if(!token)return nullptr;
    return *token?&workers_.at(*token)->settings:&main_thread_settings_;
}

#include "guest_apartment_scheduler.hpp"

U32 Process::guest_thread_storage(U32 ThreadSettings::*field,U32 size) {
    auto* worker=current_worker_?workers_.at(current_worker_).get():nullptr;
    auto& settings=worker?worker->settings:main_thread_settings_;
    auto& address=settings.*field;
    if(!address) {
        if(worker)worker->regions.reserve(worker->regions.size()+1);
        address=allocate_bytes(size);
        if(worker)worker->regions.push_back(address);
    }
    return address;
}

U32 Process::guest_ctime_address() {
    return guest_thread_storage(&ThreadSettings::crt_ctime,26);
}

U32 Process::guest_tm_address() {
    return guest_thread_storage(&ThreadSettings::crt_tm,9*sizeof(U32));
}

U32 Process::guest_crt_signal_context_address() {
    return guest_thread_storage(&ThreadSettings::crt_signal_context, 2 * sizeof(U32));
}

U32 Process::guest_seh_catch_address() {
    return guest_thread_storage(&ThreadSettings::seh_catch_storage, Memory::PAGE);
}

U32 Process::guest_errno_address() {
    return guest_thread_storage(&ThreadSettings::crt_errno,sizeof(U32));
}

U32 Process::guest_strerror_address() {
    return guest_thread_storage(&ThreadSettings::crt_strerror,guest_strerror_capacity);
}

U32 Process::guest_conversion_address() {
    return guest_thread_storage(&ThreadSettings::crt_conversion,guest_conversion_capacity);
}

U32 Process::suspend_guest_thread(U32 handle,bool suspend) {
    auto* worker=open_worker(handle);
    if(!worker || worker->finished) {set_error(6);return 0xffffffffu;}
    const auto previous=worker->suspensions;
    if(suspend) {
        if(previous==127) {set_error(8);return 0xffffffffu;}
        ++worker->suspensions;
    } else if(previous) --worker->suspensions;
    worker->suspensions_atomic.store(worker->suspensions,std::memory_order_release);
    if(!suspend && worker->suspensions==0)notify_sync();
    return previous;
}

U32 Process::get_guest_thread_exit_code(U32 handle,U32 output) {
    const auto token=worker_token(handle);
    if(!token){set_error(6);return 0;}
    const auto* worker=*token?workers_.at(*token).get():nullptr;
    memory.store(output,worker && worker->finished?*worker->exit_code:259u,32);
    return 1;
}

bool Process::duplicate_guest_thread(U32 source,U32 target) {
    const auto token=worker_token(source);
    if(!token)return false;
    worker_aliases_.emplace(target,*token);
    if(*token)++workers_.at(*token)->aliases;
    return true;
}

bool Process::close_guest_thread(U32 handle) {
    if(handle==0xfffffffeu)return false;
    const auto token=worker_token(handle);
    if(!token)return false;
    const auto removed_alias=worker_aliases_.erase(handle);
    if(*token) {
        auto& worker=*workers_.at(*token);
        if(removed_alias)--worker.aliases;
        else worker.handle_open=false;
        if(worker.finished && !worker.running && !worker.handle_open && !worker.aliases) {
            if(worker.host_thread.joinable())retired_threads_.push_back(std::move(worker.host_thread));
            workers_.erase(*token);
        }
    }
    return true;
}

void Process::clear_guest_tls(U32 slot) {
    state().tls.erase(slot);
    for(auto& [handle,worker]:workers_) { (void)handle;worker->tls.erase(slot); }
}

void Process::exit_guest_thread(U32 code,bool close_crt_handle) {
    if(current_worker_) {
        if(state().callback_depth)
            throw GuestFault(FaultKind::unsupported,cpu.eip,"guest worker exit from a nested callback");
        auto& worker=*workers_.at(current_worker_);
        if(!worker.exit_code) {
            worker.exit_code=code;
            worker.close_crt_handle=close_crt_handle;
            worker.exit_requested.store(true,std::memory_order_release);
            notify_sync();
        }
        return;
    }
    if(has_live_guest_workers())throw GuestFault(FaultKind::unsupported,cpu.eip,"primary guest thread exit with live workers");
    exit(code);
}

bool Process::can_park_guest_worker() const {
    if(options.multithreaded)return false;
    return current_worker_ && !win32_->callback_depth && !workers_.at(current_worker_)->wait;
}

void Process::park_guest_worker(std::function<std::optional<U32>()> poll) {
    if(!can_park_guest_worker())throw std::logic_error("guest worker cannot park in this context");
    workers_.at(current_worker_)->wait.emplace(Worker::PendingWait{std::move(poll)});
}

bool Process::has_parked_guest_workers() const {
    return std::any_of(workers_.begin(),workers_.end(),[](const auto& entry) {
        const auto& worker=*entry.second;
        return worker.wait && !worker.running && !worker.suspensions;
    });
}

bool Process::run_worker_slice(U32 handle,Worker& worker) {
    auto& win32=state();
    const auto prior_worker=current_worker_;
    const auto swap_context=[&] {
        std::swap(cpu,worker.context);
        std::swap(last_error,worker.last_error);
        std::swap(win32.tls,worker.tls);
        std::swap(win32.callback_depth,worker.callback_depth);
    };
    swap_context();
    current_worker_=handle;
    worker.running=true;
    const auto restore_context=[&] {
        current_worker_=prior_worker;
        worker.running=false;
        swap_context();
    };
    bool progressed=true;
    try {
        if(!worker.attached) {
            worker.attached=true;
            run_module_callbacks(2);
            if(!exited_)run_tls_callbacks(2); // DLL_THREAD_ATTACH
        }
        if(!worker.exit_code && !worker.settings.com_apartment_threaded && pump_guest_apartment()) {
            // A call serviced in the owner thread is this scheduling slice's work.
        } else if(worker.wait) {
            auto& api=apis_.at(cpu.eip);
            const auto sequence=worker.wait->sequence;
            try {
                const auto value=worker.wait->poll();
                if(value) {
                    const auto stack=worker.wait->stack;
                    const auto return_address=worker.wait->return_address;
                    worker.wait.reset();
                    finish_api(api,sequence,stack,return_address,*value);
                } else progressed=false;
            } catch(GuestFault& fault) {
                record_fault(fault,&api,sequence);
                throw;
            }
        } else if(!exited_ && !worker.exit_code && cpu.eip!=WORKER_RETURN) {
            const U32 quantum=options.worker_quantum?options.worker_quantum:1u;
            for(U32 step_i=0;step_i<quantum && !exited_ && !worker.exit_code && !worker.wait && cpu.eip!=WORKER_RETURN;) {
                tick(budget,cpu.eip);
                if(cpu.eip>=0xf0000000u && cpu.eip<next_thunk_) {
                    if(dispatch_api()) {
                        worker.previous_pc.reset();
                        break;
                    }
                } else if(has_guest_hooks_.load(std::memory_order_relaxed) && dispatch_guest_hook()) {
                    worker.previous_pc.reset();
                    ++executed_instructions;
                    ++step_i;
                    continue;
                } else if((executed_instructions&511u)==0 && has_pending_io()) {
                    poll_async_io();
                    if(exited_)break;
                }
                step_i+=step_guest(worker.previous_pc,"untranslated worker instruction",{},false,quantum-step_i);
            }
        }
        if(!exited_ && (worker.exit_code || cpu.eip==WORKER_RETURN)) {
            const bool returned = !worker.exit_code.has_value();
            if(returned)worker.exit_code=worker.crt_basic ? 0u : cpu.r[EAX];
            if(worker.crt_basic && (returned || worker.close_crt_handle)) {
                const auto flags=win32.handle_flags.find(handle);
                if(flags==win32.handle_flags.end() || !(flags->second&guest_handle_protect_flag)) {
                    worker.handle_open=false;
                    win32.handle_flags.erase(handle);
                }
            }
            run_tls_callbacks(3); // DLL_THREAD_DETACH
            if(!exited_)run_module_callbacks(3);
            if(gui_)gui_->thread_exited(worker.id);
            win32.abandon_mutexes(worker.id);
            win32.user_apcs.erase(worker.id);
            discard_lifted_returns();
            worker.finished=true;
            --live_workers_;
        }
    } catch(GuestFault& fault) {
        record_fault(fault);
        restore_context();
        throw;
    } catch(...) {
        restore_context();
        throw;
    }
    restore_context();
    if(worker.finished) {
        for(const auto base:worker.regions)memory.release(base);
        worker.regions.clear();
        if(!worker.handle_open && !worker.aliases)workers_.erase(handle);
    }
    return progressed;
}

bool Process::has_runnable_guest_worker() const {
    if(!live_workers_)return false;
    for(const auto& [handle,worker]:workers_) {
        (void)handle;
        if(!worker->finished && !worker->suspensions && !worker->wait)return true;
    }
    return false;
}
bool Process::try_fallback_interpret(Cpu& context,U32 pc,std::uint64_t& rem_budget,bool prepaid) {
    if(!options.fallback_interpreter)return false;
    if(!wr::interpret_one(context,memory,rem_budget,prepaid))return false;
    std::lock_guard g(observer_mutex_);
    ++fallback_interpreted_instructions_;
    if(missed_seeds_.insert(pc).second && !options.missed_seeds_log.empty()) {
        std::ofstream out(options.missed_seeds_log,std::ios::app);
        if(out) {
            out<<"0x"<<std::hex<<std::setw(8)<<std::setfill('0')<<pc<<'\n';
            out.flush();
        }
    }
    return true;
}

bool Process::schedule_guest_worker() {
    if(options.multithreaded)return false;
    if(!live_workers_ || exited_ || tls_callback_state_!=TlsCallbackState::attached)return false;
    auto cursor=workers_.upper_bound(last_scheduled_worker_);
    for(std::size_t scanned=0;scanned<workers_.size();++scanned,++cursor) {
        if(cursor==workers_.end())cursor=workers_.begin();
        auto& worker=*cursor->second;
        if(worker.running || worker.finished || worker.suspensions)continue;
        const auto handle=cursor->first;
        if(run_worker_slice(handle,worker)) {
            last_scheduled_worker_=handle;
            return true;
        }
    }
    return false;
}

void Process::exit(U32 code,bool notify_tls) {
    if(exited_)return;
    if(notify_tls && tls_callback_state_==TlsCallbackState::attached) {
        tls_callback_state_=TlsCallbackState::detaching;
        run_tls_callbacks(0); // DLL_PROCESS_DETACH
        if(!exited_)run_module_callbacks(0);
    }
    // A TLS callback can terminate the process itself.
    if(!exited_) {
        exited_=true;
        mt_exited_.store(true,std::memory_order_release);
        exit_code_=code;
        notify_sync();
        if(options.multithreaded) {
            std::shared_lock sl(fast_cs_mu_);
            for(auto& [addr,cs]:fast_cs_map_){(void)addr;cs->owner.notify_all();}
        }
    }
    tls_callback_state_=TlsCallbackState::finished;
}

void Process::swap_active_slot(U32 worker_handle) {
    auto& win32=state();
    if(worker_handle) {
        auto& w=*workers_.at(worker_handle);
        std::swap(cpu,w.context);
        std::swap(last_error,w.last_error);
        std::swap(win32.tls,w.tls);
        std::swap(win32.callback_depth,w.callback_depth);
    } else {
        std::swap(cpu,main_slot_.context);
        std::swap(last_error,main_slot_.last_error);
        std::swap(win32.tls,main_slot_.tls);
        std::swap(win32.callback_depth,main_slot_.callback_depth);
    }
}

void Process::notify_sync() {
    if(options.multithreaded)sync_cv_.notify_all();
}

void Process::wait_multithreaded(std::chrono::steady_clock::time_point until) {
    const U32 owner=current_worker_;
    swap_active_slot(owner);
    std::unique_lock<std::mutex> lock(api_mutex_,std::adopt_lock);
    sync_cv_.wait_until(lock,until);
    lock.release();
    swap_active_slot(owner);
    current_worker_=owner;
}

std::uint64_t Process::mt_checkout_budget(U32 max_chunk,U32 pc) {
    std::uint64_t cur=mt_budget_.load(std::memory_order_relaxed);
    for(;;) {
        if(!cur)throw GuestFault(FaultKind::budget,pc,"execution budget exhausted");
        const std::uint64_t fair=cur>=8?cur/8:cur;
        const std::uint64_t take=std::min<std::uint64_t>(cur,std::max<std::uint64_t>(1u,std::min<std::uint64_t>(max_chunk,fair)));
        if(mt_budget_.compare_exchange_weak(cur,cur-take,std::memory_order_relaxed))return take;
    }
}

void Process::mt_return_budget(std::uint64_t unused) {
    if(unused)mt_budget_.fetch_add(unused,std::memory_order_relaxed);
}

void Process::mt_record_slice(U32 pc,U32 thread_id,unsigned completed) {
    const auto prev=mt_executed_instructions_.fetch_add(completed,std::memory_order_relaxed);
    const auto total=prev+completed;
    if(options.play_mode && !diagnostics_ && !options.progress_every)return;
    if(diagnostics_ && ((prev>>12)!=(total>>12))) {
        diagnostics_->progress(pc,thread_id,total,api_calls,mt_live_workers_.load(std::memory_order_relaxed));
    }
    if(options.progress_every) {
        std::lock_guard g(observer_mutex_);
        while(next_progress_ && total>=next_progress_) {
            std::ostringstream progress;
            progress<<"{\"schema\":\"win2win.progress.v1\",\"native_instructions\":"<<total
                    <<",\"thread_id\":"<<thread_id<<",\"guest_pc\":"<<pc
                    <<",\"api_calls\":"<<api_calls<<",\"budget_left\":"<<mt_budget_.load(std::memory_order_relaxed)<<"}\n";
            std::osyncstream(std::clog)<<progress.str()<<std::flush_emit;
            next_progress_+=options.progress_every;
        }
    }
}

void Process::stop_and_join_workers() {
    if(!options.multithreaded)return;
    std::vector<std::thread> to_join;
    {
        std::lock_guard g(api_mutex_);
        exited_=true;
        mt_exited_.store(true,std::memory_order_release);
        sync_cv_.notify_all();
        {
            std::shared_lock sl(fast_cs_mu_);
            for(auto& [addr,cs]:fast_cs_map_){(void)addr;cs->owner.notify_all();}
        }
        for(auto& [h,w]:workers_) {
            (void)h;
            if(w->host_thread.joinable())to_join.push_back(std::move(w->host_thread));
        }
        for(auto& t:retired_threads_)if(t.joinable())to_join.push_back(std::move(t));
        retired_threads_.clear();
    }
    for(auto& t:to_join)if(t.joinable())t.join();
    budget=mt_budget_.load(std::memory_order_relaxed);
    executed_instructions=mt_executed_instructions_.load(std::memory_order_relaxed);
}

void Process::worker_thread_main(U32 handle,Worker& worker) {
    try {
        {
            std::unique_lock lock(api_mutex_);
            while(!exited_ && worker.suspensions>0)sync_cv_.wait(lock);
            if(!exited_ && !worker.attached) {
                worker.attached=true;
                swap_active_slot(handle);
                current_worker_=handle;
                try {
                    run_module_callbacks(2);
                    if(!exited_)run_tls_callbacks(2);
                } catch(...) {
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                }
                current_worker_=0;
                swap_active_slot(handle);
            }
        }
        const U32 quantum=options.worker_quantum?options.worker_quantum:2048u;
        while(!mt_exited_.load(std::memory_order_acquire) &&
              !worker.exit_requested.load(std::memory_order_acquire) &&
              worker.context.eip!=WORKER_RETURN) {
            if(worker.suspensions_atomic.load(std::memory_order_acquire)>0) {
                std::unique_lock lock(api_mutex_);
                while(!exited_ && worker.suspensions>0)sync_cv_.wait(lock);
                continue;
            }
            const U32 eip=worker.context.eip;
            if(eip>=0xf0000000u && eip<next_thunk_) {
                if(try_fast_mt_api(worker.context,eip,worker.id,worker.tls,worker.last_error)) {
                    worker.previous_pc.reset();
                    continue;
                }
                if(!options.no_budget)(void)mt_checkout_budget(1u,eip);
                std::lock_guard lock(api_mutex_);
                if(exited_)break;
                swap_active_slot(handle);
                current_worker_=handle;
                try {
                    if(!worker.settings.com_calls.empty() && !worker.settings.com_apartment_threaded)
                        (void)pump_guest_apartment();
                    if(dispatch_api())worker.previous_pc.reset();
                } catch(GuestFault& fault) {
                    record_fault(fault);
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                } catch(...) {
                    current_worker_=0;
                    swap_active_slot(handle);
                    throw;
                }
                current_worker_=0;
                swap_active_slot(handle);
                continue;
            }
            if(has_guest_hooks_.load(std::memory_order_acquire) && has_guest_hook(eip)) {
                bool handled=false;
                {
                    std::lock_guard lock(api_mutex_);
                    if(exited_)break;
                    swap_active_slot(handle);
                    current_worker_=handle;
                    try {
                        handled=dispatch_guest_hook();
                    } catch(...) {
                        current_worker_=0;
                        swap_active_slot(handle);
                        throw;
                    }
                    current_worker_=0;
                    swap_active_slot(handle);
                }
                if(handled) {
                    (void)mt_checkout_budget(1u,eip);
                    worker.previous_pc.reset();
                    mt_record_slice(eip,worker.id,1u);
                    continue;
                }
            }
            std::uint64_t local_budget=options.no_budget?((std::numeric_limits<std::uint64_t>::max)()/4u):mt_checkout_budget(std::max<U32>(quantum,4u*1024u*1024u),eip);
            PageSliceRun slice{};
            slice.limit=guest_hook_on_page(eip)?1u:unsigned(std::min<std::uint64_t>(local_budget,options.play_mode?std::max<U32>(quantum,65536u):quantum));
            slice.allow_cross_page=!has_guest_hooks_.load(std::memory_order_relaxed) && pending_first_hits_.empty();
            bool translated=true;
            try {
                if(slice_step_) {
                    slice.first_instruction_prepaid=false;
                    slice_step_(worker.context,memory,local_budget,slice);
                    translated=slice.completed!=0;
                } else {
                    const U32 before=worker.context.eip;
                    tick(local_budget,before);
                    translated=step_(worker.context,memory,local_budget);
                    if(translated){slice.completed=1;slice.last_pc=before;}
                    else ++local_budget;
                }
            } catch(const GuestFault& fault) {
                if(!options.no_budget)mt_return_budget(local_budget);
                if(slice.completed) {
                    worker.previous_pc=slice.last_pc;
                    mt_record_slice(slice.last_pc,worker.id,slice.completed);
                }
                if(options.fallback_interpreter && fault.kind==FaultKind::unsupported &&
                   std::string_view(fault.what()).find("cannot translate")!=std::string_view::npos) {
                    std::uint64_t fb_budget=0;
                    const bool ok=try_fallback_interpret(worker.context,worker.context.eip,fb_budget,true);
                    if(ok) {
                        worker.previous_pc=fault.address;
                        mt_record_slice(fault.address,worker.id,1u);
                        continue;
                    }
                }
                std::lock_guard lock(api_mutex_);
                swap_active_slot(handle);
                current_worker_=handle;
                const auto fault_pc=slice.completed?cpu.eip:eip;
                auto& thread=worker.settings;
                const auto guard=thread.stack_guard,sp=cpu.r[ESP];
                const auto access=fault.memory_access;
                const bool stack_ovf=fault.kind==FaultKind::memory && guard && !thread.stack_guard_consumed &&
                    !state().callback_depth && !thread.seh_dispatch_active && cpu.fs_valid &&
                    (access&(Memory::Read|Memory::Write)) && !(access&Memory::Execute) &&
                    fault.address>=guard && fault.address-guard<Memory::PAGE &&
                    sp>=guard && sp-guard<2*Memory::PAGE;
                if(stack_ovf) {
                    try {
                        const auto emergency=guard-U32(stack_emergency-Memory::PAGE);
                        memory.protect(emergency,stack_emergency,Memory::Read|Memory::Write);
                        memory.store(cpu.fs_base+8,emergency,32);
                        thread.stack_guard_consumed=true;
                        cpu.eip=fault_pc;
                        dispatch_guest_stack_overflow(*this,fault);
                        worker.previous_pc.reset();
                    } catch(GuestFault& inner) {
                        record_fault(inner);
                        current_worker_=0;
                        swap_active_slot(handle);
                        throw;
                    } catch(...) {
                        current_worker_=0;
                        swap_active_slot(handle);
                        throw;
                    }
                    current_worker_=0;
                    swap_active_slot(handle);
                    continue;
                }
                auto recorded=fault;
                record_fault(recorded);
                current_worker_=0;
                swap_active_slot(handle);
                throw recorded;
            }
            if(!options.no_budget)mt_return_budget(local_budget);
            if(slice.completed) {
                worker.previous_pc=slice.last_pc;
                mt_record_slice(slice.last_pc,worker.id,slice.completed);
            }
            if(!translated) {
                if(options.fallback_interpreter) {
                    auto fb_budget=mt_checkout_budget(1u,eip);
                    const bool ok=try_fallback_interpret(worker.context,eip,fb_budget);
                    mt_return_budget(fb_budget);
                    if(ok) {
                        worker.previous_pc=eip;
                        mt_record_slice(eip,worker.id,1u);
                        continue;
                    }
                }
                std::lock_guard lock(api_mutex_);
                swap_active_slot(handle);
                current_worker_=handle;
                GuestFault fault(FaultKind::untranslated,eip,"untranslated worker instruction");
                fault.previous_guest_pc=worker.previous_pc;
                record_fault(fault);
                current_worker_=0;
                swap_active_slot(handle);
                throw fault;
            }
        }
        std::lock_guard lock(api_mutex_);
        if(!exited_ && (worker.exit_code || worker.context.eip==WORKER_RETURN)) {
            swap_active_slot(handle);
            current_worker_=handle;
            try {
                const bool returned=!worker.exit_code.has_value();
                if(returned)worker.exit_code=worker.crt_basic?0u:cpu.r[EAX];
                if(worker.crt_basic && (returned || worker.close_crt_handle)) {
                    const auto flags=state().handle_flags.find(handle);
                    if(flags==state().handle_flags.end() || !(flags->second&guest_handle_protect_flag)) {
                        worker.handle_open=false;
                        state().handle_flags.erase(handle);
                    }
                }
                run_tls_callbacks(3);
                if(!exited_)run_module_callbacks(3);
                if(gui_)gui_->thread_exited(worker.id);
                state().abandon_mutexes(worker.id);
                state().user_apcs.erase(worker.id);
                discard_lifted_returns();
            } catch(...) {
                current_worker_=0;
                swap_active_slot(handle);
                worker.running=false;
                worker.finished=true;
                --live_workers_;
                mt_live_workers_.fetch_sub(1,std::memory_order_acq_rel);
                sync_cv_.notify_all();
                throw;
            }
            current_worker_=0;
            swap_active_slot(handle);
        }
        worker.running=false;
        worker.finished=true;
        --live_workers_;
        mt_live_workers_.fetch_sub(1,std::memory_order_acq_rel);
        for(const auto base:worker.regions)memory.release(base);
        worker.regions.clear();
        sync_cv_.notify_all();
    } catch(...) {
        std::lock_guard lock(api_mutex_);
        if(!mt_exception_)mt_exception_=std::current_exception();
        exited_=true;
        mt_exited_.store(true,std::memory_order_release);
        worker.running=false;
        if(!worker.finished) {
            worker.finished=true;
            --live_workers_;
            mt_live_workers_.fetch_sub(1,std::memory_order_acq_rel);
        }
        sync_cv_.notify_all();
    }
}

U32 Process::run_multithreaded() {
    {
        std::lock_guard lock(api_mutex_);
        if(tls_callback_state_==TlsCallbackState::pending) {
            tls_callback_state_=TlsCallbackState::attaching;
            run_module_callbacks(1);
            if(!exited_)run_tls_callbacks(1);
            if(!exited_)tls_callback_state_=TlsCallbackState::attached;
        }
        for(auto& [h,w]:workers_) {
            if(!w->running && !w->finished) {
                w->running=true;
                auto* spawned=w.get();
                spawned->host_thread=std::thread([this,h,spawned]{worker_thread_main(h,*spawned);});
            }
        }
        swap_active_slot(0);
    }
    std::optional<U32> previous_pc;
    const U32 quantum=options.worker_quantum?options.worker_quantum:2048u;
    try {
        while(!mt_exited_.load(std::memory_order_acquire) && main_slot_.context.eip!=PROCESS_RETURN) {
            const U32 eip=main_slot_.context.eip;
            if(eip>=0xf0000000u && eip<next_thunk_) {
                if(try_fast_mt_api(main_slot_.context,eip,1u,main_slot_.tls,main_slot_.last_error)) {
                    previous_pc.reset();
                    continue;
                }
                if(!options.no_budget)(void)mt_checkout_budget(1u,eip);
                std::lock_guard lock(api_mutex_);
                if(exited_)break;
                swap_active_slot(0);
                current_worker_=0;
                try {
                    if(!main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded)
                        (void)pump_guest_apartment();
                    if(dispatch_api())previous_pc.reset();
                } catch(...) {
                    swap_active_slot(0);
                    throw;
                }
                swap_active_slot(0);
                continue;
            }
            if(has_guest_hooks_.load(std::memory_order_acquire) && has_guest_hook(eip)) {
                bool handled=false;
                {
                    std::lock_guard lock(api_mutex_);
                    if(exited_)break;
                    swap_active_slot(0);
                    current_worker_=0;
                    try {
                        handled=dispatch_guest_hook();
                    } catch(...) {
                        swap_active_slot(0);
                        throw;
                    }
                    swap_active_slot(0);
                }
                if(handled) {
                    (void)mt_checkout_budget(1u,eip);
                    previous_pc.reset();
                    mt_record_slice(eip,1u,1u);
                    continue;
                }
            }
            std::uint64_t local_budget=options.no_budget?((std::numeric_limits<std::uint64_t>::max)()/4u):mt_checkout_budget(std::max<U32>(quantum,4u*1024u*1024u),eip);
            PageSliceRun slice{};
            slice.limit=guest_hook_on_page(eip)?1u:unsigned(std::min<std::uint64_t>(local_budget,options.play_mode?std::max<U32>(quantum,65536u):quantum));
            slice.allow_cross_page=!has_guest_hooks_.load(std::memory_order_relaxed) && pending_first_hits_.empty();
            bool translated=true;
            try {
                if(slice_step_) {
                    slice.first_instruction_prepaid=false;
                    slice_step_(main_slot_.context,memory,local_budget,slice);
                    translated=slice.completed!=0;
                } else {
                    const U32 before=main_slot_.context.eip;
                    tick(local_budget,before);
                    translated=step_(main_slot_.context,memory,local_budget);
                    if(translated){slice.completed=1;slice.last_pc=before;}
                    else ++local_budget;
                }
            } catch(const GuestFault& fault) {
                if(!options.no_budget)mt_return_budget(local_budget);
                if(slice.completed) {
                    previous_pc=slice.last_pc;
                    mt_record_slice(slice.last_pc,1u,slice.completed);
                }
                if(options.fallback_interpreter && fault.kind==FaultKind::unsupported &&
                   std::string_view(fault.what()).find("cannot translate")!=std::string_view::npos) {
                    std::uint64_t fb_budget=0;
                    const bool ok=try_fallback_interpret(main_slot_.context,main_slot_.context.eip,fb_budget,true);
                    if(ok) {
                        previous_pc=fault.address;
                        mt_record_slice(fault.address,1u,1u);
                        continue;
                    }
                }
                std::lock_guard lock(api_mutex_);
                swap_active_slot(0);
                current_worker_=0;
                const auto fault_pc=slice.completed?cpu.eip:eip;
                auto& thread=main_thread_settings_;
                const auto guard=thread.stack_guard,sp=cpu.r[ESP];
                const auto access=fault.memory_access;
                const bool stack_ovf=fault.kind==FaultKind::memory && guard && !thread.stack_guard_consumed &&
                    !state().callback_depth && !thread.seh_dispatch_active && cpu.fs_valid &&
                    (access&(Memory::Read|Memory::Write)) && !(access&Memory::Execute) &&
                    fault.address>=guard && fault.address-guard<Memory::PAGE &&
                    sp>=guard && sp-guard<2*Memory::PAGE;
                if(stack_ovf) {
                    try {
                        const auto emergency=guard-U32(stack_emergency-Memory::PAGE);
                        memory.protect(emergency,stack_emergency,Memory::Read|Memory::Write);
                        memory.store(cpu.fs_base+8,emergency,32);
                        thread.stack_guard_consumed=true;
                        cpu.eip=fault_pc;
                        dispatch_guest_stack_overflow(*this,fault);
                        previous_pc.reset();
                    } catch(...) {
                        swap_active_slot(0);
                        throw;
                    }
                    swap_active_slot(0);
                    continue;
                }
                auto recorded=fault;
                record_fault(recorded);
                swap_active_slot(0);
                throw recorded;
            }
            if(!options.no_budget)mt_return_budget(local_budget);
            if(slice.completed) {
                previous_pc=slice.last_pc;
                mt_record_slice(slice.last_pc,1u,slice.completed);
            }
            if(!translated) {
                if(options.fallback_interpreter) {
                    auto fb_budget=mt_checkout_budget(1u,eip);
                    const bool ok=try_fallback_interpret(main_slot_.context,eip,fb_budget);
                    mt_return_budget(fb_budget);
                    if(ok) {
                        previous_pc=eip;
                        mt_record_slice(eip,1u,1u);
                        continue;
                    }
                }
                std::lock_guard lock(api_mutex_);
                swap_active_slot(0);
                current_worker_=0;
                GuestFault fault(FaultKind::untranslated,eip,"untranslated instruction target");
                fault.previous_guest_pc=previous_pc;
                record_fault(fault);
                swap_active_slot(0);
                throw fault;
            }
        }
        {
            std::lock_guard lock(api_mutex_);
            swap_active_slot(0);
            current_worker_=0;
            if(!exited_)exit(cpu.r[EAX]);
        }
    } catch(...) {
        stop_and_join_workers();
        throw;
    }
    stop_and_join_workers();
    if(mt_exception_)std::rethrow_exception(mt_exception_);
    return exit_code_;
}

U32 Process::run() {
    if(!loaded_)throw std::runtime_error("no loaded image");
    if(tls_callback_state_==TlsCallbackState::attaching || tls_callback_state_==TlsCallbackState::detaching)
        throw std::runtime_error("cannot resume an interrupted TLS callback sequence");
    if(options.multithreaded)return run_multithreaded();
    if(tls_callback_state_==TlsCallbackState::pending) {
        tls_callback_state_=TlsCallbackState::attaching;
        run_module_callbacks(1);
        if(!exited_)run_tls_callbacks(1); // DLL_PROCESS_ATTACH
        if(!exited_)tls_callback_state_=TlsCallbackState::attached;
    }
    std::optional<U32> previous_pc;
    constexpr U32 parked_poll_interval=64;
    const U32 quantum=options.worker_quantum?options.worker_quantum:1u;
    bool workers_may_be_runnable=true;
    while(!exited_ && cpu.eip!=PROCESS_RETURN) {
        if(!main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded && pump_guest_apartment()) continue;
        for(U32 step_i=0;step_i<quantum && !exited_ && cpu.eip!=PROCESS_RETURN;) {
            if(step_i && !main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded)break;
            tick(budget,cpu.eip);
            if(cpu.eip>=0xf0000000u && cpu.eip<next_thunk_) {
                if(dispatch_api()){previous_pc.reset();workers_may_be_runnable=true;break;}
            } else if(has_guest_hooks_.load(std::memory_order_relaxed) && dispatch_guest_hook()) {
                previous_pc.reset();
                ++executed_instructions;
                ++step_i;
                continue;
            } else if((executed_instructions&511u)==0 && has_pending_io()) {
                poll_async_io();
                if(exited_)break;
            }
            const bool com_pending=!main_thread_settings_.com_calls.empty() && !main_thread_settings_.com_apartment_threaded;
            const U32 slice_budget=com_pending?1u:(live_workers_?(quantum-step_i):256u);
            step_i+=step_guest(previous_pc,"untranslated instruction target",{},true,slice_budget);
        }
        if(live_workers_ && !exited_) {
            if(workers_may_be_runnable || ++parked_poll_counter_>=parked_poll_interval) {
                parked_poll_counter_=0;
                workers_may_be_runnable=schedule_guest_worker();
            }
        }
    }
    if(!exited_)exit(cpu.r[EAX]);return exit_code_;
}
void Process::set_error(U32 value){last_error=value;if(cpu.fs_valid)memory.store(cpu.fs_base+0x34,value,32);}
U32 Process::reset_guest_stack_guard() {
    auto& thread=*guest_thread_settings(0xfffffffeu);
    const auto guard=thread.stack_guard;
    if(!guard || !cpu.fs_valid || thread.seh_dispatch_active ||
       cpu.r[ESP]<guard+U32(Memory::PAGE) || cpu.r[ESP]>=memory.load(cpu.fs_base+4,32))return 0;
    if(!thread.stack_guard_consumed)return memory.permissions(guard)==0?1u:0u;
    const auto emergency=guard-U32(stack_emergency-Memory::PAGE);
    memory.protect(emergency,stack_emergency,0);
    memory.store(cpu.fs_base+8,guard+U32(Memory::PAGE),32);
    thread.stack_guard_consumed=false;
    return 1;
}
namespace {
U32 choose_guest_allocation(Memory& memory,U32 length,bool laa=false) {
    if(const U32 lo=memory.find_free_region(0x10000000u,0x7efe0000u,length,65536u))return lo;
    if(laa)return memory.find_free_region(0x80000000u,0xef000000u,length,65536u);
    return 0;
}
}

U32 Process::map_external_bytes(std::span<std::uint8_t> bytes) {
    if(bytes.empty() || bytes.size()>512ull*1024*1024)return 0;
    const auto length=page_size(U32(bytes.size()));
    auto guard=memory.lock();
    const auto base=choose_guest_allocation(memory,length,large_address_aware_);
    if(!base)return 0;
    memory.map_external(base,bytes,Memory::Read|Memory::Write);
    return base;
}

U32 Process::virtual_alloc(U32 at,U32 size,U32 allocation,U32 protect) {
    try {
        if(allocation&~0x3000u || !(allocation&0x3000u)){set_error(87);return 0;}
        const auto perm=protection(protect);const bool reserve=(allocation&0x2000u)!=0 || !at;
        const auto alignment=reserve?65536u:4096u;const auto base=at&~(alignment-1);
        const auto expanded=std::uint64_t(size)+(at-base);
        if(!size || expanded>512ull*1024*1024){set_error(87);return 0;}
        const auto length=page_size(U32(expanded));U32 chosen=base;
        if(!at) {
            chosen=choose_guest_allocation(memory,length,large_address_aware_);
            if(!chosen){set_error(8);return 0;}
        }
        if(reserve){memory.reserve(chosen,length,perm);try{if(allocation&0x1000u)memory.commit(chosen,length,perm);state().virtual_reservations.insert(chosen);}catch(...){memory.release(chosen);throw;}}
        else memory.commit(chosen,length,perm);
        return chosen;
    }catch(const std::exception&){set_error(487);return 0;}
}
bool Process::virtual_free(U32 at,U32 size,U32 operation) {
    try {
        if(operation==0x8000 && size==0){if(!state().virtual_reservations.contains(at)){set_error(487);return false;}memory.release(at);state().virtual_reservations.erase(at);return true;}
        if(operation==0x4000){auto region=memory.allocation(at);if(!state().virtual_reservations.contains(region.base)){set_error(487);return false;}if(!size){if(at!=region.base){set_error(87);return false;}memory.decommit(at,region.size);return true;}
            const auto base=at&~4095u;const auto expanded=std::uint64_t(size)+at-base;
            if(expanded>512ull*1024*1024){set_error(87);return false;}memory.decommit(base,page_size(U32(expanded)));return true;}
        set_error(87);return false;
    }catch(const std::exception&){set_error(487);return false;}
}
bool Process::virtual_protect(U32 at,U32 size,U32 protect,U32 old) {
    if(!size){set_error(87);return false;}
    memory.check(old,4,Memory::Write); // caller pointer faults are not allocation errors
    try {const auto base=at&~4095u;const auto expanded=std::uint64_t(size)+at-base;if(expanded>512ull*1024*1024){set_error(87);return false;}
        const auto prior=memory.protect(base,page_size(U32(expanded)),protection(protect));memory.store(old,native_protection(prior),32);return true;
    }catch(const std::exception&){set_error(487);return false;}
}
U32 Process::virtual_query(U32 at,U32 destination,U32 length) {
    // PE32 MEMORY_BASIC_INFORMATION has seven DWORD slots, including all pointers.
    std::array<U32,7> info{};
    if(length<sizeof(info)){set_error(24);return 0;}
    if(at>guest_application_address_max){set_error(87);return 0;}
    const auto base=at&~U32(Memory::PAGE-1);
    const auto range=memory.query(base);
    auto end=std::min(range.end,std::uint64_t(guest_application_address_max)+1);
    const auto& thread=*guest_thread_settings(0xfffffffeu);
    const auto guard=thread.stack_guard;
    const bool guarded=guard && !thread.stack_guard_consumed && range.state==Memory::PageState::committed &&
        range.permissions==0 && base>=guard-stack_emergency && base<=guard && end>guard;
    if(guarded)end=base==guard?std::uint64_t(guard)+Memory::PAGE:guard;
    info[0]=base;
    info[3]=U32(end-base);
    if(range.state==Memory::PageState::free) {
        info[4]=0x10000; // MEM_FREE
        info[5]=1;       // PAGE_NOACCESS
    } else {
        const bool is_image=loaded_ && (range.allocation_base==image_base ||
            std::any_of(modules_.begin(),modules_.end(),[&](const auto& item){
                return item.second.image_size && range.allocation_base==item.second.handle;
            }));
        const bool committed=range.state==Memory::PageState::committed;
        info[1]=range.allocation_base;
        info[2]=is_image?0x80u:native_protection(range.allocation_permissions);
        info[4]=committed?0x1000u:0x2000u;
        info[5]=committed?native_protection(range.permissions):0u;
        if(guarded && base==guard)info[5]=0x104; // PAGE_READWRITE | PAGE_GUARD
        info[6]=is_image?0x1000000u:0x20000u;
    }
    try {
        if(!destination){set_error(998);return 0;}
        memory.copy_in(destination,std::span(reinterpret_cast<const std::uint8_t*>(info.data()),sizeof(info)));
    }catch(const GuestFault&){set_error(998);return 0;}
    return U32(sizeof(info));
}
U32 Process::allocate_bytes(std::size_t size,unsigned permission) {
    if(size>512ull*1024*1024)throw std::runtime_error("oversized host-to-guest copy");
    auto p=virtual_alloc(0,U32(std::max<std::size_t>(size,1)),0x3000,native_protection(permission));
    if(!p)throw std::runtime_error("guest allocation failed (size="+std::to_string(size)+")");
    // Internal API buffers are not public VirtualAlloc reservations.
    state().virtual_reservations.erase(p);return p;
}
std::string Process::read_string(U32 p,std::size_t maximum) {
    std::string result;for(std::size_t n=0;n<maximum;++n){if(std::uint64_t(p)+n>0xffffffffull)throw GuestFault(FaultKind::memory,p,"string wraps");auto c=memory.load(p+U32(n),8);if(!c)return result;result+=char(c);}throw GuestFault(FaultKind::memory,p,"unterminated bounded guest string");
}
std::u16string Process::read_wstring(U32 p,std::size_t maximum) {
    std::u16string result;for(std::size_t n=0;n<maximum;++n){if(std::uint64_t(p)+n*2+2>0x100000000ull)throw GuestFault(FaultKind::memory,p,"wide string wraps");auto c=memory.load(p+U32(n*2),16);if(!c)return result;result+=char16_t(c);}throw GuestFault(FaultKind::memory,p,"unterminated bounded guest wide string");
}
U32 Process::put_string(const std::string& string){auto p=allocate_bytes(string.size()+1);memory.copy_in(p,std::span(reinterpret_cast<const std::uint8_t*>(string.c_str()),string.size()+1));return p;}
U32 Process::put_wstring(const std::u16string& string){auto p=allocate_bytes((string.size()+1)*2);for(std::size_t n=0;n<=string.size();++n)memory.store(p+U32(n*2),n==string.size()?0:U32(string[n]),16);return p;}
void Process::finish_diagnostics() {
    if(!diagnostics_)return;
    diagnostics_->progress(cpu.eip,current_guest_thread_id(),executed_instructions,api_calls,live_workers_);
    diagnostics_->stop();
}

std::string Process::report(const char* instruction_map_sha256) const {
    std::ostringstream out;out<<"{\"schema\":\"win2win.process.v1\",\"input_sha256\":"<<quote(input_sha256);
    if(instruction_map_sha256)out<<",\"instruction_map_sha256\":"<<quote(instruction_map_sha256);
    const auto fallback=fallback_interpreted_instructions_.load(std::memory_order_relaxed);
    out<<",\"exited\":"<<(exited_?"true":"false")<<",\"exit_code\":"<<exit_code_<<",\"eip\":"<<cpu.eip<<",\"esp\":"<<cpu.r[ESP]<<",\"guest_instructions\":"<<executed_instructions
       <<",\"native_instructions\":"<<(executed_instructions-std::min(executed_instructions,fallback))
       <<",\"fallback_interpreted_instructions\":"<<fallback<<",\"api_calls\":"<<api_calls<<",\"budget_left\":"<<budget<<",\"wait_budget_ms\":"<<options.wait_budget_ms<<",\"guest_processor_count\":"<<options.guest_processor_count<<",\"recent_transfers\":[";
    bool first=true;
    for(const auto& transfer:recent_transfers) {
        if(!first)out<<',';
        first=false;
        write_transfer(out,transfer);
    }
    out<<']';
    if(!options.trace_apis.empty()) {
        out<<",\"traced_transfers\":[";
        first=true;
        for(const auto& [sequence,transfer]:traced_transfers_) {
            (void)sequence;
            if(!first)out<<',';
            first=false;
            write_transfer(out,transfer);
        }
        out<<"],\"omitted_traced_transfers\":"<<omitted_traced_transfers_;
    }
    if(!options.indirect_trace_sites.empty()) {
        out<<",\"indirect_site_trace\":{\"sites\":[";
        first=true;
        for(const auto site:options.indirect_trace_sites) {
            if(!first)out<<',';
            first=false;
            out<<site;
        }
        out<<"],\"record_limit\":"<<indirect_site_record_limit
           <<",\"omitted_observations\":"<<omitted_indirect_site_observations_<<",\"rows\":[";
        first=true;
        for(const auto& hit:indirect_site_hits_) {
            if(!first)out<<',';
            first=false;
            out<<"{\"source\":"<<hit.source<<",\"target\":"<<hit.target
               <<",\"kind\":\""<<(hit.kind==LiftedTransfer::indirect_call?"call":"jump")
               <<"\",\"thread_id\":"<<hit.thread<<",\"thread_start\":"<<hit.start<<",\"creator_thread_id\":";
            if(hit.creator)out<<hit.creator;
            else out<<"null";
            out<<",\"native_instructions\":"<<hit.instruction<<'}';
        }
        out<<"]}";
    }
    if(!options.first_hit_addresses.empty()) {
        out<<",\"first_hits\":[";
        first=true;
        for(const auto& event:first_hits_) {
            if(!first)out<<',';
            first=false;
            write_first_hit(out,event);
        }
        out<<"],\"unreached_first_hit_addresses\":[";
        first=true;
        for(const auto address:pending_first_hits_) {
            if(!first)out<<',';
            first=false;
            out<<address;
        }
        out<<']';
    }
    if(hot_step_)out<<",\"hot_blocks\":{\"runs\":"<<hot_block_runs_
                     <<",\"instructions\":"<<hot_block_instructions_<<'}';
    if(diagnostics_)out<<",\"diagnostics\":"<<diagnostics_->snapshot();
    if(const auto& profile=win32_->buffered_input_profile) {
        const auto write_device=[&](const Win32State::BufferedInputCounters& input) {
            out<<"{\"polls\":"<<input.polls<<",\"failed_polls\":"<<input.failed_polls
               <<",\"overflow_polls\":"<<input.overflow_polls<<",\"empty_polls\":"<<input.empty_polls
               <<",\"count_only_polls\":"<<input.count_only_polls
               <<",\"peek_events\":"<<input.peek_events<<",\"delivered_events\":"<<input.delivered_events
               <<",\"button_down\":"<<input.button_down<<",\"button_up\":"<<input.button_up
               <<",\"transition_batches\":"<<input.transition_batches<<",\"recent_transitions\":[";
            const auto retained=std::min<std::uint64_t>(input.transition_batches,input.transitions.size());
            const auto begin=input.transition_batches-retained;
            for(auto i=begin;i<input.transition_batches;++i) {
                if(i!=begin)out<<',';
                const auto& event=input.transitions[i%input.transitions.size()];
                out<<"{\"elapsed_ms\":"<<event.elapsed_ms<<",\"down\":"<<event.down<<",\"up\":"<<event.up<<'}';
            }
            out<<"],\"timeline_samples\":"<<input.read_samples+input.lifecycle_samples<<",\"timeline\":[";
            std::vector<const Win32State::BufferedInputCounters::Sample*> timeline;
            const auto append=[&](const auto& ring,std::uint64_t count) {
                const auto retained=std::min<std::uint64_t>(count,ring.size());
                for(auto i=count-retained;i<count;++i)timeline.push_back(&ring[i%ring.size()]);
            };
            append(input.reads,input.read_samples);
            append(input.lifecycle,input.lifecycle_samples);
            std::sort(timeline.begin(),timeline.end(),[](const auto* left,const auto* right) {
                return left->sequence<right->sequence;
            });
            for(const auto* row:timeline) {
                if(row!=timeline.front())out<<',';
                const auto& sample=*row;
                using Operation=Win32State::BufferedInputCounters::Operation;
                const char* operation=sample.operation==Operation::cooperative?"set_cooperative_level":
                    sample.operation==Operation::acquire?"acquire":
                    sample.operation==Operation::unacquire?"unacquire":"get_device_data";
                out<<"{\"elapsed_ms\":"<<sample.elapsed_ms<<",\"operation\":"<<quote(operation)
                   <<",\"device\":"<<sample.device<<",\"guest_window\":"<<sample.window
                   <<",\"hresult\":"<<sample.result
                   <<",\"foreground_present\":"<<(sample.foreground_present?"true":"false")
                   <<",\"foreground_process\":"<<(sample.foreground_process?"true":"false")
                   <<",\"foreground_window\":"<<(sample.foreground_window?"true":"false")
                   <<",\"focus_known\":"<<(sample.focus_known?"true":"false")
                   <<",\"focused_window\":"<<(sample.focused_window?"true":"false");
                if(sample.operation==Operation::cooperative)
                    out<<",\"guest_flags\":"<<sample.requested<<",\"host_flags\":"<<sample.flags;
                if(sample.operation==Operation::read)
                    out<<",\"flags\":"<<sample.flags<<",\"record_bytes\":"<<sample.width
                       <<",\"has_output\":"<<(sample.has_output?"true":"false")
                       <<",\"requested\":"<<sample.requested<<",\"returned\":"<<sample.returned
                       <<",\"copied\":"<<sample.copied;
                out<<'}';
            }
            out<<"]}";
        };
        out<<",\"buffered_input\":{\"started_unix_ms\":"<<profile->started_unix_ms<<",\"keyboard\":";
        write_device(profile->keyboard);
        out<<",\"mouse\":";
        write_device(profile->mouse);
        out<<'}';
    }
    out << ",\"api_dispatch_totals\":[";
    first = true;
    for (const auto& [address, api] : apis_) {
        (void)address;
        if (api.attempted == 0) continue;
        if (!first) out << ',';
        first = false;
        out << "{\"dll\":" << quote(api.dll) << ",\"symbol\":" << quote(api.name)
            << ",\"attempted\":" << api.attempted << ",\"completed\":" << api.completed << '}';
    }
    out << "],\"lifted_iat_transfers\":[";
    first=true;
    for(const auto& [slot,binding]:lifted_iat_evidence_) {
        if(!binding.calls && !binding.jumps)continue;
        if(!first)out<<',';
        first=false;
        out<<"{\"importer\":"<<(binding.importer.empty()?"null":quote(binding.importer))
           <<",\"dll\":"<<quote(binding.dll)<<",\"symbol\":"<<quote(binding.symbol)
           <<",\"iat\":"<<slot<<",\"target\":"<<binding.target
           <<",\"delay\":"<<(binding.delay?"true":"false")
           <<",\"reached\":"<<binding.calls+binding.jumps
           <<",\"calls\":"<<binding.calls<<",\"jumps\":"<<binding.jumps
           <<",\"returned\":"<<binding.returns<<'}';
    }
    out<<"],\"unattributed_lifted_entries\":[";
    first=true;
    for(const auto& [target,count]:unattributed_lifted_entries_) {
        if(!first)out<<',';
        first=false;
        out<<"{\"target\":"<<target<<",\"count\":"<<count<<",\"candidate_iats\":[";
        bool first_slot=true;
        for(const auto& [slot,binding]:lifted_iat_evidence_) {
            if(binding.target!=target)continue;
            if(!first_slot)out<<',';
            first_slot=false;
            out<<slot;
        }
        out<<"]}";
    }
    out<<"],\"omitted_lifted_return_tracking\":"<<omitted_lifted_return_tracking_;
    out << ",\"dynamic_lookups\":[";
    first = true;
    for (const auto& [key, count] : dynamic_lookups_) {
        const auto& [dll, symbol, lookup, result] = key;
        if (!first) out << ',';
        first = false;
        const auto status = result == LookupResult::resolved ? "resolved"
            : result == LookupResult::missing_bridge ? "missing-bridge" : "host-unavailable";
        out << "{\"dll\":" << quote(dll) << ",\"symbol\":" << quote(symbol)
            << ",\"resolver\":" << quote(lookup == ExportLookup::win32 ? "GetProcAddress" : "wglGetProcAddress")
            << ",\"status\":" << quote(status) << ",\"count\":" << count << '}';
    }
    out << "],\"omitted_dynamic_lookups\":" << omitted_dynamic_lookups_
        << ",\"gui\":" << (gui_?gui_->report():"null")
        << ",\"directdraw\":" << (directdraw_?directdraw_->report():"null")
        << ",\"direct3d9\":" << (direct3d9_?direct3d9_->report():"null") << '}';
    return out.str();
}
namespace {
std::string guest_symbol_at(const std::filesystem::path& path,const char* image_hash,
                            const char* map_hash,U32 address) {
    if(path.empty() || !image_hash || !map_hash)return "null";
    try {
        std::ifstream input(path);
        std::string line;
        if(!std::getline(input,line) ||
           line!=std::string("win2win.guest-symbols.v1\t")+image_hash+'\t'+map_hash)return "null";
        if(!std::getline(input,line))return "null";
        const auto prefix=hex(address)+'\t';
        while(std::getline(input,line)) {
            if(!line.starts_with(prefix))continue;
            std::istringstream row(line.substr(prefix.size()));
            std::string entry,symbol,source,line_number;
            if(!std::getline(row,entry,'\t') || !std::getline(row,symbol,'\t') ||
               !std::getline(row,source,'\t') || !std::getline(row,line_number))return "null";
            unsigned number{};
            const auto parsed=std::from_chars(line_number.data(),line_number.data()+line_number.size(),number);
            if(parsed.ec!=std::errc{} || parsed.ptr!=line_number.data()+line_number.size())return "null";
            return "{\"guest_function_entry\":"+(entry.empty()?std::string("null"):quote(entry))+
                ",\"host_symbol\":"+quote(symbol)+",\"source\":"+quote(source)+",\"line\":"+std::to_string(number)+'}';
        }
    } catch(const std::exception&) {}
    return "null";
}

#if defined(_WIN32) && defined(_MSC_VER)
struct NativeRunnerFault {
    DWORD code{};
    std::uintptr_t host_pc{},host_address{};
};
int capture_runner_fault(EXCEPTION_POINTERS* exception,NativeRunnerFault* fault) noexcept {
    const auto& record=*exception->ExceptionRecord;
    switch(record.ExceptionCode) {
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
        fault->code=record.ExceptionCode;
        fault->host_pc=reinterpret_cast<std::uintptr_t>(record.ExceptionAddress);
        if(record.ExceptionCode==EXCEPTION_ACCESS_VIOLATION && record.NumberParameters>=2)
            fault->host_address=record.ExceptionInformation[1];
        return EXCEPTION_EXECUTE_HANDLER;
    default:
        return EXCEPTION_CONTINUE_SEARCH;
    }
}
// This wrapper owns no C++ objects. C++ GuestFault exceptions keep their
// ordinary path through the runtime and are not matched by the SEH filter.
U32 run_with_native_fault_capture(Process* process,NativeRunnerFault* fault) {
    __try { return process->run(); }
    __except(capture_runner_fault(GetExceptionInformation(),fault)) { return 0; }
}
#endif
}
int run_program(int argc,char** argv,StepFunction step,const char* expected_sha256,
                const char* instruction_map_sha256,std::span<const ModuleExpectation> expected_modules,
                HotBlockFunction hot_step,std::span<const U32> hot_entries,PageSliceFunction slice_step) {
    constexpr U32 fast_fail_status=0xc0000409u;
    std::unique_ptr<Process> process;std::string report_path;
    std::vector<std::filesystem::path> input_paths;
    if(argc>1)input_paths.emplace_back(argv[1]);
    std::vector<std::filesystem::path> protected_paths=input_paths;
    for(int n=2;n+1<argc;++n)
        if(std::string_view(argv[n])=="--module" || std::string_view(argv[n])=="--guest-symbols")protected_paths.emplace_back(argv[n+1]);
    const auto report_aliases_input=[&] {
        const auto output=std::filesystem::weakly_canonical(report_path);
        return std::any_of(protected_paths.begin(),protected_paths.end(),[&](const auto& path){
            const auto input=std::filesystem::weakly_canonical(path);
            return input==output || (std::filesystem::exists(input) && std::filesystem::exists(output) &&
                                     std::filesystem::equivalent(input,output));
        });
    };
    std::filesystem::path guest_symbols_path;
    bool running=false;
    const auto fail=[&](const std::exception& error,const GuestFault* fault) {
        // Even failures during option parsing must never turn the diagnostic
        // path into permission to overwrite the input (including hard links).

        try{if(!report_path.empty() && report_aliases_input())report_path.clear();}
        catch(...){report_path.clear();}
        if(process)process->finish_diagnostics();
        auto report=std::string("{\"error\":")+quote(error.what())+",\"process\":"+(process?process->report(instruction_map_sha256):"null");
        if(fault) {
            const char* phase=!running?"load":fault->callback_depth?"callback":
                fault->active_api.empty()?"execution":"api-dispatch";
            report+=",\"fault\":{\"schema\":\"win2win.guest-fault.v1\",\"kind\":"+quote(fault_name(fault->kind))+",\"address\":"+std::to_string(fault->address)+",\"phase\":"+quote(phase);
            if(running) {
                report+=",\"guest_pc\":"+std::to_string(fault->thread_id?fault->guest_pc:process->cpu.eip);
                report+=",\"thread_id\":"+std::to_string(fault->thread_id?fault->thread_id:process->current_guest_thread_id());
            }
            if(fault->previous_guest_pc)report+=",\"previous_guest_pc\":"+std::to_string(*fault->previous_guest_pc);
            if(fault->callback_entry)report+=",\"callback_entry\":"+std::to_string(*fault->callback_entry);
            if(fault->callback_depth)report+=",\"callback_depth\":"+std::to_string(fault->callback_depth);
            if(!fault->active_api.empty())report+=",\"active_api\":"+quote(fault->active_api);
            if(fault->transfer_sequence)report+=",\"transfer_sequence\":"+std::to_string(fault->transfer_sequence);
            if(running && process->options.crash_context) {
                const auto pc=fault->thread_id?fault->guest_pc:process->cpu.eip;
                report+=",\"guest_symbol\":"+guest_symbol_at(guest_symbols_path,expected_sha256,instruction_map_sha256,pc);
                report+=",\"guest_stack\":{\"method\":\"x86 EBP chain\",\"return_addresses\":[";
                for(unsigned index=0;index<fault->guest_frame_count;++index) {
                    if(index)report+=',';
                    report+=std::to_string(fault->guest_return_addresses[index]);
                }
                report+="]}";
            }
            report+='}';
        }
        report+="}\n";
        try{if(!report_path.empty())write_file(report_path,report);}catch(const std::exception& report_error){std::cerr<<report_error.what()<<'\n';}
        std::cerr<<report;
        return fault && fault->kind==FaultKind::fast_fail?std::bit_cast<int>(fast_fail_status):2;
    };
    try {
        if(argc<2)throw std::runtime_error("usage: recompiled_program original.exe [--module helper.dll] [--root data-directory] [--profile-root profile-directory] [--capture-present-dir directory] [--capture-present-every N] [--present-timing csv-file] [--profile-input] [--crash-context] [--guest-symbols map.tsv] [--worker-quantum N] [--budget N] [--wait-budget-ms N] [--guest-processor-count N] [--report report.json] [--trace-api symbol] [--first-hit ADDRESS] [--trace-indirect-site ADDRESS] [--progress-every N] [--diagnostics-ms N] [--run-hot-blocks] [--allow-write] [--allow-registry-write] [--guest-child child.exe compiled-runner.exe]");
        ProcessOptions options;options.image_name=std::filesystem::path(argv[1]).filename().string();options.command_line='"'+std::filesystem::path(argv[1]).filename().string()+'"';
        if(const char* fb=std::getenv("WIN2WIN_FALLBACK_INTERPRETER"); fb && fb[0]=='1' && fb[1]=='\0')
            options.fallback_interpreter=true;
        std::filesystem::path diff_spec_path, diff_out_path;
        bool full_exit_code=false,quiet_report=false,profile_input=false;
        for(int n=2;n<argc;++n){const std::string arg=argv[n];if(arg=="--allow-write"){options.allow_file_write=true;continue;}
            if(arg=="--allow-registry-write"){options.allow_registry_write=true;continue;}
            if(arg=="--full-exit-code"){full_exit_code=true;continue;}
            if(arg=="--quiet-report"){quiet_report=true;continue;}
            if(arg=="--profile-input"){profile_input=true;continue;}
            if(arg=="--crash-context"){options.crash_context=true;continue;}
            if(arg=="--run-hot-blocks"){
                if(!hot_step || hot_entries.empty())throw std::runtime_error("runner has no generated hot blocks");
                options.run_hot_blocks=true;continue;
            }
            if(arg=="--multithreaded"){options.multithreaded=true;continue;}
            if(arg=="--fallback-interpreter"){options.fallback_interpreter=true;continue;}
            if(arg=="--offline"){
                options.offline=true;
#ifdef _WIN32
                _putenv_s("WIN2WIN_OFFLINE","1");
#else
                setenv("WIN2WIN_OFFLINE","1",1);
#endif
                continue;
            }
            if(arg=="--fast-bink"){options.fast_bink=true;continue;}
            if(arg=="--fast-zlib"){options.fast_zlib=true;continue;}
            if(arg=="--snapshot-only"){options.snapshot_only=true;continue;}
            if(arg=="--play" || arg=="--no-trace"){options.play_mode=true;continue;}
            if(arg=="--no-budget"){options.no_budget=true;options.instruction_budget=(std::numeric_limits<std::uint64_t>::max)()/4u;continue;}
            if(arg=="--diff-function") {
                if(n+2>=argc)throw std::runtime_error("--diff-function requires <spec.txt> <out.json>");
                diff_spec_path=argv[++n];
                diff_out_path=argv[++n];
                continue;
            }
            if(n+1>=argc)throw std::runtime_error("missing option value");const std::string value=argv[++n];
            if(arg=="--guest-symbols"){guest_symbols_path=value;options.crash_context=true;}
            else if(arg=="--root")options.data_root=value;else if(arg=="--profile-root")options.profile_root=value;else if(arg=="--capture-present-dir")options.capture_present_dir=value;else if(arg=="--present-timing")options.present_timing_path=value;else if(arg=="--log-missed-seeds")options.missed_seeds_log=value;else if(arg=="--report")report_path=value;else if(arg=="--command-line")options.command_line=value;else if(arg=="--save-snapshot")options.save_snapshot_path=value;else if(arg=="--load-snapshot")options.load_snapshot_path=value;else if(arg=="--snapshot-before-api")options.snapshot_before_api=value;
            else if(arg=="--hotspot") {
                const auto eq=value.find('=');
                if(eq==std::string::npos || eq==0 || eq+1>=value.size())
                    throw std::runtime_error("invalid --hotspot; expected name=0xVA");
                const std::string hname=value.substr(0,eq);
                const std::string hva=value.substr(eq+1);
                const bool hex=hva.starts_with("0x") || hva.starts_with("0X");
                U32 addr{};
                const auto parsed=std::from_chars(hva.data()+(hex?2:0),hva.data()+hva.size(),addr,hex?16:10);
                if(parsed.ec!=std::errc{} || parsed.ptr!=hva.data()+hva.size() || !addr)
                    throw std::runtime_error("invalid --hotspot address: "+hva);
                options.hotspot_overrides[hname]=addr;
            }
            else if(arg=="--capture-present-every") {
                const auto end=value.data()+value.size();
                const auto parsed=std::from_chars(value.data(),end,options.capture_present_every);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || !options.capture_present_every)
                    throw std::runtime_error("invalid capture-present-every interval");
            }
            else if(arg=="--worker-quantum") {
                const auto end=value.data()+value.size();
                const auto parsed=std::from_chars(value.data(),end,options.worker_quantum);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || !options.worker_quantum || options.worker_quantum>4096)
                    throw std::runtime_error("invalid worker quantum; expected 1 to 4096");
            }
            else if(arg=="--module")input_paths.emplace_back(value);
            else if(arg=="--trace-api")options.trace_apis.insert(value);
            else if(arg=="--first-hit" || arg=="--trace-indirect-site") {
                const bool hex=value.starts_with("0x") || value.starts_with("0X");
                const auto start=value.data()+(hex?2:0);
                const auto end=value.data()+value.size();
                U32 address{};
                const auto parsed=std::from_chars(start,end,address,hex?16:10);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || !address)
                    throw std::runtime_error("invalid "+arg.substr(2)+" address");
                auto& sites=arg=="--first-hit"?options.first_hit_addresses:options.indirect_trace_sites;
                sites.insert(address);
                if(sites.size()>4096)
                    throw std::runtime_error("too many "+arg.substr(2)+" addresses (maximum 4096)");
            }
            else if(arg=="--diagnostics-ms") {
                const auto end=value.data()+value.size();
                const auto parsed=std::from_chars(value.data(),end,options.diagnostics_ms);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || options.diagnostics_ms<10 || options.diagnostics_ms>60000)
                    throw std::runtime_error("invalid diagnostics interval; expected 10 to 60000 milliseconds");
            }
            else if(arg=="--progress-every") {
                const auto end=value.data()+value.size();
                const auto parsed=std::from_chars(value.data(),end,options.progress_every);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || !options.progress_every)
                    throw std::runtime_error("invalid progress interval");
            }
            else if(arg=="--guest-child") {
                if(n+1>=argc || std::filesystem::path(value).has_root_path() || options.guest_child_runners.size()>=16)
                    throw std::runtime_error("expected a relative guest child image and an authorized compiled runner");
                if(!options.guest_child_runners.emplace(value,argv[++n]).second)
                    throw std::runtime_error("duplicate guest child image");
            }
            else if(arg=="--guest-command-processor") {
                if(n+1>=argc || std::filesystem::path(value).has_root_path() || options.guest_command_processor)
                    throw std::runtime_error("expected one relative guest command processor and its authorized compiled runner");
                options.guest_command_processor.emplace(value,argv[++n]);
            }
            else if(arg=="--budget"){std::size_t used{};options.instruction_budget=std::stoull(value,&used);if(used!=value.size() || value.empty() || value[0]=='-')throw std::runtime_error("invalid budget");}
            else if(arg=="--guest-processor-count") {
                const auto end=value.data()+value.size();
                const auto parsed=std::from_chars(value.data(),end,options.guest_processor_count);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || !options.guest_processor_count || options.guest_processor_count>32)
                    throw std::runtime_error("invalid guest processor count; expected 1 to 32");
            }
            else if(arg=="--wait-budget-ms") {
                const auto end=value.data()+value.size();
                const auto parsed=std::from_chars(value.data(),end,options.wait_budget_ms);
                if(parsed.ec!=std::errc{} || parsed.ptr!=end || !options.wait_budget_ms ||
                   options.wait_budget_ms==std::numeric_limits<U32>::max())
                    throw std::runtime_error("invalid wait budget; expected 1 to 4294967294 milliseconds");
            }
            else throw std::runtime_error("unknown runtime option: "+arg);
        }
        if(!report_path.empty() && report_aliases_input()) {
            report_path.clear();
            throw std::runtime_error("report must not overwrite an input PE");
        }
        const auto image=Image::load(argv[1]);
        if(sha256(image.bytes)!=expected_sha256)
            throw std::runtime_error("input SHA-256 does not match statically translated image");
        if(input_paths.size()-1!=expected_modules.size())
            throw std::runtime_error("supply one --module path per statically translated DLL");
        std::map<std::string,std::filesystem::path> supplied;
        for(std::size_t i=1;i<input_paths.size();++i) {
            const auto name=pe_module_name(input_paths[i]);
            if(!supplied.emplace(name,input_paths[i]).second)
                throw std::runtime_error("duplicate supplied module "+name);
        }
        std::vector<LiftedImage> modules;
        for(const auto& expected:expected_modules) {
            const auto found=supplied.find(expected.name);
            if(found==supplied.end())throw std::runtime_error("missing translated module "+std::string(expected.name));
            auto module=Image::load(found->second);
            const auto digest=sha256(module.bytes);
            if(digest!=expected.sha256)
                throw std::runtime_error("module SHA-256 does not match statically translated DLL: "+std::string(expected.name));
            modules.push_back({expected.name,digest,std::move(module).rebase(expected.base)});
        }
        process=std::make_unique<Process>(step,options,hot_step,hot_entries,slice_step);
        if(profile_input)process->state().buffered_input_profile.emplace();
        process->load(image,modules);
        if(!options.load_snapshot_path.empty())process->load_snapshot(options.load_snapshot_path);
        if(!diff_spec_path.empty()) {
            const auto parse_hex_bytes=[](const std::string& hex_str)->std::vector<std::uint8_t> {
                if(hex_str.size()&1u)throw std::runtime_error("odd hex string in diff spec");
                std::vector<std::uint8_t> out(hex_str.size()/2);
                const auto nibble=[](char c)->std::uint8_t {
                    if(c>='0' && c<='9')return std::uint8_t(c-'0');
                    if(c>='a' && c<='f')return std::uint8_t(c-'a'+10);
                    if(c>='A' && c<='F')return std::uint8_t(c-'A'+10);
                    throw std::runtime_error("invalid hex character in diff spec");
                };
                for(std::size_t i=0;i<out.size();++i)
                    out[i]=std::uint8_t((nibble(hex_str[i*2])<<4)|nibble(hex_str[i*2+1]));
                return out;
            };
            const auto to_hex=[](std::span<const std::uint8_t> bytes)->std::string {
                constexpr char d[]="0123456789abcdef";
                std::string s;s.reserve(bytes.size()*2);
                for(auto b:bytes){s.push_back(d[b>>4]);s.push_back(d[b&15]);}
                return s;
            };
            struct DiffCase {
                U32 entry{}, sentinel{0xdeadf00du}, flags{0x202u}, mxcsr{0x1f80u};
                std::uint64_t budget{100000};
                std::array<U32,8> regs{};
                std::array<std::array<std::uint8_t,16>,8> xmm{};
                std::vector<std::pair<U32,std::vector<std::uint8_t>>> mem;
                std::vector<std::pair<U32,U32>> dumps;
                struct Stub {
                    U32 address, result;
                    unsigned pop_words;
                    std::optional<unsigned> capture_words;
                };
                std::vector<Stub> stubs;
                bool active{};
            };
            std::ifstream in(diff_spec_path);
            if(!in)throw std::runtime_error("cannot open diff spec: "+diff_spec_path.string());
            std::vector<DiffCase> cases;
            DiffCase cur;
            std::string line;
            while(std::getline(in,line)) {
                if(!line.empty() && line.back()=='\r')line.pop_back();
                if(line.empty() || line[0]=='#')continue;
                if(line=="---"){if(cur.active){cases.push_back(std::move(cur));cur=DiffCase{};}continue;}
                std::istringstream ls(line);
                std::string key;ls>>key;
                cur.active=true;
                if(key=="entry"){std::string v;ls>>v;cur.entry=U32(std::stoull(v,nullptr,0));}
                else if(key=="sentinel"){std::string v;ls>>v;cur.sentinel=U32(std::stoull(v,nullptr,0));}
                else if(key=="budget"){ls>>cur.budget;}
                else if(key=="regs") {
                    for(unsigned i=0;i<8;++i){std::string v;ls>>v;cur.regs[i]=U32(std::stoull(v,nullptr,0));}
                    std::string fl,mx;ls>>fl>>mx;
                    cur.flags=U32(std::stoull(fl,nullptr,0));
                    cur.mxcsr=U32(std::stoull(mx,nullptr,0));
                } else if(key.size()==4 && key.starts_with("xmm") && key[3]>='0' && key[3]<='7') {
                    std::string hx;ls>>hx;
                    auto bytes=parse_hex_bytes(hx);
                    if(bytes.size()!=16)throw std::runtime_error("xmm value must be 16 bytes");
                    std::copy_n(bytes.data(),16,cur.xmm[unsigned(key[3]-'0')].data());
                } else if(key=="mem") {
                    std::string addr_s,hx;ls>>addr_s>>hx;
                    cur.mem.emplace_back(U32(std::stoull(addr_s,nullptr,0)),parse_hex_bytes(hx));
                } else if(key=="dump") {
                    std::string addr_s;U32 len{};ls>>addr_s>>len;
                    cur.dumps.emplace_back(U32(std::stoull(addr_s,nullptr,0)),len);
                } else if(key=="stub") {
                    std::string address,result,words,trailing;
                    unsigned pop_words{};
                    if(!(ls>>address>>result>>pop_words) || pop_words>64)
                        throw std::runtime_error("stub requires an address, return value and at most 64 popped words");
                    std::optional<unsigned> capture_words;
                    if(ls>>words) {
                        std::size_t consumed{};
                        const auto count=std::stoul(words,&consumed,10);
                        if(consumed!=words.size() || count>64 || ls>>trailing)
                            throw std::runtime_error("stub trace requires a stack word count from 0 to 64");
                        capture_words=unsigned(count);
                    }
                    cur.stubs.push_back({U32(std::stoull(address,nullptr,0)),U32(std::stoull(result,nullptr,0)),
                                         pop_words,capture_words});
                }
            }
            if(cur.active)cases.push_back(std::move(cur));
            process->memory.set_single_threaded(true);
            // Snapshot writable PE image sections once so each case starts with clean .data/.bss.
            struct SectionSnapshot { U32 va; std::vector<std::uint8_t> bytes; };
            std::vector<SectionSnapshot> writable_snapshots;
            const auto snapshot_writable=[&](const Image& mod) {
                for(const auto& sec:mod.sections) {
                    if(!(sec.characteristics&0x80000000u) || !sec.span())continue;
                    const U32 va=mod.base+sec.rva;
                    const std::size_t len=std::size_t(sec.span());
                    std::vector<std::uint8_t> buf(len);
                    process->memory.copy_out(va,buf);
                    writable_snapshots.push_back({va,std::move(buf)});
                }
            };
            snapshot_writable(image);
            for(const auto& mod:modules)snapshot_writable(mod.image);
            std::ostringstream out;
            out<<"{\"schema\":\"win2win.diff-results.v1\",\"cases\":[";
            for(std::size_t ci=0;ci<cases.size();++ci) {
                if(ci) {
                    out<<',';
                    for(const auto& snap:writable_snapshots)
                        process->memory.copy_in(snap.va,snap.bytes);
                }
                const auto& dc=cases[ci];
                for(const auto& [addr,bytes]:dc.mem) {
                    if(bytes.empty())continue;
                    const U32 start_page=addr&~4095u;
                    const U32 end_page=U32(((std::uint64_t(addr)+bytes.size()+4095ull)&~4095ull));
                    for(U32 p=start_page;p<end_page;p+=4096u) {
                        if(process->memory.available(p,4096u))
                            process->memory.map(p,4096u,Memory::Read|Memory::Write);
                    }
                    process->memory.copy_in(addr,bytes);
                }
                process->cpu.r=dc.regs;
                process->cpu.eip=dc.entry;
                process->cpu.flags=dc.flags;
                process->cpu.defined_flags=STATUS_FLAGS;
                process->cpu.fp=FpState{};
                process->cpu.fp.put32(24,dc.mxcsr);
                for(unsigned i=0;i<8;++i)
                    std::copy_n(dc.xmm[i].data(),16,process->cpu.fp.bytes.data()+160+i*16);
                struct StubCall {
                    U32 target, return_address, esp, ecx, edx;
                    std::vector<U32> args;
                };
                std::vector<StubCall> stub_calls;
                for(const auto& stub:dc.stubs) {
                    process->register_guest_hook(stub.address,[stub,&stub_calls](Process& proc)->bool {
                        if(stub.capture_words) {
                            const U32 sp=proc.cpu.r[ESP];
                            StubCall call{stub.address,proc.memory.load(sp,32),sp,
                                          proc.cpu.r[ECX],proc.cpu.r[EDX],{}};
                            for(unsigned i=0;i<*stub.capture_words;++i)
                                call.args.push_back(proc.memory.load(sp+4u+4u*i,32));
                            stub_calls.push_back(std::move(call));
                        }
                        proc.return_from_guest_hook(stub.result,stub.pop_words);
                        return true;
                    });
                }
                std::uint64_t rem=dc.budget, executed=0;
                bool ok=true;
                std::string err, fkind;
                U32 faddr=0, access=0;
                try {
                    while(process->cpu.eip!=dc.sentinel) {
                        if(!rem)throw GuestFault(FaultKind::budget,process->cpu.eip,"diff budget exhausted");
                        if(process->has_guest_hook(process->cpu.eip) && process->dispatch_guest_hook()) {
                            --rem;
                            ++executed;
                            continue;
                        }
                        if(slice_step) {
                            PageSliceRun slice{};
                            slice.limit=process->guest_hook_on_page(process->cpu.eip)?1u:unsigned(std::min<std::uint64_t>(rem,256u));
                            slice.allow_cross_page=dc.stubs.empty();
                            // Instruction 0 of a slice does not decrement `rem` inside slice_step;
                            // instructions 1..limit-1 decrement `rem` once each (total == slice.completed).
                            --rem;
                            try {
                                slice_step(process->cpu,process->memory,rem,slice);
                            } catch(...) {
                                executed+=slice.completed;
                                throw;
                            }
                            if(!slice.completed)throw GuestFault(FaultKind::untranslated,process->cpu.eip,"untranslated diff target");
                            executed+=slice.completed;
                        } else {
                            --rem;
                            if(!step(process->cpu,process->memory,rem))
                                throw GuestFault(FaultKind::untranslated,process->cpu.eip,"untranslated diff target");
                            ++executed;
                        }
                    }
                } catch(const GuestFault& gf) {
                    ok=false;err=gf.what();fkind=fault_name(gf.kind);faddr=gf.address;
                    if(gf.kind==FaultKind::memory)access=gf.memory_access;
                } catch(const std::exception& ex) {
                    ok=false;err=ex.what();fkind="exception";
                }
                for(const auto& stub:dc.stubs)process->unregister_guest_hook(stub.address);
                out<<"{\"ok\":"<<(ok?"true":"false")
                   <<",\"entry\":"<<dc.entry
                   <<",\"eip\":"<<process->cpu.eip
                   <<",\"executed_instructions\":"<<executed
                   <<",\"regs\":["<<process->cpu.r[0]<<','<<process->cpu.r[1]<<','<<process->cpu.r[2]<<','<<process->cpu.r[3]
                   <<','<<process->cpu.r[4]<<','<<process->cpu.r[5]<<','<<process->cpu.r[6]<<','<<process->cpu.r[7]<<']'
                   <<",\"flags\":"<<process->cpu.flags
                   <<",\"defined_flags\":"<<process->cpu.defined_flags
                   <<",\"mxcsr\":"<<process->cpu.fp.get32(24)
                   <<",\"fsw\":"<<process->cpu.fp.get16(2)
                   <<",\"st\":[";
                for(unsigned i=0;i<8;++i) {
                    if(i)out<<',';
                    out<<quote(to_hex(std::span(process->cpu.fp.bytes).subspan(32+i*16,10)));
                }
                out<<"],\"xmm\":[";
                for(unsigned i=0;i<8;++i) {
                    if(i)out<<',';
                    out<<quote(to_hex(std::span(process->cpu.fp.bytes).subspan(160+i*16,16)));
                }
                out<<"],\"stub_calls\":[";
                for(std::size_t call_index=0;call_index<stub_calls.size();++call_index) {
                    if(call_index)out<<',';
                    const auto& call=stub_calls[call_index];
                    out<<"{\"target\":"<<call.target<<",\"return_address\":"<<call.return_address
                       <<",\"esp\":"<<call.esp<<",\"ecx\":"<<call.ecx<<",\"edx\":"<<call.edx<<",\"args\":[";
                    for(std::size_t i=0;i<call.args.size();++i) {
                        if(i)out<<',';
                        out<<call.args[i];
                    }
                    out<<"]}";
                }
                out<<"],\"dumps\":[";
                for(std::size_t di=0;di<dc.dumps.size();++di) {
                    if(di)out<<',';
                    const auto [da,dl]=dc.dumps[di];
                    std::vector<std::uint8_t> buf(dl);
                    if(dl)process->memory.copy_out(da,buf);
                    out<<"{\"address\":"<<da<<",\"hex\":"<<quote(to_hex(buf))<<'}';
                }
                out<<']';
                if(!ok)out<<",\"error\":"<<quote(err)<<",\"fault_kind\":"<<quote(fkind)<<",\"fault_address\":"<<faddr;
                const auto* access_name=access&Memory::Execute?"execute":
                    access&Memory::Write?"write":access&Memory::Read?"read":nullptr;
                if(access_name)out<<",\"fault_access\":"<<quote(access_name);
                out<<'}';
            }
            out<<"]}\n";
            write_file(diff_out_path.string(),out.str());
            return 0;
        }
        running=true;
        U32 result{};
#if defined(_WIN32) && defined(_MSC_VER)
        if(options.crash_context && !options.multithreaded) {
            NativeRunnerFault fault;
            result=run_with_native_fault_capture(process.get(),&fault);
            if(fault.code) {
                // Avoid querying locked runtime internals after a host exception.
                std::ostringstream crash;
                MEMORY_BASIC_INFORMATION mapping{};
                const auto host_base=::VirtualQuery(reinterpret_cast<const void*>(fault.host_pc),
                    &mapping,sizeof(mapping))?reinterpret_cast<std::uintptr_t>(mapping.AllocationBase):0u;
                wchar_t module_name[1024]{};
                const auto module_length=host_base?::GetModuleFileNameW(reinterpret_cast<HMODULE>(host_base),
                    module_name,DWORD(std::size(module_name))):0u;
                const auto& snapshot=process->last_crash_guest_context();
                const auto guest=snapshot.pc?snapshot.pc:process->cpu.eip;
                crash<<"{\"schema\":\"win2win.native-fault.v1\",\"exception_code\":"<<fault.code
                     <<",\"host_pc\":"<<quote(hex(fault.host_pc))<<",\"host_module_base\":"<<quote(hex(host_base))
                     <<",\"host_rva\":"<<(host_base && fault.host_pc>=host_base?quote(hex(fault.host_pc-host_base)):"null")
                     <<",\"host_module\":"<<(module_length && module_length<std::size(module_name)?
                         quote_wide(std::u16string_view(reinterpret_cast<const char16_t*>(module_name),module_length)):"null")
                     <<",\"host_address\":"<<quote(hex(fault.host_address))
                     <<",\"last_synchronized_guest_pc\":"<<guest
                     <<",\"guest_symbol\":"<<guest_symbol_at(guest_symbols_path,expected_sha256,instruction_map_sha256,guest)
                     <<",\"guest_stack\":{\"method\":\"last synchronized x86 EBP chain\",\"return_addresses\":[";
                for(unsigned index=0;index<snapshot.count;++index) {
                    if(index)crash<<',';
                    crash<<snapshot.returns[index];
                }
                crash<<"]},\"recent_api_calls\":[";
                bool first=true;
                for(const auto& api:process->recent_transfers) {
                    if(!first)crash<<',';
                    first=false;crash<<quote(api.api);
                }
                crash<<"]}\n";
                const auto message=crash.str();
                try{if(!report_path.empty() && !report_aliases_input())write_file(report_path,message);}catch(const std::exception&){}
                std::cerr<<message<<std::flush;
                std::_Exit(std::bit_cast<std::int32_t>(fault.code));
            }
        } else
#endif
        result=process->run();
        if(!options.save_snapshot_path.empty() && options.snapshot_before_api.empty())
            process->save_snapshot(options.save_snapshot_path);
        process->finish_diagnostics();
        const auto report=process->report(instruction_map_sha256);if(!report_path.empty())write_file(report_path,report+"\n");
        if(!quiet_report)std::cout<<report<<'\n';
        return full_exit_code?std::bit_cast<std::int32_t>(result):int(result&255u);
    }catch(const GuestFault& error){
        if(error.kind==FaultKind::fast_fail && process)process->exit(fast_fail_status,false);
        return fail(error,&error);
    }
    catch(const std::exception& error){return fail(error,nullptr);}
}
}
