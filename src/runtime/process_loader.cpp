#include "process_internal.hpp"
#include "boundary_profile.hpp"
#include "process_exceptions.hpp"
#include "win32_sync.hpp"
#include "win32_files.hpp"
#include "win32_threads.hpp"
#include "diagnostics.hpp"
#include "win2win/hash.hpp"
#include "win2win/hotspots.hpp"
#include "win2win/win32_state.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <iterator>
#include <limits>
#include <set>
#include <tuple>

namespace wr {
namespace detail {
std::string canonical(std::string s) {for(auto& c:s)c=char(std::tolower(static_cast<unsigned char>(c)));return s;}
} // namespace detail

namespace {
using detail::canonical;
using detail::PROCESS_RETURN;
std::string module_key(const std::string& dll) {
    auto key=canonical(dll);
    const auto path=key.find_last_of("/\\");
    if(path!=std::string::npos)key.erase(0,path+1);
    if(!key.empty() && key.find('.')==std::string::npos)key+=".dll";
    return key;
}
} // namespace

void install_registry(Process& p);
void install_winsock_events(Process& p);
#ifdef WIN2WIN_RUNTIME_WINHTTP
void install_winhttp(Process& p);
#endif
#ifdef WIN2WIN_RUNTIME_IPHELPER
void install_iphelper(Process& p);
#endif
#ifdef WIN2WIN_RUNTIME_NETBIOS
void install_netbios(Process& p);
#endif
void install_xinput(Process& p);
void install_d3dx9_math(Process& p);
void install_d3d_reflect(Process& p);
void install_d3dx_textures(Process& p);
void install_d3dx11_compile(Process& p);
#ifdef WIN2WIN_RUNTIME_DIRECTINPUT8
void install_directinput8(Process& p);
#endif
#ifdef WIN2WIN_RUNTIME_DIRECTSOUND
void install_directsound(Process& p);
#endif
void install_ole(Process& p);
void install_common_controls(Process& p);
Process::Process(StepFunction step,ProcessOptions opts,HotBlockFunction hot_step,std::span<const U32> hot_entries,PageSliceFunction slice_step):
    win32_(std::make_unique<Win32State>()),step_(step),hot_step_(opts.run_hot_blocks?hot_step:nullptr),
    slice_step_(slice_step),hot_entries_(hot_entries),options(std::move(opts)),budget(options.instruction_budget) {
    if(options.profile_boundaries)boundary_profile_=std::make_unique<BoundaryProfile>();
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
#ifdef WIN2WIN_RUNTIME_WAVEAUDIO
    wave_audio_=install_wave_audio(*this);
#endif
    winsock_=install_winsock(*this);
    install_winsock_events(*this);
#ifdef WIN2WIN_RUNTIME_WINHTTP
    install_winhttp(*this);
#endif
#ifdef WIN2WIN_RUNTIME_IPHELPER
    install_iphelper(*this);
#endif
#ifdef WIN2WIN_RUNTIME_NETBIOS
    install_netbios(*this);
#endif
    install_xinput(*this);
    install_d3dx9_math(*this);
    install_d3d_reflect(*this);
    install_d3dx_textures(*this);
    install_d3dx11_compile(*this);
#ifdef WIN2WIN_RUNTIME_DIRECTINPUT8
    install_directinput8(*this);
#endif
#ifdef WIN2WIN_RUNTIME_DIRECTSOUND
    install_directsound(*this);
#endif
    install_ole(*this);
    install_common_controls(*this);
    // Append new registrations to preserve the addresses of existing built-in thunks.
    install_critical_section_ex(*this);
    install_fls_apis();
    install_process_startup_apis(*this);
    install_nls_extension_apis(*this);
    install_slist_initializers(*this);
    install_module_path_apis(*this);
    install_file_api_modes(*this);
    install_slist_operations(*this);
    install_vectored_exception_apis(*this);
}
Process::~Process(){stop_and_join_workers();finish_diagnostics();wave_audio_.reset();if(direct3d9_)direct3d9_->shutdown();if(directdraw_)directdraw_->shutdown();if(gui_)gui_->shutdown();}
const Image& Process::source_image() const {if(!source_image_)throw std::runtime_error("no loaded source image");return *source_image_;}

void Process::load(const Image& image,std::span<const LiftedImage> lifted) {
    if(loaded_)throw std::runtime_error("process already has an image");
    const auto map_image=[&](const Image& module,Module* library) {
        if(module.base%4096 || module.size%4096)
            throw std::runtime_error("runtime requires page-aligned image base and size");
        if(module.directories[14].rva)throw std::runtime_error("managed PE runtime not supported");
        memory.map(module.base,module.size,0);
        auto baseline=module.mapped();
        memory.initialize(module.base,baseline);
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
        if (library) {
            library->initial_mapping=std::move(baseline);
            library->page_permissions=std::move(permissions);
        }
    };
    map_image(image,nullptr);
    for(const auto& item:lifted) {
        const auto& module=item.image;
        if(!module.dll)
            throw std::runtime_error("invalid statically linked PE32 DLL");
        const auto key=module_key(item.name);
        const auto entrypoint=module.entry!=module.base?module.entry:0;
        auto [position,inserted]=modules_.try_emplace(key);
        if(!inserted)throw std::runtime_error("duplicate statically linked DLL: "+key);
        auto& library=position->second;
        library.handle=module.base;
        library.references=0;
        library.image_size=module.size;
        library.entry=entrypoint;
        library.visible=false;
        library.tls_callbacks=module.tls?module.tls->callbacks:0;
        library.static_tls=bool(module.tls);
        map_image(module,&library);
        for(const auto& [name,target]:module.export_symbols) {
            (void)target;
            lifted_exports_.emplace(key+'!'+name,resolve_lifted_export(lifted,key,name));
        }
    }
    image_base=image.base;image_size=image.size;entry=image.entry;input_sha256=sha256(image.bytes);
    bind_snapshot_image(image, lifted);
    if(options.diagnostics_ms)diagnostics_=std::make_unique<ProcessDiagnostics>(options.diagnostics_ms,input_sha256);
    if(!options.stack_size || options.stack_base%4096 || options.stack_size%4096 || std::uint64_t(options.stack_base)+options.stack_size>0x100000000ull)throw std::runtime_error("invalid guest stack");
    memory.map(options.stack_base,options.stack_size,Memory::Read|Memory::Write);
    if(options.teb%4096)throw std::runtime_error("TEB must be page aligned");
    memory.map(options.teb,4096,Memory::Read|Memory::Write);
    // The Win32 guest uses the x86 WoW64 user-mode selectors and flat data segments.
    initialize_thread_context(cpu,main_thread_settings_,options.stack_base,options.stack_size,options.teb,1);
    const auto add_static_tls=[&](const Image& module) {
        if(!module.tls)return;
        auto item = static_tls_template(module.base, *module.tls, true);
        const auto index = item.slot;
        const auto block = allocate_bytes(std::max<std::size_t>(item.initial.size(), 1));
        if (!item.initial.empty()) memory.copy_in(block, item.initial);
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
            if (!self.empty()) {
                auto& initial=modules_.at(self).initial_mapping;
                if (item.iat<module_image.base || std::uint64_t(item.iat-module_image.base)+bytes.size()>initial.size())
                    throw std::runtime_error("lifted DLL import slot outside its image: "+self);
                std::ranges::copy(bytes,initial.begin()+(item.iat-module_image.base));
            }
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
    // A helper can be a startup dependency through another imported DLL.
    // Allocate the same TLS slots before running any of their attach callbacks.
    std::set<std::string> startup_modules;
    auto pending = initial_lifted_modules_;
    while (!pending.empty()) {
        auto name = std::move(pending.back());
        pending.pop_back();
        if (!startup_modules.insert(name).second) continue;
        const auto& dependencies = modules_.at(name).dependencies;
        pending.insert(pending.end(), dependencies.begin(), dependencies.end());
    }
    add_static_tls(image);
    for (const auto& item : lifted) {
        auto& module=modules_.at(item.name);
        if (startup_modules.contains(item.name)) {
            module.pinned=true;
            std::vector<std::uint8_t>{}.swap(module.initial_mapping);
            std::vector<unsigned>{}.swap(module.page_permissions);
            add_static_tls(item.image);
        } else {
            if (item.image.tls) deferred_static_tls_.emplace(item.image.base,*item.image.tls);
            memory.protect(module.handle,module.image_size,0);
        }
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

Process::StaticTls Process::static_tls_template(U32 module, const TlsDirectory& directory, bool startup) {
    if (directory.raw_end < directory.raw_start ||
        std::uint64_t(directory.raw_end - directory.raw_start) + directory.zero_fill > 16ull * 1024 * 1024)
        throw std::runtime_error("invalid or oversized static PE TLS allocation");
    U32 index = 0;
    while (index < 1088 && std::ranges::any_of(static_tls_, [index](const auto& item) {
        return item.slot == index;
    })) ++index;
    if (index == 1088) throw std::runtime_error("static PE TLS index space exhausted");
    const auto size = std::size_t(directory.raw_end - directory.raw_start);
    StaticTls result{module, index, startup, std::vector<std::uint8_t>(size + directory.zero_fill), {}};
    if (size) memory.copy_out(directory.raw_start, std::span(result.initial).first(size));
    return result;
}

bool Process::install_deferred_static_tls(U32 module) {
    const auto definition = deferred_static_tls_.find(module);
    if (definition == deferred_static_tls_.end()) return true;

    struct Allocation {
        Worker* worker{};
        U32 teb{}, vector{}, block{};
        bool new_vector{};
    };
    std::vector<Allocation> pending;
    StaticTls item;
    try {
        item = static_tls_template(module, definition->second, false);
        memory.check(definition->second.index, 4, Memory::Write);
        static_tls_.reserve(static_tls_.size() + 1);
        pending.reserve(workers_.size() + 1);
        pending.push_back({nullptr, options.teb});
        for (auto& [handle, worker] : workers_) {
            (void)handle;
            if (!worker->finished) pending.push_back({worker.get(), worker->teb});
        }
        for (auto& thread : pending) {
            if (thread.worker) thread.worker->regions.reserve(thread.worker->regions.size() + 2);
            thread.vector = memory.load(thread.teb + 0x2c, 32);
            if (!thread.vector) {
                thread.vector = allocate_bytes(1088u * 4u);
                thread.new_vector = true;
                memory.check(thread.teb + 0x2c, 4, Memory::Write);
            }
            memory.check(thread.vector + item.slot * 4, 4, Memory::Write);
            thread.block = allocate_bytes(std::max<std::size_t>(item.initial.size(), 1));
            if (!item.initial.empty()) memory.copy_in(thread.block, item.initial);
            item.blocks_by_thread.emplace(thread.worker ? thread.worker->id : 1u,
                StaticTls::Block{thread.vector + item.slot * 4, thread.block});
        }
    } catch (const std::exception&) {
        for (const auto& thread : pending) {
            if (thread.block) memory.release(thread.block);
            if (thread.new_vector) memory.release(thread.vector);
        }
        return false;
    }
    // Publish fully initialized blocks before calling any guest loader callback.
    for (const auto& thread : pending) {
        memory.store(thread.vector + item.slot * 4, thread.block, 32);
        if (thread.new_vector) memory.store(thread.teb + 0x2c, thread.vector, 32);
        if (thread.worker) {
            if (thread.new_vector) thread.worker->regions.push_back(thread.vector);
            thread.worker->regions.push_back(thread.block);
        }
    }
    memory.store(definition->second.index, item.slot, 32);
    static_tls_.push_back(std::move(item));
    return true;
}

void Process::remove_deferred_static_tls(U32 module) {
    const auto item = std::ranges::find_if(static_tls_, [module](const auto& current) {
        return current.module == module && !current.startup;
    });
    if (item == static_tls_.end()) return;
    const auto release = [&](const StaticTls::Block& block) {
        if (memory.load(block.slot_address, 32) == block.address)
            memory.store(block.slot_address, 0, 32);
        memory.release(block.address);
    };
    release(item->blocks_by_thread.at(1u));
    for (auto& [handle, worker] : workers_) {
        (void)handle;
        const auto owned = item->blocks_by_thread.find(worker->id);
        if (owned != item->blocks_by_thread.end() && !worker->finished) {
            release(owned->second);
            std::erase(worker->regions, owned->second.address);
        }
    }
    static_tls_.erase(item);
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
std::map<std::string, BridgeImport> Process::registered_bridge_imports() const {
    std::map<std::string, BridgeImport> entries;
    for (const auto& [key, address] : api_names_) {
        const auto& api = apis_.at(address);
        if (api.function) {
            entries.emplace(key, BridgeImport{ImportSupport::function,
                            ImportStackSignature{api.arguments, api.caller_cleans_stack}});
        }
    }
    for (const auto& [key, address] : data_names_) {
        entries.emplace(key, BridgeImport{ImportSupport::data, std::nullopt});
    }
    return entries;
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
                LoaderScope scope(*this);
                auto& owner=modules_.at(module_key(dll));
                auto& targets=owner.forward_dependencies;
                const auto saved=targets.size();
                if (!owner.visible || owner.transition==Module::Transition::detaching) ready=false;
                for (const auto& dependency : forwarded->second.modules) {
                    if (!ready) break;
                    if (dependency==module_key(dll)) continue;
                    if (std::ranges::find(targets,dependency)==targets.end()) targets.push_back(dependency);
                    if (!activate_module(dependency,false)) ready=false;
                }
                if (!ready) {
                    targets.resize(saved);
                    unload_unreferenced_modules();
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
        if(!create && it->second.image_size) {
            LoaderScope scope(*this);
            if(it->second.visible)return it->second.handle;
        } else if(create || it->second.visible)return it->second.handle;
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
        auto& library=loaded->second;
        if(!library.image_size)return retain_module(library,false);
        LoaderScope scope(*this);
        if(library.transition==Module::Transition::detaching){set_error(1114);return 0;}
        const auto handle=retain_module(library,false);
        if(!handle)return 0;
        if(!activate_module(key,false)) {
            if(!library.pinned)--library.references;
            unload_unreferenced_modules();
            set_error(1114);
            return 0;
        }
        return handle;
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
    if (module.image_size) {
        LoaderScope scope(*this);
        if (!module.visible || (!module.pinned && !module.references)) {set_error(193);return false;}
        if (!module.pinned && !--module.references) unload_unreferenced_modules();
    } else if (!module.pinned && !--module.references) {
        modules_.erase(found);
    }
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
    LoaderScope scope(*this);
    std::string key;
    if(address) {
        const auto at=*address;
        if(loaded_ && at>=image_base && at-image_base<image_size)return image_base;
        for(const auto& [module_name,module]:modules_) {
            if(module.visible && module.image_size && at>=module.handle && at-module.handle<module.image_size)
                return unchanged?module.handle:retain_module(modules_.at(module_name),pin);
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

Process::LoaderScope::LoaderScope(Process& process):process_(process) {
    const auto thread=process.current_guest_thread_id();
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(process.options.wait_budget_ms);
    while (process.loader_owner_ && process.loader_owner_!=thread) {
        if (!process.options.multithreaded || process.exited_ || std::chrono::steady_clock::now()>=deadline)
            throw GuestFault(FaultKind::budget,process.cpu.eip,"waiting for the guest DLL loader");
        process.wait_multithreaded(deadline);
    }
    process.loader_owner_=thread;
    ++process.loader_depth_;
}

Process::LoaderScope::~LoaderScope() {
    if (!--process_.loader_depth_) {
        process_.loader_owner_=0;
        process_.notify_sync();
    }
}

bool Process::has_dynamic_lifted_modules() const {
    return std::ranges::any_of(modules_,[](const auto& entry) {
        const auto& module=entry.second;
        return module.visible && !module.initial_mapping.empty();
    });
}

bool Process::activate_module(const std::string& name,bool static_load) {
    auto& module=modules_.at(name);
    if(exited_ || module.transition==Module::Transition::detaching)return false;
    if(module.visible)return true;
    if (!module.initial_mapping.empty()) {
        memory.initialize(module.handle,module.initial_mapping);
        for (std::size_t page=0;page<module.page_permissions.size();++page)
            memory.protect(module.handle+U32(page*Memory::PAGE),Memory::PAGE,module.page_permissions[page]);
    }
    module.thread_notifications=true;
    module.transition=Module::Transition::attaching;
    module.visible=true;
    const auto reject=[&] {
        remove_deferred_static_tls(module.handle);
        module.visible=false;
        module.transition=Module::Transition::idle;
        module.forward_dependencies.clear();
        if (!module.initial_mapping.empty()) memory.protect(module.handle,module.image_size,0);
        return false;
    };
    for(const auto& dependency:module.dependencies) {
        if(!activate_module(dependency,static_load))return reject();
    }
    if(!install_deferred_static_tls(module.handle))return reject();

    run_module_tls_callbacks(module,1);
    if(exited_)return reject();
    if(module.entry) {
        const std::array<U32,3> attach{module.handle,1,static_load?1u:0u};
        if(!callback(module.entry,attach) || exited_) {
            if(!exited_) {
                run_module_tls_callbacks(module,0);
                const std::array<U32,3> detach{module.handle,0,0};
                if(!exited_)callback(module.entry,detach);
            }
            return reject();
        }
    }
    module.transition=Module::Transition::idle;
    attached_lifted_modules_.push_back(name);
    return true;
}

void Process::detach_module(const std::string& name,U32 reserved) {
    auto& module=modules_.at(name);
    module.transition=Module::Transition::detaching;
    std::erase(attached_lifted_modules_,name);
    run_module_tls_callbacks(module,0);
    if(!exited_ && module.entry) {
        const std::array<U32,3> detach{module.handle,0,reserved};
        callback(module.entry,detach);
    }
    remove_deferred_static_tls(module.handle);
    module.visible=false;
    module.transition=Module::Transition::idle;
    module.forward_dependencies.clear();
    if (!module.initial_mapping.empty()) memory.protect(module.handle,module.image_size,0);
}

void Process::detach_modules(U32 reserved) {
    while(!attached_lifted_modules_.empty() && !exited_) {
        const auto name=attached_lifted_modules_.back();
        detach_module(name,reserved);
    }
}

void Process::unload_unreferenced_modules() {
    while(!exited_) {
        // External references are roots. Walking dependencies also accounts
        // for import cycles without making those cycles permanent roots.
        std::set<std::string> reachable;
        std::vector<std::string> pending;
        for (const auto& [name,module] : modules_) {
            if (module.visible && module.image_size &&
                (module.pinned || module.references || module.transition!=Module::Transition::idle))
                pending.push_back(name);
        }
        while (!pending.empty()) {
            auto name=std::move(pending.back());
            pending.pop_back();
            if (!reachable.insert(name).second) continue;
            const auto& module=modules_.at(name);
            pending.insert(pending.end(),module.dependencies.begin(),module.dependencies.end());
            pending.insert(pending.end(),module.forward_dependencies.begin(),module.forward_dependencies.end());
        }
        const auto next=std::find_if(attached_lifted_modules_.rbegin(),attached_lifted_modules_.rend(),
            [&](const auto& name){return !reachable.contains(name);});
        if (next==attached_lifted_modules_.rend()) return;
        const auto name=*next;
        detach_module(name,0);
    }
}

void Process::run_module_callbacks(U32 reason) {
    if(initial_lifted_modules_.empty() && attached_lifted_modules_.empty() && !loader_owner_)return;
    LoaderScope scope(*this);
    if(reason==1) {
        for(const auto& name:initial_lifted_modules_) {
            if(!activate_module(name,true)) {
                detach_modules(0);
                if(!exited_)throw std::runtime_error("lifted DLL process attach failed");
                return;
            }
        }
        return;
    }
    if(reason==0) {
        detach_modules(1);
        return;
    }
    const auto attached = attached_lifted_modules_;
    const auto notify=[&](const std::string& name) {
        const auto& module=modules_.at(name);
        if(module.visible && module.thread_notifications) {
            const std::array<U32,3> args{module.handle,reason,0};
            run_module_tls_callbacks(module,reason);
            if(!exited_ && module.entry)callback(module.entry,args);
        }
    };
    if(reason==2) {
        for (const auto& name : attached) {
            if (exited_) break;
            notify(name);
        }
    } else {
        for (auto i = attached.rbegin(); i != attached.rend() && !exited_; ++i) notify(*i);
    }
}
} // namespace wr
