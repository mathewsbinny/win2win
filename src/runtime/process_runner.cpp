#include "win2win/process.hpp"
#include "win2win/hash.hpp"
#include "win2win/win32_state.hpp"
#include "process_differential.hpp"
#include "diagnostics.hpp"

#include <algorithm>
#include <bit>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace wr {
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
    std::vector<std::filesystem::path> protected_paths=input_paths, requested_fallback_logs;
    for(int n=2;n+1<argc;++n) {
        const std::string_view option=argv[n];
        if(option=="--module" || option=="--guest-symbols")protected_paths.emplace_back(argv[n+1]);
        if(option=="--log-missed-seeds" || option=="--log-missed-edges")requested_fallback_logs.emplace_back(argv[n+1]);
    }
    const auto paths_alias=[](const std::filesystem::path& first,const std::filesystem::path& second) {
        if(first.empty() || second.empty())return false;
        const auto a=std::filesystem::weakly_canonical(first);
        const auto b=std::filesystem::weakly_canonical(second);
        return a==b || (std::filesystem::exists(a) && std::filesystem::exists(b) &&
                        std::filesystem::equivalent(a,b));
    };
    const auto output_aliases_input=[&](const std::filesystem::path& output) {
        return !output.empty() && std::any_of(protected_paths.begin(),protected_paths.end(),
            [&](const auto& input){return paths_alias(input,output);});
    };
    std::filesystem::path guest_symbols_path;
    bool running=false;
    const auto fail=[&](const std::exception& error,const GuestFault* fault) {
        // Errors during option parsing also preserve inputs and requested logs.
        try {
            if(output_aliases_input(report_path) ||
               std::any_of(requested_fallback_logs.begin(),requested_fallback_logs.end(),
                   [&](const auto& log){return paths_alias(log,report_path);}))
                report_path.clear();
        } catch(...){report_path.clear();}
        if(process)process->finish_diagnostics();
        auto report=std::string("{\"error\":")+quote(error.what())+",\"process\":"+(process?process->report(instruction_map_sha256):"null");
        if(fault) {
            const char* phase=!running?"load":fault->callback_depth?"callback":
                fault->active_api.empty()?"execution":"api-dispatch";
            report+=",\"fault\":{\"schema\":\"win2win.guest-fault.v1\",\"kind\":"+quote(detail::fault_name(fault->kind))+",\"address\":"+std::to_string(fault->address)+",\"phase\":"+quote(phase);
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
        if(argc<2)throw std::runtime_error("usage: recompiled_program original.exe [--module helper.dll] [--root data-directory] [--profile-root profile-directory] [--capture-present-dir directory] [--capture-present-every N] [--present-timing csv-file] [--profile-input] [--profile-boundaries] [--api-lock-stats] [--crash-context] [--guest-symbols map.tsv] [--worker-quantum N] [--budget N] [--wait-budget-ms N] [--guest-processor-count N] [--report report.json] [--trace-api symbol] [--first-hit ADDRESS] [--trace-indirect-site ADDRESS] [--progress-every N] [--diagnostics-ms N] [--run-hot-blocks] [--allow-write] [--allow-registry-write] [--guest-child child.exe compiled-runner.exe]");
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
            if(arg=="--profile-boundaries"){options.profile_boundaries=true;continue;}
            if(arg=="--api-lock-stats"){options.api_lock_stats=true;continue;}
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
            else if(arg=="--log-missed-edges")options.missed_edges_log=value;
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
        if(output_aliases_input(report_path)) {
            report_path.clear();
            throw std::runtime_error("report must not overwrite an input PE");
        }
        if(paths_alias(report_path,options.missed_seeds_log) || paths_alias(report_path,options.missed_edges_log)) {
            report_path.clear();
            throw std::runtime_error("the report and missed instruction logs require separate files");
        }
        if(output_aliases_input(options.missed_seeds_log) || output_aliases_input(options.missed_edges_log))
            throw std::runtime_error("missed instruction logs must not modify a protected input file");
        if(paths_alias(options.missed_seeds_log,options.missed_edges_log))
            throw std::runtime_error("the missed seed and edge logs require separate files");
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
            detail::run_process_differential(*process,image,modules,step,slice_step,diff_spec_path,diff_out_path);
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
                         detail::quote_wide(std::u16string_view(reinterpret_cast<const char16_t*>(module_name),module_length)):"null")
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
                try{if(!report_path.empty() && !output_aliases_input(report_path))write_file(report_path,message);}catch(const std::exception&){}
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
} // namespace wr
