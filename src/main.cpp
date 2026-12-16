#include "graph_export.hpp"
#include "win2win/core.hpp"
#include "win2win/hash.hpp"
#include "win2win/indirect.hpp"
#include "win2win/indirect_batch.hpp"
#include <algorithm>
#include <charconv>
#include "win2win/import_catalog.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace {
std::uint32_t number(const std::string& value) {
    if(value.empty() || value.front()=='-')throw std::runtime_error("invalid unsigned number");
    std::size_t used{};const auto n=std::stoull(value,&used,0);
    if(used!=value.size() || n>std::numeric_limits<std::uint32_t>::max())throw std::runtime_error("invalid 32-bit number");return std::uint32_t(n);
}

void load_seed_file(const std::string& path,std::set<wr::Address>& seeds) {
    std::ifstream input(path);
    if(!input)throw std::runtime_error("cannot open seed file: "+path);
    std::string line;
    while(std::getline(input,line)) {
        const auto comment=line.find('#');
        if(comment!=std::string::npos)line.erase(comment);
        const auto first=line.find_first_not_of(" \t\r\n");
        if(first==std::string::npos)continue;
        const auto last=line.find_last_not_of(" \t\r\n");
        seeds.insert(number(line.substr(first,last-first+1)));
    }
}

std::multimap<wr::Address,wr::IndirectObservation> load_indirect_observations(
        const std::string& path,const wr::Image& image) {
    std::ifstream input(path);
    if(!input)throw std::runtime_error("cannot open indirect observations: "+path);
    std::string line;
    const auto read_line=[&] {
        if(!std::getline(input,line))return false;
        if(!line.empty() && line.back()=='\r')line.pop_back();
        return true;
    };
    if(!read_line() || line!="win2win.indirect-observations.v1\t"+wr::sha256(image.bytes))
        throw std::runtime_error("indirect observation schema or input SHA-256 mismatch: "+path);
    std::multimap<wr::Address,wr::IndirectObservation> observations;
    std::size_t line_number=1;
    while(read_line()) {
        ++line_number;
        try {
            std::array<std::string,5> fields;
            std::istringstream record(line);
            for(auto& field:fields)
                if(!std::getline(record,field,'\t') || field.empty())
                    throw std::runtime_error("expected five nonempty fields");
            if(!record.eof())throw std::runtime_error("expected exactly five fields");
            const auto& hash=fields[2];
            if(hash.size()!=64 || hash.find_first_not_of("0123456789abcdef")!=std::string::npos)
                throw std::runtime_error("expected lowercase trace SHA-256");
            std::uint64_t sequence=0;
            const auto& index=fields[3];
            const auto [end,error]=std::from_chars(index.data(),index.data()+index.size(),sequence);
            if(error!=std::errc{} || end!=index.data()+index.size())
                throw std::runtime_error("invalid trace sequence");
            observations.emplace(number(fields[0]),wr::IndirectObservation{
                number(fields[1]),hash,fields[4],sequence});
        } catch(const std::exception& error) {
            throw std::runtime_error("invalid indirect observation at line "+
                                     std::to_string(line_number)+": "+error.what());
        }
    }
    if(!input.eof())throw std::runtime_error("cannot read indirect observations: "+path);
    return observations;
}

void write_report(const std::string& output,std::string_view text) {
    if(!output.empty()) {
        wr::write_file(output,std::string(text));
        return;
    }
#ifdef _WIN32
    const auto handle=::GetStdHandle(STD_OUTPUT_HANDLE);
    while(!text.empty()) {
        const auto count=std::min(text.size(),std::size_t(65536));
        DWORD written=0;
        if(!::WriteFile(handle,text.data(),DWORD(count),&written,nullptr) || !written)
            throw std::runtime_error("cannot write report to stdout");
        text.remove_prefix(written);
    }
#else
    std::cout<<text<<std::flush;
    if(!std::cout)throw std::runtime_error("cannot write report to stdout");
#endif
}

struct ImportCoverage {
    std::string_view status, note;
};
ImportCoverage import_coverage(std::string_view dll,std::string_view symbol,wr::ImportSupport support,
                               bool lifted,bool delay) {
    using Support=wr::ImportSupport;
    if(lifted)return {"implemented","statically supplied export"};
    if(support==Support::missing)return {"missing","no registered bridge or supplied export"};
    if(delay)return {"partial","delay-load binding depends on the guest loader path"};
    if((dll=="d3d11.dll" && (symbol=="D3D11CreateDevice" || symbol=="D3D11CreateDeviceAndSwapChain")) ||
       (dll=="dxgi.dll" && symbol.starts_with("CreateDXGIFactory")) ||
       (dll=="dinput8.dll" && symbol=="DirectInput8Create") ||
       (dll=="dsound.dll" && (symbol.starts_with("DirectSoundCreate") || symbol=="#1" || symbol=="#8")))
        return {"partial","factory exposes a bounded guest COM interface and method surface"};
    if(dll=="dbghelp.dll" && symbol=="StackWalk64")return {"partial","x86 frame-pointer format only"};
    if(dll=="kernel32.dll" && symbol=="GetProcAddress")return {"partial","late-bound symbols need runtime evidence"};
    return {"implemented","registered bridge"};
}

std::string import_report(const wr::Image& image,std::span<const wr::LiftedImage> modules,
                          bool preflight=false,const std::set<std::string>& com_requests={}) {
    using Support = wr::ImportSupport;
#ifdef _WIN32
    constexpr auto host="windows-x64";
#else
    constexpr auto host="portable-x64";
#endif
    std::ostringstream report;
    report << "{\"schema\":\"win2win.imports.v1\",\"input_sha256\":"
           << wr::quote(wr::sha256(image.bytes)) << ",\"host\":" << wr::quote(host);
    std::set<std::string> supplied;
    std::map<std::string_view,std::size_t> counts{{"implemented",0},{"partial",0},{"missing",0}};
    std::set<std::string> com_factories;
    for(const auto& module:modules)supplied.insert(module.name);
    const auto emit=[&](const wr::Import& entry,std::optional<wr::Address> initial_target,bool& first) {
        const auto symbol = entry.ordinal ? "#" + std::to_string(*entry.ordinal) : entry.name;
        const auto bridge = wr::bridge_import(entry.dll, symbol);
        auto support = bridge.support;
        const auto module=wr::pe_module_name(entry.dll);
        std::optional<wr::LinkedExport> lifted;
        std::string binding_error;
        if(supplied.contains(module)) {
            try {
                lifted=wr::resolve_lifted_export(modules,module,symbol);
                support=lifted->target.executable?Support::function:Support::data;
            } catch(const std::runtime_error& error) {
                if(!preflight)throw;
                support=Support::missing;
                binding_error=error.what();
            }
        }
        const auto kind=lifted?"lifted":!binding_error.empty()?"unresolved_lifted_export":initial_target?"unbundled_delay":
            support!=Support::missing?"registered_bridge":"missing";
        if (!first) report << ',';
        first = false;
        report << "{\"dll\":" << wr::quote(entry.dll)
               << ",\"symbol\":" << wr::quote(symbol)
               << ",\"ordinal\":" << (entry.ordinal ? std::to_string(*entry.ordinal) : "null")
               << ",\"iat\":" << entry.iat
               << ",\"support\":"
               << wr::quote(support == Support::data ? "data" : support == Support::function ? "function" : "missing");
        if(!modules.empty())report<<",\"binding\":"<<wr::quote(kind);
        if(!lifted && !initial_target && support==Support::function) {
            if(const auto& abi=bridge.signature)
                report<<",\"bridge_stack\":{\"argument_slots\":"<<abi->argument_slots
                      <<",\"caller_cleans_stack\":"<<(abi->caller_cleans_stack?"true":"false")<<'}';
        }
        if(preflight) {
            const auto coverage=import_coverage(module,symbol,support,lifted.has_value(),initial_target.has_value());
            ++counts.at(coverage.status);
            report<<",\"compatibility\":"<<wr::quote(std::string(coverage.status))<<",\"compatibility_note\":"<<wr::quote(std::string(coverage.note));
            if((module=="d3d11.dll" && symbol.starts_with("D3D11Create")) ||
               (module=="dxgi.dll" && symbol.starts_with("CreateDXGIFactory")) ||
               (module=="dinput8.dll" && symbol=="DirectInput8Create") ||
               (module=="dsound.dll" && (symbol.starts_with("DirectSoundCreate") || symbol=="#1" || symbol=="#8")) ||
               (module=="ole32.dll" && (symbol=="CoCreateInstance" || symbol=="CoGetClassObject")))
                com_factories.insert(module+"!"+symbol);
        }
        if(!binding_error.empty())report<<",\"binding_error\":"<<wr::quote(binding_error);
        if(initial_target)report<<",\"initial_target\":"<<*initial_target;
        if(lifted)report<<",\"target_module\":"<<wr::quote(lifted->modules.back())
                        <<",\"target_address\":"<<lifted->target.address;
        report<<'}';
    };
    const auto inventory=[&](const wr::Image& pe) {
        report<<",\"imports\":[";
        bool first=true;
        for(const auto& entry:pe.imports)emit(entry,{},first);
        report<<"],\"delay_imports\":[";
        first=true;
        for(const auto& delayed:pe.delay_imports)emit(delayed.symbol,delayed.initial_target,first);
        report<<']';
    };
    inventory(image);
    if(!modules.empty()) {
        report<<",\"modules\":[";
        bool first=true;
        for(const auto& module:modules) {
            if(!first)report<<',';
            first=false;
            report<<"{\"name\":"<<wr::quote(module.name)
                  <<",\"input_sha256\":"<<wr::quote(module.sha256)
                  <<",\"base\":"<<module.image.base<<",\"size\":"<<module.image.size;
            inventory(module.image);
            report<<'}';
        }
        report<<']';
    }
    if(preflight) {
        report<<",\"compatibility_totals\":{\"implemented\":"<<counts.at("implemented")
              <<",\"partial\":"<<counts.at("partial")<<",\"missing\":"<<counts.at("missing")
              <<"},\"com\":{\"factory_imports\":[";
        bool first=true;
        for(const auto& factory:com_factories) {
            if(!first)report<<',';
            first=false;report<<wr::quote(factory);
        }
        report<<"],\"dynamic_usage\":\"requires evidence\",\"requirements\":[";
        first=true;
        for(const auto& name:com_requests) {
            if(!first)report<<',';
            first=false;
            report<<"{\"name\":"<<wr::quote(name)
                  <<",\"kind\":"<<wr::quote(name.find("::")==std::string::npos?"interface":"method")
                  <<",\"status\":"<<wr::quote(wr::has_bridge_com_registration(name)?"registered":"unresolved")<<'}';
        }
        report<<"]}";
    }
    report << "}\n";
    return report.str();
}

void discover_modules(wr::Graph& graph,std::span<const wr::LiftedImage> modules,std::size_t budget,bool object_tables,
                      const std::set<wr::Address>& seeds,std::vector<wr::CoverageImage>* report=nullptr,bool data_tables=false,
                      bool rtti_tables=false,bool prologues=false,bool include_control_flow=false,
                      std::span<const wr::InstructionBoundary> baseline_layout={}) {
    for(const auto& module:modules) {
        const auto& image=module.image;
        wr::CoverageImage status{module.name,module.sha256,image.base,image.size,true,false,false};
        const std::set<wr::Address> module_seeds(seeds.lower_bound(image.base),seeds.lower_bound(image.base+image.size));
        auto start=image.entry;
        if(start==image.base && !image.exports.empty())start=*image.exports.begin();
        if(start==image.base && !image.tls_callbacks.empty())start=image.tls_callbacks.front();
        if(start==image.base && !image.delay_imports.empty())start=image.delay_imports.front().initial_target;
        if(start==image.base) {
            const auto seed=std::find_if(module_seeds.begin(),module_seeds.end(),
                [&](wr::Address address){return !image.code(address).empty();});
            if(seed!=module_seeds.end())start=*seed;
        }
        if(start==image.base) {
            for(const auto seed:module_seeds)
                graph.diagnostics.push_back("non-code or unbacked module seed: "+wr::hex(seed));
            if(report)report->push_back(std::move(status));
            continue;
        }
        if(graph.instructions.size()>=budget) {
            if(!report)throw std::runtime_error("module graph budget exhausted");
            status.scanned=false;
            status.budget_exhausted=true;
            graph.budget_exhausted=true;
            graph.diagnostics.push_back("module graph budget exhausted before "+module.name);
            report->push_back(std::move(status));
            continue;
        }
        status.scanned=true;
        auto dll=wr::discover(image,start,budget-graph.instructions.size(),true,module_seeds,object_tables,data_tables,rtti_tables,prologues,nullptr,nullptr,nullptr,baseline_layout);
        status.budget_exhausted=dll.budget_exhausted;
        if(report)report->push_back(std::move(status));
        graph.budget_exhausted|=dll.budget_exhausted;
        graph.instructions.merge(dll.instructions);
        graph.blocks.merge(dll.blocks);
        graph.roots.merge(dll.roots);
        graph.function_candidates.merge(dll.function_candidates);
        graph.diagnostics.insert(graph.diagnostics.end(),dll.diagnostics.begin(),dll.diagnostics.end());
        if(include_control_flow) {
            graph.layout_conflicts.merge(dll.layout_conflicts);
            graph.edges.insert(graph.edges.end(),std::make_move_iterator(dll.edges.begin()),
                               std::make_move_iterator(dll.edges.end()));
            graph.recovered_tables.insert(graph.recovered_tables.end(),std::make_move_iterator(dll.recovered_tables.begin()),
                                          std::make_move_iterator(dll.recovered_tables.end()));
        }
    }
}
void load_semantic_index(const std::string& path,std::map<wr::Address,wr::SemanticFunctionInfo>& out) {
    std::ifstream input(path);
    if(!input)throw std::runtime_error("cannot open semantic index: "+path);
    const std::string text((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());
    const auto extract_str=[](std::string_view obj,std::string_view key)->std::string {
        const std::string pat="\""+std::string(key)+"\"";
        auto pos=obj.find(pat);
        if(pos==std::string_view::npos)return {};
        pos=obj.find(':',pos+pat.size());
        if(pos==std::string_view::npos)return {};
        ++pos;
        while(pos<obj.size() && (obj[pos]==' ' || obj[pos]=='\t' || obj[pos]=='\n' || obj[pos]=='\r'))++pos;
        if(pos>=obj.size() || obj[pos]!='"')return {};
        ++pos;
        std::string val;
        while(pos<obj.size() && obj[pos]!='"') {
            if(obj[pos]=='\\' && pos+1<obj.size()){++pos;val.push_back(obj[pos]);}
            else val.push_back(obj[pos]);
            ++pos;
        }
        return val;
    };
    const auto extract_va=[&](std::string_view obj)->std::optional<wr::Address> {
        for(std::string_view key:{"va","entry","address"}) {
            const auto s=extract_str(obj,key);
            if(!s.empty()) {
                try{return number(s);}catch(...){}
            }
            const std::string pat="\""+std::string(key)+"\"";
            auto pos=obj.find(pat);
            if(pos==std::string_view::npos)continue;
            pos=obj.find(':',pos+pat.size());
            if(pos==std::string_view::npos)continue;
            ++pos;
            while(pos<obj.size() && (obj[pos]==' ' || obj[pos]=='\t'))++pos;
            if(pos<obj.size() && std::isdigit(static_cast<unsigned char>(obj[pos]))) {
                std::size_t end=pos;
                while(end<obj.size() && std::isdigit(static_cast<unsigned char>(obj[end])))++end;
                try{return number(std::string(obj.substr(pos,end-pos)));}catch(...){}
            }
        }
        return std::nullopt;
    };
    std::size_t i=0;
    while(i<text.size()) {
        if(text[i]!='{'){++i;continue;}
        int depth=0;
        bool in_str=false;
        std::size_t j=i;
        for(;j<text.size();++j) {
            if(in_str){if(text[j]=='\\')++j;else if(text[j]=='"')in_str=false;}
            else if(text[j]=='"')in_str=true;
            else if(text[j]=='{')++depth;
            else if(text[j]=='}'){if(--depth==0)break;}
        }
        if(j<text.size() && depth==0) {
            const std::string_view obj(text.data()+i,j-i+1);
            if(obj.find("\"functions\"")!=std::string_view::npos) {
                ++i;
                continue;
            }
            if(const auto va=extract_va(obj)) {
                wr::SemanticFunctionInfo info;
                info.name=extract_str(obj,"name");
                if(info.name.empty())info.name=extract_str(obj,"symbol");
                info.class_name=extract_str(obj,"class_name");
                if(info.class_name.empty())info.class_name=extract_str(obj,"rtti_class");
                info.source_file=extract_str(obj,"source_file");
                if(!info.name.empty() || !info.class_name.empty() || !info.source_file.empty())
                    out[*va]=std::move(info);
            }
            i=j+1;
        } else ++i;
    }
}
}
int main(int argc,char** argv) {
    try {
#ifdef _WIN32
        if(_setmode(_fileno(stdout),_O_BINARY)==-1)throw std::runtime_error("cannot set binary stdout");
#endif
        if(argc==2 && std::string(argv[1])=="--version"){std::cout<<"Win2Win 0.2.0-runtime-experimental (Zydis 4.1.1)\n";return 0;}
        if(argc<3){std::cerr<<"usage: win2win analyze|cfg|graph-export|lift|dump-image|coverage|imports|preflight|explain-indirect|verify-indirect-batch|project <input.exe> [output] [--entry 0xVA] [--max-instructions N] [--name identifier] [--entry-only] [--discover-object-tables] [--seed 0xVA] [--seed-file path] [--hot-block 0xVA] [--fast-x87-entry 0xVA] [--incremental-layout] [--incremental-range-kib N] [--refresh-project] [--trap-unsupported] [--module helper.dll]\n       win2win explain-indirect <input.exe> [output] --site 0xVA [--site-file path] [--indirect-observations path] [--summary] [--prove-literals] [--deep]\n       win2win verify-indirect-batch <input.exe> [output] [--defer-prologue-file path] [--exclude-new-prologue-file path] [--preserve-baseline-layout] [--trial-seed-file path] [--isolate-trial-seeds] [--audit-flag-branches] [--protected-pc-file path]\n       win2win project <input.exe> <output> [indirect batch options]\n";return 2;}
        const std::string command=argv[1];
        const bool graph_export=command=="graph-export";
        if(!graph_export && command!="analyze" && command!="cfg" && command!="lift" && command!="dump-image" && command!="coverage" && command!="imports" && command!="preflight" && command!="explain-indirect" && command!="verify-indirect-batch" && command!="project")throw std::runtime_error("unknown command");
        const auto image=wr::Image::load(argv[2]);auto entry=image.entry;std::uint32_t budget=(command=="explain-indirect" || command=="verify-indirect-batch")?6500000:1000000;bool image_roots=true,partial=false,object_tables=false,data_tables=false,rtti_tables=false,prologues=false;
        wr::EmitProjectOptions project_options{};
        std::string output,name="recompiled";std::set<wr::Address> seeds,hot_entries;
        std::vector<std::filesystem::path> module_paths;
        std::set<std::string> com_requests;
        std::set<wr::Address> indirect_sites,defer_prologues,exclude_prologues,trial_seeds,protected_pcs;
        std::vector<std::filesystem::path> report_inputs;
        std::filesystem::path baseline_graph_path;
        std::string observation_path;
        bool indirect_summary=false, prove_literals=false, indirect_deep=false, preserve_layout=false;
        bool isolate_trial_seeds=false,audit_flag_branches=false,baseline_only=false;
        bool verify_batch=command=="verify-indirect-batch";
        for(int n=3;n<argc;++n) {
            const std::string arg=argv[n];
            if(arg=="--baseline-only") {
                if(command!="verify-indirect-batch")
                    throw std::runtime_error("--baseline-only requires verify-indirect-batch");
                baseline_only=true;
                continue;
            }
            if(arg=="--baseline-graph") {
                if(command!="verify-indirect-batch")
                    throw std::runtime_error("--baseline-graph requires verify-indirect-batch");
                if(++n>=argc || std::string_view(argv[n]).starts_with("--"))
                    throw std::runtime_error("option requires a value: "+arg);
                if(!baseline_graph_path.empty())throw std::runtime_error("duplicate --baseline-graph");
                baseline_graph_path=argv[n];
                for(const auto name:wr::graph_export_files)report_inputs.push_back(baseline_graph_path/name);
                continue;
            }
            if(arg=="--audit-flag-branches") {
                if(command!="verify-indirect-batch")
                    throw std::runtime_error("--audit-flag-branches requires verify-indirect-batch");
                audit_flag_branches=true;
                continue;
            }
            if(arg=="--isolate-trial-seeds") {
                if(command!="verify-indirect-batch")
                    throw std::runtime_error("--isolate-trial-seeds requires verify-indirect-batch");
                isolate_trial_seeds=true;
                continue;
            }
            if(arg=="--preserve-baseline-layout") {
                if(command!="verify-indirect-batch")
                    throw std::runtime_error("--preserve-baseline-layout requires verify-indirect-batch");
                preserve_layout=true;
                continue;
            }
            if(arg=="--exclude-new-prologue-file") {
                if(command!="verify-indirect-batch")
                    throw std::runtime_error("--exclude-new-prologue-file requires verify-indirect-batch");
                if(++n>=argc || std::string_view(argv[n]).starts_with("--"))
                    throw std::runtime_error("option requires a value: "+arg);
                report_inputs.emplace_back(argv[n]);
                load_seed_file(argv[n],exclude_prologues);
                if(exclude_prologues.empty())throw std::runtime_error("prologue exclusion file is empty");
                continue;
            }
            if((verify_batch || command=="project") &&
               (arg=="--trial-seed-file" || arg=="--defer-prologue-file" || arg=="--protected-pc-file" ||
                arg=="--indirect-observations")) {
                verify_batch=true;
                if(++n>=argc || std::string_view(argv[n]).starts_with("--"))
                    throw std::runtime_error("option requires a value: "+arg);
                const std::string value=argv[n];
                report_inputs.emplace_back(value);
                if(arg=="--trial-seed-file")load_seed_file(value,trial_seeds);
                else if(arg=="--protected-pc-file")load_seed_file(value,protected_pcs);
                else if(arg=="--defer-prologue-file")load_seed_file(value,defer_prologues);
                else {
                    if(!observation_path.empty())throw std::runtime_error("duplicate --indirect-observations");
                    observation_path=value;
                }
                continue;
            }
            if(command=="explain-indirect") {
                if(arg=="--summary"){indirect_summary=true;continue;}
                if(arg=="--prove-literals"){prove_literals=true;continue;}
                if(arg=="--deep"){indirect_deep=true;continue;}
                if(arg=="--site" || arg=="--site-file" || arg=="--indirect-observations") {
                    if(++n>=argc || std::string_view(argv[n]).starts_with("--"))
                        throw std::runtime_error("option requires a value: "+arg);
                    const std::string value=argv[n];
                    if(arg=="--site")indirect_sites.insert(number(value));
                    else if(arg=="--site-file") {
                        load_seed_file(value,indirect_sites);
                        report_inputs.emplace_back(value);
                    } else {
                        if(!observation_path.empty())throw std::runtime_error("duplicate --indirect-observations");
                        observation_path=value;
                        report_inputs.emplace_back(value);
                    }
                    continue;
                }
            }
            if(arg=="--com" && command=="preflight") {
                if(++n>=argc || std::string_view(argv[n]).starts_with("--"))
                    throw std::runtime_error("--com requires an interface or Interface::Method");
                com_requests.insert(argv[n]);continue;
            }
            if((command=="imports" || command=="preflight") && arg.starts_with("--") && arg!="--module")
                throw std::runtime_error("imports and preflight accept --module. Use --com Interface::Method with preflight.");
            if(arg=="--trap-unsupported"){partial=true;continue;}
            if(arg=="--entry-only"){image_roots=false;continue;}
            if(arg=="--discover-object-tables"){object_tables=true;continue;}
            if(arg=="--discover-data-tables"){data_tables=true;continue;}
            if(arg=="--discover-rtti"){rtti_tables=true;continue;}
            if(arg=="--discover-prologues"){prologues=true;continue;}
            if(arg=="--discover-all"){object_tables=true;data_tables=true;rtti_tables=true;prologues=true;continue;}
            if(arg=="--function-lift"){
                if(command!="project")throw std::runtime_error("--function-lift requires project");
                project_options.function_lift=true;continue;
            }
            if(arg=="--fast-codegen"){
                if(command!="project")throw std::runtime_error("--fast-codegen requires project");
                project_options.fast_codegen=true;continue;
            }
            if(arg=="--experimental-llvm-register-runs"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-register-runs requires project");
                project_options.llvm_register_runs=true;continue;
            }
            if(arg=="--llvm-coverage-pcs"){
                if(command!="project")throw std::runtime_error("--llvm-coverage-pcs requires project");
                project_options.llvm_coverage_pcs=true;continue;
            }
            if(arg=="--experimental-llvm-exact-aliases"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-exact-aliases requires project");
                project_options.llvm_exact_aliases=true;continue;
            }
            if(arg=="--experimental-llvm-fold-defined-null"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-fold-defined-null requires project");
                project_options.llvm_fold_defined_null=true;continue;
            }
            if(arg=="--experimental-llvm-mixed-register-runs"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-mixed-register-runs requires project");
                project_options.llvm_mixed_register_runs=true;continue;
            }
            if(arg=="--experimental-shared-retirement-tails"){
                if(command!="project")throw std::runtime_error("--experimental-shared-retirement-tails requires project");
                project_options.shared_retirement_tails=true;continue;
            }
            if(arg=="--experimental-deferred-cpp-stack"){
                if(command!="project")throw std::runtime_error("--experimental-deferred-cpp-stack requires project");
                project_options.deferred_cpp_stack=true;continue;
            }
            if(arg=="--experimental-llvm-memory-moves"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-memory-moves requires project");
                project_options.llvm_memory_moves=true;continue;
            }
            if(arg=="--experimental-llvm-packed-memory-runs"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-packed-memory-runs requires project");
                project_options.llvm_packed_memory_runs=true;continue;
            }
            if(arg=="--experimental-llvm-terminal-calls"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-terminal-calls requires project");
                project_options.llvm_terminal_calls=true;continue;
            }
            if(arg=="--experimental-llvm-terminal-returns"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-terminal-returns requires project");
                project_options.llvm_terminal_returns=true;continue;
            }
            if(arg=="--experimental-llvm-terminal-jcc"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-terminal-jcc requires project");
                project_options.llvm_terminal_jcc=true;continue;
            }
            if(arg=="--experimental-llvm-terminal-register-jcc"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-terminal-register-jcc requires project");
                project_options.llvm_terminal_register_jcc=true;continue;
            }
            if(arg=="--experimental-llvm-shared-terminal-flags"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-shared-terminal-flags requires project");
                project_options.llvm_shared_terminal_flags=true;continue;
            }
            if(arg=="--experimental-llvm-terminal-jumps"){
                if(command!="project")throw std::runtime_error("--experimental-llvm-terminal-jumps requires project");
                project_options.llvm_terminal_jumps=true;continue;
            }
            if(arg=="--incremental-layout"){
                if(command!="project")throw std::runtime_error("--incremental-layout requires project");
                project_options.incremental_layout=true;continue;
            }
            if(arg=="--experimental-unity-standalone-ranges"){
                if(command!="project")throw std::runtime_error("--experimental-unity-standalone-ranges requires project");
                project_options.unity_standalone_ranges=true;continue;
            }
            if(arg=="--incremental-range-kib"){
                if(command!="project" || n+1>=argc)
                    throw std::runtime_error("--incremental-range-kib requires project and a value");
                project_options.incremental_range_kib=number(argv[++n]);continue;
            }
            if(arg=="--guest-symbols"){
                if(command!="project")throw std::runtime_error("--guest-symbols requires project");
                project_options.guest_symbols=true;continue;
            }
            if(arg=="--refresh-project"){
                if(command!="project")throw std::runtime_error("--refresh-project requires project");
                project_options.refresh_project=true;continue;
            }
            if(arg=="--experimental-fast-x87-register-groups"){
                if(command!="project")throw std::runtime_error("--experimental-fast-x87-register-groups requires project");
                project_options.fast_x87_register_groups=true;continue;
            }
            if(arg=="--fast-x87"){
                if(command!="project")throw std::runtime_error("--fast-x87 requires project");
                project_options.fast_x87=true;continue;
            }
            if(arg=="--entry" || arg=="--max-instructions" || arg=="--name" || arg=="--seed" || arg=="--seed-file" || arg=="--hot-block" || arg=="--module" || arg=="--semantic-index" || arg=="--fast-x87-entry") {
                if(n+1>=argc)throw std::runtime_error("option requires a value: "+arg);
                const std::string value=argv[++n];
                if(arg=="--module")module_paths.emplace_back(value);
                else if(arg=="--seed")seeds.insert(number(value));
                else if(arg=="--seed-file") {
                    load_seed_file(value,seeds);
                    if(command=="explain-indirect" || command=="verify-indirect-batch" || command=="project")
                        report_inputs.emplace_back(value);
                }
                else if(arg=="--fast-x87-entry") {
                    if(command!="project")throw std::runtime_error("--fast-x87-entry requires project");
                    project_options.fast_x87_entries.insert(number(value));
                }
                else if(arg=="--semantic-index") {
                    if(command!="project")throw std::runtime_error("--semantic-index requires project");
                    load_semantic_index(value,project_options.semantic_index);
                }
                else if(arg=="--hot-block") {
                    if(command!="project")throw std::runtime_error("--hot-block requires project");
                    hot_entries.insert(number(value));
                }
                else if(arg=="--entry"){entry=number(value);image_roots=false;}
                else if(arg=="--max-instructions")budget=number(value);
                else name=value;
            } else if(arg.starts_with("--"))throw std::runtime_error("unknown option: "+arg);
            else if(output.empty())output=arg;else throw std::runtime_error("unexpected argument: "+arg);
        }
        if(graph_export && (output.empty() || std::filesystem::exists(output)))
            throw std::runtime_error("graph-export requires a new output directory");
        if(!output.empty()) {
            const auto out=std::filesystem::weakly_canonical(output);
            const auto aliases=[&](const std::filesystem::path& input) {
                const auto in=std::filesystem::weakly_canonical(input);
                return in==out || (std::filesystem::exists(in) && std::filesystem::exists(out) &&
                                   std::filesystem::equivalent(in,out));
            };
            if(aliases(argv[2]))throw std::runtime_error("refusing to overwrite the input executable");
            if(std::any_of(module_paths.begin(),module_paths.end(),aliases))
                throw std::runtime_error("refusing to overwrite an input module");
            if(std::any_of(report_inputs.begin(),report_inputs.end(),aliases))
                throw std::runtime_error("refusing to overwrite an indirect analysis input");
        }
        if(!module_paths.empty() && command!="project" && command!="coverage" && command!="imports" && command!="preflight" &&
           command!="verify-indirect-batch" && !graph_export)
            throw std::runtime_error("--module requires project, graph-export, coverage, imports, preflight, or verify-indirect-batch");
        if(command=="dump-image") {
            if(output.empty())throw std::runtime_error("dump-image needs an output path");
            const auto bytes=image.mapped();wr::write_file(output,std::string(reinterpret_cast<const char*>(bytes.data()),bytes.size()));return 0;
        }
        if(command=="analyze") {const auto text=image.json()+"\n";write_report(output,text);return 0;}
        if(command=="project" && output.empty())throw std::runtime_error("project requires an output directory");
        const auto modules=wr::plan_module_images(image,module_paths,command!="preflight" && !graph_export);
        if(command=="imports" || command=="preflight") {
            write_report(output,import_report(image,modules,command=="preflight",com_requests));
            return 0;
        }
        std::multimap<wr::Address,wr::IndirectObservation> observations;
        if(command=="explain-indirect") {
            if(indirect_sites.empty())throw std::runtime_error("explain-indirect requires --site or --site-file");
            if(!observation_path.empty())observations=load_indirect_observations(observation_path,image);
        }
        std::optional<wr::Graph> verified_graph;
        if(verify_batch) {
            if(baseline_only && (baseline_graph_path.empty() || isolate_trial_seeds || audit_flag_branches ||
                                !trial_seeds.empty() || !defer_prologues.empty() || !exclude_prologues.empty()))
                throw std::runtime_error("--baseline-only requires --baseline-graph and no trial options");
            if(isolate_trial_seeds && std::ranges::all_of(trial_seeds,[&](wr::Address root){return seeds.contains(root);}))
                throw std::runtime_error("--isolate-trial-seeds requires a new root in --trial-seed-file");
            if(!observation_path.empty()) {
                for(const auto& [source,observation]:load_indirect_observations(observation_path,image)) {
                    protected_pcs.insert(source);
                    protected_pcs.insert(observation.target);
                }
            }
            const bool scan_prologues=prologues || !defer_prologues.empty() || !exclude_prologues.empty();
            const auto scan=[&](const std::set<wr::Address>& roots,const std::set<wr::Address>* deferred,
                                const std::set<wr::Address>* excluded,
                                std::span<const wr::InstructionBoundary> layout,
                                std::vector<wr::CoverageImage>* image_report=nullptr) {
                auto primary=roots;
                for(const auto& module:modules) {
                    const auto base=module.image.base;
                    primary.erase(primary.lower_bound(base),primary.lower_bound(base+module.image.size));
                }
                auto graph=wr::discover(image,entry,budget,image_roots,primary,object_tables,data_tables,rtti_tables,
                                        scan_prologues,nullptr,deferred,excluded,layout);
                std::vector<wr::CoverageImage> analyzed_modules;
                if(image_report)image_report->push_back({wr::pe_module_name(argv[2]),wr::sha256(image.bytes),
                                                        image.base,image.size,false,true,graph.budget_exhausted});
                discover_modules(graph,modules,budget,object_tables,roots,image_report?image_report:&analyzed_modules,
                                 data_tables,rtti_tables,
                                 scan_prologues,true,layout);
                return graph;
            };
            std::string baseline_graph_sha;
            const auto scan_baseline=[&] {
                std::vector<wr::CoverageImage> images;
                auto graph=scan(seeds,nullptr,nullptr,{},baseline_graph_path.empty()?nullptr:&images);
                if(!baseline_graph_path.empty())
                    baseline_graph_sha=wr::require_graph_match(graph,images,seeds,
                                           {budget,image_roots,object_tables,data_tables,rtti_tables,scan_prologues},
                                           baseline_graph_path);
                return graph;
            };
            if(baseline_only) {
                (void)scan_baseline();
                std::ostringstream report;
                report<<R"({"schema":"win2win.baseline-graph-check.v1","matches":true,"input_sha256":)"
                      <<wr::quote(wr::sha256(image.bytes))<<R"(,"baseline_graph_sha256":)"
                      <<wr::quote(baseline_graph_sha)<<"}\n";
                write_report(output,report.view());
                return 0;
            }
            wr::BatchStrings strings;
            const auto baseline=wr::capture_indirect_ledger(scan_baseline(),strings);
            if((preserve_layout || !exclude_prologues.empty()) && baseline.budget_exhausted)
                throw std::runtime_error("trial safeguards require a complete baseline scan");
            trial_seeds.insert(seeds.begin(),seeds.end());
            for(const auto pc:exclude_prologues) {
                if(image.code(pc).empty())
                    throw std::runtime_error("prologue exclusion is outside primary image code: "+wr::hex(pc));
                if(trial_seeds.contains(pc) || protected_pcs.contains(pc) || baseline.roots.contains(pc) ||
                   std::ranges::binary_search(baseline.instructions,pc,{},&wr::BatchInstruction::pc))
                    throw std::runtime_error("cannot exclude an existing boundary or protected entry: "+wr::hex(pc));
                if(defer_prologues.contains(pc))
                    throw std::runtime_error("cannot both defer and exclude a prologue guess: "+wr::hex(pc));
            }
            const auto layout=preserve_layout?std::span<const wr::InstructionBoundary>(baseline.instructions):
                                              std::span<const wr::InstructionBoundary>();
            const auto image_sha=wr::sha256(image.bytes);
            if(isolate_trial_seeds) {
                std::ostringstream results;
                auto roots=seeds;
                bool first=true,all_accepted=true;
                for(const auto root:trial_seeds) {
                    if(seeds.contains(root))continue;
                    std::cerr<<"Verifying isolated trial root "<<wr::hex(root)<<'\n';
                    roots.insert(root);
                    const auto trial=scan(roots,&defer_prologues,&exclude_prologues,layout);
                    const auto result=wr::verify_indirect_batch(baseline,trial,strings,protected_pcs,roots,
                                                               image_sha,exclude_prologues,preserve_layout,audit_flag_branches,
                                                               baseline_graph_sha);
                    roots.erase(root);
                    if(!first)results<<',';
                    first=false;
                    all_accepted&=result.accepted;
                    results<<"{\"root\":"<<root<<",\"report\":"<<result.report<<'}';
                    std::cerr<<"Isolated trial root "<<wr::hex(root)<<(result.accepted?" accepted\n":" rejected\n");
                }
                std::ostringstream report;
                report<<R"({"schema":"win2win.indirect-seed-isolation.v1","input_sha256":)"<<wr::quote(image_sha);
                if(!baseline_graph_sha.empty())report<<R"(,"baseline_graph_sha256":)"<<wr::quote(baseline_graph_sha);
                report<<",\"accepted\":"<<(all_accepted?"true":"false")<<",\"trials\":["<<results.view()<<"]}\n";
                write_report(output,report.view());
                return all_accepted?0:3;
            }
            auto trial=scan(trial_seeds,&defer_prologues,&exclude_prologues,layout);
            const auto report=wr::verify_indirect_batch(baseline,trial,strings,protected_pcs,trial_seeds,
                                                         image_sha,exclude_prologues,preserve_layout,audit_flag_branches,
                                                         baseline_graph_sha);
            if(command=="verify-indirect-batch") {
                write_report(output,report.report);
                return report.accepted?0:3;
            }
            if(!report.accepted) {
                std::cerr<<report.report;
                return 3;
            }
            verified_graph.emplace(std::move(trial));
        }
        auto primary_seeds=seeds;
        for(const auto& module:modules) {
            const auto base=module.image.base;
            primary_seeds.erase(primary_seeds.lower_bound(base),primary_seeds.lower_bound(base+module.image.size));
        }
        auto g=verified_graph?std::move(*verified_graph):
            wr::discover(image,entry,budget,image_roots,primary_seeds,object_tables,data_tables,rtti_tables,prologues,
                         command=="explain-indirect"?&indirect_sites:nullptr);
        if(command=="explain-indirect") {
            write_report(output,wr::indirect_report(image,g,indirect_sites,observations,indirect_summary,prove_literals,indirect_deep));
            return g.budget_exhausted?3:0;
        }
        if(graph_export) {
            std::vector<wr::CoverageImage> images{
                {wr::pe_module_name(argv[2]),wr::sha256(image.bytes),image.base,image.size,
                 false,true,g.budget_exhausted}};
            discover_modules(g,modules,budget,object_tables,seeds,&images,data_tables,rtti_tables,prologues,true);
            wr::export_graph(g,images,seeds,{budget,image_roots,object_tables,data_tables,rtti_tables,prologues},output);
            return 0;
        }
        if(command=="coverage") {
            std::vector<wr::CoverageImage> images{
                {wr::pe_module_name(argv[2]),wr::sha256(image.bytes),image.base,image.size,
                 false,true,g.budget_exhausted}};
            if(!modules.empty())
                discover_modules(g,modules,budget,object_tables,seeds,&images,data_tables,rtti_tables,prologues);
            write_report(output,wr::coverage_json(g,images));
            const bool missing_seed=std::any_of(seeds.begin(),seeds.end(),
                [&](wr::Address seed){return !g.instructions.contains(seed);});
            return g.budget_exhausted || missing_seed?3:0;
        }
        if(command=="cfg") {const auto text=g.json(image);write_report(output,text);return g.budget_exhausted?3:0;}
        if(command=="project") {
            if(project_options.output_name.empty()) {
                const auto stem=std::filesystem::path(argv[2]).stem().string();
                if(!stem.empty())project_options.output_name=stem+" Recompiled";
            }
            if(!verified_graph)discover_modules(g,modules,budget,object_tables,seeds,nullptr,data_tables,rtti_tables,prologues);
            wr::emit_project(image,g,output,partial,modules,hot_entries,project_options);
            std::cout<<"generated native project with "<<g.instructions.size()<<" admitted instructions\n";
            return 0;
        }
        if(output.empty())throw std::runtime_error("lift needs an output C++ path");
        // Complete preflight before opening/truncating any output file.
        const auto source=wr::emit_cpp(g,name,partial);wr::write_file(output,source);
        std::cout<<"lifted "<<g.instructions.size()<<" instructions in "<<g.blocks.size()<<" blocks\n";return 0;
    } catch(const std::exception& e) {std::cerr<<"Win2Win: "<<e.what()<<'\n';return 1;}
}
