#include "win2win/core.hpp"
#include "win2win/hash.hpp"
#include "win2win/process.hpp"
#include <fstream>
#include <iostream>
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
ImportCoverage import_coverage(std::string_view dll,std::string_view symbol,wr::Process::ImportSupport support,
                               bool lifted,bool delay) {
    using Support=wr::Process::ImportSupport;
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
    // Inspect the same registry used by generated programs, before loading a
    // guest image can install unresolved placeholders. No guest code executes.
    const wr::Process registry([](wr::Cpu&, wr::Memory&, std::uint64_t&) { return false; });
    using Support = wr::Process::ImportSupport;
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
        auto support = registry.import_support(entry.dll, symbol);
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
                  <<",\"status\":"<<wr::quote(registry.has_com_registration(name)?"registered":"unresolved")<<'}';
        }
        report<<"]}";
    }
    report << "}\n";
    return report.str();
}

void discover_modules(wr::Graph& graph,std::span<const wr::LiftedImage> modules,std::size_t budget,bool object_tables,
                      const std::set<wr::Address>& seeds,std::vector<wr::CoverageImage>* report=nullptr,bool data_tables=false,
                      bool rtti_tables=false,bool prologues=false) {
    for(const auto& module:modules) {
        const auto& image=module.image;
        wr::CoverageImage status{module.name,module.sha256,image.base,image.size,true,true,false};
        if(image.entry==image.base && image.exports.empty()) {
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
        const auto start=image.entry==image.base?*image.exports.begin():image.entry;
        const std::set<wr::Address> module_seeds(seeds.lower_bound(image.base),seeds.lower_bound(image.base+image.size));
        auto dll=wr::discover(image,start,budget-graph.instructions.size(),true,module_seeds,object_tables,data_tables,rtti_tables,prologues);
        status.budget_exhausted=dll.budget_exhausted;
        if(report)report->push_back(std::move(status));
        graph.budget_exhausted|=dll.budget_exhausted;
        graph.instructions.merge(dll.instructions);
        graph.blocks.merge(dll.blocks);
        graph.roots.merge(dll.roots);
        graph.function_candidates.merge(dll.function_candidates);
        graph.diagnostics.insert(graph.diagnostics.end(),dll.diagnostics.begin(),dll.diagnostics.end());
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
        if(argc<3){std::cerr<<"usage: win2win analyze|cfg|lift|dump-image|coverage|imports|preflight|project <input.exe> [output] [--entry 0xVA] [--max-instructions N] [--name identifier] [--entry-only] [--discover-object-tables] [--seed 0xVA] [--seed-file path] [--hot-block 0xVA] [--fast-x87-entry 0xVA] [--incremental-layout] [--refresh-project] [--trap-unsupported] [--module helper.dll]\n";return 2;}
        const std::string command=argv[1];
        if(command!="analyze" && command!="cfg" && command!="lift" && command!="dump-image" && command!="coverage" && command!="imports" && command!="preflight" && command!="project")throw std::runtime_error("unknown command");
        const auto image=wr::Image::load(argv[2]);auto entry=image.entry;std::uint32_t budget=1000000;bool image_roots=true,partial=false,object_tables=false,data_tables=false,rtti_tables=false,prologues=false;
        wr::EmitProjectOptions project_options{};
        std::string output,name="recompiled";std::set<wr::Address> seeds,hot_entries;
        std::vector<std::filesystem::path> module_paths;
        std::set<std::string> com_requests;
        for(int n=3;n<argc;++n) {
            const std::string arg=argv[n];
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
            if(arg=="--incremental-layout"){
                if(command!="project")throw std::runtime_error("--incremental-layout requires project");
                project_options.incremental_layout=true;continue;
            }
            if(arg=="--guest-symbols"){
                if(command!="project")throw std::runtime_error("--guest-symbols requires project");
                project_options.guest_symbols=true;continue;
            }
            if(arg=="--refresh-project"){
                if(command!="project")throw std::runtime_error("--refresh-project requires project");
                project_options.refresh_project=true;continue;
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
                else if(arg=="--seed-file")load_seed_file(value,seeds);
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
        }
        if(!module_paths.empty() && command!="project" && command!="coverage" && command!="imports" && command!="preflight")
            throw std::runtime_error("--module is supported by project, coverage, and imports");
        if(command=="dump-image") {
            if(output.empty())throw std::runtime_error("dump-image needs an output path");
            const auto bytes=image.mapped();wr::write_file(output,std::string(reinterpret_cast<const char*>(bytes.data()),bytes.size()));return 0;
        }
        if(command=="analyze") {const auto text=image.json()+"\n";write_report(output,text);return 0;}
        if(command=="project" && output.empty())throw std::runtime_error("project requires an output directory");
        const auto modules=wr::plan_module_images(image,module_paths,command!="preflight");
        if(command=="imports" || command=="preflight") {
            write_report(output,import_report(image,modules,command=="preflight",com_requests));
            return 0;
        }
        auto primary_seeds=seeds;
        for(const auto& module:modules) {
            const auto base=module.image.base;
            primary_seeds.erase(primary_seeds.lower_bound(base),primary_seeds.lower_bound(base+module.image.size));
        }
        auto g=wr::discover(image,entry,budget,image_roots,primary_seeds,object_tables,data_tables,rtti_tables,prologues);
        if(command=="coverage") {
            std::vector<wr::CoverageImage> images;
            if(!modules.empty()) {
                images.push_back({wr::pe_module_name(argv[2]),wr::sha256(image.bytes),image.base,image.size,
                                  false,true,g.budget_exhausted});
                discover_modules(g,modules,budget,object_tables,seeds,&images,data_tables,rtti_tables,prologues);
            }
            write_report(output,wr::coverage_json(g,images));
            return g.budget_exhausted?3:0;
        }
        if(command=="cfg") {const auto text=g.json(image);write_report(output,text);return g.budget_exhausted?3:0;}
        if(command=="project") {
            if(project_options.output_name.empty()) {
                const auto stem=std::filesystem::path(argv[2]).stem().string();
                if(!stem.empty())project_options.output_name=stem+" Recompiled";
            }
            discover_modules(g,modules,budget,object_tables,seeds,nullptr,data_tables,rtti_tables,prologues);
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
