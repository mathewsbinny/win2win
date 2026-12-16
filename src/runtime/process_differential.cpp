#include "process_differential.hpp"
#include "diagnostics.hpp"
#include "win2win/interpreter.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace wr::detail {
namespace {

std::vector<std::uint8_t> parse_hex_bytes(const std::string& hex_str) {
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
}

std::string to_hex(std::span<const std::uint8_t> bytes) {
    constexpr char d[]="0123456789abcdef";
    std::string s;s.reserve(bytes.size()*2);
    for(auto b:bytes){s.push_back(d[b>>4]);s.push_back(d[b&15]);}
    return s;
}

// The optional generated-vector policy owns only these two RW scratch
// ranges. Its stable layout is shared with tools/diff_unicorn.py.
constexpr std::array generated_arenas{
    std::pair<U32,U32>{0x28000000u,0x10000u},
    std::pair<U32,U32>{0x29000000u,0x1000u},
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

std::vector<DiffCase> read_cases(const std::filesystem::path& spec_path,bool& normalize_arenas) {
    std::ifstream in(spec_path);
    if(!in)throw std::runtime_error("cannot open diff spec: "+spec_path.string());
    std::vector<DiffCase> cases;
    DiffCase cur;
    std::string line;
    while(std::getline(in,line)) {
        if(!line.empty() && line.back()=='\r')line.pop_back();
        if(line.empty() || line[0]=='#')continue;
        if(line=="---"){if(cur.active){cases.push_back(std::move(cur));cur=DiffCase{};}continue;}
        std::istringstream ls(line);
        std::string key;ls>>key;
        if(key=="generated-arenas-v1") {
            std::string trailing;
            if(normalize_arenas || cur.active || !cases.empty() || ls>>trailing)
                throw std::runtime_error("generated-arenas-v1 must appear once before all cases");
            normalize_arenas=true;
            continue;
        }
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
    return cases;
}

} // namespace

void run_process_differential(Process& process,const Image& image,std::span<const LiftedImage> modules,
                              StepFunction step,PageSliceFunction slice_step,
                              const std::filesystem::path& spec_path,const std::filesystem::path& output_path) {
    if constexpr (!track_defined_flags)
        throw std::runtime_error("Differential replay requires WIN2WIN_TRACK_DEFINED_FLAGS=ON");
    bool normalize_arenas=false;
    const auto cases=read_cases(spec_path,normalize_arenas);
    process.memory.set_single_threaded(true);
    if(normalize_arenas) {
        for(const auto& [base,size]:generated_arenas)
            if(!process.memory.available(base,size))
                throw std::runtime_error("generated differential arena overlaps a guest memory reservation");
        for(const auto& [base,size]:generated_arenas)
            process.memory.map(base,size,Memory::Read|Memory::Write);
    }
    // Snapshot writable PE image sections once so each case starts with clean .data/.bss.
    struct SectionSnapshot { U32 va; std::vector<std::uint8_t> bytes; };
    std::vector<SectionSnapshot> writable_snapshots;
    const auto snapshot_writable=[&](const Image& mod) {
        for(const auto& sec:mod.sections) {
            if(!(sec.characteristics&0x80000000u) || !sec.span())continue;
            const U32 va=mod.base+sec.rva;
            const std::size_t len=std::size_t(sec.span());
            std::vector<std::uint8_t> buf(len);
            process.memory.copy_out(va,buf);
            writable_snapshots.push_back({va,std::move(buf)});
        }
    };
    snapshot_writable(image);
    for(const auto& mod:modules)snapshot_writable(mod.image);
    std::ostringstream out;
    out<<"{\"schema\":\"win2win.diff-results.v1\"";
    if(normalize_arenas)
        out<<",\"generated_arena_policy\":\"win2win.diff-generated-arenas.v1\"";
    out<<",\"cases\":[";
    for(std::size_t ci=0;ci<cases.size();++ci) {
        if(ci) {
            out<<',';
            for(const auto& snap:writable_snapshots)
                process.memory.copy_in(snap.va,snap.bytes);
        }
        const auto& dc=cases[ci];
        if(normalize_arenas)
            for(const auto& [base,size]:generated_arenas)process.memory.fill(base,size,0);
        for(const auto& [addr,bytes]:dc.mem) {
            if(bytes.empty())continue;
            if(normalize_arenas) {
                const auto in_arena=[&](const auto& arena) {
                    return addr>=arena.first &&
                        std::uint64_t(addr)+bytes.size()<=std::uint64_t(arena.first)+arena.second;
                };
                if(!std::ranges::any_of(generated_arenas,in_arena))
                    throw std::runtime_error("generated differential input bytes are outside the normalized arenas");
            } else {
                const U32 start_page=addr&~4095u;
                const U32 end_page=U32(((std::uint64_t(addr)+bytes.size()+4095ull)&~4095ull));
                for(U32 p=start_page;p<end_page;p+=4096u) {
                    if(process.memory.available(p,4096u))
                        process.memory.map(p,4096u,Memory::Read|Memory::Write);
                }
            }
            process.memory.copy_in(addr,bytes);
        }
        process.cpu.r=dc.regs;
        process.cpu.eip=dc.entry;
        process.cpu.flags=dc.flags;
        process.cpu.defined_flags=STATUS_FLAGS;
        process.cpu.fp=FpState{};
        process.cpu.fp.put32(24,dc.mxcsr);
        for(unsigned i=0;i<8;++i)
            std::copy_n(dc.xmm[i].data(),16,process.cpu.fp.bytes.data()+160+i*16);
        struct StubCall {
            U32 target, return_address, esp, ecx, edx;
            std::vector<U32> args;
        };
        std::vector<StubCall> stub_calls;
        for(const auto& stub:dc.stubs) {
            process.register_guest_hook(stub.address,[stub,&stub_calls](Process& proc)->bool {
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
        std::uint64_t fallback_attempts=0, fallback_retired=0;
        bool ok=true;
        std::string err, fkind;
        U32 faddr=0, access=0;
        try {
            while(process.cpu.eip!=dc.sentinel) {
                if(!rem)throw GuestFault(FaultKind::budget,process.cpu.eip,"diff budget exhausted");
                if(process.has_guest_hook(process.cpu.eip) && process.dispatch_guest_hook()) {
                    --rem;
                    ++executed;
                    continue;
                }
                const auto step_missing_translation = [&] {
                    const U32 pc=process.cpu.eip;
                    process.memory.check(pc,1,Memory::Execute);
                    if(process.options.fallback_interpreter) {
                        ++fallback_attempts;
                        if(wr::interpret_one(process.cpu,process.memory,rem,true)) {
                            ++fallback_retired;
                            return;
                        }
                    }
                    throw GuestFault(FaultKind::untranslated,pc,"untranslated diff target");
                };
                if(slice_step) {
                    PageSliceRun slice{};
                    slice.limit=process.guest_hook_on_page(process.cpu.eip)?1u:unsigned(std::min<std::uint64_t>(rem,256u));
                    slice.allow_cross_page=dc.stubs.empty();
                    // Instruction 0 of a slice does not decrement `rem` inside slice_step;
                    // instructions 1..limit-1 decrement `rem` once each (total == slice.completed).
                    --rem;
                    try {
                        slice_step(process.cpu,process.memory,rem,slice);
                    } catch(...) {
                        executed+=slice.completed;
                        throw;
                    }
                    if(!slice.completed) {
                        step_missing_translation();
                        ++slice.completed;
                    }
                    executed+=slice.completed;
                } else {
                    --rem;
                    if(!step(process.cpu,process.memory,rem))step_missing_translation();
                    ++executed;
                }
            }
        } catch(const GuestFault& gf) {
            ok=false;err=gf.what();fkind=fault_name(gf.kind);faddr=gf.address;
            if(gf.kind==FaultKind::memory)access=gf.memory_access;
        } catch(const std::exception& ex) {
            ok=false;err=ex.what();fkind="exception";
        }
        for(const auto& stub:dc.stubs)process.unregister_guest_hook(stub.address);
        out<<"{\"ok\":"<<(ok?"true":"false")
           <<",\"entry\":"<<dc.entry
           <<",\"eip\":"<<process.cpu.eip
           <<",\"executed_instructions\":"<<executed
           <<",\"regs\":["<<process.cpu.r[0]<<','<<process.cpu.r[1]<<','<<process.cpu.r[2]<<','<<process.cpu.r[3]
           <<','<<process.cpu.r[4]<<','<<process.cpu.r[5]<<','<<process.cpu.r[6]<<','<<process.cpu.r[7]<<']'
           <<",\"flags\":"<<process.cpu.flags
           <<",\"defined_flags\":"<<process.cpu.defined_flags
           <<",\"mxcsr\":"<<process.cpu.fp.get32(24)
           <<",\"fsw\":"<<process.cpu.fp.get16(2)
           <<",\"st\":[";
        for(unsigned i=0;i<8;++i) {
            if(i)out<<',';
            out<<quote(to_hex(std::span(process.cpu.fp.bytes).subspan(32+i*16,10)));
        }
        out<<"],\"xmm\":[";
        for(unsigned i=0;i<8;++i) {
            if(i)out<<',';
            out<<quote(to_hex(std::span(process.cpu.fp.bytes).subspan(160+i*16,16)));
        }
        out<<']';
        if(process.options.fallback_interpreter)
            out<<",\"fallback_attempts\":"<<fallback_attempts
               <<",\"fallback_interpreted_instructions\":"<<fallback_retired;
        out<<",\"stub_calls\":[";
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
            if(dl)process.memory.copy_out(da,buf);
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
    write_file(output_path.string(),out.str());
}

} // namespace wr::detail
