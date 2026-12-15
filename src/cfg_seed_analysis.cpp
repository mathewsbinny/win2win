#include "cfg_seed_analysis.hpp"
#include "lift_instruction.hpp"
#include <algorithm>
#include <cctype>
#include <iterator>

namespace wr::cfg_seed_analysis {
namespace {

bool speculative_opcode_allowed(const Instruction& ins) {
    if(ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return false;
    switch(ins.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_AAA: case ZYDIS_MNEMONIC_AAD: case ZYDIS_MNEMONIC_AAM: case ZYDIS_MNEMONIC_AAS:
    case ZYDIS_MNEMONIC_ARPL: case ZYDIS_MNEMONIC_BOUND: case ZYDIS_MNEMONIC_CLI: case ZYDIS_MNEMONIC_STI:
    case ZYDIS_MNEMONIC_DAA: case ZYDIS_MNEMONIC_DAS: case ZYDIS_MNEMONIC_HLT: case ZYDIS_MNEMONIC_IN:
    case ZYDIS_MNEMONIC_OUT: case ZYDIS_MNEMONIC_INSB: case ZYDIS_MNEMONIC_INSW: case ZYDIS_MNEMONIC_INSD:
    case ZYDIS_MNEMONIC_OUTSB: case ZYDIS_MNEMONIC_OUTSW: case ZYDIS_MNEMONIC_OUTSD:
    case ZYDIS_MNEMONIC_IRET: case ZYDIS_MNEMONIC_IRETD: case ZYDIS_MNEMONIC_INTO:
    case ZYDIS_MNEMONIC_LDS: case ZYDIS_MNEMONIC_LES: case ZYDIS_MNEMONIC_LFS:
    case ZYDIS_MNEMONIC_LGS: case ZYDIS_MNEMONIC_LSS: case ZYDIS_MNEMONIC_INT1:
    case ZYDIS_MNEMONIC_SALC: case ZYDIS_MNEMONIC_ENTER:
        return false;
    case ZYDIS_MNEMONIC_INT:
        return ins.decoded.operand_count_visible>=1 && ins.operands[0].type==ZYDIS_OPERAND_TYPE_IMMEDIATE &&
               ins.operands[0].imm.value.u==3;
    default:
        return true;
    }
}

} // namespace

std::optional<Address> readonly_pointer(const Image& image,Address slot,const std::set<Address>& loader_slots) {
    const auto offset=image.offset(slot,4);
    if(!offset)return {};
    const auto patched=loader_slots.lower_bound(slot>=3?slot-3:0);
    if(patched!=loader_slots.end() && *patched<=std::uint64_t(slot)+3)return {};

    const std::uint64_t rva=slot-image.base;
    const auto section=std::find_if(image.sections.begin(),image.sections.end(),[&](const Section& item){
        return rva>=item.rva && rva+4<=std::uint64_t(item.rva)+item.raw_size;
    });
    if(section==image.sections.end() || !(section->characteristics&0x40000000u))return {};
    // The loader combines section permissions for sections sharing a 4 KiB page.
    const auto page_begin=rva&~4095ull, page_end=(rva+4+4095u)&~4095ull;
    for(const auto& item:image.sections) {
        if((item.characteristics&0x80000000u) && item.span() && item.rva<page_end &&
           std::uint64_t(item.rva)+item.span()>page_begin)return {};
    }

    const auto pos=*offset;
    const auto& b=image.bytes;
    const Address target=Address(b[pos])|(Address(b[pos+1])<<8)|(Address(b[pos+2])<<16)|(Address(b[pos+3])<<24);
    if(image.code(target).empty())return {};
    return target;
}

bool is_msvc_crt_dll(std::string_view dll) {
    return dll == "msvcrt.dll" || dll == "msvcr70.dll" || dll == "msvcr71.dll" ||
           dll == "msvcr80.dll" || dll == "msvcr90.dll" || dll == "msvcr100.dll" ||
           dll == "msvcr110.dll" || dll == "msvcr120.dll" || dll == "ucrtbase.dll" ||
           dll == "msvcr70d.dll" || dll == "msvcr71d.dll" || dll == "msvcr80d.dll" ||
           dll == "msvcr90d.dll" || dll == "msvcr100d.dll" || dll == "msvcr110d.dll" ||
           dll == "msvcr120d.dll";
}

std::uint32_t seh_word(std::span<const std::uint8_t> bytes,std::size_t offset) {
    return Address(bytes[offset]) | Address(bytes[offset+1])<<8 |
        Address(bytes[offset+2])<<16 | Address(bytes[offset+3])<<24;
}

bool call_has_continuation(const Image& image,const Instruction& call) {
    if(call.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return true;
    std::optional<Address> slot=call.absolute_slot;
    if(call.target) {
        const auto thunk=image.code(*call.target);
        if(thunk.size()<6 || thunk[0]!=0xff || thunk[1]!=0x25)return true;
        slot=seh_word(thunk,2);
    }
    if(!slot)return true;
    const auto* import=image.import_at(*slot);
    if(!import || import->name!="_CxxThrowException")return true;
    auto dll=import->dll;
    for(auto& character:dll)character=char(std::tolower(static_cast<unsigned char>(character)));
    return !is_msvc_crt_dll(dll);
}

std::optional<InstructionBoundary> BaselineLayout::find_overlap(Address pc,unsigned size) const {
    const auto next=std::ranges::lower_bound(boundaries_,pc,{},&InstructionBoundary::pc);
    if(next!=boundaries_.end() && next->pc==pc)
        return next->size==size?std::nullopt:std::optional(*next);
    if(next!=boundaries_.begin()) {
        const auto& prior=*std::prev(next);
        if(std::uint64_t(prior.pc)+prior.size>pc)return prior;
    }
    if(next!=boundaries_.end() && std::uint64_t(pc)+size>next->pc)return *next;
    return {};
}

bool BaselineLayout::contains(Address pc) const {
    return std::ranges::binary_search(boundaries_,pc,{},&InstructionBoundary::pc);
}

std::vector<std::pair<Address,Address>> data_callback_targets(const Image& image,const Decoder& decoder,
                                                              const std::set<Address>& loader_slots) {
    const auto& b=image.bytes;
    const auto read_u32=[&](std::size_t off)->Address {
        return Address(b[off])|(Address(b[off+1])<<8)|(Address(b[off+2])<<16)|(Address(b[off+3])<<24);
    };
    std::vector<std::pair<Address,Address>> results;
    for(const auto& sec:image.sections) {
        if((sec.characteristics&0x20000000u) || !(sec.characteristics&0x80000000u) || sec.raw_size<4)continue;
        const std::size_t limit=std::min<std::size_t>(sec.raw_size,b.size()-std::min<std::size_t>(sec.raw_offset,b.size()));
        for(std::size_t off=0;off+4<=limit;off+=4) {
            const Address slot=image.base+sec.rva+Address(off);
            if(loader_slots.contains(slot))continue;
            const Address target=read_u32(sec.raw_offset+off);
            if((target&15u)!=0 || (target&0xffffu)==0 || image.code(target).empty())continue;
            if(target>image.base) {
                const auto prev=image.offset(target-1,1);
                if(!prev)continue;
                const auto pb=b[*prev];
                if(pb!=0xcc && pb!=0xc3 && pb!=0x90)continue;
            }
            if(!decoder.decode(image.code(target),target))continue;
            results.emplace_back(slot,target);
        }
    }
    return results;
}

// Trial-decodes the transitive direct-CFG closure of a heuristic candidate seed
// against the committed Graph without mutating g or emitting diagnostics.
// Rejects any seed that decodes invalidly, hits unbacked bytes, uses unsupported
// privileged/BCD opcodes, or overlaps any committed or trial instruction.
bool validate_speculative_seeds(const Image& image,const Decoder& decoder,const Graph& g,
                                std::span<const Address> seeds,std::size_t remaining_budget,const BaselineLayout& layout,
                                bool require_liftable,DecodeConflict* conflict) {
    std::map<Address,std::uint8_t> trial; // address -> decoded length
    std::vector<Address> stack(seeds.begin(),seeds.end());
    const std::size_t max_trial=std::min<std::size_t>(remaining_budget,65536u);
    std::map<Address,Address> parents;
    if(conflict)for(const auto seed:seeds)parents.emplace(seed,seed);
    const auto trace=[&](Address pc) {
        std::vector<Address> path;
        for(unsigned n=0;n<64;++n) {
            path.push_back(pc);
            const auto parent=parents.find(pc);
            if(parent==parents.end() || parent->second==pc)break;
            pc=parent->second;
        }
        std::reverse(path.begin(),path.end());
        return path;
    };
    while(!stack.empty()) {
        const Address a=stack.back();
        stack.pop_back();
        if(g.instructions.contains(a) || trial.contains(a))continue;
        if(trial.size()>=max_trial)return false;
        const auto overlap=[&](Address prior,unsigned length,bool prior_is_trial,
                               std::uint64_t end=0) {
            if(conflict) {
                if(!end) {
                    const auto instruction=decoder.decode(image.code(a),a);
                    end=std::uint64_t(a)+(instruction?instruction->decoded.length:0);
                }
                *conflict={a,prior,end,std::uint64_t(prior)+length,prior_is_trial,trace(a),{}};
                if(prior_is_trial)conflict->incumbent_trial_path=trace(prior);
            }
            return false;
        };
        const auto g_succ=g.instructions.lower_bound(a);
        if(g_succ!=g.instructions.begin()) {
            const auto& p=std::prev(g_succ)->second;
            if(std::uint64_t(p.address)+p.decoded.length>a)return overlap(p.address,p.decoded.length,false);
        }
        const auto t_succ=trial.lower_bound(a);
        if(t_succ!=trial.begin()) {
            const auto prev=std::prev(t_succ);
            if(std::uint64_t(prev->first)+prev->second>a)return overlap(prev->first,prev->second,true);
        }
        const auto bytes=image.code(a);
        if(bytes.empty())return false;
        const auto decoded=decoder.decode(bytes,a);
        if(!decoded || !speculative_opcode_allowed(*decoded) ||
           (require_liftable && !lift_instruction::can_lower(*decoded)))return false;
        const auto end=std::uint64_t(a)+decoded->decoded.length;
        if(const auto reserved=layout.overlap(a,decoded->decoded.length))
            return overlap(reserved->pc,reserved->size,false,end);
        if(g_succ!=g.instructions.end() && end>g_succ->first)
            return overlap(g_succ->first,g_succ->second.decoded.length,false,end);
        if(t_succ!=trial.end() && end>t_succ->first)
            return overlap(t_succ->first,t_succ->second,true,end);
        trial.emplace(a,std::uint8_t(decoded->decoded.length));
        const Address next=decoded->next();
        const auto enqueue=[&](Address to) {
            if(conflict)parents.try_emplace(to,a);
            stack.push_back(to);
        };
        if(decoded->flow==Flow::normal) {
            enqueue(next);
        } else if(decoded->flow==Flow::call || decoded->flow==Flow::conditional) {
            if(decoded->flow!=Flow::call || call_has_continuation(image,*decoded))enqueue(next);
            if(decoded->target)enqueue(*decoded->target);
        } else if(decoded->flow==Flow::jump && decoded->target) {
            enqueue(*decoded->target);
        }
    }
    return !trial.empty();
}

bool validate_speculative_seed(const Image& image,const Decoder& decoder,const Graph& graph,
                               Address seed,std::size_t remaining_budget,const BaselineLayout& layout) {
    if(graph.instructions.contains(seed))return false;
    return validate_speculative_seeds(image,decoder,graph,std::span(&seed,1),remaining_budget,layout);
}

std::vector<std::pair<Address,Address>> rtti_and_rdata_vtable_targets(const Image& image,const Decoder& decoder,
                                                                      const std::set<Address>& loader_slots) {
    const auto& b=image.bytes;
    const auto read_u32=[&](std::size_t off)->Address {
        return Address(b[off])|(Address(b[off+1])<<8)|(Address(b[off+2])<<16)|(Address(b[off+3])<<24);
    };
    const auto is_clean_code_ptr=[&](Address target)->bool {
        if((target&15u)!=0 || (target&0xffffu)==0 || image.code(target).empty())return false;
        if(target>image.base) {
            const auto prev=image.offset(target-1,1);
            if(!prev)return false;
            const auto pb=b[*prev];
            if(pb!=0xcc && pb!=0xc3 && pb!=0x90)return false;
        }
        return decoder.decode(image.code(target),target).has_value();
    };
    std::vector<std::pair<Address,Address>> results;
    std::set<Address> seen;
    for(const auto& sec:image.sections) {
        // Read-only initialized non-executable sections (.rdata)
        if((sec.characteristics&0x20000000u) || (sec.characteristics&0x80000000u) || sec.raw_size<8)continue;
        const std::size_t limit=std::min<std::size_t>(sec.raw_size,b.size()-std::min<std::size_t>(sec.raw_offset,b.size()));
        // Pass 1: MSVC RTTICompleteObjectLocator -> vtable runs
        for(std::size_t off=0;off+8<=limit;off+=4) {
            const Address col_va=read_u32(sec.raw_offset+off);
            const auto col_off=image.offset(col_va,20);
            if(!col_off)continue;
            if(read_u32(*col_off)!=0)continue; // signature == 0 for 32-bit MSVC RTTI
            const Address td_va=read_u32(*col_off+12);
            const Address chd_va=read_u32(*col_off+16);
            const auto td_off=image.offset(td_va,12);
            if(!td_off || !image.offset(chd_va,16))continue;
            if(b[*td_off+8]!='.' || b[*td_off+9]!='?')continue;
            for(std::size_t voff=off+4;voff+4<=limit;voff+=4) {
                const Address slot=image.base+sec.rva+Address(voff);
                if(loader_slots.contains(slot))break;
                const Address target=read_u32(sec.raw_offset+voff);
                if(image.code(target).empty() || !decoder.decode(image.code(target),target))break;
                if(seen.insert(target).second)results.emplace_back(slot,target);
            }
        }
        // Pass 2: Clean >= 2 consecutive 16-byte-aligned .text function-pointer runs (/GR- vtables)
        std::vector<std::pair<Address,Address>> run;
        for(std::size_t off=0;off+4<=limit;off+=4) {
            const Address slot=image.base+sec.rva+Address(off);
            const Address target=read_u32(sec.raw_offset+off);
            if(!loader_slots.contains(slot) && is_clean_code_ptr(target)) {
                run.emplace_back(slot,target);
            } else {
                if(run.size()>=2) {
                    for(const auto& item:run)
                        if(seen.insert(item.second).second)results.push_back(item);
                }
                run.clear();
            }
        }
        if(run.size()>=2) {
            for(const auto& item:run)
                if(seen.insert(item.second).second)results.push_back(item);
        }
    }
    return results;
}

std::vector<Address> linear_prologue_targets(const Image& image,const Graph& g) {
    const auto& b=image.bytes;
    std::vector<Address> results;
    for(const auto& sec:image.sections) {
        if(!(sec.characteristics&0x20000000u) || sec.raw_size<16)continue;
        const std::size_t limit=std::min<std::size_t>(sec.raw_size,b.size()-std::min<std::size_t>(sec.raw_offset,b.size()));
        const Address base_va=image.base+sec.rva;
        for(std::size_t off=0;off+1<limit;off+=16) {
            const Address va=base_va+Address(off);
            if((va&15u)!=0 || g.instructions.contains(va))continue;
            if(off>0) {
                const auto pb=b[sec.raw_offset+off-1];
                if(pb!=0xcc && pb!=0x90 && pb!=0xc3)continue;
            }
            const auto b0=b[sec.raw_offset+off];
            // Skip padding/null/trivial single-byte traps; validate_speculative_seed
            // will trial-decode the full transitive closure and reject any non-code
            // or overlapping candidate with zero diagnostics.
            if(b0==0xcc || b0==0x00 || b0==0x90)continue;
            results.push_back(va);
        }
    }
    return results;
}

} // namespace wr::cfg_seed_analysis
