#include "win2win/core.hpp"
#include "win2win/call_summary.hpp"
#include <algorithm>
#include <cctype>
#include <deque>
#include <functional>
#include <queue>
#include <sstream>
#include <stdexcept>

namespace wr {
bool can_lift_instruction(const Instruction& instruction);

namespace {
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

bool has_msvc_rtti_locator(const Image& image,Address table,const std::set<Address>& loader_slots) {
    if(table<4)return false;
    const auto loc_slot=table-4;
    const auto loc_off=image.offset(loc_slot,4);
    if(!loc_off)return false;
    const auto patched=loader_slots.lower_bound(loc_slot>=3?loc_slot-3:0);
    if(patched!=loader_slots.end() && *patched<=std::uint64_t(loc_slot)+3)return false;
    const auto& b=image.bytes;
    const auto read_u32=[&](std::size_t off)->Address {
        return Address(b[off])|(Address(b[off+1])<<8)|(Address(b[off+2])<<16)|(Address(b[off+3])<<24);
    };
    const Address loc_va=read_u32(*loc_off);
    const auto struct_off=image.offset(loc_va,20);
    if(!struct_off)return false;
    const Address sig=read_u32(*struct_off);
    const Address v_off=read_u32(*struct_off+4);
    const Address cd_off=read_u32(*struct_off+8);
    const Address p_td=read_u32(*struct_off+12);
    const Address p_chd=read_u32(*struct_off+16);
    if(sig!=0 || v_off>0x100000u || cd_off>0x100000u || !image.offset(p_chd,16))return false;
    const auto td_off=image.offset(p_td,12);
    if(!td_off)return false;
    if(read_u32(*td_off+4)!=0)return false;
    return b[*td_off+8]=='.' && b[*td_off+9]=='?' && b[*td_off+10]=='A';
}

struct RelocCodeTarget {
    Address slot{};
    Address target{};
    bool function_entry{};
};

std::vector<RelocCodeTarget> reloc_code_targets(const Image& image,const Decoder& decoder,
                                                const std::set<Address>& loader_slots) {
    const auto dir=image.directories[5];
    if(!dir.rva || dir.size<8 || std::uint64_t(dir.rva)+dir.size>image.size)return {};
    const auto& b=image.bytes;
    const auto read_u16=[&](std::size_t off)->std::uint16_t {
        return std::uint16_t(b[off])|(std::uint16_t(b[off+1])<<8);
    };
    const auto read_u32=[&](std::size_t off)->std::uint32_t {
        return std::uint32_t(b[off])|(std::uint32_t(b[off+1])<<8)|
               (std::uint32_t(b[off+2])<<16)|(std::uint32_t(b[off+3])<<24);
    };
    std::vector<std::pair<Address,Address>> raw;
    const auto end=std::uint64_t(dir.rva)+dir.size;
    for(std::uint64_t cursor=dir.rva;cursor+8<=end;) {
        const auto hdr=image.offset(image.base+Address(cursor),8);
        if(!hdr)break;
        const auto page_rva=read_u32(*hdr);
        const auto block_size=read_u32(*hdr+4);
        if(block_size<8 || (block_size&1u) || cursor+block_size>end)break;
        const auto entries_off=image.offset(image.base+Address(cursor+8),block_size-8);
        if(!entries_off)break;
        const std::size_t count=(block_size-8)/2;
        for(std::size_t i=0;i<count;++i) {
            const auto entry=read_u16(*entries_off+i*2);
            if((entry>>12)!=3u)continue; // IMAGE_REL_BASED_HIGHLOW
            const std::uint64_t slot64=std::uint64_t(image.base)+page_rva+(entry&0x0fffu);
            if(slot64>UINT32_MAX)continue;
            const auto slot=Address(slot64);
            if(!image.code(slot).empty())continue; // skip code-immediate relocs
            const auto target=readonly_pointer(image,slot,loader_slots);
            if(!target)continue;
            if(!decoder.decode(image.code(*target),*target))continue;
            raw.emplace_back(slot,*target);
        }
        cursor+=block_size;
    }
    if(raw.empty())return {};
    std::sort(raw.begin(),raw.end());
    std::vector<RelocCodeTarget> accepted;
    const auto clean_boundary=[&](Address target)->bool {
        if((target&15u)==0)return true;
        if(target>image.base) {
            if(const auto prev=image.offset(target-1,1)) {
                const auto byte=b[*prev];
                if(byte==0xcc || byte==0x90 || byte==0xc3)return true;
            }
        }
        return false;
    };
    for(std::size_t i=0;i<raw.size();++i) {
        const bool adjacent_prev=i>0 && raw[i-1].first+4==raw[i].first;
        const bool adjacent_next=i+1<raw.size() && raw[i].first+4==raw[i+1].first;
        const bool is_entry=clean_boundary(raw[i].second);
        if(adjacent_prev || adjacent_next || is_entry)
            accepted.push_back({raw[i].first,raw[i].second,is_entry});
    }
    return accepted;
}

std::vector<Address> object_dispatch_targets(const Image& image,const Instruction& store,
                                             const std::set<Address>& loader_slots) {
    if(store.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV || store.decoded.address_width!=32)return {};
    const auto& dst=store.operands[0];
    const auto& src=store.operands[1];
    if(dst.type!=ZYDIS_OPERAND_TYPE_MEMORY || dst.size!=32 ||
       dst.mem.base==ZYDIS_REGISTER_NONE || dst.mem.base==ZYDIS_REGISTER_ESP ||
       dst.mem.base==ZYDIS_REGISTER_EBP || dst.mem.index!=ZYDIS_REGISTER_NONE ||
       dst.mem.segment==ZYDIS_REGISTER_FS || dst.mem.segment==ZYDIS_REGISTER_GS ||
       dst.mem.disp.value<0 || dst.mem.disp.value>4096 || (dst.mem.disp.value&3)!=0 ||
       src.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || src.imm.is_relative)return {};
    const auto table=Address(src.imm.value.u);
    if((table&3u) || !image.code(table).empty())return {};
    const bool rtti_backed=has_msvc_rtti_locator(image,table,loader_slots);

    // MSVC constructors initialize primary and subobject vftable pointers with
    // absolute read-only table addresses. Treat contiguous read-only code
    // pointers as candidate entries and retain runtime target validation.
    std::vector<Address> targets;
    constexpr unsigned max_entries=128;
    for(unsigned i=0;i<max_entries;++i) {
        const auto slot=std::uint64_t(table)+i*4u;
        if(slot>UINT32_MAX)break;
        if(i>0 && has_msvc_rtti_locator(image,Address(slot),loader_slots))break;
        const auto target=readonly_pointer(image,Address(slot),loader_slots);
        if(!target || *target==store.address)break;
        targets.push_back(*target);
    }
    if(targets.size()<(rtti_backed?1u:2u))return {};
    return targets;
}

std::optional<Address> register_target(const Image& image,const Instruction& move,
                                       ZydisRegister target_register,const std::set<Address>& loader_slots) {
    if(move.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV || move.flow!=Flow::normal)return {};
    const auto& dst=move.operands[0];
    const auto& src=move.operands[1];
    if(dst.type!=ZYDIS_OPERAND_TYPE_REGISTER || dst.size!=32 || dst.reg.value!=target_register)return {};
    if(src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative) {
        const auto target=Address(src.imm.value.u);
        if(!image.code(target).empty())return target;
    }
    if(src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.size==32 && src.mem.base==ZYDIS_REGISTER_NONE &&
       src.mem.index==ZYDIS_REGISTER_NONE && src.mem.segment!=ZYDIS_REGISTER_FS && src.mem.segment!=ZYDIS_REGISTER_GS) {
        auto slot=Address(src.mem.disp.value);
        if(move.decoded.address_width==16)slot&=0xffffu;
        return readonly_pointer(image,slot,loader_slots);
    }
    return {};
}

using InstructionPosition=std::map<Address,Instruction>::const_iterator;

std::optional<Address> returned_literal_target(const Graph& graph,InstructionPosition at) {
    const auto& transfer=at->second;
    if(transfer.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
       transfer.operands[0].type!=ZYDIS_OPERAND_TYPE_REGISTER ||
       transfer.operands[0].reg.value!=ZYDIS_REGISTER_EAX || at==graph.instructions.begin())return {};
    const auto& call=std::prev(at)->second;
    if(call.next()!=transfer.address || call.flow!=Flow::call || !call.target ||
       call.decoded.operand_width!=32 || call.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return {};
    const auto summary=summarize_direct_callee(graph,*call.target,8);
    if(!summary || !summary->returned_literal || summary->stack_pop_bytes ||
       !summary->field_writes.empty())return {};
    const auto target=*summary->returned_literal;
    if(!graph.instructions.contains(target))return {};
    return target;
}

bool writes_register(const ZydisDecodedOperand& operand,ZydisRegister reg) {
    return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
        (operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
        ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,operand.reg.value)==reg;
}

bool writes_register(const Instruction& instruction,ZydisRegister reg) {
    const auto operands=std::span(instruction.operands).first(instruction.decoded.operand_count);
    return std::any_of(operands.begin(),operands.end(),
        [reg](const auto& operand){return writes_register(operand,reg);});
}

using IncomingEdges=std::map<Address,std::vector<std::size_t>>;

struct TrackedMemSlot {
    ZydisRegister base{ZYDIS_REGISTER_NONE};
    ZydisRegister index{ZYDIS_REGISTER_NONE};
    std::uint8_t scale{};
    std::int64_t disp{};
    std::uint16_t size{};
    bool operator==(const TrackedMemSlot&) const = default;
    auto operator<=>(const TrackedMemSlot&) const = default;
};

std::optional<TrackedMemSlot> as_tracked_mem(const ZydisDecodedOperand& op) {
    if(op.type!=ZYDIS_OPERAND_TYPE_MEMORY ||
       (op.size!=8 && op.size!=16 && op.size!=32) ||
       op.mem.segment==ZYDIS_REGISTER_FS || op.mem.segment==ZYDIS_REGISTER_GS)return {};
    return TrackedMemSlot{op.mem.base,op.mem.index,op.mem.scale,op.mem.disp.value,op.size};
}

std::optional<Address> local_guard_constant(const Graph& graph,const IncomingEdges& incoming,
                                        Address pc,ZydisRegister reg) {
    for(unsigned distance=0;distance<16;++distance) {
        if(graph.roots.contains(pc))return {};
        const auto edges=incoming.find(pc);
        if(edges==incoming.end() || edges->second.size()!=1)return {};
        const auto& edge=graph.edges[edges->second.front()];
        if(edge.kind!="fallthrough" && edge.kind!="branch_not_taken")return {};
        const auto& i=graph.instructions.at(edge.from);
        if(i.next()!=pc || i.address>=pc || (i.flow!=Flow::normal && i.flow!=Flow::conditional))return {};
        if(writes_register(i,reg)) {
            const auto& dst=i.operands[0];
            const auto& src=i.operands[1];
            if(i.decoded.mnemonic==ZYDIS_MNEMONIC_MOV && dst.type==ZYDIS_OPERAND_TYPE_REGISTER &&
               dst.reg.value==reg && dst.size==32 && src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE &&
               !src.imm.is_relative)return Address(src.imm.value.u);
            return {};
        }
        pc=i.address;
    }
    return {};
}
struct GuardLimit {
    unsigned entries{};
    std::int64_t index_adjustment{};
};

std::optional<std::int64_t> guarded_affine_adjustment(const Graph& graph,const IncomingEdges& incoming,
                                                      Address pc,ZydisRegister result,ZydisRegister source) {
    // Accept a single fallthrough definition of result = source + displacement.
    // Any later write to source invalidates the normalization.
    for(unsigned distance=0;distance<16;++distance) {
        if(graph.roots.contains(pc))return {};
        const auto edges=incoming.find(pc);
        if(edges==incoming.end() || edges->second.size()!=1)return {};
        const auto& edge=graph.edges[edges->second.front()];
        if(edge.kind!="fallthrough")return {};
        const auto& i=graph.instructions.at(edge.from);
        if(i.next()!=pc || i.address>=pc || i.flow!=Flow::normal || writes_register(i,source))return {};
        if(writes_register(i,result)) {
            const auto& dst=i.operands[0];
            const auto& address=i.operands[1];
            if(i.decoded.mnemonic==ZYDIS_MNEMONIC_LEA && i.decoded.address_width==32 &&
               dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.reg.value==result && dst.size==32 &&
               address.type==ZYDIS_OPERAND_TYPE_MEMORY && address.mem.base==source &&
               address.mem.index==ZYDIS_REGISTER_NONE)
                return -std::int64_t(std::int32_t(address.mem.disp.value));
            return {};
        }
        pc=i.address;
    }
    return {};
}

std::optional<GuardLimit> guard_limit(const Graph& graph,const IncomingEdges& incoming,
                                    Address guard,ZydisRegister index,bool inclusive,
                                    const std::optional<TrackedMemSlot>& mem_slot,bool normalize_byte_index,
                                    std::optional<std::int32_t> recomputed_index) {
    auto pc=guard;
    for(unsigned distance=0;distance<16;++distance) {
        if(graph.roots.contains(pc))return {};
        const auto edges=incoming.find(pc);
        if(edges==incoming.end() || edges->second.size()!=1)return {};
        const auto& edge=graph.edges[edges->second.front()];
        const auto& i=graph.instructions.at(edge.from);
        if(edge.kind!="fallthrough" &&
           !(normalize_byte_index && edge.kind=="branch_not_taken" && i.next()==pc))return {};
        if(i.decoded.mnemonic==ZYDIS_MNEMONIC_CMP) {
            const auto& lhs=i.operands[0];
            const auto& rhs=i.operands[1];
            std::optional<std::uint64_t> limit;
            if(rhs.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)limit=rhs.imm.value.u;
            else if(lhs.type==ZYDIS_OPERAND_TYPE_REGISTER && lhs.size==32 &&
                    rhs.type==ZYDIS_OPERAND_TYPE_REGISTER && rhs.size==32 &&
                    lhs.reg.value!=rhs.reg.value)
                limit=local_guard_constant(graph,incoming,i.address,rhs.reg.value);
            if(!limit)return {};
            bool matches=false;
            std::int64_t index_adjustment=0;
            if(recomputed_index) {
                // The guard and the post-guard LEA must compute the same full
                // 32-bit index. The base register must survive both slices.
                if(lhs.type!=ZYDIS_OPERAND_TYPE_REGISTER || lhs.size!=32 || lhs.reg.value==index)return {};
                const auto adjustment=guarded_affine_adjustment(graph,incoming,i.address,lhs.reg.value,index);
                matches=adjustment && *adjustment==-std::int64_t(*recomputed_index);
            } else if(!mem_slot && lhs.type==ZYDIS_OPERAND_TYPE_REGISTER &&
               (lhs.size==8 || lhs.size==16 || lhs.size==32) &&
               ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,lhs.reg.value)==index) {
                matches=true;
            } else if(mem_slot) {
                const auto lhs_mem=as_tracked_mem(lhs);
                matches=lhs_mem && *lhs_mem==*mem_slot;
            }
            if(!matches && normalize_byte_index && !mem_slot && lhs.type==ZYDIS_OPERAND_TYPE_REGISTER &&
               lhs.size==32 && lhs.reg.value!=index) {
                if(const auto adjustment=guarded_affine_adjustment(graph,incoming,i.address,lhs.reg.value,index)) {
                    matches=true;
                    index_adjustment=*adjustment;
                }
            }
            if(!matches)return {};
            const std::uint64_t mask=lhs.size==8?0xffull:lhs.size==16?0xffffull:0xffffffffull;
            const auto entries=(*limit&mask)+unsigned(inclusive);
            if(!entries || entries>4096)return {};
            return GuardLimit{unsigned(entries),index_adjustment};
        }
        const auto* flags=i.decoded.cpu_flags;
        if((flags && (flags->modified|flags->set_0|flags->set_1|flags->undefined)) ||
           (!mem_slot && writes_register(i,index)))return {};
        pc=i.address;
    }
    return {};
}

struct JumpTableBounds {
    unsigned entries{};
    Address guard{};
    std::int64_t index_adjustment{};
};

std::optional<JumpTableBounds> jump_table_bounds(const Graph& graph,const IncomingEdges& incoming,
                                                Address jump,ZydisRegister index,bool normalize_byte_index=false) {
    struct PathState {
        Address pc;
        unsigned distance;
        ZydisRegister reg;
        std::optional<TrackedMemSlot> mem;
        std::optional<std::int32_t> recomputed_index;
    };
    std::vector<PathState> paths{{jump,0,index,std::nullopt,std::nullopt}};
    std::set<std::tuple<Address,ZydisRegister,std::optional<TrackedMemSlot>,std::optional<std::int32_t>>> visited;
    JumpTableBounds bounds;
    while(!paths.empty()) {
        const auto state=paths.back();
        paths.pop_back();
        if(!visited.emplace(state.pc,state.reg,state.mem,state.recomputed_index).second)continue;
        if(visited.size()>64 || graph.roots.contains(state.pc))return {};
        const auto edges=incoming.find(state.pc);
        if(edges==incoming.end())return {};
        for(const auto number:edges->second) {
            const auto& edge=graph.edges[number];
            const auto& pred=graph.instructions.at(edge.from);
            // Falling through JB only supplies a lower bound. For a byte remap,
            // keep looking for an earlier upper bound on every incoming path.
            const bool lower_bound_fallthrough=normalize_byte_index && edge.kind=="branch_not_taken" &&
                pred.decoded.mnemonic==ZYDIS_MNEMONIC_JB;
            if(edge.kind=="fallthrough" || edge.kind=="jump_direct" || lower_bound_fallthrough) {
                if(state.distance>=16)return {};
                if(edge.kind!="jump_direct" && (pred.next()!=state.pc || pred.address>=state.pc))return {};
                auto next_reg=state.reg;
                auto next_mem=state.mem;
                auto recomputed_index=state.recomputed_index;
                if(!next_mem && writes_register(pred,next_reg)) {
                    const auto& dst=pred.operands[0];
                    const auto& src=pred.operands[1];
                    const bool is_reg_copy=(pred.decoded.mnemonic==ZYDIS_MNEMONIC_MOV ||
                                            pred.decoded.mnemonic==ZYDIS_MNEMONIC_MOVZX) &&
                        dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.size==32 && dst.reg.value==next_reg;
                    if(is_reg_copy && src.type==ZYDIS_OPERAND_TYPE_REGISTER &&
                       (src.size==32 || (!recomputed_index && (src.size==8 || src.size==16)))) {
                        next_reg=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,src.reg.value);
                    } else if(!recomputed_index && is_reg_copy && as_tracked_mem(src)) {
                        next_mem=as_tracked_mem(src);
                    } else if(!normalize_byte_index && !recomputed_index &&
                              pred.decoded.mnemonic==ZYDIS_MNEMONIC_LEA && pred.decoded.address_width==32 &&
                              dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.size==32 && dst.reg.value==next_reg &&
                              src.type==ZYDIS_OPERAND_TYPE_MEMORY && src.mem.base!=ZYDIS_REGISTER_NONE &&
                              src.mem.index==ZYDIS_REGISTER_NONE && src.mem.base!=next_reg) {
                        next_reg=src.mem.base;
                        recomputed_index=std::int32_t(src.mem.disp.value);
                    } else {
                        return {};
                    }
                } else if(next_mem) {
                    if(pred.decoded.mnemonic==ZYDIS_MNEMONIC_MOV && pred.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY) {
                        if(const auto written=as_tracked_mem(pred.operands[0]); written && *written==*next_mem)
                            return {};
                    }
                    if((next_mem->base!=ZYDIS_REGISTER_NONE && writes_register(pred,next_mem->base)) ||
                       (next_mem->index!=ZYDIS_REGISTER_NONE && writes_register(pred,next_mem->index)))
                        return {};
                }
                paths.push_back({pred.address,state.distance+1,next_reg,next_mem,recomputed_index});
                continue;
            }
            const auto mnemonic=pred.decoded.mnemonic;
            const bool taken=edge.kind=="branch_taken";
            const bool fallthrough=edge.kind=="branch_not_taken";
            const bool inclusive=(taken && mnemonic==ZYDIS_MNEMONIC_JBE) ||
                                 (fallthrough && mnemonic==ZYDIS_MNEMONIC_JNBE);
            const bool exclusive=(taken && mnemonic==ZYDIS_MNEMONIC_JB) ||
                                 (fallthrough && mnemonic==ZYDIS_MNEMONIC_JNB);
            if(!inclusive && !exclusive)return {};
            const auto count=guard_limit(graph,incoming,pred.address,state.reg,inclusive,state.mem,
                                         normalize_byte_index,state.recomputed_index);
            if(!count || (bounds.entries && bounds.index_adjustment!=count->index_adjustment))return {};
            bounds.entries=std::max(bounds.entries,count->entries);
            bounds.index_adjustment=count->index_adjustment;
            if(!bounds.guard || pred.address<bounds.guard)bounds.guard=pred.address;
        }
    }
    if(!bounds.entries)return {};
    return bounds;
}

struct ByteRemap {
    Address load;
    Address table;
    ZydisRegister index;
};

std::optional<ByteRemap> jump_table_remap(const Graph& graph,const IncomingEdges& incoming,
                                          Address jump,ZydisRegister index) {
    // The compiler can schedule register saves and unrelated work after the
    // remap load. Walk back only along a single uninterrupted fallthrough.
    const Instruction* load=nullptr;
    auto pc=jump;
    for(unsigned distance=0;distance<16;++distance) {
        if(graph.roots.contains(pc))return {};
        const auto edges=incoming.find(pc);
        if(edges==incoming.end() || edges->second.size()!=1)return {};
        const auto& edge=graph.edges[edges->second.front()];
        if(edge.kind!="fallthrough")return {};
        const auto& predecessor=graph.instructions.at(edge.from);
        if(predecessor.flow!=Flow::normal || predecessor.next()!=pc || predecessor.address>=pc)return {};
        if(writes_register(predecessor,index)) {
            load=&predecessor;
            break;
        }
        pc=predecessor.address;
    }
    if(!load)return {};
    const auto& i=*load;
    const auto& dst=i.operands[0];
    const auto& src=i.operands[1];
    if(i.decoded.address_width!=32 ||
       dst.type!=ZYDIS_OPERAND_TYPE_REGISTER ||
       src.type!=ZYDIS_OPERAND_TYPE_MEMORY || src.size!=8 || src.mem.segment==ZYDIS_REGISTER_FS ||
       src.mem.segment==ZYDIS_REGISTER_GS)return {};
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_MOVZX) {
        if(dst.size!=32 || dst.reg.value!=index)return {};
    } else {
        // A clear before the byte write proves the upper bits are zero.
        if(i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV || dst.size!=8 ||
           dst.reg.value<ZYDIS_REGISTER_AL || dst.reg.value>ZYDIS_REGISTER_BL ||
           ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,dst.reg.value)!=index ||
           graph.roots.contains(i.address))return {};
        bool cleared=false;
        auto cursor=i.address;
        for(unsigned distance=0;distance<16;++distance) {
            if(graph.roots.contains(cursor))return {};
            const auto edges=incoming.find(cursor);
            if(edges==incoming.end() || edges->second.size()!=1)return {};
            const auto& edge=graph.edges[edges->second.front()];
            if(edge.kind!="fallthrough" && edge.kind!="branch_not_taken")return {};
            const auto& pred=graph.instructions.at(edge.from);
            if(pred.next()!=cursor || pred.address>=cursor)return {};
            const auto& left=pred.operands[0];
            const auto& right=pred.operands[1];
            if(pred.decoded.mnemonic==ZYDIS_MNEMONIC_XOR && left.type==ZYDIS_OPERAND_TYPE_REGISTER &&
               right.type==ZYDIS_OPERAND_TYPE_REGISTER && left.reg.value==index && right.reg.value==index) {
                cleared=true;
                break;
            }
            const bool zero_shift=(pred.decoded.mnemonic==ZYDIS_MNEMONIC_SHR ||
                                   pred.decoded.mnemonic==ZYDIS_MNEMONIC_SHL ||
                                   pred.decoded.mnemonic==ZYDIS_MNEMONIC_SAR) &&
                left.type==ZYDIS_OPERAND_TYPE_REGISTER && left.size<=32 &&
                right.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && (right.imm.value.u&31u)==0;
            if(!zero_shift && writes_register(pred,index))return {};
            cursor=pred.address;
        }
        if(!cleared)return {};
    }
    if(src.mem.base!=ZYDIS_REGISTER_NONE && src.mem.index==ZYDIS_REGISTER_NONE)
        return ByteRemap{i.address,Address(src.mem.disp.value),src.mem.base};
    if(src.mem.base==ZYDIS_REGISTER_NONE && src.mem.index!=ZYDIS_REGISTER_NONE && src.mem.scale==1)
        return ByteRemap{i.address,Address(src.mem.disp.value),src.mem.index};
    return {};
}

bool callee_saved(ZydisRegister reg) {
    return reg==ZYDIS_REGISTER_EBX || reg==ZYDIS_REGISTER_EBP ||
           reg==ZYDIS_REGISTER_ESI || reg==ZYDIS_REGISTER_EDI;
}

bool object_address(const Instruction& instruction,const ZydisDecodedOperand& operand) {
    return instruction.decoded.address_width==32 && operand.type==ZYDIS_OPERAND_TYPE_MEMORY &&
        operand.mem.base!=ZYDIS_REGISTER_NONE && operand.mem.base!=ZYDIS_REGISTER_ESP &&
        operand.mem.index==ZYDIS_REGISTER_NONE && operand.mem.segment!=ZYDIS_REGISTER_FS &&
        operand.mem.segment!=ZYDIS_REGISTER_GS &&
        operand.mem.disp.value>=-65536 && operand.mem.disp.value<=65536;
}

InstructionPosition register_definition(const Graph& graph,InstructionPosition cursor,ZydisRegister reg,
                                       const std::set<Address>& entries,ZydisRegister same_base=ZYDIS_REGISTER_NONE) {
    for(unsigned n=0;n<64 && cursor!=graph.instructions.begin();++n) {
        if(entries.contains(cursor->first))break;
        const auto previous=std::prev(cursor);
        const auto& i=previous->second;
        if(i.next()!=cursor->first)break;
        // An alias calculation may predate a call. Both base registers
        // must survive the Win32 call ABI in that case.
        const bool preserving_call=i.flow==Flow::call && callee_saved(reg) && callee_saved(same_base);
        if(i.flow!=Flow::normal && !preserving_call)break;
        if(same_base!=ZYDIS_REGISTER_NONE && writes_register(i,same_base))break;
        if(writes_register(i,reg))return previous;
        cursor=previous;
    }
    return graph.instructions.end();
}

using ReverseTransfers=std::vector<const Edge*>;

bool tracked_import_register(ZydisRegister reg) {
    return ZydisRegisterGetClass(reg)==ZYDIS_REGCLASS_GPR32 && reg!=ZYDIS_REGISTER_ESP;
}

const Import* import_register_load(const Image& image,const Instruction& ins,ZydisRegister reg) {
    const auto& dst=ins.operands[0];
    const auto& src=ins.operands[1];
    if(ins.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV || ins.decoded.address_width!=32 ||
       dst.type!=ZYDIS_OPERAND_TYPE_REGISTER || dst.reg.value!=reg || dst.size!=32 ||
       src.type!=ZYDIS_OPERAND_TYPE_MEMORY || src.size!=32 ||
       src.mem.base!=ZYDIS_REGISTER_NONE || src.mem.index!=ZYDIS_REGISTER_NONE ||
       src.mem.segment==ZYDIS_REGISTER_FS || src.mem.segment==ZYDIS_REGISTER_GS)return nullptr;
    return image.import_at(Address(src.mem.disp.value));
}

struct LoopImportProof {
    const Import* binding{};
    std::set<Address> required_imports;
};

std::optional<LoopImportProof> loop_import(const Image& image,const Graph& graph,const ReverseTransfers& incoming,
                                          CalleeRegisterAnalysis& callees,const std::set<Address>& import_calls,
                                          const std::set<Address>& candidates,const Instruction& site,
                                          ZydisRegister target_register,std::size_t limit,bool allow_indirect_abi) {
    // The value must originate in an IAT load on every incoming path.
    // A register copy changes which register must be tracked on its path.
    // Import calls preserve only nonvolatile registers under the modeled ABI.
    using State=std::pair<Address,ZydisRegister>;
    const State start{site.address,target_register};
    std::set<State> visited{start};
    std::vector<State> work{start};
    LoopImportProof proof;
    for(std::size_t n=0;n<work.size();++n) {
        const auto [pc,reg]=work[n];
        if(graph.function_candidates.contains(pc))return {};
        auto edge=std::lower_bound(incoming.begin(),incoming.end(),pc,
            [](const Edge* candidate,Address address){return *candidate->to<address;});
        if(edge==incoming.end() || (*edge)->to!=pc)return {};
        for(;edge!=incoming.end() && (*edge)->to==pc;++edge) {
            const auto& cfg=**edge;
            const auto pred=graph.instructions.find(cfg.from);
            if(pred==graph.instructions.end())return {};
            const auto& ins=pred->second;
            if(cfg.kind=="call_continuation") {
                if(ins.decoded.operand_width!=32 ||
                   ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return {};
                if(ins.target) {
                    const auto* modified=callees.modified_registers(*ins.target);
                    if(!modified || modified->contains(reg))return {};
                } else {
                    if(!callee_saved(reg))return {};
                    if(!allow_indirect_abi && !import_calls.contains(ins.address)) {
                        if(!candidates.contains(ins.address))return {};
                        proof.required_imports.insert(ins.address);
                    }
                }
            } else if(cfg.kind!="fallthrough" && cfg.kind!="branch_taken" &&
                      cfg.kind!="branch_not_taken" && cfg.kind!="jump_direct")return {};
            auto input=reg;
            if(writes_register(ins,reg)) {
                if(const auto* load=import_register_load(image,ins,reg)) {
                    if(proof.binding && proof.binding!=load)return {};
                    proof.binding=load;
                    continue;
                }
                const auto& dst=ins.operands[0];
                const auto& src=ins.operands[1];
                if(ins.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV ||
                   dst.type!=ZYDIS_OPERAND_TYPE_REGISTER || dst.reg.value!=reg || dst.size!=32 ||
                   src.type!=ZYDIS_OPERAND_TYPE_REGISTER || src.size!=32 ||
                   !tracked_import_register(src.reg.value))return {};
                input=src.reg.value;
            }
            const State next{ins.address,input};
            if(visited.insert(next).second) {
                if(work.size()==limit)return {};
                work.push_back(next);
            }
        }
    }
    if(!proof.binding)return {};
    return proof;
}

std::map<Address,LoopImportProof> prove_register_imports(const Image& image,const Graph& graph,std::size_t limit,
                                                       bool allow_indirect_abi=false) {
    if(image.imports.empty())return {};
    std::set<Address> candidates,candidate_calls,import_calls;
    for(const auto& edge:graph.edges) {
        if(edge.kind=="call_import")import_calls.insert(edge.from);
        if(edge.kind!="call_indirect" && edge.kind!="jump_indirect")continue;
        const auto& ins=graph.instructions.at(edge.from);
        const auto& op=ins.operands[0];
        if(ins.decoded.meta.branch_type!=ZYDIS_BRANCH_TYPE_FAR &&
           op.type==ZYDIS_OPERAND_TYPE_REGISTER && op.size==32 && tracked_import_register(op.reg.value)) {
            candidates.insert(edge.from);
            if(ins.flow==Flow::call)candidate_calls.insert(edge.from);
        }
    }
    if(candidates.empty())return {};
    ReverseTransfers incoming;
    incoming.reserve(graph.edges.size());
    for(const auto& edge:graph.edges)
        if(edge.to)incoming.push_back(&edge);
    std::sort(incoming.begin(),incoming.end(),[](const Edge* a,const Edge* b){return a->to<b->to;});
    CalleeRegisterAnalysis callees(image,graph);
    std::map<Address,LoopImportProof> proofs;
    std::map<Address,std::vector<Address>> dependents;
    for(const auto pc:candidates) {
        const auto& ins=graph.instructions.at(pc);
        auto proof=loop_import(image,graph,incoming,callees,import_calls,candidate_calls,ins,ins.operands[0].reg.value,limit,allow_indirect_abi);
        if(!proof)continue;
        for(const auto required:proof->required_imports)dependents[required].push_back(pc);
        proofs.emplace(pc,std::move(*proof));
    }

    // A continuation can rely on the ABI of an earlier dynamic call.
    // A group may rely on itself across loop iterations, provided each site
    // has its own reaching IAT load and every required call passes its proof.
    std::vector<Address> rejected;
    for(const auto& [required,sites]:dependents)
        if(!proofs.contains(required))rejected.push_back(required);
    for(std::size_t n=0;n<rejected.size();++n) {
        const auto branches=dependents.find(rejected[n]);
        if(branches==dependents.end())continue;
        for(const auto pc:branches->second)
            if(proofs.erase(pc))rejected.push_back(pc);
    }
    return proofs;
}

void recover_loop_imports(const Image& image,Graph& graph) {
    const auto proofs=prove_register_imports(image,graph,96);
    if (proofs.empty()) return;
    for (auto& edge : graph.edges) {
        if (edge.kind!="call_indirect" && edge.kind!="jump_indirect") continue;
        const auto proof=proofs.find(edge.from);
        if (proof==proofs.end()) continue;
        edge.kind=edge.kind=="call_indirect"?"call_import":"jump_import";
        edge.detail=proof->second.binding->dll+"!"+proof->second.binding->name;
    }
}

struct ObjectMethod {
    Address target;
    Address table;
    ZydisRegister object;
    std::int64_t object_offset;
    bool after_call;
};

std::optional<Address> object_table_slot(const Image& image,Address table,std::int64_t offset,
                                        const std::set<Address>& loader_slots) {
    const auto slot=std::int64_t(table)+offset;
    if((slot&3) || slot<0 || slot>UINT32_MAX || !image.code(table).empty())return {};
    return readonly_pointer(image,Address(slot),loader_slots);
}

bool move_register(const Instruction& instruction,ZydisRegister destination,ZydisRegister source) {
    const auto& dst=instruction.operands[0];
    const auto& src=instruction.operands[1];
    return instruction.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
        dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.size==32 && dst.reg.value==destination &&
        src.type==ZYDIS_OPERAND_TYPE_REGISTER && src.size==32 && src.reg.value==source;
}

bool loads_object_pointer(const Instruction& instruction,ZydisRegister reg) {
    const auto& dst=instruction.operands[0];
    const auto& src=instruction.operands[1];
    return instruction.decoded.mnemonic==ZYDIS_MNEMONIC_MOV && dst.type==ZYDIS_OPERAND_TYPE_REGISTER &&
        dst.reg.value==reg && dst.size==32 && src.size==32 && object_address(instruction,src);
}

struct ObjectMethodLoad {
    InstructionPosition table;
    std::int64_t slot;
};

std::optional<ObjectMethodLoad> object_method_load(const Graph& graph,InstructionPosition transfer,
                                                   const std::set<Address>& entries) {
    const auto target_reg=transfer->second.operands[0].reg.value;
    const auto load=register_definition(graph,transfer,target_reg,entries);
    if(load==graph.instructions.end() || !loads_object_pointer(load->second,target_reg))return {};
    const auto& method=load->second.operands[1].mem;
    const auto table=register_definition(graph,load,method.base,entries);
    if(table==graph.instructions.end() || !loads_object_pointer(table->second,method.base))return {};
    return ObjectMethodLoad{table,method.disp.value};
}

std::optional<Address> object_factory_call(const Graph& graph,InstructionPosition cursor,ZydisRegister object) {
    // Follow a feasible fallthrough path. Other incoming paths can produce a
    // different object, so the result must only be used as a candidate.
    for(unsigned n=0;n<48 && cursor!=graph.instructions.begin();++n) {
        if(graph.function_candidates.contains(cursor->first))break;
        const auto previous=std::prev(cursor);
        const auto& i=previous->second;
        if(i.next()!=cursor->first)break;
        if(i.flow==Flow::call) {
            if(object==ZYDIS_REGISTER_EAX)return i.target;
            if(!callee_saved(object))break;
        } else {
            if(i.flow!=Flow::normal && i.flow!=Flow::conditional)break;
            if(writes_register(i,object)) {
                if(!callee_saved(object) || !move_register(i,object,ZYDIS_REGISTER_EAX))break;
                object=ZYDIS_REGISTER_EAX;
            }
        }
        cursor=previous;
    }
    return {};
}

std::optional<Address> factory_constructor(const Graph& graph,Address factory) {
    // Recognize a direct allocation call, a null check on its return, and
    // a tail call passing the non-null pointer as MSVC's this argument.
    const auto at=[&](Address pc)->const Instruction* {
        const auto it=graph.instructions.find(pc);
        return it==graph.instructions.end()?nullptr:&it->second;
    };
    bool from_call=false;
    auto i=at(factory);
    for(unsigned n=0;n<12 && i;++n) {
        if(i->flow==Flow::call)from_call=i->target.has_value();
        else if(i->flow!=Flow::normal)return {};
        else if(writes_register(*i,ZYDIS_REGISTER_EAX))from_call=false;
        if(from_call && i->decoded.mnemonic==ZYDIS_MNEMONIC_TEST &&
           i->operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER && i->operands[0].reg.value==ZYDIS_REGISTER_EAX &&
           i->operands[1].type==ZYDIS_OPERAND_TYPE_REGISTER && i->operands[1].reg.value==ZYDIS_REGISTER_EAX) {
            const auto branch=at(i->next());
            if(!branch || branch->decoded.mnemonic!=ZYDIS_MNEMONIC_JZ || !branch->target)return {};
            const auto pass=at(branch->next());
            if(!pass || !move_register(*pass,ZYDIS_REGISTER_ECX,ZYDIS_REGISTER_EAX))return {};
            const auto tail=at(pass->next());
            if(!tail || tail->flow!=Flow::jump || !tail->target || *branch->target!=tail->next())return {};
            const auto zero=at(*branch->target);
            if(!zero || zero->decoded.mnemonic!=ZYDIS_MNEMONIC_XOR ||
               zero->operands[0].type!=ZYDIS_OPERAND_TYPE_REGISTER || zero->operands[0].reg.value!=ZYDIS_REGISTER_EAX ||
               zero->operands[1].type!=ZYDIS_OPERAND_TYPE_REGISTER || zero->operands[1].reg.value!=ZYDIS_REGISTER_EAX)return {};
            const auto ret=at(zero->next());
            return ret && ret->flow==Flow::ret?tail->target:std::nullopt;
        }
        i=at(i->next());
    }
    return {};
}

std::optional<Address> constructor_table(const Graph& graph,Address constructor) {
    std::set<ZydisRegister> aliases{ZYDIS_REGISTER_ECX};
    std::optional<Address> table;
    auto pc=constructor;
    for(unsigned n=0;n<24;++n) {
        const auto at=graph.instructions.find(pc);
        if(at==graph.instructions.end() || at->second.flow!=Flow::normal)break;
        const auto& i=at->second;
        const auto& dst=i.operands[0];
        const auto& src=i.operands[1];
        if(object_address(i,dst) && aliases.contains(dst.mem.base) &&
           (dst.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
           dst.mem.disp.value<4 && dst.mem.disp.value+dst.size/8>0) {
            if(i.decoded.mnemonic==ZYDIS_MNEMONIC_MOV && dst.mem.disp.value==0 && dst.size==32 &&
               src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative)table=Address(src.imm.value.u);
            else table.reset();
        }
        const bool copy_alias=dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.size==32 &&
            src.type==ZYDIS_OPERAND_TYPE_REGISTER && aliases.contains(src.reg.value) &&
            move_register(i,dst.reg.value,src.reg.value);
        std::erase_if(aliases,[&](auto reg){return writes_register(i,reg);});
        if(copy_alias)aliases.insert(dst.reg.value);
        pc=i.next();
    }
    return table;
}

std::optional<Address> factory_method_target(const Image& image,const Graph& graph,const ObjectMethodLoad& loads,
                                             const std::set<Address>& loader_slots) {
    const auto& object=loads.table->second.operands[1].mem;
    if(object.disp.value!=0)return {};
    const auto factory=object_factory_call(graph,loads.table,object.base);
    if(!factory)return {};
    const auto constructor=factory_constructor(graph,*factory);
    if(!constructor)return {};
    const auto table=constructor_table(graph,*constructor);
    return table?object_table_slot(image,*table,loads.slot,loader_slots):std::nullopt;
}

std::optional<ObjectMethod> object_method_target(const Image& image,const Graph& graph,const ObjectMethodLoad& loads,
                                                const std::set<Address>& entries,const std::set<Address>& loader_slots,
                                                const std::map<Address,ObjectMethod>& object_calls) {
    const auto table_load=loads.table;
    const auto& object=table_load->second.operands[1].mem;
    const auto table_offset=object.disp.value;

    auto cursor=table_load;
    for(unsigned n=0;n<64 && cursor!=graph.instructions.begin();++n) {
        if(entries.contains(cursor->first))return {};
        const auto previous=std::prev(cursor);
        const auto& i=previous->second;
        if(i.next()!=cursor->first || writes_register(i,object.base))return {};
        if(i.flow==Flow::call) {
            const auto prior=object_calls.find(i.address);
            if(!callee_saved(object.base) || prior==object_calls.end() ||
               prior->second.object!=object.base || prior->second.object_offset!=table_offset)return {};
            // The call can change the object's table. Admit its preceding table
            // only as a candidate and keep the runtime indirect dispatch.
            const auto table=prior->second.table;
            const auto target=object_table_slot(image,table,loads.slot,loader_slots);
            if(!target)return {};
            const auto next=graph.instructions.upper_bound(*target);
            if(next!=graph.instructions.begin() && std::prev(next)->second.next()>*target &&
               std::prev(next)->first!=*target)return {};
            return ObjectMethod{*target,table,object.base,table_offset,true};
        }
        if(i.flow!=Flow::normal)return {};
        for(unsigned index=0;index<i.decoded.operand_count;++index) {
            const auto& dst=i.operands[index];
            if(dst.type!=ZYDIS_OPERAND_TYPE_MEMORY ||
               !(dst.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
            if(!object_address(i,dst) || !dst.size || dst.size%8)return {};
            auto offset=dst.mem.disp.value;
            if(dst.mem.base!=object.base) {
                const auto def=register_definition(graph,previous,dst.mem.base,entries,object.base);
                if(def==graph.instructions.end())return {};
                const auto& alias=def->second;
                const auto& base=alias.operands[0];
                const auto& derived=alias.operands[1];
                if(alias.decoded.mnemonic!=ZYDIS_MNEMONIC_LEA ||
                   base.type!=ZYDIS_OPERAND_TYPE_REGISTER || base.reg.value!=dst.mem.base ||
                   base.size!=32 || !object_address(alias,derived) || derived.mem.base!=object.base)return {};
                offset+=derived.mem.disp.value;
            }
            if(offset>=table_offset+4 || offset+dst.size/8<=table_offset)continue;
            const auto& src=i.operands[1];
            if(index || offset!=table_offset || dst.size!=32 || i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV ||
               src.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || src.imm.is_relative)return {};
            const auto table=Address(src.imm.value.u);
            const auto target=object_table_slot(image,table,loads.slot,loader_slots);
            if(!target)return {};
            return ObjectMethod{*target,table,object.base,table_offset,false};
        }
        cursor=previous;
    }
    return {};
}

struct CallbackImport {
    enum class Kind { initializer, user_apc, thread_start, wave_callback, winsock_completion, invalid_parameter, winhttp_status, crt_sort, directsound_enum, dbghelp_enum, purecall, crt_signal, fls_cleanup, vectored_handler };
    const Import* symbol;
    Kind kind;
    unsigned argument{};
};

bool is_msvc_crt_dll(std::string_view dll) {
    return dll == "msvcrt.dll" || dll == "msvcr70.dll" || dll == "msvcr71.dll" ||
           dll == "msvcr80.dll" || dll == "msvcr90.dll" || dll == "msvcr100.dll" ||
           dll == "msvcr110.dll" || dll == "msvcr120.dll" || dll == "ucrtbase.dll" ||
           dll == "msvcr70d.dll" || dll == "msvcr71d.dll" || dll == "msvcr80d.dll" ||
           dll == "msvcr90d.dll" || dll == "msvcr100d.dll" || dll == "msvcr110d.dll" ||
           dll == "msvcr120d.dll";
}

std::map<Address, CallbackImport> callback_imports(const Image& image) {
    std::map<Address, CallbackImport> imports;
    using Kind = CallbackImport::Kind;
    for (const auto& entry : image.imports) {
        const bool initializer = entry.name == "_initterm" || entry.name == "_initterm_e";
        const bool invalid_parameter = entry.name == "_set_invalid_parameter_handler";
        const bool purecall = entry.name == "_set_purecall_handler";
        const bool crt_signal = entry.name == "signal";
        const bool crt_sort = entry.name == "qsort";
        const bool dsound_enum = entry.name == "DirectSoundEnumerateA" || entry.name == "#2";
        const bool dbghelp_enum = entry.name == "EnumerateLoadedModules" || entry.name == "EnumerateLoadedModules64";
        const bool winhttp_status = entry.name == "WinHttpSetStatusCallback";
        const bool crt_thread = entry.name == "_beginthread" || entry.name == "_beginthreadex";
        const bool win32_thread = entry.name == "CreateThread";
        const bool fls_cleanup = entry.name == "FlsAlloc";
        const bool vectored_handler = entry.name == "AddVectoredExceptionHandler" ||
            entry.name == "AddVectoredContinueHandler";
        const bool waveform=entry.name=="waveOutOpen" || entry.name=="waveInOpen";
        const bool winsock=entry.name=="WSARecv" || entry.name=="WSARecvFrom" || entry.name=="WSAIoctl";
        if(!initializer && !invalid_parameter && !purecall && !crt_signal && !crt_sort && !crt_thread && !win32_thread && !fls_cleanup && !vectored_handler && !waveform && !winsock && !winhttp_status && !dsound_enum && !dbghelp_enum && entry.name!="QueueUserAPC")continue;
        auto dll = entry.dll;
        for (auto& c : dll) c = char(std::tolower(static_cast<unsigned char>(c)));
        const bool crt_dll = is_msvc_crt_dll(dll);
        if (initializer && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::initializer});
        else if (winhttp_status && dll == "winhttp.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::winhttp_status,1});
        else if (invalid_parameter && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::invalid_parameter});
        else if (purecall && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::purecall});
        else if (crt_signal && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::crt_signal,1});
        else if (crt_sort && crt_dll)
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::crt_sort,3});
        else if (dsound_enum && dll == "dsound.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::directsound_enum});
        else if (dbghelp_enum && dll == "dbghelp.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::dbghelp_enum,1});
        else if (fls_cleanup && dll == "kernel32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::fls_cleanup});
        else if (vectored_handler && dll == "kernel32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::vectored_handler,1});
        else if (entry.name == "QueueUserAPC" && dll == "kernel32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::user_apc});
        else if(winsock && dll=="ws2_32.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::winsock_completion,entry.name=="WSARecv"?6u:8u});
        else if (waveform && dll=="winmm.dll")
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::wave_callback,3});
        else if ((crt_thread && crt_dll) || (win32_thread && dll == "kernel32.dll"))
            imports.emplace(entry.iat,CallbackImport{&entry,Kind::thread_start,entry.name=="_beginthread"?0u:2u});
    }
    return imports;
}

const CallbackImport* called_callback_import(const Graph& graph, const Instruction& call,
                                     const std::map<Address, CallbackImport>& imports,
                                     const std::set<Address>& nonlocal_entries) {
    const Instruction* transfer = &call;
    if (call.target) {
        const auto thunk = graph.instructions.find(*call.target);
        if (thunk == graph.instructions.end() || thunk->second.flow != Flow::jump) return nullptr;
        transfer = &thunk->second;
    }
    if (transfer->operands[0].size != 32) return nullptr;
    const auto import_at = [&](Address slot) -> const CallbackImport* {
        const auto found = imports.find(slot);
        return found == imports.end() ? nullptr : &found->second;
    };
    if (transfer->absolute_slot) return import_at(*transfer->absolute_slot);
    if (transfer != &call || call.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return nullptr;
    const auto reg = call.operands[0].reg.value;
    if (reg != ZYDIS_REGISTER_EBX && reg != ZYDIS_REGISTER_EBP &&
        reg != ZYDIS_REGISTER_ESI && reg != ZYDIS_REGISTER_EDI) return nullptr;

    // Optimized x86 often caches an IAT slot in a callee-saved register.
    // Follow the contiguous fallthrough chain up to its last definition.
    auto cursor = graph.instructions.find(call.address);
    for (unsigned scanned=0; scanned<128 && cursor!=graph.instructions.begin(); ++scanned) {
        if (nonlocal_entries.contains(cursor->first)) return nullptr;
        const auto previous = std::prev(cursor);
        const auto& instruction = previous->second;
        if (instruction.next() != cursor->first || instruction.flow==Flow::jump ||
            instruction.flow==Flow::ret || instruction.flow==Flow::stop) return nullptr;
        for (unsigned index=0; index<instruction.decoded.operand_count; ++index) {
            const auto& written=instruction.operands[index];
            if (written.type!=ZYDIS_OPERAND_TYPE_REGISTER ||
                !(written.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) ||
                ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,written.reg.value)!=reg) continue;
            const auto& value=instruction.operands[1];
            if (index!=0 || instruction.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV ||
                written.reg.value!=reg || written.size!=32 || value.type!=ZYDIS_OPERAND_TYPE_MEMORY ||
                value.size!=32 || value.mem.base!=ZYDIS_REGISTER_NONE || value.mem.index!=ZYDIS_REGISTER_NONE ||
                value.mem.segment==ZYDIS_REGISTER_FS || value.mem.segment==ZYDIS_REGISTER_GS) return nullptr;
            auto slot=Address(value.mem.disp.value);
            if (instruction.decoded.address_width==16) slot&=0xffffu;
            return import_at(slot);
        }
        cursor=previous;
    }
    return nullptr;
}

bool pushes_address(const Instruction& instruction) {
    return instruction.decoded.mnemonic == ZYDIS_MNEMONIC_PUSH &&
        instruction.decoded.operand_width == 32 && instruction.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
}

std::optional<Address> pushed_callback_value(
    const Graph& graph,std::map<Address,Instruction>::const_iterator push,
    const std::set<Address>& nonlocal_entries
) {
    const auto& argument=push->second.operands[0];
    if(pushes_address(push->second))return Address(argument.imm.value.u);
    if(argument.type!=ZYDIS_OPERAND_TYPE_REGISTER || argument.size!=32 ||
       argument.reg.value==ZYDIS_REGISTER_ESP)return {};
    const auto reg=argument.reg.value;

    // An optimizing compiler can materialize the callback in a register
    // and push that register later. Only recover a same-block definition.
    for(unsigned scanned=0;scanned<64 && push!=graph.instructions.begin();++scanned) {
        if(nonlocal_entries.contains(push->first))return {};
        const auto previous=std::prev(push);
        const auto& instruction=previous->second;
        if(instruction.next()!=push->first || instruction.flow!=Flow::normal)return {};
        for(unsigned index=0;index<instruction.decoded.operand_count;++index) {
            const auto& dst=instruction.operands[index];
            if(dst.type!=ZYDIS_OPERAND_TYPE_REGISTER ||
               !(dst.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) ||
               ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,dst.reg.value)!=reg)continue;
            const auto& src=instruction.operands[1];
            if(index==0 && instruction.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
               dst.reg.value==reg && dst.size==32 && src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE &&
               !src.imm.is_relative)return Address(src.imm.value.u);
            return {};
        }
        push=previous;
    }
    return {};
}

std::optional<Address> stack_callback_target(const Image& image, const Graph& graph, Address pc,
                                             unsigned argument, const std::set<Address>& nonlocal_entries,
                                             bool require_executable=true) {
    auto cursor=graph.instructions.find(pc);
    std::optional<Address> target;
    std::vector<std::pair<std::int64_t,unsigned>> frame_writes;
    unsigned pushed=0;
    // x86 stdcall and cdecl push arguments right to left. Frame-local stores
    // can be interleaved; only accept them once their ranges are proved separate
    // from the argument slot in the same straight-line EBP frame.
    for (unsigned scanned=0;scanned<64 && cursor!=graph.instructions.begin();++scanned) {
        if (nonlocal_entries.contains(cursor->first)) return {};
        const auto previous=std::prev(cursor);
        const auto& instruction=previous->second;
        if (instruction.next()!=cursor->first || instruction.flow!=Flow::normal) return {};
        cursor=previous;
        if (instruction.decoded.mnemonic==ZYDIS_MNEMONIC_PUSH) {
            if (instruction.decoded.operand_width!=32) return {};
            const auto slot=pushed++;
            if (!target && slot==argument) {
                target=pushed_callback_value(graph,cursor,nonlocal_entries);
                if(!target)return {};
                if (require_executable && image.code(*target).empty()) return {};
                if (frame_writes.empty()) return target;
            }
            continue;
        }
        const auto& dst=instruction.operands[0];
        const auto& src=instruction.operands[1];
        if (instruction.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
            dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.reg.value==ZYDIS_REGISTER_EBP &&
            src.type==ZYDIS_OPERAND_TYPE_REGISTER && src.reg.value==ZYDIS_REGISTER_ESP) {
            if (!target) return {};
            const auto slot=4*(std::int64_t(argument)-pushed);
            for (const auto& [start,size]:frame_writes)
                if (start<slot+4 && slot<start+size) return {};
            return target;
        }
        for (unsigned index=0;index<instruction.decoded.operand_count;++index) {
            const auto& operand=instruction.operands[index];
            if (!(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
            if (operand.type==ZYDIS_OPERAND_TYPE_REGISTER) {
                const auto reg=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,operand.reg.value);
                // Changing EBP only breaks the proof if a later store used it as a frame base.
                if (reg==ZYDIS_REGISTER_ESP || (reg==ZYDIS_REGISTER_EBP && !frame_writes.empty())) return {};
            } else if (operand.type==ZYDIS_OPERAND_TYPE_MEMORY) {
                if (instruction.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV || instruction.decoded.address_width!=32 ||
                    operand.mem.index!=ZYDIS_REGISTER_NONE || !operand.size || operand.size%8) return {};
                const auto width=operand.size/8;
                const auto displacement=operand.mem.disp.value;
                if(operand.mem.base==ZYDIS_REGISTER_ESP && operand.mem.segment==ZYDIS_REGISTER_SS) {
                    // Each later push lowers ESP by four bytes by the time of the call.
                    const auto start=displacement+4*std::int64_t(pushed);
                    const auto slot=4*std::int64_t(argument);
                    if(target || start>=slot+4 || slot>=start+width)continue;
                    // An immediate store can fill a reserved outgoing slot without PUSH.
                    if(start!=slot || width!=4 || index!=0 ||
                       src.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || src.imm.is_relative)return {};
                    target=Address(src.imm.value.u);
                    if(require_executable && image.code(*target).empty())return {};
                    if(frame_writes.empty())return target;
                    continue;
                }
                if(operand.mem.base==ZYDIS_REGISTER_NONE && operand.mem.segment==ZYDIS_REGISTER_DS) {
                    const auto address=std::uint64_t(Address(displacement));
                    if(address>=image.base && address+width<=std::uint64_t(image.base)+image.size)continue;
                }
                if(operand.mem.base!=ZYDIS_REGISTER_EBP || operand.mem.segment!=ZYDIS_REGISTER_SS)return {};
                if(!target)frame_writes.emplace_back(displacement,width);
            }
        }
    }
    return {};
}

#include "cfg_forwarded_callbacks.hpp"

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


bool is_handler3_prolog(const Image& image,Address target) {
    // The x86 MSVC __SEH_prolog helper pushes the VC80 handler thunk,
    // copies FS:[0] to the new registration, and installs the link.
    const auto prolog=image.code(target);
    constexpr std::array<std::uint8_t,11> save_chain{0x64,0xa1,0,0,0,0,0x50,0x8b,0x44,0x24,0x10};
    constexpr std::array<std::uint8_t,7> install_chain{0x64,0xa3,0,0,0,0,0xc3};
    if(prolog.size()<59 || prolog[0]!=0x68 ||
       !std::equal(save_chain.begin(),save_chain.end(),prolog.begin()+5) ||
       !std::equal(install_chain.begin(),install_chain.end(),prolog.begin()+52))return false;
    const auto thunk=image.code(seh_word(prolog,1));
    if(thunk.size()<6 || thunk[0]!=0xff || thunk[1]!=0x25)return false;
    const auto* import=image.import_at(seh_word(thunk,2));
    if(!import || import->name!="_except_handler3")return false;
    auto dll=import->dll;
    for(auto& character:dll)character=char(std::tolower(static_cast<unsigned char>(character)));
    return is_msvc_crt_dll(dll);
}

std::vector<std::pair<Address,const char*>> handler3_funclets(
    const Image& image,const Graph& graph,Address pc,const std::set<Address>& loader_slots) {
    const auto call=graph.instructions.find(pc);
    if(call==graph.instructions.begin())return {};
    const auto table_push=std::prev(call);
    if(table_push==graph.instructions.begin() || table_push->second.next()!=pc ||
       !pushes_address(table_push->second))return {};
    const auto size_push=std::prev(table_push);
    if(size_push->second.next()!=table_push->first || !pushes_address(size_push->second))return {};
    const auto table=Address(table_push->second.operands[0].imm.value.u);
    if(!table || table%4)return {};

    // Each entry is { enclosing level, filter, handler }. The compiler
    // does not emit a record count. Require a valid prior enclosing level
    // and nearby forward code pointers. A finally body is also reached by a
    // normal direct CALL, so function_candidates cannot be used as the upper
    // bound of the enclosing function here.
    const auto local=[pc](Address address){return address>=pc && address-pc<0x10000u;};
    std::vector<std::pair<Address,const char*>> funclets;
    for(unsigned level=0;level<32;++level) {
        const auto slot=std::uint64_t(table)+12*level;
        if(slot+12>0x100000000ull)break;
        const auto offset=image.offset(Address(slot),12);
        if(!offset)break;
        const auto row=std::span(image.bytes).subspan(*offset,12);
        const auto enclosing=seh_word(row,0);
        if(enclosing!=UINT32_MAX && enclosing>=level)break;
        const auto handler=readonly_pointer(image,Address(slot)+8,loader_slots);
        if(!handler || !local(*handler))break;
        if(seh_word(row,4)) {
            const auto filter=readonly_pointer(image,Address(slot)+4,loader_slots);
            if(!filter || !local(*filter))break;
            funclets.emplace_back(*filter,"seh_filter_static");
            funclets.emplace_back(*handler,"seh_handler_static");
        } else funclets.emplace_back(*handler,"seh_finally_static");
    }
    return funclets;
}

#include "cfg_seh4.hpp"
#include "cfg_cxx_eh.hpp"

std::set<Address> initializer_targets(const Image& image, const Graph& graph, Address pc,
                                      const std::set<Address>& nonlocal_entries) {
    // The compiler may reuse a reserved stack slot for either table bound.
    const auto begin_value=stack_callback_target(image,graph,pc,0,nonlocal_entries,false);
    const auto end_value=stack_callback_target(image,graph,pc,1,nonlocal_entries,false);
    if(!begin_value || !end_value)return {};
    const auto begin=*begin_value, end=*end_value;
    if (begin >= end || ((begin | end) & 3u) || end - begin > 4u * 65536u) return {};
    const auto offset = image.offset(begin, end - begin);
    if (!offset) return {};

    std::set<Address> targets;
    for (std::size_t pos = *offset; pos < *offset + (end - begin); pos += 4) {
        const auto& b = image.bytes;
        const auto target = Address(b[pos]) | (Address(b[pos + 1]) << 8) |
            (Address(b[pos + 2]) << 16) | (Address(b[pos + 3]) << 24);
        if (!target) continue;
        if (image.code(target).empty()) return {};
        targets.insert(target);
    }
    return targets;
}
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

// Reserve the byte spans from the baseline only during an explicit trial.
class BaselineLayout {
public:
    explicit BaselineLayout(std::span<const InstructionBoundary> boundaries):boundaries_(boundaries) {}

    std::optional<InstructionBoundary> overlap(Address pc,unsigned size) const {
        if(boundaries_.empty())return {};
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

    bool contains(Address pc) const {
        return std::ranges::binary_search(boundaries_,pc,{},&InstructionBoundary::pc);
    }

private:
    std::span<const InstructionBoundary> boundaries_;
};

// Trial-decodes the transitive direct-CFG closure of a heuristic candidate seed
// against the committed Graph without mutating g or emitting diagnostics.
// Rejects any seed that decodes invalidly, hits unbacked bytes, uses unsupported
// privileged/BCD opcodes, or overlaps any committed or trial instruction.
bool validate_speculative_seeds(const Image& image,const Decoder& decoder,const Graph& g,
                                std::span<const Address> seeds,std::size_t remaining_budget,const BaselineLayout& layout,
                                bool require_liftable=false,
                                DecodeConflict* conflict=nullptr) {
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
           (require_liftable && !can_lift_instruction(*decoded)))return false;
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

// A validated switch can coexist with an earlier prologue scan that decoded
// its embedded data as instructions. Keep real entry evidence and retire only
// speculative starts covered by the table's proven byte ranges.
static void discard_switch_data(const Image& image,Graph& graph,const std::set<Address>& speculative,
                                std::set<Address>& leaders,const BaselineLayout& layout) {
    // MSVC uses LEA ECX,[ECX+0] to align neighboring switch tables.
    // Require proven data on both sides before including those three bytes.
    std::set<Address> storage_starts;
    for(const auto& table:graph.recovered_tables)
        for(const auto& [begin,end]:table.storage)storage_starts.insert(begin);
    constexpr std::array<std::uint8_t,3> alignment{0x8d,0x49,0x00};
    for(auto& table:graph.recovered_tables) {
        std::vector<std::pair<Address,std::uint64_t>> padding;
        for(const auto& [begin,end]:table.storage) {
            if((end&3)!=1 || end+3>UINT32_MAX || !storage_starts.contains(Address(end+3)))continue;
            const auto bytes=image.code(Address(end));
            if(bytes.size()>=alignment.size() && std::ranges::equal(bytes.first(alignment.size()),alignment))
                padding.emplace_back(Address(end),end+3);
        }
        table.storage.insert(table.storage.end(),padding.begin(),padding.end());
    }
    std::set<Address> discard;
    for(const auto& table:graph.recovered_tables) {
        for(const auto& [begin,end]:table.storage) {
            for(auto it=speculative.lower_bound(begin);it!=speculative.end() && *it<end;++it)
                if(!graph.roots.contains(*it))discard.insert(*it);
        }
    }
    if(discard.empty())return;
    std::map<Address,std::vector<Address>> outgoing;
    std::vector<Address> keep;
    for(const auto& table:graph.recovered_tables) {
        keep.push_back(table.branch);
        keep.push_back(table.guard);
    }
    for(const auto& edge:graph.edges) {
        if(!edge.to || !discard.contains(*edge.to) || edge.kind=="linear_prologue_candidate")continue;
        if(discard.contains(edge.from))outgoing[edge.from].push_back(*edge.to);
        else keep.push_back(*edge.to);
    }
    for(std::size_t i=0;i<keep.size();++i) {
        const auto address=keep[i];
        if(!discard.erase(address))continue;
        if(const auto it=outgoing.find(address);it!=outgoing.end())
            keep.insert(keep.end(),it->second.begin(),it->second.end());
    }
    std::erase_if(discard,[&](Address pc) {
        if(!layout.contains(pc))return false;
        graph.diagnostics.push_back("switch storage overlaps baseline instruction: "+hex(pc));
        return true;
    });
    for(const auto address:discard) {
        graph.instructions.erase(address);
        graph.function_candidates.erase(address);
        leaders.erase(address);
    }
    std::erase_if(graph.edges,[&](const Edge& edge) {
        return discard.contains(edge.from) || (edge.to && discard.contains(*edge.to));
    });
    std::erase_if(graph.jump_table_candidates,[&](Address address){return discard.contains(address);});
}

Graph discover(const Image& image,Address entry,std::size_t budget,bool include_image_roots,const std::set<Address>& extra_roots,bool discover_object_tables,bool discover_data_tables,bool discover_rtti,bool discover_prologues,
               const std::set<Address>* explain_switches,const std::set<Address>* defer_prologues,
               const std::set<Address>* exclude_prologues,std::span<const InstructionBoundary> baseline_layout) {
    if (image.code(entry).empty()) throw std::runtime_error("seed is not file-backed executable code: "+hex(entry));
    if(!budget)throw std::runtime_error("instruction budget must be positive");
    Graph g;g.entry=entry;g.roots.insert(entry);
    const BaselineLayout layout(baseline_layout);
    const auto blocks_baseline_overlap=[&](const Instruction& instruction) {
        const auto pc=instruction.address;
        const auto size=instruction.decoded.length;
        const auto reserved=layout.overlap(pc,size);
        if(!reserved)return false;
        g.layout_conflicts.try_emplace(pc,LayoutConflict{{pc,size},*reserved});
        g.diagnostics.push_back("trial decode overlaps baseline instruction: "+hex(pc)+" / "+hex(reserved->pc));
        return true;
    };
    if(include_image_roots){g.roots.insert(image.exports.begin(),image.exports.end());g.roots.insert(image.tls_callbacks.begin(),image.tls_callbacks.end());}
    std::map<Address,const DelayImport*> delay_slots;
    std::set<Address> loader_slots;
    for(const auto& import:image.imports)loader_slots.insert(import.iat);
    if(image.tls)loader_slots.insert(image.tls->index);
    for(const auto& delayed:image.delay_imports) {
        delay_slots.emplace(delayed.symbol.iat,&delayed);
        loader_slots.insert(delayed.symbol.iat);
        if(include_image_roots)g.roots.insert(delayed.initial_target);
    }
    g.roots.insert(extra_roots.begin(),extra_roots.end());
    g.function_candidates=g.roots;
    Decoder decoder;
    std::priority_queue<Address,std::vector<Address>,std::greater<Address>> work;
    std::set<Address> queued,leaders=g.roots;
    auto enqueue=[&](Address a){if(queued.insert(a).second)work.push(a);};
    for(auto a:g.roots)enqueue(a);
    auto edge=[&](Address from,std::optional<Address> to,const std::string& kind,const std::string& detail="") {
        g.edges.push_back({from,to,kind,detail});if(to)enqueue(*to);
    };
    std::set<Address> speculative_jump_tables,speculative_instructions;
    auto record_jump_table_candidate=[&](const Instruction& instruction,bool speculative) {
        if(instruction.flow!=Flow::jump || !instruction.decoded.operand_count_visible)return;
        const auto& operand=instruction.operands[0];
        if(operand.type==ZYDIS_OPERAND_TYPE_MEMORY && operand.mem.index!=ZYDIS_REGISTER_NONE) {
            g.jump_table_candidates.push_back(instruction.address);
            if(speculative)speculative_jump_tables.insert(instruction.address);
        }
    };
    std::set<Address> recovered;
    const auto callback_slots = callback_imports(image);
    std::vector<Address> callback_calls,seh_calls,seh4_calls,cxx_eh_calls;
    std::vector<Address> register_transfers;
    std::map<Address,ObjectMethod> object_calls;
    bool object_dispatch_scanned=false;
    bool forwarded_callbacks_scanned=false;
    bool reloc_scanned=false;
    bool data_callbacks_scanned=false;
    bool rtti_scanned=false;
    bool prologues_scanned=false;
    std::vector<Address> deferred_prologues;
    auto drain_speculative=[&]() {
        while(!work.empty() && g.instructions.size()<budget) {
            const auto sa=work.top();work.pop();
            auto succ=g.instructions.lower_bound(sa);
            if(succ!=g.instructions.end() && succ->first==sa)continue;
            if(succ!=g.instructions.begin() && std::uint64_t(std::prev(succ)->second.address)+std::prev(succ)->second.decoded.length>sa)continue;
            const auto sb=image.code(sa);
            if(sb.empty())continue;
            auto sd=decoder.decode(sb,sa);
            if(!sd || blocks_baseline_overlap(*sd))continue;
            if(succ!=g.instructions.end() && std::uint64_t(sa)+sd->decoded.length>succ->first)continue;
            const auto si=*sd;g.instructions.emplace(sa,std::move(*sd));
            speculative_instructions.insert(sa);
            const auto snext=si.next();
            if(si.flow==Flow::normal){edge(sa,snext,"fallthrough");continue;}
            if(si.flow==Flow::ret){edge(sa,{},"return");continue;}
            if(si.flow==Flow::stop){edge(sa,{},"stop",si.text);continue;}
            if((si.flow==Flow::call && call_has_continuation(image,si)) || si.flow==Flow::conditional){leaders.insert(snext);edge(sa,snext,si.flow==Flow::call?"call_continuation":"branch_not_taken");}
            if(si.target){leaders.insert(*si.target);edge(sa,si.target,si.flow==Flow::call?"call_direct":si.flow==Flow::conditional?"branch_taken":"jump_direct");if(si.flow==Flow::call && !image.code(*si.target).empty())g.function_candidates.insert(*si.target);}
            else {
                edge(sa,{},si.flow==Flow::call?"call_indirect":"jump_indirect",si.text);
                record_jump_table_candidate(si,true);
            }
        }
    };
    IncomingEdges incoming;
    std::size_t indexed_edges=0;
    for(;;) {
    while(!work.empty()) {
        if(g.instructions.size()>=budget){g.budget_exhausted=true;g.diagnostics.push_back("instruction budget exhausted; pending targets="+std::to_string(work.size()));break;}
        const auto a=work.top();work.pop();
        auto successor=g.instructions.lower_bound(a);
        if(successor!=g.instructions.end() && successor->first==a)continue;
        if(successor!=g.instructions.begin()) {
            const auto& p=std::prev(successor)->second;
            if(std::uint64_t(p.address)+p.decoded.length>a){g.diagnostics.push_back("target overlaps instruction: "+hex(a));continue;}
        }
        const auto bytes=image.code(a);
        if(bytes.empty()){g.diagnostics.push_back("non-code or unbacked target: "+hex(a));continue;}
        auto decoded=decoder.decode(bytes,a);
        if(!decoded){g.diagnostics.push_back("decode failure: "+hex(a));continue;}
        if(blocks_baseline_overlap(*decoded))continue;
        if(successor!=g.instructions.end() && std::uint64_t(a)+decoded->decoded.length>successor->first){g.diagnostics.push_back("instruction overlaps established code: "+hex(a));continue;}
        const auto i=*decoded;g.instructions.emplace(a,std::move(*decoded));
        const auto next=i.next();
        if(i.flow==Flow::normal) {
            const auto& dst=i.operands[0];
            const auto& src=i.operands[1];
            const bool materialized=i.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
                dst.type==ZYDIS_OPERAND_TYPE_REGISTER && dst.size==32 &&
                src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative;
            if(materialized || pushes_address(i)) {
                const auto target=Address((materialized?src:dst).imm.value.u);
                const auto thunk=image.code(target);
                // MSVC can pass an import through a function pointer to its
                // six-byte JMP [IAT] stub. Admit that exact executable shape.
                if(thunk.size()>=6 && thunk[0]==0xff && thunk[1]==0x25) {
                    const auto slot=Address(thunk[2]) | Address(thunk[3])<<8 |
                        Address(thunk[4])<<16 | Address(thunk[5])<<24;
                    if(const auto* import=image.import_at(slot)) {
                        leaders.insert(target);
                        g.function_candidates.insert(target);
                        edge(a,target,"address_taken_import_thunk",import->dll+"!"+import->name);
                    }
                }
            }
            edge(a,next,"fallthrough");
            continue;
        }
        if(i.flow==Flow::ret){edge(a,{},"return");continue;}
        if(i.flow==Flow::stop){edge(a,{},"stop",i.text);continue;}
        if (!callback_slots.empty() && i.flow == Flow::call) callback_calls.push_back(a);
        if(i.flow==Flow::call && i.target) {
            if(is_handler3_prolog(image,*i.target))seh_calls.push_back(a);
            if(handler4_prolog(image,decoder,*i.target))seh4_calls.push_back(a);
            const auto prolog_bytes=image.code(*i.target);
            if(prolog_bytes.size()>=3 && prolog_bytes[0]==0x6a && prolog_bytes[1]==0xff && prolog_bytes[2]==0x50)
                cxx_eh_calls.push_back(a);
        }
        if((i.flow==Flow::call && call_has_continuation(image,i)) || i.flow==Flow::conditional){leaders.insert(next);edge(a,next,i.flow==Flow::call?"call_continuation":"branch_not_taken");}
        if(i.target){
            leaders.insert(*i.target);
            const auto kind=i.flow==Flow::call?"call_direct":i.flow==Flow::conditional?"branch_taken":"jump_direct";
            edge(a,i.target,kind);
            if(i.flow==Flow::call && !image.code(*i.target).empty())g.function_candidates.insert(*i.target);
        } else {
            const auto* imp=i.absolute_slot?image.import_at(*i.absolute_slot):nullptr;
            const auto delayed=i.absolute_slot?delay_slots.find(*i.absolute_slot):delay_slots.end();
            if(imp)edge(a,{},i.flow==Flow::call?"call_import":"jump_import",imp->dll+"!"+imp->name);
            else if(delayed!=delay_slots.end()) {
                const auto& binding=*delayed->second;
                leaders.insert(binding.initial_target);
                g.function_candidates.insert(binding.initial_target);
                edge(a,binding.initial_target,i.flow==Flow::call?"call_delay_import":"jump_delay_import",
                     binding.symbol.dll+"!"+binding.symbol.name);
            }
            else {
                const auto& operand=i.operands[0];
                if(i.decoded.meta.branch_type!=ZYDIS_BRANCH_TYPE_FAR && operand.size==32) {
                    if(i.absolute_slot) {
                        if(const auto target=readonly_pointer(image,*i.absolute_slot,loader_slots)) {
                            leaders.insert(*target);
                            if(i.flow==Flow::call)g.function_candidates.insert(*target);
                            edge(a,target,i.flow==Flow::call?"call_readonly_pointer":"jump_readonly_pointer",hex(*i.absolute_slot));
                            continue;
                        }
                    } else if(operand.type==ZYDIS_OPERAND_TYPE_REGISTER)register_transfers.push_back(a);
                }
                edge(a,{},i.flow==Flow::call?"call_indirect":"jump_indirect",i.text);
                record_jump_table_candidate(i,false);
            }
        }
    }
    if(g.budget_exhausted)break;
    bool added=false;
    std::set<Address> nonlocal_entries;
    if(!callback_calls.empty() || !register_transfers.empty()) {
        nonlocal_entries=g.function_candidates;
        for(const auto& transfer:g.edges) {
            if(transfer.to && *transfer.to!=g.instructions.at(transfer.from).next())
                nonlocal_entries.insert(*transfer.to);
        }
    }
    for(const auto pc:register_transfers) {
        if(recovered.contains(pc))continue;
        const auto at=g.instructions.find(pc);
        if(at==g.instructions.begin())continue;
        const auto& move=std::prev(at)->second;
        if(move.next()!=pc)continue;
        const auto direct=register_target(image,move,at->second.operands[0].reg.value,loader_slots);
        const auto loads=direct?std::nullopt:object_method_load(g,at,nonlocal_entries);
        const auto method=loads?object_method_target(image,g,*loads,nonlocal_entries,loader_slots,object_calls):std::nullopt;
        const auto factory=loads && !method && at->second.flow==Flow::call?
            factory_method_target(image,g,*loads,loader_slots):std::nullopt;
        if(!direct && !method && !factory)continue;
        const auto target=direct?*direct:method?method->target:*factory;
        if(factory) {
            const auto next=g.instructions.upper_bound(target);
            if(next!=g.instructions.begin() && std::prev(next)->first!=target &&
               std::prev(next)->second.next()>target)continue;
        }
        // These are possible destinations. Keep the original indirect
        // transfer and its checked runtime register value intact.
        const bool call=at->second.flow==Flow::call;
        recovered.insert(pc);
        leaders.insert(target);
        if(call) {
            g.function_candidates.insert(target);
            if(method && !method->after_call)object_calls.emplace(pc,*method);
        }
        const auto kind=direct?(call?"call_register_constant":"jump_register_constant"):
                        factory?"factory_object_method_candidate":
                        method->after_call?"object_method_after_call_candidate":
                                           (call?"call_object_method":"jump_object_method");
        edge(pc,target,kind,direct?hex(move.address):"read-only object table");
        added=true;
    }
    std::optional<std::map<Address,LoopImportProof>> vectored_proofs;
    const bool has_vectored_import=std::ranges::any_of(callback_slots,[](const auto& entry){
        return entry.second.kind==CallbackImport::Kind::vectored_handler;
    });
    for (const auto pc : callback_calls) {
        const auto& call=g.instructions.at(pc);
        const auto* import=called_callback_import(g,call,callback_slots,nonlocal_entries);
        bool vectored_candidate=false;
        if (!import && has_vectored_import && call.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER) {
            // Preserve the actual register call. A handler can be a candidate
            // when every predecessor agrees on the IAT load under the Win32
            // callee-saved ABI, even if an intervening indirect call is unresolved.
            if (!vectored_proofs) vectored_proofs=prove_register_imports(image,g,256,true);
            const auto proof=vectored_proofs->find(pc);
            if (proof!=vectored_proofs->end()) {
                const auto slot=callback_slots.find(proof->second.binding->iat);
                if (slot!=callback_slots.end() && slot->second.kind==CallbackImport::Kind::vectored_handler) {
                    import=&slot->second;
                    vectored_candidate=true;
                }
            }
        }
        if (!import) continue;
        const auto detail=import->symbol->dll+"!"+import->symbol->name;
        if (import->kind != CallbackImport::Kind::initializer) {
            if(import->kind==CallbackImport::Kind::wave_callback) {
                const auto flags=stack_callback_target(image,g,pc,5,nonlocal_entries,false);
                // CALLBACK_FUNCTION, with WAVE_FORMAT_QUERY clear.
                if(!flags || (*flags&0x00070001u)!=0x00030000u)continue;
            }
            if (const auto target = stack_callback_target(image,g,pc,import->argument,nonlocal_entries)) {
                leaders.insert(*target);
                g.function_candidates.insert(*target);
                const auto kind=import->kind==CallbackImport::Kind::user_apc?"user_apc_static":
                    import->kind==CallbackImport::Kind::fls_cleanup?"fls_cleanup_static":
                    import->kind==CallbackImport::Kind::vectored_handler?
                        (vectored_candidate?"vectored_handler_candidate":"vectored_handler_static"):
                    import->kind==CallbackImport::Kind::wave_callback?"wave_callback_static":
                    import->kind==CallbackImport::Kind::winsock_completion?"winsock_completion_static":
                    import->kind==CallbackImport::Kind::winhttp_status?"winhttp_status_static":
                    import->kind==CallbackImport::Kind::invalid_parameter?"crt_invalid_parameter_static":
                    import->kind==CallbackImport::Kind::crt_sort?"crt_sort_static":
                    import->kind==CallbackImport::Kind::purecall?"crt_purecall_static":
                    import->kind==CallbackImport::Kind::crt_signal?"crt_signal_static":
                    import->kind==CallbackImport::Kind::dbghelp_enum?"dbghelp_enum_static":
                    import->kind==CallbackImport::Kind::directsound_enum?"directsound_enum_static":"thread_start_static";
                edge(pc, *target, kind, detail);
                added = true;
            }
            continue;
        }
        for (const auto target : initializer_targets(image, g, pc, nonlocal_entries)) {
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(pc, target, "crt_initializer_static", detail);
            added = true;
        }
    }
    callback_calls.clear();
    for(const auto pc:seh_calls) {
        for(const auto& [target,kind]:handler3_funclets(image,g,pc,loader_slots)) {
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(pc,target,kind,"msvcr80.dll!_except_handler3");
            added=true;
        }
    }
    seh_calls.clear();
    for(const auto pc:seh4_calls) {
        const auto prolog=handler4_prolog(image,decoder,*g.instructions.at(pc).target);
        auto funclets=handler4_funclets(image,g,pc,loader_slots);
        funclets.emplace_back(prolog->registration,"seh_registration_static");
        funclets.emplace_back(prolog->cookie_check,"seh_cookie_static");
        for(const auto& [target,kind]:funclets) {
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(pc,target,kind,"msvcr80.dll!_except_handler4_common");
            added=true;
        }
    }
    seh4_calls.clear();
    for(const auto pc:cxx_eh_calls) if(auto targets=cxx_eh_targets(image,decoder,g,pc,loader_slots)) {
        targets->funclets.emplace_back(targets->registration,"cxx_registration_static");
        for(const auto& [target,kind]:targets->funclets) {
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(pc,target,kind,"msvcr80.dll!__CxxFrameHandler3");
            added=true;
        }
    }
    cxx_eh_calls.clear();
    // Every known path to the indexed jump must establish an unsigned
    // upper bound. A guard can enter on its taken or fallthrough edge.
    // Keep data and RTTI discovery ahead of speculative case recovery.
    // Complete bounded case paths before the linear prologue scan can
    // mistake a byte inside one of their instructions for an entry.
    const auto switch_inputs_ready=[&] {
        return (!discover_data_tables || data_callbacks_scanned) &&
            (!discover_rtti || rtti_scanned);
    };
    const bool recover_speculative=switch_inputs_ready();
    const auto eligible_jump_table=[&](Address pc) {
        return !recovered.contains(pc) && (recover_speculative || !speculative_jump_tables.contains(pc));
    };
    if(std::any_of(g.jump_table_candidates.begin(),g.jump_table_candidates.end(),eligible_jump_table)) {
        for(;indexed_edges<g.edges.size();++indexed_edges)
            if(const auto target=g.edges[indexed_edges].to)incoming[*target].push_back(indexed_edges);
    }
    std::vector<std::pair<JumpTable,std::string>> speculative_tables;
    for(auto pc:g.jump_table_candidates) {
        if(!eligible_jump_table(pc))continue;
        const auto& jump=g.instructions.at(pc);
        const auto& operand=jump.operands[0];
        if(operand.mem.base!=ZYDIS_REGISTER_NONE || operand.mem.scale!=4 || jump.decoded.address_width!=32 || operand.size!=32)continue;
        if(operand.mem.segment==ZYDIS_REGISTER_FS || operand.mem.segment==ZYDIS_REGISTER_GS)continue;
        auto bounds=jump_table_bounds(g,incoming,pc,operand.mem.index);
        const auto remap=bounds?std::nullopt:jump_table_remap(g,incoming,pc,operand.mem.index);
        if(remap)bounds=jump_table_bounds(g,incoming,remap->load,remap->index,true);
        const auto speculative=speculative_jump_tables.contains(pc);
        if(!bounds) {
            if(speculative)continue;
            // Fallback for MSVC in-code (.text) switch tables embedded right after
            // `jmp dword ptr [reg*4 + table]`: walk consecutive nearby in-function
            // code pointers and vet each via validate_speculative_seed.
            const auto table=Address(operand.mem.disp.value);
            if(table>=jump.next() && table-jump.next()<=0x100u && !image.code(table).empty()) {
                JumpTable t;t.branch=pc;t.guard=pc;t.table=table;
                for(unsigned slot=0;slot<256u;++slot) {
                    const auto off=image.offset(table+slot*4,4);
                    if(!off)break;
                    const auto& b=image.bytes;
                    const Address target=Address(b[*off])|(Address(b[*off+1])<<8)|(Address(b[*off+2])<<16)|(Address(b[*off+3])<<24);
                    if(target<pc-0x2000u || target>pc+0x8000u || image.code(target).empty())break;
                    if(!g.instructions.contains(target) && !validate_speculative_seed(image,decoder,g,target,65536u,layout))break;
                    t.targets.push_back(target);
                }
                if(t.targets.size()>=2) {
                    recovered.insert(pc);g.recovered_tables.push_back(t);
                    for(auto target:t.targets){leaders.insert(target);edge(pc,target,"jump_table_incode",hex(table));}
                    added=true;
                }
            }
            continue;
        }
        std::vector<unsigned> slots;
        Address remap_table{};
        if(remap) {
            const auto adjusted=std::int64_t(remap->table)+bounds->index_adjustment;
            if(adjusted<0 || std::uint64_t(adjusted)+bounds->entries>0x100000000ull)continue;
            remap_table=Address(adjusted);
            const auto map_offset=image.offset(remap_table,bounds->entries);
            if(!map_offset)continue;
            const auto first=image.bytes.begin()+*map_offset;
            std::set<unsigned> used(first,first+bounds->entries);
            slots.assign(used.begin(),used.end());
        } else {
            slots.reserve(bounds->entries);
            for(unsigned slot=0;slot<bounds->entries;++slot)slots.push_back(slot);
        }
        const auto table=Address(operand.mem.disp.value);
        const auto file=image.offset(table,(slots.back()+1)*4);
        if(!file)continue;
        JumpTable t;t.branch=pc;t.guard=bounds->guard;t.table=table;
        for(const auto slot:slots) {
            const auto off=*file+slot*4;
            const auto& b=image.bytes;
            const Address target=Address(b[off])|(Address(b[off+1])<<8)|(Address(b[off+2])<<16)|(Address(b[off+3])<<24);
            if(image.code(target).empty())break;
            t.targets.push_back(target);
        }
        if(t.targets.size()!=slots.size())continue;
        if(!remap && std::all_of(slots.begin(),slots.end(),[&](unsigned slot) {
               return readonly_pointer(image,table+slot*4u,loader_slots).has_value();
           }))t.read_only_slots=slots;
        if(remap)t.storage.emplace_back(remap_table,std::uint64_t(remap_table)+bounds->entries);
        for(const auto slot:slots) {
            const auto begin=table+slot*4u;
            t.storage.emplace_back(begin,std::uint64_t(begin)+4u);
        }
        const auto detail=remap?hex(table)+" via byte table "+hex(remap_table):hex(table);
        if(speculative) {
            speculative_tables.emplace_back(std::move(t),detail);
            continue;
        }
        recovered.insert(pc);g.recovered_tables.push_back(t);
        for(auto target:t.targets){leaders.insert(target);edge(pc,target,"jump_table_static",detail);}
        added=true;
    }
    if(!speculative_tables.empty()) {
        // The trial decoder proves the direct closure. Drain the cases in the same
        // mode so unrelated indirect transfers are not explored as a side effect.
        decltype(work) pending;
        pending.swap(work);
        for(auto& [table,detail]:speculative_tables) {
            DecodeConflict collision;
            const bool explain=explain_switches && explain_switches->contains(table.branch) &&
                               !g.switch_conflicts.contains(table.branch);
            if(std::any_of(table.targets.begin(),table.targets.end(),
                           [&](Address target){return !g.instructions.contains(target);}) &&
               !validate_speculative_seeds(image,decoder,g,table.targets,budget-g.instructions.size(),layout,true,
                                           explain?&collision:nullptr)) {
                if(collision.incumbent_end)g.switch_conflicts.emplace(table.branch,std::move(collision));
                continue;
            }
            recovered.insert(table.branch);
            for(const auto target:table.targets) {
                leaders.insert(target);
                edge(table.branch,target,"jump_table_static",detail);
            }
            g.recovered_tables.push_back(std::move(table));
            drain_speculative();
            added=true;
        }
        while(!work.empty()) {
            pending.push(work.top());
            work.pop();
        }
        pending.swap(work);
    }
    if(!added && !forwarded_callbacks_scanned) {
        forwarded_callbacks_scanned=true;
        auto entries=g.function_candidates;
        for(const auto& transfer:g.edges)
            if(transfer.to && *transfer.to!=g.instructions.at(transfer.from).next()) entries.insert(*transfer.to);
        std::set<std::pair<Address,Address>> proven;
        unsigned candidates=0;
        constexpr unsigned candidate_limit=2048;
        for(const auto& [pc,instruction]:g.instructions) {
            if(candidates>=candidate_limit)break;
            if(instruction.flow!=Flow::call || !instruction.target)continue;
            for(const auto& [argument,target]:forwarded_callbacks::arguments(image,g,pc,entries)) {
                if(candidates++>=candidate_limit)break;
                const auto upper=g.instructions.upper_bound(target);
                if(upper!=g.instructions.begin()) {
                    const auto& previous=std::prev(upper)->second;
                    if(previous.address!=target && previous.next()>target)continue;
                }
                for(const auto& site:forwarded_callbacks::trace(g,*instruction.target,argument)) {
                    if(!proven.emplace(site.invocation,target).second)continue;
                    leaders.insert(target);
                    g.function_candidates.insert(target);
                    edge(site.invocation,target,
                         site.member?"forwarded_member_callback_static":"forwarded_callback_static",
                         site.member
                             ?"argument "+std::to_string(argument)+" at "+hex(pc)+", store "+hex(site.store)
                             :"argument "+std::to_string(argument)+" at "+hex(pc));
                    added=true;
                }
            }
        }
    }
    if(!added && include_image_roots && !reloc_scanned) {
        reloc_scanned=true;
        for(const auto& item:reloc_code_targets(image,decoder,loader_slots)) {
            if(g.instructions.contains(item.target))continue;
            const auto next=g.instructions.upper_bound(item.target);
            if(next!=g.instructions.begin()) {
                const auto& previous=std::prev(next)->second;
                if(previous.address!=item.target && previous.next()>item.target)continue;
            }
            leaders.insert(item.target);
            if(item.function_entry)g.function_candidates.insert(item.target);
            edge(g.entry,item.target,"reloc_code_pointer",hex(item.slot));
            added=true;
        }
    }
    if(!added && discover_object_tables && !object_dispatch_scanned) {
        // Make one pass over the graph admitted by ordinary control flow.
        // Candidate methods can contain more constructors. Do not recurse
        // through those tables without stronger evidence of reachability.
        object_dispatch_scanned=true;
        for(const auto& [pc,store]:g.instructions) {
            for(const auto target:object_dispatch_targets(image,store,loader_slots)) {
                const auto next=g.instructions.upper_bound(target);
                if(next!=g.instructions.begin()) {
                    const auto& previous=std::prev(next)->second;
                    if(previous.address!=target && previous.next()>target)continue;
                }
                leaders.insert(target);
                g.function_candidates.insert(target);
                edge(pc,target,"object_dispatch_candidate",hex(Address(store.operands[1].imm.value.u)));
                added=true;
            }
        }
    }
    if(!added && discover_data_tables && !data_callbacks_scanned) {
        data_callbacks_scanned=true;
        for(const auto& [slot,target]:data_callback_targets(image,decoder,loader_slots)) {
            if(g.instructions.size()>=budget)break;
            if(!validate_speculative_seed(image,decoder,g,target,budget-g.instructions.size(),layout))continue;
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(g.entry,target,"data_callback_candidate",hex(slot));
            added=true;
            drain_speculative();
        }
    }
    if(!added && discover_rtti && !rtti_scanned) {
        rtti_scanned=true;
        for(const auto& [slot,target]:rtti_and_rdata_vtable_targets(image,decoder,loader_slots)) {
            if(g.instructions.size()>=budget)break;
            if(!validate_speculative_seed(image,decoder,g,target,budget-g.instructions.size(),layout))continue;
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(g.entry,target,"rtti_vtable_candidate",hex(slot));
            added=true;
            drain_speculative();
        }
    }
    if(!added && !recover_speculative && switch_inputs_ready() && !speculative_jump_tables.empty())continue;
    if(!added && discover_prologues && !prologues_scanned) {
        prologues_scanned=true;
        for(const auto target:linear_prologue_targets(image,g)) {
            if(g.instructions.size()>=budget)break;
            if(exclude_prologues && exclude_prologues->contains(target)) {
                g.skipped_prologue_guesses.insert(target);
                continue;
            }
            if(defer_prologues && defer_prologues->contains(target)) {
                deferred_prologues.push_back(target);
                continue;
            }
            if(!validate_speculative_seed(image,decoder,g,target,budget-g.instructions.size(),layout))continue;
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(g.entry,target,"linear_prologue_candidate",hex(target));
            added=true;
            drain_speculative();
        }
    }
    if(!added && !deferred_prologues.empty()) {
        for(const auto target:deferred_prologues) {
            if(g.instructions.size()>=budget)break;
            if(!validate_speculative_seed(image,decoder,g,target,budget-g.instructions.size(),layout))continue;
            leaders.insert(target);
            g.function_candidates.insert(target);
            edge(g.entry,target,"linear_prologue_candidate",hex(target));
            added=true;
            drain_speculative();
        }
        deferred_prologues.clear();
    }
    if(!added)break;
    }
    incoming.clear();
    discard_switch_data(image,g,speculative_instructions,leaders,layout);

    // Check late speculative register transfers with the complete graph so
    // branch entries and overlapping table data cannot supply a false slice.
    std::set<Address> receiver_entries=g.function_candidates;
    std::set<Address> recovered_receiver_sources;
    std::vector<Address> speculative_register_transfers;
    std::vector<std::pair<std::size_t,Address>> returning_literals;
    for(std::size_t n=0;n<g.edges.size();++n) {
        const auto& transfer=g.edges[n];
        const auto at=g.instructions.find(transfer.from);
        const auto& instruction=at->second;
        if(transfer.to && *transfer.to!=instruction.next())receiver_entries.insert(*transfer.to);
        if(transfer.kind=="call_indirect" || transfer.kind=="jump_indirect") {
            if(const auto target=returned_literal_target(g,at))returning_literals.emplace_back(n,*target);
            if(speculative_instructions.contains(transfer.from) &&
               instruction.decoded.meta.branch_type!=ZYDIS_BRANCH_TYPE_FAR &&
               instruction.operands[0].type==ZYDIS_OPERAND_TYPE_REGISTER &&
               instruction.operands[0].size==32)speculative_register_transfers.push_back(transfer.from);
        } else if(transfer.to && !instruction.target && transfer.kind!="call_continuation" &&
                  (instruction.flow==Flow::call || instruction.flow==Flow::jump)) {
            recovered_receiver_sources.insert(transfer.from);
        }
    }
    // A candidate destination can introduce an independent entry into
    // another slice. Include it before proving either class of transfer.
    std::set<Address> literal_destinations;
    for(const auto& [n,target]:returning_literals)
        if(!receiver_entries.contains(g.edges[n].from))literal_destinations.insert(target);
    receiver_entries.insert(literal_destinations.begin(),literal_destinations.end());

    const auto local_receiver_method=[&](Address pc) -> std::optional<ObjectMethod> {
        const auto at=g.instructions.find(pc);
        const auto loads=object_method_load(g,at,receiver_entries);
        if(!loads)return {};
        // Only a local store may prove the table here. An intervening
        // call can mutate the receiver and ends the proof.
        return object_method_target(image,g,*loads,receiver_entries,loader_slots,{});
    };
    std::vector<Address> local_receiver_sources;
    std::set<Address> local_receiver_targets;
    for(const auto pc:speculative_register_transfers) {
        if(recovered_receiver_sources.contains(pc))continue;
        const auto method=local_receiver_method(pc);
        if(!method || !g.instructions.contains(method->target))continue;
        local_receiver_sources.push_back(pc);
        local_receiver_targets.insert(method->target);
    }
    // A newly recovered destination can itself be another slice's entry.
    receiver_entries.insert(local_receiver_targets.begin(),local_receiver_targets.end());
    for(const auto pc:local_receiver_sources) {
        const auto method=local_receiver_method(pc);
        if(!method)continue;
        const bool call=g.instructions.at(pc).flow==Flow::call;
        leaders.insert(method->target);
        recovered_receiver_sources.insert(pc);
        g.edges.push_back({pc,method->target,call?"call_object_method":"jump_object_method",
                           "read-only object table "+hex(method->table)});
    }
    // Speculative discovery defers transfer classification until overlapping
    // decodes have been discarded. Preserve the runtime operand and only
    // attach targets that survived as exact instruction boundaries.
    for(auto& transfer:g.edges) {
        if(transfer.kind!="call_indirect" && transfer.kind!="jump_indirect")continue;
        const auto at=g.instructions.find(transfer.from);
        const auto& instruction=at->second;
        const auto& operand=instruction.operands[0];
        if(instruction.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR || operand.size!=32)continue;
        const bool call=instruction.flow==Flow::call;
        if(operand.type==ZYDIS_OPERAND_TYPE_REGISTER && !recovered_receiver_sources.contains(transfer.from)) {
            const auto definition=register_definition(g,at,operand.reg.value,receiver_entries);
            if(definition==g.instructions.end())continue;
            // Import provenance does not replace the runtime operand.
            if(const auto* import=import_register_load(image,definition->second,operand.reg.value)) {
                transfer.kind=call?"call_import":"jump_import";
                transfer.detail=import->dll+"!"+import->name;
            }
            continue;
        }
        if(!instruction.absolute_slot || !speculative_instructions.contains(transfer.from))continue;
        const auto slot=*instruction.absolute_slot;
        if(const auto* import=image.import_at(slot)) {
            transfer.kind=call?"call_import":"jump_import";
            transfer.detail=import->dll+"!"+import->name;
        } else if(const auto delayed=delay_slots.find(slot);delayed!=delay_slots.end()) {
            const auto& binding=*delayed->second;
            if(!g.instructions.contains(binding.initial_target))continue;
            transfer.to=binding.initial_target;
            transfer.kind=call?"call_delay_import":"jump_delay_import";
            transfer.detail=binding.symbol.dll+"!"+binding.symbol.name;
        } else if(const auto target=readonly_pointer(image,slot,loader_slots);
                  target && g.instructions.contains(*target)) {
            transfer.to=*target;
            transfer.kind=call?"call_readonly_pointer":"jump_readonly_pointer";
            transfer.detail=hex(slot);
        } else continue;
        if(transfer.to) {
            leaders.insert(*transfer.to);
            receiver_entries.insert(*transfer.to);
            if(call)g.function_candidates.insert(*transfer.to);
        }
    }
    for(const auto& [n,target]:returning_literals) {
        auto& transfer=g.edges[n];
        if(receiver_entries.contains(transfer.from) || recovered_receiver_sources.contains(transfer.from) ||
           (transfer.kind!="call_indirect" && transfer.kind!="jump_indirect"))continue;
        const bool call=transfer.kind=="call_indirect";
        transfer.to=target;
        transfer.kind=call?"call_register_constant":"jump_register_constant";
        transfer.detail="literal leaf return";
        leaders.insert(target);
        if(call)g.function_candidates.insert(target);
    }
    recover_loop_imports(image,g);
    // A second pass splits blocks at every discovered target. No stale overlapping blocks.
    std::set<Address> assigned;
    for(const auto& [address,unused]:g.instructions) {
        (void)unused;if(assigned.contains(address))continue;
        Block b;b.start=address;auto a=address;
        for(;;) {
            const auto it=g.instructions.find(a);
            if(it==g.instructions.end() || assigned.contains(a))break;
            const auto& i=it->second;assigned.insert(a);b.instructions.push_back(a);b.end=i.next();
            if(i.flow!=Flow::normal || leaders.contains(i.next()))break;
            a=i.next();
        }
        g.blocks.emplace(b.start,std::move(b));
    }
    std::sort(g.edges.begin(),g.edges.end(),[](const Edge& a,const Edge& b){return std::tie(a.from,a.kind,a.to,a.detail)<std::tie(b.from,b.kind,b.to,b.detail);});
    std::sort(g.diagnostics.begin(),g.diagnostics.end());
    return g;
}
std::string Graph::json(const Image& image) const {
    std::ostringstream o;
    o<<"{\"schema\":\"win2win.cfg.v1\",\"decoder\":\"Zydis 4.1.1\",\"guest_bits\":32,\"entry\":"<<entry
     <<",\"budget_exhausted\":"<<(budget_exhausted?"true":"false")<<",\"whole_program_complete\":false,\"image\":"<<image.json();
    o<<",\"roots\":[";bool first=true;for(auto a:roots){if(!first)o<<',';first=false;o<<a;}
    o<<"],\"function_candidates\":[";first=true;for(auto a:function_candidates){if(!first)o<<',';first=false;o<<a;}
    o<<"],\"blocks\":[";first=true;
    for(const auto& [a,b]:blocks){if(!first)o<<',';first=false;o<<"{\"start\":"<<a<<",\"end\":"<<b.end<<",\"instructions\":[";bool f=true;for(auto pc:b.instructions){if(!f)o<<',';f=false;o<<pc;}o<<"]}";}
    o<<"],\"instructions\":[";first=true;
    for(const auto& [a,i]:instructions){
        if(!first)o<<',';
        first=false;
        o<<"{\"address\":"<<a<<",\"size\":"<<unsigned(i.decoded.length)<<",\"text\":"<<quote(i.text)<<",\"mnemonic\":"<<quote(ZydisMnemonicGetString(i.decoded.mnemonic))<<",\"bytes\":";
        std::string bs;constexpr char digits[]="0123456789abcdef";for(auto b:i.bytes){bs+=digits[b>>4];bs+=digits[b&15];}o<<quote(bs)<<",\"operands\":[";
        for(unsigned n=0;n<i.decoded.operand_count_visible;++n){
            if(n)o<<',';
            const auto& op=i.operands[n];o<<"{\"width\":"<<op.size;
            if(op.type==ZYDIS_OPERAND_TYPE_REGISTER)o<<",\"kind\":\"register\",\"register\":"<<quote(ZydisRegisterGetString(op.reg.value));
            else if(op.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)o<<",\"kind\":\"immediate\",\"value_hex\":"<<quote(hex(op.imm.value.u))<<",\"signed\":"<<(op.imm.is_signed?"true":"false")<<",\"relative\":"<<(op.imm.is_relative?"true":"false");
            else if(op.type==ZYDIS_OPERAND_TYPE_MEMORY)o<<",\"kind\":\"memory\",\"base\":"<<quote(ZydisRegisterGetString(op.mem.base))<<",\"index\":"<<quote(ZydisRegisterGetString(op.mem.index))<<",\"scale\":"<<unsigned(op.mem.scale)<<",\"displacement\":"<<op.mem.disp.value<<",\"segment\":"<<quote(ZydisRegisterGetString(op.mem.segment))<<",\"address_width\":"<<unsigned(i.decoded.address_width);
            else o<<",\"kind\":\"unsupported\"";
            o<<'}';
        }
        o<<"]}";
    }
    o<<"],\"edges\":[";first=true;for(const auto& e:edges){if(!first)o<<',';first=false;o<<"{\"from\":"<<e.from<<",\"to\":";if(e.to)o<<*e.to;else o<<"null";o<<",\"kind\":"<<quote(e.kind)<<",\"detail\":"<<quote(e.detail)<<'}';}
    o<<"],\"jump_table_candidates\":[";first=true;for(auto a:jump_table_candidates){if(!first)o<<',';first=false;o<<a;}
    o<<"],\"recovered_tables\":[";first=true;
    for(const auto& t:recovered_tables){if(!first)o<<',';first=false;o<<"{\"branch\":"<<t.branch<<",\"guard\":"<<t.guard<<",\"table\":"<<t.table<<",\"runtime_target_still_checked\":true,\"targets\":[";bool f=true;for(auto a:t.targets){if(!f)o<<',';f=false;o<<a;}o<<"]}";}
    o<<"],\"diagnostics\":[";first=true;for(const auto& d:diagnostics){if(!first)o<<',';first=false;o<<quote(d);}o<<"]}\n";return o.str();
}
}
