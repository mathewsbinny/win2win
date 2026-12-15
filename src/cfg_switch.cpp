#include "cfg_switch.hpp"
#include "cfg_seed_analysis.hpp"

#include <algorithm>
#include <tuple>
#include <utility>

namespace wr::cfg_switch {
namespace {

using cfg_seed_analysis::BaselineLayout;
using cfg_seed_analysis::readonly_pointer;
using cfg_seed_analysis::validate_speculative_seed;
using cfg_seed_analysis::writes_register;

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

std::optional<JumpTable> recover_in_code_table(const Image& image,const Decoder& decoder,const Graph& g,
                                               const Instruction& jump,Address table,const BaselineLayout& layout) {
    // MSVC can put a switch table immediately after an indexed jump.
    // Validate nearby targets before adding an edge to the graph.
    if(table<jump.next() || table-jump.next()>0x100u || image.code(table).empty())return {};
    const auto pc=jump.address;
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
    if(t.targets.size()<2)return {};
    return t;
}

} // namespace

std::optional<Recovery> recover(const Image& image,const Decoder& decoder,const Graph& g,
                                const IncomingEdges& incoming,Address pc,bool speculative,
                                const std::set<Address>& loader_slots,const BaselineLayout& layout) {
    const auto& jump=g.instructions.at(pc);
    const auto& operand=jump.operands[0];
    if(operand.mem.base!=ZYDIS_REGISTER_NONE || operand.mem.scale!=4 || jump.decoded.address_width!=32 || operand.size!=32)return {};
    if(operand.mem.segment==ZYDIS_REGISTER_FS || operand.mem.segment==ZYDIS_REGISTER_GS)return {};
    auto bounds=jump_table_bounds(g,incoming,pc,operand.mem.index);
    const auto remap=bounds?std::nullopt:jump_table_remap(g,incoming,pc,operand.mem.index);
    if(remap)bounds=jump_table_bounds(g,incoming,remap->load,remap->index,true);
    if(!bounds) {
        if(speculative)return {};
        const auto table=Address(operand.mem.disp.value);
        auto in_code=recover_in_code_table(image,decoder,g,jump,table,layout);
        if(!in_code)return {};
        return Recovery{std::move(*in_code),hex(table),true};
    }
    std::vector<unsigned> slots;
    Address remap_table{};
    if(remap) {
        const auto adjusted=std::int64_t(remap->table)+bounds->index_adjustment;
        if(adjusted<0 || std::uint64_t(adjusted)+bounds->entries>0x100000000ull)return {};
        remap_table=Address(adjusted);
        const auto map_offset=image.offset(remap_table,bounds->entries);
        if(!map_offset)return {};
        const auto first=image.bytes.begin()+*map_offset;
        std::set<unsigned> used(first,first+bounds->entries);
        slots.assign(used.begin(),used.end());
    } else {
        slots.reserve(bounds->entries);
        for(unsigned slot=0;slot<bounds->entries;++slot)slots.push_back(slot);
    }
    const auto table=Address(operand.mem.disp.value);
    const auto file=image.offset(table,(slots.back()+1)*4);
    if(!file)return {};
    JumpTable t;t.branch=pc;t.guard=bounds->guard;t.table=table;
    for(const auto slot:slots) {
        const auto off=*file+slot*4;
        const auto& b=image.bytes;
        const Address target=Address(b[off])|(Address(b[off+1])<<8)|(Address(b[off+2])<<16)|(Address(b[off+3])<<24);
        if(image.code(target).empty())break;
        t.targets.push_back(target);
    }
    if(t.targets.size()!=slots.size())return {};
    if(!remap && std::all_of(slots.begin(),slots.end(),[&](unsigned slot) {
           return readonly_pointer(image,table+slot*4u,loader_slots).has_value();
       }))t.read_only_slots=slots;
    if(remap)t.storage.emplace_back(remap_table,std::uint64_t(remap_table)+bounds->entries);
    for(const auto slot:slots) {
        const auto begin=table+slot*4u;
        t.storage.emplace_back(begin,std::uint64_t(begin)+4u);
    }
    auto detail=remap?hex(table)+" via byte table "+hex(remap_table):hex(table);
    return Recovery{std::move(t),std::move(detail)};
}

// A validated switch can coexist with an earlier prologue scan that decoded
// its embedded data as instructions. Keep real entry evidence and retire only
// speculative starts covered by the table's proven byte ranges.
void discard_switch_data(const Image& image,Graph& graph,const std::set<Address>& speculative,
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

} // namespace wr::cfg_switch
