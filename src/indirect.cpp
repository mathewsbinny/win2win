#include "win2win/indirect.hpp"
#include "win2win/call_summary.hpp"
#include "win2win/hash.hpp"

#include <algorithm>
#include <deque>
#include <iterator>
#include <limits>
#include <sstream>
#include <tuple>

namespace wr {
namespace {
enum class Stage { target, table, receiver };
struct ValueLocation {
    ZydisRegister reg{};
    std::optional<std::int64_t> stack;
    auto operator<=>(const ValueLocation&) const = default;
};
using ValueRange=std::pair<std::uint32_t,std::uint32_t>;
using RegisterConstraints=std::map<ZydisRegister,std::vector<ValueRange>>;
using SwitchCases=std::map<std::pair<Address,Address>,std::pair<ZydisRegister,std::vector<ValueRange>>>;
struct ValueState {
    Address pc{};
    ValueLocation value;
    Stage stage{};
    std::optional<std::int64_t> slot,vtable_displacement;
    RegisterConstraints constraints;
    auto operator<=>(const ValueState&) const = default;
};
struct Definition { Address pc; std::string_view role; std::string_view operation; };
struct TableCandidate {
    Address store, table, target;
    auto operator<=>(const TableCandidate&) const = default;
};
struct TableEvidence {
    std::set<TableCandidate> candidates;
    bool all_paths_covered{true};
    unsigned pruned_predecessors{};
    auto operator<=>(const TableEvidence&) const = default;
};
struct SummaryState {
    ValueState value;
    std::optional<TableCandidate> candidate;
    std::optional<TableEvidence> table_evidence;
    auto operator<=>(const SummaryState&) const = default;
};
struct Path {
    Address pc{};
    ValueLocation value{};
    Stage stage{Stage::target};
    std::optional<std::int64_t> slot,vtable_displacement;
    std::optional<Address> absolute_slot,callee_entry;
    std::optional<LiteralReturnSummary> callee_return;
    std::optional<ThreadLocalReadSummary> tls_read;
    RegisterConstraints constraints;
    unsigned depth{};
    std::vector<ValueState> visited;
    std::vector<Address> branches;
    std::vector<Definition> definitions;
    std::optional<TableCandidate> candidate;
    std::optional<TableEvidence> table_evidence;
};
struct Result { Path path; Address at{}; std::string_view blocker; };

using Incoming = std::vector<const Edge*>;
struct CalleeSummaries {
    CalleeRegisterAnalysis register_effects;
    std::map<Address,std::optional<CalleeSummary>> straight_line;
    std::map<Address,std::optional<LiteralReturnSummary>> literal_returns;
    std::map<Address,std::optional<ThreadLocalReadSummary>> thread_local_reads;
    std::map<Address,std::optional<std::int64_t>> frame_arguments;
};
struct AnalysisLimits {
    unsigned instructions, paths, states;
};
constexpr AnalysisLimits default_limits{80,64,512};
constexpr AnalysisLimits deep_limits{320,256,4096};

ZydisRegister whole(ZydisRegister reg) {
    return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,reg);
}

bool writes(const Instruction& i,ZydisRegister reg) {
    for(const auto& operand:std::span(i.operands).first(i.decoded.operand_count))
        if(operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
           (operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) && whole(operand.reg.value)==reg)return true;
    return false;
}

bool reg32(const ZydisDecodedOperand& operand) {
    return operand.type==ZYDIS_OPERAND_TYPE_REGISTER && operand.size==32;
}

bool flat_memory(const Instruction& i,const ZydisDecodedOperand& operand) {
    return i.decoded.address_width==32 && operand.type==ZYDIS_OPERAND_TYPE_MEMORY &&
        operand.mem.segment!=ZYDIS_REGISTER_FS && operand.mem.segment!=ZYDIS_REGISTER_GS;
}

bool stack_operand(const Instruction& i,const ZydisDecodedOperand& operand) {
    return flat_memory(i,operand) && operand.mem.index==ZYDIS_REGISTER_NONE &&
        (operand.mem.base==ZYDIS_REGISTER_ESP || operand.mem.base==ZYDIS_REGISTER_EBP);
}

std::string_view role(Stage stage) {
    switch(stage) {
        case Stage::target:return "target";
        case Stage::table:return "vtable";
        case Stage::receiver:return "receiver";
    }
    return "target";
}

bool predecessor(std::string_view kind) {
    return kind=="fallthrough" || kind=="branch_taken" || kind=="branch_not_taken" ||
           kind=="jump_direct" || kind=="call_continuation" ||
           kind=="jump_table_static" || kind=="jump_table_incode";
}

auto incoming_at(const Incoming& incoming,Address pc) {
    const auto first=std::lower_bound(incoming.begin(),incoming.end(),pc,
        [](const Edge* edge,Address address){return *edge->to<address;});
    const auto last=std::upper_bound(first,incoming.end(),pc,
        [](Address address,const Edge* edge){return address<*edge->to;});
    return std::pair(first,last);
}

// Recover the first stack argument only along a unique, admitted predecessor chain.
// Offsets are relative to ESP before the CALL, so include the return-address push.
std::optional<std::int64_t> caller_frame_argument(const Graph& graph,const Incoming& incoming,Address call) {
    std::int64_t sp=0;
    std::optional<ZydisRegister> value;
    auto pc=call;
    for(unsigned n=0;n<128;++n) {
        if(graph.roots.contains(pc) || graph.function_candidates.contains(pc))return {};
        const auto [first,last]=incoming_at(incoming,pc);
        if(first==last || std::next(first)!=last)return {};
        const auto& edge=**first;
        if(edge.kind!="fallthrough" && edge.kind!="jump_direct" &&
           edge.kind!="branch_taken" && edge.kind!="branch_not_taken")return {};
        const auto& ins=graph.instructions.at(edge.from);
        pc=ins.address;
        const auto op=ins.decoded.mnemonic;
        const auto& dst=ins.operands[0];
        const auto& src=ins.operands[1];
        if(op==ZYDIS_MNEMONIC_PUSH && ins.decoded.stack_width==32 && ins.decoded.operand_width==32) {
            if(!value && sp>-4 && sp<4) {
                if(sp!=0 || !reg32(dst) || dst.reg.value==ZYDIS_REGISTER_ESP)return {};
                value=dst.reg.value;
            }
            sp+=4;
        } else if(writes(ins,ZYDIS_REGISTER_ESP)) {
            if((op!=ZYDIS_MNEMONIC_ADD && op!=ZYDIS_MNEMONIC_SUB) ||
               !reg32(dst) || dst.reg.value!=ZYDIS_REGISTER_ESP ||
               src.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE)return {};
            const auto displacement=std::int64_t(std::int32_t(src.imm.value.u));
            sp+=op==ZYDIS_MNEMONIC_SUB?displacement:-displacement;
        } else if(value) {
            if(!writes(ins,*value))continue;
            if(!reg32(dst) || dst.reg.value!=*value)return {};
            if(op==ZYDIS_MNEMONIC_LEA && stack_operand(ins,src) && src.mem.base==ZYDIS_REGISTER_ESP)
                return sp+src.mem.disp.value+4;
            if(op!=ZYDIS_MNEMONIC_MOV || !reg32(src) || src.reg.value==ZYDIS_REGISTER_ESP)return {};
            value=src.reg.value;
        } else {
            for(const auto& operand:std::span(ins.operands).first(ins.decoded.operand_count)) {
                if(operand.type!=ZYDIS_OPERAND_TYPE_MEMORY ||
                   !(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
                if(!stack_operand(ins,operand) || operand.mem.base!=ZYDIS_REGISTER_ESP || !operand.size ||
                   operand.size%8 || operand.visibility!=ZYDIS_OPERAND_VISIBILITY_EXPLICIT)return {};
                const auto offset=sp+operand.mem.disp.value;
                if(offset>=4 || offset+operand.size/8<=0)continue;
                if(&operand!=&dst || op!=ZYDIS_MNEMONIC_MOV || offset!=0 || operand.size!=32 ||
                   !reg32(src) || src.reg.value==ZYDIS_REGISTER_ESP)return {};
                value=src.reg.value;
            }
        }
        if(sp < -65536 || sp > 65536)return {};
    }
    return {};
}

const CalleeSummary* summarize(const Graph& graph,CalleeSummaries& summaries,const Instruction& call) {
    if(!call.target || call.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
       call.decoded.operand_width!=32)return nullptr;
    const auto [position,inserted]=summaries.straight_line.try_emplace(*call.target);
    if(inserted)position->second=summarize_direct_callee(graph,*call.target);
    return position->second?&*position->second:nullptr;
}

std::optional<Address> word(const Image& image,Address address) {
    const auto offset=image.offset(address,4);
    if(!offset)return {};
    Address result=0;
    for(unsigned n=0;n<4;++n)result|=Address(image.bytes[*offset+n])<<(n*8);
    return result;
}

std::optional<TableCandidate> candidate(const Image& image,Address store,Address table,
                                         std::optional<std::int64_t> slot) {
    if(!slot)return {};
    const auto address=std::int64_t(table)+*slot;
    if(address<0 || address>UINT32_MAX)return {};
    const auto target=word(image,Address(address));
    if(!target || image.code(*target).empty())return {};
    return TableCandidate{store,table,*target};
}

bool field_predecessor(std::string_view kind) {
    return kind=="fallthrough" || kind=="branch_taken" || kind=="branch_not_taken" || kind=="jump_direct";
}

bool overlaps_field(std::int64_t begin,unsigned size,std::int64_t field) {
    // Guest effective addresses wrap at 32 bits.
    return std::uint32_t(begin-field)<4u || std::uint32_t(field-begin)<size;
}

const Instruction* local_field_store(const Graph& graph,const Incoming& incoming,
                                     Address use,const ZydisDecodedOperand& field,bool allow_disjoint_writes=true) {
    const auto base=field.mem.base;
    const auto offset=field.mem.disp.value;
    std::vector<Address> work{use};
    std::set<Address> seen{use};
    const Instruction* reaching=nullptr;
    constexpr std::size_t limit=96;
    for(std::size_t n=0;n<work.size();++n) {
        const auto pc=work[n];
        if(graph.roots.contains(pc) || graph.function_candidates.contains(pc))return nullptr;
        const auto [first,last]=incoming_at(incoming,pc);
        if(first==last)return nullptr;
        for(auto edge=first;edge!=last;++edge) {
            const auto& i=graph.instructions.at((*edge)->from);
            if((*edge)->kind=="call_continuation") {
                if(!i.target || i.decoded.operand_width!=32 ||
                   i.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return nullptr;
                const auto summary=summarize_direct_callee(graph,*i.target);
                if(!summary || summary->modified.contains(base))return nullptr;
                for(const auto& write:summary->field_writes)
                    if(!allow_disjoint_writes || write.entry_base!=base ||
                       overlaps_field(write.displacement,4,offset))return nullptr;
            } else if(!field_predecessor((*edge)->kind) || writes(i,base))return nullptr;
            bool found=false;
            if((*edge)->kind!="call_continuation") {
                for(const auto& op:std::span(i.operands).first(i.decoded.operand_count)) {
                    if(op.type!=ZYDIS_OPERAND_TYPE_MEMORY || !(op.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
                    const auto& src=i.operands[1];
                    if(&op!=&i.operands[0] || i.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV ||
                       !flat_memory(i,op) || !op.size || op.size%8 || op.mem.index!=ZYDIS_REGISTER_NONE ||
                       op.mem.base!=base)return nullptr;
                    if(!overlaps_field(op.mem.disp.value,op.size/8,offset)) {
                        if(!allow_disjoint_writes)return nullptr;
                        continue;
                    }
                    if(op.size!=32 || op.mem.disp.value!=offset ||
                       !(reg32(src) || (src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative)) ||
                       (reaching && reaching!=&i))return nullptr;
                    reaching=&i;
                    found=true;
                }
            }
            if(!found && seen.insert(i.address).second) {
                if(work.size()==limit)return nullptr;
                work.push_back(i.address);
            }
        }
    }
    return reaching;
}

bool intersect_constraint(RegisterConstraints& constraints,ZydisRegister reg,
                          std::vector<ValueRange> allowed) {
    const auto existing=constraints.find(reg);
    if(existing==constraints.end()) {
        if(allowed.empty())return false;
        constraints.emplace(reg,std::move(allowed));
        return true;
    }
    std::vector<ValueRange> intersection;
    for(const auto& [min,max]:existing->second)for(const auto& [lo,hi]:allowed) {
        const auto low=std::max(min,lo),high=std::min(max,hi);
        if(low<=high)intersection.emplace_back(low,high);
    }
    if(intersection.empty())return false;
    existing->second=std::move(intersection);
    return true;
}
bool constrain_branch(const Graph& graph,const Incoming& incoming,const Instruction& branch,
                      std::string_view edge,RegisterConstraints& constraints) {
    if(edge!="branch_taken" && edge!="branch_not_taken")return true;
    const auto op=branch.decoded.mnemonic;
    const bool signed_order=op==ZYDIS_MNEMONIC_JL || op==ZYDIS_MNEMONIC_JNL ||
        op==ZYDIS_MNEMONIC_JLE || op==ZYDIS_MNEMONIC_JNLE;
    if(op!=ZYDIS_MNEMONIC_JZ && op!=ZYDIS_MNEMONIC_JNZ &&
       op!=ZYDIS_MNEMONIC_JB && op!=ZYDIS_MNEMONIC_JNB &&
       op!=ZYDIS_MNEMONIC_JBE && op!=ZYDIS_MNEMONIC_JNBE && !signed_order)return true;
    if(graph.roots.contains(branch.address) || graph.function_candidates.contains(branch.address))return true;
    const auto [first,last]=incoming_at(incoming,branch.address);
    if(first==last || std::next(first)!=last || (*first)->kind!="fallthrough")return true;
    const auto& compare=graph.instructions.at((*first)->from);
    const auto& lhs=compare.operands[0];
    const auto& rhs=compare.operands[1];
    if(!reg32(lhs))return true;
    const bool equality=op==ZYDIS_MNEMONIC_JZ || op==ZYDIS_MNEMONIC_JNZ;
    std::uint32_t value{};
    if(compare.decoded.mnemonic==ZYDIS_MNEMONIC_CMP && rhs.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        value=std::uint32_t(rhs.imm.is_signed?rhs.imm.value.s:rhs.imm.value.u);
    } else if(!equality || compare.decoded.mnemonic!=ZYDIS_MNEMONIC_TEST ||
              !reg32(rhs) || lhs.reg.value!=rhs.reg.value)return true;

    const bool taken=edge=="branch_taken";
    std::vector<ValueRange> allowed;
    constexpr std::uint64_t sign=0x80000000u;
    const auto append=[&](std::uint64_t lo,std::uint64_t hi) {
        if(lo>hi || hi>UINT32_MAX)return;
        if(!signed_order)allowed.emplace_back(std::uint32_t(lo),std::uint32_t(hi));
        else {
            // Signed ordering is a rotation of the raw 32-bit value space.
            if(hi>=sign)allowed.emplace_back(std::uint32_t(std::max(lo,sign)-sign),std::uint32_t(hi-sign));
            if(lo<sign)allowed.emplace_back(std::uint32_t(lo+sign),std::uint32_t(std::min(hi,sign-1)+sign));
        }
    };
    const auto v=signed_order?(std::uint64_t(value)^sign):std::uint64_t(value);
    if(equality) {
        if((op==ZYDIS_MNEMONIC_JZ)==taken)append(v,v);
        else {
            if(v)append(0,v-1);
            append(v+1,UINT32_MAX);
        }
    } else {
        const bool inclusive=op==ZYDIS_MNEMONIC_JBE || op==ZYDIS_MNEMONIC_JNBE ||
            op==ZYDIS_MNEMONIC_JLE || op==ZYDIS_MNEMONIC_JNLE;
        const auto boundary=v+unsigned(inclusive);
        const bool lower_edge=op==ZYDIS_MNEMONIC_JB || op==ZYDIS_MNEMONIC_JBE ||
            op==ZYDIS_MNEMONIC_JL || op==ZYDIS_MNEMONIC_JLE;
        const bool below=lower_edge==taken;
        if(below) {
            if(boundary)append(0,boundary-1);
        } else append(boundary,UINT32_MAX);
    }
    return intersect_constraint(constraints,lhs.reg.value,std::move(allowed));
}
bool constrain_edge(const Graph& graph,const Incoming& incoming,const SwitchCases& cases,
                    const Instruction& instruction,const Edge& edge,RegisterConstraints& constraints) {
    if(edge.kind=="jump_table_static" && edge.to) {
        const auto found=cases.find({edge.from,*edge.to});
        if(found!=cases.end())
            return intersect_constraint(constraints,found->second.first,found->second.second);
    }
    return constrain_branch(graph,incoming,instruction,edge.kind,constraints);
}

bool feasible_store_ingress(const Graph& graph,const Incoming& incoming,const SwitchCases& cases,
                            Address store,const RegisterConstraints& tests) {
    if(tests.empty() || graph.roots.contains(store) || graph.function_candidates.contains(store))return true;
    const auto [first,last]=incoming_at(incoming,store);
    if(first==last)return true;
    for(auto edge=first;edge!=last;++edge) {
        auto prior=tests;
        if(constrain_edge(graph,incoming,cases,graph.instructions.at((*edge)->from),**edge,prior))
            return true;
    }
    return false;
}

TableEvidence local_table_stores(const Image& image,const Graph& graph,const Incoming& incoming,
    const SwitchCases& cases,Address use,const ZydisDecodedOperand& field,std::optional<std::int64_t> slot) {
    struct State {
        Address pc;
        ZydisRegister base;
        RegisterConstraints tests;
        auto operator<=>(const State&) const = default;
    };
    const State initial{use,field.mem.base,{}};
    std::vector<State> work{initial};
    std::set<State> seen{initial};
    TableEvidence evidence;
    const auto offset=field.mem.disp.value;
    constexpr std::size_t limit=128;
    const auto enqueue=[&](Address pc,ZydisRegister base,const RegisterConstraints& tests) {
        State next{pc,base,tests};
        if(seen.contains(next))return;
        if(work.size()==limit) {
            evidence.all_paths_covered=false;
        } else {
            seen.insert(next);
            work.push_back(std::move(next));
        }
    };
    const auto record=[&](Address store,Address table) {
        if(const auto value=candidate(image,store,table,slot))evidence.candidates.insert(*value);
        else evidence.all_paths_covered=false;
    };
    for(std::size_t n=0;n<work.size();++n) {
        const auto [pc,base,tests]=work[n];
        if(graph.roots.contains(pc) || graph.function_candidates.contains(pc)) {
            evidence.all_paths_covered=false;
            continue;
        }
        const auto [first,last]=incoming_at(incoming,pc);
        if(first==last)evidence.all_paths_covered=false;
        for(auto edge=first;edge!=last;++edge) {
            const auto& i=graph.instructions.at((*edge)->from);
            if((*edge)->kind=="call_continuation") {
                if(!i.target || i.decoded.operand_width!=32 ||
                   i.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR) {
                    evidence.all_paths_covered=false;
                    continue;
                }
                const auto summary=summarize_direct_callee(graph,*i.target);
                if(!summary || summary->modified.contains(base)) {
                    evidence.all_paths_covered=false;
                    continue;
                }
                bool stopped=false;
                for(auto write=summary->field_writes.rbegin();write!=summary->field_writes.rend();++write) {
                    if(write->entry_base!=base) {
                        stopped=true;
                        evidence.all_paths_covered=false;
                        break;
                    }
                    if(!overlaps_field(write->displacement,4,offset))continue;
                    stopped=true;
                    if(write->displacement==offset && write->literal)
                        record(write->instruction,*write->literal);
                    else evidence.all_paths_covered=false;
                    break;
                }
                if(!stopped)enqueue(i.address,base,{});
                continue;
            }
            const bool guarded_switch=(*edge)->kind=="jump_table_static" && (*edge)->to &&
                cases.contains({i.address,*(*edge)->to});
            if(!field_predecessor((*edge)->kind) && !guarded_switch) {
                evidence.all_paths_covered=false;
                continue;
            }
            auto previous_tests=tests;
            std::erase_if(previous_tests,[&](const auto& known){return writes(i,known.first);});
            if(!constrain_edge(graph,incoming,cases,i,**edge,previous_tests)) {
                ++evidence.pruned_predecessors;
                continue;
            }
            const auto& dst=i.operands[0];
            const auto& src=i.operands[1];
            if(writes(i,base)) {
                if(i.decoded.mnemonic==ZYDIS_MNEMONIC_MOV && reg32(dst) && dst.reg.value==base) {
                    if(reg32(src)) {
                        enqueue(i.address,src.reg.value,previous_tests);
                        continue;
                    }
                    if(flat_memory(i,src) && src.size==32 && src.mem.index==ZYDIS_REGISTER_NONE &&
                       src.mem.base!=ZYDIS_REGISTER_NONE && !stack_operand(i,src)) {
                        const auto* store=local_field_store(graph,incoming,i.address,src,false);
                        if(store && reg32(store->operands[1])) {
                            enqueue(store->address,store->operands[1].reg.value,{});
                            continue;
                        }
                    }
                }
                evidence.all_paths_covered=false;
                continue;
            }
            bool stopped=false;
            for(const auto& operand:std::span(i.operands).first(i.decoded.operand_count)) {
                if(operand.type!=ZYDIS_OPERAND_TYPE_MEMORY ||
                   !(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
                if(&operand==&dst && i.decoded.mnemonic==ZYDIS_MNEMONIC_MOV &&
                   flat_memory(i,operand) && operand.size && operand.size%8==0 &&
                   operand.mem.index==ZYDIS_REGISTER_NONE && operand.mem.base==base) {
                    if(!overlaps_field(operand.mem.disp.value,operand.size/8,offset))continue;
                    if(operand.size==32 && operand.mem.disp.value==offset &&
                       src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative) {
                        if(feasible_store_ingress(graph,incoming,cases,i.address,previous_tests))
                            record(i.address,Address(src.imm.value.u));
                        else ++evidence.pruned_predecessors;
                    } else evidence.all_paths_covered=false;
                } else evidence.all_paths_covered=false;
                stopped=true;
                break;
            }
            if(!stopped)enqueue(i.address,base,previous_tests);
        }
    }
    if(evidence.candidates.empty())evidence.all_paths_covered=false;
    return evidence;
}
std::string_view source_value(const Image& image,const Graph& graph,const Incoming& incoming,
    const SwitchCases& cases,Path& path,const Instruction& i,const ZydisDecodedOperand& source,
    std::optional<Address> caller_field_use={}) {
    if(reg32(source)) {
        path.definitions.push_back({i.address,role(path.stage),"register_copy"});
        path.value={source.reg.value,{}};
        return {};
    }
    if(source.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !source.imm.is_relative) {
        path.definitions.push_back({i.address,role(path.stage),"immediate"});
        if(path.stage==Stage::table)path.candidate=candidate(image,i.address,Address(source.imm.value.u),path.slot);
        return "literal_definition";
    }
    if(!flat_memory(i,source) || source.size!=32)return "unmodeled_definition";
    if(stack_operand(i,source)) {
        path.definitions.push_back({i.address,role(path.stage),"stack_load"});
        path.value={source.mem.base,source.mem.disp.value};
        return {};
    }
    if(source.mem.index!=ZYDIS_REGISTER_NONE)return "indexed_memory_load";
    if(source.mem.base==ZYDIS_REGISTER_NONE) {
        path.definitions.push_back({i.address,role(path.stage),"absolute_pointer_load"});
        path.absolute_slot=Address(source.mem.disp.value);
        return "absolute_memory_value_unproved";
    }
    if(path.stage==Stage::receiver) {
        path.definitions.push_back({i.address,role(path.stage),"object_field_load"});
        const auto* store=local_field_store(graph,incoming,caller_field_use.value_or(i.address),source);
        if(!store)return "object_field_reaching_writes_unproved";
        path.pc=store->address;
        path.constraints.clear();
        path.definitions.push_back({store->address,role(path.stage),"object_field_store"});
        return source_value(image,graph,incoming,cases,path,*store,store->operands[1]);
    }
    if(path.stage==Stage::target) {
        path.definitions.push_back({i.address,"target","method_pointer_load"});
        path.slot=source.mem.disp.value;
        path.stage=Stage::table;
    } else {
        path.definitions.push_back({i.address,"vtable","receiver_field_load"});
        auto evidence=local_table_stores(image,graph,incoming,cases,i.address,source,path.slot);
        if(evidence.all_paths_covered && evidence.candidates.size()==1)
            path.candidate=*evidence.candidates.begin();
        if(!evidence.candidates.empty())path.table_evidence=std::move(evidence);
        path.vtable_displacement=source.mem.disp.value;
        path.stage=Stage::receiver;
    }
    path.value={source.mem.base,{}};
    return {};
}

std::string_view follow(const Image& image,const Graph& graph,const Incoming& incoming,const SwitchCases& cases,Path& path,const Instruction& i) {
    const auto& dst=i.operands[0];
    const auto& src=i.operands[1];
    const auto op=i.decoded.mnemonic;
    if(!path.value.stack) {
        if(!writes(i,path.value.reg))return {};
        if(op==ZYDIS_MNEMONIC_MOV && reg32(dst) && dst.reg.value==path.value.reg)
            return source_value(image,graph,incoming,cases,path,i,src);
        path.definitions.push_back({i.address,role(path.stage),"register_write"});
        return "unmodeled_register_write";
    }

    const auto base=path.value.reg;
    auto offset=*path.value.stack;
    // Normalize constant ESP changes while walking back. A PUSH writes its
    // new top-of-stack; a POP may also write an explicit memory destination.
    if(base==ZYDIS_REGISTER_ESP && op==ZYDIS_MNEMONIC_PUSH && i.decoded.operand_width==32 &&
       i.decoded.stack_width==32) {
        if(offset==0)return source_value(image,graph,incoming,cases,path,i,dst);
        if(offset<4 && offset>-4)return "partial_stack_overlap";
        path.value.stack=offset-4;
        return {};
    }
    if(base==ZYDIS_REGISTER_ESP && writes(i,base)) {
        if((op==ZYDIS_MNEMONIC_ADD || op==ZYDIS_MNEMONIC_SUB) && reg32(dst) &&
           dst.reg.value==base && src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const auto delta=std::int64_t(std::int32_t(src.imm.value.u));
            offset+=op==ZYDIS_MNEMONIC_ADD?delta:-delta;
            path.value.stack=offset;
            return {};
        }
        return "stack_base_change_unproved";
    }
    if(writes(i,base))return "stack_base_change_unproved";
    for(const auto& operand:std::span(i.operands).first(i.decoded.operand_count)) {
        if(operand.type!=ZYDIS_OPERAND_TYPE_MEMORY || !(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
        if(!stack_operand(i,operand) || operand.mem.base!=base || !operand.size || (operand.size%8))
            return "memory_write_alias_unproved";
        const auto start=operand.mem.disp.value,end=start+operand.size/8;
        if(end<=offset || start>=offset+4)continue;
        if(&operand!=&dst || start!=offset || operand.size!=32 || op!=ZYDIS_MNEMONIC_MOV)
            return "partial_stack_overlap";
        path.definitions.push_back({i.address,role(path.stage),"stack_store"});
        return source_value(image,graph,incoming,cases,path,i,src);
    }
    return {};
}

std::vector<Result> explain(const Image& image,const Graph& graph,const Incoming& incoming,
                            const SwitchCases& cases,CalleeSummaries& summaries,
                            const Instruction& site,bool summary_only,bool prove_literals,AnalysisLimits limits) {
    Path initial;
    initial.pc=site.address;
    std::vector<Result> results;
    const auto& operand=site.operands[0];
    if(reg32(operand))initial.value={operand.reg.value,{}};
    else if(const auto blocker=source_value(image,graph,incoming,cases,initial,site,operand);!blocker.empty())
        return {{std::move(initial),site.address,blocker}};

    if(prove_literals && initial.stage!=Stage::target)
        return {{std::move(initial),site.address,"nonlocal_target_value"}};
    std::deque<Path> work;
    std::set<SummaryState> seen;
    const auto enqueue=[&](Path path) {
        const ValueState state{path.pc,path.value,path.stage,path.slot,path.vtable_displacement,path.constraints};
        if(summary_only) {
            // Breadth-first traversal keeps the shortest route to each value and evidence state.
            if(!seen.insert({state,path.candidate,path.table_evidence}).second)return;
        } else {
            if(std::find(path.visited.begin(),path.visited.end(),state)!=path.visited.end())return;
            path.visited.push_back(state);
        }
        work.push_back(std::move(path));
    };
    enqueue(std::move(initial));
    unsigned states=0;
    while(!work.empty()) {
        auto path=summary_only?std::move(work.front()):std::move(work.back());
        if(summary_only)work.pop_front();
        else work.pop_back();
        const auto pc=path.pc;
        const auto stop=[&](Address at,std::string_view blocker) {
            results.push_back({std::move(path),at,blocker});
        };
        if(++states>limits.states || results.size()+work.size()>=limits.paths) {
            stop(pc,"path_limit");
            work.clear();
            break;
        }
        if(path.depth>=limits.instructions) {stop(pc,"instruction_limit");continue;}
        ++path.depth;
        const auto [first,last]=incoming_at(incoming,pc);
        const bool root=graph.roots.contains(pc) || (prove_literals && graph.function_candidates.contains(pc));
        if(root)results.push_back({path,pc,"entry_state_unproved"});
        if(first==last) {
            if(!root)stop(pc,"missing_predecessor");
            continue;
        }
        for(auto it=first;it!=last;++it) {
            if(work.size()+results.size()+1>=limits.paths) {
                stop(pc,"path_limit");
                break;
            }
            const auto& edge=**it;
            auto next=path;
            if(!summary_only && (std::next(first)!=last || edge.kind!="fallthrough"))next.branches.push_back(edge.from);
            if(!predecessor(edge.kind) || !graph.instructions.contains(edge.from)) {
                results.push_back({std::move(next),edge.from,"incoming_transfer_unproved"});
                continue;
            }
            const auto& i=graph.instructions.at(edge.from);
            if(edge.kind=="call_continuation") {
                next.constraints.clear();
                const auto* summary=summarize(graph,summaries,i);
                if(!prove_literals && summary && summary->field_writes.empty() && !next.value.stack && next.value.reg==ZYDIS_REGISTER_EAX &&
                   (summary->returned_literal || summary->returned_absolute_slot)) {
                    const auto& definition=graph.instructions.at(summary->return_definition);
                    const auto blocker=source_value(image,graph,incoming,cases,next,definition,definition.operands[1]);
                    results.push_back({std::move(next),definition.address,blocker});
                    continue;
                }
                if(!prove_literals && summary && summary->field_writes.empty() && summary->returned_entry_field &&
                   next.stage==Stage::receiver && !next.value.stack && next.value.reg==ZYDIS_REGISTER_EAX) {
                    const auto& definition=graph.instructions.at(summary->return_definition);
                    next.definitions.push_back({i.address,role(next.stage),"callee_returns_receiver_field"});
                    const auto blocker=source_value(image,graph,incoming,cases,next,definition,definition.operands[1],i.address);
                    if(blocker.empty())enqueue(std::move(next));
                    else results.push_back({std::move(next),definition.address,blocker});
                    continue;
                }
                if(!prove_literals && !summary && i.target && i.decoded.meta.branch_type!=ZYDIS_BRANCH_TYPE_FAR &&
                   i.decoded.operand_width==32 && !next.value.stack && next.value.reg==ZYDIS_REGISTER_EAX) {
                    const auto [tls,new_tls]=summaries.thread_local_reads.try_emplace(*i.target);
                    if(new_tls)tls->second=summarize_thread_local_read(image,graph,*i.target);
                    if(tls->second) {
                        next.tls_read=*tls->second;
                        next.definitions.push_back({next.tls_read->index_load,role(next.stage),"tls_index_load"});
                        next.definitions.push_back({next.tls_read->import_call,role(next.stage),"tls_value_read"});
                        results.push_back({std::move(next),i.address,"tls_slot_reaching_writes_unproved"});
                        continue;
                    }
                    const auto [position,inserted]=summaries.literal_returns.try_emplace(*i.target);
                    if(inserted)position->second=summarize_literal_return(graph,*i.target);
                    if(const auto& literal=position->second) {
                        next.callee_entry=*i.target;
                        next.callee_return=*literal;
                        for(const auto definition:literal->definitions)
                            next.definitions.push_back({definition,role(next.stage),"callee_return_literal"});
                        const auto blocker=next.stage==Stage::receiver?
                            "receiver_vtable_reaching_writes_unproved":"literal_definition";
                        results.push_back({std::move(next),i.address,blocker});
                        continue;
                    }
                }
                const bool near_call=i.target && i.decoded.meta.branch_type!=ZYDIS_BRANCH_TYPE_FAR &&
                    i.decoded.operand_width==32;
                std::optional<unsigned> stack_pop;
                bool preserved=false;
                std::string_view operation;
                if(!prove_literals && near_call && next.value.reg==ZYDIS_REGISTER_ESP && next.value.stack && *next.value.stack>=0) {
                    if(summary && summary->field_writes.empty()) {
                        stack_pop=summary->stack_pop_bytes;
                        operation="callee_stack_cleanup";
                    } else if((stack_pop=summaries.register_effects.frame_local_stack_pop(*i.target))) {
                        operation="callee_frame_local_stack_cleanup";
                    }
                } else if(near_call && !next.value.stack && next.value.reg!=ZYDIS_REGISTER_ESP) {
                    if(summary && !summary->modified.contains(next.value.reg)) {
                        preserved=true;
                        operation="callee_preserves_register";
                    } else if(!summary) {
                        const auto* modified=summaries.register_effects.modified_registers(*i.target);
                        preserved=modified && !modified->contains(next.value.reg);
                        operation="callee_paths_preserve_register";
                    }
                    if(!preserved) {
                        const auto [argument,inserted]=summaries.frame_arguments.try_emplace(i.address);
                        if(inserted)argument->second=caller_frame_argument(graph,incoming,i.address);
                        if(argument->second) {
                            const auto* modified=summaries.register_effects.modified_registers_with_frame_argument(
                                *i.target,*argument->second);
                            preserved=modified && !modified->contains(next.value.reg);
                            operation="callee_frame_argument_preserves_register";
                        }
                    }
                }
                if(!prove_literals && !near_call && !next.value.stack &&
                   summaries.register_effects.resolved_call_preserves_register(i,next.value.reg)) {
                    preserved=true;
                    operation="resolved_call_preserves_register";
                }
                if(preserved || stack_pop) {
                    if(stack_pop)*next.value.stack+=*stack_pop;
                    next.definitions.push_back({i.address,role(next.stage),operation});
                    next.pc=i.address;
                    enqueue(std::move(next));
                    continue;
                }
                const auto blocker=next.value.stack?"call_may_alias_stack":"call_clobber_unproved";
                results.push_back({std::move(next),i.address,blocker});
                continue;
            }
            std::erase_if(next.constraints,[&](const auto& known){return writes(i,known.first);});
            if(!prove_literals && !constrain_edge(graph,incoming,cases,i,edge,next.constraints))continue;
            next.pc=i.address;
            const auto blocker=follow(image,graph,incoming,cases,next,i);
            if(!blocker.empty()) {
                const auto at=next.pc;
                results.push_back({std::move(next),at,blocker});
                continue;
            }
            if(prove_literals && next.stage!=Stage::target) {
                results.push_back({std::move(next),i.address,"nonlocal_target_value"});
                continue;
            }
            enqueue(std::move(next));
        }
    }
    if(results.empty())results.push_back({{},site.address,"no_feasible_predecessor_proved"});
    return results;
}

template<class Range>
void write_addresses(std::ostream& out,const Range& pcs) {
    out<<'[';
    bool first=true;
    for(const auto pc:pcs) {
        if(!first)out<<',';
        first=false;
        out<<pc;
    }
    out<<']';
}

// Find a short evidence path. Keep the edge kinds so a discovery candidate
// can be distinguished from execution ingress even if both start at the PE entry.
void write_discovery(std::ostream& out,const Graph& graph,const Incoming& incoming,Address pc) {
    std::map<Address,const Edge*> next{{pc,nullptr}};
    std::vector<Address> pending{pc};
    std::optional<Address> root;
    constexpr std::size_t search_limit=4096;
    for(std::size_t n=0;n<pending.size();++n) {
        const auto at=pending[n];
        if(graph.roots.contains(at)) {
            root=at;
            break;
        }
        const auto [first,last]=incoming_at(incoming,at);
        for(auto edge=first;edge!=last && next.size()<search_limit;++edge) {
            if(!graph.instructions.contains((*edge)->from))continue;
            if(next.emplace((*edge)->from,*edge).second)pending.push_back((*edge)->from);
        }
    }
    out<<"{\"root\":";
    if(root)out<<*root;
    else out<<"null";
    out<<",\"limit_reached\":"<<(next.size()==search_limit?"true":"false")<<",\"edges\":[";
    bool first=true;
    for(auto at=root;at;) {
        const auto* edge=next.at(*at);
        if(!edge)break;
        if(!first)out<<',';
        first=false;
        out<<"{\"from\":"<<edge->from<<",\"to\":"<<*edge->to<<",\"kind\":"<<quote(edge->kind);
        if(!edge->detail.empty())out<<",\"detail\":"<<quote(edge->detail);
        out<<'}';
        at=edge->to;
    }
    out<<"]}";
}

void write_conflict(std::ostream& out,const Graph& graph,const Incoming& incoming,
                    Address site,const DecodeConflict& conflict) {
    const auto admitted=graph.instructions.find(conflict.incumbent);
    out<<"{\"candidate\":"<<conflict.candidate<<",\"candidate_end\":"<<conflict.candidate_end
       <<",\"incumbent\":"<<conflict.incumbent<<",\"incumbent_end\":"<<conflict.incumbent_end
       <<",\"incumbent_is_trial\":"<<(conflict.incumbent_is_trial?"true":"false")
       <<",\"case_path\":";
    write_addresses(out,conflict.candidate_path);
    out<<",\"switch_discovery\":";
    write_discovery(out,graph,incoming,site);
    if(conflict.incumbent_is_trial) {
        out<<",\"incumbent_case_path\":";
        write_addresses(out,conflict.incumbent_trial_path);
    } else {
        out<<",\"incumbent_discovery\":";
        write_discovery(out,graph,incoming,conflict.incumbent);
        if(admitted!=graph.instructions.end())
            out<<",\"incumbent_instruction\":"<<quote(admitted->second.format());
    }
    out<<'}';
}

void write_result(std::ostream& out,const Graph& graph,const Result& result) {
    out<<"{\"blocker\":"<<quote(std::string(result.blocker))<<",\"at\":"<<result.at;
    const auto blocker_instruction=graph.instructions.find(result.at);
    if(blocker_instruction!=graph.instructions.end())
        out<<",\"stopping_instruction\":"<<quote(blocker_instruction->second.format());
    if(result.path.value.reg!=ZYDIS_REGISTER_NONE)
        out<<",\"remaining_value\":"<<quote(ZydisRegisterGetString(result.path.value.reg));
    if(result.path.value.stack)out<<",\"stack_displacement\":"<<*result.path.value.stack;
    if(result.path.slot)out<<",\"method_slot_bytes\":"<<*result.path.slot;
    if(result.path.absolute_slot)out<<",\"absolute_slot\":"<<*result.path.absolute_slot;
    if(const auto& tls=result.path.tls_read)
        out<<",\"thread_local_read\":{\"index_storage\":"<<tls->index_storage
           <<",\"index_load\":"<<tls->index_load<<",\"import_call\":"<<tls->import_call<<'}';
    if(const auto& literal=result.path.callee_return) {
        out<<",\"callee_return\":{\"entry\":"<<*result.path.callee_entry<<",\"eax\":"<<literal->value
           <<",\"normal_return_sites\":";
        write_addresses(out,literal->return_sites);
        out<<'}';
        if(result.path.stage==Stage::receiver && result.path.vtable_displacement)
            out<<",\"receiver_vtable_field\":"<<Address(literal->value+Address(*result.path.vtable_displacement));
    }
    out<<",\"incoming_branches\":[";
    bool first=true;
    for(const auto pc:result.path.branches) {
        if(!first)out<<',';
        first=false;out<<pc;
    }
    out<<"],\"definitions\":[";
    first=true;
    for(const auto& def:result.path.definitions) {
        if(!first)out<<',';
        first=false;
        out<<"{\"pc\":"<<def.pc<<",\"role\":"<<quote(std::string(def.role))
           <<",\"operation\":"<<quote(std::string(def.operation))
           <<",\"instruction\":"<<quote(graph.instructions.at(def.pc).format())<<'}';
    }
    out<<']';
    if(const auto& evidence=result.path.table_evidence) {
        out<<",\"reaching_table_stores\":{\"all_paths_covered\":"
           <<(evidence->all_paths_covered?"true":"false")
           <<",\"pruned_predecessors\":"<<evidence->pruned_predecessors<<",\"candidates\":[";
        bool first_candidate=true;
        for(const auto& value:evidence->candidates) {
            if(!first_candidate)out<<',';
            first_candidate=false;
            out<<"{\"store\":"<<value.store<<",\"table\":"<<value.table
               <<",\"target\":"<<value.target<<'}';
        }
        out<<"]}";
    }
    if(result.path.candidate) {
        const auto& value=*result.path.candidate;
        out<<",\"candidate\":{\"store\":"<<value.store<<",\"table\":"<<value.table
           <<",\"target\":"<<value.target<<",\"proven\":false}";
    }
    out<<'}';
}
}

std::string indirect_report(const Image& image,const Graph& graph,const std::set<Address>& sites,
                            const std::multimap<Address,IndirectObservation>& observations,bool summary,bool prove_literals,bool deep) {
    Incoming incoming;
    incoming.reserve(graph.edges.size());
    for(const auto& edge:graph.edges)if(edge.to)incoming.push_back(&edge);
    const auto key=[](const Edge* edge) {
        return std::tie(edge->to,edge->from,edge->kind,edge->detail);
    };
    std::sort(incoming.begin(),incoming.end(),[&](const Edge* a,const Edge* b) {
        return key(a)<key(b);
    });
    // Switch slots sharing a destination also share one selector constraint.
    // Revisit that predecessor only once so duplicate slots do not exhaust path limits.
    incoming.erase(std::unique(incoming.begin(),incoming.end(),[&](const Edge* a,const Edge* b) {
        return a->kind=="jump_table_static" && key(a)==key(b);
    }),incoming.end());
    std::ostringstream out;
    out<<"{\"schema\":\"win2win.indirect-explanation.v1\",\"input_sha256\":"<<quote(sha256(image.bytes))
       <<",\"budget_exhausted\":"<<(graph.budget_exhausted?"true":"false")
       <<",\"graph_diagnostics\":"<<graph.diagnostics.size()<<",\"site_count\":"<<sites.size()
       <<",\"sites\":[";
    std::map<std::string_view,std::size_t> blocker_counts, observed_blocker_counts;
    bool first_site=true;
    SwitchCases cases;
    for(const auto& table:graph.recovered_tables) {
        if(table.read_only_slots.empty())continue;
        const auto reg=graph.instructions.at(table.branch).operands[0].mem.index;
        for(std::size_t n=0;n<table.read_only_slots.size();++n) {
            const auto slot=table.read_only_slots[n];
            auto& [index,ranges]=cases[{table.branch,table.targets[n]}];
            index=reg;
            if(!ranges.empty() && ranges.back().second+1==slot)ranges.back().second=slot;
            else ranges.emplace_back(slot,slot);
        }
    }
    CalleeSummaries summaries{CalleeRegisterAnalysis(image,graph,!prove_literals,deep && !prove_literals),{},{},{},{}};
    std::size_t observed_sites=0, observation_records=0;
    std::size_t observation_singleton_sites=0, observation_polymorphic_sites=0;
    std::size_t observation_confirmed_sites=0, observation_conflict_sites=0;
    std::vector<Address> observation_singleton_unproved_sites, observation_conflict_site_addresses;
    std::vector<Address> candidate_sites;
    std::vector<Address> depth_limited_sites, path_limited_sites, literal_definition_sites;
    std::size_t candidate_sites_with_observations=0, candidate_sites_matching_observations=0;
    std::ostringstream literal_proofs;
    bool first_proof=true;
    const auto limits=deep?deep_limits:default_limits;
    for(const auto pc:sites) {
        const auto [start,end]=observations.equal_range(pc);
        if(start!=end)++observed_sites;
        observation_records+=std::size_t(std::distance(start,end));
        const auto it=graph.instructions.find(pc);
        const bool indirect=it!=graph.instructions.end() && !it->second.target &&
            (it->second.flow==Flow::call || it->second.flow==Flow::jump) &&
            it->second.decoded.operand_count_visible && it->second.decoded.meta.branch_type!=ZYDIS_BRANCH_TYPE_FAR;
        auto paths=indirect?explain(image,graph,incoming,cases,summaries,it->second,summary,false,limits):std::vector<Result>{};
        std::set<std::string_view> blockers;
        if(paths.empty())blockers.insert(it==graph.instructions.end()?"site_not_admitted":"not_a_near_indirect_transfer");
        for(const auto& path:paths)blockers.insert(path.blocker);
        for(const auto blocker:blockers) {
            ++blocker_counts[blocker];
            if(start!=end)++observed_blocker_counts[blocker];
        }
        std::set<Address> candidate_targets;
        for(const auto& path:paths) {
            if(path.path.candidate)candidate_targets.insert(path.path.candidate->target);
            if(path.path.table_evidence)
                for(const auto& value:path.path.table_evidence->candidates)
                    candidate_targets.insert(value.target);
        }
        if(!candidate_targets.empty()) {
            candidate_sites.push_back(pc);
            if(start!=end)++candidate_sites_with_observations;
            const auto matches=[&](const auto& pair){return candidate_targets.contains(pair.second.target);};
            if(std::any_of(start,end,matches))++candidate_sites_matching_observations;
        }
        if(prove_literals) {
            if(!first_proof)literal_proofs<<',';
            first_proof=false;
            std::map<Address,std::set<Address>> definitions;
            std::set<std::string_view> proof_blockers;
            if(!indirect)proof_blockers.insert("not_a_near_indirect_transfer");
            else if(graph.budget_exhausted)proof_blockers.insert("graph_budget_exhausted");
            else {
                for(const auto& result:explain(image,graph,incoming,cases,summaries,it->second,true,true,limits)) {
                    if(result.blocker!="literal_definition" || result.path.stage!=Stage::target) {
                        proof_blockers.insert(result.blocker);
                        continue;
                    }
                    const auto& definition=graph.instructions.at(result.at);
                    const auto& operand=definition.operands[definition.decoded.mnemonic==ZYDIS_MNEMONIC_PUSH?0:1];
                    if(operand.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || operand.imm.is_relative ||
                       !graph.instructions.contains(Address(operand.imm.value.u))) {
                        proof_blockers.insert("literal_is_not_an_admitted_instruction");
                        continue;
                    }
                    definitions[Address(operand.imm.value.u)].insert(result.at);
                }
            }
            for(auto obs=start;obs!=end;++obs)
                if(!definitions.contains(obs->second.target))proof_blockers.insert("archived_target_outside_proof");
            literal_proofs<<"{\"site\":"<<pc<<",\"proven\":"
                          <<(!definitions.empty() && proof_blockers.empty()?"true":"false")
                          <<",\"targets\":[";
            bool first=true;
            for(const auto& [target,at]:definitions) {
                if(!first)literal_proofs<<',';
                first=false;
                literal_proofs<<"{\"target\":"<<target<<",\"definitions\":";
                write_addresses(literal_proofs,at);
                literal_proofs<<'}';
            }
            literal_proofs<<"],\"blockers\":[";
            first=true;
            for(const auto blocker:proof_blockers) {
                if(!first)literal_proofs<<',';
                first=false;
                literal_proofs<<quote(std::string(blocker));
            }
            literal_proofs<<"]}";
        }
        std::set<Address> observed_targets;
        for(auto obs=start;obs!=end;++obs)observed_targets.insert(obs->second.target);
        const bool observations_confirmed=!observed_targets.empty() &&
            std::ranges::all_of(observed_targets,[&](Address target){return candidate_targets.contains(target);});
        const bool observations_conflict=!candidate_targets.empty() && !observed_targets.empty() &&
            !observations_confirmed;
        std::string_view observation_disposition="no_observations";
        if(observed_targets.size()==1) {
            ++observation_singleton_sites;
            if(observations_confirmed)observation_disposition="local_candidate_confirmed";
            else if(observations_conflict)observation_disposition="local_candidate_conflict";
            else {
                observation_disposition="observed_singleton_unproved";
                observation_singleton_unproved_sites.push_back(pc);
            }
        } else if(observed_targets.size()>1) {
            ++observation_polymorphic_sites;
            if(observations_confirmed)observation_disposition="local_candidates_cover_observations";
            else if(observations_conflict)observation_disposition="local_candidate_conflict";
            else observation_disposition="observed_polymorphic_unproved";
        }
        if(observations_confirmed)++observation_confirmed_sites;
        if(observations_conflict) {
            ++observation_conflict_sites;
            observation_conflict_site_addresses.push_back(pc);
        }
        if(summary) {
            if(blockers.contains("instruction_limit"))depth_limited_sites.push_back(pc);
            if(blockers.contains("path_limit"))path_limited_sites.push_back(pc);
            if(blockers.contains("literal_definition"))literal_definition_sites.push_back(pc);
            continue;
        }
        if(!first_site)out<<',';
        first_site=false;
        out<<"{\"site\":"<<pc;
        if(it!=graph.instructions.end()) {
            out<<",\"instruction\":"<<quote(it->second.format())
               <<",\"instruction_end\":"<<std::uint64_t(pc)+it->second.decoded.length
               <<",\"discovery\":";
            write_discovery(out,graph,incoming,pc);
        }
        if(paths.empty())out<<",\"status\":"<<quote(std::string(*blockers.begin()));
        if(const auto collision=graph.switch_conflicts.find(pc);collision!=graph.switch_conflicts.end()) {
            out<<",\"switch_conflict\":";
            write_conflict(out,graph,incoming,pc,collision->second);
        }
        out<<",\"paths\":[";
        bool first=true;
        for(const auto& path:paths) {
            if(!first)out<<',';
            first=false;write_result(out,graph,path);
        }
        out<<"],\"observation_assessment\":{\"records\":"<<std::distance(start,end)
           <<",\"distinct_targets\":"<<observed_targets.size()
           <<",\"disposition\":"<<quote(std::string(observation_disposition));
        if(observed_targets.size()==1)out<<",\"consensus_target\":"<<*observed_targets.begin();
        out<<"},\"archived_targets\":[";
        first=true;
        for(auto obs=start;obs!=end;++obs) {
            if(!first)out<<',';
            first=false;
            out<<"{\"target\":"<<obs->second.target<<",\"trace_sha256\":"<<quote(obs->second.trace_sha256)
               <<",\"sequence\":"<<obs->second.sequence<<",\"trace\":"<<quote(obs->second.trace)
               <<",\"matches_local_candidate\":"<<(candidate_targets.contains(obs->second.target)?"true":"false")<<'}';
        }
        out<<"]}";
    }
    out<<"],\"observed_sites\":"<<observed_sites<<",\"observation_records\":"<<observation_records
       <<",\"observation_singleton_sites\":"<<observation_singleton_sites
       <<",\"observation_polymorphic_sites\":"<<observation_polymorphic_sites
       <<",\"observation_confirmed_sites\":"<<observation_confirmed_sites
       <<",\"observation_conflict_sites\":"<<observation_conflict_sites
       <<",\"candidate_sites\":"<<candidate_sites.size()
       <<",\"candidate_sites_with_observations\":"<<candidate_sites_with_observations
       <<",\"candidate_sites_matching_observations\":"<<candidate_sites_matching_observations;
    if(prove_literals)out<<",\"literal_target_proofs\":["<<literal_proofs.str()<<']';
    out<<",\"candidate_site_addresses\":";
    write_addresses(out,candidate_sites);
    if(summary) {
        out<<",\"instruction_limit_site_addresses\":";
        write_addresses(out,depth_limited_sites);
        out<<",\"path_limit_site_addresses\":";
        write_addresses(out,path_limited_sites);
        out<<",\"literal_definition_site_addresses\":";
        write_addresses(out,literal_definition_sites);
    }
    out<<",\"observation_singleton_unproved_site_addresses\":";
    write_addresses(out,observation_singleton_unproved_sites);
    out<<",\"observation_conflict_site_addresses\":";
    write_addresses(out,observation_conflict_site_addresses);
    const auto write_counts=[&](const auto& counts) {
        bool first=true;
        for(const auto& [blocker,count]:counts) {
            if(!first)out<<',';
            first=false;out<<quote(std::string(blocker))<<':'<<count;
        }
        out<<'}';
    };
    out<<",\"blocker_sites\":{";
    write_counts(blocker_counts);
    out<<",\"observed_blocker_sites\":{";
    write_counts(observed_blocker_counts);
    std::vector<std::tuple<std::size_t,std::size_t,std::string_view>> priorities;
    for(const auto& [name,count]:blocker_counts) {
        const auto known=observed_blocker_counts.find(name);
        priorities.emplace_back(known==observed_blocker_counts.end()?0:known->second,count,name);
    }
    std::sort(priorities.begin(),priorities.end(),std::greater<>());
    out<<",\"priorities\":[";
    bool first=true;
    for(const auto& [observed,count,name]:priorities) {
        if(!first)out<<',';
        first=false;
        out<<"{\"blocker\":"<<quote(std::string(name))<<",\"sites\":"<<count
           <<",\"sites_with_observations\":"<<observed<<'}';
    }
    out<<"]}\n";
    return out.str();
}
}
