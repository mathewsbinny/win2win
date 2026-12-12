#include "win2win/call_summary.hpp"

#include <algorithm>
#include <cctype>

namespace wr {
namespace {
bool general_register(ZydisRegister reg) {
    return ZydisRegisterGetClass(reg)==ZYDIS_REGCLASS_GPR32;
}

bool overrides_eax(const Instruction& instruction) {
    const auto operands=std::span(instruction.operands).first(instruction.decoded.operand_count);
    return std::any_of(operands.begin(),operands.end(),[](const auto& operand) {
        return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
            (operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
            ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,operand.reg.value)==ZYDIS_REGISTER_EAX;
    });
}

bool has_edge(const Graph& graph,Address from,Address to,std::string_view kind) {
    const auto first=std::lower_bound(graph.edges.begin(),graph.edges.end(),from,
        [](const Edge& edge,Address pc){return edge.from<pc;});
    for(auto edge=first;edge!=graph.edges.end() && edge->from==from;++edge)
        if(edge->to==to && edge->kind==kind)return true;
    return false;
}

bool flat_memory(const Instruction& instruction,const ZydisDecodedOperand& operand) {
    return instruction.decoded.address_width==32 && operand.type==ZYDIS_OPERAND_TYPE_MEMORY &&
           operand.mem.segment!=ZYDIS_REGISTER_FS && operand.mem.segment!=ZYDIS_REGISTER_GS;
}
}

std::optional<CalleeSummary> summarize_direct_callee(const Graph& graph,Address entry,unsigned limit) {
    CalleeSummary result;
    auto pc=entry;
    while(result.instructions<limit) {
        const auto position=graph.instructions.find(pc);
        if(position==graph.instructions.end())return {};
        const auto& instruction=position->second;
        ++result.instructions;
        if(instruction.decoded.mnemonic==ZYDIS_MNEMONIC_RET) {
            if(instruction.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
               instruction.decoded.operand_width!=32)return {};
            if(instruction.decoded.operand_count_visible) {
                const auto& count=instruction.operands[0];
                if(count.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || count.imm.value.u>UINT16_MAX)return {};
                result.stack_pop_bytes=unsigned(count.imm.value.u);
            }
            return result;
        }
        if(instruction.flow!=Flow::normal || instruction.next()<=pc)return {};
        pc=instruction.next();
        if(instruction.decoded.mnemonic==ZYDIS_MNEMONIC_NOP)continue;
        if(instruction.decoded.mnemonic!=ZYDIS_MNEMONIC_MOV)return {};

        const auto& dst=instruction.operands[0];
        const auto& src=instruction.operands[1];
        const bool literal=src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative;
        if(dst.type==ZYDIS_OPERAND_TYPE_REGISTER) {
            const auto reg=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,dst.reg.value);
            if(!general_register(reg) || reg==ZYDIS_REGISTER_ESP)return {};
            result.modified.insert(reg);
            if(reg!=ZYDIS_REGISTER_EAX)continue;
            result.return_definition=instruction.address;
            result.returned_literal.reset();
            result.returned_absolute_slot.reset();
            if(dst.reg.value!=ZYDIS_REGISTER_EAX)continue;
            if(literal)result.returned_literal=std::uint32_t(src.imm.value.u);
            else if(flat_memory(instruction,src) && src.size==32 &&
                    src.mem.base==ZYDIS_REGISTER_NONE && src.mem.index==ZYDIS_REGISTER_NONE)
                result.returned_absolute_slot=Address(src.mem.disp.value);
            continue;
        }

        if(!flat_memory(instruction,dst) || dst.size!=32 || dst.mem.index!=ZYDIS_REGISTER_NONE ||
           !general_register(dst.mem.base) || dst.mem.base==ZYDIS_REGISTER_ESP ||
           dst.mem.base==ZYDIS_REGISTER_EBP || result.modified.contains(dst.mem.base))return {};
        CalleeFieldWrite write{instruction.address,dst.mem.base,std::int32_t(dst.mem.disp.value),{}};
        if(literal)write.literal=std::uint32_t(src.imm.value.u);
        result.field_writes.push_back(write);
    }
    return {};
}

CalleeRegisterAnalysis::CalleeRegisterAnalysis(const Image& image,const Graph& graph)
    :image_(image),graph_(graph) {
    outgoing_.reserve(graph.edges.size());
    for(const auto& edge:graph.edges)outgoing_.push_back(&edge);
    std::sort(outgoing_.begin(),outgoing_.end(),[](const Edge* a,const Edge* b){return a->from<b->from;});
}

bool CalleeRegisterAnalysis::edge_exists(Address from,std::optional<Address> to,std::string_view kind) const {
    auto it=std::lower_bound(outgoing_.begin(),outgoing_.end(),from,
        [](const Edge* edge,Address pc){return edge->from<pc;});
    for(;it!=outgoing_.end() && (*it)->from==from;++it)
        if((*it)->to==to && (*it)->kind==kind)return true;
    return false;
}

const std::set<ZydisRegister>* CalleeRegisterAnalysis::modified_registers(Address entry) {
    return modified_registers(entry,4);
}

const std::set<ZydisRegister>* CalleeRegisterAnalysis::modified_registers(Address entry,unsigned depth) {
    if(!depth)return nullptr;
    const auto [it,inserted]=summaries_.try_emplace(std::pair(entry,depth));
    if(inserted)it->second=analyze(entry,depth);
    return it->second?&*it->second:nullptr;
}

std::optional<std::set<ZydisRegister>> CalleeRegisterAnalysis::analyze(Address entry,unsigned depth) {
    std::set<ZydisRegister> modified;
    std::set<Address> seen{entry};
    std::vector<Address> work{entry};
    bool saw_return=false;
    constexpr std::size_t instruction_limit=128;
    for(std::size_t n=0;n<work.size();++n) {
        const auto pc=work[n];
        const auto it=graph_.instructions.find(pc);
        if(it==graph_.instructions.end())return {};
        const auto& ins=it->second;
        for(const auto& op:std::span(ins.operands).first(ins.decoded.operand_count)) {
            if(op.type!=ZYDIS_OPERAND_TYPE_REGISTER || !(op.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
            const auto reg=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,op.reg.value);
            if(general_register(reg))modified.insert(reg);
        }
        const auto follow=[&](Address target,std::string_view kind) {
            if(!edge_exists(pc,target,kind))return false;
            if(seen.insert(target).second) {
                if(work.size()==instruction_limit)return false;
                work.push_back(target);
            }
            return true;
        };
        switch(ins.flow) {
            case Flow::normal:
                if(!follow(ins.next(),"fallthrough"))return {};
                break;
            case Flow::conditional:
                if(!ins.target || !follow(*ins.target,"branch_taken") ||
                   !follow(ins.next(),"branch_not_taken"))return {};
                break;
            case Flow::jump:
                if(!ins.target || !follow(*ins.target,"jump_direct"))return {};
                break;
            case Flow::call:
                if(ins.decoded.operand_width!=32 || ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
                   !follow(ins.next(),"call_continuation"))return {};
                if(ins.target) {
                    if(!edge_exists(pc,*ins.target,"call_direct"))return {};
                    const auto* effects=modified_registers(*ins.target,depth-1);
                    if(!effects)return {};
                    modified.insert(effects->begin(),effects->end());
                } else {
                    if(!ins.absolute_slot || !image_.import_at(*ins.absolute_slot) ||
                       !edge_exists(pc,{},"call_import"))return {};
                    modified.insert({ZYDIS_REGISTER_EAX,ZYDIS_REGISTER_ECX,ZYDIS_REGISTER_EDX});
                }
                break;
            case Flow::ret:
                if(ins.decoded.mnemonic!=ZYDIS_MNEMONIC_RET || ins.decoded.operand_width!=32 ||
                   ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
                   !edge_exists(pc,{},"return"))return {};
                saw_return=true;
                break;
            default:return {};
        }
    }
    if(!saw_return)return {};
    return modified;
}

std::optional<ThreadLocalReadSummary> summarize_thread_local_read(const Image& image,
                                                                 const Graph& graph,Address entry) {
    const auto at=[&](Address pc) -> const Instruction* {
        const auto it=graph.instructions.find(pc);
        return it==graph.instructions.end()?nullptr:&it->second;
    };
    const auto* load=at(entry);
    if(!load || load->decoded.mnemonic!=ZYDIS_MNEMONIC_MOV)return {};
    const auto& dst=load->operands[0];
    const auto& src=load->operands[1];
    if(dst.type!=ZYDIS_OPERAND_TYPE_REGISTER || dst.reg.value!=ZYDIS_REGISTER_EAX ||
       !flat_memory(*load,src) || src.size!=32 || src.mem.base!=ZYDIS_REGISTER_NONE ||
       src.mem.index!=ZYDIS_REGISTER_NONE)return {};
    const auto* push=at(load->next());
    if(!push || push->decoded.mnemonic!=ZYDIS_MNEMONIC_PUSH ||
       push->operands[0].type!=ZYDIS_OPERAND_TYPE_REGISTER ||
       push->operands[0].reg.value!=ZYDIS_REGISTER_EAX)return {};
    const auto* call=at(push->next());
    if(!call || call->flow!=Flow::call || call->decoded.operand_width!=32 ||
       call->decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR || !call->absolute_slot)return {};
    const auto* import=image.import_at(*call->absolute_slot);
    if(!import || import->name!="TlsGetValue")return {};
    auto dll=import->dll;
    std::transform(dll.begin(),dll.end(),dll.begin(),[](unsigned char c){return char(std::tolower(c));});
    if(dll!="kernel32.dll")return {};
    const auto* ret=at(call->next());
    if(!ret || ret->decoded.mnemonic!=ZYDIS_MNEMONIC_RET || ret->decoded.operand_width!=32 ||
       ret->decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR || ret->decoded.operand_count_visible)return {};
    return ThreadLocalReadSummary{Address(src.mem.disp.value),load->address,call->address};
}

std::optional<LiteralReturnSummary> summarize_literal_return(const Graph& graph,Address entry) {
    struct State {
        std::optional<std::uint32_t> value;
        std::set<Address> definitions;
    };
    constexpr unsigned instruction_limit=64, byte_span=1024;
    std::map<Address,State> work{{entry,{}}};
    std::optional<LiteralReturnSummary> result;
    unsigned examined=0;
    while(!work.empty()) {
        auto pending=work.extract(work.begin());
        const auto pc=pending.key();
        auto state=std::move(pending.mapped());
        if(++examined>instruction_limit)return {};
        const auto position=graph.instructions.find(pc);
        if(position==graph.instructions.end())return {};
        const auto& ins=position->second;
        const auto& dst=ins.operands[0];
        const auto& src=ins.operands[1];
        if(ins.flow==Flow::ret) {
            if(ins.decoded.mnemonic!=ZYDIS_MNEMONIC_RET ||
               ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
               ins.decoded.operand_width!=32 || !state.value ||
               (result && result->value!=*state.value))return {};
            if(!result)result=LiteralReturnSummary{*state.value,{},{}};
            result->definitions.merge(state.definitions);
            result->return_sites.insert(pc);
            continue;
        }
        if(ins.flow==Flow::call) {
            if(!ins.target || ins.decoded.operand_width!=32 ||
               ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return {};
            state={}; // A normal continuation says nothing about the nested return value.
        } else if(ins.decoded.mnemonic==ZYDIS_MNEMONIC_MOV && dst.type==ZYDIS_OPERAND_TYPE_REGISTER &&
                  dst.reg.value==ZYDIS_REGISTER_EAX && dst.size==32 &&
                  src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && !src.imm.is_relative) {
            state={std::uint32_t(src.imm.value.u),{pc}};
        } else if(overrides_eax(ins))state={};

        // Forward-only control flow lets all inputs merge before a node is visited.
        const auto follow=[&](Address next,std::string_view kind) {
            if(next<=pc || next-entry>=byte_span || !has_edge(graph,pc,next,kind))return false;
            const auto [it,inserted]=work.try_emplace(next,state);
            if(!inserted) {
                if(it->second.value!=state.value)it->second={};
                else it->second.definitions.insert(state.definitions.begin(),state.definitions.end());
            }
            return true;
        };
        switch(ins.flow) {
            case Flow::normal:
                if(!follow(ins.next(),"fallthrough"))return {};
                break;
            case Flow::call:
                if(!follow(ins.next(),"call_continuation"))return {};
                break;
            case Flow::conditional:
                if(!ins.target || !follow(*ins.target,"branch_taken") ||
                   !follow(ins.next(),"branch_not_taken"))return {};
                break;
            case Flow::jump:
                if(!ins.target || !follow(*ins.target,"jump_direct"))return {};
                break;
            default:return {};
        }
    }
    return result;
}
}
