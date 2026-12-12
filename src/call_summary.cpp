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
            result.returned_entry_field=false;
            if(dst.reg.value!=ZYDIS_REGISTER_EAX)continue;
            if(literal)result.returned_literal=std::uint32_t(src.imm.value.u);
            else if(flat_memory(instruction,src) && src.size==32 && src.mem.index==ZYDIS_REGISTER_NONE) {
                if(src.mem.base==ZYDIS_REGISTER_NONE)
                    result.returned_absolute_slot=Address(src.mem.disp.value);
                else if(general_register(src.mem.base) && src.mem.base!=ZYDIS_REGISTER_ESP &&
                        src.mem.base!=ZYDIS_REGISTER_EBP && !result.modified.contains(src.mem.base))
                    result.returned_entry_field=true;
            }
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

namespace {
using StackOffset=std::optional<std::int64_t>;

// These MSVCR80 imports use caller cleanup. Only the x87 intrinsics
// are known to avoid guest writes through pointer arguments.
std::optional<bool> crt_tail_writes_arguments(const Import* import,bool include_buffer_copies=false) {
    if(!import)return {};
    auto dll=import->dll;
    std::transform(dll.begin(),dll.end(),dll.begin(),[](unsigned char c){return char(std::tolower(c));});
    if(dll!="msvcr80.dll")return {};
    if(import->name=="_CIsqrt" || import->name=="_CIsin" || import->name=="_CIcos" ||
       import->name=="_CIasin" || import->name=="_CIacos" || import->name=="_CIexp")return false;
    if(import->name=="memset" || (include_buffer_copies &&
       (import->name=="memmove" || import->name=="memcpy")))return true;
    return {};
}

struct FrameState {
    Address pc{};
    StackOffset sp{0},bp;
    StackOffset argument;
    std::map<ZydisRegister,std::int64_t> frame_pointers;
    std::set<ZydisRegister> modified;
    std::map<std::int64_t,ZydisRegister> saved;
    auto operator<=>(const FrameState&) const = default;

    void set_sp(StackOffset next) {
        if(next && (*next>0 || *next < -65536))next.reset();
        if(!next)saved.clear();
        else saved.erase(saved.begin(),saved.lower_bound(*next));
        sp=next;
    }

    void write_stack(std::int64_t offset,unsigned bytes) {
        // Saved registers occupy four bytes, including with unaligned guest ESP.
        const auto first=saved.lower_bound(offset-3);
        saved.erase(first,saved.lower_bound(offset+bytes));
    }

    void pop(ZydisRegister reg) {
        if(sp) {
            const auto slot=saved.find(*sp);
            if(slot!=saved.end() && slot->second==reg)modified.erase(reg);
            else modified.insert(reg);
            set_sp(*sp+4);
        } else modified.insert(reg);
        if(reg==ZYDIS_REGISTER_EBP)bp.reset();
        frame_pointers.erase(reg);
    }
};

StackOffset frame_base(const FrameState& state,ZydisRegister reg) {
    if(reg==ZYDIS_REGISTER_ESP)return state.sp;
    if(reg==ZYDIS_REGISTER_EBP)return state.bp;
    if(const auto found=state.frame_pointers.find(reg);found!=state.frame_pointers.end())return found->second;
    return {};
}

StackOffset frame_address(const FrameState& state,const Instruction& ins,const ZydisDecodedOperand& op) {
    if(!flat_memory(ins,op) || op.mem.index!=ZYDIS_REGISTER_NONE)return {};
    const auto base=frame_base(state,op.mem.base);
    if(!base)return {};
    return *base+op.mem.disp.value;
}

bool full_register(const ZydisDecodedOperand& op) {
    return op.type==ZYDIS_OPERAND_TYPE_REGISTER && op.size==32 && general_register(op.reg.value);
}

bool fixed_frame_store(ZydisMnemonic mnemonic) {
    switch(mnemonic) {
        case ZYDIS_MNEMONIC_MOV:
        case ZYDIS_MNEMONIC_MOVD:
        case ZYDIS_MNEMONIC_MOVQ:
        case ZYDIS_MNEMONIC_MOVSS:
        case ZYDIS_MNEMONIC_MOVSD:
        case ZYDIS_MNEMONIC_MOVAPS:
        case ZYDIS_MNEMONIC_MOVUPS:
        case ZYDIS_MNEMONIC_MOVDQA:
        case ZYDIS_MNEMONIC_MOVDQU:
        case ZYDIS_MNEMONIC_FST:
        case ZYDIS_MNEMONIC_FSTP:
        case ZYDIS_MNEMONIC_FIST:
        case ZYDIS_MNEMONIC_FISTP:
        case ZYDIS_MNEMONIC_FISTTP:
            return true;
        default:
            return false;
    }
}

void apply_frame_instruction(FrameState& state,const Instruction& ins,bool& outside) {
    const auto op=ins.decoded.mnemonic;
    const auto& dst=ins.operands[0];
    const auto& src=ins.operands[1];
    if(ins.decoded.operand_width==32 && ins.decoded.stack_width==32) {
        if(op==ZYDIS_MNEMONIC_PUSH && state.sp) {
            state.set_sp(*state.sp-4);
            if(!state.sp)outside=true;
            else {
                state.write_stack(*state.sp,4);
                if(full_register(dst) && dst.reg.value!=ZYDIS_REGISTER_ESP &&
                   !state.modified.contains(dst.reg.value))state.saved[*state.sp]=dst.reg.value;
            }
            return;
        }
        if(op==ZYDIS_MNEMONIC_POP && full_register(dst) && dst.reg.value!=ZYDIS_REGISTER_ESP) {
            state.pop(dst.reg.value);
            return;
        }
        if(op==ZYDIS_MNEMONIC_LEAVE) {
            state.set_sp(state.bp);
            state.pop(ZYDIS_REGISTER_EBP);
            return;
        }
    }

    const bool mov=op==ZYDIS_MNEMONIC_MOV;
    const bool identity=mov && full_register(dst) && full_register(src) && dst.reg.value==src.reg.value;
    StackOffset assignment;
    if(full_register(dst)) {
        if(mov && full_register(src))assignment=frame_base(state,src.reg.value);
        else if(mov && state.argument && src.size==32 && frame_address(state,ins,src)==StackOffset{4})
            assignment=state.argument;
        else if(op==ZYDIS_MNEMONIC_LEA)assignment=frame_address(state,ins,src);
        else if(dst.reg.value==ZYDIS_REGISTER_ESP && state.sp &&
                (op==ZYDIS_MNEMONIC_SUB || op==ZYDIS_MNEMONIC_ADD) &&
                src.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)
            assignment=*state.sp+(op==ZYDIS_MNEMONIC_ADD?src.imm.value.s:-src.imm.value.s);
    }
    bool restores=false;
    if(mov && full_register(dst) && src.size==32) {
        if(const auto offset=frame_address(state,ins,src)) {
            const auto saved=state.saved.find(*offset);
            restores=saved!=state.saved.end() && saved->second==dst.reg.value;
        }
    }
    for(const auto& operand:std::span(ins.operands).first(ins.decoded.operand_count)) {
        if(operand.type!=ZYDIS_OPERAND_TYPE_MEMORY || !(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
        // Limit the proof to explicit stores whose decoded size is the write span.
        const bool fixed=&operand==&dst && operand.visibility==ZYDIS_OPERAND_VISIBILITY_EXPLICIT &&
            fixed_frame_store(op) && operand.size && operand.size%8==0;
        const auto offset=fixed?frame_address(state,ins,operand):std::nullopt;
        const auto bytes=operand.size/8;
        if(!offset || *offset < -65536 || *offset+bytes>65536) {
            state.saved.clear();
            state.argument.reset();
            outside=true;
            continue;
        }
        if(*offset+bytes>0)outside=true;
        if(*offset<4 && *offset+bytes>0)state.saved.clear();
        if(*offset<8 && *offset+bytes>4)state.argument.reset();
        state.write_stack(*offset,bytes);
        if(mov && operand.size==32 && state.sp && *offset>=*state.sp && *offset+4<=0 && full_register(src) &&
           src.reg.value!=ZYDIS_REGISTER_ESP && !state.modified.contains(src.reg.value))
            state.saved[*offset]=src.reg.value;
    }
    for(const auto& operand:std::span(ins.operands).first(ins.decoded.operand_count)) {
        if(operand.type!=ZYDIS_OPERAND_TYPE_REGISTER || !(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE))continue;
        const auto reg=ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,operand.reg.value);
        if(!general_register(reg) || identity)continue;
        if(restores && reg==dst.reg.value)state.modified.erase(reg);
        else state.modified.insert(reg);
        const bool exact=full_register(dst) && dst.reg.value==reg;
        if(reg==ZYDIS_REGISTER_ESP)state.set_sp(exact?assignment:std::nullopt);
        if(reg==ZYDIS_REGISTER_EBP)state.bp=exact?assignment:std::nullopt;
        if(reg!=ZYDIS_REGISTER_ESP && reg!=ZYDIS_REGISTER_EBP) {
            state.frame_pointers.erase(reg);
            if(state.argument && exact && assignment)state.frame_pointers.emplace(reg,*assignment);
        }
    }
}
}

CalleeRegisterAnalysis::CalleeRegisterAnalysis(const Image& image,const Graph& graph,
                                               bool use_resolved_call_edges,bool deep)
    :image_(image),graph_(graph),use_resolved_call_edges_(use_resolved_call_edges),
     depth_limit_(deep?8:4),instruction_limit_(deep?512:128) {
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

const Edge* CalleeRegisterAnalysis::resolved_call_edge(Address call) const {
    if(!use_resolved_call_edges_)return nullptr;
    auto it=std::lower_bound(outgoing_.begin(),outgoing_.end(),call,
        [](const Edge* edge,Address pc){return edge->from<pc;});
    const Edge* resolution=nullptr;
    for(;it!=outgoing_.end() && (*it)->from==call;++it) {
        const auto* edge=*it;
        if(edge->kind=="call_continuation")continue;
        if(resolution || (edge->kind!="call_import" && edge->kind!="call_readonly_pointer" &&
                          edge->kind!="call_register_constant"))return nullptr;
        resolution=edge;
    }
    return resolution;
}

bool CalleeRegisterAnalysis::resolved_call_preserves_register(const Instruction& call,ZydisRegister reg) {
    if(call.flow!=Flow::call || call.target || call.decoded.operand_width!=32 ||
       call.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return false;
    const auto* edge=resolved_call_edge(call.address);
    if(!edge)return false;
    if(edge->kind=="call_import")
        return reg==ZYDIS_REGISTER_EBX || reg==ZYDIS_REGISTER_EBP ||
               reg==ZYDIS_REGISTER_ESI || reg==ZYDIS_REGISTER_EDI;
    const auto* modified=edge->to?modified_registers(*edge->to):nullptr;
    return modified && !modified->contains(reg);
}

const std::set<ZydisRegister>* CalleeRegisterAnalysis::modified_registers(Address entry) {
    return modified_registers(entry,depth_limit_);
}

const std::set<ZydisRegister>* CalleeRegisterAnalysis::modified_registers_with_frame_argument(
    Address entry,std::int64_t offset) {
    if(offset<8 || offset>65535)return nullptr;
    const auto [it,inserted]=argument_frames_.try_emplace(std::pair(entry,offset));
    if(inserted)it->second=analyze_frame(entry,depth_limit_,offset);
    return it->second?&it->second->modified:nullptr;
}

const std::set<ZydisRegister>* CalleeRegisterAnalysis::modified_registers(Address entry,unsigned depth) {
    if(!depth)return nullptr;
    const auto [it,inserted]=summaries_.try_emplace(std::pair(entry,depth));
    if(inserted) {
        if(const auto* frame=frame_effects(entry,depth))it->second=frame->modified;
        else it->second=analyze(entry,depth);
    }
    return it->second?&*it->second:nullptr;
}

std::optional<unsigned> CalleeRegisterAnalysis::frame_local_stack_pop(Address entry) {
    if(const auto* frame=frame_effects(entry,depth_limit_);frame && !frame->writes_outside_frame)
        return frame->pop_bytes;
    return {};
}

const CalleeRegisterAnalysis::FrameEffects* CalleeRegisterAnalysis::frame_effects(Address entry,unsigned depth) {
    if(!depth)return nullptr;
    const auto [it,inserted]=frames_.try_emplace(std::pair(entry,depth));
    if(inserted)it->second=analyze_frame(entry,depth);
    return it->second?&*it->second:nullptr;
}

std::optional<CalleeRegisterAnalysis::FrameEffects> CalleeRegisterAnalysis::analyze_frame(
    Address entry,unsigned depth,std::optional<std::int64_t> argument) {
    FrameState initial{};
    initial.pc=entry;
    initial.argument=argument;
    std::set<FrameState> seen{initial};
    std::vector<FrameState> work{initial};
    std::optional<unsigned> pop_bytes;
    FrameEffects result;
    const auto record_return=[&](const FrameState& state,unsigned count) {
        if(pop_bytes && *pop_bytes!=count)return false;
        pop_bytes=count;
        result.modified.insert(state.modified.begin(),state.modified.end());
        return true;
    };
    for(std::size_t n=0;n<work.size();++n) {
        auto state=work[n];
        const auto pc=state.pc;
        const auto it=graph_.instructions.find(pc);
        if(it==graph_.instructions.end())return {};
        const auto& ins=it->second;
        const auto follow=[&](Address target,std::string_view kind) {
            if(!edge_exists(pc,target,kind))return false;
            state.pc=target;
            if(seen.insert(state).second) {
                if(work.size()==instruction_limit_)return false;
                work.push_back(state);
            }
            return true;
        };
        if(ins.flow==Flow::normal || ins.flow==Flow::conditional || ins.flow==Flow::jump)
            apply_frame_instruction(state,ins,result.writes_outside_frame);
        switch(ins.flow) {
            case Flow::normal:
                if(!follow(ins.next(),"fallthrough"))return {};
                break;
            case Flow::conditional:
                if(!ins.target || !follow(*ins.target,"branch_taken") ||
                   !follow(ins.next(),"branch_not_taken"))return {};
                break;
            case Flow::jump: {
                if(ins.target) {
                    if(!follow(*ins.target,"jump_direct"))return {};
                    break;
                }
                if(state.sp!=StackOffset{0} || !ins.absolute_slot ||
                   ins.decoded.operand_width!=32 || ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
                   !edge_exists(pc,{},"jump_import"))return {};
                const auto writes_arguments=crt_tail_writes_arguments(image_.import_at(*ins.absolute_slot),use_resolved_call_edges_);
                if(!writes_arguments)return {};
                state.modified.insert({ZYDIS_REGISTER_EAX,ZYDIS_REGISTER_ECX,ZYDIS_REGISTER_EDX});
                result.writes_outside_frame|=*writes_arguments;
                if(!record_return(state,0))return {};
                break;
            }
            case Flow::call: {
                if(ins.decoded.operand_width!=32 || ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)return {};
                if(ins.target) {
                    if(!edge_exists(pc,*ins.target,"call_direct"))return {};
                    const auto* callee=frame_effects(*ins.target,depth-1);
                    if(!callee)return {};
                    if(callee->writes_outside_frame || !state.sp) {
                        state.saved.clear();
                        state.argument.reset();
                        result.writes_outside_frame=true;
                    }
                    if(callee->modified.contains(ZYDIS_REGISTER_EBP))state.bp.reset();
                    state.modified.insert(callee->modified.begin(),callee->modified.end());
                    for(const auto reg:callee->modified)state.frame_pointers.erase(reg);
                    if(state.sp)state.set_sp(*state.sp+callee->pop_bytes);
                } else {
                    const auto* binding=ins.absolute_slot?image_.import_at(*ins.absolute_slot):nullptr;
                    const auto* resolution=resolved_call_edge(pc);
                    if((!binding || !edge_exists(pc,{},"call_import")) &&
                       (!resolution || resolution->kind!="call_import"))return {};
                    if(!binding && resolution) {
                        for(const auto& import:image_.imports)
                            if(import.dll+"!"+import.name==resolution->detail) {
                                binding=&import;
                                break;
                            }
                    }
                    // Unknown cleanup invalidates ESP. Buffer imports use caller
                    // cleanup, but can still overwrite an aliased save slot.
                    const auto writes_arguments=use_resolved_call_edges_?
                        crt_tail_writes_arguments(binding,true):std::optional<bool>{};
                    if(!writes_arguments) {
                        state.set_sp({});
                        state.frame_pointers.clear();
                    }
                    if(writes_arguments.value_or(true)) {
                        state.saved.clear();
                        state.argument.reset();
                        result.writes_outside_frame=true;
                    }
                    state.frame_pointers.erase(ZYDIS_REGISTER_EAX);
                    state.frame_pointers.erase(ZYDIS_REGISTER_ECX);
                    state.frame_pointers.erase(ZYDIS_REGISTER_EDX);
                    state.modified.insert({ZYDIS_REGISTER_EAX,ZYDIS_REGISTER_ECX,ZYDIS_REGISTER_EDX});
                }
                if(!follow(ins.next(),"call_continuation"))return {};
                break;
            }
            case Flow::ret: {
                if(state.sp!=StackOffset{0} || ins.decoded.mnemonic!=ZYDIS_MNEMONIC_RET ||
                   ins.decoded.operand_width!=32 || ins.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR ||
                   !edge_exists(pc,{},"return"))return {};
                const unsigned count=ins.decoded.operand_count_visible?unsigned(ins.operands[0].imm.value.u):0u;
                if(!record_return(state,count))return {};
                break;
            }
            default:return {};
        }
    }
    if(!pop_bytes)return {};
    result.pop_bytes=*pop_bytes;
    return result;
}

std::optional<std::set<ZydisRegister>> CalleeRegisterAnalysis::analyze(Address entry,unsigned depth) {
    std::set<ZydisRegister> modified;
    std::set<Address> seen{entry};
    std::vector<Address> work{entry};
    bool saw_return=false;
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
                if(work.size()==instruction_limit_)return false;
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
                    const auto* resolution=resolved_call_edge(pc);
                    if(resolution && resolution->to) {
                        const auto* effects=modified_registers(*resolution->to,depth-1);
                        if(!effects)return {};
                        modified.insert(effects->begin(),effects->end());
                    } else {
                        if((!ins.absolute_slot || !image_.import_at(*ins.absolute_slot) ||
                            !edge_exists(pc,{},"call_import")) &&
                           (!resolution || resolution->kind!="call_import"))return {};
                        modified.insert({ZYDIS_REGISTER_EAX,ZYDIS_REGISTER_ECX,ZYDIS_REGISTER_EDX});
                    }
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
