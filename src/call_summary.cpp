#include "win2win/call_summary.hpp"

namespace wr {
namespace {
bool general_register(ZydisRegister reg) {
    return ZydisRegisterGetClass(reg)==ZYDIS_REGCLASS_GPR32;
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
}
