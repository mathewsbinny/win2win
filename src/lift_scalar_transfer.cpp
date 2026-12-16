#include "lift_scalar_transfer.hpp"

#include <stdexcept>

namespace wr::lift_scalar_transfer {
namespace {

std::string render_operation(const Move& op) {
    auto value = lift_operands::render_read(op.source);
    if (op.sign_extend_width)
        value = "wr::sign_extend("+value+","+std::to_string(op.sign_extend_width)+")";
    return "{auto value="+value+";"+lift_operands::render_write(op.destination,"value")+"}";
}

std::string render_operation(const LoadAddress& op) {
    return lift_operands::render_write(op.destination,
        lift_operands::render_address(op.address,lift_operands::AddressUse::effective_address));
}

std::string render_operation(const Push& op) {
    return "{auto value="+lift_operands::render_read(op.source)+";wr::push(s,m,value,"+std::to_string(op.width)+");}";
}

std::string render_operation(const Pop& op) {
    const auto width = std::to_string(op.width);
    const auto write = lift_operands::render_write(op.destination,"value");
    switch (op.target) {
    case PopTarget::reg:
        return "{auto value=wr::pop(s,m,"+width+");"+write+"}";
    case PopTarget::memory:
        return "{auto value=fm.load(s.r[wr::ESP],"+width+");"+write+
            "s.r[wr::ESP]+="+std::to_string(op.width/8)+";}";
    case PopTarget::stack_relative_memory:
        return "{const auto old_esp=s.r[wr::ESP];auto value=wr::pop(s,m,"+width+");try{"+
            write+"}catch(...){s.r[wr::ESP]=old_esp;throw;}}";
    }
    throw std::logic_error("invalid POP destination");
}

std::string render_condition(Condition condition) {
    return "wr::test_condition(s," + std::to_string(static_cast<unsigned>(condition)) + ")";
}

std::string render_operation(const ConditionalSet& op) {
    return lift_operands::render_write(op.destination, render_condition(op.condition) + "?1u:0u");
}

std::string render_operation(const ConditionalMove& op) {
    // The source load can fault even when the condition is false.
    return "{auto value=" + lift_operands::render_read(op.source) + ";if(" +
           render_condition(op.condition) + "){" + lift_operands::render_write(op.destination, "value") + "}}";
}

} // namespace

std::optional<Transfer> lower(const Instruction& instruction) {
    const auto& d=instruction.operands[0];
    const auto& source=instruction.operands[1];
    const auto mnemonic=instruction.decoded.mnemonic;
    const auto width=instruction.decoded.operand_width;
    const auto category = instruction.decoded.meta.category;
    if (category == ZYDIS_CATEGORY_SETCC || category == ZYDIS_CATEGORY_CMOV) {
        const auto condition = static_cast<Condition>(instruction.decoded.opcode & 0x0fu);
        if (category == ZYDIS_CATEGORY_SETCC)
            return ConditionalSet{condition, lift_operands::lower_write(instruction, d)};
        return ConditionalMove{condition, lift_operands::lower_read(instruction, source),
                               lift_operands::lower_write(instruction, d)};
    }
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_MOV:
    case ZYDIS_MNEMONIC_MOVZX:
    case ZYDIS_MNEMONIC_MOVSX:
        return Move{lift_operands::lower_read(instruction,source),lift_operands::lower_write(instruction,d),
                    mnemonic==ZYDIS_MNEMONIC_MOVSX ? static_cast<unsigned>(source.size) : 0u};
    case ZYDIS_MNEMONIC_LEA:
        return LoadAddress{lift_operands::lower_address(instruction,source),lift_operands::lower_write(instruction,d)};
    case ZYDIS_MNEMONIC_PUSH:
        if (width!=16 && width!=32) throw std::runtime_error("unsupported push width");
        return Push{lift_operands::lower_read(instruction,d),width};
    case ZYDIS_MNEMONIC_POP: {
        const auto destination=lift_operands::lower_write(instruction,d);
        auto target=PopTarget::reg;
        if (d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            // POP computes stack-relative destinations after incrementing ESP.
            const auto is_stack_pointer=[](ZydisRegister reg) {
                return reg==ZYDIS_REGISTER_ESP || reg==ZYDIS_REGISTER_SP;
            };
            const bool stack_relative=is_stack_pointer(d.mem.base) || is_stack_pointer(d.mem.index);
            target=stack_relative ? PopTarget::stack_relative_memory : PopTarget::memory;
        }
        return Pop{destination,width,target};
    }
    default:
        return std::nullopt;
    }
}

std::string render(const Transfer& transfer) {
    return std::visit([](const auto& instruction){return render_operation(instruction);},transfer);
}

std::optional<std::string> render_deferred_stack(const Transfer& transfer) {
    using lift_operands::defer_memory_failure;
    if(const auto* push=std::get_if<Push>(&transfer))
        return "{"+lift_operands::render_deferred_read(push->source,"value")+
            "if(!wr::detail::push_stack_deferred(s,fm,value,"+std::to_string(push->width)+
            defer_memory_failure+"}";
    const auto* pop=std::get_if<Pop>(&transfer);
    if(!pop)return std::nullopt;
    const auto width=std::to_string(pop->width);
    if(pop->target==PopTarget::reg)
        return "{const auto value=wr::detail::pop_stack_deferred(s,fm,"+width+
            ");if(value>>32) [[unlikely]] {run.llvm_memory_fault_pending=true;return;}"+
            lift_operands::render_write(pop->destination,"wr::U32(value)")+"}";

    auto address=std::get<lift_operands::MemoryOperand>(pop->destination).address;
    const bool stack_relative=pop->target==PopTarget::stack_relative_memory;
    const auto bytes=pop->width/8;
    if(stack_relative) {
        // Evaluate the destination with incremented ESP without committing ESP
        // before the store. The address renderer applies guest-width wrapping.
        const auto esp=x86_operands::decode_register(ZYDIS_REGISTER_ESP)->index;
        if(address.base && address.base->index==esp)address.displacement+=bytes;
        if(address.index && address.index->reg.index==esp)
            address.displacement+=bytes*address.index->scale;
    }
    const auto load=stack_relative
        ? "{const auto loaded=wr::detail::load_stack_deferred(fm,s.r[wr::ESP],"+width+
          ");if(loaded>>32) [[unlikely]] {run.llvm_memory_fault_pending=true;return;}const auto value=wr::U32(loaded);"
        : "{wr::U32 value;if(!wr::detail::load_flat_deferred(fm,s.r[wr::ESP],"+width+",value"+defer_memory_failure;
    return load+"if(!wr::detail::store_flat_deferred(fm,"+
        lift_operands::render_address(address)+",value,"+width+defer_memory_failure+
        "s.r[wr::ESP]+="+std::to_string(bytes)+";}";
}

} // namespace wr::lift_scalar_transfer
