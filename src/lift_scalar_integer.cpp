#include "lift_scalar_integer.hpp"

#include <stdexcept>

namespace wr::lift_scalar_integer {
namespace {

using lift_operands::Destination;
using lift_operands::MemoryOperand;
using lift_operands::lower_address;
using lift_operands::lower_read;
using lift_operands::lower_write;
using lift_operands::render_address;
using lift_operands::render_read;
using lift_operands::render_write;

constexpr auto capture_flags = "auto f=wr::capture_flag_state(s);";
constexpr auto commit_flags = "wr::commit_flag_state(s,f);";

std::string read_destination(const Destination& operand) {
    return std::visit([](const auto& value) { return render_read(value); }, operand);
}

std::string render_implicit_arithmetic(const ImplicitArithmetic& arithmetic,const std::string& operand) {
    const std::string helper = arithmetic.kind == ImplicitArithmeticKind::divide ? "divide" : "multiply";
    return "wr::"+helper+"(s,"+operand+","+std::to_string(arithmetic.width)+
        ","+(arithmetic.signed_arithmetic ? "true" : "false")+");";
}

std::string render_operation(const ImplicitArithmetic& arithmetic) {
    return render_implicit_arithmetic(arithmetic,render_read(arithmetic.source));
}

std::string render_truncated_multiply(const TruncatedMultiply& multiply,std::string statement) {
    const auto width = std::to_string(multiply.width);
    const bool stage_flags = std::holds_alternative<MemoryOperand>(multiply.destination);
    if (stage_flags) statement += capture_flags;
    statement += std::string(stage_flags ? "auto v=wr::imul(f," : "auto v=wr::imul(s,")+"a,b,"+width+");";
    statement += render_write(multiply.destination,"v");
    if (stage_flags) statement += commit_flags;
    return statement+"}";
}

std::string render_operation(const TruncatedMultiply& multiply) {
    return render_truncated_multiply(multiply,
        "{auto a="+render_read(multiply.left)+";auto b="+render_read(multiply.right)+";");
}

std::string render_atomic_exchange(const Exchange& exchange, const std::string& width) {
    const auto* destination_memory = std::get_if<MemoryOperand>(&exchange.destination);
    if (exchange.kind == ExchangeKind::exchange) {
        const auto& memory = destination_memory ? *destination_memory : std::get<MemoryOperand>(exchange.source);
        const auto& reg = destination_memory ? exchange.source : exchange.destination;
        return "{auto at="+render_address(memory.address)+";auto b="+read_destination(reg)+
            ";auto a=fm.atomic_xchg<"+width+">(at,b);"+render_write(reg,"a")+"}";
    }

    auto statement = "{auto at="+render_address(destination_memory->address)+";auto b="+
        read_destination(exchange.source)+";";
    if (exchange.kind == ExchangeKind::add) {
        statement += "wr::FlagState f{};auto a=fm.atomic_rmw<"+width+
            ">(at,[&](wr::U32 cur){f=wr::capture_flag_state(s);return wr::add(f,cur,b,"+width+");});"+
            render_write(exchange.source,"a");
    } else {
        statement += "auto exp=wr::reg(s,wr::EAX,"+width+");const auto acc=exp;"
            "const bool ok=fm.atomic_cmpxchg<"+width+">(at,exp,b);"+capture_flags+
            "(void)wr::sub(f,acc,exp,"+width+");if(!ok)wr::set_reg(s,wr::EAX,exp,"+width+");";
    }
    return statement+commit_flags+"}";
}

std::string render_operation(const Exchange& exchange) {
    const auto width = std::to_string(exchange.width);
    if (exchange.atomic) return render_atomic_exchange(exchange,width);

    const auto* memory = std::get_if<MemoryOperand>(&exchange.destination);
    const auto write_destination = [&](const std::string& value) {
        if (memory) return "fm.store(at,"+value+","+width+");";
        return render_write(exchange.destination,value);
    };
    auto statement = memory ?
        "{auto at="+render_address(memory->address)+";auto a=fm.load(at,"+width+");" :
        "{auto a="+read_destination(exchange.destination)+";";
    statement += "auto b="+read_destination(exchange.source)+";";
    if (exchange.kind == ExchangeKind::exchange)
        return statement+write_destination("b")+render_write(exchange.source,"a")+"}";

    // Publish new flags only after the possibly faulting destination write.
    if (memory) statement += capture_flags;
    const std::string state = memory ? "f" : "s";
    if (exchange.kind == ExchangeKind::add) {
        statement += "auto v=wr::add("+state+",a,b,"+width+");";
        const auto source_write = render_write(exchange.source,"a");
        const auto destination_write = write_destination("v");
        statement += memory ? destination_write+source_write : source_write+destination_write;
    } else {
        statement += "auto acc=wr::reg(s,wr::EAX,"+width+");(void)wr::sub("+state+",acc,a,"+width+");";
        statement += "if(acc==a){"+write_destination("b")+"}else{";
        // A failed memory CMPXCHG still performs the destination write cycle.
        if (memory) statement += write_destination("a");
        statement += "wr::set_reg(s,wr::EAX,a,"+width+");}";
    }
    if (memory) statement += commit_flags;
    return statement+"}";
}

std::string render_operation(const CompareExchange64& exchange) {
    return "wr::cmpxchg8b(s,fm,"+render_address(exchange.address)+");";
}

std::string render_operation(const Complement& complement) {
    if (complement.atomic) {
        const auto& memory = std::get<MemoryOperand>(complement.destination);
        return "{auto at="+render_address(memory.address)+";(void)fm.atomic_rmw<"+
            std::to_string(complement.width)+">(at,[](wr::U32 a){return ~a;});}";
    }
    return render_write(complement.destination,"~("+read_destination(complement.destination)+")");
}

} // namespace

std::optional<Lowering> lower(const Instruction& instruction) {
    const auto& dest = instruction.operands[0];
    const auto& src = instruction.operands[1];
    const auto mnemonic = instruction.decoded.mnemonic;
    const bool locked = (instruction.decoded.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0;
    const bool memory = dest.type == ZYDIS_OPERAND_TYPE_MEMORY;

    switch (mnemonic) {
    case ZYDIS_MNEMONIC_IMUL:
        if (instruction.decoded.operand_count_visible != 1) {
            const bool three = instruction.decoded.operand_count_visible == 3;
            return Lowering{TruncatedMultiply{lower_write(instruction,dest),
                lower_read(instruction,three ? src : dest),
                lower_read(instruction,three ? instruction.operands[2] : src),dest.size},
                false,locked,locked};
        }
        [[fallthrough]];
    case ZYDIS_MNEMONIC_MUL:
    case ZYDIS_MNEMONIC_DIV:
    case ZYDIS_MNEMONIC_IDIV: {
        const bool divide = mnemonic == ZYDIS_MNEMONIC_DIV || mnemonic == ZYDIS_MNEMONIC_IDIV;
        const auto kind = divide ? ImplicitArithmeticKind::divide : ImplicitArithmeticKind::multiply;
        return Lowering{ImplicitArithmetic{kind,lower_read(instruction,dest),dest.size,
            mnemonic == ZYDIS_MNEMONIC_IMUL || mnemonic == ZYDIS_MNEMONIC_IDIV},
            false,divide || locked,locked};
    }
    case ZYDIS_MNEMONIC_CMPXCHG8B:
        if (!memory || dest.size != 64) throw std::runtime_error("CMPXCHG8B needs a 64-bit memory operand");
        return Lowering{CompareExchange64{lower_address(instruction,dest)},true};
    case ZYDIS_MNEMONIC_XCHG:
    case ZYDIS_MNEMONIC_XADD:
    case ZYDIS_MNEMONIC_CMPXCHG: {
        const auto kind = mnemonic == ZYDIS_MNEMONIC_XCHG ? ExchangeKind::exchange :
                          mnemonic == ZYDIS_MNEMONIC_XADD ? ExchangeKind::add : ExchangeKind::compare;
        const bool atomic = kind == ExchangeKind::exchange ?
            memory || src.type == ZYDIS_OPERAND_TYPE_MEMORY : locked && memory;
        const bool guard = locked && !atomic;
        return Lowering{Exchange{kind,lower_write(instruction,dest),
            lower_write(instruction,src),dest.size,atomic},false,guard,guard};
    }
    case ZYDIS_MNEMONIC_NOT:
        return Lowering{Complement{lower_write(instruction,dest),dest.size,locked && memory},
            false,locked && !memory,locked && !memory};
    default:
        return std::nullopt;
    }
}

std::string render(const Lowering& lowering) {
    auto statement = std::visit([](const auto& operation) { return render_operation(operation); },
                                lowering.operation);
    if (lowering.memory_guard) return "{auto memory_guard=m.lock();"+statement+"}";
    return statement;
}

std::optional<std::string> render_deferred_multiply(const Lowering& lowering) {
    using lift_operands::render_deferred_read;
    if(lowering.memory_guard)return std::nullopt;
    const auto checked_memory=[](const MemoryOperand* memory,unsigned width) {
        return memory && memory->width==width && (width==8 || width==16 || width==32) &&
            memory->address.segment==x86_operands::SegmentOverride::none;
    };
    if(const auto* op=std::get_if<ImplicitArithmetic>(&lowering.operation)) {
        if(op->kind!=ImplicitArithmeticKind::multiply ||
           !checked_memory(std::get_if<MemoryOperand>(&op->source),op->width))return std::nullopt;
        return "{"+render_deferred_read(op->source,"operand")+
            render_implicit_arithmetic(*op,"operand")+"}";
    }
    const auto* op=std::get_if<TruncatedMultiply>(&lowering.operation);
    if(!op || !std::holds_alternative<x86_operands::Register>(op->destination))return std::nullopt;
    const auto* left=std::get_if<MemoryOperand>(&op->left);
    const auto* right=std::get_if<MemoryOperand>(&op->right);
    if(bool(left)==bool(right) || !checked_memory(left ? left : right,op->width))return std::nullopt;
    // Do not commit destination registers or flags before the operand load succeeds.
    return render_truncated_multiply(*op,
        "{"+render_deferred_read(op->left,"a")+render_deferred_read(op->right,"b"));
}

std::optional<std::string> render_deferred_division(const Lowering& lowering) {
    const auto* op=std::get_if<ImplicitArithmetic>(&lowering.operation);
    if(!op || op->kind!=ImplicitArithmeticKind::divide || lowering.memory_guard)return std::nullopt;
    return "{"+lift_operands::render_deferred_read(op->source,"divisor")+
        "if(const auto fault=wr::try_divide<"+std::to_string(op->width)+","+
        (op->signed_arithmetic?"true":"false")+">(s,divisor);fault!=wr::DivisionStatus::none){"
        "wr::detail::defer_division_fault(fault,s.eip);run.llvm_memory_fault_pending=true;return;}}";
}

} // namespace wr::lift_scalar_integer
