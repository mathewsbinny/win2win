#include "lift_x87.hpp"

#include <stdexcept>

namespace wr::lift_x87 {
namespace {

using lift_operands::lower_address;
using lift_operands::lower_write;
using lift_operands::render_address;
using lift_operands::render_write;

Encoding encoding_of(const Instruction& i) {
    return {i.decoded.opcode,i.bytes.at(i.decoded.raw.modrm.offset)};
}

unsigned encoded_opcode(Encoding encoding) {
    return ((unsigned(encoding.opcode)&7u)<<8)|encoding.modrm;
}

std::string native_name(Encoding encoding) {
    return "wr_x87_"+std::to_string(encoding.opcode)+
        (encoding.modrm>=0xc0?"_r"+std::to_string(encoding.modrm):"_m"+std::to_string((encoding.modrm>>3)&7u));
}

std::optional<unsigned> stack_index(const ZydisDecodedOperand& operand) {
    if(operand.type!=ZYDIS_OPERAND_TYPE_REGISTER || operand.reg.value<ZYDIS_REGISTER_ST0 ||
       operand.reg.value>ZYDIS_REGISTER_ST7)return std::nullopt;
    return unsigned(operand.reg.value-ZYDIS_REGISTER_ST0);
}

std::optional<Format> transfer_format(unsigned width,bool integer) {
    if(integer) {
        if(width==16)return Format::int16;
        if(width==32)return Format::int32;
        if(width==64)return Format::int64;
    } else {
        if(width==32)return Format::float32;
        if(width==64)return Format::float64;
        if(width==80)return Format::float80;
    }
    return std::nullopt;
}

std::optional<Format> arithmetic_format(unsigned width,bool integer) {
    if(integer) {
        if(width==16)return Format::int16;
        if(width==32)return Format::int32;
    } else {
        if(width==32)return Format::float32;
        if(width==64)return Format::float64;
    }
    return std::nullopt;
}

struct BinaryForm {
    Arithmetic kind;
    bool integer{};
    bool pop{};
};

std::optional<BinaryForm> binary_form(ZydisMnemonic op) {
    switch(op) {
    case ZYDIS_MNEMONIC_FADD:return BinaryForm{Arithmetic::add};
    case ZYDIS_MNEMONIC_FADDP:return BinaryForm{Arithmetic::add,false,true};
    case ZYDIS_MNEMONIC_FIADD:return BinaryForm{Arithmetic::add,true};
    case ZYDIS_MNEMONIC_FSUB:return BinaryForm{Arithmetic::subtract};
    case ZYDIS_MNEMONIC_FSUBP:return BinaryForm{Arithmetic::subtract,false,true};
    case ZYDIS_MNEMONIC_FISUB:return BinaryForm{Arithmetic::subtract,true};
    case ZYDIS_MNEMONIC_FSUBR:return BinaryForm{Arithmetic::reverse_subtract};
    case ZYDIS_MNEMONIC_FSUBRP:return BinaryForm{Arithmetic::reverse_subtract,false,true};
    case ZYDIS_MNEMONIC_FISUBR:return BinaryForm{Arithmetic::reverse_subtract,true};
    case ZYDIS_MNEMONIC_FMUL:return BinaryForm{Arithmetic::multiply};
    case ZYDIS_MNEMONIC_FMULP:return BinaryForm{Arithmetic::multiply,false,true};
    case ZYDIS_MNEMONIC_FIMUL:return BinaryForm{Arithmetic::multiply,true};
    case ZYDIS_MNEMONIC_FDIV:return BinaryForm{Arithmetic::divide};
    case ZYDIS_MNEMONIC_FDIVP:return BinaryForm{Arithmetic::divide,false,true};
    case ZYDIS_MNEMONIC_FIDIV:return BinaryForm{Arithmetic::divide,true};
    case ZYDIS_MNEMONIC_FDIVR:return BinaryForm{Arithmetic::reverse_divide};
    case ZYDIS_MNEMONIC_FDIVRP:return BinaryForm{Arithmetic::reverse_divide,false,true};
    case ZYDIS_MNEMONIC_FIDIVR:return BinaryForm{Arithmetic::reverse_divide,true};
    default:return std::nullopt;
    }
}

bool writes_integer_flags(ZydisMnemonic op) {
    return op==ZYDIS_MNEMONIC_FCOMI || op==ZYDIS_MNEMONIC_FUCOMI ||
           op==ZYDIS_MNEMONIC_FCOMIP || op==ZYDIS_MNEMONIC_FUCOMIP;
}

std::optional<Operation> lower_fast(const Instruction& i) {
    const auto op=i.decoded.mnemonic;
    const auto& dest=i.operands[0];
    const auto& src=i.operands[1];
    const auto nops=i.decoded.operand_count_visible;
    const bool memory=nops && dest.type==ZYDIS_OPERAND_TYPE_MEMORY;
    switch(op) {
    case ZYDIS_MNEMONIC_FLDZ:return FastUnary{encoding_of(i),Unary::zero};
    case ZYDIS_MNEMONIC_FLD1:return FastUnary{encoding_of(i),Unary::one};
    case ZYDIS_MNEMONIC_FSQRT:return FastUnary{encoding_of(i),Unary::square_root};
    case ZYDIS_MNEMONIC_FCHS:return FastUnary{encoding_of(i),Unary::negate};
    case ZYDIS_MNEMONIC_FABS:return FastUnary{encoding_of(i),Unary::absolute};
    case ZYDIS_MNEMONIC_FNSTSW:
        if(nops && dest.type==ZYDIS_OPERAND_TYPE_REGISTER && dest.reg.value==ZYDIS_REGISTER_AX)
            return ReadWord{Word::fast_status,lower_write(i,dest)};
        break;
    default:break;
    }

    if(stack_index(dest)) {
        const auto move=[&](Move kind) {
            const auto encoding=encoding_of(i);
            return FastMove{encoding,kind,unsigned(encoding.modrm&7u)};
        };
        switch(op) {
        case ZYDIS_MNEMONIC_FLD:return move(Move::duplicate);
        case ZYDIS_MNEMONIC_FST:return move(Move::store);
        case ZYDIS_MNEMONIC_FSTP:return move(Move::store_pop);
        case ZYDIS_MNEMONIC_FXCH:return move(Move::exchange);
        default:break;
        }
    }

    const bool load=op==ZYDIS_MNEMONIC_FLD || op==ZYDIS_MNEMONIC_FILD;
    const bool store=op==ZYDIS_MNEMONIC_FST || op==ZYDIS_MNEMONIC_FSTP ||
        op==ZYDIS_MNEMONIC_FIST || op==ZYDIS_MNEMONIC_FISTP;
    if(memory && (load || store)) {
        const bool integer=op==ZYDIS_MNEMONIC_FILD || op==ZYDIS_MNEMONIC_FIST || op==ZYDIS_MNEMONIC_FISTP;
        const auto format=transfer_format(dest.size,integer);
        if(!format)return std::nullopt;
        const bool pop=op==ZYDIS_MNEMONIC_FSTP || op==ZYDIS_MNEMONIC_FISTP;
        const auto direction=load?Transfer::load:pop?Transfer::store_pop:Transfer::store;
        return FastMemoryTransfer{{encoding_of(i),lower_address(i,dest),*format},direction};
    }

    const bool integer_flags=writes_integer_flags(op);
    const bool stack_compare=op==ZYDIS_MNEMONIC_FCOM || op==ZYDIS_MNEMONIC_FCOMP ||
        op==ZYDIS_MNEMONIC_FUCOM || op==ZYDIS_MNEMONIC_FUCOMP;
    const bool double_pop=op==ZYDIS_MNEMONIC_FCOMPP || op==ZYDIS_MNEMONIC_FUCOMPP;
    const bool integer_memory=op==ZYDIS_MNEMONIC_FICOM || op==ZYDIS_MNEMONIC_FICOMP;
    if(integer_flags || stack_compare || double_pop || integer_memory) {
        const auto encoding=encoding_of(i);
        const bool pop=op==ZYDIS_MNEMONIC_FCOMP || op==ZYDIS_MNEMONIC_FUCOMP ||
            op==ZYDIS_MNEMONIC_FCOMIP || op==ZYDIS_MNEMONIC_FUCOMIP || op==ZYDIS_MNEMONIC_FICOMP;
        if(memory) {
            if(!integer_memory && !stack_compare)return std::nullopt;
            const auto format=arithmetic_format(dest.size,integer_memory);
            if(!format)return std::nullopt;
            return FastMemoryCompare{{encoding,lower_address(i,dest),*format},pop};
        }
        if(integer_memory)return std::nullopt;
        return FastCompare{encoding,double_pop?1u:(encoding.modrm&7u),double_pop?2u:unsigned(pop),integer_flags};
    }

    if(const auto binary=binary_form(op)) {
        if(memory) {
            const auto format=arithmetic_format(dest.size,binary->integer);
            if(!format)return std::nullopt;
            return FastMemoryArithmetic{{encoding_of(i),lower_address(i,dest),*format},binary->kind};
        }
        if(nops>=2) {
            const auto destination=stack_index(dest),source=stack_index(src);
            if(destination && source)return FastArithmetic{encoding_of(i),binary->kind,*destination,*source,binary->pop};
        }
    }
    return std::nullopt;
}

bool has_native_semantics(ZydisMnemonic op) {
    switch(op) {
    case ZYDIS_MNEMONIC_F2XM1: case ZYDIS_MNEMONIC_FABS: case ZYDIS_MNEMONIC_FADD:
    case ZYDIS_MNEMONIC_FADDP: case ZYDIS_MNEMONIC_FCHS: case ZYDIS_MNEMONIC_FCMOVB:
    case ZYDIS_MNEMONIC_FCMOVBE: case ZYDIS_MNEMONIC_FCMOVE: case ZYDIS_MNEMONIC_FCMOVNB:
    case ZYDIS_MNEMONIC_FCMOVNBE: case ZYDIS_MNEMONIC_FCMOVNE: case ZYDIS_MNEMONIC_FCMOVNU:
    case ZYDIS_MNEMONIC_FCMOVU: case ZYDIS_MNEMONIC_FCOM: case ZYDIS_MNEMONIC_FCOMI:
    case ZYDIS_MNEMONIC_FCOMIP: case ZYDIS_MNEMONIC_FCOMP: case ZYDIS_MNEMONIC_FCOMPP:
    case ZYDIS_MNEMONIC_FCOS: case ZYDIS_MNEMONIC_FDECSTP: case ZYDIS_MNEMONIC_FDIV:
    case ZYDIS_MNEMONIC_FDIVP: case ZYDIS_MNEMONIC_FDIVR: case ZYDIS_MNEMONIC_FDIVRP:
    case ZYDIS_MNEMONIC_FFREE: case ZYDIS_MNEMONIC_FIADD: case ZYDIS_MNEMONIC_FICOM:
    case ZYDIS_MNEMONIC_FICOMP: case ZYDIS_MNEMONIC_FIDIV: case ZYDIS_MNEMONIC_FIDIVR:
    case ZYDIS_MNEMONIC_FILD: case ZYDIS_MNEMONIC_FIMUL: case ZYDIS_MNEMONIC_FINCSTP:
    case ZYDIS_MNEMONIC_FIST: case ZYDIS_MNEMONIC_FISTP: case ZYDIS_MNEMONIC_FISUB:
    case ZYDIS_MNEMONIC_FISUBR: case ZYDIS_MNEMONIC_FLD: case ZYDIS_MNEMONIC_FLD1:
    case ZYDIS_MNEMONIC_FLDL2E: case ZYDIS_MNEMONIC_FLDL2T: case ZYDIS_MNEMONIC_FLDLG2:
    case ZYDIS_MNEMONIC_FLDLN2: case ZYDIS_MNEMONIC_FLDPI: case ZYDIS_MNEMONIC_FLDZ:
    case ZYDIS_MNEMONIC_FLDCW: case ZYDIS_MNEMONIC_FMUL: case ZYDIS_MNEMONIC_FMULP:
    case ZYDIS_MNEMONIC_FNOP: case ZYDIS_MNEMONIC_FPATAN: case ZYDIS_MNEMONIC_FPREM:
    case ZYDIS_MNEMONIC_FPREM1: case ZYDIS_MNEMONIC_FPTAN: case ZYDIS_MNEMONIC_FRNDINT:
    case ZYDIS_MNEMONIC_FSCALE: case ZYDIS_MNEMONIC_FSIN: case ZYDIS_MNEMONIC_FSINCOS:
    case ZYDIS_MNEMONIC_FSQRT: case ZYDIS_MNEMONIC_FST: case ZYDIS_MNEMONIC_FSTP:
    case ZYDIS_MNEMONIC_FSUB: case ZYDIS_MNEMONIC_FSUBP: case ZYDIS_MNEMONIC_FSUBR:
    case ZYDIS_MNEMONIC_FSUBRP: case ZYDIS_MNEMONIC_FTST: case ZYDIS_MNEMONIC_FUCOM:
    case ZYDIS_MNEMONIC_FUCOMI: case ZYDIS_MNEMONIC_FUCOMIP: case ZYDIS_MNEMONIC_FUCOMP:
    case ZYDIS_MNEMONIC_FUCOMPP: case ZYDIS_MNEMONIC_FXAM: case ZYDIS_MNEMONIC_FXCH:
    case ZYDIS_MNEMONIC_FXTRACT: case ZYDIS_MNEMONIC_FYL2X: case ZYDIS_MNEMONIC_FYL2XP1:
        return true;
    default:return false;
    }
}

const char* boolean(bool value) { return value?"true":"false"; }

std::string fast_arguments(Encoding encoding) {
    return "(s,cpu_out,"+native_name(encoding)+","+std::to_string(encoded_opcode(encoding));
}

std::string memory_arguments(const Memory& operand) {
    return ">(s,cpu_out,m,"+native_name(operand.encoding)+","+std::to_string(encoded_opcode(operand.encoding))+
        ","+render_address(operand.address);
}

const char* format_name(Format format) {
    static constexpr const char* names[]{"float32","float64","float80","int16","int32","int64"};
    return names[static_cast<unsigned>(format)];
}

const char* arithmetic_name(Arithmetic operation) {
    static constexpr const char* names[]{"add","subtract","reverse_subtract","multiply","divide","reverse_divide"};
    return names[static_cast<unsigned>(operation)];
}

std::string render_operation(StateOperation operation) {
    switch(operation) {
    case StateOperation::wait:return "wr::x87_wait(s);";
    case StateOperation::clear:return "wr::x87_clear(s);";
    case StateOperation::initialize:return "wr::x87_init(s);";
    }
    throw std::logic_error("invalid x87 state operation");
}

std::string render_operation(const ReadWord& op) {
    const char* value=op.word==Word::status?"s.fp.get16(2)":
        op.word==Word::control?"s.fp.get16(0)":"cpu_out.fp.get16(2)";
    return render_write(op.destination,value);
}

std::string render_operation(const Environment& op) {
    std::string result=op.restore?"wr::x87_wait(s);":"";
    return result+"wr::x87_env(s,m,"+render_address(op.address)+","+boolean(op.restore)+
        ","+boolean(op.includes_registers)+");";
}

std::string render_operation(const NativeRegister& op) {
    return "wr::x87_execute(s,"+native_name(op.encoding)+",nullptr,"+
        std::to_string(encoded_opcode(op.encoding))+",false,"+boolean(op.writes_integer_flags)+");";
}

std::string render_operation(const NativeMemory& op) {
    return "wr::x87_memory(s,m,"+native_name(op.encoding)+","+render_address(op.address)+","+
        std::to_string(op.bytes)+","+boolean(op.store)+","+std::to_string(encoded_opcode(op.encoding))+
        ","+boolean(op.loads_control)+");";
}

std::string render_operation(const FastUnary& op) {
    const auto args=fast_arguments(op.encoding);
    switch(op.kind) {
    case Unary::zero:return "wr::f87_push_constant"+args+",false);";
    case Unary::one:return "wr::f87_push_constant"+args+",true);";
    case Unary::square_root:return "wr::f87_square_root"+args+");";
    case Unary::negate:return "wr::f87_change_sign"+args+",false);";
    case Unary::absolute:return "wr::f87_change_sign"+args+",true);";
    }
    throw std::logic_error("invalid x87 unary operation");
}

std::string render_operation(const FastMove& op) {
    static constexpr const char* names[]{"duplicate","store","store_pop","exchange"};
    return "wr::f87_move_register"+fast_arguments(op.encoding)+","+std::to_string(op.index)+
        ",wr::X87RegisterMove::"+names[static_cast<unsigned>(op.kind)]+");";
}

std::string render_operation(const FastCompare& op) {
    return "wr::f87_compare_register"+fast_arguments(op.encoding)+","+std::to_string(op.index)+
        ","+std::to_string(op.pops)+","+boolean(op.writes_integer_flags)+");";
}

std::string render_operation(const FastArithmetic& op) {
    return "wr::f87_arithmetic_register"+fast_arguments(op.encoding)+","+std::to_string(op.destination)+
        ","+std::to_string(op.source)+",wr::X87BinaryOperation::"+arithmetic_name(op.operation)+","+boolean(op.pop)+");";
}

std::string render_operation(const FastMemoryTransfer& op) {
    const bool store=op.direction!=Transfer::load;
    std::string result=store?"wr::f87_store_memory<wr::X87MemoryFormat::":"wr::f87_load_memory<wr::X87MemoryFormat::";
    result+=format_name(op.operand.format)+memory_arguments(op.operand);
    if(store)result+=op.direction==Transfer::store_pop?",true":",false";
    return result+");";
}

std::string render_operation(const FastMemoryCompare& op) {
    return std::string("wr::f87_compare_memory<wr::X87CompareOperand::")+format_name(op.operand.format)+
        memory_arguments(op.operand)+","+boolean(op.pop)+");";
}

std::string render_operation(const FastMemoryArithmetic& op) {
    return std::string("wr::f87_arithmetic_memory<wr::X87MemoryFormat::")+format_name(op.operand.format)+
        memory_arguments(op.operand)+",wr::X87BinaryOperation::"+arithmetic_name(op.operation)+");";
}

} // namespace

Lowering lower(const Instruction& i,bool fast_x87) {
    if(fast_x87) {
        if(auto fast=lower_fast(i)) {
            const bool may_fault=!std::holds_alternative<ReadWord>(*fast);
            return {std::move(*fast),false,may_fault,true};
        }
    }
    const auto op=i.decoded.mnemonic;
    const auto& dest=i.operands[0];
    switch(op) {
    case ZYDIS_MNEMONIC_FWAIT:return {StateOperation::wait,true};
    case ZYDIS_MNEMONIC_FNCLEX:return {StateOperation::clear,true};
    case ZYDIS_MNEMONIC_FNINIT:return {StateOperation::initialize,true};
    case ZYDIS_MNEMONIC_FNSTSW:return {ReadWord{Word::status,lower_write(i,dest)}};
    case ZYDIS_MNEMONIC_FNSTCW:return {ReadWord{Word::control,lower_write(i,dest)}};
    case ZYDIS_MNEMONIC_FNSAVE:
    case ZYDIS_MNEMONIC_FRSTOR:
    case ZYDIS_MNEMONIC_FNSTENV:
    case ZYDIS_MNEMONIC_FLDENV: {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit x87 environments not implemented");
        const bool restore=op==ZYDIS_MNEMONIC_FRSTOR || op==ZYDIS_MNEMONIC_FLDENV;
        const bool registers=op==ZYDIS_MNEMONIC_FNSAVE || op==ZYDIS_MNEMONIC_FRSTOR;
        return {Environment{lower_address(i,dest),restore,registers},true};
    }
    default:break;
    }
    if(!has_native_semantics(op) || i.decoded.opcode<0xd8 || i.decoded.opcode>0xdf)
        throw std::runtime_error("unsupported x87 operation");
    const auto encoding=encoding_of(i);
    for(const auto& operand:std::span(i.operands).first(i.decoded.operand_count_visible)) {
        if(operand.type!=ZYDIS_OPERAND_TYPE_MEMORY)continue;
        const bool store=(operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE)!=0;
        return {NativeMemory{encoding,lower_address(i,operand),unsigned(operand.size/8),
                             store,op==ZYDIS_MNEMONIC_FLDCW},true};
    }
    return {NativeRegister{encoding,writes_integer_flags(op)},true};
}

std::string render(const Operation& operation) {
    return std::visit([](const auto& value){return render_operation(value);},operation);
}

std::optional<RegisterEdit> register_edit(const Operation& operation) {
    if(const auto* unary=std::get_if<FastUnary>(&operation)) {
        if(unary->kind==Unary::negate)
            return RegisterEdit{"wr::X87RegisterEdit::negate",encoded_opcode(unary->encoding)};
        if(unary->kind==Unary::absolute)
            return RegisterEdit{"wr::X87RegisterEdit::absolute",encoded_opcode(unary->encoding)};
    }
    if(const auto* move=std::get_if<FastMove>(&operation);move && move->kind==Move::exchange)
        return RegisterEdit{"wr::f87_exchange_edit("+std::to_string(move->index)+")",
                            encoded_opcode(move->encoding)};
    return std::nullopt;
}

std::string native_declaration(const Instruction& instruction) {
    return native_name(encoding_of(instruction));
}

} // namespace wr::lift_x87
