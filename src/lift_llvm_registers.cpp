#include "lift_llvm_registers_internal.hpp"

#include <algorithm>

namespace wr::lift_llvm_registers::detail {

std::string flag_bits_helper_name(FlagBitsHelper helper) {
    return std::string(helper.compare?"wr_llvm_terminal_cmp_flags":"wr_llvm_terminal_test_flags")+
           std::to_string(helper.width);
}

Emission Run::function(ReturnType type,std::string_view symbol,std::span<const PointerParameter> parameters,
                       bool xmm_noalias,std::optional<PointerParameter> before_xmm) && {
    Signature signature{};
    signature.result=type;
    for(const auto& parameter:parameters)
        signature.parameters.at(signature.parameter_count++)=parameter;
    if(before_xmm)signature.parameters.at(signature.parameter_count++)=*before_xmm;
    if(uses_xmm)
        signature.parameters.at(signature.parameter_count++)={PointerSlot::xmm,16,xmm_noalias,true};
    return {{std::string(symbol),signature,std::move(ir).str()},uses_xmm};
}

std::string Run::value(std::string_view instruction) {
    const auto name="%v"+std::to_string(next_value++);
    ir<<"  "<<name<<" = "<<instruction<<'\n';
    return name;
}

std::string Run::binary(std::string_view op,const std::string& left,const std::string& right) {
    return value(std::string(op)+" i32 "+left+", "+right);
}

std::string Run::address(unsigned index) {
    return value("getelementptr inbounds i32, ptr %regs, i32 "+std::to_string(index));
}

std::string Run::read(const ScalarOperand& operand) {
    if(const auto* literal=std::get_if<std::uint32_t>(&operand))return std::to_string(*literal);
    const auto* reg=std::get_if<Register>(&operand);
    if(!reg)return {};
    auto& result=registers[reg->index];
    if(result.empty())result=value("load i32, ptr "+address(reg->index)+", align 4");
    if(reg->width==32)return result;
    const auto shifted=reg->shift?binary("lshr",result,std::to_string(reg->shift)):result;
    return binary("and",shifted,std::to_string(mask(reg->width)));
}

std::string Run::extend(const std::string& input,unsigned width,bool sign) {
    if(width==32)return input;
    if(!sign)return binary("and",input,std::to_string(mask(width)));
    const auto amount=std::to_string(32-width);
    return binary("ashr",binary("shl",input,amount),amount);
}

bool Run::write(const lift_operands::Destination& destination,std::string result) {
    const auto* reg=std::get_if<Register>(&destination);
    if(!reg)return false;
    if(reg->width<32) {
        const auto full=read(Register{reg->index,32,0});
        const auto cleared=binary("and",full,std::to_string(~(mask(reg->width)<<reg->shift)));
        const auto narrow=extend(result,reg->width,false);
        const auto shifted=reg->shift?binary("shl",narrow,std::to_string(reg->shift)):narrow;
        result=binary("or",cleared,shifted);
    }
    registers[reg->index]=std::move(result);
    changed[reg->index]=true;
    return true;
}

const std::string& Run::read_flags() {
    if(flags.empty())flags=value("load i32, ptr %flags, align 4");
    return flags;
}

std::string Run::test_flags(const TerminalBranchTest& test) {
    auto tested=flags.empty()?value("load i32, ptr %flags, align 4"):flags;
    if(test.xor_overflow_into_sign) {
        // Fold OF into SF so one mask can test SF != OF and ZF together.
        const auto overflow=binary("and",tested,std::to_string(OF));
        const auto overflow_at_sign=binary("lshr",overflow,"4");
        tested=binary("xor",tested,overflow_at_sign);
    }
    const auto masked=binary("and",tested,std::to_string(test.mask));
    const std::string compare=test.branch_when_set?"icmp ne i32 ":"icmp eq i32 ";
    return value(compare+masked+", 0");
}

std::string Run::test_condition(lift_scalar_transfer::Condition condition) {
    using lift_instruction::BranchPredicate;
    // The typed SETcc and CMOVcc conditions follow the opcode nibble.
    constexpr std::array predicates{
        BranchPredicate::overflow,BranchPredicate::no_overflow,BranchPredicate::below,
        BranchPredicate::not_below,BranchPredicate::zero,BranchPredicate::nonzero,
        BranchPredicate::below_or_equal,BranchPredicate::above,BranchPredicate::sign,
        BranchPredicate::no_sign,BranchPredicate::parity,BranchPredicate::no_parity,
        BranchPredicate::less,BranchPredicate::greater_or_equal,
        BranchPredicate::less_or_equal,BranchPredicate::greater
    };
    const auto predicate=predicates[static_cast<unsigned>(condition)];
    return test_flags(terminal_branch_test({predicate}).value());
}

void Run::define_flags(U32 known,U32 unknown) {
    known_flags=(known_flags&~unknown)|known;
    unknown_flags=(unknown_flags&~known)|unknown;
}

void Run::define_variable_flags(const std::string& known,const std::string& cleared) {
    // Compose updates as (initial & ~cleared) | known. Constant writes
    // after the last variable update are tracked until the next one.
    auto prior_known=dynamic_known_flags.empty()?"0":dynamic_known_flags;
    auto prior_cleared=dynamic_cleared_flags.empty()?"0":dynamic_cleared_flags;
    if(unknown_flags)prior_known=binary("and",prior_known,std::to_string(~unknown_flags));
    if(known_flags)prior_known=binary("or",prior_known,std::to_string(known_flags));
    if(unknown_flags)prior_cleared=binary("or",prior_cleared,std::to_string(unknown_flags));
    dynamic_known_flags=binary("or",binary("and",prior_known,binary("xor",cleared,"-1")),known);
    dynamic_cleared_flags=binary("or",prior_cleared,cleared);
    known_flags=0;
    unknown_flags=0;
}

std::string Run::sign_zero_parity(const std::string& result,unsigned width) {
    const auto zero=value("icmp eq i32 "+result+", 0");
    const auto zf=value("select i1 "+zero+", i32 64, i32 0");
    const auto sign_bit=std::to_string(U32{1}<<(width-1));
    const auto sf=binary("lshr",binary("and",result,sign_bit),std::to_string(width-8));
    const auto byte=value("trunc i32 "+result+" to i8");
    const auto parity=value("call i8 @llvm.ctpop.i8(i8 "+byte+")");
    const auto parity_bit=value("and i8 "+parity+", 1");
    const auto even=value("icmp eq i8 "+parity_bit+", 0");
    const auto pf=value("select i1 "+even+", i32 4, i32 0");
    return binary("or",binary("or",zf,sf),pf);
}

std::string Run::flag_bits(const std::string& result,const std::string& left,const std::string& right,
                           unsigned width,bool arithmetic,bool subtract,const std::string& carry) {
    auto bits=sign_zero_parity(result,width);
    if(arithmetic) {
        const auto sign_bit=std::to_string(U32{1}<<(width-1));
        const auto changed_left=binary("xor",left,result);
        const auto changed_operand=binary("xor",subtract?left:right,subtract?right:result);
        const auto overflow=binary("and",binary("and",changed_operand,changed_left),sign_bit);
        const auto of=width==8?binary("shl",overflow,"4"):binary("lshr",overflow,std::to_string(width-12));
        const auto af=binary("and",binary("xor",changed_left,right),"16");
        bits=binary("or",binary("or",bits,af),of);
        if(!carry.empty())bits=binary("or",bits,carry);
    }
    return bits;
}

void Run::write_flags(const std::string& result,const std::string& left,const std::string& right,
                      unsigned width,bool arithmetic,bool subtract,const std::string& carry,bool share_bits) {
    const auto bits=share_bits
        ? value("call i32 @"+flag_bits_helper_name({width,arithmetic})+"(i32 "+result+
                (arithmetic?", i32 "+left+", i32 "+right+", i32 "+carry:"")+")")
        : flag_bits(result,left,right,width,arithmetic,subtract,carry);
    constexpr auto logic_mask=STATUS_FLAGS&~AF;
    const auto written=arithmetic?(carry.empty()?STATUS_FLAGS&~CF:STATUS_FLAGS):logic_mask;
    flags=binary("or",binary("and",read_flags(),std::to_string(~written)),bits);
    define_flags(written,arithmetic?0u:AF);
}

bool Run::rotate(const lift_bit_operations::Shift& operation,const Register& reg,unsigned count) {
    using lift_bit_operations::ShiftKind;
    const auto width=reg.width;
    const bool through_carry=operation.kind>=ShiftKind::carry_left;
    const bool left=operation.kind==ShiftKind::rotate_left || operation.kind==ShiftKind::carry_left;
    const auto ring_width=width+unsigned(through_carry);
    const auto amount=count%ring_width;
    if(through_carry && !amount) {
        // A full carry cycle preserves the result and CF, but OF is undefined.
        define_flags(0,OF);
        return true;
    }
    const auto original=read(reg);
    std::string result,carry;
    if(through_carry) {
        // Pack CF below the operand, then rotate the width+1-bit ring.
        const auto wide=value("zext i32 "+original+" to i64");
        const auto shifted=value("shl i64 "+wide+", 1");
        const auto low=value("zext i32 "+binary("and",read_flags(),std::to_string(CF))+" to i64");
        const auto ring=value("or i64 "+shifted+", "+low);
        const auto left_bits=value("shl i64 "+ring+", "+std::to_string(left?amount:ring_width-amount));
        const auto right_bits=value("lshr i64 "+ring+", "+std::to_string(left?ring_width-amount:amount));
        const auto combined=value("or i64 "+left_bits+", "+right_bits);
        const auto word=value("lshr i64 "+combined+", 1");
        result=extend(value("trunc i64 "+word+" to i32"),width,false);
        carry=binary("and",value("trunc i64 "+combined+" to i32"),"1");
    } else {
        result=original;
        // Avoid an LLVM shift by the full width for an identity rotate.
        if(amount) {
            const auto a=binary("shl",original,std::to_string(left?amount:width-amount));
            const auto b=binary("lshr",original,std::to_string(left?width-amount:amount));
            result=extend(binary("or",a,b),width,false);
        }
        carry=left?binary("and",result,"1"):binary("lshr",result,std::to_string(width-1));
    }
    U32 written=CF;
    auto bits=carry;
    if(count==1) {
        const auto most=binary("lshr",result,std::to_string(width-1));
        const auto other=left?carry:
            binary("and",binary("lshr",result,std::to_string(width-2)),"1");
        bits=binary("or",bits,binary("shl",binary("xor",most,other),"11"));
        written|=OF;
    }
    flags=binary("or",binary("and",read_flags(),std::to_string(~written)),bits);
    define_flags(written,count==1?0u:OF);
    return write(operation.destination,result);
}

bool Run::variable_shift(const lift_bit_operations::Shift& operation,const Register& reg) {
    using lift_bit_operations::ShiftKind;
    if(operation.kind>ShiftKind::arithmetic_right)return false;
    const auto raw=read(operation.count);
    if(raw.empty())return false;
    const auto count=binary("and",raw,"31");
    const auto zero=value("icmp eq i32 "+count+", 0");
    const auto one=value("icmp eq i32 "+count+", 1");
    const auto width=reg.width;
    const bool left=operation.kind==ShiftKind::left;
    const bool arithmetic=operation.kind==ShiftKind::arithmetic_right;
    const auto original=read(reg);
    const auto input=arithmetic?extend(original,width,true):original;
    const auto result=extend(binary(left?"shl":arithmetic?"ashr":"lshr",input,count),width,false);

    // The carry-producing bit is outside the input for some narrow
    // counts. Mask the IR shift itself so even the unused arm is valid.
    const auto in_range=value("icmp ule i32 "+count+", "+std::to_string(width));
    const auto effective=arithmetic
        ?value("select i1 "+in_range+", i32 "+count+", i32 "+std::to_string(width)):count;
    const auto bit=left?binary("sub",std::to_string(width),effective):binary("sub",effective,"1");
    auto carry=binary("and",binary("lshr",original,binary("and",bit,"31")),"1");
    if(!arithmetic)carry=value("select i1 "+in_range+", i32 "+carry+", i32 0");
    auto bits=binary("or",sign_zero_parity(result,width),carry);
    if(!arithmetic) {
        const auto sign=binary("lshr",left?result:original,std::to_string(width-1));
        const auto overflow=binary("shl",left?binary("xor",sign,carry):sign,"11");
        bits=binary("or",bits,value("select i1 "+one+", i32 "+overflow+", i32 0"));
    }

    constexpr auto written=SF|ZF|PF|CF;
    const auto preserve=value("select i1 "+one+", i32 "+std::to_string(~(written|OF))+
                              ", i32 "+std::to_string(~written));
    const auto before=read_flags();
    const auto updated=binary("or",binary("and",before,preserve),bits);
    flags=value("select i1 "+zero+", i32 "+before+", i32 "+updated);
    auto known=value("select i1 "+one+", i32 "+std::to_string(written|OF)+
                     ", i32 "+std::to_string(written));
    if(!arithmetic) {
        const auto carry_defined=value("icmp ult i32 "+count+", "+std::to_string(width));
        known=value("select i1 "+carry_defined+", i32 "+known+", i32 "+
                    binary("and",known,std::to_string(~CF)));
    }
    define_variable_flags(value("select i1 "+zero+", i32 0, i32 "+known),
                          value("select i1 "+zero+", i32 0, i32 "+std::to_string(STATUS_FLAGS)));
    return write(operation.destination,result);
}

bool Run::shift(const lift_bit_operations::Shift& operation) {
    using lift_bit_operations::ShiftKind;
    const auto* reg=std::get_if<Register>(&operation.destination);
    const auto* immediate=std::get_if<U32>(&operation.count);
    if(!reg)return false;
    if(!immediate)return variable_shift(operation,*reg);
    const unsigned count=*immediate&31u;
    if(!count)return true;
    if(operation.kind>ShiftKind::arithmetic_right)return rotate(operation,*reg,count);
    const auto width=reg->width;
    const bool left=operation.kind==ShiftKind::left;
    const bool arithmetic=operation.kind==ShiftKind::arithmetic_right;
    const auto original=read(*reg);
    const auto input=arithmetic?extend(original,width,true):original;
    // The IR operates on i32 and the guest count is already masked to
    // 0-31. Narrow results are masked after computing the shift.
    const auto result=extend(binary(left?"shl":arithmetic?"ashr":"lshr",input,std::to_string(count)),
                             width,false);
    std::string carry="0";
    if(arithmetic || count<=width) {
        const auto bit=left?width-count:std::min(count,width)-1;
        carry=binary("and",binary("lshr",original,std::to_string(bit)),"1");
    }
    auto bits=binary("or",sign_zero_parity(result,width),carry);
    U32 written=SF|ZF|PF|CF;
    if(count==1) {
        if(!arithmetic) {
            const auto sign=binary("lshr",left?result:original,std::to_string(width-1));
            const auto overflow=left?binary("xor",sign,carry):sign;
            bits=binary("or",bits,binary("shl",overflow,"11"));
        }
        written|=OF;
    }
    flags=binary("or",binary("and",read_flags(),std::to_string(~written)),bits);
    const U32 unknown_carry=!arithmetic && count>=width?CF:0u;
    define_flags(written&~unknown_carry,(STATUS_FLAGS&~written)|unknown_carry);
    return write(operation.destination,result);
}

bool Run::implicit(lift_scalar_misc::Implicit kind) {
    using lift_scalar_misc::Implicit;
    switch(kind) {
    case Implicit::nop:return true;
    case Implicit::cbw:
    case Implicit::cwde: {
        const unsigned width=kind==Implicit::cbw?8:16;
        return write(Register{EAX,width*2,0},extend(read(Register{EAX,32,0}),width,true));
    }
    case Implicit::cwd:
    case Implicit::cdq: {
        const unsigned width=kind==Implicit::cwd?16:32;
        const auto source=extend(read(Register{EAX,32,0}),width,true);
        return write(Register{EDX,width,0},binary("ashr",source,"31"));
    }
    case Implicit::clear_carry:
        flags=binary("and",read_flags(),std::to_string(~CF));
        define_flags(CF);
        return true;
    case Implicit::set_carry:
        flags=binary("or",read_flags(),std::to_string(CF));
        define_flags(CF);
        return true;
    case Implicit::complement_carry:
        flags=binary("xor",read_flags(),std::to_string(CF));
        return true;
    default:return false;
    }
}

bool Run::carries_memory_address(const Instruction& instruction) const {
    const auto depends_on_prefix=[&](const auto& operand) {
        const auto address=x86_operands::decode_address(instruction.decoded.address_width,operand);
        return address && address->segment==x86_operands::SegmentOverride::none &&
            ((address->base && changed[address->base->index]) ||
             (address->index && changed[address->index->reg.index]));
    };
    return std::ranges::any_of(std::span(instruction.operands).first(
                                  instruction.decoded.operand_count_visible),depends_on_prefix);
}

Run::Product Run::multiply_with_flags(const std::string& left,const std::string& right,
                                 unsigned width,bool signed_arithmetic) {
    const auto widen=[&](const std::string& bits) {
        return value(std::string(signed_arithmetic?"sext":"zext")+" i32 "+
                     extend(bits,width,signed_arithmetic)+" to i64");
    };
    const auto a=widen(left);
    const auto b=widen(right);
    const auto product=value("mul i64 "+a+", "+b);
    const auto low=value("trunc i64 "+product+" to i32");
    const auto restored=widen(low);
    const auto overflow=value("icmp ne i64 "+product+", "+restored);
    constexpr auto written=CF|OF;
    const auto bits=value("select i1 "+overflow+", i32 "+std::to_string(written)+", i32 0");
    flags=binary("or",binary("and",read_flags(),std::to_string(~written)),bits);
    define_flags(written,STATUS_FLAGS&~written);
    return {product,low};
}

bool Run::scalar_integer(const lift_scalar_integer::Operation& operation) {
    using namespace lift_scalar_integer;
    if(const auto* multiply=std::get_if<TruncatedMultiply>(&operation))
        return truncated_multiply(*multiply,[&](const auto& operand){return read(operand);});
    if(const auto* multiply=std::get_if<ImplicitArithmetic>(&operation)) {
        const auto width=multiply->width;
        if(multiply->kind!=ImplicitArithmeticKind::multiply ||
           (width!=8 && width!=16 && width!=32))return false;
        const auto source=read(multiply->source);
        if(source.empty())return false;
        auto product=multiply_with_flags(read(Register{EAX,width,0}),source,width,
                                         multiply->signed_arithmetic);
        if(width==8)return write(Register{EAX,16,0},std::move(product.low));
        const auto upper=value("lshr i64 "+product.wide+", "+std::to_string(width));
        write(Register{EAX,width,0},std::move(product.low));
        return write(Register{EDX,width,0},value("trunc i64 "+upper+" to i32"));
    }
    const auto* op=std::get_if<Complement>(&operation);
    if(!op || op->atomic)return false;
    const auto* reg=std::get_if<Register>(&op->destination);
    return reg && write(op->destination,binary("xor",read(*reg),std::to_string(mask(op->width))));
}

bool Run::instruction(const lift_instruction::LoweredInstruction& operation) {
    if(operation.sse_move)return move_xmm(*operation.sse_move);
    if(operation.sse_direct)return move_sse_register(*operation.sse_direct);
    if(operation.sse_arithmetic) {
        if(const auto* packed=std::get_if<lift_sse_arithmetic::PackedInteger>(&*operation.sse_arithmetic))
            return packed_integer(*packed);
        if(const auto* unpack=std::get_if<lift_sse_arithmetic::UnpackSingles>(&*operation.sse_arithmetic))
            return unpack_singles(*unpack);
        const auto* shuffle=std::get_if<lift_sse_arithmetic::ShuffleSingles>(&*operation.sse_arithmetic);
        return shuffle && shuffle_singles(*shuffle);
    }
    if(operation.bit_operation) {
        const auto* scalar_shift=std::get_if<lift_bit_operations::Shift>(&*operation.bit_operation);
        if(scalar_shift)return shift(*scalar_shift);
        if(const auto* swap=std::get_if<lift_bit_operations::ByteSwap>(&*operation.bit_operation)) {
            const auto* destination=std::get_if<Register>(&swap->destination);
            return destination && destination->width==32 &&
                write(*destination,value("call i32 @llvm.bswap.i32(i32 "+read(*destination)+")"));
        }
        return false;
    }
    if(operation.scalar_misc) {
        const auto* form=std::get_if<lift_scalar_misc::Implicit>(&operation.scalar_misc->operation);
        return form && implicit(*form);
    }
    if(operation.scalar_integer)return scalar_integer(operation.scalar_integer->operation);
    if(operation.scalar_transfer) {
        if(const auto* lea=std::get_if<lift_scalar_transfer::LoadAddress>(&*operation.scalar_transfer))
            return write(lea->destination,effective_address(lea->address));
        if(const auto* set=std::get_if<lift_scalar_transfer::ConditionalSet>(&*operation.scalar_transfer)) {
            if(!std::holds_alternative<Register>(set->destination))return false;
            const auto selected=test_condition(set->condition);
            return write(set->destination,value("zext i1 "+selected+" to i32"));
        }
        if(const auto* conditional=std::get_if<lift_scalar_transfer::ConditionalMove>(&*operation.scalar_transfer)) {
            const auto* destination=std::get_if<Register>(&conditional->destination);
            const auto* source=std::get_if<Register>(&conditional->source);
            // A memory source must still be checked when the condition is false.
            if(!destination || !source)return false;
            const auto selected=test_condition(conditional->condition);
            const auto from=read(*source);
            const auto previous=read(*destination);
            return write(conditional->destination,
                         value("select i1 "+selected+", i32 "+from+", i32 "+previous));
        }
        const auto* move=std::get_if<lift_scalar_transfer::Move>(&*operation.scalar_transfer);
        if(!move)return false;
        auto from=read(move->source);
        if(from.empty())return false;
        if(move->sign_extend_width)from=extend(from,move->sign_extend_width,true);
        return write(move->destination,std::move(from));
    }
    return operation.scalar_alu && scalar_alu(*operation.scalar_alu,[&](const auto& operand) {
        return read(operand);
    });
}

bool Run::append_register_instruction(const lift_instruction::LoweredInstruction& lowered) {
    Run candidate;
    static_cast<RunState&>(candidate)=*this;
    if(!candidate.instruction(lowered))return false;
    ir<<candidate.ir.view();
    static_cast<RunState&>(*this)=std::move(candidate);
    return true;
}

std::optional<std::string> Run::predicate(const Instruction& compare,
                                          const lift_instruction::BranchCondition& branch) {
    using lift_instruction::BranchPredicate;
    if(branch.decrement_width)return std::nullopt;
    const auto alu=lift_scalar_alu::lower(compare,false);
    if((alu.operation!=Operation::compare && alu.operation!=Operation::test) ||
       alu.atomic || !alu.left || !alu.right)return std::nullopt;
    auto left=read(*alu.left);
    auto right=read(*alu.right);
    if(left.empty() || right.empty())return std::nullopt;
    const auto condition=branch.predicate;
    if(alu.operation==Operation::test) {
        if(condition!=BranchPredicate::zero && condition!=BranchPredicate::nonzero)return std::nullopt;
        left=binary("and",left,right);
        right="0";
    }
    std::string_view op;
    switch(condition) {
    case BranchPredicate::zero: op="eq"; break;
    case BranchPredicate::nonzero: op="ne"; break;
    case BranchPredicate::below: op="ult"; break;
    case BranchPredicate::not_below: op="uge"; break;
    case BranchPredicate::below_or_equal: op="ule"; break;
    case BranchPredicate::above: op="ugt"; break;
    case BranchPredicate::less: op="slt"; break;
    case BranchPredicate::greater_or_equal: op="sge"; break;
    case BranchPredicate::less_or_equal: op="sle"; break;
    case BranchPredicate::greater: op="sgt"; break;
    default: return std::nullopt;
    }
    left=extend(left,alu.width,op.front()=='s');
    right=extend(right,alu.width,op.front()=='s');
    return value("icmp "+std::string(op)+" i32 "+left+", "+right);
}

void Run::finish(std::string_view label_suffix,std::string_view result) {
    for(unsigned reg=0;reg<registers.size();++reg) {
        if(!changed[reg])continue;
        const auto ptr=address(reg);
        ir<<"  store i32 "<<registers[reg]<<", ptr "<<ptr<<", align 4\n";
    }
    for(unsigned reg=0;reg<xmm_registers.size();++reg) {
        if(!xmm_changed[reg])continue;
        const auto ptr=xmm_address(reg);
        ir<<"  store <4 x i32> "<<xmm_registers[reg]<<", ptr "<<ptr<<", align 16\n";
    }
    if(!flags.empty())ir<<"  store i32 "<<flags<<", ptr %flags, align 4\n";
    if(known_flags || unknown_flags || !dynamic_cleared_flags.empty()) {
        const auto tracking=value("icmp ne ptr %defined, null");
        ir<<"  br i1 "<<tracking<<", label %track"<<label_suffix<<", label %done"<<label_suffix
           <<"\ntrack"<<label_suffix<<":\n";
        const auto before=value("load i32, ptr %defined, align 4");
        auto remaining=before;
        if(!dynamic_cleared_flags.empty())
            remaining=binary("or",binary("and",remaining,binary("xor",dynamic_cleared_flags,"-1")),
                             dynamic_known_flags);
        if(unknown_flags)remaining=binary("and",remaining,std::to_string(~unknown_flags));
        const auto new_flags=known_flags?binary("or",remaining,std::to_string(known_flags)):remaining;
        ir<<"  store i32 "<<new_flags<<", ptr %defined, align 4\n"
          <<"  br label %done"<<label_suffix<<"\ndone"<<label_suffix<<":\n";
    }
    ir<<"  ret "<<result<<'\n';
}

} // namespace wr::lift_llvm_registers::detail

namespace wr::lift_llvm_registers {
namespace {

using detail::Register;
using detail::Run;
using detail::RunState;
using detail::flag_bits_helper_name;
using detail::Operation;

constexpr std::array register_parameters{
    PointerParameter{.slot=PointerSlot::regs,.alignment=4,.noalias=true,.nonnull=true},
    PointerParameter{.slot=PointerSlot::flags,.alignment=4,.noalias=true,.nonnull=true},
    PointerParameter{.slot=PointerSlot::defined,.alignment=4,.noalias=true},
};
} // namespace

std::optional<RegisterRunEmission> emit_register_prefix(std::string_view symbol,
                                                        std::span<const Instruction* const> instructions) {
    Run run;
    std::size_t count=0;
    for(const auto* instruction:instructions) {
        if(!run.append_register_instruction(lift_instruction::lower(*instruction,false)))break;
        ++count;
    }
    if(count<2)return std::nullopt;
    run.finish();
    return RegisterRunEmission{
        std::move(run).function(ReturnType::none,symbol,register_parameters,true),count};
}

bool is_register_branch_producer(const lift_instruction::LoweredInstruction& instruction) noexcept {
    if(instruction.may_fault || instruction.needs_full_cpu || !instruction.scalar_alu)return false;
    const auto& alu=*instruction.scalar_alu;
    if(alu.atomic || alu.flags!=lift_scalar_alu::Flags::update ||
       (alu.width!=8 && alu.width!=16 && alu.width!=32) ||
       !alu.left || !std::holds_alternative<Register>(*alu.left))return false;
    switch(alu.operation) {
    case Operation::compare:
    case Operation::test:
        break;
    case Operation::sub:
    case Operation::decrement:
        if(!alu.destination || !std::holds_alternative<Register>(*alu.destination))return false;
        break;
    default:
        return false;
    }
    return alu.operation==Operation::decrement ||
        (alu.right && !std::holds_alternative<lift_operands::MemoryOperand>(*alu.right));
}

std::optional<RegisterBranchEmission> emit_register_branch(std::string_view symbol,
    std::span<const Instruction* const> instructions,const lift_instruction::BranchCondition& branch,
    bool share_flags,bool exact_aliases,bool allow_cpp_head) {
    auto test=terminal_branch_test(branch);
    if(!test || instructions.empty())return std::nullopt;
    // Inverse conditions share the same flag test and differ only at the C++ caller.
    const bool taken_when_zero=exact_aliases && !test->branch_when_set;
    if(taken_when_zero)test->branch_when_set=true;
    const auto terminal=lift_instruction::lower(*instructions.back(),false);
    if(!is_register_branch_producer(terminal))return std::nullopt;

    Run run;
    bool cpp_head=false;
    const auto prefix=instructions.first(instructions.size()-1);
    for(std::size_t n=0;n<prefix.size();++n) {
        const auto lowered=lift_instruction::lower(*prefix[n],false);
        if(lowered.may_fault || lowered.needs_full_cpu)return std::nullopt;
        if(run.append_register_instruction(lowered))continue;
        // Preserve the emitter's existing LLVM islands. Only fall back at the head.
        if(!allow_cpp_head || n!=0)return std::nullopt;
        cpp_head=true;
    }
    const auto finish=[&](Run& body) {
        const auto taken=body.value("zext i1 "+body.test_flags(*test)+" to i32");
        body.finish({},"i32 "+taken);
    };
    std::optional<SharedFlagBody> shared;
    if(share_flags && terminal.scalar_alu) {
        const auto& alu=*terminal.scalar_alu;
        if(alu.operation==Operation::compare || alu.operation==Operation::test) {
            Run compact;
            static_cast<RunState&>(compact)=run;
            compact.ir<<run.ir.view();
            if(compact.scalar_alu(alu,[&](const auto& operand){return compact.read(operand);},nullptr,true)) {
                finish(compact);
                shared=SharedFlagBody{{alu.width,alu.operation==Operation::compare},std::move(compact.ir).str()};
            }
        }
    }
    if(!run.append_register_instruction(terminal))return std::nullopt;
    finish(run);
    auto emitted=std::move(run).function(ReturnType::i32,symbol,register_parameters,true);
    emitted.definition.shared_flags=std::move(shared);
    return RegisterBranchEmission{std::move(emitted),taken_when_zero,cpp_head};
}

std::optional<Emission> emit_branch(std::string_view symbol,const Instruction& compare,
                                       const lift_instruction::BranchCondition& branch,
                                       std::span<const Instruction* const> taken,
                                       std::span<const Instruction* const> fallthrough) {
    Run run;
    const auto predicate=run.predicate(compare,branch);
    if(!predicate)return std::nullopt;
    run.ir<<"  br i1 "<<*predicate<<", label %taken, label %fallthrough\n";
    const auto entry_registers=run.registers;
    const auto emit_arm=[&](std::span<const Instruction* const> path,std::string_view name,
                            std::string_view result) {
        run.ir<<name<<":\n";
        run.registers=entry_registers;
        run.changed.fill(false);
        run.xmm_registers.fill({});
        run.xmm_changed.fill(false);
        run.flags.clear();
        run.known_flags=0;
        run.unknown_flags=0;
        run.dynamic_known_flags.clear();
        run.dynamic_cleared_flags.clear();
        for(const auto* instruction:path) {
            if(instruction->flow==Flow::jump && instruction->target)continue;
            if(!run.instruction(lift_instruction::lower(*instruction,false)))return false;
        }
        run.finish("."+std::string(name),result);
        return true;
    };
    if(!emit_arm(taken,"taken","i32 1") || !emit_arm(fallthrough,"fallthrough","i32 0"))
        return std::nullopt;
    return std::move(run).function(ReturnType::i32,symbol,register_parameters,true);
}

std::optional<TerminalBranchTest> terminal_branch_test(const lift_instruction::BranchCondition& condition) noexcept {
    using lift_instruction::BranchPredicate;
    if(condition.decrement_width)return std::nullopt;
    switch(condition.predicate) {
    case BranchPredicate::overflow:return TerminalBranchTest{OF,true};
    case BranchPredicate::no_overflow:return TerminalBranchTest{OF,false};
    case BranchPredicate::sign:return TerminalBranchTest{SF,true};
    case BranchPredicate::no_sign:return TerminalBranchTest{SF,false};
    case BranchPredicate::parity:return TerminalBranchTest{PF,true};
    case BranchPredicate::no_parity:return TerminalBranchTest{PF,false};
    case BranchPredicate::less:return TerminalBranchTest{SF,true,true};
    case BranchPredicate::greater_or_equal:return TerminalBranchTest{SF,false,true};
    case BranchPredicate::less_or_equal:return TerminalBranchTest{SF|ZF,true,true};
    case BranchPredicate::greater:return TerminalBranchTest{SF|ZF,false,true};
    case BranchPredicate::zero:return TerminalBranchTest{ZF,true};
    case BranchPredicate::nonzero:return TerminalBranchTest{ZF,false};
    case BranchPredicate::below:return TerminalBranchTest{CF,true};
    case BranchPredicate::not_below:return TerminalBranchTest{CF,false};
    case BranchPredicate::below_or_equal:return TerminalBranchTest{CF|ZF,true};
    case BranchPredicate::above:return TerminalBranchTest{CF|ZF,false};
    default:return std::nullopt;
    }
}


} // namespace wr::lift_llvm_registers
