#include "lift_llvm_registers.hpp"

#include "lift_instruction.hpp"
#include "win2win/runtime.hpp"

#include <algorithm>
#include <sstream>
#include <type_traits>

namespace wr::lift_llvm_registers {
namespace {

using lift_operands::ScalarOperand;
using lift_scalar_alu::Operation;
using x86_operands::Register;

std::string flag_bits_helper_name(FlagBitsHelper helper) {
    return std::string(helper.compare?"wr_llvm_terminal_cmp_flags":"wr_llvm_terminal_test_flags")+
           std::to_string(helper.width);
}

struct RunState {
    std::array<std::string,8> registers;
    std::array<bool,8> changed{};
    std::array<std::string,8> xmm_registers;
    std::array<bool,8> xmm_changed{};
    bool uses_xmm{};
    std::string flags;
    U32 known_flags{},unknown_flags{};
    std::string dynamic_known_flags,dynamic_cleared_flags;
    unsigned next_value{};
};

struct Run : RunState {
    std::ostringstream ir;
    std::size_t first_fault_ordinal{};
    bool multiple_fault_ordinals{};

    Emission function(ReturnType type,std::string_view symbol,std::span<const PointerParameter> parameters,
                      bool xmm_noalias=false,std::optional<PointerParameter> before_xmm={}) && {
        Signature signature{};
        signature.result=type;
        for(const auto& parameter:parameters)
            signature.parameters.at(signature.parameter_count++)=parameter;
        if(before_xmm)signature.parameters.at(signature.parameter_count++)=*before_xmm;
        if(uses_xmm)
            signature.parameters.at(signature.parameter_count++)={PointerSlot::xmm,16,xmm_noalias,true};
        return {{std::string(symbol),signature,std::move(ir).str()},uses_xmm};
    }

    std::string value(std::string_view instruction) {
        const auto name="%v"+std::to_string(next_value++);
        ir<<"  "<<name<<" = "<<instruction<<'\n';
        return name;
    }

    std::string binary(std::string_view op,const std::string& left,const std::string& right) {
        return value(std::string(op)+" i32 "+left+", "+right);
    }

    std::string address(unsigned index) {
        return value("getelementptr inbounds i32, ptr %regs, i32 "+std::to_string(index));
    }

    std::string xmm_address(unsigned index) {
        return value("getelementptr inbounds <4 x i32>, ptr %xmm, i32 "+std::to_string(index));
    }

    const std::string& read_xmm(unsigned index) {
        uses_xmm=true;
        auto& reg=xmm_registers[index];
        if(reg.empty())reg=value("load <4 x i32>, ptr "+xmm_address(index)+", align 16");
        return reg;
    }

    void write_xmm(unsigned index,std::string data) {
        uses_xmm=true;
        xmm_registers[index]=std::move(data);
        xmm_changed[index]=true;
    }

    std::string read(const ScalarOperand& operand) {
        if(const auto* literal=std::get_if<std::uint32_t>(&operand))return std::to_string(*literal);
        const auto* reg=std::get_if<Register>(&operand);
        if(!reg)return {};
        auto& result=registers[reg->index];
        if(result.empty())result=value("load i32, ptr "+address(reg->index)+", align 4");
        if(reg->width==32)return result;
        const auto shifted=reg->shift?binary("lshr",result,std::to_string(reg->shift)):result;
        return binary("and",shifted,std::to_string(mask(reg->width)));
    }

    std::string extend(const std::string& input,unsigned width,bool sign) {
        if(width==32)return input;
        if(!sign)return binary("and",input,std::to_string(mask(width)));
        const auto amount=std::to_string(32-width);
        return binary("ashr",binary("shl",input,amount),amount);
    }

    bool write(const lift_operands::Destination& destination,std::string result) {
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

    const std::string& read_flags() {
        if(flags.empty())flags=value("load i32, ptr %flags, align 4");
        return flags;
    }

    std::string test_flags(const TerminalBranchTest& test) {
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

    std::string test_condition(lift_scalar_transfer::Condition condition) {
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

    void define_flags(U32 known,U32 unknown=0) {
        known_flags=(known_flags&~unknown)|known;
        unknown_flags=(unknown_flags&~known)|unknown;
    }

    void define_variable_flags(const std::string& known,const std::string& cleared) {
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

    std::string sign_zero_parity(const std::string& result,unsigned width) {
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

    std::string flag_bits(const std::string& result,const std::string& left,const std::string& right,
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

    void write_flags(const std::string& result,const std::string& left,const std::string& right,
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

    bool rotate(const lift_bit_operations::Shift& operation,const Register& reg,unsigned count) {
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

    bool variable_shift(const lift_bit_operations::Shift& operation,const Register& reg) {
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

    bool shift(const lift_bit_operations::Shift& operation) {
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

    bool implicit(lift_scalar_misc::Implicit kind) {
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

    bool carries_memory_address(const Instruction& instruction) const {
        const auto depends_on_prefix=[&](const auto& operand) {
            const auto address=x86_operands::decode_address(instruction.decoded.address_width,operand);
            return address && address->segment==x86_operands::SegmentOverride::none &&
                ((address->base && changed[address->base->index]) ||
                 (address->index && changed[address->index->reg.index]));
        };
        return std::ranges::any_of(std::span(instruction.operands).first(
                                      instruction.decoded.operand_count_visible),depends_on_prefix);
    }

    std::string effective_address(const x86_operands::EffectiveAddress& address) {
        auto offset=std::to_string(address.displacement);
        if(address.base)offset=binary("add",offset,read(*address.base));
        if(address.index) {
            const auto& index=*address.index;
            const auto scaled=binary("mul",read(index.reg),std::to_string(index.scale));
            offset=binary("add",offset,scaled);
        }
        return extend(offset,address.width==x86_operands::AddressWidth::bits16?16:32,false);
    }

    std::string load_memory(const std::string& address,unsigned width) {
        if(width==32)return value("call i64 @wr_llvm_memory_load32(ptr %memory, i32 "+address+")");
        return value("call i64 @wr_llvm_memory_load_small(ptr %memory, i32 "+address+
                     ", i32 "+std::to_string(width)+")");
    }

    std::string load_memory(const lift_operands::MemoryOperand& source) {
        return load_memory(effective_address(source.address),source.width);
    }

    std::string store_memory(const std::string& address,unsigned width,const std::string& bits) {
        if(width==32)
            return value("call i32 @wr_llvm_memory_store32(ptr %memory, i32 "+address+", i32 "+bits+")");
        return value("call i32 @wr_llvm_memory_store_small(ptr %memory, i32 "+address+", i32 "+bits+
                     ", i32 "+std::to_string(width)+")");
    }

    void write_loaded(const lift_scalar_transfer::Move& move,const std::string& result) {
        auto bits=value("trunc i64 "+result+" to i32");
        if(move.sign_extend_width)bits=extend(bits,move.sign_extend_width,true);
        write(move.destination,std::move(bits));
    }

    std::string load_sse(const x86_operands::EffectiveAddress& source) {
        const auto address=effective_address(source);
        return value("call i64 @wr_llvm_sse_load32(ptr %memory, i32 "+address+")");
    }

    std::string store_sse(const x86_operands::EffectiveAddress& destination,unsigned source) {
        const auto address=effective_address(destination);
        const auto bits=value("extractelement <4 x i32> "+read_xmm(source)+", i32 0");
        return value("call i32 @wr_llvm_sse_store32(ptr %memory, i32 "+address+", i32 "+bits+")");
    }

    void write_xmm_dword(unsigned destination,const std::string& bits) {
        write_xmm(destination,value("insertelement <4 x i32> zeroinitializer, i32 "+bits+", i32 0"));
    }

    void write_loaded_xmm(unsigned destination,const std::string& result) {
        write_xmm_dword(destination,value("trunc i64 "+result+" to i32"));
    }

    bool move_sse_register(const lift_sse_direct::Operation& operation) {
        using namespace lift_sse_direct;
        if(const auto* move=std::get_if<MoveQwordIn>(&operation)) {
            const auto* source=std::get_if<unsigned>(&move->source);
            if(!source)return false;
            write_xmm(move->destination,value("shufflevector <4 x i32> "+read_xmm(*source)+
                ", <4 x i32> zeroinitializer, <4 x i32> <i32 0, i32 1, i32 4, i32 5>"));
            return true;
        }
        if(const auto* move=std::get_if<MoveDwordIn>(&operation)) {
            const auto* source=std::get_if<Register>(&move->source);
            if(!source || source->width!=32 || source->shift)return false;
            write_xmm_dword(move->destination,read(*source));
            return true;
        }
        if(const auto* move=std::get_if<MoveDwordOut>(&operation)) {
            const auto* destination=std::get_if<Register>(&move->destination);
            if(!destination || destination->width!=32 || destination->shift)return false;
            return write(*destination,value("extractelement <4 x i32> "+read_xmm(move->source)+", i32 0"));
        }
        return false;
    }

    bool move_xmm(const lift_sse_move::Operation& operation) {
        using lift_sse_move::Kind;
        const auto* move=std::get_if<lift_sse_move::RegisterMove>(&operation.operands);
        if(!move)return false;
        const auto source=read_xmm(move->source);
        if(operation.kind==Kind::scalar_single || operation.kind==Kind::scalar_double) {
            const auto lanes=operation.kind==Kind::scalar_single?"<i32 4, i32 1, i32 2, i32 3>"
                                                               :"<i32 4, i32 5, i32 2, i32 3>";
            write_xmm(move->destination,
                value("shufflevector <4 x i32> "+read_xmm(move->destination)+", <4 x i32> "+source+
                      ", <4 x i32> "+lanes));
        } else {
            write_xmm(move->destination,source);
        }
        return true;
    }

    bool shuffle_singles(const lift_sse_arithmetic::ShuffleSingles& operation) {
        const auto* source=std::get_if<unsigned>(&operation.operands.source);
        if(!source)return false;

        const auto destination=operation.operands.destination;
        const auto left=read_xmm(destination);
        const auto right=read_xmm(*source);
        const auto control=operation.control;
        const auto lane=[control](unsigned shift,unsigned base) {
            return std::to_string(base+((control>>shift)&3u));
        };
        write_xmm(destination,value("shufflevector <4 x i32> "+left+", <4 x i32> "+right+
            ", <4 x i32> <i32 "+lane(0,0)+", i32 "+lane(2,0)+", i32 "+lane(4,4)+", i32 "+lane(6,4)+">"));
        return true;
    }

    bool unpack_singles(const lift_sse_arithmetic::UnpackSingles& operation) {
        const auto* source=std::get_if<unsigned>(&operation.operands.source);
        if(!source)return false;

        const auto destination=operation.operands.destination;
        const auto left=read_xmm(destination);
        const auto right=read_xmm(*source);
        const auto lanes=operation.high?"<i32 2, i32 6, i32 3, i32 7>":"<i32 0, i32 4, i32 1, i32 5>";
        write_xmm(destination,value("shufflevector <4 x i32> "+left+", <4 x i32> "+right+
            ", <4 x i32> "+lanes));
        return true;
    }

    bool packed_integer(const lift_sse_arithmetic::PackedInteger& operation) {
        const auto* source=std::get_if<unsigned>(&operation.operands.source);
        if(!source)return false;

        using lift_sse_arithmetic::IntegerKind;
        std::string_view opcode;
        unsigned lane_width=32;
        switch(operation.kind) {
        case IntegerKind::bit_xor: opcode="xor"; break;
        case IntegerKind::bit_and:
        case IntegerKind::bit_and_not: opcode="and"; break;
        case IntegerKind::bit_or: opcode="or"; break;
        case IntegerKind::add_bytes: opcode="add"; lane_width=8; break;
        case IntegerKind::add_words: opcode="add"; lane_width=16; break;
        case IntegerKind::add_dwords: opcode="add"; break;
        case IntegerKind::add_qwords: opcode="add"; lane_width=64; break;
        case IntegerKind::subtract_bytes: opcode="sub"; lane_width=8; break;
        case IntegerKind::subtract_words: opcode="sub"; lane_width=16; break;
        case IntegerKind::subtract_dwords: opcode="sub"; break;
        case IntegerKind::subtract_qwords: opcode="sub"; lane_width=64; break;
        case IntegerKind::multiply_words: opcode="mul"; lane_width=16; break;
        case IntegerKind::multiply_add_words: return false;
        }

        const auto destination=operation.operands.destination;
        auto left=read_xmm(destination);
        auto right=read_xmm(*source);
        if(operation.kind==IntegerKind::bit_and_not)
            left=value("xor <4 x i32> "+left+", <i32 -1, i32 -1, i32 -1, i32 -1>");

        const auto lanes="<"+std::to_string(128/lane_width)+" x i"+std::to_string(lane_width)+">";
        if(lane_width!=32) {
            left=value("bitcast <4 x i32> "+left+" to "+lanes);
            right=value("bitcast <4 x i32> "+right+" to "+lanes);
        }
        auto result=value(std::string(opcode)+" "+lanes+" "+left+", "+right);
        if(lane_width!=32)result=value("bitcast "+lanes+" "+result+" to <4 x i32>");
        write_xmm(destination,std::move(result));
        return true;
    }

    struct Product {
        std::string wide,low;
    };

    Product multiply_with_flags(const std::string& left,const std::string& right,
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

    template<class ReadOperand>
    bool truncated_multiply(const lift_scalar_integer::TruncatedMultiply& multiply,
                            const ReadOperand& read_operand) {
        const auto left=read_operand(multiply.left);
        const auto right=read_operand(multiply.right);
        if(left.empty() || right.empty() ||
           (multiply.width!=16 && multiply.width!=32))return false;
        auto product=multiply_with_flags(left,right,multiply.width,true);
        return write(multiply.destination,std::move(product.low));
    }

    bool scalar_integer(const lift_scalar_integer::Operation& operation) {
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

    bool instruction(const lift_instruction::LoweredInstruction& operation) {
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

    template<class ReadOperand,class Store=std::nullptr_t>
    bool scalar_alu(const lift_scalar_alu::AluInstruction& alu,const ReadOperand& read_operand,
                    const Store& store_before_flags=nullptr,bool share_bits=false) {
        using lift_scalar_alu::Flags;
        constexpr bool deferred_store=!std::is_same_v<Store,std::nullptr_t>;
        if(alu.atomic || !alu.left || alu.flags!=(deferred_store?Flags::after_store:Flags::update))
            return false;
        const auto width=alu.width;
        if(width!=8 && width!=16 && width!=32)return false;
        const auto kind=alu.operation;
        const bool negate=kind==Operation::negate;
        const bool preserve_carry=kind==Operation::increment || kind==Operation::decrement;
        const bool uses_carry=kind==Operation::adc || kind==Operation::sbb;
        if(!negate && !preserve_carry && !alu.right)return false;
        auto a=negate?"0":read_operand(*alu.left);
        auto b=preserve_carry?"1":read_operand(negate?*alu.left:*alu.right);
        if(a.empty() || b.empty())return false;
        a=extend(a,width,false);
        b=extend(b,width,false);

        const bool subtract=negate || kind==Operation::sub || kind==Operation::compare ||
            kind==Operation::sbb || kind==Operation::decrement;
        const bool arithmetic=subtract || kind==Operation::add || kind==Operation::adc ||
            kind==Operation::increment;
        std::string_view opcode;
        switch(kind) {
        case Operation::add: case Operation::adc: case Operation::increment:
            opcode="add"; break;
        case Operation::sub: case Operation::compare: case Operation::negate:
        case Operation::sbb: case Operation::decrement:
            opcode="sub"; break;
        case Operation::bit_and: case Operation::test: opcode="and"; break;
        case Operation::bit_or: opcode="or"; break;
        case Operation::bit_xor: opcode="xor"; break;
        default: return false;
        }

        const auto partial=extend(binary(opcode,a,b),width,false);
        auto result=partial;
        std::string carry;
        if(arithmetic && !preserve_carry) {
            auto carry_bit=value("icmp ult i32 "+(subtract?a:partial)+", "+(subtract?b:a));
            if(uses_carry) {
                const auto carry_in=binary("and",read_flags(),std::to_string(CF));
                result=extend(binary(opcode,partial,carry_in),width,false);
                const auto extra=value("icmp ult i32 "+(subtract?partial:result)+", "+
                                       (subtract?carry_in:partial));
                carry_bit=value("or i1 "+carry_bit+", "+extra);
            }
            carry=value("zext i1 "+carry_bit+" to i32");
        }
        if constexpr(deferred_store)store_before_flags(result);
        write_flags(result,a,b,width,arithmetic,subtract,carry,share_bits);
        if constexpr(deferred_store)return true;
        return !alu.destination || write(*alu.destination,result);
    }

    // A failed lowering must leave the already emitted prefix intact.
    bool append_register_instruction(const lift_instruction::LoweredInstruction& lowered) {
        Run candidate;
        static_cast<RunState&>(candidate)=*this;
        if(!candidate.instruction(lowered))return false;
        ir<<candidate.ir.view();
        static_cast<RunState&>(*this)=std::move(candidate);
        return true;
    }

    std::optional<std::string> predicate(const Instruction& compare,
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

    void finish(std::string_view label_suffix={},std::string_view result="void") {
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
};

constexpr std::array register_parameters{
    PointerParameter{.slot=PointerSlot::regs,.alignment=4,.noalias=true,.nonnull=true},
    PointerParameter{.slot=PointerSlot::flags,.alignment=4,.noalias=true,.nonnull=true},
    PointerParameter{.slot=PointerSlot::defined,.alignment=4,.noalias=true},
};
constexpr std::array memory_move_parameters{
    PointerParameter{.slot=PointerSlot::regs,.alignment=4,.nonnull=true},
    PointerParameter{.slot=PointerSlot::memory,.nonnull=true},
};
constexpr std::array memory_run_parameters{
    memory_move_parameters[0],memory_move_parameters[1],
    PointerParameter{.slot=PointerSlot::flags,.alignment=4,.nonnull=true},
    PointerParameter{.slot=PointerSlot::defined,.alignment=4},
};

std::optional<lift_scalar_transfer::Move> flat_memory_move(const Instruction& instruction) {
    const auto mnemonic=instruction.decoded.mnemonic;
    if(instruction.flow!=Flow::normal || (mnemonic!=ZYDIS_MNEMONIC_MOV &&
       mnemonic!=ZYDIS_MNEMONIC_MOVZX && mnemonic!=ZYDIS_MNEMONIC_MOVSX))
        return std::nullopt;
    const auto transfer=lift_instruction::lower(instruction,false).scalar_transfer;
    const auto* move=transfer?std::get_if<lift_scalar_transfer::Move>(&*transfer):nullptr;
    if(!move)return std::nullopt;
    const auto* src=std::get_if<lift_operands::MemoryOperand>(&move->source);
    const auto* dst=std::get_if<lift_operands::MemoryOperand>(&move->destination);
    if(bool(src)==bool(dst))return std::nullopt;
    const auto& memory=src?*src:*dst;
    if((memory.width!=8 && memory.width!=16 && memory.width!=32) ||
       memory.address.segment!=x86_operands::SegmentOverride::none)
        return std::nullopt;
    return *move;
}

bool supported_flat_alu_operand(const lift_operands::MemoryOperand& operand,unsigned width) {
    return operand.address.segment==x86_operands::SegmentOverride::none &&
        operand.width==width && (width==8 || width==16 || width==32);
}

const lift_operands::MemoryOperand* flat_alu_store(const lift_scalar_alu::AluInstruction& alu) {
    using lift_operands::MemoryOperand;
    if(alu.atomic || alu.flags!=lift_scalar_alu::Flags::after_store || !alu.left || !alu.destination ||
       !std::holds_alternative<MemoryOperand>(*alu.left) ||
       (alu.right && std::holds_alternative<MemoryOperand>(*alu.right)))return nullptr;
    const auto* destination=std::get_if<MemoryOperand>(&*alu.destination);
    return destination && supported_flat_alu_operand(*destination,alu.width)?destination:nullptr;
}

const lift_operands::MemoryOperand* flat_alu_load(const lift_scalar_alu::AluInstruction& alu) {
    using lift_operands::MemoryOperand;
    if(alu.atomic || !alu.left || !alu.right || alu.flags!=lift_scalar_alu::Flags::update ||
       (alu.destination && !std::holds_alternative<Register>(*alu.destination)))
        return nullptr;
    const auto* left=std::get_if<MemoryOperand>(&*alu.left);
    const auto* right=std::get_if<MemoryOperand>(&*alu.right);
    if(bool(left)==bool(right))return nullptr;
    const auto* source=left?left:right;
    return supported_flat_alu_operand(*source,alu.width)?source:nullptr;
}

const lift_operands::MemoryOperand* flat_multiply_load(const lift_scalar_integer::TruncatedMultiply& multiply) {
    using lift_operands::MemoryOperand;
    if((multiply.width!=16 && multiply.width!=32) || !std::holds_alternative<Register>(multiply.destination))
        return nullptr;
    const auto* left=std::get_if<MemoryOperand>(&multiply.left);
    const auto* right=std::get_if<MemoryOperand>(&multiply.right);
    if(bool(left)==bool(right))return nullptr;
    const auto* source=left?left:right;
    return supported_flat_alu_operand(*source,multiply.width)?source:nullptr;
}

std::optional<lift_sse_move::Operation> flat_sse_memory(const Instruction& instruction,bool allow_packed) {
    using lift_sse_move::Kind;
    if(instruction.flow!=Flow::normal)return std::nullopt;
    const auto move=lift_sse_move::lower(instruction);
    if(!move || (move->kind!=Kind::scalar_single &&
                 !(allow_packed && (move->kind==Kind::packed_aligned || move->kind==Kind::packed))))
        return std::nullopt;
    const auto* load=std::get_if<lift_sse_move::MemoryLoad>(&move->operands);
    const auto* store=std::get_if<lift_sse_move::MemoryStore>(&move->operands);
    if(load && load->source.segment==x86_operands::SegmentOverride::none)return move;
    if(store && store->destination.segment==x86_operands::SegmentOverride::none)return move;
    return std::nullopt;
}

bool supports_packed_memory_run(ZydisMnemonic mnemonic) {
    return mnemonic==ZYDIS_MNEMONIC_MOVAPS || mnemonic==ZYDIS_MNEMONIC_MOVUPS ||
           mnemonic==ZYDIS_MNEMONIC_MOVDQA || mnemonic==ZYDIS_MNEMONIC_MOVDQU;
}

void emit_memory_status(Run& run,const std::string& failed,std::size_t index,std::string_view phase={}) {
    const auto ordinal=index+1;
    if(!run.first_fault_ordinal)run.first_fault_ordinal=ordinal;
    else if(run.first_fault_ordinal!=ordinal)run.multiple_fault_ordinals=true;
    const auto number=std::to_string(ordinal);
    const auto label=number+std::string(phase);
    run.ir<<"  br i1 "<<failed<<", label %fault."<<label<<", label %access."<<label
          <<"\nfault."<<label<<":\n";
    run.finish(".memory."+label,"i32 "+number);
    run.ir<<"access."<<label<<":\n";
}

enum class StackAccess { load, store };

std::optional<StackAccess> emit_stack_access(Run& run,const lift_scalar_transfer::Transfer& transfer,
                                            std::size_t index) {
    using lift_scalar_transfer::Pop;
    using lift_scalar_transfer::PopTarget;
    using lift_scalar_transfer::Push;
    constexpr Register esp{ESP,32,0};
    if(const auto* push=std::get_if<Push>(&transfer)) {
        // Read the original ESP for PUSH ESP and compute the new one separately.
        const auto bits=run.read(push->source);
        if(bits.empty())return std::nullopt;
        const auto next=run.binary("sub",run.read(esp),std::to_string(push->width/8));
        const auto status=run.value("call i32 @wr_llvm_stack_store(ptr %memory, i32 "+next+
                                    ", i32 "+bits+", i32 "+std::to_string(push->width)+")");
        emit_memory_status(run,run.value("icmp ne i32 "+status+", 0"),index);
        run.write(esp,next);
        return StackAccess::store;
    }
    const auto* pop=std::get_if<Pop>(&transfer);
    if(!pop || pop->target!=PopTarget::reg || !std::holds_alternative<Register>(pop->destination) ||
       (pop->width!=16 && pop->width!=32))return std::nullopt;
    const auto sp=run.read(esp);
    const auto result=run.value("call i64 @wr_llvm_stack_load(ptr %memory, i32 "+sp+
                                ", i32 "+std::to_string(pop->width)+")");
    emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),index);
    // POP SP merges the loaded low word into the already incremented ESP.
    run.write(esp,run.binary("add",sp,std::to_string(pop->width/8)));
    run.write(pop->destination,run.value("trunc i64 "+result+" to i32"));
    return StackAccess::load;
}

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

std::optional<MemoryMoveEmission> emit_memory_move(std::string_view symbol,const Instruction& instruction) {
    const auto move=flat_memory_move(instruction);
    Run run;
    if(!move) {
        const auto sse=flat_sse_memory(instruction,true);
        if(!sse)return std::nullopt;
        const bool unaligned=sse->kind==lift_sse_move::Kind::packed;
        if(unaligned || sse->kind==lift_sse_move::Kind::packed_aligned) {
            const auto* load=std::get_if<lift_sse_move::MemoryLoad>(&sse->operands);
            const auto* store=std::get_if<lift_sse_move::MemoryStore>(&sse->operands);
            const auto address=run.effective_address(load?load->source:store->destination);
            const auto xmm=run.xmm_address(load?load->destination:store->source);
            run.uses_xmm=true;
            const auto bridge=lift_sse_move::packed_memory_bridge(sse->kind,load!=nullptr);
            const auto status=run.value("call i32 @"+std::string(bridge)+"(ptr %memory, i32 "+address+", ptr "+xmm+")");
            run.ir<<"  ret i32 "<<status<<'\n';
            return MemoryMoveEmission{std::move(run).function(ReturnType::i32,symbol,memory_move_parameters),
                                      false,true,unaligned};
        }
        if(const auto* load=std::get_if<lift_sse_move::MemoryLoad>(&sse->operands)) {
            const auto result=run.load_sse(load->source);
            const auto failed=run.value("icmp uge i64 "+result+", 4294967296");
            run.ir<<"  br i1 "<<failed<<", label %fault, label %loaded\nfault:\n  ret i32 1\nloaded:\n";
            run.write_loaded_xmm(load->destination,result);
            run.finish({},"i32 0");
        } else {
            const auto& store=std::get<lift_sse_move::MemoryStore>(sse->operands);
            const auto status=run.store_sse(store.destination,store.source);
            run.ir<<"  ret i32 "<<status<<'\n';
        }
        return MemoryMoveEmission{std::move(run).function(ReturnType::i32,symbol,memory_move_parameters),false};
    }
    const auto* src=std::get_if<lift_operands::MemoryOperand>(&move->source);
    const auto& memory=src?*src:std::get<lift_operands::MemoryOperand>(move->destination);

    const bool narrow=memory.width!=32;
    if(src) {
        const auto result=run.load_memory(*src);
        const auto failed=run.value("icmp uge i64 "+result+", 4294967296");
        run.ir<<"  br i1 "<<failed<<", label %fault, label %loaded\nfault:\n  ret i32 1\nloaded:\n";
        run.write_loaded(*move,result);
        run.finish({},"i32 0");
    } else {
        const auto address=run.effective_address(memory.address);
        const auto bits=run.read(move->source);
        if(bits.empty())return std::nullopt;
        const auto status=run.store_memory(address,memory.width,bits);
        run.ir<<"  ret i32 "<<status<<'\n';
    }
    return MemoryMoveEmission{std::move(run).function(ReturnType::i32,symbol,memory_move_parameters),narrow};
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

std::string_view render_standalone_call() noexcept {
    // The C++ case owns EIP and retirement. Only a successful push changes ESP.
    return R"llvm(define i32 @wr_llvm_standalone_call(ptr nonnull align 4 %esp, ptr nonnull %memory, i32 %return_pc) nounwind {
entry:
  %old_sp = load i32, ptr %esp, align 4
  %new_sp = sub i32 %old_sp, 4
  %status = call i32 @wr_llvm_stack_store(ptr %memory, i32 %new_sp, i32 %return_pc, i32 32)
  %failed = icmp ne i32 %status, 0
  br i1 %failed, label %fault, label %retire
fault:
  ret i32 1
retire:
  store i32 %new_sp, ptr %esp, align 4
  ret i32 0
}
)llvm";
}

std::optional<MemoryRunEmission> emit_memory_run(std::string_view symbol,
                                                std::span<const Instruction* const> instructions,
                                                std::size_t fallthrough_at,bool allow_packed,
                                                bool allow_standalone_alu_read) {
    Run run;
    std::size_t count=0,memory_count=0,scalar_memory_alu_count=0,scalar_memory_alu_writes=0,stack_count=0;
    std::size_t packed_sse_count=0,unaligned_sse_count=0;
    bool uses_narrow_alu_load=false,fallthrough_uses_address=false;
    std::string next_eip,packed_value;
    auto exit=MemoryRunExit::sequential;
    for(const auto* instruction:instructions) {
        // A packed run must stay within the entry's own block.
        if(count==fallthrough_at && packed_sse_count)break;
        const bool carries_stack_pointer=count==fallthrough_at && run.changed[ESP];
        if(count==fallthrough_at)
            fallthrough_uses_address=instruction->decoded.mnemonic!=ZYDIS_MNEMONIC_LEA &&
                                     run.carries_memory_address(*instruction);
        if(instruction->flow==Flow::call) {
            const auto& decoded=instruction->decoded;
            if(!instruction->target || decoded.operand_width!=32 ||
               decoded.opcode_map!=ZYDIS_OPCODE_MAP_DEFAULT || decoded.opcode!=0xe8)break;
            if(!count) {
                // The caller uses the shared body and supplies this call's return PC.
                MemoryRunEmission shared;
                shared.instruction_count=shared.memory_count=shared.stack_count=1;
                shared.exit=MemoryRunExit::direct_call;
                shared.single_fault_ordinal=1;
                return shared;
            }
            constexpr Register esp{ESP,32,0};
            const auto next_sp=run.binary("sub",run.read(esp),"4");
            const auto status=run.value("call i32 @wr_llvm_stack_store(ptr %memory, i32 "+next_sp+
                                        ", i32 "+std::to_string(instruction->next())+", i32 32)");
            emit_memory_status(run,run.value("icmp ne i32 "+status+", 0"),count++);
            run.write(esp,next_sp);
            ++memory_count;
            ++stack_count;
            exit=MemoryRunExit::direct_call;
            break;
        }
        if(instruction->flow==Flow::ret) {
            // An existing memory prefix can retire together with a checked
            // near return. Entering the return alone uses its ordinary case.
            const auto& decoded=instruction->decoded;
            if(!memory_count || (count<2 && !stack_count) || decoded.operand_width!=32 ||
               decoded.opcode_map!=ZYDIS_OPCODE_MAP_DEFAULT || (decoded.opcode!=0xc2 && decoded.opcode!=0xc3))
                break;
            const auto transfer=lift_control_transfer::lower(*instruction);
            const auto adjust=std::get<lift_control_transfer::Return>(transfer).stack_adjustment.value_or(0);
            constexpr Register esp{ESP,32,0};
            const auto sp=run.read(esp);
            const auto result=run.value("call i64 @wr_llvm_stack_load(ptr %memory, i32 "+sp+", i32 32)");
            emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),count++);
            exit=MemoryRunExit::near_return;
            next_eip=run.value("trunc i64 "+result+" to i32");
            run.write(esp,run.binary("add",sp,std::to_string(4u+adjust)));
            ++memory_count;
            ++stack_count;
            break;
        }
        if(instruction->flow==Flow::conditional) {
            // A checked read and its branch already form a two-instruction
            // group. The branch does not change the prefix flags or their mask.
            if(!memory_count || !instruction->target)break;
            const auto condition=lift_instruction::lower(*instruction,false).branch;
            if(!condition)break;
            const auto test=terminal_branch_test(*condition);
            if(!test)break;
            const auto taken=run.test_flags(*test);
            next_eip=run.value("select i1 "+taken+", i32 "+std::to_string(*instruction->target)+
                               ", i32 "+std::to_string(instruction->next()));
            exit=MemoryRunExit::conditional;
            ++count;
            break;
        }
        if(instruction->flow==Flow::jump) {
            const auto& decoded=instruction->decoded;
            if(!memory_count || !instruction->target || decoded.operand_width!=32 ||
               decoded.mnemonic!=ZYDIS_MNEMONIC_JMP || decoded.opcode_map!=ZYDIS_OPCODE_MAP_DEFAULT ||
               (decoded.opcode!=0xe9 && decoded.opcode!=0xeb))break;
            // The generated C++ tail publishes the constant guest target only
            // after the checked LLVM prefix completes successfully.
            exit=MemoryRunExit::direct_jump;
            ++count;
            break;
        }
        if(instruction->flow!=Flow::normal)break;
        const bool packed_fit=allow_packed && count<fallthrough_at &&
                              supports_packed_memory_run(instruction->decoded.mnemonic);
        if(const auto sse=flat_sse_memory(*instruction,packed_fit)) {
            if(sse->kind!=lift_sse_move::Kind::scalar_single) {
                const auto* load=std::get_if<lift_sse_move::MemoryLoad>(&sse->operands);
                const auto* store=std::get_if<lift_sse_move::MemoryStore>(&sse->operands);
                const auto address=run.effective_address(load?load->source:store->destination);
                // The bridge sees a local vector. A failed load cannot modify the
                // architectural destination or overwrite a cached prefix value.
                if(packed_value.empty())packed_value=run.value("alloca <4 x i32>, align 16");
                if(store) {
                    const auto& value=run.read_xmm(store->source);
                    run.ir<<"  store <4 x i32> "<<value<<", ptr "<<packed_value<<", align 16\n";
                }
                const auto bridge=lift_sse_move::packed_memory_bridge(sse->kind,load!=nullptr);
                const auto status=run.value("call i32 @"+std::string(bridge)+
                    "(ptr %memory, i32 "+address+", ptr "+packed_value+")");
                emit_memory_status(run,run.value("icmp ne i32 "+status+", 0"),count++);
                ++memory_count;
                ++packed_sse_count;
                unaligned_sse_count+=sse->kind==lift_sse_move::Kind::packed;
                // A successful store may advance the executable epoch.
                if(store)break;
                run.write_xmm(load->destination,run.value("load <4 x i32>, ptr "+packed_value+", align 16"));
                continue;
            }
            ++memory_count;
            if(const auto* load=std::get_if<lift_sse_move::MemoryLoad>(&sse->operands)) {
                const auto result=run.load_sse(load->source);
                emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),count++);
                run.write_loaded_xmm(load->destination,result);
                continue;
            }
            const auto& store=std::get<lift_sse_move::MemoryStore>(sse->operands);
            const auto status=run.store_sse(store.destination,store.source);
            emit_memory_status(run,run.value("icmp ne i32 "+status+", 0"),count++);
            break;
        }
        const auto move=flat_memory_move(*instruction);
        if(!move) {
            const auto lowered=lift_instruction::lower(*instruction,false);
            if(lowered.needs_full_cpu)break;
            if(lowered.scalar_transfer) {
                if(const auto stack=emit_stack_access(run,*lowered.scalar_transfer,count)) {
                    // A supported register POP reads its implicit address from ESP.
                    // Test the prefix state before POP writes ESP itself.
                    if(*stack==StackAccess::load && carries_stack_pointer)
                        fallthrough_uses_address=true;
                    ++count;
                    ++memory_count;
                    ++stack_count;
                    // PUSH may have changed the executable epoch like any store.
                    if(*stack==StackAccess::store)break;
                    continue;
                }
            }
            if(const auto* alu=lowered.scalar_alu?&*lowered.scalar_alu:nullptr) {
                if(const auto* destination=flat_alu_store(*alu)) {
                    const auto address=run.effective_address(destination->address);
                    const auto result=run.load_memory(address,destination->width);
                    emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),count,".read");
                    const auto bits=run.value("trunc i64 "+result+" to i32");
                    const auto read=[&](const auto& operand) {
                        return std::holds_alternative<lift_operands::MemoryOperand>(operand)?bits:run.read(operand);
                    };
                    const auto store=[&](const std::string& value) {
                        const auto status=run.store_memory(address,destination->width,value);
                        emit_memory_status(run,run.value("icmp ne i32 "+status+", 0"),count);
                    };
                    if(!run.scalar_alu(*alu,read,store))return std::nullopt;
                    ++count;
                    ++memory_count;
                    ++scalar_memory_alu_count;
                    ++scalar_memory_alu_writes;
                    uses_narrow_alu_load|=destination->width!=32;
                    // A successful write can change code. End before the next guard.
                    break;
                }
                if(const auto* source=flat_alu_load(*alu)) {
                    const auto result=run.load_memory(*source);
                    emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),count++);
                    const auto bits=run.value("trunc i64 "+result+" to i32");
                    if(!run.scalar_alu(*alu,[&](const auto& operand) {
                        return std::holds_alternative<lift_operands::MemoryOperand>(operand)?bits:run.read(operand);
                    }))return std::nullopt;
                    ++memory_count;
                    ++scalar_memory_alu_count;
                    uses_narrow_alu_load|=source->width!=32;
                    continue;
                }
            }
            if(lowered.scalar_integer && !(instruction->decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)) {
                const auto* multiply=std::get_if<lift_scalar_integer::TruncatedMultiply>(&lowered.scalar_integer->operation);
                if(multiply) {
                    if(const auto* source=flat_multiply_load(*multiply)) {
                        const auto result=run.load_memory(*source);
                        emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),count++);
                        const auto bits=run.value("trunc i64 "+result+" to i32");
                        if(!run.truncated_multiply(*multiply,[&](const auto& operand) {
                            return std::holds_alternative<lift_operands::MemoryOperand>(operand)?bits:run.read(operand);
                        }))return std::nullopt;
                        ++memory_count;
                        ++scalar_memory_alu_count;
                        uses_narrow_alu_load|=source->width!=32;
                        continue;
                    }
                }
            }
            if(lowered.may_fault || !run.append_register_instruction(lowered))break;
            ++count;
            continue;
        }
        ++memory_count;
        if(const auto* src=std::get_if<lift_operands::MemoryOperand>(&move->source)) {
            const auto result=run.load_memory(*src);
            emit_memory_status(run,run.value("icmp uge i64 "+result+", 4294967296"),count++);
            run.write_loaded(*move,result);
        } else {
            const auto& dst=std::get<lift_operands::MemoryOperand>(move->destination);
            const auto address=run.effective_address(dst.address);
            const auto bits=run.read(move->source);
            if(bits.empty())break;
            const auto status=run.store_memory(address,dst.width,bits);
            emit_memory_status(run,run.value("icmp ne i32 "+status+", 0"),count++);
            // Stop before another guest instruction can use stale executable bytes.
            // A store may have modified code and advanced the executable epoch.
            break;
        }
    }
    const bool standalone_alu=scalar_memory_alu_writes || (allow_standalone_alu_read && scalar_memory_alu_count);
    if(!memory_count || (count<2 && !stack_count && !standalone_alu))return std::nullopt;
    std::optional<PointerParameter> eip_parameter;
    if(exit==MemoryRunExit::near_return || exit==MemoryRunExit::conditional) {
        eip_parameter=PointerParameter{.slot=PointerSlot::next_eip,.alignment=4,.nonnull=true};
        run.ir<<"  store i32 "<<next_eip<<", ptr %next_eip, align 4\n";
    }
    run.finish({},"i32 0");
    std::optional<std::size_t> single_fault_ordinal;
    if(run.first_fault_ordinal && !run.multiple_fault_ordinals)
        single_fault_ordinal=run.first_fault_ordinal;
    return MemoryRunEmission{std::move(run).function(ReturnType::i32,symbol,memory_run_parameters,
                                                     false,eip_parameter),
                             count,memory_count,scalar_memory_alu_count,scalar_memory_alu_writes,
                             stack_count,uses_narrow_alu_load,fallthrough_uses_address,exit,
                             single_fault_ordinal,packed_sse_count,unaligned_sse_count};
}

namespace {
std::string render_flag_bits_helper(FlagBitsHelper helper) {
    Run run;
    const auto result=run.flag_bits("%result","%left","%right",helper.width,helper.compare,helper.compare,
                                    helper.compare?"%carry":"");
    std::ostringstream body;
    body<<"define internal i32 @"<<flag_bits_helper_name(helper)<<"(i32 %result"
        <<(helper.compare?", i32 %left, i32 %right, i32 %carry":"")
        <<") nounwind alwaysinline memory(none) {\nentry:\n"<<run.ir.view()<<"  ret i32 "<<result<<"\n}\n";
    return std::move(body).str();
}

std::map<FlagBitsHelper,std::string> choose_flag_bits_helpers(std::span<const Definition> definitions,
                                                             bool exact_aliases) {
    std::map<FlagBitsHelper,std::string> helpers;
    if(std::ranges::none_of(definitions,[](const Definition& def){return def.shared_flags.has_value();}))
        return helpers;

    std::set<std::pair<Signature,std::string_view>> unique_bodies;
    std::map<FlagBitsHelper,std::size_t> savings;
    for(const auto& def:definitions) {
        if(exact_aliases && !unique_bodies.emplace(def.signature,std::string_view(def.body)).second)continue;
        if(def.shared_flags && def.shared_flags->body.size()<def.body.size())
            savings[def.shared_flags->helper]+=def.body.size()-def.shared_flags->body.size();
    }
    for(const auto& [helper,saved]:savings) {
        auto body=render_flag_bits_helper(helper);
        if(saved>body.size())helpers.emplace(helper,std::move(body));
    }
    return helpers;
}
} // namespace

std::string render_module(std::span<const Definition> definitions,bool exact_aliases,
                          std::size_t& alias_count) {
    static constexpr std::array names={"regs","memory","flags","defined","next_eip","xmm"};
    // The keys borrow bodies from this module's immutable definitions.
    std::map<std::pair<Signature,std::string_view>,std::string_view> canonical;
    const auto helpers=choose_flag_bits_helpers(definitions,exact_aliases);
    std::ostringstream out;
    for(const auto& definition:definitions) {
        const auto& signature=definition.signature;
        const auto type=signature.result==ReturnType::none?"void":"i32";
        const auto parameters=std::span(signature.parameters).first(signature.parameter_count);
        if(exact_aliases) {
            const auto key=std::pair{signature,std::string_view(definition.body)};
            const auto [it,inserted]=canonical.try_emplace(key,definition.symbol);
            if(!inserted) {
                out<<'@'<<definition.symbol<<" = alias "<<type<<" (";
                for(std::size_t n=0;n<parameters.size();++n)
                    out<<(n?", ptr":"ptr");
                out<<"), ptr @"<<it->second<<'\n';
                ++alias_count;
                continue;
            }
        }
        out<<"define "<<type<<" @"<<definition.symbol<<'(';
        for(std::size_t n=0;n<parameters.size();++n) {
            const auto& parameter=parameters[n];
            if(n)out<<", ";
            out<<"ptr";
            if(parameter.noalias)out<<" noalias";
            if(parameter.nonnull)out<<" nonnull";
            if(parameter.alignment)out<<" align "<<parameter.alignment;
            out<<" %"<<names.at(static_cast<std::size_t>(parameter.slot));
        }
        const auto& shared=definition.shared_flags;
        const bool compact=shared && helpers.contains(shared->helper) && shared->body.size()<definition.body.size();
        out<<") nounwind {\nentry:\n"<<(compact?shared->body:definition.body)<<"}\n";
    }
    for(const auto& [helper,body]:helpers)out<<body;
    if(out.view().find("call i32 @llvm.bswap.i32(")!=std::string_view::npos)
        out<<"declare i32 @llvm.bswap.i32(i32)\n";
    return std::move(out).str();
}

} // namespace wr::lift_llvm_registers
