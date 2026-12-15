#include "lift_llvm_registers.hpp"

#include "lift_instruction.hpp"
#include "win2win/runtime.hpp"

#include <sstream>

namespace wr::lift_llvm_registers {
namespace {

using lift_operands::ScalarOperand;
using lift_scalar_alu::Operation;
using x86_operands::Register;

struct Run {
    std::ostringstream ir;
    std::array<std::string,8> registers;
    std::array<bool,8> changed{};
    std::string flags;
    std::optional<bool> arithmetic_flags;
    unsigned next_value{};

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

    std::string read(const ScalarOperand& operand) {
        if(const auto* literal=std::get_if<std::uint32_t>(&operand))return std::to_string(*literal);
        const auto* reg=std::get_if<Register>(&operand);
        if(!reg || reg->width!=32)return {};
        auto& result=registers[reg->index];
        if(result.empty())result=value("load i32, ptr "+address(reg->index)+", align 4");
        return result;
    }

    bool write(const lift_operands::Destination& destination,std::string result) {
        const auto* reg=std::get_if<Register>(&destination);
        if(!reg || reg->width!=32)return false;
        registers[reg->index]=std::move(result);
        changed[reg->index]=true;
        return true;
    }

    void write_flags(const std::string& result,const std::string& left,const std::string& right,
                     bool arithmetic,bool subtract) {
        const auto zero=value("icmp eq i32 "+result+", 0");
        const auto zf=value("select i1 "+zero+", i32 64, i32 0");
        const auto sf=binary("lshr",binary("and",result,"2147483648"),"24");
        const auto byte=value("trunc i32 "+result+" to i8");
        const auto parity=value("call i8 @llvm.ctpop.i8(i8 "+byte+")");
        const auto parity_bit=value("and i8 "+parity+", 1");
        const auto even=value("icmp eq i8 "+parity_bit+", 0");
        const auto pf=value("select i1 "+even+", i32 4, i32 0");
        auto bits=binary("or",binary("or",zf,sf),pf);
        if(arithmetic) {
            const auto carry=value("icmp ult i32 "+(subtract?left:result)+", "+(subtract?right:left));
            const auto cf=value("zext i1 "+carry+" to i32");
            const auto changed_left=binary("xor",left,result);
            const auto changed_operand=binary("xor",subtract?left:right,subtract?right:result);
            const auto of=binary("lshr",binary("and",binary("and",changed_operand,changed_left),"2147483648"),"20");
            const auto af=binary("and",binary("xor",changed_left,right),"16");
            bits=binary("or",binary("or",binary("or",bits,cf),af),of);
        }
        if(flags.empty())flags=value("load i32, ptr %flags, align 4");
        constexpr auto logic_mask=STATUS_FLAGS&~AF;
        flags=binary("or",binary("and",flags,std::to_string(~(arithmetic?STATUS_FLAGS:logic_mask))),bits);
        arithmetic_flags=arithmetic;
    }

    bool instruction(const lift_instruction::LoweredInstruction& operation) {
        if(operation.scalar_transfer) {
            const auto* move=std::get_if<lift_scalar_transfer::Move>(&*operation.scalar_transfer);
            if(!move || move->sign_extend_width)return false;
            const auto from=read(move->source);
            return !from.empty() && write(move->destination,from);
        }
        const auto& alu=operation.scalar_alu;
        if(!alu || alu->atomic || alu->width!=32 || !alu->left || !alu->right ||
           alu->flags!=lift_scalar_alu::Flags::update)return false;
        const auto a=read(*alu->left);
        const auto b=read(*alu->right);
        if(a.empty() || b.empty())return false;

        const auto kind=alu->operation;
        const bool subtract=kind==Operation::sub || kind==Operation::compare;
        const bool arithmetic=kind==Operation::add || subtract;
        std::string_view opcode;
        switch(kind) {
        case Operation::add: opcode="add"; break;
        case Operation::sub: case Operation::compare: opcode="sub"; break;
        case Operation::bit_and: case Operation::test: opcode="and"; break;
        case Operation::bit_or: opcode="or"; break;
        case Operation::bit_xor: opcode="xor"; break;
        default: return false;
        }

        const auto result=binary(opcode,a,b);
        write_flags(result,a,b,arithmetic,subtract);
        return !alu->destination || write(*alu->destination,result);
    }

    void finish() {
        for(unsigned reg=0;reg<registers.size();++reg) {
            if(!changed[reg])continue;
            const auto ptr=address(reg);
            ir<<"  store i32 "<<registers[reg]<<", ptr "<<ptr<<", align 4\n";
        }
        if(arithmetic_flags) {
            ir<<"  store i32 "<<flags<<", ptr %flags, align 4\n";
            const auto tracking=value("icmp ne ptr %defined, null");
            ir<<"  br i1 "<<tracking<<", label %track, label %done\ntrack:\n";
            const auto before=value("load i32, ptr %defined, align 4");
            const auto remaining=*arithmetic_flags?before:binary("and",before,std::to_string(~AF));
            const auto new_flags=binary("or",remaining,std::to_string(*arithmetic_flags?STATUS_FLAGS:STATUS_FLAGS&~AF));
            ir<<"  store i32 "<<new_flags<<", ptr %defined, align 4\n"
              <<"  br label %done\ndone:\n";
        }
        ir<<"  ret void\n}\n";
    }
};

} // namespace

std::optional<std::string> emit(std::string_view symbol,std::span<const Instruction* const> instructions) {
    Run run;
    run.ir<<"define void @"<<symbol
          <<"(ptr noalias nonnull align 4 %regs, ptr noalias nonnull align 4 %flags, "
            "ptr noalias align 4 %defined) nounwind {\nentry:\n";
    for(const auto* instruction:instructions) {
        const auto lowered=lift_instruction::lower(*instruction,false);
        if(!run.instruction(lowered))return std::nullopt;
    }
    run.finish();
    return std::move(run.ir).str();
}

} // namespace wr::lift_llvm_registers
