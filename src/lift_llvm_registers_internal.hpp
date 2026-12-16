#pragma once

#include "lift_llvm_registers.hpp"
#include "lift_instruction.hpp"
#include "win2win/runtime.hpp"

#include <sstream>
#include <type_traits>

namespace wr::lift_llvm_registers::detail {

using lift_operands::ScalarOperand;
using lift_scalar_alu::Operation;
using x86_operands::Register;

std::string flag_bits_helper_name(FlagBitsHelper helper);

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
                      bool xmm_noalias=false,std::optional<PointerParameter> before_xmm={}) &&;

    std::string value(std::string_view instruction);

    std::string binary(std::string_view op,const std::string& left,const std::string& right);

    std::string address(unsigned index);

    std::string xmm_address(unsigned index);

    const std::string& read_xmm(unsigned index);

    void write_xmm(unsigned index,std::string data);

    std::string read(const ScalarOperand& operand);

    std::string extend(const std::string& input,unsigned width,bool sign);

    bool write(const lift_operands::Destination& destination,std::string result);

    const std::string& read_flags();

    std::string test_flags(const TerminalBranchTest& test);

    std::string test_condition(lift_scalar_transfer::Condition condition);

    void define_flags(U32 known,U32 unknown=0);

    void define_variable_flags(const std::string& known,const std::string& cleared);

    std::string sign_zero_parity(const std::string& result,unsigned width);

    std::string flag_bits(const std::string& result,const std::string& left,const std::string& right,
                          unsigned width,bool arithmetic,bool subtract,const std::string& carry);

    void write_flags(const std::string& result,const std::string& left,const std::string& right,
                     unsigned width,bool arithmetic,bool subtract,const std::string& carry,bool share_bits);

    bool rotate(const lift_bit_operations::Shift& operation,const Register& reg,unsigned count);

    bool variable_shift(const lift_bit_operations::Shift& operation,const Register& reg);

    bool shift(const lift_bit_operations::Shift& operation);

    bool implicit(lift_scalar_misc::Implicit kind);

    bool carries_memory_address(const Instruction& instruction) const;

    std::string effective_address(const x86_operands::EffectiveAddress& address);

    std::string load_memory(const std::string& address,unsigned width);

    std::string load_memory(const lift_operands::MemoryOperand& source);

    std::string store_memory(const std::string& address,unsigned width,const std::string& bits);

    void write_loaded(const lift_scalar_transfer::Move& move,const std::string& result);

    std::string load_sse(const x86_operands::EffectiveAddress& source);

    std::string store_sse(const x86_operands::EffectiveAddress& destination,unsigned source);

    void write_xmm_dword(unsigned destination,const std::string& bits);

    void write_loaded_xmm(unsigned destination,const std::string& result);

    bool move_sse_register(const lift_sse_direct::Operation& operation);

    bool move_xmm(const lift_sse_move::Operation& operation);

    bool shuffle_singles(const lift_sse_arithmetic::ShuffleSingles& operation);

    bool unpack_singles(const lift_sse_arithmetic::UnpackSingles& operation);

    bool packed_integer(const lift_sse_arithmetic::PackedInteger& operation);

    struct Product {
        std::string wide,low;
    };

    Product multiply_with_flags(const std::string& left,const std::string& right,
                                unsigned width,bool signed_arithmetic);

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

    bool scalar_integer(const lift_scalar_integer::Operation& operation);

    bool instruction(const lift_instruction::LoweredInstruction& operation);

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
    bool append_register_instruction(const lift_instruction::LoweredInstruction& lowered);

    std::optional<std::string> predicate(const Instruction& compare,
                                         const lift_instruction::BranchCondition& branch);

    void finish(std::string_view label_suffix={},std::string_view result="void");
};


} // namespace wr::lift_llvm_registers::detail
