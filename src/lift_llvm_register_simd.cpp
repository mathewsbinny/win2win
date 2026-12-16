#include "lift_llvm_registers_internal.hpp"

namespace wr::lift_llvm_registers::detail {

std::string Run::xmm_address(unsigned index) {
    return value("getelementptr inbounds <4 x i32>, ptr %xmm, i32 "+std::to_string(index));
}

const std::string& Run::read_xmm(unsigned index) {
    uses_xmm=true;
    auto& reg=xmm_registers[index];
    if(reg.empty())reg=value("load <4 x i32>, ptr "+xmm_address(index)+", align 16");
    return reg;
}

void Run::write_xmm(unsigned index,std::string data) {
    uses_xmm=true;
    xmm_registers[index]=std::move(data);
    xmm_changed[index]=true;
}

std::string Run::load_sse(const x86_operands::EffectiveAddress& source) {
    const auto address=effective_address(source);
    return value("call i64 @wr_llvm_sse_load32(ptr %memory, i32 "+address+")");
}

std::string Run::store_sse(const x86_operands::EffectiveAddress& destination,unsigned source) {
    const auto address=effective_address(destination);
    const auto bits=value("extractelement <4 x i32> "+read_xmm(source)+", i32 0");
    return value("call i32 @wr_llvm_sse_store32(ptr %memory, i32 "+address+", i32 "+bits+")");
}

void Run::write_xmm_dword(unsigned destination,const std::string& bits) {
    write_xmm(destination,value("insertelement <4 x i32> zeroinitializer, i32 "+bits+", i32 0"));
}

void Run::write_loaded_xmm(unsigned destination,const std::string& result) {
    write_xmm_dword(destination,value("trunc i64 "+result+" to i32"));
}

bool Run::move_sse_register(const lift_sse_direct::Operation& operation) {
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

bool Run::move_xmm(const lift_sse_move::Operation& operation) {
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

bool Run::shuffle_singles(const lift_sse_arithmetic::ShuffleSingles& operation) {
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

bool Run::unpack_singles(const lift_sse_arithmetic::UnpackSingles& operation) {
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

bool Run::packed_integer(const lift_sse_arithmetic::PackedInteger& operation) {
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

} // namespace wr::lift_llvm_registers::detail
