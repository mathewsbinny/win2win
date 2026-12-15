#include "lift_bit_operations.hpp"

#include <stdexcept>

namespace wr::lift_bit_operations {
namespace {

using lift_operands::Destination;
using lift_operands::MemoryOperand;
using lift_operands::lower_read;
using lift_operands::lower_write;
using lift_operands::render_address;
using lift_operands::render_read;
using lift_operands::render_write;

constexpr auto capture_flags = "wr::FlagState f{s.flags,s.defined_flags};";
constexpr auto commit_flags = "s.flags=f.flags;s.defined_flags=f.defined_flags;";

unsigned operand_width(const Destination& operand) {
    return std::visit([](const auto& value) { return value.width; }, operand);
}

std::string read_destination(const Destination& operand) {
    return std::visit([](const auto& value) { return render_read(value); }, operand);
}

std::string render_operation(const Shift& op) {
    const auto width = std::to_string(operand_width(op.destination));
    const auto kind = std::to_string(static_cast<unsigned>(op.kind));
    const bool stage = std::holds_alternative<MemoryOperand>(op.destination);
    auto statement = "{auto a="+read_destination(op.destination)+";auto c="+render_read(op.count)+";";
    if (stage) statement += capture_flags;
    statement += std::string(stage ? "auto v=wr::shift(f," : "auto v=wr::shift(s,")+"a,c,"+width+","+kind+");";
    statement += render_write(op.destination,"v");
    if (stage) statement += commit_flags;
    return statement+"}";
}

std::string render_operation(const DoubleShift& op) {
    const auto width = std::to_string(operand_width(op.destination));
    const bool stage = std::holds_alternative<MemoryOperand>(op.destination);
    auto statement = "{auto a="+read_destination(op.destination)+";auto b="+render_read(op.source)+
        ";auto c="+render_read(op.count)+";";
    if (stage) statement += capture_flags;
    statement += std::string(stage ? "auto v=wr::double_shift_at(f,s.eip," : "auto v=wr::double_shift(s,")+
        "a,b,c,"+width+","+(op.right ? "true" : "false")+");";
    statement += render_write(op.destination,"v");
    if (stage) statement += commit_flags;
    return statement+"}";
}

std::string render_operation(const Scan& op) {
    const auto width = std::to_string(operand_width(op.destination));
    return "{auto source="+render_read(op.source)+";auto old="+read_destination(op.destination)+
        ";auto v=wr::scan(s,source,old,"+width+","+(op.reverse ? "true" : "false")+");"+
        render_write(op.destination,"v")+"}";
}

std::string render_operation(const BitTest& op) {
    const auto width = std::to_string(operand_width(op.operand));
    const auto kind = std::to_string(static_cast<unsigned>(op.kind));
    const auto* memory = std::get_if<MemoryOperand>(&op.operand);
    const bool store = op.kind != BitKind::test;
    const bool stage = memory && store;
    std::string statement = op.locked ? "{auto memory_guard=m.lock();{" : "{";
    statement += "auto bit="+render_read(op.index)+";";
    if (memory) {
        statement += "auto at="+render_address(memory->address)+";";
        // A register index can select another word. An immediate only selects a bit.
        if (std::holds_alternative<x86_operands::Register>(op.index))
            statement += "at=wr::bit_address(at,bit,"+width+");";
        statement += "auto value=fm.load(at,"+width+");";
    } else {
        statement += "auto value="+read_destination(op.operand)+";";
    }
    if (stage) statement += capture_flags;
    statement += std::string(stage ? "auto v=wr::bit_op(f," : "auto v=wr::bit_op(s,")+
        "value,bit,"+width+","+kind+");";
    if (!store) statement += "(void)v;";
    else if (memory) statement += "fm.store(at,v,"+width+");";
    else statement += render_write(op.operand,"v");
    if (stage) statement += commit_flags;
    return statement+(op.locked ? "}}" : "}");
}

std::string render_operation(const ByteSwap& op) {
    return "{auto a="+read_destination(op.destination)+
        ";auto v=(a>>24)|((a>>8)&0xff00u)|((a<<8)&0xff0000u)|(a<<24);"+
        render_write(op.destination,"v")+"}";
}

} // namespace

std::optional<Operation> lower(const Instruction& i) {
    const auto dest = [&] { return lower_write(i,i.operands[0]); };
    const auto source = [&] { return lower_read(i,i.operands[1]); };
    const auto shift = [&](ShiftKind kind) { return Shift{kind,dest(),source()}; };
    const auto bit = [&](BitKind kind) {
        return BitTest{kind,dest(),source(),(i.decoded.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0};
    };
    const auto mnemonic = i.decoded.mnemonic;
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_SHL: return shift(ShiftKind::left);
    case ZYDIS_MNEMONIC_SHR: return shift(ShiftKind::right);
    case ZYDIS_MNEMONIC_SAR: return shift(ShiftKind::arithmetic_right);
    case ZYDIS_MNEMONIC_ROL: return shift(ShiftKind::rotate_left);
    case ZYDIS_MNEMONIC_ROR: return shift(ShiftKind::rotate_right);
    case ZYDIS_MNEMONIC_RCL: return shift(ShiftKind::carry_left);
    case ZYDIS_MNEMONIC_RCR: return shift(ShiftKind::carry_right);
    case ZYDIS_MNEMONIC_SHLD:
    case ZYDIS_MNEMONIC_SHRD:
        return DoubleShift{mnemonic == ZYDIS_MNEMONIC_SHRD,dest(),source(),lower_read(i,i.operands[2])};
    case ZYDIS_MNEMONIC_BSF:
    case ZYDIS_MNEMONIC_BSR:
        return Scan{mnemonic == ZYDIS_MNEMONIC_BSR,dest(),source()};
    case ZYDIS_MNEMONIC_BT: return bit(BitKind::test);
    case ZYDIS_MNEMONIC_BTS: return bit(BitKind::set);
    case ZYDIS_MNEMONIC_BTR: return bit(BitKind::reset);
    case ZYDIS_MNEMONIC_BTC: return bit(BitKind::complement);
    case ZYDIS_MNEMONIC_BSWAP:
        if (i.operands[0].size != 32) throw std::runtime_error("undefined 16-bit BSWAP");
        return ByteSwap{dest()};
    default: return std::nullopt;
    }
}

bool count_may_fault(const Operation& operation) {
    const auto* shift = std::get_if<DoubleShift>(&operation);
    if (!shift || operand_width(shift->destination) != 16) return false;
    // The runtime rejects out-of-range 16-bit double-shift counts.
    const auto* immediate = std::get_if<std::uint32_t>(&shift->count);
    return !immediate || (*immediate & 31u) > 16;
}

std::string render(const Operation& operation) {
    return std::visit([](const auto& op) { return render_operation(op); }, operation);
}

} // namespace wr::lift_bit_operations
