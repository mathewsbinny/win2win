#include "lift_instruction.hpp"
#include "lift_fp.hpp"
#include "lift_operands.hpp"
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace wr::lift_instruction {
namespace {

using lift_operands::address;
using lift_operands::number;
using lift_operands::read;
using lift_operands::write;

std::string require_full_cpu(std::string code,bool& needs_full_cpu) {
    needs_full_cpu=true;
    return code;
}

BranchCondition lower_branch_condition(const Instruction& i) {
    switch(i.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_JO:return {BranchPredicate::overflow};
    case ZYDIS_MNEMONIC_JNO:return {BranchPredicate::no_overflow};
    case ZYDIS_MNEMONIC_JB:return {BranchPredicate::below};
    case ZYDIS_MNEMONIC_JNB:return {BranchPredicate::not_below};
    case ZYDIS_MNEMONIC_JZ:return {BranchPredicate::zero};
    case ZYDIS_MNEMONIC_JNZ:return {BranchPredicate::nonzero};
    case ZYDIS_MNEMONIC_JBE:return {BranchPredicate::below_or_equal};
    case ZYDIS_MNEMONIC_JNBE:return {BranchPredicate::above};
    case ZYDIS_MNEMONIC_JS:return {BranchPredicate::sign};
    case ZYDIS_MNEMONIC_JNS:return {BranchPredicate::no_sign};
    case ZYDIS_MNEMONIC_JP:return {BranchPredicate::parity};
    case ZYDIS_MNEMONIC_JNP:return {BranchPredicate::no_parity};
    case ZYDIS_MNEMONIC_JL:return {BranchPredicate::less};
    case ZYDIS_MNEMONIC_JNL:return {BranchPredicate::greater_or_equal};
    case ZYDIS_MNEMONIC_JLE:return {BranchPredicate::less_or_equal};
    case ZYDIS_MNEMONIC_JNLE:return {BranchPredicate::greater};
    case ZYDIS_MNEMONIC_JECXZ:return {BranchPredicate::ecx_zero};
    case ZYDIS_MNEMONIC_JCXZ:return {BranchPredicate::cx_zero};
    case ZYDIS_MNEMONIC_LOOP:return {BranchPredicate::count_nonzero,i.decoded.address_width};
    case ZYDIS_MNEMONIC_LOOPE:return {BranchPredicate::count_nonzero_and_equal,i.decoded.address_width};
    case ZYDIS_MNEMONIC_LOOPNE:return {BranchPredicate::count_nonzero_and_not_equal,i.decoded.address_width};
    default:throw std::runtime_error("unsupported conditional branch");
    }
}
std::string translate_unlocked(const Instruction& i,bool skip_flags,bool fast_x87,LoweredInstruction& lowered) {
    auto& needs_full_cpu=lowered.needs_full_cpu;
    if(i.decoded.meta.branch_type==ZYDIS_BRANCH_TYPE_FAR)throw std::runtime_error("far control flow not implemented");
    const auto& d=i.operands[0];const auto& src=i.operands[1];const auto op=i.decoded.mnemonic;
    if(op==ZYDIS_MNEMONIC_FXSAVE) {
        if(d.type!=ZYDIS_OPERAND_TYPE_MEMORY || d.size!=4096)
            throw std::runtime_error("unsupported FXSAVE form");
        return "wr::fxsave32(s.fp,m,"+address(i,d)+");";
    }
    if(op==ZYDIS_MNEMONIC_CRC32) {
        if(d.type!=ZYDIS_OPERAND_TYPE_REGISTER || d.size!=32 ||
           (src.type!=ZYDIS_OPERAND_TYPE_REGISTER && src.type!=ZYDIS_OPERAND_TYPE_MEMORY) ||
           (src.size!=8 && src.size!=16 && src.size!=32))
            throw std::runtime_error("unsupported CRC32 form");
        return write(i,d,"wr::crc32c("+read(i,d)+","+read(i,src)+","+std::to_string(src.size)+")");
    }
    if(auto fp=lift_fp::lower(i,fast_x87)) {
        lowered.needs_full_cpu=fp->needs_full_cpu;
        lowered.may_fault|=fp->may_fault;
        lowered.uses_fast_x87=fp->uses_fast_x87;
        return std::move(fp->code);
    }
    auto width=std::to_string(d.size);
    // String opcodes are distinguished from SSE MOVSD by instruction category.
    if(i.decoded.meta.category==ZYDIS_CATEGORY_STRINGOP || i.decoded.meta.category==ZYDIS_CATEGORY_IOSTRINGOP) {
        StringKind kind;
        unsigned element_width;
        switch(op) {
        case ZYDIS_MNEMONIC_MOVSB:kind=StringKind::move;element_width=8;break;
        case ZYDIS_MNEMONIC_MOVSW:kind=StringKind::move;element_width=16;break;
        case ZYDIS_MNEMONIC_MOVSD:kind=StringKind::move;element_width=32;break;
        case ZYDIS_MNEMONIC_STOSB:kind=StringKind::store;element_width=8;break;
        case ZYDIS_MNEMONIC_STOSW:kind=StringKind::store;element_width=16;break;
        case ZYDIS_MNEMONIC_STOSD:kind=StringKind::store;element_width=32;break;
        case ZYDIS_MNEMONIC_LODSB:kind=StringKind::load;element_width=8;break;
        case ZYDIS_MNEMONIC_LODSW:kind=StringKind::load;element_width=16;break;
        case ZYDIS_MNEMONIC_LODSD:kind=StringKind::load;element_width=32;break;
        case ZYDIS_MNEMONIC_CMPSB:kind=StringKind::compare;element_width=8;break;
        case ZYDIS_MNEMONIC_CMPSW:kind=StringKind::compare;element_width=16;break;
        case ZYDIS_MNEMONIC_CMPSD:kind=StringKind::compare;element_width=32;break;
        case ZYDIS_MNEMONIC_SCASB:kind=StringKind::scan;element_width=8;break;
        case ZYDIS_MNEMONIC_SCASW:kind=StringKind::scan;element_width=16;break;
        case ZYDIS_MNEMONIC_SCASD:kind=StringKind::scan;element_width=32;break;
        default:throw std::runtime_error("port I/O strings are not supported");
        }
        const auto attributes=i.decoded.attributes;
        auto repeat=StringRepeat::none;
        if(attributes&ZYDIS_ATTRIB_HAS_REPNE)repeat=StringRepeat::repne;
        else if(attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE))repeat=StringRepeat::rep_or_repe;
        auto segment=StringSegment::default_segment;
        for(const auto& operand:std::span(i.operands).first(i.decoded.operand_count)) {
            if(operand.type!=ZYDIS_OPERAND_TYPE_MEMORY)continue;
            if(operand.mem.segment==ZYDIS_REGISTER_FS)segment=StringSegment::fs;
            if(operand.mem.segment==ZYDIS_REGISTER_GS)segment=StringSegment::gs;
        }
        lowered.string_operation=StringOperation{kind,element_width,i.decoded.address_width,repeat,segment};
        needs_full_cpu=true;
        return {};
    }
    if(i.decoded.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REPNE))throw std::runtime_error("unsupported repeated instruction");
    if(i.flow==Flow::conditional) {
        if(!i.target)throw std::runtime_error("conditional branch without a target");
        lowered.branch=lower_branch_condition(i);
        return {};
    }
    if(op==ZYDIS_MNEMONIC_JMP || op==ZYDIS_MNEMONIC_CALL) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit control transfer not implemented");
        const auto target=i.target?number(*i.target):read(i,d);
        return "{auto target="+target+";"+(op==ZYDIS_MNEMONIC_CALL?"wr::push(s,m,"+number(i.next())+"); ":"")+"s.eip=target;}";
    }
    if(op==ZYDIS_MNEMONIC_RET) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit return not implemented");
        auto result=std::string("s.eip=wr::pop(s,m);");
        if(i.decoded.operand_count_visible)result+="s.r[wr::ESP]+="+number(std::uint32_t(d.imm.value.u))+";";
        return result;
    }
    if(op==ZYDIS_MNEMONIC_IN || op==ZYDIS_MNEMONIC_OUT) {
        lowered.may_fault=true;
        return "throw wr::GuestFault(wr::FaultKind::privileged_instruction,s.eip,\"user-mode port I/O\");";
    }
    if(op==ZYDIS_MNEMONIC_NOP)return ";";
    if(op==ZYDIS_MNEMONIC_PAUSE)return "wr::cpu_pause();";
    if(op==ZYDIS_MNEMONIC_MOV && i.decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && i.decoded.opcode==0x8c) {
        static constexpr const char* selectors[]{"SEG_ES","SEG_CS","SEG_SS","SEG_DS","SEG_FS","SEG_GS"};
        if(src.type!=ZYDIS_OPERAND_TYPE_REGISTER || src.reg.value<ZYDIS_REGISTER_ES || src.reg.value>ZYDIS_REGISTER_GS)
            throw std::runtime_error("unsupported segment selector");
        const auto selector=selectors[src.reg.value-ZYDIS_REGISTER_ES];
        return require_full_cpu(write(i,d,std::string("s.segment_selectors[wr::")+selector+"]"),needs_full_cpu);
    }
    if(op==ZYDIS_MNEMONIC_MOV || op==ZYDIS_MNEMONIC_MOVZX || op==ZYDIS_MNEMONIC_MOVSX) {
        auto value=read(i,src);
        if(op==ZYDIS_MNEMONIC_MOVSX)value="wr::sign_extend("+value+","+std::to_string(src.size)+")";
        return "{auto value="+value+";"+write(i,d,"value")+"}";
    }
    if(op==ZYDIS_MNEMONIC_LEA)return write(i,d,address(i,src,lift_operands::AddressUse::effective_address));
    if(op==ZYDIS_MNEMONIC_PUSH) {
        if(i.decoded.operand_width!=16 && i.decoded.operand_width!=32)throw std::runtime_error("unsupported push width");
        return "{auto value="+read(i,d)+";wr::push(s,m,value,"+std::to_string(i.decoded.operand_width)+");}";
    }
    if(op==ZYDIS_MNEMONIC_POP) {
        const auto w=std::to_string(i.decoded.operand_width);
        if(d.type==ZYDIS_OPERAND_TYPE_REGISTER)
            return "{auto value=wr::pop(s,m,"+w+");"+write(i,d,"value")+"}";
        const bool uses_esp=d.type==ZYDIS_OPERAND_TYPE_MEMORY &&
            (d.mem.base==ZYDIS_REGISTER_ESP || d.mem.base==ZYDIS_REGISTER_SP ||
             d.mem.index==ZYDIS_REGISTER_ESP || d.mem.index==ZYDIS_REGISTER_SP);
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY && !uses_esp)
            return "{auto value=fm.load(s.r[wr::ESP],"+w+");"+write(i,d,"value")+"s.r[wr::ESP]+="+std::to_string(i.decoded.operand_width/8)+";}";
        return "{const auto old_esp=s.r[wr::ESP];auto value=wr::pop(s,m,"+w+");try{"+write(i,d,"value")+"}catch(...){s.r[wr::ESP]=old_esp;throw;}}";
    }
    if(op==ZYDIS_MNEMONIC_PUSHFD) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("unsupported PUSHFD width");
        return "wr::push(s,m,wr::pushfd_image(s));";
    }
    if(op==ZYDIS_MNEMONIC_POPFD) {
        if(i.decoded.operand_width!=32)throw std::runtime_error("unsupported POPFD width");
        return "wr::popfd_image(s,wr::pop(s,m));";
    }
    if(op==ZYDIS_MNEMONIC_PUSHF) {
        return "wr::push(s,m,wr::pushfd_image(s)&0xffffu,16);";
    }
    if(op==ZYDIS_MNEMONIC_POPF) {
        return "wr::popfd_image(s,(s.flags&0xffff0000u)|(wr::pop(s,m,16)&0xffffu));";
    }
    if(op==ZYDIS_MNEMONIC_PUSHAD) {
        return "{const wr::U32 _sp=s.r[wr::ESP];wr::push(s,m,s.r[wr::EAX]);wr::push(s,m,s.r[wr::ECX]);wr::push(s,m,s.r[wr::EDX]);wr::push(s,m,s.r[wr::EBX]);wr::push(s,m,_sp);wr::push(s,m,s.r[wr::EBP]);wr::push(s,m,s.r[wr::ESI]);wr::push(s,m,s.r[wr::EDI]);}";
    }
    if(op==ZYDIS_MNEMONIC_POPAD) {
        return "{const wr::U32 _di=wr::pop(s,m);const wr::U32 _si=wr::pop(s,m);const wr::U32 _bp=wr::pop(s,m);(void)wr::pop(s,m);const wr::U32 _bx=wr::pop(s,m);const wr::U32 _dx=wr::pop(s,m);const wr::U32 _cx=wr::pop(s,m);const wr::U32 _ax=wr::pop(s,m);s.r[wr::EDI]=_di;s.r[wr::ESI]=_si;s.r[wr::EBP]=_bp;s.r[wr::EBX]=_bx;s.r[wr::EDX]=_dx;s.r[wr::ECX]=_cx;s.r[wr::EAX]=_ax;}";
    }
    if(op==ZYDIS_MNEMONIC_LEAVE) {
        lowered.may_fault=true;
        if(i.decoded.operand_width!=32)throw std::runtime_error("16-bit LEAVE not implemented");
        return "{auto p=s.r[wr::EBP];auto v=fm.load(p,32);s.r[wr::ESP]=p+4;s.r[wr::EBP]=v;}";
    }
    if(i.decoded.meta.category==ZYDIS_CATEGORY_SETCC)return write(i,d,"wr::test_condition(s,"+std::to_string(i.decoded.opcode&15u)+")?1u:0u");
    if(i.decoded.meta.category==ZYDIS_CATEGORY_CMOV) {
        // CMOV's source load occurs even when the condition is false.
        return "{auto value="+read(i,src)+";if(wr::test_condition(s,"+std::to_string(i.decoded.opcode&15u)+")){"+write(i,d,"value")+"}}";
    }
    switch(op) {
    case ZYDIS_MNEMONIC_PREFETCHNTA:
    case ZYDIS_MNEMONIC_PREFETCHT0:
    case ZYDIS_MNEMONIC_PREFETCHT1:
    case ZYDIS_MNEMONIC_PREFETCHT2:
        // A cache locality hint may be ignored, including for unmapped addresses.
        return ";";
    case ZYDIS_MNEMONIC_LFENCE:return "_mm_lfence();";
    case ZYDIS_MNEMONIC_MFENCE:return "_mm_mfence();";
    case ZYDIS_MNEMONIC_SFENCE:return "_mm_sfence();";
    case ZYDIS_MNEMONIC_CPUID:return require_full_cpu("wr::cpuid(s);",needs_full_cpu);
    case ZYDIS_MNEMONIC_RDTSC:return require_full_cpu("wr::rdtsc(s);",needs_full_cpu);
    case ZYDIS_MNEMONIC_CDQ:return "s.r[wr::EDX]=(s.r[wr::EAX]&0x80000000u)?0xffffffffu:0u;";
    case ZYDIS_MNEMONIC_CWD:return "wr::set_reg(s,wr::EDX,(s.r[wr::EAX]&0x8000u)?0xffffu:0u,16);";
    case ZYDIS_MNEMONIC_CWDE:return "s.r[wr::EAX]=wr::sign_extend(s.r[wr::EAX],16);";
    case ZYDIS_MNEMONIC_CBW:return "wr::set_reg(s,wr::EAX,wr::sign_extend(s.r[wr::EAX],8),16);";
    case ZYDIS_MNEMONIC_CLD:return "s.flags&=~wr::DF;";
    case ZYDIS_MNEMONIC_STD:return "s.flags|=wr::DF;";
    case ZYDIS_MNEMONIC_LAHF:return "wr::set_reg(s,wr::EAX,(s.flags&0xd5u)|2u,8,8);";
    case ZYDIS_MNEMONIC_SAHF:return "s.flags=(s.flags&~0xd5u)|(wr::reg(s,wr::EAX,8,8)&0xd5u);s.defined_flags|=0xd5u;";
    case ZYDIS_MNEMONIC_INT:
        if(d.type==ZYDIS_OPERAND_TYPE_IMMEDIATE && d.imm.value.u==0x29) {
            lowered.may_fault=true;
            return "throw wr::GuestFault(wr::FaultKind::fast_fail,s.eip,\"guest Windows fast-fail reason \"+std::to_string(s.r[wr::ECX]));";
        }
        break;
    case ZYDIS_MNEMONIC_INT3:
        lowered.may_fault=true;
        return "throw wr::GuestFault(wr::FaultKind::breakpoint,s.eip,\"guest breakpoint\");";
    default:break;
    }
    if(op==ZYDIS_MNEMONIC_BSWAP){if(d.size!=32)throw std::runtime_error("undefined 16-bit BSWAP");return "{auto a="+read(i,d)+";auto v=(a>>24)|((a>>8)&0xff00u)|((a<<8)&0xff0000u)|(a<<24);"+write(i,d,"v")+"}";}
    if(op==ZYDIS_MNEMONIC_XLAT) {
        lowered.may_fault=true;
        auto off=i.decoded.address_width==16?"((wr::reg(s,wr::EBX,16)+wr::reg(s,wr::EAX,8))&0xffffu)":"(s.r[wr::EBX]+wr::reg(s,wr::EAX,8))";
        unsigned segment=0;for(unsigned n=0;n<i.decoded.operand_count;++n)if(i.operands[n].type==ZYDIS_OPERAND_TYPE_MEMORY){if(i.operands[n].mem.segment==ZYDIS_REGISTER_FS)segment=1;if(i.operands[n].mem.segment==ZYDIS_REGISTER_GS)segment=2;}
        return "wr::set_reg(s,wr::EAX,fm.load(wr::segment_address(s,"+std::string(off)+","+std::to_string(segment)+"),8),8);";
    }
    if(op==ZYDIS_MNEMONIC_MUL || (op==ZYDIS_MNEMONIC_IMUL && i.decoded.operand_count_visible==1))
        return "wr::multiply(s,"+read(i,d)+","+width+","+(op==ZYDIS_MNEMONIC_IMUL?"true":"false")+");";
    if(op==ZYDIS_MNEMONIC_DIV || op==ZYDIS_MNEMONIC_IDIV) {
        lowered.may_fault=true;
        return "wr::divide(s,"+read(i,d)+","+width+","+(op==ZYDIS_MNEMONIC_IDIV?"true":"false")+");";
    }
    if(op==ZYDIS_MNEMONIC_IMUL) {
        const bool three=i.decoded.operand_count_visible==3;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,three?src:d)+";auto b="+read(i,three?i.operands[2]:src)+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::imul(f,a,b,"+width+");":
                   "auto v=wr::imul(s,a,b,"+width+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_SHLD || op==ZYDIS_MNEMONIC_SHRD) {
        const auto& count=i.operands[2];
        // Out-of-range 16-bit counts fault in the runtime helper.
        if(d.size==16 && (count.type!=ZYDIS_OPERAND_TYPE_IMMEDIATE || (count.imm.value.u&31u)>16))
            lowered.may_fault=true;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,d)+";auto b="+read(i,src)+";auto c="+read(i,i.operands[2])+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::double_shift_at(f,s.eip,a,b,c,"+width+","+(op==ZYDIS_MNEMONIC_SHRD?"true":"false")+");":
                   "auto v=wr::double_shift(s,a,b,c,"+width+","+(op==ZYDIS_MNEMONIC_SHRD?"true":"false")+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_SHL || op==ZYDIS_MNEMONIC_SHR || op==ZYDIS_MNEMONIC_SAR || op==ZYDIS_MNEMONIC_ROL || op==ZYDIS_MNEMONIC_ROR || op==ZYDIS_MNEMONIC_RCL || op==ZYDIS_MNEMONIC_RCR) {
        const unsigned kind=op==ZYDIS_MNEMONIC_SHL?0u:op==ZYDIS_MNEMONIC_SHR?1u:op==ZYDIS_MNEMONIC_SAR?2u:op==ZYDIS_MNEMONIC_ROL?3u:op==ZYDIS_MNEMONIC_ROR?4u:op==ZYDIS_MNEMONIC_RCL?5u:6u;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        return "{auto a="+read(i,d)+";auto c="+read(i,src)+";"+
            (stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::shift(f,a,c,"+width+","+std::to_string(kind)+");":
                   "auto v=wr::shift(s,a,c,"+width+","+std::to_string(kind)+");")+
            write(i,d,"v")+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_BSF || op==ZYDIS_MNEMONIC_BSR)
        return "{auto source="+read(i,src)+";auto old="+read(i,d)+";auto v=wr::scan(s,source,old,"+width+","+(op==ZYDIS_MNEMONIC_BSR?"true":"false")+");"+write(i,d,"v")+"}";
    if(op==ZYDIS_MNEMONIC_BT || op==ZYDIS_MNEMONIC_BTS || op==ZYDIS_MNEMONIC_BTR || op==ZYDIS_MNEMONIC_BTC) {
        const unsigned kind=op==ZYDIS_MNEMONIC_BT?0u:op==ZYDIS_MNEMONIC_BTS?1u:op==ZYDIS_MNEMONIC_BTR?2u:3u;
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY && kind!=0;
        std::string result="{auto bit="+read(i,src)+";";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            result+="auto at="+address(i,d)+";";
            if(src.type==ZYDIS_OPERAND_TYPE_REGISTER)result+="at=wr::bit_address(at,bit,"+width+");";
            result+="auto value=fm.load(at,"+width+");";
            result+=stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::bit_op(f,value,bit,"+width+","+std::to_string(kind)+");":
                          "auto v=wr::bit_op(s,value,bit,"+width+","+std::to_string(kind)+");";
            if(kind)result+="fm.store(at,v,"+width+");";else result+="(void)v;";
        } else {
            result+="auto value="+read(i,d)+";auto v=wr::bit_op(s,value,bit,"+width+","+std::to_string(kind)+");";
            if(kind)result+=write(i,d,"v");else result+="(void)v;";
        }
        return result+(stage?"s.flags=f.flags;s.defined_flags=f.defined_flags;}":"}");
    }
    if(op==ZYDIS_MNEMONIC_CMPXCHG8B) {
        if(d.type!=ZYDIS_OPERAND_TYPE_MEMORY || d.size!=64)
            throw std::runtime_error("CMPXCHG8B needs a 64-bit memory operand");
        return require_full_cpu("wr::cmpxchg8b(s,fm,"+address(i,d)+");",needs_full_cpu);
    }
    if(op==ZYDIS_MNEMONIC_XCHG || op==ZYDIS_MNEMONIC_XADD || op==ZYDIS_MNEMONIC_CMPXCHG) {
        const bool locked=(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)!=0;
        if(op==ZYDIS_MNEMONIC_XCHG && (d.type==ZYDIS_OPERAND_TYPE_MEMORY || src.type==ZYDIS_OPERAND_TYPE_MEMORY)) {
            const auto& mem=d.type==ZYDIS_OPERAND_TYPE_MEMORY?d:src;
            const auto& reg_op=d.type==ZYDIS_OPERAND_TYPE_MEMORY?src:d;
            return "{auto at="+address(i,mem)+";auto b="+read(i,reg_op)+";auto a=fm.atomic_xchg<"+width+">(at,b);"+write(i,reg_op,"a")+"}";
        }
        if(locked && op==ZYDIS_MNEMONIC_XADD && d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            return "{auto at="+address(i,d)+";auto b="+read(i,src)+";wr::FlagState f{};auto a=fm.atomic_rmw<"+width+">(at,[&](wr::U32 cur){f={s.flags,s.defined_flags};return wr::add(f,cur,b,"+width+");});"+write(i,src,"a")+"s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        }
        if(locked && op==ZYDIS_MNEMONIC_CMPXCHG && d.type==ZYDIS_OPERAND_TYPE_MEMORY) {
            return "{auto at="+address(i,d)+";auto b="+read(i,src)+";auto exp=wr::reg(s,wr::EAX,"+width+");const auto acc=exp;const bool ok=fm.atomic_cmpxchg<"+width+">(at,exp,b);wr::FlagState f{s.flags,s.defined_flags};(void)wr::sub(f,acc,exp,"+width+");if(!ok)wr::set_reg(s,wr::EAX,exp,"+width+");s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        }
        auto destwrite=[&](const std::string& v){return d.type==ZYDIS_OPERAND_TYPE_MEMORY?"fm.store(at,"+v+","+width+");":write(i,d,v);};
        const bool stage=d.type==ZYDIS_OPERAND_TYPE_MEMORY;
        std::string result="{";
        if(d.type==ZYDIS_OPERAND_TYPE_MEMORY)result+="auto at="+address(i,d)+";auto a=fm.load(at,"+width+");";
        else result+="auto a="+read(i,d)+";";
        result+="auto b="+read(i,src)+";";
        if(op==ZYDIS_MNEMONIC_XCHG)result+=destwrite("b")+write(i,src,"a");
        else if(op==ZYDIS_MNEMONIC_XADD) {
            result+=stage?"wr::FlagState f{s.flags,s.defined_flags};auto v=wr::add(f,a,b,"+width+");":
                          "auto v=wr::add(s,a,b,"+width+");";
            if(d.type==ZYDIS_OPERAND_TYPE_MEMORY)result+=destwrite("v")+write(i,src,"a");
            else result+=write(i,src,"a")+destwrite("v");
            if(stage)result+="s.flags=f.flags;s.defined_flags=f.defined_flags;";
        }else {
            result+=stage?"wr::FlagState f{s.flags,s.defined_flags};auto acc=wr::reg(s,wr::EAX,"+width+");(void)wr::sub(f,acc,a,"+width+");":
                          "auto acc=wr::reg(s,wr::EAX,"+width+");(void)wr::sub(s,acc,a,"+width+");";
            result+="if(acc==a){"+destwrite("b")+"}else{";
            // A failed CMPXCHG still performs a destination write cycle.
            if(d.type==ZYDIS_OPERAND_TYPE_MEMORY)result+=destwrite("a");
            result+="wr::set_reg(s,wr::EAX,a,"+width+");}";
            if(stage)result+="s.flags=f.flags;s.defined_flags=f.defined_flags;";
        }
        return result+"}";
    }

    if(op==ZYDIS_MNEMONIC_NOT) {
        if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) && d.type==ZYDIS_OPERAND_TYPE_MEMORY)
            return "{auto at="+address(i,d)+";(void)fm.atomic_rmw<"+width+">(at,[](wr::U32 a){return ~a;});}";
        return write(i,d,"~("+read(i,d)+")");
    }
    if(op==ZYDIS_MNEMONIC_CLC)return "s.flags&=~wr::CF;s.defined_flags|=wr::CF;";
    if(op==ZYDIS_MNEMONIC_STC)return "s.flags|=wr::CF;s.defined_flags|=wr::CF;";
    if(op==ZYDIS_MNEMONIC_CMC)return "s.flags^=wr::CF;";
    std::string operation;
    bool store=true;
    const bool stage_flags=!skip_flags && d.type==ZYDIS_OPERAND_TYPE_MEMORY && op!=ZYDIS_MNEMONIC_CMP && op!=ZYDIS_MNEMONIC_TEST;
    const std::string st=stage_flags?"f":"s";
    if(skip_flags && !(i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)) {
        switch(op) {
        case ZYDIS_MNEMONIC_ADD:operation="a+b";break;
        case ZYDIS_MNEMONIC_SUB:operation="a-b";break;
        case ZYDIS_MNEMONIC_AND:operation="a&b";break;
        case ZYDIS_MNEMONIC_OR:operation="a|b";break;
        case ZYDIS_MNEMONIC_XOR:operation="a^b";break;
        case ZYDIS_MNEMONIC_NEG:operation="0u-a";break;
        case ZYDIS_MNEMONIC_INC:operation="a+1u";break;
        case ZYDIS_MNEMONIC_DEC:operation="a-1u";break;
        default:break;
        }
    }
    if(operation.empty()) {
        switch(op) {
        case ZYDIS_MNEMONIC_ADD:operation="wr::add("+st+",a,b,"+width+")";break;
        case ZYDIS_MNEMONIC_ADC:operation="wr::add("+st+",a,b,"+width+",s.flags&wr::CF)";break;
        case ZYDIS_MNEMONIC_SUB:operation="wr::sub("+st+",a,b,"+width+")";break;
        case ZYDIS_MNEMONIC_SBB:operation="wr::sub("+st+",a,b,"+width+",s.flags&wr::CF)";break;
        case ZYDIS_MNEMONIC_CMP:operation="wr::sub("+st+",a,b,"+width+")";store=false;break;
        case ZYDIS_MNEMONIC_AND:operation="wr::logic("+st+",a&b,"+width+")";break;
        case ZYDIS_MNEMONIC_OR:operation="wr::logic("+st+",a|b,"+width+")";break;
        case ZYDIS_MNEMONIC_XOR:operation="wr::logic("+st+",a^b,"+width+")";break;
        case ZYDIS_MNEMONIC_TEST:operation="wr::logic("+st+",a&b,"+width+")";store=false;break;
        case ZYDIS_MNEMONIC_NEG:operation="wr::sub("+st+",0,a,"+width+")";break;
        case ZYDIS_MNEMONIC_INC:operation="wr::incdec("+st+",a,"+width+",false)";break;
        case ZYDIS_MNEMONIC_DEC:operation="wr::incdec("+st+",a,"+width+",true)";break;
        default:throw std::runtime_error("instruction semantics not implemented");
        }
    }
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) && d.type==ZYDIS_OPERAND_TYPE_MEMORY && store) {
        std::string result="{auto at="+address(i,d)+";";
        if(i.decoded.operand_count_visible>1)result+="auto b="+read(i,src)+";";
        result+="wr::FlagState f{};(void)fm.atomic_rmw<"+width+">(at,[&](wr::U32 a){f={s.flags,s.defined_flags};return "+operation+";});s.flags=f.flags;s.defined_flags=f.defined_flags;}";
        return result;
    }
    auto result="{auto a="+read(i,d)+";";
    if(i.decoded.operand_count_visible>1)result+="auto b="+read(i,src)+";";
    if(stage_flags)result+="wr::FlagState f{s.flags,s.defined_flags};";
    result+="auto v="+operation+";";
    result+=store?write(i,d,"v"):"(void)v;";
    if(stage_flags)result+="s.flags=f.flags;s.defined_flags=f.defined_flags;";
    result+="}";
    return result;
}
} // namespace

LoweredInstruction lower(const Instruction& i,bool skip_flags,bool fast_x87) {
    LoweredInstruction result;
    // Include implicit operands such as the stack access of register PUSH and POP.
    const auto operands=std::span(i.operands).first(i.decoded.operand_count);
    result.may_fault=i.decoded.mnemonic!=ZYDIS_MNEMONIC_LEA &&
        std::ranges::any_of(operands,[](const auto& operand){return operand.type==ZYDIS_OPERAND_TYPE_MEMORY;});
    result.code=translate_unlocked(i,skip_flags,fast_x87,result);
    if(result.branch || result.string_operation)return result; // These encodings do not accept LOCK.
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_CMPXCHG8B)return result; // the helper holds the memory lock
    if(i.decoded.mnemonic==ZYDIS_MNEMONIC_XCHG && (i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY || i.operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY))
        return result; // handled via Memory::atomic_xchg
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) && i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY) {
        switch(i.decoded.mnemonic) {
        case ZYDIS_MNEMONIC_XADD:
        case ZYDIS_MNEMONIC_CMPXCHG:
        case ZYDIS_MNEMONIC_NOT:
        case ZYDIS_MNEMONIC_ADD:
        case ZYDIS_MNEMONIC_ADC:
        case ZYDIS_MNEMONIC_SUB:
        case ZYDIS_MNEMONIC_SBB:
        case ZYDIS_MNEMONIC_AND:
        case ZYDIS_MNEMONIC_OR:
        case ZYDIS_MNEMONIC_XOR:
        case ZYDIS_MNEMONIC_NEG:
        case ZYDIS_MNEMONIC_INC:
        case ZYDIS_MNEMONIC_DEC:
            return result; // handled via Memory::atomic_cmpxchg / atomic_rmw
        default:break;
        }
    }
    const bool implicit=i.decoded.mnemonic==ZYDIS_MNEMONIC_XCHG && (i.operands[0].type==ZYDIS_OPERAND_TYPE_MEMORY || i.operands[1].type==ZYDIS_OPERAND_TYPE_MEMORY);
    if((i.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK) || implicit) {
        result.may_fault=true;
        result.code="{auto memory_guard=m.lock();"+result.code+"}";
    }
    return result;
}

bool can_lower(const Instruction& instruction) {
    try {
        (void)lower(instruction);
        return true;
    } catch(const std::runtime_error&) {
        return false;
    }
}

} // namespace wr::lift_instruction
