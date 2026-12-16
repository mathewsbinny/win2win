#include "win2win/core.hpp"
#include "win2win/generated_runtime_abi.hpp"
#include "win2win/hash.hpp"
#include "lift_fp.hpp"
#include "lift_instruction.hpp"
#include "lift_llvm_registers.hpp"
#include "lift_operands.hpp"
#include "project_output.hpp"
#include <bit>
#include <cctype>
#include <iterator>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <tuple>

namespace wr {
namespace {
using lift_operands::number;

using lift_instruction::BranchCondition;
using lift_instruction::BranchPredicate;
using lift_instruction::LoweredInstruction;

std::string render_branch_predicate(const BranchCondition& condition) {
    switch(condition.predicate) {
    case BranchPredicate::overflow:return "(s.flags&wr::OF)!=0";
    case BranchPredicate::no_overflow:return "(s.flags&wr::OF)==0";
    case BranchPredicate::below:return "(s.flags&wr::CF)!=0";
    case BranchPredicate::not_below:return "(s.flags&wr::CF)==0";
    case BranchPredicate::zero:return "(s.flags&wr::ZF)!=0";
    case BranchPredicate::nonzero:return "(s.flags&wr::ZF)==0";
    case BranchPredicate::below_or_equal:return "(s.flags&(wr::CF|wr::ZF))!=0";
    case BranchPredicate::above:return "(s.flags&(wr::CF|wr::ZF))==0";
    case BranchPredicate::sign:return "(s.flags&wr::SF)!=0";
    case BranchPredicate::no_sign:return "(s.flags&wr::SF)==0";
    case BranchPredicate::parity:return "(s.flags&wr::PF)!=0";
    case BranchPredicate::no_parity:return "(s.flags&wr::PF)==0";
    case BranchPredicate::less:return "bool(s.flags&wr::SF)!=bool(s.flags&wr::OF)";
    case BranchPredicate::greater_or_equal:return "bool(s.flags&wr::SF)==bool(s.flags&wr::OF)";
    case BranchPredicate::less_or_equal:return "(s.flags&wr::ZF)!=0 || bool(s.flags&wr::SF)!=bool(s.flags&wr::OF)";
    case BranchPredicate::greater:return "(s.flags&wr::ZF)==0 && bool(s.flags&wr::SF)==bool(s.flags&wr::OF)";
    case BranchPredicate::ecx_zero:return "s.r[wr::ECX]==0";
    case BranchPredicate::cx_zero:return "(s.r[wr::ECX]&0xffffu)==0";
    case BranchPredicate::count_nonzero:
        return "wr::reg(s,wr::ECX,"+std::to_string(condition.decrement_width)+")!=0";
    case BranchPredicate::count_nonzero_and_equal:
        return "wr::reg(s,wr::ECX,"+std::to_string(condition.decrement_width)+")!=0 && (s.flags&wr::ZF)";
    case BranchPredicate::count_nonzero_and_not_equal:
        return "wr::reg(s,wr::ECX,"+std::to_string(condition.decrement_width)+")!=0 && !(s.flags&wr::ZF)";
    }
    throw std::logic_error("invalid lowered branch predicate");
}
void emit_branch_counter_update(std::ostream& out,const BranchCondition& condition,std::string_view suffix={}) {
    if(condition.decrement_width)
        out<<"wr::set_reg(s,wr::ECX,wr::reg(s,wr::ECX,"<<condition.decrement_width<<")-1,"<<condition.decrement_width<<");"<<suffix;
}
void emit_non_branch_statement(std::ostream& out,const LoweredInstruction& lowered) {
    if(const auto& op=lowered.string_operation) {
        out<<"wr::string_op(s,m,"<<static_cast<unsigned>(op->kind)<<','
           <<op->operand_width<<','<<op->address_width<<','
           <<static_cast<unsigned>(op->repeat)<<','<<static_cast<unsigned>(op->segment)<<",budget);";
    } else if(lowered.scalar_alu)out<<lift_scalar_alu::render(*lowered.scalar_alu);
    else if(lowered.scalar_transfer)out<<lift_scalar_transfer::render(*lowered.scalar_transfer);
    else if(lowered.control_transfer)out<<lift_control_transfer::render(*lowered.control_transfer);
    else if(lowered.bit_operation)out<<lift_bit_operations::render(*lowered.bit_operation);
    else if(lowered.x87)out<<lift_x87::render(*lowered.x87);
    else if(lowered.sse_move)out<<lift_sse_move::render(*lowered.sse_move);
    else if(lowered.sse_arithmetic)out<<lift_sse_arithmetic::render(*lowered.sse_arithmetic);
    else if(lowered.sse_direct)out<<lift_sse_direct::render(*lowered.sse_direct);
    else if(lowered.simd_native)out<<lift_simd_native::render(*lowered.simd_native);
    else if(lowered.scalar_integer)out<<lift_scalar_integer::render(*lowered.scalar_integer);
    else if(lowered.scalar_misc)out<<lift_scalar_misc::render(*lowered.scalar_misc);
    else throw std::logic_error("missing typed instruction operation");
}
void emit_unsupported_instruction(std::ostream& out,const std::string& reason) {
    out<<"wr::detail::raise_guest_fault(wr::FaultKind::unsupported,s.eip,"<<quote(reason)<<");";
}
void emit_lowered_statement(std::ostream& out,const Instruction& i,const LoweredInstruction& lowered) {
    if(lowered.branch) {
        emit_branch_counter_update(out,*lowered.branch);
        out<<"s.eip=("<<render_branch_predicate(*lowered.branch)<<")?"<<number(*i.target)<<':'<<number(i.next())<<';';
    } else emit_non_branch_statement(out,lowered);
}
constexpr ZydisAccessedFlagsMask status_flags=
    ZYDIS_CPUFLAG_CF|ZYDIS_CPUFLAG_PF|ZYDIS_CPUFLAG_AF|ZYDIS_CPUFLAG_ZF|ZYDIS_CPUFLAG_SF|ZYDIS_CPUFLAG_OF;
constexpr auto logic_flags=status_flags&~ZYDIS_CPUFLAG_AF;
constexpr auto ah_status_flags=status_flags&~ZYDIS_CPUFLAG_OF;

struct StatusFlagMask {
    ZydisAccessedFlagsMask raw{}, defined{};

    explicit operator bool() const { return raw || defined; }
    bool overlaps(StatusFlagMask other) const {
        return (raw&other.raw) || (defined&other.defined);
    }
    void remove(StatusFlagMask other) {
        raw&=~other.raw;
        defined&=~other.defined;
    }
    bool may_read(ZydisAccessedFlagsMask read) const { return (raw|defined)&read; }
};

constexpr StatusFlagMask all_status_flags{status_flags,status_flags};

StatusFlagMask overwritten_status_flags(const Instruction& instruction) {
    if(instruction.decoded.attributes&ZYDIS_ATTRIB_HAS_LOCK)return {};
    constexpr auto incdec_flags=status_flags&~ZYDIS_CPUFLAG_CF;
    switch(instruction.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_CMP:
    case ZYDIS_MNEMONIC_NEG: case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SBB:
        return all_status_flags;
    case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC:
        return {incdec_flags,incdec_flags};
    case ZYDIS_MNEMONIC_CLC: case ZYDIS_MNEMONIC_STC:
        return {ZYDIS_CPUFLAG_CF,ZYDIS_CPUFLAG_CF};
    case ZYDIS_MNEMONIC_CMC:
        return {ZYDIS_CPUFLAG_CF,0};
    case ZYDIS_MNEMONIC_SAHF:
        return {ah_status_flags,ah_status_flags};
    case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR:
    case ZYDIS_MNEMONIC_TEST:
        // The runtime preserves raw AF and clears its definition.
        return {logic_flags,status_flags};
    case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR: {
        const auto operation=lift_bit_operations::lower(instruction);
        const auto* shift=operation?std::get_if<lift_bit_operations::Shift>(&*operation):nullptr;
        if(!shift || !std::holds_alternative<x86_operands::Register>(shift->destination))return {};
        const auto* count=std::get_if<std::uint32_t>(&shift->count);
        // Only a masked count of one also replaces raw OF. Raw AF survives.
        if(count && (*count&31u)==1u)return {logic_flags,status_flags};
        return {};
    }
    default:
        return {};
    }
}

ZydisAccessedFlagsMask read_status_flags(const Instruction& instruction) {
    const auto tested=instruction.decoded.cpu_flags?instruction.decoded.cpu_flags->tested&status_flags:0u;
    switch(instruction.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHF:
        return status_flags;
    case ZYDIS_MNEMONIC_LAHF:
        return ah_status_flags;
    case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_RCL:
    case ZYDIS_MNEMONIC_RCR: case ZYDIS_MNEMONIC_CMC:
        return tested|ZYDIS_CPUFLAG_CF;
    case ZYDIS_MNEMONIC_LOOPE: case ZYDIS_MNEMONIC_LOOPNE:
        return tested|ZYDIS_CPUFLAG_ZF;
    default:
        return tested;
    }
}

// Compare masked operands directly when the next instruction branches on
// the result and both paths overwrite the arithmetic flags before exit.
std::optional<std::string> compare_predicate(const Instruction& instruction,
                                             const BranchCondition& branch) {
    const auto mnemonic=instruction.decoded.mnemonic;
    if((mnemonic!=ZYDIS_MNEMONIC_CMP && mnemonic!=ZYDIS_MNEMONIC_TEST) ||
       branch.decrement_width)return std::nullopt;
    const auto alu=lift_scalar_alu::lower(instruction,false);
    const auto left=lift_operands::render_read(*alu.left);
    const auto right=lift_operands::render_read(*alu.right);
    const auto width=std::to_string(alu.width);
    const auto masked=[&](const std::string& operand) {
        return "("+operand+"&wr::mask("+width+"))";
    };
    if(mnemonic==ZYDIS_MNEMONIC_TEST) {
        const auto result=masked("("+left+"&"+right+")");
        if(branch.predicate==BranchPredicate::zero)return result+"==0";
        if(branch.predicate==BranchPredicate::nonzero)return result+"!=0";
        return std::nullopt;
    }
    const auto signed_operand=[&](const std::string& operand) {
        return "wr::signed_value("+operand+","+width+")";
    };
    switch(branch.predicate) {
    case BranchPredicate::zero: return masked(left)+"=="+masked(right);
    case BranchPredicate::nonzero: return masked(left)+"!="+masked(right);
    case BranchPredicate::below: return masked(left)+"<"+masked(right);
    case BranchPredicate::not_below: return masked(left)+">="+masked(right);
    case BranchPredicate::below_or_equal: return masked(left)+"<="+masked(right);
    case BranchPredicate::above: return masked(left)+">"+masked(right);
    case BranchPredicate::less: return signed_operand(left)+"<"+signed_operand(right);
    case BranchPredicate::greater_or_equal: return signed_operand(left)+">="+signed_operand(right);
    case BranchPredicate::less_or_equal: return signed_operand(left)+"<="+signed_operand(right);
    case BranchPredicate::greater: return signed_operand(left)+">"+signed_operand(right);
    default: return std::nullopt;
    }
}

std::optional<std::string> omit_status_flags(const Instruction& instruction) {
    using lift_scalar_alu::Flags;
    switch(instruction.decoded.mnemonic) {
    case ZYDIS_MNEMONIC_SAHF:
    case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR:
        // These instructions contribute kills, but use their typed emission.
        return std::nullopt;
    default:
        break;
    }
    if(!overwritten_status_flags(instruction))return std::nullopt;
    if(instruction.decoded.mnemonic==ZYDIS_MNEMONIC_CMP ||
       instruction.decoded.mnemonic==ZYDIS_MNEMONIC_TEST ||
       instruction.decoded.mnemonic==ZYDIS_MNEMONIC_CLC ||
       instruction.decoded.mnemonic==ZYDIS_MNEMONIC_STC ||
       instruction.decoded.mnemonic==ZYDIS_MNEMONIC_CMC)return std::string{};
    const auto alu=lift_scalar_alu::lower(instruction,true);
    if(alu.flags!=Flags::omit)return std::nullopt;
    return lift_scalar_alu::render(alu);
}

}
std::string emit_cpp(const Graph& g,const std::string& name,bool partial) {
    if(name.empty() || !(std::isalpha(static_cast<unsigned char>(name[0])) || name[0]=='_'))throw std::runtime_error("invalid C++ function name");
    for(unsigned char c:name)if(!(std::isalnum(c)||c=='_'))throw std::runtime_error("invalid C++ function name");
    if(g.budget_exhausted || !g.diagnostics.empty())throw std::runtime_error("refusing to lift a graph with discovery errors or an exhausted budget");
    static const std::set<std::string> keywords={"alignas","alignof","and","and_eq","asm","auto","bitand","bitor","bool","break","case","catch","char","char8_t","char16_t","char32_t","class","compl","concept","const","consteval","constexpr","constinit","const_cast","continue","co_await","co_return","co_yield","decltype","default","delete","do","double","dynamic_cast","else","enum","explicit","export","extern","false","float","for","friend","goto","if","inline","int","long","mutable","namespace","new","noexcept","not","not_eq","nullptr","operator","or","or_eq","private","protected","public","register","reinterpret_cast","requires","return","short","signed","sizeof","static","static_assert","static_cast","struct","switch","template","this","thread_local","throw","true","try","typedef","typeid","typename","union","unsigned","using","virtual","void","volatile","wchar_t","while","xor","xor_eq"};
    if(keywords.contains(name) || name[0]=='_' || name.find("__")!=std::string::npos)throw std::runtime_error("reserved C++ function name");
    std::ostringstream out;
    out<<"// Generated by Win2Win. Guest addresses remain 32-bit.\n#include <win2win/sse.hpp>\n";
    if (std::any_of(g.instructions.begin(), g.instructions.end(), [](const auto& item) {
        const auto mnemonic = item.second.decoded.mnemonic;
        return mnemonic == ZYDIS_MNEMONIC_CPUID || mnemonic == ZYDIS_MNEMONIC_RDTSC;
    })) out << "#include <win2win/cpuid.hpp>\n";
    std::set<std::string> fp_declarations;
    for(const auto& [pc,i]:g.instructions) {
        (void)pc;
        if(auto declaration=lift_fp::native_declaration(i,lift_fp::Emission::standalone))
            fp_declarations.insert(std::move(*declaration));
    }
    for(const auto& declaration:fp_declarations)out<<"extern \"C\" void "<<declaration<<"(void*,void*,std::uint32_t*);\n";
    out<<"void "<<name<<"(wr::Cpu& s,wr::Memory& m,wr::U32 stop,std::uint64_t budget,wr::External external=nullptr,void* user=nullptr) {\nwr::FlatMem fm(m);\nwhile(s.eip!=stop) {\nwr::tick(budget,s.eip);\nswitch(s.eip) {\n";
    for(const auto& [pc,i]:g.instructions) {
        LoweredInstruction lowered;
        std::optional<std::string> unsupported_reason;
        try{lowered=lift_instruction::lower(i);}catch(const std::exception& e){
            const auto message="cannot lift "+hex(pc)+" ("+i.format()+"): "+e.what();
            if(!partial)throw std::runtime_error(message);
            unsupported_reason=message;
        }
        out<<"case "<<number(pc)<<": { ";
        if(unsupported_reason)emit_unsupported_instruction(out,*unsupported_reason);
        else emit_lowered_statement(out,i,lowered);
        out<<'\n';
        if(i.flow==Flow::normal)out<<"s.eip="<<number(i.next())<<";\n";
        out<<"break; }\n";
    }
    out<<"default:if(external && external(s,m,user))break;throw wr::GuestFault(wr::FaultKind::untranslated,s.eip,\"untranslated guest target\");\n}\n}\n}\n";return out.str();
}
namespace {
// The site lists are sorted and unique. Walk them together with the
// admitted instruction map so a site appearing in multiple groups counts once.
std::string llvm_backend_coverage_json(const Graph& graph,std::span<const Address> llvm_sites,
                                       std::span<const Address> unsupported_sites) {
    struct Counts {
        std::size_t llvm{},cpp_only{},unsupported{};
        std::optional<Address> first_cpp_only;
    };
    // Hash the on-disk word layout used by the optional stream and graph exports.
    static_assert(sizeof(Address)==4 && std::endian::native==std::endian::little);
    const auto llvm_site_sha256=sha256({reinterpret_cast<const std::uint8_t*>(llvm_sites.data()),
                                        llvm_sites.size_bytes()});
    std::map<ZydisMnemonic,Counts> by_mnemonic;
    for(const auto& [pc,inst]:graph.instructions) {
        auto& counts=by_mnemonic[inst.decoded.mnemonic];
        if(!llvm_sites.empty() && llvm_sites.front()==pc) {
            ++counts.llvm;
            llvm_sites=llvm_sites.subspan(1);
        } else if(!unsupported_sites.empty() && unsupported_sites.front()==pc) {
            ++counts.unsupported;
            unsupported_sites=unsupported_sites.subspan(1);
        } else {
            ++counts.cpp_only;
            if(!counts.first_cpp_only)counts.first_cpp_only=pc;
        }
    }
    if(!llvm_sites.empty() || !unsupported_sites.empty())
        throw std::logic_error("LLVM backend coverage site outside its expected partition");
    std::ostringstream out;
    out<<"{\"schema\":\"win2win.llvm-backend-coverage.v1\",\"admitted_sites\":"
       <<graph.instructions.size()<<",\"llvm_site_sha256\":"<<quote(llvm_site_sha256)
       <<",\"mnemonics\":[";
    bool first=true;
    for(const auto& [mnemonic,counts]:by_mnemonic) {
        if(!first)out<<',';
        first=false;
        out<<"{\"mnemonic\":"<<quote(ZydisMnemonicGetString(mnemonic))
           <<",\"llvm_sites\":"<<counts.llvm<<",\"cpp_only_sites\":"<<counts.cpp_only
           <<",\"unsupported_sites\":"<<counts.unsupported;
        if(counts.first_cpp_only)out<<",\"first_cpp_only_pc\":"<<*counts.first_cpp_only;
        out<<'}';
    }
    out<<"]}\n";
    return out.str();
}

std::string coverage_form(const Instruction& instruction) {
    const auto& decoded = instruction.decoded;
    std::ostringstream form;
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_LOCK) form << "lock ";
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_REP) form << "rep ";
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_REPE) form << "repe ";
    if (decoded.attributes & ZYDIS_ATTRIB_HAS_REPNE) form << "repne ";
    form << ZydisMnemonicGetString(decoded.mnemonic);
    for (unsigned n = 0; n < decoded.operand_count_visible; ++n) {
        const auto& operand = instruction.operands[n];
        form << (n ? ", " : " ");
        switch (operand.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER:
            switch (ZydisRegisterGetClass(operand.reg.value)) {
            case ZYDIS_REGCLASS_GPR8:
            case ZYDIS_REGCLASS_GPR16:
            case ZYDIS_REGCLASS_GPR32:
            case ZYDIS_REGCLASS_GPR64: form << 'r' << operand.size; break;
            case ZYDIS_REGCLASS_XMM: form << "xmm"; break;
            case ZYDIS_REGCLASS_YMM: form << "ymm"; break;
            case ZYDIS_REGCLASS_ZMM: form << "zmm"; break;
            default: form << ZydisRegisterGetString(operand.reg.value); break;
            }
            break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            if (decoded.attributes & ZYDIS_ATTRIB_HAS_SEGMENT)
                form << ZydisRegisterGetString(operand.mem.segment) << ':';
            form << 'm' << operand.size;
            break;
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            form << (operand.imm.is_relative ? "rel" : "imm") << operand.size;
            break;
        case ZYDIS_OPERAND_TYPE_POINTER: form << "ptr" << operand.size; break;
        default: form << "operand" << unsigned(operand.type) << '/' << operand.size; break;
        }
    }
    form << " [encoding=" << unsigned(decoded.encoding) << ", map="
         << unsigned(decoded.opcode_map) << ", opcode=" << hex(decoded.opcode)
         << ", operand=" << unsigned(decoded.operand_width)
         << ", address=" << unsigned(decoded.address_width) << ']';
    return form.str();
}
}

std::string coverage_json(const Graph& g,std::span<const CoverageImage> images) {
    std::map<std::string, std::size_t> failures;
    std::map<std::pair<std::string, std::string>, std::vector<const Instruction*>> forms;
    struct Counts {std::size_t admitted{},supported{};};
    std::vector<Counts> per_image(images.size());
    std::map<Address,std::size_t> by_base;
    for(std::size_t i=0;i<images.size();++i)by_base.emplace(images[i].base,i);
    std::size_t supported = 0;
    for (const auto& [address, instruction] : g.instructions) {
        Counts* counts=nullptr;
        if(!images.empty()) {
            auto upper=by_base.upper_bound(address);
            if(upper==by_base.begin())throw std::logic_error("coverage instruction outside planned images");
            const auto& [base,index]=*std::prev(upper);
            if(address-base>=images[index].size)throw std::logic_error("coverage instruction outside planned images");
            counts=&per_image[index];
            ++counts->admitted;
        }
        std::string lower_error;
        if (lift_instruction::try_lower(instruction, false, false, &lower_error)) {
            ++supported;
            if (counts) ++counts->supported;
        } else {
            const auto reason = std::string(ZydisMnemonicGetString(instruction.decoded.mnemonic))
                + ": " + lower_error;
            ++failures[reason];
            forms[{coverage_form(instruction), reason}].push_back(&instruction);
        }
    }
    std::ostringstream out;out<<"{\"schema\":\"win2win.coverage.v1\",\"entry\":"<<g.entry<<",\"admitted_instructions\":"<<g.instructions.size()<<",\"supported_instruction_forms\":"<<supported<<",\"not_a_game_completion_percentage\":true,\"unsupported\":[";
    bool first=true;for(const auto& [why,n]:failures){if(!first)out<<',';first=false;out<<"{\"reason\":"<<quote(why)<<",\"count\":"<<n<<'}';}
    out << "],\"budget_exhausted\":" << (g.budget_exhausted ? "true" : "false")
        << ",\"discovery_diagnostics\":[";
    first = true;
    for (const auto& diagnostic : g.diagnostics) {
        if (!first) out << ',';
        first = false;
        out << quote(diagnostic);
    }
    out << "],\"unsupported_forms\":[";
    first = true;
    for (const auto& [key, occurrences] : forms) {
        if (!first) out << ',';
        first = false;
        out << "{\"form\":" << quote(key.first) << ",\"reason\":" << quote(key.second)
            << ",\"count\":" << occurrences.size() << ",\"sites\":[";
        bool first_site = true;
        for (const auto* instruction : occurrences) {
            if (!first_site) out << ',';
            first_site = false;
            out << "{\"address\":" << instruction->address << ",\"text\":" << quote(instruction->format())
                << ",\"bytes\":[";
            for (std::size_t n = 0; n < instruction->bytes.size(); ++n) {
                if (n) out << ',';
                out << unsigned(instruction->bytes[n]);
            }
            out << "]}";
        }
        out << "]}";
    }
    out << ']';
    if(!images.empty()) {
        out << ",\"supported_instruction_sites\":" << supported << ",\"images\":[";
        for(std::size_t i=0;i<images.size();++i) {
            const auto& image=images[i];
            const auto& counts=per_image[i];
            if(i)out<<',';
            out << "{\"name\":" << quote(image.name) << ",\"input_sha256\":" << quote(image.sha256)
                << ",\"base\":" << image.base << ",\"size\":" << image.size
                << ",\"kind\":" << quote(image.dll?"dll":"executable")
                << ",\"scanned\":" << (image.scanned?"true":"false")
                << ",\"budget_exhausted\":" << (image.budget_exhausted?"true":"false")
                << ",\"admitted_instructions\":" << counts.admitted
                << ",\"supported_instruction_sites\":" << counts.supported
                << ",\"unsupported_instruction_sites\":" << (counts.admitted-counts.supported) << '}';
        }
        out << ']';
    }
    out << "}\n";
    return out.str();
}

void emit_project(const Image& image,const Graph& graph,const std::filesystem::path& output,bool partial,
                  std::span<const LiftedImage> modules,const std::set<Address>& hot_entries,
                  const EmitProjectOptions& project_options) {
    if(project_options.deferred_cpp_stack && (!project_options.function_lift || !project_options.fast_codegen))
        throw std::runtime_error("--experimental-deferred-cpp-stack requires --function-lift and --fast-codegen");
    if(project_options.shared_retirement_tails && (!project_options.function_lift || !project_options.fast_codegen))
        throw std::runtime_error("--experimental-shared-retirement-tails requires --function-lift and --fast-codegen");
    if(project_options.llvm_coverage_pcs && !project_options.llvm_register_runs)
        throw std::runtime_error("--llvm-coverage-pcs requires --experimental-llvm-register-runs");
    if(project_options.llvm_exact_aliases && !project_options.llvm_register_runs)
        throw std::runtime_error("--experimental-llvm-exact-aliases requires --experimental-llvm-register-runs");
    if(project_options.llvm_fold_defined_null && !project_options.llvm_register_runs)
        throw std::runtime_error("--experimental-llvm-fold-defined-null requires --experimental-llvm-register-runs");
    if(project_options.llvm_mixed_register_runs && !project_options.llvm_register_runs)
        throw std::runtime_error("--experimental-llvm-mixed-register-runs requires --experimental-llvm-register-runs");
    if(project_options.llvm_packed_memory_runs && !project_options.llvm_memory_moves)
        throw std::runtime_error("--experimental-llvm-packed-memory-runs requires --experimental-llvm-memory-moves");
    if(project_options.llvm_terminal_calls && !project_options.llvm_memory_moves)
        throw std::runtime_error("--experimental-llvm-terminal-calls requires --experimental-llvm-memory-moves");
    if(project_options.llvm_terminal_returns && !project_options.llvm_memory_moves)
        throw std::runtime_error("--experimental-llvm-terminal-returns requires --experimental-llvm-memory-moves");
    if(project_options.llvm_terminal_jcc && !project_options.llvm_memory_moves)
        throw std::runtime_error("--experimental-llvm-terminal-jcc requires --experimental-llvm-memory-moves");
    if(project_options.llvm_terminal_register_jcc && !project_options.llvm_register_runs)
        throw std::runtime_error("--experimental-llvm-terminal-register-jcc requires --experimental-llvm-register-runs");
    if(project_options.llvm_shared_terminal_flags && !project_options.llvm_terminal_register_jcc)
        throw std::runtime_error("--experimental-llvm-shared-terminal-flags requires --experimental-llvm-terminal-register-jcc");
    if(project_options.llvm_terminal_jumps && !project_options.llvm_memory_moves)
        throw std::runtime_error("--experimental-llvm-terminal-jumps requires --experimental-llvm-memory-moves");
    if(project_options.llvm_memory_moves && !project_options.llvm_register_runs)
        throw std::runtime_error("--experimental-llvm-memory-moves requires --experimental-llvm-register-runs");
    if(project_options.llvm_register_runs && (!project_options.function_lift || !project_options.fast_codegen))
        throw std::runtime_error("--experimental-llvm-register-runs requires --function-lift and --fast-codegen");
    if(project_options.incremental_layout && !project_options.function_lift)
        throw std::runtime_error("--incremental-layout requires --function-lift");
    if(project_options.unity_standalone_ranges && !project_options.incremental_layout)
        throw std::runtime_error("--experimental-unity-standalone-ranges requires --incremental-layout");
    constexpr std::uint32_t default_range_kib=16;
    const auto range_kib=project_options.incremental_range_kib.value_or(default_range_kib);
    if(project_options.incremental_range_kib && !project_options.incremental_layout)
        throw std::runtime_error("--incremental-range-kib requires --incremental-layout");
    if(range_kib<4 || range_kib>128 || !std::has_single_bit(range_kib))
        throw std::runtime_error("--incremental-range-kib must be 4, 8, 16, 32, 64, or 128");
    if(project_options.refresh_project && !project_options.incremental_layout)
        throw std::runtime_error("--refresh-project requires --incremental-layout");
    if(!project_options.fast_x87_entries.empty()) {
        if(project_options.fast_x87)
            throw std::runtime_error("--fast-x87 and --fast-x87-entry cannot be combined");
        if(!project_options.function_lift || !project_options.fast_codegen)
            throw std::runtime_error("--fast-x87-entry requires --function-lift and --fast-codegen");
    }
    if(project_options.fast_x87_register_groups &&
       ((!project_options.fast_x87 && project_options.fast_x87_entries.empty()) ||
        !project_options.function_lift || !project_options.fast_codegen))
        throw std::runtime_error("--experimental-fast-x87-register-groups requires fast x87, --function-lift and --fast-codegen");
    if(!hot_entries.empty() && partial)throw std::runtime_error("hot blocks require strict project generation");
    if(graph.entry!=image.entry)throw std::runtime_error("program project requires the original PE entry point");
    if(graph.budget_exhausted || !graph.diagnostics.empty())throw std::runtime_error("project generation requires a complete, diagnostic-free graph");
    if(project_options.refresh_project) {
        if(!std::filesystem::is_regular_file(std::filesystem::symlink_status(output/project_output::project_index_name)))
            throw std::runtime_error("--refresh-project requires an existing Win2Win project generated with refresh support");
    } else if(std::filesystem::exists(output)) {
        throw std::runtime_error("project output directory already exists; generation never overwrites an existing tree");
    }
    std::set<Address> lifted_slots,lifted_entries;
    std::set<Address> thunk_calls;
    if(!modules.empty()) {
        const auto add_slot=[&](const Import& item) {
            auto dll=pe_module_name(item.dll);
            if(dll.find('.')==std::string::npos)dll+=".dll";
            if(std::none_of(modules.begin(),modules.end(),[&](const auto& module){return module.name==dll;}))return;
            const auto target=resolve_lifted_export(modules,dll,item.name);
            if(target.target.executable)lifted_slots.insert(item.iat);
        };
        const auto add_imports=[&](const Image& source) {
            for(const auto& item:source.imports)add_slot(item);
            for(const auto& item:source.delay_imports)add_slot(item.symbol);
        };
        add_imports(image);
        for(const auto& module:modules) {
            add_imports(module.image);
            lifted_entries.insert(module.image.exports.begin(),module.image.exports.end());
        }
        for(const auto& [pc,instruction]:graph.instructions) {
            if(instruction.flow!=Flow::call || !instruction.target || instruction.decoded.operand_width!=32)continue;
            const auto thunk=graph.instructions.find(*instruction.target);
            if(thunk!=graph.instructions.end() && thunk->second.flow==Flow::jump &&
               thunk->second.absolute_slot && lifted_slots.contains(*thunk->second.absolute_slot))
                thunk_calls.insert(pc);
        }
    }
    std::map<Address,std::vector<Address>> hot_blocks;
    std::map<Address,std::string> hot_bodies;
    for(const auto entry:hot_entries) {
        auto& addresses=hot_blocks[entry];
        auto pc=entry;
        for(unsigned n=0;n<16;++n) {
            const auto at=graph.instructions.find(pc);
            if(at==graph.instructions.end() || (pc>>12)!=(entry>>12))break;
            const auto& instruction=at->second;
            if(instruction.flow!=Flow::normal ||
               (instruction.decoded.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REPNE)) ||
               instruction.decoded.mnemonic==ZYDIS_MNEMONIC_CPUID ||
               instruction.decoded.mnemonic==ZYDIS_MNEMONIC_RDTSC ||
               lifted_entries.contains(pc))break;
            addresses.push_back(pc);
            hot_bodies.try_emplace(pc);
            pc=instruction.next();
        }
        if(addresses.size()<2)
            throw std::runtime_error("hot block requires at least two admitted straight-line instructions at "+hex(entry));
    }
    std::vector<Address> fn_entries;
    constexpr Address unity_range_bytes=128u*1024u;
    const auto source_range_bytes=range_kib*1024u;
    std::map<std::string,Address> unity_addresses;
    bool stable_fn_groups=false;
    if(project_options.function_lift || project_options.guest_symbols) {
        std::set<Address> entry_set;
        if(graph.instructions.contains(graph.entry))entry_set.insert(graph.entry);
        for(const auto a:graph.function_candidates)if(graph.instructions.contains(a))entry_set.insert(a);
        for(const auto a:graph.roots)if(graph.instructions.contains(a))entry_set.insert(a);
        for(const auto& [a,info]:project_options.semantic_index){(void)info;if(graph.instructions.contains(a))entry_set.insert(a);}
        if(!graph.instructions.empty() && (entry_set.empty() || graph.instructions.begin()->first < *entry_set.begin()))
            entry_set.insert(graph.instructions.begin()->first);
        fn_entries.assign(entry_set.begin(),entry_set.end());
    }
    std::set<Address> fast_x87_sites;
    if(!project_options.fast_x87_entries.empty()) {
        std::map<Address,std::span<const Address>> switch_targets;
        for(const auto& table:graph.recovered_tables)
            switch_targets.emplace(table.branch,table.targets);
        for(const auto entry:project_options.fast_x87_entries) {
            const auto first=std::lower_bound(fn_entries.begin(),fn_entries.end(),entry);
            if(first==fn_entries.end() || *first!=entry)
                throw std::runtime_error("--fast-x87-entry is not an emitted function entry: "+hex(entry));
            const auto end=std::next(first);
            std::vector<Address> work{entry};
            while(!work.empty()) {
                const auto pc=work.back();
                work.pop_back();
                if(pc<entry || (end!=fn_entries.end() && pc>=*end))continue;
                const auto it=graph.instructions.find(pc);
                if(it==graph.instructions.end() || !fast_x87_sites.insert(pc).second)continue;
                const auto& instruction=it->second;
                if(instruction.flow==Flow::normal || instruction.flow==Flow::call ||
                   instruction.flow==Flow::conditional)work.push_back(instruction.next());
                if(instruction.flow==Flow::conditional || instruction.flow==Flow::jump) {
                    if(instruction.target)work.push_back(*instruction.target);
                    else if(const auto table=switch_targets.find(pc);table!=switch_targets.end())
                        work.insert(work.end(),table->second.begin(),table->second.end());
                }
            }
        }
    }
    struct PageInsn {
        Address pc{};
        InstructionBytes raw_bytes;
        std::string effects;
        std::optional<BranchCondition> condition;
        Flow flow{Flow::normal};
        std::optional<Address> target;
        Address next{};
        bool unsupported{false};
        bool observes_entry{false};
        bool may_fault{false};
        bool needs_full_cpu{false};
        bool uses_fast_x87{false};
        bool supports_status_only_exit{false};
        bool register_branch_producer{false};
    };
    const auto emit_fallthrough=[](std::ostream& out,const PageInsn& instruction) {
        if(instruction.flow==Flow::normal)out<<"s.eip="<<number(instruction.next)<<";\n";
    };
    const bool defer_code_guard_faults=project_options.function_lift && project_options.fast_codegen;
    std::map<Address,std::vector<PageInsn>> page_insns;
    bool hot_uses_fast_x87=false,uses_deferred_division=false;
    struct PackedSseStatusEffect {
        std::string body;
        bool unaligned;
    };
    std::map<Address,PackedSseStatusEffect> packed_sse_status_effects;
    std::map<Address,lift_x87::RegisterEdit> x87_register_edits;
    bool uses_deferred_packed_sse=false,uses_deferred_unaligned_sse=false;
    std::vector<Address> unsupported_llvm_project_sites;
    std::map<Address,std::set<std::string>> declarations;std::set<Address> cpu_helper_pages;
    for(const auto& [pc,i]:graph.instructions) {
        LoweredInstruction lowered;
        std::optional<std::string> unsupported_reason;
        const bool fast_x87=project_options.fast_x87 || (!fast_x87_sites.empty() && fast_x87_sites.contains(pc));
        try{lowered=lift_instruction::lower(i,false,fast_x87);}catch(const std::exception& e) {
            const auto why="cannot translate "+hex(pc)+" ("+i.format()+"): "+e.what();
            if(!partial)throw std::runtime_error(why);
            unsupported_reason=why;
        }
        const auto page=pc>>12;
        if (i.decoded.mnemonic == ZYDIS_MNEMONIC_CPUID || i.decoded.mnemonic == ZYDIS_MNEMONIC_RDTSC)
            cpu_helper_pages.insert(page);
        if(auto declaration=lift_fp::native_declaration(i,lift_fp::Emission::generated_project))
            declarations[page].insert(std::move(*declaration));
        std::ostringstream body;
        const bool obs_entry=lifted_entries.contains(pc);
        if(obs_entry)body<<"wr::observe_lifted(s,wr::LiftedTransfer::entry,"<<number(pc)<<");\n";
        const bool observes_return=!lifted_slots.empty() && i.decoded.mnemonic==ZYDIS_MNEMONIC_RET &&
            i.decoded.operand_width==32;
        if(observes_return)body<<"const auto return_stack=s.r[wr::ESP];\n";
        std::optional<std::string> deferred_effect;
        bool can_defer_packed_sse=false;
        const auto hot=hot_bodies.find(pc);
        if(defer_code_guard_faults && hot==hot_bodies.end() && !unsupported_reason) {
            if(lowered.scalar_integer) {
                deferred_effect=lift_scalar_integer::render_deferred_division(*lowered.scalar_integer);
                uses_deferred_division|=deferred_effect.has_value();
                if(!deferred_effect && project_options.deferred_cpp_stack)
                    deferred_effect=lift_scalar_integer::render_deferred_multiply(*lowered.scalar_integer);
            } else if(project_options.deferred_cpp_stack) {
                if(lowered.scalar_transfer)
                    deferred_effect=lift_scalar_transfer::render_deferred_stack(*lowered.scalar_transfer);
                else if(lowered.control_transfer)
                    deferred_effect=lift_control_transfer::render_deferred(*lowered.control_transfer);
                else if(lowered.scalar_alu)
                    deferred_effect=lift_scalar_alu::render_deferred(*lowered.scalar_alu);
                else if(lowered.sse_move && !project_options.llvm_register_runs) {
                    if(auto effect=lift_sse_move::render_deferred_packed(*lowered.sse_move)) {
                        packed_sse_status_effects.emplace(pc,PackedSseStatusEffect{
                            std::move(*effect),lowered.sse_move->kind==lift_sse_move::Kind::packed});
                        can_defer_packed_sse=true;
                    }
                }
            }
        }
        if(unsupported_reason){emit_unsupported_instruction(body,*unsupported_reason);body<<'\n';}
        else if(deferred_effect)body<<*deferred_effect<<'\n';
        else if(!lowered.branch){emit_non_branch_statement(body,lowered);body<<'\n';}
        const bool unsupported=unsupported_reason.has_value();
        if(unsupported && project_options.llvm_register_runs)
            unsupported_llvm_project_sites.push_back(pc);
        const bool observes_indirect=!i.target && (i.flow==Flow::call || i.flow==Flow::jump);
        const bool observes_slot=i.absolute_slot && lifted_slots.contains(*i.absolute_slot);
        if(observes_indirect) {
            body<<"if(s.trace_indirect)wr::observe_lifted(s,wr::LiftedTransfer::"
                <<(i.flow==Flow::call?"indirect_call":"indirect_jump")<<','<<number(pc)<<",s.eip);\n";
        }
        if(observes_return)body<<"wr::observe_lifted(s,wr::LiftedTransfer::returned,return_stack);\n";
        if(observes_slot) {
            if(i.flow==Flow::call) {
                body<<"wr::observe_lifted(s,wr::LiftedTransfer::call,"<<number(*i.absolute_slot)
                    <<','<<number(i.next())<<");\n";
            } else if(i.flow==Flow::jump) {
                body<<"wr::observe_lifted_jump(s,"<<number(*i.absolute_slot)<<','<<number(pc)<<");\n";
            }
        } else if(thunk_calls.contains(pc)) {
            body<<"s.pending_lifted_thunk="<<number(*i.target)
                <<";s.pending_lifted_continuation="<<number(i.next())<<";\n";
        }
        // A status-only slice may run only typed operations whose guest
        // failures return before committing state. Exclude segmented addresses
        // because their runtime address calculation can itself throw.
        const auto operands=std::span(i.operands).first(i.decoded.operand_count);
        const bool segmented=std::ranges::any_of(operands,[](const auto& operand) {
            return operand.type==ZYDIS_OPERAND_TYPE_MEMORY &&
                   (operand.mem.segment==ZYDIS_REGISTER_FS || operand.mem.segment==ZYDIS_REGISTER_GS);
        });
        const auto* move=lowered.scalar_transfer
            ? std::get_if<lift_scalar_transfer::Move>(&*lowered.scalar_transfer) : nullptr;
        const bool cpp_memory_move=move &&
            (std::holds_alternative<lift_operands::MemoryOperand>(move->source)!=
             std::holds_alternative<lift_operands::MemoryOperand>(move->destination));
        const bool status_only=project_options.deferred_cpp_stack && !project_options.llvm_register_runs &&
            !segmented && i.flow!=Flow::call &&
            (deferred_effect || can_defer_packed_sse || cpp_memory_move || (i.flow==Flow::jump && i.target) ||
             (!lowered.may_fault && (lowered.scalar_transfer || lowered.scalar_alu || lowered.branch)));
        PageInsn pi{pc,i.bytes,std::move(body).str(),lowered.branch,i.flow,i.target,i.next(),
                    unsupported,obs_entry,lowered.may_fault,
                    lowered.needs_full_cpu || obs_entry || observes_return || observes_indirect ||
                    (observes_slot && (i.flow==Flow::call || i.flow==Flow::jump)) || thunk_calls.contains(pc),
                    lowered.uses_fast_x87,status_only,
                    project_options.llvm_terminal_register_jcc &&
                    lift_llvm_registers::is_register_branch_producer(lowered)};
        if(project_options.fast_x87_register_groups && lowered.x87 && !pi.needs_full_cpu &&
           !pi.unsupported && pi.flow==Flow::normal && hot==hot_bodies.end()) {
            if(auto edit=lift_x87::register_edit(*lowered.x87))
                x87_register_edits.emplace(pc,std::move(*edit));
        }
        if(hot!=hot_bodies.end()) {
            hot_uses_fast_x87|=pi.uses_fast_x87;
            std::ostringstream source;
            source<<"wr::check_code(m,s.eip,{";
            for(std::size_t n=0;n<i.bytes.size();++n) {
                if(n)source<<',';
                source<<unsigned(i.bytes[n]);
            }
            source<<"});\n"<<pi.effects;
            emit_fallthrough(source,pi);
            hot->second=std::move(source).str();
        }
        page_insns[page].push_back(std::move(pi));
    }
    const auto in_page=[&](Address page,Address dst){
        return (dst>>12)==page && graph.instructions.contains(dst);
    };
    const auto label_name=[](Address pc){
        std::ostringstream o;o<<"L_"<<std::hex<<pc;return o.str();
    };
    project_output::ProjectFiles files;std::ostringstream dispatch,cmake;
    constexpr auto generated_headers="#include <win2win/dispatch.hpp>\n#include <win2win/sse.hpp>\n";
    constexpr auto fast_x87_header="#include <win2win/fp_fast.hpp>\n";
    const auto pch_headers=std::string("<win2win/dispatch.hpp> <win2win/sse.hpp>")+
        (project_options.fast_x87?" <win2win/fp_fast.hpp>":"");
    dispatch<<"#include <win2win/dispatch.hpp>\n";
    cmake<<R"cmake(cmake_minimum_required(VERSION 3.20)
project(RecompiledProgram LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(WIN2WIN_SOURCE "" CACHE PATH "Path to a compatible Win2Win checkout")
if(NOT EXISTS "${WIN2WIN_SOURCE}/CMakeLists.txt")
  message(FATAL_ERROR "Set WIN2WIN_SOURCE to the Win2Win source tree")
endif()
set(win2win_runtime_header "${WIN2WIN_SOURCE}/include/win2win/generated_runtime_abi.hpp")
if(NOT EXISTS "${win2win_runtime_header}")
  message(FATAL_ERROR "WIN2WIN_SOURCE does not declare a generated runtime ABI. Use a compatible checkout or regenerate the project.")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${win2win_runtime_header}")
file(STRINGS "${win2win_runtime_header}" win2win_runtime_abi_line
     REGEX "^#define WR_GENERATED_RUNTIME_ABI [0-9]+$")
set(win2win_required_abi ")cmake"<<WR_GENERATED_RUNTIME_ABI<<R"cmake(")
if(NOT win2win_runtime_abi_line STREQUAL "#define WR_GENERATED_RUNTIME_ABI ${win2win_required_abi}")
  message(FATAL_ERROR "Win2Win runtime ABI mismatch. This project requires ABI ${win2win_required_abi}. Use a compatible checkout or regenerate the project.")
endif()

option(WIN2WIN_FAST_AVX2 "Enable AVX2 codegen on generated pages" OFF)
option(WIN2WIN_COMPACT_CODE "Optimize generated pages for size (/Os / -Os)" OFF)
option(WIN2WIN_LOCAL_FAST_CPU "Experiment with function-local integer CPU state in fast codegen" OFF)
option(WIN2WIN_PGO_GEN "Build with MSVC Profile-Guided Optimization instrumentation" OFF)
option(WIN2WIN_PGO_USE "Build with MSVC Profile-Guided Optimization profile" OFF)
if(WIN2WIN_PGO_GEN AND WIN2WIN_PGO_USE)
  message(FATAL_ERROR "WIN2WIN_PGO_GEN and WIN2WIN_PGO_USE are mutually exclusive")
endif()
set(win2win_pgo_link_option "")
if(WIN2WIN_PGO_GEN OR WIN2WIN_PGO_USE)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    message(FATAL_ERROR "Win2Win generated project PGO requires the Microsoft C++ compiler")
  endif()
  if(WIN2WIN_PGO_GEN)
    set(win2win_pgo_link_option /LTCG:PGINSTRUMENT)
  else()
    set(win2win_pgo_link_option /LTCG:PGOPTIMIZE)
  endif()
endif()

function(win2win_apply_codegen_options target)
  if(WIN2WIN_LOCAL_FAST_CPU)
    target_compile_definitions("${target}" PRIVATE WIN2WIN_LOCAL_FAST_CPU=1)
  endif()
  if(MSVC)
    target_compile_options("${target}" PRIVATE /bigobj)
    target_link_options("${target}" PRIVATE /OPT:REF /OPT:ICF)
    if(WIN2WIN_FAST_AVX2)
      target_compile_options("${target}" PRIVATE /arch:AVX2)
    endif()
    if(WIN2WIN_COMPACT_CODE)
      target_compile_options("${target}" PRIVATE /Os)
    endif()
    if(win2win_pgo_link_option)
      target_compile_options("${target}" PRIVATE /GL)
      target_link_options("${target}" PRIVATE "${win2win_pgo_link_option}")
    endif()
  else()
    if(WIN2WIN_FAST_AVX2)
      target_compile_options("${target}" PRIVATE -mavx2)
    endif()
    if(WIN2WIN_COMPACT_CODE)
      target_compile_options("${target}" PRIVATE -Os)
    endif()
  endif()
endfunction()

if(MSVC AND WIN2WIN_SANITIZERS)
  include("${WIN2WIN_SOURCE}/cmake/MSVCAddressSanitizer.cmake")
endif()
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
option(WIN2WIN_RUNTIME_ONLY_CORE "Omit compiler analysis and emission from the runtime core archive" ON)
add_subdirectory("${WIN2WIN_SOURCE}" win2win EXCLUDE_FROM_ALL)
add_executable(recompiled_program main.cpp dispatch.cpp
)cmake";
    std::vector<std::string> page_files;
    struct GuestCase { Address pc; std::string_view symbol; std::size_t offset; };
    struct SymbolLocation { std::string_view file,symbol; std::size_t line; };
    std::map<Address,SymbolLocation> locations;
    std::set<std::string> host_symbols;
    const auto record_guest_locations=[&](const std::string& name,const std::vector<GuestCase>& cases,
                                          std::size_t base_offset) {
        if(cases.empty())return;
        const auto file=files.find(name);
        const std::string_view source=file->second;
        std::size_t previous=0,line=1;
        for(const auto& entry:cases) {
            const auto offset=base_offset+entry.offset;
            if(offset<previous || offset>=source.size() || !graph.instructions.contains(entry.pc))
                throw std::runtime_error("invalid guest symbol location in "+name);
            line+=std::size_t(std::ranges::count(source.substr(previous,offset-previous),'\n'));
            if(!locations.emplace(entry.pc,SymbolLocation{file->first,entry.symbol,line}).second)
                throw std::runtime_error("duplicate guest symbol case in "+name);
            previous=offset;
        }
    };
    const auto local_successor_labels=[](std::size_t size,const auto& instruction_at,
                                         const auto& contains,bool chain_calls) {
        std::set<Address> labels;
        const auto add=[&](Address target) {
            if(contains(target))labels.insert(target);
        };
        for(std::size_t n=0;n<size;++n) {
            const auto& pi=instruction_at(n);
            if(pi.unsupported)continue;
            if(pi.flow==Flow::normal || (pi.flow==Flow::call && chain_calls))add(pi.next);
            if(!pi.target)continue;
            if(pi.flow==Flow::jump || pi.flow==Flow::call || pi.flow==Flow::conditional)add(*pi.target);
            if(pi.flow==Flow::conditional)add(pi.next);
        }
        return labels;
    };
    const auto emit_case_header=[&](std::ostream& out,Address pc,std::size_t index,
                                    std::string_view byte_table,std::size_t record,bool label,bool without_switch) {
        if(!without_switch)out<<"case "<<number(pc)<<": ";
        if(label)out<<label_name(pc)<<": ";
        out<<(defer_code_guard_faults?"{ if(!guard.before_deferred(":"{ guard.before(")
           <<number(pc)<<','<<index<<','<<byte_table<<'+'<<record
           <<",budget,completed || !run.first_instruction_prepaid";
        if(defer_code_guard_faults)out<<",run.code_guard_fault))return;\n";
        else out<<");\n";
    };
    const auto emit_body=[&](std::ostream& out,const PageInsn& instruction) {
        const bool full_cpu=instruction.needs_full_cpu;
        if(full_cpu)out<<"{wr::FullCpuScope _fc(cpu_out,s);auto& s=cpu_out;";
        out<<instruction.effects;
        emit_fallthrough(out,instruction);
        if(full_cpu)out<<'}';
    };
    const auto is_nonfaulting=[](const PageInsn& pi) {
        return !pi.unsupported && !pi.may_fault && !pi.needs_full_cpu;
    };
    const auto is_nonfaulting_straight=[&](const PageInsn& pi) {
        return is_nonfaulting(pi) && pi.flow==Flow::normal;
    };
    const auto begin_group=[](std::ostream& out,std::size_t count) {
        out<<"if(guard.region_current() && completed+"<<count<<"u<=limit && budget>="<<(count-1)<<"u){budget-="<<(count-1)<<"u;\n";
    };
    const auto retirement_label=[&](Address pc){return "retire_"+label_name(pc);};
    const auto register_jcc_tail_label=[&](Address pc){return "rj_"+label_name(pc);};
    const auto end_group=[&](std::ostream& out,const PageInsn& last,std::size_t count,const auto& contains,
                             std::set<Address>* pending_tails) {
        // An ordinary entry must still guard and execute its own instruction.
        // Only a successful group can jump directly to that instruction's retirement.
        if(pending_tails && last.flow==Flow::normal && !last.condition && !last.unsupported && contains(last.next)) {
            pending_tails->insert(last.pc);
            out<<"s.eip="<<number(last.next)<<';';
            if(count>1u)out<<"completed+="<<count-1u<<"u;";
            out<<"goto "<<retirement_label(last.pc)<<";}\n";
            return;
        }
        out<<"s.eip="<<number(last.next)<<";last_pc="<<number(last.pc)<<";completed+="<<count<<"u;"
           <<"if(completed==limit)return;"<<(contains(last.next)?"goto "+label_name(last.next)+";":"return;")<<"}\n";
    };
    std::size_t fast_x87_register_group_count=0;
    std::set<Address> x87_register_group_interiors;
    const auto emit_x87_register_group=[&](std::ostream& out,std::size_t begin,std::size_t size,
                                         const auto& instruction_at,const auto& contains,
                                         std::set<Address>* pending_tails) {
        const auto& first=instruction_at(begin);
        const auto edit=x87_register_edits.find(first.pc);
        if(edit==x87_register_edits.end() || x87_register_group_interiors.contains(first.pc))return;
        std::array<const lift_x87::RegisterEdit*,4> edits{&edit->second};
        std::size_t count=1;
        for(;count<edits.size() && begin+count<size;++count) {
            const auto& next=instruction_at(begin+count);
            if(instruction_at(begin+count-1).next!=next.pc || graph.blocks.contains(next.pc))break;
            const auto next_edit=x87_register_edits.find(next.pc);
            if(next_edit==x87_register_edits.end())break;
            edits[count]=&next_edit->second;
        }
        if(count<2)return;
        for(std::size_t n=1;n<count;++n)x87_register_group_interiors.insert(instruction_at(begin+n).pc);
        const auto& last=instruction_at(begin+count-1);
        out<<"if(guard.region_current() && completed+"<<count<<"u<=limit && budget>="<<(count-1)
           <<"u && wr::f87_try_register_group<";
        for(std::size_t n=0;n<count;++n)out<<(n?",":"")<<edits[n]->expression;
        out<<">(s.fp,"<<number(last.pc)<<','<<edits[count-1]->opcode<<")){budget-="<<(count-1)<<"u;\n";
        end_group(out,last,count,contains,pending_tails);
        ++fast_x87_register_group_count;
    };
    std::ostringstream llvm_register_declarations;
    std::vector<lift_llvm_registers::Definition> llvm_register_runs;
    struct LlvmModule {
        std::vector<lift_llvm_registers::Definition> definitions;
        bool uses_memory{};
        bool uses_narrow_memory{};
        bool uses_sse_memory{};
        bool uses_packed_sse_memory{};
        bool uses_unaligned_sse_memory{};
        bool uses_stack_memory{};
        bool standalone_call{};
    };
    std::map<std::string,LlvmModule> llvm_modules;
    bool uses_standalone_call=false,shared_call_declared=false;
    std::size_t llvm_exact_alias_count=0;
    std::size_t llvm_straight_groups=0,llvm_mixed_register_groups=0,llvm_branch_groups=0,llvm_memory_moves=0;
    std::size_t llvm_narrow_memory_moves=0;
    std::size_t llvm_sse_memory_moves=0,llvm_packed_sse_memory_moves=0,llvm_unaligned_sse_memory_moves=0;
    std::size_t llvm_packed_sse_memory_groups=0,llvm_packed_sse_memory_group_sites=0;
    std::size_t llvm_unaligned_sse_memory_group_sites=0;
    std::size_t llvm_memory_groups=0,llvm_mixed_memory_groups=0,llvm_cross_block_memory_groups=0;
    std::size_t llvm_terminal_returns=0,llvm_terminal_jcc=0,llvm_terminal_calls=0,llvm_terminal_jumps=0;
    std::size_t llvm_terminal_register_jcc=0,llvm_mixed_terminal_register_jcc=0;
    std::size_t llvm_scalar_memory_alu=0,llvm_scalar_memory_alu_writes=0,llvm_narrow_memory_alu_groups=0,llvm_stack_ops=0;
    std::set<Address> llvm_memory_group_sites;
    std::vector<Address> llvm_instruction_sites;
    const auto llvm_bridge_header=[](bool uses_memory,bool uses_narrow_memory,bool uses_sse_memory,
                                    bool uses_packed_sse_memory,bool uses_unaligned_sse_memory,
                                    bool uses_stack_memory)->std::string {
        if(!uses_memory)return {};
        std::string header="#include <win2win/generated_runtime_abi.hpp>\n"
                           "#if defined(WIN2WIN_LLVM_REGISTER_RUNS) || (defined(WIN2WIN_HW_FAULT_MEM) && defined(__clang__))\n"
                           "#if WR_LLVM_MEMORY_BRIDGE_ABI != 1\n"
                           "#error Experimental LLVM memory moves require memory bridge ABI 1\n"
                           "#endif\n";
        if(uses_narrow_memory)
            header+="#if WR_LLVM_NARROW_MEMORY_BRIDGE_ABI != 1\n"
                    "#error Experimental narrow LLVM memory moves require narrow memory bridge ABI 1\n"
                    "#endif\n";
        if(uses_sse_memory)
            header+="#if defined(WIN2WIN_LLVM_REGISTER_RUNS) && WR_LLVM_SSE_MEMORY_BRIDGE_ABI != 1\n"
                    "#error Experimental LLVM SSE memory moves require SSE memory bridge ABI 1\n"
                    "#endif\n";
        if(uses_packed_sse_memory)
            header+="#if defined(WIN2WIN_LLVM_REGISTER_RUNS) && WR_LLVM_PACKED_SSE_MEMORY_BRIDGE_ABI != 1\n"
                    "#error Experimental LLVM packed SSE memory moves require packed SSE memory bridge ABI 1\n"
                    "#endif\n";
        if(uses_unaligned_sse_memory)
            header+="#if defined(WIN2WIN_LLVM_REGISTER_RUNS) && WR_LLVM_UNALIGNED_SSE_MEMORY_BRIDGE_ABI != 1\n"
                    "#error Experimental LLVM unaligned SSE memory moves require unaligned SSE memory bridge ABI 1\n"
                    "#endif\n";
        if(uses_stack_memory)
            header+="#if defined(WIN2WIN_LLVM_REGISTER_RUNS) && WR_LLVM_STACK_MEMORY_BRIDGE_ABI != 1\n"
                    "#error Experimental LLVM stack operations require stack memory bridge ABI 1\n"
                    "#endif\n";
        return header+"#endif\n";
    };
    const auto append_llvm_module=[&](std::string stem,bool uses_memory,bool uses_narrow_memory,bool uses_sse_memory,
                                      bool uses_packed_sse_memory,bool uses_unaligned_sse_memory,
                                      bool uses_stack_memory) {
        if(llvm_register_runs.empty())return;
        auto& module=llvm_modules[std::move(stem)];
        module.definitions.insert(module.definitions.end(),std::make_move_iterator(llvm_register_runs.begin()),
                                  std::make_move_iterator(llvm_register_runs.end()));
        module.uses_memory|=uses_memory;
        module.uses_narrow_memory|=uses_narrow_memory;
        module.uses_sse_memory|=uses_sse_memory;
        module.uses_packed_sse_memory|=uses_packed_sse_memory;
        module.uses_unaligned_sse_memory|=uses_unaligned_sse_memory;
        module.uses_stack_memory|=uses_stack_memory;
        llvm_register_runs.clear();
    };
    const auto xmm_parameter=[](bool uses_xmm){return uses_xmm?",std::uint8_t*":"";};
    const auto xmm_argument=[](bool uses_xmm){return uses_xmm?",s.fp.bytes.data()+wr::xmm_offset(0)":"";};
    const auto emit_llvm_register_run=[&](std::ostream& out,std::size_t begin,std::size_t end,
                                         const auto& instruction_at) {
        if(!project_options.llvm_register_runs)return false;
        std::array<const Instruction*,16> instructions{};
        for(auto n=begin;n<end;++n)instructions[n-begin]=&graph.instructions.at(instruction_at(n).pc);
        const auto inputs=std::span(instructions).first(end-begin);
        std::ostringstream body;
        bool emitted=false,mixed=false;
        for(std::size_t offset=0;offset<inputs.size();) {
            const auto symbol="wr_llvm_run_"+label_name(inputs[offset]->address);
            auto ir=lift_llvm_registers::emit_register_prefix(symbol,inputs.subspan(offset));
            if(!project_options.llvm_mixed_register_runs && (!ir || ir->instruction_count!=inputs.size()))
                return false;
            if(ir) {
                llvm_register_runs.push_back(std::move(ir->definition));
                ++llvm_straight_groups;
                for(const auto* instruction:inputs.subspan(offset,ir->instruction_count))
                    llvm_instruction_sites.push_back(instruction->address);
                llvm_register_declarations<<"extern \"C\" void "<<symbol<<"(wr::U32*,wr::U32*,wr::U32*"
                                          <<xmm_parameter(ir->uses_xmm)<<");\n";
                body<<symbol<<"(s.r.data(),&s.flags,wr::track_defined_flags?&s.defined_flags:nullptr"
                    <<xmm_argument(ir->uses_xmm)<<");\n";
                offset+=ir->instruction_count;
                emitted=true;
            } else {
                // The surrounding guard already proved this instruction cannot fault.
                // Publish its ordinary C++ effects before entering another LLVM run.
                body<<instruction_at(begin+offset).effects<<'\n';
                ++offset;
                mixed=true;
            }
        }
        if(!emitted)return false;
        llvm_mixed_register_groups+=mixed;
        out<<"#ifdef WIN2WIN_LLVM_REGISTER_RUNS\n"<<body.view()<<"#else\n";
        return true;
    };
    const auto emit_branch_destinations=[&](std::ostream& out,Address taken,Address fallthrough,
                                           const auto& contains,std::string_view decision="taken") {
        out<<"if("<<decision<<"){"<<(contains(taken)?"goto "+label_name(taken)+";":"return;")
           <<"}else{"<<(contains(fallthrough)?"goto "+label_name(fallthrough)+";":"return;")<<"}\n}\n";
    };
    const auto emit_llvm_terminal_register_jcc=[&](std::ostream& out,std::size_t begin,
                                                      std::size_t end,const auto& instruction_at,
                                                      const auto& contains,std::set<Address>* pending_jcc_tails) {
        const auto& first=instruction_at(begin);
        const auto& last=instruction_at(end-1);
        const auto& branch=instruction_at(end);
        if(!last.register_branch_producer || branch.pc!=last.next || !branch.condition ||
           !branch.target || !is_nonfaulting(branch) ||
           graph.blocks.contains(branch.pc) || llvm_memory_group_sites.contains(branch.pc) ||
           llvm_memory_group_sites.contains(last.pc))return false;

        std::array<const Instruction*,16> prefix{};
        for(auto n=begin;n<end;++n)prefix[n-begin]=&graph.instructions.at(instruction_at(n).pc);
        const auto instructions=std::span(prefix).first(end-begin);
        const auto symbol="wr_llvm_register_jcc_"+label_name(instructions.front()->address);
        const bool allow_cpp_head=project_options.llvm_mixed_register_runs &&
            !llvm_memory_group_sites.contains(first.pc);
        auto ir=lift_llvm_registers::emit_register_branch(symbol,instructions,*branch.condition,
            project_options.llvm_shared_terminal_flags,project_options.llvm_exact_aliases,allow_cpp_head);
        if(!ir)return false;

        llvm_register_runs.push_back(std::move(ir->definition));
        ++llvm_terminal_register_jcc;
        llvm_mixed_terminal_register_jcc+=ir->cpp_head;
        for(const auto* instruction:instructions.subspan(ir->cpp_head?1u:0u))
            llvm_instruction_sites.push_back(instruction->address);
        llvm_instruction_sites.push_back(branch.pc);
        llvm_register_declarations<<"extern \"C\" wr::U32 "<<symbol<<"(wr::U32*,wr::U32*,wr::U32*"
                                  <<xmm_parameter(ir->uses_xmm)<<");\n";
        out<<"#ifdef WIN2WIN_LLVM_REGISTER_RUNS\n";
        const auto count=instructions.size()+1u;
        const bool shared=pending_jcc_tails && contains(branch.pc);
        begin_group(out,count);
        if(ir->cpp_head)out<<first.effects;
        out<<(shared?"shared_jcc_taken=":"const bool taken=")
           <<symbol<<"(s.r.data(),&s.flags,wr::track_defined_flags?&s.defined_flags:nullptr"
           <<xmm_argument(ir->uses_xmm)<<(ir->taken_when_zero?")==0;":")!=0;");
        if(shared) {
            pending_jcc_tails->insert(branch.pc);
            // The proof and prepaid group already covered this branch.
            out<<"completed+="<<instructions.size()<<"u;goto "<<register_jcc_tail_label(branch.pc)<<";}\n";
        } else {
            out<<"s.eip=taken?"<<number(*branch.target)<<':'<<number(branch.next)<<';'
               <<"last_pc="<<number(branch.pc)<<";completed+="<<count<<"u;if(completed==limit)return;";
            emit_branch_destinations(out,*branch.target,branch.next,contains);
        }
        out<<"#endif\n";
        return true;
    };

    const auto emit_straight_run=[&](std::ostream& out,std::size_t begin,std::size_t size,
                                      const auto& instruction_at,const auto& contains,
                                      std::set<Address>* pending_tails,bool cross_block_group,
                                      std::set<Address>* pending_jcc_tails) {
        const auto& first=instruction_at(begin);
        if(!is_nonfaulting_straight(first))return;
        if(begin>0 && !graph.blocks.contains(first.pc)) {
            const auto& previous=instruction_at(begin-1);
            if(first.pc==previous.next && is_nonfaulting_straight(previous))return;
        }

        std::size_t end=begin+1;
        while(end<size && end-begin<16u) {
            const auto& next=instruction_at(end);
            if(next.pc!=instruction_at(end-1).next || graph.blocks.contains(next.pc) ||
               !is_nonfaulting_straight(next))break;
            ++end;
        }
        const auto count=end-begin;
        const bool terminal_jcc=project_options.llvm_terminal_register_jcc && !cross_block_group &&
            count<16u && end<size &&
            emit_llvm_terminal_register_jcc(out,begin,end,instruction_at,contains,pending_jcc_tails);
        if(count<2u)return;
        begin_group(out,count);
        const bool has_llvm=!terminal_jcc && emit_llvm_register_run(out,begin,end,instruction_at);
        // The last instruction's state is observable even if the next block
        // overwrites it. Elide only flags killed inside the verified group.
        std::array<std::optional<std::string>,16> flag_free;
        auto flags_live=all_status_flags;
        for(auto n=end;n>begin;--n) {
            const auto& instruction=graph.instructions.at(instruction_at(n-1).pc);
            const auto overwritten=overwritten_status_flags(instruction);
            if(!flags_live.overlaps(overwritten))
                flag_free[n-1-begin]=omit_status_flags(instruction);
            flags_live.remove(overwritten);
            // Readers are conservatively live in both representations.
            const auto read=read_status_flags(instruction);
            flags_live.raw|=read;
            flags_live.defined|=read;
        }
        for(auto n=begin;n<end;++n) {
            if(const auto& effects=flag_free[n-begin])out<<*effects<<'\n';
            else out<<instruction_at(n).effects;
        }
        if(has_llvm)out<<"#endif\n";
        end_group(out,instruction_at(end-1),count,contains,pending_tails);
    };
    // Bound both the longest path and total emitted code. Any path that can
    // leave the slice or read unmaterialized flags invalidates the whole proof.
    struct FlagOverwritePath {
        std::vector<const PageInsn*> steps;
        const PageInsn* branch{};
        std::unique_ptr<FlagOverwritePath> taken,fallthrough;
        std::size_t longest{};
    };
    const auto find_flag_overwrite=[&](Address start,std::size_t size,const auto& instruction_at,
                                       const auto& contains,StatusFlagMask initial_flags,
                                       bool require_crossing) {
        constexpr std::size_t max_steps=8;
        std::size_t nodes_left=24;
        const auto walk=[&](const auto& self,Address pc,StatusFlagMask remaining_flags,
                            std::size_t steps_left,bool crossed_block) -> std::optional<FlagOverwritePath> {
            FlagOverwritePath path;
            while(steps_left && nodes_left && contains(pc)) {
                --steps_left;
                --nodes_left;
                std::size_t low=0,high=size;
                while(low<high) {
                    const auto mid=low+(high-low)/2;
                    if(instruction_at(mid).pc<pc)low=mid+1;
                    else high=mid;
                }
                if(low==size)return std::nullopt;
                const auto& step=instruction_at(low);
                if(step.pc!=pc || !is_nonfaulting(step))return std::nullopt;
                const auto& inst=graph.instructions.at(pc);
                if(remaining_flags.may_read(read_status_flags(inst)))return std::nullopt;
                if(step.condition && step.target) {
                    auto taken=self(self,*step.target,remaining_flags,steps_left,true);
                    if(!taken)return std::nullopt;
                    auto fallthrough=self(self,step.next,remaining_flags,steps_left,true);
                    if(!fallthrough)return std::nullopt;
                    path.branch=&step;
                    path.longest=path.steps.size()+1+std::max(taken->longest,fallthrough->longest);
                    path.taken=std::make_unique<FlagOverwritePath>(std::move(*taken));
                    path.fallthrough=std::make_unique<FlagOverwritePath>(std::move(*fallthrough));
                    return path;
                }
                crossed_block|=graph.blocks.contains(pc);
                path.steps.push_back(&step);
                if(step.flow==Flow::normal) {
                    remaining_flags.remove(overwritten_status_flags(inst));
                    if(!remaining_flags) {
                        if(require_crossing && !crossed_block)return std::nullopt;
                        path.longest=path.steps.size();
                        return path;
                    }
                    pc=step.next;
                } else if(step.flow==Flow::jump && step.target) {
                    crossed_block=true;
                    pc=*step.target;
                } else return std::nullopt;
            }
            return std::nullopt;
        };
        return walk(walk,start,initial_flags,max_steps,false);
    };
    const auto find_preferred_flag_overwrite=[&](Address start,std::size_t size,const auto& instruction_at,
                                                  const auto& contains,StatusFlagMask affected,
                                                  bool require_crossing) {
        if(affected.defined&~affected.raw) {
            // Preserve an existing longer group when modelling definitions
            // separately would exit it early and reintroduce dispatch guards.
            const StatusFlagMask conservative{affected.raw|affected.defined,0};
            if(auto path=find_flag_overwrite(start,size,instruction_at,contains,conservative,require_crossing))
                return path;
        }
        return find_flag_overwrite(start,size,instruction_at,contains,affected,require_crossing);
    };
    const auto emit_flag_overwrite_path=[&](const auto& self,std::ostream& out,
                                            const FlagOverwritePath& path,const auto& contains,
                                            std::size_t prefix_count,bool llvm_has_effects=false) -> void {
        if(llvm_has_effects)out<<"\n#ifndef WIN2WIN_LLVM_REGISTER_RUNS\n";
        for(const auto* step:path.steps) {
            out<<"s.eip="<<number(step->pc)<<";";
            out<<step->effects;
        }
        if(llvm_has_effects)out<<"\n#endif\n";
        const auto retired=prefix_count+path.steps.size();
        if(path.branch) {
            const auto& condition=*path.branch->condition;
            emit_branch_counter_update(out,condition);
            out<<"if("<<render_branch_predicate(condition)<<"){";
            self(self,out,*path.taken,contains,retired+1);
            out<<"}else{";
            self(self,out,*path.fallthrough,contains,retired+1);
            out<<'}';
            return;
        }
        const auto& last=*path.steps.back();
        out<<"budget-="<<retired-1<<"u;s.eip="<<number(last.next)<<";last_pc="<<number(last.pc)
           <<";completed+="<<retired<<"u;if(completed==limit)return;"
           <<(contains(last.next)?"goto "+label_name(last.next)+";":"return;");
    };
    const auto emit_llvm_branch=[&](std::ostream& out,const Instruction& compare,
                                    const BranchCondition& condition,const FlagOverwritePath& taken,
                                    const FlagOverwritePath& fallthrough) {
        if(!project_options.llvm_register_runs || taken.branch || fallthrough.branch)return false;
        const auto instructions=[&](const FlagOverwritePath& path) {
            std::vector<const Instruction*> result;
            result.reserve(path.steps.size());
            for(const auto* step:path.steps)result.push_back(&graph.instructions.at(step->pc));
            return result;
        };
        const auto symbol="wr_llvm_branch_"+label_name(compare.address);
        auto ir=lift_llvm_registers::emit_branch(symbol,compare,condition,
                                                      instructions(taken),instructions(fallthrough));
        if(!ir)return false;
        llvm_register_runs.push_back(std::move(ir->definition));
        ++llvm_branch_groups;
        llvm_instruction_sites.push_back(compare.address);
        llvm_instruction_sites.push_back(compare.next());
        for(const auto* step:taken.steps)llvm_instruction_sites.push_back(step->pc);
        for(const auto* step:fallthrough.steps)llvm_instruction_sites.push_back(step->pc);
        llvm_register_declarations<<"extern \"C\" wr::U32 "<<symbol<<"(wr::U32*,wr::U32*,wr::U32*"
                                  <<xmm_parameter(ir->uses_xmm)<<");\n";
        out<<"#ifdef WIN2WIN_LLVM_REGISTER_RUNS\nconst bool take_branch="<<symbol
           <<"(s.r.data(),&s.flags,wr::track_defined_flags?&s.defined_flags:nullptr"
           <<xmm_argument(ir->uses_xmm)<<")!=0;\n#else\n";
        return true;
    };
    std::size_t cross_block_flag_groups=0;
    const auto emit_cross_block_flags=[&](std::ostream& out,std::size_t index,std::size_t size,
                                           const auto& instruction_at,const auto& contains) {
        const auto& first=instruction_at(index);
        if(!project_options.function_lift || !project_options.fast_codegen ||
           !is_nonfaulting_straight(first) || index+1==size)return false;
        const auto& inst=graph.instructions.at(first.pc);
        const auto affected=overwritten_status_flags(inst);
        if(!affected)return false;
        const auto effects=omit_status_flags(inst);
        if(!effects)return false;
        const auto& branch=instruction_at(index+1);
        if(branch.pc!=first.next || !branch.condition) {
            const auto path=find_preferred_flag_overwrite(first.next,size,instruction_at,contains,affected,true);
            if(!path)return false;
            ++cross_block_flag_groups;
            out<<"if(guard.region_current() && completed+"<<path->longest+1
               <<"u<=limit && budget>="<<path->longest<<"u){\n";
            out<<*effects<<'\n';
            emit_flag_overwrite_path(emit_flag_overwrite_path,out,*path,contains,1);
            out<<"}\n";
            return true;
        }
        if(!branch.target || !is_nonfaulting(branch))return false;
        const auto comparison=compare_predicate(inst,*branch.condition);
        if(!comparison && affected.may_read(read_status_flags(graph.instructions.at(branch.pc))))return false;
        const auto taken=find_preferred_flag_overwrite(*branch.target,size,instruction_at,contains,affected,false);
        const auto fallthrough=find_preferred_flag_overwrite(branch.next,size,instruction_at,contains,affected,false);
        if(!taken || !fallthrough)return false;
        ++cross_block_flag_groups;
        const auto max_path=std::max(taken->longest,fallthrough->longest);
        out<<"if(guard.region_current() && completed+"<<max_path+2<<"u<=limit && budget>="<<max_path+1<<"u){\n";
        const bool has_llvm=comparison && emit_llvm_branch(out,inst,*branch.condition,*taken,*fallthrough);
        std::string predicate;
        if(comparison) {
            predicate=*comparison;
        } else {
            out<<*effects<<'\n';
            emit_branch_counter_update(out,*branch.condition,"\n");
            predicate=render_branch_predicate(*branch.condition);
        }
        if(has_llvm)out<<"const bool take_branch=("<<predicate<<");\n#endif\n";
        out<<"if("<<(has_llvm?"take_branch":predicate)<<"){";
        emit_flag_overwrite_path(emit_flag_overwrite_path,out,*taken,contains,2,has_llvm);
        out<<"}else{";
        emit_flag_overwrite_path(emit_flag_overwrite_path,out,*fallthrough,contains,2,has_llvm);
        out<<"}}\n";
        return true;
    };
    const auto emit_conditional_branch=[&](std::ostream& out,const PageInsn& pi,const auto& contains,bool shared) {
        if(pi.observes_entry)
            out<<"{wr::FullCpuScope _fc(cpu_out,s);wr::observe_lifted(cpu_out,wr::LiftedTransfer::entry,"<<number(pi.pc)<<");}\n";
        const auto& condition=*pi.condition;
        emit_branch_counter_update(out,condition,"\n");
        const std::string_view decision=shared?"shared_jcc_taken":"taken";
        if(!shared)out<<"const bool ";
        out<<decision<<"=("<<render_branch_predicate(condition)<<");";
        if(shared)out<<"\n#ifdef WIN2WIN_LLVM_REGISTER_RUNS\n"<<register_jcc_tail_label(pi.pc)<<":\n#endif\n";
        out<<"s.eip="<<decision<<'?'<<number(*pi.target)<<':'<<number(pi.next)<<";\n"
           <<"last_pc="<<number(pi.pc)<<";if(++completed==limit)return;\n";
        emit_branch_destinations(out,*pi.target,pi.next,contains,decision);
    };
    const auto direct_call_tail=[&label_name](Address pc) {return "call_tail_"+label_name(pc);};
    const auto emit_llvm_memory_run=[&](std::ostream& out,std::size_t begin,std::size_t size,
                                        const auto& instruction_at,const auto& contains,std::string_view outside_slice,
                                        std::set<Address>* pending_tails) {
        const auto& first=instruction_at(begin);
        if(!project_options.llvm_memory_moves || llvm_memory_group_sites.contains(first.pc))return;
        std::array<const Instruction*,8> instructions{};
        std::size_t available=0;
        auto cross_block_at=instructions.size();
        bool has_access=false;
        for(std::size_t n=begin;n<size && available<instructions.size();++n) {
            const auto& next=instruction_at(n);
            const bool append_return=project_options.llvm_terminal_returns && next.flow==Flow::ret;
            const bool append_jcc=project_options.llvm_terminal_jcc && next.condition && next.target &&
                lift_llvm_registers::terminal_branch_test(*next.condition).has_value();
            const bool append_call=project_options.llvm_terminal_calls && next.flow==Flow::call && next.target;
            const bool append_jump=project_options.llvm_terminal_jumps && next.flow==Flow::jump && next.target;
            const bool terminal=append_call || (n>begin && (append_return || append_jcc || append_jump));
            if(next.unsupported || next.needs_full_cpu || (next.flow!=Flow::normal && !terminal))break;
            if(n!=begin) {
                if(next.pc!=instruction_at(n-1).next)break;
                if(terminal && cross_block_at!=instructions.size())break;
                if(graph.blocks.contains(next.pc)) {
                    // Keep the target's normal entry. Only the checked prefix may
                    // carry state into one contiguous, non-observed successor.
                    if(!project_options.function_lift || !project_options.fast_codegen ||
                       !has_access || terminal || cross_block_at!=instructions.size())break;
                    cross_block_at=available;
                }
            }
            const auto& instruction=graph.instructions.at(next.pc);
            has_access|=next.may_fault;
            instructions[available++]=&instruction;
            if(terminal)break;
        }
        if(!has_access)return;
        const auto symbol="wr_llvm_memory_run_"+label_name(first.pc);
        const auto inputs=std::span(instructions).first(available);
        const bool allow_packed=project_options.llvm_packed_memory_runs;
        auto emission=lift_llvm_registers::emit_memory_run(symbol,inputs,cross_block_at,allow_packed);
        if(emission && emission->instruction_count>cross_block_at && !emission->fallthrough_uses_address) {
            // The successor keeps its original entry. Avoid duplicating its
            // memory code if that entry can lower every instruction in the tail.
            // Keep established cross-block groups when a lone ALU read is the only new alternative.
            constexpr bool allow_standalone_alu_read=false;
            const auto tail=inputs.subspan(cross_block_at,emission->instruction_count-cross_block_at);
            const auto standalone=lift_llvm_registers::emit_memory_run(symbol,tail,tail.size(),allow_packed,
                                                                       allow_standalone_alu_read);
            if((standalone && standalone->instruction_count==tail.size()) ||
               (tail.size()==1 && lift_llvm_registers::emit_memory_move(symbol,*tail.front()))) {
                auto prefix=lift_llvm_registers::emit_memory_run(symbol,inputs.first(cross_block_at),
                                                               cross_block_at,allow_packed,allow_standalone_alu_read);
                if(prefix && prefix->instruction_count==cross_block_at)emission=std::move(prefix);
                else if(cross_block_at==1 && lift_llvm_registers::emit_memory_move(symbol,*inputs.front()))return;
            }
        }
        if(!emission)return;
        ++llvm_memory_groups;
        llvm_packed_sse_memory_groups+=emission->packed_sse_count!=0;
        llvm_packed_sse_memory_group_sites+=emission->packed_sse_count;
        llvm_unaligned_sse_memory_group_sites+=emission->unaligned_sse_count;
        llvm_scalar_memory_alu+=emission->scalar_memory_alu_count;
        llvm_scalar_memory_alu_writes+=emission->scalar_memory_alu_writes;
        llvm_stack_ops+=emission->stack_count;
        llvm_narrow_memory_alu_groups+=emission->uses_narrow_alu_load;
        const auto count=emission->instruction_count;
        llvm_cross_block_memory_groups+=count>cross_block_at;
        llvm_mixed_memory_groups+=emission->memory_count!=count;
        using lift_llvm_registers::MemoryRunExit;
        llvm_terminal_returns+=emission->exit==MemoryRunExit::near_return;
        llvm_terminal_jcc+=emission->exit==MemoryRunExit::conditional;
        llvm_terminal_calls+=emission->exit==MemoryRunExit::direct_call;
        llvm_terminal_jumps+=emission->exit==MemoryRunExit::direct_jump;
        const bool dynamic_eip=emission->exit==MemoryRunExit::near_return || emission->exit==MemoryRunExit::conditional;
        const bool standalone_call=count==1 && emission->exit==MemoryRunExit::direct_call;
        if(standalone_call) {
            uses_standalone_call=true;
            if(!shared_call_declared) {
                llvm_register_declarations<<"extern \"C\" wr::U32 wr_llvm_standalone_call("
                                            "wr::U32*,const wr::FlatMem*,wr::U32) noexcept;\n";
                shared_call_declared=true;
            }
        } else {
            llvm_register_runs.push_back(std::move(emission->definition));
            llvm_register_declarations<<"extern \"C\" wr::U32 "<<symbol
                                      <<"(wr::U32*,const wr::FlatMem*,wr::U32*,wr::U32*";
            if(dynamic_eip)llvm_register_declarations<<",wr::U32*";
            llvm_register_declarations<<xmm_parameter(emission->uses_xmm)<<");\n";
        }
        out<<"#ifdef WIN2WIN_LLVM_REGISTER_RUNS\n";
        // The case guard already checked the bytes of a standalone instruction.
        if(count==1)out<<"{\n";
        else begin_group(out,count);
        for(std::size_t n=0;n<count;++n) {
            const auto pc=instructions[n]->address;
            llvm_instruction_sites.push_back(pc);
            // Side entries retain their independent LLVM groups and fallbacks.
            if(n<cross_block_at)llvm_memory_group_sites.insert(pc);
        }
        const auto fixed_fault=emission->single_fault_ordinal;
        out<<"if(";
        if(!fixed_fault)out<<"const auto fault=";
        if(standalone_call)out<<"wr_llvm_standalone_call(&s.r[wr::ESP],&fm,"<<number(first.next);
        else {
            out<<symbol<<"(s.r.data(),&fm,&s.flags,wr::track_defined_flags?&s.defined_flags:nullptr";
            if(dynamic_eip)out<<",&s.eip";
            out<<xmm_argument(emission->uses_xmm);
        }
        out<<")){\n";
        // The first instruction was charged by the caller or the normal guard.
        // Refund the rest of the prepaid group after the faulting instruction.
        if(fixed_fault) {
            const auto retired=*fixed_fault-1u;
            if(const auto refund=count-*fixed_fault)out<<"budget+="<<refund<<"u;";
            out<<"s.eip="<<number(instructions[retired]->address)<<';';
            if(retired)out<<"last_pc="<<number(instructions[retired-1]->address)
                          <<";completed+="<<retired<<"u;";
        } else {
            out<<"static constexpr wr::U32 pcs[]={";
            for(std::size_t n=0;n<count;++n) {
                if(n)out<<',';
                out<<number(instructions[n]->address);
            }
            out<<"};\nconst auto retired=fault-1u;budget+="<<count<<"u-fault;"
               <<"s.eip=pcs[retired];if(retired)last_pc=pcs[retired-1u];completed+=retired;";
        }
        out<<"run.llvm_memory_fault_pending=true;return;}\n";
        const auto& last=instruction_at(begin+count-1);
        if(emission->exit==MemoryRunExit::near_return) {
            out<<"last_pc="<<number(last.pc)<<";completed+="<<count<<"u;"
               <<"if(completed==limit || "<<outside_slice<<")return;continue;}\n";
        } else if(emission->exit==MemoryRunExit::conditional) {
            out<<"last_pc="<<number(last.pc)<<";completed+="<<count<<"u;"
               <<"if(completed==limit)return;const bool taken=s.eip=="<<number(*last.target)<<";";
            emit_branch_destinations(out,*last.target,last.next,contains);
        } else if(emission->exit==MemoryRunExit::direct_call) {
            out<<"s.eip="<<number(*last.target)<<";last_pc="<<number(last.pc)<<";completed+="<<count
               <<"u;if(completed==limit)return;goto "<<direct_call_tail(last.pc)<<";}\n";
        } else if(emission->exit==MemoryRunExit::direct_jump) {
            out<<"s.eip="<<number(*last.target)<<";last_pc="<<number(last.pc)<<";completed+="<<count<<"u;";
            if(contains(*last.target))out<<"if(completed==limit)return;goto "<<label_name(*last.target)<<";}\n";
            else out<<"return;}\n";
        } else end_group(out,last,count,contains,pending_tails);
        out<<"#endif\n";
    };
    const auto emit_llvm_memory_move=[&](std::ostream& out,const PageInsn& pi) {
        if(!project_options.llvm_memory_moves || pi.unsupported || !pi.may_fault || pi.needs_full_cpu)
            return false;
        const auto symbol="wr_llvm_move_"+label_name(pi.pc);
        auto emission=lift_llvm_registers::emit_memory_move(symbol,graph.instructions.at(pi.pc));
        if(!emission)return false;
        ++llvm_memory_moves;
        llvm_narrow_memory_moves+=emission->narrow;
        llvm_sse_memory_moves+=emission->uses_xmm;
        llvm_packed_sse_memory_moves+=emission->packed_sse;
        llvm_unaligned_sse_memory_moves+=emission->unaligned_sse;
        llvm_instruction_sites.push_back(pi.pc);
        // An interrupted group uses the ordinary instruction cases, including
        // its first instruction when the group guard cannot run it.
        const bool grouped=llvm_memory_group_sites.contains(pi.pc);
        if(!grouped) {
            llvm_register_runs.push_back(std::move(emission->definition));
            llvm_register_declarations<<"extern \"C\" wr::U32 "<<symbol<<"(wr::U32*,const wr::FlatMem*"
                                      <<xmm_parameter(emission->uses_xmm)<<");\n";
            out<<"#ifdef WIN2WIN_LLVM_REGISTER_RUNS\nif("<<symbol
               <<"(s.r.data(),&fm"<<xmm_argument(emission->uses_xmm)<<")){run.llvm_memory_fault_pending=true;return;}\n";
            emit_fallthrough(out,pi);
        }
        if(!grouped)out<<"#else\n";
        return !grouped;
    };
    const auto emit_deferred_move=[&](std::ostream& out,const PageInsn& pi) {
        if(!defer_code_guard_faults || pi.unsupported || !pi.may_fault || pi.needs_full_cpu)return false;
        const auto transfer=lift_scalar_transfer::lower(graph.instructions.at(pi.pc));
        const auto* move=transfer?std::get_if<lift_scalar_transfer::Move>(&*transfer):nullptr;
        if(!move)return false;
        const auto* from=std::get_if<lift_operands::MemoryOperand>(&move->source);
        const auto* to=std::get_if<lift_operands::MemoryOperand>(&move->destination);
        if(bool(from)==bool(to))return false;
        const auto& memory=from?*from:*to;
        if(memory.width!=8 && memory.width!=16 && memory.width!=32)return false;
        const auto address=lift_operands::render_address(memory.address);
        const auto width=std::to_string(memory.width);
        constexpr auto fault=lift_operands::defer_memory_failure;
        if(from) {
            out<<"{wr::U32 value;if(!wr::detail::load_flat_deferred(fm,"<<address<<','<<width<<",value"<<fault;
            const auto value=move->sign_extend_width
                ?"wr::sign_extend(value,"+std::to_string(move->sign_extend_width)+")":"value";
            out<<lift_operands::render_write(move->destination,value)<<'}';
        } else {
            out<<"if(!wr::detail::store_flat_deferred(fm,"<<address<<','
               <<lift_operands::render_read(move->source)<<','<<width<<fault;
        }
        emit_fallthrough(out,pi);
        return true;
    };
    const auto emit_case_effects=[&](std::ostream& out,const PageInsn& pi,bool publish_last_pc=true) {
        const bool has_llvm=emit_llvm_memory_move(out,pi);
        if(!emit_deferred_move(out,pi))emit_body(out,pi);
        if(has_llvm)out<<"#endif\n";
        if(publish_last_pc)out<<"last_pc="<<number(pi.pc)<<";";
    };
    const auto emit_fixed_successor=[&](std::ostream& out,const PageInsn& pi,Address target,
                                        const auto& contains,bool shared_retirement=false) {
        if(shared_retirement) {
            // Put fallback declarations in an inner scope. Grouped execution
            // enters the common tail only after that scope has ended.
            out<<"{\n";
            emit_case_effects(out,pi,false);
            out<<"}\n"<<retirement_label(pi.pc)<<":\nlast_pc="<<number(pi.pc)<<';';
        } else emit_case_effects(out,pi);
        if(contains(target))out<<"if(++completed==limit)return;goto "<<label_name(target)<<"; }\n";
        else out<<"++completed;return; }\n";
    };
    const auto emit_unhandled_case=[&](std::ostream& out,const PageInsn& pi,std::string_view outside_slice) {
        emit_case_effects(out,pi);
        out<<"if(++completed==limit || "<<outside_slice<<")return;continue; }\n";
    };
    const auto emit_call_completion=[&](std::ostream& out,const PageInsn& pi) {
        emit_case_effects(out,pi);
        out<<"if(++completed==limit)return;";
    };
    const auto emit_chained_call=[&](std::ostream& out,std::string_view callee,Address continuation) {
        out<<"run.completed=completed;run.last_pc=last_pc;++run.call_depth;"
           <<callee<<"(s,cpu_out,fm,m,budget,run);"
           <<"--run.call_depth;completed=run.completed;last_pc=run.last_pc;";
        if(defer_code_guard_faults)
            out<<"if(run.llvm_memory_fault_pending || run.code_guard_fault!=wr::CodeGuardFault::none)return;";
        out<<"if(s.eip=="<<number(continuation)<<" && completed<limit)goto "<<label_name(continuation)<<";";
    };
    struct SliceCases {
        std::string_view byte_table,host_symbol;
        const std::set<Address>& local_labels;
        std::vector<GuestCase>& guest_cases;
        bool without_switch{};
        std::set<Address>* pending_retirement_tails{};
        std::set<Address>* pending_register_jcc_tails{};
    };
    const auto emit_instruction_case=[&](std::ostream& out,const SliceCases& slice,
                                         std::size_t index,std::size_t size,std::size_t record,
                                         const auto& instruction_at,const auto& contains,std::string_view outside_slice) {
        const auto& pi=instruction_at(index);
        if(project_options.guest_symbols)
            slice.guest_cases.push_back({pi.pc,slice.host_symbol,std::size_t(out.tellp())});
        emit_case_header(out,pi.pc,index,slice.byte_table,record,slice.local_labels.contains(pi.pc),slice.without_switch);
        if(project_options.fast_x87_register_groups && pi.uses_fast_x87)
            emit_x87_register_group(out,index,size,instruction_at,contains,slice.pending_retirement_tails);
        emit_llvm_memory_run(out,index,size,instruction_at,contains,outside_slice,slice.pending_retirement_tails);
        const bool cross_block_group=emit_cross_block_flags(out,index,size,instruction_at,contains);
        emit_straight_run(out,index,size,instruction_at,contains,slice.pending_retirement_tails,cross_block_group,
                          slice.pending_register_jcc_tails);
        if(pi.unsupported)return false;
        if(pi.condition) {
            const bool shared=slice.pending_register_jcc_tails && slice.pending_register_jcc_tails->erase(pi.pc)!=0;
            emit_conditional_branch(out,pi,contains,shared);
        } else if(pi.flow==Flow::normal) {
            const bool shared=slice.pending_retirement_tails && slice.pending_retirement_tails->erase(pi.pc)!=0;
            emit_fixed_successor(out,pi,pi.next,contains,shared);
        } else if(pi.flow==Flow::jump && pi.target)
            emit_fixed_successor(out,pi,*pi.target,contains);
        else return false;
        return true;
    };
    const auto sanitize_ident=[](const std::string& raw,std::size_t max_len=56)->std::string {
        std::string out;
        out.reserve(std::min(raw.size(),max_len));
        bool prev_us=false;
        for(unsigned char c:raw) {
            if(std::isalnum(c)){out.push_back(char(c));prev_us=false;}
            else if(!prev_us && !out.empty()){out.push_back('_');prev_us=true;}
            if(out.size()>=max_len)break;
        }
        while(!out.empty() && out.back()=='_')out.pop_back();
        return out;
    };
    const auto emit_guard_record=[](std::ostream& out,const PageInsn& pi,
                                    std::optional<Address> region_base,std::size_t& offset,
                                    std::uint64_t* contiguous_pc=nullptr) {
        if(contiguous_pc && *contiguous_pc!=pi.pc) {
            out<<"0,";
            ++offset;
        }
        if(region_base && (!contiguous_pc || *contiguous_pc!=pi.pc)) {
            const Address delta=pi.pc-*region_base;
            out<<(delta&0xffu)<<','<<((delta>>8)&0xffu)<<',';
            offset+=2;
        }
        const auto record=offset;
        out<<pi.raw_bytes.size()<<',';
        for(const auto b:pi.raw_bytes)out<<unsigned(b)<<',';
        offset+=1+pi.raw_bytes.size();
        if(contiguous_pc)*contiguous_pc=std::uint64_t(pi.pc)+pi.raw_bytes.size();
        return record;
    };
    const auto emit_slice_declaration=[](std::ostream& out,std::string_view symbol,bool status_only=false) {
        out<<"void "<<symbol<<"(wr::FastCpu&,wr::Cpu&,wr::FlatMem&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&)"
           <<(status_only?" noexcept":"")<<";\n";
    };
    const auto emit_slice_guard_table=[](std::ostream& out,std::string_view byte_table,std::string_view proof,
                                         std::string_view records) {
        out<<"namespace {\n"
           <<"static constexpr std::uint8_t "<<byte_table<<"[]={"<<records<<"};\n";
        if(!proof.empty())out<<"constinit wr::CodeRegionProof "<<proof<<";\n";
        out<<"}\n";
    };
    const auto emit_slice_open=[&](std::ostream& out,std::string_view symbol,
                                   Address base,std::string_view byte_table,std::string_view proof,
                                   std::optional<Address> fast_entry={},bool single_case=false,
                                   bool local_cpu=false,bool packed_guards=false,
                                   std::span<const PageInsn* const> linear_resume={},bool status_only=false,
                                   bool shared_register_jcc=false) {
        out<<"void "<<symbol<<"(wr::FastCpu& "<<(local_cpu?"parent_state":"s")
           <<",wr::Cpu& cpu_out,wr::FlatMem& fm,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run)"
           <<(status_only?" noexcept":"")<<" {\n";
        if(local_cpu) {
            out<<"#ifdef WIN2WIN_LOCAL_FAST_CPU\n";
            if(status_only)out<<"wr::FastCpu s(parent_state);\n";
            else out<<"wr::LocalFastCpu local{parent_state};auto& s=local.state;\n";
            out<<"#else\nauto& s=parent_state;\n#endif\n";
        }
        out<<"unsigned completed=run.completed;wr::U32 last_pc=run.last_pc;const unsigned limit=run.limit;\n";
        if(shared_register_jcc)out<<"[[maybe_unused]] bool shared_jcc_taken{};\n";
        if(!status_only)out<<"wr::PageSliceProgress progress{run,completed,last_pc};\n";
        out<<"wr::LiftedCodeGuard guard(m,"<<number(base)<<','<<byte_table;
        if(proof.empty())out<<",false";
        else if(packed_guards)out<<",wr::CodeGuardRecords::contiguous,&"<<proof;
        else out<<",true,&"<<proof;
        out<<");\n";
        if(status_only)out<<"[&]() noexcept {\n";
        if(fast_entry && !single_case && linear_resume.empty())
            out<<"if(s.eip=="<<number(*fast_entry)<<")goto "<<label_name(*fast_entry)<<";\n";
        out<<"for(;;) {\n";
        if(single_case)out<<"if(s.eip!="<<number(*fast_entry)<<")return;\n";
        else if(!linear_resume.empty()) {
            out<<"if(s.eip!="<<number(*fast_entry)<<"){\n";
            for(const auto* pi:linear_resume)
                out<<"if(s.eip=="<<number(pi->pc)<<")goto "<<label_name(pi->pc)<<";\n";
            out<<"return;\n}\n";
        } else out<<"switch(s.eip) {\n";
    };
    constexpr std::string_view slice_epilogue="default:return;\n}}}\n";
    const auto emit_slice_dispatch=[&](std::ostream& out,const auto& emit_lookup,bool uses_indirect_cache=false) {
        if(defer_code_guard_faults)
            out<<"#include <win2win/generated_runtime_abi.hpp>\n"
               <<"#if WR_DEFERRED_CODE_GUARD_ABI != 1 || WR_DEFERRED_CPP_MEMORY_ABI != 1\n"
               <<"#error Fast function slices require deferred code guard and C++ memory ABI 1\n#endif\n";
        if(uses_deferred_division)
            out<<"#if WR_DEFERRED_DIVISION_ABI != 1\n"
               <<"#error Deferred DIV and IDIV require division fault ABI 1\n#endif\n";
        if(project_options.deferred_cpp_stack)
            out<<"#if WR_DEFERRED_CPP_STACK_ABI != 1\n"
               <<"#error Experimental deferred C++ stack lowering requires stack fault ABI 1\n#endif\n"
               <<"#if defined(WIN2WIN_HW_FAULT_MEM) && WR_HW_CHECKED_MEMORY_SPAN_ABI != 1\n"
               <<"#error Deferred C++ hardware memory faults require checked memory spans ABI 1\n#endif\n";
        if(uses_deferred_packed_sse)
            out<<"#if WR_LLVM_PACKED_SSE_MEMORY_BRIDGE_ABI != 1\n"
               <<"#error Deferred C++ packed SSE moves require packed SSE memory bridge ABI 1\n#endif\n";
        if(uses_deferred_unaligned_sse)
            out<<"#if WR_LLVM_UNALIGNED_SSE_MEMORY_BRIDGE_ABI != 1\n"
               <<"#error Deferred C++ unaligned SSE moves require unaligned SSE memory bridge ABI 1\n#endif\n";
        if(project_options.llvm_memory_moves)
            out<<"#if defined(WIN2WIN_LLVM_REGISTER_RUNS) && WR_LLVM_DEFERRED_MEMORY_FAULT_ABI != 1\n"
               <<"#error Experimental LLVM memory moves require deferred fault ABI 1\n#endif\n";
        if(llvm_scalar_memory_alu_writes)
            out<<"#if defined(WIN2WIN_LLVM_REGISTER_RUNS) && defined(WIN2WIN_HW_FAULT_MEM) && WR_HW_CHECKED_MEMORY_SPAN_ABI != 1\n"
               <<"#error LLVM memory arithmetic stores require checked memory spans ABI 1\n#endif\n";
        out<<"void compiled_step_slice(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget,wr::PageSliceRun& run) {\n";
        if(uses_indirect_cache) {
            out<<"static constinit thread_local wr::IndirectDispatchCache cache(wr_lookup_fn);\n"
               <<"wr::IndirectDispatchCache::Scope cache_scope(run,cache);\n";
        }
        out<<"wr::FastCpu s(cpu_out);\nwr::FastCpuSync _sync{cpu_out,s};\nwr::FlatMem fm(m);\n"
           <<"while(run.completed<run.limit) {\n";
        emit_lookup(out);
        out<<"if(!fn)return;\n"
           <<"const unsigned before=run.completed;\n"
           <<"fn(s,cpu_out,fm,m,budget,run);\n";
        if(defer_code_guard_faults)
            out<<"if(const auto fault=run.code_guard_fault;fault!=wr::CodeGuardFault::none){"
               <<"run.code_guard_fault=wr::CodeGuardFault::none;wr::LiftedCodeGuard::rethrow_deferred(fault,s.eip);}\n";
        if(defer_code_guard_faults)
            out<<"if(run.llvm_memory_fault_pending){run.llvm_memory_fault_pending=false;wr::detail::"
               <<(uses_deferred_division?"rethrow_deferred_instruction_fault":"rethrow_deferred_memory_fault")
               <<"();}\n";
        out<<"if(run.completed==before || !run.allow_cross_page)return;\n"
           <<"}\n}\n"
           <<"bool compiled_step(wr::Cpu& s,wr::Memory& m,std::uint64_t& budget) { wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;compiled_step_slice(s,m,budget,run);return run.completed!=0; }\n";
    };
    const auto emit_empty_slice_dispatch=[](std::ostream& out) {
        out<<"void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&) {}\n"
           <<"bool compiled_step(wr::Cpu&,wr::Memory&,std::uint64_t&) { return false; }\n";
    };
    std::size_t linear_resume_functions=0,linear_tail_jump_resume_functions=0,status_only_slices=0;
    if(project_options.function_lift) {

        std::map<Address,std::vector<const PageInsn*>> fn_insns;
        std::map<Address,Address> insn_owner;
        for(const auto& [page,insns]:page_insns) {
            (void)page;
            for(const auto& pi:insns) {
                auto it=std::upper_bound(fn_entries.begin(),fn_entries.end(),pi.pc);
                const Address owner=(it==fn_entries.begin())?fn_entries.front():*std::prev(it);
                fn_insns[owner].push_back(&pi);
                insn_owner[pi.pc]=owner;
            }
        }
        std::set<Address> status_only_functions;
        if(project_options.deferred_cpp_stack && !project_options.llvm_register_runs) {
            for(const auto& [entry,insns]:fn_insns)
                if(std::ranges::all_of(insns,[](const auto* pi) {
                    return !pi->unsupported && !pi->needs_full_cpu && pi->supports_status_only_exit;
                }))status_only_functions.insert(entry);
        }
        // Fall back to the ordinary packed helper in slices that still
        // require unwinding for another instruction or a return observer.
        for(auto& [pc,effect]:packed_sse_status_effects) {
            if(!status_only_functions.contains(insn_owner.at(pc)))continue;
            auto& page=page_insns.at(pc>>12);
            auto instruction=std::ranges::lower_bound(page,pc,{},&PageInsn::pc);
            instruction->effects=std::move(effect.body)+'\n';
            uses_deferred_packed_sse=true;
            uses_deferred_unaligned_sse|=effect.unaligned;
        }
        status_only_slices=status_only_functions.size();
        std::map<Address,std::string> fn_symbols;
        for(const auto& [entry_va,vec]:fn_insns) {
            (void)vec;
            std::ostringstream hx;hx<<std::hex<<entry_va;
            std::string sym="fn_";
            if(const auto sem=project_options.semantic_index.find(entry_va); sem!=project_options.semantic_index.end() && !sem->second.name.empty()) {
                const auto clean=sanitize_ident(sem->second.name,48);
                if(!clean.empty())sym+=clean+"_";
            }
            sym+=hx.str();
            fn_symbols[entry_va]=std::move(sym);
        }
        // Preserve recovered source files. Group the remaining functions separately.
        std::map<std::string,std::vector<Address>> file_groups;
        std::vector<Address> unnamed_fns;
        for(const auto& [entry_va,vec]:fn_insns) {
            (void)vec;
            if(const auto sem=project_options.semantic_index.find(entry_va); sem!=project_options.semantic_index.end() && !sem->second.source_file.empty()) {
                const auto stem=sanitize_ident(std::filesystem::path(sem->second.source_file).stem().string(),48);
                if(!stem.empty()){file_groups["tu_"+stem+".cpp"].push_back(entry_va);continue;}
            }
            unnamed_fns.push_back(entry_va);
        }
        constexpr std::size_t shard_threshold=2000;
        if(project_options.incremental_layout) {
            std::map<Address,std::vector<Address>> address_groups;
            for(const auto ea:unnamed_fns)address_groups[ea/source_range_bytes].push_back(ea);
            stable_fn_groups=file_groups.size()+address_groups.size()<=shard_threshold;
            if(!stable_fn_groups && project_options.unity_standalone_ranges)
                throw std::runtime_error("standalone unity ranges require incremental address groups within the 2000-source limit");
            if(!stable_fn_groups && range_kib!=default_range_kib)
                throw std::runtime_error("incremental range size exceeds the 2000-source limit; choose a larger range");
            if(stable_fn_groups) {
                for(auto& [range,entries]:address_groups) {
                    const std::string name="fn_range_"+std::to_string(range)+".cpp";
                    unity_addresses.emplace(name,entries.front());
                    file_groups.emplace(name,std::move(entries));
                }
            }
        }
        if(!stable_fn_groups) {
            constexpr std::size_t fns_per_group=128;
            for(std::size_t i=0;i<unnamed_fns.size();i+=fns_per_group) {
                const std::string gname="fn_group_"+std::to_string(i/fns_per_group)+".cpp";
                auto& dst=file_groups[gname];
                const std::size_t end=std::min(unnamed_fns.size(),i+fns_per_group);
                dst.insert(dst.end(),unnamed_fns.begin()+i,unnamed_fns.begin()+end);
            }
        }
        const bool sharded=file_groups.size()>shard_threshold;
        if(sharded && project_options.llvm_register_runs)
            throw std::runtime_error("experimental LLVM register runs require an unsharded project");
        const std::size_t files_per_shard=300; // <= 38,400 exports/DLL (well under PE 65,535 limit)
        std::map<Address,std::size_t> fn_shard;
        {
            std::size_t idx=0;
            for(const auto& [fname,fvec]:file_groups) {
                (void)fname;
                const std::size_t shard_id=sharded?(idx/files_per_shard):0;
                for(const auto ea:fvec)fn_shard[ea]=shard_id;
                ++idx;
            }
        }
        constexpr std::string_view fn_header_start=
            "#pragma once\n#include <win2win/dispatch.hpp>\n"
            "wr::FastPageSliceFunction wr_lookup_fn(wr::U32 pc) noexcept;\n";
        std::ostringstream fn_header;
        fn_header<<fn_header_start;
        for(const auto& [entry_va,sym]:fn_symbols) {
            emit_slice_declaration(fn_header,sym,status_only_functions.contains(entry_va));
        }
        files["functions.hpp"]=fn_header.str();
        bool uses_indirect_cache=false;
        for(const auto& [fname,fvec]:file_groups) {
            const auto memory_moves_before=llvm_memory_moves;
            const auto memory_groups_before=llvm_memory_groups;
            const auto stack_ops_before=llvm_stack_ops;
            const auto narrow_alu_groups_before=llvm_narrow_memory_alu_groups;
            const auto narrow_moves_before=llvm_narrow_memory_moves;
            const auto sse_moves_before=llvm_sse_memory_moves;
            const auto packed_sse_moves_before=llvm_packed_sse_memory_moves;
            const auto unaligned_sse_moves_before=llvm_unaligned_sse_memory_moves;
            const auto packed_sse_sites_before=llvm_packed_sse_memory_group_sites;
            const auto unaligned_sse_sites_before=llvm_unaligned_sse_memory_group_sites;
            std::set<std::string> group_decls;
            std::set<Address> direct_callees;
            bool need_cpuid=false,need_fast_x87=false;
            for(const auto ea:fvec) {
                for(const auto* pi:fn_insns.at(ea)) {
                    need_fast_x87|=pi->uses_fast_x87;
                    const auto pg=pi->pc>>12;
                    if(cpu_helper_pages.contains(pg))need_cpuid=true;
                    if(const auto dit=declarations.find(pg); dit!=declarations.end())
                        group_decls.insert(dit->second.begin(),dit->second.end());
                }
            }
            std::ostringstream src;
            std::vector<GuestCase> guest_cases;
            const auto header_name=stable_fn_groups?std::filesystem::path(fname).stem().string()+".hpp":"functions.hpp";
            src<<generated_headers;
            if(need_fast_x87)src<<fast_x87_header;
            src<<"#include \""<<header_name<<"\"\n";
            if(project_options.llvm_register_runs && !stable_fn_groups)
                src<<"#include \"llvm_register_runs.hpp\"\n";
            if(need_cpuid)src<<"#include <win2win/cpuid.hpp>\n";
            for(const auto& symbol:group_decls)src<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
            for(const auto ea:fvec) {
                const auto& vec=fn_insns.at(ea);
                const auto& sym=fn_symbols.at(ea);
                const std::string_view host_symbol=project_options.guest_symbols
                    ? std::string_view(*host_symbols.insert(sym).first) : std::string_view{};
                const auto in_fn=[&](Address dst){const auto it=insn_owner.find(dst);return it!=insn_owner.end() && it->second==ea;};
                const auto instruction_at=[&](std::size_t n)->const PageInsn& {return *vec[n];};
                auto goto_targets=local_successor_labels(vec.size(),instruction_at,in_fn,true);
                const auto fast_entry=project_options.fast_codegen && vec.front()->pc==ea
                    ? std::optional<Address>{ea} : std::nullopt;
                const bool single_case=fast_entry && vec.size()==1;
                // Short straight-line leaves retain exact-address resume for every
                // instruction. A direct tail jump may exit to another slice.
                const auto& tail=*vec.back();
                const bool external_tail_jump=tail.flow==Flow::jump && tail.target && !in_fn(*tail.target);
                std::span<const PageInsn* const> linear_resume;
                if(fast_entry && !single_case && vec.size()<=4 &&
                   !tail.unsupported && (tail.flow==Flow::ret || external_tail_jump)) {
                    bool straight=true;
                    for(std::size_t n=0;n+1<vec.size();++n) {
                        const auto& pi=*vec[n];
                        straight &= !pi.unsupported && pi.flow==Flow::normal && pi.next==vec[n+1]->pc;
                    }
                    if(straight)linear_resume=std::span(vec).subspan(1);
                }
                const bool without_switch=single_case || !linear_resume.empty();
                linear_resume_functions+=!linear_resume.empty() && !external_tail_jump;
                linear_tail_jump_resume_functions+=!linear_resume.empty() && external_tail_jump;
                if(fast_entry && !without_switch)goto_targets.insert(*fast_entry);
                const auto byte_table="kBytes_"+sym;
                const bool compact_verify=!vec.empty() && (vec.back()->pc - ea) < 65536u;
                const auto proof=compact_verify?"proof_"+sym:std::string{};
                bool packed_guards=false;
                if(compact_verify && project_options.fast_codegen) {
                    std::uint64_t next=ea;
                    std::size_t gaps=0;
                    for(const auto* pi:vec) {
                        gaps+=pi->pc!=next;
                        next=std::uint64_t(pi->pc)+pi->raw_bytes.size();
                    }
                    // A gap marker plus its offset uses three bytes. The
                    // old table used two offset bytes for every instruction.
                    packed_guards=3*gaps<2*vec.size();
                }
                std::ostringstream fn_table;
                std::vector<std::size_t> guard_records;
                guard_records.reserve(vec.size());
                std::size_t table_offset=0;
                std::uint64_t contiguous_pc=ea;
                const auto region_base=compact_verify?std::optional<Address>{ea}:std::nullopt;
                for(const auto* pi:vec)
                    guard_records.push_back(emit_guard_record(fn_table,*pi,region_base,table_offset,
                                                              packed_guards?&contiguous_pc:nullptr));
                emit_slice_guard_table(src,byte_table,proof,fn_table.view());
                if(const auto sem=project_options.semantic_index.find(ea); sem!=project_options.semantic_index.end()) {
                    src<<"// Guest VA: "<<hex(ea);
                    if(!sem->second.class_name.empty())src<<" | Class: "<<sem->second.class_name;
                    if(!sem->second.source_file.empty())src<<" | Source: "<<sem->second.source_file;
                    src<<'\n';
                }
                // Reserve a function-local result before emitting case labels so both
                // predecessors can set it without entering another variable's scope.
                const bool shared_register_jcc=project_options.shared_retirement_tails &&
                    project_options.llvm_terminal_register_jcc && !without_switch &&
                    std::ranges::adjacent_find(vec,[&](const PageInsn* producer,const PageInsn* branch) {
                        return producer->register_branch_producer && producer->next==branch->pc &&
                            is_nonfaulting_straight(*producer) && branch->condition && branch->target &&
                            is_nonfaulting(*branch) && !graph.blocks.contains(branch->pc) &&
                            lift_llvm_registers::terminal_branch_test(*branch->condition).has_value();
                    })!=vec.end();
                emit_slice_open(src,sym,ea,byte_table,proof,fast_entry,single_case,
                                project_options.fast_codegen,packed_guards,linear_resume,
                                status_only_functions.contains(ea),shared_register_jcc);
                const auto outside_slice="s.eip<"+number(ea)+" || s.eip>"+number(vec.back()->pc);
                std::set<Address> pending_retirement_tails,pending_register_jcc_tails;
                const SliceCases cases{byte_table,host_symbol,goto_targets,guest_cases,without_switch,
                                       project_options.shared_retirement_tails?&pending_retirement_tails:nullptr,
                                       shared_register_jcc?&pending_register_jcc_tails:nullptr};
                const auto complete_direct_call=[&](std::ostream& out,const PageInsn& call) {
                    if(in_fn(*call.target)) {
                        out<<"goto "<<label_name(*call.target)<<"; }\n";
                        return;
                    }
                    const auto callee_it=fn_symbols.find(*call.target);
                    if(callee_it!=fn_symbols.end() && *call.target!=ea &&
                       fn_shard.at(*call.target)==fn_shard.at(ea) && in_fn(call.next)) {
                        if(stable_fn_groups)direct_callees.insert(*call.target);
                        out<<"if(run.allow_cross_page && run.call_depth<64u){";
                        emit_chained_call(out,callee_it->second,call.next);
                        out<<'}';
                    }
                    out<<"return; }\n";
                };
                for(std::size_t fi=0;fi<vec.size();++fi) {
                    const auto& pi=*vec[fi];
                    if(emit_instruction_case(src,cases,fi,vec.size(),guard_records[fi],instruction_at,in_fn,
                                             outside_slice))continue;
                    if(!pi.unsupported && pi.flow==Flow::call && pi.target) {
                        // LLVM calls arrive after the case or group guard
                        // and the checked push of the return address. Keep
                        // fallback locals out of the shared label's scope.
                        const bool shared_tail=llvm_memory_group_sites.contains(pi.pc);
                        if(shared_tail)src<<'{';
                        emit_call_completion(src,pi);
                        if(shared_tail)src<<"}\n#ifdef WIN2WIN_LLVM_REGISTER_RUNS\n"
                                          <<direct_call_tail(pi.pc)<<":\n#endif\n";
                        complete_direct_call(src,pi);
                    } else if(project_options.fast_codegen && !pi.unsupported && pi.flow==Flow::call &&
                              !pi.target && in_fn(pi.next)) {
                        uses_indirect_cache=true;
                        emit_call_completion(src,pi);
                        src<<"if(run.allow_cross_page && run.call_depth<64u && run.indirect_cache){"
                           <<"if(auto fn=run.indirect_cache->lookup(s.eip)){";
                        emit_chained_call(src,"fn",pi.next);
                        src<<"}}return; }\n";
                    } else {
                        emit_unhandled_case(src,pi,outside_slice);
                    }
                }
                if(!pending_retirement_tails.empty() || !pending_register_jcc_tails.empty())
                    throw std::logic_error("missing shared retirement tail for a grouped instruction");
                if(status_only_functions.contains(ea)) {
                    src<<(without_switch?"}\n":"default:return;\n}}\n")
                       <<"}();\n"
                       <<"if(completed>run.completed){run.completed=completed;run.last_pc=last_pc;}\n"
                       <<"#ifdef WIN2WIN_LOCAL_FAST_CPU\ns.flush_to(parent_state);\n#endif\n}\n";
                } else src<<(without_switch?"}}\n":slice_epilogue);
            }
            if(stable_fn_groups) {
                std::ostringstream local_header;
                local_header<<fn_header_start;
                for(const auto callee:direct_callees)
                    emit_slice_declaration(local_header,fn_symbols.at(callee),status_only_functions.contains(callee));
                const bool uses_llvm_memory=llvm_memory_moves!=memory_moves_before ||
                    llvm_memory_groups!=memory_groups_before;
                const bool uses_narrow_memory=llvm_narrow_memory_moves!=narrow_moves_before ||
                    llvm_narrow_memory_alu_groups!=narrow_alu_groups_before;
                const bool uses_sse_memory=llvm_sse_memory_moves!=sse_moves_before;
                const bool uses_stack_memory=llvm_stack_ops!=stack_ops_before;
                const bool uses_packed_sse_memory=llvm_packed_sse_memory_moves!=packed_sse_moves_before ||
                    llvm_packed_sse_memory_group_sites!=packed_sse_sites_before;
                const bool uses_unaligned_sse_memory=llvm_unaligned_sse_memory_moves!=unaligned_sse_moves_before ||
                    llvm_unaligned_sse_memory_group_sites!=unaligned_sse_sites_before;
                local_header<<llvm_bridge_header(uses_llvm_memory,uses_narrow_memory,uses_sse_memory,
                                                 uses_packed_sse_memory,uses_unaligned_sse_memory,uses_stack_memory)
                            <<llvm_register_declarations.view();
                llvm_register_declarations.str({});
                shared_call_declared=false;
                const auto range=unity_addresses.find(fname);
                const auto module=range==unity_addresses.end()
                    ? std::filesystem::path(fname).stem().string()
                    : "llvm_range_"+std::to_string(range->second/unity_range_bytes);
                append_llvm_module(module,uses_llvm_memory,uses_narrow_memory,uses_sse_memory,
                                   uses_packed_sse_memory,uses_unaligned_sse_memory,uses_stack_memory);
                files[header_name]=local_header.str();
            }
            files[fname]=src.str();
            record_guest_locations(fname,guest_cases,0);
            page_files.push_back(fname);
        }
        if(project_options.llvm_register_runs && !stable_fn_groups) {
            std::string header="#pragma once\n";
            const bool uses_memory=llvm_memory_moves!=0 || llvm_memory_groups!=0;
            const bool uses_narrow_memory=llvm_narrow_memory_moves!=0 || llvm_narrow_memory_alu_groups!=0;
            const bool uses_packed_sse_memory=llvm_packed_sse_memory_moves!=0 || llvm_packed_sse_memory_group_sites!=0;
            const bool uses_unaligned_sse_memory=llvm_unaligned_sse_memory_moves!=0 || llvm_unaligned_sse_memory_group_sites!=0;
            header+=llvm_bridge_header(uses_memory,uses_narrow_memory,llvm_sse_memory_moves!=0,
                                       uses_packed_sse_memory,uses_unaligned_sse_memory,llvm_stack_ops!=0);
            files["llvm_register_runs.hpp"]=header+llvm_register_declarations.str();
            append_llvm_module("llvm_register_runs",uses_memory,uses_narrow_memory,
                               llvm_sse_memory_moves!=0,uses_packed_sse_memory,uses_unaligned_sse_memory,llvm_stack_ops!=0);
        }
        dispatch<<"#include \"functions.hpp\"\n";
        if(!fn_insns.empty()) {
            dispatch<<"static constexpr wr::FunctionDispatchEntry kFunctions[]={\n";
            for(const auto& [ea,vec]:fn_insns) {
                dispatch<<"{"<<number(ea)<<','<<number(vec.back()->pc+1u)<<",&"<<fn_symbols.at(ea)<<"},\n";
            }
            dispatch<<"};\n";
            dispatch<<"wr::FastPageSliceFunction wr_lookup_fn(wr::U32 pc) noexcept {\n"
                    <<"static const wr::FunctionDispatchIndex index(kFunctions);\n"
                    <<"return index.lookup(pc);\n}\n";
            emit_slice_dispatch(dispatch,[](std::ostream& out) {
                out<<"wr::FastPageSliceFunction fn=wr_lookup_fn(s.eip);\n";
            },uses_indirect_cache);
        } else {
            dispatch<<"wr::FastPageSliceFunction wr_lookup_fn(wr::U32) noexcept { return nullptr; }\n";
            emit_empty_slice_dispatch(dispatch);
        }
    } else {
    page_files.reserve(page_insns.size());
    for(const auto& [page,insns]:page_insns) {
        const auto contains=[&](Address target){return in_page(page,target);};
        const auto instruction_at=[&](std::size_t n)->const PageInsn& {return insns[n];};
        const auto goto_targets=local_successor_labels(insns.size(),instruction_at,contains,false);
        const auto ptag=std::to_string(page);
        const auto byte_table="kPageBytes_"+ptag;
        const auto name="code_page_"+ptag;
        const auto slice_name=name+"_slice";
        const auto proof="proof_"+ptag;
        const auto outside_slice="(s.eip>>12)!="+ptag+"u";
        const std::string_view host_symbol=project_options.guest_symbols
            ? std::string_view(*host_symbols.insert(slice_name).first) : std::string_view{};
        std::vector<GuestCase> guest_cases;
        std::ostringstream body_stream;
        std::ostringstream page_table;
        std::size_t table_offset=0;
        const SliceCases cases{byte_table,host_symbol,goto_targets,guest_cases};
        for(std::size_t ii=0;ii<insns.size();++ii) {
            const auto& pi=insns[ii];
            if(const auto sem=project_options.semantic_index.find(pi.pc); sem!=project_options.semantic_index.end()) {
                body_stream<<"// fn: "<<sem->second.name;
                if(!sem->second.source_file.empty())body_stream<<" ("<<sem->second.source_file<<")";
                body_stream<<'\n';
            }
            const auto record=emit_guard_record(page_table,pi,page<<12,table_offset);
            if(emit_instruction_case(body_stream,cases,ii,insns.size(),record,instruction_at,contains,
                                     outside_slice))continue;
            if(!pi.unsupported && pi.flow==Flow::call && pi.target) {
                emit_fixed_successor(body_stream,pi,*pi.target,contains);
            } else {
                emit_unhandled_case(body_stream,pi,outside_slice);
            }
        }
        std::ostringstream source;
        source<<generated_headers;
        if(std::ranges::any_of(insns,&PageInsn::uses_fast_x87))source<<fast_x87_header;
        if(cpu_helper_pages.contains(page))source<<"#include <win2win/cpuid.hpp>\n";
        for(const auto& symbol:declarations[page])source<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
        emit_slice_guard_table(source,byte_table,proof,page_table.view());
        emit_slice_open(source,slice_name,page<<12,byte_table,proof);
        const auto body_offset=guest_cases.empty()?0u:std::size_t(source.tellp());
        source<<body_stream.view()<<slice_epilogue
              <<"bool "<<name<<"(wr::Cpu& cpu_out,wr::Memory& m,std::uint64_t& budget) { wr::FastCpu s(cpu_out);wr::FastCpuSync _sync{cpu_out,s};wr::FlatMem fm(m);wr::PageSliceRun run{};run.limit=1;run.allow_cross_page=false;"<<slice_name<<"(s,cpu_out,fm,m,budget,run);return run.completed!=0; }\n";
        const auto filename=name+".cpp";
        files[filename]=source.str();
        record_guest_locations(filename,guest_cases,body_offset);
        emit_slice_declaration(dispatch,slice_name);
        page_files.push_back(filename);
    }
    if(!page_insns.empty()) {
        const std::uint32_t min_page=page_insns.begin()->first;
        constexpr std::uint32_t max_table_span=16384u;
        std::uint32_t table_end=min_page;
        for(const auto& [page,insns]:page_insns) {
            (void)insns;
            if(page-min_page<max_table_span)table_end=page+1;
        }
        const std::uint32_t table_span=table_end-min_page;
        dispatch<<"static constexpr wr::FastPageSliceFunction kPrimaryPages["<<table_span<<"]={\n";
        for(std::uint32_t p=min_page;p<table_end;++p) {
            if(page_insns.contains(p))dispatch<<"&code_page_"<<p<<"_slice,\n";
            else dispatch<<"nullptr,\n";
        }
        dispatch<<"};\n";
        emit_slice_dispatch(dispatch,[&](std::ostream& out) {
            out<<"const wr::U32 page=s.eip>>12;\n";
            out<<"const wr::U32 idx=page-"<<min_page<<"u;\n";
            out<<"wr::FastPageSliceFunction fn=nullptr;\n";
            out<<"if(idx<"<<table_span<<"u)fn=kPrimaryPages[idx];\n";
            bool has_overflow=false;
            for(const auto& [page,insns]:page_insns) {
                (void)insns;
                if(page>=table_end){has_overflow=true;break;}
            }
            if(has_overflow) {
                out<<"else switch(page) {\n";
                for(const auto& [page,insns]:page_insns) {
                    (void)insns;
                    if(page>=table_end)out<<"case "<<page<<":fn=&code_page_"<<page<<"_slice;break;\n";
                }
                out<<"default:break;\n}\n";
            }
        });
    } else {
        emit_empty_slice_dispatch(dispatch);
    }
    }
    if(!hot_blocks.empty()) {
        std::ostringstream hot;
        hot<<generated_headers<<"#include <win2win/hot_block.hpp>\n";
        if(hot_uses_fast_x87)hot<<fast_x87_header;
        std::set<std::string> hot_symbols;
        for(const auto& [entry,addresses]:hot_blocks) {
            (void)addresses;
            const auto found=declarations.find(entry>>12);
            if(found!=declarations.end())hot_symbols.insert(found->second.begin(),found->second.end());
        }
        for(const auto& symbol:hot_symbols)hot<<"extern \"C\" void "<<symbol<<"(void*,void*,std::uint32_t*);\n";
        hot<<"void compiled_hot_block(wr::Cpu& s,wr::Memory& m,std::uint64_t& budget,wr::HotBlockRun& run) {\n[[maybe_unused]] auto& cpu_out=s;\nwr::FlatMem fm(m);\nswitch(s.eip) {\n";
        for(const auto& [entry,addresses]:hot_blocks) {
            hot<<"case "<<number(entry)<<":\n";
            for(const auto pc:addresses) {
                hot<<"{ if(run.completed==run.limit || s.eip==run.stop_before)return;\n"
                   <<"if(run.completed)wr::tick(budget,s.eip);\n"<<hot_bodies.at(pc)
                   <<"run.last_pc="<<number(pc)<<"; ++run.completed; }\n";
            }
            hot<<"return;\n";
        }
        hot<<"default:return;\n}}\n";
        files["hot_blocks.cpp"]=hot.str();
        cmake<<"hot_blocks.cpp\n";
    }
    const bool use_dll_shards=page_files.size()>2000;
    if(!use_dll_shards) {
        for(const auto& pf:page_files)cmake<<pf<<'\n';
    }
    std::string out_name="recompiled_program";
    if(!project_options.output_name.empty()) {
        std::string clean;
        for(unsigned char c:project_options.output_name) {
            if(c!='"' && c!='\\' && c!='/' && c!='\n' && c!='\r' && c!=';')clean.push_back(char(c));
        }
        if(!clean.empty())out_name=clean;
    }
    cmake<<")\n";
    if(uses_standalone_call)
        llvm_modules["llvm_standalone_call"]={.uses_stack_memory=true,.standalone_call=true};
    if(!llvm_modules.empty()) {
        cmake<<R"cmake(option(WIN2WIN_LLVM_REGISTER_RUNS "Compile the emitted LLVM register runs" ON)
)cmake";
        if(project_options.llvm_fold_defined_null) {
            files["fold_llvm_defined_null.cmake"]=R"cmake(cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED TRACK_DEFINED_FLAGS OR TRACK_DEFINED_FLAGS)
  message(FATAL_ERROR "LLVM diagnostic null folding requires WIN2WIN_TRACK_DEFINED_FLAGS=OFF")
endif()
if(NOT DEFINED INPUT OR NOT DEFINED OUTPUT OR "${INPUT}" STREQUAL "${OUTPUT}")
  message(FATAL_ERROR "LLVM diagnostic null folding requires distinct input and output paths")
endif()
file(READ "${INPUT}" llvm_ir)
# The diagnostic guard is followed by its conditional branch in emitted IR.
string(REGEX REPLACE "(^|\n)(  %v[0-9]+ = icmp ne ptr )%defined(, null\n)"
  "\\1\\2null\\3" llvm_ir "${llvm_ir}")
# CONFIGURE adds one final newline to its template and writes LF on Windows.
string(REGEX REPLACE "\n$" "" llvm_ir "${llvm_ir}")
file(CONFIGURE OUTPUT "${OUTPUT}" CONTENT "@llvm_ir@" @ONLY NEWLINE_STYLE UNIX)
)cmake";
            cmake<<R"cmake(option(WIN2WIN_LLVM_FOLD_DEFINED_NULL "Fold LLVM diagnostic flag guards" OFF)
if(WIN2WIN_LLVM_FOLD_DEFINED_NULL)
  if(NOT WIN2WIN_LLVM_REGISTER_RUNS)
    message(FATAL_ERROR "LLVM diagnostic null folding requires WIN2WIN_LLVM_REGISTER_RUNS=ON")
  endif()
  if(NOT DEFINED WIN2WIN_TRACK_DEFINED_FLAGS OR WIN2WIN_TRACK_DEFINED_FLAGS)
    message(FATAL_ERROR "LLVM diagnostic null folding requires WIN2WIN_TRACK_DEFINED_FLAGS=OFF")
  endif()
endif()
)cmake";
        }
        cmake<<R"cmake(if(WIN2WIN_LLVM_REGISTER_RUNS)
if(NOT WIN32 OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT MSVC)
  message(FATAL_ERROR "Experimental LLVM register runs require Windows clang-cl")
endif()
set(llvm_explicit_dependencies)
if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.27")
  set(llvm_explicit_dependencies DEPENDS_EXPLICIT_ONLY)
endif()
)cmake";
        cmake<<"foreach(llvm_module IN ITEMS";
        for(const auto& [stem,module]:llvm_modules) {
            std::string ir="declare i8 @llvm.ctpop.i8(i8)\n";
            if(module.uses_memory)ir+=
                "declare i64 @wr_llvm_memory_load32(ptr, i32) nounwind\n"
                "declare i32 @wr_llvm_memory_store32(ptr, i32, i32) nounwind\n";
            if(module.uses_narrow_memory)ir+=
                "declare i64 @wr_llvm_memory_load_small(ptr, i32, i32) nounwind\n"
                "declare i32 @wr_llvm_memory_store_small(ptr, i32, i32, i32) nounwind\n";
            if(module.uses_sse_memory)ir+=
                "declare i64 @wr_llvm_sse_load32(ptr, i32) nounwind\n"
                "declare i32 @wr_llvm_sse_store32(ptr, i32, i32) nounwind\n";
            if(module.uses_packed_sse_memory)ir+=
                "declare i32 @wr_llvm_sse_load_aligned128(ptr, i32, ptr) nounwind\n"
                "declare i32 @wr_llvm_sse_store_aligned128(ptr, i32, ptr) nounwind\n";
            if(module.uses_unaligned_sse_memory)ir+=
                "declare i32 @wr_llvm_sse_load_unaligned128(ptr, i32, ptr) nounwind\n"
                "declare i32 @wr_llvm_sse_store_unaligned128(ptr, i32, ptr) nounwind\n";
            if(module.uses_stack_memory)ir+=
                "declare i64 @wr_llvm_stack_load(ptr, i32, i32) nounwind\n"
                "declare i32 @wr_llvm_stack_store(ptr, i32, i32, i32) nounwind\n";
            if(module.standalone_call)ir+=lift_llvm_registers::render_standalone_call();
            ir+=lift_llvm_registers::render_module(module.definitions,project_options.llvm_exact_aliases,
                                                   llvm_exact_alias_count);
            files[stem+".ll"]=std::move(ir);
            cmake<<" \""<<stem<<"\"";
        }
        cmake<<R"cmake()
set(llvm_register_ir "${CMAKE_CURRENT_SOURCE_DIR}/${llvm_module}.ll")
set(llvm_register_obj "${CMAKE_CURRENT_BINARY_DIR}/${llvm_module}.obj")
)cmake";
        if(project_options.llvm_fold_defined_null)
            cmake<<R"cmake(if(WIN2WIN_LLVM_FOLD_DEFINED_NULL)
set(llvm_folded_ir "${CMAKE_CURRENT_BINARY_DIR}/${llvm_module}.defined-null.ll")
set(llvm_fold_script "${CMAKE_CURRENT_SOURCE_DIR}/fold_llvm_defined_null.cmake")
add_custom_command(OUTPUT "${llvm_register_obj}"
  BYPRODUCTS "${llvm_folded_ir}"
  COMMAND "${CMAKE_COMMAND}" "-DINPUT=${llvm_register_ir}" "-DOUTPUT=${llvm_folded_ir}"
          "-DTRACK_DEFINED_FLAGS=${WIN2WIN_TRACK_DEFINED_FLAGS}" -P "${llvm_fold_script}"
  COMMAND "${CMAKE_CXX_COMPILER}" /nologo /c /O2 -Wno-override-module "${llvm_folded_ir}" "/Fo${llvm_register_obj}"
  DEPENDS "${llvm_register_ir}" "${CMAKE_CXX_COMPILER}" "${llvm_fold_script}"
  VERBATIM ${llvm_explicit_dependencies})
else()
)cmake";
        cmake<<R"cmake(add_custom_command(OUTPUT "${llvm_register_obj}"
  COMMAND "${CMAKE_CXX_COMPILER}" /nologo /c /O2 -Wno-override-module "${llvm_register_ir}" "/Fo${llvm_register_obj}"
  DEPENDS "${llvm_register_ir}" "${CMAKE_CXX_COMPILER}" VERBATIM ${llvm_explicit_dependencies})
)cmake";
        if(project_options.llvm_fold_defined_null)cmake<<"endif()\n";
        cmake<<R"cmake(set_source_files_properties("${llvm_register_obj}" PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
target_sources(recompiled_program PRIVATE "${llvm_register_obj}")
endforeach()
target_compile_definitions(recompiled_program PRIVATE WIN2WIN_LLVM_REGISTER_RUNS=1)
endif()
)cmake";
    }
    cmake<<"target_link_libraries(recompiled_program PRIVATE win2win_guest)\n"
         <<"set(WIN2WIN_OUTPUT_NAME \""<<out_name<<"\" CACHE STRING \"Output executable base name\")\n"
         <<"set_target_properties(recompiled_program PROPERTIES OUTPUT_NAME \"${WIN2WIN_OUTPUT_NAME}\")\n"
         <<"target_precompile_headers(recompiled_program PRIVATE "<<pch_headers<<")\n"
         <<"option(WIN2WIN_UNITY_BUILD \"Batch generated guest translation units for faster full builds\" "
         <<(stable_fn_groups?"OFF":"ON")<<")\n"
         <<"set(WIN2WIN_UNITY_BATCH_SIZE 16 CACHE STRING \"Source files per unity batch when WIN2WIN_UNITY_BUILD=ON\")\n"
         <<"win2win_apply_codegen_options(recompiled_program)\n";
    if(project_options.unity_standalone_ranges)
        cmake<<R"cmake(set(WIN2WIN_UNITY_STANDALONE_RANGES "" CACHE STRING "Semicolon-separated address ranges to compile outside unity")
)cmake";
    cmake<<"if(WIN2WIN_UNITY_BUILD)\n";
    if(stable_fn_groups) {
        const auto slots_per_window=unity_range_bytes/source_range_bytes;
        // GROUP mode ignores CMake's batch size. Use address slots so adding a
        // source does not shift existing unity groups.
        cmake<<"  set_target_properties(recompiled_program PROPERTIES UNITY_BUILD ON UNITY_BUILD_MODE GROUP)\n"
             <<"  if(NOT WIN2WIN_UNITY_BATCH_SIZE MATCHES \"^(0|[1-9][0-9]*)$\")\n"
             <<"    message(FATAL_ERROR \"WIN2WIN_UNITY_BATCH_SIZE must be a nonnegative integer\")\n"
             <<"  endif()\n";
        if(project_options.unity_standalone_ranges)
            cmake<<R"cmake(  set(win2win_standalone_groups)
  foreach(range_id IN LISTS WIN2WIN_UNITY_STANDALONE_RANGES)
    if(NOT range_id MATCHES "^(0|[1-9][0-9]*)$")
      message(FATAL_ERROR "WIN2WIN_UNITY_STANDALONE_RANGES must contain decimal range IDs")
    endif()
    list(APPEND win2win_standalone_groups "range_${range_id}")
  endforeach()
)cmake";
        cmake<<"  function(win2win_group_range source group slot)\n";
        if(project_options.unity_standalone_ranges)
            cmake<<R"cmake(    if(group IN_LIST win2win_standalone_groups)
      set_source_files_properties("${source}" PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)
      return()
    endif()
)cmake";
        cmake<<"    if(WIN2WIN_UNITY_BATCH_SIZE GREATER 0 AND WIN2WIN_UNITY_BATCH_SIZE LESS "<<slots_per_window<<")\n"
             <<"      math(EXPR chunk \"${slot} / ${WIN2WIN_UNITY_BATCH_SIZE}\")\n"
             <<"      string(APPEND group \"_${chunk}\")\n"
             <<"    endif()\n"
             <<"    set_source_files_properties(\"${source}\" PROPERTIES UNITY_GROUP \"${group}\")\n"
             <<"  endfunction()\n";
        for(const auto& [file,address]:unity_addresses) {
            const auto group=address/unity_range_bytes;
            const auto slot=(address%unity_range_bytes)/source_range_bytes;
            cmake<<"  win2win_group_range("<<file<<" range_"<<group<<' '<<slot<<")\n";
        }
    } else {
        cmake<<"  set_target_properties(recompiled_program PROPERTIES UNITY_BUILD ON UNITY_BUILD_BATCH_SIZE \"${WIN2WIN_UNITY_BATCH_SIZE}\")\n";
    }
    cmake<<"  set_source_files_properties(main.cpp dispatch.cpp PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)\n"
         <<"endif()\n";
    if(use_dll_shards) {
        const std::size_t pages_per_shard=project_options.function_lift?300u:1400u;
        const std::size_t num_shards=(page_files.size()+pages_per_shard-1)/pages_per_shard;
        for(std::size_t s=0;s<num_shards;++s) {
            const std::size_t begin=s*pages_per_shard;
            const std::size_t end=std::min(page_files.size(),begin+pages_per_shard);
            const std::string sname="code_shard_"+std::to_string(s);
            cmake<<"add_library("<<sname<<" SHARED\n";
            for(std::size_t k=begin;k<end;++k)cmake<<page_files[k]<<'\n';
            cmake<<")\n"
                 <<"set_target_properties("<<sname<<" PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)\n"
                 <<"target_link_libraries("<<sname<<" PRIVATE win2win_core win2win_native)\n"
                 <<"target_precompile_headers("<<sname<<" PRIVATE "<<pch_headers<<")\n"
                 <<"if(WIN2WIN_UNITY_BUILD)\n"
                 <<"  set_target_properties("<<sname<<" PROPERTIES UNITY_BUILD ON UNITY_BUILD_BATCH_SIZE \"${WIN2WIN_UNITY_BATCH_SIZE}\")\n"
                 <<"endif()\n"
                 <<"win2win_apply_codegen_options("<<sname<<")\n"
                 <<"target_link_libraries(recompiled_program PRIVATE "<<sname<<")\n";
        }
    }
    files["CMakeLists.txt"]=cmake.str();
    files["CMakePresets.json"]=R"json({
  "version": 3,
  "cmakeMinimumRequired": { "major": 3, "minor": 29, "patch": 0 },
  "configurePresets": [
    {
      "name": "windows-clang",
      "displayName": "Windows Release (clang-cl and LLD)",
      "condition": { "type": "equals", "lhs": "${hostSystemName}", "rhs": "Windows" },
      "generator": "Ninja",
      "binaryDir": "${sourceDir}/build-clang",
      "cacheVariables": {
        "CMAKE_BUILD_TYPE": "Release",
        "CMAKE_C_COMPILER": "clang-cl",
        "CMAKE_CXX_COMPILER": "clang-cl",
        "CMAKE_LINKER_TYPE": "LLD"
      }
    },
    {
      "name": "windows-clang-release",
      "displayName": "Windows production (clang-cl and LLD)",
      "inherits": "windows-clang",
      "binaryDir": "${sourceDir}/build-clang-release",
      "cacheVariables": {
        "WIN2WIN_TRACK_DEFINED_FLAGS": false
      }
    }
  ],
  "buildPresets": [
    { "name": "windows-clang", "configurePreset": "windows-clang" },
    { "name": "windows-clang-release", "configurePreset": "windows-clang-release" }
  ]
}
)json";
    // Fingerprint the emitted instruction-address set independently of the
    // input PE identity. Encode sorted addresses as little-endian DWORDs.
    std::vector<std::uint8_t> instruction_map;
    instruction_map.reserve(graph.instructions.size()*sizeof(Address));
    for(const auto& [address,instruction]:graph.instructions) {
        (void)instruction;
        for(unsigned shift=0;shift<32;shift+=8)instruction_map.push_back(std::uint8_t(address>>shift));
    }
    const auto image_sha256=sha256(image.bytes);
    const auto instruction_map_sha256=sha256(instruction_map);
    if(stable_fn_groups)
        dispatch<<"extern const char wr_instruction_map_sha256[]="<<quote(instruction_map_sha256)<<";\n";
    files["dispatch.cpp"]=std::move(dispatch).str();
    if(project_options.guest_symbols) {
        if(locations.size()!=graph.instructions.size())
            throw std::runtime_error("guest symbol map does not cover the emitted instruction map");
        std::ostringstream symbols;
        symbols<<"win2win.guest-symbols.v1\t"<<image_sha256<<'\t'<<instruction_map_sha256<<'\n';
        symbols<<"guest_address\tguest_function_entry\thost_symbol\tsource\tline\n";
        for(const auto& [address,location]:locations) {
            symbols<<hex(address)<<'\t';
            const auto owner=std::upper_bound(fn_entries.begin(),fn_entries.end(),address);
            if(owner!=fn_entries.begin()) {
                const auto entry=*std::prev(owner);
                const auto shares_section=[&](const Image& current) {
                    if(entry<current.base || std::uint64_t(address)>=std::uint64_t(current.base)+current.size)
                        return false;
                    return std::any_of(current.sections.begin(),current.sections.end(),[&](const auto& section) {
                        const auto begin=std::uint64_t(current.base)+section.rva;
                        return entry>=begin && std::uint64_t(address)<begin+section.span();
                    });
                };
                if(shares_section(image) || std::any_of(modules.begin(),modules.end(),[&](const auto& module) {
                    return shares_section(module.image);
                }))symbols<<hex(entry);
            }
            symbols<<'\t'<<location.symbol<<'\t'<<location.file<<'\t'<<location.line<<'\n';
        }
        files["guest-symbols.tsv"]=symbols.str();
    }
    std::ostringstream main;
    main<<"#include <win2win/process.hpp>\nbool compiled_step(wr::Cpu&,wr::Memory&,std::uint64_t&);\n"
        <<"void compiled_step_slice(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::PageSliceRun&);\n";
    if(stable_fn_groups)main<<"extern const char wr_instruction_map_sha256[];\n";
    if(!hot_blocks.empty()) {
        main<<"void compiled_hot_block(wr::Cpu&,wr::Memory&,std::uint64_t&,wr::HotBlockRun&);\n";
        main<<"constexpr wr::U32 hot_entries[]={";
        for(const auto& [entry,addresses]:hot_blocks){(void)addresses;main<<number(entry)<<',';}
        main<<"};\n";
    }
    if(!modules.empty()) {
        main<<"constexpr wr::ModuleExpectation modules[]={\n";
        for(const auto& module:modules)
            main<<"{"<<quote(module.name)<<','<<quote(module.sha256)<<','<<module.image.base<<"},\n";
        main<<"};\n";
    }
    main<<"int main(int argc,char** argv){return wr::run_program(argc,argv,compiled_step,"
        <<quote(image_sha256)<<','
        <<(stable_fn_groups?"wr_instruction_map_sha256":quote(instruction_map_sha256));
    if(!modules.empty())main<<",modules";
    else main<<",{}";
    if(!hot_blocks.empty())main<<",compiled_hot_block,hot_entries";
    else main<<",nullptr,{}";
    main<<",compiled_step_slice);}\n";
    files["main.cpp"]=main.str();

    std::ostringstream manifest;
    manifest<<"{\"schema\":\"win2win.program.v1\",\"sha256\":"<<quote(image_sha256)
        <<",\"fixed_image_base\":"<<image.base
        <<",\"entry\":"<<graph.entry
        <<",\"instructions\":"<<graph.instructions.size()
        <<",\"generated_runtime_abi\":"<<WR_GENERATED_RUNTIME_ABI
        <<",\"instruction_map_sha256\":"<<quote(instruction_map_sha256)
        <<",\"modules\":[";
    bool first_module=true;
    for(const auto& module:modules) {
        if(!first_module)manifest<<',';
        first_module=false;
        manifest<<"{\"name\":"<<quote(module.name)<<",\"sha256\":"<<quote(module.sha256)
                <<",\"fixed_image_base\":"<<module.image.base<<'}';
    }
    manifest<<']';
    if(project_options.fast_x87_register_groups)
        manifest<<",\"fast_x87_register_groups\":"<<fast_x87_register_group_count;
    if(!project_options.fast_x87_entries.empty()) {
        manifest<<",\"fast_x87_entries\":[";
        bool first=true;
        for(const auto entry:project_options.fast_x87_entries) {
            if(!first)manifest<<',';
            first=false;
            manifest<<entry;
        }
        manifest<<']';
    }
    if(!hot_blocks.empty()) {
        manifest<<",\"hot_blocks\":[";
        bool first=true;
        for(const auto& [entry,addresses]:hot_blocks) {
            if(!first)manifest<<',';
            first=false;
            manifest<<"{\"entry\":"<<entry<<",\"instruction_count\":"<<addresses.size()<<'}';
        }
        manifest<<']';
    }
    if(!modules.empty()) {
        manifest<<",\"lifted_imports\":[";
        bool first_binding=true;
        std::vector<std::pair<const Import*,std::string_view>> unbundled_delays;
        const auto emit_binding=[&](const Import& item,std::string_view importer,bool delay) {
            auto target_module=pe_module_name(item.dll);
            if(target_module.find('.')==std::string::npos)target_module+=".dll";
            const auto module=std::find_if(modules.begin(),modules.end(),
                                          [&](const auto& candidate){return candidate.name==target_module;});
            if(module==modules.end()) {
                if(delay)unbundled_delays.emplace_back(&item,importer);
                return;
            }
            const auto linked=resolve_lifted_export(modules,target_module,item.name);
            if(!first_binding)manifest<<',';
            first_binding=false;
            manifest<<"{\"importer\":"<<(importer.empty()?"null":quote(std::string(importer)))
                    <<",\"dll\":"<<quote(item.dll)
                    <<",\"symbol\":"<<quote(item.name)
                    <<",\"iat\":"<<item.iat
                    <<",\"delay\":"<<(delay?"true":"false")
                    <<",\"kind\":"<<quote(linked.target.executable?"function":"data")
                    <<",\"target\":"<<linked.target.address
                    <<",\"module_chain\":[";
            bool first=true;
            for(const auto& name:linked.modules) {
                if(!first)manifest<<',';
                first=false;
                manifest<<quote(name);
            }
            manifest<<"]}";
        };
        const auto emit_image=[&](const Image& source,std::string_view importer) {
            for(const auto& item:source.imports)emit_binding(item,importer,false);
            for(const auto& item:source.delay_imports)emit_binding(item.symbol,importer,true);
        };
        emit_image(image,{});
        for(const auto& module:modules)emit_image(module.image,module.name);
        manifest<<"],\"unbundled_delay_imports\":[";
        bool first_delay=true;
        for(const auto& [item,importer]:unbundled_delays) {
            if(!first_delay)manifest<<',';
            first_delay=false;
            manifest<<"{\"importer\":"<<(importer.empty()?"null":quote(std::string(importer)))
                    <<",\"dll\":"<<quote(item->dll)
                    <<",\"symbol\":"<<quote(item->name)
                    <<",\"iat\":"<<item->iat<<'}';
        }
        manifest<<']';
    }
    manifest<<",\"roots\":[";
    bool first_root=true;
    for(const auto root:graph.roots) {
        if(!first_root)manifest<<',';
        first_root=false;
        manifest<<root;
    }
    manifest<<"],\"partial\":"<<(partial?"true":"false");
    if(project_options.incremental_layout)
        manifest<<",\"incremental_layout\":"<<(stable_fn_groups?"true":"false");
    if(stable_fn_groups && range_kib!=default_range_kib)
        manifest<<",\"incremental_range_kib\":"<<range_kib;
    if(project_options.function_lift && project_options.fast_codegen)
        manifest<<",\"cross_block_flag_groups\":"<<cross_block_flag_groups
                <<",\"linear_resume_functions\":"<<linear_resume_functions;
    if(linear_tail_jump_resume_functions)
        manifest<<",\"linear_tail_jump_resume_functions\":"<<linear_tail_jump_resume_functions;
    if(project_options.deferred_cpp_stack)
        manifest<<",\"status_only_slices\":"<<status_only_slices;
    if(project_options.llvm_register_runs) {
        std::ranges::sort(llvm_instruction_sites);
        const auto duplicates=std::ranges::unique(llvm_instruction_sites);
        llvm_instruction_sites.erase(duplicates.begin(),duplicates.end());
        files["llvm-backend-coverage.json"]=llvm_backend_coverage_json(
            graph,llvm_instruction_sites,unsupported_llvm_project_sites);
        if(project_options.llvm_coverage_pcs) {
            const auto sites=std::as_bytes(std::span(llvm_instruction_sites));
            files["llvm-sites.u32le"]=sites.empty()?std::string{}:
                std::string(reinterpret_cast<const char*>(sites.data()),sites.size());
        }
        manifest<<",\"llvm_register_runs\":{\"straight_groups\":"<<llvm_straight_groups
                <<",\"mixed_register_groups\":"<<llvm_mixed_register_groups
                <<",\"branch_groups\":"<<llvm_branch_groups;
        if(project_options.llvm_memory_moves)
            manifest<<",\"memory_moves\":"<<llvm_memory_moves<<",\"memory_groups\":"<<llvm_memory_groups
                    <<",\"mixed_memory_groups\":"<<llvm_mixed_memory_groups
                    <<",\"cross_block_memory_groups\":"<<llvm_cross_block_memory_groups
                    <<",\"narrow_memory_moves\":"<<llvm_narrow_memory_moves
                    <<",\"sse_memory_moves\":"<<llvm_sse_memory_moves
                    <<",\"packed_sse_memory_moves\":"<<llvm_packed_sse_memory_moves
                    <<",\"unaligned_sse_memory_moves\":"<<llvm_unaligned_sse_memory_moves
                    <<",\"scalar_memory_alu\":"<<llvm_scalar_memory_alu
                    <<",\"scalar_memory_alu_writes\":"<<llvm_scalar_memory_alu_writes
                    <<",\"stack_ops\":"<<llvm_stack_ops;
        if(project_options.llvm_packed_memory_runs)
            manifest<<",\"packed_sse_memory_groups\":"<<llvm_packed_sse_memory_groups
                    <<",\"packed_sse_memory_group_sites\":"<<llvm_packed_sse_memory_group_sites
                    <<",\"unaligned_sse_memory_group_sites\":"<<llvm_unaligned_sse_memory_group_sites;
        if(project_options.llvm_terminal_calls)
            manifest<<",\"terminal_calls\":"<<llvm_terminal_calls;
        if(project_options.llvm_terminal_returns)
            manifest<<",\"terminal_returns\":"<<llvm_terminal_returns;
        if(project_options.llvm_terminal_jcc)
            manifest<<",\"terminal_jcc\":"<<llvm_terminal_jcc;
        if(project_options.llvm_terminal_jumps)
            manifest<<",\"terminal_jumps\":"<<llvm_terminal_jumps;
        if(project_options.llvm_terminal_register_jcc) {
            manifest<<",\"terminal_register_jcc\":"<<llvm_terminal_register_jcc;
            if(project_options.llvm_mixed_register_runs)
                manifest<<",\"mixed_terminal_register_jcc\":"<<llvm_mixed_terminal_register_jcc;
        }
        if(project_options.llvm_exact_aliases)
            manifest<<",\"exact_body_aliases\":"<<llvm_exact_alias_count;
        manifest<<",\"instruction_sites\":"
                <<llvm_instruction_sites.size()<<'}';
    }
    manifest<<",\"instruction_guard\":\"compare original bytes before each translated instruction\"}\n";
    files["manifest.json"]=manifest.str();
    files["README.md"]="# Generated native program\n\nThis is private, input-derived output. Do not add it or the input executable to the Win2Win repository. Build with CMake and -DWIN2WIN_SOURCE=<matching source checkout>. Run recompiled_program <original.exe> --root <data-directory> --report <report.json>. The runtime checks the SHA-256 of the original file, then executes generated native code, not its x86 instructions. Unknown imports, unknown code targets, changed code bytes, and unsupported exceptions stop explicitly. Filesystem writes are disabled unless --allow-write is supplied. This is not an OS security sandbox; run only inputs you trust.\n";
    files["README.md"]+=
        "\nFor clang-cl and LLD, use the `windows-clang` preset from an x64 Visual Studio developer shell "
        "with CMake 3.29+, Ninja, clang-cl and lld-link available.\n\n"
        "```powershell\n"
        "cmake --preset windows-clang -DWIN2WIN_SOURCE=C:/path/to/win2win\n"
        "cmake --build --preset windows-clang --parallel\n"
        "```\n"
        "\nThe `windows-clang-release` preset builds in `build-clang-release` with "
        "`WIN2WIN_TRACK_DEFINED_FLAGS=OFF`. Use `windows-clang` for differential runs.\n";
    if(project_options.llvm_fold_defined_null && !llvm_modules.empty())files["README.md"]+=
        "\nThe optional `WIN2WIN_LLVM_FOLD_DEFINED_NULL=ON` build setting specializes LLVM shards "
        "when using the `windows-clang-release` preset. It requires "
        "`WIN2WIN_TRACK_DEFINED_FLAGS=OFF` and `WIN2WIN_LLVM_REGISTER_RUNS=ON`.\n";
    if(project_options.unity_standalone_ranges)files["README.md"]+=
        "\nWith `WIN2WIN_UNITY_BUILD=ON`, set `WIN2WIN_UNITY_STANDALONE_RANGES` to a "
        "semicolon-separated list of decimal IDs from the `range_N` groups in `CMakeLists.txt`. "
        "Sources in those ranges compile separately. An empty list keeps all unity groups.\n";
    if(!modules.empty())files["README.md"]+=
        "\nThis bundle also requires one --module <original.dll> per DLL listed in manifest.json. "
        "Win2Win verifies each original SHA-256 before loading the statically linked guest bundle.\n";
    if(stable_fn_groups) {
        std::ostringstream identity;
        identity<<"win2win.generated.v1 "<<image_sha256;
        if(range_kib!=default_range_kib)identity<<" range_kib="<<range_kib;
        for(const auto& module:modules)
            identity<<' '<<quote(module.name)<<' '<<module.sha256<<' '<<module.image.base;
        const auto project_identity=identity.str();
        files[project_output::project_index_name]=project_output::build_project_index(files,project_identity);
        if(project_options.refresh_project) {
            project_output::refresh_project_files(output,files,project_identity);
            return;
        }
    } else if(project_options.refresh_project) {
        throw std::runtime_error("the updated project requires the sharded output layout; generate a fresh project");
    }
    project_output::write_new_project(output,files);
}

}
