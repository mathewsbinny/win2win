#include "lift_llvm_registers_internal.hpp"

namespace wr::lift_llvm_registers::detail {

std::string Run::effective_address(const x86_operands::EffectiveAddress& address) {
    auto offset=std::to_string(address.displacement);
    if(address.base)offset=binary("add",offset,read(*address.base));
    if(address.index) {
        const auto& index=*address.index;
        const auto scaled=binary("mul",read(index.reg),std::to_string(index.scale));
        offset=binary("add",offset,scaled);
    }
    return extend(offset,address.width==x86_operands::AddressWidth::bits16?16:32,false);
}

std::string Run::load_memory(const std::string& address,unsigned width) {
    if(width==32)return value("call i64 @wr_llvm_memory_load32(ptr %memory, i32 "+address+")");
    return value("call i64 @wr_llvm_memory_load_small(ptr %memory, i32 "+address+
                 ", i32 "+std::to_string(width)+")");
}

std::string Run::load_memory(const lift_operands::MemoryOperand& source) {
    return load_memory(effective_address(source.address),source.width);
}

std::string Run::store_memory(const std::string& address,unsigned width,const std::string& bits) {
    if(width==32)
        return value("call i32 @wr_llvm_memory_store32(ptr %memory, i32 "+address+", i32 "+bits+")");
    return value("call i32 @wr_llvm_memory_store_small(ptr %memory, i32 "+address+", i32 "+bits+
                 ", i32 "+std::to_string(width)+")");
}

void Run::write_loaded(const lift_scalar_transfer::Move& move,const std::string& result) {
    auto bits=value("trunc i64 "+result+" to i32");
    if(move.sign_extend_width)bits=extend(bits,move.sign_extend_width,true);
    write(move.destination,std::move(bits));
}

} // namespace wr::lift_llvm_registers::detail

namespace wr::lift_llvm_registers {
namespace {

using detail::Run;
using detail::Register;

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


} // namespace wr::lift_llvm_registers
