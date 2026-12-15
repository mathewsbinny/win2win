#pragma once
#include "win2win/core.hpp"
#include <algorithm>
#include <span>
#include <string_view>

namespace wr::cfg_seed_analysis {

// Reserve the byte spans from the baseline only during an explicit trial.
class BaselineLayout {
public:
    explicit BaselineLayout(std::span<const InstructionBoundary> boundaries):boundaries_(boundaries) {}
    std::optional<InstructionBoundary> overlap(Address pc,unsigned size) const {
        if(boundaries_.empty())return {};
        return find_overlap(pc,size);
    }
    bool contains(Address pc) const;

private:
    std::optional<InstructionBoundary> find_overlap(Address pc,unsigned size) const;
    std::span<const InstructionBoundary> boundaries_;
};

std::optional<Address> readonly_pointer(const Image& image, Address slot,
                                        const std::set<Address>& loader_slots);

inline bool pushes_address(const Instruction& instruction) {
    return instruction.decoded.mnemonic == ZYDIS_MNEMONIC_PUSH &&
        instruction.decoded.operand_width == 32 && instruction.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
}

inline bool writes_register(const ZydisDecodedOperand& operand,ZydisRegister reg) {
    return operand.type==ZYDIS_OPERAND_TYPE_REGISTER &&
        (operand.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
        ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32,operand.reg.value)==reg;
}

inline bool writes_register(const Instruction& instruction,ZydisRegister reg) {
    const auto operands=std::span(instruction.operands).first(instruction.decoded.operand_count);
    return std::any_of(operands.begin(),operands.end(),
        [reg](const auto& operand){return writes_register(operand,reg);});
}

bool is_msvc_crt_dll(std::string_view dll);
std::uint32_t seh_word(std::span<const std::uint8_t> bytes,std::size_t offset);
bool call_has_continuation(const Image& image,const Instruction& call);

std::vector<std::pair<Address,Address>> data_callback_targets(const Image& image,const Decoder& decoder,
                                                             const std::set<Address>& loader_slots);
std::vector<std::pair<Address,Address>> rtti_and_rdata_vtable_targets(const Image& image,const Decoder& decoder,
                                                                     const std::set<Address>& loader_slots);
std::vector<Address> linear_prologue_targets(const Image& image,const Graph& graph);
bool validate_speculative_seeds(const Image& image,const Decoder& decoder,const Graph& graph,
                                std::span<const Address> seeds,std::size_t remaining_budget,const BaselineLayout& layout,
                                bool require_liftable=false,DecodeConflict* conflict=nullptr);
bool validate_speculative_seed(const Image& image,const Decoder& decoder,const Graph& graph,
                               Address seed,std::size_t remaining_budget,const BaselineLayout& layout);

} // namespace wr::cfg_seed_analysis
