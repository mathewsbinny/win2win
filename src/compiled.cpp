#include "win2win/compiled.hpp"
#include <algorithm>

namespace wr {
LiftedCodeGuard::LiftedCodeGuard(Memory& memory,std::uint64_t& verified_epoch,
                                 bool& region_verified,std::span<std::uint64_t> verified_bits,
                                 U32 region_base,std::span<const std::uint8_t> region_bytes)
    :memory_(memory),verified_epoch_(verified_epoch),region_verified_(region_verified),
     verified_bits_(verified_bits),fast_(memory.is_fast_page_table()),
     slice_epoch_(fast_?memory.exec_epoch():0u) {
    if(fast_) {
        if(verified_epoch_!=slice_epoch_) {
            std::fill(verified_bits_.begin(),verified_bits_.end(),0);
            region_verified_=!region_bytes.empty() &&
                verify_page_bytes(memory_,region_base,region_bytes.data(),region_bytes.size());
            verified_epoch_=slice_epoch_;
        }
        region_current_=region_verified_;
    }
}

void LiftedCodeGuard::throw_budget(U32 pc) {
    throw GuestFault(FaultKind::budget,pc,"execution budget exhausted");
}

void LiftedCodeGuard::verify_slow(U32 pc,std::size_t word,std::uint64_t mask,
                                  const std::uint8_t* record) {
    if(fast_) {
        const auto epoch=memory_.exec_epoch();
        if(verified_epoch_!=epoch) {
            std::fill(verified_bits_.begin(),verified_bits_.end(),0);
            region_verified_=false;
            verified_epoch_=epoch;
        }
    }
    if(check_code_cached(memory_,pc,std::span<const std::uint8_t>{record+1,record[0]}) && fast_)
        verified_bits_[word]|=mask;
}
}
