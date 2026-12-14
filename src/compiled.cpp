#include "win2win/compiled.hpp"

namespace wr {
namespace {

struct RegionKey {
    const void* epoch_domain{};
    std::uint64_t epoch{};
    const std::uint8_t* records{};
    std::size_t size{};
    U32 base{};
    bool compact{};
    bool operator==(const RegionKey&) const = default;
};

struct RegionVerification {
    RegionKey key;
    std::array<std::uint64_t, 4> checked{};
    bool whole{};
};

struct VerificationSet {
    std::array<RegionVerification, 2> entries{};
    unsigned next{};
};

RegionVerification& verification_for(const RegionKey& key, bool& inserted) noexcept {
    // Each linked image has a fixed-size cache per host thread. No generated
    // function holds a reference to an entry across a nested guest call.
    static constinit thread_local std::array<VerificationSet, 16> sets{};
    auto& set = sets[(key.base ^ (key.base >> 4) ^ (key.base >> 12)) & (sets.size() - 1)];
    for (auto& entry : set.entries) {
        if (entry.key == key) {
            inserted = false;
            return entry;
        }
    }
    auto& entry = set.entries[set.next];
    set.next ^= 1;
    entry = RegionVerification{key};
    inserted = true;
    return entry;
}

} // namespace

LiftedCodeGuard::LiftedCodeGuard(Memory& memory, U32 region_base, std::span<const std::uint8_t> records,
                                 bool compact_records, CodeRegionProof* shared_proof)
    : memory_(memory), region_base_(region_base), records_(records), compact_records_(compact_records),
      fast_(memory.is_fast_page_table()), slice_epoch_(fast_ ? memory.exec_epoch() : 0u) {
    if (!fast_ || !compact_records_ || records_.empty()) return;
    const auto* domain = memory_.exec_epoch_domain();
    if (shared_proof && shared_proof->matches(domain, slice_epoch_)) {
        region_current_ = true;
        return;
    }

    bool inserted = false;
    auto& entry = verification_for({domain, slice_epoch_, records_.data(), records_.size(),
                                    region_base_, compact_records_}, inserted);
    if (inserted) {
        entry.whole = verify_page_bytes(memory_, region_base_, records_.data(), records_.size());
    }
    region_current_ = entry.whole;
    if (region_current_ && shared_proof) shared_proof->publish(domain, slice_epoch_);
}

void LiftedCodeGuard::throw_budget(U32 pc) {
    throw GuestFault(FaultKind::budget, pc, "execution budget exhausted");
}

void LiftedCodeGuard::verify_slow(U32 pc, std::size_t index, const std::uint8_t* record) {
    const std::span<const std::uint8_t> expected(record + 1, record[0]);
    if (!fast_ || records_.empty()) {
        check_code_cached(memory_, pc, expected);
        return;
    }

    slice_epoch_ = memory_.exec_epoch();
    const auto word = index >> 6;
    const auto mask = std::uint64_t{1} << (index & 63u);
    bool inserted = false;
    auto& entry = verification_for({memory_.exec_epoch_domain(), slice_epoch_, records_.data(),
                                    records_.size(), region_base_, compact_records_}, inserted);
    const bool can_record = word < entry.checked.size();
    if (entry.whole || (can_record && (entry.checked[word] & mask))) return;
    if (check_code_cached(memory_, pc, expected) && can_record) {
        entry.checked[word] |= mask;
    }
}

} // namespace wr
