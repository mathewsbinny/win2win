#include "resource_object.cpp"
#include "registration_format.hpp"

namespace w2w_source_audit {
using win2win::recovered::RegistrationClock;
using win2win::recovered::RegistrationId;
using win2win::recovered::RegistrationSeed;
using win2win::recovered::ResourceBase32;
using win2win::recovered::ResourceObject32;

enum AuditLayout {
    pointer_bytes = sizeof(void*),
    resource_base_size = sizeof(ResourceBase32),
    resource_base_alignment = alignof(ResourceBase32),
    resource_object_size = sizeof(ResourceObject32),
    resource_object_alignment = alignof(ResourceObject32),
    resource_base_offset = offsetof(ResourceObject32, base),
    resource_vtable_offset = offsetof(ResourceBase32, vtable_address),
    resource_vtable_size = sizeof(ResourceBase32::vtable_address),
    resource_word_offset = offsetof(ResourceBase32, cleared_word),
    resource_word_size = sizeof(ResourceBase32::cleared_word),
    resource_halfword_offset = offsetof(ResourceBase32, cleared_halfword),
    resource_halfword_size = sizeof(ResourceBase32::cleared_halfword),
    resource_argument_offset = offsetof(ResourceBase32, constructor_argument),
    resource_argument_size = sizeof(ResourceBase32::constructor_argument),
    resource_byte_offset = offsetof(ResourceObject32, cleared_byte),
    resource_byte_size = sizeof(ResourceObject32::cleared_byte),
    resource_tail_offset = offsetof(ResourceObject32, opaque_tail),
    resource_tail_size = sizeof(ResourceObject32::opaque_tail),
    formatter_seed_size = sizeof(RegistrationSeed),
    formatter_seed_alignment = alignof(RegistrationSeed),
    formatter_seed_element_size = sizeof(RegistrationSeed::value_type),
    formatter_id_size = sizeof(RegistrationId),
    formatter_id_alignment = alignof(RegistrationId),
    formatter_id_element_size = sizeof(RegistrationId::value_type),
    formatter_clock_size = sizeof(RegistrationClock),
    formatter_clock_alignment = alignof(RegistrationClock),
    formatter_previous_offset = offsetof(RegistrationClock, previous),
    formatter_previous_size = sizeof(RegistrationClock::previous),
    formatter_adjustment_offset = offsetof(RegistrationClock, adjustment),
    formatter_adjustment_size = sizeof(RegistrationClock::adjustment),
    formatter_initialized_offset = offsetof(RegistrationClock, initialized),
    formatter_initialized_size = sizeof(RegistrationClock::initialized),
};

struct AuthoredClockRead {
    std::uint64_t current;
    std::uint64_t operator()() const { return current; }
};
} // namespace w2w_source_audit

extern "C" __declspec(noinline) void w2w_audited_formatter(
    win2win::recovered::RegistrationClock* clock,
    const win2win::recovered::RegistrationSeed* seed,
    std::uint64_t tick,
    win2win::recovered::RegistrationId* output) {
    *output = win2win::recovered::format_registration_id(
        *clock, *seed, w2w_source_audit::AuthoredClockRead{tick});
}
