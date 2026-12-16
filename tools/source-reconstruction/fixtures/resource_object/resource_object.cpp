#include "resource_object.hpp"

namespace win2win::recovered {

__declspec(noinline) ResourceBase32* ResourceBase32::initialize(std::uint32_t argument) {
    cleared_word = 0;
    cleared_halfword = 0;
    constructor_argument = static_cast<std::uint16_t>(argument);
    vtable_address = ResourceBase32::guest_vtable;
    return this;
}

__declspec(noinline) ResourceObject32* ResourceObject32::initialize(std::uint32_t argument) {
    base.initialize(argument);
    base.vtable_address = ResourceObject32::guest_vtable;
    cleared_byte = 0;
    return this;
}

} // namespace win2win::recovered
