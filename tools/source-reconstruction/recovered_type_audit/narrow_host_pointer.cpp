#include "resource_object.hpp"

std::uint32_t w2w_authored_narrowing_control(
    win2win::recovered::ResourceObject32& object) {
    return reinterpret_cast<std::uint32_t>(object.initialize(0));
}
