#include "registration_format.hpp"

#include <cstddef>
#include <cstdint>
#include <type_traits>

#if !defined(_M_X64)
#error This target records the Win64 AMD64 formatter layout.
#endif

using win2win::recovered::RegistrationClock;
using win2win::recovered::RegistrationId;
using win2win::recovered::RegistrationSeed;

static_assert(sizeof(std::uintptr_t) == 8);
static_assert(std::is_standard_layout_v<RegistrationClock>);
static_assert(sizeof(RegistrationClock) == 16 && alignof(RegistrationClock) == 8);
static_assert(offsetof(RegistrationClock, previous) == 0);
static_assert(offsetof(RegistrationClock, adjustment) == 8);
static_assert(offsetof(RegistrationClock, initialized) == 10);
static_assert(sizeof(RegistrationSeed) == 8);
static_assert(sizeof(RegistrationId) == 16);
