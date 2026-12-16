#include <cstdio>

#ifdef ORIGINAL_I386
#include "accepted-input.cpp"
#else
#include "accepted-rewritten.cpp"
#endif

static_assert(sizeof(decltype(capture_host_address(nullptr))) == sizeof(void*));

int main() {
    BoundaryObject object;
    const auto local = reinterpret_cast<NativeAddress>(&object);
    const bool local_round_trip = capture_host_address(&object) == local &&
        reinterpret_cast<const BoundaryObject*>(capture_host_address(&object)) == &object;
    const volatile auto sample_input = static_cast<NativeAddress>(
        sizeof(void*) == 8 ? 0x100001234ull : 0x7123u);
    const auto sample_bits = sample_input;
    const auto sample = reinterpret_cast<const BoundaryObject*>(sample_bits);
    const auto captured = capture_host_address(sample);
    const bool sample_round_trip = captured == sample_bits &&
        reinterpret_cast<const BoundaryObject*>(captured) == sample;
    const bool null_round_trip = capture_host_address(nullptr) == 0;
    if (!local_round_trip || !sample_round_trip || !null_round_trip)
        return 1;
    std::printf("{\"pointer_bytes\":%zu,\"sample_address\":\"0x%llx\","
                "\"local_round_trip\":true,\"sample_round_trip\":true,\"null_round_trip\":true}\n",
                sizeof(void*), static_cast<unsigned long long>(captured));
}
