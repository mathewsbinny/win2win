#pragma once

#include <cstddef>
#include <cstdint>

namespace win2win::hybrid {

struct HookSpec {
    const char* name;
    std::uintptr_t target_address;
    void* replacement;
    const std::uint8_t* expected_prefix;
    std::size_t expected_prefix_len;
};

struct HookRecord {
    const char* name;
    std::uintptr_t target_address;
    void* replacement;
    std::uint8_t saved_bytes[5];
    bool installed;
    volatile long hits;
};

class DetourRegistry {
public:
    static constexpr std::size_t kMaxHooks = 131072;

    DetourRegistry() noexcept = default;
    ~DetourRegistry();

    DetourRegistry(const DetourRegistry&) = delete;
    DetourRegistry& operator=(const DetourRegistry&) = delete;

    // Verifies expected_prefix bytes (fail-closed) before installing a 5-byte E9 JMP detour.
    // Returns hook index on success, or -1 if prefix mismatch, full, or VirtualProtect fails.
    int install(const HookSpec& spec) noexcept;

    // Restores all patched 5-byte prologues in reverse order.
    void uninstall_all() noexcept;

    void record_hit(int hook_index) noexcept;
    void record_fallback_hit() noexcept;

    std::size_t count() const noexcept { return count_; }
    const HookRecord& record(std::size_t index) const noexcept { return records_[index]; }
    long fallback_hits() const noexcept { return fallback_hits_; }

    // Writes a deterministic win2win.hybrid-telemetry.v1 JSON report to path.
    bool write_telemetry_json(const char* path) const noexcept;

private:
    HookRecord records_[kMaxHooks]{};
    std::size_t count_{0};
    volatile long fallback_hits_{0};
};

} // namespace win2win::hybrid
