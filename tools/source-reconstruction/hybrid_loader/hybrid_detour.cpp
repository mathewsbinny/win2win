#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "hybrid_detour.hpp"

#include <cstdio>
#include <cstring>

namespace win2win::hybrid {

namespace {

bool patch_bytes(std::uintptr_t target, const std::uint8_t* bytes, std::size_t len) noexcept {
    DWORD old_protect = 0;
    auto* dest = reinterpret_cast<void*>(target);
    if (!VirtualProtect(dest, len, PAGE_EXECUTE_READWRITE, &old_protect)) {
        return false;
    }
    std::memcpy(dest, bytes, len);
    DWORD unused = 0;
    VirtualProtect(dest, len, old_protect, &unused);
    FlushInstructionCache(GetCurrentProcess(), dest, len);
    return true;
}

} // namespace

DetourRegistry::~DetourRegistry() {
    uninstall_all();
}

int DetourRegistry::install(const HookSpec& spec) noexcept {
    if (count_ >= kMaxHooks || !spec.name || !spec.target_address || !spec.replacement) {
        return -1;
    }
    const auto* code = reinterpret_cast<const std::uint8_t*>(spec.target_address);
    if (spec.expected_prefix && spec.expected_prefix_len > 0) {
        if (std::memcmp(code, spec.expected_prefix, spec.expected_prefix_len) != 0) {
            return -1;
        }
    }

    const std::intptr_t rel =
        reinterpret_cast<std::intptr_t>(spec.replacement) -
        static_cast<std::intptr_t>(spec.target_address + 5u);
    std::uint8_t jmp[5];
    jmp[0] = 0xE9u;
    const std::int32_t disp = static_cast<std::int32_t>(rel);
    std::memcpy(jmp + 1, &disp, sizeof(disp));

    HookRecord& rec = records_[count_];
    rec.name = spec.name;
    rec.target_address = spec.target_address;
    rec.replacement = spec.replacement;
    std::memcpy(rec.saved_bytes, code, 5u);
    rec.installed = false;
    rec.hits = 0;

    if (!patch_bytes(spec.target_address, jmp, sizeof(jmp))) {
        return -1;
    }
    rec.installed = true;
    return static_cast<int>(count_++);
}

void DetourRegistry::uninstall_all() noexcept {
    for (std::size_t i = count_; i > 0; --i) {
        HookRecord& rec = records_[i - 1];
        if (rec.installed) {
            patch_bytes(rec.target_address, rec.saved_bytes, sizeof(rec.saved_bytes));
            rec.installed = false;
        }
    }
}

void DetourRegistry::record_hit(int hook_index) noexcept {
    if (hook_index >= 0 && static_cast<std::size_t>(hook_index) < count_) {
        InterlockedIncrement(&records_[hook_index].hits);
    }
}

void DetourRegistry::record_fallback_hit() noexcept {
    InterlockedIncrement(&fallback_hits_);
}

bool DetourRegistry::write_telemetry_json(const char* path) const noexcept {
    FILE* file = nullptr;
    if (fopen_s(&file, path, "wb") != 0 || !file) {
        return false;
    }
    long total_recovered = 0;
    std::size_t installed_count = 0;
    for (std::size_t i = 0; i < count_; ++i) {
        total_recovered += records_[i].hits;
        if (records_[i].installed) {
            ++installed_count;
        }
    }
    std::fprintf(file, "{\n");
    std::fprintf(file, "  \"schema\": \"win2win.hybrid-telemetry.v1\",\n");
    std::fprintf(file, "  \"hooks_registered\": %zu,\n", count_);
    std::fprintf(file, "  \"hooks_active\": %zu,\n", installed_count);
    std::fprintf(file, "  \"total_recovered_hits\": %ld,\n", total_recovered);
    std::fprintf(file, "  \"total_fallback_hits\": %ld,\n", fallback_hits_);
    std::fprintf(file, "  \"hooks\": [\n");
    for (std::size_t i = 0; i < count_; ++i) {
        const HookRecord& rec = records_[i];
        std::fprintf(
            file,
            "    {\"name\": \"%s\", \"target_va\": \"0x%08x\", \"installed\": %s, \"hits\": %ld}%s\n",
            rec.name,
            static_cast<unsigned int>(rec.target_address),
            rec.installed ? "true" : "false",
            rec.hits,
            (i + 1 < count_) ? "," : "");
    }
    std::fprintf(file, "  ]\n}\n");
    std::fclose(file);
    return true;
}

} // namespace win2win::hybrid
