#pragma once

// Win2Win AV/EDR-Friendly In-Process Proxy Loader — Shared Runtime Header
//
// Why this exists:
//   Remote-thread injection (CREATE_SUSPENDED + VirtualAllocEx +
//   WriteProcessMemory + CreateRemoteThread(LoadLibraryA)) is a textbook
//   malware-injection heuristic that triggers Windows Defender and EDR alerts.
//
//   A local drop-in proxy DLL (dinput8.dll or version.dll placed beside the
//   target game executable) loads the Win2Win hybrid DLL strictly in-process
//   via standard LoadLibraryW, with:
//     - ZERO VirtualAllocEx
//     - ZERO WriteProcessMemory
//     - ZERO CreateRemoteThread
//     - ONLY kernel32.dll in the static Import Address Table (IAT)
//
// Loader-lock safety:
//   DllMain ONLY records the proxy module handle and calls
//   DisableThreadLibraryCalls. Neither the real System32 DLL nor the Win2Win
//   payload DLL is loaded inside DllMain. Instead, both are lazily loaded
//   outside the OS loader lock on the first forwarded API call (or via an
//   explicit call to Win2WinProxyInit()), guarded by InitOnceExecuteOnce.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cwchar>

namespace win2win::proxy {

inline HMODULE g_proxy_module = nullptr;
inline INIT_ONCE g_system_dll_once = INIT_ONCE_STATIC_INIT;
inline INIT_ONCE g_payload_dll_once = INIT_ONCE_STATIC_INIT;
inline std::atomic<HMODULE> g_system_dll{nullptr};
inline std::atomic<HMODULE> g_payload_dll{nullptr};

namespace detail {

constexpr wchar_t kDefaultPayloadDll[] = L"bfbc2_hybrid.dll";
constexpr wchar_t kPayloadEnvVar[] = L"WIN2WIN_PROXY_TARGET_DLL";

inline bool EqualsIgnoreCase(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a != L'\0' && *b != L'\0') {
        wchar_t ca = *a++;
        wchar_t cb = *b++;
        if (ca >= L'A' && ca <= L'Z') {
            ca = static_cast<wchar_t>(ca - L'A' + L'a');
        }
        if (cb >= L'A' && cb <= L'Z') {
            cb = static_cast<wchar_t>(cb - L'A' + L'a');
        }
        if (ca != cb) {
            return false;
        }
    }
    return *a == L'\0' && *b == L'\0';
}

inline bool HasPathSeparator(const wchar_t* path) noexcept {
    for (const wchar_t* p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/' || *p == L':') {
            return true;
        }
    }
    return false;
}

inline bool AppendPathSegment(
    wchar_t* dst,
    std::size_t dst_cap,
    const wchar_t* dir,
    const wchar_t* leaf
) noexcept {
    const std::size_t dir_len = std::wcslen(dir);
    const std::size_t leaf_len = std::wcslen(leaf);
    const bool needs_sep = (dir_len > 0 && dir[dir_len - 1] != L'\\' && dir[dir_len - 1] != L'/');
    const std::size_t total = dir_len + (needs_sep ? 1u : 0u) + leaf_len;
    if (total + 1u > dst_cap) {
        return false;
    }

    std::wmemcpy(dst, dir, dir_len);
    std::size_t pos = dir_len;
    if (needs_sep) {
        dst[pos++] = L'\\';
    }
    std::wmemcpy(dst + pos, leaf, leaf_len);
    dst[pos + leaf_len] = L'\0';
    return true;
}

inline bool GetProxyDirectory(wchar_t* out_dir, std::size_t out_cap) noexcept {
    if (g_proxy_module == nullptr || out_cap == 0) {
        return false;
    }
    const DWORD len = ::GetModuleFileNameW(g_proxy_module, out_dir, static_cast<DWORD>(out_cap));
    if (len == 0 || len >= out_cap) {
        return false;
    }
    wchar_t* last_sep = nullptr;
    for (DWORD i = 0; i < len; ++i) {
        if (out_dir[i] == L'\\' || out_dir[i] == L'/') {
            last_sep = &out_dir[i];
        }
    }
    if (last_sep == nullptr) {
        return false;
    }
    *last_sep = L'\0';
    return true;
}

inline BOOL CALLBACK InitSystemDllOnce(PINIT_ONCE, PVOID param, PVOID*) noexcept {
    const auto* dll_name = static_cast<const wchar_t*>(param);
    if (dll_name == nullptr || dll_name[0] == L'\0') {
        return TRUE;
    }

    // Use GetSystemDirectoryW so WOW64 redirects 32-bit processes to SysWOW64
    // and we never recursively load our own local proxy DLL.
    wchar_t sys_dir[MAX_PATH] = {};
    const UINT dir_len = ::GetSystemDirectoryW(sys_dir, MAX_PATH);
    if (dir_len == 0 || dir_len >= MAX_PATH) {
        ::OutputDebugStringW(L"[win2win-proxy] GetSystemDirectoryW failed\n");
        return TRUE;
    }

    wchar_t full_path[MAX_PATH * 2] = {};
    if (!AppendPathSegment(full_path, MAX_PATH * 2, sys_dir, dll_name)) {
        ::OutputDebugStringW(L"[win2win-proxy] System DLL path overflow\n");
        return TRUE;
    }

    HMODULE real_mod = ::LoadLibraryW(full_path);
    if (real_mod == nullptr) {
        ::OutputDebugStringW(L"[win2win-proxy] Failed to load system DLL\n");
    }
    g_system_dll.store(real_mod, std::memory_order_release);
    return TRUE;
}

inline BOOL CALLBACK InitPayloadDllOnce(PINIT_ONCE, PVOID, PVOID*) noexcept {
    wchar_t env_buf[MAX_PATH * 2] = {};
    const DWORD env_len = ::GetEnvironmentVariableW(kPayloadEnvVar, env_buf, MAX_PATH * 2);

    const wchar_t* target_spec = kDefaultPayloadDll;
    if (env_len > 0 && env_len < MAX_PATH * 2) {
        if (EqualsIgnoreCase(env_buf, L"0") ||
            EqualsIgnoreCase(env_buf, L"none") ||
            EqualsIgnoreCase(env_buf, L"disabled")) {
            return TRUE;
        }
        target_spec = env_buf;
    }

    wchar_t resolved_path[MAX_PATH * 2] = {};
    const wchar_t* load_path = target_spec;
    if (!HasPathSeparator(target_spec)) {
        wchar_t proxy_dir[MAX_PATH * 2] = {};
        if (GetProxyDirectory(proxy_dir, MAX_PATH * 2) &&
            AppendPathSegment(resolved_path, MAX_PATH * 2, proxy_dir, target_spec)) {
            load_path = resolved_path;
        }
    }

    HMODULE payload_mod = ::LoadLibraryW(load_path);
    if (payload_mod != nullptr) {
        g_payload_dll.store(payload_mod, std::memory_order_release);
        ::OutputDebugStringW(L"[win2win-proxy] Loaded payload DLL in-process\n");
    } else {
        ::OutputDebugStringW(L"[win2win-proxy] Payload DLL not loaded (optional/missing)\n");
    }
    return TRUE;
}

}  // namespace detail

// Lazily loads the real system DLL from GetSystemDirectoryW() once.
inline HMODULE EnsureSystemDllLoaded(const wchar_t* system_dll_name) noexcept {
    HMODULE mod = g_system_dll.load(std::memory_order_acquire);
    if (mod != nullptr) {
        return mod;
    }
    ::InitOnceExecuteOnce(
        &g_system_dll_once,
        &detail::InitSystemDllOnce,
        const_cast<wchar_t*>(system_dll_name),
        nullptr
    );
    return g_system_dll.load(std::memory_order_acquire);
}

// Lazily loads the configured Win2Win payload DLL in-process once, outside
// DllMain's OS loader lock.
inline HMODULE EnsurePayloadLoaded() noexcept {
    HMODULE mod = g_payload_dll.load(std::memory_order_acquire);
    if (mod != nullptr) {
        return mod;
    }
    ::InitOnceExecuteOnce(
        &g_payload_dll_once,
        &detail::InitPayloadDllOnce,
        nullptr,
        nullptr
    );
    return g_payload_dll.load(std::memory_order_acquire);
}

// Resolves a forwarded procedure from the real system DLL after ensuring the
// in-process payload DLL has had its one-time initialization opportunity.
template <typename FnPtr>
inline FnPtr ResolveForwardedProc(const wchar_t* system_dll_name, const char* proc_name) noexcept {
    (void)EnsurePayloadLoaded();
    HMODULE sys_mod = EnsureSystemDllLoaded(system_dll_name);
    if (sys_mod == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<FnPtr>(::GetProcAddress(sys_mod, proc_name));
}

// Shared DllMain helper: intentionally avoids LoadLibraryW while holding the
// OS loader lock.
inline BOOL HandleDllMain(HMODULE hmodule, DWORD reason, LPVOID reserved) noexcept {
    if (reason == DLL_PROCESS_ATTACH) {
        g_proxy_module = hmodule;
        ::DisableThreadLibraryCalls(hmodule);
    } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {
        // Explicit FreeLibrary unload (not process teardown).
        HMODULE payload = g_payload_dll.exchange(nullptr, std::memory_order_acq_rel);
        if (payload != nullptr) {
            ::FreeLibrary(payload);
        }
        HMODULE sys_mod = g_system_dll.exchange(nullptr, std::memory_order_acq_rel);
        if (sys_mod != nullptr) {
            ::FreeLibrary(sys_mod);
        }
    }
    return TRUE;
}

}  // namespace win2win::proxy
