#pragma once

// Header-only, strict /MT-safe Win32 unhandled exception & SEH minidump writer.
//
// Static import guarantee: kernel32.dll ONLY.
// dbghelp.dll and MiniDumpWriteDump are loaded dynamically at crash time via
// LoadLibraryA / GetProcAddress so host binaries carry zero static dependency
// on dbghelp.dll or dynamic CRT DLLs.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace w2w {

namespace detail {

constexpr DWORD kMiniDumpNormal = 0x00000000u;
constexpr DWORD kMiniDumpWithIndirectlyReferencedMemory = 0x00000040u;
constexpr DWORD kMiniDumpWithThreadInfo = 0x00001000u;

#pragma pack(push, 4)
struct MinidumpExceptionInformation {
    DWORD ThreadId;
    PEXCEPTION_POINTERS ExceptionPointers;
    BOOL ClientPointers;
};
#pragma pack(pop)

using MiniDumpWriteDumpFn = BOOL(WINAPI*)(
    HANDLE hProcess,
    DWORD ProcessId,
    HANDLE hFile,
    DWORD DumpType,
    MinidumpExceptionInformation* ExceptionParam,
    void* UserStreamParam,
    void* CallbackParam);

struct StackBuffer {
    char* data;
    std::size_t cap;
    std::size_t len;

    void push_char(char c) noexcept {
        if (len + 1u < cap) {
            data[len++] = c;
            data[len] = '\0';
        }
    }

    void push_str(const char* s) noexcept {
        if (!s) {
            return;
        }
        while (*s != '\0') {
            push_char(*s++);
        }
    }

    void push_json_escaped(const char* s) noexcept {
        push_char('"');
        if (s) {
            while (*s != '\0') {
                const unsigned char ch = static_cast<unsigned char>(*s++);
                if (ch == '"') {
                    push_str("\\\"");
                } else if (ch == '\\') {
                    push_str("\\\\");
                } else if (ch == '\n') {
                    push_str("\\n");
                } else if (ch == '\r') {
                    push_str("\\r");
                } else if (ch == '\t') {
                    push_str("\\t");
                } else if (ch >= 0x20u && ch < 0x7Fu) {
                    push_char(static_cast<char>(ch));
                }
            }
        }
        push_char('"');
    }

    void push_u64_dec(std::uint64_t value) noexcept {
        char tmp[32];
        std::size_t n = 0;
        if (value == 0u) {
            tmp[n++] = '0';
        } else {
            while (value > 0u && n < sizeof(tmp)) {
                tmp[n++] = static_cast<char>('0' + (value % 10u));
                value /= 10u;
            }
        }
        while (n > 0u) {
            push_char(tmp[--n]);
        }
    }

    void push_hex(std::uint64_t value, std::size_t min_digits) noexcept {
        static constexpr char kHex[] = "0123456789abcdef";
        push_str("0x");
        char tmp[16];
        std::size_t n = 0;
        while (value > 0u && n < sizeof(tmp)) {
            tmp[n++] = kHex[value & 0xFu];
            value >>= 4u;
        }
        while (n < min_digits && n < sizeof(tmp)) {
            tmp[n++] = '0';
        }
        if (n == 0u) {
            tmp[n++] = '0';
        }
        while (n > 0u) {
            push_char(tmp[--n]);
        }
    }
};

inline std::size_t cstr_len(const char* s) noexcept {
    if (!s) {
        return 0u;
    }
    std::size_t n = 0u;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

inline void cstr_copy(char* dst, std::size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    std::size_t i = 0u;
    while (i + 1u < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

inline std::uint64_t extract_fault_ip(const EXCEPTION_POINTERS* ep) noexcept {
    if (!ep) {
        return 0u;
    }
    if (ep->ContextRecord) {
#if defined(_M_AMD64) || defined(__x86_64__)
        return static_cast<std::uint64_t>(ep->ContextRecord->Rip);
#elif defined(_M_IX86) || defined(__i386__)
        return static_cast<std::uint64_t>(ep->ContextRecord->Eip);
#endif
    }
    if (ep->ExceptionRecord) {
        return static_cast<std::uint64_t>(
            reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress));
    }
    return 0u;
}

struct HandlerState {
    char dump_path[MAX_PATH];
    LPTOP_LEVEL_EXCEPTION_FILTER previous_filter;
    volatile long handling_crash;
    bool installed;
};

inline HandlerState& handler_state() noexcept {
    static HandlerState state = {};
    return state;
}

inline void write_crash_receipt_file(
    const char* receipt_path,
    const char* dump_path,
    DWORD exception_code,
    std::uint64_t fault_ip,
    std::uint64_t exception_address,
    std::uint64_t module_base,
    std::uint64_t rva,
    const char* module_path,
    DWORD process_id,
    DWORD thread_id,
    bool minidump_written,
    DWORD minidump_error) noexcept {
    if (!receipt_path || receipt_path[0] == '\0') {
        return;
    }

    char json_storage[2048];
    json_storage[0] = '\0';
    StackBuffer buf{json_storage, sizeof(json_storage), 0u};

    constexpr std::size_t kAddrHexDigits = sizeof(void*) * 2u;

    buf.push_str("{\n");
    buf.push_str("  \"schema\": \"win2win.crash-receipt.v1\",\n");
    buf.push_str("  \"dump_path\": ");
    buf.push_json_escaped(dump_path);
    buf.push_str(",\n");
    buf.push_str("  \"exception_code\": \"");
    buf.push_hex(static_cast<std::uint64_t>(exception_code), 8u);
    buf.push_str("\",\n");
    buf.push_str("  \"exception_code_u32\": ");
    buf.push_u64_dec(static_cast<std::uint64_t>(exception_code));
    buf.push_str(",\n");
    buf.push_str("  \"fault_ip\": \"");
    buf.push_hex(fault_ip, kAddrHexDigits);
    buf.push_str("\",\n");
    buf.push_str("  \"exception_address\": \"");
    buf.push_hex(exception_address, kAddrHexDigits);
    buf.push_str("\",\n");
    buf.push_str("  \"module_base\": \"");
    buf.push_hex(module_base, kAddrHexDigits);
    buf.push_str("\",\n");
    buf.push_str("  \"rva\": \"");
    buf.push_hex(rva, 8u);
    buf.push_str("\",\n");
    buf.push_str("  \"module_path\": ");
    buf.push_json_escaped(module_path);
    buf.push_str(",\n");
    buf.push_str("  \"process_id\": ");
    buf.push_u64_dec(static_cast<std::uint64_t>(process_id));
    buf.push_str(",\n");
    buf.push_str("  \"thread_id\": ");
    buf.push_u64_dec(static_cast<std::uint64_t>(thread_id));
    buf.push_str(",\n");
    buf.push_str("  \"minidump_written\": ");
    buf.push_str(minidump_written ? "true" : "false");
    buf.push_str(",\n");
    buf.push_str("  \"minidump_error\": ");
    buf.push_u64_dec(static_cast<std::uint64_t>(minidump_error));
    buf.push_str("\n}\n");

    HANDLE file = CreateFileA(
        receipt_path,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0u;
        WriteFile(file, buf.data, static_cast<DWORD>(buf.len), &written, nullptr);
        CloseHandle(file);
    }
}

}  // namespace detail

inline bool format_crash_receipt_path(
    const char* dump_path,
    char* out_buf,
    std::size_t out_cap) noexcept {
    if (!dump_path || dump_path[0] == '\0' || !out_buf || out_cap == 0u) {
        return false;
    }
    const std::size_t base_len = detail::cstr_len(dump_path);
    constexpr const char kSuffix[] = ".json";
    constexpr std::size_t kSuffixLen = sizeof(kSuffix) - 1u;
    if (base_len + kSuffixLen + 1u > out_cap) {
        out_buf[0] = '\0';
        return false;
    }
    detail::cstr_copy(out_buf, out_cap, dump_path);
    detail::cstr_copy(out_buf + base_len, out_cap - base_len, kSuffix);
    return true;
}

inline bool write_minidump_for_exception(
    EXCEPTION_POINTERS* ep,
    const char* dump_path) noexcept {
    if (!dump_path || dump_path[0] == '\0') {
        return false;
    }

    const DWORD pid = GetCurrentProcessId();
    const DWORD tid = GetCurrentThreadId();

    const DWORD exception_code =
        (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 0u;
    const std::uint64_t exception_address =
        (ep && ep->ExceptionRecord)
            ? static_cast<std::uint64_t>(
                  reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress))
            : 0u;
    const std::uint64_t fault_ip = detail::extract_fault_ip(ep);

    HMODULE fault_mod = nullptr;
    if (fault_ip != 0u) {
        GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(static_cast<std::uintptr_t>(fault_ip)),
            &fault_mod);
    }
    if (!fault_mod) {
        fault_mod = GetModuleHandleA(nullptr);
    }

    const std::uint64_t module_base =
        static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(fault_mod));
    const std::uint64_t rva =
        (module_base != 0u && fault_ip >= module_base) ? (fault_ip - module_base) : 0u;

    char module_path[MAX_PATH];
    module_path[0] = '\0';
    if (fault_mod) {
        GetModuleFileNameA(fault_mod, module_path, MAX_PATH);
    }

    bool dump_ok = false;
    DWORD dump_err = 0u;

    HMODULE dbghelp = LoadLibraryA("dbghelp.dll");
    if (!dbghelp) {
        dump_err = GetLastError();
    } else {
        auto write_dump = reinterpret_cast<detail::MiniDumpWriteDumpFn>(
            GetProcAddress(dbghelp, "MiniDumpWriteDump"));
        if (!write_dump) {
            dump_err = GetLastError();
        } else {
            HANDLE dump_file = CreateFileA(
                dump_path,
                GENERIC_WRITE,
                FILE_SHARE_READ,
                nullptr,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
            if (dump_file == INVALID_HANDLE_VALUE) {
                dump_err = GetLastError();
            } else {
                detail::MinidumpExceptionInformation mei = {};
                mei.ThreadId = tid;
                mei.ExceptionPointers = ep;
                mei.ClientPointers = FALSE;

                const DWORD dump_type =
                    detail::kMiniDumpNormal |
                    detail::kMiniDumpWithThreadInfo |
                    detail::kMiniDumpWithIndirectlyReferencedMemory;

                const BOOL ok = write_dump(
                    GetCurrentProcess(),
                    pid,
                    dump_file,
                    dump_type,
                    ep ? &mei : nullptr,
                    nullptr,
                    nullptr);
                if (ok != FALSE) {
                    dump_ok = true;
                } else {
                    dump_err = GetLastError();
                }
                CloseHandle(dump_file);
            }
        }
        FreeLibrary(dbghelp);
    }

    char receipt_path[MAX_PATH + 16];
    if (format_crash_receipt_path(dump_path, receipt_path, sizeof(receipt_path))) {
        detail::write_crash_receipt_file(
            receipt_path,
            dump_path,
            exception_code,
            fault_ip,
            exception_address,
            module_base,
            rva,
            module_path,
            pid,
            tid,
            dump_ok,
            dump_err);
    }

    return dump_ok;
}

namespace detail {

inline LONG WINAPI unhandled_exception_filter(EXCEPTION_POINTERS* ep) noexcept {
    HandlerState& state = handler_state();
    if (InterlockedCompareExchange(&state.handling_crash, 1L, 0L) == 0L) {
        write_minidump_for_exception(ep, state.dump_path);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

}  // namespace detail

inline bool install_minidump_handler(const char* dump_path) noexcept {
    if (!dump_path || dump_path[0] == '\0') {
        return false;
    }
    if (detail::cstr_len(dump_path) + 1u > MAX_PATH) {
        return false;
    }

    detail::HandlerState& state = detail::handler_state();
    detail::cstr_copy(state.dump_path, sizeof(state.dump_path), dump_path);
    state.handling_crash = 0L;

    SetErrorMode(
        SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);

    LPTOP_LEVEL_EXCEPTION_FILTER prev =
        SetUnhandledExceptionFilter(&detail::unhandled_exception_filter);
    if (!state.installed) {
        state.previous_filter = prev;
        state.installed = true;
    }
    return true;
}

inline void uninstall_minidump_handler() noexcept {
    detail::HandlerState& state = detail::handler_state();
    if (state.installed) {
        SetUnhandledExceptionFilter(state.previous_filter);
        state.previous_filter = nullptr;
        state.installed = false;
    }
}

}  // namespace w2w
