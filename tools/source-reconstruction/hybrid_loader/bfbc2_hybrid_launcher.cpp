#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Stage S2 Win32 x86 CREATE_SUSPENDED launcher for in-process hybrid execution.
// Spawns target.exe suspended, injects a /MT-isolated hybrid DLL before the
// target's CRT/C++ initializers run, resumes the main thread, and propagates exit code.

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "usage: bfbc2_hybrid_launcher.exe <target.exe> <hybrid.dll> <telemetry.json>\n");
        return 2;
    }

    const char* target_exe = argv[1];
    const char* hybrid_dll = argv[2];
    const char* telemetry_path = argv[3];

    if (!SetEnvironmentVariableA("WIN2WIN_HYBRID_TELEMETRY", telemetry_path)) {
        std::fprintf(stderr, "SetEnvironmentVariableA failed (%lu)\n", GetLastError());
        return 3;
    }

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(
            target_exe,
            nullptr,
            nullptr,
            nullptr,
            FALSE,
            CREATE_SUSPENDED,
            nullptr,
            nullptr,
            &si,
            &pi)) {
        std::fprintf(stderr, "CreateProcessA failed (%lu)\n", GetLastError());
        return 4;
    }

    const std::size_t path_bytes = std::strlen(hybrid_dll) + 1u;
    void* remote_path = VirtualAllocEx(
        pi.hProcess, nullptr, path_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_path) {
        std::fprintf(stderr, "VirtualAllocEx failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 5u);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 5;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(pi.hProcess, remote_path, hybrid_dll, path_bytes, &written) ||
        written != path_bytes) {
        std::fprintf(stderr, "WriteProcessMemory failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 6u);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 6;
    }

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    auto load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "LoadLibraryA"));
    if (!load_lib) {
        std::fprintf(stderr, "GetProcAddress(LoadLibraryA) failed\n");
        TerminateProcess(pi.hProcess, 7u);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 7;
    }

    HANDLE loader_thread = CreateRemoteThread(pi.hProcess, nullptr, 0, load_lib, remote_path, 0, nullptr);
    if (!loader_thread) {
        std::fprintf(stderr, "CreateRemoteThread failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 8u);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 8;
    }

    const DWORD inject_wait = WaitForSingleObject(loader_thread, 15000u);
    DWORD remote_module = 0;
    GetExitCodeThread(loader_thread, &remote_module);
    CloseHandle(loader_thread);
    VirtualFreeEx(pi.hProcess, remote_path, 0, MEM_RELEASE);

    if (inject_wait != WAIT_OBJECT_0 || remote_module == 0u) {
        std::fprintf(stderr, "remote LoadLibraryA failed (wait=%lu, hmod=0x%lx)\n", inject_wait, remote_module);
        TerminateProcess(pi.hProcess, 9u);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 9;
    }

    if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
        std::fprintf(stderr, "ResumeThread failed (%lu)\n", GetLastError());
        TerminateProcess(pi.hProcess, 10u);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 10;
    }

    DWORD timeout_ms = 30000u;
    char timeout_buf[32]{};
    const DWORD timeout_len = GetEnvironmentVariableA(
        "WIN2WIN_HYBRID_TIMEOUT_MS", timeout_buf, static_cast<DWORD>(sizeof(timeout_buf)));
    if (timeout_len > 0u && timeout_len < sizeof(timeout_buf)) {
        const unsigned long parsed = std::strtoul(timeout_buf, nullptr, 10);
        if (parsed > 0ul) {
            timeout_ms = static_cast<DWORD>(parsed);
        }
    }

    const DWORD run_wait = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD exit_code = 11u;
    if (run_wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 12u);
        exit_code = 12u;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(exit_code);
}
