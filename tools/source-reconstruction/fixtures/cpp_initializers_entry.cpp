#include "cpp_initializers.hpp"
#include "startup_lock.hpp"
#include "copy_cases.hpp"

#pragma comment(lib, "vcruntime.lib")
#pragma comment(lib, "ucrt.lib")

extern "C" void __cdecl __security_init_cookie();

namespace {

Win2WinMainArguments args;
DWORD output[2][10 + _countof(copy_cases) * 2];
DWORD* result;
unsigned scenario;
DWORD* current_case;
unsigned current_index;

void require(bool expected) {
    if (!expected) ExitProcess(93);
}

int __cdecl register_cleanup(Win2WinCleanup callback) {
    result[0] = 1;
    callback();
    return scenario == 0 ? 0 : -1;
}

int __cdecl get_args(int* count, char*** argv, char*** envp, int wildcard, int* startup) {
    require(result[0] == 1 && wildcard == static_cast<int>(scenario) && *startup == 17);
    *count = 3;
    *argv = reinterpret_cast<char**>(0x31102000);
    *envp = reinterpret_cast<char**>(0x31102100);
    *startup = 19;
    result[1] = 2;
    return scenario == 0 ? 0 : -17;
}

void __cdecl fatal(unsigned code) {
    require(result[1] == 2);
    result[2] = code;
}

int __cdecl run_c() { return 0; }

void __cdecl run_cpp() {
    const Win2WinCppInitializerImports imports{register_cleanup, get_args, fatal};
    recovered_prepare_main_arguments(&args, &imports);
}

DWORD __cdecl read_storage(DWORD address) {
    require(address == current_case[1]);
    return result[8] ^ current_case[0];
}

void __cdecl write_storage(DWORD address, DWORD value) {
    require(address == current_case[2]);
    auto* fields = result + 10 + current_index * 2;
    fields[0] = address;
    fields[1] = value;
}

}

extern "C" void __cdecl fixture_start() {
    __security_init_cookie();
    const Win2WinInitializerStorage storage{read_storage, write_storage};
    const Win2WinInitializers runners{run_c, run_cpp, fatal, Sleep};
    for (scenario = 0; scenario < _countof(output); ++scenario) {
        result = output[scenario];
        args = {17, 0, static_cast<int>(scenario), 0, nullptr, nullptr, 0};
        Win2WinStartupGlobals globals{};
        STARTUPINFOA info{};
        const auto status = recovered_startup_begin(&info, &globals, &runners);
        require(status.continue_startup && status.exit_code == 0 && globals.lock == 0 && globals.state == 2);
        result[3] = args.crt_startup_mode;
        result[4] = args.argc;
        result[5] = reinterpret_cast<DWORD>(args.argv);
        result[6] = reinterpret_cast<DWORD>(args.envp);
        result[7] = args.status;
        result[8] = scenario == 0 ? 0x10203040u : 0xfedcba98u;
        result[9] = globals.state;
        for (current_index = 0; current_index < _countof(copy_cases); ++current_index) {
            current_case = copy_cases[current_index];
            require(recovered_cpp_copy_initializer(current_case[0], &storage));
        }
        require(!recovered_cpp_copy_initializer(0, &storage));
    }
    DWORD written = 0;
    require(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), output, sizeof(output), &written, nullptr) &&
            written == sizeof(output));
    ExitProcess(0);
}
