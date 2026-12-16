#include "c_initializers.hpp"
#include "startup_lock.hpp"

#pragma comment(lib, "vcruntime.lib")
#pragma comment(lib, "ucrt.lib")

extern "C" void __cdecl __security_init_cookie();

namespace {

struct Observation {
    DWORD state[8];
    DWORD trace_count;
    DWORD trace[16];
};

Observation outputs[4];
Observation* output;
Win2WinCInitializerState state;
int runtime_fmode;
int runtime_commode;
const int runtime_fdiv = 37;
unsigned scenario;
unsigned char header[512];
LPTOP_LEVEL_EXCEPTION_FILTER installed_filter;

void expect(bool condition) {
    if (!condition) ExitProcess(93);
}

void append(DWORD item) {
    expect(output->trace_count < _countof(output->trace));
    output->trace[output->trace_count++] = item;
}

void put32(unsigned offset, DWORD value) {
    for (unsigned n = 0; n < 4; ++n) header[offset + n] = static_cast<unsigned char>(value >> (n * 8));
}

void __cdecl app_type(int type) { expect(type == 2); append(1); }
void* __cdecl encode(void* value) {
    expect(reinterpret_cast<uintptr_t>(value) == UINTPTR_MAX);
    append(2);
    return reinterpret_cast<void*>(0x12345678u);
}
int* __cdecl fmode() { append(3); return &runtime_fmode; }
int* __cdecl commode() { append(4); return &runtime_commode; }
void __cdecl math(Win2WinMathCallback callback) { expect(callback(nullptr) == 0); append(5); }
int __cdecl control(unsigned* previous, unsigned value, unsigned mask) {
    expect(!previous && value == 0x10000 && mask == 0x30000);
    append(6);
    return scenario == 1;
}
void __cdecl watson(const wchar_t* expr, const wchar_t* fn, const wchar_t* file, unsigned line, uintptr_t reserve) {
    expect(!expr && !fn && !file && !line && !reserve);
    append(7);
}
int __cdecl locale(int value) { expect(value == -1); append(8); return 0; }
unsigned __cdecl features() { return scenario == 1 ? 0 : 1u << 26; }
void __cdecl sse2() {
    if (scenario == 2) RaiseException(EXCEPTION_ILLEGAL_INSTRUCTION, 0, 0, nullptr);
    if (scenario == 3) RaiseException(EXCEPTION_ACCESS_VIOLATION, 0, 0, nullptr);
    recovered_execute_sse2();
}
LPTOP_LEVEL_EXCEPTION_FILTER WINAPI install(LPTOP_LEVEL_EXCEPTION_FILTER filter) {
    installed_filter = filter;
    append(9);
    return nullptr;
}
void __cdecl terminate_cpp() { append(10); }
void __cdecl run_cpp() { append(11); }
void __cdecl fatal(unsigned) { ExitProcess(95); }

int __cdecl run_c() {
    const Win2WinCInitializerImports imports{app_type, encode, fmode, commode, &runtime_fdiv, math,
        control, watson, locale, features, sse2, install, terminate_cpp};
    return recovered_c_initializers(&state, &imports, header, sizeof(header));
}

}

extern "C" void __cdecl fixture_start() {
    __security_init_cookie();
    for (scenario = 0; scenario < _countof(outputs); ++scenario) {
        const bool wide = scenario == 1 || scenario == 3;
        put32(0, scenario == 2 ? 0 : 0x5a4d);
        put32(60, 0x80);
        put32(0x80, 0x4550);
        put32(0x98, wide ? 0x20b : 0x10b);
        put32(0x80 + 0x74, 16);
        put32(0x80 + 0x84, scenario == 3 ? 14 : 16);
        put32(0x80 + 0xe8, 0xfee0);
        put32(0x80 + 0xf8, 0);
        state = {0, nullptr, nullptr, 123, 456, 0, static_cast<int>(scenario == 1), scenario == 0 ? -1 : 0, 0};
        output = &outputs[scenario];
        installed_filter = nullptr;
        Win2WinStartupGlobals globals{};
        STARTUPINFOA startup{};
        const Win2WinInitializers runners{run_c, run_cpp, fatal, Sleep};
        const auto status = recovered_startup_begin(&startup, &globals, &runners);
        expect(status.continue_startup && !status.exit_code && !globals.lock && globals.state == 2);
        expect(installed_filter && startup.cb == sizeof(startup));
        EXCEPTION_RECORD record{};
        record.ExceptionCode = scenario == 1 ? 123 : 0xe06d7363;
        record.NumberParameters = scenario == 2 ? 2 : 3;
        record.ExceptionInformation[0] = scenario == 3 ? 0x1994000 : 0x19930522;
        EXCEPTION_POINTERS pointers{&record, nullptr};
        expect(installed_filter(&pointers) == EXCEPTION_CONTINUE_SEARCH);
        DWORD* fields = output->state;
        fields[0] = state.managed;
        fields[1] = reinterpret_cast<DWORD>(state.onexit_begin);
        fields[2] = reinterpret_cast<DWORD>(state.onexit_end);
        fields[3] = runtime_fmode;
        fields[4] = runtime_commode;
        fields[5] = state.fdiv;
        fields[6] = state.sse2;
        fields[7] = globals.state;
    }
    DWORD written = 0;
    expect(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), outputs, sizeof(outputs), &written, nullptr) &&
           written == sizeof(outputs));
    ExitProcess(0);
}
