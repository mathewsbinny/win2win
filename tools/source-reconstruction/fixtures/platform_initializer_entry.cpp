#include "platform_initializer.hpp"
#include "cpp_initializers.hpp"
#include "startup_lock.hpp"

#pragma comment(lib, "vcruntime.lib")
#pragma comment(lib, "ucrt.lib")

extern "C" void __cdecl __security_init_cookie();

namespace {

struct Observation {
    DWORD state[13];
    DWORD count;
    DWORD trace[32];
};

Observation output[5];
Observation* observation;
unsigned scenario;
unsigned allocations;
unsigned tls_calls;
unsigned registrations;
Win2WinCleanup pending[2];
unsigned pending_count;
int descriptor;
int prior_descriptor;
const void* previous_registry = &prior_descriptor;
constexpr char diagnostic_message[] = "reservation failed";

void expect(bool ok) {
    if (!ok) ExitProcess(93);
}

void append(DWORD value) {
    expect(observation->count < _countof(observation->trace));
    observation->trace[observation->count++] = value;
}

void* WINAPI reserve(void* address, SIZE_T size, DWORD type, DWORD protection) {
    expect(!address && type == MEM_RESERVE && protection == PAGE_READWRITE);
    append(static_cast<DWORD>(size));
    ++allocations;
    if (scenario == 4 || (scenario == 1 && allocations <= 3)) return nullptr;
    return reinterpret_cast<void*>(0x32000000);
}

DWORD WINAPI allocate_tls() {
    append(0xf0000001);
    ++tls_calls;
    return scenario == 2 && tls_calls == 2 ? TLS_OUT_OF_INDEXES : 100 + tls_calls;
}

void __cdecl diagnostic(const char* text) {
    expect(text == diagnostic_message);
    append(0xf0000002);
}

int __cdecl register_cleanup(void (__cdecl* cleanup)()) {
    append(0xf0000003);
    ++registrations;
    expect(cleanup == recovered_platform_cleanup);
    if (scenario == 2) return -1;
    expect(pending_count < _countof(pending));
    pending[pending_count++] = cleanup;
    return 0;
}

unsigned run_cleanup(const Win2WinPlatformState& state) {
    const auto saved = state;
    const auto count = pending_count;
    while (pending_count) pending[--pending_count]();
    expect(state.reserve_started == saved.reserve_started && state.reserve_size == saved.reserve_size
           && state.reserve_used == saved.reserve_used && state.reserve_base == saved.reserve_base
           && state.registry_current == saved.registry_current && state.registry_active == saved.registry_active
           && state.registry_descriptor == saved.registry_descriptor && state.tls_guard == saved.tls_guard);
    for (unsigned index = 0; index < _countof(state.tls); ++index)
        expect(state.tls[index] == saved.tls[index]);
    return count;
}

void test_native_resources() {
    Win2WinPlatformState native{};
    const Win2WinPlatformImports imports{VirtualAlloc, TlsAlloc, diagnostic, register_cleanup};
    recovered_initialize_platform(&native, &imports, &descriptor, diagnostic_message);
    expect(native.reserve_base && native.reserve_size >= 4096 && native.registry_current == &native.registry_descriptor);
    MEMORY_BASIC_INFORMATION memory{};
    expect(VirtualQuery(native.reserve_base, &memory, sizeof(memory)) == sizeof(memory) && memory.State == MEM_RESERVE);
    const auto token = reinterpret_cast<void*>(1);
    for (DWORD index : native.tls)
        expect(index != TLS_OUT_OF_INDEXES && TlsSetValue(index, token));
    expect(run_cleanup(native) == 2);
    expect(VirtualQuery(native.reserve_base, &memory, sizeof(memory)) == sizeof(memory) && memory.State == MEM_RESERVE);
    for (DWORD index : native.tls)
        expect(TlsGetValue(index) == token && TlsFree(index));
    expect(VirtualFree(native.reserve_base, 0, MEM_RELEASE));
}

int __cdecl register_arguments_cleanup(Win2WinCleanup cleanup) {
    expect(cleanup && pending_count == 0);
    pending[pending_count++] = cleanup;
    return 0;
}

int __cdecl get_args(int* count, char*** argv, char*** envp, int wildcard, int* startup) {
    expect(pending_count == 1 && wildcard == 0 && *startup == 17);
    *count = 3;
    *argv = nullptr;
    *envp = nullptr;
    return 0;
}

void __cdecl unexpected_fatal(unsigned) { ExitProcess(95); }
int __cdecl run_c() { return 0; }

void __cdecl run_cpp() {
    Win2WinMainArguments args{};
    args.new_mode = 17;
    const Win2WinCppInitializerImports imports{register_arguments_cleanup, get_args, unexpected_fatal};
    recovered_prepare_main_arguments(&args, &imports);
    expect(args.argc == 3 && args.status == 0 && pending_count == 1);
    test_native_resources();
}

}

extern "C" void __cdecl fixture_start() {
    __security_init_cookie();
    const Win2WinPlatformImports imports{reserve, allocate_tls, diagnostic, register_cleanup};
    for (scenario = 0; scenario < _countof(output); ++scenario) {
        Win2WinPlatformState state{};
        bool broke = false;
        allocations = tls_calls = registrations = 0;
        observation = &output[scenario];
        if (scenario == 3) {
            state.reserve_started = 1;
            state.reserve_size = 0x4000;
            state.reserve_used = 52;
            state.reserve_base = reinterpret_cast<void*>(0x33000000);
            state.registry_current = &previous_registry;
            state.registry_active = 6;
            state.registry_descriptor = &prior_descriptor;
            state.tls_guard = 1;
            state.tls[1] = 63;
        }
        __try {
            recovered_initialize_platform(&state, &imports, &descriptor, diagnostic_message);
            if (scenario == 0) recovered_initialize_platform(&state, &imports, &descriptor, diagnostic_message);
        } __except (GetExceptionCode() == EXCEPTION_BREAKPOINT ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            broke = true;
        }
        auto* fields = observation->state;
        fields[0] = state.reserve_started;
        fields[1] = static_cast<DWORD>(state.reserve_size);
        fields[2] = state.reserve_used;
        fields[3] = reinterpret_cast<DWORD>(state.reserve_base);
        fields[4] = state.registry_current == &state.registry_descriptor ? 1 : (state.registry_current ? 2 : 0);
        fields[5] = state.registry_active;
        fields[6] = state.tls_guard;
        for (unsigned index = 0; index < 4; ++index) fields[7 + index] = state.tls[index];
        fields[11] = broke;
        fields[12] = run_cleanup(state);
        expect(registrations == (scenario == 0 ? 2u : (scenario == 4 ? 0u : 1u)));
    }
    Observation native{};
    observation = &native;
    Win2WinStartupGlobals globals{};
    STARTUPINFOA startup{};
    const Win2WinInitializers runners{run_c, run_cpp, unexpected_fatal, Sleep};
    const auto status = recovered_startup_begin(&startup, &globals, &runners);
    expect(status.continue_startup && status.exit_code == 0 && globals.lock == 0 && globals.state == 2
           && pending_count == 0);
    DWORD written = 0;
    expect(WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), output, sizeof(output), &written, nullptr)
           && written == sizeof(output));
    ExitProcess(0);
}
