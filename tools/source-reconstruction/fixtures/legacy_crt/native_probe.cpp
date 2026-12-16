#include <windows.h>
#include <cerrno>
#include <cstdio>
#include <cwchar>
#include <cstring>

using Seed = void (__cdecl*)(unsigned);
using Random = int (__cdecl*)();
using ErrnoAddress = int* (__cdecl*)();
using Allocate = void* (__cdecl*)(size_t);
using Release = void (__cdecl*)(void*);

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) return 2;
    ACTCTXW spec{};
    spec.cbSize = sizeof(spec);
    spec.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
    spec.lpSource = argv[1];
    spec.lpResourceName = MAKEINTRESOURCEW(1);
    HANDLE context = CreateActCtxW(&spec);
    if (context == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "CreateActCtxW error %lu\n", GetLastError());
        return 3;
    }
    ULONG_PTR cookie{};
    if (!ActivateActCtx(context, &cookie)) return 4;
    HMODULE module = LoadLibraryW(L"msvcr80.dll");
    if (!module) {
        std::fprintf(stderr, "LoadLibraryW error %lu\n", GetLastError());
        return 5;
    }
    wchar_t module_path[MAX_PATH]{};
    const auto path_size = GetModuleFileNameW(module, module_path, MAX_PATH);
    if (!path_size || path_size == MAX_PATH) return 6;
    const auto seed = reinterpret_cast<Seed>(GetProcAddress(module,"srand"));
    const auto next = reinterpret_cast<Random>(GetProcAddress(module,"rand"));
    const auto legacy_errno = reinterpret_cast<ErrnoAddress>(GetProcAddress(module,"_errno"));
    const auto allocate = reinterpret_cast<Allocate>(GetProcAddress(module,"malloc"));
    const auto release = reinterpret_cast<Release>(GetProcAddress(module,"free"));
    if (!seed || !next || !legacy_errno || !allocate || !release) return 7;
    int* legacy_thread_errno = legacy_errno();
    const int previous_legacy_errno = *legacy_thread_errno;
    errno = EDOM;
    *legacy_thread_errno = ERANGE;
    if (errno != EDOM) return 8;
    errno = EILSEQ;
    if (*legacy_thread_errno != ERANGE) return 8;
    *legacy_thread_errno = previous_legacy_errno;

    auto* memory = static_cast<unsigned char*>(allocate(32));
    if (!memory) return 9;
    std::memset(memory, 0xa5, 32);
    unsigned char result[32]{};
    std::memcpy(result, memory, sizeof(result));
    release(memory);
    for (auto value : result)
        if (value != 0xa5) return 9;

    std::printf("%ls\n", module_path);
    for (int index = 2; index < argc; ++index) {
        wchar_t* end{};
        const unsigned input = std::wcstoul(argv[index], &end, 16);
        if (end == argv[index] || *end) return 10;
        unsigned before, seeded, returned;
        int draw;
        __asm {
            mov before, esp
            push input
            call seed
            add esp, 4
            mov seeded, esp
            call next
            mov draw, eax
            mov returned, esp
        }
        if (before != seeded || seeded != returned) return 11;
        std::printf("%08x %d\n", input, draw);
    }

    FreeLibrary(module);
    DeactivateActCtx(0, cookie);
    ReleaseActCtx(context);
}
