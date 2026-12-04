#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

__declspec(dllimport) extern char *_acmdln;
__declspec(dllimport) extern double _HUGE;
__declspec(dllimport) int __cdecl _getpid(void);
__declspec(dllimport) int __cdecl __getmainargs(int *, char ***, char ***, int, int *);
static char changed[] = "fixture.exe changed";
static DWORD records[12];

static int equal(const char *a, const char *b) {
    if (!a || !b)
        return a == b;
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

void __cdecl probe(void) {
    const char * const original = _acmdln;
    const char * const system = GetCommandLineA();
    const unsigned char * const huge = (const unsigned char *)&_HUGE;
    int argc = 0, mode = 0;
    char **argv = 0, **env = 0;
    DWORD written;
    HANDLE file;
    records[0] = original != 0;
    records[1] = equal(original, system);
    records[2] = original == system;
    records[3] = _getpid() == (int)GetCurrentProcessId();
    records[4] = huge[0] | (huge[1] << 8) | (huge[2] << 16) | ((DWORD)huge[3] << 24);
    records[5] = huge[4] | (huge[5] << 8) | (huge[6] << 16) | ((DWORD)huge[7] << 24);
    _acmdln = changed;
    records[6] = GetCommandLineA() == system;
    records[7] = __getmainargs(&argc, &argv, &env, 0, &mode) == 0
        && argc == 2 && equal(argv[1], "changed");
    records[8] = _acmdln == changed;
    _acmdln = (char *)original;
    const char * const *before_argv = (const char * const *)argv;
    records[9] = __getmainargs(&argc, &argv, &env, 0, &mode) == 0
        && argc == 2 && equal(argv[1], "changed");
    records[10] = (const char * const *)argv == before_argv;
    records[11] = equal(before_argv[1], "changed");
    file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, records, sizeof(records), &written, 0)
        || written != sizeof(records))
        ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
