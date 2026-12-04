#define WIN32_LEAN_AND_MEAN
#include <windows.h>

__declspec(dllimport) void WINAPI InitCommonControls(void);

void probe(void) {
    InitCommonControls();
    InitCommonControls();
    ExitProcess(0);
}
