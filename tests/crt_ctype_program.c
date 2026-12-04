
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#undef _pctype
#undef __mb_cur_max

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")

__declspec(dllimport) extern const unsigned short *_pctype;
__declspec(dllimport) extern int __mb_cur_max;
int __cdecl _isctype(int, int);
int __cdecl _ismbblead(unsigned);

static int output[1 + 257 + 3 * 257];
static unsigned index;

static void classify(int value) {
    output[index++] = _isctype(value, 0xffff);
    output[index++] = _isctype(value, 0x0103);
    output[index++] = _ismbblead((unsigned)value);
}

void probe(void) {
    output[index++] = __mb_cur_max;
    for (int i = -1; i <= 255; ++i) output[index++] = _pctype[i];
    for (int i = -1; i <= 255; ++i) classify(i);

    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD written;
    if (index != ARRAYSIZE(output) || file == INVALID_HANDLE_VALUE ||
        !WriteFile(file, output, sizeof(output), &written, NULL) ||
        written != sizeof(output) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
