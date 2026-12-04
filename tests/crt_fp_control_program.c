#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <float.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")

static DWORD records[44][4];
static unsigned row;
static DWORD environment[7] = {0x037f, 0, 0xffff, 0, 0, 0, 0};

static __declspec(noinline) void setup(DWORD cw, DWORD sw, DWORD mx) {
    environment[0] = cw;
    environment[1] = sw;
    __asm fnclex
    __asm fldenv environment
    __asm ldmxcsr mx
}

static __declspec(noinline) void record(DWORD result) {
    WORD cw, sw;
    DWORD mx;
    __asm fnstcw cw
    __asm fnstsw sw
    __asm stmxcsr mx
    records[row][0] = result;
    records[row][1] = cw;
    records[row][2] = sw;
    records[row++][3] = mx;
}

void __cdecl probe(void) {
    HANDLE file;
    DWORD written;
    setup(0x037f, 0, 0x1f80);
    record(_control87(0,0));
    record(_control87(_RC_DOWN,_MCW_RC));
    record(_control87(_RC_UP,_MCW_RC));
    record(_control87(_RC_CHOP,_MCW_RC));
    record(_control87(_RC_NEAR,_MCW_RC));
    record(_control87(_PC_24,_MCW_PC));
    record(_control87(_PC_53,_MCW_PC));
    record(_control87(_PC_64,_MCW_PC));
    record(_control87(_MCW_PC,_MCW_PC));
    record(_control87(_IC_AFFINE,_MCW_IC));
    record(_control87(_IC_PROJECTIVE,_MCW_IC));
    record(_control87(0,_EM_DENORMAL));
    record(_control87(_EM_DENORMAL,_EM_DENORMAL));
    record(_control87(0,_MCW_EM));
    record(_control87(_MCW_EM,_MCW_EM));
    record(_control87(_DN_FLUSH,_MCW_DN));
    record(_control87(_DN_FLUSH_OPERANDS_SAVE_RESULTS,_MCW_DN));
    record(_control87(_DN_SAVE_OPERANDS_FLUSH_RESULTS,_MCW_DN));
    record(_control87(_DN_SAVE,_MCW_DN));
    record(_control87(0xffffffff,0x80000000));
    setup(0x077f, 0, 0x5f80);
    record(_control87(0,0));
    setup(0x037d, 0, 0x1f00);
    record(_control87(0,0));
    record(_control87(_EM_INVALID,_EM_INVALID));
    setup(0x037f, 0x4f, 0x1fb0);
    record(_control87(_RC_DOWN,_MCW_RC));
    record(_clearfp());
    record(_clearfp());
    setup(0x037f, 0x4700, 0x1f82);
    record(_clearfp());
    setup(0x037f, 0x4041, 0x1f80);
    record(_clearfp());
    setup(0x037f, 0x0002, 0x1f80);
    record(_clearfp());
    setup(0x037f, 0x0040, 0x1f80);
    record(_clearfp());
    setup(0x037f, 0, 0x9fc0);
    record(_control87(0,0));
    setup(0x037f, 0, 0x1f80);
    record(_control87(0x10000,0x10000));
    record(_control87(0x20000,0x20000));
    record(_control87(0,0x10000));
    setup(0x037f, 0x20, 0x1fbf);
    record(_control87(0,0));
    setup(0x037f, 0x20, 0x1fbf);
    record(_control87(_RC_NEAR,_MCW_RC));
    setup(0x037f, 0x20, 0x1fbf);
    record(_control87(_PC_24,_MCW_PC));
    setup(0x037f, 0x20, 0x1fbf);
    record(_control87(0,_EM_OVERFLOW));
    setup(0x037f, 0x20, 0x1fbf);
    record(_control87(_DN_FLUSH,_MCW_DN));
    setup(0x037f, 0x20, 0x1fbf);
    record(_control87(0x80000000,0x80000000));
    setup(0x017f, 0, 0x1f80);
    record(_control87(0,0));
    record(_control87(_RC_UP,_MCW_RC));
    setup(0x0377, 0x0008, 0x1f80);
    record(_clearfp());
    setup(0x077f, 0, 0x5f80);
    record(_control87(_RC_NEAR,_MCW_RC));
    file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, records, sizeof(records), &written, 0)
        || written != sizeof(records)) ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
