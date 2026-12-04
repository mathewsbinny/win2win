#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b'\"")
__declspec(dllimport) int __cdecl _setjmp3(DWORD *, int, ...);
__declspec(dllimport) __declspec(noreturn) void __cdecl longjmp(DWORD *, int);
typedef void (__cdecl *Initializer)(void);
__declspec(dllimport) void __cdecl _initterm(Initializer *,Initializer *);

static DWORD state[16], copied[16], restored[4];
static DWORD result, before_stack, after_stack, before_ip;
static int wanted;
static DWORD records[2][9];

static __declspec(noinline) __declspec(noreturn) void __cdecl jump_deeper(void) {
    unsigned i;
    for(i=0;i<16;++i)copied[i]=state[i];
    longjmp(copied,wanted);
}

static __declspec(naked) void exercise(void) {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        push dword ptr fs:[0]
        mov dword ptr fs:[0], 0ffffffffh
        mov ebp, 172
        mov ebx, 123
        mov esi, 231
        mov edi, 37
        mov before_stack, esp
        mov before_ip, offset resumed
        push 0
        push offset state
        call _setjmp3
    resumed:
        add esp, 8
        test eax,eax
        jnz done
        mov ebp, 12
        xor ebx,ebx
        xor esi,esi
        xor edi,edi
        call jump_deeper
    done:
        mov result,eax
        mov after_stack,esp
        mov restored[0],ebp
        mov restored[4],ebx
        mov restored[8],edi
        mov restored[12],esi
        pop dword ptr fs:[0]
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}

static void record(unsigned index) {
    unsigned i;
    DWORD *row=records[index];
    row[0]=result;
    row[1]=state[0]==172 && state[1]==123 && state[2]==37 && state[3]==231;
    row[2]=restored[0]==172 && restored[1]==123 && restored[2]==37 && restored[3]==231;
    row[3]=state[4]==before_stack-12;
    row[4]=after_stack==before_stack;
    row[5]=state[5]==before_ip;
    row[6]=state[6]==0xffffffffu && state[7]==0xffffffffu;
    row[7]=state[8]==0x56433230u && state[9]==0;
    row[8]=1;
    for(i=10;i<16;++i) if(state[i]!=0xabab0000u+i) row[8]=0;
}

static void __cdecl callback(void) {
    wanted=-17;
    exercise();
    record(1);
}
static Initializer table[]={callback};

void __cdecl probe(void) {
    HANDLE file;
    DWORD written;
    unsigned i;
    for(i=0;i<16;++i)state[i]=0xabab0000u+i;
    wanted=0;
    exercise();
    record(0);
    _initterm(table,table+1);
    file=CreateFileA("record.bin", GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,sizeof(records),&written,0) || written!=sizeof(records)) ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
