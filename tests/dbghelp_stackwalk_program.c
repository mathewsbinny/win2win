#include <windows.h>
#include <dbghelp.h>
#include <stddef.h>

static STACKFRAME64 frame;
static CONTEXT context;
static DWORD record[64], used;
static BOOL translated_cases;

static void expect(int ok,DWORD step) {
    if(!ok)ExitProcess(step);
}

static void push(DWORD value) {
    record[used++]=value;
}

static void clear_frame(void) {
    volatile unsigned char *bytes=(volatile unsigned char*)&frame;
    DWORD offset;
    for(offset=0;offset<sizeof(frame);++offset)bytes[offset]=0;
}

__declspec(noinline) static DWORD inner(DWORD a,DWORD b,DWORD c,DWORD d) {
    HANDLE self=GetCurrentProcess(), thread=GetCurrentThread();
    DWORD pc,captured_sp,captured_bp,manual_frame[6], pass;
    __asm {
        lea eax, seed
        mov pc,eax
        mov captured_sp,esp
        mov captured_bp,ebp
    seed:
    }
    expect(sizeof(STACKFRAME64)==0x108 && sizeof(CONTEXT)==0x2cc &&
           offsetof(STACKFRAME64,AddrReturn)==0x10 && offsetof(CONTEXT,Esp)==0xc4,10);
    for(pass=0;pass<2;++pass) {
        DWORD expected_pc=pc,expected_bp=captured_bp,expected_sp=captured_sp;
        DWORD index;
        clear_frame();
        frame.AddrPC.Offset=pc;frame.AddrPC.Mode=AddrModeFlat;
        frame.AddrFrame.Offset=captured_bp;frame.AddrFrame.Mode=AddrModeFlat;
        frame.AddrStack.Offset=captured_sp;frame.AddrStack.Mode=AddrModeFlat;
        context.ContextFlags=CONTEXT_CONTROL;
        context.Eip=pc;context.Ebp=captured_bp;context.Esp=captured_sp;
        for(index=0;index<3;++index) {
            const DWORD *previous=(const DWORD*)(ULONG_PTR)expected_bp;
            const DWORD return_address=previous[1];
            SetLastError(0x1234);
            expect(StackWalk64(IMAGE_FILE_MACHINE_I386,self,thread,&frame,pass?&context:0,0,0,0,0),11+index);
            push(GetLastError());
            push(frame.AddrPC.Offset==expected_pc);
            push(frame.AddrReturn.Offset==return_address);
            push(frame.AddrFrame.Offset==expected_bp);
            push(frame.AddrStack.Offset==expected_sp);
            push(frame.Virtual && !frame.Far && !frame.FuncTableEntry);
            if(!index) {
                push(frame.Params[0]==a && frame.Params[1]==(DWORD64)(LONG64)(LONG)b &&
                     frame.Params[2]==(DWORD64)(LONG64)(LONG)c && frame.Params[3]==d);
            }
            if(pass)push(context.Eip==expected_pc && context.Ebp==expected_bp && context.Esp==expected_sp);
            expected_pc=return_address;
            expected_sp=expected_bp+8;
            expected_bp=previous[0];
        }
    }

    if(translated_cases) {
        ULONG_PTR state=(ULONG_PTR)manual_frame;
        manual_frame[0]=(DWORD)state;
        manual_frame[1]=pc;
        frame.AddrPC.Offset=pc;
        frame.AddrFrame.Offset=state;
        frame.AddrStack.Offset=state;
        frame.Virtual=TRUE;
        expect(!StackWalk64(IMAGE_FILE_MACHINE_I386,self,thread,&frame,0,0,0,0,0) &&
               GetLastError()==ERROR_INVALID_ADDRESS && frame.AddrFrame.Offset==state,20);
        expect(!StackWalk64(IMAGE_FILE_MACHINE_I386,self,self,&frame,0,0,0,0,0) &&
               GetLastError()==ERROR_INVALID_HANDLE,21);
        expect(!StackWalk64(IMAGE_FILE_MACHINE_AMD64,self,thread,&frame,0,0,0,0,0) &&
               GetLastError()==ERROR_NOT_SUPPORTED,22);
        expect(!StackWalk64(IMAGE_FILE_MACHINE_I386,self,thread,&frame,0,0,(void*)1,0,0) &&
               GetLastError()==ERROR_NOT_SUPPORTED,23);
    }
    return a+b+c+d;
}

__declspec(noinline) static DWORD middle(DWORD a) {
    volatile DWORD sum=inner(a,0x80000002u,0xfffffff3u,0x371);
    return sum+1;
}

__declspec(noinline) static DWORD outer(DWORD a) {
    volatile DWORD sum=middle(a);
    return sum+1;
}

void WINAPI probe(void) {
    HANDLE file;
    DWORD bytes;
    file=CreateFileA("scope.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    translated_cases=file!=INVALID_HANDLE_VALUE;
    if(translated_cases)CloseHandle(file);
    expect(outer(0x12345678)==0x923459e0u,24);
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(file!=INVALID_HANDLE_VALUE,25);
    expect(WriteFile(file,record,used*sizeof(DWORD),&bytes,0),26);
    CloseHandle(file);
    ExitProcess(0);
}
