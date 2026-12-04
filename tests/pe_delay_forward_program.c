#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>

__declspec(dllimport) int WINAPI late_sum(int first,int second);
__declspec(dllimport) int WINAPI late_ord(int value);
typedef int (WINAPI *Add)(int,int);
typedef int (WINAPI *Multiply)(int);
static DWORD observed[15];

void probe(void) {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    if(GetFileAttributesA("fast-fail")!=INVALID_FILE_ATTRIBUTES)__fastfail(7);
    if(GetFileAttributesA("skip-delay")!=INVALID_FILE_ATTRIBUTES)ExitProcess(0);
    observed[0]=GetModuleHandleA("front.dll")==NULL;
    observed[1]=GetModuleHandleA("helper.dll")==NULL;
    observed[2]=late_sum(1,2);
    const HMODULE front=GetModuleHandleA("front.dll");
    const HMODULE helper=GetModuleHandleA("helper.dll");
    observed[3]=front!=NULL;
    observed[4]=helper!=NULL;
    if(!front || !helper)ExitProcess(1);
    observed[5]=late_ord(10);

    const Add alias=(Add)GetProcAddress(front,"_late_sum@8");
    const Add body=(Add)GetProcAddress(helper,"_late_calc@8");
    const Multiply alias_ordinal=(Multiply)GetProcAddress(front,(LPCSTR)(ULONG_PTR)12);
    const Multiply body_ordinal=(Multiply)GetProcAddress(helper,(LPCSTR)(ULONG_PTR)19);
    int *data=(int *)GetProcAddress(front,"late_data");
    int *original=(int *)GetProcAddress(helper,"late_value");
    if(!alias || !body || !alias_ordinal || !body_ordinal || !data || !original)ExitProcess(2);
    observed[6]=alias==body;
    observed[7]=alias_ordinal==body_ordinal;
    observed[8]=data==original;
    observed[9]=*data;
    *data=25;
    observed[10]=late_sum(5,7);
    observed[11]=late_ord(11);
    observed[12]=alias(8,9);
    observed[13]=alias_ordinal(12);
    observed[14]=front!=helper;

    DWORD written;
    const HANDLE out=CreateFileA("forward.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(out==INVALID_HANDLE_VALUE || !WriteFile(out,observed,sizeof(observed),&written,NULL) ||
       written!=sizeof(observed) || !CloseHandle(out))ExitProcess(3);
    ExitProcess(0);
}
