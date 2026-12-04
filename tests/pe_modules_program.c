#define WIN32_LEAN_AND_MEAN
#include <windows.h>

__declspec(dllimport) int WINAPI fixture_add(int first,int second);
__declspec(dllimport) int WINAPI fixture_ordinal(int value);
__declspec(dllimport) extern int fixture_bias;
__declspec(dllimport) int WINAPI fixture_dormant(int value);
__declspec(dllimport) void WINAPI fixture_terminate(void);
// Without dllimport, MSVC emits a direct CALL to the linker's JMP [IAT] stub.
int WINAPI fixture_tail_alias(int first,int second);
typedef int (WINAPI *Named)(int,int);
typedef int (WINAPI *Ordinal)(int);
static DWORD results[18];

void probe(void) {
    const HMODULE module=GetModuleHandleA("helper.dll");
    if(!module)ExitProcess(1);
    const Named named=(Named)GetProcAddress(module,"_fixture_add@8");
    const Ordinal ordinal=(Ordinal)GetProcAddress(module,(LPCSTR)(ULONG_PTR)12);
    int *data=(int *)GetProcAddress(module,"fixture_bias");
    if(!named || !ordinal || !data)ExitProcess(2);
    results[0]=fixture_add(3,4);
    results[1]=fixture_ordinal(5);
    results[2]=named(7,8);
    results[3]=ordinal(9);
    results[4]=fixture_bias;
    results[5]=*data;
    results[6]=data==&fixture_bias;
    HMODULE by_address=NULL;
    results[7]=GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                 GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCSTR)named,&by_address);
    results[8]=by_address==module;
    MEMORY_BASIC_INFORMATION region;
    results[9]=VirtualQuery((LPCVOID)named,&region,sizeof(region));
    results[10]=region.Type;
    results[11]=region.AllocationBase==module;
    results[12]=(DWORD)(ULONG_PTR)module!=0x400000;
    const BYTE *headers=(const BYTE *)module;
    const IMAGE_DOS_HEADER *dos=(const IMAGE_DOS_HEADER *)headers;
    const IMAGE_NT_HEADERS32 *nt=(const IMAGE_NT_HEADERS32 *)(headers+dos->e_lfanew);
    results[13]=nt->OptionalHeader.ImageBase==(DWORD)(ULONG_PTR)module;
    *data=30;
    results[14]=fixture_tail_alias(11,13);
    if(!GetCurrentProcessId())results[14]=fixture_dormant(0);

    static char path[MAX_PATH];
    static const char suffix[]="helper.dll";
    const DWORD length=GetModuleFileNameA(module,path,MAX_PATH);
    DWORD matches=length>=sizeof(suffix)-1 && length<MAX_PATH;
    if(matches)for(DWORD i=0;i<sizeof(suffix);++i)
        if(path[length-(sizeof(suffix)-1)+i]!=suffix[i])matches=0;
    results[15]=matches;
    char short_path[5];
    const DWORD truncated=GetModuleFileNameA(module,short_path,sizeof(short_path));
    results[16]=truncated==sizeof(short_path) && short_path[sizeof(short_path)-1]==0;
    results[17]=GetLastError();

    DWORD written;
    const HANDLE out=CreateFileA("records.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(out==INVALID_HANDLE_VALUE || !WriteFile(out,results,sizeof(results),&written,NULL) ||
       written!=sizeof(results) || !CloseHandle(out))ExitProcess(3);
    fixture_terminate();
    ExitProcess(4);
}
