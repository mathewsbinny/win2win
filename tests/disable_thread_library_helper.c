#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static DWORD state[5];
#ifdef OPT_OUT
#define REPORT_NAME "alpha-detach.bin"
#define READ_STATE alpha_state
#else
#define REPORT_NAME "bravo-detach.bin"
#define READ_STATE bravo_state
#endif

BOOL WINAPI fixture_entry(HMODULE module,DWORD reason,LPVOID reserved) {
    (void)reserved;
    if(reason==DLL_PROCESS_ATTACH) {
        ++state[0];
#ifdef OPT_OUT
        state[3]=DisableThreadLibraryCalls(module)!=FALSE;
#endif
    } else if(reason==DLL_THREAD_ATTACH) {
        ++state[1];
    } else if(reason==DLL_THREAD_DETACH) {
        ++state[2];
    } else if(reason==DLL_PROCESS_DETACH) {
        ++state[4];
        const HANDLE file=CreateFileA(REPORT_NAME,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
        if(file!=INVALID_HANDLE_VALUE) {
            DWORD written;
            WriteFile(file,state,sizeof(state),&written,NULL);
            CloseHandle(file);
        }
    }
    return TRUE;
}

DWORD WINAPI READ_STATE(DWORD index) {
    return index<5?state[index]:0xffffffff;
}
