
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>

#define VERIFY(condition, code) do { if (!(condition)) ExitProcess(code); } while (0)

static DWORD WINAPI apartment_worker(void *unused) {
    (void)unused;
    VERIFY(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, 20);
    VERIFY(CoInitialize(NULL) == RPC_E_CHANGED_MODE, 21);
    CoUninitialize();
    VERIFY(CoInitialize(NULL) == S_OK, 22);
    CoUninitialize();
    return 0;
}

void __stdcall probe(void) {
    VERIFY(sizeof(VARIANT)==16, 10);
    VERIFY(CoInitializeEx((void*)1,COINIT_MULTITHREADED)==E_INVALIDARG, 11);
    VERIFY(CoInitializeEx(NULL,0x10)==E_INVALIDARG, 12);
    VERIFY(CoInitialize(NULL)==S_OK, 13);
    VERIFY(CoInitializeEx(NULL,COINIT_APARTMENTTHREADED|COINIT_DISABLE_OLE1DDE)==S_FALSE, 14);
    VERIFY(CoInitializeEx(NULL,COINIT_MULTITHREADED)==RPC_E_CHANGED_MODE, 15);
    CoUninitialize();
    const HANDLE thread=CreateThread(NULL,0,apartment_worker,NULL,0,NULL);
    VERIFY(thread && WaitForSingleObject(thread,INFINITE)==WAIT_OBJECT_0 && CloseHandle(thread), 16);
    VERIFY(CoInitializeEx(NULL,COINIT_MULTITHREADED)==RPC_E_CHANGED_MODE, 17);
    CoUninitialize();
    VERIFY(CoInitializeEx(NULL,COINIT_MULTITHREADED)==S_OK, 18);
    CoUninitialize();

    VERIFY(SysAllocString(NULL)==NULL, 30);
    SysFreeString(NULL);
    BSTR empty=SysAllocString(L"");
    VERIFY(empty && ((const DWORD *)empty)[-1]==0 && empty[0]==0, 31);
    SysFreeString(empty);
    const WCHAR text[]={0x0041,0x00e9,0x6c34,0xd83d,0xde00,0};
    BSTR first=SysAllocString(text), second=SysAllocString(text);
    VERIFY(first && second && first!=second && ((const DWORD *)first)[-1]==10, 32);
    for(unsigned i=0;i<6;++i) VERIFY(first[i]==text[i] && second[i]==text[i], 33);
    first[0]='Z';
    VERIFY(second[0]=='A', 34);

    struct TaggedVariant {DWORD before; VARIANT value; DWORD after;};
    struct TaggedVariant box;
    DWORD *raw=(DWORD*)&box.value;
    box.before=0x13579bdf;
    box.after=0x2468ace0;
    for(unsigned i=0;i<4;++i)raw[i]=0xdeadbeefu;
    VariantInit(&box.value);
    VERIFY(box.before==0x13579bdf && box.after==0x2468ace0, 35);
    for(unsigned i=0;i<4;++i)VERIFY(raw[i]==0, 36);
    box.value.vt=VT_I4;
    box.value.wReserved1=0x1234;
    box.value.lVal=0x2468ace;
    VERIFY(VariantClear(&box.value)==S_OK && box.value.vt==VT_EMPTY &&
           box.value.wReserved1==0x1234 && raw[2]==0x2468ace, 37);
    box.value.vt=0x0fff;
    VERIFY(VariantClear(&box.value)==DISP_E_BADVARTYPE &&
           box.value.vt==0x0fff && raw[2]==0x2468ace, 38);

    box.value.vt=VT_BYREF|VT_BSTR;
    box.value.pbstrVal=&first;
    VERIFY(VariantClear(&box.value)==S_OK && box.value.vt==VT_EMPTY &&
           first[0]=='Z' && first[1]==0x00e9, 39);
    SysFreeString(first);
    box.value.vt=VT_BSTR;
    box.value.bstrVal=second;
    VERIFY(VariantClear(&box.value)==S_OK && box.value.vt==VT_EMPTY, 40);
    box.value.vt=VT_ARRAY|VT_UI1;
    box.value.parray=NULL;
    VERIFY(VariantClear(&box.value)==S_OK && box.value.vt==VT_EMPTY, 41);
    box.value.vt=VT_UNKNOWN;
    box.value.punkVal=NULL;
    VERIFY(VariantClear(&box.value)==S_OK && box.value.vt==VT_EMPTY, 42);
    VERIFY(box.before==0x13579bdf && box.after==0x2468ace0, 43);
    ExitProcess(0);
}
