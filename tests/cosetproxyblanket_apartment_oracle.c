#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>

static HANDLE ready, done;
static IStream custom;
static IStream *backing, *custom_payload, *native_payload;
static ULONG references=1;
static DWORD owner_thread, observed_thread;
static HRESULT worker_status, native_marshal;
static DWORD records[32], used;

static BOOL equal(REFIID a, REFIID b) {
    const unsigned char *x=(const unsigned char*)a,*y=(const unsigned char*)b;
    unsigned i;
    for(i=0;i<sizeof(IID);++i)if(x[i]!=y[i])return FALSE;
    return TRUE;
}
static ULONG STDMETHODCALLTYPE refs_add(IStream *self) {
    (void)self;
    return ++references;
}
static ULONG STDMETHODCALLTYPE refs_release(IStream *self) {
    (void)self;
    return --references;
}
static HRESULT STDMETHODCALLTYPE query(IStream *self,REFIID iid,void **result) {
    *result=NULL;
    if(!equal(iid,&IID_IUnknown) && !equal(iid,&IID_IStream) && !equal(iid,&IID_ISequentialStream))
        return E_NOINTERFACE;
    *result=self;
    ++references;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE write_data(IStream *self,const void *buffer,ULONG size,ULONG *written) {
    (void)self;
    observed_thread=GetCurrentThreadId();
    return IStream_Write(backing,buffer,size,written);
}
static IStreamVtbl stream_vtable={query,refs_add,refs_release,NULL,write_data};

static DWORD WINAPI server(void *unused) {
    DWORD index;
    (void)unused;
    worker_status=CoInitializeEx(NULL,COINIT_APARTMENTTHREADED);
    if(FAILED(worker_status)) {
        SetEvent(ready);
        return 40;
    }
    owner_thread=GetCurrentThreadId();
    custom.lpVtbl=&stream_vtable;
    worker_status=CreateStreamOnHGlobal(NULL,TRUE,&backing);
    if(SUCCEEDED(worker_status)) {
        worker_status=CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)&custom,&custom_payload);
        native_marshal=CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)backing,&native_payload);
    }
    SetEvent(ready);
    if(SUCCEEDED(worker_status))
        CoWaitForMultipleHandles(COWAIT_DISPATCH_CALLS|COWAIT_DISPATCH_WINDOW_MESSAGES,12000,1,&done,&index);
    if(backing)IStream_Release(backing);
    CoUninitialize();
    return 0;
}

static void exercise(IStream* proxy, IStream* original) {
    HRESULT hr;
    IClientSecurity *security=NULL;
    records[used++]=proxy!=original;
    hr=IStream_QueryInterface(proxy,&IID_IClientSecurity,(void**)&security);
    records[used++]=hr;
    if(security)IClientSecurity_Release(security);
    records[used++]=CoSetProxyBlanket((IUnknown*)proxy,RPC_C_AUTHN_NONE,RPC_C_AUTHZ_NONE,NULL,
                                    RPC_C_AUTHN_LEVEL_NONE,RPC_C_IMP_LEVEL_IDENTIFY,NULL,EOAC_NONE);
    records[used++]=CoSetProxyBlanket((IUnknown*)proxy,RPC_C_AUTHN_DEFAULT,RPC_C_AUTHZ_DEFAULT,
                                    COLE_DEFAULT_PRINCIPAL,RPC_C_AUTHN_LEVEL_DEFAULT,
                                    RPC_C_IMP_LEVEL_DEFAULT,NULL,EOAC_NONE);
    records[used++]=CoSetProxyBlanket((IUnknown*)proxy,RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,
                                    COLE_DEFAULT_PRINCIPAL,RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                                    RPC_C_IMP_LEVEL_IDENTIFY,NULL,EOAC_NONE);
}

void __cdecl probe(void) {
    HANDLE thread,outfile;
    IStream* custom_proxy=NULL;
    IStream* native_proxy=NULL;
    DWORD value=0x1234abcd,written=0;
    if(FAILED(CoInitializeEx(NULL,COINIT_MULTITHREADED)))ExitProcess(41);
    ready=CreateEventA(NULL,TRUE,FALSE,NULL);
    done=CreateEventA(NULL,TRUE,FALSE,NULL);
    thread=CreateThread(NULL,0,server,NULL,0,NULL);
    if(!ready || !done || !thread)ExitProcess(42);
    if(WaitForSingleObject(ready,6000)!=WAIT_OBJECT_0)ExitProcess(43);
    records[used++]=worker_status;
    records[used++]=native_marshal;
    if(SUCCEEDED(worker_status)) {
        records[used++]=CoGetInterfaceAndReleaseStream(custom_payload,&IID_IStream,(void**)&custom_proxy);
        if(custom_proxy) {
            exercise(custom_proxy,&custom);
            records[used++]=IStream_Write(custom_proxy,&value,sizeof(value),&written);
            records[used++]=written;
            records[used++]=observed_thread==owner_thread;
            IStream_Release(custom_proxy);
        }
    }
    if(SUCCEEDED(native_marshal) && native_payload) {
        records[used++]=CoGetInterfaceAndReleaseStream(native_payload,&IID_IStream,(void**)&native_proxy);
        if(native_proxy) {
            exercise(native_proxy,backing);
            IStream_Release(native_proxy);
        }
    }
    SetEvent(done);
    if(WaitForSingleObject(thread,6000)!=WAIT_OBJECT_0)ExitProcess(44);
    CloseHandle(thread);
    CloseHandle(ready);
    CloseHandle(done);
    CoUninitialize();

    outfile=CreateFileA("apartment.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(outfile==INVALID_HANDLE_VALUE || !WriteFile(outfile,records,used*sizeof(DWORD),&written,NULL))
        ExitProcess(45);
    CloseHandle(outfile);
    ExitProcess(0);
}
