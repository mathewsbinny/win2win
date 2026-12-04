#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>

static IStream *backing;
static IStream proxy;
static IClientSecurity security;
static ULONG refs=1, queries, sets, releases, writes;
static HRESULT query_result=S_OK, blanket_result=S_OK;
static ULONG last_authn, last_authz, last_authn_level, last_imp_level, last_capabilities;
static OLECHAR *last_principal;
static RPC_AUTH_IDENTITY_HANDLE last_auth_info;
static IUnknown *last_proxy;
static DWORD records[22], count;

static BOOL equal(REFIID a, REFIID b) {
    unsigned i;
    const unsigned char *x=(const unsigned char*)a,*y=(const unsigned char*)b;
    for(i=0;i<sizeof(IID);++i)if(x[i]!=y[i])return FALSE;
    return TRUE;
}

__declspec(dllexport) ULONG STDMETHODCALLTYPE stream_add(IStream *self) {
    (void)self;
    return ++refs;
}
__declspec(dllexport) ULONG STDMETHODCALLTYPE stream_release(IStream *self) {
    (void)self;
    return --refs;
}
__declspec(dllexport) HRESULT STDMETHODCALLTYPE stream_query(IStream *self, REFIID iid, void **result) {
    (void)self;
    *result=NULL;
    if(equal(iid,&IID_IClientSecurity)) {
        ++queries;
        if(FAILED(query_result))return query_result;
        *result=&security;
    } else if(equal(iid,&IID_IUnknown) || equal(iid,&IID_IStream)) {
        *result=&proxy;
    } else return E_NOINTERFACE;
    ++refs;
    return query_result;
}
__declspec(dllexport) HRESULT STDMETHODCALLTYPE stream_write(IStream *self,const void *buffer,ULONG size,ULONG *written) {
    (void)self;
    ++writes;
    if(!sets)return E_ACCESSDENIED;
    return IStream_Write(backing,buffer,size,written);
}
__declspec(dllexport) HRESULT STDMETHODCALLTYPE security_query(IClientSecurity *self,REFIID iid,void **result) {
    (void)self;
    return stream_query(&proxy,iid,result);
}
__declspec(dllexport) ULONG STDMETHODCALLTYPE security_add(IClientSecurity *self) {
    (void)self;
    return ++refs;
}
__declspec(dllexport) ULONG STDMETHODCALLTYPE security_release(IClientSecurity *self) {
    (void)self;
    ++releases;
    return --refs;
}
__declspec(dllexport) HRESULT STDMETHODCALLTYPE security_set(IClientSecurity *self,IUnknown *target,
    DWORD authn,DWORD authz,OLECHAR *principal,DWORD authn_level,DWORD imp_level,
    void *auth_info,DWORD capabilities) {
    if(self!=&security)return E_POINTER;
    ++sets;
    last_proxy=target;
    last_authn=authn;
    last_authz=authz;
    last_principal=principal;
    last_authn_level=authn_level;
    last_imp_level=imp_level;
    last_auth_info=auth_info;
    last_capabilities=capabilities;
    return blanket_result;
}

static IStreamVtbl stream_vtable={stream_query,stream_add,stream_release,NULL,stream_write};
static IClientSecurityVtbl security_vtable={security_query,security_add,security_release,NULL,security_set,NULL};

static HRESULT blanket(IUnknown* input) {
    return CoSetProxyBlanket(input,RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,COLE_DEFAULT_PRINCIPAL,
                             RPC_C_AUTHN_LEVEL_PKT_PRIVACY,RPC_C_IMP_LEVEL_IDENTIFY,NULL,EOAC_NONE);
}

void __cdecl probe(void) {
    HANDLE output;
    DWORD written,value=0x1234abcd,read=0;
    LARGE_INTEGER at;
    at.QuadPart=0;
    proxy.lpVtbl=&stream_vtable;
    security.lpVtbl=&security_vtable;
    if(FAILED(CoInitializeEx(NULL,COINIT_APARTMENTTHREADED)))ExitProcess(40);
    if(FAILED(CreateStreamOnHGlobal(NULL,TRUE,&backing)))ExitProcess(41);

    records[count++]=blanket(NULL);
    records[count++]=blanket((IUnknown*)backing);
    records[count++]=blanket((IUnknown*)&proxy);
    records[count++]=queries;
    records[count++]=sets;
    records[count++]=releases;
    records[count++]=refs;
    records[count++]=last_proxy==(IUnknown*)&proxy && last_principal==COLE_DEFAULT_PRINCIPAL && !last_auth_info;
    records[count++]=last_authn;
    records[count++]=last_authz;
    records[count++]=last_authn_level;
    records[count++]=last_imp_level;
    records[count++]=last_capabilities;
    records[count++]=IStream_Write(&proxy,&value,sizeof(value),&written);
    records[count++]=writes;
    if(FAILED(IStream_Seek(backing,at,STREAM_SEEK_SET,NULL)))ExitProcess(42);
    if(FAILED(IStream_Read(backing,&read,sizeof(read),&written)) || written!=sizeof(read))ExitProcess(43);
    records[count++]=read;
    blanket_result=E_ACCESSDENIED;
    records[count++]=blanket((IUnknown*)&proxy);
    query_result=E_ABORT;
    records[count++]=blanket((IUnknown*)&proxy);
    records[count++]=queries;
    records[count++]=sets;
    records[count++]=releases;
    records[count++]=refs;
    IStream_Release(backing);
    CoUninitialize();
    if(count!=sizeof(records)/sizeof(records[0]))ExitProcess(44);
    output=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(output==INVALID_HANDLE_VALUE || !WriteFile(output,records,sizeof(records),&written,NULL))
        ExitProcess(45);
    CloseHandle(output);
    ExitProcess(0);
}
