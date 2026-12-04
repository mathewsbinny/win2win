#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>

static HANDLE ready, done;
static HGLOBAL owned;
static IStream *packet_a, *packet_b;
static HRESULT source_result;
static DWORD values[64], used;

static DWORD WINAPI owner(void *unused) {
    IStream *stream=NULL;
    DWORD count,index,initial=0x11223344;
    LARGE_INTEGER seek;
    (void)unused;
    source_result=CoInitializeEx(NULL,COINIT_APARTMENTTHREADED);
    if(FAILED(source_result)) {
        SetEvent(ready);
        return 70;
    }
    owned=GlobalAlloc(GMEM_MOVEABLE,4);
    source_result=owned?CreateStreamOnHGlobal(owned,TRUE,&stream):E_OUTOFMEMORY;
    if(SUCCEEDED(source_result))source_result=IStream_Write(stream,&initial,4,&count);
    seek.QuadPart=0;
    if(SUCCEEDED(source_result))source_result=IStream_Seek(stream,seek,STREAM_SEEK_SET,NULL);
    if(SUCCEEDED(source_result))source_result=
        CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)stream,&packet_a);
    if(SUCCEEDED(source_result))source_result=
        CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)stream,&packet_b);
    if(stream)IStream_Release(stream);
    SetEvent(ready);
    if(SUCCEEDED(source_result))
        source_result=CoWaitForMultipleHandles(COWAIT_DISPATCH_CALLS,800,1,&done,&index);
    CoUninitialize();
    return 0;
}


static IStream* reverse_payload;
static HRESULT reverse_unmarshal,reverse_blanket,reverse_write;
static DWORD reverse_count;
static const DWORD reverse_value=0x99887766;

static DWORD WINAPI reverse_client(void *unused) {
    IStream* proxy=NULL;
    (void)unused;
    reverse_unmarshal=CoInitializeEx(NULL,COINIT_MULTITHREADED);
    if(SUCCEEDED(reverse_unmarshal)) {
        reverse_unmarshal=CoGetInterfaceAndReleaseStream(reverse_payload,&IID_IStream,(void**)&proxy);
        if(proxy) {
            reverse_blanket=CoSetProxyBlanket((IUnknown*)proxy,RPC_C_AUTHN_NONE,RPC_C_AUTHZ_NONE,NULL,
                                    RPC_C_AUTHN_LEVEL_NONE,RPC_C_IMP_LEVEL_IDENTIFY,NULL,EOAC_NONE);
            reverse_write=IStream_Write(proxy,&reverse_value,sizeof(reverse_value),&reverse_count);
            IStream_Release(proxy);
        }
        CoUninitialize();
    }
    SetEvent(done);
    return 0;
}

static void save_results(void) {
    DWORD written;
    HANDLE file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,values,used*sizeof(DWORD),&written,NULL))
        ExitProcess(52);
    CloseHandle(file);
    ExitProcess(0);
}

static void reverse_probe(void) {
    HANDLE client;
    IStream* owner_stream=NULL;
    DWORD completed,word=0,counter=0;
    LARGE_INTEGER where;
    if(FAILED(CoInitializeEx(NULL,COINIT_APARTMENTTHREADED)))ExitProcess(54);
    if(FAILED(CreateStreamOnHGlobal(NULL,TRUE,&owner_stream)))ExitProcess(55);
    values[used++]=CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)owner_stream,&reverse_payload);
    done=CreateEventA(NULL,TRUE,FALSE,NULL);
    client=CreateThread(NULL,0,reverse_client,NULL,0,NULL);
    if(!done || !client)ExitProcess(56);
    values[used++]=CoWaitForMultipleHandles(COWAIT_DISPATCH_CALLS,800,1,&done,&completed);
    if(WaitForSingleObject(client,750)!=WAIT_OBJECT_0)ExitProcess(57);
    values[used++]=reverse_unmarshal;
    values[used++]=reverse_blanket;
    values[used++]=reverse_write;
    values[used++]=reverse_count;
    where.QuadPart=0;
    values[used++]=IStream_Seek(owner_stream,where,STREAM_SEEK_SET,NULL);
    values[used++]=IStream_Read(owner_stream,&word,4,&counter);
    values[used++]=word;
    IStream_Release(owner_stream);
    CloseHandle(client);
    CloseHandle(done);
    CoUninitialize();
    save_results();
}
void __cdecl probe(void) {
    HANDLE thread;
    IStream *direct=NULL,*payload=NULL,*roundtrip=NULL,*a=NULL,*b=NULL,*cloned=NULL;
    IClientSecurity *security=NULL;
    IUnknown *ia=NULL,*ib=NULL,*is=NULL;
    DWORD counter=0,word=0,value=0x55667788;
    DWORD svc=0,authz=0,level=0,imp=0,cap=0;
    LARGE_INTEGER seek;

    if(GetFileAttributesA("reverse-apartment")!=INVALID_FILE_ATTRIBUTES) {
        reverse_probe();
        return;
    }
    if(FAILED(CoInitializeEx(NULL,COINIT_MULTITHREADED)))ExitProcess(45);
    if(FAILED(CreateStreamOnHGlobal(NULL,TRUE,&direct)))ExitProcess(46);
    values[used++]=CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)direct,&payload);
    values[used++]=CoGetInterfaceAndReleaseStream(payload,&IID_IStream,(void**)&roundtrip);
    values[used++]=roundtrip==direct;
    if(roundtrip)IStream_Release(roundtrip);
    payload=NULL;
    values[used++]=CoMarshalInterThreadInterfaceInStream(&IID_IStream,(IUnknown*)direct,&payload);
    values[used++]=CoReleaseMarshalData(payload);
    if(payload)IStream_Release(payload);
    IStream_Release(direct);

    ready=CreateEventA(NULL,TRUE,FALSE,NULL);
    done=CreateEventA(NULL,TRUE,FALSE,NULL);
    thread=CreateThread(NULL,0,owner,NULL,0,NULL);
    if(!ready || !done || !thread || WaitForSingleObject(ready,750)!=WAIT_OBJECT_0)ExitProcess(47);
    values[used++]=source_result;
    values[used++]=CoGetInterfaceAndReleaseStream(packet_a,&IID_IStream,(void**)&a);
    values[used++]=CoGetInterfaceAndReleaseStream(packet_b,&IID_IStream,(void**)&b);
    if(!a || !b)ExitProcess(48);
    values[used++]=IStream_QueryInterface(a,&IID_IUnknown,(void**)&ia);
    values[used++]=IStream_QueryInterface(b,&IID_IUnknown,(void**)&ib);
    values[used++]=IStream_QueryInterface(a,&IID_IClientSecurity,(void**)&security);
    if(!ia || !ib || !security)ExitProcess(49);
    values[used++]=IClientSecurity_QueryInterface(security,&IID_IUnknown,(void**)&is);
    values[used++]=ia==ib && ia==is;
    values[used++]=CoSetProxyBlanket((IUnknown*)a,RPC_C_AUTHN_NONE,RPC_C_AUTHZ_NONE,NULL,
                                   RPC_C_AUTHN_LEVEL_NONE,RPC_C_IMP_LEVEL_IDENTIFY,NULL,EOAC_NONE);
    values[used++]=CoSetProxyBlanket((IUnknown*)a,RPC_C_AUTHN_DEFAULT,RPC_C_AUTHZ_DEFAULT,COLE_DEFAULT_PRINCIPAL,
                                   RPC_C_AUTHN_LEVEL_DEFAULT,RPC_C_IMP_LEVEL_DEFAULT,COLE_DEFAULT_AUTHINFO,EOAC_DEFAULT);
    values[used++]=CoSetProxyBlanket((IUnknown*)a,RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,COLE_DEFAULT_PRINCIPAL,
                                   RPC_C_AUTHN_LEVEL_PKT_PRIVACY,RPC_C_IMP_LEVEL_IDENTIFY,NULL,EOAC_NONE);

    if(GetFileAttributesA("reject-identity")!=INVALID_FILE_ATTRIBUTES) {
        DWORD placeholder=0x1234abcd;
        const HRESULT rejected=CoSetProxyBlanket((IUnknown*)a,RPC_C_AUTHN_WINNT,RPC_C_AUTHZ_NONE,NULL,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,RPC_C_IMP_LEVEL_IDENTIFY,&placeholder,EOAC_NONE);
        if(rejected!=E_INVALIDARG)ExitProcess(53);
    }
    values[used++]=IClientSecurity_QueryBlanket(security,(IUnknown*)a,&svc,&authz,NULL,&level,&imp,NULL,&cap);
    values[used++]=svc;
    values[used++]=authz;
    values[used++]=level;
    values[used++]=imp;
    values[used++]=cap;
    IUnknown_Release(is);
    IUnknown_Release(ib);
    IUnknown_Release(ia);
    IClientSecurity_Release(security);

    values[used++]=IStream_Read(a,&word,4,&counter);
    values[used++]=counter;
    values[used++]=word;
    values[used++]=IStream_Write(b,&value,4,&counter);
    values[used++]=counter;
    values[used++]=IStream_Clone(a,&cloned);
    if(!cloned)ExitProcess(50);
    values[used++]=IStream_QueryInterface(cloned,&IID_IClientSecurity,(void**)&security);
    if(security)IClientSecurity_Release(security);
    seek.QuadPart=4;
    values[used++]=IStream_Seek(cloned,seek,STREAM_SEEK_SET,NULL);
    values[used++]=IStream_Read(cloned,&word,4,&counter);
    values[used++]=word;
    IStream_Release(cloned);
    IStream_Release(b);

    SetEvent(done);
    if(WaitForSingleObject(thread,750)!=WAIT_OBJECT_0)ExitProcess(51);
    values[used++]=source_result;
    values[used++]=IStream_Read(a,&word,4,&counter);
    IStream_Release(a);
    values[used++]=GlobalSize(owned)==0;
    CloseHandle(thread);
    CloseHandle(done);
    CloseHandle(ready);
    CoUninitialize();
    save_results();
}
