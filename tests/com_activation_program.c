#define COBJMACROS
#include <windows.h>
#include <objbase.h>

static const GUID missing={0x41ca667a,0x4f5c,0x42a0,{0x81,0x12,0x11,0x42,0x57,0x84,0x75,0x16}};
static const char payload[]="ABCDEF";
static char received[sizeof(payload)];
static DWORD observations[64], used;

static void expect(int ok,DWORD step) {
    if(!ok)ExitProcess(step);
}

static void push(DWORD value) {
    observations[used++]=value;
}

void WINAPI probe(void) {
    IGlobalInterfaceTable *table, *other;
    IUnknown *identity;
    ISequentialStream *sequential;
    IStream *stream, *retrieved;
    DWORD cookie, another, bytes;
    LARGE_INTEGER beginning;
    HANDLE file;
    HRESULT result;

    table=(void*)1;
    result=CoCreateInstance(&CLSID_StdGlobalInterfaceTable,0,CLSCTX_INPROC_SERVER,&IID_IGlobalInterfaceTable,(void**)&table);
    push(result);push(table==0);
    expect(result==CO_E_NOTINITIALIZED && !table,10);
    expect(CoInitializeEx(0,COINIT_APARTMENTTHREADED)==S_OK,11);
    result=CoCreateInstance(&CLSID_StdGlobalInterfaceTable,0,CLSCTX_INPROC_SERVER,&IID_IGlobalInterfaceTable,(void**)&table);
    push(result);
    expect(result==S_OK && table,12);

    file=CreateFileA("limited.flag",GENERIC_READ,0,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(file!=INVALID_HANDLE_VALUE) {
        CloseHandle(file);
        other=(void*)1;
        expect(CoCreateInstance(&CLSID_StdGlobalInterfaceTable,0,CLSCTX_LOCAL_SERVER,
                                &IID_IGlobalInterfaceTable,(void**)&other)==REGDB_E_CLASSNOTREG && other==0,30);
        cookie=0x1234;
        expect(IGlobalInterfaceTable_RegisterInterfaceInGlobal(table,(IUnknown*)0x12345678,
                                                               &IID_IStream,&cookie)==E_NOINTERFACE && cookie==0x1234,31);
        expect(CreateStreamOnHGlobal(0,TRUE,&stream)==S_OK,32);
        expect(IGlobalInterfaceTable_RegisterInterfaceInGlobal(table,(IUnknown*)stream,&IID_IStream,&cookie)==S_OK,33);
        IStream_Release(stream);
        CoUninitialize();
        expect(CoInitializeEx(0,COINIT_APARTMENTTHREADED)==S_OK,34);
        retrieved=(void*)1;
        expect(IGlobalInterfaceTable_GetInterfaceFromGlobal(table,cookie,&IID_IStream,(void**)&retrieved)==E_INVALIDARG &&
               retrieved==0,35);
        IGlobalInterfaceTable_Release(table);
        CoUninitialize();
        ExitProcess(0);
    }

    result=CoCreateInstance(&CLSID_StdGlobalInterfaceTable,0,CLSCTX_ALL,&IID_IGlobalInterfaceTable,(void**)&other);
    push(result);push(other==table);
    expect(result==S_OK && other==table,13);
    result=IGlobalInterfaceTable_QueryInterface(other,&IID_IUnknown,(void**)&identity);
    push(result);push(identity==(IUnknown*)table);
    expect(result==S_OK && identity==(IUnknown*)table,14);
    IUnknown_Release(identity);

    identity=(void*)1;
    result=CoCreateInstance(&missing,0,CLSCTX_INPROC_SERVER,&IID_IUnknown,(void**)&identity);
    push(result);push(identity==0);
    result=CoCreateInstance(&CLSID_StdGlobalInterfaceTable,0,CLSCTX_INPROC_SERVER,&IID_IStream,(void**)&identity);
    push(result);push(identity==0);
    result=CoCreateInstance(&CLSID_StdGlobalInterfaceTable,(IUnknown*)table,CLSCTX_INPROC_SERVER,&IID_IUnknown,(void**)&identity);
    push(result);push(identity==0);
    result=CoCreateInstance(&CLSID_StdGlobalInterfaceTable,0,0,&IID_IUnknown,(void**)&identity);
    push(result);push(identity==0);

    expect(CreateStreamOnHGlobal(0,TRUE,&stream)==S_OK,15);
    expect(IStream_Write(stream,payload,sizeof(payload),&bytes)==S_OK && bytes==sizeof(payload),16);
    beginning.QuadPart=0;
    expect(IStream_Seek(stream,beginning,STREAM_SEEK_SET,0)==S_OK,17);
    result=IGlobalInterfaceTable_RegisterInterfaceInGlobal(table,(IUnknown*)stream,&IID_IStream,&cookie);
    push(result);push(cookie!=0);
    expect(result==S_OK && cookie,18);
    result=IGlobalInterfaceTable_RegisterInterfaceInGlobal(table,(IUnknown*)stream,&IID_IUnknown,&another);
    push(result);push(another!=0 && another!=cookie);
    expect(result==S_OK && another && another!=cookie,19);
    IStream_Release(stream);
    IGlobalInterfaceTable_Release(table);

    result=IGlobalInterfaceTable_GetInterfaceFromGlobal(other,cookie,&IID_IStream,(void**)&retrieved);
    push(result);push(retrieved==stream);
    expect(result==S_OK && retrieved==stream,20);
    expect(IStream_Read(retrieved,received,3,&bytes)==S_OK && bytes==3,21);
    push(received[0]);push(received[1]);push(received[2]);
    result=IGlobalInterfaceTable_GetInterfaceFromGlobal(other,another,&IID_ISequentialStream,(void**)&sequential);
    push(result);push((void*)sequential==(void*)stream);
    expect(result==S_OK && (void*)sequential==(void*)stream,22);
    expect(ISequentialStream_Read(sequential,received+3,3,&bytes)==S_OK && bytes==3,23);
    push(received[3]);push(received[4]);push(received[5]);
    ISequentialStream_Release(sequential);

    identity=(void*)1;
    result=IGlobalInterfaceTable_GetInterfaceFromGlobal(other,another,&missing,(void**)&identity);
    push(result);push(identity==0);
    push(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(other,cookie));
    identity=(void*)1;
    result=IGlobalInterfaceTable_GetInterfaceFromGlobal(other,cookie,&IID_IUnknown,(void**)&identity);
    push(result);push(identity==0);
    push(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(other,cookie));
    push(IGlobalInterfaceTable_RevokeInterfaceFromGlobal(other,another));

    expect(IStream_Seek(retrieved,beginning,STREAM_SEEK_SET,0)==S_OK,24);
    expect(IStream_Read(retrieved,received,1,&bytes)==S_OK && bytes==1,25);
    push(received[0]);
    IStream_Release(retrieved);
    IGlobalInterfaceTable_Release(other);
    CoUninitialize();

    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
    expect(file!=INVALID_HANDLE_VALUE,26);
    expect(WriteFile(file,observations,used*sizeof(DWORD),&bytes,0),27);
    CloseHandle(file);
    ExitProcess(0);
}
