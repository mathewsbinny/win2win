#define WIN32_LEAN_AND_MEAN
#define CINTERFACE
#define COBJMACROS
#include <windows.h>
#include <objidl.h>

static DWORD values[128];
static unsigned slot;
#define REC(value) (values[slot++]=(DWORD)(value))
#define REQUIRE(test,code) do { if (!(test)) ExitProcess(code); } while (0)

static HRESULT seek(IStream *stream, LONG delta, LONG high, ULONG origin, ULARGE_INTEGER *result) {
    LARGE_INTEGER move;
    move.LowPart=(ULONG)delta;
    move.HighPart=high;
    return IStream_Seek(stream,move,origin,result);
}

static HRESULT size(IStream *stream, ULONG count) {
    ULARGE_INTEGER total;
    total.LowPart=count;
    total.HighPart=0;
    return IStream_SetSize(stream,total);
}

static void stats(IStream *stream) {
    STATSTG s;
    s.pwcsName=(WCHAR*)1;
    REC(IStream_Stat(stream,&s,STATFLAG_NONAME));
    REC(s.pwcsName==NULL);
    REC(s.type);
    REC(s.cbSize.LowPart);
    REC(s.cbSize.HighPart);
    REC(s.grfMode);
    REC(s.grfLocksSupported);
}

void __stdcall probe(void) {
    IStream *s=NULL,*clone=NULL,*other=NULL;
    HGLOBAL backing=NULL,alias=NULL;
    DWORD count, written;
    unsigned char bytes[16];
    ULARGE_INTEGER pos;
    HANDLE file;

    REC(CreateStreamOnHGlobal(NULL,TRUE,NULL));
    struct Output { DWORD before; IStream *p; DWORD after; } out;
    out.before=0x13579bdf;
    out.after=0x2468ace0;
    REC(CreateStreamOnHGlobal(NULL,TRUE,&out.p));
    REQUIRE(out.p,10);
    s=out.p;
    REC(out.before==0x13579bdf && out.after==0x2468ace0);
    stats(s);
    REC(GetHGlobalFromStream(s,&backing));
    REC(backing!=NULL);
    REC(GlobalSize(backing));
    count=777;
    REC(IStream_Read(s,bytes,sizeof(bytes),&count)); REC(count);
    count=777;
    REC(IStream_Read(s,NULL,0,&count)); REC(count);
    count=777;
    REC(IStream_Write(s,NULL,0,&count)); REC(count);
    REC(IStream_Write(s,"abc",3,&count)); REC(count);
    pos.QuadPart=7;
    REC(seek(s,-1,-1,STREAM_SEEK_CUR,&pos)); REC(pos.LowPart);
    REC(IStream_Read(s,bytes,sizeof(bytes),&count)); REC(count); REC(bytes[0]);
    pos.LowPart=0x1357; pos.HighPart=0x2468;
    REC(seek(s,-4,-1,STREAM_SEEK_CUR,&pos)); REC(pos.LowPart); REC(pos.HighPart);
    REC(seek(s,1,1,STREAM_SEEK_SET,&pos)); REC(pos.LowPart); REC(pos.HighPart);
    REC(seek(s,1,0,9,&pos));
    REC(seek(s,6,0,STREAM_SEEK_SET,&pos));
    REC(IStream_Write(s,"z",1,&count)); REC(count);
    REC(GetHGlobalFromStream(s,&alias)); REC(alias==backing); REC(GlobalSize(alias));
    char *locked=(char*)GlobalLock(alias);
    REQUIRE(locked,11);
    REC(locked[0]=='a' && locked[3]==0 && locked[4]==0 && locked[5]==0 && locked[6]=='z');
    locked[1]='B';
    GlobalUnlock(alias);
    REC(IStream_Clone(s,&clone)); REQUIRE(clone,12);
    REC(seek(clone,0,0,STREAM_SEEK_CUR,&pos)); REC(pos.LowPart);
    REC(seek(clone,1,0,STREAM_SEEK_SET,NULL));
    REC(IStream_Read(clone,bytes,1,&count)); REC(count); REC(bytes[0]);
    REC(seek(s,0,0,STREAM_SEEK_CUR,&pos)); REC(pos.LowPart);
    REC(size(clone,2)); stats(s);
    REC(IStream_Commit(s,0)); REC(IStream_Revert(s));
    pos.QuadPart=0;
    REC(IStream_LockRegion(s,pos,pos,0)); REC(IStream_UnlockRegion(s,pos,pos,0));
    REC(IStream_QueryInterface(s,&IID_IStream,(void**)&other)); REC(other==s);
    REC(IStream_Release(other));
    REC(IStream_QueryInterface(s,&IID_ISequentialStream,(void**)&other)); REC(other==s);
    REC(IStream_Release(other));
    REC(IStream_QueryInterface(s,&IID_IUnknown,(void**)&other)); REC(other==s);
    REC(IStream_Release(other));
    REC(IStream_Release(s));
    REC(GlobalFlags(backing)==GMEM_INVALID_HANDLE);
    REC(IStream_Release(clone));
    REC(GlobalFlags(backing)==GMEM_INVALID_HANDLE);

    backing=GlobalAlloc(GMEM_MOVEABLE,4);
    REQUIRE(backing,13);
    locked=(char*)GlobalLock(backing);
    REQUIRE(locked,14);
    locked[0]='q'; locked[1]='r'; locked[2]='s'; locked[3]='t';
    GlobalUnlock(backing);
    REC(CreateStreamOnHGlobal(backing,FALSE,&s)); REQUIRE(s,15);
    REC(GetHGlobalFromStream(s,&alias)); REC(alias==backing);
    REC(IStream_Read(s,bytes,4,&count)); REC(count);
    REC(bytes[0]=='q' && bytes[3]=='t');
    REC(IStream_Release(s)); REC(GlobalFree(backing)==NULL);

    REC(CreateStreamOnHGlobal(NULL,FALSE,&s)); REQUIRE(s,18);
    REC(IStream_Write(s,"m",1,&count)); REC(count);
    REC(GetHGlobalFromStream(s,&backing));
    REC(seek(s,12288,0,STREAM_SEEK_SET,NULL));
    REC(IStream_Write(s,"v",1,&count)); REC(count);
    REC(GetHGlobalFromStream(s,&alias)); REC(alias==backing);
    REC(GlobalSize(alias)>=12289);
    locked=(char*)GlobalLock(alias);
    REQUIRE(locked,19);
    REC(locked[0]=='m' && locked[1]==0 && locked[12287]==0 && locked[12288]=='v');
    GlobalUnlock(alias);
    REC(seek(s,0x7fffffff,0,STREAM_SEEK_SET,&pos)); REC(pos.LowPart); REC(pos.HighPart);
    REC(seek(s,0x7fffffff,0,STREAM_SEEK_CUR,&pos)); REC(pos.LowPart); REC(pos.HighPart);
    REC(seek(s,2,0,STREAM_SEEK_CUR,&pos)); REC(pos.LowPart); REC(pos.HighPart);
    REC(IStream_Release(s));
    REC(GlobalFree(alias)==NULL);

    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    REQUIRE(file!=INVALID_HANDLE_VALUE,16);
    REQUIRE(WriteFile(file,values,slot*sizeof(values[0]),&written,NULL) &&
            written==slot*sizeof(values[0]),17);
    CloseHandle(file);
    ExitProcess(0);
}
