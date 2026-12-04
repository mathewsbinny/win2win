#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objidl.h>

typedef struct { UINT version; void *callback; BOOL no_thread; BOOL no_external; } Startup;
typedef struct { void *hook; void *unhook; } StartupOutput;
int WINAPI GdiplusStartup(ULONG_PTR*,const Startup*,StartupOutput*);
void WINAPI GdiplusShutdown(ULONG_PTR);
void* WINAPI GdipAlloc(SIZE_T);
void WINAPI GdipFree(void*);
int WINAPI GdipCreateBitmapFromStream(IStream*,void**);
int WINAPI GdipCreateBitmapFromStreamICM(IStream*,void**);
int WINAPI GdipCreateHBITMAPFromBitmap(void*,HBITMAP*,DWORD);
int WINAPI GdipCloneImage(void*,void**);
int WINAPI GdipDisposeImage(void*);

static const unsigned char bmp[]={
    'B','M', 70,0,0,0, 0,0,0,0, 54,0,0,0,
    40,0,0,0, 2,0,0,0, 2,0,0,0, 1,0,24,0, 0,0,0,0, 16,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    255,0,0, 255,255,255, 0,0,
    0,0,255, 0,255,0, 0,0,
};
static const unsigned char invalid[16];
static DWORD records[96], n;
#define RECORD(v) records[n++]=(DWORD)(v)

static IStream* stream(const void* data,ULONG size) {
    IStream* result=NULL;
    ULONG written;
    LARGE_INTEGER position;
    if(CreateStreamOnHGlobal(NULL,TRUE,&result)!=S_OK || !result)ExitProcess(11);
    if(IStream_Write(result,data,size,&written)!=S_OK || written!=size)ExitProcess(12);
    position.QuadPart=0;
    if(IStream_Seek(result,position,STREAM_SEEK_SET,NULL)!=S_OK)ExitProcess(13);
    return result;
}
static void bitmap_info(void *image) {
    HBITMAP bitmap=NULL;
    BITMAP info;
    HDC dc;
    HGDIOBJ old;
    const int status=GdipCreateHBITMAPFromBitmap(image,&bitmap,0xff123456u);
    RECORD(status);
    RECORD(bitmap!=NULL);
    if(status || !bitmap)ExitProcess(14);
    RECORD(GetObjectA(bitmap,sizeof(info),&info));
    RECORD(info.bmWidth);
    RECORD(info.bmHeight);
    RECORD(info.bmPlanes);
    RECORD(info.bmBitsPixel);
    RECORD(info.bmBits!=NULL);
    if(!info.bmBits)ExitProcess(19);
    RECORD(((unsigned char*)info.bmBits)[0]);
    RECORD(((unsigned char*)info.bmBits)[7]);
    dc=CreateCompatibleDC(NULL);
    old=SelectObject(dc,bitmap);
    RECORD(GetPixel(dc,0,0));
    RECORD(GetPixel(dc,1,0));
    RECORD(GetPixel(dc,0,1));
    RECORD(GetPixel(dc,1,1));
    {
        HDC target=CreateCompatibleDC(dc);
        HBITMAP canvas=CreateCompatibleBitmap(dc,2,2);
        HGDIOBJ previous=SelectObject(target,canvas);
        if(!target || !canvas || !previous)ExitProcess(20);
        RECORD(SetPixel(dc,1,1,RGB(19,113,211)));
        RECORD(GetPixel(dc,1,1));
        RECORD(SetStretchBltMode(target,COLORONCOLOR));
        RECORD(StretchBlt(target,0,0,2,2,dc,1,1,1,1,SRCCOPY));
        RECORD(GetPixel(target,0,0));
        RECORD(GetPixel(target,1,1));
        SelectObject(target,previous);
        RECORD(DeleteObject(canvas));
        RECORD(DeleteDC(target));
    }
    SelectObject(dc,old);
    RECORD(DeleteDC(dc));
    RECORD(DeleteObject(bitmap));
}
void __cdecl probe(void) {
    Startup input={1,NULL,FALSE,TRUE};
    StartupOutput output={(void*)1,(void*)1};
    ULONG_PTR token=0, second=0;
    char *allocation, *zero;
    void *image, *clone, *bad;
    IStream *a, *b, *malformed;
    LARGE_INTEGER seek;
    ULARGE_INTEGER position;
    HANDLE file;
    DWORD written;
    int status;
    RECORD(GdipAlloc(1)==NULL);
    RECORD(GdipAlloc(0)==NULL);

    status=GdiplusStartup(&token,&input,&output);
    RECORD(status);
    RECORD(token!=0);
    RECORD(output.hook==(void*)1);
    RECORD(output.unhook==(void*)1);
    if(status)ExitProcess(15);
    RECORD(GdiplusStartup(&second,&input,NULL));
    RECORD(second!=0);
    allocation=GdipAlloc(40);
    zero=GdipAlloc(0);
    RECORD(allocation!=NULL);
    RECORD(zero!=NULL);
    if(!allocation || !zero)ExitProcess(10);
    allocation[0]=5; allocation[39]=49;
    RECORD((unsigned char)allocation[0]);
    RECORD((unsigned char)allocation[39]);
    GdipFree(allocation);
    GdipFree(zero);
    GdipFree(NULL);


    a=stream(bmp,sizeof(bmp));
    b=stream(bmp,sizeof(bmp));
    malformed=stream(invalid,sizeof(invalid));
    image=clone=NULL;
    bad=(void*)1;
    RECORD(GdipCreateBitmapFromStream(malformed,&bad));
    RECORD(bad==NULL);
    RECORD(GdipCreateBitmapFromStream(a,&image));
    if(!image)ExitProcess(16);
    seek.QuadPart=0;
    RECORD(IStream_Seek(a,seek,STREAM_SEEK_CUR,&position));
    RECORD(position.LowPart);
    RECORD(GdipCloneImage(image,&clone));
    RECORD(clone!=NULL && image!=clone);
    RECORD(GdipDisposeImage(image));
    bitmap_info(clone);
    RECORD(GdipDisposeImage(clone));

    image=NULL;
    RECORD(GdipCreateBitmapFromStreamICM(b,&image));
    if(!image)ExitProcess(17);
    bitmap_info(image);
    RECORD(GdipDisposeImage(image));

    RECORD(GdipDisposeImage(NULL));
    RECORD(IStream_Release(a));
    RECORD(IStream_Release(b));
    RECORD(IStream_Release(malformed));
    GdiplusShutdown(second);
    GdiplusShutdown(token);

    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,n*sizeof(DWORD),&written,NULL) ||
       written!=n*sizeof(DWORD))ExitProcess(18);
    CloseHandle(file);
    ExitProcess(0);
}
