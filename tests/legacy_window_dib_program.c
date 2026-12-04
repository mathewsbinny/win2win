#define WIN32_LEAN_AND_MEAN
#include <windows.h>

__declspec(dllimport) HINSTANCE WINAPI fixture_class_module(void);
static WNDCLASSA descriptor;
static DWORD fields[42];
static const char klass[]="Win2Win legacy fixture class";
static BITMAPINFO original, metadata;
static struct {
    BITMAPINFOHEADER header;
    RGBQUAD colors[256];
} top, bottom, partial, indexed;
static DWORD top_pixels[6], bottom_pixels[6], partial_pixels[6], indexed_pixels[2];

LRESULT CALLBACK fixture_window(HWND hwnd,UINT message,WPARAM wp,LPARAM lp) {
    return DefWindowProcA(hwnd,message,wp,lp);
}

static BOOL save(const char *name,const void *bytes,DWORD length) {
    DWORD written;
    const HANDLE out=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(out==INVALID_HANDLE_VALUE)return FALSE;
    const BOOL result=WriteFile(out,bytes,length,&written,NULL);
    return CloseHandle(out) && result && written==length;
}

static void format(BITMAPINFOHEADER *header,LONG height,WORD bits) {
    header->biSize=sizeof(*header);
    header->biWidth=3;
    header->biHeight=height;
    header->biPlanes=1;
    header->biBitCount=bits;
    header->biCompression=BI_RGB;
}

void probe(void) {
    descriptor.style=CS_DBLCLKS;
    descriptor.lpfnWndProc=fixture_window;
    descriptor.cbClsExtra=8;
    descriptor.cbWndExtra=12;
    descriptor.hInstance=fixture_class_module();
    descriptor.hIcon=LoadIconA(NULL,IDI_APPLICATION);
    descriptor.hCursor=LoadCursorA(NULL,IDC_ARROW);
    descriptor.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);
    descriptor.lpszClassName=klass;
    const ATOM atom=RegisterClassA(&descriptor);
    if(!atom)ExitProcess(1);
    SetLastError(0x1234);
    fields[0]=RegisterClassA(&descriptor)==0;
    fields[1]=GetLastError();
    const HWND parent=CreateWindowExA(0,MAKEINTATOM(atom),"Fixture parent",WS_OVERLAPPEDWINDOW,
                                    10,10,300,200,NULL,NULL,descriptor.hInstance,NULL);
    if(!parent)ExitProcess(2);
    const HWND first=CreateWindowExA(0,klass,"First child",WS_CHILD,0,0,40,40,
                                   parent,(HMENU)1,descriptor.hInstance,NULL);
    const HWND second=CreateWindowExA(0,klass,"Second child",WS_CHILD,20,20,40,40,
                                    parent,(HMENU)2,descriptor.hInstance,NULL);
    if(!first || !second)ExitProcess(3);

    fields[2]=GetTopWindow(NULL)!=NULL;
    fields[3]=GetTopWindow(parent)==GetWindow(parent,GW_CHILD);
    fields[4]=GetTopWindow(first)==NULL;
    fields[5]=SetWindowPos(first,HWND_TOP,0,0,0,0,SWP_NOSIZE|SWP_NOMOVE|SWP_NOACTIVATE);
    fields[6]=GetTopWindow(parent)==first;
    fields[7]=SetWindowPos(second,HWND_TOP,0,0,0,0,SWP_NOSIZE|SWP_NOMOVE|SWP_NOACTIVATE);
    fields[8]=GetTopWindow(parent)==second;

    fields[9]=IsIconic(parent)!=FALSE;
    fields[10]=CloseWindow(parent)!=FALSE;
    fields[11]=IsIconic(parent)!=FALSE;
    ShowWindow(parent,SW_RESTORE);
    fields[12]=IsIconic(parent)!=FALSE;

    fields[13]=GetClassLongA(parent,GCL_STYLE);
    fields[14]=GetClassLongA(parent,GCL_CBCLSEXTRA);
    fields[15]=GetClassLongA(parent,GCL_CBWNDEXTRA);
    fields[16]=GetClassLongA(parent,GCW_ATOM)==atom;
    fields[17]=GetClassLongA(parent,GCL_WNDPROC)==(DWORD)(ULONG_PTR)fixture_window;
    fields[18]=GetClassLongA(parent,GCL_HMODULE)==(DWORD)(ULONG_PTR)descriptor.hInstance;
    fields[19]=GetClassLongA(parent,GCL_HCURSOR)==(DWORD)(ULONG_PTR)descriptor.hCursor;
    fields[20]=GetClassLongA(parent,GCL_HICON)==(DWORD)(ULONG_PTR)descriptor.hIcon;
    fields[21]=GetClassLongA(parent,GCL_HBRBACKGROUND)==(DWORD)(ULONG_PTR)descriptor.hbrBackground;
    fields[22]=GetClassLongA(parent,GCL_MENUNAME);
    SetLastError(0x4567);
    fields[23]=GetClassLongA(parent,4);
    fields[24]=GetLastError();
    SetLastError(0x4567);
    fields[25]=GetClassLongA(parent,8);
    fields[26]=GetLastError();

    const HDC dc=CreateCompatibleDC(NULL);
    if(!dc)ExitProcess(4);
    format(&original.bmiHeader,-2,32);
    DWORD *source=NULL;
    const HBITMAP bitmap=CreateDIBSection(dc,&original,DIB_RGB_COLORS,(void **)&source,NULL,0);
    if(!bitmap || !source)ExitProcess(5);
    source[0]=0x00010203;
    source[1]=0x00112233;
    source[2]=0x00445566;
    source[3]=0x00778899;
    source[4]=0x00aabbcc;
    source[5]=0x00ddeeff;

    metadata.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    fields[27]=GetDIBits(dc,bitmap,0,0,NULL,&metadata,DIB_RGB_COLORS)!=0;
    fields[28]=metadata.bmiHeader.biWidth;
    fields[29]=metadata.bmiHeader.biHeight;
    fields[30]=metadata.bmiHeader.biBitCount;
    fields[31]=metadata.bmiHeader.biCompression;

    format(&top.header,-2,32);
    fields[32]=GetDIBits(dc,bitmap,0,2,top_pixels,(BITMAPINFO *)&top,DIB_RGB_COLORS);
    format(&bottom.header,2,24);
    fields[33]=GetDIBits(dc,bitmap,0,2,bottom_pixels,(BITMAPINFO *)&bottom,DIB_RGB_COLORS);
    format(&partial.header,-2,32);
    partial_pixels[3]=0xabcddcba;
    fields[34]=GetDIBits(dc,bitmap,1,1,partial_pixels,(BITMAPINFO *)&partial,DIB_RGB_COLORS);
    fields[35]=partial_pixels[3]==0xabcddcba;
    format(&indexed.header,2,8);
    fields[36]=GetDIBits(dc,bitmap,0,2,indexed_pixels,(BITMAPINFO *)&indexed,DIB_RGB_COLORS);
    fields[37]=indexed.header.biBitCount;
    fields[38]=indexed.header.biClrUsed;
    fields[39]=DeleteObject(bitmap);
    fields[40]=DeleteDC(dc);
    fields[41]=DestroyWindow(parent) && UnregisterClassA(klass,descriptor.hInstance);

    ExitProcess(save("fields.bin",fields,sizeof(fields)) &&
                save("top.bin",top_pixels,sizeof(top_pixels)) &&
                save("bottom.bin",bottom_pixels,sizeof(bottom_pixels)) &&
                save("partial.bin",partial_pixels,sizeof(partial_pixels)) &&
                save("indexed.bin",indexed_pixels,sizeof(indexed_pixels)) &&
                save("colors.bin",indexed.colors,sizeof(indexed.colors))?0:6);
}
