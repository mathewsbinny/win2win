#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d9.h>

#pragma comment(linker, "/alternatename:__imp__D3DXCreateTextureFromFileInMemory@16=__imp__D3DXCreateTextureFromFileInMemory")
__declspec(dllimport) HRESULT WINAPI D3DXCreateTextureFromFileInMemory(
    IDirect3DDevice9 *device, const void *data, UINT length, IDirect3DTexture9 **texture);

static const unsigned char bmp[] = {
    0x42,0x4d, 70,0,0,0, 0,0,0,0, 54,0,0,0,
    40,0,0,0, 2,0,0,0, 2,0,0,0, 1,0,24,0,
    0,0,0,0, 16,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0xff,0,0, 0xff,0xff,0xff, 0,0,
    0,0,0xff, 0,0xff,0, 0,0,
};

typedef struct ExportBuffer ExportBuffer;
typedef struct ExportVtable {
    HRESULT (WINAPI *QueryInterface)(ExportBuffer*, const GUID*, void**);
    ULONG (WINAPI *AddRef)(ExportBuffer*);
    ULONG (WINAPI *Release)(ExportBuffer*);
    void* (WINAPI *GetBufferPointer)(ExportBuffer*);
    DWORD (WINAPI *GetBufferSize)(ExportBuffer*);
} ExportVtable;
struct ExportBuffer { const ExportVtable *lpVtbl; };

#pragma comment(linker, "/alternatename:__imp__D3DXSaveTextureToFileInMemory@16=__imp__D3DXSaveTextureToFileInMemory")
__declspec(dllimport) HRESULT WINAPI D3DXSaveTextureToFileInMemory(
    ExportBuffer **buffer, UINT format, IDirect3DBaseTexture9 *texture, const PALETTEENTRY *palette);

static DWORD record[32];
static WNDCLASSEXA window_class;
static D3DPRESENT_PARAMETERS presentation;
static PALETTEENTRY palette[256];
static const GUID unknown_id={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID buffer_id={0x8ba5fb08,0x5195,0x40e2,{0xac,0x58,0x0d,0x98,0x9c,0x3a,0x01,0x02}};
static const GUID invalid_id={0x11112222,0x3344,0x5566,{1,2,3,4,5,6,7,8}};

static BOOL write_file(const char *name, const void *bytes, DWORD size) {
    HANDLE f=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written=0;
    if(f==INVALID_HANDLE_VALUE)return FALSE;
    BOOL ok=WriteFile(f,bytes,size,&written,NULL);
    BOOL closed=CloseHandle(f);
    return ok && written==size && closed;
}

static unsigned save_export(IDirect3DTexture9 *texture, unsigned format, const char* name, DWORD *stats,
                            const PALETTEENTRY *colors) {
    ExportBuffer *buffer=NULL;
    if(D3DXSaveTextureToFileInMemory(&buffer,format,(IDirect3DBaseTexture9*)texture,colors) || !buffer)return 30;
    DWORD size=buffer->lpVtbl->GetBufferSize(buffer);
    unsigned char *bytes=buffer->lpVtbl->GetBufferPointer(buffer);
    if(size<16 || !bytes || buffer->lpVtbl->GetBufferPointer(buffer)!=bytes)return 31;
    void *alias=NULL;
    if(buffer->lpVtbl->QueryInterface(buffer,&unknown_id,&alias) || alias!=buffer)return 32;
    if(buffer->lpVtbl->QueryInterface(buffer,&buffer_id,&alias) || alias!=buffer)return 33;
    stats[0]=(DWORD)buffer->lpVtbl->QueryInterface(buffer,&invalid_id,&alias);
    stats[1]=alias ? 1u:0u;
    if(stats[0]!=E_NOINTERFACE)return 34;
    stats[2]=buffer->lpVtbl->AddRef(buffer);
    stats[3]=buffer->lpVtbl->Release(buffer);
    stats[4]=buffer->lpVtbl->Release(buffer);
    stats[5]=buffer->lpVtbl->Release(buffer);
    if(buffer->lpVtbl->GetBufferSize(buffer)!=size || buffer->lpVtbl->GetBufferPointer(buffer)!=bytes)return 35;
    const unsigned char last=bytes[size-1];
    bytes[size-1]=last^0x9d;
    unsigned char *alias_bytes=buffer->lpVtbl->GetBufferPointer(buffer);
    if(alias_bytes!=bytes || alias_bytes[size-1]!=(unsigned char)(last^0x9d))return 36;
    bytes[size-1]=last;
    if(!write_file(name,bytes,size))return 37;
    if(buffer->lpVtbl->Release(buffer)!=0)return 38;
    return 0;
}

LRESULT CALLBACK fixture_window(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    return DefWindowProcA(window, message, wparam, lparam);
}

static unsigned check(void) {
    window_class.cbSize = sizeof window_class;
    window_class.lpfnWndProc = fixture_window;
    window_class.hInstance = GetModuleHandleA(0);
    window_class.lpszClassName = "Win2WinTextureFixture";
    if (!RegisterClassExA(&window_class)) return 10;
    HWND window = CreateWindowExA(0, window_class.lpszClassName, "Off-screen D3D9 texture fixture",
                                  WS_OVERLAPPEDWINDOW,0,0,64,64,0,0,window_class.hInstance,0);
    if (!window) return 11;
    IDirect3D9 *root = Direct3DCreate9(D3D_SDK_VERSION);
    if (!root) return 12;
    presentation.BackBufferWidth = 32;
    presentation.BackBufferHeight = 32;
    presentation.BackBufferFormat = D3DFMT_X8R8G8B8;
    presentation.BackBufferCount = 1;
    presentation.SwapEffect = D3DSWAPEFFECT_DISCARD;
    presentation.hDeviceWindow = window;
    presentation.Windowed = TRUE;
    IDirect3DDevice9 *device = 0;
    if (FAILED(IDirect3D9_CreateDevice(root,0,D3DDEVTYPE_HAL,window,D3DCREATE_SOFTWARE_VERTEXPROCESSING,&presentation,&device))) return 13;
    IDirect3DTexture9 *texture=NULL;
    if(D3DXCreateTextureFromFileInMemory(device,bmp,sizeof bmp,&texture) || !texture)return 14;

    ExportBuffer *result=(ExportBuffer*)1;
    record[0]=(DWORD)D3DXSaveTextureToFileInMemory(&result,0,NULL,NULL);
    record[1]=(DWORD)(ULONG_PTR)result;
    result=(ExportBuffer*)1;
    record[4]=(DWORD)D3DXSaveTextureToFileInMemory(&result,0xffffffffu,(IDirect3DBaseTexture9*)texture,NULL);
    record[5]=(DWORD)(ULONG_PTR)result;
    record[6]=(DWORD)D3DXSaveTextureToFileInMemory(NULL,0,(IDirect3DBaseTexture9*)texture,NULL);
    if(!FAILED((HRESULT)record[0]) ||
       !FAILED((HRESULT)record[4]) || !FAILED((HRESULT)record[6]))return 15;
    unsigned status=save_export(texture,0,"export.bmp",record+8,palette);
    if(status)return status;
    status=save_export(texture,3,"export.png",record+14,NULL);
    if(status)return status;
    status=save_export(texture,4,"export.dds",record+20,NULL);
    if(status)return status;
    status=save_export(texture,2,"export.tga",record+26,NULL);
    if(status)return status;

    IDirect3DTexture9_Release(texture);
    IDirect3DDevice9_Release(device);
    IDirect3D9_Release(root);
    if(!DestroyWindow(window))return 16;
    return write_file("export-record.bin",record,sizeof record)?0:17;
}
void probe(void) { ExitProcess(check()); }
int _fltused=0;
