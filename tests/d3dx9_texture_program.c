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

static const unsigned char invalid_data[32];
static DWORD record[24];
static WNDCLASSEXA window_class;
static D3DPRESENT_PARAMETERS presentation;
static const GUID unknown_id={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};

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
    IDirect3DTexture9 *texture = (IDirect3DTexture9*)1;

    record[0] = (DWORD)D3DXCreateTextureFromFileInMemory(device,invalid_data,sizeof invalid_data,&texture);
    record[1] = (DWORD)(ULONG_PTR)texture;
    texture = (IDirect3DTexture9*)1;
    record[2] = (DWORD)D3DXCreateTextureFromFileInMemory(device,bmp,0,&texture);
    record[3] = (DWORD)(ULONG_PTR)texture;
    texture = (IDirect3DTexture9*)1;
    record[4] = (DWORD)D3DXCreateTextureFromFileInMemory(device,NULL,sizeof bmp,&texture);
    record[5] = (DWORD)(ULONG_PTR)texture;
    record[6] = (DWORD)D3DXCreateTextureFromFileInMemory(device,bmp,sizeof bmp,NULL);
    texture = (IDirect3DTexture9*)1;
    record[7] = (DWORD)D3DXCreateTextureFromFileInMemory(NULL,bmp,sizeof bmp,&texture);
    record[8] = (DWORD)(ULONG_PTR)texture;
    texture = 0;
    record[9] = (DWORD)D3DXCreateTextureFromFileInMemory(device,bmp,sizeof bmp,&texture);
    if (record[9] || !texture) return 14;

    IUnknown *identity = 0;
    if (FAILED(IDirect3DTexture9_QueryInterface(texture,&unknown_id,(void**)&identity)) || (void*)identity != texture) return 15;
    IUnknown_Release(identity);
    IDirect3DDevice9 *parent = 0;
    if (FAILED(IDirect3DTexture9_GetDevice(texture,&parent)) || parent != device) return 16;
    IDirect3DDevice9_Release(parent);
    record[10] = IDirect3DTexture9_GetType(texture);
    record[11] = IDirect3DTexture9_GetLevelCount(texture);
    D3DSURFACE_DESC desc;
    if (FAILED(IDirect3DTexture9_GetLevelDesc(texture,0,&desc))) return 17;
    record[12] = desc.Width;
    record[13] = desc.Height;
    record[14] = desc.Format;
    record[15] = desc.Pool;
    IDirect3DSurface9 *surface = 0;
    if (FAILED(IDirect3DTexture9_GetSurfaceLevel(texture,0,&surface)) || !surface) return 18;
    D3DLOCKED_RECT locked;
    if (FAILED(IDirect3DSurface9_LockRect(surface,&locked,0,D3DLOCK_READONLY)) || locked.Pitch < 8) return 19;
    const DWORD *top = (const DWORD*)locked.pBits;
    const DWORD *bottom = (const DWORD*)((const char*)locked.pBits + locked.Pitch);
    record[16] = top[0] & 0xffffff;
    record[17] = top[1] & 0xffffff;
    record[18] = bottom[0] & 0xffffff;
    record[19] = bottom[1] & 0xffffff;
    if (FAILED(IDirect3DSurface9_UnlockRect(surface))) return 20;
    IDirect3DSurface9_Release(surface);
    if (FAILED(IDirect3DDevice9_SetTexture(device,0,(IDirect3DBaseTexture9*)texture))) return 21;
    IDirect3DBaseTexture9 *binding = 0;
    if (FAILED(IDirect3DDevice9_GetTexture(device,0,&binding)) || (void*)binding != texture) return 22;
    IDirect3DBaseTexture9_Release(binding);
    if (FAILED(IDirect3DDevice9_SetTexture(device,0,NULL))) return 23;
    if (FAILED(IDirect3DDevice9_GetTexture(device,0,&binding)) || binding) return 24;
    record[20] = IDirect3DTexture9_SetLOD(texture,1);
    record[21] = IDirect3DTexture9_GetLOD(texture);
    surface = (IDirect3DSurface9*)1;
    record[22] = (DWORD)IDirect3DTexture9_GetSurfaceLevel(texture,100,&surface);
    record[23] = (DWORD)(ULONG_PTR)surface;
    IDirect3DTexture9_Release(texture);
    IDirect3DDevice9_Release(device);
    IDirect3D9_Release(root);
    if (!DestroyWindow(window)) return 25;
    HANDLE file = CreateFileA("texture.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    DWORD written = 0;
    if (file == INVALID_HANDLE_VALUE ||
        !WriteFile(file,record,sizeof record,&written,NULL) || written != sizeof record ||
        !CloseHandle(file)) return 26;
    return 0;
}

void probe(void) { ExitProcess(check()); }
int _fltused = 0;
