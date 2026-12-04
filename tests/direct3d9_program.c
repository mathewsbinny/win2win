#define COBJMACROS
#include <windows.h>
#include <d3d9.h>

static WNDCLASSEXA window_class;
static D3DPRESENT_PARAMETERS presentation;
static D3DADAPTER_IDENTIFIER9 adapter;
static D3DDISPLAYMODE mode;
static D3DCAPS9 caps;
static D3DDEVICE_CREATION_PARAMETERS creation;
static D3DSURFACE_DESC desc;
static D3DLOCKED_RECT lock;
static const GUID unknown = {0,0,0,{0xc0,0,0,0,0,0,0,0x46}};

LRESULT CALLBACK fixture_window(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    return DefWindowProcA(window, message, wparam, lparam);
}

static unsigned check(void) {
    IDirect3DDevice9 *device = 0;
    IDirect3DSurface9 *buffer = 0, *second_buffer = 0;
    IDirect3D9 *parent = 0;
    IUnknown *identity = 0;
    window_class.cbSize = sizeof window_class;
    window_class.lpfnWndProc = fixture_window;
    window_class.hInstance = GetModuleHandleA(0);
    window_class.lpszClassName = "Win2WinD3D9Fixture";
    if (!RegisterClassExA(&window_class)) return 10;
    HWND window = CreateWindowExA(0, window_class.lpszClassName, "Win2Win Direct3D9 test",
                                  WS_OVERLAPPEDWINDOW,0,0,80,80,0,0,window_class.hInstance,0);
    if (!window) return 11;
    IDirect3D9 *root = Direct3DCreate9(D3D_SDK_VERSION);
    if (!root || !IDirect3D9_GetAdapterCount(root)) return 12;
    if (FAILED(IDirect3D9_GetAdapterIdentifier(root,0,0,&adapter)) || !adapter.DeviceName[0]) return 13;
    if (FAILED(IDirect3D9_GetAdapterDisplayMode(root,0,&mode)) || !mode.Width) return 14;
    if (FAILED(IDirect3D9_GetDeviceCaps(root,0,D3DDEVTYPE_HAL,&caps)) || caps.DeviceType != D3DDEVTYPE_HAL) return 15;
    if (FAILED(IDirect3D9_QueryInterface(root,&unknown,(void**)&identity)) || (void*)identity != root) return 16;
    IUnknown_Release(identity);

    presentation.BackBufferWidth = 32;
    presentation.BackBufferHeight = 32;
    presentation.BackBufferFormat = D3DFMT_X8R8G8B8;
    presentation.BackBufferCount = 1;
    presentation.SwapEffect = D3DSWAPEFFECT_DISCARD;
    presentation.hDeviceWindow = window;
    presentation.Windowed = TRUE;
    presentation.Flags = D3DPRESENTFLAG_LOCKABLE_BACKBUFFER;
    presentation.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
    if (FAILED(IDirect3D9_CreateDevice(root,0,D3DDEVTYPE_HAL,window,D3DCREATE_SOFTWARE_VERTEXPROCESSING,&presentation,&device))) return 20;
    if (FAILED(IDirect3DDevice9_GetCreationParameters(device,&creation)) || creation.hFocusWindow != window) return 21;
    if (FAILED(IDirect3DDevice9_GetDirect3D(device,&parent)) || parent != root) return 22;
    IDirect3D9_Release(parent);
    if (FAILED(IDirect3DDevice9_BeginScene(device))) return 23;
    if (FAILED(IDirect3DDevice9_Clear(device,0,0,D3DCLEAR_TARGET,0xff123456,1.0f,0))) return 24;
    if (FAILED(IDirect3DDevice9_EndScene(device))) return 25;
    if (FAILED(IDirect3DDevice9_GetBackBuffer(device,0,0,D3DBACKBUFFER_TYPE_MONO,&buffer))) return 26;
    if (FAILED(IDirect3DDevice9_GetBackBuffer(device,0,0,D3DBACKBUFFER_TYPE_MONO,&second_buffer)) || buffer != second_buffer) return 27;
    IDirect3DSurface9_Release(second_buffer);
    if (FAILED(IDirect3DSurface9_GetDesc(buffer,&desc)) || desc.Width != 32 || desc.Height != 32 || desc.Format != D3DFMT_X8R8G8B8) return 28;
    if (FAILED(IDirect3DSurface9_LockRect(buffer,&lock,0,D3DLOCK_READONLY)) || lock.Pitch < 128) return 29;
    if ((*(const DWORD*)lock.pBits & 0xffffff) != 0x123456) return 30;
    if (FAILED(IDirect3DSurface9_UnlockRect(buffer))) return 31;
    if (FAILED(IDirect3DDevice9_Present(device,0,0,0,0))) return 32;
    IDirect3DSurface9_Release(buffer);
    IDirect3DDevice9_Release(device);
    IDirect3D9_Release(root);
    return DestroyWindow(window) ? 0 : 33;
}

void probe(void) { ExitProcess(check()); }

int _fltused = 0;
