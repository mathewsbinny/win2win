#define WIN32_LEAN_AND_MEAN
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <windows.h>
#include <dinput.h>

static DWORD records[128], n;
static DWORD devices, objects;
#define RECORD(v) records[n++]=(DWORD)(v)

BOOL CALLBACK dinput_device_fixture(const DIDEVICEINSTANCEA *instance,void *context) {
    ++devices;
    RECORD((ULONG_PTR)context);
    RECORD(instance->dwSize);
    RECORD(instance->tszInstanceName[0]!=0);
    RECORD(instance->guidInstance.Data1==GUID_SysKeyboard.Data1);
    return DIENUM_STOP;
}

BOOL CALLBACK dinput_object_fixture(const DIDEVICEOBJECTINSTANCEA *object,void *context) {
    ++objects;
    RECORD((ULONG_PTR)context);
    RECORD(object->dwSize);
    RECORD(object->tszName[0]!=0);
    RECORD((object->dwType&DIDFT_BUTTON)!=0);
    return DIENUM_STOP;
}

LRESULT CALLBACK dinput_window_fixture(HWND window,UINT message,WPARAM wparam,LPARAM lparam) {
    return DefWindowProcA(window,message,wparam,lparam);
}

static void keyboard_fixture(IDirectInput8A *root,HWND window) {
    IDirectInputDevice8A *keyboard=NULL, *roundtrip=NULL;
    IUnknown *unknown=NULL;
    DIDEVCAPS caps;
    DIDEVICEINSTANCEA information;
    DIDEVICEOBJECTINSTANCEA object;
    DIPROPDWORD buffer={{sizeof(buffer),sizeof(DIPROPHEADER),0,DIPH_DEVICE},32};
    DIDEVICEOBJECTDATA events[8];
    DIDEVICEOBJECTDATA unacquired_event={0x12345678,0x76543210,0,0,0};
    BYTE state[258];
    DWORD count=8;
    DWORD stack_before, stack_after;
    HRESULT status;
    RECORD(IDirectInput8_CreateDevice(root,&GUID_SysKeyboard,&keyboard,NULL));
    if(!keyboard)ExitProcess(11);
    RECORD(IDirectInputDevice8_QueryInterface(keyboard,&IID_IUnknown,(void**)&unknown));
    RECORD((void*)unknown==(void*)keyboard);
    if(!unknown)ExitProcess(12);
    RECORD(IUnknown_QueryInterface(unknown,&IID_IDirectInputDevice8A,(void**)&roundtrip));
    RECORD(roundtrip==keyboard);
    if(!roundtrip)ExitProcess(17);
    RECORD(IDirectInputDevice8_Release(roundtrip));
    RECORD(IUnknown_Release(unknown));
    caps.dwSize=sizeof(caps);
    RECORD(IDirectInputDevice8_GetCapabilities(keyboard,&caps));
    RECORD(caps.dwButtons>=100);
    RECORD((caps.dwFlags&DIDC_ATTACHED)!=0);
    information.dwSize=sizeof(information);
    RECORD(IDirectInputDevice8_GetDeviceInfo(keyboard,&information));
    RECORD(information.guidInstance.Data1==GUID_SysKeyboard.Data1);
    RECORD(information.tszProductName[0]!=0);
    object.dwSize=sizeof(object);
    RECORD(IDirectInputDevice8_GetObjectInfo(keyboard,&object,DIK_A,DIPH_BYOFFSET));
    RECORD(IDirectInputDevice8_EnumObjects(keyboard,dinput_object_fixture,(void*)0x77,DIDFT_BUTTON));
    RECORD(objects);
    RECORD(IDirectInputDevice8_SetDataFormat(keyboard,&c_dfDIKeyboard));
    RECORD(IDirectInputDevice8_Acquire(keyboard));
    RECORD(IDirectInputDevice8_Unacquire(keyboard));
    RECORD(IDirectInputDevice8_SetCooperativeLevel(keyboard,window,
        DISCL_FOREGROUND|DISCL_NONEXCLUSIVE|DISCL_NOWINKEY));
    RECORD(IDirectInputDevice8_SetCooperativeLevel(keyboard,NULL,DISCL_BACKGROUND|DISCL_NONEXCLUSIVE));
    RECORD(IDirectInputDevice8_SetProperty(keyboard,DIPROP_BUFFERSIZE,&buffer.diph));
    buffer.dwData=0;
    RECORD(IDirectInputDevice8_GetProperty(keyboard,DIPROP_BUFFERSIZE,&buffer.diph));
    RECORD(buffer.dwData);
    state[0]=0x77;
    state[257]=0x99;
    RECORD(IDirectInputDevice8_GetDeviceState(keyboard,256,state+1));
    RECORD(IDirectInputDevice8_Acquire(keyboard));
    RECORD(IDirectInputDevice8_GetDeviceState(keyboard,256,state+1));
    RECORD(state[0]);
    RECORD(state[257]);
    RECORD(IDirectInputDevice8_GetDeviceData(keyboard,sizeof(events[0]),events,&count,DIGDD_PEEK));
    RECORD(count<=8);
    count=0;
    RECORD(IDirectInputDevice8_GetDeviceData(keyboard,sizeof(events[0]),NULL,&count,0));
    RECORD(count);
    RECORD(IDirectInputDevice8_Poll(keyboard));
    RECORD(IDirectInputDevice8_Unacquire(keyboard));
    count=1;
    __asm mov stack_before, esp
    status=IDirectInputDevice8_GetDeviceData(keyboard,sizeof(unacquired_event),
                                            &unacquired_event,&count,DIGDD_PEEK);
    __asm mov stack_after, esp
    RECORD(0xa0010003);
    RECORD(status);
    RECORD(count);
    RECORD(unacquired_event.dwOfs);
    RECORD(unacquired_event.dwData);
    RECORD(stack_before==stack_after);
    RECORD(IDirectInputDevice8_GetDeviceState(keyboard,256,state+1));
    RECORD(IDirectInputDevice8_Release(keyboard));
}

static void mouse_fixture(IDirectInput8A *root) {
    IDirectInputDevice8A *mouse=NULL;
    DIMOUSESTATE2 state;
    RECORD(IDirectInput8_CreateDevice(root,&GUID_SysMouse,&mouse,NULL));
    if(!mouse)ExitProcess(13);
    RECORD(IDirectInputDevice8_SetDataFormat(mouse,&c_dfDIMouse2));
    RECORD(IDirectInputDevice8_SetCooperativeLevel(mouse,NULL,DISCL_BACKGROUND|DISCL_NONEXCLUSIVE));
    RECORD(IDirectInputDevice8_GetDeviceState(mouse,sizeof(state),&state));
    RECORD(IDirectInputDevice8_Acquire(mouse));
    RECORD(IDirectInputDevice8_GetDeviceState(mouse,sizeof(state),&state));
    RECORD(IDirectInputDevice8_Unacquire(mouse));
    RECORD(IDirectInputDevice8_Release(mouse));
}

/* Startup path exercised by the game: create, format, set the window policy,
 * acquire, then release acquisition. Repeat the acquire transition deliberately. */
static void startup_device_fixture(IDirectInput8A *root,HWND window,const GUID *id,
                                   const DIDATAFORMAT *format) {
    IDirectInputDevice8A *device=NULL;
    RECORD(IDirectInput8_CreateDevice(root,id,&device,NULL));
    RECORD(device!=NULL);
    if(!device)ExitProcess(22);
    RECORD(IDirectInputDevice8_SetDataFormat(device,format));
    RECORD(IDirectInputDevice8_SetCooperativeLevel(device,window,DISCL_BACKGROUND|DISCL_NONEXCLUSIVE));
    RECORD(IDirectInputDevice8_Acquire(device));
    RECORD(IDirectInputDevice8_Acquire(device));
    RECORD(IDirectInputDevice8_Unacquire(device));
    RECORD(IDirectInputDevice8_Acquire(device));
    RECORD(IDirectInputDevice8_Unacquire(device));
    RECORD(IDirectInputDevice8_Release(device));
}

void __cdecl probe(void) {
    IDirectInput8A *root=NULL, *roundtrip=NULL;
    IUnknown *unknown=NULL;
    HMODULE instance=GetModuleHandleA(NULL);
    static WNDCLASSEXA klass;
    HWND window;
    HANDLE file;
    DWORD written;
    RECORD(DirectInput8Create(NULL,DIRECTINPUT_VERSION,&IID_IDirectInput8A,(void**)&root,NULL));
    RECORD(root==NULL);
    RECORD(DirectInput8Create(instance,DIRECTINPUT_VERSION,&IID_IUnknown,(void**)&unknown,NULL));
    if(!unknown)ExitProcess(18);
    RECORD(IUnknown_Release(unknown));
    unknown=NULL;
    RECORD(DirectInput8Create(instance,DIRECTINPUT_VERSION,&IID_IDirectInput8A,(void**)&root,NULL));
    if(!root)ExitProcess(10);
    RECORD(IDirectInput8_QueryInterface(root,&IID_IUnknown,(void**)&unknown));
    RECORD((void*)unknown==(void*)root);
    if(!unknown)ExitProcess(14);
    RECORD(IUnknown_QueryInterface(unknown,&IID_IDirectInput8A,(void**)&roundtrip));
    RECORD(roundtrip==root);
    if(!roundtrip)ExitProcess(19);
    RECORD(IDirectInput8_Release(roundtrip));
    RECORD(IUnknown_Release(unknown));
    RECORD(IDirectInput8_EnumDevices(root,DI8DEVCLASS_KEYBOARD,dinput_device_fixture,(void*)0x71,DIEDFL_ATTACHEDONLY));
    RECORD(devices);
    RECORD(IDirectInput8_GetDeviceStatus(root,&GUID_SysKeyboard));
    klass.cbSize=sizeof(klass);
    klass.lpfnWndProc=dinput_window_fixture;
    klass.hInstance=instance;
    klass.lpszClassName="Win2WinDirectInputFixture";
    if(!RegisterClassExA(&klass))ExitProcess(20);
    window=CreateWindowExA(0,klass.lpszClassName,"DirectInput fixture",WS_OVERLAPPED,
                           0,0,64,64,NULL,NULL,instance,NULL);
    if(!window)ExitProcess(21);
    keyboard_fixture(root,window);
    mouse_fixture(root);
    RECORD(0xa0010001);
    startup_device_fixture(root,window,&GUID_SysKeyboard,&c_dfDIKeyboard);
    RECORD(0xa0010002);
    startup_device_fixture(root,window,&GUID_SysMouse,&c_dfDIMouse2);
    RECORD(IDirectInput8_Release(root));
    DestroyWindow(window);

    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,records,n*sizeof(DWORD),&written,NULL) ||
       written!=n*sizeof(DWORD))ExitProcess(15);
    CloseHandle(file);
    ExitProcess(0);
}
