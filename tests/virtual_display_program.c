#include "virtual_display_fixture.h"

static DEVMODEA active, registry_after;
static DWORD applied[26];
static WNDCLASSEXA klass;
static unsigned display_events, event_depth, event_width, event_height;
static const char class_name[]="Win2Win virtual display fixture";

LRESULT CALLBACK fixture_window(HWND hwnd,UINT message,WPARAM wp,LPARAM lp) {
    if(message==WM_DISPLAYCHANGE) {
        ++display_events;
        event_depth=(unsigned)wp;
        event_width=LOWORD(lp);
        event_height=HIWORD(lp);
    }
    return DefWindowProcA(hwnd,message,wp,lp);
}

void probe(void) {
    measure_baseline();
    const HANDLE simulation=CreateFileA("guest-only",GENERIC_READ,0,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(simulation!=INVALID_HANDLE_VALUE) {
        CloseHandle(simulation);
        klass.cbSize=sizeof(klass);
        klass.lpfnWndProc=fixture_window;
        klass.hInstance=GetModuleHandleA(NULL);
        klass.lpszClassName=class_name;
        if(!RegisterClassExA(&klass))ExitProcess(4);
        HWND window=CreateWindowExA(0,class_name,"Virtual display test",WS_OVERLAPPEDWINDOW,
                     30,30,250,120,NULL,NULL,klass.hInstance,NULL);
        if(!window)ExitProcess(5);
        const HDC device=GetDC(window);
        if(!device)ExitProcess(6);

        applied[0]=ChangeDisplaySettingsA(&probe_mode,CDS_FULLSCREEN);
        if(!read_mode(&active,ENUM_CURRENT_SETTINGS))ExitProcess(7);
        applied[1]=equal_mode(&probe_mode,&active);
        applied[2]=GetSystemMetrics(SM_CXSCREEN);
        applied[3]=GetSystemMetrics(SM_CYSCREEN);
        applied[4]=GetDeviceCaps(device,HORZRES);
        applied[5]=GetDeviceCaps(device,VERTRES);
        applied[6]=GetDeviceCaps(device,BITSPIXEL);
        applied[7]=GetDeviceCaps(device,VREFRESH);
        applied[8]=display_events;
        applied[9]=event_depth;
        applied[10]=event_width;
        applied[11]=event_height;

        applied[12]=ChangeDisplaySettingsA(&initial,CDS_UPDATEREGISTRY);
        applied[13]=ChangeDisplaySettingsA(&initial,CDS_TEST);
        if(!read_mode(&restored,ENUM_CURRENT_SETTINGS) || !read_mode(&registry_after,ENUM_REGISTRY_SETTINGS))
            ExitProcess(8);
        applied[14]=equal_mode(&active,&restored);
        applied[15]=equal_mode(&registry,&registry_after);
        applied[16]=display_events;
        applied[17]=ChangeDisplaySettingsA(&invalid_mode,0);
        applied[18]=ChangeDisplaySettingsA(NULL,0);
        if(!read_mode(&restored,ENUM_CURRENT_SETTINGS))ExitProcess(9);
        applied[19]=equal_mode(&restored,&registry);
        applied[20]=display_events;
        applied[21]=GetSystemMetrics(SM_CXSCREEN);
        applied[22]=GetSystemMetrics(SM_CYSCREEN);
        applied[23]=event_width;
        applied[24]=event_height;
        applied[25]=ChangeDisplaySettingsA(&restored,CDS_RESET);
        ReleaseDC(window,device);
        DestroyWindow(window);
        UnregisterClassA(class_name,klass.hInstance);
        if(!save("applied.bin",applied,sizeof(applied)))ExitProcess(10);
    }
    ExitProcess(save("base.bin",base,sizeof(base))?0:11);
}
