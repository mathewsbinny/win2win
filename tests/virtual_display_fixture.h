#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>

typedef char mode_layout[(sizeof(DEVMODEA)==156 && offsetof(DEVMODEA,dmSize)==36)?1:-1];
static DEVMODEA initial, registry, probe_mode, invalid_mode, restored;
static DWORD base[19];

static BOOL read_mode(DEVMODEA *mode,DWORD selector) {
    mode->dmSize=sizeof(*mode);
    mode->dmDriverExtra=0;
    return EnumDisplaySettingsA(NULL,selector,mode);
}

static BOOL save(const char *name,const void *bytes,DWORD size) {
    DWORD written=0;
    HANDLE file=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE)return FALSE;
    const BOOL good=WriteFile(file,bytes,size,&written,NULL);
    return CloseHandle(file) && good && written==size;
}

static BOOL equal_mode(const DEVMODEA *left,const DEVMODEA *right) {
    return left->dmPelsWidth==right->dmPelsWidth && left->dmPelsHeight==right->dmPelsHeight &&
           left->dmBitsPerPel==right->dmBitsPerPel && left->dmDisplayFrequency==right->dmDisplayFrequency;
}

static void measure_baseline(void) {
    if(!read_mode(&initial,ENUM_CURRENT_SETTINGS) || !read_mode(&registry,ENUM_REGISTRY_SETTINGS))ExitProcess(1);
    base[0]=initial.dmPelsWidth;
    base[1]=initial.dmPelsHeight;
    base[2]=initial.dmBitsPerPel;
    base[3]=initial.dmDisplayFrequency;
    base[4]=registry.dmPelsWidth;
    base[5]=registry.dmPelsHeight;
    base[6]=registry.dmBitsPerPel;
    base[7]=registry.dmDisplayFrequency;
    base[8]=ChangeDisplaySettingsA(&initial,CDS_TEST);
    base[9]=ChangeDisplaySettingsA(NULL,CDS_TEST);
    invalid_mode.dmSize=sizeof(DEVMODEA);
    invalid_mode.dmFields=DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
    invalid_mode.dmPelsWidth=5111;
    invalid_mode.dmPelsHeight=1777;
    invalid_mode.dmBitsPerPel=32;
    base[10]=ChangeDisplaySettingsA(&invalid_mode,CDS_TEST);
    base[11]=GetSystemMetrics(SM_CXSCREEN);
    base[12]=GetSystemMetrics(SM_CYSCREEN);
    if(!read_mode(&restored,ENUM_CURRENT_SETTINGS))ExitProcess(2);
    base[13]=equal_mode(&initial,&restored);
    for(DWORD index=0; index<2048 && read_mode(&probe_mode,index); ++index) {
        if((probe_mode.dmPelsWidth!=initial.dmPelsWidth || probe_mode.dmPelsHeight!=initial.dmPelsHeight) &&
           probe_mode.dmBitsPerPel==initial.dmBitsPerPel &&
           probe_mode.dmDisplayOrientation==initial.dmDisplayOrientation) {
            base[14]=1;
            break;
        }
    }
    if(!base[14])ExitProcess(3);
    base[15]=probe_mode.dmPelsWidth;
    base[16]=probe_mode.dmPelsHeight;
    base[17]=probe_mode.dmBitsPerPel;
    base[18]=probe_mode.dmDisplayFrequency;

}
