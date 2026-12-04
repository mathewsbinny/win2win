#include <windows.h>
#include <mmsystem.h>
#include <mmddk.h>

static WAVEFORMATEX format={WAVE_FORMAT_PCM,1,22050,44100,2,16,0};
static char pcm[2048];
static WAVEHDR header;
static WAVEOUTCAPSA caps;
static wchar_t interface_name[512];
static MMTIME position;

static UINT check(void) {
    if(!waveOutGetNumDevs())return 77;
    if(waveOutGetDevCapsA(0,&caps,sizeof caps) || !caps.szPname[0])return 11;
    DWORD size=0;
    MMRESULT status=waveOutMessage((HWAVEOUT)0,DRV_QUERYDEVICEINTERFACESIZE,(DWORD_PTR)&size,0);
    if(!status && size) {
        if(size>sizeof interface_name)return 12;
        if(waveOutMessage((HWAVEOUT)0,DRV_QUERYDEVICEINTERFACE,(DWORD_PTR)interface_name,size) || !interface_name[0])
            return 13;
    }
    if(waveOutOpen(NULL,WAVE_MAPPER,&format,0,0,WAVE_FORMAT_QUERY))return 14;
    HANDLE event=CreateEventA(NULL,TRUE,FALSE,NULL);
    if(!event)return 15;
    HWAVEOUT device=NULL;
    if(waveOutOpen(&device,WAVE_MAPPER,&format,(DWORD_PTR)event,0,CALLBACK_EVENT) || !device)return 16;

    DWORD volume=0;
    if(!waveOutGetVolume(device,&volume) && (caps.dwSupport&WAVECAPS_VOLUME))
        if(waveOutSetVolume(device,volume))return 17;
    position.wType=TIME_BYTES;
    if(waveOutGetPosition(device,&position,sizeof position))return 18;
    header.lpData=pcm;
    header.dwBufferLength=sizeof pcm;
    header.dwUser=0x4f3a4397;
    if(waveOutPrepareHeader(device,&header,sizeof header) || !(header.dwFlags&WHDR_PREPARED))return 19;
    if(waveOutPause(device) || !ResetEvent(event))return 20;
    if(waveOutWrite(device,&header,sizeof header) || !(header.dwFlags&WHDR_INQUEUE))return 21;
    if(waveOutUnprepareHeader(device,&header,sizeof header)!=WAVERR_STILLPLAYING ||
       waveOutClose(device)!=WAVERR_STILLPLAYING)return 22;
    if(waveOutRestart(device))return 23;
    while(!(header.dwFlags&WHDR_DONE)) {
        if(WaitForSingleObject(event,700)!=WAIT_OBJECT_0 || !ResetEvent(event))return 24;
    }
    if(header.dwFlags&WHDR_INQUEUE || header.dwUser!=0x4f3a4397)return 25;
    if(waveOutPause(device) || waveOutWrite(device,&header,sizeof header) || waveOutReset(device))return 26;
    while(!(header.dwFlags&WHDR_DONE)) {
        if(WaitForSingleObject(event,700)!=WAIT_OBJECT_0 || !ResetEvent(event))return 27;
    }
    if(waveOutUnprepareHeader(device,&header,sizeof header) || header.dwFlags&WHDR_PREPARED)return 28;
    if(waveOutClose(device) || !CloseHandle(event))return 29;
    return 0;
}

void probe(void) { ExitProcess(check()); }
