#include <windows.h>
#include <mmsystem.h>
#include <mmddk.h>

static WAVEFORMATEX format={WAVE_FORMAT_PCM,1,22050,44100,2,16,0};
static char destination[128];
static WAVEHDR header;
static WAVEINCAPSA caps;
static wchar_t interface_name[512];
static MMTIME position;

static UINT check(void) {
    if(!waveInGetNumDevs())return 77;
    if(waveInGetDevCapsA(0,&caps,sizeof caps) || !caps.szPname[0])return 11;
    DWORD size=0;
    MMRESULT status=waveInMessage((HWAVEIN)0,DRV_QUERYDEVICEINTERFACESIZE,(DWORD_PTR)&size,0);
    if(!status && size) {
        if(size>sizeof interface_name)return 12;
        if(waveInMessage((HWAVEIN)0,DRV_QUERYDEVICEINTERFACE,(DWORD_PTR)interface_name,size) || !interface_name[0])
            return 13;
    }
    if(waveInOpen(NULL,WAVE_MAPPER,&format,0,0,WAVE_FORMAT_QUERY))return 14;
    if(waveInStart(NULL)!=MMSYSERR_INVALHANDLE)return 15;
    HANDLE event=CreateEventA(NULL,TRUE,FALSE,NULL);
    if(!event)return 16;
    HWAVEIN device=NULL;
    if(waveInOpen(&device,WAVE_MAPPER,&format,(DWORD_PTR)event,0,CALLBACK_EVENT) || !device)return 17;

    position.wType=TIME_BYTES;
    status=waveInGetPosition(device,&position,sizeof position);
    if(status!=MMSYSERR_NOERROR && status!=MMSYSERR_NOTSUPPORTED)return 18;
    if(!status && position.wType==TIME_BYTES && position.u.cb)return 19;
    if(waveInStop(device))return 20;
    destination[0]=0x53;
    destination[sizeof destination-1]=0x44;
    header.lpData=destination;
    header.dwBufferLength=sizeof destination;
    header.dwUser=0x27acf69d;
    if(waveInPrepareHeader(device,&header,sizeof header) || !(header.dwFlags&WHDR_PREPARED))return 21;
    if(!ResetEvent(event))return 22;
    if(waveInAddBuffer(device,&header,sizeof header) || !(header.dwFlags&WHDR_INQUEUE))return 23;
    if(waveInUnprepareHeader(device,&header,sizeof header)!=WAVERR_STILLPLAYING ||
       waveInClose(device)!=WAVERR_STILLPLAYING)return 24;
    // Reclaim a queued buffer before starting the device. This records no audio.
    if(waveInReset(device))return 25;
    while(!(header.dwFlags&WHDR_DONE)) {
        if(WaitForSingleObject(event,700)!=WAIT_OBJECT_0 || !ResetEvent(event))return 26;
    }
    if(header.dwFlags&WHDR_INQUEUE || header.dwBytesRecorded || header.dwUser!=0x27acf69d ||
       destination[0]!=0x53 || destination[sizeof destination-1]!=0x44)return 27;
    if(waveInUnprepareHeader(device,&header,sizeof header) || header.dwFlags&WHDR_PREPARED)return 28;
    if(waveInClose(device) || !CloseHandle(event))return 29;
    return 0;
}

void probe(void) { ExitProcess(check()); }
