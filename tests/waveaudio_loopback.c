#include <windows.h>
#include <mmsystem.h>

static WAVEFORMATEX format={WAVE_FORMAT_PCM,1,22050,44100,2,16,0};
static WAVEINCAPSA input_caps;
static WAVEOUTCAPSA output_caps;
static WAVEHDR input_header,output_header;
static char silence[16384];
static unsigned char received[4096];

static HANDLE capture_event;
static volatile unsigned capture_completed;
static volatile unsigned capture_failed;

void CALLBACK capture_callback(HWAVEIN device,UINT event,DWORD_PTR instance,DWORD_PTR first,DWORD_PTR second) {
    (void)device;
    if(instance!=0x81ac5250 || second)capture_failed=1;
    if(event==WIM_DATA) {
        if((WAVEHDR*)first!=&input_header || !(input_header.dwFlags&WHDR_DONE) ||
            input_header.dwBytesRecorded!=sizeof received)capture_failed=1;
        capture_completed=1;
        SetEvent(capture_event);
    }
}


static int starts_with(const char* name,const char* prefix) {
    while(*prefix && *name++==*prefix)++prefix;
    return *prefix==0;
}

static UINT verify(void) {
    const UINT input_count=waveInGetNumDevs(),output_count=waveOutGetNumDevs();
    UINT input=0,output=0;
    while(input<input_count) {
        if(!waveInGetDevCapsA(input,&input_caps,sizeof input_caps) &&
            starts_with(input_caps.szPname,"Microphone (Steam Streaming Mic")) break;
        ++input;
    }
    while(output<output_count) {
        if(!waveOutGetDevCapsA(output,&output_caps,sizeof output_caps) &&
            starts_with(output_caps.szPname,"Speakers (Steam Streaming Micro")) break;
        ++output;
    }
    // Never fall back to the default playback or recording endpoint.
    if(input==input_count || output==output_count)return 77;
    HANDLE event=CreateEventA(NULL,FALSE,FALSE,NULL);
    if(!event)return 11;
    capture_event=event;
    HWAVEIN capture=NULL;
    HWAVEOUT playback=NULL;
    if(waveInOpen(&capture,input,&format,(DWORD_PTR)capture_callback,0x81ac5250,CALLBACK_FUNCTION))return 12;
    if(waveOutOpen(&playback,output,&format,0,0,CALLBACK_NULL))return 13;

    received[0]=0x5b;
    received[sizeof received-1]=0x7d;
    input_header.lpData=(char*)received;
    input_header.dwBufferLength=sizeof received;
    output_header.lpData=silence;
    output_header.dwBufferLength=sizeof silence;
    if(waveInPrepareHeader(capture,&input_header,sizeof input_header) ||
       waveOutPrepareHeader(playback,&output_header,sizeof output_header))return 14;
    if(!ResetEvent(event) ||
       waveInAddBuffer(capture,&input_header,sizeof input_header) ||
       waveInStart(capture))return 15;
    if(waveOutWrite(playback,&output_header,sizeof output_header))return 16;
    for(unsigned n=0;!capture_completed && n<3;++n)
        if(WaitForSingleObject(event,650)!=WAIT_OBJECT_0)return 17;
    if(!capture_completed || capture_failed || !(input_header.dwFlags&WHDR_DONE) ||
       input_header.dwBytesRecorded!=sizeof received ||
       (received[0]==0x5b && received[sizeof received-1]==0x7d))return 18;
    if(waveInStop(capture) || waveOutReset(playback))return 19;
    if(waveInUnprepareHeader(capture,&input_header,sizeof input_header) ||
       waveOutUnprepareHeader(playback,&output_header,sizeof output_header))return 20;
    if(waveInClose(capture) || waveOutClose(playback) || !CloseHandle(event))return 21;
    return 0;
}
void probe(void) { ExitProcess(verify()); }
