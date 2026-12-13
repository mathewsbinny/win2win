#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <dsound.h>

static DWORD record[128];
static DWORD used;
static const GUID invalid_guid={0x12345678,0xabcd,0x4321,{0x87,0x65,0x43,0x21,0,1,2,3}};
static DWORD listed;
static DWORD listed_guid;
static DWORD contexts;

/* Keep this fixture freestanding when MSVC lowers zero initialization. */
void *__cdecl memset(void *buffer,int value,size_t count){
    volatile unsigned char *bytes=(volatile unsigned char*)buffer;
    while(count--)*bytes++=(unsigned char)value;
    return buffer;
}

static void observe(DWORD value){record[used++]=value;}
static BOOL CALLBACK first_endpoint(LPGUID guid,LPCSTR description,LPCSTR module,LPVOID context){
    ++listed;
    listed_guid+=guid!=NULL;
    contexts+=(description && *description && module && context==(LPVOID)0x11223344);
    return FALSE;
}

static BOOL CALLBACK all_endpoints(LPGUID guid,LPCSTR description,LPCSTR module,LPVOID context){
    ++listed;
    listed_guid+=guid!=NULL;
    contexts+=(description && *description && module && context==(LPVOID)0x33445566);
    return TRUE;
}

static __declspec(noinline) HRESULT enumerate_all(void) {
    return DirectSoundEnumerateA(all_endpoints,(LPVOID)0x33445566);
}

LRESULT CALLBACK DirectSoundFixtureWindow(HWND window,UINT message,WPARAM wp,LPARAM lp) {
    return DefWindowProcA(window,message,wp,lp);
}

static void finish(void){
    DWORD written;
    HANDLE file=CreateFileA("directsound.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,record,used*sizeof(record[0]),&written,NULL) ||
       written!=used*sizeof(record[0]))ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}

void __cdecl probe(void){
    IDirectSound *device=NULL,*round_trip=NULL,*unchanged=(IDirectSound*)0x55667788;
    IDirectSoundBuffer *buffer=NULL,*duplicate=NULL;
    IUnknown *unknown=NULL;
    GUID output=invalid_guid;
    HRESULT status;
    DWORD stack_before, stack_after;
    DSCAPS capabilities={sizeof(DSCAPS)};
    DSCAPS bad_capabilities={4};
    DSBCAPS buffer_capabilities={sizeof(DSBCAPS)};
    WAVEFORMATEX format={WAVE_FORMAT_PCM,1,22050,44100,2,16,0};
    WAVEFORMATEX actual={0};
    DSBUFFERDESC description={sizeof(DSBUFFERDESC),DSBCAPS_LOCSOFTWARE|DSBCAPS_CTRLVOLUME|
          DSBCAPS_CTRLPAN|DSBCAPS_CTRLFREQUENCY,4096,0,&format,{0}};
    DWORD count=0,frequency=0,state=0,play=0,write=0;
    LONG volume=0,pan=0;
    void *a=NULL,*b=NULL;
    DWORD na=0,nb=0,j;
    WNDCLASSEXA klass={sizeof(WNDCLASSEXA)};
    HWND window;
    observe(DirectSoundEnumerateA(first_endpoint,(LPVOID)0x11223344));
    observe(listed);observe(listed_guid);observe(contexts);
    listed=listed_guid=contexts=0;
    observe(enumerate_all());
    observe(listed_guid>=1);observe(contexts==listed);
    observe(DirectSoundEnumerateA(NULL,NULL));
    __asm mov stack_before, esp
    status=GetDeviceID(NULL,&output);
    __asm mov stack_after, esp
    if(stack_before!=stack_after)ExitProcess(4);
    observe(status);observe(output.Data1);
    observe(GetDeviceID(&invalid_guid,&output));observe(output.Data1);
    observe(GetDeviceID(&DSDEVID_DefaultPlayback,&output));
    observe(output.Data1!=invalid_guid.Data1);
    observe(DirectSoundCreate(NULL,NULL,NULL));
    observe(DirectSoundCreate(NULL,&unchanged,(IUnknown*)1));observe(unchanged==(IDirectSound*)0x55667788);
    observe(DirectSoundCreate(&invalid_guid,&unchanged,NULL));observe(unchanged==(IDirectSound*)0x55667788);

    __asm mov stack_before, esp
    status=DirectSoundCreate(NULL,&device,NULL);
    __asm mov stack_after, esp
    if(stack_before!=stack_after)ExitProcess(5);
    if(status==DSERR_NODRIVER)ExitProcess(77);
    observe(status);
    if(FAILED(status) || !device)ExitProcess(2);
    observe(IDirectSound_QueryInterface(device,&IID_IUnknown,(void**)&unknown));
    observe((void*)unknown==(void*)device);
    observe(IUnknown_AddRef(unknown));
    observe(IUnknown_Release(unknown));
    observe(IUnknown_QueryInterface(unknown,&IID_IDirectSound,(void**)&round_trip));
    observe(round_trip==device);
    if(round_trip)observe(IDirectSound_Release(round_trip));
    observe(IUnknown_Release(unknown));
    observe(IDirectSound_AddRef(device));
    observe(IDirectSound_Release(device));
    unknown=(IUnknown*)0x55667788;
    observe(IDirectSound_QueryInterface(device,&invalid_guid,(void**)&unknown));observe(unknown==NULL);
    observe(IDirectSound_GetCaps(device,&capabilities));observe(capabilities.dwMinSecondarySampleRate>0);
    observe(IDirectSound_GetCaps(device,&bad_capabilities));
    observe(IDirectSound_GetSpeakerConfig(device,&state));
    observe(IDirectSound_SetCooperativeLevel(device,NULL,DSSCL_NORMAL));
    observe(IDirectSound_SetCooperativeLevel(device,GetDesktopWindow(),DSSCL_PRIORITY));

    klass.lpfnWndProc=DirectSoundFixtureWindow;
    klass.hInstance=GetModuleHandleA(NULL);
    klass.lpszClassName="Win2WinDirectSoundFixture";
    if(!RegisterClassExA(&klass))ExitProcess(3);
    window=CreateWindowExA(0,klass.lpszClassName,"DirectSound fixture",WS_POPUP,
                         0,0,64,64,NULL,NULL,klass.hInstance,NULL);
    if(!window)ExitProcess(4);
    observe(IDirectSound_SetCooperativeLevel(device,window,DSSCL_NORMAL));
    status=IDirectSound_CreateSoundBuffer(device,&description,&buffer,NULL);
    observe(status);
    if(FAILED(status) || !buffer)ExitProcess(5);
    observe(IDirectSoundBuffer_GetCaps(buffer,&buffer_capabilities));
    observe(buffer_capabilities.dwBufferBytes);
    observe(IDirectSoundBuffer_GetFormat(buffer,NULL,0,NULL));
    observe(IDirectSoundBuffer_GetFormat(buffer,NULL,0,&count));observe(count);
    observe(IDirectSoundBuffer_GetFormat(buffer,&actual,sizeof(actual),&count));
    observe(count);observe(actual.wFormatTag);observe(actual.nSamplesPerSec);observe(actual.wBitsPerSample);
    observe(IDirectSoundBuffer_SetVolume(buffer,-525));
    observe(IDirectSoundBuffer_GetVolume(buffer,&volume));observe(volume);
    observe(IDirectSoundBuffer_SetPan(buffer,125));
    observe(IDirectSoundBuffer_GetPan(buffer,&pan));observe(pan);
    observe(IDirectSoundBuffer_SetFrequency(buffer,16000));
    observe(IDirectSoundBuffer_GetFrequency(buffer,&frequency));observe(frequency);
    observe(IDirectSoundBuffer_SetCurrentPosition(buffer,128));
    observe(IDirectSoundBuffer_GetCurrentPosition(buffer,&play,&write));observe(play==128);
    observe(IDirectSoundBuffer_GetStatus(buffer,&state));observe(state&DSBSTATUS_PLAYING);

    status=IDirectSoundBuffer_Lock(buffer,4080,32,&a,&na,&b,&nb,0);
    observe(status);observe(na);observe(nb);
    if(FAILED(status) || !a || !b)ExitProcess(6);
    for(j=0;j<na;++j)((BYTE*)a)[j]=(BYTE)(0x12+j);
    for(j=0;j<nb;++j)((BYTE*)b)[j]=(BYTE)(0x51+j);
    observe(IDirectSoundBuffer_Unlock(buffer,a,na,b,nb));
    a=b=NULL;na=nb=0;
    status=IDirectSoundBuffer_Lock(buffer,4080,32,&a,&na,&b,&nb,0);
    observe(status);
    if(FAILED(status))ExitProcess(7);
    observe(((BYTE*)a)[0]);observe(((BYTE*)a)[na-1]);
    observe(((BYTE*)b)[0]);observe(((BYTE*)b)[nb-1]);
    observe(IDirectSoundBuffer_Unlock(buffer,a,na,b,nb));

    observe(IDirectSound_DuplicateSoundBuffer(device,buffer,&duplicate));
    if(!duplicate)ExitProcess(8);
    observe(IDirectSoundBuffer_Release(duplicate));
    observe(IDirectSoundBuffer_Release(buffer));
    observe(IDirectSound_Release(device));
    DestroyWindow(window);
    finish();
}
