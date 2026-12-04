#include <windows.h>
#include <mmsystem.h>

static WAVEFORMATEX format={WAVE_FORMAT_PCM,1,22050,44100,2,16,0};
static char silence[2048];
static WAVEHDR headers[2];
static HANDLE completed;
static HWND window;
static WNDCLASSEXA window_class;
static MSG message;
static volatile DWORD count, opened, closed, failed, window_message;
static volatile HWAVEOUT notified_device;

void CALLBACK waveform_callback(HWAVEOUT device,UINT event,DWORD_PTR instance,DWORD_PTR first,DWORD_PTR second) {
    if(instance!=0x52a91f70 || second) {failed=1;return;}
    if(event==WOM_OPEN) {
        notified_device=device;
        if(first)failed=2;
        ++opened;
    } else if(event==WOM_DONE) {
        const WAVEHDR* expected=&headers[count==0?1:0];
        if(device!=notified_device || (WAVEHDR*)first!=expected || !(expected->dwFlags&WHDR_DONE))failed=3;
        ++count;
        SetEvent(completed);
    } else if(event==WOM_CLOSE) {
        if(device!=notified_device || first)failed=4;
        ++closed;
    }
}

LRESULT CALLBACK waveform_window(HWND hwnd,UINT event,WPARAM first,LPARAM second) {
    if(event>=MM_WOM_OPEN && event<=MM_WOM_DONE) {
        if(!(HWAVEOUT)first || (event==MM_WOM_DONE?(WAVEHDR*)second!=&headers[0]:second!=0))failed=5;
        window_message=event;
        return 0;
    }
    return DefWindowProcA(hwnd,event,first,second);
}

static void init_header(WAVEHDR* header) {
    header->lpData=silence;
    header->dwBufferLength=sizeof silence;
    header->dwFlags=0;
}

static UINT verify_function(void) {
    HWAVEOUT device=0;
    completed=CreateEventA(0,FALSE,FALSE,0);
    if(!completed)return 10;
    if(waveOutOpen(&device,WAVE_MAPPER,&format,(DWORD_PTR)waveform_callback,0x52a91f70,CALLBACK_FUNCTION) ||
       !device || device!=notified_device || opened!=1 || failed)return 11;
    init_header(&headers[1]);
    init_header(&headers[0]);
    if(waveOutPrepareHeader(device,&headers[1],sizeof(WAVEHDR)) ||
       waveOutPrepareHeader(device,&headers[0],sizeof(WAVEHDR)))return 12;
    if(waveOutWrite(device,&headers[1],sizeof(WAVEHDR)) ||
       waveOutWrite(device,&headers[0],sizeof(WAVEHDR)))return 13;
    DWORD attempts=0;
    while(count!=2 && attempts++<3) {
        if(WaitForSingleObject(completed,700)!=WAIT_OBJECT_0)return 14;
    }
    if(count!=2 || failed)return 15;
    if(waveOutUnprepareHeader(device,&headers[1],sizeof(WAVEHDR)) ||
       waveOutUnprepareHeader(device,&headers[0],sizeof(WAVEHDR)))return 16;
    if(waveOutClose(device) || closed!=1 || failed || !CloseHandle(completed))return 17;
    return 0;
}

static int receive(HWND receiver,UINT expected,HWAVEOUT device) {
    if(GetMessageA(&message,receiver,MM_WOM_OPEN,MM_WOM_DONE)<=0 ||
       message.message!=expected || message.hwnd!=receiver || (HWAVEOUT)message.wParam!=device)return 0;
    if(expected==MM_WOM_DONE && ((WAVEHDR*)message.lParam!=&headers[0] || !(headers[0].dwFlags&WHDR_DONE)))return 0;
    if(receiver) {
        DispatchMessageA(&message);
        if(window_message!=expected || failed)return 0;
    }
    return 1;
}

static UINT verify_messages(HWND receiver,DWORD_PTR target,DWORD mode) {
    HWAVEOUT device=0;
    if(waveOutOpen(&device,WAVE_MAPPER,&format,target,0,mode) || !device)return 20;
    if(!receive(receiver,MM_WOM_OPEN,device))return 21;
    init_header(&headers[0]);
    if(waveOutPrepareHeader(device,&headers[0],sizeof(WAVEHDR)) ||
       waveOutWrite(device,&headers[0],sizeof(WAVEHDR)))return 22;
    if(!receive(receiver,MM_WOM_DONE,device))return 23;
    if(waveOutUnprepareHeader(device,&headers[0],sizeof(WAVEHDR)) || waveOutClose(device))return 24;
    if(!receive(receiver,MM_WOM_CLOSE,device))return 25;
    return 0;
}

static UINT verify(void) {
    if(!waveOutGetNumDevs())return 77;
    UINT result=verify_function();
    if(result)return result;
    window_class.cbSize=sizeof window_class;
    window_class.hInstance=GetModuleHandleA(NULL);
    window_class.lpfnWndProc=waveform_window;
    window_class.lpszClassName="Win2WinWaveCallbackFixture";
    if(!RegisterClassExA(&window_class))return 30;
    window=CreateWindowExA(0,window_class.lpszClassName,"Win2Win waveform notifications",
        WS_OVERLAPPEDWINDOW,0,0,100,100,NULL,NULL,window_class.hInstance,NULL);
    if(!window)return 31;
    result=verify_messages(window,(DWORD_PTR)window,CALLBACK_WINDOW);
    if(result || !DestroyWindow(window))return result?result:32;
    PeekMessageA(&message,NULL,0,0,PM_NOREMOVE);
    result=verify_messages(NULL,GetCurrentThreadId(),CALLBACK_THREAD);
    return result?result+20u:0;
}
void probe(void) { ExitProcess(verify()); }
