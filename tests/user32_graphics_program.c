
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static WNDCLASSEXA window_class;
static WINDOWPLACEMENT placement;
static unsigned char key_state[256];
static WORD ascii_output[2] = {0xace1, 0xfeca};
static unsigned paints;
static RECT area = {2, 2, 14, 14};
static RECT text_area = {0, 0, 24, 24};
static RECT calculated = {0, 0, 160, 100};
static DRAWTEXTPARAMS text_params = {sizeof(DRAWTEXTPARAMS), 0, 1, 2, 0};
static char modified[] = "abcdefghijklmnopqrst\0~~~~~";
static char message[] = "guest text";
static const char class_name[] = "Win2Win USER32 graphics fixture";
static COLORREF record[10];
static HANDLE window_ready, window_release;
static HWND worker_window;

LRESULT CALLBACK fixture_window(HWND window, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT paint;
        BeginPaint(window, &paint);
        EndPaint(window, &paint);
        ++paints;
        return 0;
    }
    return DefWindowProcA(window, msg, wparam, lparam);
}

#define VERIFY(condition, error) do { if (!(condition)) ExitProcess(error); } while (0)

static DWORD WINAPI verify_worker_window(void *parameter) {
    const HINSTANCE instance = GetModuleHandleA(NULL);
    const DWORD main_thread = (DWORD)(ULONG_PTR)parameter;
    const DWORD worker_thread = GetCurrentThreadId();
    const HWND window = CreateWindowExA(0, class_name, class_name, WS_OVERLAPPEDWINDOW,
        20, 20, 100, 100, NULL, NULL, instance, NULL);
    VERIFY(window && main_thread != worker_thread, 45);
    DWORD owner_process = 0;
    VERIFY(GetWindowThreadProcessId(window, &owner_process) == worker_thread, 46);
    VERIFY(owner_process == GetCurrentProcessId(), 47);
    worker_window = window;
    VERIFY(SetEvent(window_ready), 48);
    VERIFY(WaitForSingleObject(window_release, INFINITE) == WAIT_OBJECT_0, 52);
    VERIFY(DestroyWindow(window), 53);
    return 0;
}

void probe(void) {
    const HINSTANCE instance = GetModuleHandleA(NULL);
    window_class.cbSize = sizeof(WNDCLASSEXA);
    window_class.hInstance = instance;
    window_class.lpfnWndProc = fixture_window;
    window_class.lpszClassName = class_name;
    VERIFY(RegisterClassExA(&window_class), 10);
    const HWND window = CreateWindowExA(0, class_name, class_name,
        WS_OVERLAPPEDWINDOW, 20, 20, 144, 144, NULL, NULL, instance, NULL);
    VERIFY(window, 11);
    DWORD owner_process = 0;
    const DWORD owner_thread = GetWindowThreadProcessId(window, &owner_process);
    VERIFY(owner_thread && owner_thread == GetCurrentThreadId(), 41);
    VERIFY(owner_process == GetCurrentProcessId(), 42);
    VERIFY(GetWindowThreadProcessId(window, NULL) == owner_thread, 43);
    VERIFY(GetWindowThreadProcessId(NULL, &owner_process) == 0 &&
           owner_process == GetCurrentProcessId(), 44);
    window_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    window_release = CreateEventA(NULL, FALSE, FALSE, NULL);
    VERIFY(window_ready && window_release, 49);
    DWORD worker_thread = 0;
    const HANDLE worker = CreateThread(NULL, 0, verify_worker_window,
        (void *)(ULONG_PTR)owner_thread, 0, &worker_thread);
    VERIFY(worker && WaitForSingleObject(window_ready, INFINITE) == WAIT_OBJECT_0, 50);
    VERIFY(GetWindowThreadProcessId(worker_window, &owner_process) == worker_thread, 54);
    VERIFY(owner_process == GetCurrentProcessId(), 55);
    VERIFY(SetEvent(window_release) &&
           WaitForSingleObject(worker, INFINITE) == WAIT_OBJECT_0, 56);
    VERIFY(CloseHandle(worker) && CloseHandle(window_ready) && CloseHandle(window_release), 57);
    ShowWindow(window, SW_SHOWNOACTIVATE);

    SetActiveWindow(window);
    VERIFY(GetActiveWindow() == window, 12);
    if (SetForegroundWindow(window))
        VERIFY(GetForegroundWindow() == window, 13);

    VERIFY(RedrawWindow(window, &area, NULL, RDW_INVALIDATE|RDW_UPDATENOW), 14);
    VERIFY(paints != 0, 15);
    const HRGN region = CreateRectRgn(4, 4, 12, 12);
    VERIFY(region && RedrawWindow(window, NULL, region, RDW_INVALIDATE|RDW_UPDATENOW), 16);
    VERIFY(DeleteObject(region), 17);
    VERIFY(CloseWindow(window) && IsWindow(window), 18);
    placement.length = sizeof(placement);
    VERIFY(GetWindowPlacement(window, &placement) && placement.showCmd == SW_SHOWMINIMIZED, 19);
    ShowWindow(window, SW_SHOWNOACTIVATE);

    const HDC display = GetDC(window);
    const HDC memory = CreateCompatibleDC(display);
    const HBITMAP bitmap = CreateCompatibleBitmap(display, 32, 32);
    VERIFY(display && memory && bitmap, 20);
    const HGDIOBJ previous = SelectObject(memory, bitmap);
    VERIFY(previous && previous != HGDI_ERROR, 21);
    const HBRUSH white = GetStockObject(WHITE_BRUSH);
    const HBRUSH black = GetStockObject(BLACK_BRUSH);
    VERIFY(FillRect(memory, &area, white), 22);
    VERIFY(FrameRect(memory, &area, black), 23);
    VERIFY(GetPixel(memory, 2, 2) == RGB(0,0,0) &&
           GetPixel(memory, 3, 3) == RGB(255,255,255), 24);
    VERIFY(InvertRect(memory, &area), 25);
    VERIFY(GetPixel(memory, 2, 2) == RGB(255,255,255) &&
           GetPixel(memory, 3, 3) == RGB(0,0,0), 26);

    const HICON icon = LoadIconA(NULL, IDI_APPLICATION);
    VERIFY(icon && DrawIconEx(memory, 0, 0, icon, 16, 16, 0, NULL, DI_NORMAL), 27);
    record[0] = GetPixel(memory, 8, 8);
    record[1] = GetPixel(memory, 4, 4);
    record[2] = DrawTextExA(memory, message, -1, &calculated,
        DT_CALCRECT|DT_SINGLELINE, &text_params);
    VERIFY(record[2] > 0 && text_params.uiLengthDrawn == 10, 28);
    VERIFY(calculated.right > 0 && calculated.right < 160 && calculated.bottom > 0, 29);
    record[3] = calculated.right;
    record[4] = calculated.bottom;
    VERIFY(DrawTextExA(memory, modified, -1, &text_area,
        DT_SINGLELINE|DT_END_ELLIPSIS|DT_MODIFYSTRING, NULL), 30);
    VERIFY(modified[19] == 't' && modified[21] == '~', 31);
    record[5] = (unsigned char)modified[0] | ((unsigned char)modified[1] << 8) |
                ((unsigned char)modified[2] << 16) | ((unsigned char)modified[3] << 24);

    record[6] = MapVirtualKeyA(VK_SPACE, MAPVK_VK_TO_VSC);
    VERIFY(record[6] && MapVirtualKeyA(record[6], MAPVK_VSC_TO_VK) == VK_SPACE, 32);
    VERIFY(ToAscii(VK_SPACE, record[6], key_state, ascii_output, 0) == 1, 33);
    VERIFY(ascii_output[0] == 0xac20 && ascii_output[1] == 0xfeca, 34);
    VERIFY(ToAscii(VK_SHIFT, MapVirtualKeyA(VK_SHIFT, MAPVK_VK_TO_VSC),
                   key_state, ascii_output, 0) == 0, 35);
    record[7] = ascii_output[0];
    record[8] = ascii_output[1];
    const int no_keys = ToAscii(VK_SPACE, record[6], NULL, ascii_output, 0);
    record[9] = ((DWORD)no_keys << 16) | ascii_output[0];

    VERIFY(SelectObject(memory, previous) == bitmap, 37);
    VERIFY(DeleteObject(bitmap) && DeleteDC(memory) && ReleaseDC(window, display), 38);
    VERIFY(DestroyWindow(window) && UnregisterClassA(class_name, instance), 39);
    owner_process = 0x12345678u;
    SetLastError(0);
    VERIFY(GetWindowThreadProcessId(window, &owner_process) == 0 &&
           owner_process == 0x12345678u && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, 51);

    const HANDLE output = CreateFileA("graphics.bin", GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written;
    VERIFY(output != INVALID_HANDLE_VALUE &&
           WriteFile(output, record, sizeof(record), &written, NULL) &&
           written == sizeof(record) && CloseHandle(output), 40);
    ExitProcess(0);
}
