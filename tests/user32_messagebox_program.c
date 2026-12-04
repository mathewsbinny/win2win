#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static WNDCLASSEXA descriptor;
static DWORD record[17];
static unsigned disabled, enabled;
static const char class_name[] = "Win2Win message owner class";

LRESULT CALLBACK fixture_window(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    if (message == WM_ENABLE) {
        if (wp) ++enabled;
        else ++disabled;
    }
    return DefWindowProcA(hwnd, message, wp, lp);
}

void probe(void) {
    const HINSTANCE instance = GetModuleHandleA(NULL);
    descriptor.cbSize = sizeof(descriptor);
    descriptor.lpfnWndProc = fixture_window;
    descriptor.hInstance = instance;
    descriptor.lpszClassName = class_name;
    if (!RegisterClassExA(&descriptor)) ExitProcess(1);
    const HWND owner = CreateWindowExA(0, class_name, "Fixture owner", WS_OVERLAPPED,
                                    20, 20, 160, 100, NULL, NULL, instance, NULL);
    if (!owner) ExitProcess(2);

    SetLastError(3456);
    record[0] = MessageBoxA(owner, "Win2Win message body", "Win2Win owned", MB_YESNOCANCEL);
    record[1] = GetLastError();
    record[2] = disabled != 0;
    record[3] = enabled != 0;
    record[4] = (GetWindowLongA(owner, GWL_STYLE) & WS_DISABLED) == 0;

    SetLastError(3457);
    record[5] = MessageBoxA(NULL, NULL, "Win2Win unowned", MB_OK);
    record[6] = GetLastError();

    DestroyWindow(owner);
    SetLastError(3458);
    record[7] = MessageBoxA(owner, "Invalid owner", "Win2Win invalid owner", MB_OK);
    record[8] = GetLastError();

    SetLastError(3459);
    record[9] = MessageBeep(MB_OK) != 0;
    record[10] = GetLastError();
    SetLastError(3460);
    record[11] = MessageBeep(MB_ICONEXCLAMATION) != 0;
    record[12] = GetLastError();
    SetLastError(3461);
    record[13] = MessageBeep((UINT)-1) != 0;
    record[14] = GetLastError();
    SetLastError(3462);
    record[15] = MessageBeep(0x0f00) != 0;
    record[16] = GetLastError();

    DWORD written;
    const HANDLE file = CreateFileA("messagebox.bin", GENERIC_WRITE, 0, NULL,
                                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, record, sizeof(record), &written, NULL) ||
        written != sizeof(record)) ExitProcess(3);
    if (!CloseHandle(file)) ExitProcess(4);
    ExitProcess(0);
}
