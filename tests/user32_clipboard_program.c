#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// This original PE32 probe is consumed by Win2Win's guest-local backend.
// Its test driver deliberately never executes the input as a native program.
#define CHECK(condition, error) do { if (!(condition)) ExitProcess(error); } while (0)
static const char class_name[] = "Win2Win clipboard fixture";
static WNDCLASSEXA window_class;
static unsigned notifications;

LRESULT CALLBACK fixture_window(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_DESTROYCLIPBOARD) {
        ++notifications;
        return 0;
    }
    return DefWindowProcA(window, message, wparam, lparam);
}

DWORD WINAPI contender(void *unused) {
    (void)unused;
    CHECK(!OpenClipboard(NULL) && GetLastError() == ERROR_ACCESS_DENIED, 10);
    CHECK(!CloseClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, 11);
    return 0;
}

DWORD WINAPI thread_leaves_clipboard_open(void *unused) {
    (void)unused;
    CHECK(OpenClipboard(NULL), 12);
    // The guest worker's exit must release its open clipboard session.
    return 0;
}

static HGLOBAL text_block(char initial) {
    const HGLOBAL handle = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 2);
    CHECK(handle, 13);
    char * const text = (char *)GlobalLock(handle);
    CHECK(text, 14);
    text[0] = initial;
    text[1] = 0;
    CHECK(!GlobalUnlock(handle) && GetLastError() == ERROR_SUCCESS, 15);
    return handle;
}

static void run_worker(LPTHREAD_START_ROUTINE procedure) {
    const HANDLE thread = CreateThread(NULL, 0, procedure, NULL, 0, NULL);
    CHECK(thread && WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0 &&
          CloseHandle(thread), 16);
}

void probe(void) {
    const HINSTANCE instance = GetModuleHandleA(NULL);
    window_class.cbSize = sizeof(window_class);
    window_class.hInstance = instance;
    window_class.lpfnWndProc = fixture_window;
    window_class.lpszClassName = class_name;
    CHECK(RegisterClassExA(&window_class), 17);
    const HWND window = CreateWindowExA(0, class_name, "", WS_OVERLAPPEDWINDOW,
        0, 0, 50, 50, NULL, NULL, instance, NULL);
    CHECK(window, 18);
    CHECK(!OpenClipboard((HWND)(ULONG_PTR)123) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, 19);
    CHECK(!EmptyClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, 20);
    CHECK(!CloseClipboard() && GetLastError() == ERROR_CLIPBOARD_NOT_OPEN, 21);

    const HGLOBAL first = text_block('A');
    CHECK(OpenClipboard(NULL) && EmptyClipboard(), 22);
    CHECK(!SetClipboardData(CF_TEXT, first) && GetLastError() == ERROR_ACCESS_DENIED, 23);
    CHECK(GlobalSize(first) == 2 && CloseClipboard(), 24);

    CHECK(OpenClipboard(window), 25);
    CHECK(!SetClipboardData(CF_TEXT, first), 26);
    run_worker(contender);
    CHECK(EmptyClipboard(), 27);
    CHECK(!SetClipboardData(CF_TEXT, NULL) && GetLastError() == ERROR_NOT_SUPPORTED, 28);
    {
        const HLOCAL local = LocalAlloc(LMEM_MOVEABLE, 2);
        CHECK(local && !SetClipboardData(CF_TEXT, local) && !LocalFree(local), 29);
    }
    CHECK(SetClipboardData(CF_TEXT, first) == first, 30);
    const char *const text = (const char *)GlobalLock(first);
    CHECK(text && text[0] == 'A' && text[1] == 0, 31);
    CHECK(!GlobalUnlock(first) && GetLastError() == ERROR_SUCCESS, 32);
    CHECK(GlobalFree(first) == first && GetLastError() == ERROR_ACCESS_DENIED, 33);
    CHECK(!GlobalReAlloc(first, 32, GMEM_MOVEABLE) && GetLastError() == ERROR_ACCESS_DENIED, 34);

    const HGLOBAL second = text_block('B');
    CHECK(SetClipboardData(CF_TEXT, second) == second && !GlobalSize(first), 35);
    CHECK(CloseClipboard(), 36);
    run_worker(thread_leaves_clipboard_open);
    CHECK(OpenClipboard(window), 37);
    CHECK(EmptyClipboard() && notifications == 1 && !GlobalSize(second), 38);

    const HGLOBAL third = text_block('C');
    CHECK(SetClipboardData(CF_TEXT, third) == third, 39);
    CHECK(DestroyWindow(window), 40);
    CHECK(GlobalSize(third) == 2 && OpenClipboard(NULL) && EmptyClipboard(), 41);
    CHECK(!GlobalSize(third) && CloseClipboard(), 42);
    CHECK(UnregisterClassA(class_name, instance), 43);
    ExitProcess(0);
}
