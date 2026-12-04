#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static const char class_name[] = "Win2Win hidden dialog item fixture";
static WNDCLASSEXA descriptor;
static HWND noticed_child;
static unsigned create_notices;
static unsigned destroy_notices;
static unsigned noticed_id;
static DWORD result_record[192];
static unsigned next_result;
static char narrow_text[12];
static WCHAR wide_text[12];

LRESULT CALLBACK fixture_window(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    if (message == WM_PARENTNOTIFY) {
        if (LOWORD(wp) == WM_CREATE) {
            noticed_child = (HWND)lp;
            noticed_id = HIWORD(wp);
            ++create_notices;
        } else if (LOWORD(wp) == WM_DESTROY) {
            ++destroy_notices;
        }
    }
    return DefWindowProcA(window, message, wp, lp);
}

static void mark(DWORD value) {
    result_record[next_result++] = value;
}

static void get_a(HWND parent, int id, int maximum) {
    for (unsigned i = 0; i < 12; ++i) narrow_text[i] = 0x5a;
    SetLastError(0x3456);
    UINT value = GetDlgItemTextA(parent, id, narrow_text, maximum);
    DWORD error = GetLastError();
    mark(value);
    mark(error);
    for (unsigned i = 0; i < 12; ++i) mark((unsigned char)narrow_text[i]);
}

static void get_w(HWND parent, int id, int maximum) {
    for (unsigned i = 0; i < 12; ++i) wide_text[i] = 0x5a5a;
    SetLastError(0x3456);
    UINT value = GetDlgItemTextW(parent, id, wide_text, maximum);
    DWORD error = GetLastError();
    mark(value);
    mark(error);
    for (unsigned i = 0; i < 12; ++i) mark(wide_text[i]);
}

#define VERIFY(value, error) do { if (!(value)) ExitProcess(error); } while (0)

void probe(void) {
    HINSTANCE instance = GetModuleHandleA(NULL);
    descriptor.cbSize = sizeof(descriptor);
    descriptor.lpfnWndProc = fixture_window;
    descriptor.hInstance = instance;
    descriptor.lpszClassName = class_name;
    VERIFY(RegisterClassExA(&descriptor), 1);
    HWND parent = CreateWindowExA(0, class_name, "", WS_OVERLAPPED,
        20, 20, 100, 100, NULL, NULL, instance, NULL);
    VERIFY(parent, 2);
    HWND child = CreateWindowExA(0, class_name, "Alpha", WS_CHILD,
        0, 0, 40, 40, parent, (HMENU)(INT_PTR)101, instance, NULL);
    VERIFY(child && create_notices == 1 && noticed_child == child && noticed_id == 101, 3);
    HWND other = CreateWindowExA(0, class_name, "Other", WS_CHILD,
        1, 1, 40, 40, parent, (HMENU)(INT_PTR)-17, instance, NULL);
    VERIFY(other && create_notices == 2 && noticed_child == other, 4);

    SetLastError(0x3456);
    VERIFY(GetDlgItem(parent, 101) == child, 5);
    mark(GetLastError());
    VERIFY(GetDlgItem(parent, -17) == other, 6);
    mark(GetLastError());
    SetLastError(0x3456);
    VERIFY(GetDlgItem(parent, 999) == NULL, 7);
    mark(GetLastError());
    SetLastError(0x3456);
    VERIFY(GetDlgItem((HWND)1, 101) == NULL, 8);
    mark(GetLastError());

    get_a(parent, 101, 12);
    get_a(parent, 101, 3);
    get_a(parent, 101, 1);
    get_a(parent, 101, 0);
    get_a(parent, 999, 12);
    get_a((HWND)1, 101, 12);
    SetLastError(0x3456);
    VERIFY(SetDlgItemTextA(parent, 101, "\xe9" "cho"), 9);
    mark(GetLastError());
    get_a(parent, 101, 12);
    get_w(parent, 101, 12);
    get_w(parent, 101, 2);
    get_w(parent, 999, 12);
    SetLastError(0x3456);
    VERIFY(SetDlgItemTextA(parent, 999, "Missing") == FALSE, 10);
    mark(GetLastError());
    SetLastError(0x3456);
    VERIFY(SetDlgItemTextA(parent, 101, NULL), 11);
    mark(GetLastError());
    get_w(parent, 101, 12);

    VERIFY(DestroyWindow(child) && destroy_notices == 1, 12);
    VERIFY(GetDlgItem(parent, 101) == NULL, 13);
    VERIFY(DestroyWindow(parent) && !IsWindow(other), 14);
    VERIFY(UnregisterClassA(class_name, instance), 15);

    HANDLE file = CreateFileA("dialog-items.bin", GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    VERIFY(file != INVALID_HANDLE_VALUE, 16);
    DWORD written;
    const DWORD bytes = next_result * sizeof(DWORD);
    VERIFY(WriteFile(file, result_record, bytes, &written, NULL) &&
        written == bytes && CloseHandle(file), 17);
    ExitProcess(0);
}
