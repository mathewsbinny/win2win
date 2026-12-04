
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static COLORREF graphics[4];
static BITMAP bitmap_info;

#define VERIFY(condition, error) do { if (!(condition)) ExitProcess(error); } while (0)

static COLORREF bitmap_color(HDC dc, HBITMAP bitmap, int expected_width, int expected_height) {
    VERIFY(GetObjectA(bitmap, sizeof(bitmap_info), &bitmap_info) == sizeof(bitmap_info), 20);
    VERIFY(bitmap_info.bmWidth == expected_width && bitmap_info.bmHeight == expected_height, 21);
    const HGDIOBJ previous = SelectObject(dc, bitmap);
    VERIFY(previous && previous != HGDI_ERROR, 22);
    const COLORREF color = GetPixel(dc, 1, 1);
    VERIFY(SelectObject(dc, previous) == bitmap, 23);
    VERIFY(DeleteObject(bitmap), 24);
    return color;
}

void probe(void) {
    const HINSTANCE instance = GetModuleHandleA(NULL);
    const HDC display = GetDC(NULL);
    const HDC memory = CreateCompatibleDC(display);
    VERIFY(instance && display && memory, 10);

    const HBITMAP embedded = LoadBitmapA(instance, MAKEINTRESOURCEA(201));
    VERIFY(embedded, 11);
    graphics[0] = bitmap_color(memory, embedded, 4, 4);
    VERIFY(graphics[0] == RGB(0,255,0), 12);

    const HBITMAP resized = LoadImageA(instance, MAKEINTRESOURCEA(201), IMAGE_BITMAP, 8, 8, 0);
    VERIFY(resized, 13);
    graphics[1] = bitmap_color(memory, resized, 8, 8);
    VERIFY(graphics[1] == RGB(0,255,0), 14);

    const HBITMAP from_file = LoadImageA(NULL, "fixture.bmp", IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
    VERIFY(from_file, 15);
    graphics[2] = bitmap_color(memory, from_file, 4, 4);
    VERIFY(graphics[2] == RGB(0,255,0), 16);

    const HICON icon = LoadImageA(instance, MAKEINTRESOURCEA(101), IMAGE_ICON, 16, 16, 0);
    const HICON second = LoadImageA(instance, MAKEINTRESOURCEA(101), IMAGE_ICON, 16, 16, 0);
    VERIFY(icon && second && icon != second, 30);
    const HBITMAP surface = CreateCompatibleBitmap(display, 16, 16);
    const HGDIOBJ previous = SelectObject(memory, surface);
    VERIFY(surface && previous && DrawIconEx(memory,0,0,icon,16,16,0,NULL,DI_NORMAL), 31);
    graphics[3] = GetPixel(memory,8,8);
    VERIFY(graphics[3] == RGB(255,0,0), 32);
    VERIFY(DestroyIcon(icon) && DestroyIcon(second), 33);
    VERIFY(SelectObject(memory, previous) == surface && DeleteObject(surface), 34);

    const HICON shared = LoadImageA(instance, MAKEINTRESOURCEA(101), IMAGE_ICON, 0, 0,
                                  LR_DEFAULTSIZE|LR_SHARED);
    VERIFY(shared && LoadIconA(instance, MAKEINTRESOURCEA(101)) == shared, 35);
    const HCURSOR cursor = LoadCursorA(instance, MAKEINTRESOURCEA(103));
    VERIFY(cursor && LoadCursorA(instance, MAKEINTRESOURCEA(103)) == cursor, 39);
    const HCURSOR same_cursor = LoadImageA(instance, MAKEINTRESOURCEA(103), IMAGE_CURSOR,
                                           0, 0, LR_DEFAULTSIZE|LR_SHARED);
    VERIFY(same_cursor == cursor, 40);
    const HCURSOR named_cursor = LoadCursorA(instance, "NAMED_CURSOR");
    VERIFY(named_cursor && LoadCursorA(instance, "NAMED_CURSOR") == named_cursor, 41);
    const HCURSOR previous_cursor = SetCursor(cursor);
    VERIFY(SetCursor(named_cursor) == cursor && SetCursor(previous_cursor) == named_cursor, 42);
    VERIFY(!LoadCursorA(instance, MAKEINTRESOURCEA(999)), 43);
    VERIFY(!LoadBitmapA(instance, MAKEINTRESOURCEA(999)), 36);
    VERIFY(DeleteDC(memory) && ReleaseDC(NULL, display), 37);
    const HANDLE output = CreateFileA("graphics.bin", GENERIC_WRITE, 0, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written;
    VERIFY(output != INVALID_HANDLE_VALUE &&
           WriteFile(output, graphics, sizeof(graphics), &written, NULL) &&
           written == sizeof(graphics) && CloseHandle(output), 38);
    ExitProcess(0);
}
