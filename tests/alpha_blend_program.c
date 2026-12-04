
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

enum { width = 6, height = 4, pixel_count = width * height };
#define VERIFY(condition, code) do { if (!(condition)) ExitProcess(code); } while (0)

struct Surface {
    HDC dc;
    HBITMAP bitmap;
    HGDIOBJ previous;
    DWORD *pixels;
};

struct Record {
    DWORD result;
    DWORD error;
    DWORD pixels[pixel_count];
};

static struct Record records[12];
static struct Surface source, destination;

static void open_surface(struct Surface *surface) {
    BITMAPINFO info;
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    info.bmiHeader.biSizeImage = width * height * 4;
    info.bmiHeader.biXPelsPerMeter = 0;
    info.bmiHeader.biYPelsPerMeter = 0;
    info.bmiHeader.biClrUsed = 0;
    info.bmiHeader.biClrImportant = 0;
    surface->dc = CreateCompatibleDC(NULL);
    surface->bitmap = CreateDIBSection(surface->dc, &info, DIB_RGB_COLORS,
                                          (void **)&surface->pixels, NULL, 0);
    VERIFY(surface->dc && surface->bitmap && surface->pixels, 3);
    surface->previous = SelectObject(surface->dc, surface->bitmap);
    VERIFY(surface->previous && surface->previous != HGDI_ERROR, 4);
}

static void reset_destination(void) {
    VERIFY(GdiFlush(), 5);
    for (unsigned index = 0; index < pixel_count; ++index)
        destination.pixels[index] = 0xff143228u + index * 0x010101u;
}

static void blend(unsigned record, HDC dest, int x, int y, int w, int h,
                  HDC src, int sx, int sy, int sw, int sh, BLENDFUNCTION mode) {
    SetLastError(0x2e1u);
    records[record].result = AlphaBlend(dest, x, y, w, h, src, sx, sy, sw, sh, mode) != FALSE;
    records[record].error = GetLastError();
    VERIFY(GdiFlush(), 6);
    for (unsigned index = 0; index < pixel_count; ++index)
        records[record].pixels[index] = destination.pixels[index];
}

static void close_surface(const struct Surface *surface) {
    VERIFY(SelectObject(surface->dc, surface->previous) == surface->bitmap, 7);
    VERIFY(DeleteObject(surface->bitmap) && DeleteDC(surface->dc), 8);
}

void probe(void) {
    open_surface(&source);
    open_surface(&destination);
    for (unsigned index = 0; index < pixel_count; ++index) {
        const DWORD alpha = 96 + index * 6;
        const DWORD pixel = (alpha << 24) | (alpha / 2 << 16) |
                            (alpha / 4 << 8) | (alpha / 8);
        source.pixels[index] = pixel;
    }
    reset_destination();

    BLENDFUNCTION mode;
    mode.BlendOp = AC_SRC_OVER;
    mode.BlendFlags = 0;
    mode.SourceConstantAlpha = 128;
    mode.AlphaFormat = 0;
    blend(0, destination.dc, 1, 1, 4, 2, source.dc, 1, 1, 4, 2, mode);
    VERIFY(records[0].result && records[0].pixels[0] == 0xff143228u &&
           records[0].pixels[7] != 0xff1b392fu, 10);

    reset_destination();
    mode.SourceConstantAlpha = 255;
    mode.AlphaFormat = AC_SRC_ALPHA;
    blend(1, destination.dc, 0, 0, 6, 4, source.dc, 0, 0, 6, 4, mode);
    VERIFY(records[1].result && records[1].pixels[0] != 0xff143228u, 11);

    reset_destination();
    const HRGN clip = CreateRectRgn(1, 1, 5, 3);
    VERIFY(clip && SelectClipRgn(destination.dc, clip) == SIMPLEREGION, 12);
    mode.SourceConstantAlpha = 128;
    blend(2, destination.dc, -1, -1, 7, 5, source.dc, 0, 0, 3, 2, mode);
    VERIFY(records[2].result && records[2].pixels[0] == 0xff143228u &&
           records[2].pixels[7] != 0xff1b392fu, 13);
    VERIFY(SelectClipRgn(destination.dc, NULL) != ERROR && DeleteObject(clip), 14);

    reset_destination();
    mode.SourceConstantAlpha = 0;
    blend(3, destination.dc, 0, 0, 6, 4, source.dc, 0, 0, 6, 4, mode);
    VERIFY(records[3].result && records[3].pixels[7] == 0xff1b392fu, 15);

    mode.SourceConstantAlpha = 255;
    blend(4, destination.dc, 0, 0, -1, 1, source.dc, 0, 0, 1, 1, mode);
    blend(5, destination.dc, 0, 0, 1, 1, source.dc, 0, 0, 1, -1, mode);
    blend(6, destination.dc, 0, 0, 2, 2, source.dc, 5, 0, 2, 2, mode);
    blend(7, destination.dc, 1, 0, 3, 2, destination.dc, 0, 0, 3, 2, mode);
    mode.BlendFlags = 1;
    blend(8, destination.dc, 0, 0, 1, 1, source.dc, 0, 0, 1, 1, mode);
    mode.BlendFlags = 0;
    mode.BlendOp = 1;
    blend(9, destination.dc, 0, 0, 1, 1, source.dc, 0, 0, 1, 1, mode);
    mode.BlendOp = AC_SRC_OVER;
    blend(10, NULL, 0, 0, 1, 1, source.dc, 0, 0, 1, 1, mode);
    blend(11, destination.dc, 0, 0, 1, 1, NULL, 0, 0, 1, 1, mode);
    for (unsigned record = 4; record < 8; ++record)
        VERIFY(!records[record].result && records[record].pixels[7] == 0xff1b392fu, 20 + record);

    for (unsigned record = 9; record < ARRAYSIZE(records); ++record)
        VERIFY(!records[record].result, 20 + record);
    for (unsigned index = 0; index < pixel_count; ++index) {
        const DWORD alpha = 96 + index * 6;
        VERIFY(source.pixels[index] == ((alpha << 24) | (alpha / 2 << 16) |
                                        (alpha / 4 << 8) | (alpha / 8)), 49);
    }
    close_surface(&source);
    close_surface(&destination);
    HANDLE file = CreateFileA("alpha.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD written;
    VERIFY(file != INVALID_HANDLE_VALUE &&
           WriteFile(file, records, sizeof(records), &written, NULL) &&
           written == sizeof(records) && CloseHandle(file), 50);
    ExitProcess(0);
}
