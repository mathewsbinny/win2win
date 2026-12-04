#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <cderr.h>

static OPENFILENAMEA descriptor;
static char chosen[1024] = "chosen.txt";
static char too_small[16] = "chosen.txt";
static char file_title[32] = "original";
static char outside[1024];
static const char filter[] = "Plain text\0*.txt\0All files\0*.*\0";
static DWORD records[22];

static BOOL text_equal(const char *left, const char *right) {
    while (*left && *right && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

static BOOL save(const char *name, const void *data, DWORD size) {
    DWORD written = 0;
    HANDLE file = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    const BOOL good = WriteFile(file, data, size, &written, NULL);
    return CloseHandle(file) && good && written == size;
}

void probe(void) {
    descriptor.lStructSize = sizeof(descriptor);
    descriptor.lpstrFile = chosen;
    descriptor.nMaxFile = sizeof(chosen);
    descriptor.lpstrFileTitle = file_title;
    descriptor.nMaxFileTitle = sizeof(file_title);
    descriptor.lpstrFilter = filter;
    descriptor.nFilterIndex = 1;
    descriptor.lpstrTitle = "Win2Win choose";
    descriptor.lpstrDefExt = "txt";
    descriptor.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    records[0] = GetOpenFileNameA(&descriptor) != FALSE;
    records[1] = CommDlgExtendedError();
    records[2] = text_equal(chosen + descriptor.nFileOffset, "chosen.txt");
    records[3] = text_equal(chosen + descriptor.nFileExtension, "txt");
    records[4] = descriptor.nFileExtension - descriptor.nFileOffset;
    records[5] = text_equal(file_title, "chosen.txt");
    records[6] = descriptor.nFilterIndex;
    records[7] = descriptor.Flags;
    if (!save("chosen-path.bin", chosen, sizeof(chosen))) ExitProcess(1);

    descriptor.lStructSize = OPENFILENAME_SIZE_VERSION_400;
    descriptor.lpstrTitle = "Win2Win cancel";
    descriptor.nFileOffset = 41;
    descriptor.nFileExtension = 45;
    records[8] = GetOpenFileNameA(&descriptor) != FALSE;
    records[9] = CommDlgExtendedError();
    records[10] = descriptor.nFileOffset;
    records[11] = descriptor.nFileExtension;
    records[12] = text_equal(file_title, "chosen.txt");
    records[13] = descriptor.nFilterIndex;

    descriptor.lStructSize = 20;
    records[14] = GetOpenFileNameA(&descriptor) != FALSE;
    records[15] = CommDlgExtendedError();

    descriptor.lStructSize = sizeof(descriptor);
    descriptor.lpstrTitle = "Win2Win small buffer";
    descriptor.lpstrFile = too_small;
    descriptor.nMaxFile = sizeof(too_small);
    records[16] = GetOpenFileNameA(&descriptor) != FALSE;
    records[17] = CommDlgExtendedError();
    records[18] = (unsigned char)too_small[0] | ((unsigned char)too_small[1] << 8);

    const HANDLE policy = CreateFileA("try-outside.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL, NULL);
    if (policy != INVALID_HANDLE_VALUE) {
        CloseHandle(policy);
        descriptor.lpstrTitle = "Win2Win outside";
        descriptor.lpstrFile = outside;
        descriptor.nMaxFile = sizeof(outside);
        records[19] = GetOpenFileNameA(&descriptor) != FALSE;
        records[20] = CommDlgExtendedError();
        records[21] = outside[0];
    }
    ExitProcess(save("common-dialog.bin", records, sizeof(records)) ? 0 : 2);
}
