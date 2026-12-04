#include <windows.h>
#include <winioctl.h>

static DWORD record[32];
static DWORD used;
static const BYTE contents[512] = {0x31, 0x62};
static USHORT compression[2];
static FILE_ALLOCATED_RANGE_BUFFER query, ranges[2];

static void expect(int ok, DWORD step) {
    if (!ok) ExitProcess(step);
}

static void push(DWORD value) {
    record[used++] = value;
}

void WINAPI probe(void) {
    HANDLE file, marker;
    DWORD bytes;
    BOOL ok;
    marker = CreateFileA("namespace.flag", GENERIC_READ, 0, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (marker != INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        CreateFileA("\\\\.\\Win2WinNoSuchControlPath", GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
        ExitProcess(30);
    }
    file = CreateFileA("file.bin", GENERIC_READ | GENERIC_WRITE, 0, 0,
                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    expect(file != INVALID_HANDLE_VALUE, 10);
    expect(WriteFile(file, contents, sizeof(contents), &bytes, 0) && bytes == sizeof(contents), 11);

    marker = CreateFileA("allowlist.flag", GENERIC_READ, 0, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (marker != INVALID_HANDLE_VALUE) {
        CloseHandle(marker);
        bytes = 0x1357;
        compression[0] = 0xcafe;
        expect(!DeviceIoControl(file, 0x00090060, 0, 0, compression, sizeof(compression), &bytes, 0), 12);
        expect(GetLastError() == ERROR_NOT_SUPPORTED && bytes == 0x1357 && compression[0] == 0xcafe, 13);
        CloseHandle(file);
        expect(!DeviceIoControl(file, FSCTL_GET_COMPRESSION, 0, 0, compression, sizeof(compression), &bytes, 0), 18);
        expect(GetLastError() == ERROR_INVALID_HANDLE, 21);
        ExitProcess(0);
    }

    bytes = 0x1234;
    compression[0] = 0x9876;
    compression[1] = 0xabcd;
    SetLastError(0x7654);
    ok = DeviceIoControl(file, FSCTL_GET_COMPRESSION, 0, 0, compression, sizeof(compression), &bytes, 0);
    push(ok); push(GetLastError()); push(bytes); push(compression[0]); push(compression[1]);
    expect(ok && bytes == 2 && compression[1] == 0xabcd, 14);

    bytes = 0x1234;
    ok = DeviceIoControl(file, FSCTL_GET_COMPRESSION, 0, 0, compression, 1, &bytes, 0);
    push(ok); push(GetLastError()); push(bytes); push(compression[0]);
    expect(!ok, 15);

    query.FileOffset.QuadPart = 0;
    query.Length.QuadPart = 20;
    ranges[1].FileOffset.QuadPart = 0x12345678;
    bytes = 0xabcd;
    SetLastError(0x1234);
    ok = DeviceIoControl(file, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query),
                         ranges, sizeof(ranges), &bytes, 0);
    push(ok); push(GetLastError()); push(bytes);
    push(ranges[0].FileOffset.LowPart); push(ranges[0].FileOffset.HighPart);
    push(ranges[0].Length.LowPart); push(ranges[0].Length.HighPart);
    push(ranges[1].FileOffset.LowPart);
    expect(ok && bytes == sizeof(query) && ranges[1].FileOffset.LowPart == 0x12345678, 16);

    query.FileOffset.HighPart = 1;
    bytes = 0x9876;
    SetLastError(0x1357);
    ok = DeviceIoControl(file, FSCTL_QUERY_ALLOCATED_RANGES, &query, sizeof(query),
                         ranges, sizeof(ranges), &bytes, 0);
    push(ok); push(GetLastError()); push(bytes);
    expect(ok && !bytes, 17);

    CloseHandle(file);
    file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    expect(file != INVALID_HANDLE_VALUE, 19);
    expect(WriteFile(file, record, used * sizeof(DWORD), &bytes, 0), 20);
    CloseHandle(file);
    ExitProcess(0);
}
