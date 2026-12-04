#include <windows.h>

static DWORD record[128];
static DWORD used;
static const char payload[] = "abcdefgh";
static const char patch[] = "XY";
static char readback[8];
static char parallel_left[2], parallel_right[2];
static OVERLAPPED first, second, left, right, read_op, eof, pending, sync_op, denied;

static void expect(int ok, DWORD step) {
    if (!ok) ExitProcess(step);
}

static void push(DWORD value) {
    record[used++] = value;
}

static void submitted(BOOL ok, const DWORD *bytes, DWORD step) {
    const DWORD last = GetLastError();
    expect(ok || last == ERROR_IO_PENDING, step);
    if (!ok && bytes) expect(*bytes == 0, step + 1);
}

static void finish(HANDLE file, OVERLAPPED *op, DWORD size, DWORD step) {
    DWORD bytes = 0x87654321;
    SetLastError(0x1234);
    expect(GetOverlappedResult(file, op, &bytes, TRUE), step);
    push(GetLastError());
    push(bytes);
    push((DWORD)op->Internal);
    push((DWORD)op->InternalHigh);
    expect(bytes == size && op->InternalHigh == size && op->Internal == 0, step + 1);
}

void WINAPI probe(void) {
    HANDLE file, alias = 0, event, other, output, synchronous;
    DWORD bytes, transferred, index;
    BOOL ok;
    file = CreateFileA("data.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       0, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL, 0);
    expect(file != INVALID_HANDLE_VALUE, 10);
    event = CreateEventA(0, TRUE, TRUE, 0);
    other = CreateEventA(0, TRUE, TRUE, 0);
    expect(event != 0 && other != 0, 11);

    first.hEvent = event;
    transferred = 0x1234;
    ok = WriteFile(file, payload, 8, &transferred, &first);
    submitted(ok, &transferred, 12);
    finish(file, &first, 8, 14);
    push(WaitForSingleObject(event, 0));
    push(first.hEvent == event);

    second.Offset = 3;
    second.hEvent = (HANDLE)((ULONG_PTR)other | 1);
    ok = WriteFile(file, patch, 2, 0, &second);
    submitted(ok, 0, 16);
    finish(file, &second, 2, 18);
    push(WaitForSingleObject(other, 0));
    push(second.Offset);
    push(second.hEvent == (HANDLE)((ULONG_PTR)other | 1));

    left.hEvent = event;
    right.hEvent = other;
    right.Offset = 4;
    ok = ReadFile(file, parallel_left, 2, 0, &left);
    submitted(ok, 0, 46);
    ok = ReadFile(file, parallel_right, 2, 0, &right);
    submitted(ok, 0, 48);
    finish(file, &right, 2, 50);
    finish(file, &left, 2, 52);
    push(parallel_left[0]);
    push(parallel_left[1]);
    push(parallel_right[0]);
    push(parallel_right[1]);

    expect(DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &alias,
                           0, FALSE, DUPLICATE_SAME_ACCESS), 20);
    read_op.Offset = 2;
    read_op.hEvent = event;
    for (index = 0; index < 8; ++index) readback[index] = '#';
    ok = ReadFile(file, readback, 4, 0, &read_op);
    submitted(ok, 0, 21);
    bytes = 0x1234;
    ok = GetOverlappedResult(file, &read_op, &bytes, FALSE);
    if (ok) expect(bytes == 4, 23);
    else expect(GetLastError() == ERROR_IO_INCOMPLETE && bytes == 0x1234, 24);
    expect(CloseHandle(file), 25);
    finish(alias, &read_op, 4, 26);
    finish(INVALID_HANDLE_VALUE, &read_op, 4, 28);
    for (index = 0; index < 8; ++index) push(readback[index]);

    eof.OffsetHigh = 1;
    ok = ReadFile(alias, readback, 1, 0, &eof);
    if (!ok && GetLastError() == ERROR_IO_PENDING) push(WaitForSingleObject(alias, INFINITE));
    else {
        expect(!ok && GetLastError() == ERROR_HANDLE_EOF, 30);
        push(WAIT_OBJECT_0);
    }
    bytes = 0x1234;
    expect(!GetOverlappedResult(alias, &eof, &bytes, TRUE), 31);
    push(GetLastError());
    push(bytes);
    push((DWORD)eof.Internal);
    push((DWORD)eof.InternalHigh);
    push(eof.OffsetHigh);
    push(readback[0]);

    pending.Internal = 0x103;
    pending.InternalHigh = 0x4321;
    bytes = 0xabcd;
    expect(!GetOverlappedResult(alias, &pending, &bytes, FALSE), 32);
    push(GetLastError());
    push(bytes);
    push((DWORD)pending.InternalHigh);

    bytes = 0x5432;
    expect(!ReadFile(alias, readback, 1, &bytes, 0), 33);
    push(GetLastError());
    push(bytes);
    expect(CloseHandle(alias), 34);

    synchronous = CreateFileA("data.bin", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    expect(synchronous != INVALID_HANDLE_VALUE, 35);
    sync_op.Offset = 6;
    sync_op.hEvent = event;
    expect(ResetEvent(event), 54);
    expect(ReadFile(synchronous, readback, 2, &bytes, &sync_op), 36);
    push(bytes);
    push(readback[0]);
    push(readback[1]);
    finish(synchronous, &sync_op, 2, 37);
    push(WaitForSingleObject(event, 0));
    push(SetFilePointer(synchronous, 0, 0, FILE_CURRENT));
    expect(CloseHandle(synchronous), 39);

    file = CreateFileW(L"data.bin", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING,
                       FILE_FLAG_OVERLAPPED | FILE_ATTRIBUTE_NORMAL, 0);
    expect(file != INVALID_HANDLE_VALUE, 40);
    denied.hEvent = event;
    denied.Internal = 0xdead;
    denied.InternalHigh = 0xbeef;
    expect(SetEvent(event), 41);
    bytes = 0x9876;
    expect(!WriteFile(file, patch, 2, &bytes, &denied), 42);
    push(GetLastError());
    push(bytes);
    push((DWORD)denied.Internal);
    push((DWORD)denied.InternalHigh);
    push(WaitForSingleObject(event, 0));
    CloseHandle(file);

    CloseHandle(event);
    CloseHandle(other);
    output = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    expect(output != INVALID_HANDLE_VALUE, 43);
    expect(WriteFile(output, record, used * sizeof(DWORD), &bytes, 0), 44);
    expect(CloseHandle(output), 45);
    ExitProcess(0);
}
