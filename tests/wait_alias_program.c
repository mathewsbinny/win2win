#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>

#define SENTINEL 0x1234u

static DWORD record[64], used;
static HANDLE handles[3], ready;
static DWORD worker_result, worker_error;

static void append(DWORD first, DWORD second) {
    record[used++] = first;
    record[used++] = second;
}

static void observe(DWORD result) {
    append(result, GetLastError());
}

static void observe_com(DWORD flags, DWORD count, HANDLE *items) {
    DWORD index = 0x12345678u;
    HRESULT result = CoWaitForMultipleHandles(flags, 0, count, items, &index);
    append((DWORD)result, index);
}

static DWORD WINAPI wait_worker(void *parameter) {
    (void)parameter;
    if (!SetEvent(ready)) return 1;
    SetLastError(SENTINEL);
    worker_result = WaitForMultipleObjects(3, handles, FALSE, INFINITE);
    worker_error = GetLastError();
    return 0;
}

static DWORD WINAPI mutex_owner(void *parameter) {
    HANDLE mutex = (HANDLE)parameter;
    if (WaitForSingleObject(mutex, INFINITE) != WAIT_OBJECT_0) return 1;
    if (WaitForSingleObject(mutex, INFINITE) != WAIT_OBJECT_0) return 2;
    return 0;
}

static void abandon_mutex(HANDLE mutex) {
    HANDLE thread = CreateThread(NULL, 0, mutex_owner, mutex, 0, NULL);
    DWORD status = 1;
    if (!thread || WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(thread, &status) || status)
        ExitProcess(6);
    CloseHandle(thread);
}

static void observe_abandoned_mutex(HANDLE event) {
    HANDLE mutex = CreateMutexA(NULL, FALSE, NULL);
    if (!mutex) ExitProcess(7);
    HANDLE pair[2] = {event, mutex};

    abandon_mutex(mutex);
    SetLastError(SENTINEL);
    observe(WaitForMultipleObjects(2, pair, FALSE, 0));
    observe(ReleaseMutex(mutex));
    observe(ReleaseMutex(mutex));

    abandon_mutex(mutex);
    SetEvent(event);
    SetLastError(SENTINEL);
    observe(WaitForMultipleObjects(2, pair, TRUE, 0));
    observe(WaitForSingleObject(event, 0));
    observe(ReleaseMutex(mutex));

    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) ExitProcess(8);
    abandon_mutex(mutex);
    SetLastError(ERROR_ACCESS_DENIED);
    observe_com(0, 2, pair);
    observe(ReleaseMutex(mutex));
    abandon_mutex(mutex);
    SetLastError(0);
    observe_com(0, 2, pair);
    observe(ReleaseMutex(mutex));
    CoUninitialize();
    CloseHandle(mutex);
}

void probe(void) {
    HANDLE blocker = CreateEventA(0, FALSE, FALSE, 0);
    HANDLE gate = CreateEventA(0, FALSE, TRUE, 0);
    ready = CreateEventA(0, FALSE, FALSE, 0);
    HANDLE process = GetCurrentProcess();
    HANDLE alias = 0;
    if (!blocker || !gate || !ready ||
        !DuplicateHandle(process, gate, process, &alias, 0, FALSE, DUPLICATE_SAME_ACCESS))
        ExitProcess(1);

    HANDLE repeated[2] = {gate, gate};
    SetLastError(SENTINEL);
    observe(WaitForMultipleObjects(2, repeated, FALSE, 0));
    observe(WaitForSingleObject(gate, 0));
    SetEvent(gate);
    observe(WaitForMultipleObjects(2, repeated, TRUE, 0));
    observe(WaitForSingleObject(gate, 0));

    handles[0] = blocker;
    handles[1] = gate;
    handles[2] = alias;
    SetEvent(gate);
    SetLastError(SENTINEL);
    observe(WaitForMultipleObjectsEx(3, handles, FALSE, 0, FALSE));
    observe(WaitForSingleObject(alias, 0));

    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) ExitProcess(2);
    SetEvent(gate);
    observe_com(0, 2, handles + 1);
    SetEvent(gate);
    observe_com(COWAIT_WAITALL, 2, handles + 1);
    if (WaitForSingleObject(gate, 0) != WAIT_OBJECT_0) ExitProcess(3);
    observe_com(0, 2, handles + 1);
    HANDLE invalid[2] = {gate, NULL};
    observe_com(0, 2, invalid);
    observe_com(0, 0, invalid);
    CoUninitialize();

    HANDLE thread = CreateThread(NULL, 0, wait_worker, NULL, 0, NULL);
    if (!thread || WaitForSingleObject(ready, INFINITE) != WAIT_OBJECT_0 || !SetEvent(gate) ||
        WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0)
        ExitProcess(4);
    append(worker_result, worker_error);
    SetLastError(SENTINEL);
    observe(WaitForSingleObject(gate, 0));
    observe_abandoned_mutex(blocker);

    DWORD written = 0;
    HANDLE output = CreateFileA("record.bin", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (output == INVALID_HANDLE_VALUE ||
        !WriteFile(output, record, used * sizeof(*record), &written, NULL) ||
        written != used * sizeof(*record))
        ExitProcess(5);
    CloseHandle(output);
    CloseHandle(thread);
    CloseHandle(ready);
    CloseHandle(alias);
    CloseHandle(gate);
    CloseHandle(blocker);
    ExitProcess(0);
}
