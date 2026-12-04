#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>

static const unsigned char request_body[] = {0x41, 0, 0x42, 0xff};
static const unsigned char response_body[] = {0x19, 0, 0x43, 0x80, 0xfe};

#ifdef TEST_CALLBACKS
#define COOKIE 0x1289abcdul
static HINTERNET created[2], request_token, connection_token;
static DWORD phase, creations, closings, observed;
static void CALLBACK inherited(HINTERNET handle, DWORD_PTR context, DWORD status, LPVOID info, DWORD length) {
    if (!info || length != sizeof(HINTERNET) || *(HINTERNET*)info != handle || context)
        ExitProcess(30);
    if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CREATED && phase == creations + 1 && creations < 2)
        created[creations++] = handle;
    else if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING && phase == 6 && handle == connection_token)
        ++closings;
    else ExitProcess(31);
}
static void CALLBACK progress(HINTERNET handle, DWORD_PTR context, DWORD status, LPVOID info, DWORD length) {
    if (handle != request_token || context != COOKIE) ExitProcess(32);
    if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        if (phase != 6 || !info || length != sizeof(HINTERNET) || *(HINTERNET*)info != handle)
            ExitProcess(33);
        ++closings;
    } else if (status == WINHTTP_CALLBACK_STATUS_NAME_RESOLVED) {
        const wchar_t* name = (const wchar_t*)info;
        if (phase != 3 || !name || length < 6 || name[0] != L'1' || name[1] != L'2' || name[2] != L'7')
            ExitProcess(34);
        observed |= 1;
    } else if (status == WINHTTP_CALLBACK_STATUS_REQUEST_SENT) {
        if (phase != 3 || !info || length != sizeof(DWORD) || !*(DWORD*)info)
            ExitProcess(35);
        observed |= 2;
    } else if (status == WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED && phase == 4) {
        if (!info || length != sizeof(DWORD) || !*(DWORD*)info) ExitProcess(36);
        observed |= 4;
    }
}
#endif

void __stdcall probe(void) {
    const wchar_t* accept[] = {L"application/octet-stream", L"text/plain", 0};
    const wchar_t headers[] = L"X-Win2Win: fixture\r\n";
    HINTERNET session = WinHttpOpen(L"win2win fixture", WINHTTP_ACCESS_TYPE_NO_PROXY, 0, 0, 0);
    if (!session) ExitProcess(1);
#ifdef TEST_CALLBACKS
    if (WinHttpSetStatusCallback(NULL, inherited, WINHTTP_CALLBACK_FLAG_HANDLES, 0) != WINHTTP_INVALID_STATUS_CALLBACK ||
        GetLastError() != ERROR_WINHTTP_INCORRECT_HANDLE_TYPE) ExitProcess(37);
    if (WinHttpSetStatusCallback(session, inherited, WINHTTP_CALLBACK_FLAG_HANDLES, 0)) ExitProcess(38);
    phase = 1;
#endif
    HINTERNET connection = WinHttpConnect(session, L"127.0.0.1", TEST_PORT, 0);
    if (!connection) ExitProcess(2);
#ifdef TEST_CALLBACKS
    connection_token = connection;
    if (creations != 1 || created[0] != connection ||
        WinHttpSetStatusCallback(session, NULL, 0, 0) != inherited) ExitProcess(39);
    phase = 2;
#endif
    HINTERNET request = WinHttpOpenRequest(connection, L"POST", L"/probe", 0, 0, accept, 0);
    if (!request) ExitProcess(3);
    DWORD_PTR context = 0;
#ifdef TEST_CALLBACKS
    request_token = request;
    if (creations != 2 || created[1] != request ||
        WinHttpSetStatusCallback(request, progress, WINHTTP_CALLBACK_FLAG_HANDLES |
            WINHTTP_CALLBACK_FLAG_RESOLVE_NAME | WINHTTP_CALLBACK_FLAG_SEND_REQUEST |
            WINHTTP_CALLBACK_FLAG_RECEIVE_RESPONSE, 0) != inherited)
        ExitProcess(40);
    phase = 3;
    context = COOKIE;
#endif
    if (!WinHttpSendRequest(request, headers, ARRAYSIZE(headers) - 1,
                            (void*)request_body, sizeof(request_body), sizeof(request_body), context))
        ExitProcess(4);
#ifdef TEST_CALLBACKS
    if ((observed & 3) != 3) ExitProcess(41);
    phase = 4;
#endif
    if (!WinHttpReceiveResponse(request, 0)) ExitProcess(5);

#ifdef TEST_CALLBACKS
    phase = 5;
#endif
    DWORD code = 0, size = sizeof(code);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             0, &code, &size, 0) || code != 201 || size != sizeof(code))
        ExitProcess(6);
    size = 0;
    DWORD index = 0;
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"X-Response", 0, &size, &index) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || size != 8 || index != 0)
        ExitProcess(7);
    wchar_t reply[8];
    reply[3] = L'!';
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"X-Response",
                             reply, &size, &index) || size != 6 || index != 1 ||
        reply[0] != L'o' || reply[1] != L'n' || reply[2] != L'e' || reply[3] != 0)
        ExitProcess(8);
    size = sizeof(reply);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"X-Response",
                             reply, &size, &index) || size != 6 || index != 2 ||
        reply[0] != L't' || reply[1] != L'w' || reply[2] != L'o' || reply[3] != 0)
        ExitProcess(9);
    size = sizeof(reply);
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, L"X-Response", reply, &size, &index) ||
        GetLastError() != ERROR_WINHTTP_HEADER_NOT_FOUND)
        ExitProcess(10);
    SYSTEMTIME date;
    size = sizeof(date);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_LAST_MODIFIED | WINHTTP_QUERY_FLAG_SYSTEMTIME,
                             0, &date, &size, 0) || size != sizeof(date) ||
        date.wYear != 1994 || date.wMonth != 11 || date.wDay != 6)
        ExitProcess(11);
    unsigned offset = 0;
    unsigned char data[2];
    DWORD available = 0, count;
    do {
        if (!WinHttpQueryDataAvailable(request, &available)) ExitProcess(12);
        if (!WinHttpReadData(request, data, sizeof(data), &count)) ExitProcess(13);
        if (count > sizeof(response_body) - offset) ExitProcess(14);
        for (DWORD i = 0; i < count; ++i)
            if (data[i] != response_body[offset++]) ExitProcess(15);
    } while (count);
    if (available || offset != sizeof(response_body)) ExitProcess(16);

#ifdef TEST_CALLBACKS
    if ((observed & 7) != 7) ExitProcess(42);
    phase = 6;
#endif
    if (!WinHttpCloseHandle(session) || !WinHttpCloseHandle(connection) ||
        !WinHttpCloseHandle(request))
        ExitProcess(17);
    if (WinHttpCloseHandle(request) || GetLastError() != ERROR_INVALID_HANDLE)
        ExitProcess(18);
#ifdef TEST_CALLBACKS
    if (closings != 2) ExitProcess(43);
#endif
    ExitProcess(0);
}
