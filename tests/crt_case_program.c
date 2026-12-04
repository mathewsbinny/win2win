#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.VC80.CRT' version='" VC80_CRT_VERSION "' processorArchitecture='x86' publicKeyToken='1fc8b3b9a1e18e3b' language='*'\"")


static char narrow[] = {'A', 'z', '-', (char)0xc4, 0, '#'};
static wchar_t wide[] = {L'A', L'z', L'-', 0x00c4, 0x03a9, 0xd800, 0, L'#'};
static LONG results[32];

void probe(void) {
    results[0] = _stricmp("A", "_");
    results[1] = _stricmp("A", "Z");
    results[2] = _strnicmp("\xff", "\x80", 1);
    results[3] = _wcsicmp(L"A", L"Z");
    results[4] = _wcsicmp(L"\x00c4", L"\x00e4");
    results[5] = _wcsnicmp(L"\x03a9", L"\x03c9", 1);
    results[6] = _wcsicmp(L"\xffff", L"\x0001");
    results[7] = _stricmp("MiXeD", "mixed");
    results[8] = _wcsicmp(L"MiXeD", L"mixed");
    results[9] = _strlwr(narrow) == narrow && narrow[0] == 'a' && (unsigned char)narrow[3] == 0xc4;
    results[10] = _strupr(narrow) == narrow && narrow[1] == 'Z' && narrow[5] == '#';
    results[11] = _wcslwr(wide) == wide && wide[0] == L'a';
    results[12] = wide[3];
    results[13] = wide[4];
    results[14] = _wcsupr(wide) == wide && wide[1] == L'Z' && wide[7] == L'#';
    results[15] = wide[5];
    results[16] = _stricmp("\xff", "\x80");
    results[17] = _stricmp("\x80", "Z");
    results[18] = _strnicmp("A", "Z", 1);
    results[19] = _strnicmp("A", "_", 2);
    results[20] = _strnicmp("AAAAAABC", "AAAAAA_Z", 8);
    results[21] = _stricmp("AAAAAABC", "AAAAAA_Z");
    results[22] = _strnicmp("a", "", 10);
    results[23] = _stricmp("a", "");
    results[24] = _wcsnicmp(L"A", L"Z", 1);
    results[25] = _wcsnicmp(L"\xffff", L"\x0001", 1);
    results[26] = _strnicmp("", "aaaa", 10);
    results[27] = _wcsnicmp(L"", L"aaaa", 10);
    char *pages = VirtualAlloc(0, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old_protection;
    if (!pages || !VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_protection)) ExitProcess(2);
    pages[4095] = 'A';
    results[28] = _strnicmp(pages + 4095, "a", 1);
    results[29] = _strnicmp(pages + 4096, "a", 0);
    wchar_t *last = (wchar_t *)(pages + 4094);
    *last = L'A';
    results[30] = _wcsnicmp(last, L"a", 1);
    results[31] = _wcsnicmp(last + 1, L"a", 0);
    if (!VirtualFree(pages, 0, MEM_RELEASE)) ExitProcess(3);
    HANDLE file = CreateFileA("record.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD written;
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, results, sizeof(results), &written, 0) ||
        written != sizeof(results) || !CloseHandle(file)) ExitProcess(1);
    ExitProcess(0);
}
