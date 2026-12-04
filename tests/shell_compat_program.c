#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>

static WCHAR name[256];
static WCHAR wide_path[MAX_PATH];
static char ansi_path[MAX_PATH];
static char directory[MAX_PATH];
static HW_PROFILE_INFOA profile;

static void require(BOOL valid, DWORD stage) {
    if (!valid) ExitProcess(stage);
}

static DWORD len_a(const char *s) {
    DWORD size = 0;
    while (s[size]) ++size;
    return size;
}

static DWORD len_w(const WCHAR *s) {
    DWORD size = 0;
    while (s[size]) ++size;
    return size;
}

void probe(void) {
    DWORD count = 0;
    SetLastError(717);
    require(!GetUserNameW(name, &count) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
        count > 1 && count < 255, 10);
    name[count] = L'#';
    DWORD capacity = count;
    require(GetUserNameW(name, &capacity) && capacity == count && len_w(name) + 1 == count &&
        name[count] == L'#', 11);

    volatile BYTE *profile_bytes = (volatile BYTE *)&profile;
    for (DWORD i = 0; i < sizeof(profile); ++i) profile_bytes[i] = 0x5a;
    require(GetCurrentHwProfileA(&profile) && profile.szHwProfileGuid[0] == '{' &&
        len_a(profile.szHwProfileGuid) == 38, 12);
    const DWORD profile_name_end = len_a(profile.szHwProfileName) + 1;
    require(profile_name_end == MAX_PROFILE_LEN || profile.szHwProfileName[profile_name_end] == 0x5a, 27);
    require(profile_bytes[sizeof(profile) - 1] == 0x5a, 28);

    PSECURITY_DESCRIPTOR descriptor = 0;
    ULONG size = 0;
    require(ConvertStringSecurityDescriptorToSecurityDescriptorA(
        "O:SYG:SYD:(A;;GR;;;WD)", SDDL_REVISION_1, &descriptor, &size) &&
        descriptor != 0 && size >= sizeof(SECURITY_DESCRIPTOR_RELATIVE), 13);
    const SECURITY_DESCRIPTOR_RELATIVE *layout = (const SECURITY_DESCRIPTOR_RELATIVE *)descriptor;
    require(layout->Revision == 1 && (layout->Control & SE_SELF_RELATIVE) &&
        layout->Owner >= sizeof(*layout) && layout->Owner < size &&
        layout->Dacl >= sizeof(*layout) && layout->Dacl < size, 14);
    HANDLE file = CreateFileA("descriptor.bin", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    DWORD written;
    require(file != INVALID_HANDLE_VALUE && WriteFile(file, descriptor, size, &written, 0) &&
        written == size && CloseHandle(file), 15);
    require(LocalFree(descriptor) == 0, 16);
    require(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:", SDDL_REVISION_1, &descriptor, 0) &&
        descriptor && LocalFree(descriptor) == 0, 17);
    SetLastError(717);
    require(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:", 2, &descriptor, &size) &&
        GetLastError() == ERROR_UNKNOWN_REVISION, 18);

    require(SHGetFolderPathW(0, CSIDL_APPDATA | CSIDL_FLAG_DONT_VERIFY, 0, SHGFP_TYPE_CURRENT,
        wide_path) == S_OK && len_w(wide_path) >= 4 && wide_path[1] == L':', 19);
    wide_path[0] = L'#';
    require(SHGetFolderPathW(0, CSIDL_CONTROLS, 0, SHGFP_TYPE_CURRENT, wide_path) == E_FAIL &&
        wide_path[0] == L'#', 20);
    require(SHGetSpecialFolderPathA(0, ansi_path, CSIDL_WINDOWS, FALSE) &&
        len_a(ansi_path) >= 4 && ansi_path[1] == ':', 21);

    const char suffix[] = "\\parent\\child";
    const DWORD base = GetCurrentDirectoryA(sizeof(directory), directory);
    require(base && base + sizeof(suffix) < sizeof(directory), 22);
    for (DWORD i = 0; i < sizeof(suffix); ++i) directory[base + i] = suffix[i];
    require(SHCreateDirectoryExA(0, directory, 0) == ERROR_SUCCESS, 23);
    require(SHCreateDirectoryExA(0, directory, 0) == ERROR_ALREADY_EXISTS, 24);
    require(SHCreateDirectoryExA(0, "relative", 0) == ERROR_BAD_PATHNAME, 25);
    require(GetFileAttributesA(directory) == FILE_ATTRIBUTE_DIRECTORY, 26);
    ExitProcess(0);
}
