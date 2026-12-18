// Win2Win AV/EDR-Friendly Drop-In Proxy for version.dll (Win32 x86)
//
// Exports and forwards all standard Win32 version.dll APIs to the real
// System32\version.dll (redirected to SysWOW64 on 64-bit Windows) while
// lazily loading the configured Win2Win hybrid DLL in-process outside the
// OS loader lock.

#include "proxy_common.hpp"

namespace {

constexpr wchar_t kSystemVersionDll[] = L"version.dll";

using FnGetFileVersionInfoA = BOOL(WINAPI*)(LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoW = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoSizeA = DWORD(WINAPI*)(LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeW = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
using FnGetFileVersionInfoExA = BOOL(WINAPI*)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoExW = BOOL(WINAPI*)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
using FnGetFileVersionInfoSizeExA = DWORD(WINAPI*)(DWORD, LPCSTR, LPDWORD);
using FnGetFileVersionInfoSizeExW = DWORD(WINAPI*)(DWORD, LPCWSTR, LPDWORD);
using FnVerFindFileA = DWORD(WINAPI*)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT, LPSTR, PUINT);
using FnVerFindFileW = DWORD(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
using FnVerInstallFileA = DWORD(WINAPI*)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT);
using FnVerInstallFileW = DWORD(WINAPI*)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, PUINT);
using FnVerLanguageNameA = DWORD(WINAPI*)(DWORD, LPSTR, DWORD);
using FnVerLanguageNameW = DWORD(WINAPI*)(DWORD, LPWSTR, DWORD);
using FnVerQueryValueA = BOOL(WINAPI*)(LPCVOID, LPCSTR, LPVOID*, PUINT);
using FnVerQueryValueW = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

}  // namespace

extern "C" {

BOOL WINAPI Win2WinProxyInit() {
    #pragma comment(linker, "/EXPORT:Win2WinProxyInit=" __FUNCDNAME__)
    return win2win::proxy::EnsurePayloadLoaded() != nullptr ? TRUE : FALSE;
}

BOOL WINAPI Proxy_GetFileVersionInfoA(
    LPCSTR lptstrFilename,
    DWORD dwHandle,
    DWORD dwLen,
    LPVOID lpData
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoA>(
        kSystemVersionDll, "GetFileVersionInfoA"
    );
    return fn != nullptr ? fn(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

BOOL WINAPI Proxy_GetFileVersionInfoW(
    LPCWSTR lptstrFilename,
    DWORD dwHandle,
    DWORD dwLen,
    LPVOID lpData
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoW>(
        kSystemVersionDll, "GetFileVersionInfoW"
    );
    return fn != nullptr ? fn(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeA(
    LPCSTR lptstrFilename,
    LPDWORD lpdwHandle
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoSizeA>(
        kSystemVersionDll, "GetFileVersionInfoSizeA"
    );
    return fn != nullptr ? fn(lptstrFilename, lpdwHandle) : 0u;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeW(
    LPCWSTR lptstrFilename,
    LPDWORD lpdwHandle
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoSizeW>(
        kSystemVersionDll, "GetFileVersionInfoSizeW"
    );
    return fn != nullptr ? fn(lptstrFilename, lpdwHandle) : 0u;
}

BOOL WINAPI Proxy_GetFileVersionInfoExA(
    DWORD dwFlags,
    LPCSTR lpwstrFilename,
    DWORD dwHandle,
    DWORD dwLen,
    LPVOID lpData
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoExA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoExA>(
        kSystemVersionDll, "GetFileVersionInfoExA"
    );
    return fn != nullptr ? fn(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

BOOL WINAPI Proxy_GetFileVersionInfoExW(
    DWORD dwFlags,
    LPCWSTR lpwstrFilename,
    DWORD dwHandle,
    DWORD dwLen,
    LPVOID lpData
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoExW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoExW>(
        kSystemVersionDll, "GetFileVersionInfoExW"
    );
    return fn != nullptr ? fn(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeExA(
    DWORD dwFlags,
    LPCSTR lpwstrFilename,
    LPDWORD lpdwHandle
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeExA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoSizeExA>(
        kSystemVersionDll, "GetFileVersionInfoSizeExA"
    );
    return fn != nullptr ? fn(dwFlags, lpwstrFilename, lpdwHandle) : 0u;
}

DWORD WINAPI Proxy_GetFileVersionInfoSizeExW(
    DWORD dwFlags,
    LPCWSTR lpwstrFilename,
    LPDWORD lpdwHandle
) {
    #pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeExW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnGetFileVersionInfoSizeExW>(
        kSystemVersionDll, "GetFileVersionInfoSizeExW"
    );
    return fn != nullptr ? fn(dwFlags, lpwstrFilename, lpdwHandle) : 0u;
}

DWORD WINAPI Proxy_VerFindFileA(
    DWORD uFlags,
    LPCSTR szFileName,
    LPCSTR szWinDir,
    LPCSTR szAppDir,
    LPSTR szCurDir,
    PUINT puCurDirLen,
    LPSTR szDestDir,
    PUINT puDestDirLen
) {
    #pragma comment(linker, "/EXPORT:VerFindFileA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerFindFileA>(
        kSystemVersionDll, "VerFindFileA"
    );
    return fn != nullptr
        ? fn(uFlags, szFileName, szWinDir, szAppDir, szCurDir, puCurDirLen, szDestDir, puDestDirLen)
        : 0u;
}

DWORD WINAPI Proxy_VerFindFileW(
    DWORD uFlags,
    LPCWSTR szFileName,
    LPCWSTR szWinDir,
    LPCWSTR szAppDir,
    LPWSTR szCurDir,
    PUINT puCurDirLen,
    LPWSTR szDestDir,
    PUINT puDestDirLen
) {
    #pragma comment(linker, "/EXPORT:VerFindFileW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerFindFileW>(
        kSystemVersionDll, "VerFindFileW"
    );
    return fn != nullptr
        ? fn(uFlags, szFileName, szWinDir, szAppDir, szCurDir, puCurDirLen, szDestDir, puDestDirLen)
        : 0u;
}

DWORD WINAPI Proxy_VerInstallFileA(
    DWORD uFlags,
    LPCSTR szSrcFileName,
    LPCSTR szDestFileName,
    LPCSTR szSrcDir,
    LPCSTR szDestDir,
    LPCSTR szCurDir,
    LPSTR szTmpFile,
    PUINT puTmpFileLen
) {
    #pragma comment(linker, "/EXPORT:VerInstallFileA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerInstallFileA>(
        kSystemVersionDll, "VerInstallFileA"
    );
    return fn != nullptr
        ? fn(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, puTmpFileLen)
        : 0u;
}

DWORD WINAPI Proxy_VerInstallFileW(
    DWORD uFlags,
    LPCWSTR szSrcFileName,
    LPCWSTR szDestFileName,
    LPCWSTR szSrcDir,
    LPCWSTR szDestDir,
    LPCWSTR szCurDir,
    LPWSTR szTmpFile,
    PUINT puTmpFileLen
) {
    #pragma comment(linker, "/EXPORT:VerInstallFileW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerInstallFileW>(
        kSystemVersionDll, "VerInstallFileW"
    );
    return fn != nullptr
        ? fn(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, puTmpFileLen)
        : 0u;
}

DWORD WINAPI Proxy_VerLanguageNameA(
    DWORD wLang,
    LPSTR szLang,
    DWORD cchLang
) {
    #pragma comment(linker, "/EXPORT:VerLanguageNameA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerLanguageNameA>(
        kSystemVersionDll, "VerLanguageNameA"
    );
    return fn != nullptr ? fn(wLang, szLang, cchLang) : 0u;
}

DWORD WINAPI Proxy_VerLanguageNameW(
    DWORD wLang,
    LPWSTR szLang,
    DWORD cchLang
) {
    #pragma comment(linker, "/EXPORT:VerLanguageNameW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerLanguageNameW>(
        kSystemVersionDll, "VerLanguageNameW"
    );
    return fn != nullptr ? fn(wLang, szLang, cchLang) : 0u;
}

BOOL WINAPI Proxy_VerQueryValueA(
    LPCVOID pBlock,
    LPCSTR lpSubBlock,
    LPVOID* lplpBuffer,
    PUINT puLen
) {
    #pragma comment(linker, "/EXPORT:VerQueryValueA=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerQueryValueA>(
        kSystemVersionDll, "VerQueryValueA"
    );
    return fn != nullptr ? fn(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

BOOL WINAPI Proxy_VerQueryValueW(
    LPCVOID pBlock,
    LPCWSTR lpSubBlock,
    LPVOID* lplpBuffer,
    PUINT puLen
) {
    #pragma comment(linker, "/EXPORT:VerQueryValueW=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnVerQueryValueW>(
        kSystemVersionDll, "VerQueryValueW"
    );
    return fn != nullptr ? fn(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

BOOL WINAPI DllMain(HMODULE hmodule, DWORD reason, LPVOID reserved) {
    return win2win::proxy::HandleDllMain(hmodule, reason, reserved);
}

}  // extern "C"
