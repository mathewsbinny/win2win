// Win2Win AV/EDR-Friendly Drop-In Proxy for dinput8.dll (Win32 x86)
//
// Exports and forwards all standard dinput8.dll entry points to the real
// System32\dinput8.dll (redirected to SysWOW64 on 64-bit Windows) while
// lazily loading the configured Win2Win hybrid DLL in-process outside the
// OS loader lock.

#include "proxy_common.hpp"

namespace {

constexpr wchar_t kSystemDInput8Dll[] = L"dinput8.dll";

constexpr HRESULT kProxyEHandle = static_cast<HRESULT>(0x80070006L);  // E_HANDLE

using FnDirectInput8Create = HRESULT(WINAPI*)(
    HINSTANCE hinst,
    DWORD dwVersion,
    const void* riidltf,
    void** ppvOut,
    void* punkOuter
);
using FnDllCanUnloadNow = HRESULT(WINAPI*)();
using FnDllGetClassObject = HRESULT(WINAPI*)(
    const void* rclsid,
    const void* riid,
    void** ppv
);
using FnDllRegisterServer = HRESULT(WINAPI*)();
using FnDllUnregisterServer = HRESULT(WINAPI*)();

}  // namespace

extern "C" {

BOOL WINAPI Win2WinProxyInit() {
    #pragma comment(linker, "/EXPORT:Win2WinProxyInit=" __FUNCDNAME__)
    return win2win::proxy::EnsurePayloadLoaded() != nullptr ? TRUE : FALSE;
}

HRESULT WINAPI Proxy_DirectInput8Create(
    HINSTANCE hinst,
    DWORD dwVersion,
    const void* riidltf,
    void** ppvOut,
    void* punkOuter
) {
    #pragma comment(linker, "/EXPORT:DirectInput8Create=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnDirectInput8Create>(
        kSystemDInput8Dll, "DirectInput8Create"
    );
    if (fn == nullptr) {
        return kProxyEHandle;
    }
    return fn(hinst, dwVersion, riidltf, ppvOut, punkOuter);
}

HRESULT WINAPI Proxy_DllCanUnloadNow() {
    #pragma comment(linker, "/EXPORT:DllCanUnloadNow=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnDllCanUnloadNow>(
        kSystemDInput8Dll, "DllCanUnloadNow"
    );
    if (fn == nullptr) {
        return S_FALSE;
    }
    return fn();
}

HRESULT WINAPI Proxy_DllGetClassObject(
    const void* rclsid,
    const void* riid,
    void** ppv
) {
    #pragma comment(linker, "/EXPORT:DllGetClassObject=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnDllGetClassObject>(
        kSystemDInput8Dll, "DllGetClassObject"
    );
    if (fn == nullptr) {
        return kProxyEHandle;
    }
    return fn(rclsid, riid, ppv);
}

HRESULT WINAPI Proxy_DllRegisterServer() {
    #pragma comment(linker, "/EXPORT:DllRegisterServer=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnDllRegisterServer>(
        kSystemDInput8Dll, "DllRegisterServer"
    );
    if (fn == nullptr) {
        return kProxyEHandle;
    }
    return fn();
}

HRESULT WINAPI Proxy_DllUnregisterServer() {
    #pragma comment(linker, "/EXPORT:DllUnregisterServer=" __FUNCDNAME__)
    auto fn = win2win::proxy::ResolveForwardedProc<FnDllUnregisterServer>(
        kSystemDInput8Dll, "DllUnregisterServer"
    );
    if (fn == nullptr) {
        return kProxyEHandle;
    }
    return fn();
}

BOOL WINAPI DllMain(HMODULE hmodule, DWORD reason, LPVOID reserved) {
    return win2win::proxy::HandleDllMain(hmodule, reason, reserved);
}

}  // extern "C"
