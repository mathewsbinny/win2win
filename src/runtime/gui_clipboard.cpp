#include "gui_runtime.hpp"

#ifdef _WIN32
#include "win2win/win32_state.hpp"

namespace wr::gui_runtime {

namespace {
bool clipboard_memory_format(U32 format) {
    switch(format) {
    case CF_TEXT: case CF_OEMTEXT: case CF_UNICODETEXT: case CF_SYLK: case CF_DIF:
    case CF_TIFF: case CF_DIB: case CF_DIBV5: case CF_PENDATA: case CF_RIFF:
    case CF_WAVE: case CF_HDROP: case CF_LOCALE: case CF_DSPTEXT:
        return true;
    default:
        return false;
    }
}
}

void Gui::release_clipboard_data(U32 handle) {
    auto& blocks=p.state().legacy_blocks;
    const auto block=blocks.find(handle);
    if(block==blocks.end() || !block->second.clipboard_owned)
        throw std::logic_error("missing clipboard-owned global memory");
    if(block->second.pointer)p.memory.release(block->second.pointer);
    blocks.erase(block);
}

void Gui::clipboard_window_destroyed(U32 window) noexcept {
    if(clipboard_open && clipboard_open->window==window)clipboard_open.reset();
    if(clipboard_owner==window)clipboard_owner=0;
    // Already-rendered data outlives its owner window.
}

void Gui::thread_exited(U32 guest_thread) noexcept {
    if(clipboard_open && clipboard_open->thread==guest_thread)clipboard_open.reset();
    if(const auto owner=windows.find(clipboard_owner);
       owner!=windows.end() && owner->second->owner_thread==guest_thread)clipboard_owner=0;
    if(p.is_multithreaded() && active_gui==this)active_gui=nullptr;
}

void Gui::install_clipboard() {
    // Each guest process gets its own clipboard. Native global handles and the
    // interactive clipboard never participate in a clipboard API call.
    const auto opened_by_caller=[this] {
        if(clipboard_open && clipboard_open->thread==p.current_guest_thread_id())return true;
        p.set_error(ERROR_CLIPBOARD_NOT_OPEN);
        return false;
    };
    api("user32.dll","OpenClipboard",1,[this](Args a) {
        if(a[0]) {
            const auto window=windows.find(a[0]);
            if(window==windows.end() || !window->second->alive){
                p.set_error(ERROR_INVALID_WINDOW_HANDLE);
                return 0u;
            }
        }
        const auto thread=p.current_guest_thread_id();
        if(clipboard_open &&
           (clipboard_open->thread!=thread || clipboard_open->window!=a[0])) {
            p.set_error(ERROR_ACCESS_DENIED);
            return 0u;
        }
        clipboard_open=OpenClipboardContext{thread,a[0]};
        return 1u;
    });
    api("user32.dll","CloseClipboard",0,[this,opened_by_caller](Args) {
        if(!opened_by_caller())return 0u;
        clipboard_open.reset();
        return 1u;
    });
    api("user32.dll","EmptyClipboard",0,[this,opened_by_caller](Args) {
        if(!opened_by_caller())return 0u;
        for(const auto& entry:clipboard_formats)release_clipboard_data(entry.second);
        clipboard_formats.clear();
        const auto previous=windows.find(clipboard_owner);
        clipboard_owner=clipboard_open->window;
        if(previous!=windows.end() && previous->second->alive &&
           previous->second->owner_thread==p.current_guest_thread_id()) {
            ::SendMessageA(previous->second->native,WM_DESTROYCLIPBOARD,0,0);
        }
        return 1u;
    });
    api("user32.dll","SetClipboardData",2,[this,opened_by_caller](Args a) {
        if(!opened_by_caller())return 0u;
        if(!clipboard_owner || clipboard_open->window!=clipboard_owner) {
            p.set_error(ERROR_ACCESS_DENIED);
            return 0u;
        }
        if(!a[0]){
            p.set_error(ERROR_INVALID_PARAMETER);
            return 0u;
        }
        if(!clipboard_memory_format(a[0]) || !a[1]) {
            p.set_error(ERROR_NOT_SUPPORTED);
            return 0u;
        }
        const auto found=p.state().legacy_blocks.find(a[1]);
        if(found==p.state().legacy_blocks.end() || !found->second.global ||
           !found->second.movable || !found->second.pointer || found->second.locks) {
            p.set_error(ERROR_INVALID_HANDLE);
            return 0u;
        }
        const auto old=clipboard_formats.find(a[0]);
        if(old!=clipboard_formats.end() && old->second==a[1])return a[1];
        if(found->second.clipboard_owned){
            p.set_error(ERROR_ACCESS_DENIED);
            return 0u;
        }
        if(old!=clipboard_formats.end()) {
            release_clipboard_data(old->second);
            old->second=a[1];
        } else {
            clipboard_formats.emplace(a[0],a[1]);
        }
        found->second.clipboard_owned=true;
        return a[1];
    });
}

} // namespace wr::gui_runtime
#endif
