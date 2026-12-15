#pragma once

#ifdef _WIN32
#include "win2win/gui.hpp"
#include "win2win/process.hpp"
#include "win2win/resources.hpp"

#include <array>
#include <exception>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace wr::gui_runtime {

using Args=std::span<const U32>;

int signed32(U32 n);
LPARAM signed_param(U32 n);
U32 result32(LRESULT n);
std::vector<std::uint8_t> read_bytes(Process& p, U32 at, std::size_t n);

enum class Kind {window,foreign_window,icon,cursor,brush,gdi,dc,memory_dc,display_dc,paint_dc,borrowed_dc,region,keyboard_layout,gl};
struct Handle {Kind kind;std::uintptr_t native;U32 owner{};bool owned{};unsigned references{1};};
struct InvalidHandle:std::runtime_error {U32 error;explicit InvalidHandle(U32 e):std::runtime_error("invalid GUI handle"),error(e){}};
class Gui;
struct WindowClass {std::string logical,native;ATOM atom{};U32 procedure{},instance{},style{},extra{};};
struct Window {Gui* gui{};std::shared_ptr<WindowClass> klass;HWND native{};U32 id{},procedure{},user_data{},owner_thread{};bool alive{},counted{},dialog{},modal_dialog{};U32 dialog_parameter{},dialog_parent{},dialog_user{};std::array<U32,12> create{};std::string title;};
struct Frame;
extern thread_local std::map<HWND,std::weak_ptr<Window>> window_owners;
extern thread_local std::vector<std::shared_ptr<Window>> creating,dialog_creating;
extern thread_local Gui* active_gui;

// Temporary guest addresses have a bounded lifetime; Windows pointers are never
// put into these buffers. Nested callbacks get separate scratch reservations.
struct Scratch {
    Process& p;U32 base{},used{};
    explicit Scratch(Process& process);
    ~Scratch();
    U32 alloc(std::size_t n);
    U32 string(const std::string& s);
};
class Gui final:public GuiBackend {
public:
    Process& p;
    const DWORD thread=GetCurrentThreadId();
    bool stopping{},quit_posted{};
    std::optional<RECT> cursor_clip;
    std::optional<DEVMODEA> guest_display_mode;
    std::exception_ptr failure;
    std::map<U32,Handle> handles;
    std::map<U32,U32> dib_pixels;
    std::map<std::string,std::shared_ptr<WindowClass>> classes;
    std::map<U32,std::shared_ptr<Window>> windows;
    struct OpenClipboardContext { U32 thread,window; };
    std::optional<OpenClipboardContext> clipboard_open;
    U32 clipboard_owner{};
    std::map<U32,U32> clipboard_formats;
    struct Paint {HWND native;PAINTSTRUCT ps;U32 dc;};
    std::map<std::pair<U32,U32>,Paint> paints;
    std::map<std::pair<U32,U32>,U32> strings;
    std::map<std::tuple<U32,U32,ResourceName>,U32> shared_images;
    std::vector<Frame*> frames;
    U32 next{0xb0000000},current_gl{},current_dc{};
    std::uint64_t created{},destroyed{},callbacks{},dispatched{},contexts{},swaps{},host_only{};
    std::set<UINT> host_only_ids;
    explicit Gui(Process& process);
    ~Gui() override;
    [[noreturn]] void unsupported(const std::string& text);
    void enter();
    void check();
    void api(const char* dll,const char* name,unsigned n,std::function<U32(Args)> fn,U32 bad=0);
    U32 token(Kind kind,std::uintptr_t native,U32 owner=0,bool owned=false,bool reuse=true);
    template<class T>T get(U32 id,Kind kind,bool null_ok=false){
        if(!id && null_ok)return nullptr;const auto it=handles.find(id);
        if(it==handles.end() || it->second.kind!=kind)throw InvalidHandle{kind==Kind::window?1400u:6u};
        return reinterpret_cast<T>(it->second.native);
    }
    HWND hwnd(U32 id,bool null_ok=false);
    U32 window_token(HWND w);
    HWND message_window(U32 id);
    HWND zorder(U32 id);
    U32 ztoken(HWND h);
    HBRUSH brush(U32 id);
    HDC dc(U32 id);
    U32 native_bool(BOOL value);
    void ensure_gl();
    bool class_instance(U32 instance) const;
    std::shared_ptr<WindowClass> klass(U32 value);
    std::uintptr_t owned_native_window(U32 id) const override;
    std::uintptr_t referenced_native_window(U32 id) const override;
    std::uintptr_t native_window(U32 id) override;
    void install();
    void install_user32();
    void install_opengl();
    void install_clipboard();
    void release_clipboard_data(U32 handle);
    void clipboard_window_destroyed(U32 window) noexcept;
    void thread_exited(U32 guest_thread) noexcept override;
    void install_gdi();
    void install_dialogs();
    U32 create_dialog(Args,bool resource,bool modal);
    U32 dialog_child_token(HWND);
    void forget_dialog_window(const std::shared_ptr<Window>&);
    static INT_PTR CALLBACK dialog_procedure(HWND,UINT,WPARAM,LPARAM) noexcept;
    void install_gdiplus();
    U32 store_gdi_object(HGDIOBJ,bool owned=false,U32 dc_owner=0);
    HGDIOBJ gdi_object(U32);
    U32 read_gdi_object(Args,bool unicode);
    U32 create_display_dc(Args,bool unicode);
    U32 store_owned_dc(HDC,Kind);
    U32 display_escape(Args);
    U32 change_display_settings(Args);
    U32 enum_display_settings(Args);
    U32 screen_metric(int index);
    U32 display_device_capability(Args);
    U32 create_dib_section(Args);
    U32 get_dib_bits(Args);
    U32 register_class(Args,bool extended=true);
    U32 get_class_long(Args);
    U32 create_window(Args);
    U32 load_image(Args);
    HBITMAP load_resource_bitmap(const ResourceName&, int, int, U32);
    HANDLE load_resource_icon(const ResourceName&, bool, int, int, U32);
    U32 draw_text_ex(Args);
    U32 default_window(Args);
    U32 send_message(Args,bool post);
    U32 peek_message(Args,bool blocking);
    MSG read_message(U32);
    U32 paint_begin(Args);
    U32 paint_end(Args);
    void write_message(U32,const MSG&);
    static LRESULT CALLBACK procedure(HWND,UINT,WPARAM,LPARAM) noexcept;
    void shutdown() noexcept override;
    std::string report() const override;
};

} // namespace wr::gui_runtime
#endif
