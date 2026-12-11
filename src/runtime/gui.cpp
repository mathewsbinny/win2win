#include "win2win/gui.hpp"
#include "gui_callback.hpp"
#include "guest_path.hpp"
#include "win2win/win32_state.hpp"
#include "win2win/process.hpp"
#include "win2win/resources.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <exception>
#include <functional>
#include <map>
#include <set>
#include <sstream>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <mmsystem.h>
#include <GL/gl.h>
#endif
namespace wr {
#ifndef _WIN32
namespace {class UnavailableGui final:public GuiBackend {
public:void shutdown() noexcept override{}std::string report() const override{return "{\"backend\":\"unavailable\",\"windows_created\":0,\"swaps\":0}";}
};}
std::unique_ptr<GuiBackend> install_gui(Process&){return std::make_unique<UnavailableGui>();}
#else
namespace {
using Args=std::span<const U32>;
int signed32(U32 n){return std::bit_cast<std::int32_t>(n);}
LPARAM signed_param(U32 n){return LPARAM(std::bit_cast<std::int32_t>(n));}
U32 result32(LRESULT n){return U32(std::uintptr_t(n));}
float real32(U32 n){return std::bit_cast<float>(n);}
std::vector<std::uint8_t> read_bytes(Process& p,U32 at,std::size_t n){std::vector<std::uint8_t> bytes(n);p.memory.copy_out(at,bytes);return bytes;}
U32 scalar(std::uintptr_t n){
    if(n>0xffffffffull && n<0xffffffff80000000ull)throw std::runtime_error("native window parameter is not a 32-bit scalar");
    return U32(n);
}
enum class Kind {window,foreign_window,icon,cursor,brush,gdi,dc,memory_dc,display_dc,paint_dc,borrowed_dc,region,keyboard_layout,gl};
struct Handle {Kind kind;std::uintptr_t native;U32 owner{};bool owned{};unsigned references{1};};
struct InvalidHandle:std::runtime_error {U32 error;explicit InvalidHandle(U32 e):std::runtime_error("invalid GUI handle"),error(e){}};
class Gui;
struct WindowClass {std::string logical,native;ATOM atom{};U32 procedure{},instance{},style{},extra{};};
struct Window {Gui* gui{};std::shared_ptr<WindowClass> klass;HWND native{};U32 id{},procedure{},user_data{},owner_thread{};bool alive{},counted{},dialog{},modal_dialog{};U32 dialog_parameter{},dialog_parent{},dialog_user{};std::array<U32,12> create{};std::string title;};
struct Frame;
thread_local std::map<HWND,std::weak_ptr<Window>> window_owners;
thread_local std::vector<std::shared_ptr<Window>> creating,dialog_creating;
thread_local Gui* active_gui=nullptr;
// Temporary guest addresses have a bounded lifetime; Windows pointers are never
// put into these buffers. Nested callbacks get separate scratch reservations.
struct Scratch {
    Process& p;U32 base{},used{};
    explicit Scratch(Process& process):p(process),base(p.allocate_bytes(65536)){}
    ~Scratch(){try{p.memory.release(base);}catch(...){}}
    U32 alloc(std::size_t n){const auto start=(used+3u)&~3u;if(n>65536u-start)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"window callback scratch limit");used=start+U32(n);return base+start;}
    U32 string(const std::string& s){const auto a=alloc(s.size()+1);p.memory.copy_in(a,std::span(reinterpret_cast<const std::uint8_t*>(s.c_str()),s.size()+1));return a;}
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
    explicit Gui(Process& process):p(process){install();}
    ~Gui() override{shutdown();}
    [[noreturn]] void unsupported(const std::string& text){throw GuestFault(FaultKind::unsupported,p.cpu.eip,text);}
    void enter(){if(!p.is_multithreaded() && GetCurrentThreadId()!=thread)unsupported("GUI called from a different host thread");if(active_gui && active_gui!=this)unsupported("one guest GUI per host thread is supported");active_gui=this;check();}
    void check(){if(failure)std::rethrow_exception(failure);}
    void api(const char* dll,const char* name,unsigned n,std::function<U32(Args)> fn,U32 bad=0) {
        p.register_api(dll,name,n,[this,n,fn=std::move(fn),bad](Process& q){
            enter();std::array<U32,16> args{};for(unsigned i=0;i<n;++i)args[i]=q.argument(i);
            try{const auto value=fn(std::span(args).first(n));check();return value;}
            catch(const InvalidHandle& e){check();q.set_error(e.error);return bad;}
        });
    }
    U32 token(Kind kind,std::uintptr_t native,U32 owner=0,bool owned=false,bool reuse=true){
        if(!native)return 0;
        if(reuse)for(const auto& [id,h]:handles)if(h.kind==kind && h.native==native && h.owner==owner)return id;
        if(next>=0xb1000000 || handles.size()>=8192)unsupported("GUI handle budget exceeded");
        const auto id=next;next+=16;handles.emplace(id,Handle{kind,native,owner,owned,1});return id;
    }
    template<class T>T get(U32 id,Kind kind,bool null_ok=false){
        if(!id && null_ok)return nullptr;const auto it=handles.find(id);
        if(it==handles.end() || it->second.kind!=kind)throw InvalidHandle{kind==Kind::window?1400u:6u};
        return reinterpret_cast<T>(it->second.native);
    }
    HWND hwnd(U32 id,bool null_ok=false){
        if(!id && null_ok)return nullptr;
        auto w=windows.find(id);
        if(w==windows.end() || !w->second->alive)throw InvalidHandle{1400};
        if(w->second->dialog_parent) {
            const auto root=windows.find(w->second->dialog_parent);
            if(root==windows.end() || !root->second->alive ||
               !::IsChild(root->second->native,w->second->native))throw InvalidHandle{1400};
        }
        return get<HWND>(id,Kind::window);
    }
    U32 window_token(HWND w){
        if(!w)return 0;
        if(auto it=window_owners.find(w);it!=window_owners.end())if(auto owned=it->second.lock())if(owned->gui==this)return owned->id;
        if(const auto child=dialog_child_token(w))return child;
        return token(Kind::foreign_window,reinterpret_cast<std::uintptr_t>(w));
    }
    HWND message_window(U32 id){if(!id)return nullptr;auto it=handles.find(id);if(it==handles.end() || (it->second.kind!=Kind::window && it->second.kind!=Kind::foreign_window))throw InvalidHandle{1400};return reinterpret_cast<HWND>(it->second.native);}
    HWND zorder(U32 id){if(id<=1 || id>=0xfffffffeu)return reinterpret_cast<HWND>(signed_param(id));return message_window(id);}
    U32 ztoken(HWND h){const auto value=reinterpret_cast<std::uintptr_t>(h);if(value<=1 || value>=0xfffffffffffffffeull)return U32(value);return window_token(h);}
    HBRUSH brush(U32 id){if(id<=COLOR_MENUBAR+1)return reinterpret_cast<HBRUSH>(std::uintptr_t(id));return get<HBRUSH>(id,Kind::brush);}
    HDC dc(U32 id){auto it=handles.find(id);if(it==handles.end() || (it->second.kind!=Kind::dc && it->second.kind!=Kind::memory_dc && it->second.kind!=Kind::display_dc && it->second.kind!=Kind::paint_dc && it->second.kind!=Kind::borrowed_dc))throw InvalidHandle{6};return reinterpret_cast<HDC>(it->second.native);}
    U32 native_bool(BOOL value){if(!value)p.set_error(GetLastError());return U32(value);}
    void ensure_gl(){if(!current_gl || wglGetCurrentContext()!=get<HGLRC>(current_gl,Kind::gl))unsupported("OpenGL call without the guest's current context");}
    bool class_instance(U32 instance) const {
        if(!instance || instance==p.image_base)return true;
        const auto modules=p.snapshot_modules();
        return std::any_of(modules.begin(),modules.end(),[&](const auto& module) {
            return module.base==instance && module.size;
        });
    }
    std::shared_ptr<WindowClass> klass(U32 value){
        if(value<65536){for(const auto& [name,c]:classes)if(c->atom==value)return c;}
        else {auto name=p.read_string(value,256);if(auto it=classes.find(name);it!=classes.end())return it->second;}
        throw InvalidHandle{1407};
    }
    std::uintptr_t owned_native_window(U32 id) const override {
        const auto it=windows.find(id);
        if(it==windows.end() || !it->second->alive)return 0;
        return reinterpret_cast<std::uintptr_t>(it->second->native);
    }
    std::uintptr_t referenced_native_window(U32 id) const override {
        if(const auto owned=owned_native_window(id))return owned;
        const auto it=handles.find(id);
        if(it==handles.end() || it->second.kind!=Kind::foreign_window)return 0;
        const auto window=reinterpret_cast<HWND>(it->second.native);
        return ::IsWindow(window)?it->second.native:0;
    }
    std::uintptr_t native_window(U32 id) override {enter();return reinterpret_cast<std::uintptr_t>(hwnd(id,true));}
    void install();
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
    std::string report() const override {
        std::ostringstream s;s<<"{\"backend\":\"native-win32\",\"windows_created\":"<<created<<",\"windows_destroyed\":"<<destroyed<<",\"window_callbacks\":"<<callbacks<<",\"messages_dispatched\":"<<dispatched<<",\"gl_contexts_created\":"<<contexts<<",\"swaps\":"<<swaps<<",\"host_only_notifications\":"<<host_only<<",\"host_only_message_ids\":[";
        bool first=true;for(auto id:host_only_ids){if(!first)s<<',';first=false;s<<id;}s<<"]}";return s.str();
    }
};
#include "gui_messages.hpp"
#include "gui_callbacks.hpp"
#include "gui_image.hpp"
#include "gui_lifecycle.hpp"
#include "gui_gdi.hpp"
#include "gui_gdiplus.hpp"
#include "gui_clipboard.hpp"
#include "gui_dialogs.hpp"
#include "gui_display.hpp"
#include "gui_apis.hpp"
}
std::unique_ptr<GuiBackend> install_gui(Process& process){return std::make_unique<Gui>(process);}
#endif

void check_gui_callback_failure(GuiBackend& backend) {
#ifdef _WIN32
    if(auto* gui=dynamic_cast<Gui*>(&backend))gui->check();
#else
    (void)backend;
#endif
}
}
