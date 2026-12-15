#include "win2win/gui.hpp"
#include "gui_callback.hpp"
#include "gui_runtime.hpp"

#ifdef _WIN32
#include "win2win/win32_state.hpp"
#include <algorithm>
#include <bit>
#include <sstream>

namespace wr::gui_runtime {

int signed32(U32 n){return std::bit_cast<std::int32_t>(n);}
LPARAM signed_param(U32 n){return LPARAM(std::bit_cast<std::int32_t>(n));}
U32 result32(LRESULT n){return U32(std::uintptr_t(n));}
std::vector<std::uint8_t> read_bytes(Process& p,U32 at,std::size_t n){std::vector<std::uint8_t> bytes(n);p.memory.copy_out(at,bytes);return bytes;}
thread_local std::map<HWND,std::weak_ptr<Window>> window_owners;
thread_local std::vector<std::shared_ptr<Window>> creating,dialog_creating;
thread_local Gui* active_gui=nullptr;

Scratch::Scratch(Process& process):p(process),base(p.allocate_bytes(65536)){}
Scratch::~Scratch(){try{p.memory.release(base);}catch(...){}}
U32 Scratch::alloc(std::size_t n){const auto start=(used+3u)&~3u;if(n>65536u-start)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"window callback scratch limit");used=start+U32(n);return base+start;}
U32 Scratch::string(const std::string& s){const auto a=alloc(s.size()+1);p.memory.copy_in(a,std::span(reinterpret_cast<const std::uint8_t*>(s.c_str()),s.size()+1));return a;}

Gui::Gui(Process& process):p(process){install();}

Gui::~Gui(){shutdown();}

[[noreturn]] void Gui::unsupported(const std::string& text){throw GuestFault(FaultKind::unsupported,p.cpu.eip,text);}

void Gui::enter(){if(!p.is_multithreaded() && GetCurrentThreadId()!=thread)unsupported("GUI called from a different host thread");if(active_gui && active_gui!=this)unsupported("one guest GUI per host thread is supported");active_gui=this;check();}

void Gui::check(){if(failure)std::rethrow_exception(failure);}

void Gui::api(const char* dll,const char* name,unsigned n,std::function<U32(Args)> fn,U32 bad) {
    p.register_api(dll,name,n,[this,n,fn=std::move(fn),bad](Process& q){
        enter();std::array<U32,16> args{};for(unsigned i=0;i<n;++i)args[i]=q.argument(i);
        try{const auto value=fn(std::span(args).first(n));check();return value;}
        catch(const InvalidHandle& e){check();q.set_error(e.error);return bad;}
    });
}

U32 Gui::token(Kind kind,std::uintptr_t native,U32 owner,bool owned,bool reuse){
    if(!native)return 0;
    if(reuse)for(const auto& [id,h]:handles)if(h.kind==kind && h.native==native && h.owner==owner)return id;
    if(next>=0xb1000000 || handles.size()>=8192)unsupported("GUI handle budget exceeded");
    const auto id=next;next+=16;handles.emplace(id,Handle{kind,native,owner,owned,1});return id;
}

HWND Gui::hwnd(U32 id,bool null_ok){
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

U32 Gui::window_token(HWND w){
    if(!w)return 0;
    if(auto it=window_owners.find(w);it!=window_owners.end())if(auto owned=it->second.lock())if(owned->gui==this)return owned->id;
    if(const auto child=dialog_child_token(w))return child;
    return token(Kind::foreign_window,reinterpret_cast<std::uintptr_t>(w));
}

HWND Gui::message_window(U32 id){if(!id)return nullptr;auto it=handles.find(id);if(it==handles.end() || (it->second.kind!=Kind::window && it->second.kind!=Kind::foreign_window))throw InvalidHandle{1400};return reinterpret_cast<HWND>(it->second.native);}

HWND Gui::zorder(U32 id){if(id<=1 || id>=0xfffffffeu)return reinterpret_cast<HWND>(signed_param(id));return message_window(id);}

U32 Gui::ztoken(HWND h){const auto value=reinterpret_cast<std::uintptr_t>(h);if(value<=1 || value>=0xfffffffffffffffeull)return U32(value);return window_token(h);}

HBRUSH Gui::brush(U32 id){if(id<=COLOR_MENUBAR+1)return reinterpret_cast<HBRUSH>(std::uintptr_t(id));return get<HBRUSH>(id,Kind::brush);}

HDC Gui::dc(U32 id){auto it=handles.find(id);if(it==handles.end() || (it->second.kind!=Kind::dc && it->second.kind!=Kind::memory_dc && it->second.kind!=Kind::display_dc && it->second.kind!=Kind::paint_dc && it->second.kind!=Kind::borrowed_dc))throw InvalidHandle{6};return reinterpret_cast<HDC>(it->second.native);}

U32 Gui::native_bool(BOOL value){if(!value)p.set_error(GetLastError());return U32(value);}

void Gui::ensure_gl(){if(!current_gl || wglGetCurrentContext()!=get<HGLRC>(current_gl,Kind::gl))unsupported("OpenGL call without the guest's current context");}

bool Gui::class_instance(U32 instance) const {
    if(!instance || instance==p.image_base)return true;
    const auto modules=p.snapshot_modules();
    return std::any_of(modules.begin(),modules.end(),[&](const auto& module) {
        return module.base==instance && module.size;
    });
}

std::shared_ptr<WindowClass> Gui::klass(U32 value){
    if(value<65536){for(const auto& [name,c]:classes)if(c->atom==value)return c;}
    else {auto name=p.read_string(value,256);if(auto it=classes.find(name);it!=classes.end())return it->second;}
    throw InvalidHandle{1407};
}

std::uintptr_t Gui::owned_native_window(U32 id) const {
    const auto it=windows.find(id);
    if(it==windows.end() || !it->second->alive)return 0;
    return reinterpret_cast<std::uintptr_t>(it->second->native);
}

std::uintptr_t Gui::referenced_native_window(U32 id) const {
    if(const auto owned=owned_native_window(id))return owned;
    const auto it=handles.find(id);
    if(it==handles.end() || it->second.kind!=Kind::foreign_window)return 0;
    const auto window=reinterpret_cast<HWND>(it->second.native);
    return ::IsWindow(window)?it->second.native:0;
}

std::uintptr_t Gui::native_window(U32 id) {enter();return reinterpret_cast<std::uintptr_t>(hwnd(id,true));}

std::string Gui::report() const {
    std::ostringstream s;s<<"{\"backend\":\"native-win32\",\"windows_created\":"<<created<<",\"windows_destroyed\":"<<destroyed<<",\"window_callbacks\":"<<callbacks<<",\"messages_dispatched\":"<<dispatched<<",\"gl_contexts_created\":"<<contexts<<",\"swaps\":"<<swaps<<",\"host_only_notifications\":"<<host_only<<",\"host_only_message_ids\":[";
    bool first=true;for(auto id:host_only_ids){if(!first)s<<',';first=false;s<<id;}s<<"]}";return s.str();
}

void Gui::install() {
install_user32();
install_clipboard();
install_gdi();
install_dialogs();
install_gdiplus();
install_opengl();
}

} // namespace wr::gui_runtime
#endif

namespace wr {
#ifndef _WIN32
namespace {
class UnavailableGui final : public GuiBackend {
public:
void shutdown() noexcept override {}
std::string report() const override {
    return "{\"backend\":\"unavailable\",\"windows_created\":0,\"swaps\":0}";
}
};
}
std::unique_ptr<GuiBackend> install_gui(Process&) {
    return std::make_unique<UnavailableGui>();
}
#else
std::unique_ptr<GuiBackend> install_gui(Process& process) {
    return std::make_unique<gui_runtime::Gui>(process);
}
#endif

void check_gui_callback_failure(GuiBackend& backend) {
#ifdef _WIN32
    if (auto* gui = dynamic_cast<gui_runtime::Gui*>(&backend)) gui->check();
#else
    (void)backend;
#endif
}
} // namespace wr
